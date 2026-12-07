//! Phase 2 complete Spartan-WHIR verifier integration & differential test suite.
//!
//! Tests:
//! 1. Uniform STIR query sampling (`query_sampler`) against Plonky3 `get_challenge_stir_queries`,
//!    including resampling, duplicate suppression, sorting, and exact sponge continuation.
//! 2. Pruned Merkle multiproof verification (`merkle_multi`) against Plonky3 `MerkleTreeMmcs`,
//!    including frontier compaction, sibling-count checking, zero-padding enforcement, and bitflips.
//! 3. Control Spartan-WHIR DirectSparse proof: fresh generation from pinned `spartan-whir`,
//!    full native vs circuit `ExecuteMode` (with per-subsystem profiling) vs concurrent streaming
//!    `GarbleMode` + `EvaluateMode` (both `DynamicInput` and `Pinned`), exact gate/ciphertext
//!    parity, and 18 adversarial mutations across every proof section.
//! 4. Multi-round + nonzero PoW grinding Spartan-WHIR proof: intermediate WHIR round(s),
//!    extension-field Merkle multiproofs, OOD evaluation, PoW `check_witness`, transcript
//!    checkpoint, continuation constraints, and intermediate-round mutations.
use std::{
    cell::RefCell,
    fs,
    path::PathBuf,
    time::Instant,
};

use crossbeam::channel;
use garbled_snark_verifier::{
    AesCcrGateHasher, EvaluatedWire, GarbleMode, GarbledWire, GateHasher, S, WireId,
    circuit::{
        CiphertextHandler, CiphertextSource, CircuitBuilder, CircuitInput, CircuitMode,
        EncodeInput, EvaluateMode, ExecuteMode, StreamingMode, StreamingResult,
    },
};
use m14_circuit::field::{Fe, P};
use p3_challenger::{CanObserve, CanSample, CanSampleUniformBits, FieldChallenger};
use p3_commit::Mmcs;
use p3_dft::Radix2DFTSmallBatch;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear as KB;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::{MerkleCap, MerkleTreeMmcs};
use p3_sumcheck::layout::PrefixProver;
use p3_whir::{
    fiat_shamir::domain_separator::DomainSeparator as WhirDomainSeparator,
    parameters::{
        FoldingFactor as P3FoldingFactor, ProtocolParameters, SecurityAssumption as P3Soundness,
        WhirConfig,
    },
    pcs::{proof::QueryOpenings, prover::WhirProver},
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::json;
use sha2::{Digest, Sha256};
use spartan_whir::{
    LEANVM_CONTROL_PROFILE_NUMBER, LEANVM_GUEST_INPUT_VERSION, MatrixClosingMode,
    PoseidonChallenger, PoseidonSpartanProtocol, PoseidonTranscriptEvent, PoseidonVerifyingKey,
    QuinticExtension as EF, SecurityConfig, SoundnessAssumption, SpartanProofKind,
    SpartanSnarkConfig, SyntheticR1csConfig, WhirFoldingSchedule, WhirParams,
    control_statement_digest, control_verifying_key_id, decode_control_guest_input,
    encode_control_guest_input, generate_satisfiable_fixture, poseidon_challenger,
    poseidon_merkle_compress, poseidon_merkle_hash, verify_control_with_trace,
};
use whir_bitvm::{
    codec::{
        FramedProofWords, SparseEntrySpec, SpartanWhirVerifierSpec, WhirFinalRoundSpec,
        WhirRoundSpec,
    },
    merkle_multi, poseidon, query_sampler,
    verifier::{
        ProfiledContext, StageCost, StatementBinding, verify_spartan_whir,
        verify_spartan_whir_profiled,
    },
};

const CAP: usize = 1 << 20;
const SEED: u64 = 0x5748_4952_5032_0001;

struct RawBits(Vec<bool>);
impl CircuitInput for RawBits {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
        (0..self.0.len()).map(|_| issue()).collect()
    }
    fn collect_wire_ids(repr: &Vec<WireId>) -> Vec<WireId> {
        repr.clone()
    }
}
impl EncodeInput<ExecuteMode> for RawBits {
    fn encode(&self, w: &Vec<WireId>, mode: &mut ExecuteMode) {
        for (id, &bit) in w.iter().zip(self.0.iter()) {
            mode.feed_wire(*id, bit);
        }
    }
}

struct GIn(usize);
impl CircuitInput for GIn {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
        (0..self.0).map(|_| issue()).collect()
    }
    fn collect_wire_ids(w: &Vec<WireId>) -> Vec<WireId> {
        w.clone()
    }
}
impl<H: GateHasher, CTH: CiphertextHandler> EncodeInput<GarbleMode<H, CTH>> for GIn {
    fn encode(&self, w: &Vec<WireId>, mode: &mut GarbleMode<H, CTH>) {
        for id in w {
            let v = mode.issue_garbled_wire();
            mode.feed_wire(*id, v);
        }
    }
}

struct EIn {
    labels: Vec<GarbledWire>,
    bits: Vec<bool>,
}
impl CircuitInput for EIn {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
        (0..self.bits.len()).map(|_| issue()).collect()
    }
    fn collect_wire_ids(w: &Vec<WireId>) -> Vec<WireId> {
        w.clone()
    }
}
impl<H: GateHasher, SRC: CiphertextSource> EncodeInput<EvaluateMode<H, SRC>> for EIn {
    fn encode(&self, w: &Vec<WireId>, mode: &mut EvaluateMode<H, SRC>) {
        for (i, id) in w.iter().enumerate() {
            mode.feed_wire(*id, EvaluatedWire::new_from_garbled(&self.labels[i], self.bits[i]));
        }
    }
}

struct Discard;
impl CiphertextHandler for Discard {
    type Result = ();
    fn handle(&mut self, _ct: S) {}
    fn finalize(self) {}
}

struct CountingSender {
    tx: channel::Sender<S>,
    count: u64,
}
impl CiphertextHandler for CountingSender {
    type Result = u64;
    fn handle(&mut self, ct: S) {
        self.count += 1;
        self.tx.send(ct).expect("evaluator dropped ciphertext receiver");
    }
    fn finalize(self) -> u64 {
        drop(self.tx);
        self.count
    }
}

struct CountingReceiver {
    rx: channel::Receiver<S>,
    count: u64,
}
impl CiphertextSource for CountingReceiver {
    type Result = u64;
    fn recv(&mut self) -> Option<S> {
        let ct = self.rx.recv().ok()?;
        self.count += 1;
        Some(ct)
    }
    fn finalize(self) -> u64 {
        self.count
    }
}

fn fe_bits(v: u32) -> [bool; 31] {
    std::array::from_fn(|i| ((v >> i) & 1) == 1)
}

fn read_u31(bits: &[bool]) -> u32 {
    bits.iter()
        .enumerate()
        .fold(0u32, |a, (i, &b)| a | ((b as u32) << i))
}

fn read_u_bits(bits: &[bool]) -> usize {
    bits.iter()
        .enumerate()
        .fold(0usize, |a, (i, &b)| a | ((b as usize) << i))
}

fn ef_to_u32s(x: EF) -> [u32; 5] {
    let s = <EF as BasedVectorSpace<KB>>::as_basis_coefficients_slice(&x);
    std::array::from_fn(|i| s[i].as_canonical_u32())
}

fn exec_bits<F>(bits: &[bool], build: F) -> (Vec<bool>, u64)
where
    F: Fn(&mut StreamingMode<ExecuteMode>, &[WireId]) -> Vec<WireId>,
{
    let raw = RawBits(bits.to_vec());
    let res = CircuitBuilder::<ExecuteMode>::streaming_execute(raw, CAP, |ctx, w| build(ctx, w));
    (res.output_value, res.gate_count.nonfree_gate_count())
}

fn exec_verifier_profiled(
    spec: &SpartanWhirVerifierSpec,
    binding: &StatementBinding,
    bits: &[bool],
) -> (bool, u64, u64, Vec<StageCost>) {
    let stages_cell: RefCell<Vec<StageCost>> = RefCell::new(Vec::new());
    let totals_cell: RefCell<(u64, u64)> = RefCell::new((0, 0));
    let raw = RawBits(bits.to_vec());
    let res: StreamingResult<ExecuteMode, RawBits, Vec<bool>> =
        CircuitBuilder::<ExecuteMode>::streaming_execute(raw, CAP, |ctx, w| {
        let mut prof = ProfiledContext::new(ctx);
        let ok = verify_spartan_whir_profiled(&mut prof, spec, binding, w);
        *totals_cell.borrow_mut() = (prof.nonfree, prof.free);
        *stages_cell.borrow_mut() = prof.stages;
        vec![ok]
    });
    let (nf, fr) = *totals_cell.borrow();
    assert_eq!(nf, res.gate_count.nonfree_gate_count());
    (res.output_value[0], nf, fr, stages_cell.into_inner())
}

/// Concurrent streaming garble + evaluate over a bounded channel.
/// Returns `(accept, reject, garbled_ciphertexts, evaluated_ciphertexts, garbler_nonfree_gates)`.
fn garble_and_evaluate_verifier(
    spec: &SpartanWhirVerifierSpec,
    binding: &StatementBinding,
    bits: Vec<bool>,
    seed: u64,
) -> (bool, bool, u64, u64, u64) {
    let n = bits.len();
    let pre: StreamingResult<GarbleMode<AesCcrGateHasher, Discard>, _, Vec<GarbledWire>> =
        CircuitBuilder::streaming_garbling(GIn(n), 1 << 16, seed, Discard, |_c, w| vec![w[0]]);
    let labels = pre.input_wire_values.clone();
    let t_label = pre.true_wire_constant.select(true).to_u128();
    let f_label = pre.false_wire_constant.select(false).to_u128();

    let (tx, rx) = channel::bounded::<S>(1 << 16);
    let labels_g = labels.clone();
    std::thread::scope(|s| {
        let garbler = s.spawn(move || {
            let g: StreamingResult<GarbleMode<AesCcrGateHasher, CountingSender>, _, Vec<GarbledWire>> =
                CircuitBuilder::streaming_garbling(
                    GIn(n),
                    CAP,
                    seed,
                    CountingSender { tx, count: 0 },
                    |c, w| vec![verify_spartan_whir(c, spec, binding, w)],
                );
            assert!(
                g.input_wire_values == labels_g,
                "garbler input labels diverged from dry-run"
            );
            (
                g.output_value[0].clone(),
                g.ciphertext_handler_result,
                g.gate_count.nonfree_gate_count(),
            )
        });
        let evaluator = s.spawn(move || {
            let mut rng = ChaCha20Rng::seed_from_u64(seed);
            let hasher = AesCcrGateHasher::from_rng(&mut rng);
            let e: StreamingResult<EvaluateMode<AesCcrGateHasher, CountingReceiver>, _, Vec<EvaluatedWire>> =
                CircuitBuilder::streaming_evaluation(
                    EIn { labels, bits },
                    CAP,
                    t_label,
                    f_label,
                    hasher,
                    CountingReceiver { rx, count: 0 },
                    |c, w| vec![verify_spartan_whir(c, spec, binding, w)],
                );
            (e.output_value[0].clone(), e.gate_count.nonfree_gate_count())
        });
        let (g_out, ct_sent, g_nf) = garbler.join().expect("garbler panicked");
        let (e_out, e_nf) = evaluator.join().expect("evaluator panicked");
        let is_accept = e_out.active_label == g_out.select(true);
        let is_reject = e_out.active_label == g_out.select(false);
        assert!(
            is_accept ^ is_reject,
            "evaluator output label matched neither garbler true nor false label!"
        );
        (is_accept, is_reject, ct_sent, e_nf, g_nf)
    })
}

fn map_folding_schedule(schedule: &WhirFoldingSchedule) -> P3FoldingFactor {
    match schedule {
        WhirFoldingSchedule::Constant(f) => P3FoldingFactor::Constant(*f),
        WhirFoldingSchedule::ConstantFromSecondRound { first, rest } => {
            P3FoldingFactor::ConstantFromSecondRound(*first, *rest)
        }
        WhirFoldingSchedule::PerRound(v) => P3FoldingFactor::PerRound(v.clone()),
    }
}

fn map_soundness(s: SoundnessAssumption) -> P3Soundness {
    match s {
        SoundnessAssumption::UniqueDecoding => P3Soundness::UniqueDecoding,
        SoundnessAssumption::JohnsonBound => P3Soundness::JohnsonBound,
        SoundnessAssumption::CapacityBound => P3Soundness::CapacityBound,
    }
}

fn derive_round_log_inv_rates(
    num_variables: usize,
    folding: &P3FoldingFactor,
    starting_log_inv_rate: usize,
    rs_domain_initial_reduction_factor: usize,
    explicit: &[usize],
) -> Vec<usize> {
    let (num_rounds, _) = folding.compute_number_of_rounds(num_variables).unwrap();
    if !explicit.is_empty() {
        assert_eq!(explicit.len(), num_rounds);
        return explicit.to_vec();
    }
    let mut rates = Vec::with_capacity(num_rounds);
    let mut rate = starting_log_inv_rate;
    for round in 0..num_rounds {
        let reduction = if round == 0 {
            rs_domain_initial_reduction_factor
        } else {
            1
        };
        let ff = folding.at_round(round);
        rate += ff - reduction;
        rates.push(rate);
    }
    rates
}

/// Build an authenticated `SpartanWhirVerifierSpec` purely from a trusted `PoseidonVerifyingKey`.
fn spec_from_vk(
    vk: &PoseidonVerifyingKey<EF>,
    profile_number: u32,
    check_statement_digest: bool,
) -> SpartanWhirVerifierSpec {
    let shape = vk.shape_canonical();
    let pcs_cfg = vk.pcs_config();
    let p3_folding = map_folding_schedule(&pcs_cfg.whir.effective_folding_schedule());
    let round_log_inv_rates = derive_round_log_inv_rates(
        pcs_cfg.num_variables,
        &p3_folding,
        pcs_cfg.whir.starting_log_inv_rate,
        pcs_cfg.whir.rs_domain_initial_reduction_factor,
        &pcs_cfg.whir.round_log_inv_rates,
    );
    let protocol_params = ProtocolParameters {
        starting_log_inv_rate: pcs_cfg.whir.starting_log_inv_rate,
        round_log_inv_rates,
        folding_factor: p3_folding,
        soundness_type: map_soundness(pcs_cfg.security.soundness_assumption),
        security_level: pcs_cfg.security.security_level_bits as usize,
        pow_bits: pcs_cfg.whir.pow_bits as usize,
    };
    let whir_cfg =
        WhirConfig::<EF, KB, PoseidonChallenger>::new(pcs_cfg.num_variables, protocol_params)
            .expect("valid WHIR config");

    let mmcs = MerkleTreeMmcs::<<KB as Field>::Packing, <KB as Field>::Packing, _, _, 2, 8>::new(
        poseidon_merkle_hash(),
        poseidon_merkle_compress(),
        0,
    );
    let prover = WhirProver::<EF, KB, Radix2DFTSmallBatch<KB>, _, PoseidonChallenger, PrefixProver<KB, EF>>::new(
        whir_cfg.clone(),
        Radix2DFTSmallBatch::default(),
        mmcs,
    );
    let mut ds = WhirDomainSeparator::<EF, KB>::new(Vec::new());
    prover.add_domain_separator::<8>(&mut ds);
    let mut trace_ch = poseidon_challenger().with_trace();
    ds.observe_domain_separator(&mut trace_ch);
    let whir_domain_separator = trace_ch
        .transcript_trace()
        .into_iter()
        .find_map(|ev| match ev {
            PoseidonTranscriptEvent::Observe { values } => Some(values),
            _ => None,
        })
        .expect("whir domain separator observed");

    let map_mat = |m: &spartan_whir::SparseMatrix<KB>| -> Vec<SparseEntrySpec> {
        m.entries
            .iter()
            .map(|e| SparseEntrySpec {
                row: e.row,
                col: e.col,
                val: e.val.as_canonical_u32(),
            })
            .collect()
    };

    let mut rounds = Vec::with_capacity(whir_cfg.round_parameters.len());
    for (idx, rp) in whir_cfg.round_parameters.iter().enumerate() {
        let folded_domain_size = rp.domain_size >> rp.folding_factor;
        let (max_query_draws, max_pruned_siblings) =
            SpartanWhirVerifierSpec::default_round_bounds(folded_domain_size, rp.num_queries);
        rounds.push(WhirRoundSpec {
            num_variables: rp.num_variables,
            ood_samples: rp.ood_samples,
            pow_bits: rp.pow_bits,
            domain_size: rp.domain_size,
            folding_factor: rp.folding_factor,
            folded_domain_gen: rp.folded_domain_gen.as_canonical_u32(),
            num_queries: rp.num_queries,
            next_folding_factor: whir_cfg.round_folding_factor(idx + 1),
            folding_pow_bits: rp.folding_pow_bits,
            max_query_draws,
            max_pruned_siblings,
        });
    }

    let fr = whir_cfg.final_round_config();
    let f_folded = fr.domain_size >> fr.folding_factor;
    let (f_max_draws, f_max_sibs) =
        SpartanWhirVerifierSpec::default_round_bounds(f_folded, fr.num_queries);

    SpartanWhirVerifierSpec {
        profile_number,
        num_cons: shape.num_cons,
        num_vars: shape.num_vars,
        num_io: shape.num_io,
        spartan_domain_separator_bytes: vk.domain_separator().to_bytes(),
        whir_domain_separator,
        matrix_a: map_mat(&shape.a),
        matrix_b: map_mat(&shape.b),
        matrix_c: map_mat(&shape.c),
        num_variables: whir_cfg.num_variables,
        commitment_ood_samples: whir_cfg.commitment_ood_samples,
        initial_folding_factor: whir_cfg.round_folding_factor(0),
        starting_folding_pow_bits: whir_cfg.starting_folding_pow_bits,
        rounds,
        final_round: WhirFinalRoundSpec {
            num_variables: fr.num_variables,
            pow_bits: fr.pow_bits,
            domain_size: fr.domain_size,
            folding_factor: fr.folding_factor,
            folded_domain_gen: fr.folded_domain_gen.as_canonical_u32(),
            num_queries: fr.num_queries,
            final_sumcheck_rounds: whir_cfg.final_sumcheck_rounds,
            final_folding_pow_bits: whir_cfg.final_folding_pow_bits,
            max_query_draws: f_max_draws,
            max_pruned_siblings: f_max_sibs,
        },
        check_statement_digest,
    }
}

fn control_config() -> SpartanSnarkConfig {
    SpartanSnarkConfig {
        matrix_closing: MatrixClosingMode::DirectSparse,
        security: SecurityConfig {
            security_level_bits: 80,
            merkle_security_bits: 80,
            soundness_assumption: SoundnessAssumption::CapacityBound,
        },
        whir_params: WhirParams {
            pow_bits: 0,
            folding_factor: 1,
            starting_log_inv_rate: 6,
            rs_domain_initial_reduction_factor: 1,
            ..WhirParams::default()
        },
        spark_whir_params: None,
    }
}

#[test]
fn query_sampler_matches_plonky3_and_preserves_sponge_state() {
    // Exercise small domain (guaranteed duplicates!), saturation (num_queries >= folded_domain_size),
    // and the actual control domain (256, fold=1, q=14).
    let cases = [
        (32usize, 1usize, 6usize, true, 101u32),   // folded=16, q=6 -> frequent collisions
        (16usize, 1usize, 8usize, true, 202u32),   // folded=8, q=8 -> saturated!
        (256usize, 1usize, 14usize, true, 303u32), // control shape with next_ext
        (256usize, 1usize, 14usize, false, 404u32),
    ];

    for (domain_size, folding_factor, num_queries, sample_next_ext, seed_val) in cases {
        let folded = domain_size >> folding_factor;
        let bits_per_idx = folded.ilog2() as usize;
        let max_draws = query_sampler::recommended_max_draws(folded, num_queries);
        let target = num_queries.min(folded);

        // Native Plonky3 `get_challenge_stir_queries` reference
        let mut nat_ch = poseidon_challenger();
        nat_ch.observe(KB::from_u32(seed_val));
        nat_ch.observe(KB::from_u32(seed_val.wrapping_mul(17) % P));
        let expected_indices = {
            let mut seen = std::collections::BTreeSet::new();
            while seen.len() < target {
                seen.insert(nat_ch.sample_uniform_bits::<true>(bits_per_idx).unwrap());
            }
            seen.into_iter().collect::<Vec<usize>>()
        };
        let expected_next_ext: Option<[u32; 5]> = sample_next_ext
            .then(|| ef_to_u32s(nat_ch.sample_algebra_element::<EF>()));
        // Observe a domain element and sample again to verify full 16-lane sponge state restoration!
        nat_ch.observe(KB::ONE);
        let expected_after: u32 = <PoseidonChallenger as CanSample<KB>>::sample(&mut nat_ch).as_canonical_u32();

        let mut in_bits = Vec::new();
        in_bits.extend_from_slice(&fe_bits(seed_val));
        in_bits.extend_from_slice(&fe_bits(seed_val.wrapping_mul(17) % P));

        let (out_bits, nf) = exec_bits(&in_bits, |c, w| {
            let s0 = Fe::from_wires(&w[0..31]);
            let s1 = Fe::from_wires(&w[31..62]);
            let mut tr = poseidon::Challenger::new();
            tr.observe(c, &s0);
            tr.observe(c, &s1);
            let res = query_sampler::sample_stir_queries(
                c,
                &mut tr,
                domain_size,
                folding_factor,
                num_queries,
                max_draws,
                sample_next_ext,
            );
            tr.observe(c, &Fe::one());
            let after = tr.sample(c);
            let mut out = vec![res.ok];
            for idx in &res.sorted_indices {
                out.extend_from_slice(idx);
            }
            if let Some(ext) = &res.next_ext {
                for fe in &ext.0 {
                    out.extend_from_slice(&fe.0);
                }
            }
            out.extend_from_slice(&after.0);
            out
        });

        assert!(out_bits[0], "query sampler ok wire must be true for case ({domain_size},{folding_factor},{num_queries})");
        let mut cursor = 1;
        let mut got_indices = Vec::with_capacity(target);
        for _ in 0..target {
            got_indices.push(read_u_bits(&out_bits[cursor..cursor + bits_per_idx]));
            cursor += bits_per_idx;
        }
        assert_eq!(got_indices, expected_indices, "sorted query indices mismatch");

        if let Some(want_ext) = expected_next_ext {
            let got_ext: [u32; 5] = std::array::from_fn(|_i| {
                let v = read_u31(&out_bits[cursor..cursor + 31]);
                cursor += 31;
                v
            });
            assert_eq!(got_ext, want_ext, "next_ext (gamma) mismatch after query sampling");
        }
        let got_after = read_u31(&out_bits[cursor..cursor + 31]);
        assert_eq!(
            got_after, expected_after,
            "sponge continuation diverged after query sampling!"
        );
        println!(
            "query_sampler ({domain_size}, fold={folding_factor}, q={num_queries}, max_draws={max_draws}, ext={sample_next_ext}): OK, nonfree={nf}"
        );
    }
}

#[test]
fn merkle_multiproof_matches_plonky3_and_rejects_mutations() {
    let mmcs = MerkleTreeMmcs::<<KB as Field>::Packing, <KB as Field>::Packing, _, _, 2, 8>::new(
        poseidon_merkle_hash(),
        poseidon_merkle_compress(),
        0,
    );

    // Depth 4 (16 leaves), width 4, test varied query sets: single, sibling pair, sparse, dense (compaction!)
    let depth = 4usize;
    let height = 1usize << depth;
    let width = 4usize;
    let values: Vec<KB> = (0..(height * width))
        .map(|i| KB::from_u32(((i as u32).wrapping_mul(2654435761) ^ 0x55aa) % P))
        .collect();
    let mat = RowMajorMatrix::new(values, width);
    let (cap, prover_data) = mmcs.commit(vec![mat]);
    let root: [u32; 8] = std::array::from_fn(|i| cap.roots()[0][i].as_canonical_u32());

    let query_sets: &[&[usize]] = &[
        &[3],
        &[4, 5],
        &[0, 5, 11, 15],
        &[1, 2, 3, 6, 9, 10, 14, 15], // 8 queries out of 16 -> exercises upper-level compaction
    ];

    for &indices in query_sets {
        let (opened_vals, opened_proof) = mmcs.open_multi_batch(indices, &prover_data);
        let rows: Vec<Vec<u32>> = opened_vals
            .iter()
            .map(|r| r[0].iter().map(|x| x.as_canonical_u32()).collect())
            .collect();
        let sibs: Vec<[u32; 8]> = opened_proof
            .sibling_hashes
            .iter()
            .map(|d| std::array::from_fn(|i| d[i].as_canonical_u32()))
            .collect();
        let max_sibs = merkle_multi::max_pruned_siblings(depth, indices.len());
        assert!(sibs.len() <= max_sibs);

        let run_case = |rows_in: &[Vec<u32>],
                        idx_in: &[usize],
                        sib_count_in: u32,
                        sibs_in: &[[u32; 8]],
                        root_in: &[u32; 8]|
         -> (bool, u64) {
            let mut bits = Vec::new();
            for r in rows_in {
                for &v in r {
                    bits.extend_from_slice(&fe_bits(v));
                }
            }
            for &idx in idx_in {
                for b in 0..depth {
                    bits.push(((idx >> b) & 1) == 1);
                }
            }
            bits.extend_from_slice(&fe_bits(sib_count_in));
            for i in 0..max_sibs {
                let dig = sibs_in.get(i).copied().unwrap_or([0u32; 8]);
                for &v in &dig {
                    bits.extend_from_slice(&fe_bits(v));
                }
            }
            for &v in root_in {
                bits.extend_from_slice(&fe_bits(v));
            }
            let nq = rows_in.len();
            let (out, nf) = exec_bits(&bits, |c, w| {
                let mut p = 0usize;
                let mut leaves = Vec::with_capacity(nq);
                for _ in 0..nq {
                    let row: Vec<Fe> = (0..width)
                        .map(|_| {
                            let fe = Fe::from_wires(&w[p..p + 31]);
                            p += 31;
                            fe
                        })
                        .collect();
                    leaves.push(poseidon::leaf(c, &row));
                }
                let mut idx_w = Vec::with_capacity(nq);
                for _ in 0..nq {
                    idx_w.push(w[p..p + depth].to_vec());
                    p += depth;
                }
                let sc_w = Fe::from_wires(&w[p..p + 31]);
                p += 31;
                let mut sib_w = Vec::with_capacity(max_sibs);
                for _ in 0..max_sibs {
                    let d: [Fe; 8] = std::array::from_fn(|_| {
                        let fe = Fe::from_wires(&w[p..p + 31]);
                        p += 31;
                        fe
                    });
                    sib_w.push(d);
                }
                let root_w: [Fe; 8] = std::array::from_fn(|_| {
                    let fe = Fe::from_wires(&w[p..p + 31]);
                    p += 31;
                    fe
                });
                assert_eq!(p, w.len());
                vec![merkle_multi::verify_pruned_merkle_multiproof(
                    c, depth, &leaves, &idx_w, &sc_w, &sib_w, &root_w,
                )]
            });
            (out[0], nf)
        };

        // 1. Honest passes
        let (ok, nf) = run_case(&rows, indices, sibs.len() as u32, &sibs, &root);
        assert!(ok, "honest multiproof rejected for indices={indices:?}");

        // 2. Mutated leaf rejected
        let mut bad_rows = rows.clone();
        bad_rows[0][0] = (bad_rows[0][0] + 1) % P;
        assert!(!run_case(&bad_rows, indices, sibs.len() as u32, &sibs, &root).0);

        // 3. Mutated sibling rejected (when sibs non-empty)
        if !sibs.is_empty() {
            let mut bad_sibs = sibs.clone();
            bad_sibs[0][0] = (bad_sibs[0][0] + 1) % P;
            assert!(!run_case(&rows, indices, sibs.len() as u32, &bad_sibs, &root).0);
        }

        // 4. Wrong sibling_count rejected
        assert!(!run_case(&rows, indices, (sibs.len() + 1) as u32, &sibs, &root).0);

        // 5. Non-zero padded sibling slot rejected (when slack exists)
        if sibs.len() < max_sibs {
            let mut pad_sibs = sibs.clone();
            pad_sibs.push([1, 0, 0, 0, 0, 0, 0, 0]);
            assert!(
                !run_case(&rows, indices, sibs.len() as u32, &pad_sibs, &root).0,
                "nonzero padded sibling MUST be rejected"
            );
        }

        // 6. Mutated root rejected
        let mut bad_root = root;
        bad_root[0] = (bad_root[0] + 1) % P;
        assert!(!run_case(&rows, indices, sibs.len() as u32, &sibs, &bad_root).0);

        println!(
            "merkle_multi depth={depth} queries={} sibs={}/{max_sibs}: OK + all mutations rejected, nonfree={nf}",
            indices.len(),
            sibs.len()
        );
    }
}

#[test]
fn control_spartan_whir_full_verifier_differential_garbled_and_mutations() {
    let t0 = Instant::now();
    let fixture_config = SyntheticR1csConfig {
        target_log2_witness_poly: 2,
        num_constraints: 2,
        num_io: 1,
        a_terms_per_constraint: 2,
        b_terms_per_constraint: 2,
        seed: 0xC11E_1715_7A7E,
    };
    let fixture = generate_satisfiable_fixture(&fixture_config).expect("fixture");
    let cfg = control_config();
    let (pk, vk) =
        PoseidonSpartanProtocol::<EF>::setup_with_config(&fixture.shape, &cfg).expect("setup");
    let proof = pk
        .prove(fixture.witness, fixture.public_inputs.clone())
        .expect("prove");
    vk.verify(&fixture.public_inputs, &proof)
        .expect("native verify");

    let trace = verify_control_with_trace(&vk, &fixture.public_inputs, &proof).expect("trace");
    assert_eq!(trace.len(), 215, "control transcript must have 215 events");

    let guest_words = encode_control_guest_input(&proof).expect("encode");
    let decoded = decode_control_guest_input(&guest_words).expect("decode");
    vk.verify(&fixture.public_inputs, &decoded)
        .expect("round-trip native verify");

    let pis: Vec<u32> = fixture
        .public_inputs
        .iter()
        .map(|x| x.as_canonical_u32())
        .collect();
    let stmt_digest_kb = control_statement_digest(&fixture.public_inputs);
    let stmt_digest: [u32; 8] = std::array::from_fn(|i| stmt_digest_kb[i].as_canonical_u32());
    let vk_id = control_verifying_key_id(&vk).expect("vk id");

    let spec = spec_from_vk(&vk, LEANVM_CONTROL_PROFILE_NUMBER, true);
    assert_eq!(spec.rounds.len(), 0);
    assert_eq!(spec.final_round.num_queries, 14);
    println!(
        "Control spec: fixed_words={}, total_framed_words={}, raw_words={}, completeness_fail_bound={:.3e}",
        spec.fixed_lvsw_word_count(),
        spec.total_framed_proof_words(),
        guest_words.len(),
        spec.query_completeness_failure_bound()
    );

    // Save fresh pinned control artifacts under fixtures/control/
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ctrl_dir = crate_dir.join("fixtures").join("control");
    fs::create_dir_all(&ctrl_dir).unwrap();
    let raw_bytes: Vec<u8> = guest_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let proof_sha = format!("{:x}", Sha256::digest(&raw_bytes));
    fs::write(ctrl_dir.join("control_proof.lvsw.bin"), &raw_bytes).unwrap();
    fs::write(
        ctrl_dir.join("control_spec.json"),
        serde_json::to_string_pretty(&spec).unwrap(),
    )
    .unwrap();
    fs::write(
        ctrl_dir.join("control_statement.json"),
        serde_json::to_string_pretty(&json!({
            "vk_id_sha256": vk_id.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "proof_words": guest_words.len(),
            "proof_bytes": raw_bytes.len(),
            "proof_sha256": proof_sha,
            "public_inputs": pis,
            "statement_digest": stmt_digest,
            "transcript_events": trace.len(),
        }))
        .unwrap(),
    )
    .unwrap();

    // 1. DynamicInput (with statement digest) â€” ExecuteMode + ProfiledContext
    let framed = FramedProofWords::from_lvsw_words(&spec, &guest_words);
    let dyn_bits = framed.to_input_bits(Some(&pis), Some(&stmt_digest));
    let t_exec = Instant::now();
    let (dyn_ok, dyn_nf, dyn_fr, dyn_stages) =
        exec_verifier_profiled(&spec, &StatementBinding::DynamicInput, &dyn_bits);
    let exec_secs = t_exec.elapsed().as_secs_f64();
    assert!(dyn_ok, "DynamicInput control verifier MUST accept honest proof!");
    println!(
        "\n=== CONTROL VERIFIER (DynamicInput + StatementDigest) ===\nTotal nonfree = {dyn_nf}, free = {dyn_fr}, time = {exec_secs:.2}s"
    );
    for st in &dyn_stages {
        let pct = (st.nonfree_gates as f64 / dyn_nf as f64) * 100.0;
        println!(
            "  {:36} {:>12} nonfree ({:5.2}%) | {:>12} free",
            st.stage, st.nonfree_gates, pct, st.free_gates
        );
    }

    // 2. Pinned statement â€” ExecuteMode
    let pinned_binding = StatementBinding::Pinned {
        public_inputs: pis.clone(),
        statement_digest: Some(stmt_digest),
    };
    let pin_bits = framed.to_input_bits(None, None);
    let (pin_ok, pin_nf, pin_fr, pin_stages) =
        exec_verifier_profiled(&spec, &pinned_binding, &pin_bits);
    assert!(pin_ok, "Pinned control verifier MUST accept honest proof!");
    println!(
        "\n=== CONTROL VERIFIER (Pinned Statement) ===\nTotal nonfree = {pin_nf}, free = {pin_fr}"
    );

    // 3. Streaming GarbleMode + EvaluateMode on honest proof (DynamicInput)
    let t_garb = Instant::now();
    let (g_acc, g_rej, ct_sent, e_nf, g_nf) =
        garble_and_evaluate_verifier(&spec, &StatementBinding::DynamicInput, dyn_bits.clone(), SEED);
    let garb_secs = t_garb.elapsed().as_secs_f64();
    assert!(g_acc && !g_rej, "Garbled evaluation MUST output accept label for honest proof!");
    assert_eq!(
        dyn_nf, ct_sent,
        "ExecuteMode nonfree gates MUST equal exact GarbleMode ciphertext count!"
    );
    assert_eq!(g_nf, ct_sent);
    assert_eq!(e_nf, ct_sent);
    println!(
        "Garbled HONEST (DynamicInput): accept={g_acc}, ct={ct_sent} (== ExecuteMode {dyn_nf}), time={garb_secs:.2}s"
    );

    // 4. Comprehensive mutation matrix across EVERY proof section & encoding rule
    // Collect all 18 mutated test vectors first, then evaluate across 4 threads (CPU-only, <=4 threads).
    let mut mut_cases: Vec<(String, Vec<bool>, bool)> = Vec::new();
    let mut push_mutation =
        |name: &str, mut_words: &[u32], mut_pis: &[u32], mut_dig: &[u32; 8], native_reject: bool| {
            let f = FramedProofWords::from_lvsw_words(&spec, mut_words);
            let b = f.to_input_bits(Some(mut_pis), Some(mut_dig));
            mut_cases.push((name.to_string(), b, native_reject));
        };

    // Helper for typed proof mutations
    let mutate_proof = |f: fn(&mut spartan_whir::PoseidonProof<EF>)| -> (Vec<u32>, bool) {
        let mut p = decode_control_guest_input(&guest_words).unwrap();
        f(&mut p);
        let nat_rej = vk.verify(&fixture.public_inputs, &p).is_err();
        let w = encode_control_guest_input(&p).unwrap();
        (w, nat_rej)
    };
    let mutate_direct = |f: fn(&mut spartan_whir::PoseidonSpartanProof<EF>)| -> (Vec<u32>, bool) {
        let mut p = decode_control_guest_input(&guest_words).unwrap();
        match &mut p.proof {
            SpartanProofKind::Direct(d) => f(d),
            _ => panic!("expected Direct"),
        }
        let nat_rej = vk.verify(&fixture.public_inputs, &p).is_err();
        let w = encode_control_guest_input(&p).unwrap();
        (w, nat_rej)
    };

    // M1: proof public input mutated
    let (w, nr) = mutate_proof(|p| p.instance.public_inputs[0] += KB::ONE);
    assert!(nr);
    push_mutation("changed_public_input_in_proof", &w, &pis, &stmt_digest, nr);

    // M2: independently supplied statement mutated (proof honest!)
    let mut bad_pis = pis.clone();
    bad_pis[0] = (bad_pis[0] + 1) % P;
    let bad_pis_kb: Vec<KB> = bad_pis.iter().map(|&v| KB::from_u32(v)).collect();
    let nr_stmt = vk.verify(&bad_pis_kb, &proof).is_err();
    assert!(nr_stmt);
    push_mutation("changed_independent_statement", &guest_words, &bad_pis, &stmt_digest, nr_stmt);

    // M3: statement digest mutated
    let mut bad_dig = stmt_digest;
    bad_dig[0] = (bad_dig[0] + 1) % P;
    push_mutation("wrong_statement_digest", &guest_words, &pis, &bad_dig, true);

    // M4: witness commitment mutated
    let (w, nr) = mutate_proof(|p| {
        let mut roots = p.instance.witness_commitment.roots().to_vec();
        roots[0][0] += KB::ONE;
        p.instance.witness_commitment = MerkleCap::new(roots);
    });
    assert!(nr);
    push_mutation("changed_witness_commitment", &w, &pis, &stmt_digest, nr);

    // M5: outer sumcheck mutated
    let (w, nr) = mutate_direct(|d| d.outer_sumcheck.rounds[0].0[0] += EF::ONE);
    assert!(nr);
    push_mutation("changed_outer_sumcheck", &w, &pis, &stmt_digest, nr);

    // M6: outer claim mutated
    let (w, nr) = mutate_direct(|d| d.outer_claims.0 += EF::ONE);
    assert!(nr);
    push_mutation("changed_outer_claim", &w, &pis, &stmt_digest, nr);

    // M7: inner sumcheck mutated
    let (w, nr) = mutate_direct(|d| d.inner_sumcheck.rounds[0].0[0] += EF::ONE);
    assert!(nr);
    push_mutation("changed_inner_sumcheck", &w, &pis, &stmt_digest, nr);

    // M8: witness evaluation mutated
    let (w, nr) = mutate_direct(|d| d.witness_eval += EF::ONE);
    assert!(nr);
    push_mutation("changed_witness_evaluation", &w, &pis, &stmt_digest, nr);

    // M9: WHIR initial OOD answer mutated (if present)
    if spec.commitment_ood_samples > 0 {
        let (w, nr) = mutate_direct(|d| d.pcs_proof.initial_ood_answers[0] += EF::ONE);
        assert!(nr);
        push_mutation("changed_initial_ood_answer", &w, &pis, &stmt_digest, nr);
    }

    // M10: WHIR initial sumcheck mutated
    let (w, nr) = mutate_direct(|d| {
        d.pcs_proof.initial_sumcheck.polynomial_evaluations[0][0] += EF::ONE;
    });
    assert!(nr);
    push_mutation("changed_whir_initial_sumcheck", &w, &pis, &stmt_digest, nr);

    // M11: WHIR final poly mutated
    let (w, nr) = mutate_direct(|d| {
        let fp = d.pcs_proof.final_poly.as_mut().unwrap();
        fp.as_mut_slice()[0] += EF::ONE;
    });
    assert!(nr);
    push_mutation("changed_whir_final_poly", &w, &pis, &stmt_digest, nr);

    // M12: WHIR opening leaf row mutated
    let (w_opening, nr) = mutate_direct(|d| match &mut d.pcs_proof.final_openings {
        QueryOpenings::Base(o) => o.rows[0][0] += KB::ONE,
        QueryOpenings::Extension(o) => o.rows[0][0] += EF::ONE,
    });
    assert!(nr);
    push_mutation("changed_whir_opening_row", &w_opening, &pis, &stmt_digest, nr);

    // M13: WHIR Merkle sibling mutated
    let (w, nr) = mutate_direct(|d| match &mut d.pcs_proof.final_openings {
        QueryOpenings::Base(o) => o.proof.sibling_hashes[0][0] += KB::ONE,
        QueryOpenings::Extension(o) => o.proof.sibling_hashes[0][0] += KB::ONE,
    });
    assert!(nr);
    push_mutation("changed_whir_merkle_sibling", &w, &pis, &stmt_digest, nr);

    // M14: Wrong encoding version
    let mut w_ver = guest_words.clone();
    w_ver[4] = LEANVM_GUEST_INPUT_VERSION + 1;
    assert!(decode_control_guest_input(&w_ver).is_err());
    push_mutation("wrong_version", &w_ver, &pis, &stmt_digest, true);

    // M15: Trailing word (exact proof consumption)
    let mut w_trail = guest_words.clone();
    w_trail.push(0);
    assert!(decode_control_guest_input(&w_trail).is_err());
    push_mutation("trailing_word", &w_trail, &pis, &stmt_digest, true);

    // M16: Non-canonical word == P
    let mut w_eq_p = guest_words.clone();
    w_eq_p[8] = P; // public_input slot
    assert!(decode_control_guest_input(&w_eq_p).is_err());
    push_mutation("non_canonical_word_eq_p", &w_eq_p, &pis, &stmt_digest, true);

    // M17: Non-canonical word with bit 31 set
    let mut w_hi = guest_words.clone();
    w_hi[8] |= 1u32 << 31;
    assert!(decode_control_guest_input(&w_hi).is_err());
    push_mutation("non_canonical_word_bit31", &w_hi, &pis, &stmt_digest, true);

    // M18: Non-zero padded Merkle sibling slot (directly in framed words)
    {
        let mut bad_framed = FramedProofWords::from_lvsw_words(&spec, &guest_words);
        let tail_words = if spec.final_round.final_sumcheck_rounds == 0 {
            2
        } else {
            let f_pow = if spec.final_round.final_folding_pow_bits > 0 {
                spec.final_round.final_sumcheck_rounds
            } else {
                0
            };
            1 + (1 + spec.final_round.final_sumcheck_rounds * 10 + 1 + f_pow) + 1
        };
        let last_pad_word = bad_framed.words.len() - tail_words - 1;
        assert_eq!(bad_framed.words[last_pad_word], 0);
        bad_framed.words[last_pad_word] = 1;
        let b = bad_framed.to_input_bits(Some(&pis), Some(&stmt_digest));
        mut_cases.push(("nonzero_padded_merkle_sibling".to_string(), b, true));
    }

    // Evaluate all mutation cases in parallel using at most 4 worker threads.
    let mutation_results: Vec<serde_json::Value> = std::thread::scope(|s| {
        let mut handles = Vec::new();
        let chunk_size = mut_cases.len().div_ceil(4);
        for chunk in mut_cases.chunks(chunk_size) {
            let spec_ref = &spec;
            handles.push(s.spawn(move || {
                let mut local = Vec::with_capacity(chunk.len());
                for (name, b, native_reject) in chunk {
                    let (ok, nf, _, _) =
                        exec_verifier_profiled(spec_ref, &StatementBinding::DynamicInput, b);
                    assert!(!ok, "CIRCUIT ACCEPTED MUTATION '{name}' â€” SOUNDNESS BUG!");
                    assert_eq!(nf, dyn_nf, "gate count must be data-oblivious across mutations");
                    println!(
                        "  mutation {:34}: native_rej={:<5} circuit_rej=true",
                        name, native_reject
                    );
                    local.push(json!({
                        "mutation": name,
                        "native_rejected": native_reject,
                        "circuit_rejected": !ok,
                    }));
                }
                local
            }));
        }
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("mutation worker panicked"))
            .collect()
    });

    // 5. Garbled rejection check on mutated WHIR opening
    let mut_bits = FramedProofWords::from_lvsw_words(&spec, &w_opening)
        .to_input_bits(Some(&pis), Some(&stmt_digest));
    let (mg_acc, mg_rej, mg_ct, _, _) =
        garble_and_evaluate_verifier(&spec, &StatementBinding::DynamicInput, mut_bits, SEED ^ 1);
    assert!(!mg_acc && mg_rej, "Garbled evaluation MUST output reject label for mutated proof!");
    assert_eq!(mg_ct, dyn_nf);
    println!("Garbled MUTATED (changed_whir_opening_row): reject={mg_rej}, ct={mg_ct}");

    // Write latest control verifier receipt (preserving historical phase2_control_verifier.json)
    let receipt_path = crate_dir.join("receipts").join("latest_control_verifier.json");
    let receipt = json!({
        "phase": "latest_control_verifier",
        "baseline_m14_nonfree_gates": 792_546_673u64,
        "control_dynamic_nonfree_gates": dyn_nf,
        "control_dynamic_free_gates": dyn_fr,
        "control_dynamic_garbled_ciphertexts": ct_sent,
        "control_pinned_nonfree_gates": pin_nf,
        "control_pinned_free_gates": pin_fr,
        "ratio_vs_m14_dynamic": (dyn_nf as f64) / 792_546_673.0,
        "ratio_vs_m14_pinned": (pin_nf as f64) / 792_546_673.0,
        "control_query_completeness_failure_bound": spec.query_completeness_failure_bound(),
        "capabilities": {
            "native_verification": true,
            "circuit_verification": true,
            "garbled_verification": true,
            "garbled_malicious_rejection": true,
        },
        "timing_seconds": {
            "execute_mode_dynamic": exec_secs,
            "garble_and_evaluate_dynamic": garb_secs,
            "total_test": t0.elapsed().as_secs_f64(),
        },
        "subsystem_breakdown_dynamic": dyn_stages,
        "subsystem_breakdown_pinned": pin_stages,
        "mutations_tested": mutation_results.len(),
        "mutations": mutation_results,
    });
    fs::write(&receipt_path, serde_json::to_string_pretty(&receipt).unwrap()).unwrap();
    println!("Wrote receipt to {}", receipt_path.display());
}

#[test]
fn multiround_with_pow_grinding_differential_and_mutations() {
    // Exercise intermediate WHIR round(s), extension-field Merkle multiproofs, OOD sampling,
    // nonzero PoW grinding (`check_witness`), transcript checkpoint, continuation constraints
    // (`first_power = 1`), and final sumcheck rounds!
    let fixture_config = SyntheticR1csConfig {
        target_log2_witness_poly: 9,
        num_constraints: 4,
        num_io: 2,
        a_terms_per_constraint: 2,
        b_terms_per_constraint: 2,
        seed: 0x5748_4952_0002,
    };
    let fixture = generate_satisfiable_fixture(&fixture_config).expect("fixture");
    let cfg = SpartanSnarkConfig {
        matrix_closing: MatrixClosingMode::DirectSparse,
        security: SecurityConfig {
            security_level_bits: 80,
            merkle_security_bits: 80,
            soundness_assumption: SoundnessAssumption::CapacityBound,
        },
        whir_params: WhirParams {
            pow_bits: 10,
            folding_factor: 2,
            starting_log_inv_rate: 6,
            rs_domain_initial_reduction_factor: 2,
            ..WhirParams::default()
        },
        spark_whir_params: None,
    };
    let (pk, vk) =
        PoseidonSpartanProtocol::<EF>::setup_with_config(&fixture.shape, &cfg).expect("setup");
    let proof = pk
        .prove(fixture.witness, fixture.public_inputs.clone())
        .expect("prove");
    vk.verify(&fixture.public_inputs, &proof)
        .expect("native verify multiround");

    let guest_words = encode_control_guest_input(&proof).expect("encode multiround");
    let pis: Vec<u32> = fixture
        .public_inputs
        .iter()
        .map(|x| x.as_canonical_u32())
        .collect();
    let spec = spec_from_vk(&vk, LEANVM_CONTROL_PROFILE_NUMBER, false);

    assert!(
        !spec.rounds.is_empty(),
        "multiround test MUST exercise >= 1 intermediate WHIR round"
    );
    let has_pow = spec.starting_folding_pow_bits > 0
        || spec.rounds.iter().any(|r| r.pow_bits > 0 || r.folding_pow_bits > 0)
        || spec.final_round.pow_bits > 0
        || spec.final_round.final_folding_pow_bits > 0;
    println!(
        "Multiround spec: num_vars={}, whir_rounds={}, has_pow={has_pow}, init_ood={}, final_sc_rounds={}, raw_words={}",
        spec.num_variables,
        spec.rounds.len(),
        spec.commitment_ood_samples,
        spec.final_round.final_sumcheck_rounds,
        guest_words.len()
    );
    for (i, r) in spec.rounds.iter().enumerate() {
        println!(
            "  round {i}: nvars={}, ood={}, pow={}, fold_pow={}, dom={}, fold={}, q={}",
            r.num_variables,
            r.ood_samples,
            r.pow_bits,
            r.folding_pow_bits,
            r.domain_size,
            r.folding_factor,
            r.num_queries
        );
    }

    let framed = FramedProofWords::from_lvsw_words(&spec, &guest_words);
    let bits = framed.to_input_bits(Some(&pis), None);
    let t0 = Instant::now();
    let (ok, nf, fr, stages) = exec_verifier_profiled(&spec, &StatementBinding::DynamicInput, &bits);
    assert!(ok, "multiround verifier MUST accept honest proof!");
    println!(
        "Multiround ExecuteMode: ACCEPT, nonfree={nf}, free={fr}, time={:.2}s",
        t0.elapsed().as_secs_f64()
    );
    for st in &stages {
        println!("  {:36} {:>12} nonfree", st.stage, st.nonfree_gates);
    }

    // Mutate intermediate round commitment, OOD, PoW (if >0), opening, sumcheck (4-thread parallel)
    let mut mr_cases: Vec<(String, Vec<bool>)> = Vec::new();
    let mut push_direct_mut = |name: &str, f: fn(&mut spartan_whir::PoseidonSpartanProof<EF>)| {
        let mut p = decode_control_guest_input(&guest_words).unwrap();
        match &mut p.proof {
            SpartanProofKind::Direct(d) => f(d),
            _ => unreachable!(),
        }
        assert!(vk.verify(&fixture.public_inputs, &p).is_err(), "native must reject {name}");
        let w = encode_control_guest_input(&p).unwrap();
        let b = FramedProofWords::from_lvsw_words(&spec, &w).to_input_bits(Some(&pis), None);
        mr_cases.push((name.to_string(), b));
    };

    push_direct_mut("round0_commitment", |d| {
        let mut roots = d.pcs_proof.rounds[0].commitment.as_ref().unwrap().roots().to_vec();
        roots[0][0] += KB::ONE;
        d.pcs_proof.rounds[0].commitment = Some(MerkleCap::new(roots));
    });
    if spec.rounds[0].ood_samples > 0 {
        push_direct_mut("round0_ood_answer", |d| {
            d.pcs_proof.rounds[0].ood_answers[0] += EF::ONE;
        });
    }
    if spec.rounds[0].pow_bits > 0 {
        push_direct_mut("round0_pow_witness", |d| {
            d.pcs_proof.rounds[0].pow_witness += KB::ONE;
        });
    }
    push_direct_mut("round0_opening", |d| match &mut d.pcs_proof.rounds[0].openings {
        QueryOpenings::Base(o) => o.rows[0][0] += KB::ONE,
        QueryOpenings::Extension(o) => o.rows[0][0] += EF::ONE,
    });
    push_direct_mut("round0_sumcheck", |d| {
        d.pcs_proof.rounds[0].sumcheck.polynomial_evaluations[0][0] += EF::ONE;
    });
    push_direct_mut("final_ext_opening", |d| match &mut d.pcs_proof.final_openings {
        QueryOpenings::Base(o) => o.rows[0][0] += KB::ONE,
        QueryOpenings::Extension(o) => o.rows[0][0] += EF::ONE,
    });
    if spec.final_round.pow_bits > 0 {
        push_direct_mut("final_pow_witness", |d| {
            d.pcs_proof.final_pow_witness += KB::ONE;
        });
    }

    std::thread::scope(|s| {
        let mut handles = Vec::new();
        let chunk_size = mr_cases.len().div_ceil(4);
        for chunk in mr_cases.chunks(chunk_size) {
            let spec_ref = &spec;
            handles.push(s.spawn(move || {
                for (name, b) in chunk {
                    let (ok, _, _, _) =
                        exec_verifier_profiled(spec_ref, &StatementBinding::DynamicInput, b);
                    assert!(!ok, "circuit MUST reject multiround mutation '{name}'!");
                    println!(
                        "  multiround mutation {:32}: native_rej=true circuit_rej=true",
                        name
                    );
                }
            }));
        }
        for h in handles {
            h.join().expect("multiround mutation worker panicked");
        }
    });
}
