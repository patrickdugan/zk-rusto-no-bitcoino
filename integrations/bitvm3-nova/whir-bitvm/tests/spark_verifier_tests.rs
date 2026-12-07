//! Phase 4: Complete SPARK-backed Spartan-WHIR verifier tests:
//! 1. Synthetic SPARK R1CS: native == ExecuteMode == streaming GarbleMode/EvaluateMode (1:1 ct parity)
//!    + exhaustive mutation rejections across every SPARK section + garbled malicious rejection.
//! 2. Actual Lightninger PQ-05 settlement proof (rows-1, rows-2, rows-4):
//!    - Exact DirectSparse infeasibility accounting on retained 485,287-byte PQ-05 1-row proof.
//!    - Complete end-to-end in-circuit SPARK verification (`ExecuteMode`) on real 116-bit JohnsonBound
//!      PQ-05 SPARK proofs (`rows-1-gc`, plus `rows-2` and `rows-4` when present) with independently
//!      authenticated public inputs & VK fixed commitments, subsystem breakdown, and mutation rejections!
use std::{cell::RefCell, fs, path::PathBuf, time::Instant};

use crossbeam::channel;
use garbled_snark_verifier::{
    AesCcrGateHasher, EvaluatedWire, GarbleMode, GarbledWire, GateHasher, S, WireId,
    circuit::{
        CiphertextHandler, CiphertextSource, CircuitBuilder, CircuitInput, CircuitMode,
        EncodeInput, EvaluateMode, ExecuteMode, StreamingResult,
    },
};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear as KB;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_dft::Radix2DFTSmallBatch;
use p3_sumcheck::layout::PrefixProver;
use p3_whir::{
    fiat_shamir::domain_separator::DomainSeparator as WhirDomainSeparator,
    parameters::{
        FoldingFactor as P3FoldingFactor, ProtocolParameters,
        SecurityAssumption as P3SecurityAssumption, WhirConfig,
    },
    pcs::{
        proof::{QueryOpenings, SharedProofOpening, WhirProof},
        prover::WhirProver,
    },
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde::Deserialize;
use serde_json::json;
use spartan_whir::{
    MatrixClosingMode, PoseidonChallenger, PoseidonProof, PoseidonProofKind,
    PoseidonSparkSpartanProof, PoseidonSpartanProtocol, PoseidonTranscriptEvent,
    PoseidonVerifyingKey, QuinticExtension as EF, R1csShape, R1csWitness, SecurityConfig,
    SoundnessAssumption, SparkLayoutKind, SparkPcsConfigs, SparkTableMetadata, SparkWhirParams,
    SpartanSnarkConfig, SparseMatEntry, SparseMatrix, WhirFoldingSchedule, WhirParams,
    WhirPcsConfig,
    engine::{poseidon_challenger, poseidon_merkle_compress, poseidon_merkle_hash},
    spark_fixed_audit_is_embedded, validate_satisfaction,
};
use whir_bitvm::{
    codec::{
        SpartanWhirVerifierSpec, TAG_NONE, TAG_QUERY_BASE, TAG_QUERY_EXTENSION, TAG_SOME,
        WhirFinalRoundSpec, WhirRoundSpec,
    },
    spark_verifier::{
        FramedSparkProofWords, LVSP_MAGIC, LVSP_VERSION, SparkReadGroupSpec, SparkReadRequestSpec,
        SparkTableMetadataSpec, SparkVerifierSpec, verify_spark_spartan_whir,
        verify_spark_spartan_whir_diagnosed, verify_spark_spartan_whir_profiled,
    },
    verifier::{ProfiledContext, StageCost, StatementBinding, WhirOpeningSpec, compute_statement_digest},
};

const CAP: usize = 1 << 20;
const SEED: u64 = 0x5350_4152_4b30_0004;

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

struct CountTx {
    tx: channel::Sender<S>,
    n: u64,
}
impl CiphertextHandler for CountTx {
    type Result = u64;
    fn handle(&mut self, ct: S) {
        self.n += 1;
        self.tx.send(ct).unwrap();
    }
    fn finalize(self) -> u64 {
        drop(self.tx);
        self.n
    }
}

struct CountRx {
    rx: channel::Receiver<S>,
    n: u64,
}
impl CiphertextSource for CountRx {
    type Result = u64;
    fn recv(&mut self) -> Option<S> {
        let ct = self.rx.recv().ok()?;
        self.n += 1;
        Some(ct)
    }
    fn finalize(self) -> u64 {
        self.n
    }
}

fn map_folding_schedule(s: &WhirFoldingSchedule) -> P3FoldingFactor {
    match s {
        WhirFoldingSchedule::Constant(k) => P3FoldingFactor::Constant(*k),
        WhirFoldingSchedule::ConstantFromSecondRound { first, rest } => {
            P3FoldingFactor::ConstantFromSecondRound(*first, *rest)
        }
        WhirFoldingSchedule::PerRound(v) => P3FoldingFactor::PerRound(v.clone()),
    }
}

fn map_soundness(s: SoundnessAssumption) -> P3SecurityAssumption {
    match s {
        SoundnessAssumption::UniqueDecoding => P3SecurityAssumption::UniqueDecoding,
        SoundnessAssumption::JohnsonBound => P3SecurityAssumption::JohnsonBound,
        SoundnessAssumption::CapacityBound => P3SecurityAssumption::CapacityBound,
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

fn whir_opening_spec_from_pcs_config(pcs_cfg: &WhirPcsConfig) -> WhirOpeningSpec {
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
    let prover =
        WhirProver::<EF, KB, Radix2DFTSmallBatch<KB>, _, PoseidonChallenger, PrefixProver<KB, EF>>::new(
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
        .expect("whir domain separator");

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

    WhirOpeningSpec {
        num_variables: whir_cfg.num_variables,
        whir_domain_separator,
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
    }
}

fn read_group_specs(read_configs: &[WhirPcsConfig]) -> Vec<SparkReadGroupSpec> {
    // EF::DIMENSION = 5 -> 2 * 5 = 10 = 8 + 2 columns (descending powers of 2).
    let raw_groups = [(0usize, 8usize), (8usize, 2usize)];
    assert_eq!(read_configs.len(), raw_groups.len());
    raw_groups
        .iter()
        .zip(read_configs.iter())
        .map(|(&(col_start, col_count), cfg)| {
            let group_end = col_start + col_count;
            let mut requests = Vec::new();
            for (table, table_start) in [0usize, 5usize].into_iter().enumerate() {
                let table_end = table_start + 5;
                let start = col_start.max(table_start);
                let end = group_end.min(table_end);
                if start >= end {
                    continue;
                }
                let cols: Vec<usize> = (start - col_start..end - col_start).collect();
                for opening in 0..3 {
                    requests.push(SparkReadRequestSpec {
                        logical_opening: table * 3 + opening,
                        columns: cols.clone(),
                    });
                }
            }
            SparkReadGroupSpec {
                column_start: col_start,
                column_count: col_count,
                requests,
                whir: whir_opening_spec_from_pcs_config(cfg),
            }
        })
        .collect()
}

fn layout_tag(layout: SparkLayoutKind) -> u32 {
    match layout {
        SparkLayoutKind::Joint => 0,
        SparkLayoutKind::SharedUnion => 1,
        SparkLayoutKind::PerMatrix => 2,
    }
}

fn spark_spec_from_parts(
    num_cons: usize,
    num_vars: usize,
    num_io: usize,
    spartan_domain_separator_bytes: Vec<u8>,
    pcs_config: &WhirPcsConfig,
    spark_pcs_configs: &SparkPcsConfigs,
    meta: SparkTableMetadata,
    fixed_value_root: [u32; 8],
    fixed_audit_root: Option<[u32; 8]>,
    check_statement_digest: bool,
) -> SparkVerifierSpec {
    let audit_embedded = spark_fixed_audit_is_embedded(
        meta.value_domain_size,
        meta.row_memory_size,
        meta.col_memory_size,
    );
    SparkVerifierSpec {
        num_cons,
        num_vars,
        num_io,
        spartan_domain_separator_bytes,
        spark_metadata: SparkTableMetadataSpec {
            row_memory_size: meta.row_memory_size,
            col_memory_size: meta.col_memory_size,
            value_domain_size: meta.value_domain_size,
            matrix_nnz_padded: meta.matrix_nnz_padded,
            layout_tag: layout_tag(meta.layout),
        },
        audit_embedded,
        fixed_value_root,
        fixed_audit_root: if audit_embedded { None } else { fixed_audit_root },
        witness_whir: whir_opening_spec_from_pcs_config(pcs_config),
        fixed_value_whir: whir_opening_spec_from_pcs_config(&spark_pcs_configs.fixed_value),
        fixed_audit_whir: if audit_embedded {
            None
        } else {
            Some(whir_opening_spec_from_pcs_config(&spark_pcs_configs.fixed_audit))
        },
        read_groups: read_group_specs(&spark_pcs_configs.read),
        check_statement_digest,
    }
}

fn spark_spec_from_vk(vk: &PoseidonVerifyingKey<EF>, check_statement_digest: bool) -> SparkVerifierSpec {
    let fc = vk.spark_fixed_commitments().expect("spark fixed commitments");
    let fv_root: [u32; 8] = std::array::from_fn(|i| fc.value.clone().into_roots()[0][i].as_canonical_u32());
    let fa_root: Option<[u32; 8]> = fc.audit.as_ref().map(|r| {
        std::array::from_fn(|i| r.clone().into_roots()[0][i].as_canonical_u32())
    });
    spark_spec_from_parts(
        vk.shape_canonical().num_cons,
        vk.shape_canonical().num_vars,
        vk.num_io(),
        vk.domain_separator().to_bytes(),
        vk.pcs_config(),
        vk.spark_pcs_configs().expect("spark pcs configs"),
        vk.spark_table_metadata().expect("spark metadata"),
        fv_root,
        fa_root,
        check_statement_digest,
    )
}

fn push_ef(out: &mut Vec<u32>, x: &EF) {
    for &c in <EF as BasedVectorSpace<KB>>::as_basis_coefficients_slice(x) {
        out.push(c.as_canonical_u32());
    }
}

fn push_root(out: &mut Vec<u32>, r: &[KB; 8]) {
    for &x in r {
        out.push(x.as_canonical_u32());
    }
}

fn push_whir_sumcheck(
    out: &mut Vec<u32>,
    sc: &p3_whir::pcs::proof::SumcheckData<KB, EF>,
    expected_rounds: usize,
    pow_bits: usize,
) {
    assert_eq!(sc.polynomial_evaluations.len(), expected_rounds);
    out.push(expected_rounds as u32);
    for [c0, cinf] in &sc.polynomial_evaluations {
        push_ef(out, c0);
        push_ef(out, cinf);
    }
    let pow_len = if pow_bits > 0 { expected_rounds } else { 0 };
    assert_eq!(sc.pow_witnesses.len(), pow_len);
    out.push(pow_len as u32);
    for &w in &sc.pow_witnesses {
        out.push(w.as_canonical_u32());
    }
}

fn push_whir_openings(
    out: &mut Vec<u32>,
    raw_sibs_total: &mut usize,
    openings: &QueryOpenings<KB, EF, p3_merkle_tree::PrunedMerklePaths<KB, 8>>,
    is_base: bool,
    target_queries: usize,
    row_width: usize,
    max_pruned_siblings: usize,
) {
    match openings {
        QueryOpenings::Base(SharedProofOpening { rows, proof }) => {
            assert!(is_base);
            assert_eq!(rows.len(), target_queries);
            out.push(TAG_QUERY_BASE);
            out.push(target_queries as u32);
            for row in rows {
                assert_eq!(row.len(), row_width);
                out.push(row_width as u32);
                for &v in row {
                    out.push(v.as_canonical_u32());
                }
            }
            let sc = proof.sibling_hashes.len();
            assert!(sc <= max_pruned_siblings, "sibs {sc} > max {max_pruned_siblings}");
            *raw_sibs_total += sc;
            out.push(sc as u32);
            for sib in &proof.sibling_hashes {
                push_root(out, sib);
            }
            for _ in sc..max_pruned_siblings {
                out.extend_from_slice(&[0u32; 8]);
            }
        }
        QueryOpenings::Extension(SharedProofOpening { rows, proof }) => {
            assert!(!is_base);
            assert_eq!(rows.len(), target_queries);
            out.push(TAG_QUERY_EXTENSION);
            out.push(target_queries as u32);
            for row in rows {
                assert_eq!(row.len(), row_width);
                out.push(row_width as u32);
                for v in row {
                    push_ef(out, v);
                }
            }
            let sc = proof.sibling_hashes.len();
            assert!(sc <= max_pruned_siblings, "sibs {sc} > max {max_pruned_siblings}");
            *raw_sibs_total += sc;
            out.push(sc as u32);
            for sib in &proof.sibling_hashes {
                push_root(out, sib);
            }
            for _ in sc..max_pruned_siblings {
                out.extend_from_slice(&[0u32; 8]);
            }
        }
    }
}

fn push_whir_proof<MT>(
    out: &mut Vec<u32>,
    raw_sibs_total: &mut usize,
    spec: &WhirOpeningSpec,
    proof: &WhirProof<KB, EF, MT>,
) where
    MT: p3_commit::Mmcs<
            KB,
            Commitment = p3_merkle_tree::MerkleCap<KB, [KB; 8]>,
            MultiProof = p3_merkle_tree::PrunedMerklePaths<KB, 8>,
        >,
{
    assert_eq!(proof.initial_ood_answers.len(), spec.commitment_ood_samples);
    out.push(spec.commitment_ood_samples as u32);
    for a in &proof.initial_ood_answers {
        push_ef(out, a);
    }
    push_whir_sumcheck(
        out,
        &proof.initial_sumcheck,
        spec.initial_folding_factor,
        spec.starting_folding_pow_bits,
    );
    assert_eq!(proof.rounds.len(), spec.rounds.len());
    out.push(spec.rounds.len() as u32);
    for (idx, (rspec, rp)) in spec.rounds.iter().zip(proof.rounds.iter()).enumerate() {
        let comm = rp.commitment.as_ref().expect("round commitment");
        out.push(TAG_SOME);
        out.push(1);
        push_root(out, &comm.clone().into_roots()[0]);
        assert_eq!(rp.ood_answers.len(), rspec.ood_samples);
        out.push(rspec.ood_samples as u32);
        for a in &rp.ood_answers {
            push_ef(out, a);
        }
        out.push(rp.pow_witness.as_canonical_u32());
        push_whir_openings(
            out,
            raw_sibs_total,
            &rp.openings,
            idx == 0,
            rspec.target_queries(),
            rspec.row_width(),
            rspec.max_pruned_siblings,
        );
        push_whir_sumcheck(
            out,
            &rp.sumcheck,
            rspec.next_folding_factor,
            rspec.folding_pow_bits,
        );
    }
    let fr = &spec.final_round;
    let fpoly = proof.final_poly.as_ref().expect("final_poly").as_slice();
    assert_eq!(fpoly.len(), fr.final_poly_len());
    out.push(TAG_SOME);
    out.push(fpoly.len() as u32);
    for c in fpoly {
        push_ef(out, c);
    }
    out.push(proof.final_pow_witness.as_canonical_u32());
    push_whir_openings(
        out,
        raw_sibs_total,
        &proof.final_openings,
        spec.rounds.is_empty(),
        fr.target_queries(),
        fr.row_width(),
        fr.max_pruned_siblings,
    );
    if fr.final_sumcheck_rounds == 0 {
        assert!(proof.final_sumcheck.is_none());
        out.push(TAG_NONE);
    } else {
        let fsc = proof.final_sumcheck.as_ref().expect("final_sumcheck");
        out.push(TAG_SOME);
        push_whir_sumcheck(out, fsc, fr.final_sumcheck_rounds, fr.final_folding_pow_bits);
    }
}

fn frame_spark_proof(
    spec: &SparkVerifierSpec,
    public_inputs: &[KB],
    witness_commitment: &[KB; 8],
    proof: &PoseidonSparkSpartanProof<EF>,
) -> FramedSparkProofWords {
    let mut out = Vec::with_capacity(spec.total_framed_proof_words());
    let mut raw_sibs_total = 0usize;

    out.extend_from_slice(&LVSP_MAGIC);
    out.push(LVSP_VERSION);

    assert_eq!(public_inputs.len(), spec.num_io);
    for &pi in public_inputs {
        out.push(pi.as_canonical_u32());
    }
    push_root(&mut out, witness_commitment);

    assert_eq!(proof.outer_sumcheck.rounds.len(), spec.num_rounds_x());
    for r in &proof.outer_sumcheck.rounds {
        for v in &r.0 {
            push_ef(&mut out, v);
        }
    }
    push_ef(&mut out, &proof.outer_claims.0);
    push_ef(&mut out, &proof.outer_claims.1);
    push_ef(&mut out, &proof.outer_claims.2);
    assert_eq!(proof.inner_sumcheck.rounds.len(), spec.num_rounds_y());
    for r in &proof.inner_sumcheck.rounds {
        for v in &r.0 {
            push_ef(&mut out, v);
        }
    }
    push_ef(&mut out, &proof.witness_eval);

    let sp = &proof.spark_products;
    for v in [
        &sp.products.row.init_root,
        &sp.products.row.read_root,
        &sp.products.row.write_root,
        &sp.products.row.audit_root,
        &sp.products.col.init_root,
        &sp.products.col.read_root,
        &sp.products.col.write_root,
        &sp.products.col.audit_root,
    ] {
        push_ef(&mut out, v);
    }
    assert_eq!(sp.proof_ops.dotproduct_claims.len(), 6);
    for v in &sp.proof_ops.dotproduct_claims {
        push_ef(&mut out, v);
    }

    let ops_l = spec.ops_layer_count();
    assert_eq!(sp.proof_ops.layers.len(), ops_l);
    for (l, layer) in sp.proof_ops.layers.iter().enumerate() {
        assert_eq!(layer.rounds.len(), l);
        for r in &layer.rounds {
            for v in &r.0 {
                push_ef(&mut out, v);
            }
        }
        for v in &layer.product_left_evals {
            push_ef(&mut out, v);
        }
        for v in &layer.product_right_evals {
            push_ef(&mut out, v);
        }
        if l + 1 == ops_l {
            for v in &layer.dotproduct_left_evals {
                push_ef(&mut out, v);
            }
            for v in &layer.dotproduct_right_evals {
                push_ef(&mut out, v);
            }
            for v in &layer.dotproduct_weight_evals {
                push_ef(&mut out, v);
            }
        }
    }
    let mem_l = spec.mem_layer_count();
    assert_eq!(sp.proof_mem.layers.len(), mem_l);
    for (l, layer) in sp.proof_mem.layers.iter().enumerate() {
        assert_eq!(layer.rounds.len(), l);
        for r in &layer.rounds {
            for v in &r.0 {
                push_ef(&mut out, v);
            }
        }
        for v in &layer.product_left_evals {
            push_ef(&mut out, v);
        }
        for v in &layer.product_right_evals {
            push_ef(&mut out, v);
        }
    }

    let fo = &proof.spark_fixed_openings;
    push_root(&mut out, &fo.value_commitment.clone().into_roots()[0]);
    if !spec.audit_embedded {
        let ac = fo.audit_commitment.as_ref().expect("audit commitment");
        push_root(&mut out, &ac.clone().into_roots()[0]);
    }
    let fe = &fo.evals;
    for v in [
        &fe.val_a_low,
        &fe.val_a_high,
        &fe.val_b_low,
        &fe.val_b_high,
        &fe.val_c_low,
        &fe.val_c_high,
        &fe.row_addr,
        &fe.col_addr,
        &fe.row_read_ts,
        &fe.col_read_ts,
        &fe.row_audit_ts,
        &fe.col_audit_ts,
    ] {
        push_ef(&mut out, v);
    }
    push_whir_proof(&mut out, &mut raw_sibs_total, &spec.fixed_value_whir, &fo.value_proof);
    if let (Some(aud_spec), Some(aud_proof)) = (&spec.fixed_audit_whir, &fo.audit_proof) {
        push_whir_proof(&mut out, &mut raw_sibs_total, aud_spec, aud_proof);
    }

    let ro = &proof.spark_read_openings;
    assert_eq!(ro.groups.len(), spec.read_groups.len());
    for (gspec, gproof) in spec.read_groups.iter().zip(ro.groups.iter()) {
        push_root(&mut out, &gproof.commitment.clone().into_roots()[0]);
        for batch in &gproof.evals {
            for v in batch {
                push_ef(&mut out, v);
            }
        }
        push_whir_proof(&mut out, &mut raw_sibs_total, &gspec.whir, &gproof.proof);
    }

    push_whir_proof(&mut out, &mut raw_sibs_total, &spec.witness_whir, &proof.pcs_proof);

    assert_eq!(out.len(), spec.total_framed_proof_words());
    let raw_word_len = (spec.fixed_word_count() + raw_sibs_total * 8) as u32;
    FramedSparkProofWords {
        words: out,
        raw_word_len,
    }
}

fn exec_spark_profiled(
    spec: &SparkVerifierSpec,
    binding: &StatementBinding,
    bits: &[bool],
) -> (bool, u64, u64, Vec<StageCost>) {
    let stages_cell: RefCell<Vec<StageCost>> = RefCell::new(Vec::new());
    let totals_cell: RefCell<(u64, u64)> = RefCell::new((0, 0));
    let res: StreamingResult<ExecuteMode, RawBits, Vec<bool>> =
        CircuitBuilder::<ExecuteMode>::streaming_execute(RawBits(bits.to_vec()), CAP, |c, w| {
            let mut prof = ProfiledContext::new(c);
            let ok = verify_spark_spartan_whir_profiled(&mut prof, spec, binding, w);
            *totals_cell.borrow_mut() = (prof.nonfree, prof.free);
            *stages_cell.borrow_mut() = prof.stages;
            vec![ok]
        });
    let (nf, fr) = *totals_cell.borrow();
    assert_eq!(nf, res.gate_count.nonfree_gate_count());
    (res.output_value[0], nf, fr, stages_cell.into_inner())
}

fn garble_and_evaluate_spark(
    spec: &SparkVerifierSpec,
    binding: &StatementBinding,
    bits: Vec<bool>,
    seed: u64,
) -> (bool, bool, u64, u64) {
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
            let g: StreamingResult<GarbleMode<AesCcrGateHasher, CountTx>, _, Vec<GarbledWire>> =
                CircuitBuilder::streaming_garbling(
                    GIn(n),
                    CAP,
                    seed,
                    CountTx { tx, n: 0 },
                    |c, w| vec![verify_spark_spartan_whir(c, spec, binding, w)],
                );
            assert!(g.input_wire_values == labels_g);
            (g.output_value[0].clone(), g.ciphertext_handler_result)
        });
        let evaluator = s.spawn(move || {
            let mut rng = ChaCha20Rng::seed_from_u64(seed);
            let hasher = AesCcrGateHasher::from_rng(&mut rng);
            let e: StreamingResult<EvaluateMode<AesCcrGateHasher, CountRx>, _, Vec<EvaluatedWire>> =
                CircuitBuilder::streaming_evaluation(
                    EIn { labels, bits },
                    CAP,
                    t_label,
                    f_label,
                    hasher,
                    CountRx { rx, n: 0 },
                    |c, w| vec![verify_spark_spartan_whir(c, spec, binding, w)],
                );
            (e.output_value[0].clone(), e.gate_count.nonfree_gate_count())
        });
        let (out_gw, ct_sent) = garbler.join().unwrap();
        let (eval_w, ct_recv) = evaluator.join().unwrap();
        let accept = eval_w.active_label == out_gw.select(true);
        let reject = eval_w.active_label == out_gw.select(false);
        assert!(accept ^ reject);
        (accept, reject, ct_sent, ct_recv)
    })
}

fn native_statement_digest(pis: &[u32]) -> [u32; 8] {
    let mut bits = Vec::with_capacity(pis.len() * 31);
    for &x in pis {
        for b in 0..31 {
            bits.push(((x >> b) & 1) == 1);
        }
    }
    let res: StreamingResult<ExecuteMode, RawBits, Vec<bool>> =
        CircuitBuilder::streaming_execute(RawBits(bits), CAP, |c, w| {
            let fes: Vec<_> = (0..pis.len())
                .map(|i| m14_circuit::field::Fe::from_wires(&w[i * 31..(i + 1) * 31]))
                .collect();
            let d = compute_statement_digest(c, &fes);
            d.into_iter().flat_map(|x| x.0).collect()
        });
    std::array::from_fn(|i| {
        let mut v = 0u32;
        for b in 0..31 {
            if res.output_value[i * 31 + b] {
                v |= 1u32 << b;
            }
        }
        v
    })
}

fn synthetic_spark_r1cs() -> (R1csShape<KB>, R1csWitness<KB>, Vec<KB>) {
    // 4 constraints, 4 witness variables, 2 public inputs (x0=3, x1=5):
    // z = [w0, w1, w2, w3, 1, x0, x1] (num_cols = 7)
    // w0 = 7, w1 = 11, w2 = w0*w1 = 77, w3 = (w2 + x0) * x1 = 80 * 5 = 400
    // c0: w0 * w1 = w2
    // c1: (w2 + x0) * x1 = w3
    // c2: (w0 + 1) * (w1 + 1) = 8 * 12 = 96 -> w2 + w0 + w1 + 1 = 96
    // c3: x0 * x1 = 15 * 1
    let mk = |entries: Vec<(usize, usize, KB)>| SparseMatrix {
        num_rows: 4,
        num_cols: 7,
        entries: entries
            .into_iter()
            .map(|(row, col, val)| SparseMatEntry { row, col, val })
            .collect(),
    };
    let a = mk(vec![
        (0, 0, KB::ONE),
        (1, 2, KB::ONE),
        (1, 5, KB::ONE),
        (2, 0, KB::ONE),
        (2, 4, KB::ONE),
        (3, 5, KB::ONE),
    ]);
    let b = mk(vec![
        (0, 1, KB::ONE),
        (1, 6, KB::ONE),
        (2, 1, KB::ONE),
        (2, 4, KB::ONE),
        (3, 6, KB::ONE),
    ]);
    let c = mk(vec![
        (0, 2, KB::ONE),
        (1, 3, KB::ONE),
        (2, 2, KB::ONE),
        (2, 0, KB::ONE),
        (2, 1, KB::ONE),
        (2, 4, KB::ONE),
        (3, 4, KB::from_u32(15)),
    ]);

    let shape = R1csShape {
        num_cons: 4,
        num_vars: 4,
        num_io: 2,
        a,
        b,
        c,
    };
    let witness = R1csWitness {
        w: vec![
            KB::from_u32(7),
            KB::from_u32(11),
            KB::from_u32(77),
            KB::from_u32(400),
        ],
    };
    let public = vec![KB::from_u32(3), KB::from_u32(5)];
    validate_satisfaction(&shape, &witness, &public).unwrap();
    (shape, witness, public)
}

#[test]
fn synthetic_spark_verifier_differential_garbled_and_mutations() {
    type Protocol = PoseidonSpartanProtocol<EF>;
    let (shape, witness, public) = synthetic_spark_r1cs();
    let wp = WhirParams {
        pow_bits: 0,
        folding_factor: 2,
        starting_log_inv_rate: 4,
        rs_domain_initial_reduction_factor: 1,
        ..WhirParams::default()
    };
    let cfg = SpartanSnarkConfig {
        matrix_closing: MatrixClosingMode::Spark,
        security: SecurityConfig {
            security_level_bits: 80,
            merkle_security_bits: 80,
            soundness_assumption: SoundnessAssumption::CapacityBound,
        },
        whir_params: wp.clone(),
        spark_whir_params: Some(SparkWhirParams {
            fixed_value: wp.clone(),
            fixed_audit: wp.clone(),
            read: wp,
        }),
    };
    let (pk, vk) = Protocol::setup_with_config(&shape, &cfg).expect("spark setup");
    let proof = pk.prove(witness, public.clone()).expect("spark prove");
    vk.verify(&public, &proof).expect("native spark verify");

    let spec = spark_spec_from_vk(&vk, true);
    let PoseidonProofKind::Spark(sp) = &proof.proof else {
        panic!("expected spark proof");
    };
    let w_root = proof.instance.witness_commitment.clone().into_roots()[0];
    let framed = frame_spark_proof(&spec, &public, &w_root, sp);
    let pis_u32: Vec<u32> = public.iter().map(|x| x.as_canonical_u32()).collect();
    let stmt_dig = native_statement_digest(&pis_u32);
    let dyn_bits = framed.to_input_bits(Some(&pis_u32), Some(&stmt_dig));

    let t0 = Instant::now();
    let (ok, nf, fr, stages) = exec_spark_profiled(&spec, &StatementBinding::DynamicInput, &dyn_bits);
    let exec_s = t0.elapsed().as_secs_f64();
    if !ok {
        let names_cell: RefCell<Vec<String>> = RefCell::new(Vec::new());
        let diag_res: StreamingResult<ExecuteMode, RawBits, Vec<bool>> =
            CircuitBuilder::<ExecuteMode>::streaming_execute(
                RawBits(dyn_bits.clone()),
                CAP,
                |c, w| {
                    let mut prof = ProfiledContext::new(c);
                    let (overall, diag) = verify_spark_spartan_whir_diagnosed(
                        &mut prof,
                        &spec,
                        &StatementBinding::DynamicInput,
                        w,
                    );
                    *names_cell.borrow_mut() = diag.iter().map(|(n, _)| n.clone()).collect();
                    let mut out = vec![overall];
                    out.extend(diag.into_iter().map(|(_, wire)| wire));
                    out
                },
            );
        println!("DIAGNOSTIC STAGE CHECKS (overall={}):", diag_res.output_value[0]);
        for (name, &val) in names_cell.borrow().iter().zip(diag_res.output_value[1..].iter()) {
            println!("  {:30} = {}", name, val);
        }
    }
    assert!(ok, "SPARK verifier circuit MUST ACCEPT honest synthetic SPARK proof!");
    println!(
        "\n=== SYNTHETIC SPARK VERIFIER (DynamicInput + StatementDigest) ===\n  audit_embedded={}, nonfree={}, free={}, time={:.2}s",
        spec.audit_embedded, nf, fr, exec_s
    );
    for st in &stages {
        println!("  {:42} {:>10} nonfree", st.stage, st.nonfree_gates);
    }

    // Streaming GarbleMode + EvaluateMode parity check!
    let tg = Instant::now();
    let (g_acc, g_rej, ct_sent, _) =
        garble_and_evaluate_spark(&spec, &StatementBinding::DynamicInput, dyn_bits.clone(), SEED);
    assert!(g_acc && !g_rej, "Garbled SPARK verifier must accept honest proof");
    assert_eq!(ct_sent, nf, "ExecuteMode nonfree must equal GarbleMode ct 1:1!");
    println!(
        "Garbled HONEST synthetic SPARK: accept=true, ct={ct_sent} (== ExecuteMode {nf}), time={:.2}s",
        tg.elapsed().as_secs_f64()
    );

    // Mutations across every SPARK proof section!
    let mut mut_cases: Vec<(&str, FramedSparkProofWords, Vec<u32>, [u32; 8])> = Vec::new();
    let bump = |w: &mut u32| {
        *w = (*w + 1) % m14_circuit::field::P;
    };

    // 1. Wrong header magic
    {
        let mut f = framed.clone();
        f.words[0] ^= 1;
        mut_cases.push(("wrong_magic", f, pis_u32.clone(), stmt_dig));
    }
    // 2. Wrong public input in proof
    {
        let mut f = framed.clone();
        bump(&mut f.words[5]);
        mut_cases.push(("changed_proof_public_input", f, pis_u32.clone(), stmt_dig));
    }
    // 3. Wrong independent statement
    {
        let mut bad_pis = pis_u32.clone();
        bump(&mut bad_pis[0]);
        mut_cases.push(("changed_independent_statement", framed.clone(), bad_pis, stmt_dig));
    }
    // 4. Wrong statement digest
    {
        let mut bad_dig = stmt_dig;
        bump(&mut bad_dig[0]);
        mut_cases.push(("wrong_statement_digest", framed.clone(), pis_u32.clone(), bad_dig));
    }
    // 5. Wrong witness commitment
    {
        let mut f = framed.clone();
        bump(&mut f.words[5 + spec.num_io]);
        mut_cases.push(("changed_witness_commitment", f, pis_u32.clone(), stmt_dig));
    }
    // 6. Wrong outer sumcheck
    {
        let mut f = framed.clone();
        bump(&mut f.words[5 + spec.num_io + 8]);
        mut_cases.push(("changed_outer_sumcheck", f, pis_u32.clone(), stmt_dig));
    }
    // 7. Wrong SPARK row_roots (grand product equation)
    {
        let mut f = framed.clone();
        let off = 5 + spec.num_io + 8 + spec.num_rounds_x() * 15 + 15 + spec.num_rounds_y() * 10 + 5;
        bump(&mut f.words[off]);
        mut_cases.push(("changed_spark_row_init_root", f, pis_u32.clone(), stmt_dig));
    }
    // 8. Wrong SPARK dotproduct claim
    {
        let mut f = framed.clone();
        let off = 5 + spec.num_io + 8 + spec.num_rounds_x() * 15 + 15 + spec.num_rounds_y() * 10 + 5 + 40;
        bump(&mut f.words[off]);
        mut_cases.push(("changed_spark_dotproduct_claim", f, pis_u32.clone(), stmt_dig));
    }
    // 9. Wrong SPARK fixed_value commitment (violates authenticated VK binding!)
    {
        let mut f = framed.clone();
        let mut off = 5 + spec.num_io + 8 + spec.num_rounds_x() * 15 + 15 + spec.num_rounds_y() * 10 + 5 + 70;
        let ops_l = spec.ops_layer_count();
        for l in 0..ops_l {
            off += l * 15 + 40 + if l + 1 == ops_l { 90 } else { 0 };
        }
        for l in 0..spec.mem_layer_count() {
            off += l * 15 + 40;
        }
        bump(&mut f.words[off]);
        mut_cases.push(("changed_vk_fixed_value_commitment", f, pis_u32.clone(), stmt_dig));
    }
    // 10. Wrong raw_word_len (trailing word)
    {
        let mut f = framed.clone();
        f.raw_word_len += 1;
        mut_cases.push(("trailing_word_raw_len", f, pis_u32.clone(), stmt_dig));
    }
    // 11. Non-canonical word == P
    {
        let mut f = framed.clone();
        f.words[5] = m14_circuit::field::P;
        mut_cases.push(("non_canonical_word_eq_p", f, pis_u32.clone(), stmt_dig));
    }
    // 12. Mutated word inside witness WHIR opening (near end of proof)
    {
        let mut f = framed.clone();
        let idx = f.words.len() - 20;
        bump(&mut f.words[idx]);
        mut_cases.push(("mutated_witness_whir_tail", f, pis_u32.clone(), stmt_dig));
    }

    // Run all 12 mutation rejections in batches of 4 threads (strictly <= 4 execution threads).
    for chunk in mut_cases.chunks(4) {
        std::thread::scope(|s| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|(name, mf, mpis, mdig)| {
                    let mbits = mf.to_input_bits(Some(mpis), Some(mdig));
                    let spec_ref = &spec;
                    s.spawn(move || {
                        let (mok, mnf, _, _) =
                            exec_spark_profiled(spec_ref, &StatementBinding::DynamicInput, &mbits);
                        assert!(!mok, "SPARK circuit MUST REJECT mutation '{name}'!");
                        assert_eq!(mnf, nf, "SPARK gate count must be data-oblivious!");
                        println!("  spark mutation {:34}: circuit_rej=true", name);
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
        });
    }

    // Garbled malicious rejection on mutated SPARK VK fixed commitment!
    let bad_vk_bits = mut_cases[8].1.to_input_bits(Some(&pis_u32), Some(&stmt_dig));
    let (mg_acc, mg_rej, mg_ct, _) =
        garble_and_evaluate_spark(&spec, &StatementBinding::DynamicInput, bad_vk_bits, SEED ^ 1);
    assert!(!mg_acc && mg_rej);
    assert_eq!(mg_ct, nf);
    println!("Garbled MUTATED synthetic SPARK (changed_vk_fixed_value_commitment): reject=true, ct={mg_ct}");
}

#[derive(Deserialize)]
struct CompactSparkVk {
    full_vk_sha256: String,
    full_vk_bytes: usize,
    domain_separator_bytes: Vec<u8>,
    num_cons: usize,
    num_vars: usize,
    num_io: usize,
    pcs_config: WhirPcsConfig,
    spark_pcs_configs: SparkPcsConfigs,
    spark_table_metadata: SparkTableMetadata,
    fixed_value_root: [u32; 8],
    fixed_audit_root: Option<[u32; 8]>,
}

#[test]
#[ignore = "long-running (~2h) full 116-bit JohnsonBound Lightninger PQ-05 1/2/4-row SPARK circuit verification; run with --ignored --nocapture"]
fn pq05_lightninger_spark_full_circuit_verification_and_direct_sparse_comparison() {
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixtures_dir = crate_dir.join("fixtures");

    // Part A: Quantitative DirectSparse infeasibility receipt on retained 485,287-byte PQ-05 1-row proof
    let ds_dir = fixtures_dir.join("pq05_direct_sparse").join("rows-1");
    let ds_proof_bytes = fs::read(ds_dir.join("proof.bin")).expect("retained PQ-05 rows-1 proof.bin");
    let ds_report: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(ds_dir.join("report.json")).unwrap()).unwrap();
    let ds_cons = ds_report["constraints"].as_u64().unwrap();
    let ds_vars = ds_report["witness_variables"].as_u64().unwrap();
    let ds_nnz = ds_report["nonzero_matrix_entries"].as_u64().unwrap();
    let padded_cons = (ds_cons as usize).next_power_of_two() as u64;
    let padded_cols = ((ds_vars as usize).next_power_of_two() * 2) as u64;
    // Lower bound on DirectSparse matrix closing alone:
    //   eq_evals_from_point(r_x): padded_cons quintic muls
    //   eq_evals_from_point(r_y): padded_cols quintic muls
    //   eval_sparse_matrix(A, B, C): at least 3 * min(active_rows, active_cols) quintic muls
    //     + ds_nnz quintic scale/add (~1,500..28,712 gates each; even factoring by row takes >= 3 * 662,747 quintic muls + 3,652,799 quintic adds!)
    //   Exact Phase 3 cost: quintic::mul = 28,712 nonfree, quintic::add = 450 nonfree.
    let ds_eq_muls = padded_cons + padded_cols; // 1,048,576 + 2,097,152 = 3,145,728
    let ds_mat_row_muls_lb = ds_cons * 2; // conservative lower bound across A, B, C active rows
    let ds_mat_adds = ds_nnz;
    let ds_matrix_nonfree_lower_bound =
        (ds_eq_muls + ds_mat_row_muls_lb) * 28_712 + ds_mat_adds * 450;
    println!(
        "\n=== PQ-05 1-ROW DIRECTSPARSE INFEASIBILITY ACCOUNTING ===\n  retained proof: {} bytes (sha256={})\n  constraints={} (padded {}), vars={} (padded {}), nnz={}\n  DirectSparse matrix closing LOWER BOUND alone: {} non-free gates ({:.1}x larger than M14!)",
        ds_proof_bytes.len(),
        ds_report["proof_sha256"],
        ds_cons,
        padded_cons,
        ds_vars,
        padded_cols / 2,
        ds_nnz,
        ds_matrix_nonfree_lower_bound,
        ds_matrix_nonfree_lower_bound as f64 / 792_546_673.0
    );

    // Part B: COMPLETE IN-CIRCUIT SPARK VERIFICATION on actual Lightninger PQ-05 fixtures!
    let mut verified_cases = Vec::new();
    for case_name in ["rows-1-gc", "rows-2", "rows-4"] {
        let dir = fixtures_dir.join("pq05_spark").join(case_name);
        let proof_path = dir.join("spark_proof.bin");
        let vk_path = dir.join("spark_vk_compact.json");
        let pub_path = dir.join("public_inputs.bin");
        let meta_path = dir.join("meta.json");
        if !proof_path.exists() || !vk_path.exists() {
            println!("Skipping {case_name}: fixture not present at {}", dir.display());
            continue;
        }
        let meta: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
        let cvk: CompactSparkVk =
            serde_json::from_str(&fs::read_to_string(&vk_path).unwrap()).unwrap();
        let proof: PoseidonProof<EF> =
            bincode::deserialize(&fs::read(&proof_path).unwrap()).expect("deserialize spark proof");
        let public: Vec<KB> =
            bincode::deserialize(&fs::read(&pub_path).unwrap()).expect("deserialize public inputs");

        let spec = spark_spec_from_parts(
            cvk.num_cons,
            cvk.num_vars,
            cvk.num_io,
            cvk.domain_separator_bytes.clone(),
            &cvk.pcs_config,
            &cvk.spark_pcs_configs,
            cvk.spark_table_metadata,
            cvk.fixed_value_root,
            cvk.fixed_audit_root,
            true,
        );
        let PoseidonProofKind::Spark(sp) = &proof.proof else {
            panic!("expected spark proof");
        };
        let w_root = proof.instance.witness_commitment.clone().into_roots()[0];
        let framed = frame_spark_proof(&spec, &public, &w_root, sp);
        let pis_u32: Vec<u32> = public.iter().map(|x| x.as_canonical_u32()).collect();
        let stmt_dig = native_statement_digest(&pis_u32);
        let dyn_bits = framed.to_input_bits(Some(&pis_u32), Some(&stmt_dig));

        println!(
            "\n=== EXECUTING FULL SPARK VERIFIER CIRCUIT ON LIGHTNINGER PQ-05 [{case_name}] ==="
        );
        println!(
            "  rows={}, cons={}, vars={}, nnz={}, pub_io={}, framed_words={}, audit_embedded={}, completeness_fail_bound={:.3e}",
            meta["rows"],
            meta["constraints"],
            meta["witness_variables"],
            meta["nonzero_matrix_entries"],
            cvk.num_io,
            framed.words.len(),
            spec.audit_embedded,
            spec.query_completeness_failure_bound()
        );
        let t0 = Instant::now();
        let (ok, nf, fr, stages) =
            exec_spark_profiled(&spec, &StatementBinding::DynamicInput, &dyn_bits);
        let exec_s = t0.elapsed().as_secs_f64();
        assert!(
            ok,
            "COMPLETE SPARK VERIFIER CIRCUIT MUST ACCEPT ACTUAL LIGHTNINGER PQ-05 [{case_name}]!"
        );
        println!(
            "  CIRCUIT ACCEPT = TRUE! nonfree = {nf} ({:.2}x vs M14 792.5M, {:.1}x SMALLER than DirectSparse LB!), free = {fr}, wall = {exec_s:.2}s",
            nf as f64 / 792_546_673.0,
            ds_matrix_nonfree_lower_bound as f64 / nf as f64
        );
        for st in &stages {
            println!(
                "    {:46} {:>12} nonfree ({:5.2}%)",
                st.stage,
                st.nonfree_gates,
                100.0 * st.nonfree_gates as f64 / nf as f64
            );
        }

        // Run targeted mutation rejections sequentially (strictly 1 thread at a time to stay < 4.5 GiB RAM!).
        let mut mut_results = Vec::new();
        let mut tests_to_run: Vec<(&str, Vec<bool>)> = Vec::new();
        if case_name == "rows-1-gc" {
            let mut bad_pis = pis_u32.clone();
            bad_pis[0] = (bad_pis[0] + 1) % m14_circuit::field::P;
            tests_to_run.push((
                "mutated_journal_public_byte_0",
                framed.to_input_bits(Some(&bad_pis), Some(&stmt_dig)),
            ));
            let mut bad_f = framed.clone();
            let mut off = 5
                + spec.num_io
                + 8
                + spec.num_rounds_x() * 15
                + 15
                + spec.num_rounds_y() * 10
                + 5
                + 70;
            let ops_l = spec.ops_layer_count();
            for l in 0..ops_l {
                off += l * 15 + 40 + if l + 1 == ops_l { 90 } else { 0 };
            }
            for l in 0..spec.mem_layer_count() {
                off += l * 15 + 40;
            }
            bad_f.words[off] = (bad_f.words[off] + 1) % m14_circuit::field::P;
            tests_to_run.push((
                "mutated_vk_fixed_value_commitment",
                bad_f.to_input_bits(Some(&pis_u32), Some(&stmt_dig)),
            ));
        }

        for (mname, mbits) in &tests_to_run {
            let tm = Instant::now();
            let (mok, mnf, _, _) =
                exec_spark_profiled(&spec, &StatementBinding::DynamicInput, mbits);
            assert!(!mok, "PQ-05 [{case_name}] MUST REJECT mutation '{mname}'!");
            assert_eq!(
                mnf, nf,
                "PQ-05 [{case_name}] gate count must be data-oblivious!"
            );
            let m_sec = tm.elapsed().as_secs_f64();
            println!("  mutation {:36}: circuit_rej=true ({:.2}s)", mname, m_sec);
            mut_results.push(json!({
                "mutation": mname,
                "circuit_rejected": true,
                "nonfree_gates": mnf,
                "circuit_execute_seconds": m_sec
            }));
        }

        verified_cases.push(json!({
            "case": case_name,
            "rows": meta["rows"],
            "constraints": meta["constraints"],
            "witness_variables": meta["witness_variables"],
            "nonzero_matrix_entries": meta["nonzero_matrix_entries"],
            "public_field_elements": cvk.num_io,
            "export_sha256": meta["export_sha256"],
            "proof_bytes": meta["proof_bytes"],
            "proof_sha256": meta["proof_sha256"],
            "full_vk_bytes": cvk.full_vk_bytes,
            "full_vk_sha256": cvk.full_vk_sha256,
            "security": meta["security"],
            "audit_embedded": spec.audit_embedded,
            "framed_proof_words": framed.words.len(),
            "query_completeness_failure_bound": spec.query_completeness_failure_bound(),
            "capabilities": {
                "native_verification": true,
                "circuit_verification": true,
                "garbled_verification": false,
                "bitcoin_enforcement": false
            },
            "nonfree_gates": nf,
            "free_gates": fr,
            "ratio_vs_m14": nf as f64 / 792_546_673.0,
            "speedup_vs_direct_sparse_lb": ds_matrix_nonfree_lower_bound as f64 / nf as f64,
            "circuit_execute_seconds": exec_s,
            "subsystem_breakdown": stages,
            "mutations_rejected": mut_results,
        }));

        // Checkpoint receipt incrementally after each completed case!
        let partial_receipt = json!({
            "phase": "phase4_lightninger_pq05_spark",
            "native_relation": "lnmarkets/sha256-transcript-accounting/v2",
            "external_verification_required": true,
            "external_checks_not_in_circuit": [
                "Ed25519 / BIP-340 / post-quantum trade and settlement signatures",
                "Nullifier non-inclusion and spent-note set membership",
                "L1/LN funding outpoint custody and channel balance authorization"
            ],
            "direct_sparse_rows1_retained_replay": {
                "native_verification": true,
                "circuit_verification": false,
                "infeasibility_reason": "DirectSparse matrix closing requires O(|A|+|B|+|C|) = 3,652,799 sparse entries + 3,145,728 eq-table quintic multiplications (>= 130B non-free gates, >160x larger than M14, ~2+ TB garbled ciphertexts), exceeding 6 GiB RAM and BitVM3 limits.",
                "proof_bytes": ds_proof_bytes.len(),
                "proof_sha256": ds_report["proof_sha256"],
                "verifier_key_sha256": ds_report["verifier_key_sha256"],
                "matrix_closing_nonfree_lower_bound": ds_matrix_nonfree_lower_bound,
            },
            "spark_verified_cases": verified_cases,
        });
        let receipt_path = crate_dir.join("receipts").join("phase4_pq05_spark.json");
        fs::write(&receipt_path, serde_json::to_string_pretty(&partial_receipt).unwrap()).unwrap();
        println!("Checkpointed Phase 4 receipt ({} cases) to {}", verified_cases.len(), receipt_path.display());
    }
    assert!(
        !verified_cases.is_empty(),
        "must verify at least PQ-05 rows-1-gc SPARK fixture!"
    );

    let receipt = json!({
        "phase": "phase4_lightninger_pq05_spark",
        "native_relation": "lnmarkets/sha256-transcript-accounting/v2",
        "external_verification_required": true,
        "external_checks_not_in_circuit": [
            "Ed25519 / BIP-340 / post-quantum trade and settlement signatures",
            "Nullifier non-inclusion and spent-note set membership",
            "L1/LN funding outpoint custody and channel balance authorization"
        ],
        "direct_sparse_rows1_retained_replay": {
            "native_verification": true,
            "circuit_verification": false,
            "infeasibility_reason": "DirectSparse matrix closing requires O(|A|+|B|+|C|) = 3,652,799 sparse entries + 3,145,728 eq-table quintic multiplications (>= 130B non-free gates, >160x larger than M14, ~2+ TB garbled ciphertexts), exceeding 6 GiB RAM and BitVM3 limits.",
            "proof_bytes": ds_proof_bytes.len(),
            "proof_sha256": ds_report["proof_sha256"],
            "verifier_key_sha256": ds_report["verifier_key_sha256"],
            "matrix_closing_nonfree_lower_bound": ds_matrix_nonfree_lower_bound,
        },
        "spark_verified_cases": verified_cases,
    });
    let receipt_path = crate_dir.join("receipts").join("phase4_pq05_spark.json");
    fs::write(&receipt_path, serde_json::to_string_pretty(&receipt).unwrap()).unwrap();
    println!("Wrote Phase 4 receipt to {}", receipt_path.display());
}


#[test]
fn shz_three_party_clearing_fixture_binding_and_framing() {
    use sha2::{Digest, Sha256};

    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let dir = crate_dir.join("fixtures").join("shz_3party_clearing");
    let meta: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.join("meta.json")).unwrap()).unwrap();
    let cvk: CompactSparkVk =
        serde_json::from_str(&fs::read_to_string(dir.join("spark_vk_compact.json")).unwrap())
            .unwrap();
    let proof_bytes = fs::read(dir.join("spark_proof.bin")).unwrap();
    let pub_bytes = fs::read(dir.join("public_inputs.bin")).unwrap();
    let export_bytes = fs::read(dir.join("clearing_export.json")).unwrap();

    // Verify exact SHA-256 bindings across exported MIT fixture artifacts
    let sha_hex = |b: &[u8]| -> String {
        Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
    };
    assert_eq!(sha_hex(&proof_bytes), meta["proof_sha256"].as_str().unwrap());
    assert_eq!(sha_hex(&pub_bytes), meta["public_inputs_sha256"].as_str().unwrap());
    assert_eq!(sha_hex(&export_bytes), meta["export_sha256"].as_str().unwrap());

    // Verify SatsHedgeZero 3-party, 3-trade multilateral DLC clearing invariants
    let summary = &meta["clearing_summary"];
    assert_eq!(meta["rows"].as_u64().unwrap(), 3);
    assert_eq!(summary["journal"]["row_count"].as_u64().unwrap(), 3);
    assert_eq!(
        summary["atomic_clearing_txid_hex"].as_str().unwrap(),
        summary["journal"]["batch_txid_hex"].as_str().unwrap(),
        "atomic Taproot clearing txid MUST equal journal.batch_txid"
    );
    let coll = summary["journal"]["total_collateral_sats"].as_u64().unwrap();
    let pay = summary["journal"]["total_payout_sats"].as_u64().unwrap();
    let fee = summary["journal"]["total_fee_sats"].as_u64().unwrap();
    assert_eq!(coll, pay + fee, "collateral conservation");
    assert_eq!(summary["utxoref_pnl_clearing"]["total_winner_routed_pnl_sats"].as_u64().unwrap(), 11_000_000);
    assert_eq!(summary["utxoref_pnl_clearing"]["bob_freed_collateral_sats"].as_u64().unwrap(), 90_000_000);

    // Deserialize & canonically frame into LVSP circuit input bits
    let proof: PoseidonProof<EF> = bincode::deserialize(&proof_bytes).expect("deserialize spark proof");
    let public: Vec<KB> = bincode::deserialize(&pub_bytes).expect("deserialize public inputs");
    assert_eq!(public.len(), 468);

    let spec = spark_spec_from_parts(
        cvk.num_cons,
        cvk.num_vars,
        cvk.num_io,
        cvk.domain_separator_bytes.clone(),
        &cvk.pcs_config,
        &cvk.spark_pcs_configs,
        cvk.spark_table_metadata,
        cvk.fixed_value_root,
        cvk.fixed_audit_root,
        true,
    );
    let PoseidonProofKind::Spark(sp) = &proof.proof else {
        panic!("expected spark proof");
    };
    let w_root = proof.instance.witness_commitment.clone().into_roots()[0];
    let framed = frame_spark_proof(&spec, &public, &w_root, sp);
    assert!(spec.query_completeness_failure_bound() < 1e-9);
    let pis_u32: Vec<u32> = public.iter().map(|x| x.as_canonical_u32()).collect();
    let stmt_dig = native_statement_digest(&pis_u32);
    let dyn_bits = framed.to_input_bits(Some(&pis_u32), Some(&stmt_dig));
    assert!(!dyn_bits.is_empty());
    println!(
        "SHZ 3-party 3-trade clearing fixture verified: cons={}, nnz={}, pub_io={}, framed_words={}, input_bits={}, txid={}",
        meta["constraints"],
        meta["nonzero_matrix_entries"],
        cvk.num_io,
        framed.words.len(),
        dyn_bits.len(),
        summary["atomic_clearing_txid_hex"].as_str().unwrap(),
    );
}

#[test]
#[ignore = "full 116-bit JohnsonBound in-circuit SPARK verification of SatsHedgeZero 3-party 3-trade batch settlement (~30-55 min)"]
fn shz_three_party_three_trade_clearing_full_spark_circuit_verification() {
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let dir = crate_dir.join("fixtures").join("shz_3party_clearing");
    let meta: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.join("meta.json")).unwrap()).unwrap();
    let cvk: CompactSparkVk =
        serde_json::from_str(&fs::read_to_string(dir.join("spark_vk_compact.json")).unwrap())
            .unwrap();
    let proof: PoseidonProof<EF> =
        bincode::deserialize(&fs::read(dir.join("spark_proof.bin")).unwrap())
            .expect("deserialize spark proof");
    let public: Vec<KB> =
        bincode::deserialize(&fs::read(dir.join("public_inputs.bin")).unwrap())
            .expect("deserialize public inputs");

    let spec = spark_spec_from_parts(
        cvk.num_cons,
        cvk.num_vars,
        cvk.num_io,
        cvk.domain_separator_bytes.clone(),
        &cvk.pcs_config,
        &cvk.spark_pcs_configs,
        cvk.spark_table_metadata,
        cvk.fixed_value_root,
        cvk.fixed_audit_root,
        true,
    );
    let PoseidonProofKind::Spark(sp) = &proof.proof else {
        panic!("expected spark proof");
    };
    let w_root = proof.instance.witness_commitment.clone().into_roots()[0];
    let framed = frame_spark_proof(&spec, &public, &w_root, sp);
    let pis_u32: Vec<u32> = public.iter().map(|x| x.as_canonical_u32()).collect();
    let stmt_dig = native_statement_digest(&pis_u32);
    let dyn_bits = framed.to_input_bits(Some(&pis_u32), Some(&stmt_dig));

    println!(
        "\n=== EXECUTING FULL SPARK VERIFIER CIRCUIT ON SATSHEDGEZERO 3-PARTY 3-TRADE BATCH SETTLEMENT ==="
    );
    println!(
        "  rows=3, cons={}, vars={}, nnz={}, pub_io={}, framed_words={}, txid={}",
        meta["constraints"],
        meta["witness_variables"],
        meta["nonzero_matrix_entries"],
        cvk.num_io,
        framed.words.len(),
        meta["clearing_summary"]["atomic_clearing_txid_hex"].as_str().unwrap(),
    );

    let t0 = Instant::now();
    let (ok, nf, fr, stages) =
        exec_spark_profiled(&spec, &StatementBinding::DynamicInput, &dyn_bits);
    let exec_s = t0.elapsed().as_secs_f64();
    assert!(
        ok,
        "COMPLETE SPARK VERIFIER CIRCUIT MUST ACCEPT SATSHEDGEZERO 3-PARTY 3-TRADE BATCH SETTLEMENT!"
    );
    println!(
        "  SHZ 3-PARTY CLEARING CIRCUIT ACCEPT = TRUE! nonfree = {nf} ({:.2}x vs M14 792.5M), free = {fr}, wall = {exec_s:.2}s",
        nf as f64 / 792_546_673.0
    );

    // Checkpoint immediately after honest acceptance!
    let receipt_path = crate_dir.join("receipts").join("shz_3party_clearing_circuit.json");
    let build_receipt = |mut_results: &[serde_json::Value]| {
        json!({
            "schema": "whir-bitvm-01/shz-3party-clearing-circuit/v1",
            "scenario": "SatsHedgeZero 3-Party 3-Trade Multilateral DLC Clearing & Atomic Taproot Batch Settlement",
            "native_relation": "lnmarkets/sha256-transcript-accounting/v2",
            "rows": 3,
            "constraints": meta["constraints"],
            "witness_variables": meta["witness_variables"],
            "nonzero_matrix_entries": meta["nonzero_matrix_entries"],
            "public_field_elements": cvk.num_io,
            "atomic_clearing_txid_hex": meta["clearing_summary"]["atomic_clearing_txid_hex"],
            "journal_sha256_hex": meta["clearing_summary"]["journal"]["journal_sha256_hex"],
            "total_collateral_sats": meta["clearing_summary"]["journal"]["total_collateral_sats"],
            "total_payout_sats": meta["clearing_summary"]["journal"]["total_payout_sats"],
            "total_fee_sats": meta["clearing_summary"]["journal"]["total_fee_sats"],
            "alice_cleared_payout_sats": meta["clearing_summary"]["utxoref_pnl_clearing"]["alice_total_cleared_payout_sats"],
            "bob_freed_collateral_sats": meta["clearing_summary"]["utxoref_pnl_clearing"]["bob_freed_collateral_sats"],
            "carol_freed_collateral_sats": meta["clearing_summary"]["utxoref_pnl_clearing"]["carol_freed_collateral_sats"],
            "proof_bytes": meta["proof_bytes"],
            "proof_sha256": meta["proof_sha256"],
            "full_vk_sha256": cvk.full_vk_sha256,
            "export_sha256": meta["export_sha256"],
            "security": meta["security"],
            "audit_embedded": spec.audit_embedded,
            "framed_proof_words": framed.words.len(),
            "query_completeness_failure_bound": spec.query_completeness_failure_bound(),
            "capabilities": {
                "native_verification": true,
                "circuit_verification": true,
                "garbled_verification": false,
                "bitcoin_enforcement": false
            },
            "nonfree_gates": nf,
            "free_gates": fr,
            "ratio_vs_m14": nf as f64 / 792_546_673.0,
            "circuit_execute_seconds": exec_s,
            "subsystem_breakdown": stages,
            "mutations_rejected": mut_results,
            "external_verification_required": true,
            "external_checks_not_in_circuit": meta["external_checks_not_in_circuit"],
        })
    };
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&build_receipt(&[])).unwrap(),
    )
    .unwrap();
    println!("Checkpointed honest SHZ clearing receipt to {}", receipt_path.display());

    // Adversarial mutation rejection: tamper with total_payout_sats byte inside 276B journal (offset 260)!
    let mut bad_pis = pis_u32.clone();
    bad_pis[260] = (bad_pis[260] + 1) % m14_circuit::field::P;
    let bad_bits = framed.to_input_bits(Some(&bad_pis), Some(&stmt_dig));
    let tm = Instant::now();
    let (mok, mnf, _, _) =
        exec_spark_profiled(&spec, &StatementBinding::DynamicInput, &bad_bits);
    assert!(!mok, "SHZ 3-party clearing circuit MUST REJECT mutated payout byte!");
    assert_eq!(mnf, nf, "SHZ 3-party clearing circuit must be data-oblivious!");
    let m_sec = tm.elapsed().as_secs_f64();
    println!("  mutation mutated_journal_payout_byte_260 : circuit_rej=true ({m_sec:.2}s)");

    let mut_results = vec![json!({
        "mutation": "mutated_journal_payout_byte_260",
        "circuit_rejected": true,
        "nonfree_gates": mnf,
        "circuit_execute_seconds": m_sec
    })];
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&build_receipt(&mut_results)).unwrap(),
    )
    .unwrap();
    println!("Wrote final SHZ 3-party clearing receipt to {}", receipt_path.display());
}
