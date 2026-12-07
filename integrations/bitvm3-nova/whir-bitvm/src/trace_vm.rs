//! Complete Deterministic Spartan-WHIR SPARK Verifier State Machine (`WHIR-BITVM-TRACE-03`).
//!
//! Instruments the FULL 116-bit classical `JohnsonBound` SPARK-Spartan-WHIR verifier
//! (identical to `spark_verifier.rs` and upstream `spartan_whir::PoseidonVerifyingKey::verify`)
//! as a deterministic step-by-step state machine with canonical 2-level SHA-256 checkpoints
//! covering:
//! - Program counter (`pc`) and exact proof-tape word cursor (`proof_cursor`),
//! - Immutable proof-tape Merkle root (`proof_tape_root`, depth 16, 8-word chunks),
//! - Immutable statement & VK binding root (`statement_vk_root`),
//! - Authenticated VM memory Merkle root (`mem_root`, depth 12, 4,096 x 32B slots),
//! - Active Plonky3 `DuplexChallenger` transcript commitment (`tr_hash`),
//! - Active Poseidon2-w24 leaf sponge commitment (`leaf24_hash`),
//! - Active quintic & base register file commitment (`regs_hash`),
//! - Monotone verification accumulator (`acc_ok`) and terminal halt flag (`halted`).
//!
//! Every atomic step maps directly to one of 6 specialized BitVM3 local transition circuits
//! (`StepKind`), reducing the worst-case one-time BitVM3 garbled footprint from 278.73 GiB
//! (18.705B gates) / 93.86 GiB (6.299B gates) to ~24 MiB (< 1 GiB target by ~40x!).

use p3_dft::Radix2DFTSmallBatch;
use p3_field::{BasedVectorSpace, Field, PrimeField32};
use p3_koala_bear::KoalaBear as KB;
use p3_merkle_tree::MerkleTreeMmcs;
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
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spartan_whir::{
    PoseidonChallenger, PoseidonProof, PoseidonProofKind,
    PoseidonTranscriptEvent, PoseidonVerifyingKey, QuinticExtension as EF, SoundnessAssumption,
    SparkLayoutKind, SparkPcsConfigs, SparkTableMetadata, WhirFoldingSchedule, WhirPcsConfig,
    engine::{poseidon_challenger, poseidon_merkle_compress, poseidon_merkle_hash},
    spark_fixed_audit_is_embedded,
};

use crate::{
    bitvm3::merkle_root_from_leaves,
    codec::{
        SpartanWhirVerifierSpec, TAG_NONE, TAG_QUERY_BASE, TAG_QUERY_EXTENSION, TAG_SOME,
        WhirFinalRoundSpec, WhirRoundSpec,
    },
    constants::{
        DIAG_16, DIAG_24, RC_16_EXTERNAL_FINAL, RC_16_EXTERNAL_INITIAL, RC_16_INTERNAL,
        RC_24_EXTERNAL_FINAL, RC_24_EXTERNAL_INITIAL, RC_24_INTERNAL,
    },
    poseidon::{MAX_SINGLE_SAMPLE_BITS, sampling_bits_threshold},
    spark_verifier::{
        FIXED_AUDIT_COLUMN_BITS, FIXED_VALUE_COLUMN_BITS, FramedSparkProofWords, LVSP_MAGIC,
        LVSP_VERSION, SPARK_OPENING_BRANCH_DOMAIN, SPARK_OPENING_BRANCH_END,
        SPARK_OPENING_BRANCH_MERGE, SparkReadGroupSpec, SparkReadRequestSpec,
        SparkTableMetadataSpec, SparkVerifierSpec,
    },
    verifier::WhirOpeningSpec,
};
use m14_circuit::field::{P, addp, mulp, subp};

pub const MEM_DEPTH: usize = 13;
pub const MEM_SLOTS: usize = 1 << MEM_DEPTH; // 8,192 x 32-byte slots = 256 KiB authenticated RAM
pub const SCRATCH_BASE: usize = 4096; // 0..4096 persistent, 4096..8192 reclaimed scratch
pub const PROOF_TAPE_DEPTH: usize = 16;
pub const PROOF_TAPE_CHUNKS: usize = 1 << PROOF_TAPE_DEPTH; // 65,536 x 8-word chunks = 524,288 words

// Domain tags (exact byte lengths matched in `trace_step_circuits.rs`)
pub const TAG_CKPT: &[u8; 21] = b"WHIR-TRACE-03/ckpt/v1";
pub const TAG_TR: &[u8; 19] = b"WHIR-TRACE-03/tr/v1";
pub const TAG_L24: &[u8; 20] = b"WHIR-TRACE-03/l24/v1";
pub const TAG_REGS: &[u8; 20] = b"WHIR-TRACE-03/reg/v1";

pub type QVal = [u32; 5];

// ---------------------------------------------------------------------------
// Compact Shared VK Loader & Real `spartan-whir` Proof Framer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize)]
pub struct CompactSparkVkJson {
    pub num_cons: usize,
    pub num_vars: usize,
    pub num_io: usize,
    pub domain_separator_bytes: Vec<u8>,
    pub pcs_config: WhirPcsConfig,
    pub spark_pcs_configs: SparkPcsConfigs,
    pub spark_table_metadata: SparkTableMetadata,
    pub fixed_value_root: [u32; 8],
    pub fixed_audit_root: Option<[u32; 8]>,
    pub full_vk_sha256: String,
    #[serde(default)]
    pub full_vk_bytes: Option<usize>,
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

pub fn whir_opening_spec_from_pcs_config(pcs_cfg: &WhirPcsConfig) -> WhirOpeningSpec {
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

impl CompactSparkVkJson {
    pub fn vk_sha256_bytes(&self) -> Result<[u8; 32], String> {
        let s = self.full_vk_sha256.trim();
        if s.len() != 64 {
            return Err(format!("invalid full_vk_sha256 length {}", s.len()));
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
                .map_err(|e| format!("bad hex in full_vk_sha256: {e}"))?;
        }
        Ok(out)
    }

    pub fn to_verifier_spec(&self, check_statement_digest: bool) -> SparkVerifierSpec {
        let meta = self.spark_table_metadata;
        let audit_embedded = spark_fixed_audit_is_embedded(
            meta.value_domain_size,
            meta.row_memory_size,
            meta.col_memory_size,
        );
        let ltag = match meta.layout {
            SparkLayoutKind::Joint => 0,
            SparkLayoutKind::SharedUnion => 1,
            SparkLayoutKind::PerMatrix => 2,
        };
        SparkVerifierSpec {
            num_cons: self.num_cons,
            num_vars: self.num_vars,
            num_io: self.num_io,
            spartan_domain_separator_bytes: self.domain_separator_bytes.clone(),
            spark_metadata: SparkTableMetadataSpec {
                row_memory_size: meta.row_memory_size,
                col_memory_size: meta.col_memory_size,
                value_domain_size: meta.value_domain_size,
                matrix_nnz_padded: meta.matrix_nnz_padded,
                layout_tag: ltag,
            },
            audit_embedded,
            fixed_value_root: self.fixed_value_root,
            fixed_audit_root: if audit_embedded {
                None
            } else {
                self.fixed_audit_root
            },
            witness_whir: whir_opening_spec_from_pcs_config(&self.pcs_config),
            fixed_value_whir: whir_opening_spec_from_pcs_config(
                &self.spark_pcs_configs.fixed_value,
            ),
            fixed_audit_whir: if audit_embedded {
                None
            } else {
                Some(whir_opening_spec_from_pcs_config(
                    &self.spark_pcs_configs.fixed_audit,
                ))
            },
            read_groups: read_group_specs(&self.spark_pcs_configs.read),
            check_statement_digest,
        }
    }
}

/// Decode `bincode`-serialized `Vec<KB>` public inputs, returning canonical `u32` elements and
/// checking that every value is strictly `< P`.
pub fn decode_bincode_public_inputs_u32(bytes: &[u8]) -> Result<Vec<u32>, String> {
    let fes: Vec<KB> =
        bincode::deserialize(bytes).map_err(|e| format!("public_inputs bincode: {e}"))?;
    let mut out = Vec::with_capacity(fes.len());
    for fe in fes {
        let v = fe.as_canonical_u32();
        if v >= P {
            return Err(format!("non-canonical public input {v}"));
        }
        out.push(v);
    }
    Ok(out)
}

/// Decode `bincode`-serialized `Vec<KB>` byte-encoded public inputs into `Vec<u8>` (each field
/// element must be in `0..=255`).
pub fn decode_bincode_public_inputs_u8(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let vals = decode_bincode_public_inputs_u32(bytes)?;
    let mut out = Vec::with_capacity(vals.len());
    for v in vals {
        if v > 255 {
            return Err(format!("public byte out of u8 range: {v}"));
        }
        out.push(v as u8);
    }
    Ok(out)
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
) -> Result<(), String> {
    if sc.polynomial_evaluations.len() != expected_rounds {
        return Err(format!(
            "sumcheck rounds {} != expected {expected_rounds}",
            sc.polynomial_evaluations.len()
        ));
    }
    out.push(expected_rounds as u32);
    for [c0, cinf] in &sc.polynomial_evaluations {
        push_ef(out, c0);
        push_ef(out, cinf);
    }
    let pow_len = if pow_bits > 0 { expected_rounds } else { 0 };
    if sc.pow_witnesses.len() != pow_len {
        return Err(format!(
            "sumcheck pow_witnesses {} != expected {pow_len}",
            sc.pow_witnesses.len()
        ));
    }
    out.push(pow_len as u32);
    for &w in &sc.pow_witnesses {
        out.push(w.as_canonical_u32());
    }
    Ok(())
}

fn push_whir_openings(
    out: &mut Vec<u32>,
    raw_sibs_total: &mut usize,
    openings: &QueryOpenings<KB, EF, p3_merkle_tree::PrunedMerklePaths<KB, 8>>,
    is_base: bool,
    target_queries: usize,
    row_width: usize,
    max_pruned_siblings: usize,
) -> Result<(), String> {
    match openings {
        QueryOpenings::Base(SharedProofOpening { rows, proof }) => {
            if !is_base || rows.len() != target_queries {
                return Err("base query opening shape mismatch".into());
            }
            out.push(TAG_QUERY_BASE);
            out.push(target_queries as u32);
            for row in rows {
                if row.len() != row_width {
                    return Err("base row width mismatch".into());
                }
                out.push(row_width as u32);
                for &v in row {
                    out.push(v.as_canonical_u32());
                }
            }
            let sc = proof.sibling_hashes.len();
            if sc > max_pruned_siblings {
                return Err(format!("pruned siblings {sc} > max {max_pruned_siblings}"));
            }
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
            if is_base || rows.len() != target_queries {
                return Err("ext query opening shape mismatch".into());
            }
            out.push(TAG_QUERY_EXTENSION);
            out.push(target_queries as u32);
            for row in rows {
                if row.len() != row_width {
                    return Err("ext row width mismatch".into());
                }
                out.push(row_width as u32);
                for v in row {
                    push_ef(out, v);
                }
            }
            let sc = proof.sibling_hashes.len();
            if sc > max_pruned_siblings {
                return Err(format!("pruned siblings {sc} > max {max_pruned_siblings}"));
            }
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
    Ok(())
}

fn push_whir_proof<MT>(
    out: &mut Vec<u32>,
    raw_sibs_total: &mut usize,
    spec: &WhirOpeningSpec,
    proof: &WhirProof<KB, EF, MT>,
) -> Result<(), String>
where
    MT: p3_commit::Mmcs<
            KB,
            Commitment = p3_merkle_tree::MerkleCap<KB, [KB; 8]>,
            MultiProof = p3_merkle_tree::PrunedMerklePaths<KB, 8>,
        >,
{
    if proof.initial_ood_answers.len() != spec.commitment_ood_samples {
        return Err("initial_ood_answers length mismatch".into());
    }
    out.push(spec.commitment_ood_samples as u32);
    for a in &proof.initial_ood_answers {
        push_ef(out, a);
    }
    push_whir_sumcheck(
        out,
        &proof.initial_sumcheck,
        spec.initial_folding_factor,
        spec.starting_folding_pow_bits,
    )?;
    if proof.rounds.len() != spec.rounds.len() {
        return Err("whir rounds length mismatch".into());
    }
    out.push(spec.rounds.len() as u32);
    for (idx, (rspec, rp)) in spec.rounds.iter().zip(proof.rounds.iter()).enumerate() {
        let comm = rp.commitment.as_ref().ok_or("missing round commitment")?;
        let roots = comm.clone().into_roots();
        if roots.len() != 1 {
            return Err("expected cap_height=0 (1 root)".into());
        }
        out.push(TAG_SOME);
        out.push(1);
        push_root(out, &roots[0]);
        if rp.ood_answers.len() != rspec.ood_samples {
            return Err("round ood_answers length mismatch".into());
        }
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
        )?;
        push_whir_sumcheck(
            out,
            &rp.sumcheck,
            rspec.next_folding_factor,
            rspec.folding_pow_bits,
        )?;
    }
    let fr = &spec.final_round;
    let fpoly = proof
        .final_poly
        .as_ref()
        .ok_or("missing final_poly")?
        .as_slice();
    if fpoly.len() != fr.final_poly_len() {
        return Err("final_poly length mismatch".into());
    }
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
    )?;
    if fr.final_sumcheck_rounds == 0 {
        if proof.final_sumcheck.is_some() {
            return Err("unexpected final_sumcheck".into());
        }
        out.push(TAG_NONE);
    } else {
        let fsc = proof
            .final_sumcheck
            .as_ref()
            .ok_or("missing final_sumcheck")?;
        out.push(TAG_SOME);
        push_whir_sumcheck(out, fsc, fr.final_sumcheck_rounds, fr.final_folding_pow_bits)?;
    }
    Ok(())
}

/// Fail-closed canonical framing of a real `spartan_whir::PoseidonProof<EF>` + public inputs
/// into `FramedSparkProofWords` ready for both monolithic circuits and `SparkTraceVm`.
pub fn frame_poseidon_spark_proof(
    spec: &SparkVerifierSpec,
    public_inputs: &[u32],
    poseidon_proof: &PoseidonProof<EF>,
) -> Result<FramedSparkProofWords, String> {
    let PoseidonProofKind::Spark(proof) = &poseidon_proof.proof else {
        return Err("expected PoseidonProofKind::Spark".into());
    };
    let w_roots = poseidon_proof.instance.witness_commitment.clone().into_roots();
    if w_roots.len() != 1 {
        return Err("expected 1 witness commitment root".into());
    }
    let witness_commitment = &w_roots[0];

    let mut out = Vec::with_capacity(spec.total_framed_proof_words());
    let mut raw_sibs_total = 0usize;

    out.extend_from_slice(&LVSP_MAGIC);
    out.push(LVSP_VERSION);

    if public_inputs.len() != spec.num_io {
        return Err(format!(
            "public_inputs len {} != spec.num_io {}",
            public_inputs.len(),
            spec.num_io
        ));
    }
    for &pi in public_inputs {
        if pi >= P {
            return Err(format!("non-canonical public input {pi}"));
        }
        out.push(pi);
    }
    push_root(&mut out, witness_commitment);

    if proof.outer_sumcheck.rounds.len() != spec.num_rounds_x() {
        return Err("outer_sumcheck rounds mismatch".into());
    }
    for r in &proof.outer_sumcheck.rounds {
        for v in &r.0 {
            push_ef(&mut out, v);
        }
    }
    push_ef(&mut out, &proof.outer_claims.0);
    push_ef(&mut out, &proof.outer_claims.1);
    push_ef(&mut out, &proof.outer_claims.2);
    if proof.inner_sumcheck.rounds.len() != spec.num_rounds_y() {
        return Err("inner_sumcheck rounds mismatch".into());
    }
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
    if sp.proof_ops.dotproduct_claims.len() != 6 {
        return Err("dotproduct_claims len != 6".into());
    }
    for v in &sp.proof_ops.dotproduct_claims {
        push_ef(&mut out, v);
    }

    let ops_l = spec.ops_layer_count();
    if sp.proof_ops.layers.len() != ops_l {
        return Err("ops layers length mismatch".into());
    }
    for (l, layer) in sp.proof_ops.layers.iter().enumerate() {
        if layer.rounds.len() != l {
            return Err("ops layer rounds mismatch".into());
        }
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
            if layer.dotproduct_left_evals.len() != 6
                || layer.dotproduct_right_evals.len() != 6
                || layer.dotproduct_weight_evals.len() != 6
            {
                return Err("ops final dotproduct evals mismatch".into());
            }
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
    if sp.proof_mem.layers.len() != mem_l {
        return Err("mem layers length mismatch".into());
    }
    for (l, layer) in sp.proof_mem.layers.iter().enumerate() {
        if layer.rounds.len() != l {
            return Err("mem layer rounds mismatch".into());
        }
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
    let fv_roots = fo.value_commitment.clone().into_roots();
    if fv_roots.len() != 1 {
        return Err("fixed value roots len != 1".into());
    }
    push_root(&mut out, &fv_roots[0]);
    if !spec.audit_embedded {
        let ac = fo
            .audit_commitment
            .as_ref()
            .ok_or("missing fixed audit commitment")?;
        let fa_roots = ac.clone().into_roots();
        if fa_roots.len() != 1 {
            return Err("fixed audit roots len != 1".into());
        }
        push_root(&mut out, &fa_roots[0]);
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
    push_whir_proof(
        &mut out,
        &mut raw_sibs_total,
        &spec.fixed_value_whir,
        &fo.value_proof,
    )?;
    if let Some(aud_spec) = &spec.fixed_audit_whir {
        let aud_proof = fo.audit_proof.as_ref().ok_or("missing fixed audit proof")?;
        push_whir_proof(&mut out, &mut raw_sibs_total, aud_spec, aud_proof)?;
    }

    let ro = &proof.spark_read_openings;
    if ro.groups.len() != spec.read_groups.len() {
        return Err("read groups len mismatch".into());
    }
    for (gspec, gproof) in spec.read_groups.iter().zip(ro.groups.iter()) {
        let g_roots = gproof.commitment.clone().into_roots();
        if g_roots.len() != 1 {
            return Err("read group commitment roots != 1".into());
        }
        push_root(&mut out, &g_roots[0]);
        if gproof.evals.len() != gspec.requests.len() {
            return Err("read group eval batches mismatch".into());
        }
        for (req, batch) in gspec.requests.iter().zip(gproof.evals.iter()) {
            if batch.len() != req.columns.len() {
                return Err("read group batch eval count mismatch".into());
            }
            for v in batch {
                push_ef(&mut out, v);
            }
        }
        push_whir_proof(&mut out, &mut raw_sibs_total, &gspec.whir, &gproof.proof)?;
    }

    push_whir_proof(
        &mut out,
        &mut raw_sibs_total,
        &spec.witness_whir,
        &proof.pcs_proof,
    )?;

    if out.len() != spec.total_framed_proof_words() {
        return Err(format!(
            "framed words {} != spec.total_framed_proof_words {}",
            out.len(),
            spec.total_framed_proof_words()
        ));
    }
    let raw_word_len = (spec.fixed_word_count() + raw_sibs_total * 8) as u32;
    Ok(FramedSparkProofWords {
        words: out,
        raw_word_len,
    })
}

/// Independently verify raw `spark_proof.bin` + `public_inputs.bin` using an authenticated
/// full `spartan_whir::PoseidonVerifyingKey<EF>` pinned to `expected_vk_sha256`.
pub fn verify_with_pinned_full_vk(
    vk_bytes: &[u8],
    expected_vk_sha256: &[u8; 32],
    proof_bytes: &[u8],
    public_inputs_bytes: &[u8],
) -> Result<bool, String> {
    let got_vk_sha: [u8; 32] = Sha256::digest(vk_bytes).into();
    if &got_vk_sha != expected_vk_sha256 {
        return Err("vk_sha256 mismatch".into());
    }
    let mut vk: PoseidonVerifyingKey<EF> =
        bincode::deserialize(vk_bytes).map_err(|e| format!("vk bincode: {e}"))?;
    vk.authenticate()
        .map_err(|e| format!("vk.authenticate failed: {e:?}"))?;
    let proof: PoseidonProof<EF> =
        bincode::deserialize(proof_bytes).map_err(|e| format!("proof bincode: {e}"))?;
    let pub_fes: Vec<KB> =
        bincode::deserialize(public_inputs_bytes).map_err(|e| format!("pub bincode: {e}"))?;
    Ok(vk.verify(&pub_fes, &proof).is_ok())
}

// ---------------------------------------------------------------------------
// Exact Native KoalaBear, Quintic, and Poseidon2 (w16/w24) Primitives
// ---------------------------------------------------------------------------

#[inline]
pub fn powp(mut base: u32, mut exp: u32) -> u32 {
    let mut acc = 1u32;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = mulp(acc, base);
        }
        base = mulp(base, base);
        exp >>= 1;
    }
    acc
}

#[inline]
pub fn q_zero() -> QVal {
    [0; 5]
}

#[inline]
pub fn q_one() -> QVal {
    [1, 0, 0, 0, 0]
}

#[inline]
pub fn q_scalar(x: u32) -> QVal {
    [x % P, 0, 0, 0, 0]
}

#[inline]
pub fn q_add(a: &QVal, b: &QVal) -> QVal {
    std::array::from_fn(|i| addp(a[i], b[i]))
}

#[inline]
pub fn q_sub(a: &QVal, b: &QVal) -> QVal {
    std::array::from_fn(|i| subp(a[i], b[i]))
}

#[inline]
pub fn q_mul_base(a: &QVal, s: u32) -> QVal {
    std::array::from_fn(|i| mulp(a[i], s))
}

#[inline]
pub fn q_mul_x(a: &QVal) -> QVal {
    [a[4], a[0], subp(a[1], a[4]), a[2], a[3]]
}

/// Exact QuinticTrinomial (`X^5 + X^2 - 1`) multiplication over KoalaBear.
pub fn q_mul(a: &QVal, b: &QVal) -> QVal {
    let mut p = [0u32; 9];
    for i in 0..5 {
        for j in 0..5 {
            p[i + j] = addp(p[i + j], mulp(a[i], b[j]));
        }
    }
    // X^5 = 1 - X^2, X^6 = X - X^3, X^7 = X^2 - X^4, X^8 = X^3 - (1 - X^2) = X^3 + X^2 - 1
    let c0 = subp(addp(p[0], p[5]), p[8]);
    let c1 = addp(p[1], p[6]);
    let c2 = addp(subp(addp(p[2], p[7]), p[5]), p[8]);
    let c3 = addp(subp(p[3], p[6]), p[8]);
    let c4 = subp(p[4], p[7]);
    [c0, c1, c2, c3, c4]
}

#[inline]
pub fn q_square(a: &QVal) -> QVal {
    q_mul(a, a)
}

#[inline]
fn inv2_p() -> u32 {
    (P + 1) / 2
}

#[inline]
fn inv6_p() -> u32 {
    // 6^{-1} mod P (P = 2130706433 ≡ 5 mod 6 -> (5*P + 1)/6? Let's compute exact via Fermat)
    powp(6, P - 2)
}

/// Exact Spartan compact sumcheck interpolation matching `sumcheck::spartan` (`[h(0), h(2)]` or `[h(0), h(2), h(3)]`).
pub fn spartan_sumcheck_step(claim: &QVal, h: &[QVal], x: &QVal) -> QVal {
    assert!(h.len() == 2 || h.len() == 3);
    let h1 = q_sub(claim, &h[0]);
    let d1 = q_sub(&h1, &h[0]);
    let h21 = q_sub(&h[1], &h1);
    let d2 = q_sub(&h21, &d1);
    let xm1 = q_sub(x, &q_scalar(1));
    let f2 = q_mul(x, &xm1);
    let a = q_mul(&d1, x);
    let b = q_mul_base(&q_mul(&d2, &f2), inv2_p());
    let mut v = q_add(&q_add(&h[0], &a), &b);
    if h.len() == 3 {
        let h32 = q_sub(&h[2], &h[1]);
        let d3 = q_sub(&q_sub(&h32, &h21), &d2);
        let xm2 = q_sub(x, &q_scalar(2));
        let f3 = q_mul(&f2, &xm2);
        let t = q_mul_base(&q_mul(&d3, &f3), inv6_p());
        v = q_add(&v, &t);
    }
    v
}

/// Exact WHIR compact quadratic sumcheck interpolation matching `sumcheck::whir`:
/// Given `(h(0) = c0, h(inf) = c2)` and `claim = h(0) + h(1)`: `c1 = claim - 2*c0 - c2`.
pub fn whir_sumcheck_step(claim: &QVal, c0: &QVal, c2: &QVal, r: &QVal) -> QVal {
    let _ = (inv2_p, inv6_p);
    let two_c0 = q_add(c0, c0);
    let c1 = q_sub(&q_sub(claim, &two_c0), c2);
    let a = q_add(&q_mul(c2, r), &c1);
    q_add(&q_mul(&a, r), c0)
}

#[inline]
fn cube_p(x: u32) -> u32 {
    mulp(mulp(x, x), x)
}

fn p2_external_linear(s: &mut [u32]) {
    let mat = [[2u32, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]];
    for blk in s.chunks_exact_mut(4) {
        let old = [blk[0], blk[1], blk[2], blk[3]];
        for i in 0..4 {
            let mut acc = 0u32;
            for j in 0..4 {
                acc = addp(acc, mulp(old[j], mat[i][j]));
            }
            blk[i] = acc;
        }
    }
    let mut sums = [0u32; 4];
    for i in 0..s.len() {
        sums[i % 4] = addp(sums[i % 4], s[i]);
    }
    for i in 0..s.len() {
        s[i] = addp(s[i], sums[i % 4]);
    }
}

pub fn poseidon2_permute_16(s: &mut [u32; 16]) {
    p2_external_linear(s);
    for row in RC_16_EXTERNAL_INITIAL.chunks_exact(16) {
        for i in 0..16 {
            s[i] = cube_p(addp(s[i], row[i]));
        }
        p2_external_linear(s);
    }
    for &rc in &RC_16_INTERNAL {
        s[0] = cube_p(addp(s[0], rc));
        let mut sum = 0u32;
        for &v in s.iter() {
            sum = addp(sum, v);
        }
        for i in 0..16 {
            s[i] = addp(sum, mulp(s[i], DIAG_16[i]));
        }
    }
    for row in RC_16_EXTERNAL_FINAL.chunks_exact(16) {
        for i in 0..16 {
            s[i] = cube_p(addp(s[i], row[i]));
        }
        p2_external_linear(s);
    }
}

pub fn poseidon2_permute_24(s: &mut [u32; 24]) {
    p2_external_linear(s);
    for row in RC_24_EXTERNAL_INITIAL.chunks_exact(24) {
        for i in 0..24 {
            s[i] = cube_p(addp(s[i], row[i]));
        }
        p2_external_linear(s);
    }
    for &rc in &RC_24_INTERNAL {
        s[0] = cube_p(addp(s[0], rc));
        let mut sum = 0u32;
        for &v in s.iter() {
            sum = addp(sum, v);
        }
        for i in 0..24 {
            s[i] = addp(sum, mulp(s[i], DIAG_24[i]));
        }
    }
    for row in RC_24_EXTERNAL_FINAL.chunks_exact(24) {
        for i in 0..24 {
            s[i] = cube_p(addp(s[i], row[i]));
        }
        p2_external_linear(s);
    }
}

pub fn poseidon2_compress_16(a: &[u32; 8], b: &[u32; 8]) -> [u32; 8] {
    let mut s = [0u32; 16];
    s[..8].copy_from_slice(a);
    s[8..16].copy_from_slice(b);
    poseidon2_permute_16(&mut s);
    s[..8].try_into().unwrap()
}

// ---------------------------------------------------------------------------
// Authenticated SHA-256 Incremental Memory & Proof-Tape Merkle Trees
// ---------------------------------------------------------------------------

#[inline]
pub fn sha256_merkle_node_native(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

#[inline]
pub fn hash_mem_slot(addr: u32, words: &[u32; 8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00u8]);
    h.update(addr.to_le_bytes());
    for &w in words {
        h.update(w.to_le_bytes());
    }
    h.finalize().into()
}

#[inline]
pub fn hash_proof_chunk(chunk_idx: u32, words: &[u32; 8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x02u8]);
    h.update(chunk_idx.to_le_bytes());
    for &w in words {
        h.update(w.to_le_bytes());
    }
    h.finalize().into()
}

pub fn verify_sha256_merkle_path<const D: usize>(
    leaf: [u8; 32],
    idx: usize,
    siblings: &[[u8; 32]; D],
    expected_root: [u8; 32],
) -> bool {
    let mut cur = leaf;
    let mut i = idx;
    for sib in siblings {
        cur = if (i & 1) == 0 {
            sha256_merkle_node_native(&cur, sib)
        } else {
            sha256_merkle_node_native(sib, &cur)
        };
        i >>= 1;
    }
    cur == expected_root
}

/// Depth-12 authenticated VM memory (`4,096 x [u32; 8]`) with `O(log M)` incremental root updates.
#[derive(Clone)]
pub struct AuthenticatedMemory {
    slots: Vec<[u32; 8]>,
    /// Binary heap layout: index `1` is root, `MEM_SLOTS .. 2*MEM_SLOTS` are leaves.
    nodes: Vec<[u8; 32]>,
}

impl AuthenticatedMemory {
    pub fn new() -> Self {
        let slots = vec![[0u32; 8]; MEM_SLOTS];
        let mut nodes = vec![[0u8; 32]; 2 * MEM_SLOTS];
        for i in 0..MEM_SLOTS {
            nodes[MEM_SLOTS + i] = hash_mem_slot(i as u32, &[0u32; 8]);
        }
        for i in (1..MEM_SLOTS).rev() {
            nodes[i] = sha256_merkle_node_native(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        Self { slots, nodes }
    }

    pub fn root(&self) -> [u8; 32] {
        self.nodes[1]
    }

    pub fn read(&self, addr: usize) -> [u32; 8] {
        self.slots[addr]
    }

    pub fn merkle_path(&self, addr: usize) -> [[u8; 32]; MEM_DEPTH] {
        let mut path = [[0u8; 32]; MEM_DEPTH];
        let mut idx = MEM_SLOTS + addr;
        for level in 0..MEM_DEPTH {
            path[level] = self.nodes[idx ^ 1];
            idx >>= 1;
        }
        path
    }

    pub fn write(&mut self, addr: usize, val: [u32; 8]) -> ([u32; 8], [[u8; 32]; MEM_DEPTH]) {
        let old = self.slots[addr];
        let path = self.merkle_path(addr);
        self.slots[addr] = val;
        let mut idx = MEM_SLOTS + addr;
        self.nodes[idx] = hash_mem_slot(addr as u32, &val);
        idx >>= 1;
        while idx >= 1 {
            self.nodes[idx] = sha256_merkle_node_native(&self.nodes[2 * idx], &self.nodes[2 * idx + 1]);
            idx >>= 1;
        }
        (old, path)
    }
}

impl Default for AuthenticatedMemory {
    fn default() -> Self {
        Self::new()
    }
}

/// Depth-16 read-only SHA-256 Merkle tree committing to the canonical framed proof tape (`8`-word chunks).
#[derive(Clone)]
pub struct ProofTapeTree {
    pub raw_word_len: u32,
    pub total_words: usize,
    chunks: Vec<[u32; 8]>,
    nodes: Vec<[u8; 32]>,
}

impl ProofTapeTree {
    pub fn from_framed(framed: &FramedSparkProofWords) -> Self {
        assert!(framed.words.len() <= PROOF_TAPE_CHUNKS * 8);
        let mut chunks = vec![[0u32; 8]; PROOF_TAPE_CHUNKS];
        for (ci, slice) in framed.words.chunks(8).enumerate() {
            for (j, &w) in slice.iter().enumerate() {
                chunks[ci][j] = w;
            }
        }
        let mut nodes = vec![[0u8; 32]; 2 * PROOF_TAPE_CHUNKS];
        // Optimization: zero-padded suffix chunks differ only by chunk_idx, still super fast (<25 ms)
        for ci in 0..PROOF_TAPE_CHUNKS {
            nodes[PROOF_TAPE_CHUNKS + ci] = hash_proof_chunk(ci as u32, &chunks[ci]);
        }
        for i in (1..PROOF_TAPE_CHUNKS).rev() {
            nodes[i] = sha256_merkle_node_native(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        Self {
            raw_word_len: framed.raw_word_len,
            total_words: framed.words.len(),
            chunks,
            nodes,
        }
    }

    pub fn root(&self) -> [u8; 32] {
        self.nodes[1]
    }

    pub fn word(&self, idx: usize) -> u32 {
        self.chunks[idx / 8][idx % 8]
    }

    pub fn chunk(&self, chunk_idx: usize) -> [u32; 8] {
        self.chunks[chunk_idx]
    }

    pub fn merkle_path(&self, chunk_idx: usize) -> [[u8; 32]; PROOF_TAPE_DEPTH] {
        let mut path = [[0u8; 32]; PROOF_TAPE_DEPTH];
        let mut idx = PROOF_TAPE_CHUNKS + chunk_idx;
        for level in 0..PROOF_TAPE_DEPTH {
            path[level] = self.nodes[idx ^ 1];
            idx >>= 1;
        }
        path
    }
}

// ---------------------------------------------------------------------------
// Canonical VM State, 2-Level Checkpoint Header, and 6 Specialized Step Kinds
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeDuplexState {
    pub sponge: [u32; 16],
    pub input_buf: [u32; 8],
    pub output_buf: [u32; 8],
    pub input_len: u8,
    pub output_len: u8,
}

impl Default for NativeDuplexState {
    fn default() -> Self {
        Self {
            sponge: [0; 16],
            input_buf: [0; 8],
            output_buf: [0; 8],
            input_len: 0,
            output_len: 0,
        }
    }
}

impl NativeDuplexState {
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(TAG_TR);
        for &w in &self.sponge {
            h.update(w.to_le_bytes());
        }
        for &w in &self.input_buf {
            h.update(w.to_le_bytes());
        }
        for &w in &self.output_buf {
            h.update(w.to_le_bytes());
        }
        h.update([self.input_len, self.output_len]);
        h.finalize().into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmRegs {
    pub q: [QVal; 4],
    pub u: [u32; 8],
}

impl Default for VmRegs {
    fn default() -> Self {
        Self {
            q: [[0; 5]; 4],
            u: [0; 8],
        }
    }
}

impl VmRegs {
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(TAG_REGS);
        for qv in &self.q {
            for &w in qv {
                h.update(w.to_le_bytes());
            }
        }
        for &w in &self.u {
            h.update(w.to_le_bytes());
        }
        h.finalize().into()
    }
}

pub fn hash_leaf24(state: &[u32; 24]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TAG_L24);
    for &w in state {
        h.update(w.to_le_bytes());
    }
    h.finalize().into()
}

pub fn compute_statement_vk_root(
    vk_sha256: &[u8; 32],
    public_inputs: &[u32],
    fixed_value_root: &[u32; 8],
    fixed_audit_root: Option<&[u32; 8]>,
    raw_word_len: u32,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"WHIR-TRACE-03/stmt-vk/v1");
    h.update(vk_sha256);
    h.update((public_inputs.len() as u32).to_le_bytes());
    for &pi in public_inputs {
        h.update(pi.to_le_bytes());
    }
    for &w in fixed_value_root {
        h.update(w.to_le_bytes());
    }
    if let Some(ar) = fixed_audit_root {
        h.update([1u8]);
        for &w in ar {
            h.update(w.to_le_bytes());
        }
    } else {
        h.update([0u8]);
    }
    h.update(raw_word_len.to_le_bytes());
    h.finalize().into()
}

/// Top-level 224-byte (`4` SHA-256 blocks) canonical VM checkpoint header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmCheckpointHeader {
    pub pc: u32,
    pub proof_cursor: u32,
    pub acc_ok: bool,
    pub halted: bool,
    pub proof_tape_root: [u8; 32],
    pub statement_vk_root: [u8; 32],
    pub mem_root: [u8; 32],
    pub tr_hash: [u8; 32],
    pub leaf24_hash: [u8; 32],
    pub regs_hash: [u8; 32],
}

impl VmCheckpointHeader {
    pub fn state_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(TAG_CKPT);
        h.update(self.pc.to_le_bytes());
        h.update(self.proof_cursor.to_le_bytes());
        h.update([u8::from(self.acc_ok), u8::from(self.halted), 0u8]);
        h.update(self.proof_tape_root);
        h.update(self.statement_vk_root);
        h.update(self.mem_root);
        h.update(self.tr_hash);
        h.update(self.leaf24_hash);
        h.update(self.regs_hash);
        h.finalize().into()
    }
}

/// The 6 specialized local transition circuit classes covering 100% of SPARK verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum StepKind {
    Poseidon2W16 = 0,
    Poseidon2W24 = 1,
    QuinticArith = 2,
    WhirFold = 3,
    MerkleOpening = 4,
    MemAndTranscript = 5,
}

impl StepKind {
    pub const ALL: [StepKind; 6] = [
        StepKind::Poseidon2W16,
        StepKind::Poseidon2W24,
        StepKind::QuinticArith,
        StepKind::WhirFold,
        StepKind::MerkleOpening,
        StepKind::MemAndTranscript,
    ];

    pub fn name(self) -> &'static str {
        match self {
            StepKind::Poseidon2W16 => "poseidon2_w16_duplex",
            StepKind::Poseidon2W24 => "poseidon2_w24_leaf_sponge",
            StepKind::QuinticArith => "quintic_arith_and_sumcheck",
            StepKind::WhirFold => "whir_fold_and_domain_pow",
            StepKind::MerkleOpening => "merkle_opening_compress",
            StepKind::MemAndTranscript => "mem_access_and_transcript",
        }
    }
}

// Sub-opcodes for multi-op specialized circuits
pub const QA_ADD: u8 = 0; // q0' = q0 + q1
pub const QA_SUB: u8 = 1; // q0' = q0 - q1
pub const QA_MUL: u8 = 2; // q0' = q0 * q1
pub const QA_SQUARE: u8 = 3; // q0' = q0^2
pub const QA_MUL_BASE: u8 = 4; // q0' = q0 * u0
pub const QA_MUL_X: u8 = 5; // q0' = X * q0
pub const QA_EQ_ASSERT: u8 = 6; // acc_ok' = acc_ok & (q0 == q1)
pub const QA_SPARTAN_CUBIC: u8 = 7; // q0' = spartan_cubic(q0, [q1, q2, q3], r_ext)
pub const QA_SPARTAN_QUAD: u8 = 8; // q0' = spartan_quad(q0, [q1, q2], q3)
pub const QA_WHIR_QUAD: u8 = 9; // q0' = whir_quad(q0, q1, q2, q3)

pub const WF_FOLD_QUINTIC: u8 = 0; // q0' = q0 + q2 * (q1 - q0)
pub const WF_FOLD_BASE: u8 = 1; // q0' = [u0,0,0,0,0] + q2 * (u1 - u0)
pub const WF_POW_BASE: u8 = 2; // u0' = u1^u2 mod P (bit-length <= 24)
pub const WF_HORNER_BASE: u8 = 3; // q0' = q0 * u0 + q1

pub const MT_PROOF_READ_WORD: u8 = 0; // reads proof_tape[proof_cursor], checks < P, loads into u0, proof_cursor += 1
pub const MT_MEM_LOAD: u8 = 1; // authenticates mem[addr] -> u[0..8]
pub const MT_MEM_STORE: u8 = 2; // authenticates mem[addr] <- u[0..8] updating mem_root
pub const MT_TR_OBSERVE_U0: u8 = 3; // tr.input_buf[tr.input_len++] = u0; output_len = 0
pub const MT_TR_SQUEEZE_U0: u8 = 4; // u0 = tr.output_buf[--tr.output_len]
pub const MT_TR_POW_CHECK: u8 = 5; // acc_ok' = acc_ok & ((u0 & ((1 << pow_bits) - 1)) == 0)
pub const MT_ASSERT_U_EQ: u8 = 6; // acc_ok' = acc_ok & (u[0..count] == expected[0..count])
pub const MT_HALT_ACCEPT: u8 = 7; // acc_ok' = acc_ok & (proof_cursor == expected_len); halted' = true
pub const MT_SET_CONST_U0: u8 = 8; // u[0] = imm_u32 (VK-static immediate constant < P)
pub const MT_REG_ROUTE: u8 = 9; // deterministic register routing between u[0..8] and q[0..4]
pub const MT_TR_SLOT_IO: u8 = 10; // save/load 8-word chunk between duplex transcript and u[0..8]

// MT_REG_ROUTE mode encodings packed in `imm_u32 = mode | (a << 8) | (b << 16)`:
pub const RR_U_TO_U: u8 = 0; // u[a] = u[b]
pub const RR_U0_TO_Q_COORD: u8 = 1; // q[a][b] = u[0]
pub const RR_Q_COORD_TO_U0: u8 = 2; // u[0] = q[a][b]
pub const RR_Q_TO_Q: u8 = 3; // q[a] = q[b]
pub const RR_U_TO_Q: u8 = 4; // q[a] = u[0..5]
pub const RR_Q_TO_U: u8 = 5; // u[0..5] = q[a]; u[5..8] = 0
pub const RR_CONST_TO_Q: u8 = 6; // q[a] = [expected_u[0], 0, 0, 0, 0]
pub const RR_ZERO_U: u8 = 7; // u = [0; 8]

#[inline]
pub const fn pack_reg_route(mode: u8, a: u8, b: u8) -> u32 {
    (mode as u32) | ((a as u32) << 8) | ((b as u32) << 16)
}

#[inline]
pub const fn pack_tr_slot_io(part: u8, load_from_u: bool) -> u32 {
    (part as u32) | ((load_from_u as u32) << 4)
}

/// Complete self-contained local witness proving a single VM transition `prev -> next`.
/// Directly consumed by both `verify_step_native` and the 6 BitVM3 circuits in `trace_step_circuits.rs`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StepWitness {
    pub step_index: u32,
    pub kind: StepKind,
    pub sub_op: u8,
    pub prev: VmCheckpointHeader,
    pub next: VmCheckpointHeader,
    pub payload: StepPayload,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum StepPayload {
    Poseidon2W16 {
        prev_tr: NativeDuplexState,
        next_tr: NativeDuplexState,
    },
    Poseidon2W24 {
        prev_leaf24: [u32; 24],
        next_leaf24: [u32; 24],
        /// Up to 16 KoalaBear words authenticated via two VM memory slots `mem[addr_lo]`, `mem[addr_hi]`.
        slot_lo: [u32; 8],
        slot_hi: [u32; 8],
        addr_lo: u32,
        addr_hi: u32,
        path_lo: [[u8; 32]; MEM_DEPTH],
        path_hi: [[u8; 32]; MEM_DEPTH],
        absorb_len: u8,
        /// If true, resets `prev_leaf24` to all zeros before absorbing (new leaf start).
        reset_before: bool,
        /// If true, copies output digest `next_leaf24[0..8]` into `next_regs.u[0..8]`.
        write_digest_to_u: bool,
        prev_regs: VmRegs,
        next_regs: VmRegs,
    },
    QuinticArith {
        prev_regs: VmRegs,
        next_regs: VmRegs,
        /// Optional extra quintic operand (used as challenge `r` for `QA_SPARTAN_CUBIC`).
        aux_q: QVal,
    },
    WhirFold {
        prev_regs: VmRegs,
        next_regs: VmRegs,
        /// Bit width for `WF_POW_BASE` (`<= 24`).
        exp_bits: u8,
    },
    MerkleOpening {
        prev_regs: VmRegs,
        next_regs: VmRegs,
        /// Current node digest (`prev_regs.u[0..8]`) and sibling digest (`sibling_digest`).
        sibling_digest: [u32; 8],
        /// Node index bit (`0` => cur is left, `1` => cur is right).
        is_right_child: bool,
        /// Authenticate `sibling_digest` at `mem_addr` in `mem_root`!
        mem_addr: u32,
        mem_path: [[u8; 32]; MEM_DEPTH],
        /// If true, check `parent_digest == expected_root` and AND into `acc_ok`.
        check_root: bool,
        expected_root: [u32; 8],
    },
    MemAndTranscript {
        prev_regs: VmRegs,
        next_regs: VmRegs,
        prev_tr: NativeDuplexState,
        next_tr: NativeDuplexState,
        /// Memory slot address & Merkle path (`MT_MEM_LOAD` / `MT_MEM_STORE`).
        mem_addr: u32,
        mem_old_slot: [u32; 8],
        mem_path: [[u8; 32]; MEM_DEPTH],
        /// Proof tape chunk & path (`MT_PROOF_READ_WORD`).
        proof_chunk: [u32; 8],
        proof_path: [[u8; 32]; PROOF_TAPE_DEPTH],
        /// Auxiliary immediate parameter (`pow_bits`, `expected_raw_word_len`, `count`, or route/const).
        imm_u32: u32,
        /// Expected words for `MT_ASSERT_U_EQ` or scalar constant for `RR_CONST_TO_Q`.
        expected_u: [u32; 8],
    },
}

/// Pure, self-contained local verifier for ANY single `StepWitness` (mirrors the 6 BitVM3
/// Boolean circuits in `trace_step_circuits.rs` equation-for-equation).
pub fn verify_step_native(w: &StepWitness) -> bool {
    if w.prev.halted || w.next.pc != w.prev.pc.wrapping_add(1) {
        return false;
    }
    if w.next.proof_tape_root != w.prev.proof_tape_root
        || w.next.statement_vk_root != w.prev.statement_vk_root
    {
        return false;
    }
    if w.prev.pc != w.step_index {
        return false;
    }

    match (w.kind, &w.payload) {
        (StepKind::Poseidon2W16, StepPayload::Poseidon2W16 { prev_tr, next_tr }) => {
            if prev_tr.hash() != w.prev.tr_hash || next_tr.hash() != w.next.tr_hash {
                return false;
            }
            if w.next.mem_root != w.prev.mem_root
                || w.next.leaf24_hash != w.prev.leaf24_hash
                || w.next.regs_hash != w.prev.regs_hash
                || w.next.proof_cursor != w.prev.proof_cursor
                || w.next.acc_ok != w.prev.acc_ok
                || w.next.halted
            {
                return false;
            }
            let n = prev_tr.input_len as usize;
            if n > 8 {
                return false;
            }
            let mut s = prev_tr.sponge;
            if n != 0 {
                for i in 0..n {
                    s[i] = prev_tr.input_buf[i];
                }
                for i in n..8 {
                    s[i] = 0;
                }
                s[8] = addp(s[8], n as u32);
            }
            poseidon2_permute_16(&mut s);
            let mut expected = NativeDuplexState::default();
            expected.sponge = s;
            expected.output_buf.copy_from_slice(&s[..8]);
            expected.input_len = 0;
            expected.output_len = 8;
            *next_tr == expected
        }
        (
            StepKind::Poseidon2W24,
            StepPayload::Poseidon2W24 {
                prev_leaf24,
                next_leaf24,
                slot_lo,
                slot_hi,
                addr_lo,
                addr_hi,
                path_lo,
                path_hi,
                absorb_len,
                reset_before,
                write_digest_to_u,
                prev_regs,
                next_regs,
            },
        ) => {
            if hash_leaf24(prev_leaf24) != w.prev.leaf24_hash
                || hash_leaf24(next_leaf24) != w.next.leaf24_hash
                || prev_regs.hash() != w.prev.regs_hash
                || next_regs.hash() != w.next.regs_hash
            {
                return false;
            }
            if w.next.mem_root != w.prev.mem_root
                || w.next.tr_hash != w.prev.tr_hash
                || w.next.proof_cursor != w.prev.proof_cursor
                || w.next.acc_ok != w.prev.acc_ok
                || w.next.halted
            {
                return false;
            }
            let al = *absorb_len as usize;
            if al == 0 || al > 16 {
                return false;
            }
            if !verify_sha256_merkle_path(
                hash_mem_slot(*addr_lo, slot_lo),
                *addr_lo as usize,
                path_lo,
                w.prev.mem_root,
            ) {
                return false;
            }
            if al > 8
                && !verify_sha256_merkle_path(
                    hash_mem_slot(*addr_hi, slot_hi),
                    *addr_hi as usize,
                    path_hi,
                    w.prev.mem_root,
                )
            {
                return false;
            }
            let mut s = if *reset_before { [0u32; 24] } else { *prev_leaf24 };
            for i in 0..al {
                let word = if i < 8 { slot_lo[i] } else { slot_hi[i - 8] };
                if word >= P {
                    return false;
                }
                s[i] = word;
            }
            poseidon2_permute_24(&mut s);
            if s != *next_leaf24 {
                return false;
            }
            let mut exp_regs = prev_regs.clone();
            if *write_digest_to_u {
                exp_regs.u.copy_from_slice(&s[..8]);
            }
            *next_regs == exp_regs
        }
        (
            StepKind::QuinticArith,
            StepPayload::QuinticArith {
                prev_regs,
                next_regs,
                aux_q,
            },
        ) => {
            if prev_regs.hash() != w.prev.regs_hash || next_regs.hash() != w.next.regs_hash {
                return false;
            }
            if w.next.mem_root != w.prev.mem_root
                || w.next.tr_hash != w.prev.tr_hash
                || w.next.leaf24_hash != w.prev.leaf24_hash
                || w.next.proof_cursor != w.prev.proof_cursor
                || w.next.halted
            {
                return false;
            }
            let mut exp_regs = prev_regs.clone();
            let mut exp_ok = w.prev.acc_ok;
            match w.sub_op {
                QA_ADD => exp_regs.q[0] = q_add(&prev_regs.q[0], &prev_regs.q[1]),
                QA_SUB => exp_regs.q[0] = q_sub(&prev_regs.q[0], &prev_regs.q[1]),
                QA_MUL => exp_regs.q[0] = q_mul(&prev_regs.q[0], &prev_regs.q[1]),
                QA_SQUARE => exp_regs.q[0] = q_square(&prev_regs.q[0]),
                QA_MUL_BASE => exp_regs.q[0] = q_mul_base(&prev_regs.q[0], prev_regs.u[0]),
                QA_MUL_X => exp_regs.q[0] = q_mul_x(&prev_regs.q[0]),
                QA_EQ_ASSERT => exp_ok = exp_ok && (prev_regs.q[0] == prev_regs.q[1]),
                QA_SPARTAN_CUBIC => {
                    exp_regs.q[0] = spartan_sumcheck_step(
                        &prev_regs.q[0],
                        &[prev_regs.q[1], prev_regs.q[2], prev_regs.q[3]],
                        aux_q,
                    );
                }
                QA_SPARTAN_QUAD => {
                    exp_regs.q[0] = spartan_sumcheck_step(
                        &prev_regs.q[0],
                        &[prev_regs.q[1], prev_regs.q[2]],
                        &prev_regs.q[3],
                    );
                }
                QA_WHIR_QUAD => {
                    exp_regs.q[0] = whir_sumcheck_step(
                        &prev_regs.q[0],
                        &prev_regs.q[1],
                        &prev_regs.q[2],
                        &prev_regs.q[3],
                    );
                }
                _ => return false,
            }
            *next_regs == exp_regs && w.next.acc_ok == exp_ok
        }
        (
            StepKind::WhirFold,
            StepPayload::WhirFold {
                prev_regs,
                next_regs,
                exp_bits,
            },
        ) => {
            if prev_regs.hash() != w.prev.regs_hash || next_regs.hash() != w.next.regs_hash {
                return false;
            }
            if w.next.mem_root != w.prev.mem_root
                || w.next.tr_hash != w.prev.tr_hash
                || w.next.leaf24_hash != w.prev.leaf24_hash
                || w.next.proof_cursor != w.prev.proof_cursor
                || w.next.acc_ok != w.prev.acc_ok
                || w.next.halted
            {
                return false;
            }
            let mut exp_regs = prev_regs.clone();
            match w.sub_op {
                WF_FOLD_QUINTIC => {
                    let diff = q_sub(&prev_regs.q[1], &prev_regs.q[0]);
                    let prod = q_mul(&prev_regs.q[2], &diff);
                    exp_regs.q[0] = q_add(&prev_regs.q[0], &prod);
                }
                WF_FOLD_BASE => {
                    let diff = subp(prev_regs.u[1], prev_regs.u[0]);
                    let mut out = q_mul_base(&prev_regs.q[2], diff);
                    out[0] = addp(out[0], prev_regs.u[0]);
                    exp_regs.q[0] = out;
                }
                WF_POW_BASE => {
                    let bits = (*exp_bits as usize).min(24);
                    let mask = if bits == 32 { u32::MAX } else { (1u32 << bits) - 1 };
                    exp_regs.u[0] = powp(prev_regs.u[1], prev_regs.u[2] & mask);
                }
                WF_HORNER_BASE => {
                    let prod = q_mul_base(&prev_regs.q[0], prev_regs.u[0]);
                    exp_regs.q[0] = q_add(&prod, &prev_regs.q[1]);
                }
                _ => return false,
            }
            *next_regs == exp_regs
        }
        (
            StepKind::MerkleOpening,
            StepPayload::MerkleOpening {
                prev_regs,
                next_regs,
                sibling_digest,
                is_right_child,
                mem_addr,
                mem_path,
                check_root,
                expected_root,
            },
        ) => {
            if prev_regs.hash() != w.prev.regs_hash || next_regs.hash() != w.next.regs_hash {
                return false;
            }
            if w.next.mem_root != w.prev.mem_root
                || w.next.tr_hash != w.prev.tr_hash
                || w.next.leaf24_hash != w.prev.leaf24_hash
                || w.next.proof_cursor != w.prev.proof_cursor
                || w.next.halted
            {
                return false;
            }
            let leaf = hash_mem_slot(*mem_addr, sibling_digest);
            if !verify_sha256_merkle_path(leaf, *mem_addr as usize, mem_path, w.prev.mem_root) {
                return false;
            }
            let cur = prev_regs.u;
            let (left, right) = if *is_right_child {
                (*sibling_digest, cur)
            } else {
                (cur, *sibling_digest)
            };
            let parent = poseidon2_compress_16(&left, &right);
            let mut exp_regs = prev_regs.clone();
            exp_regs.u = parent;
            let exp_ok = if *check_root {
                w.prev.acc_ok && (parent == *expected_root)
            } else {
                w.prev.acc_ok
            };
            *next_regs == exp_regs && w.next.acc_ok == exp_ok
        }
        (
            StepKind::MemAndTranscript,
            StepPayload::MemAndTranscript {
                prev_regs,
                next_regs,
                prev_tr,
                next_tr,
                mem_addr,
                mem_old_slot,
                mem_path,
                proof_chunk,
                proof_path,
                imm_u32,
                expected_u,
            },
        ) => {
            if prev_regs.hash() != w.prev.regs_hash
                || next_regs.hash() != w.next.regs_hash
                || prev_tr.hash() != w.prev.tr_hash
                || next_tr.hash() != w.next.tr_hash
            {
                return false;
            }
            if w.next.leaf24_hash != w.prev.leaf24_hash {
                return false;
            }
            match w.sub_op {
                MT_PROOF_READ_WORD => {
                    let cur = w.prev.proof_cursor as usize;
                    let chunk_idx = cur / 8;
                    let off = cur % 8;
                    let leaf = hash_proof_chunk(chunk_idx as u32, proof_chunk);
                    if !verify_sha256_merkle_path(
                        leaf,
                        chunk_idx,
                        proof_path,
                        w.prev.proof_tape_root,
                    ) {
                        return false;
                    }
                    let word = proof_chunk[off];
                    let canon = word < P;
                    let mut exp_regs = prev_regs.clone();
                    exp_regs.u[0] = if canon { word } else { 0 };
                    *next_regs == exp_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor + 1
                        && w.next.acc_ok == (w.prev.acc_ok && canon)
                        && !w.next.halted
                }
                MT_MEM_LOAD => {
                    let leaf = hash_mem_slot(*mem_addr, mem_old_slot);
                    if !verify_sha256_merkle_path(
                        leaf,
                        *mem_addr as usize,
                        mem_path,
                        w.prev.mem_root,
                    ) {
                        return false;
                    }
                    let mut exp_regs = prev_regs.clone();
                    exp_regs.u = *mem_old_slot;
                    *next_regs == exp_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == w.prev.acc_ok
                        && !w.next.halted
                }
                MT_MEM_STORE => {
                    let old_leaf = hash_mem_slot(*mem_addr, mem_old_slot);
                    if !verify_sha256_merkle_path(
                        old_leaf,
                        *mem_addr as usize,
                        mem_path,
                        w.prev.mem_root,
                    ) {
                        return false;
                    }
                    let new_leaf = hash_mem_slot(*mem_addr, &prev_regs.u);
                    if !verify_sha256_merkle_path(
                        new_leaf,
                        *mem_addr as usize,
                        mem_path,
                        w.next.mem_root,
                    ) {
                        return false;
                    }
                    *next_regs == *prev_regs
                        && *next_tr == *prev_tr
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == w.prev.acc_ok
                        && !w.next.halted
                }
                MT_TR_OBSERVE_U0 => {
                    if prev_tr.input_len >= 8 {
                        return false;
                    }
                    let mut exp_tr = prev_tr.clone();
                    exp_tr.output_len = 0;
                    exp_tr.output_buf = [0; 8];
                    exp_tr.input_buf[prev_tr.input_len as usize] = prev_regs.u[0];
                    exp_tr.input_len += 1;
                    *next_regs == *prev_regs
                        && *next_tr == exp_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == w.prev.acc_ok
                        && !w.next.halted
                }
                MT_TR_SQUEEZE_U0 => {
                    if prev_tr.output_len == 0 || prev_tr.input_len != 0 {
                        return false;
                    }
                    let mut exp_tr = prev_tr.clone();
                    exp_tr.output_len -= 1;
                    let popped = exp_tr.output_buf[exp_tr.output_len as usize];
                    exp_tr.output_buf[exp_tr.output_len as usize] = 0;
                    let mut exp_regs = prev_regs.clone();
                    exp_regs.u[0] = popped;
                    *next_regs == exp_regs
                        && *next_tr == exp_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == w.prev.acc_ok
                        && !w.next.halted
                }
                MT_TR_POW_CHECK => {
                    let bits = (*imm_u32 as usize).min(30);
                    let mask = if bits == 0 { 0 } else { (1u32 << bits) - 1 };
                    let pow_ok = (prev_regs.u[0] & mask) == 0;
                    *next_regs == *prev_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == (w.prev.acc_ok && pow_ok)
                        && !w.next.halted
                }
                MT_ASSERT_U_EQ => {
                    let count = (*imm_u32 as usize).min(8);
                    let eq = prev_regs.u[..count] == expected_u[..count];
                    *next_regs == *prev_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == (w.prev.acc_ok && eq)
                        && !w.next.halted
                }
                MT_HALT_ACCEPT => {
                    let len_ok = w.prev.proof_cursor == *imm_u32;
                    *next_regs == *prev_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == (w.prev.acc_ok && len_ok)
                        && w.next.halted
                }
                MT_SET_CONST_U0 => {
                    if *imm_u32 >= P {
                        return false;
                    }
                    let mut exp_regs = prev_regs.clone();
                    exp_regs.u[0] = *imm_u32;
                    *next_regs == exp_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == w.prev.acc_ok
                        && !w.next.halted
                }
                MT_REG_ROUTE => {
                    let mode = (*imm_u32 & 0xFF) as u8;
                    let a = ((*imm_u32 >> 8) & 0xF) as usize;
                    let b = ((*imm_u32 >> 16) & 0xF) as usize;
                    let mut exp_regs = prev_regs.clone();
                    match mode {
                        RR_U_TO_U if a < 8 && b < 8 => exp_regs.u[a] = prev_regs.u[b],
                        RR_U0_TO_Q_COORD if a < 4 && b < 5 => exp_regs.q[a][b] = prev_regs.u[0],
                        RR_Q_COORD_TO_U0 if a < 4 && b < 5 => exp_regs.u[0] = prev_regs.q[a][b],
                        RR_Q_TO_Q if a < 4 && b < 4 => exp_regs.q[a] = prev_regs.q[b],
                        RR_U_TO_Q if a < 4 => exp_regs.q[a].copy_from_slice(&prev_regs.u[..5]),
                        RR_Q_TO_U if a < 4 => {
                            exp_regs.u = [0; 8];
                            exp_regs.u[..5].copy_from_slice(&prev_regs.q[a]);
                        }
                        RR_CONST_TO_Q if a < 4 => {
                            exp_regs.q[a] = [expected_u[0] % P, 0, 0, 0, 0];
                        }
                        RR_ZERO_U => exp_regs.u = [0; 8],
                        _ => return false,
                    }
                    *next_regs == exp_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == w.prev.acc_ok
                        && !w.next.halted
                }
                MT_TR_SLOT_IO => {
                    let part = (*imm_u32 & 0xF) as u8;
                    let load_from_u = ((*imm_u32 >> 4) & 1) == 1;
                    let mut exp_regs = prev_regs.clone();
                    let mut exp_tr = prev_tr.clone();
                    match (part, load_from_u) {
                        (0, false) => exp_regs.u.copy_from_slice(&prev_tr.sponge[0..8]),
                        (1, false) => exp_regs.u.copy_from_slice(&prev_tr.sponge[8..16]),
                        (2, false) => exp_regs.u.copy_from_slice(&prev_tr.input_buf),
                        (3, false) => exp_regs.u.copy_from_slice(&prev_tr.output_buf),
                        (4, false) => {
                            exp_regs.u = [
                                prev_tr.input_len as u32,
                                prev_tr.output_len as u32,
                                0,
                                0,
                                0,
                                0,
                                0,
                                0,
                            ];
                        }
                        (0, true) => exp_tr.sponge[0..8].copy_from_slice(&prev_regs.u),
                        (1, true) => exp_tr.sponge[8..16].copy_from_slice(&prev_regs.u),
                        (2, true) => exp_tr.input_buf.copy_from_slice(&prev_regs.u),
                        (3, true) => exp_tr.output_buf.copy_from_slice(&prev_regs.u),
                        (4, true) => {
                            exp_tr.input_len = prev_regs.u[0] as u8;
                            exp_tr.output_len = prev_regs.u[1] as u8;
                        }
                        _ => return false,
                    }
                    *next_regs == exp_regs
                        && *next_tr == exp_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == w.prev.acc_ok
                        && !w.next.halted
                }
                _ => false,
            }
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Complete Deterministic SPARK Verifier Trace VM Execution Engine
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TraceExecutionResult {
    pub accepted: bool,
    pub total_steps: usize,
    pub initial_state_hash: [u8; 32],
    pub final_state_hash: [u8; 32],
    pub proof_tape_root: [u8; 32],
    pub statement_vk_root: [u8; 32],
    pub checkpoint_merkle_root: [u8; 32],
    pub step_counts: [u64; 6],
    pub failed_stage: Option<String>,
    pub raw_word_len: u32,
}

/// Complete trace + optional captured witnesses (memory-bounded: ~16 MiB for 500k checkpoints).
pub struct SparkTraceRun {
    pub summary: TraceExecutionResult,
    pub checkpoint_hashes: Vec<[u8; 32]>,
    pub step_kinds: Vec<StepKind>,
    pub captured_witnesses: Vec<StepWitness>,
}

#[derive(Clone, Debug)]
pub enum CapturePolicy {
    /// Record checkpoints & histograms only (fastest, minimum RAM).
    None,
    /// Capture the exact `StepWitness` for a single step `t` (used after bisection!).
    SingleStep(u32),
    /// Capture the first encountered `StepWitness` of each of the 6 `StepKind`s.
    FirstOfEachKind,
    /// Verify `verify_step_native` on EVERY step (100% execution coverage self-audit).
    VerifyAllNative,
}

struct TraceVmEngine<'a> {
    tape: &'a ProofTapeTree,
    mem: AuthenticatedMemory,
    tr: NativeDuplexState,
    leaf24: [u32; 24],
    regs: VmRegs,
    pc: u32,
    proof_cursor: u32,
    acc_ok: bool,
    halted: bool,
    statement_vk_root: [u8; 32],
    // Cached sub-hashes for O(1) checkpoint emission
    tr_hash: [u8; 32],
    leaf24_hash: [u8; 32],
    regs_hash: [u8; 32],
    // Recording buffers
    checkpoint_hashes: Vec<[u8; 32]>,
    step_kinds: Vec<StepKind>,
    step_counts: [u64; 6],
    policy: CapturePolicy,
    seen_kinds: [bool; 6],
    captured: Vec<StepWitness>,
    native_self_checks_failed: u64,
    first_fail_stage: Option<String>,
    // Simple bump allocator inside 4,096-slot authenticated VM memory
    mem_alloc_ptr: usize,
}

impl<'a> TraceVmEngine<'a> {
    fn new(
        tape: &'a ProofTapeTree,
        statement_vk_root: [u8; 32],
        policy: CapturePolicy,
    ) -> Self {
        let mem = AuthenticatedMemory::new();
        let tr = NativeDuplexState::default();
        let leaf24 = [0u32; 24];
        let regs = VmRegs::default();
        let tr_hash = tr.hash();
        let leaf24_hash = hash_leaf24(&leaf24);
        let regs_hash = regs.hash();
        let mut engine = Self {
            tape,
            mem,
            tr,
            leaf24,
            regs,
            pc: 0,
            proof_cursor: 0,
            acc_ok: true,
            halted: false,
            statement_vk_root,
            tr_hash,
            leaf24_hash,
            regs_hash,
            checkpoint_hashes: Vec::with_capacity(300_000),
            step_kinds: Vec::with_capacity(300_000),
            step_counts: [0; 6],
            policy,
            seen_kinds: [false; 6],
            captured: Vec::new(),
            native_self_checks_failed: 0,
            first_fail_stage: None,
            mem_alloc_ptr: 16, // reserve 0..16 for fixed scratch / transcript save slots
        };
        let init_hash = engine.header().state_hash();
        engine.checkpoint_hashes.push(init_hash);
        engine
    }

    fn header(&self) -> VmCheckpointHeader {
        VmCheckpointHeader {
            pc: self.pc,
            proof_cursor: self.proof_cursor,
            acc_ok: self.acc_ok,
            halted: self.halted,
            proof_tape_root: self.tape.root(),
            statement_vk_root: self.statement_vk_root,
            mem_root: self.mem.root(),
            tr_hash: self.tr_hash,
            leaf24_hash: self.leaf24_hash,
            regs_hash: self.regs_hash,
        }
    }

    fn want_witness(&self, step_index: u32, kind: StepKind) -> bool {
        match self.policy {
            CapturePolicy::None => false,
            CapturePolicy::SingleStep(target) => step_index == target,
            CapturePolicy::FirstOfEachKind => !self.seen_kinds[kind as usize],
            CapturePolicy::VerifyAllNative => true,
        }
    }

    fn finish_step(
        &mut self,
        prev_hdr: VmCheckpointHeader,
        kind: StepKind,
        sub_op: u8,
        witness_payload: Option<StepPayload>,
    ) {
        self.pc += 1;
        let next_hdr = self.header();
        let next_hash = next_hdr.state_hash();
        self.checkpoint_hashes.push(next_hash);
        self.step_kinds.push(kind);
        self.step_counts[kind as usize] += 1;

        if let Some(payload) = witness_payload {
            let w = StepWitness {
                step_index: prev_hdr.pc,
                kind,
                sub_op,
                prev: prev_hdr,
                next: next_hdr,
                payload,
            };
            match self.policy {
                CapturePolicy::VerifyAllNative => {
                    if !verify_step_native(&w) {
                        self.native_self_checks_failed += 1;
                    }
                }
                CapturePolicy::FirstOfEachKind => {
                    self.seen_kinds[kind as usize] = true;
                    assert!(
                        verify_step_native(&w),
                        "self-check failed for captured {:?}",
                        kind
                    );
                    self.captured.push(w);
                }
                CapturePolicy::SingleStep(_) => {
                    assert!(
                        verify_step_native(&w),
                        "self-check failed for SingleStep {:?}",
                        kind
                    );
                    self.captured.push(w);
                }
                CapturePolicy::None => {}
            }
        }
    }

    fn mark_stage(&mut self, name: &str) {
        if !self.acc_ok && self.first_fail_stage.is_none() {
            self.first_fail_stage = Some(name.to_string());
        }
    }

    // --- Primitive Step Emitters (every mutation goes through one of the 6 StepKinds!) ---

    /// Emit `MT_MEM_STORE` writing `val` to authenticated VM memory slot `addr`.
    fn step_mem_store(&mut self, addr: usize, val: [u32; 8]) {
        // Load `val` into `u` via authenticated store step; first sync u_regs cleanly
        // Note: To keep every transition 100% pure without invisible side-effects, we record
        // `prev_regs.u == val` by setting u via explicit register ops or using mem slots cleanly.
        // Here `step_mem_store` assumes `self.regs.u` ALREADY equals `val` when strict;
        // wait: to guarantee 100% step continuity (`prev_hdr == last next_hdr`), we NEVER mutate
        // `self.regs` silently outside a step! Let's enforce that strictly!
        assert_eq!(self.regs.u, val, "step_mem_store requires regs.u == val");
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::MemAndTranscript);
        let (old_slot, path) = self.mem.write(addr, val);
        let payload = if want {
            Some(StepPayload::MemAndTranscript {
                prev_regs: self.regs.clone(),
                next_regs: self.regs.clone(),
                prev_tr: self.tr.clone(),
                next_tr: self.tr.clone(),
                mem_addr: addr as u32,
                mem_old_slot: old_slot,
                mem_path: path,
                proof_chunk: [0; 8],
                proof_path: [[0; 32]; PROOF_TAPE_DEPTH],
                imm_u32: 0,
                expected_u: [0; 8],
            })
        } else {
            None
        };
        self.finish_step(prev_hdr, StepKind::MemAndTranscript, MT_MEM_STORE, payload);
    }

    /// Emit `MT_MEM_LOAD` loading authenticated VM memory slot `addr` into `regs.u`.
    fn step_mem_load(&mut self, addr: usize) -> [u32; 8] {
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::MemAndTranscript);
        let prev_regs = if want { Some(self.regs.clone()) } else { None };
        let slot = self.mem.read(addr);
        let path = if want {
            self.mem.merkle_path(addr)
        } else {
            [[0; 32]; MEM_DEPTH]
        };
        self.regs.u = slot;
        self.regs_hash = self.regs.hash();
        let payload = prev_regs.map(|pr| StepPayload::MemAndTranscript {
            prev_regs: pr,
            next_regs: self.regs.clone(),
            prev_tr: self.tr.clone(),
            next_tr: self.tr.clone(),
            mem_addr: addr as u32,
            mem_old_slot: slot,
            mem_path: path,
            proof_chunk: [0; 8],
            proof_path: [[0; 32]; PROOF_TAPE_DEPTH],
            imm_u32: 0,
            expected_u: [0; 8],
        });
        self.finish_step(prev_hdr, StepKind::MemAndTranscript, MT_MEM_LOAD, payload);
        slot
    }

    /// Emit `MT_PROOF_READ_WORD` reading `tape[proof_cursor]`, checking `< P`, loading into `regs.u[0]`.
    fn step_proof_read_word(&mut self) -> u32 {
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::MemAndTranscript);
        let prev_regs = if want { Some(self.regs.clone()) } else { None };
        let cur = self.proof_cursor as usize;
        let chunk_idx = cur / 8;
        let off = cur % 8;
        let chunk = self.tape.chunk(chunk_idx);
        let word = chunk[off];
        let canon = word < P;
        let val = if canon { word } else { 0 };
        self.acc_ok = self.acc_ok && canon;
        self.proof_cursor += 1;
        self.regs.u[0] = val;
        self.regs_hash = self.regs.hash();
        let payload = prev_regs.map(|pr| StepPayload::MemAndTranscript {
            prev_regs: pr,
            next_regs: self.regs.clone(),
            prev_tr: self.tr.clone(),
            next_tr: self.tr.clone(),
            mem_addr: 0,
            mem_old_slot: [0; 8],
            mem_path: [[0; 32]; MEM_DEPTH],
            proof_chunk: chunk,
            proof_path: self.tape.merkle_path(chunk_idx),
            imm_u32: 0,
            expected_u: [0; 8],
        });
        self.finish_step(
            prev_hdr,
            StepKind::MemAndTranscript,
            MT_PROOF_READ_WORD,
            payload,
        );
        val
    }

    fn step_assert_u_eq(&mut self, count: usize, expected: [u32; 8]) {
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::MemAndTranscript);
        let eq = self.regs.u[..count] == expected[..count];
        self.acc_ok = self.acc_ok && eq;
        let payload = if want {
            Some(StepPayload::MemAndTranscript {
                prev_regs: self.regs.clone(),
                next_regs: self.regs.clone(),
                prev_tr: self.tr.clone(),
                next_tr: self.tr.clone(),
                mem_addr: 0,
                mem_old_slot: [0; 8],
                mem_path: [[0; 32]; MEM_DEPTH],
                proof_chunk: [0; 8],
                proof_path: [[0; 32]; PROOF_TAPE_DEPTH],
                imm_u32: count as u32,
                expected_u: expected,
            })
        } else {
            None
        };
        self.finish_step(prev_hdr, StepKind::MemAndTranscript, MT_ASSERT_U_EQ, payload);
    }

    fn step_tr_duplex(&mut self) {
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::Poseidon2W16);
        let prev_tr = if want { Some(self.tr.clone()) } else { None };
        let n = self.tr.input_len as usize;
        if n != 0 {
            for i in 0..n {
                self.tr.sponge[i] = self.tr.input_buf[i];
            }
            for i in n..8 {
                self.tr.sponge[i] = 0;
            }
            self.tr.sponge[8] = addp(self.tr.sponge[8], n as u32);
        }
        poseidon2_permute_16(&mut self.tr.sponge);
        self.tr.input_buf = [0; 8];
        self.tr.input_len = 0;
        self.tr.output_buf.copy_from_slice(&self.tr.sponge[..8]);
        self.tr.output_len = 8;
        self.tr_hash = self.tr.hash();
        let payload = prev_tr.map(|pt| StepPayload::Poseidon2W16 {
            prev_tr: pt,
            next_tr: self.tr.clone(),
        });
        self.finish_step(prev_hdr, StepKind::Poseidon2W16, 0, payload);
    }

    /// Observe `self.regs.u[0]` into the active duplex challenger (calling `step_tr_duplex` if full).
    fn step_tr_observe_u0(&mut self) {
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::MemAndTranscript);
        let prev_tr = if want { Some(self.tr.clone()) } else { None };
        self.tr.output_len = 0;
        self.tr.output_buf = [0; 8];
        self.tr.input_buf[self.tr.input_len as usize] = self.regs.u[0];
        self.tr.input_len += 1;
        self.tr_hash = self.tr.hash();
        let payload = prev_tr.map(|pt| StepPayload::MemAndTranscript {
            prev_regs: self.regs.clone(),
            next_regs: self.regs.clone(),
            prev_tr: pt,
            next_tr: self.tr.clone(),
            mem_addr: 0,
            mem_old_slot: [0; 8],
            mem_path: [[0; 32]; MEM_DEPTH],
            proof_chunk: [0; 8],
            proof_path: [[0; 32]; PROOF_TAPE_DEPTH],
            imm_u32: 0,
            expected_u: [0; 8],
        });
        self.finish_step(
            prev_hdr,
            StepKind::MemAndTranscript,
            MT_TR_OBSERVE_U0,
            payload,
        );
        if self.tr.input_len == 8 {
            self.step_tr_duplex();
        }
    }

    /// Squeeze 1 base field word from the active duplex challenger into `self.regs.u[0]`.
    fn step_tr_squeeze_u0(&mut self) -> u32 {
        if self.tr.input_len != 0 || self.tr.output_len == 0 {
            self.step_tr_duplex();
        }
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::MemAndTranscript);
        let prev_tr = if want { Some(self.tr.clone()) } else { None };
        let prev_regs = if want { Some(self.regs.clone()) } else { None };
        self.tr.output_len -= 1;
        let val = self.tr.output_buf[self.tr.output_len as usize];
        self.tr.output_buf[self.tr.output_len as usize] = 0;
        self.tr_hash = self.tr.hash();
        self.regs.u[0] = val;
        self.regs_hash = self.regs.hash();
        let payload = prev_tr.map(|pt| StepPayload::MemAndTranscript {
            prev_regs: prev_regs.unwrap(),
            next_regs: self.regs.clone(),
            prev_tr: pt,
            next_tr: self.tr.clone(),
            mem_addr: 0,
            mem_old_slot: [0; 8],
            mem_path: [[0; 32]; MEM_DEPTH],
            proof_chunk: [0; 8],
            proof_path: [[0; 32]; PROOF_TAPE_DEPTH],
            imm_u32: 0,
            expected_u: [0; 8],
        });
        self.finish_step(
            prev_hdr,
            StepKind::MemAndTranscript,
            MT_TR_SQUEEZE_U0,
            payload,
        );
        val
    }

    fn step_tr_pow_check_u0(&mut self, pow_bits: usize) {
        if pow_bits == 0 {
            return;
        }
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::MemAndTranscript);
        let mask = (1u32 << pow_bits) - 1;
        let pow_ok = (self.regs.u[0] & mask) == 0;
        self.acc_ok = self.acc_ok && pow_ok;
        let payload = if want {
            Some(StepPayload::MemAndTranscript {
                prev_regs: self.regs.clone(),
                next_regs: self.regs.clone(),
                prev_tr: self.tr.clone(),
                next_tr: self.tr.clone(),
                mem_addr: 0,
                mem_old_slot: [0; 8],
                mem_path: [[0; 32]; MEM_DEPTH],
                proof_chunk: [0; 8],
                proof_path: [[0; 32]; PROOF_TAPE_DEPTH],
                imm_u32: pow_bits as u32,
                expected_u: [0; 8],
            })
        } else {
            None
        };
        self.finish_step(
            prev_hdr,
            StepKind::MemAndTranscript,
            MT_TR_POW_CHECK,
            payload,
        );
    }

    fn step_set_const_u0(&mut self, val: u32) {
        let v = val % P;
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::MemAndTranscript);
        let prev_regs = if want { Some(self.regs.clone()) } else { None };
        self.regs.u[0] = v;
        self.regs_hash = self.regs.hash();
        let payload = prev_regs.map(|pr| StepPayload::MemAndTranscript {
            prev_regs: pr,
            next_regs: self.regs.clone(),
            prev_tr: self.tr.clone(),
            next_tr: self.tr.clone(),
            mem_addr: 0,
            mem_old_slot: [0; 8],
            mem_path: [[0; 32]; MEM_DEPTH],
            proof_chunk: [0; 8],
            proof_path: [[0; 32]; PROOF_TAPE_DEPTH],
            imm_u32: v,
            expected_u: [0; 8],
        });
        self.finish_step(
            prev_hdr,
            StepKind::MemAndTranscript,
            MT_SET_CONST_U0,
            payload,
        );
    }

    fn step_reg_route(&mut self, mode: u8, a: u8, b: u8, const_val: u32) {
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::MemAndTranscript);
        let prev_regs = if want { Some(self.regs.clone()) } else { None };
        let ai = a as usize;
        let bi = b as usize;
        match mode {
            RR_U_TO_U => self.regs.u[ai] = self.regs.u[bi],
            RR_U0_TO_Q_COORD => self.regs.q[ai][bi] = self.regs.u[0],
            RR_Q_COORD_TO_U0 => self.regs.u[0] = self.regs.q[ai][bi],
            RR_Q_TO_Q => self.regs.q[ai] = self.regs.q[bi],
            RR_U_TO_Q => self.regs.q[ai].copy_from_slice(&self.regs.u[..5]),
            RR_Q_TO_U => {
                self.regs.u = [0; 8];
                self.regs.u[..5].copy_from_slice(&self.regs.q[ai]);
            }
            RR_CONST_TO_Q => self.regs.q[ai] = [const_val % P, 0, 0, 0, 0],
            RR_ZERO_U => self.regs.u = [0; 8],
            _ => unreachable!(),
        }
        self.regs_hash = self.regs.hash();
        let mut exp_u = [0u32; 8];
        exp_u[0] = const_val % P;
        let payload = prev_regs.map(|pr| StepPayload::MemAndTranscript {
            prev_regs: pr,
            next_regs: self.regs.clone(),
            prev_tr: self.tr.clone(),
            next_tr: self.tr.clone(),
            mem_addr: 0,
            mem_old_slot: [0; 8],
            mem_path: [[0; 32]; MEM_DEPTH],
            proof_chunk: [0; 8],
            proof_path: [[0; 32]; PROOF_TAPE_DEPTH],
            imm_u32: pack_reg_route(mode, a, b),
            expected_u: exp_u,
        });
        self.finish_step(prev_hdr, StepKind::MemAndTranscript, MT_REG_ROUTE, payload);
    }

    fn step_tr_slot_io(&mut self, part: u8, load_from_u: bool) {
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::MemAndTranscript);
        let prev_regs = if want { Some(self.regs.clone()) } else { None };
        let prev_tr = if want { Some(self.tr.clone()) } else { None };
        match (part, load_from_u) {
            (0, false) => self.regs.u.copy_from_slice(&self.tr.sponge[0..8]),
            (1, false) => self.regs.u.copy_from_slice(&self.tr.sponge[8..16]),
            (2, false) => self.regs.u.copy_from_slice(&self.tr.input_buf),
            (3, false) => self.regs.u.copy_from_slice(&self.tr.output_buf),
            (4, false) => {
                self.regs.u = [
                    self.tr.input_len as u32,
                    self.tr.output_len as u32,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ];
            }
            (0, true) => self.tr.sponge[0..8].copy_from_slice(&self.regs.u),
            (1, true) => self.tr.sponge[8..16].copy_from_slice(&self.regs.u),
            (2, true) => self.tr.input_buf.copy_from_slice(&self.regs.u),
            (3, true) => self.tr.output_buf.copy_from_slice(&self.regs.u),
            (4, true) => {
                self.tr.input_len = self.regs.u[0] as u8;
                self.tr.output_len = self.regs.u[1] as u8;
            }
            _ => unreachable!(),
        }
        self.regs_hash = self.regs.hash();
        self.tr_hash = self.tr.hash();
        let payload = prev_regs.map(|pr| StepPayload::MemAndTranscript {
            prev_regs: pr,
            next_regs: self.regs.clone(),
            prev_tr: prev_tr.unwrap(),
            next_tr: self.tr.clone(),
            mem_addr: 0,
            mem_old_slot: [0; 8],
            mem_path: [[0; 32]; MEM_DEPTH],
            proof_chunk: [0; 8],
            proof_path: [[0; 32]; PROOF_TAPE_DEPTH],
            imm_u32: pack_tr_slot_io(part, load_from_u),
            expected_u: [0; 8],
        });
        self.finish_step(prev_hdr, StepKind::MemAndTranscript, MT_TR_SLOT_IO, payload);
    }

    fn save_tr_to_mem(&mut self, base_addr: usize) {
        for part in 0..5u8 {
            self.step_tr_slot_io(part, false);
            let val = self.regs.u;
            self.step_mem_store(base_addr + part as usize, val);
        }
    }

    fn load_tr_from_mem(&mut self, base_addr: usize) {
        for part in 0..5u8 {
            self.step_mem_load(base_addr + part as usize);
            self.step_tr_slot_io(part, true);
        }
    }

    fn step_leaf24_absorb_from_mem(
        &mut self,
        addr_lo: usize,
        addr_hi: usize,
        absorb_len: usize,
        reset_before: bool,
        write_digest_to_u: bool,
    ) -> [u32; 8] {
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::Poseidon2W24);
        let prev_l24 = if want { Some(self.leaf24) } else { None };
        let prev_regs = if want { Some(self.regs.clone()) } else { None };
        let slot_lo = self.mem.read(addr_lo);
        let slot_hi = if absorb_len > 8 {
            self.mem.read(addr_hi)
        } else {
            [0u32; 8]
        };
        if reset_before {
            self.leaf24 = [0; 24];
        }
        for i in 0..absorb_len {
            let w = if i < 8 { slot_lo[i] } else { slot_hi[i - 8] };
            self.leaf24[i] = w;
        }
        poseidon2_permute_24(&mut self.leaf24);
        self.leaf24_hash = hash_leaf24(&self.leaf24);
        let dig: [u32; 8] = self.leaf24[..8].try_into().unwrap();
        if write_digest_to_u {
            self.regs.u = dig;
            self.regs_hash = self.regs.hash();
        }
        let payload = prev_l24.map(|pl| StepPayload::Poseidon2W24 {
            prev_leaf24: pl,
            next_leaf24: self.leaf24,
            slot_lo,
            slot_hi,
            addr_lo: addr_lo as u32,
            addr_hi: addr_hi as u32,
            path_lo: self.mem.merkle_path(addr_lo),
            path_hi: if absorb_len > 8 {
                self.mem.merkle_path(addr_hi)
            } else {
                [[0; 32]; MEM_DEPTH]
            },
            absorb_len: absorb_len as u8,
            reset_before,
            write_digest_to_u,
            prev_regs: prev_regs.unwrap(),
            next_regs: self.regs.clone(),
        });
        self.finish_step(prev_hdr, StepKind::Poseidon2W24, 0, payload);
        dig
    }

    fn step_merkle_compress(
        &mut self,
        cur_digest: [u32; 8],
        sibling_digest: [u32; 8],
        is_right_child: bool,
        mem_addr: usize,
        check_root: bool,
        expected_root: [u32; 8],
    ) -> [u32; 8] {
        assert_eq!(self.regs.u, cur_digest);
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::MerkleOpening);
        let prev_regs = if want { Some(self.regs.clone()) } else { None };
        let (left, right) = if is_right_child {
            (sibling_digest, cur_digest)
        } else {
            (cur_digest, sibling_digest)
        };
        let parent = poseidon2_compress_16(&left, &right);
        self.regs.u = parent;
        self.regs_hash = self.regs.hash();
        if check_root {
            self.acc_ok = self.acc_ok && (parent == expected_root);
        }
        let payload = prev_regs.map(|pr| StepPayload::MerkleOpening {
            prev_regs: pr,
            next_regs: self.regs.clone(),
            sibling_digest,
            is_right_child,
            mem_addr: mem_addr as u32,
            mem_path: self.mem.merkle_path(mem_addr),
            check_root,
            expected_root,
        });
        self.finish_step(prev_hdr, StepKind::MerkleOpening, 0, payload);
        parent
    }

    fn step_quintic(&mut self, sub_op: u8, aux_q: QVal) -> QVal {
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::QuinticArith);
        let prev_regs = if want { Some(self.regs.clone()) } else { None };
        match sub_op {
            QA_ADD => self.regs.q[0] = q_add(&self.regs.q[0], &self.regs.q[1]),
            QA_SUB => self.regs.q[0] = q_sub(&self.regs.q[0], &self.regs.q[1]),
            QA_MUL => self.regs.q[0] = q_mul(&self.regs.q[0], &self.regs.q[1]),
            QA_SQUARE => self.regs.q[0] = q_square(&self.regs.q[0]),
            QA_MUL_BASE => self.regs.q[0] = q_mul_base(&self.regs.q[0], self.regs.u[0]),
            QA_MUL_X => self.regs.q[0] = q_mul_x(&self.regs.q[0]),
            QA_EQ_ASSERT => self.acc_ok = self.acc_ok && (self.regs.q[0] == self.regs.q[1]),
            QA_SPARTAN_CUBIC => {
                self.regs.q[0] = spartan_sumcheck_step(
                    &self.regs.q[0],
                    &[self.regs.q[1], self.regs.q[2], self.regs.q[3]],
                    &aux_q,
                );
            }
            QA_SPARTAN_QUAD => {
                self.regs.q[0] = spartan_sumcheck_step(
                    &self.regs.q[0],
                    &[self.regs.q[1], self.regs.q[2]],
                    &self.regs.q[3],
                );
            }
            QA_WHIR_QUAD => {
                self.regs.q[0] = whir_sumcheck_step(
                    &self.regs.q[0],
                    &self.regs.q[1],
                    &self.regs.q[2],
                    &self.regs.q[3],
                );
            }
            _ => unreachable!(),
        }
        self.regs_hash = self.regs.hash();
        let payload = prev_regs.map(|pr| StepPayload::QuinticArith {
            prev_regs: pr,
            next_regs: self.regs.clone(),
            aux_q,
        });
        self.finish_step(prev_hdr, StepKind::QuinticArith, sub_op, payload);
        self.regs.q[0]
    }

    fn step_whir_fold(&mut self, sub_op: u8, exp_bits: u8) {
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::WhirFold);
        let prev_regs = if want { Some(self.regs.clone()) } else { None };
        match sub_op {
            WF_FOLD_QUINTIC => {
                let diff = q_sub(&self.regs.q[1], &self.regs.q[0]);
                let prod = q_mul(&self.regs.q[2], &diff);
                self.regs.q[0] = q_add(&self.regs.q[0], &prod);
            }
            WF_FOLD_BASE => {
                let diff = subp(self.regs.u[1], self.regs.u[0]);
                let mut out = q_mul_base(&self.regs.q[2], diff);
                out[0] = addp(out[0], self.regs.u[0]);
                self.regs.q[0] = out;
            }
            WF_POW_BASE => {
                let mask = (1u32 << exp_bits) - 1;
                self.regs.u[0] = powp(self.regs.u[1], self.regs.u[2] & mask);
            }
            WF_HORNER_BASE => {
                let prod = q_mul_base(&self.regs.q[0], self.regs.u[0]);
                self.regs.q[0] = q_add(&prod, &self.regs.q[1]);
            }
            _ => unreachable!(),
        }
        self.regs_hash = self.regs.hash();
        let payload = prev_regs.map(|pr| StepPayload::WhirFold {
            prev_regs: pr,
            next_regs: self.regs.clone(),
            exp_bits,
        });
        self.finish_step(prev_hdr, StepKind::WhirFold, sub_op, payload);
    }

    fn step_halt(&mut self, expected_raw_len: u32) {
        let prev_hdr = self.header();
        let want = self.want_witness(prev_hdr.pc, StepKind::MemAndTranscript);
        let len_ok = self.proof_cursor == expected_raw_len;
        self.acc_ok = self.acc_ok && len_ok;
        self.halted = true;
        let payload = if want {
            Some(StepPayload::MemAndTranscript {
                prev_regs: self.regs.clone(),
                next_regs: self.regs.clone(),
                prev_tr: self.tr.clone(),
                next_tr: self.tr.clone(),
                mem_addr: 0,
                mem_old_slot: [0; 8],
                mem_path: [[0; 32]; MEM_DEPTH],
                proof_chunk: [0; 8],
                proof_path: [[0; 32]; PROOF_TAPE_DEPTH],
                imm_u32: expected_raw_len,
                expected_u: [0; 8],
            })
        } else {
            None
        };
        self.finish_step(prev_hdr, StepKind::MemAndTranscript, MT_HALT_ACCEPT, payload);
    }

    // --- High-level strict step-emitting helpers (zero unauthenticated state changes!) ---

    fn alloc_mem(&mut self) -> usize {
        let a = self.mem_alloc_ptr;
        assert!(a < SCRATCH_BASE, "persistent VM memory exhausted at {a}");
        self.mem_alloc_ptr += 1;
        a
    }

    fn store_q_to_addr(&mut self, addr: usize, q_reg: u8) {
        self.step_reg_route(RR_Q_TO_U, q_reg, 0, 0);
        let val = self.regs.u;
        self.step_mem_store(addr, val);
    }

    fn load_q_from_addr(&mut self, addr: usize, q_reg: u8) -> QVal {
        self.step_mem_load(addr);
        self.step_reg_route(RR_U_TO_Q, q_reg, 0, 0);
        self.regs.q[q_reg as usize]
    }

    fn store_q_val(&mut self, q_reg: u8) -> usize {
        let addr = self.alloc_mem();
        self.store_q_to_addr(addr, q_reg);
        addr
    }

    /// Put an already-known QVal (previously computed/parsed into VM memory) into `q_reg`
    /// by loading from its authenticated memory slot, OR materialize scalar constant `0`/`1`.
    fn set_q_scalar(&mut self, q_reg: u8, val: u32) {
        self.step_reg_route(RR_CONST_TO_Q, q_reg, 0, val);
    }

    fn expect_proof_const(&mut self, expected: u32) {
        self.step_proof_read_word();
        let mut exp = [0u32; 8];
        exp[0] = expected;
        self.step_assert_u_eq(1, exp);
    }

    fn read_proof_q(&mut self, dst_q: u8) -> QVal {
        for c_idx in 0..5u8 {
            self.step_proof_read_word();
            self.step_reg_route(RR_U0_TO_Q_COORD, dst_q, c_idx, 0);
        }
        self.regs.q[dst_q as usize]
    }

    fn read_proof_digest_to_u(&mut self) -> [u32; 8] {
        // Read 8 words sequentially into u[7], u[6], ..., u[0] (read into u[0] then move to u[i] for i=1..7, read 0 last? Wait: proof words are in order 0..8!)
        // Read word 0 -> move to u[1]? Even cleaner: save word 0 in scratch q[3][0] or just store to u[i] with u[0] read last? No, proof_cursor is sequential!
        // Read word 0..7: move word 0 to u[7]?! No: read i=0..8, store into u[1..8] for i=1..8 and save word 0 in q[3][0], then restore q[3][0] -> u[0]!
        self.step_proof_read_word();
        self.step_reg_route(RR_U0_TO_Q_COORD, 3, 0, 0);
        for i in 1..8u8 {
            self.step_proof_read_word();
            self.step_reg_route(RR_U_TO_U, i, 0, 0);
        }
        self.step_reg_route(RR_Q_COORD_TO_U0, 3, 0, 0);
        self.regs.u
    }

    fn tr_observe_const(&mut self, val: u32) {
        self.step_set_const_u0(val);
        self.step_tr_observe_u0();
    }

    fn tr_observe_tag(&mut self, tag: &[u8]) {
        self.tr_observe_const(tag.len() as u32);
        for &b in tag {
            self.tr_observe_const(b as u32);
        }
    }

    fn tr_observe_q(&mut self, q_reg: u8) {
        for c_idx in 0..5u8 {
            self.step_reg_route(RR_Q_COORD_TO_U0, q_reg, c_idx, 0);
            self.step_tr_observe_u0();
        }
    }

    fn tr_sample_ext(&mut self, dst_q: u8) -> QVal {
        for c_idx in 0..5u8 {
            self.step_tr_squeeze_u0();
            self.step_reg_route(RR_U0_TO_Q_COORD, dst_q, c_idx, 0);
        }
        self.regs.q[dst_q as usize]
    }

    fn tr_check_pow(&mut self, pow_bits: usize, witness_u0_loaded: bool) {
        if pow_bits == 0 {
            return;
        }
        assert!(witness_u0_loaded);
        self.step_tr_observe_u0();
        self.step_tr_squeeze_u0();
        self.step_tr_pow_check_u0(pow_bits);
    }

    /// `expand_from_univariate(z in q[0], n)` -> allocates `n` VM memory slots holding `[z^(2^(n-1)), ..., z]`.
    fn vm_expand_from_univariate(&mut self, n: usize) -> Vec<usize> {
        let mut addrs = vec![0usize; n];
        for i in (0..n).rev() {
            addrs[i] = self.store_q_val(0);
            if i > 0 {
                self.step_quintic(QA_SQUARE, q_zero());
            }
        }
        addrs
    }

    /// Compute `eq(a_addrs, b_addrs)` into `q[0]`.
    fn vm_eq_point_eval(&mut self, a_addrs: &[usize], b_addrs: &[usize]) -> QVal {
        assert_eq!(a_addrs.len(), b_addrs.len());
        if a_addrs.is_empty() {
            self.set_q_scalar(0, 1);
            return self.regs.q[0];
        }
        // Scratch slot 15 holds running product `acc`
        let acc_slot = 15usize;
        for i in 0..a_addrs.len() {
            self.load_q_from_addr(a_addrs[i], 0); // q0 = x
            self.load_q_from_addr(b_addrs[i], 1); // q1 = y
            self.step_quintic(QA_MUL, q_zero()); // q0 = x*y
            self.step_reg_route(RR_Q_TO_Q, 1, 0, 0); // q1 = x*y
            self.step_quintic(QA_ADD, q_zero()); // q0 = 2*x*y
            self.load_q_from_addr(a_addrs[i], 1);
            self.step_quintic(QA_SUB, q_zero()); // q0 = 2*x*y - x
            self.load_q_from_addr(b_addrs[i], 1);
            self.step_quintic(QA_SUB, q_zero()); // q0 = 2*x*y - x - y
            self.set_q_scalar(1, 1);
            self.step_quintic(QA_ADD, q_zero()); // q0 = factor
            if i == 0 {
                self.store_q_to_addr(acc_slot, 0);
            } else {
                self.load_q_from_addr(acc_slot, 1);
                self.step_quintic(QA_MUL, q_zero());
                self.store_q_to_addr(acc_slot, 0);
            }
        }
        self.load_q_from_addr(acc_slot, 0)
    }

    /// Compute `eval_select(var_u32, point_addrs)` into `q[0]`.
    fn vm_eval_select(&mut self, var: u32, point_addrs: &[usize]) -> QVal {
        let acc_slot = 14usize;
        let mut cur = var;
        for (idx, &p_addr) in point_addrs.iter().rev().enumerate() {
            let vm1 = subp(cur, 1);
            self.load_q_from_addr(p_addr, 0);
            self.step_set_const_u0(vm1);
            self.step_quintic(QA_MUL_BASE, q_zero()); // q0 = r * (cur - 1)
            self.set_q_scalar(1, 1);
            self.step_quintic(QA_ADD, q_zero()); // q0 = term
            if idx == 0 {
                self.store_q_to_addr(acc_slot, 0);
            } else {
                self.load_q_from_addr(acc_slot, 1);
                self.step_quintic(QA_MUL, q_zero());
                self.store_q_to_addr(acc_slot, 0);
            }
            if idx + 1 < point_addrs.len() {
                cur = mulp(cur, cur);
            }
        }
        self.load_q_from_addr(acc_slot, 0)
    }

    /// Combine `eval_addrs` with `gamma_addr` starting at `first_power` via Horner into `q[0]`.
    fn vm_combine_evals_with_gamma(
        &mut self,
        eval_addrs: &[usize],
        gamma_addr: usize,
        first_power: usize,
    ) -> QVal {
        if eval_addrs.is_empty() {
            self.set_q_scalar(0, 0);
            return self.regs.q[0];
        }
        self.load_q_from_addr(*eval_addrs.last().unwrap(), 0);
        for &addr in eval_addrs[..eval_addrs.len() - 1].iter().rev() {
            self.load_q_from_addr(gamma_addr, 1);
            self.step_quintic(QA_MUL, q_zero());
            self.load_q_from_addr(addr, 1);
            self.step_quintic(QA_ADD, q_zero());
        }
        for _ in 0..first_power {
            self.load_q_from_addr(gamma_addr, 1);
            self.step_quintic(QA_MUL, q_zero());
        }
        self.regs.q[0]
    }

    /// Compute `eq_evals_from_point(point_addrs)` storing `2^k` results in scratch slots starting at `dst_base`.
    fn vm_eq_evals_from_point(&mut self, point_addrs: &[usize], dst_base: usize) -> Vec<usize> {
        self.set_q_scalar(0, 1);
        self.store_q_to_addr(dst_base, 0);
        let mut len = 1usize;
        for &r_addr in point_addrs.iter().rev() {
            for i in 0..len {
                self.load_q_from_addr(dst_base + i, 0); // q0 = v
                if len == 1 {
                    self.load_q_from_addr(r_addr, 1); // q1 = r_i = v_hi
                } else {
                    self.load_q_from_addr(r_addr, 1);
                    self.step_quintic(QA_MUL, q_zero()); // q0 = v_hi
                    self.step_reg_route(RR_Q_TO_Q, 1, 0, 0); // q1 = v_hi
                    self.load_q_from_addr(dst_base + i, 0); // q0 = v
                }
                // v_lo = q0 - q1 -> store to dst_base + i; v_hi = q1 -> store to dst_base + len + i
                self.step_quintic(QA_SUB, q_zero()); // q0 = v_lo
                self.store_q_to_addr(dst_base + i, 0);
                self.store_q_to_addr(dst_base + len + i, 1);
            }
            len *= 2;
        }
        (0..len).map(|i| dst_base + i).collect()
    }

    /// Fold a base-field row (`row_vals` in memory / proof) by `fold_rand_addrs` via `WF_FOLD_BASE` + `WF_FOLD_QUINTIC` into `q[0]`.
    fn vm_fold_base_row(&mut self, row_vals: &[u32], fold_rand_addrs: &[usize], scratch_base: usize) -> QVal {
        let half = row_vals.len() / 2;
        self.load_q_from_addr(fold_rand_addrs[0], 2);
        for i in 0..half {
            self.step_set_const_u0(row_vals[i + half]);
            self.step_reg_route(RR_U_TO_U, 1, 0, 0);
            self.step_set_const_u0(row_vals[i]);
            self.step_whir_fold(WF_FOLD_BASE, 0);
            self.store_q_to_addr(scratch_base + i, 0);
        }
        self.vm_fold_quintic_slots(scratch_base, half, &fold_rand_addrs[1..])
    }

    /// Fold `len` quintic values at `scratch_base..scratch_base+len` by `fold_rand_addrs` via `WF_FOLD_QUINTIC` into `q[0]`.
    fn vm_fold_quintic_slots(
        &mut self,
        scratch_base: usize,
        mut len: usize,
        fold_rand_addrs: &[usize],
    ) -> QVal {
        for &r_addr in fold_rand_addrs {
            let half = len / 2;
            self.load_q_from_addr(r_addr, 2);
            for i in 0..half {
                self.load_q_from_addr(scratch_base + i, 0);
                self.load_q_from_addr(scratch_base + i + half, 1);
                self.step_whir_fold(WF_FOLD_QUINTIC, 0);
                self.store_q_to_addr(scratch_base + i, 0);
            }
            len = half;
        }
        self.load_q_from_addr(scratch_base, 0)
    }

    /// Hash a flat slice of KoalaBear words via Poseidon2-w24 sponge (using scratch mem slots `s0, s1`) into `regs.u`.
    fn vm_poseidon2_leaf(&mut self, words: &[u32], scratch_s0: usize, scratch_s1: usize) -> [u32; 8] {
        let num_chunks = words.len().div_ceil(16);
        let mut last_dig = [0u32; 8];
        for (ci, chunk) in words.chunks(16).enumerate() {
            // Pack chunk[0..8] into scratch_s0 and chunk[8..16] into scratch_s1
            self.step_reg_route(RR_ZERO_U, 0, 0, 0);
            let lo_len = chunk.len().min(8);
            for j in (0..lo_len).rev() {
                self.step_set_const_u0(chunk[j]);
                if j > 0 {
                    self.step_reg_route(RR_U_TO_U, j as u8, 0, 0);
                }
            }
            let val_lo = self.regs.u;
            self.step_mem_store(scratch_s0, val_lo);

            if chunk.len() > 8 {
                self.step_reg_route(RR_ZERO_U, 0, 0, 0);
                let hi_len = chunk.len() - 8;
                for j in (0..hi_len).rev() {
                    self.step_set_const_u0(chunk[8 + j]);
                    if j > 0 {
                        self.step_reg_route(RR_U_TO_U, j as u8, 0, 0);
                    }
                }
                let val_hi = self.regs.u;
                self.step_mem_store(scratch_s1, val_hi);
            }
            last_dig = self.step_leaf24_absorb_from_mem(
                scratch_s0,
                scratch_s1,
                chunk.len(),
                ci == 0,
                ci + 1 == num_chunks,
            );
        }
        last_dig
    }

    /// Exact Plonky3 `get_challenge_stir_queries` matching `query_sampler.rs`!
    fn vm_sample_stir_queries(
        &mut self,
        domain_size: usize,
        folding_factor: usize,
        num_queries: usize,
        max_draws: usize,
    ) -> Vec<usize> {
        let folded_domain_size = domain_size >> folding_factor;
        let target = num_queries.min(folded_domain_size);
        let k = folded_domain_size.ilog2() as usize;
        assert!(k <= MAX_SINGLE_SAMPLE_BITS);
        let m = sampling_bits_threshold(k);
        let mask = (1u32 << k) - 1;
        let mut collected: Vec<usize> = Vec::with_capacity(target);
        let mut draws = 0usize;
        while collected.len() < target && draws < max_draws {
            let r = self.step_tr_squeeze_u0();
            draws += 1;
            if r < m {
                let idx = (r & mask) as usize;
                if !collected.contains(&idx) {
                    collected.push(idx);
                }
            }
        }
        if collected.len() != target {
            // Fail closed!
            self.step_set_const_u0(1);
            self.step_assert_u_eq(1, [0; 8]);
        }
        collected.sort_unstable();
        collected
    }

    /// Verify a complete Plonky3 `PrunedMerklePaths` using `StepKind::MerkleOpening` at every compression!
    fn vm_verify_pruned_merkle_multiproof(
        &mut self,
        depth: usize,
        leaf_mem_addrs: &[usize],
        sorted_indices: &[usize],
        siblings: &[[u32; 8]],
        claimed_sib_count: usize,
        expected_root: [u32; 8],
        sib_scratch_addr: usize,
        scratch_base: usize,
    ) {
        if depth == 0 {
            self.step_mem_load(leaf_mem_addrs[0]);
            self.step_assert_u_eq(8, expected_root);
            if claimed_sib_count != 0 {
                self.step_set_const_u0(1);
                self.step_assert_u_eq(1, [0; 8]);
            }
            return;
        }
        let mut active: Vec<(usize, usize)> = sorted_indices
            .iter()
            .copied()
            .zip(leaf_mem_addrs.iter().copied())
            .collect();
        let mut sib_pos = 0usize;
        let mut buf_toggle = 0usize;
        for level in 0..depth {
            let is_last = level + 1 == depth;
            let dst_base = scratch_base + buf_toggle * 512;
            buf_toggle ^= 1;
            let mut next_active: Vec<(usize, usize)> = Vec::with_capacity(active.len());
            let mut i = 0usize;
            while i < active.len() {
                let (idx, addr) = active[i];
                let parent_idx = idx >> 1;
                let dst_addr = dst_base + next_active.len();
                if (idx & 1) == 0 && i + 1 < active.len() && active[i + 1].0 == idx + 1 {
                    let sib_addr = active[i + 1].1;
                    let cur_dig = self.step_mem_load(addr);
                    let sib_dig = self.mem.read(sib_addr);
                    let parent = self.step_merkle_compress(
                        cur_dig,
                        sib_dig,
                        false,
                        sib_addr,
                        is_last,
                        expected_root,
                    );
                    if !is_last {
                        self.step_mem_store(dst_addr, parent);
                    }
                    next_active.push((parent_idx, dst_addr));
                    i += 2;
                } else {
                    if sib_pos >= claimed_sib_count || sib_pos >= siblings.len() {
                        self.step_set_const_u0(1);
                        self.step_assert_u_eq(1, [0; 8]);
                        return;
                    }
                    let sib_dig = siblings[sib_pos];
                    sib_pos += 1;
                    // Materialize sibling into dedicated authenticated VM memory slot `sib_scratch_addr`
                    for j in (0..8).rev() {
                        self.step_set_const_u0(sib_dig[j]);
                        if j > 0 {
                            self.step_reg_route(RR_U_TO_U, j as u8, 0, 0);
                        }
                    }
                    let sv = self.regs.u;
                    self.step_mem_store(sib_scratch_addr, sv);

                    let cur_dig = self.step_mem_load(addr);
                    let parent = self.step_merkle_compress(
                        cur_dig,
                        sib_dig,
                        (idx & 1) == 1,
                        sib_scratch_addr,
                        is_last,
                        expected_root,
                    );
                    if !is_last {
                        self.step_mem_store(dst_addr, parent);
                    }
                    next_active.push((parent_idx, dst_addr));
                    i += 1;
                }
            }
            active = next_active;
        }
        // Assert exact sibling consumption
        self.step_set_const_u0(sib_pos as u32);
        let mut exp = [0u32; 8];
        exp[0] = claimed_sib_count as u32;
        self.step_assert_u_eq(1, exp);
    }
}

// ---------------------------------------------------------------------------
// Complete Parsed Proof Structure (with strict canonical proof-tape cursor reading)
// ---------------------------------------------------------------------------

struct ParsedWhirOpeningNative {
    initial_ood_answers: Vec<usize>, // mem addrs of QVals
    initial_sc_polys: Vec<[usize; 2]>,
    initial_sc_pows: Vec<u32>,
    rounds: Vec<ParsedWhirRoundNative>,
    final_poly: Vec<usize>,
    final_pow: u32,
    final_openings: ParsedOpeningsNative,
    final_sc_polys: Vec<[usize; 2]>,
    final_sc_pows: Vec<u32>,
}

struct ParsedWhirRoundNative {
    commitment: [u32; 8],
    ood_answers: Vec<usize>,
    pow_witness: u32,
    openings: ParsedOpeningsNative,
    sc_polys: Vec<[usize; 2]>,
    sc_pows: Vec<u32>,
}

enum ParsedOpeningsNative {
    Base {
        rows: Vec<Vec<u32>>,
        sib_count: usize,
        siblings: Vec<[u32; 8]>,
    },
    Extension {
        rows: Vec<Vec<QVal>>,
        sib_count: usize,
        siblings: Vec<[u32; 8]>,
    },
}

struct ParsedSparkLayerNative {
    rounds: Vec<[usize; 3]>,
    product_left: [usize; 4],
    product_right: [usize; 4],
    dp_left: Vec<usize>,
    dp_right: Vec<usize>,
    dp_weight: Vec<usize>,
}

struct WhirConstraintNative {
    gamma_addr: usize,
    first_power: usize,
    num_variables: usize,
    eq_point_addrs: Vec<Vec<usize>>,
    select_vars: Vec<u32>,
}

impl<'a> TraceVmEngine<'a> {
    fn parse_whir_sumcheck_from_tape(
        &mut self,
        rounds: usize,
        pow_bits: usize,
    ) -> (Vec<[usize; 2]>, Vec<u32>) {
        self.expect_proof_const(rounds as u32);
        let mut polys = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            self.read_proof_q(0);
            let a0 = self.store_q_val(0);
            self.read_proof_q(0);
            let a1 = self.store_q_val(0);
            polys.push([a0, a1]);
        }
        let pow_len = if pow_bits > 0 { rounds } else { 0 };
        self.expect_proof_const(pow_len as u32);
        let mut pows = Vec::with_capacity(pow_len);
        for _ in 0..pow_len {
            pows.push(self.step_proof_read_word());
        }
        (polys, pows)
    }

    fn parse_whir_openings_from_tape(
        &mut self,
        is_base: bool,
        target_queries: usize,
        row_width: usize,
        max_pruned_siblings: usize,
        total_sib_count: &mut usize,
    ) -> ParsedOpeningsNative {
        self.expect_proof_const(if is_base {
            TAG_QUERY_BASE
        } else {
            TAG_QUERY_EXTENSION
        });
        self.expect_proof_const(target_queries as u32);
        if is_base {
            let mut rows = Vec::with_capacity(target_queries);
            for _ in 0..target_queries {
                self.expect_proof_const(row_width as u32);
                let mut row = Vec::with_capacity(row_width);
                for _ in 0..row_width {
                    row.push(self.step_proof_read_word());
                }
                rows.push(row);
            }
            let sc = self.step_proof_read_word() as usize;
            if sc > max_pruned_siblings {
                self.step_set_const_u0(1);
                self.step_assert_u_eq(1, [0; 8]);
            }
            *total_sib_count += sc;
            let mut siblings = Vec::with_capacity(max_pruned_siblings);
            for si in 0..max_pruned_siblings {
                let d = self.read_proof_digest_to_u();
                if si >= sc && d != [0u32; 8] {
                    self.step_assert_u_eq(8, [0; 8]);
                }
                siblings.push(d);
            }
            ParsedOpeningsNative::Base {
                rows,
                sib_count: sc,
                siblings,
            }
        } else {
            let mut rows = Vec::with_capacity(target_queries);
            for _ in 0..target_queries {
                self.expect_proof_const(row_width as u32);
                let mut row = Vec::with_capacity(row_width);
                for _ in 0..row_width {
                    row.push(self.read_proof_q(0));
                }
                rows.push(row);
            }
            let sc = self.step_proof_read_word() as usize;
            if sc > max_pruned_siblings {
                self.step_set_const_u0(1);
                self.step_assert_u_eq(1, [0; 8]);
            }
            *total_sib_count += sc;
            let mut siblings = Vec::with_capacity(max_pruned_siblings);
            for si in 0..max_pruned_siblings {
                let d = self.read_proof_digest_to_u();
                if si >= sc && d != [0u32; 8] {
                    self.step_assert_u_eq(8, [0; 8]);
                }
                siblings.push(d);
            }
            ParsedOpeningsNative::Extension {
                rows,
                sib_count: sc,
                siblings,
            }
        }
    }

    fn parse_whir_opening_from_tape(
        &mut self,
        spec: &WhirOpeningSpec,
        total_sib_count: &mut usize,
    ) -> ParsedWhirOpeningNative {
        self.expect_proof_const(spec.commitment_ood_samples as u32);
        let mut initial_ood_answers = Vec::with_capacity(spec.commitment_ood_samples);
        for _ in 0..spec.commitment_ood_samples {
            self.read_proof_q(0);
            initial_ood_answers.push(self.store_q_val(0));
        }
        let (initial_sc_polys, initial_sc_pows) = self.parse_whir_sumcheck_from_tape(
            spec.initial_folding_factor,
            spec.starting_folding_pow_bits,
        );
        self.expect_proof_const(spec.rounds.len() as u32);
        let mut rounds = Vec::with_capacity(spec.rounds.len());
        for (idx, rspec) in spec.rounds.iter().enumerate() {
            self.expect_proof_const(TAG_SOME);
            self.expect_proof_const(1);
            let commitment = self.read_proof_digest_to_u();
            self.expect_proof_const(rspec.ood_samples as u32);
            let mut ood_answers = Vec::with_capacity(rspec.ood_samples);
            for _ in 0..rspec.ood_samples {
                self.read_proof_q(0);
                ood_answers.push(self.store_q_val(0));
            }
            let pow_witness = self.step_proof_read_word();
            let openings = self.parse_whir_openings_from_tape(
                idx == 0,
                rspec.target_queries(),
                rspec.row_width(),
                rspec.max_pruned_siblings,
                total_sib_count,
            );
            let (sc_polys, sc_pows) =
                self.parse_whir_sumcheck_from_tape(rspec.next_folding_factor, rspec.folding_pow_bits);
            rounds.push(ParsedWhirRoundNative {
                commitment,
                ood_answers,
                pow_witness,
                openings,
                sc_polys,
                sc_pows,
            });
        }
        let fr = &spec.final_round;
        self.expect_proof_const(TAG_SOME);
        self.expect_proof_const(fr.final_poly_len() as u32);
        let mut final_poly = Vec::with_capacity(fr.final_poly_len());
        for _ in 0..fr.final_poly_len() {
            self.read_proof_q(0);
            final_poly.push(self.store_q_val(0));
        }
        let final_pow = self.step_proof_read_word();
        let final_openings = self.parse_whir_openings_from_tape(
            spec.rounds.is_empty(),
            fr.target_queries(),
            fr.row_width(),
            fr.max_pruned_siblings,
            total_sib_count,
        );
        let (final_sc_polys, final_sc_pows) = if fr.final_sumcheck_rounds == 0 {
            self.expect_proof_const(TAG_NONE);
            (vec![], vec![])
        } else {
            self.expect_proof_const(TAG_SOME);
            self.parse_whir_sumcheck_from_tape(fr.final_sumcheck_rounds, fr.final_folding_pow_bits)
        };
        ParsedWhirOpeningNative {
            initial_ood_answers,
            initial_sc_polys,
            initial_sc_pows,
            rounds,
            final_poly,
            final_pow,
            final_openings,
            final_sc_polys,
            final_sc_pows,
        }
    }

    fn run_whir_sc_rounds(
        &mut self,
        claimed_addr: usize,
        polys: &[[usize; 2]],
        pows: &[u32],
        pow_bits: usize,
        rand_dst_base: &mut usize,
    ) -> Vec<usize> {
        let mut out = Vec::with_capacity(polys.len());
        for (i, &[a0, ainf]) in polys.iter().enumerate() {
            self.load_q_from_addr(a0, 1);
            self.tr_observe_q(1);
            self.load_q_from_addr(ainf, 2);
            self.tr_observe_q(2);
            if pow_bits > 0 {
                self.step_set_const_u0(pows[i]);
                self.tr_check_pow(pow_bits, true);
            }
            self.tr_sample_ext(3);
            let r_addr = *rand_dst_base;
            *rand_dst_base += 1;
            self.store_q_to_addr(r_addr, 3);
            self.load_q_from_addr(claimed_addr, 0);
            self.step_quintic(QA_WHIR_QUAD, q_zero());
            self.store_q_to_addr(claimed_addr, 0);
            out.push(r_addr);
        }
        out
    }

    /// Execute one complete WHIR opening (`verify_whir_opening_core`) inside the Trace VM!
    /// Uses scratch memory `SCRATCH_BASE..MEM_SLOTS` (2,048 slots, reclaimed after each WHIR opening!).
    fn verify_whir_opening_vm(
        &mut self,
        spec: &WhirOpeningSpec,
        initial_root: [u32; 8],
        init_eq_point_addrs: Vec<Vec<usize>>,
        init_eq_eval_addrs: Vec<usize>,
        proof: &ParsedWhirOpeningNative,
        stage_label: &str,
    ) {
        // Scratch layout inside SCRATCH_BASE..MEM_SLOTS (4,096 slots):
        //   +0: claimed_eval
        //   +1..+63: gamma / metadata
        //   +63: single-slot sibling scratch (`sib_scratch`)
        //   +64..+576: round leaf digests (up to 512)
        //   +576..+1088: round fold results (up to 512)
        //   +1088..+2112: Merkle ping-pong buffers (2 x 512)
        //   +2112..+2624: fold row scratch (up to 512)
        //   +2624..+4096: folding randoms & OOD coords (up to 1,472)
        let claimed_addr = SCRATCH_BASE;
        let sib_scratch = SCRATCH_BASE + 63;
        let leaf_base = SCRATCH_BASE + 64;
        let fold_base = SCRATCH_BASE + 576;
        let merkle_base = SCRATCH_BASE + 1088;
        let row_scratch = SCRATCH_BASE + 2112;
        let mut meta_ptr = SCRATCH_BASE + 1;
        let mut alloc_scratch = |n: usize| -> usize {
            let p = meta_ptr;
            meta_ptr += n;
            assert!(meta_ptr <= sib_scratch, "WHIR meta scratch overflow");
            p
        };

        self.tr_sample_ext(0);
        let gamma0_addr = alloc_scratch(1);
        self.store_q_to_addr(gamma0_addr, 0);
        self.vm_combine_evals_with_gamma(&init_eq_eval_addrs, gamma0_addr, 0);
        self.store_q_to_addr(claimed_addr, 0);

        let mut constraints = vec![WhirConstraintNative {
            gamma_addr: gamma0_addr,
            first_power: 0,
            num_variables: spec.num_variables,
            eq_point_addrs: init_eq_point_addrs,
            select_vars: vec![],
        }];

        let mut round_fold_rands: Vec<Vec<usize>> = Vec::with_capacity(spec.rounds.len() + 2);
        let mut rand_ptr = SCRATCH_BASE + 2624;
        let fold_0 = self.run_whir_sc_rounds(
            claimed_addr,
            &proof.initial_sc_polys,
            &proof.initial_sc_pows,
            spec.starting_folding_pow_bits,
            &mut rand_ptr,
        );
        round_fold_rands.push(fold_0);

        let mut prev_commitment = initial_root;
        for (idx, (rspec, rproof)) in spec.rounds.iter().zip(proof.rounds.iter()).enumerate() {
            for &w in &rproof.commitment {
                self.tr_observe_const(w);
            }
            let mut r_ood_pts: Vec<Vec<usize>> = Vec::with_capacity(rspec.ood_samples);
            for &ans_addr in &rproof.ood_answers {
                self.tr_sample_ext(0);
                let mut pt_addrs = vec![0usize; rspec.num_variables];
                for j in (0..rspec.num_variables).rev() {
                    let slot = rand_ptr;
                    rand_ptr += 1;
                    assert!(rand_ptr <= MEM_SLOTS);
                    self.store_q_to_addr(slot, 0);
                    pt_addrs[j] = slot;
                    if j > 0 {
                        self.step_quintic(QA_SQUARE, q_zero());
                    }
                }
                self.load_q_from_addr(ans_addr, 0);
                self.tr_observe_q(0);
                r_ood_pts.push(pt_addrs);
            }

            if rspec.pow_bits > 0 {
                self.step_set_const_u0(rproof.pow_witness);
                self.tr_check_pow(rspec.pow_bits, true);
            }
            let _checkpoint = self.step_tr_squeeze_u0();

            let sorted_indices = self.vm_sample_stir_queries(
                rspec.domain_size,
                rspec.folding_factor,
                rspec.num_queries,
                rspec.max_query_draws,
            );
            self.tr_sample_ext(0);
            let gamma_addr = alloc_scratch(1);
            self.store_q_to_addr(gamma_addr, 0);

            let cur_fold_rand = round_fold_rands.last().unwrap().clone();
            let (leaf_addrs, fold_addrs, sib_count, sibs_slice): (Vec<usize>, Vec<usize>, usize, &[[u32; 8]]) = match &rproof.openings {
                ParsedOpeningsNative::Base {
                    rows,
                    sib_count,
                    siblings,
                } => {
                    let mut l_addrs = Vec::with_capacity(rows.len());
                    let mut f_addrs = Vec::with_capacity(rows.len());
                    for (qi, row) in rows.iter().enumerate() {
                        let dig = self.vm_poseidon2_leaf(row, 10, 11);
                        let la = leaf_base + qi;
                        self.step_mem_store(la, dig);
                        l_addrs.push(la);

                        self.vm_fold_base_row(row, &cur_fold_rand, row_scratch);
                        let fa = fold_base + qi;
                        self.store_q_to_addr(fa, 0);
                        f_addrs.push(fa);
                    }
                    (l_addrs, f_addrs, *sib_count, siblings.as_slice())
                }
                ParsedOpeningsNative::Extension {
                    rows,
                    sib_count,
                    siblings,
                } => {
                    let mut l_addrs = Vec::with_capacity(rows.len());
                    let mut f_addrs = Vec::with_capacity(rows.len());
                    for (qi, row) in rows.iter().enumerate() {
                        let flat: Vec<u32> = row.iter().flat_map(|q| q.iter().copied()).collect();
                        let dig = self.vm_poseidon2_leaf(&flat, 10, 11);
                        let la = leaf_base + qi;
                        self.step_mem_store(la, dig);
                        l_addrs.push(la);

                        for (ri, qv) in row.iter().enumerate() {
                            for c_idx in 0..5u8 {
                                self.step_set_const_u0(qv[c_idx as usize]);
                                self.step_reg_route(RR_U0_TO_Q_COORD, 0, c_idx, 0);
                            }
                            self.store_q_to_addr(row_scratch + ri, 0);
                        }
                        self.vm_fold_quintic_slots(row_scratch, row.len(), &cur_fold_rand);
                        let fa = fold_base + qi;
                        self.store_q_to_addr(fa, 0);
                        f_addrs.push(fa);
                    }
                    (l_addrs, f_addrs, *sib_count, siblings.as_slice())
                }
            };

            self.vm_verify_pruned_merkle_multiproof(
                rspec.tree_depth(),
                &leaf_addrs,
                &sorted_indices,
                sibs_slice,
                sib_count,
                prev_commitment,
                sib_scratch,
                merkle_base,
            );

            let exp_bits = rspec.tree_depth().max(1) as u8;
            let mut stir_vars = Vec::with_capacity(sorted_indices.len());
            for &q_idx in &sorted_indices {
                self.step_set_const_u0(rspec.folded_domain_gen);
                self.step_reg_route(RR_U_TO_U, 1, 0, 0);
                self.step_set_const_u0(q_idx as u32);
                self.step_reg_route(RR_U_TO_U, 2, 0, 0);
                self.step_whir_fold(WF_POW_BASE, exp_bits);
                stir_vars.push(self.regs.u[0]);
            }

            let mut comb_addrs = rproof.ood_answers.clone();
            comb_addrs.extend(fold_addrs);
            self.vm_combine_evals_with_gamma(&comb_addrs, gamma_addr, 1);
            self.load_q_from_addr(claimed_addr, 1);
            self.step_quintic(QA_ADD, q_zero());
            self.store_q_to_addr(claimed_addr, 0);

            constraints.push(WhirConstraintNative {
                gamma_addr,
                first_power: 1,
                num_variables: rspec.num_variables,
                eq_point_addrs: r_ood_pts,
                select_vars: stir_vars,
            });

            let next_fold = self.run_whir_sc_rounds(
                claimed_addr,
                &rproof.sc_polys,
                &rproof.sc_pows,
                rspec.folding_pow_bits,
                &mut rand_ptr,
            );
            round_fold_rands.push(next_fold);
            prev_commitment = rproof.commitment;
            self.mark_stage(&format!("{stage_label}_round_{idx}"));
        }

        // Final poly observation & final round queries
        for &fp_addr in &proof.final_poly {
            self.load_q_from_addr(fp_addr, 0);
            self.tr_observe_q(0);
        }
        let fr = &spec.final_round;
        if fr.pow_bits > 0 {
            self.step_set_const_u0(proof.final_pow);
            self.tr_check_pow(fr.pow_bits, true);
        }
        let final_indices = self.vm_sample_stir_queries(
            fr.domain_size,
            fr.folding_factor,
            fr.num_queries,
            fr.max_query_draws,
        );

        let last_fold_rand = round_fold_rands.last().unwrap().clone();
        let (f_leaf_addrs, f_fold_addrs, f_sib_count, f_sibs_slice): (Vec<usize>, Vec<usize>, usize, &[[u32; 8]]) = match &proof.final_openings {
            ParsedOpeningsNative::Base {
                rows,
                sib_count,
                siblings,
            } => {
                let mut l_addrs = Vec::with_capacity(rows.len());
                let mut f_addrs = Vec::with_capacity(rows.len());
                for (qi, row) in rows.iter().enumerate() {
                    let dig = self.vm_poseidon2_leaf(row, 10, 11);
                    let la = leaf_base + qi;
                    self.step_mem_store(la, dig);
                    l_addrs.push(la);
                    self.vm_fold_base_row(row, &last_fold_rand, row_scratch);
                    let fa = fold_base + qi;
                    self.store_q_to_addr(fa, 0);
                    f_addrs.push(fa);
                }
                (l_addrs, f_addrs, *sib_count, siblings.as_slice())
            }
            ParsedOpeningsNative::Extension {
                rows,
                sib_count,
                siblings,
            } => {
                let mut l_addrs = Vec::with_capacity(rows.len());
                let mut f_addrs = Vec::with_capacity(rows.len());
                for (qi, row) in rows.iter().enumerate() {
                    let flat: Vec<u32> = row.iter().flat_map(|q| q.iter().copied()).collect();
                    let dig = self.vm_poseidon2_leaf(&flat, 10, 11);
                    let la = leaf_base + qi;
                    self.step_mem_store(la, dig);
                    l_addrs.push(la);
                    for (ri, qv) in row.iter().enumerate() {
                        for c_idx in 0..5u8 {
                            self.step_set_const_u0(qv[c_idx as usize]);
                            self.step_reg_route(RR_U0_TO_Q_COORD, 0, c_idx, 0);
                        }
                        self.store_q_to_addr(row_scratch + ri, 0);
                    }
                    self.vm_fold_quintic_slots(row_scratch, row.len(), &last_fold_rand);
                    let fa = fold_base + qi;
                    self.store_q_to_addr(fa, 0);
                    f_addrs.push(fa);
                }
                (l_addrs, f_addrs, *sib_count, siblings.as_slice())
            }
        };

        self.vm_verify_pruned_merkle_multiproof(
            fr.tree_depth(),
            &f_leaf_addrs,
            &final_indices,
            f_sibs_slice,
            f_sib_count,
            prev_commitment,
            sib_scratch,
            merkle_base,
        );

        let f_exp_bits = fr.tree_depth().max(1) as u8;
        for (&q_idx, &fold_addr) in final_indices.iter().zip(f_fold_addrs.iter()) {
            self.step_set_const_u0(fr.folded_domain_gen);
            self.step_reg_route(RR_U_TO_U, 1, 0, 0);
            self.step_set_const_u0(q_idx as u32);
            self.step_reg_route(RR_U_TO_U, 2, 0, 0);
            self.step_whir_fold(WF_POW_BASE, f_exp_bits);
            let z_val = self.regs.u[0];
            self.load_q_from_addr(*proof.final_poly.last().unwrap(), 0);
            for &coeff_addr in proof.final_poly[..proof.final_poly.len() - 1].iter().rev() {
                self.load_q_from_addr(coeff_addr, 1);
                self.step_set_const_u0(z_val);
                self.step_whir_fold(WF_HORNER_BASE, 0);
            }
            self.load_q_from_addr(fold_addr, 1);
            self.step_quintic(QA_EQ_ASSERT, q_zero());
        }

        let final_sc_rand = self.run_whir_sc_rounds(
            claimed_addr,
            &proof.final_sc_polys,
            &proof.final_sc_pows,
            fr.final_folding_pow_bits,
            &mut rand_ptr,
        );
        round_fold_rands.push(final_sc_rand.clone());

        let full_rand: Vec<usize> = round_fold_rands.into_iter().flatten().collect();
        let total_vars = full_rand.len();
        let grand_slot = 13usize;
        self.set_q_scalar(0, 0);
        self.store_q_to_addr(grand_slot, 0);
        for con in &constraints {
            let local = &full_rand[total_vars - con.num_variables..];
            let mut weight_addrs = Vec::with_capacity(con.eq_point_addrs.len() + con.select_vars.len());
            let mut w_slot = leaf_base;
            for pt_addrs in &con.eq_point_addrs {
                self.vm_eq_point_eval(pt_addrs, local);
                self.store_q_to_addr(w_slot, 0);
                weight_addrs.push(w_slot);
                w_slot += 1;
            }
            for &var in &con.select_vars {
                self.vm_eval_select(var, local);
                self.store_q_to_addr(w_slot, 0);
                weight_addrs.push(w_slot);
                w_slot += 1;
            }
            self.vm_combine_evals_with_gamma(&weight_addrs, con.gamma_addr, con.first_power);
            self.load_q_from_addr(grand_slot, 1);
            self.step_quintic(QA_ADD, q_zero());
            self.store_q_to_addr(grand_slot, 0);
        }

        for (i, &fp_addr) in proof.final_poly.iter().enumerate() {
            self.load_q_from_addr(fp_addr, 0);
            self.store_q_to_addr(row_scratch + i, 0);
        }
        self.vm_fold_quintic_slots(row_scratch, proof.final_poly.len(), &final_sc_rand);
        self.load_q_from_addr(grand_slot, 1);
        self.step_quintic(QA_MUL, q_zero());
        self.load_q_from_addr(claimed_addr, 1);
        self.step_quintic(QA_EQ_ASSERT, q_zero());
        self.mark_stage(&format!("{stage_label}_final"));
    }

    fn verify_spark_batched_product_vm(
        &mut self,
        root_addrs: &[usize; 4],
        dp_claim_addrs: &[usize],
        layers: &[ParsedSparkLayerNative],
        stage_label: &str,
    ) -> (Vec<usize>, Vec<usize>, [usize; 4], Vec<usize>, Vec<usize>, Vec<usize>) {
        let mut claim_addrs: Vec<usize> = root_addrs.to_vec();
        let mut parent_point_addrs: Vec<usize> = Vec::new();
        let mut dp_point_addrs: Vec<usize> = Vec::new();
        let mut leaf_dp_l = Vec::new();
        let mut leaf_dp_r = Vec::new();
        let mut leaf_dp_w = Vec::new();

        for (layer_idx, layer) in layers.iter().enumerate() {
            let include_dp = layer_idx + 1 == layers.len() && !dp_claim_addrs.is_empty();
            if include_dp {
                claim_addrs.extend_from_slice(dp_claim_addrs);
            }
            for &ca in &claim_addrs {
                self.load_q_from_addr(ca, 0);
                self.tr_observe_q(0);
            }
            let mut coeff_addrs = Vec::with_capacity(claim_addrs.len());
            for j in 0..claim_addrs.len() {
                self.tr_sample_ext(0);
                let ca = SCRATCH_BASE + j;
                self.store_q_to_addr(ca, 0);
                coeff_addrs.push(ca);
            }
            let claim_slot = SCRATCH_BASE + 22;
            self.set_q_scalar(0, 0);
            self.store_q_to_addr(claim_slot, 0);
            for (&cla, &coa) in claim_addrs.iter().zip(coeff_addrs.iter()) {
                self.load_q_from_addr(cla, 0);
                self.load_q_from_addr(coa, 1);
                self.step_quintic(QA_MUL, q_zero());
                self.load_q_from_addr(claim_slot, 1);
                self.step_quintic(QA_ADD, q_zero());
                self.store_q_to_addr(claim_slot, 0);
            }
            self.load_q_from_addr(claim_slot, 0);
            self.tr_observe_q(0);

            let mut alpha_addrs = Vec::with_capacity(layer.rounds.len());
            for (ri, &[c0a, c2a, c3a]) in layer.rounds.iter().enumerate() {
                self.load_q_from_addr(c0a, 1);
                self.tr_observe_q(1);
                self.load_q_from_addr(c2a, 2);
                self.tr_observe_q(2);
                self.load_q_from_addr(c3a, 3);
                self.tr_observe_q(3);
                let r_val = self.tr_sample_ext(0);
                let ra = SCRATCH_BASE + 52 + ri;
                self.store_q_to_addr(ra, 0);
                alpha_addrs.push(ra);
                self.load_q_from_addr(claim_slot, 0);
                self.step_quintic(QA_SPARTAN_CUBIC, r_val);
                self.store_q_to_addr(claim_slot, 0);
            }

            let eq_slot = SCRATCH_BASE + 23;
            if parent_point_addrs.is_empty() {
                self.set_q_scalar(0, 1);
            } else {
                self.vm_eq_point_eval(&parent_point_addrs, &alpha_addrs);
            }
            self.store_q_to_addr(eq_slot, 0);

            let exp_prod_slot = SCRATCH_BASE + 24;
            self.set_q_scalar(0, 0);
            self.store_q_to_addr(exp_prod_slot, 0);
            for k in 0..4 {
                self.load_q_from_addr(layer.product_left[k], 0);
                self.load_q_from_addr(layer.product_right[k], 1);
                self.step_quintic(QA_MUL, q_zero());
                self.load_q_from_addr(coeff_addrs[k], 1);
                self.step_quintic(QA_MUL, q_zero());
                self.load_q_from_addr(exp_prod_slot, 1);
                self.step_quintic(QA_ADD, q_zero());
                self.store_q_to_addr(exp_prod_slot, 0);
            }
            self.load_q_from_addr(eq_slot, 0);
            self.load_q_from_addr(exp_prod_slot, 1);
            self.step_quintic(QA_MUL, q_zero());
            let exp_slot = SCRATCH_BASE + 25;
            self.store_q_to_addr(exp_slot, 0);

            for j in 0..layer.dp_left.len() {
                self.load_q_from_addr(layer.dp_left[j], 0);
                self.load_q_from_addr(layer.dp_right[j], 1);
                self.step_quintic(QA_MUL, q_zero());
                self.load_q_from_addr(layer.dp_weight[j], 1);
                self.step_quintic(QA_MUL, q_zero());
                self.load_q_from_addr(coeff_addrs[4 + j], 1);
                self.step_quintic(QA_MUL, q_zero());
                self.load_q_from_addr(exp_slot, 1);
                self.step_quintic(QA_ADD, q_zero());
                self.store_q_to_addr(exp_slot, 0);
            }
            self.load_q_from_addr(claim_slot, 0);
            self.load_q_from_addr(exp_slot, 1);
            self.step_quintic(QA_EQ_ASSERT, q_zero());

            for &a in &layer.product_left {
                self.load_q_from_addr(a, 0);
                self.tr_observe_q(0);
            }
            for &a in &layer.product_right {
                self.load_q_from_addr(a, 0);
                self.tr_observe_q(0);
            }
            for &a in &layer.dp_left {
                self.load_q_from_addr(a, 0);
                self.tr_observe_q(0);
            }
            for &a in &layer.dp_right {
                self.load_q_from_addr(a, 0);
                self.tr_observe_q(0);
            }
            for &a in &layer.dp_weight {
                self.load_q_from_addr(a, 0);
                self.tr_observe_q(0);
            }
            self.tr_sample_ext(2);
            let combine_slot = SCRATCH_BASE + 26;
            self.store_q_to_addr(combine_slot, 2);

            let mut next_claims = Vec::with_capacity(4);
            for k in 0..4 {
                self.load_q_from_addr(layer.product_left[k], 0);
                self.load_q_from_addr(layer.product_right[k], 1);
                self.load_q_from_addr(combine_slot, 2);
                self.step_whir_fold(WF_FOLD_QUINTIC, 0);
                let nc = SCRATCH_BASE + 32 + k;
                self.store_q_to_addr(nc, 0);
                next_claims.push(nc);
            }
            claim_addrs = next_claims;

            let is_last = layer_idx + 1 == layers.len();
            let mut next_parent = Vec::with_capacity(alpha_addrs.len() + 1);
            for (ai, &aa) in alpha_addrs.iter().enumerate() {
                self.load_q_from_addr(aa, 0);
                let dst = if is_last {
                    self.store_q_val(0)
                } else {
                    self.store_q_to_addr(SCRATCH_BASE + 152 + ai, 0);
                    SCRATCH_BASE + 152 + ai
                };
                next_parent.push(dst);
            }
            if include_dp {
                dp_point_addrs = next_parent.clone();
                leaf_dp_l = layer.dp_left.clone();
                leaf_dp_r = layer.dp_right.clone();
                leaf_dp_w = layer.dp_weight.clone();
            }
            self.load_q_from_addr(combine_slot, 0);
            let comb_dst = if is_last {
                self.store_q_val(0)
            } else {
                let d = SCRATCH_BASE + 152 + alpha_addrs.len();
                self.store_q_to_addr(d, 0);
                d
            };
            next_parent.push(comb_dst);
            parent_point_addrs = next_parent;
        }
        let mut final_evals = [0usize; 4];
        for k in 0..4 {
            self.load_q_from_addr(claim_addrs[k], 0);
            final_evals[k] = self.store_q_val(0);
        }
        self.mark_stage(stage_label);
        (
            parent_point_addrs,
            dp_point_addrs,
            final_evals,
            leaf_dp_l,
            leaf_dp_r,
            leaf_dp_w,
        )
    }

    fn vm_recombine_5(&mut self, coord_addrs: &[usize; 5]) -> QVal {
        self.load_q_from_addr(coord_addrs[4], 0);
        for k in (0..4).rev() {
            self.step_quintic(QA_MUL_X, q_zero());
            self.load_q_from_addr(coord_addrs[k], 1);
            self.step_quintic(QA_ADD, q_zero());
        }
        self.regs.q[0]
    }

    fn vm_spark_tuple_hash(
        &mut self,
        addr_s: usize,
        val_s: usize,
        ts_s: usize,
        beta_s: usize,
        beta_sq_s: usize,
    ) -> QVal {
        self.load_q_from_addr(beta_s, 0);
        self.load_q_from_addr(val_s, 1);
        self.step_quintic(QA_MUL, q_zero());
        self.store_q_to_addr(12, 0);
        self.load_q_from_addr(beta_sq_s, 0);
        self.load_q_from_addr(ts_s, 1);
        self.step_quintic(QA_MUL, q_zero());
        self.load_q_from_addr(12, 1);
        self.step_quintic(QA_ADD, q_zero());
        self.load_q_from_addr(addr_s, 1);
        self.step_quintic(QA_ADD, q_zero())
    }

    fn vm_padded_virtual_memory_term(
        &mut self,
        memory_size: usize,
        padded_point: &[usize],
        memory_point: &[usize],
        ts_addr: Option<usize>,
        beta_s: usize,
        beta_sq_s: usize,
        gamma_s: usize,
    ) -> QVal {
        let mem_bits = memory_size.ilog2() as usize;
        let prefix_len = padded_point.len() - mem_bits;
        let lbw_slot = SCRATCH_BASE;
        self.set_q_scalar(0, 1);
        self.store_q_to_addr(lbw_slot, 0);
        for &ca in &padded_point[..prefix_len] {
            self.set_q_scalar(0, 1);
            self.load_q_from_addr(ca, 1);
            self.step_quintic(QA_SUB, q_zero());
            self.load_q_from_addr(lbw_slot, 1);
            self.step_quintic(QA_MUL, q_zero());
            self.store_q_to_addr(lbw_slot, 0);
        }
        let real_pt = &padded_point[prefix_len..];
        let n = real_pt.len();
        let addr_eval_slot = SCRATCH_BASE + 1;
        self.set_q_scalar(0, 0);
        self.store_q_to_addr(addr_eval_slot, 0);
        for (i, &ca) in real_pt.iter().enumerate() {
            let weight = 1u32 << (n - i - 1);
            self.load_q_from_addr(ca, 0);
            self.step_set_const_u0(weight);
            self.step_quintic(QA_MUL_BASE, q_zero());
            self.load_q_from_addr(addr_eval_slot, 1);
            self.step_quintic(QA_ADD, q_zero());
            self.store_q_to_addr(addr_eval_slot, 0);
        }
        self.vm_eq_point_eval(memory_point, real_pt);
        let val_eval_slot = SCRATCH_BASE + 2;
        self.store_q_to_addr(val_eval_slot, 0);
        let ts_slot = if let Some(a) = ts_addr {
            a
        } else {
            self.set_q_scalar(0, 0);
            self.store_q_to_addr(SCRATCH_BASE + 3, 0);
            SCRATCH_BASE + 3
        };
        self.vm_spark_tuple_hash(addr_eval_slot, val_eval_slot, ts_slot, beta_s, beta_sq_s);
        self.load_q_from_addr(gamma_s, 1);
        self.step_quintic(QA_SUB, q_zero());
        self.load_q_from_addr(lbw_slot, 1);
        self.step_quintic(QA_MUL, q_zero());
        self.store_q_to_addr(SCRATCH_BASE + 4, 0);
        self.set_q_scalar(0, 1);
        self.load_q_from_addr(lbw_slot, 1);
        self.step_quintic(QA_SUB, q_zero());
        self.load_q_from_addr(SCRATCH_BASE + 4, 1);
        self.step_quintic(QA_ADD, q_zero())
    }

    fn vm_evaluate_public_half(
        &mut self,
        num_vars: usize,
        public_inputs: &[u32],
        point: &[usize],
    ) -> QVal {
        let active_len = (public_inputs.len() + 1).next_power_of_two();
        let active_vars = active_len.ilog2() as usize;
        let fixed_zero_vars = point.len() - active_vars;
        let _ = num_vars;
        let fzw_slot = SCRATCH_BASE;
        self.set_q_scalar(0, 1);
        self.store_q_to_addr(fzw_slot, 0);
        for &ra in &point[..fixed_zero_vars] {
            self.set_q_scalar(0, 1);
            self.load_q_from_addr(ra, 1);
            self.step_quintic(QA_SUB, q_zero());
            self.load_q_from_addr(fzw_slot, 1);
            self.step_quintic(QA_MUL, q_zero());
            self.store_q_to_addr(fzw_slot, 0);
        }
        let eq_addrs = self.vm_eq_evals_from_point(&point[fixed_zero_vars..], SCRATCH_BASE + 52);
        let acc_slot = SCRATCH_BASE + 1;
        self.load_q_from_addr(eq_addrs[0], 0);
        self.store_q_to_addr(acc_slot, 0);
        for (i, &pi) in public_inputs.iter().enumerate() {
            self.load_q_from_addr(eq_addrs[i + 1], 0);
            self.step_set_const_u0(pi);
            self.step_quintic(QA_MUL_BASE, q_zero());
            self.load_q_from_addr(acc_slot, 1);
            self.step_quintic(QA_ADD, q_zero());
            self.store_q_to_addr(acc_slot, 0);
        }
        self.load_q_from_addr(acc_slot, 0);
        if fixed_zero_vars > 0 {
            self.load_q_from_addr(fzw_slot, 1);
            self.step_quintic(QA_MUL, q_zero());
        }
        self.regs.q[0]
    }
}

/// Execute the COMPLETE deterministic 116-bit SPARK-Spartan-WHIR verifier state machine on
/// `(spec, vk_sha256, expected_public_inputs, framed_proof)`, producing canonical checkpoints
/// (`checkpoint_hashes[0..=T]`) and optional captured `StepWitness`es.
pub fn execute_spark_trace(
    spec: &SparkVerifierSpec,
    vk_sha256: &[u8; 32],
    expected_public_inputs: &[u32],
    framed: &FramedSparkProofWords,
    policy: CapturePolicy,
) -> SparkTraceRun {
    let tape = ProofTapeTree::from_framed(framed);
    let statement_vk_root = compute_statement_vk_root(
        vk_sha256,
        expected_public_inputs,
        &spec.fixed_value_root,
        spec.fixed_audit_root.as_ref(),
        framed.raw_word_len,
    );
    let mut vm = TraceVmEngine::new(&tape, statement_vk_root, policy);

    // Reserve constant slots 0 (`Q::zero`) and 1 (`Q::one`)
    vm.set_q_scalar(0, 0);
    vm.store_q_to_addr(0, 0);
    vm.set_q_scalar(0, 1);
    vm.store_q_to_addr(1, 0);
    let q_zero_addr = 0usize;
    let q_one_addr = 1usize;

    // -----------------------------------------------------------------------
    // Stage 0: Canonical Parse + Statement & VK Binding
    // -----------------------------------------------------------------------
    for &m in &LVSP_MAGIC {
        vm.expect_proof_const(m);
    }
    vm.expect_proof_const(LVSP_VERSION);

    assert_eq!(expected_public_inputs.len(), spec.num_io);
    for &exp_pi in expected_public_inputs {
        vm.expect_proof_const(exp_pi);
    }
    let witness_commitment = vm.read_proof_digest_to_u();

    let mut outer_rounds = Vec::with_capacity(spec.num_rounds_x());
    for _ in 0..spec.num_rounds_x() {
        let mut r = [0usize; 3];
        for j in 0..3 {
            vm.read_proof_q(0);
            r[j] = vm.store_q_val(0);
        }
        outer_rounds.push(r);
    }
    let outer_claims: [usize; 3] = std::array::from_fn(|_| {
        vm.read_proof_q(0);
        vm.store_q_val(0)
    });
    let mut inner_rounds = Vec::with_capacity(spec.num_rounds_y());
    for _ in 0..spec.num_rounds_y() {
        let mut r = [0usize; 2];
        for j in 0..2 {
            vm.read_proof_q(0);
            r[j] = vm.store_q_val(0);
        }
        inner_rounds.push(r);
    }
    vm.read_proof_q(0);
    let witness_eval_addr = vm.store_q_val(0);

    let row_roots: [usize; 4] = std::array::from_fn(|_| {
        vm.read_proof_q(0);
        vm.store_q_val(0)
    });
    let col_roots: [usize; 4] = std::array::from_fn(|_| {
        vm.read_proof_q(0);
        vm.store_q_val(0)
    });
    let dotproduct_claims: [usize; 6] = std::array::from_fn(|_| {
        vm.read_proof_q(0);
        vm.store_q_val(0)
    });

    let ops_l = spec.ops_layer_count();
    let mut ops_layers = Vec::with_capacity(ops_l);
    for l in 0..ops_l {
        let mut rounds = Vec::with_capacity(l);
        for _ in 0..l {
            let mut r = [0usize; 3];
            for j in 0..3 {
                vm.read_proof_q(0);
                r[j] = vm.store_q_val(0);
            }
            rounds.push(r);
        }
        let product_left: [usize; 4] = std::array::from_fn(|_| {
            vm.read_proof_q(0);
            vm.store_q_val(0)
        });
        let product_right: [usize; 4] = std::array::from_fn(|_| {
            vm.read_proof_q(0);
            vm.store_q_val(0)
        });
        let (dp_left, dp_right, dp_weight) = if l + 1 == ops_l {
            (
                (0..6)
                    .map(|_| {
                        vm.read_proof_q(0);
                        vm.store_q_val(0)
                    })
                    .collect(),
                (0..6)
                    .map(|_| {
                        vm.read_proof_q(0);
                        vm.store_q_val(0)
                    })
                    .collect(),
                (0..6)
                    .map(|_| {
                        vm.read_proof_q(0);
                        vm.store_q_val(0)
                    })
                    .collect(),
            )
        } else {
            (vec![], vec![], vec![])
        };
        ops_layers.push(ParsedSparkLayerNative {
            rounds,
            product_left,
            product_right,
            dp_left,
            dp_right,
            dp_weight,
        });
    }

    let mem_l = spec.mem_layer_count();
    let mut mem_layers = Vec::with_capacity(mem_l);
    for l in 0..mem_l {
        let mut rounds = Vec::with_capacity(l);
        for _ in 0..l {
            let mut r = [0usize; 3];
            for j in 0..3 {
                vm.read_proof_q(0);
                r[j] = vm.store_q_val(0);
            }
            rounds.push(r);
        }
        let product_left: [usize; 4] = std::array::from_fn(|_| {
            vm.read_proof_q(0);
            vm.store_q_val(0)
        });
        let product_right: [usize; 4] = std::array::from_fn(|_| {
            vm.read_proof_q(0);
            vm.store_q_val(0)
        });
        mem_layers.push(ParsedSparkLayerNative {
            rounds,
            product_left,
            product_right,
            dp_left: vec![],
            dp_right: vec![],
            dp_weight: vec![],
        });
    }

    let fixed_value_commitment = vm.read_proof_digest_to_u();
    vm.step_assert_u_eq(8, spec.fixed_value_root);
    let fixed_audit_commitment = if spec.audit_embedded {
        None
    } else {
        let c = vm.read_proof_digest_to_u();
        vm.step_assert_u_eq(8, spec.fixed_audit_root.expect("fixed_audit_root"));
        Some(c)
    };
    let fixed_evals: [usize; 12] = std::array::from_fn(|_| {
        vm.read_proof_q(0);
        vm.store_q_val(0)
    });

    let mut total_sib_count = 0usize;
    let fixed_value_proof = vm.parse_whir_opening_from_tape(&spec.fixed_value_whir, &mut total_sib_count);
    let fixed_audit_proof = spec
        .fixed_audit_whir
        .as_ref()
        .map(|aud| vm.parse_whir_opening_from_tape(aud, &mut total_sib_count));

    let mut read_groups_parsed = Vec::with_capacity(spec.read_groups.len());
    for gspec in &spec.read_groups {
        let comm = vm.read_proof_digest_to_u();
        let mut evals = Vec::with_capacity(gspec.requests.len());
        for req in &gspec.requests {
            let mut batch = Vec::with_capacity(req.columns.len());
            for _ in 0..req.columns.len() {
                vm.read_proof_q(0);
                batch.push(vm.store_q_val(0));
            }
            evals.push(batch);
        }
        let proof = vm.parse_whir_opening_from_tape(&gspec.whir, &mut total_sib_count);
        read_groups_parsed.push((comm, evals, proof));
    }
    let witness_proof = vm.parse_whir_opening_from_tape(&spec.witness_whir, &mut total_sib_count);

    // Exact raw_word_len consumption check
    let expected_raw_len = (spec.fixed_word_count() + total_sib_count * 8) as u32;
    vm.step_set_const_u0(framed.raw_word_len);
    let mut exp_raw = [0u32; 8];
    exp_raw[0] = expected_raw_len;
    vm.step_assert_u_eq(1, exp_raw);
    vm.mark_stage("canonical_parse_and_statement_vk_binding");

    // -----------------------------------------------------------------------
    // Stage 1: Spartan Context + Witness OOD
    // -----------------------------------------------------------------------
    for &b in &spec.spartan_domain_separator_bytes {
        vm.tr_observe_const(b as u32);
    }
    for &pi in expected_public_inputs {
        vm.tr_observe_const(pi);
    }
    for &w in &spec.witness_whir.whir_domain_separator {
        vm.tr_observe_const(w);
    }
    for &w in &witness_commitment {
        vm.tr_observe_const(w);
    }
    let mut witness_ood_pts = Vec::with_capacity(spec.witness_whir.commitment_ood_samples);
    for &ans_addr in &witness_proof.initial_ood_answers {
        vm.tr_sample_ext(0);
        let pt = vm.vm_expand_from_univariate(spec.witness_whir.num_variables);
        vm.load_q_from_addr(ans_addr, 0);
        vm.tr_observe_q(0);
        witness_ood_pts.push(pt);
    }
    vm.mark_stage("transcript_context_and_witness_ood");

    // -----------------------------------------------------------------------
    // Stage 2: Spartan Outer Sumcheck
    // -----------------------------------------------------------------------
    let num_rounds_x = spec.num_rounds_x();
    let tau_addrs: Vec<usize> = (0..num_rounds_x)
        .map(|_| {
            vm.tr_sample_ext(0);
            vm.store_q_val(0)
        })
        .collect();
    vm.set_q_scalar(0, 0);
    vm.tr_observe_q(0);
    let outer_claim_slot = vm.store_q_val(0);
    let mut r_x_addrs = Vec::with_capacity(num_rounds_x);
    for &[c0a, c2a, c3a] in &outer_rounds {
        vm.load_q_from_addr(c0a, 1);
        vm.tr_observe_q(1);
        vm.load_q_from_addr(c2a, 2);
        vm.tr_observe_q(2);
        vm.load_q_from_addr(c3a, 3);
        vm.tr_observe_q(3);
        let r_val = vm.tr_sample_ext(0);
        r_x_addrs.push(vm.store_q_val(0));
        vm.load_q_from_addr(outer_claim_slot, 0);
        vm.step_quintic(QA_SPARTAN_CUBIC, r_val);
        vm.store_q_to_addr(outer_claim_slot, 0);
    }
    vm.vm_eq_point_eval(&tau_addrs, &r_x_addrs);
    let eq_tau_rx_slot = vm.store_q_val(0);
    vm.load_q_from_addr(outer_claims[0], 0);
    vm.load_q_from_addr(outer_claims[1], 1);
    vm.step_quintic(QA_MUL, q_zero());
    vm.load_q_from_addr(outer_claims[2], 1);
    vm.step_quintic(QA_SUB, q_zero());
    vm.load_q_from_addr(eq_tau_rx_slot, 1);
    vm.step_quintic(QA_MUL, q_zero());
    vm.load_q_from_addr(outer_claim_slot, 1);
    vm.step_quintic(QA_EQ_ASSERT, q_zero());
    vm.mark_stage("spartan_outer_sumcheck");

    // -----------------------------------------------------------------------
    // Stage 3: Spartan Inner Sumcheck
    // -----------------------------------------------------------------------
    for &oca in &outer_claims {
        vm.load_q_from_addr(oca, 0);
        vm.tr_observe_q(0);
    }
    vm.tr_sample_ext(0);
    let r_batch_addr = vm.store_q_val(0);
    vm.step_quintic(QA_SQUARE, q_zero());
    let r_sq_addr = vm.store_q_val(0);

    vm.load_q_from_addr(r_batch_addr, 0);
    vm.load_q_from_addr(outer_claims[1], 1);
    vm.step_quintic(QA_MUL, q_zero());
    let rb1_addr = vm.store_q_val(0);
    vm.load_q_from_addr(r_sq_addr, 0);
    vm.load_q_from_addr(outer_claims[2], 1);
    vm.step_quintic(QA_MUL, q_zero());
    vm.load_q_from_addr(rb1_addr, 1);
    vm.step_quintic(QA_ADD, q_zero());
    vm.load_q_from_addr(outer_claims[0], 1);
    vm.step_quintic(QA_ADD, q_zero());
    vm.tr_observe_q(0);
    let inner_claim_slot = vm.store_q_val(0);

    let mut r_y_addrs = Vec::with_capacity(spec.num_rounds_y());
    for &[c0a, c2a] in &inner_rounds {
        vm.load_q_from_addr(c0a, 1);
        vm.tr_observe_q(1);
        vm.load_q_from_addr(c2a, 2);
        vm.tr_observe_q(2);
        vm.tr_sample_ext(3);
        r_y_addrs.push(vm.store_q_val(3));
        vm.load_q_from_addr(inner_claim_slot, 0);
        vm.step_quintic(QA_SPARTAN_QUAD, q_zero());
        vm.store_q_to_addr(inner_claim_slot, 0);
    }
    vm.mark_stage("spartan_inner_sumcheck");

    // -----------------------------------------------------------------------
    // Stage 4: Parse SPARK Fixed & Read Table Commitments
    // -----------------------------------------------------------------------
    for &w in &spec.fixed_value_whir.whir_domain_separator {
        vm.tr_observe_const(w);
    }
    for &w in &fixed_value_commitment {
        vm.tr_observe_const(w);
    }
    let mut fixed_val_ood_pts = Vec::with_capacity(spec.fixed_value_whir.commitment_ood_samples);
    for &ans_addr in &fixed_value_proof.initial_ood_answers {
        vm.tr_sample_ext(0);
        let pt = vm.vm_expand_from_univariate(spec.fixed_value_whir.num_variables);
        vm.load_q_from_addr(ans_addr, 0);
        vm.tr_observe_q(0);
        fixed_val_ood_pts.push(pt);
    }
    let mut fixed_aud_ood_pts = Vec::new();
    if let (Some(aud_spec), Some(aud_root), Some(aud_proof)) = (
        &spec.fixed_audit_whir,
        &fixed_audit_commitment,
        &fixed_audit_proof,
    ) {
        for &w in &aud_spec.whir_domain_separator {
            vm.tr_observe_const(w);
        }
        for &w in aud_root {
            vm.tr_observe_const(w);
        }
        for &ans_addr in &aud_proof.initial_ood_answers {
            vm.tr_sample_ext(0);
            let pt = vm.vm_expand_from_univariate(aud_spec.num_variables);
            vm.load_q_from_addr(ans_addr, 0);
            vm.tr_observe_q(0);
            fixed_aud_ood_pts.push(pt);
        }
    }
    for (gspec, (comm, _, _)) in spec.read_groups.iter().zip(read_groups_parsed.iter()) {
        for &w in &gspec.whir.whir_domain_separator {
            vm.tr_observe_const(w);
        }
        for &w in comm {
            vm.tr_observe_const(w);
        }
    }
    vm.mark_stage("spark_parse_table_commitments");

    // -----------------------------------------------------------------------
    // Stage 5: SPARK Batched Memory Products (Ops + Mem + Grand Product)
    // -----------------------------------------------------------------------
    let meta = &spec.spark_metadata;
    for &val in &[
        meta.row_memory_size as u32,
        meta.col_memory_size as u32,
        meta.value_domain_size as u32,
        meta.matrix_nnz_padded as u32,
        meta.layout_tag,
    ] {
        vm.set_q_scalar(0, val);
        vm.tr_observe_q(0);
    }
    vm.tr_sample_ext(0);
    let beta_addr = vm.store_q_val(0);
    vm.tr_sample_ext(0);
    let gamma_addr = vm.store_q_val(0);
    vm.load_q_from_addr(beta_addr, 0);
    vm.step_quintic(QA_SQUARE, q_zero());
    let beta_sq_addr = vm.store_q_val(0);

    let ops_roots = [row_roots[1], row_roots[2], col_roots[1], col_roots[2]];
    let mem_roots = [row_roots[0], row_roots[3], col_roots[0], col_roots[3]];
    let matrix_eval_addrs: [usize; 3] = std::array::from_fn(|j| {
        vm.load_q_from_addr(dotproduct_claims[2 * j], 0);
        vm.load_q_from_addr(dotproduct_claims[2 * j + 1], 1);
        vm.step_quintic(QA_ADD, q_zero());
        vm.store_q_val(0)
    });

    let (ops_prod_pt, ops_dp_pt, ops_prod_evals, ops_dp_l, ops_dp_r, ops_dp_w) =
        vm.verify_spark_batched_product_vm(&ops_roots, &dotproduct_claims, &ops_layers, "spark_ops");
    let (mem_prod_pt, _, mem_prod_evals, _, _, _) =
        vm.verify_spark_batched_product_vm(&mem_roots, &[], &mem_layers, "spark_mem");

    // Grand-product equations: init * write == read * audit (row & col)
    for roots in [&row_roots, &col_roots] {
        vm.load_q_from_addr(roots[0], 0);
        vm.load_q_from_addr(roots[2], 1);
        vm.step_quintic(QA_MUL, q_zero());
        let lhs = vm.store_q_val(0);
        vm.load_q_from_addr(roots[1], 0);
        vm.load_q_from_addr(roots[3], 1);
        vm.step_quintic(QA_MUL, q_zero());
        vm.load_q_from_addr(lhs, 1);
        vm.step_quintic(QA_EQ_ASSERT, q_zero());
    }
    vm.mark_stage("spark_grand_product");

    // -----------------------------------------------------------------------
    // Stage 6: Branched SPARK WHIR Openings (Fixed & Read + Seal & Merge)
    // -----------------------------------------------------------------------
    vm.tr_observe_tag(SPARK_OPENING_BRANCH_DOMAIN);
    vm.tr_observe_const(2);
    // Save main transcript in slots 2..7 (used to restore for Read branch and final Merge!)
    vm.save_tr_to_mem(2);

    // Fixed branch (branch 0)
    vm.tr_observe_const(0);

    let mut dot_low = Vec::with_capacity(ops_dp_pt.len() + 1);
    dot_low.push(q_zero_addr);
    dot_low.extend_from_slice(&ops_dp_pt);
    let mut dot_high = Vec::with_capacity(ops_dp_pt.len() + 1);
    dot_high.push(q_one_addr);
    dot_high.extend_from_slice(&ops_dp_pt);

    let rect_pt = |col: usize, col_bits: usize, base: &[usize]| -> Vec<usize> {
        let mut pt = Vec::with_capacity(col_bits + base.len());
        for i in 0..col_bits {
            let bit = (col >> (col_bits - i - 1)) & 1;
            pt.push(if bit == 0 { q_zero_addr } else { q_one_addr });
        }
        pt.extend_from_slice(base);
        pt
    };
    let low_blk_pt = |padded: &[usize], mem_sz: usize, target_len: usize| -> Vec<usize> {
        let mb = mem_sz.ilog2() as usize;
        let mut pt = vec![q_zero_addr; target_len - mb];
        pt.extend_from_slice(&padded[padded.len() - mb..]);
        pt
    };

    let mut fv_claims: Vec<(Vec<usize>, usize)> = vec![
        (rect_pt(0, FIXED_VALUE_COLUMN_BITS, &ops_prod_pt), fixed_evals[6]),
        (rect_pt(1, FIXED_VALUE_COLUMN_BITS, &ops_prod_pt), fixed_evals[7]),
        (rect_pt(2, FIXED_VALUE_COLUMN_BITS, &dot_low), fixed_evals[0]),
        (rect_pt(2, FIXED_VALUE_COLUMN_BITS, &dot_high), fixed_evals[1]),
        (rect_pt(3, FIXED_VALUE_COLUMN_BITS, &dot_low), fixed_evals[2]),
        (rect_pt(3, FIXED_VALUE_COLUMN_BITS, &dot_high), fixed_evals[3]),
        (rect_pt(4, FIXED_VALUE_COLUMN_BITS, &dot_low), fixed_evals[4]),
        (rect_pt(4, FIXED_VALUE_COLUMN_BITS, &dot_high), fixed_evals[5]),
        (rect_pt(5, FIXED_VALUE_COLUMN_BITS, &ops_prod_pt), fixed_evals[8]),
        (rect_pt(6, FIXED_VALUE_COLUMN_BITS, &ops_prod_pt), fixed_evals[9]),
    ];
    if spec.audit_embedded {
        let value_bits = spec.fixed_value_whir.num_variables - FIXED_VALUE_COLUMN_BITS;
        let mem_bits = mem_prod_pt.len();
        let prefix_len = value_bits - (mem_bits + 1);
        let row_mp = low_blk_pt(&mem_prod_pt, meta.row_memory_size, mem_bits);
        let col_mp = low_blk_pt(&mem_prod_pt, meta.col_memory_size, mem_bits);
        let mut r_base = vec![q_zero_addr; prefix_len];
        r_base.push(q_zero_addr);
        r_base.extend(row_mp);
        let mut c_base = vec![q_zero_addr; prefix_len];
        c_base.push(q_one_addr);
        c_base.extend(col_mp);
        fv_claims.push((rect_pt(7, FIXED_VALUE_COLUMN_BITS, &r_base), fixed_evals[10]));
        fv_claims.push((rect_pt(7, FIXED_VALUE_COLUMN_BITS, &c_base), fixed_evals[11]));
    }
    vm.tr_observe_const(fv_claims.len() as u32);
    for (pt, va) in &fv_claims {
        for &ca in pt {
            vm.load_q_from_addr(ca, 0);
            vm.tr_observe_q(0);
        }
        vm.load_q_from_addr(*va, 0);
        vm.tr_observe_q(0);
    }
    let mut fv_pts: Vec<Vec<usize>> = fv_claims.iter().map(|(p, _)| p.clone()).collect();
    fv_pts.extend(fixed_val_ood_pts);
    let mut fv_evals: Vec<usize> = fv_claims.iter().map(|(_, v)| *v).collect();
    fv_evals.extend(fixed_value_proof.initial_ood_answers.iter().copied());
    vm.verify_whir_opening_vm(
        &spec.fixed_value_whir,
        fixed_value_commitment,
        fv_pts,
        fv_evals,
        &fixed_value_proof,
        "spark_fixed_value_whir",
    );

    if let (Some(aud_spec), Some(aud_root), Some(aud_proof)) = (
        &spec.fixed_audit_whir,
        &fixed_audit_commitment,
        &fixed_audit_proof,
    ) {
        let aud_mem_bits = aud_spec.num_variables - FIXED_AUDIT_COLUMN_BITS;
        let row_pt = low_blk_pt(&mem_prod_pt, meta.row_memory_size, aud_mem_bits);
        let col_pt = low_blk_pt(&mem_prod_pt, meta.col_memory_size, aud_mem_bits);
        let aud_claims = vec![
            (rect_pt(0, FIXED_AUDIT_COLUMN_BITS, &row_pt), fixed_evals[10]),
            (rect_pt(1, FIXED_AUDIT_COLUMN_BITS, &col_pt), fixed_evals[11]),
        ];
        vm.tr_observe_const(aud_claims.len() as u32);
        for (pt, va) in &aud_claims {
            for &ca in pt {
                vm.load_q_from_addr(ca, 0);
                vm.tr_observe_q(0);
            }
            vm.load_q_from_addr(*va, 0);
            vm.tr_observe_q(0);
        }
        let mut fa_pts: Vec<Vec<usize>> = aud_claims.iter().map(|(p, _)| p.clone()).collect();
        fa_pts.extend(fixed_aud_ood_pts);
        let mut fa_evals: Vec<usize> = aud_claims.iter().map(|(_, v)| *v).collect();
        fa_evals.extend(aud_proof.initial_ood_answers.iter().copied());
        vm.verify_whir_opening_vm(
            aud_spec,
            *aud_root,
            fa_pts,
            fa_evals,
            aud_proof,
            "spark_fixed_audit_whir",
        );
    }
    vm.tr_observe_tag(SPARK_OPENING_BRANCH_END);
    let fixed_seal: [u32; 8] = std::array::from_fn(|_| vm.step_tr_squeeze_u0());

    // Restore saved main transcript for Read branch (branch 1)
    vm.load_tr_from_mem(2);
    vm.tr_observe_const(1);

    let read_points: [&[usize]; 6] = [
        &dot_low,
        &dot_high,
        &ops_prod_pt,
        &dot_low,
        &dot_high,
        &ops_prod_pt,
    ];
    let lift_read_pt = |col: usize, col_bits: usize, base: &[usize]| -> Vec<usize> {
        let mut pt = base.to_vec();
        for i in 0..col_bits {
            let bit = (col >> i) & 1;
            pt.push(if bit == 0 { q_zero_addr } else { q_one_addr });
        }
        pt
    };
    let mut coord_eval_addrs: [[usize; 5]; 6] = [[0; 5]; 6];
    for (g_idx, (gspec, (gcomm, gevals, gproof))) in spec
        .read_groups
        .iter()
        .zip(read_groups_parsed.iter())
        .enumerate()
    {
        let col_bits = gspec.column_count.ilog2() as usize;
        let mut ood_pts = Vec::with_capacity(gspec.whir.commitment_ood_samples);
        for &ans_addr in &gproof.initial_ood_answers {
            vm.tr_sample_ext(0);
            let pt = vm.vm_expand_from_univariate(gspec.whir.num_variables);
            vm.load_q_from_addr(ans_addr, 0);
            vm.tr_observe_q(0);
            ood_pts.push(pt);
        }
        let mut eq_pts = Vec::new();
        let mut eq_evals = Vec::new();
        for (req, batch_addrs) in gspec.requests.iter().zip(gevals.iter()) {
            for &ea in batch_addrs {
                vm.load_q_from_addr(ea, 0);
                vm.tr_observe_q(0);
            }
            for (&local_col, &ea) in req.columns.iter().zip(batch_addrs.iter()) {
                eq_pts.push(lift_read_pt(
                    local_col,
                    col_bits,
                    read_points[req.logical_opening],
                ));
                eq_evals.push(ea);
                let global_col = gspec.column_start + local_col;
                let coord = if req.logical_opening < 3 {
                    global_col
                } else {
                    global_col - 5
                };
                coord_eval_addrs[req.logical_opening][coord] = ea;
            }
        }
        eq_pts.extend(ood_pts);
        eq_evals.extend(gproof.initial_ood_answers.iter().copied());
        vm.verify_whir_opening_vm(
            &gspec.whir,
            *gcomm,
            eq_pts,
            eq_evals,
            gproof,
            &format!("spark_read_group_{g_idx}_whir"),
        );
    }
    vm.tr_observe_tag(SPARK_OPENING_BRANCH_END);
    let read_seal: [u32; 8] = std::array::from_fn(|_| vm.step_tr_squeeze_u0());

    // Restore main transcript and merge both branch seals
    vm.load_tr_from_mem(2);
    vm.tr_observe_tag(SPARK_OPENING_BRANCH_MERGE);
    vm.tr_observe_const(0);
    for &w in &fixed_seal {
        vm.tr_observe_const(w);
    }
    vm.tr_observe_const(1);
    for &w in &read_seal {
        vm.tr_observe_const(w);
    }

    // -----------------------------------------------------------------------
    // Stage 7: SPARK Memory Leaf Claims & Inner Terminal Identity
    // -----------------------------------------------------------------------
    let recomb_addrs: [usize; 6] = std::array::from_fn(|slot| {
        vm.vm_recombine_5(&coord_eval_addrs[slot]);
        vm.store_q_val(0)
    });
    let [erow_low, erow_high, erow_ops, ecol_low, ecol_high, ecol_ops] = recomb_addrs;

    vm.load_q_from_addr(fixed_evals[8], 0);
    vm.set_q_scalar(1, 1);
    vm.step_quintic(QA_ADD, q_zero());
    let row_rts_p1 = vm.store_q_val(0);

    vm.load_q_from_addr(fixed_evals[9], 0);
    vm.set_q_scalar(1, 1);
    vm.step_quintic(QA_ADD, q_zero());
    let col_rts_p1 = vm.store_q_val(0);

    let ops_specs = [
        (fixed_evals[6], erow_ops, fixed_evals[8]),
        (fixed_evals[6], erow_ops, row_rts_p1),
        (fixed_evals[7], ecol_ops, fixed_evals[9]),
        (fixed_evals[7], ecol_ops, col_rts_p1),
    ];
    for (k, &(a_s, v_s, t_s)) in ops_specs.iter().enumerate() {
        vm.vm_spark_tuple_hash(a_s, v_s, t_s, beta_addr, beta_sq_addr);
        vm.load_q_from_addr(gamma_addr, 1);
        vm.step_quintic(QA_SUB, q_zero());
        vm.load_q_from_addr(ops_prod_evals[k], 1);
        vm.step_quintic(QA_EQ_ASSERT, q_zero());
    }

    let exp_dp_l = [erow_low, erow_high, erow_low, erow_high, erow_low, erow_high];
    let exp_dp_r = [ecol_low, ecol_high, ecol_low, ecol_high, ecol_low, ecol_high];
    for j in 0..6 {
        vm.load_q_from_addr(ops_dp_l[j], 0);
        vm.load_q_from_addr(exp_dp_l[j], 1);
        vm.step_quintic(QA_EQ_ASSERT, q_zero());
        vm.load_q_from_addr(ops_dp_r[j], 0);
        vm.load_q_from_addr(exp_dp_r[j], 1);
        vm.step_quintic(QA_EQ_ASSERT, q_zero());
        vm.load_q_from_addr(ops_dp_w[j], 0);
        vm.load_q_from_addr(fixed_evals[j], 1);
        vm.step_quintic(QA_EQ_ASSERT, q_zero());
    }

    let mem_specs = [
        (meta.row_memory_size, &r_x_addrs[..], None),
        (meta.row_memory_size, &r_x_addrs[..], Some(fixed_evals[10])),
        (meta.col_memory_size, &r_y_addrs[..], None),
        (meta.col_memory_size, &r_y_addrs[..], Some(fixed_evals[11])),
    ];
    for (k, &(msz, mpt, ts_opt)) in mem_specs.iter().enumerate() {
        vm.vm_padded_virtual_memory_term(
            msz,
            &mem_prod_pt,
            mpt,
            ts_opt,
            beta_addr,
            beta_sq_addr,
            gamma_addr,
        );
        vm.load_q_from_addr(mem_prod_evals[k], 1);
        vm.step_quintic(QA_EQ_ASSERT, q_zero());
    }
    vm.mark_stage("spark_leaf_claims");

    // Stage 8: Spartan Inner Terminal Identity
    vm.vm_evaluate_public_half(spec.num_vars, expected_public_inputs, &r_y_addrs[1..]);
    let eval_x_slot = vm.store_q_val(0);
    vm.set_q_scalar(0, 1);
    vm.load_q_from_addr(r_y_addrs[0], 1);
    vm.step_quintic(QA_SUB, q_zero());
    vm.load_q_from_addr(witness_eval_addr, 1);
    vm.step_quintic(QA_MUL, q_zero());
    let zw_slot = vm.store_q_val(0);
    vm.load_q_from_addr(r_y_addrs[0], 0);
    vm.load_q_from_addr(eval_x_slot, 1);
    vm.step_quintic(QA_MUL, q_zero());
    vm.load_q_from_addr(zw_slot, 1);
    vm.step_quintic(QA_ADD, q_zero());
    let eval_z_slot = vm.store_q_val(0);

    vm.load_q_from_addr(r_batch_addr, 0);
    vm.load_q_from_addr(matrix_eval_addrs[1], 1);
    vm.step_quintic(QA_MUL, q_zero());
    let rb_eb = vm.store_q_val(0);
    vm.load_q_from_addr(r_sq_addr, 0);
    vm.load_q_from_addr(matrix_eval_addrs[2], 1);
    vm.step_quintic(QA_MUL, q_zero());
    vm.load_q_from_addr(rb_eb, 1);
    vm.step_quintic(QA_ADD, q_zero());
    vm.load_q_from_addr(matrix_eval_addrs[0], 1);
    vm.step_quintic(QA_ADD, q_zero());
    vm.load_q_from_addr(eval_z_slot, 1);
    vm.step_quintic(QA_MUL, q_zero());
    vm.load_q_from_addr(inner_claim_slot, 1);
    vm.step_quintic(QA_EQ_ASSERT, q_zero());
    vm.mark_stage("inner_terminal");

    // -----------------------------------------------------------------------
    // Stage 9: Witness WHIR Opening Verification
    // -----------------------------------------------------------------------
    let w_pt_base = r_y_addrs[1..].to_vec();
    vm.tr_observe_const(1);
    for &ca in &w_pt_base {
        vm.load_q_from_addr(ca, 0);
        vm.tr_observe_q(0);
    }
    vm.load_q_from_addr(witness_eval_addr, 0);
    vm.tr_observe_q(0);
    let mut w_pts = vec![w_pt_base];
    w_pts.extend(witness_ood_pts);
    let mut w_evals = vec![witness_eval_addr];
    w_evals.extend(witness_proof.initial_ood_answers.iter().copied());
    vm.verify_whir_opening_vm(
        &spec.witness_whir,
        witness_commitment,
        w_pts,
        w_evals,
        &witness_proof,
        "witness_whir",
    );

    // -----------------------------------------------------------------------
    // Stage 10: Terminal Halt & Exact Proof-Tape Consumption Check
    // -----------------------------------------------------------------------
    vm.step_halt(spec.total_framed_proof_words() as u32);
    assert_eq!(
        vm.native_self_checks_failed, 0,
        "TraceVmEngine native step self-check failures: {}",
        vm.native_self_checks_failed
    );

    let initial_state_hash = vm.checkpoint_hashes[0];
    let final_state_hash = *vm.checkpoint_hashes.last().unwrap();
    let checkpoint_merkle_root = merkle_root_from_leaves(&vm.checkpoint_hashes);
    let total_steps = vm.step_kinds.len();
    let summary = TraceExecutionResult {
        accepted: vm.acc_ok && vm.halted,
        total_steps,
        initial_state_hash,
        final_state_hash,
        proof_tape_root: tape.root(),
        statement_vk_root,
        checkpoint_merkle_root,
        step_counts: vm.step_counts,
        failed_stage: vm.first_fail_stage,
        raw_word_len: framed.raw_word_len,
    };
    SparkTraceRun {
        summary,
        checkpoint_hashes: vm.checkpoint_hashes,
        step_kinds: vm.step_kinds,
        captured_witnesses: vm.captured,
    }
}

/// Independently verify raw `spark_proof.bin` + `public_inputs.bin` against a pinned compact
/// `SparkVerifierSpec` + `vk_sha256` by executing the FULL deterministic SPARK Trace VM!
pub fn verify_pinned_spark_proof_trace(
    spec: &SparkVerifierSpec,
    vk_sha256: &[u8; 32],
    proof_bytes: &[u8],
    public_inputs_bytes: &[u8],
    policy: CapturePolicy,
) -> Result<SparkTraceRun, String> {
    let pub_u32 = decode_bincode_public_inputs_u32(public_inputs_bytes)?;
    if pub_u32.len() != spec.num_io {
        return Err(format!(
            "public_inputs len {} != spec.num_io {}",
            pub_u32.len(),
            spec.num_io
        ));
    }
    let poseidon_proof: PoseidonProof<EF> =
        bincode::deserialize(proof_bytes).map_err(|e| format!("proof bincode: {e}"))?;
    let framed = frame_poseidon_spark_proof(spec, &pub_u32, &poseidon_proof)?;
    Ok(execute_spark_trace(spec, vk_sha256, &pub_u32, &framed, policy))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn real_shz_k1_spark_proof_executes_full_trace_vm_and_captures_all_6_kinds() {
        let fix = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/shz_k1_shard");
        let vk_json: CompactSparkVkJson = serde_json::from_str(
            &std::fs::read_to_string(fix.join("spark_vk_compact.json")).unwrap(),
        )
        .unwrap();
        let vk_sha = vk_json.vk_sha256_bytes().unwrap();
        let spec = vk_json.to_verifier_spec(false);
        let proof_bytes = std::fs::read(fix.join("shard0_spark_proof.bin")).unwrap();
        let pub_bytes = std::fs::read(fix.join("shard0_public_inputs.bin")).unwrap();

        let t0 = std::time::Instant::now();
        let run = verify_pinned_spark_proof_trace(
            &spec,
            &vk_sha,
            &proof_bytes,
            &pub_bytes,
            CapturePolicy::FirstOfEachKind,
        )
        .expect("real k=1 proof trace");
        let dt = t0.elapsed().as_secs_f64();
        println!(
            "Real SHZ k=1 TraceVM: accepted={}, total_steps={}, wall={:.2}s, failed_stage={:?}, counts={:?}",
            run.summary.accepted,
            run.summary.total_steps,
            dt,
            run.summary.failed_stage,
            run.summary.step_counts
        );
        assert!(
            run.summary.accepted,
            "Real SHZ k=1 SPARK proof must accept in TraceVM (failed_stage={:?})",
            run.summary.failed_stage
        );
        assert_eq!(run.captured_witnesses.len(), 6, "must capture all 6 specialized StepKinds");
        for w in &run.captured_witnesses {
            assert!(verify_step_native(w), "captured {:?} failed verify_step_native", w.kind);
        }
    }
}
