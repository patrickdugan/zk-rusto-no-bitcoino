#![forbid(unsafe_code)]
//! RAMZK-04 native Bitcoin payment inclusion R1CS circuit and Spartan-WHIR
//! Full-ZK (CPU) and transparent SPARK (CPU + optional RTX 5080 CUDA GPU) prover
//! and independent pure-CPU verifier.
//!
//! # Claim Separation (`AGENTS.md`)
//! - **In-circuit R1CS statement (`ramzk04.bitcoin_payment_inclusion.v1`):**
//!   Given public `(blockhash, output_index, recipient_script_len, recipient_script, amount_sat)`,
//!   proves knowledge of a private 80-byte block header, stripped non-witness Bitcoin
//!   transaction (`60..=183` bytes, `!= 64`), and Bitcoin Merkle branch (`depth <= 4`) such that:
//!   1. `SHA256d(header_80) == blockhash`,
//!   2. `stripped_tx` parses structurally from `version` through `vin`, `vout`, and `locktime`,
//!   3. `vout[output_index]` has exact `amount_sat` and exact `recipient_script` with canonical zero-padding,
//!   4. `txid = SHA256d(stripped_tx)` authenticates along the Merkle branch to `header_80[36..68]`.
//! - **External Bitcoin Core observation (NOT proved in-circuit):**
//!   Header PoW, cumulative work, canonical active-chain selection, and `>= 6` confirmations
//!   are independently observed from Bitcoin Core 31.1 regtest and recorded separately.

pub mod bitcoin_tx;
pub mod r1cs;

use std::{fs, path::Path, time::Instant};

use p3_field::PrimeCharacteristicRing;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use spartan_whir::{
    DEFAULT_ZK_ELL, DEFAULT_ZK_MASK_LOG_INV_RATE, MatrixClosingMode, PoseidonProof,
    PoseidonProvingKey, PoseidonVerifyingKey, PoseidonZkProof, PoseidonZkProvingKey,
    PoseidonZkSetupConfig, PoseidonZkVerifyingKey, QuinticExtension as EF, R1csShape,
    SecurityConfig, SoundnessAssumption, SparkVerifierOperationReport, SparkWhirParams,
    SpartanSnarkConfig, WhirFoldingSchedule, WhirParams, canonical_r1cs_relation_digest,
    engine::F, preprocess_spark_tables, recommended_quintic_spark_zk_whir_params, setup_poseidon,
    setup_poseidon_zk, validate_satisfaction,
};

use crate::bitcoin_tx::{PaymentInclusionWitness, PublicPaymentStatement};
use crate::r1cs::{CircuitAccounting, build_payment_inclusion_r1cs};

pub const DEFAULT_VRAM_CAP_MIB: u64 = 12 * 1024;
pub const STATEMENT_SCHEMA: &str = "ramzk04.bitcoin_payment_inclusion.v1";

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Measure peak process RSS in bytes (`VmHWM` on Linux; `0` if unavailable).
pub fn peak_rss_bytes() -> u64 {
    read_proc_status_kb("VmHWM:").saturating_mul(1024)
}

/// Measure current live process RSS in bytes (`VmRSS` on Linux; `0` if unavailable).
pub fn current_rss_bytes() -> u64 {
    read_proc_status_kb("VmRSS:").saturating_mul(1024)
}

fn read_proc_status_kb(prefix: &str) -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix(prefix) {
                    return rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = prefix;
        0
    }
}

/// Garbled-circuit-tuned 116-bit classical JohnsonBound SPARK configuration (`r1_f6_4_p16`),
/// matching `WHIR-GPU-01` and `whir-bitvm`.
pub fn spark_116bit_config(shape: &R1csShape<F>) -> Result<SpartanSnarkConfig, String> {
    let tables = preprocess_spark_tables(shape).map_err(|e| format!("spark_tables: {e:?}"))?;
    let meta = tables.metadata();
    let val_vars = meta.value_domain_size.ilog2() as usize;
    let fixed_val_vars = val_vars + 3;
    let first_large = if fixed_val_vars >= 26 { 7 } else { 6 };

    let large_whir = WhirParams {
        pow_bits: 16,
        folding_factor: first_large,
        starting_log_inv_rate: 1,
        rs_domain_initial_reduction_factor: first_large,
        folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound {
            first: first_large,
            rest: 4,
        }),
        round_log_inv_rates: vec![],
    };
    let fixed_audit_whir = WhirParams {
        pow_bits: 16,
        folding_factor: 4,
        starting_log_inv_rate: 1,
        rs_domain_initial_reduction_factor: 4,
        folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound { first: 4, rest: 4 }),
        round_log_inv_rates: vec![],
    };
    let witness_whir = WhirParams {
        pow_bits: 16,
        folding_factor: 4,
        starting_log_inv_rate: 2,
        rs_domain_initial_reduction_factor: 4,
        folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound { first: 4, rest: 4 }),
        round_log_inv_rates: vec![],
    };

    Ok(SpartanSnarkConfig {
        matrix_closing: MatrixClosingMode::Spark,
        security: SecurityConfig {
            security_level_bits: 116,
            merkle_security_bits: 116,
            soundness_assumption: SoundnessAssumption::JohnsonBound,
        },
        whir_params: witness_whir,
        spark_whir_params: Some(SparkWhirParams {
            fixed_value: large_whir.clone(),
            fixed_audit: fixed_audit_whir,
            read: large_whir,
        }),
    })
}

/// Full-ZK 116-bit classical JohnsonBound SPARK configuration (`PoseidonZkSpartanProtocol`).
///
/// Uses hiding WHIR mask polynomials (`ell_zk = 3`, `mask_log_inv_rate = 3`) and ZK
/// sumcheck over KoalaBear quintic extension (`X^5 + X^2 - 1`) and Poseidon2.
pub fn full_zk_spark_116bit_config(shape: &R1csShape<F>) -> Result<PoseidonZkSetupConfig, String> {
    let padded = shape
        .pad_regular()
        .map_err(|e| format!("pad_regular: {e:?}"))?;
    let tables = preprocess_spark_tables(&padded).map_err(|e| format!("spark_tables: {e:?}"))?;
    let meta = tables.metadata();
    let witness_vars = padded.num_vars.ilog2() as usize;
    let val_vars = meta.value_domain_size.ilog2() as usize;
    let fixed_val_vars = val_vars + 3;
    let first_large = if fixed_val_vars >= 26 { 7 } else { 6 };

    let witness_whir = recommended_quintic_spark_zk_whir_params(witness_vars);
    let large_whir = WhirParams {
        pow_bits: 16,
        folding_factor: first_large,
        starting_log_inv_rate: 1,
        rs_domain_initial_reduction_factor: first_large,
        folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound {
            first: first_large,
            rest: 4,
        }),
        round_log_inv_rates: vec![],
    };
    let fixed_audit_whir = WhirParams {
        pow_bits: 16,
        folding_factor: 4,
        starting_log_inv_rate: 1,
        rs_domain_initial_reduction_factor: 4,
        folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound { first: 4, rest: 4 }),
        round_log_inv_rates: vec![],
    };

    Ok(PoseidonZkSetupConfig {
        matrix_closing: MatrixClosingMode::Spark,
        security: SecurityConfig {
            security_level_bits: 116,
            merkle_security_bits: 116,
            soundness_assumption: SoundnessAssumption::JohnsonBound,
        },
        whir_params: witness_whir,
        spark_whir_params: Some(SparkWhirParams {
            fixed_value: large_whir.clone(),
            fixed_audit: fixed_audit_whir,
            read: large_whir,
        }),
        ell_zk: DEFAULT_ZK_ELL,
        mask_log_inv_rate: DEFAULT_ZK_MASK_LOG_INV_RATE,
    })
}

/// Serializable summary of `SparkVerifierOperationReport` for receipts.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SparkOpSummary {
    pub layout: String,
    pub union_nnz: usize,
    pub padded_value_domain_size: usize,
    pub padded_memory_domain_size: usize,
    pub max_matrix_nnz_padded: usize,
    pub proof_ops_layers: usize,
    pub proof_mem_layers: usize,
    pub proof_ops_sumcheck_rounds: usize,
    pub proof_mem_sumcheck_rounds: usize,
    pub total_product_sumcheck_rounds: usize,
    pub setup_commitments: usize,
    pub per_proof_commitments: usize,
    pub fixed_value_columns: usize,
    pub fixed_audit_columns: usize,
    pub fixed_audit_embedded: bool,
    pub proof_time_read_columns: usize,
    pub read_commitment_count: usize,
    pub extension_element_bytes: usize,
}

impl From<SparkVerifierOperationReport> for SparkOpSummary {
    fn from(r: SparkVerifierOperationReport) -> Self {
        Self {
            layout: format!("{:?}", r.layout),
            union_nnz: r.union_nnz,
            padded_value_domain_size: r.padded_value_domain_size,
            padded_memory_domain_size: r.padded_memory_domain_size,
            max_matrix_nnz_padded: r.max_matrix_nnz_padded,
            proof_ops_layers: r.proof_ops_layers,
            proof_mem_layers: r.proof_mem_layers,
            proof_ops_sumcheck_rounds: r.proof_ops_sumcheck_rounds,
            proof_mem_sumcheck_rounds: r.proof_mem_sumcheck_rounds,
            total_product_sumcheck_rounds: r.total_product_sumcheck_rounds,
            setup_commitments: r.setup_commitments,
            per_proof_commitments: r.per_proof_commitments,
            fixed_value_columns: r.fixed_value_columns,
            fixed_audit_columns: r.fixed_audit_columns,
            fixed_audit_embedded: r.fixed_audit_embedded,
            proof_time_read_columns: r.proof_time_read_columns,
            read_commitment_count: r.read_commitment_count,
            extension_element_bytes: r.extension_element_bytes,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TamperCheckResult {
    pub name: String,
    pub rejected: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WhirProofReceipt {
    pub schema: String,
    pub execution_layer: String,
    pub protocol_mode: String,
    pub zero_knowledge: bool,
    pub backend: String,
    pub security_profile: String,
    pub statement_schema: String,
    pub public_statement: PublicStatementJson,
    pub circuit_accounting: CircuitAccounting,
    pub spark_verifier_ops: SparkOpSummary,
    pub relation_digest_hex: String,
    pub vk_sha256: String,
    pub vk_bytes: usize,
    pub proof_sha256: String,
    pub proof_bytes: usize,
    pub setup_ms: f64,
    pub hydration_ms: Option<f64>,
    pub prove_ms: f64,
    pub verify_ms: f64,
    pub peak_rss_bytes: u64,
    pub peak_rss_mib: f64,
    pub verified: bool,
    pub verifier_backend: String,
    pub tamper_checks: Vec<TamperCheckResult>,
    pub gpu_hydration_telemetry: Option<Value>,
    pub gpu_prove_telemetry: Option<Value>,
    pub external_chain_policy_note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicStatementJson {
    pub blockhash_display_hex: String,
    pub blockhash_internal_hex: String,
    pub output_index: u32,
    pub recipient_script_len: u8,
    pub recipient_script_hex: String,
    pub amount_sat: u64,
    pub public_input_count: usize,
    pub public_inputs_sha256: String,
}

impl From<&PublicPaymentStatement> for PublicStatementJson {
    fn from(s: &PublicPaymentStatement) -> Self {
        let bytes = s.to_public_bytes();
        Self {
            blockhash_display_hex: s.blockhash_display_hex(),
            blockhash_internal_hex: hex::encode(s.blockhash_internal),
            output_index: s.output_index,
            recipient_script_len: s.recipient_script_len,
            recipient_script_hex: s.recipient_script_hex(),
            amount_sat: s.amount_sat,
            public_input_count: bytes.len(),
            public_inputs_sha256: sha256_hex(&bytes),
        }
    }
}

pub fn compute_spark_op_summary(shape: &R1csShape<F>) -> Result<(SparkOpSummary, String), String> {
    let padded = shape
        .pad_regular()
        .map_err(|e| format!("pad_regular: {e:?}"))?;
    let digest = canonical_r1cs_relation_digest(&padded, shape.num_cons, shape.num_vars, shape.num_io)
        .map_err(|e| format!("relation_digest: {e:?}"))?;
    let tables = preprocess_spark_tables(&padded).map_err(|e| format!("spark_tables: {e:?}"))?;
    let report = tables
        .verifier_operation_report(5)
        .map_err(|e| format!("verifier_operation_report: {e:?}"))?;
    Ok((report.into(), hex::encode(digest)))
}

fn run_negative_public_tamper_checks<VerifyFn>(
    public: &[F],
    verify_fn: VerifyFn,
) -> Vec<TamperCheckResult>
where
    VerifyFn: Fn(&[F]) -> Result<(), String>,
{
    let cases: [(&str, usize); 5] = [
        ("tampered_blockhash_byte0", 0),
        ("tampered_output_index_byte0", 32),
        ("tampered_recipient_script_len", 36),
        ("tampered_recipient_script_byte0", 37),
        ("tampered_amount_sat_byte0", 71),
    ];
    let mut results = Vec::with_capacity(cases.len());
    for (name, idx) in cases {
        let mut bad = public.to_vec();
        bad[idx] += F::ONE;
        let res = verify_fn(&bad);
        results.push(TamperCheckResult {
            name: name.to_owned(),
            rejected: res.is_err(),
            detail: match res {
                Ok(()) => "UNEXPECTED ACCEPT".to_owned(),
                Err(e) => e,
            },
        });
    }
    results
}

/// Prove and verify with genuine Full-ZK Spartan-WHIR SPARK on CPU (`PoseidonZkSpartanProtocol`).
pub fn prove_and_verify_full_zk_cpu(
    statement: &PublicPaymentStatement,
    witness: &PaymentInclusionWitness,
    artifact_dir: Option<&Path>,
) -> Result<WhirProofReceipt, String> {
    let (shape, r1cs_witness, public_inputs, accounting) =
        build_payment_inclusion_r1cs(statement, witness);
    validate_satisfaction(&shape, &r1cs_witness, &public_inputs)
        .map_err(|e| format!("R1CS satisfaction failed: {e:?}"))?;
    let (spark_ops, relation_digest_hex) = compute_spark_op_summary(&shape)?;
    let cfg = full_zk_spark_116bit_config(&shape)?;

    let t_setup = Instant::now();
    let (pk, vk): (PoseidonZkProvingKey<EF>, PoseidonZkVerifyingKey<EF>) =
        setup_poseidon_zk(shape, cfg).map_err(|e| format!("setup_poseidon_zk: {e:?}"))?;
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;

    let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("serialize zk vk: {e}"))?;
    let vk_sha256 = sha256_hex(&vk_bytes);

    let t_prove = Instant::now();
    let proof: PoseidonZkProof<EF> = pk
        .prove(r1cs_witness, public_inputs.clone())
        .map_err(|e| format!("full-zk prove failed: {e:?}"))?;
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("serialize zk proof: {e}"))?;
    let proof_sha256 = sha256_hex(&proof_bytes);

    let t_verify = Instant::now();
    vk.verify(&public_inputs, &proof)
        .map_err(|e| format!("full-zk verify failed: {e:?}"))?;
    let verify_ms = t_verify.elapsed().as_secs_f64() * 1000.0;

    let mut tamper_checks = run_negative_public_tamper_checks(&public_inputs, |bad_pub| {
        vk.verify(bad_pub, &proof).map_err(|e| format!("{e:?}"))
    });
    // Also test a deserialized tampered proof byte.
    let mut bad_proof_bytes = proof_bytes.clone();
    let mid = bad_proof_bytes.len() / 2;
    bad_proof_bytes[mid] ^= 0x01;
    let tampered_proof_res = match bincode::deserialize::<PoseidonZkProof<EF>>(&bad_proof_bytes) {
        Ok(bad_p) => vk
            .verify(&public_inputs, &bad_p)
            .map_err(|e| format!("{e:?}")),
        Err(e) => Err(format!("deserialization rejected: {e}")),
    };
    tamper_checks.push(TamperCheckResult {
        name: "tampered_proof_midpoint_byte".to_owned(),
        rejected: tampered_proof_res.is_err(),
        detail: match tampered_proof_res {
            Ok(()) => "UNEXPECTED ACCEPT".to_owned(),
            Err(e) => e,
        },
    });
    if !tamper_checks.iter().all(|c| c.rejected) {
        return Err("one or more negative tamper checks unexpectedly accepted".to_owned());
    }

    if let Some(dir) = artifact_dir {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        fs::write(dir.join("full_zk_proof.bin"), &proof_bytes)
            .map_err(|e| format!("write full_zk_proof.bin: {e}"))?;
        fs::write(dir.join("full_zk_public_inputs.bin"), statement.to_public_bytes())
            .map_err(|e| format!("write full_zk_public_inputs.bin: {e}"))?;
    }

    let rss = peak_rss_bytes();
    Ok(WhirProofReceipt {
        schema: "ramzk04.whir_payment_proof.v1".to_owned(),
        execution_layer: "native_whir_full_zk_spark_cpu".to_owned(),
        protocol_mode: "spartan_whir_spark_full_zk".to_owned(),
        zero_knowledge: true,
        backend: "cpu".to_owned(),
        security_profile: "116bit_classical_JohnsonBound_KoalaBear_Quintic_Poseidon2_ellzk3_mlr3"
            .to_owned(),
        statement_schema: STATEMENT_SCHEMA.to_owned(),
        public_statement: PublicStatementJson::from(statement),
        circuit_accounting: accounting,
        spark_verifier_ops: spark_ops,
        relation_digest_hex,
        vk_sha256,
        vk_bytes: vk_bytes.len(),
        proof_sha256,
        proof_bytes: proof_bytes.len(),
        setup_ms,
        hydration_ms: None,
        prove_ms,
        verify_ms,
        peak_rss_bytes: rss,
        peak_rss_mib: (rss as f64) / (1024.0 * 1024.0),
        verified: true,
        verifier_backend: "cpu_unmodified_spartan_whir".to_owned(),
        tamper_checks,
        gpu_hydration_telemetry: None,
        gpu_prove_telemetry: None,
        external_chain_policy_note:
            "Header PoW, cumulative work, active-chain selection, and >=6 confirmations are separately attested by Bitcoin Core 31.1 regtest; this ZK proof covers block-anchor binding, structural tx parsing, output extraction, and Merkle inclusion."
                .to_owned(),
    })
}

/// Prove and verify with transparent (non-ZK) Spartan-WHIR SPARK on CPU (`PoseidonSpartanProtocol`),
/// optionally writing `spark_vk.bin` and `spark_cpu_proof.bin` for matched GPU proving and independent cold CPU verification.
pub fn prove_and_verify_spark_cpu(
    statement: &PublicPaymentStatement,
    witness: &PaymentInclusionWitness,
    artifact_dir: Option<&Path>,
) -> Result<WhirProofReceipt, String> {
    let (shape, r1cs_witness, public_inputs, accounting) =
        build_payment_inclusion_r1cs(statement, witness);
    validate_satisfaction(&shape, &r1cs_witness, &public_inputs)
        .map_err(|e| format!("R1CS satisfaction failed: {e:?}"))?;
    let (spark_ops, relation_digest_hex) = compute_spark_op_summary(&shape)?;
    let cfg = spark_116bit_config(&shape)?;

    let t_setup = Instant::now();
    let (pk, vk): (PoseidonProvingKey<EF>, PoseidonVerifyingKey<EF>) =
        setup_poseidon(shape, cfg).map_err(|e| format!("setup_poseidon: {e:?}"))?;
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;

    let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("serialize spark vk: {e}"))?;
    let vk_sha256 = sha256_hex(&vk_bytes);

    let t_prove = Instant::now();
    let proof: PoseidonProof<EF> = pk
        .prove(r1cs_witness, public_inputs.clone())
        .map_err(|e| format!("cpu spark prove failed: {e:?}"))?;
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    let proof_bytes =
        bincode::serialize(&proof).map_err(|e| format!("serialize spark proof: {e}"))?;
    let proof_sha256 = sha256_hex(&proof_bytes);

    let t_verify = Instant::now();
    vk.verify(&public_inputs, &proof)
        .map_err(|e| format!("cpu spark verify failed: {e:?}"))?;
    let verify_ms = t_verify.elapsed().as_secs_f64() * 1000.0;

    let mut tamper_checks = run_negative_public_tamper_checks(&public_inputs, |bad_pub| {
        vk.verify(bad_pub, &proof).map_err(|e| format!("{e:?}"))
    });
    let mut bad_proof_bytes = proof_bytes.clone();
    let mid = bad_proof_bytes.len() / 2;
    bad_proof_bytes[mid] ^= 0x01;
    let tampered_proof_res = match bincode::deserialize::<PoseidonProof<EF>>(&bad_proof_bytes) {
        Ok(bad_p) => vk
            .verify(&public_inputs, &bad_p)
            .map_err(|e| format!("{e:?}")),
        Err(e) => Err(format!("deserialization rejected: {e}")),
    };
    tamper_checks.push(TamperCheckResult {
        name: "tampered_proof_midpoint_byte".to_owned(),
        rejected: tampered_proof_res.is_err(),
        detail: match tampered_proof_res {
            Ok(()) => "UNEXPECTED ACCEPT".to_owned(),
            Err(e) => e,
        },
    });
    if !tamper_checks.iter().all(|c| c.rejected) {
        return Err("one or more negative tamper checks unexpectedly accepted".to_owned());
    }

    if let Some(dir) = artifact_dir {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        fs::write(dir.join("spark_vk.bin"), &vk_bytes)
            .map_err(|e| format!("write spark_vk.bin: {e}"))?;
        fs::write(dir.join("spark_cpu_proof.bin"), &proof_bytes)
            .map_err(|e| format!("write spark_cpu_proof.bin: {e}"))?;
        fs::write(dir.join("spark_public_inputs.bin"), statement.to_public_bytes())
            .map_err(|e| format!("write spark_public_inputs.bin: {e}"))?;
    }

    let rss = peak_rss_bytes();
    Ok(WhirProofReceipt {
        schema: "ramzk04.whir_payment_proof.v1".to_owned(),
        execution_layer: "native_whir_transparent_spark_cpu".to_owned(),
        protocol_mode: "spartan_whir_spark_no_zk".to_owned(),
        zero_knowledge: false,
        backend: "cpu".to_owned(),
        security_profile: "116bit_classical_JohnsonBound_KoalaBear_Quintic_Poseidon2_r1_f6_4_p16"
            .to_owned(),
        statement_schema: STATEMENT_SCHEMA.to_owned(),
        public_statement: PublicStatementJson::from(statement),
        circuit_accounting: accounting,
        spark_verifier_ops: spark_ops,
        relation_digest_hex,
        vk_sha256,
        vk_bytes: vk_bytes.len(),
        proof_sha256,
        proof_bytes: proof_bytes.len(),
        setup_ms,
        hydration_ms: None,
        prove_ms,
        verify_ms,
        peak_rss_bytes: rss,
        peak_rss_mib: (rss as f64) / (1024.0 * 1024.0),
        verified: true,
        verifier_backend: "cpu_unmodified_spartan_whir".to_owned(),
        tamper_checks,
        gpu_hydration_telemetry: None,
        gpu_prove_telemetry: None,
        external_chain_policy_note:
            "Header PoW, cumulative work, active-chain selection, and >=6 confirmations are separately attested by Bitcoin Core 31.1 regtest; non-ZK SPARK mode is matched against RTX 5080 GPU acceleration (hiding privacy is measured separately in full-ZK mode)."
                .to_owned(),
    })
}

/// Prove with RTX 5080 CUDA GPU acceleration (`shz-whir-gpu-bench::GpuSparkProvingKey`)
/// hydrated from an authenticated CPU `PoseidonVerifyingKey` (guaranteeing identical `vk_sha256`),
/// and verify using the unmodified pure-CPU `PoseidonVerifyingKey::verify()`.
#[cfg(feature = "gpu")]
pub fn prove_and_verify_spark_gpu(
    statement: &PublicPaymentStatement,
    witness: &PaymentInclusionWitness,
    vk_path: Option<&Path>,
    artifact_dir: Option<&Path>,
    vram_cap_mib: u64,
) -> Result<WhirProofReceipt, String> {
    if vram_cap_mib == 0 {
        return Err("positive vram_cap_mib required".to_owned());
    }
    shz_whir_gpu_bench::set_vram_cap_bytes((vram_cap_mib as usize) * 1024 * 1024);

    let (shape, r1cs_witness, public_inputs, accounting) =
        build_payment_inclusion_r1cs(statement, witness);
    validate_satisfaction(&shape, &r1cs_witness, &public_inputs)
        .map_err(|e| format!("R1CS satisfaction failed: {e:?}"))?;
    let (spark_ops, relation_digest_hex) = compute_spark_op_summary(&shape)?;

    let (vk, vk_bytes, setup_ms) = if let Some(path) = vk_path {
        let t0 = Instant::now();
        let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let mut vk: PoseidonVerifyingKey<EF> =
            bincode::deserialize(&bytes).map_err(|e| format!("deserialize vk: {e}"))?;
        vk.authenticate()
            .map_err(|e| format!("authenticate restored vk: {e:?}"))?;
        (vk, bytes, t0.elapsed().as_secs_f64() * 1000.0)
    } else {
        let cfg = spark_116bit_config(&shape)?;
        let t0 = Instant::now();
        let (_cpu_pk, vk): (PoseidonProvingKey<EF>, PoseidonVerifyingKey<EF>) =
            setup_poseidon(shape, cfg).map_err(|e| format!("setup_poseidon: {e:?}"))?;
        let bytes = bincode::serialize(&vk).map_err(|e| format!("serialize vk: {e}"))?;
        (vk, bytes, t0.elapsed().as_secs_f64() * 1000.0)
    };
    let vk_sha256 = sha256_hex(&vk_bytes);

    let t_hyd = Instant::now();
    let (gpu_pk, hyd_tel) =
        shz_whir_gpu_bench::gpu_spark::GpuSparkProvingKey::from_authenticated_vk(&vk)?;
    let hydration_ms = t_hyd.elapsed().as_secs_f64() * 1000.0;
    if !hyd_tel.vk_fixed_commitments_matched {
        return Err("GPU fixed-table Merkle commitments did not match CPU VK".to_owned());
    }

    let t_prove = Instant::now();
    let (proof, prove_tel) = gpu_pk.prove(r1cs_witness, public_inputs.clone())?;
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    let proof_bytes =
        bincode::serialize(&proof).map_err(|e| format!("serialize gpu spark proof: {e}"))?;
    let proof_sha256 = sha256_hex(&proof_bytes);

    // Pure-CPU verification inside the same run (plus cold verification in a separate CPU-only binary).
    let t_verify = Instant::now();
    vk.verify(&public_inputs, &proof)
        .map_err(|e| format!("pure-CPU verify of GPU proof failed: {e:?}"))?;
    let verify_ms = t_verify.elapsed().as_secs_f64() * 1000.0;

    let tamper_checks = run_negative_public_tamper_checks(&public_inputs, |bad_pub| {
        vk.verify(bad_pub, &proof).map_err(|e| format!("{e:?}"))
    });
    if !tamper_checks.iter().all(|c| c.rejected) {
        return Err("one or more negative tamper checks unexpectedly accepted".to_owned());
    }

    if let Some(dir) = artifact_dir {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        fs::write(dir.join("spark_gpu_proof.bin"), &proof_bytes)
            .map_err(|e| format!("write spark_gpu_proof.bin: {e}"))?;
    }

    let rss = peak_rss_bytes();
    Ok(WhirProofReceipt {
        schema: "ramzk04.whir_payment_proof.v1".to_owned(),
        execution_layer: "native_whir_transparent_spark_gpu_cuda_cpu_verified".to_owned(),
        protocol_mode: "spartan_whir_spark_no_zk".to_owned(),
        zero_knowledge: false,
        backend: "gpu_cuda_rtx5080".to_owned(),
        security_profile: "116bit_classical_JohnsonBound_KoalaBear_Quintic_Poseidon2_r1_f6_4_p16"
            .to_owned(),
        statement_schema: STATEMENT_SCHEMA.to_owned(),
        public_statement: PublicStatementJson::from(statement),
        circuit_accounting: accounting,
        spark_verifier_ops: spark_ops,
        relation_digest_hex,
        vk_sha256,
        vk_bytes: vk_bytes.len(),
        proof_sha256,
        proof_bytes: proof_bytes.len(),
        setup_ms,
        hydration_ms: Some(hydration_ms),
        prove_ms,
        verify_ms,
        peak_rss_bytes: rss,
        peak_rss_mib: (rss as f64) / (1024.0 * 1024.0),
        verified: true,
        verifier_backend: "cpu_unmodified_spartan_whir".to_owned(),
        tamper_checks,
        gpu_hydration_telemetry: Some(
            serde_json::to_value(&hyd_tel).map_err(|e| format!("serialize hyd tel: {e}"))?,
        ),
        gpu_prove_telemetry: Some(
            serde_json::to_value(&prove_tel).map_err(|e| format!("serialize prove tel: {e}"))?,
        ),
        external_chain_policy_note:
            "Experimental RTX 5080 CUDA prover (`shz-whir-gpu-bench`) hydrated directly from authenticated CPU VK with bit-exact fixed Merkle root assertion; verified exclusively by unmodified pure-CPU `PoseidonVerifyingKey::verify()`."
                .to_owned(),
    })
}

/// Independent pure-CPU cold verification of a serialized SPARK proof and VK from disk.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndependentCpuVerifyReceipt {
    pub schema: String,
    pub execution_layer: String,
    pub vk_sha256: String,
    pub proof_sha256: String,
    pub proof_bytes: usize,
    pub public_inputs_sha256: String,
    pub vk_authenticate_ms: f64,
    pub verify_ms: f64,
    pub peak_rss_bytes: u64,
    pub peak_rss_mib: f64,
    pub verified: bool,
    pub tamper_checks: Vec<TamperCheckResult>,
}

pub fn verify_spark_proof_cold_cpu(
    vk_path: &Path,
    proof_path: &Path,
    public_inputs_path: &Path,
) -> Result<IndependentCpuVerifyReceipt, String> {
    use p3_field::PrimeCharacteristicRing;
    let vk_bytes = fs::read(vk_path).map_err(|e| format!("read vk: {e}"))?;
    let proof_bytes = fs::read(proof_path).map_err(|e| format!("read proof: {e}"))?;
    let pub_bytes = fs::read(public_inputs_path).map_err(|e| format!("read public inputs: {e}"))?;
    if pub_bytes.len() != 79 {
        return Err(format!("expected 79 public input bytes, got {}", pub_bytes.len()));
    }
    let public_inputs: Vec<F> = pub_bytes.iter().map(|&b| F::from_u8(b)).collect();

    let t_auth = Instant::now();
    let mut vk: PoseidonVerifyingKey<EF> =
        bincode::deserialize(&vk_bytes).map_err(|e| format!("deserialize vk: {e}"))?;
    vk.authenticate()
        .map_err(|e| format!("authenticate vk: {e:?}"))?;
    let vk_authenticate_ms = t_auth.elapsed().as_secs_f64() * 1000.0;

    let proof: PoseidonProof<EF> =
        bincode::deserialize(&proof_bytes).map_err(|e| format!("deserialize proof: {e}"))?;

    let t_ver = Instant::now();
    vk.verify(&public_inputs, &proof)
        .map_err(|e| format!("cold cpu verify failed: {e:?}"))?;
    let verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

    let tamper_checks = run_negative_public_tamper_checks(&public_inputs, |bad_pub| {
        vk.verify(bad_pub, &proof).map_err(|e| format!("{e:?}"))
    });
    if !tamper_checks.iter().all(|c| c.rejected) {
        return Err("tamper check unexpectedly passed in cold verifier".to_owned());
    }

    let rss = peak_rss_bytes();
    Ok(IndependentCpuVerifyReceipt {
        schema: "ramzk04.independent_cpu_verify.v1".to_owned(),
        execution_layer: "independent_pure_cpu_cold_verifier".to_owned(),
        vk_sha256: sha256_hex(&vk_bytes),
        proof_sha256: sha256_hex(&proof_bytes),
        proof_bytes: proof_bytes.len(),
        public_inputs_sha256: sha256_hex(&pub_bytes),
        vk_authenticate_ms,
        verify_ms,
        peak_rss_bytes: rss,
        peak_rss_mib: (rss as f64) / (1024.0 * 1024.0),
        verified: true,
        tamper_checks,
    })
}
