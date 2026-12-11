//! Generic Spartan-WHIR Full-ZK (uncompressed + SPC2 compressed), Transparent SPARK CPU,
//! and optional RTX 5080 CUDA GPU runner with repetition statistics and independent cold verification.

use std::{fs, path::Path, time::Instant};

use p3_field::PrimeCharacteristicRing;
use rand::{SeedableRng, rngs::StdRng};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use spartan_whir::{
    DEFAULT_ZK_ELL, DEFAULT_ZK_MASK_LOG_INV_RATE, MatrixClosingMode, PoseidonProof,
    PoseidonProvingKey, PoseidonVerifyingKey, PoseidonZkProof, PoseidonZkProvingKey,
    PoseidonZkSetupConfig, PoseidonZkSpartanProtocol, PoseidonZkVerifyingKey,
    QuinticExtension as EF, R1csShape, R1csWitness, SecurityConfig, SoundnessAssumption,
    SparkVerifierOperationReport, SparkWhirParams, SpartanSnarkConfig, WhirFoldingSchedule,
    WhirParams, canonical_r1cs_relation_digest, engine::F, poseidon_challenger,
    preprocess_spark_tables, proof_compression::ProofCompressionOptions,
    recommended_quintic_spark_zk_whir_params, setup_poseidon, setup_poseidon_zk,
    validate_satisfaction,
};

pub const DEFAULT_VRAM_CAP_MIB: u64 = 10 * 1024;

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn peak_rss_bytes() -> u64 {
    read_proc_status_kb("VmHWM:").saturating_mul(1024)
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
/// identical to RAMZK-04 for exact paired comparisons.
pub fn spark_116bit_config(
    shape: &R1csShape<F>,
    security_bits: u32,
) -> Result<SpartanSnarkConfig, String> {
    let padded = shape
        .pad_regular()
        .map_err(|e| format!("pad_regular: {e:?}"))?;
    let tables = preprocess_spark_tables(&padded).map_err(|e| format!("spark_tables: {e:?}"))?;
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
            security_level_bits: security_bits,
            merkle_security_bits: security_bits,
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

/// Full-ZK 116-bit classical JohnsonBound SPARK configuration (`PoseidonZkSpartanProtocol`),
/// identical to RAMZK-04 (`ell_zk = 3`, `mask_log_inv_rate = 3`).
pub fn full_zk_spark_116bit_config(
    shape: &R1csShape<F>,
    security_bits: u32,
) -> Result<PoseidonZkSetupConfig, String> {
    let padded = shape
        .pad_regular()
        .map_err(|e| format!("pad_regular: {e:?}"))?;
    let tables = preprocess_spark_tables(&padded).map_err(|e| format!("spark_tables: {e:?}"))?;
    let meta = tables.metadata();
    let witness_vars = padded.num_vars.ilog2() as usize;
    let val_vars = meta.value_domain_size.ilog2() as usize;
    let fixed_val_vars = val_vars + 3;
    let first_large = if fixed_val_vars >= 26 { 7 } else { 6 };

    let witness_whir = if witness_vars == 20 {
        recommended_quintic_spark_zk_whir_params(20)
    } else {
        let mut p = recommended_quintic_spark_zk_whir_params(witness_vars);
        // Upstream defaults uncalibrated sizes (!= 19, 20) to pow_bits >= 22 (minutes of CPU grinding);
        // cap at 16 bits to match spark_116bit_config while spartan-whir derives exact query counts for target security.
        p.pow_bits = p.pow_bits.min(16);
        p
    };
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
            security_level_bits: security_bits,
            merkle_security_bits: security_bits,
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimingStats {
    pub samples_ms: Vec<f64>,
    pub min_ms: f64,
    pub median_ms: f64,
    pub mean_ms: f64,
    pub max_ms: f64,
}

impl TimingStats {
    pub fn from_samples(samples: Vec<f64>) -> Self {
        assert!(!samples.is_empty());
        let mut sorted = samples.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let n = sorted.len();
        let median_ms = if n % 2 == 1 {
            sorted[n / 2]
        } else {
            0.5 * (sorted[n / 2 - 1] + sorted[n / 2])
        };
        let mean_ms = sorted.iter().sum::<f64>() / (n as f64);
        Self {
            samples_ms: samples,
            min_ms: sorted[0],
            median_ms,
            mean_ms,
            max_ms: sorted[n - 1],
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
pub struct WhirRunOutcome {
    pub execution_layer: String,
    pub protocol_mode: String,
    pub zero_knowledge: bool,
    pub backend: String,
    pub security_profile: String,
    pub relation_digest_hex: String,
    pub spark_verifier_ops: SparkOpSummary,
    pub vk_sha256: String,
    pub vk_bytes: usize,
    pub proof_sha256: String,
    pub proof_bytes: usize,
    pub compressed_spc2_proof_bytes: Option<usize>,
    pub compressed_spc2_verify_ms: Option<f64>,
    pub compressed_spc2_verified: Option<bool>,
    pub setup_ms: f64,
    pub hydration_ms: Option<f64>,
    pub prove_stats: TimingStats,
    pub verify_stats: TimingStats,
    pub peak_rss_bytes: u64,
    pub peak_rss_mib: f64,
    pub peak_vram_bytes: Option<usize>,
    pub peak_vram_mib: Option<f64>,
    pub verified: bool,
    pub verifier_backend: String,
    pub tamper_checks: Vec<TamperCheckResult>,
    pub gpu_hydration_telemetry: Option<Value>,
    pub gpu_prove_telemetry: Option<Value>,
}

fn run_tamper_indices<VerifyFn>(
    public: &[F],
    indices: &[(&str, usize)],
    verify_fn: VerifyFn,
) -> Vec<TamperCheckResult>
where
    VerifyFn: Fn(&[F]) -> Result<(), String>,
{
    let mut results = Vec::with_capacity(indices.len());
    for &(name, idx) in indices {
        if idx >= public.len() {
            continue;
        }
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

/// Prove & verify Full-ZK SPARK on CPU across `reps` repetitions, plus SPC2 transport compression check.
pub fn run_full_zk_cpu(
    shape: R1csShape<F>,
    witness: R1csWitness<F>,
    public_inputs: Vec<F>,
    reps: usize,
    tamper_targets: &[(&str, usize)],
    measure_spc2: bool,
) -> Result<WhirRunOutcome, String> {
    validate_satisfaction(&shape, &witness, &public_inputs)
        .map_err(|e| format!("R1CS satisfaction failed: {e:?}"))?;
    let (spark_ops, relation_digest_hex) = compute_spark_op_summary(&shape)?;
    let mut security_bits = 116u32;
    let cfg = full_zk_spark_116bit_config(&shape, security_bits)?;

    let t_setup = Instant::now();
    let (pk, vk): (PoseidonZkProvingKey<EF>, PoseidonZkVerifyingKey<EF>) =
        match setup_poseidon_zk(shape.clone(), cfg) {
            Ok(pair) => pair,
            Err(spartan_whir::SpartanWhirError::InvalidConfig(
                spartan_whir::InvalidConfigReason::ComposedSecurityUnavailable {
                    attainable_bits,
                    ..
                },
            )) if attainable_bits >= 112 => {
                security_bits = attainable_bits;
                let fallback_cfg = full_zk_spark_116bit_config(&shape, security_bits)?;
                setup_poseidon_zk(shape, fallback_cfg)
                    .map_err(|e| format!("setup_poseidon_zk({security_bits}b): {e:?}"))?
            }
            Err(e) => return Err(format!("setup_poseidon_zk: {e:?}")),
        };
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;

    let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("serialize zk vk: {e}"))?;
    let vk_sha256 = sha256_hex(&vk_bytes);

    let mut prove_samples = Vec::with_capacity(reps.max(1));
    let mut verify_samples = Vec::with_capacity(reps.max(1));
    let mut last_proof: Option<PoseidonZkProof<EF>> = None;
    let mut last_proof_bytes = Vec::new();

    for r in 0..reps.max(1) {
        let mut rng = StdRng::seed_from_u64(0x5241_4D5A_4B05_0000 + r as u64);
        let t_p = Instant::now();
        let proof = pk
            .prove_with_rng(witness.clone(), public_inputs.clone(), &mut rng)
            .map_err(|e| format!("full-zk prove failed (rep {r}): {e:?}"))?;
        prove_samples.push(t_p.elapsed().as_secs_f64() * 1000.0);

        let t_v = Instant::now();
        vk.verify(&public_inputs, &proof)
            .map_err(|e| format!("full-zk verify failed (rep {r}): {e:?}"))?;
        verify_samples.push(t_v.elapsed().as_secs_f64() * 1000.0);

        if r == 0 {
            last_proof_bytes =
                bincode::serialize(&proof).map_err(|e| format!("serialize zk proof: {e}"))?;
            last_proof = Some(proof);
        }
    }
    let proof = last_proof.unwrap();
    let proof_sha256 = sha256_hex(&last_proof_bytes);

    let mut tamper_checks = run_tamper_indices(&public_inputs, tamper_targets, |bad| {
        vk.verify(bad, &proof).map_err(|e| format!("{e:?}"))
    });
    let mut bad_bytes = last_proof_bytes.clone();
    let mid = bad_bytes.len() / 2;
    bad_bytes[mid] ^= 0x01;
    let bad_res = match bincode::deserialize::<PoseidonZkProof<EF>>(&bad_bytes) {
        Ok(bp) => vk.verify(&public_inputs, &bp).map_err(|e| format!("{e:?}")),
        Err(e) => Err(format!("deserialization rejected: {e}")),
    };
    tamper_checks.push(TamperCheckResult {
        name: "tampered_proof_midpoint_byte".to_owned(),
        rejected: bad_res.is_err(),
        detail: bad_res.err().unwrap_or_else(|| "UNEXPECTED ACCEPT".to_owned()),
    });
    if !tamper_checks.iter().all(|c| c.rejected) {
        return Err("one or more Full-ZK tamper checks unexpectedly accepted".to_owned());
    }

    // Optional lossless SPC2 transport compression measurement on the same VK & witness.
    let (spc2_bytes, spc2_verify_ms, spc2_verified) = if measure_spc2 {
        let mut rng = StdRng::seed_from_u64(0x5241_4D5A_4B05_C0DE);
        let mut prover_ch = poseidon_challenger();
        let (inst, compact) = PoseidonZkSpartanProtocol::<EF>::prove_compressed_with_rng(
            &pk,
            &public_inputs,
            &witness,
            &mut prover_ch,
            &mut rng,
            ProofCompressionOptions::recommended(),
        )
        .map_err(|e| format!("prove_compressed_with_rng: {e:?}"))?;
        let raw_spc2 = compact
            .to_bytes()
            .map_err(|e| format!("compact.to_bytes: {e:?}"))?;
        let decoded = spartan_whir::proof_compression::CompressedZkProofFor::from_bytes(&raw_spc2)
            .map_err(|e| format!("compact.from_bytes: {e:?}"))?;
        let t_cv = Instant::now();
        let mut ver_ch = poseidon_challenger();
        PoseidonZkSpartanProtocol::<EF>::verify_compressed(&vk, &inst, decoded, &mut ver_ch)
            .map_err(|e| format!("verify_compressed: {e:?}"))?;
        let cv_ms = t_cv.elapsed().as_secs_f64() * 1000.0;
        (Some(raw_spc2.len()), Some(cv_ms), Some(true))
    } else {
        (None, None, None)
    };

    let rss = peak_rss_bytes();
    Ok(WhirRunOutcome {
        execution_layer: "native_whir_full_zk_spark_cpu".to_owned(),
        protocol_mode: "spartan_whir_spark_full_zk".to_owned(),
        zero_knowledge: true,
        backend: "cpu".to_owned(),
        security_profile: format!(
            "{security_bits}bit_classical_JohnsonBound_KoalaBear_Quintic_Poseidon2_ellzk3_mlr3"
        ),
        relation_digest_hex,
        spark_verifier_ops: spark_ops,
        vk_sha256,
        vk_bytes: vk_bytes.len(),
        proof_sha256,
        proof_bytes: last_proof_bytes.len(),
        compressed_spc2_proof_bytes: spc2_bytes,
        compressed_spc2_verify_ms: spc2_verify_ms,
        compressed_spc2_verified: spc2_verified,
        setup_ms,
        hydration_ms: None,
        prove_stats: TimingStats::from_samples(prove_samples),
        verify_stats: TimingStats::from_samples(verify_samples),
        peak_rss_bytes: rss,
        peak_rss_mib: (rss as f64) / (1024.0 * 1024.0),
        peak_vram_bytes: None,
        peak_vram_mib: None,
        verified: true,
        verifier_backend: "cpu_unmodified_spartan_whir".to_owned(),
        tamper_checks,
        gpu_hydration_telemetry: None,
        gpu_prove_telemetry: None,
    })
}

/// Prove & verify transparent SPARK on CPU across `reps` repetitions; optionally dump VK/proof for GPU/cold verify.
pub fn run_spark_cpu(
    shape: R1csShape<F>,
    witness: R1csWitness<F>,
    public_inputs: Vec<F>,
    reps: usize,
    tamper_targets: &[(&str, usize)],
    artifact_dir: Option<&Path>,
) -> Result<WhirRunOutcome, String> {
    validate_satisfaction(&shape, &witness, &public_inputs)
        .map_err(|e| format!("R1CS satisfaction failed: {e:?}"))?;
    let (spark_ops, relation_digest_hex) = compute_spark_op_summary(&shape)?;
    let mut security_bits = 116u32;
    let cfg = spark_116bit_config(&shape, security_bits)?;

    let t_setup = Instant::now();
    let (pk, vk): (PoseidonProvingKey<EF>, PoseidonVerifyingKey<EF>) =
        match setup_poseidon(shape.clone(), cfg) {
            Ok(pair) => pair,
            Err(spartan_whir::SpartanWhirError::InvalidConfig(
                spartan_whir::InvalidConfigReason::ComposedSecurityUnavailable {
                    attainable_bits,
                    ..
                },
            )) if attainable_bits >= 112 => {
                security_bits = attainable_bits;
                let fallback_cfg = spark_116bit_config(&shape, security_bits)?;
                setup_poseidon(shape, fallback_cfg)
                    .map_err(|e| format!("setup_poseidon({security_bits}b): {e:?}"))?
            }
            Err(e) => return Err(format!("setup_poseidon: {e:?}")),
        };
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;

    let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("serialize spark vk: {e}"))?;
    let vk_sha256 = sha256_hex(&vk_bytes);

    let mut prove_samples = Vec::with_capacity(reps.max(1));
    let mut verify_samples = Vec::with_capacity(reps.max(1));
    let mut last_proof: Option<PoseidonProof<EF>> = None;
    let mut last_proof_bytes = Vec::new();

    for r in 0..reps.max(1) {
        let t_p = Instant::now();
        let proof = pk
            .prove(witness.clone(), public_inputs.clone())
            .map_err(|e| format!("cpu spark prove failed (rep {r}): {e:?}"))?;
        prove_samples.push(t_p.elapsed().as_secs_f64() * 1000.0);

        let t_v = Instant::now();
        vk.verify(&public_inputs, &proof)
            .map_err(|e| format!("cpu spark verify failed (rep {r}): {e:?}"))?;
        verify_samples.push(t_v.elapsed().as_secs_f64() * 1000.0);

        if r == 0 {
            last_proof_bytes =
                bincode::serialize(&proof).map_err(|e| format!("serialize spark proof: {e}"))?;
            last_proof = Some(proof);
        }
    }
    let proof = last_proof.unwrap();
    let proof_sha256 = sha256_hex(&last_proof_bytes);

    let mut tamper_checks = run_tamper_indices(&public_inputs, tamper_targets, |bad| {
        vk.verify(bad, &proof).map_err(|e| format!("{e:?}"))
    });
    let mut bad_bytes = last_proof_bytes.clone();
    let mid = bad_bytes.len() / 2;
    bad_bytes[mid] ^= 0x01;
    let bad_res = match bincode::deserialize::<PoseidonProof<EF>>(&bad_bytes) {
        Ok(bp) => vk.verify(&public_inputs, &bp).map_err(|e| format!("{e:?}")),
        Err(e) => Err(format!("deserialization rejected: {e}")),
    };
    tamper_checks.push(TamperCheckResult {
        name: "tampered_proof_midpoint_byte".to_owned(),
        rejected: bad_res.is_err(),
        detail: bad_res.err().unwrap_or_else(|| "UNEXPECTED ACCEPT".to_owned()),
    });
    if !tamper_checks.iter().all(|c| c.rejected) {
        return Err("one or more SPARK CPU tamper checks unexpectedly accepted".to_owned());
    }

    if let Some(dir) = artifact_dir {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        fs::write(dir.join("spark_vk.bin"), &vk_bytes)
            .map_err(|e| format!("write spark_vk.bin: {e}"))?;
        fs::write(dir.join("spark_cpu_proof.bin"), &last_proof_bytes)
            .map_err(|e| format!("write spark_cpu_proof.bin: {e}"))?;
        let pub_bin = bincode::serialize(&public_inputs)
            .map_err(|e| format!("serialize public_inputs: {e}"))?;
        fs::write(dir.join("spark_public_inputs.bin"), pub_bin)
            .map_err(|e| format!("write spark_public_inputs.bin: {e}"))?;
    }

    let rss = peak_rss_bytes();
    Ok(WhirRunOutcome {
        execution_layer: "native_whir_transparent_spark_cpu".to_owned(),
        protocol_mode: "spartan_whir_spark_no_zk".to_owned(),
        zero_knowledge: false,
        backend: "cpu".to_owned(),
        security_profile: format!(
            "{security_bits}bit_classical_JohnsonBound_KoalaBear_Quintic_Poseidon2_r1_f6_4_p16"
        ),
        relation_digest_hex,
        spark_verifier_ops: spark_ops,
        vk_sha256,
        vk_bytes: vk_bytes.len(),
        proof_sha256,
        proof_bytes: last_proof_bytes.len(),
        compressed_spc2_proof_bytes: None,
        compressed_spc2_verify_ms: None,
        compressed_spc2_verified: None,
        setup_ms,
        hydration_ms: None,
        prove_stats: TimingStats::from_samples(prove_samples),
        verify_stats: TimingStats::from_samples(verify_samples),
        peak_rss_bytes: rss,
        peak_rss_mib: (rss as f64) / (1024.0 * 1024.0),
        peak_vram_bytes: None,
        peak_vram_mib: None,
        verified: true,
        verifier_backend: "cpu_unmodified_spartan_whir".to_owned(),
        tamper_checks,
        gpu_hydration_telemetry: None,
        gpu_prove_telemetry: None,
    })
}

/// Prove transparent SPARK on RTX 5080 CUDA GPU (`shz-whir-gpu-bench`) hydrated from authenticated
/// CPU VK and verified by unmodified pure-CPU `PoseidonVerifyingKey::verify()`.
#[cfg(feature = "gpu")]
pub fn run_spark_gpu(
    shape: R1csShape<F>,
    witness: R1csWitness<F>,
    public_inputs: Vec<F>,
    reps: usize,
    tamper_targets: &[(&str, usize)],
    vk_path: Option<&Path>,
    artifact_dir: Option<&Path>,
    vram_cap_mib: u64,
) -> Result<WhirRunOutcome, String> {
    if vram_cap_mib == 0 {
        return Err("positive vram_cap_mib required".to_owned());
    }
    shz_whir_gpu_bench::set_vram_cap_bytes((vram_cap_mib as usize) * 1024 * 1024);

    validate_satisfaction(&shape, &witness, &public_inputs)
        .map_err(|e| format!("R1CS satisfaction failed: {e:?}"))?;
    let (spark_ops, relation_digest_hex) = compute_spark_op_summary(&shape)?;

    let mut security_bits = 116u32;
    let (vk, vk_bytes, setup_ms) = if let Some(path) = vk_path {
        let t0 = Instant::now();
        let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let mut vk: PoseidonVerifyingKey<EF> =
            bincode::deserialize(&bytes).map_err(|e| format!("deserialize vk: {e}"))?;
        vk.authenticate()
            .map_err(|e| format!("authenticate restored vk: {e:?}"))?;
        security_bits = vk.security().effective_security_bits();
        (vk, bytes, t0.elapsed().as_secs_f64() * 1000.0)
    } else {
        let cfg = spark_116bit_config(&shape, security_bits)?;
        let t0 = Instant::now();
        let (_cpu_pk, vk): (PoseidonProvingKey<EF>, PoseidonVerifyingKey<EF>) =
            match setup_poseidon(shape.clone(), cfg) {
                Ok(pair) => pair,
                Err(spartan_whir::SpartanWhirError::InvalidConfig(
                    spartan_whir::InvalidConfigReason::ComposedSecurityUnavailable {
                        attainable_bits,
                        ..
                    },
                )) if attainable_bits >= 112 => {
                    security_bits = attainable_bits;
                    let fallback_cfg = spark_116bit_config(&shape, security_bits)?;
                    setup_poseidon(shape, fallback_cfg)
                        .map_err(|e| format!("setup_poseidon({security_bits}b): {e:?}"))?
                }
                Err(e) => return Err(format!("setup_poseidon: {e:?}")),
            };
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

    let mut prove_samples = Vec::with_capacity(reps.max(1));
    let mut verify_samples = Vec::with_capacity(reps.max(1));
    let mut last_proof: Option<PoseidonProof<EF>> = None;
    let mut last_proof_bytes = Vec::new();
    let mut last_tel = None;
    let mut max_vram_bytes = 0usize;

    for r in 0..reps.max(1) {
        let t_p = Instant::now();
        let (proof, prove_tel) = gpu_pk.prove(witness.clone(), public_inputs.clone())?;
        prove_samples.push(t_p.elapsed().as_secs_f64() * 1000.0);
        max_vram_bytes = max_vram_bytes.max(prove_tel.peak_vram_bytes);

        let t_v = Instant::now();
        vk.verify(&public_inputs, &proof)
            .map_err(|e| format!("pure-CPU verify of GPU proof failed (rep {r}): {e:?}"))?;
        verify_samples.push(t_v.elapsed().as_secs_f64() * 1000.0);

        if r == 0 {
            last_proof_bytes = bincode::serialize(&proof)
                .map_err(|e| format!("serialize gpu spark proof: {e}"))?;
            last_proof = Some(proof);
            last_tel = Some(prove_tel);
        }
    }
    let proof = last_proof.unwrap();
    let proof_sha256 = sha256_hex(&last_proof_bytes);

    let tamper_checks = run_tamper_indices(&public_inputs, tamper_targets, |bad| {
        vk.verify(bad, &proof).map_err(|e| format!("{e:?}"))
    });
    if !tamper_checks.iter().all(|c| c.rejected) {
        return Err("one or more SPARK GPU tamper checks unexpectedly accepted".to_owned());
    }

    if let Some(dir) = artifact_dir {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        fs::write(dir.join("spark_gpu_proof.bin"), &last_proof_bytes)
            .map_err(|e| format!("write spark_gpu_proof.bin: {e}"))?;
        if vk_path.is_none() {
            fs::write(dir.join("spark_vk.bin"), &vk_bytes)
                .map_err(|e| format!("write spark_vk.bin: {e}"))?;
            let pub_bin = bincode::serialize(&public_inputs)
                .map_err(|e| format!("serialize public_inputs: {e}"))?;
            fs::write(dir.join("spark_public_inputs.bin"), pub_bin)
                .map_err(|e| format!("write spark_public_inputs.bin: {e}"))?;
        }
    }

    let rss = peak_rss_bytes();
    Ok(WhirRunOutcome {
        execution_layer: "native_whir_transparent_spark_gpu_cuda_cpu_verified".to_owned(),
        protocol_mode: "spartan_whir_spark_no_zk".to_owned(),
        zero_knowledge: false,
        backend: "gpu_cuda_rtx5080".to_owned(),
        security_profile: format!(
            "{security_bits}bit_classical_JohnsonBound_KoalaBear_Quintic_Poseidon2_r1_f6_4_p16"
        ),
        relation_digest_hex,
        spark_verifier_ops: spark_ops,
        vk_sha256,
        vk_bytes: vk_bytes.len(),
        proof_sha256,
        proof_bytes: last_proof_bytes.len(),
        compressed_spc2_proof_bytes: None,
        compressed_spc2_verify_ms: None,
        compressed_spc2_verified: None,
        setup_ms,
        hydration_ms: Some(hydration_ms),
        prove_stats: TimingStats::from_samples(prove_samples),
        verify_stats: TimingStats::from_samples(verify_samples),
        peak_rss_bytes: rss,
        peak_rss_mib: (rss as f64) / (1024.0 * 1024.0),
        peak_vram_bytes: Some(max_vram_bytes),
        peak_vram_mib: Some((max_vram_bytes as f64) / (1024.0 * 1024.0)),
        verified: true,
        verifier_backend: "cpu_unmodified_spartan_whir".to_owned(),
        tamper_checks,
        gpu_hydration_telemetry: Some(
            serde_json::to_value(&hyd_tel).map_err(|e| format!("serialize hyd tel: {e}"))?,
        ),
        gpu_prove_telemetry: Some(
            serde_json::to_value(&last_tel.unwrap())
                .map_err(|e| format!("serialize prove tel: {e}"))?,
        ),
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ColdCpuVerifyReceipt {
    pub schema: String,
    pub execution_layer: String,
    pub vk_sha256: String,
    pub proof_sha256: String,
    pub proof_bytes: usize,
    pub public_inputs_count: usize,
    pub vk_authenticate_ms: f64,
    pub verify_ms: f64,
    pub peak_rss_bytes: u64,
    pub peak_rss_mib: f64,
    pub verified: bool,
    pub tamper_rejected: bool,
}

pub fn verify_spark_cold_cpu(
    vk_path: &Path,
    proof_path: &Path,
    public_inputs_path: &Path,
) -> Result<ColdCpuVerifyReceipt, String> {
    let vk_bytes = fs::read(vk_path).map_err(|e| format!("read vk: {e}"))?;
    let proof_bytes = fs::read(proof_path).map_err(|e| format!("read proof: {e}"))?;
    let pub_bytes =
        fs::read(public_inputs_path).map_err(|e| format!("read public_inputs: {e}"))?;
    let public_inputs: Vec<F> =
        bincode::deserialize(&pub_bytes).map_err(|e| format!("deserialize public_inputs: {e}"))?;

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

    let mut bad = public_inputs.clone();
    bad[0] += F::ONE;
    let tamper_rejected = vk.verify(&bad, &proof).is_err();
    if !tamper_rejected {
        return Err("cold verifier unexpectedly accepted tampered public input".to_owned());
    }

    let rss = peak_rss_bytes();
    Ok(ColdCpuVerifyReceipt {
        schema: "ramzk05.independent_cpu_verify.v1".to_owned(),
        execution_layer: "independent_pure_cpu_cold_verifier".to_owned(),
        vk_sha256: sha256_hex(&vk_bytes),
        proof_sha256: sha256_hex(&proof_bytes),
        proof_bytes: proof_bytes.len(),
        public_inputs_count: public_inputs.len(),
        vk_authenticate_ms,
        verify_ms,
        peak_rss_bytes: rss,
        peak_rss_mib: (rss as f64) / (1024.0 * 1024.0),
        verified: true,
        tamper_rejected,
    })
}
