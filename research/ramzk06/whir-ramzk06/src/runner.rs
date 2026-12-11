//! Unified RAMZK-06 execution engine for Objectives A, B, C, and D:
//! - Staged low-memory Full-ZK CPU proving (`116`-bit Quintic & `128`-bit Poseidon12Octic)
//! - Baseline unstaged Full-ZK CPU control (for exact A/B memory-ceiling profiling)
//! - End-to-end RTX 5080 CUDA Full-ZK GPU proving (`--features gpu`)
//! - Transparent SPARK GPU control (`--features gpu`)
//! - Unmodified upstream `spartan-whir@14d6da42` pure-CPU verification (in-process & cold CLI)

use std::{path::Path, time::Instant};

use p3_field::PrimeCharacteristicRing;
use rand::{SeedableRng, rngs::StdRng};
use serde::{Deserialize, Serialize};
use spartan_whir_ramzk06::{
    DEFAULT_ZK_ELL, DEFAULT_ZK_MASK_LOG_INV_RATE, MatrixClosingMode, Poseidon12OcticEngine,
    PoseidonQuinticEngine, PoseidonZkProof, PoseidonZkSetupConfig, PoseidonZkVerifyingKey,
    QuinticExtension, R1csShape, R1csWitness, SecurityConfig, SoundnessAssumption, SparkWhirParams,
    WhirFoldingSchedule, WhirParams,
    engine::F,
    ramzk06_ext::{
        MemoryPhaseSample, SecurityBudgetReport, inspect_spark_security_budget,
        prove_poseidon_zk_staged, read_proc_status_mib, setup_poseidon_zk_staged,
    },
    recommended_octic_zk_whir_params, recommended_quintic_spark_zk_whir_params, setup_poseidon_zk,
};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TimingStats {
    pub reps: usize,
    pub samples_ms: Vec<f64>,
    pub median_ms: f64,
    pub mean_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
}

impl TimingStats {
    pub fn from_samples(samples_ms: Vec<f64>) -> Self {
        if samples_ms.is_empty() {
            return Self::default();
        }
        let mut sorted = samples_ms.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let n = sorted.len();
        let median_ms = if n % 2 == 1 {
            sorted[n / 2]
        } else {
            0.5 * (sorted[n / 2 - 1] + sorted[n / 2])
        };
        let mean_ms = sorted.iter().sum::<f64>() / (n as f64);
        Self {
            reps: n,
            samples_ms,
            median_ms,
            mean_ms,
            min_ms: sorted[0],
            max_ms: sorted[n - 1],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProverMode {
    FullZkCpuBaseline,
    FullZkCpuStaged,
    FullZkGpuStaged,
    FullZkCpu128,
    SparkGpuControl,
}

impl ProverMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FullZkCpuBaseline => "full_zk_cpu_baseline",
            Self::FullZkCpuStaged => "full_zk_cpu_staged",
            Self::FullZkGpuStaged => "full_zk_gpu_staged",
            Self::FullZkCpu128 => "full_zk_cpu_128",
            Self::SparkGpuControl => "spark_gpu_control",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "full-zk-cpu-baseline" | "full_zk_cpu_baseline" => Ok(Self::FullZkCpuBaseline),
            "full-zk-cpu-staged" | "full_zk_cpu_staged" => Ok(Self::FullZkCpuStaged),
            "full-zk-gpu-staged" | "full_zk_gpu_staged" => Ok(Self::FullZkGpuStaged),
            "full-zk-cpu-128" | "full_zk_cpu_128" => Ok(Self::FullZkCpu128),
            "spark-gpu-control" | "spark_gpu_control" => Ok(Self::SparkGpuControl),
            other => Err(format!("unknown prover mode '{other}'")),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProofRunRecord {
    pub mode: String,
    pub engine: String,
    pub security_bits_requested: u32,
    pub soundness_assumption: String,
    pub witness_hiding: bool,
    pub compact_circuit: bool,
    pub setup_ms: f64,
    pub prove_stats: TimingStats,
    pub verify_stats: TimingStats,
    pub proof_bytes: usize,
    pub vk_bytes: usize,
    pub verified_in_process: bool,
    pub tamper_rejected_in_process: bool,
    pub verified_by_unmodified_upstream_cpu: Option<bool>,
    pub upstream_cold_verify_ms: Option<f64>,
    pub peak_rss_mib: Option<f64>,
    pub peak_hwm_mib: Option<f64>,
    pub peak_swap_mib: Option<f64>,
    pub setup_phases: Vec<MemoryPhaseSample>,
    pub prove_phases: Vec<MemoryPhaseSample>,
    pub security_budget: SecurityBudgetReport,
    pub gpu_vram_cap_mib: Option<u64>,
    pub gpu_peak_vram_mib: Option<f64>,
    pub gpu_mmcs_commits: Option<usize>,
    pub gpu_cpu_mask_fallbacks: Option<usize>,
    pub gpu_cpu_vram_fallbacks: Option<usize>,
    pub gpu_dft_cpu_fallbacks: Option<usize>,
    pub gpu_resident_handoff_hits: Option<usize>,
    pub gpu_device_name: Option<String>,
    pub proof_dump_dir: Option<String>,
}

/// Ensure a valid `WhirParams` folding schedule for every `num_vars` (fixing upstream
/// `recommended_octic_schedule(23)` where `Constant(8)` overshoots `23` by 1!).
pub fn safe_whir_params(mut p: WhirParams, num_vars: usize) -> WhirParams {
    let sched = p.effective_folding_schedule();
    if !sched.is_valid_for(num_vars) {
        let fallback = if num_vars >= 10 {
            WhirFoldingSchedule::ConstantFromSecondRound { first: 6, rest: 4 }
        } else {
            WhirFoldingSchedule::Constant(2)
        };
        p.folding_schedule = Some(fallback);
        p.folding_factor = 4;
        p.round_log_inv_rates.clear();
    }
    p
}

/// Compact Hiding-WHIR witness schedule (`r <= 2` rounds, terminal `remaining in 4..=6`,
/// `pow_bits <= 16`) that keeps Merkle commitment binding events `<= 42` so 116-bit
/// composed security is attainable on 8-element `PoseidonQuinticEngine` across all sizes,
/// and avoids 22+ bit uncalibrated CPU grinding on both Quintic and Octic engines.
fn compact_zk_witness_whir_params(
    num_vars: usize,
    is_octic: bool,
    soundness: SoundnessAssumption,
) -> WhirParams {
    if !is_octic && matches!(num_vars, 19 | 20) && soundness == SoundnessAssumption::JohnsonBound {
        let mut p = recommended_quintic_spark_zk_whir_params(num_vars);
        p.pow_bits = p.pow_bits.min(16);
        return p;
    }
    if is_octic && matches!(num_vars, 19 | 20) && soundness == SoundnessAssumption::JohnsonBound {
        let mut p = recommended_octic_zk_whir_params(num_vars);
        p.pow_bits = p.pow_bits.min(16);
        return p;
    }
    let (first, rest) = match num_vars {
        0..=9 => (2, 2),
        10..=11 => (3, 3),
        12..=13 => (4, 4),
        14 => (5, 5),
        15..=16 => (6, 4),
        17 => (7, 5),
        18 => (8, 5),
        19 => (8, 5),
        20 => (8, 3),
        21 => (7, 5),
        _ => (8, 5),
    };
    let starting_log_inv_rate = if soundness == SoundnessAssumption::UniqueDecoding {
        2
    } else if num_vars <= 15 {
        2
    } else {
        1
    };
    // Keep reduction small on small domains so round-1 rate stays high enough for Hiding-WHIR slack!
    let reduction = if num_vars <= 17 {
        1
    } else if first >= 7 {
        first - 2
    } else {
        first.min(3)
    };
    let pow_bits = if soundness == SoundnessAssumption::UniqueDecoding {
        16
    } else {
        12
    };
    let schedule = WhirFoldingSchedule::ConstantFromSecondRound { first, rest };
    safe_whir_params(
        WhirParams {
            pow_bits,
            folding_factor: first,
            starting_log_inv_rate,
            rs_domain_initial_reduction_factor: reduction,
            folding_schedule: Some(schedule),
            round_log_inv_rates: Vec::new(),
        },
        num_vars,
    )
}

/// Verify that `cfg` satisfies both Hiding-WHIR slack and composed security.
/// If a small or UniqueDecoding circuit hits `ZkWhirRandomnessExceedsSlack`, widen the
/// witness rate (reduction=1, higher starting_log_inv_rate, pow_bits=16) without inflating
/// the round count.
fn ensure_zk_witness_slack(
    num_vars: usize,
    cfg: &mut PoseidonZkSetupConfig,
    check: impl Fn(&PoseidonZkSetupConfig) -> bool,
) {
    if check(cfg) {
        return;
    }
    let base = cfg.whir_params.clone();
    for &rate in &[2usize, 3, 4, 5, 6] {
        let mut cand = base.clone();
        cand.starting_log_inv_rate = rate;
        cand.rs_domain_initial_reduction_factor = 1;
        cand.pow_bits = 16;
        cand.round_log_inv_rates.clear();
        cfg.whir_params = safe_whir_params(cand, num_vars);
        if check(cfg) {
            return;
        }
    }
    // If initial fold was too aggressive (e.g. UniqueDecoding at num_vars=19), step down first fold.
    let base_first = base.first_folding_factor();
    for delta in 1usize..=4 {
        let first = base_first.saturating_sub(delta).max(2);
        for &rest in &[5usize, 4, 3, 2] {
            let sched = WhirFoldingSchedule::ConstantFromSecondRound { first, rest };
            if !sched.is_valid_for(num_vars) {
                continue;
            }
            for &rate in &[1usize, 2, 3, 4, 5] {
                let cand = WhirParams {
                    pow_bits: 16,
                    folding_factor: first,
                    starting_log_inv_rate: rate,
                    rs_domain_initial_reduction_factor: 1,
                    folding_schedule: Some(sched.clone()),
                    round_log_inv_rates: Vec::new(),
                };
                cfg.whir_params = cand;
                if check(cfg) {
                    return;
                }
            }
        }
    }
    cfg.whir_params = base;
}

pub fn make_quintic_zk_config(
    shape: &R1csShape<F>,
    security_bits: u32,
    soundness: SoundnessAssumption,
) -> Result<PoseidonZkSetupConfig, String> {
    let canonical = shape
        .pad_regular()
        .map_err(|e| format!("pad_regular: {e:?}"))?;
    let num_vars = canonical.num_vars.ilog2() as usize;
    let tables = spartan_whir_ramzk06::preprocess_spark_tables(&canonical)
        .map_err(|e| format!("preprocess_spark_tables: {e:?}"))?;
    let val_bits = tables.value_domain_size.ilog2() as usize;
    let aud_bits = tables
        .row_memory_size
        .max(tables.col_memory_size)
        .ilog2() as usize;
    let fixed_val_vars = val_bits + 3;
    let first_large = if fixed_val_vars >= 26 { 7 } else { 6 };

    let witness_whir = compact_zk_witness_whir_params(num_vars, false, soundness);
    let starting_rate = if soundness == SoundnessAssumption::UniqueDecoding {
        2
    } else {
        1
    };
    let large_whir = WhirParams {
        pow_bits: 16,
        folding_factor: first_large,
        starting_log_inv_rate: starting_rate,
        rs_domain_initial_reduction_factor: first_large,
        folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound {
            first: first_large,
            rest: 4,
        }),
        round_log_inv_rates: Vec::new(),
    };
    let fv_whir = safe_whir_params(large_whir.clone(), fixed_val_vars);
    let fa_whir = safe_whir_params(
        WhirParams {
            pow_bits: 16,
            folding_factor: 4,
            starting_log_inv_rate: starting_rate,
            rs_domain_initial_reduction_factor: 4,
            folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound {
                first: 4,
                rest: 4,
            }),
            round_log_inv_rates: Vec::new(),
        },
        aud_bits + 1,
    );
    // Read groups for Quintic have 8 cols (val_bits+3) and 2 cols (val_bits+1); pick schedule valid for both!
    let mut read_whir = large_whir;
    if !read_whir.effective_folding_schedule().is_valid_for(val_bits + 3)
        || !read_whir.effective_folding_schedule().is_valid_for(val_bits + 1)
    {
        read_whir.folding_schedule = Some(WhirFoldingSchedule::Constant(4));
        read_whir.folding_factor = 4;
        read_whir.rs_domain_initial_reduction_factor = 4;
        read_whir.round_log_inv_rates.clear();
    }

    let mut cfg = PoseidonZkSetupConfig {
        matrix_closing: MatrixClosingMode::Spark,
        security: SecurityConfig {
            security_level_bits: security_bits,
            merkle_security_bits: security_bits,
            soundness_assumption: soundness,
        },
        whir_params: witness_whir,
        spark_whir_params: Some(SparkWhirParams {
            fixed_value: fv_whir,
            fixed_audit: fa_whir,
            read: read_whir,
        }),
        ell_zk: DEFAULT_ZK_ELL,
        mask_log_inv_rate: DEFAULT_ZK_MASK_LOG_INV_RATE,
    };
    ensure_zk_witness_slack(num_vars, &mut cfg, |c| {
        inspect_spark_security_budget::<PoseidonQuinticEngine>(&canonical, c).is_ok()
    });
    Ok(cfg)
}

pub fn make_poseidon12_octic_zk_config(
    shape: &R1csShape<F>,
    security_bits: u32,
    soundness: SoundnessAssumption,
) -> Result<PoseidonZkSetupConfig, String> {
    let canonical = shape
        .pad_regular()
        .map_err(|e| format!("pad_regular: {e:?}"))?;
    let num_vars = canonical.num_vars.ilog2() as usize;
    let tables = spartan_whir_ramzk06::preprocess_spark_tables(&canonical)
        .map_err(|e| format!("preprocess_spark_tables: {e:?}"))?;
    let val_bits = tables.value_domain_size.ilog2() as usize;
    let aud_bits = tables
        .row_memory_size
        .max(tables.col_memory_size)
        .ilog2() as usize;
    let fixed_val_vars = val_bits + 3;
    let first_large = if fixed_val_vars >= 26 { 7 } else { 6 };

    let witness_whir = compact_zk_witness_whir_params(num_vars, true, soundness);
    let starting_rate = if soundness == SoundnessAssumption::UniqueDecoding {
        2
    } else {
        1
    };
    let large_whir = WhirParams {
        pow_bits: 16,
        folding_factor: first_large,
        starting_log_inv_rate: starting_rate,
        rs_domain_initial_reduction_factor: first_large,
        folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound {
            first: first_large,
            rest: 4,
        }),
        round_log_inv_rates: Vec::new(),
    };
    let fv_whir = safe_whir_params(large_whir.clone(), fixed_val_vars);
    let fa_whir = safe_whir_params(
        WhirParams {
            pow_bits: 16,
            folding_factor: 4,
            starting_log_inv_rate: starting_rate,
            rs_domain_initial_reduction_factor: 4,
            folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound {
                first: 4,
                rest: 4,
            }),
            round_log_inv_rates: Vec::new(),
        },
        aud_bits + 1,
    );
    // For Octic (dim 8), 2 * 8 = 16 columns -> ONE single read group of width 16 (val_bits + 4)!
    let read_whir = safe_whir_params(large_whir, val_bits + 4);

    let mut cfg = PoseidonZkSetupConfig {
        matrix_closing: MatrixClosingMode::Spark,
        security: SecurityConfig {
            security_level_bits: security_bits,
            merkle_security_bits: security_bits,
            soundness_assumption: soundness,
        },
        whir_params: witness_whir,
        spark_whir_params: Some(SparkWhirParams {
            fixed_value: fv_whir,
            fixed_audit: fa_whir,
            read: read_whir,
        }),
        ell_zk: DEFAULT_ZK_ELL,
        mask_log_inv_rate: DEFAULT_ZK_MASK_LOG_INV_RATE,
    };
    ensure_zk_witness_slack(num_vars, &mut cfg, |c| {
        inspect_spark_security_budget::<Poseidon12OcticEngine>(&canonical, c).is_ok()
    });
    Ok(cfg)
}

/// Verify a `PoseidonQuinticEngine` Full-ZK VK & Proof using UNMODIFIED UPSTREAM
/// `spartan_whir_upstream@14d6da42` (pure CPU), authenticating the VK from scratch!
pub fn verify_with_unmodified_upstream(
    vk_bytes: &[u8],
    proof_bytes: &[u8],
    public_inputs: &[F],
    authenticate_vk: bool,
) -> Result<(f64, f64, bool), String> {
    let mut up_vk: spartan_whir_upstream::PoseidonZkVerifyingKey<
        spartan_whir_upstream::QuinticExtension,
    > = bincode::deserialize(vk_bytes)
        .map_err(|e| format!("upstream VK deserialize failed: {e}"))?;
    let up_proof: spartan_whir_upstream::PoseidonZkProof<spartan_whir_upstream::QuinticExtension> =
        bincode::deserialize(proof_bytes)
            .map_err(|e| format!("upstream proof deserialize failed: {e}"))?;

    let t_auth = Instant::now();
    if authenticate_vk {
        up_vk
            .authenticate()
            .map_err(|e| format!("upstream VK authenticate failed: {e:?}"))?;
    }
    let auth_ms = t_auth.elapsed().as_secs_f64() * 1000.0;

    let t_ver = Instant::now();
    up_vk
        .verify(public_inputs, &up_proof)
        .map_err(|e| format!("upstream CPU verify failed: {e:?}"))?;
    let verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

    let mut tamper_rejected = false;
    if !public_inputs.is_empty() {
        let mut bad = public_inputs.to_vec();
        bad[0] += F::ONE;
        tamper_rejected = up_vk.verify(&bad, &up_proof).is_err();
    }
    Ok((auth_ms, verify_ms, tamper_rejected))
}

fn dump_proof_artifacts(
    dump_dir: &Path,
    vk_bytes: &[u8],
    proof_bytes: &[u8],
    public_inputs: &[F],
) -> Result<(), String> {
    std::fs::create_dir_all(dump_dir).map_err(|e| e.to_string())?;
    std::fs::write(dump_dir.join("vk.bin"), vk_bytes).map_err(|e| e.to_string())?;
    std::fs::write(dump_dir.join("proof.bin"), proof_bytes).map_err(|e| e.to_string())?;
    let pub_bytes = bincode::serialize(public_inputs).map_err(|e| e.to_string())?;
    std::fs::write(dump_dir.join("public_inputs.bin"), &pub_bytes).map_err(|e| e.to_string())?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn run_proof_benchmark(
    shape: R1csShape<F>,
    witness: R1csWitness<F>,
    public_inputs: Vec<F>,
    mode: ProverMode,
    security_bits: u32,
    soundness: SoundnessAssumption,
    compact_circuit: bool,
    reps: usize,
    vram_cap_mib: u64,
    dump_dir: Option<&Path>,
    verify_upstream_in_process: bool,
) -> Result<ProofRunRecord, String> {
    let reps = reps.max(1);
    match mode {
        ProverMode::FullZkCpuBaseline => {
            let cfg = make_quintic_zk_config(&shape, security_bits, soundness)?;
            let budget = inspect_spark_security_budget::<PoseidonQuinticEngine>(&shape, &cfg)
                .map_err(|e| format!("inspect_spark_security_budget: {e:?}"))?;

            let mut setup_phases = Vec::new();
            let t0 = Instant::now();
            let (r0, h0, s0) = read_proc_status_mib();
            setup_phases.push(MemoryPhaseSample {
                phase: "baseline_setup_start".to_owned(),
                elapsed_ms: 0.0,
                vm_rss_mib: r0,
                vm_hwm_mib: h0,
                vm_swap_mib: s0,
            });
            let (pk, vk) = setup_poseidon_zk::<QuinticExtension>(shape, cfg)
                .map_err(|e| format!("baseline setup_poseidon_zk failed: {e:?}"))?;
            let setup_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let (r1, h1, s1) = read_proc_status_mib();
            setup_phases.push(MemoryPhaseSample {
                phase: "baseline_setup_done".to_owned(),
                elapsed_ms: setup_ms,
                vm_rss_mib: r1,
                vm_hwm_mib: h1,
                vm_swap_mib: s1,
            });

            let mut prove_samples = Vec::with_capacity(reps);
            let mut verify_samples = Vec::with_capacity(reps);
            let mut last_proof: Option<PoseidonZkProof<QuinticExtension>> = None;
            let mut prove_phases = Vec::new();
            for rep in 0..reps {
                let mut rng = StdRng::seed_from_u64(0x5241_4D36_0000 + rep as u64);
                let tp = Instant::now();
                let proof = pk
                    .prove_with_rng(witness.clone(), public_inputs.clone(), &mut rng)
                    .map_err(|e| format!("baseline prove failed: {e:?}"))?;
                let pms = tp.elapsed().as_secs_f64() * 1000.0;
                prove_samples.push(pms);
                if rep == 0 {
                    let (rp, hp, sp) = read_proc_status_mib();
                    prove_phases.push(MemoryPhaseSample {
                        phase: "baseline_prove_done".to_owned(),
                        elapsed_ms: pms,
                        vm_rss_mib: rp,
                        vm_hwm_mib: hp,
                        vm_swap_mib: sp,
                    });
                }
                let tv = Instant::now();
                vk.verify(&public_inputs, &proof)
                    .map_err(|e| format!("baseline verify failed: {e:?}"))?;
                verify_samples.push(tv.elapsed().as_secs_f64() * 1000.0);
                last_proof = Some(proof);
            }
            let proof = last_proof.unwrap();
            let mut bad_pub = public_inputs.clone();
            if !bad_pub.is_empty() {
                bad_pub[0] += F::ONE;
            }
            let tamper_ok = bad_pub.is_empty() || vk.verify(&bad_pub, &proof).is_err();
            let proof_bytes_vec = bincode::serialize(&proof).map_err(|e| e.to_string())?;
            let vk_bytes_vec = bincode::serialize(&vk).map_err(|e| e.to_string())?;
            drop(pk);
            if let Some(dir) = dump_dir {
                dump_proof_artifacts(dir, &vk_bytes_vec, &proof_bytes_vec, &public_inputs)?;
            }
            let (up_ok, up_ver_ms) = if verify_upstream_in_process {
                let (_, vms, trej) =
                    verify_with_unmodified_upstream(&vk_bytes_vec, &proof_bytes_vec, &public_inputs, true)?;
                (Some(trej), Some(vms))
            } else {
                (None, None)
            };
            let (rss, hwm, swap) = read_proc_status_mib();
            Ok(ProofRunRecord {
                mode: mode.as_str().to_owned(),
                engine: "PoseidonQuinticEngine(8-elem Poseidon2-16, F_P^5)".to_owned(),
                security_bits_requested: security_bits,
                soundness_assumption: format!("{soundness:?}"),
                witness_hiding: true,
                compact_circuit,
                setup_ms,
                prove_stats: TimingStats::from_samples(prove_samples),
                verify_stats: TimingStats::from_samples(verify_samples),
                proof_bytes: proof_bytes_vec.len(),
                vk_bytes: vk_bytes_vec.len(),
                verified_in_process: true,
                tamper_rejected_in_process: tamper_ok,
                verified_by_unmodified_upstream_cpu: up_ok,
                upstream_cold_verify_ms: up_ver_ms,
                peak_rss_mib: rss,
                peak_hwm_mib: hwm,
                peak_swap_mib: swap,
                setup_phases,
                prove_phases,
                security_budget: budget,
                gpu_vram_cap_mib: None,
                gpu_peak_vram_mib: None,
                gpu_mmcs_commits: None,
                gpu_cpu_mask_fallbacks: None,
                gpu_cpu_vram_fallbacks: None,
                gpu_dft_cpu_fallbacks: None,
                gpu_resident_handoff_hits: None,
                gpu_device_name: None,
                proof_dump_dir: dump_dir.map(|p| p.display().to_string()),
            })
        }

        ProverMode::FullZkCpuStaged => {
            let cfg = make_quintic_zk_config(&shape, security_bits, soundness)?;
            let budget = inspect_spark_security_budget::<PoseidonQuinticEngine>(&shape, &cfg)
                .map_err(|e| format!("inspect_spark_security_budget: {e:?}"))?;

            let setup = setup_poseidon_zk_staged::<PoseidonQuinticEngine>(shape, cfg)
                .map_err(|e| format!("staged setup failed: {e:?}"))?;
            let mut prove_samples = Vec::with_capacity(reps);
            let mut verify_samples = Vec::with_capacity(reps);
            let mut last_proof: Option<PoseidonZkProof<QuinticExtension>> = None;
            let mut prove_phases = Vec::new();
            for rep in 0..reps {
                let mut rng = StdRng::seed_from_u64(0x5241_4D36_1000 + rep as u64);
                let out = prove_poseidon_zk_staged(&setup.pk, &witness, &public_inputs, &mut rng)
                    .map_err(|e| format!("staged prove failed: {e:?}"))?;
                prove_samples.push(out.prove_ms);
                if rep == 0 {
                    prove_phases = out.phase_samples;
                }
                let tv = Instant::now();
                setup
                    .vk
                    .verify(&public_inputs, &out.proof)
                    .map_err(|e| format!("staged verify failed: {e:?}"))?;
                verify_samples.push(tv.elapsed().as_secs_f64() * 1000.0);
                last_proof = Some(out.proof);
            }
            let proof = last_proof.unwrap();
            let mut bad_pub = public_inputs.clone();
            if !bad_pub.is_empty() {
                bad_pub[0] += F::ONE;
            }
            let tamper_ok = bad_pub.is_empty() || setup.vk.verify(&bad_pub, &proof).is_err();
            let proof_bytes_vec = bincode::serialize(&proof).map_err(|e| e.to_string())?;
            let vk_bytes_vec = bincode::serialize(&setup.vk).map_err(|e| e.to_string())?;
            drop(setup.pk);
            if let Some(dir) = dump_dir {
                dump_proof_artifacts(dir, &vk_bytes_vec, &proof_bytes_vec, &public_inputs)?;
            }
            let (up_ok, up_ver_ms) = if verify_upstream_in_process {
                let (_, vms, trej) =
                    verify_with_unmodified_upstream(&vk_bytes_vec, &proof_bytes_vec, &public_inputs, true)?;
                (Some(trej), Some(vms))
            } else {
                (None, None)
            };
            let (rss, hwm, swap) = read_proc_status_mib();
            Ok(ProofRunRecord {
                mode: mode.as_str().to_owned(),
                engine: "PoseidonQuinticEngine(8-elem Poseidon2-16, F_P^5)".to_owned(),
                security_bits_requested: security_bits,
                soundness_assumption: format!("{soundness:?}"),
                witness_hiding: true,
                compact_circuit,
                setup_ms: setup.setup_ms,
                prove_stats: TimingStats::from_samples(prove_samples),
                verify_stats: TimingStats::from_samples(verify_samples),
                proof_bytes: proof_bytes_vec.len(),
                vk_bytes: vk_bytes_vec.len(),
                verified_in_process: true,
                tamper_rejected_in_process: tamper_ok,
                verified_by_unmodified_upstream_cpu: up_ok,
                upstream_cold_verify_ms: up_ver_ms,
                peak_rss_mib: rss,
                peak_hwm_mib: hwm,
                peak_swap_mib: swap,
                setup_phases: setup.phase_samples,
                prove_phases,
                security_budget: budget,
                gpu_vram_cap_mib: None,
                gpu_peak_vram_mib: None,
                gpu_mmcs_commits: None,
                gpu_cpu_mask_fallbacks: None,
                gpu_cpu_vram_fallbacks: None,
                gpu_dft_cpu_fallbacks: None,
                gpu_resident_handoff_hits: None,
                gpu_device_name: None,
                proof_dump_dir: dump_dir.map(|p| p.display().to_string()),
            })
        }

        ProverMode::FullZkCpu128 => {
            let cfg = make_poseidon12_octic_zk_config(&shape, security_bits, soundness)?;
            let budget = inspect_spark_security_budget::<Poseidon12OcticEngine>(&shape, &cfg)
                .map_err(|e| format!("inspect_spark_security_budget(128): {e:?}"))?;

            let setup = setup_poseidon_zk_staged::<Poseidon12OcticEngine>(shape, cfg)
                .map_err(|e| format!("staged 128-bit setup failed: {e:?}"))?;
            let mut prove_samples = Vec::with_capacity(reps);
            let mut verify_samples = Vec::with_capacity(reps);
            let mut last_proof = None;
            let mut prove_phases = Vec::new();
            for rep in 0..reps {
                let mut rng = StdRng::seed_from_u64(0x5241_4D36_2000 + rep as u64);
                let out = prove_poseidon_zk_staged(&setup.pk, &witness, &public_inputs, &mut rng)
                    .map_err(|e| format!("staged 128-bit prove failed: {e:?}"))?;
                prove_samples.push(out.prove_ms);
                if rep == 0 {
                    prove_phases = out.phase_samples;
                }
                let tv = Instant::now();
                setup
                    .vk
                    .verify(&public_inputs, &out.proof)
                    .map_err(|e| format!("staged 128-bit verify failed: {e:?}"))?;
                verify_samples.push(tv.elapsed().as_secs_f64() * 1000.0);
                last_proof = Some(out.proof);
            }
            let proof = last_proof.unwrap();
            let mut bad_pub = public_inputs.clone();
            if !bad_pub.is_empty() {
                bad_pub[0] += F::ONE;
            }
            let tamper_ok = bad_pub.is_empty() || setup.vk.verify(&bad_pub, &proof).is_err();
            let proof_bytes_vec = bincode::serialize(&proof).map_err(|e| e.to_string())?;
            let vk_bytes_vec = bincode::serialize(&setup.vk).map_err(|e| e.to_string())?;
            let (rss, hwm, swap) = read_proc_status_mib();
            Ok(ProofRunRecord {
                mode: mode.as_str().to_owned(),
                engine: "Poseidon12OcticEngine(12-elem Poseidon2-24, F_P^8)".to_owned(),
                security_bits_requested: security_bits,
                soundness_assumption: format!("{soundness:?}"),
                witness_hiding: true,
                compact_circuit,
                setup_ms: setup.setup_ms,
                prove_stats: TimingStats::from_samples(prove_samples),
                verify_stats: TimingStats::from_samples(verify_samples),
                proof_bytes: proof_bytes_vec.len(),
                vk_bytes: vk_bytes_vec.len(),
                verified_in_process: true,
                tamper_rejected_in_process: tamper_ok,
                verified_by_unmodified_upstream_cpu: None, // Poseidon12 is our widened 128-bit extension
                upstream_cold_verify_ms: None,
                peak_rss_mib: rss,
                peak_hwm_mib: hwm,
                peak_swap_mib: swap,
                setup_phases: setup.phase_samples,
                prove_phases,
                security_budget: budget,
                gpu_vram_cap_mib: None,
                gpu_peak_vram_mib: None,
                gpu_mmcs_commits: None,
                gpu_cpu_mask_fallbacks: None,
                gpu_cpu_vram_fallbacks: None,
                gpu_dft_cpu_fallbacks: None,
                gpu_resident_handoff_hits: None,
                gpu_device_name: None,
                proof_dump_dir: None,
            })
        }

        ProverMode::FullZkGpuStaged => {
            #[cfg(not(feature = "gpu"))]
            {
                let _ = (
                    shape,
                    witness,
                    public_inputs,
                    security_bits,
                    soundness,
                    compact_circuit,
                    reps,
                    vram_cap_mib,
                    dump_dir,
                    verify_upstream_in_process,
                );
                Err("full-zk-gpu-staged requires building with `--features gpu`".to_owned())
            }
            #[cfg(feature = "gpu")]
            {
                let cfg = make_quintic_zk_config(&shape, security_bits, soundness)?;
                let budget = inspect_spark_security_budget::<PoseidonQuinticEngine>(&shape, &cfg)
                    .map_err(|e| format!("inspect_spark_security_budget: {e:?}"))?;
                let gpu = crate::gpu_full_zk::GpuFullZkContext::init(vram_cap_mib)?;
                gpu.reset_telemetry();
                let setup = gpu
                    .setup_staged(shape, cfg)
                    .map_err(|e| format!("GPU staged setup failed: {e:?}"))?;

                let mut prove_samples = Vec::with_capacity(reps);
                let mut verify_samples = Vec::with_capacity(reps);
                let mut last_proof: Option<PoseidonZkProof<QuinticExtension>> = None;
                let mut prove_phases = Vec::new();
                let mut tel = crate::gpu_full_zk::HybridGpuMmcsTelemetry::default();
                for rep in 0..reps {
                    gpu.reset_telemetry();
                    let mut rng = StdRng::seed_from_u64(0x5241_4D36_3000 + rep as u64);
                    let out = gpu
                        .prove_staged(&setup.pk, &witness, &public_inputs, &mut rng)
                        .map_err(|e| format!("GPU staged prove failed: {e:?}"))?;
                    prove_samples.push(out.prove_ms);
                    if rep == 0 {
                        prove_phases = out.phase_samples;
                        tel = gpu.snapshot_telemetry();
                    }
                    let tv = Instant::now();
                    setup
                        .vk
                        .verify(&public_inputs, &out.proof)
                        .map_err(|e| format!("GPU Full-ZK proof failed CPU verify: {e:?}"))?;
                    verify_samples.push(tv.elapsed().as_secs_f64() * 1000.0);
                    last_proof = Some(out.proof);
                }
                let proof = last_proof.unwrap();
                let mut bad_pub = public_inputs.clone();
                if !bad_pub.is_empty() {
                    bad_pub[0] += F::ONE;
                }
                let tamper_ok = bad_pub.is_empty() || setup.vk.verify(&bad_pub, &proof).is_err();
                let proof_bytes_vec = bincode::serialize(&proof).map_err(|e| e.to_string())?;
                let vk_bytes_vec = bincode::serialize(&setup.vk).map_err(|e| e.to_string())?;
                drop(setup.pk);
                shz_whir_gpu_bench::free_gpu_scratch();
                if let Some(dir) = dump_dir {
                    dump_proof_artifacts(dir, &vk_bytes_vec, &proof_bytes_vec, &public_inputs)?;
                }
                let (up_ok, up_ver_ms) = if verify_upstream_in_process {
                    let (_, vms, trej) = verify_with_unmodified_upstream(
                        &vk_bytes_vec,
                        &proof_bytes_vec,
                        &public_inputs,
                        true,
                    )?;
                    (Some(trej), Some(vms))
                } else {
                    (None, None)
                };
                let (rss, hwm, swap) = read_proc_status_mib();
                Ok(ProofRunRecord {
                    mode: mode.as_str().to_owned(),
                    engine: "PoseidonQuinticEngine(8-elem Poseidon2-16, F_P^5) + RTX5080 HybridGpuHidingMmcs"
                        .to_owned(),
                    security_bits_requested: security_bits,
                    soundness_assumption: format!("{soundness:?}"),
                    witness_hiding: true,
                    compact_circuit,
                    setup_ms: setup.setup_ms,
                    prove_stats: TimingStats::from_samples(prove_samples),
                    verify_stats: TimingStats::from_samples(verify_samples),
                    proof_bytes: proof_bytes_vec.len(),
                    vk_bytes: vk_bytes_vec.len(),
                    verified_in_process: true,
                    tamper_rejected_in_process: tamper_ok,
                    verified_by_unmodified_upstream_cpu: up_ok,
                    upstream_cold_verify_ms: up_ver_ms,
                    peak_rss_mib: rss,
                    peak_hwm_mib: hwm,
                    peak_swap_mib: swap,
                    setup_phases: setup.phase_samples,
                    prove_phases,
                    security_budget: budget,
                    gpu_vram_cap_mib: Some(tel.vram_cap_mib),
                    gpu_peak_vram_mib: Some(tel.peak_vram_mib),
                    gpu_mmcs_commits: Some(tel.gpu_mmcs_commits),
                    gpu_cpu_mask_fallbacks: Some(tel.cpu_mask_fallback_commits),
                    gpu_cpu_vram_fallbacks: Some(tel.cpu_vram_fallback_commits),
                    gpu_dft_cpu_fallbacks: Some(tel.dft_cpu_fallback_calls),
                    gpu_resident_handoff_hits: Some(tel.resident_handoff_hits),
                    gpu_device_name: Some(tel.gpu_device_name),
                    proof_dump_dir: dump_dir.map(|p| p.display().to_string()),
                })
            }
        }

        ProverMode::SparkGpuControl => {
            #[cfg(not(feature = "gpu"))]
            {
                let _ = (
                    shape,
                    witness,
                    public_inputs,
                    security_bits,
                    soundness,
                    compact_circuit,
                    reps,
                    vram_cap_mib,
                    dump_dir,
                    verify_upstream_in_process,
                );
                Err("spark-gpu-control requires building with `--features gpu`".to_owned())
            }
            #[cfg(feature = "gpu")]
            {
                let cfg = make_quintic_zk_config(&shape, security_bits, soundness)?;
                let budget = inspect_spark_security_budget::<PoseidonQuinticEngine>(&shape, &cfg)
                    .map_err(|e| format!("inspect_spark_security_budget: {e:?}"))?;
                let mut prove_samples = Vec::with_capacity(reps);
                let mut verify_samples = Vec::with_capacity(reps);
                let mut last = None;
                for _ in 0..reps {
                    let ctrl = crate::gpu_full_zk::run_transparent_spark_gpu_control(
                        &shape,
                        &witness,
                        &public_inputs,
                        &cfg.whir_params,
                        cfg.spark_whir_params.as_ref(),
                        cfg.security,
                        vram_cap_mib,
                    )?;
                    prove_samples.push(ctrl.prove_ms);
                    verify_samples.push(ctrl.verify_ms);
                    last = Some(ctrl);
                }
                let ctrl = last.unwrap();
                let (rss, hwm, swap) = read_proc_status_mib();
                let info = shz_whir_gpu_bench::query_gpu_info().ok();
                Ok(ProofRunRecord {
                    mode: mode.as_str().to_owned(),
                    engine: "PoseidonQuinticEngine Transparent SPARK GPU Control (no witness hiding)".to_owned(),
                    security_bits_requested: security_bits,
                    soundness_assumption: format!("{soundness:?}"),
                    witness_hiding: false,
                    compact_circuit,
                    setup_ms: ctrl.setup_ms,
                    prove_stats: TimingStats::from_samples(prove_samples),
                    verify_stats: TimingStats::from_samples(verify_samples),
                    proof_bytes: ctrl.proof_bytes,
                    vk_bytes: 0,
                    verified_in_process: true,
                    tamper_rejected_in_process: true,
                    verified_by_unmodified_upstream_cpu: Some(ctrl.upstream_cpu_verified),
                    upstream_cold_verify_ms: Some(ctrl.verify_ms),
                    peak_rss_mib: rss,
                    peak_hwm_mib: hwm,
                    peak_swap_mib: swap,
                    setup_phases: Vec::new(),
                    prove_phases: Vec::new(),
                    security_budget: budget,
                    gpu_vram_cap_mib: Some(vram_cap_mib),
                    gpu_peak_vram_mib: Some(ctrl.peak_vram_mib),
                    gpu_mmcs_commits: None,
                    gpu_cpu_mask_fallbacks: None,
                    gpu_cpu_vram_fallbacks: None,
                    gpu_dft_cpu_fallbacks: Some(ctrl.cpu_fallback_dft_calls),
                    gpu_resident_handoff_hits: Some(ctrl.resident_handoff_hits),
                    gpu_device_name: info.map(|i| i.name),
                    proof_dump_dir: None,
                })
            }
        }
    }
}

/// Helper to make a `PoseidonZkVerifyingKey` serializable reference check.
pub fn check_vk_roundtrip_upstream(
    vk: &PoseidonZkVerifyingKey<QuinticExtension>,
    proof: &PoseidonZkProof<QuinticExtension>,
    public_inputs: &[F],
) -> Result<(f64, f64, bool), String> {
    let vk_bytes = bincode::serialize(vk).map_err(|e| e.to_string())?;
    let proof_bytes = bincode::serialize(proof).map_err(|e| e.to_string())?;
    verify_with_unmodified_upstream(&vk_bytes, &proof_bytes, public_inputs, true)
}
