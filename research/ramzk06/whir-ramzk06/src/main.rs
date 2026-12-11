#![forbid(unsafe_code)]

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use ramzk06_whir::{
    batch_clearing::{build_batch_clearing_r1cs, generate_honest_clearing_instance},
    bitcoin_tx::load_batch_instance,
    payment_batch::{BatchStrategy, build_batch_payment_r1cs_mode},
    runner::{
        ProofRunRecord, ProverMode, make_poseidon12_octic_zk_config, make_quintic_zk_config,
        run_proof_benchmark, verify_with_unmodified_upstream,
    },
    zeta_koalabear::{ZetaMode, build_zeta_koalabear_r1cs_mode, generate_honest_matrix_instance},
};
use serde::Serialize;
use spartan_whir_ramzk06::{
    Poseidon12OcticEngine, PoseidonQuinticEngine, SoundnessAssumption, SparkTableMetadata,
    engine::F,
    preprocess_spark_tables,
    ramzk06_ext::{SecurityBudgetReport, inspect_spark_security_budget, read_proc_status_mib},
    validate_satisfaction,
};

fn parse_soundness(s: &str) -> Result<SoundnessAssumption, String> {
    match s {
        "johnson" | "johnson_bound" => Ok(SoundnessAssumption::JohnsonBound),
        "unique" | "unique_decoding" => Ok(SoundnessAssumption::UniqueDecoding),
        other => Err(format!("unknown soundness assumption '{other}'")),
    }
}

fn write_json<T: Serialize>(path: &Path, val: &T) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let body = serde_json::to_string_pretty(val).map_err(|e| e.to_string())?;
    fs::write(path, format!("{body}\n")).map_err(|e| e.to_string())
}

#[derive(Serialize)]
struct PaymentOutput {
    schema: String,
    compact_circuit: bool,
    circuit_accounting: ramzk06_whir::payment_batch::BatchCircuitAccounting,
    spark_metadata: Option<SparkTableMetadata>,
    security_budget: Option<SecurityBudgetReport>,
    security_budget_error: Option<String>,
    proof_run: Option<ProofRunRecord>,
    peak_hwm_mib: Option<f64>,
}

#[derive(Serialize)]
struct ZetaOutput {
    schema: String,
    compact_circuit: bool,
    circuit_accounting: ramzk06_whir::zeta_koalabear::ZetaCircuitAccounting,
    spark_metadata: Option<SparkTableMetadata>,
    security_budget: Option<SecurityBudgetReport>,
    security_budget_error: Option<String>,
    proof_run: Option<ProofRunRecord>,
    peak_hwm_mib: Option<f64>,
}

#[derive(Serialize)]
struct ClearingOutput {
    schema: String,
    circuit_accounting: ramzk06_whir::batch_clearing::BatchClearingAccounting,
    security_budget: SecurityBudgetReport,
    proof_run: Option<ProofRunRecord>,
    peak_hwm_mib: Option<f64>,
}

#[derive(Serialize)]
struct ColdVerifyOutput {
    schema: String,
    upstream_crate: String,
    cuda_visible_devices: Option<String>,
    vk_bytes: usize,
    proof_bytes: usize,
    num_public_inputs: usize,
    vk_authenticated_on_pure_cpu: bool,
    authenticate_ms: f64,
    verify_ms: f64,
    tamper_rejected: bool,
    peak_hwm_mib: Option<f64>,
}

struct CommonArgs {
    mode: ProverMode,
    security_bits: Option<u32>,
    soundness: SoundnessAssumption,
    compact: bool,
    reps: usize,
    vram_cap_mib: u64,
    dump_proof_dir: Option<PathBuf>,
    verify_upstream: bool,
    accounting_only: bool,
    output: PathBuf,
}

fn default_common_args() -> CommonArgs {
    CommonArgs {
        mode: ProverMode::FullZkCpuStaged,
        security_bits: None,
        soundness: SoundnessAssumption::JohnsonBound,
        compact: true,
        reps: 1,
        vram_cap_mib: 4096,
        dump_proof_dir: None,
        verify_upstream: false,
        accounting_only: false,
        output: PathBuf::from("out.json"),
    }
}

fn parse_common_flag(args: &[String], i: &mut usize, c: &mut CommonArgs) -> Result<bool, String> {
    let flag = args[*i].as_str();
    match flag {
        "--mode" => {
            *i += 1;
            c.mode = ProverMode::parse(args.get(*i).ok_or("--mode needs value")?)?;
            Ok(true)
        }
        "--security-bits" => {
            *i += 1;
            c.security_bits = Some(
                args.get(*i)
                    .ok_or("--security-bits needs value")?
                    .parse()
                    .map_err(|e| format!("bad --security-bits: {e}"))?,
            );
            Ok(true)
        }
        "--soundness" => {
            *i += 1;
            c.soundness = parse_soundness(args.get(*i).ok_or("--soundness needs value")?)?;
            Ok(true)
        }
        "--compact" => {
            c.compact = true;
            Ok(true)
        }
        "--baseline-circuit" => {
            c.compact = false;
            Ok(true)
        }
        "--reps" => {
            *i += 1;
            c.reps = args
                .get(*i)
                .ok_or("--reps needs value")?
                .parse()
                .map_err(|e| format!("bad --reps: {e}"))?;
            Ok(true)
        }
        "--vram-cap-mib" => {
            *i += 1;
            c.vram_cap_mib = args
                .get(*i)
                .ok_or("--vram-cap-mib needs value")?
                .parse()
                .map_err(|e| format!("bad --vram-cap-mib: {e}"))?;
            Ok(true)
        }
        "--dump-proof-dir" => {
            *i += 1;
            c.dump_proof_dir = Some(PathBuf::from(
                args.get(*i).ok_or("--dump-proof-dir needs value")?,
            ));
            Ok(true)
        }
        "--verify-upstream" => {
            c.verify_upstream = true;
            Ok(true)
        }
        "--accounting-only" => {
            c.accounting_only = true;
            Ok(true)
        }
        "--output" => {
            *i += 1;
            c.output = PathBuf::from(args.get(*i).ok_or("--output needs value")?);
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn effective_sec_bits(c: &CommonArgs) -> u32 {
    c.security_bits.unwrap_or(match c.mode {
        ProverMode::FullZkCpu128 => 128,
        _ => 116,
    })
}

fn spark_metadata_summary(shape: &spartan_whir_ramzk06::R1csShape<F>) -> Option<SparkTableMetadata> {
    let canonical = shape.pad_regular().ok()?;
    let tables = preprocess_spark_tables(&canonical).ok()?;
    Some(tables.metadata())
}

fn inspect_budget(
    shape: &spartan_whir_ramzk06::R1csShape<F>,
    mode: ProverMode,
    sec_bits: u32,
    soundness: SoundnessAssumption,
) -> Result<SecurityBudgetReport, String> {
    if mode == ProverMode::FullZkCpu128 {
        let cfg = make_poseidon12_octic_zk_config(shape, sec_bits, soundness)?;
        inspect_spark_security_budget::<Poseidon12OcticEngine>(shape, &cfg)
            .map_err(|e| format!("inspect_spark_security_budget(128): {e:?}"))
    } else {
        let cfg = make_quintic_zk_config(shape, sec_bits, soundness)?;
        inspect_spark_security_budget::<PoseidonQuinticEngine>(shape, &cfg)
            .map_err(|e| format!("inspect_spark_security_budget: {e:?}"))
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        return Err(
            "usage: ramzk06-whir <batch-payment|zeta-koalabear|batch-clearing|verify-upstream-cold-cpu> [flags]"
                .to_owned(),
        );
    }
    let sub = args[1].as_str();
    match sub {
        "batch-payment" => {
            let mut workload_path = PathBuf::new();
            let mut topology = "same_block".to_owned();
            let mut batch_size = 1usize;
            let mut strategy = BatchStrategy::SharedMerkleMultiproof;
            let mut c = default_common_args();
            let mut i = 2;
            while i < args.len() {
                if parse_common_flag(&args, &mut i, &mut c)? {
                    i += 1;
                    continue;
                }
                match args[i].as_str() {
                    "--workload" => {
                        i += 1;
                        workload_path = PathBuf::from(args.get(i).ok_or("--workload needs value")?);
                    }
                    "--topology" => {
                        i += 1;
                        topology = args.get(i).ok_or("--topology needs value")?.clone();
                    }
                    "--batch-size" => {
                        i += 1;
                        batch_size = args
                            .get(i)
                            .ok_or("--batch-size needs value")?
                            .parse()
                            .map_err(|e| format!("bad --batch-size: {e}"))?;
                    }
                    "--strategy" => {
                        i += 1;
                        strategy =
                            BatchStrategy::parse(args.get(i).ok_or("--strategy needs value")?)?;
                    }
                    other => return Err(format!("unknown flag '{other}'")),
                }
                i += 1;
            }
            let inst = load_batch_instance(&workload_path, &topology, batch_size)?;
            let (shape, witness, public_inputs, acc) =
                build_batch_payment_r1cs_mode(&inst, strategy, c.compact);
            validate_satisfaction(&shape, &witness, &public_inputs)
                .map_err(|e| format!("payment R1CS unsatisfied: {e:?}"))?;

            let sec_bits = effective_sec_bits(&c);
            let (budget, budget_err, spark_meta) = match inspect_budget(&shape, c.mode, sec_bits, c.soundness) {
                Ok(b) => {
                    let sm = b.spark_metadata.clone();
                    (Some(b), None, sm)
                }
                Err(e) if c.accounting_only => (None, Some(e), spark_metadata_summary(&shape)),
                Err(e) => return Err(e),
            };
            let proof_run = if c.accounting_only {
                None
            } else {
                Some(run_proof_benchmark(
                    shape,
                    witness,
                    public_inputs,
                    c.mode,
                    sec_bits,
                    c.soundness,
                    c.compact,
                    c.reps,
                    c.vram_cap_mib,
                    c.dump_proof_dir.as_deref(),
                    c.verify_upstream,
                )?)
            };
            let (_, hwm, _) = read_proc_status_mib();
            let val_dom = spark_meta.as_ref().map(|m| m.value_domain_size);
            let out = PaymentOutput {
                schema: "ramzk06.batch_payment.v1".to_owned(),
                compact_circuit: c.compact,
                circuit_accounting: acc,
                spark_metadata: spark_meta,
                security_budget: budget,
                security_budget_error: budget_err,
                proof_run,
                peak_hwm_mib: hwm,
            };
            write_json(&c.output, &out)?;
            println!(
                "[batch-payment] {topology} B={batch_size} {} mode={} compact={} cons={} val_dom={:?} hwm={:.1} MiB",
                strategy.as_str(),
                c.mode.as_str(),
                c.compact,
                out.circuit_accounting.num_cons,
                val_dom,
                hwm.unwrap_or(0.0),
            );
            Ok(())
        }

        "zeta-koalabear" => {
            let mut dim = 32usize;
            let mut zeta_mode = ZetaMode::Crt;
            let mut seed = 0x5241_4D35u64;
            let mut c = default_common_args();
            let mut i = 2;
            while i < args.len() {
                if parse_common_flag(&args, &mut i, &mut c)? {
                    i += 1;
                    continue;
                }
                match args[i].as_str() {
                    "--dim" => {
                        i += 1;
                        dim = args
                            .get(i)
                            .ok_or("--dim needs value")?
                            .parse()
                            .map_err(|e| format!("bad --dim: {e}"))?;
                    }
                    "--zeta-mode" => {
                        i += 1;
                        zeta_mode =
                            ZetaMode::parse(args.get(i).ok_or("--zeta-mode needs value")?)?;
                    }
                    "--seed" => {
                        i += 1;
                        seed = args
                            .get(i)
                            .ok_or("--seed needs value")?
                            .parse()
                            .map_err(|e| format!("bad --seed: {e}"))?;
                    }
                    other => return Err(format!("unknown flag '{other}'")),
                }
                i += 1;
            }
            let inst = generate_honest_matrix_instance(dim, seed);
            let (shape, witness, public_inputs, acc) =
                build_zeta_koalabear_r1cs_mode(&inst, zeta_mode, c.compact);
            validate_satisfaction(&shape, &witness, &public_inputs)
                .map_err(|e| format!("zeta R1CS unsatisfied: {e:?}"))?;

            let sec_bits = effective_sec_bits(&c);
            let (budget, budget_err, spark_meta) = match inspect_budget(&shape, c.mode, sec_bits, c.soundness) {
                Ok(b) => {
                    let sm = b.spark_metadata.clone();
                    (Some(b), None, sm)
                }
                Err(e) if c.accounting_only => (None, Some(e), spark_metadata_summary(&shape)),
                Err(e) => return Err(e),
            };
            let proof_run = if c.accounting_only {
                None
            } else {
                Some(run_proof_benchmark(
                    shape,
                    witness,
                    public_inputs,
                    c.mode,
                    sec_bits,
                    c.soundness,
                    c.compact,
                    c.reps,
                    c.vram_cap_mib,
                    c.dump_proof_dir.as_deref(),
                    c.verify_upstream,
                )?)
            };
            let (_, hwm, _) = read_proc_status_mib();
            let val_dom = spark_meta.as_ref().map(|m| m.value_domain_size);
            let out = ZetaOutput {
                schema: "ramzk06.zeta_koalabear.v1".to_owned(),
                compact_circuit: c.compact,
                circuit_accounting: acc,
                spark_metadata: spark_meta,
                security_budget: budget,
                security_budget_error: budget_err,
                proof_run,
                peak_hwm_mib: hwm,
            };
            write_json(&c.output, &out)?;
            println!(
                "[zeta-koalabear] n={dim} {} mode={} compact={} cons={} nnz={} val_dom={:?} hwm={:.1} MiB",
                zeta_mode.as_str(),
                c.mode.as_str(),
                c.compact,
                out.circuit_accounting.num_cons,
                out.circuit_accounting.r1cs_linear_entries,
                val_dom,
                hwm.unwrap_or(0.0),
            );
            Ok(())
        }

        "batch-clearing" => {
            let mut dim = 16usize;
            let mut zeta_mode = ZetaMode::Field;
            let mut seed = 0x434C_5206u64;
            let mut c = default_common_args();
            let mut i = 2;
            while i < args.len() {
                if parse_common_flag(&args, &mut i, &mut c)? {
                    i += 1;
                    continue;
                }
                match args[i].as_str() {
                    "--dim" => {
                        i += 1;
                        dim = args
                            .get(i)
                            .ok_or("--dim needs value")?
                            .parse()
                            .map_err(|e| format!("bad --dim: {e}"))?;
                    }
                    "--zeta-mode" => {
                        i += 1;
                        zeta_mode =
                            ZetaMode::parse(args.get(i).ok_or("--zeta-mode needs value")?)?;
                    }
                    "--seed" => {
                        i += 1;
                        seed = args
                            .get(i)
                            .ok_or("--seed needs value")?
                            .parse()
                            .map_err(|e| format!("bad --seed: {e}"))?;
                    }
                    other => return Err(format!("unknown flag '{other}'")),
                }
                i += 1;
            }
            let inst = generate_honest_clearing_instance(dim, seed);
            let (shape, witness, public_inputs, acc) = build_batch_clearing_r1cs(&inst, zeta_mode);
            validate_satisfaction(&shape, &witness, &public_inputs)
                .map_err(|e| format!("batch-clearing R1CS unsatisfied: {e:?}"))?;

            let sec_bits = effective_sec_bits(&c);
            let budget = inspect_budget(&shape, c.mode, sec_bits, c.soundness)?;
            let proof_run = if c.accounting_only {
                None
            } else {
                Some(run_proof_benchmark(
                    shape,
                    witness,
                    public_inputs,
                    c.mode,
                    sec_bits,
                    c.soundness,
                    true,
                    c.reps,
                    c.vram_cap_mib,
                    c.dump_proof_dir.as_deref(),
                    c.verify_upstream,
                )?)
            };
            let (_, hwm, _) = read_proc_status_mib();
            let out = ClearingOutput {
                schema: "ramzk06.batch_clearing.v1".to_owned(),
                circuit_accounting: acc,
                security_budget: budget,
                proof_run,
                peak_hwm_mib: hwm,
            };
            write_json(&c.output, &out)?;
            println!(
                "[batch-clearing] n={dim} {} mode={} cons={} matrix_frac={:.1}% val_dom={:?} hwm={:.1} MiB",
                zeta_mode.as_str(),
                c.mode.as_str(),
                out.circuit_accounting.num_cons,
                out.circuit_accounting.matrix_benefiting_fraction * 100.0,
                out.security_budget.spark_metadata.map(|m| m.value_domain_size),
                hwm.unwrap_or(0.0),
            );
            Ok(())
        }

        "verify-upstream-cold-cpu" => {
            let mut proof_dir = PathBuf::new();
            let mut output = PathBuf::from("cold_verify.json");
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--proof-dir" => {
                        i += 1;
                        proof_dir = PathBuf::from(args.get(i).ok_or("--proof-dir needs value")?);
                    }
                    "--output" => {
                        i += 1;
                        output = PathBuf::from(args.get(i).ok_or("--output needs value")?);
                    }
                    other => return Err(format!("unknown flag '{other}'")),
                }
                i += 1;
            }
            let vk_bytes = fs::read(proof_dir.join("vk.bin")).map_err(|e| e.to_string())?;
            let proof_bytes = fs::read(proof_dir.join("proof.bin")).map_err(|e| e.to_string())?;
            let pub_bytes =
                fs::read(proof_dir.join("public_inputs.bin")).map_err(|e| e.to_string())?;
            let public_inputs: Vec<F> =
                bincode::deserialize(&pub_bytes).map_err(|e| e.to_string())?;
            let (auth_ms, verify_ms, tamper_rejected) =
                verify_with_unmodified_upstream(&vk_bytes, &proof_bytes, &public_inputs, true)?;
            let (_, hwm, _) = read_proc_status_mib();
            let out = ColdVerifyOutput {
                schema: "ramzk06.upstream_cold_cpu_verify.v1".to_owned(),
                upstream_crate: "ethereum/spartan-whir@14d6da4211eda59e65cfd0af5e2dcd89d523edc3"
                    .to_owned(),
                cuda_visible_devices: env::var("CUDA_VISIBLE_DEVICES").ok(),
                vk_bytes: vk_bytes.len(),
                proof_bytes: proof_bytes.len(),
                num_public_inputs: public_inputs.len(),
                vk_authenticated_on_pure_cpu: true,
                authenticate_ms: auth_ms,
                verify_ms,
                tamper_rejected,
                peak_hwm_mib: hwm,
            };
            write_json(&output, &out)?;
            println!(
                "[verify-upstream-cold-cpu] OK auth={auth_ms:.1}ms verify={verify_ms:.2}ms tamper_rejected={tamper_rejected}"
            );
            Ok(())
        }

        other => Err(format!("unknown subcommand '{other}'")),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("ramzk06-whir error: {e}");
        std::process::exit(1);
    }
}
