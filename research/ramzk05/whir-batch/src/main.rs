#![forbid(unsafe_code)]

use std::{env, fs, path::PathBuf};

use ramzk05_whir_batch::{
    bitcoin_tx::load_batch_instance,
    payment_batch::{BatchCircuitAccounting, BatchStrategy, build_batch_payment_r1cs, build_single_payment_r1cs},
    whir_runner::{
        DEFAULT_VRAM_CAP_MIB, WhirRunOutcome, run_full_zk_cpu, run_spark_cpu,
        verify_spark_cold_cpu,
    },
    zeta_koalabear::{
        ZetaCircuitAccounting, ZetaMode, build_zeta_koalabear_r1cs, generate_honest_matrix_instance,
    },
};
use serde::Serialize;

#[derive(Serialize)]
struct BatchPaymentReceipt {
    schema: String,
    statement_schema: String,
    topology: String,
    strategy: String,
    batch_size: usize,
    proof_count: usize,
    circuit_accounting: BatchCircuitAccounting,
    whir_run: Option<WhirRunOutcome>,
    amortized_total_proof_bytes: Option<usize>,
    amortized_bytes_per_payment: Option<f64>,
    amortized_spc2_bytes_per_payment: Option<f64>,
    amortized_prove_median_ms_per_payment: Option<f64>,
    amortized_verify_median_ms_per_payment: Option<f64>,
    external_chain_policy_note: String,
}

#[derive(Serialize)]
struct ZetaKoalaBearReceipt {
    schema: String,
    statement_schema: String,
    separate_from_payment_circuit: bool,
    circuit_accounting: ZetaCircuitAccounting,
    whir_run: Option<WhirRunOutcome>,
}

fn usage() -> ! {
    eprintln!(
        "Usage:\n  \
         ramzk05-whir-batch batch-payment --workload <json> --topology <same_block|multi_block> \
           --batch-size <1|2|4|8|16|32> --strategy <single|combined_naive|shared_header|shared_merkle_multiproof> \
           --mode <full-zk-cpu|spark-cpu|spark-gpu> [--reps <N>] [--spc2] [--vk <path>] [--artifact-dir <dir>] [--vram-cap-mib <N>] --output <json>\n  \
         ramzk05-whir-batch zeta-koalabear --dimension <4|8|16|32|64|128> --mode <direct|field|crt> \
           --backend <accounting-only|full-zk-cpu|spark-cpu|spark-gpu> [--reps <N>] [--spc2] [--vk <path>] [--artifact-dir <dir>] [--vram-cap-mib <N>] --output <json>\n  \
         ramzk05-whir-batch gpu-hiding-probe --vars <16,18,20> [--reps <N>] [--vram-cap-mib <N>] --output <json>\n  \
         ramzk05-whir-batch verify-cold-cpu --vk <vk.bin> --proof <proof.bin> --public-inputs <pub.bin> --output <json>"
    );
    std::process::exit(2);
}

fn next_arg(args: &[String], i: &mut usize, flag: &str) -> String {
    *i += 1;
    args.get(*i)
        .cloned()
        .unwrap_or_else(|| panic!("missing value after {flag}"))
}

fn write_json<T: Serialize>(path: &PathBuf, val: &T) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).expect("create output parent dir");
    }
    let s = serde_json::to_string_pretty(val).expect("serialize json") + "\n";
    fs::write(path, s).expect("write json output");
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
    }
    match args[1].as_str() {
        "batch-payment" => cmd_batch_payment(&args[2..]),
        "zeta-koalabear" => cmd_zeta_koalabear(&args[2..]),
        "gpu-hiding-probe" => cmd_gpu_hiding_probe(&args[2..]),
        "verify-cold-cpu" => cmd_verify_cold_cpu(&args[2..]),
        _ => usage(),
    }
}

fn cmd_batch_payment(args: &[String]) {
    let mut workload: Option<PathBuf> = None;
    let mut topology = "same_block".to_owned();
    let mut batch_size = 1usize;
    let mut strategy_str = "shared_merkle_multiproof".to_owned();
    let mut mode = "full-zk-cpu".to_owned();
    let mut reps = 1usize;
    let mut measure_spc2 = false;
    let mut vk_path: Option<PathBuf> = None;
    let mut artifact_dir: Option<PathBuf> = None;
    let mut vram_cap_mib = DEFAULT_VRAM_CAP_MIB;
    let mut output: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workload" => workload = Some(PathBuf::from(next_arg(args, &mut i, "--workload"))),
            "--topology" => topology = next_arg(args, &mut i, "--topology"),
            "--batch-size" => batch_size = next_arg(args, &mut i, "--batch-size").parse().unwrap(),
            "--strategy" => strategy_str = next_arg(args, &mut i, "--strategy"),
            "--mode" => mode = next_arg(args, &mut i, "--mode"),
            "--reps" => reps = next_arg(args, &mut i, "--reps").parse().unwrap(),
            "--spc2" => measure_spc2 = true,
            "--vk" => vk_path = Some(PathBuf::from(next_arg(args, &mut i, "--vk"))),
            "--artifact-dir" => {
                artifact_dir = Some(PathBuf::from(next_arg(args, &mut i, "--artifact-dir")))
            }
            "--vram-cap-mib" => {
                vram_cap_mib = next_arg(args, &mut i, "--vram-cap-mib").parse().unwrap()
            }
            "--output" => output = Some(PathBuf::from(next_arg(args, &mut i, "--output"))),
            other => panic!("unknown arg: {other}"),
        }
        i += 1;
    }

    let workload = workload.expect("--workload required");
    let output = output.expect("--output required");
    let strategy = BatchStrategy::parse(&strategy_str).expect("valid strategy");
    let instance = load_batch_instance(&workload, &topology, batch_size).expect("load workload");

    let (shape, witness, public_inputs, acc) = if strategy == BatchStrategy::Single {
        build_single_payment_r1cs(&instance.payments[0], instance.max_merkle_depth)
    } else {
        build_batch_payment_r1cs(&instance, strategy)
    };

    let last_idx = public_inputs.len().saturating_sub(1);
    let mid_idx = public_inputs.len() / 2;
    let tamper_targets: Vec<(&str, usize)> = vec![
        ("tampered_blockhash_byte0", 0),
        ("tampered_first_statement_byte", 32.min(last_idx)),
        ("tampered_midpoint_public_byte", mid_idx),
        ("tampered_last_amount_byte", last_idx),
    ];

    let run = match mode.as_str() {
        "accounting-only" => {
            spartan_whir::validate_satisfaction(&shape, &witness, &public_inputs)
                .expect("batch-payment R1CS satisfaction failed");
            None
        }
        "full-zk-cpu" => Some(
            run_full_zk_cpu(
                shape,
                witness,
                public_inputs,
                reps,
                &tamper_targets,
                measure_spc2,
            )
            .expect("full-zk-cpu failed"),
        ),
        "spark-cpu" => Some(
            run_spark_cpu(
                shape,
                witness,
                public_inputs,
                reps,
                &tamper_targets,
                artifact_dir.as_deref(),
            )
            .expect("spark-cpu failed"),
        ),
        "spark-gpu" => {
            #[cfg(feature = "gpu")]
            {
                Some(
                    ramzk05_whir_batch::whir_runner::run_spark_gpu(
                        shape,
                        witness,
                        public_inputs,
                        reps,
                        &tamper_targets,
                        vk_path.as_deref(),
                        artifact_dir.as_deref(),
                        vram_cap_mib,
                    )
                    .expect("spark-gpu failed"),
                )
            }
            #[cfg(not(feature = "gpu"))]
            {
                let _ = (vk_path, vram_cap_mib);
                panic!("spark-gpu requires compiling with --features gpu");
            }
        }
        other => panic!("unknown mode '{other}'"),
    };

    let denom = if strategy == BatchStrategy::Single {
        1.0
    } else {
        batch_size as f64
    };
    let receipt = BatchPaymentReceipt {
        schema: "ramzk05.whir_batch_payment_proof.v1".to_owned(),
        statement_schema: "ramzk05.bitcoin_batch_payment_inclusion.v1".to_owned(),
        topology,
        strategy: strategy.as_str().to_owned(),
        batch_size,
        proof_count: if run.is_some() { 1 } else { 0 },
        amortized_total_proof_bytes: run.as_ref().map(|r| r.proof_bytes),
        amortized_bytes_per_payment: run.as_ref().map(|r| (r.proof_bytes as f64) / denom),
        amortized_spc2_bytes_per_payment: run
            .as_ref()
            .and_then(|r| r.compressed_spc2_proof_bytes.map(|b| (b as f64) / denom)),
        amortized_prove_median_ms_per_payment: run
            .as_ref()
            .map(|r| r.prove_stats.median_ms / denom),
        amortized_verify_median_ms_per_payment: run
            .as_ref()
            .map(|r| r.verify_stats.median_ms / denom),
        circuit_accounting: acc,
        whir_run: run,
        external_chain_policy_note:
            "Header PoW, cumulative work, active-chain selection, and >=6 confirmations are independently observed by Bitcoin Core 31.1 regtest and are NOT proved in-circuit."
                .to_owned(),
    };

    write_json(&output, &receipt);
    if let Some(ref wr) = receipt.whir_run {
        println!(
            "[batch-payment] {}/{} B={} mode={} cons={} sha256_blk={} proof={}B ({:.0}B/pay) prove_med={:.1}ms ({:.1}ms/pay) ver_med={:.2}ms rss={:.1}MiB vram={:?}",
            receipt.topology,
            receipt.strategy,
            receipt.batch_size,
            mode,
            receipt.circuit_accounting.num_cons,
            receipt.circuit_accounting.sha256_compression_blocks,
            wr.proof_bytes,
            receipt.amortized_bytes_per_payment.unwrap(),
            wr.prove_stats.median_ms,
            receipt.amortized_prove_median_ms_per_payment.unwrap(),
            wr.verify_stats.median_ms,
            wr.peak_rss_mib,
            wr.peak_vram_mib,
        );
    } else {
        println!(
            "[batch-payment] {}/{} B={} mode=accounting-only cons={} vars={} sha256_blk={} padded_cons={}",
            receipt.topology,
            receipt.strategy,
            receipt.batch_size,
            receipt.circuit_accounting.num_cons,
            receipt.circuit_accounting.num_vars,
            receipt.circuit_accounting.sha256_compression_blocks,
            receipt.circuit_accounting.padded_cons,
        );
    }
}

fn cmd_zeta_koalabear(args: &[String]) {
    let mut dimension = 4usize;
    let mut mode_str = "direct".to_owned();
    let mut backend = "full-zk-cpu".to_owned();
    let mut reps = 3usize;
    let mut measure_spc2 = false;
    let mut vk_path: Option<PathBuf> = None;
    let mut artifact_dir: Option<PathBuf> = None;
    let mut vram_cap_mib = DEFAULT_VRAM_CAP_MIB;
    let mut output: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dimension" => dimension = next_arg(args, &mut i, "--dimension").parse().unwrap(),
            "--mode" => mode_str = next_arg(args, &mut i, "--mode"),
            "--backend" => backend = next_arg(args, &mut i, "--backend"),
            "--reps" => reps = next_arg(args, &mut i, "--reps").parse().unwrap(),
            "--spc2" => measure_spc2 = true,
            "--vk" => vk_path = Some(PathBuf::from(next_arg(args, &mut i, "--vk"))),
            "--artifact-dir" => {
                artifact_dir = Some(PathBuf::from(next_arg(args, &mut i, "--artifact-dir")))
            }
            "--vram-cap-mib" => {
                vram_cap_mib = next_arg(args, &mut i, "--vram-cap-mib").parse().unwrap()
            }
            "--output" => output = Some(PathBuf::from(next_arg(args, &mut i, "--output"))),
            other => panic!("unknown arg: {other}"),
        }
        i += 1;
    }

    let output = output.expect("--output required");
    let mode = ZetaMode::parse(&mode_str).expect("valid zeta mode");
    let inst = generate_honest_matrix_instance(dimension, 0x2026_1211_0500);
    let (shape, witness, public_inputs, acc) = build_zeta_koalabear_r1cs(&inst, mode);

    // Always validate exact R1CS satisfaction before proving or returning accounting.
    spartan_whir::validate_satisfaction(&shape, &witness, &public_inputs)
        .expect("zeta R1CS satisfaction failed");

    let last_idx = public_inputs.len().saturating_sub(1);
    let tamper_targets: Vec<(&str, usize)> = vec![
        ("tampered_commitment_lane0", 0),
        ("tampered_commitment_lane7", 7.min(last_idx)),
        ("tampered_first_output_or_challenge", 8.min(last_idx)),
        ("tampered_last_public_element", last_idx),
    ];

    let whir_run = match backend.as_str() {
        "accounting-only" => None,
        "full-zk-cpu" => Some(
            run_full_zk_cpu(
                shape,
                witness,
                public_inputs,
                reps,
                &tamper_targets,
                measure_spc2,
            )
            .expect("zeta full-zk-cpu failed"),
        ),
        "spark-cpu" => Some(
            run_spark_cpu(
                shape,
                witness,
                public_inputs,
                reps,
                &tamper_targets,
                artifact_dir.as_deref(),
            )
            .expect("zeta spark-cpu failed"),
        ),
        "spark-gpu" => {
            #[cfg(feature = "gpu")]
            {
                Some(
                    ramzk05_whir_batch::whir_runner::run_spark_gpu(
                        shape,
                        witness,
                        public_inputs,
                        reps,
                        &tamper_targets,
                        vk_path.as_deref(),
                        artifact_dir.as_deref(),
                        vram_cap_mib,
                    )
                    .expect("zeta spark-gpu failed"),
                )
            }
            #[cfg(not(feature = "gpu"))]
            {
                let _ = (vk_path, vram_cap_mib);
                panic!("spark-gpu requires compiling with --features gpu");
            }
        }
        other => panic!("unknown backend '{other}'"),
    };

    let receipt = ZetaKoalaBearReceipt {
        schema: "ramzk05.zetaproofs_koalabear.v1".to_owned(),
        statement_schema: "ramzk05.bounded_signed_int16_matrix_product.v1".to_owned(),
        separate_from_payment_circuit: true,
        circuit_accounting: acc,
        whir_run,
    };
    write_json(&output, &receipt);
    println!(
        "[zeta-koalabear] n={:3} mode={:<6} backend={:<15} cons={:8} vars={:8} p2={} zero_wrap={} proof={:?} prove_med={:?}",
        receipt.circuit_accounting.dimension,
        receipt.circuit_accounting.mode,
        backend,
        receipt.circuit_accounting.num_cons,
        receipt.circuit_accounting.num_vars,
        receipt.circuit_accounting.poseidon2_permutations,
        receipt.circuit_accounting.zero_wrap_certified,
        receipt.whir_run.as_ref().map(|r| r.proof_bytes),
        receipt.whir_run.as_ref().map(|r| r.prove_stats.median_ms),
    );
}

fn cmd_gpu_hiding_probe(args: &[String]) {
    let mut vars_str = "16,18,20".to_owned();
    let mut reps = 3usize;
    let mut vram_cap_mib = DEFAULT_VRAM_CAP_MIB;
    let mut output: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vars" => vars_str = next_arg(args, &mut i, "--vars"),
            "--reps" => reps = next_arg(args, &mut i, "--reps").parse().unwrap(),
            "--vram-cap-mib" => {
                vram_cap_mib = next_arg(args, &mut i, "--vram-cap-mib").parse().unwrap()
            }
            "--output" => output = Some(PathBuf::from(next_arg(args, &mut i, "--output"))),
            other => panic!("unknown arg: {other}"),
        }
        i += 1;
    }
    let output = output.expect("--output required");
    let vars_list: Vec<usize> = vars_str
        .split(',')
        .map(|s| s.trim().parse().expect("valid n_vars"))
        .collect();

    #[cfg(feature = "gpu")]
    {
        let report =
            ramzk05_whir_batch::gpu_hiding_probe::run_gpu_hiding_whir_probe(&vars_list, reps, vram_cap_mib)
                .expect("gpu-hiding-probe failed");
        write_json(&output, &report);
        for row in &report.rows {
            println!(
                "[gpu-hiding-probe] n_vars={} cpu_commit={:.1}ms gpu_commit={:.1}ms ({:.2}x) cpu_tot={:.1}ms gpu_tot={:.1}ms ({:.2}x) cpu_verified={} bit_exact_com={} vram={:.1}MiB",
                row.num_variables,
                row.cpu_commit_stats.median_ms,
                row.gpu_commit_stats.median_ms,
                row.gpu_commit_speedup,
                row.cpu_total_prove_stats.median_ms,
                row.gpu_total_prove_stats.median_ms,
                row.gpu_total_speedup,
                row.gpu_proof_verified_by_unmodified_cpu,
                row.commitment_bit_exact_with_cpu_same_seed,
                row.peak_vram_mib,
            );
        }
    }
    #[cfg(not(feature = "gpu"))]
    {
        let _ = (vars_list, reps, vram_cap_mib, output);
        panic!("gpu-hiding-probe requires compiling with --features gpu");
    }
}

fn cmd_verify_cold_cpu(args: &[String]) {
    let mut vk: Option<PathBuf> = None;
    let mut proof: Option<PathBuf> = None;
    let mut pub_in: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vk" => vk = Some(PathBuf::from(next_arg(args, &mut i, "--vk"))),
            "--proof" => proof = Some(PathBuf::from(next_arg(args, &mut i, "--proof"))),
            "--public-inputs" => {
                pub_in = Some(PathBuf::from(next_arg(args, &mut i, "--public-inputs")))
            }
            "--output" => output = Some(PathBuf::from(next_arg(args, &mut i, "--output"))),
            other => panic!("unknown arg: {other}"),
        }
        i += 1;
    }
    let receipt = verify_spark_cold_cpu(
        &vk.expect("--vk required"),
        &proof.expect("--proof required"),
        &pub_in.expect("--public-inputs required"),
    )
    .expect("cold CPU verification failed");
    write_json(&output.expect("--output required"), &receipt);
    println!(
        "[verify-cold-cpu] verified={} tamper_rejected={} verify_ms={:.2} rss={:.1}MiB",
        receipt.verified, receipt.tamper_rejected, receipt.verify_ms, receipt.peak_rss_mib
    );
}
