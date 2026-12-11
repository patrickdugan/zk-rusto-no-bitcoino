#![forbid(unsafe_code)]
//! CLI runner for RAMZK-04 Bitcoin payment inclusion WHIR proving & verification.

use std::{env, fs, path::PathBuf};

use ramzk04_whir_payment::{
    DEFAULT_VRAM_CAP_MIB,
    bitcoin_tx::{Ramzk03PaymentReceipt, ingest_ramzk03_receipt},
    prove_and_verify_full_zk_cpu, prove_and_verify_spark_cpu, verify_spark_proof_cold_cpu,
};

fn usage() -> ! {
    eprintln!(
        "Usage:\n  ramzk04-whir-payment prove-full-zk --receipt <json> --out <json> [--artifacts <dir>]\n  ramzk04-whir-payment prove-spark-cpu --receipt <json> --out <json> [--artifacts <dir>]\n  ramzk04-whir-payment prove-spark-gpu --receipt <json> --out <json> [--vk <bin>] [--artifacts <dir>] [--vram-cap-mib <u64>]\n  ramzk04-whir-payment verify-spark-cpu --vk <bin> --proof <bin> --public-inputs <bin> --out <json>"
    );
    std::process::exit(2);
}

fn next_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> String {
    args.next().unwrap_or_else(|| {
        eprintln!("missing value for {flag}");
        usage();
    })
}

fn load_receipt(path: &PathBuf) -> Result<Ramzk03PaymentReceipt, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("parse {}: {e}", path.display()))
}

fn write_json<T: serde::Serialize>(path: &PathBuf, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let body = serde_json::to_string_pretty(value).map_err(|e| format!("json: {e}"))? + "\n";
    fs::write(path, body).map_err(|e| format!("write {}: {e}", path.display()))
}

fn main() {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        usage();
    };

    let result: Result<(), String> = match cmd.as_str() {
        "prove-full-zk" | "prove-spark-cpu" | "prove-spark-gpu" => {
            let mut receipt_path: Option<PathBuf> = None;
            let mut out_path: Option<PathBuf> = None;
            let mut artifacts_dir: Option<PathBuf> = None;
            let mut vk_path: Option<PathBuf> = None;
            let mut vram_cap_mib: u64 = DEFAULT_VRAM_CAP_MIB;

            while let Some(flag) = args.next() {
                match flag.as_str() {
                    "--receipt" => receipt_path = Some(PathBuf::from(next_arg(&mut args, &flag))),
                    "--out" => out_path = Some(PathBuf::from(next_arg(&mut args, &flag))),
                    "--artifacts" => {
                        artifacts_dir = Some(PathBuf::from(next_arg(&mut args, &flag)))
                    }
                    "--vk" => vk_path = Some(PathBuf::from(next_arg(&mut args, &flag))),
                    "--vram-cap-mib" => {
                        vram_cap_mib = next_arg(&mut args, &flag)
                            .parse()
                            .expect("invalid --vram-cap-mib");
                    }
                    other => {
                        eprintln!("unknown flag: {other}");
                        usage();
                    }
                }
            }
            let receipt_path = receipt_path.unwrap_or_else(|| usage());
            let out_path = out_path.unwrap_or_else(|| usage());

            (|| -> Result<(), String> {
                let raw_receipt = load_receipt(&receipt_path)?;
                let (stmt, wit) = ingest_ramzk03_receipt(&raw_receipt)?;
                let out = match cmd.as_str() {
                    "prove-full-zk" => {
                        prove_and_verify_full_zk_cpu(&stmt, &wit, artifacts_dir.as_deref())?
                    }
                    "prove-spark-cpu" => {
                        prove_and_verify_spark_cpu(&stmt, &wit, artifacts_dir.as_deref())?
                    }
                    "prove-spark-gpu" => {
                        #[cfg(feature = "gpu")]
                        {
                            ramzk04_whir_payment::prove_and_verify_spark_gpu(
                                &stmt,
                                &wit,
                                vk_path.as_deref(),
                                artifacts_dir.as_deref(),
                                vram_cap_mib,
                            )?
                        }
                        #[cfg(not(feature = "gpu"))]
                        {
                            let _ = (&vk_path, vram_cap_mib);
                            return Err(
                                "prove-spark-gpu requires compiling with `--features gpu`"
                                    .to_owned(),
                            );
                        }
                    }
                    _ => unreachable!(),
                };
                write_json(&out_path, &out)?;
                println!(
                    "mode={} backend={} zk={} verified={} proof_bytes={} prove_ms={:.2} verify_ms={:.2} peak_rss_mib={:.1} vk_sha256={}",
                    out.protocol_mode,
                    out.backend,
                    out.zero_knowledge,
                    out.verified,
                    out.proof_bytes,
                    out.prove_ms,
                    out.verify_ms,
                    out.peak_rss_mib,
                    out.vk_sha256,
                );
                Ok(())
            })()
        }
        "verify-spark-cpu" => {
            let mut vk_path: Option<PathBuf> = None;
            let mut proof_path: Option<PathBuf> = None;
            let mut pub_path: Option<PathBuf> = None;
            let mut out_path: Option<PathBuf> = None;
            while let Some(flag) = args.next() {
                match flag.as_str() {
                    "--vk" => vk_path = Some(PathBuf::from(next_arg(&mut args, &flag))),
                    "--proof" => proof_path = Some(PathBuf::from(next_arg(&mut args, &flag))),
                    "--public-inputs" => pub_path = Some(PathBuf::from(next_arg(&mut args, &flag))),
                    "--out" => out_path = Some(PathBuf::from(next_arg(&mut args, &flag))),
                    other => {
                        eprintln!("unknown flag: {other}");
                        usage();
                    }
                }
            }
            let vk_path = vk_path.unwrap_or_else(|| usage());
            let proof_path = proof_path.unwrap_or_else(|| usage());
            let pub_path = pub_path.unwrap_or_else(|| usage());
            let out_path = out_path.unwrap_or_else(|| usage());
            (|| -> Result<(), String> {
                let rec = verify_spark_proof_cold_cpu(&vk_path, &proof_path, &pub_path)?;
                write_json(&out_path, &rec)?;
                println!(
                    "cold_cpu_verified={} proof_bytes={} vk_auth_ms={:.2} verify_ms={:.2} peak_rss_mib={:.1}",
                    rec.verified,
                    rec.proof_bytes,
                    rec.vk_authenticate_ms,
                    rec.verify_ms,
                    rec.peak_rss_mib,
                );
                Ok(())
            })()
        }
        _ => usage(),
    };

    if let Err(err) = result {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
