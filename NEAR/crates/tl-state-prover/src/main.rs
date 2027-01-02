//! CLI for `ZTB-W11` bounded executable TradeLayer state-transition proving, adversarial
//! invalid-witness proof generation, and native verification.

#![forbid(unsafe_code)]

use std::{fs, path::PathBuf, time::Instant};

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use tl_state_prover::{build_invalid_witness_proof, prove_transition, InvalidWitnessAttack};
use tl_state_whir::{
    state::{execute_transition, TlStatePublicInputs, TlStateW11, TlTxW11},
    verifier::{verify_tl_state_proof, TlStateCircuitPolicy},
};
use whir_verifier_core::hash::native_keccak256;

#[derive(Parser)]
#[command(name = "tl-state-prover", about = "ZTB-W11 bounded TradeLayer state-transition Keccak-WHIR prover")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Emit canonical circuit verification-key policy JSON (`Standard` or `ZeroKnowledge`).
    VkPolicy {
        #[arg(long)]
        mode: String,
        #[arg(long)]
        out_policy: PathBuf,
    },
    /// Execute a bounded 2-tx TradeLayer state transition, emit post-state + public inputs + proof.
    ProveTransition {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        mode: String,
        #[arg(long)]
        out_proof: PathBuf,
        #[arg(long)]
        out_public_inputs: PathBuf,
        #[arg(long)]
        out_next_state: PathBuf,
        #[arg(long)]
        out_meta: Option<PathBuf>,
    },
    /// Generate a deliberately invalid-witness forged proof for negative soundness & live sandbox tests.
    ProveInvalid {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        attack: String,
        #[arg(long)]
        mode: String,
        #[arg(long)]
        out_proof: PathBuf,
        #[arg(long)]
        out_public_inputs: PathBuf,
    },
    /// Verify a `TLW2` proof natively using `tl-state-whir` (unchanged `whir-verifier-core`).
    Verify {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        public_inputs: PathBuf,
        #[arg(long)]
        proof: PathBuf,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TransitionInputJson {
    prev_state: TlStateW11,
    txs: [TlTxW11; 2],
    statement_hash_hex: String,
    tl_exit_root_sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProveMetaJson {
    mode: String,
    vk_hash_hex: String,
    proof_bytes_len: usize,
    narg_len: usize,
    hints_len: usize,
    prove_ms: f64,
    native_verify_ms: f64,
    witness_commitment_root_hex: String,
    proof_hash_hex: String,
}

fn parse_mode_zk(mode: &str) -> Result<bool, String> {
    match mode.to_ascii_lowercase().as_str() {
        "standard" | "std" => Ok(false),
        "zeroknowledge" | "zk" => Ok(true),
        _ => Err(format!("invalid mode '{mode}', expected standard|zk")),
    }
}

fn decode32(field: &str, h: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(h.trim()).map_err(|e| format!("{field}: {e}"))?;
    raw.try_into()
        .map_err(|_| format!("{field}: must be 32 bytes"))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::VkPolicy { mode, out_policy } => {
            let zk = parse_mode_zk(&mode)?;
            let pol = TlStateCircuitPolicy::build(zk, native_keccak256)?;
            fs::write(&out_policy, serde_json::to_string_pretty(&pol)?)?;
            println!("{}", serde_json::to_string(&pol)?);
        }
        Cmd::ProveTransition {
            input,
            mode,
            out_proof,
            out_public_inputs,
            out_next_state,
            out_meta,
        } => {
            let zk = parse_mode_zk(&mode)?;
            let inp: TransitionInputJson = serde_json::from_str(&fs::read_to_string(&input)?)?;
            let stmt_hash = decode32("statement_hash_hex", &inp.statement_hash_hex)?;
            let exit_root = decode32("tl_exit_root_sha256_hex", &inp.tl_exit_root_sha256_hex)?;
            let witness = execute_transition(&inp.prev_state, inp.txs, stmt_hash, exit_root)?;

            let t0 = Instant::now();
            let proved = prove_transition(&witness, zk)?;
            let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;

            let vk: [u8; 32] = decode32("vk_hash", &proved.policy.vk_hash)?;
            let t1 = Instant::now();
            let receipt = verify_tl_state_proof(
                &proved.policy,
                &vk,
                &proved.public_inputs,
                &proved.proof_bytes,
            )?;
            let native_verify_ms = t1.elapsed().as_secs_f64() * 1000.0;

            fs::write(&out_proof, &proved.proof_bytes)?;
            fs::write(
                &out_public_inputs,
                serde_json::to_string_pretty(&proved.public_inputs)?,
            )?;
            fs::write(
                &out_next_state,
                serde_json::to_string_pretty(&witness.next_state)?,
            )?;
            let meta = ProveMetaJson {
                mode: proved.policy.mode.clone(),
                vk_hash_hex: proved.policy.vk_hash.clone(),
                proof_bytes_len: proved.proof_bytes.len(),
                narg_len: proved.narg_len,
                hints_len: proved.hints_len,
                prove_ms,
                native_verify_ms,
                witness_commitment_root_hex: receipt.witness_commitment_root_hex,
                proof_hash_hex: receipt.proof_hash_hex,
            };
            if let Some(p) = out_meta {
                fs::write(p, serde_json::to_string_pretty(&meta)?)?;
            }
            println!("{}", serde_json::to_string(&meta)?);
        }
        Cmd::ProveInvalid {
            input,
            attack,
            mode,
            out_proof,
            out_public_inputs,
        } => {
            let zk = parse_mode_zk(&mode)?;
            let atk = InvalidWitnessAttack::from_name(&attack)
                .ok_or_else(|| format!("unknown attack '{attack}'"))?;
            let inp: TransitionInputJson = serde_json::from_str(&fs::read_to_string(&input)?)?;
            let stmt_hash = decode32("statement_hash_hex", &inp.statement_hash_hex)?;
            let exit_root = decode32("tl_exit_root_sha256_hex", &inp.tl_exit_root_sha256_hex)?;
            let witness = execute_transition(&inp.prev_state, inp.txs, stmt_hash, exit_root)?;
            let forged = build_invalid_witness_proof(&witness, atk, zk)?;
            fs::write(&out_proof, &forged.proof_bytes)?;
            fs::write(
                &out_public_inputs,
                serde_json::to_string_pretty(&forged.public_inputs)?,
            )?;
            println!(
                "{{\"attack\":\"{attack}\",\"mode\":\"{}\",\"proof_bytes_len\":{}}}",
                forged.policy.mode,
                forged.proof_bytes.len()
            );
        }
        Cmd::Verify {
            policy,
            public_inputs,
            proof,
        } => {
            let pol: TlStateCircuitPolicy = serde_json::from_str(&fs::read_to_string(&policy)?)?;
            let pi: TlStatePublicInputs =
                serde_json::from_str(&fs::read_to_string(&public_inputs)?)?;
            let proof_bytes = fs::read(&proof)?;
            let vk: [u8; 32] = decode32("vk_hash", &pol.vk_hash)?;
            let receipt = verify_tl_state_proof(&pol, &vk, &pi, &proof_bytes)?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
        }
    }
    Ok(())
}
