//! Deterministic fixture generator and native parity verifier for NEAR-WHIR-01.
//!
//! Invokes the pinned upstream `QproofVM SAD-04 @ 57277c39` (`tl-whir-slot01`) prover binary
//! (built against `worldfnd/whir @ 933192ec`) to produce real Keccak-WHIR proofs (`Johnson`,
//! 128-bit, Goldilocks `Field64 -> Field64_3`, `folds=[4,4]`, `RateSchedule::Stepping`),
//! verifies 100% verdict parity between the upstream verifier and our extracted verifier-only
//! `tl-slot01-verifier`, and emits deterministic fixtures for the `near-sandbox` qualification
//! suite (standalone verifier parity, gas scaling curves, and mock NEP-141 USDC vault + BTC SPV).

#![forbid(unsafe_code)]
#![allow(clippy::manual_is_multiple_of, clippy::chunks_exact_to_as_chunks)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tl_slot01_verifier::{
    btc_light_client::{
        double_sha256_with, native_sha256, parse_btc_header_80_with, reverse32, target_from_bits,
        u256_cmp, verify_tlnear01_transaction_with, BtcLightClient, BtcNetwork, TLNEAR01_MAGIC,
    },
    decode_compact_linear_form, encode_compact_linear_form, hash_query_vector_with_keccak,
    verify_slot01_compiled_with_keccak,
    withdrawal::{WithdrawalStatement, STATEMENT_KIND_SLOT01_LINEAR_FORM},
    FieldElemJson, LinearFormSpec, PayoutEntry, PolicyJson, PublicInputsJson, Slot01Predicate,
    SLOT01_DEFAULT_POW_BITS, SLOT01_DEFAULT_RATE,
};
use whir_verifier_core::{
    algebra::fields::GOLDILOCKS_MODULUS,
    hash::native_keccak256,
    whir::params::DerivedConfigAudit,
};

const ASSET_DOMAIN: &str = "near-sandbox/mock-nep141-usdc/v1";
const BTC_REGTEST_BITS: u32 = 0x203f_ffff; // ~2 bits of PoW: genuine double-SHA256 PoW, mines in <1 ms on CPU

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FixtureManifest {
    schema_version: String,
    pins: PinMetadata,
    policies: Vec<PolicyFixture>,
    parity_cases: Vec<ParityCaseFixture>,
    scaling_cases: Vec<ScalingCaseFixture>,
    vault_suite: VaultSuiteFixture,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PinMetadata {
    qproofvm_sad04_commit: String,
    worldfnd_whir_commit: String,
    hash_primitive: String,
    decoding_regime: String,
    security_bits: u32,
    pow_bits: u32,
    starting_rate: u32,
    folds: [usize; 2],
    rate_schedule: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PolicyFixture {
    policy_id: String,
    mode: String,
    linear_form_kind: String,
    witness_size: usize,
    vk_hash_hex: String,
    policy_json_file: String,
    compact_lf_file: String,
    derived_config_audit: DerivedConfigAudit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ParityCaseFixture {
    case_id: String,
    policy_id: String,
    mode: String,
    category: String,
    description: String,
    expected_stateless_accept: bool,
    expected_stateful_accept: bool,
    upstream_cli_accept: bool,
    extracted_native_accept: bool,
    extracted_native_error: Option<String>,
    native_verify_median_ms: f64,
    vk_hash_hex: String,
    public_inputs_json_file: String,
    proof_file: String,
    override_compact_lf_file: Option<String>,
    proof_bytes_len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ScalingCaseFixture {
    case_id: String,
    policy_id: String,
    mode: String,
    linear_form_kind: String,
    witness_size: usize,
    pow_bits: u32,
    starting_rate: u32,
    vk_hash_hex: String,
    public_inputs_json_file: String,
    proof_file: String,
    proof_bytes_len: usize,
    compact_lf_bytes_len: usize,
    native_prove_ms: f64,
    native_verify_median_ms: f64,
    derived_config_audit: DerivedConfigAudit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BtcHeaderFixture {
    label: String,
    height: u64,
    block_hash_hex: String,
    prev_block_hash_hex: String,
    raw_header_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultWithdrawalFixture {
    label: String,
    mode: String,
    policy_id: String,
    statement: WithdrawalStatement,
    payout_commitment_hex: String,
    global_nullifier_hex: String,
    btc_anchor_tag_hex: String,
    raw_btc_tx_hex: String,
    tx_index: u32,
    merkle_branch_le_hex: Vec<String>,
    public_inputs_json_file: String,
    proof_file: String,
    proof_bytes_len: usize,
    native_verify_median_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultSuiteFixture {
    network: String,
    min_confirmations: u64,
    anchor_header: BtcHeaderFixture,
    mainchain_headers_initial: Vec<BtcHeaderFixture>,
    reorg_fork_headers: Vec<BtcHeaderFixture>,
    valid_standard_withdrawal: VaultWithdrawalFixture,
    valid_zk_withdrawal: VaultWithdrawalFixture,
    reorg_orphaned_withdrawal: VaultWithdrawalFixture,
    post_reorg_canonical_withdrawal: VaultWithdrawalFixture,
    stripped_64b_tx_hex: String,
    stripped_64b_block_hash_hex: String,
    stripped_64b_height: u64,
    stripped_64b_tx_index: u32,
    stripped_64b_merkle_branch_le_hex: Vec<String>,
}

fn build_quantized_witness(size: usize, shift: u64) -> Vec<u64> {
    (0..size)
        .map(|i| (((i as u64 * 17 + 5 + shift) % 97) + 1) % GOLDILOCKS_MODULUS)
        .collect()
}

fn build_quantized_covector(size: usize, shift: u64) -> Vec<u64> {
    (0..size)
        .map(|i| (((i as u64 * 31 + 7 + shift) % 53) + 1) % GOLDILOCKS_MODULUS)
        .collect()
}

fn build_mle_point(size: usize) -> Vec<u64> {
    let vars = size.trailing_zeros() as usize;
    (0..vars).map(|i| (i as u64 * 13 + 3) % 97 + 1).collect()
}

fn dot_mod_goldilocks(w: &[u64], c: &[u64]) -> u64 {
    let p = u128::from(GOLDILOCKS_MODULUS);
    let mut acc = 0u128;
    for (&wi, &ci) in w.iter().zip(c.iter()) {
        acc = (acc + u128::from(wi) * u128::from(ci)) % p;
    }
    acc as u64
}

fn eval_mle_mod_goldilocks(w: &[u64], point: &[u64]) -> u64 {
    let p = u128::from(GOLDILOCKS_MODULUS);
    let mut layer: Vec<u128> = w.iter().map(|&x| u128::from(x)).collect();
    for &r_u64 in point {
        let r = u128::from(r_u64);
        let one_minus_r = (p + 1 - r) % p;
        let half = layer.len() / 2;
        let mut next = Vec::with_capacity(half);
        for i in 0..half {
            let v0 = layer[i];
            let v1 = layer[i + half];
            next.push((v0 * one_minus_r + v1 * r) % p);
        }
        layer = next;
    }
    layer[0] as u64
}

fn run_cmd(bin: &Path, args: &[&str]) -> Result<(String, f64), String> {
    let t0 = Instant::now();
    let out = Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| format!("failed spawning {}: {e}", bin.display()))?;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if out.status.success() {
        Ok((stdout, elapsed_ms))
    } else {
        Err(format!(
            "exit={:?} stdout={} stderr={}",
            out.status.code(),
            stdout.trim(),
            stderr.trim()
        ))
    }
}

fn median(mut vals: Vec<f64>) -> f64 {
    vals.sort_by(|a, b| a.total_cmp(b));
    vals[vals.len() / 2]
}

fn measure_extracted_verify(
    policy_json: &PolicyJson,
    compact_lf: &[u8],
    pi_json: &PublicInputsJson,
    proof_bytes: &[u8],
) -> (bool, Option<String>, f64, Option<DerivedConfigAudit>) {
    let mut times = Vec::with_capacity(3);
    let mut last_res = None;
    for _ in 0..3 {
        let t0 = Instant::now();
        let res = (|| -> Result<DerivedConfigAudit, String> {
            let (policy, vk) = policy_json
                .to_policy_with_keccak(native_keccak256)
                .map_err(|e| e.to_string())?;
            let (cfg, _) = policy.resolve_whir_config().map_err(|e| e.to_string())?;
            let (compiled, query_vec) =
                decode_compact_linear_form(compact_lf, cfg.witness_size)
                    .map_err(|e| e.to_string())?;
            let lf_hash = hash_query_vector_with_keccak(&query_vec, native_keccak256);
            let pi = pi_json
                .to_public_inputs_with_keccak(vk, native_keccak256)
                .map_err(|e| e.to_string())?;
            let receipt = verify_slot01_compiled_with_keccak(
                &policy,
                &vk,
                &compiled,
                &lf_hash,
                &pi,
                proof_bytes,
                None,
                native_keccak256,
            )
            .map_err(|e| e.to_string())?;
            Ok(receipt.derived_config_audit)
        })();
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
        last_res = Some(res);
    }
    let med = median(times);
    match last_res.unwrap() {
        Ok(audit) => (true, None, med, Some(audit)),
        Err(e) => (false, Some(e), med, None),
    }
}

#[allow(clippy::too_many_arguments)]
fn commit_policy_with_upstream(
    prover_bin: &Path,
    work_dir: &Path,
    out_dir: &Path,
    policy_id: &str,
    witness_size: usize,
    zk: bool,
    is_multilinear: bool,
    witness_shift: u64,
    covector_shift: u64,
) -> (PolicyFixture, PathBuf, PathBuf, PathBuf, PathBuf, u64) {
    let witness = build_quantized_witness(witness_size, witness_shift);
    let (lf_spec, expected_eval, lf_kind) = if is_multilinear {
        let pt = build_mle_point(witness_size);
        let eval = eval_mle_mod_goldilocks(&witness, &pt);
        (
            LinearFormSpec::Multilinear {
                point: pt.into_iter().map(FieldElemJson::Base).collect(),
            },
            eval,
            "multilinear",
        )
    } else {
        let c = build_quantized_covector(witness_size, covector_shift);
        let eval = dot_mod_goldilocks(&witness, &c);
        (
            LinearFormSpec::Covector {
                weights: c.into_iter().map(FieldElemJson::Base).collect(),
            },
            eval,
            "covector",
        )
    };

    let witness_file = work_dir.join(format!("{policy_id}_witness.json"));
    let lf_in_file = work_dir.join(format!("{policy_id}_lf_in.json"));
    let state_file = work_dir.join(format!("{policy_id}_state.bin"));
    let lf_out_file = work_dir.join(format!("{policy_id}_lf.json"));
    let policy_rel = format!("policies/{policy_id}.policy.json");
    let policy_path = out_dir.join(&policy_rel);
    let compact_lf_rel = format!("bin/{policy_id}.lf.bin");
    let compact_lf_path = out_dir.join(&compact_lf_rel);

    fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
    fs::create_dir_all(compact_lf_path.parent().unwrap()).unwrap();

    let witness_json = serde_json::json!({ "witness": witness });
    fs::write(&witness_file, serde_json::to_vec(&witness_json).unwrap()).unwrap();
    fs::write(&lf_in_file, serde_json::to_vec(&lf_spec).unwrap()).unwrap();

    let pred_json = serde_json::to_string(&Slot01Predicate::ExactBaseField {
        target: expected_eval,
    })
    .unwrap();

    let pow_str = SLOT01_DEFAULT_POW_BITS.to_string();
    let rate_str = SLOT01_DEFAULT_RATE.to_string();
    let mut args = vec![
        "commit",
        "--witness",
        witness_file.to_str().unwrap(),
        "--predicate",
        &pred_json,
        "--linear-form",
        lf_in_file.to_str().unwrap(),
        "--pow-bits",
        &pow_str,
        "--rate",
        &rate_str,
        "--out-policy",
        policy_path.to_str().unwrap(),
        "--out-linear-form",
        lf_out_file.to_str().unwrap(),
        "--out-prover-state",
        state_file.to_str().unwrap(),
    ];
    if zk {
        args.push("--zk");
    }
    run_cmd(prover_bin, &args).unwrap_or_else(|e| panic!("commit {policy_id} failed: {e}"));

    let policy_json: PolicyJson =
        serde_json::from_str(&fs::read_to_string(&policy_path).unwrap()).unwrap();
    let (policy, vk_hash) = policy_json
        .to_policy_with_keccak(native_keccak256)
        .expect("extracted verifier must parse upstream policy");
    let (_, whir_cfg) = policy.resolve_whir_config().unwrap();
    let audit = whir_cfg.audit_snapshot();

    let compact_lf = encode_compact_linear_form(&lf_spec, witness_size, native_keccak256).unwrap();
    let (_, query_vec) = decode_compact_linear_form(&compact_lf, witness_size).unwrap();
    assert_eq!(
        hash_query_vector_with_keccak(&query_vec, native_keccak256),
        policy.linear_form_hash,
        "compact linear form hash must match upstream linear_form_hash"
    );
    fs::write(&compact_lf_path, &compact_lf).unwrap();

    let fixture = PolicyFixture {
        policy_id: policy_id.to_owned(),
        mode: if zk { "ZeroKnowledge" } else { "Standard" }.to_owned(),
        linear_form_kind: lf_kind.to_owned(),
        witness_size,
        vk_hash_hex: hex::encode(vk_hash),
        policy_json_file: policy_rel,
        compact_lf_file: compact_lf_rel,
        derived_config_audit: audit,
    };

    let active_lf_file = if is_multilinear {
        lf_in_file
    } else {
        lf_out_file
    };

    (
        fixture,
        policy_path,
        active_lf_file,
        state_file,
        compact_lf_path,
        expected_eval,
    )
}

#[allow(clippy::too_many_arguments)]
fn prove_with_upstream(
    prover_bin: &Path,
    work_dir: &Path,
    out_dir: &Path,
    proof_id: &str,
    policy_path: &Path,
    lf_path: &Path,
    state_path: &Path,
    pi_input: &PublicInputsJson,
) -> (String, String, PathBuf, PathBuf, f64) {
    let pi_in_path = work_dir.join(format!("{proof_id}_pi_in.json"));
    let meta_path = work_dir.join(format!("{proof_id}_meta.json"));
    let pi_rel = format!("inputs/{proof_id}.public_inputs.json");
    let pi_out_path = out_dir.join(&pi_rel);
    let proof_rel = format!("bin/{proof_id}.proof.bin");
    let proof_path = out_dir.join(&proof_rel);
    fs::create_dir_all(pi_out_path.parent().unwrap()).unwrap();
    fs::create_dir_all(proof_path.parent().unwrap()).unwrap();

    fs::write(&pi_in_path, serde_json::to_vec_pretty(pi_input).unwrap()).unwrap();
    let (_, prove_ms) = run_cmd(
        prover_bin,
        &[
            "prove",
            "--policy",
            policy_path.to_str().unwrap(),
            "--linear-form",
            lf_path.to_str().unwrap(),
            "--prover-state",
            state_path.to_str().unwrap(),
            "--public-inputs",
            pi_in_path.to_str().unwrap(),
            "--out-proof",
            proof_path.to_str().unwrap(),
            "--out-meta",
            meta_path.to_str().unwrap(),
            "--out-public-inputs",
            pi_out_path.to_str().unwrap(),
        ],
    )
    .unwrap_or_else(|e| panic!("prove {proof_id} failed: {e}"));

    (pi_rel, proof_rel, pi_out_path, proof_path, prove_ms)
}

fn verify_upstream_cli(
    prover_bin: &Path,
    vk_hash_hex: &str,
    policy_path: &Path,
    lf_path: &Path,
    pi_path: &Path,
    proof_path: &Path,
) -> bool {
    run_cmd(
        prover_bin,
        &[
            "verify",
            "--vk-hash",
            vk_hash_hex,
            "--policy",
            policy_path.to_str().unwrap(),
            "--linear-form",
            lf_path.to_str().unwrap(),
            "--public-inputs",
            pi_path.to_str().unwrap(),
            "--proof",
            proof_path.to_str().unwrap(),
        ],
    )
    .is_ok()
}

// ============================================================================
// Deterministic Bitcoin regtest-PoW header & SPV transaction builders
// ============================================================================

fn build_coinbase_tx(height: u64, tag_byte: u8) -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend_from_slice(&2i32.to_le_bytes()); // version
    tx.push(1); // 1 input
    tx.extend_from_slice(&[0u8; 32]); // coinbase prevout
    tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    let mut script_sig = Vec::new();
    script_sig.extend_from_slice(&height.to_le_bytes());
    script_sig.push(tag_byte);
    tx.push(script_sig.len() as u8);
    tx.extend_from_slice(&script_sig);
    tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // sequence
    tx.push(1); // 1 output
    tx.extend_from_slice(&5_000_000_000u64.to_le_bytes()); // 50 BTC
    let spk = [0x51u8, 0x20]; // P2TR-like 34B output
    tx.push(34);
    tx.extend_from_slice(&spk);
    tx.extend_from_slice(&[tag_byte; 32]);
    tx.extend_from_slice(&0u32.to_le_bytes()); // locktime
    tx
}

fn build_tlnear01_anchor_tx(anchor_tag: &[u8; 32], seed_byte: u8) -> Vec<u8> {
    // SegWit v2 tx with 1 input, 2 outputs (0-sat OP_RETURN TLNEAR01||tag + change), witness stack
    let mut tx = Vec::new();
    tx.extend_from_slice(&2i32.to_le_bytes()); // version
    tx.push(0x00); // SegWit marker
    tx.push(0x01); // SegWit flag
    tx.push(1); // 1 input
    tx.extend_from_slice(&[seed_byte; 32]); // prev txid
    tx.extend_from_slice(&0u32.to_le_bytes()); // vout 0
    tx.push(0); // empty scriptSig (SegWit)
    tx.extend_from_slice(&0xffff_fffeu32.to_le_bytes()); // sequence
    tx.push(2); // 2 outputs
    // Output 0: 0-sat OP_RETURN (0x6a, 0x28, TLNEAR01, 32B tag)
    tx.extend_from_slice(&0u64.to_le_bytes());
    tx.push(42);
    tx.push(0x6a);
    tx.push(0x28);
    tx.extend_from_slice(TLNEAR01_MAGIC);
    tx.extend_from_slice(anchor_tag);
    // Output 1: change P2WPKH
    tx.extend_from_slice(&100_000u64.to_le_bytes());
    tx.push(22);
    tx.push(0x00);
    tx.push(0x14);
    tx.extend_from_slice(&[seed_byte.wrapping_add(7); 20]);
    // Witness for input 0: 2 items (dummy sig + pubkey)
    tx.push(2);
    tx.push(32);
    tx.extend_from_slice(&[seed_byte.wrapping_add(11); 32]);
    tx.push(33);
    tx.push(0x02);
    tx.extend_from_slice(&[seed_byte.wrapping_add(19); 32]);
    // Locktime
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx
}

/// Builds a syntactically valid legacy Bitcoin transaction whose stripped length is EXACTLY 64 bytes
/// (specifically crafted to verify the `Near-One/btc-light-client-contract` v2 64-byte Merkle collision defense).
fn build_exact_64byte_stripped_tx() -> Vec<u8> {
    let mut tx = Vec::with_capacity(64);
    tx.extend_from_slice(&2i32.to_le_bytes()); // 4B version (off=4)
    tx.push(1); // 1B vin count (off=5)
    tx.extend_from_slice(&[0x44u8; 32]); // 32B prevout hash (off=37)
    tx.extend_from_slice(&0u32.to_le_bytes()); // 4B prevout vout (off=41)
    tx.push(0); // 1B scriptSig len=0 (off=42)
    tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // 4B sequence (off=46)
    tx.push(1); // 1B vout count (off=47)
    tx.extend_from_slice(&0u64.to_le_bytes()); // 8B value=0 (off=55)
    tx.push(4); // 1B spk len=4 (off=56)
    tx.extend_from_slice(&[0x6a, 0x02, 0xde, 0xad]); // 4B spk (off=60)
    tx.extend_from_slice(&0u32.to_le_bytes()); // 4B locktime (off=64)
    assert_eq!(tx.len(), 64);
    tx
}

fn txid_le_of_raw_tx(raw_tx: &[u8]) -> [u8; 32] {
    // Strip witness if SegWit marker/flag present
    if raw_tx.len() > 6 && raw_tx[4] == 0 && raw_tx[5] == 1 {
        // Parse exact stripped range using our parser logic
        let mut off = 6usize;
        let n_vin = raw_tx[off] as usize;
        off += 1;
        for _ in 0..n_vin {
            off += 36;
            let slen = raw_tx[off] as usize;
            off += 1 + slen + 4;
        }
        let n_vout = raw_tx[off] as usize;
        off += 1;
        for _ in 0..n_vout {
            off += 8;
            let slen = raw_tx[off] as usize;
            off += 1 + slen;
        }
        let vout_end = off;
        let mut stripped = Vec::with_capacity(4 + (vout_end - 6) + 4);
        stripped.extend_from_slice(&raw_tx[0..4]);
        stripped.extend_from_slice(&raw_tx[6..vout_end]);
        stripped.extend_from_slice(&raw_tx[raw_tx.len() - 4..]);
        double_sha256_with(&stripped, native_sha256)
    } else {
        double_sha256_with(raw_tx, native_sha256)
    }
}

fn compute_merkle_root_and_branch(
    txids_le: &[[u8; 32]],
    target_idx: usize,
) -> ([u8; 32], Vec<[u8; 32]>) {
    assert!(!txids_le.is_empty());
    let mut level = txids_le.to_vec();
    let mut idx = target_idx;
    let mut branch = Vec::new();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().unwrap();
            level.push(last);
        }
        let sib_idx = idx ^ 1;
        branch.push(level[sib_idx]);
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            let mut cat = [0u8; 64];
            cat[..32].copy_from_slice(&pair[0]);
            cat[32..].copy_from_slice(&pair[1]);
            next.push(double_sha256_with(&cat, native_sha256));
        }
        level = next;
        idx /= 2;
    }
    (level[0], branch)
}

fn mine_btc_header(
    label: &str,
    height: u64,
    prev_block_hash_be_hex: &str,
    merkle_root_le: [u8; 32],
    time: u32,
    bits: u32,
) -> BtcHeaderFixture {
    let prev_be: [u8; 32] = hex::decode(prev_block_hash_be_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let prev_le = reverse32(prev_be);
    let target_be = target_from_bits(bits).unwrap();

    let mut hdr = [0u8; 80];
    hdr[0..4].copy_from_slice(&0x2000_0000i32.to_le_bytes()); // BIP9 version >= 4
    hdr[4..36].copy_from_slice(&prev_le);
    hdr[36..68].copy_from_slice(&merkle_root_le);
    hdr[68..72].copy_from_slice(&time.to_le_bytes());
    hdr[72..76].copy_from_slice(&bits.to_le_bytes());

    for nonce in 0..u32::MAX {
        hdr[76..80].copy_from_slice(&nonce.to_le_bytes());
        let h_be = reverse32(double_sha256_with(&hdr, native_sha256));
        if u256_cmp(&h_be, &target_be) != std::cmp::Ordering::Greater {
            let (parsed_hash, _, _, _, _, _, _, _) =
                parse_btc_header_80_with(&hdr, native_sha256).unwrap();
            return BtcHeaderFixture {
                label: label.to_owned(),
                height,
                block_hash_hex: parsed_hash,
                prev_block_hash_hex: prev_block_hash_be_hex.to_owned(),
                raw_header_hex: hex::encode(hdr),
            };
        }
    }
    panic!("failed mining header {label}");
}

fn main() {
    let mut prover_bin = PathBuf::from(
        env::var("TL_WHIR_SLOT01_BIN").unwrap_or_else(|_| "tl-whir-slot01".to_owned()),
    );
    let mut out_dir = PathBuf::from("fixtures");
    let mut work_dir = env::temp_dir().join("near-whir-01-fixture-work");

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--prover-bin" => {
                prover_bin = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--out-dir" => {
                out_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--work-dir" => {
                work_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            other => panic!("unknown arg: {other}"),
        }
    }

    fs::create_dir_all(&out_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();

    let mut policies: Vec<PolicyFixture> = Vec::new();
    let mut parity_cases: Vec<ParityCaseFixture> = Vec::new();
    let mut scaling_cases: Vec<ScalingCaseFixture> = Vec::new();

    // =========================================================================
    // 1. SAD-04 Core Policies (4096 witness, Covector, Standard & ZK) + Parity
    // =========================================================================
    let mut sad04_std_assets = None;
    let mut sad04_zk_assets = None;

    for &(zk, mode_tag) in &[(false, "standard"), (true, "zk")] {
        let policy_id = format!("sad04_{mode_tag}_4096");
        println!("[fixture-gen] committing {policy_id}...");
        let (pol_fix, pol_path, lf_path, state_path, compact_lf_path, expected_eval) =
            commit_policy_with_upstream(
                &prover_bin,
                &work_dir,
                &out_dir,
                &policy_id,
                4096,
                zk,
                false,
                0,
                0,
            );

        // Also commit a rogue witness (shift=1) and rogue linear form (shift=1) for adversarial tests
        let rogue_w_id = format!("rogue_witness_{mode_tag}_4096");
        let (_, rogue_pol_path, rogue_lf_path, rogue_state_path, _, _) =
            commit_policy_with_upstream(
                &prover_bin,
                &work_dir,
                &out_dir,
                &rogue_w_id,
                4096,
                zk,
                false,
                1,
                0,
            );
        let rogue_lf_spec = LinearFormSpec::Covector {
            weights: build_quantized_covector(4096, 1)
                .into_iter()
                .map(FieldElemJson::Base)
                .collect(),
        };
        let rogue_lf_json_work = work_dir.join(format!("rogue_lf_{mode_tag}_4096.json"));
        fs::write(
            &rogue_lf_json_work,
            serde_json::to_vec(&rogue_lf_spec).unwrap(),
        )
        .unwrap();
        let rogue_compact_lf_rel = format!("bin/rogue_lf_{mode_tag}_4096.lf.bin");
        let rogue_compact_lf_path = out_dir.join(&rogue_compact_lf_rel);
        fs::write(
            &rogue_compact_lf_path,
            encode_compact_linear_form(&rogue_lf_spec, 4096, native_keccak256).unwrap(),
        )
        .unwrap();

        let vault_id_hex = hex::encode([0x11u8; 32]);
        let payouts_1 = vec![PayoutEntry {
            address: "alice.sandbox".to_owned(),
            property_id: 1,
            amount: 250_000_000,
        }];
        let pi_in_1 = PublicInputsJson {
            version: 1,
            slot_id: 1,
            chain_id: "REGT".to_owned(),
            vault_id: vault_id_hex.clone(),
            nonce: 1,
            vk_hash: None,
            payouts: Some(payouts_1),
            payout_commitment: None,
            claimed_eval: None,
        };
        let (pi1_rel, proof1_rel, pi1_path, proof1_path, prove1_ms) = prove_with_upstream(
            &prover_bin,
            &work_dir,
            &out_dir,
            &format!("{policy_id}_nonce1"),
            &pol_path,
            &lf_path,
            &state_path,
            &pi_in_1,
        );
        println!(
            "[fixture-gen] proved {policy_id}_nonce1 in {:.1} ms ({} B)",
            prove1_ms,
            fs::metadata(&proof1_path).unwrap().len()
        );

        // Nonce 2 reusing same pinned root
        let payouts_2 = vec![PayoutEntry {
            address: "bob.sandbox".to_owned(),
            property_id: 1,
            amount: 125_000_000,
        }];
        let pi_in_2 = PublicInputsJson {
            version: 1,
            slot_id: 1,
            chain_id: "REGT".to_owned(),
            vault_id: vault_id_hex.clone(),
            nonce: 2,
            vk_hash: None,
            payouts: Some(payouts_2),
            payout_commitment: None,
            claimed_eval: None,
        };
        let (pi2_rel, proof2_rel, pi2_path, proof2_path, _) = prove_with_upstream(
            &prover_bin,
            &work_dir,
            &out_dir,
            &format!("{policy_id}_nonce2"),
            &pol_path,
            &lf_path,
            &state_path,
            &pi_in_2,
        );

        // Rogue witness proof (same nonce=1, same payouts, different witness -> different Merkle root!)
        let (_, rogue_proof_rel, _, rogue_proof_path, _) = prove_with_upstream(
            &prover_bin,
            &work_dir,
            &out_dir,
            &format!("{policy_id}_rogue_witness"),
            &rogue_pol_path,
            &rogue_lf_path,
            &rogue_state_path,
            &pi_in_1,
        );

        let policy_json: PolicyJson =
            serde_json::from_str(&fs::read_to_string(&pol_path).unwrap()).unwrap();
        let compact_lf = fs::read(&compact_lf_path).unwrap();
        let pi1_json: PublicInputsJson =
            serde_json::from_str(&fs::read_to_string(&pi1_path).unwrap()).unwrap();
        let proof1_bytes = fs::read(&proof1_path).unwrap();

        // Helper closure to register & cross-check a parity case
        let mut add_case = |suffix: &str,
                            category: &str,
                            desc: &str,
                            exp_stateless: bool,
                            exp_stateful: bool,
                            pi_rel_c: String,
                            pi_path_c: &Path,
                            proof_rel_c: String,
                            proof_path_c: &Path,
                            lf_cli_path: &Path,
                            override_lf: Option<(String, Vec<u8>)>| {
            let up_ok = verify_upstream_cli(
                &prover_bin,
                &pol_fix.vk_hash_hex,
                &pol_path,
                lf_cli_path,
                pi_path_c,
                proof_path_c,
            );
            let pi_c: PublicInputsJson =
                serde_json::from_str(&fs::read_to_string(pi_path_c).unwrap()).unwrap();
            let prf_c = fs::read(proof_path_c).unwrap();
            let lf_bytes = override_lf
                .as_ref()
                .map(|(_, b)| b.as_slice())
                .unwrap_or(compact_lf.as_slice());
            let (ext_ok, ext_err, med_ms, _) =
                measure_extracted_verify(&policy_json, lf_bytes, &pi_c, &prf_c);
            assert_eq!(
                up_ok, exp_stateless,
                "upstream CLI verdict mismatch for {policy_id}_{suffix}"
            );
            assert_eq!(
                ext_ok, exp_stateless,
                "extracted native verifier verdict mismatch for {policy_id}_{suffix}: err={ext_err:?}"
            );
            parity_cases.push(ParityCaseFixture {
                case_id: format!("{policy_id}_{suffix}"),
                policy_id: policy_id.clone(),
                mode: pol_fix.mode.clone(),
                category: category.to_owned(),
                description: desc.to_owned(),
                expected_stateless_accept: exp_stateless,
                expected_stateful_accept: exp_stateful,
                upstream_cli_accept: up_ok,
                extracted_native_accept: ext_ok,
                extracted_native_error: ext_err,
                native_verify_median_ms: med_ms,
                vk_hash_hex: pol_fix.vk_hash_hex.clone(),
                public_inputs_json_file: pi_rel_c,
                proof_file: proof_rel_c,
                override_compact_lf_file: override_lf.map(|(rel, _)| rel),
                proof_bytes_len: prf_c.len(),
            });
        };

        // Valid nonce 1
        add_case(
            "valid_nonce1",
            "valid",
            "Real SAD-04 valid proof (nonce 1)",
            true,
            true,
            pi1_rel.clone(),
            &pi1_path,
            proof1_rel.clone(),
            &proof1_path,
            &lf_path,
            None,
        );
        // Valid nonce 2 reusing pinned root
        add_case(
            "valid_nonce2_same_root",
            "valid",
            "Real SAD-04 valid proof (nonce 2, pinned commitment root reuse)",
            true,
            true,
            pi2_rel.clone(),
            &pi2_path,
            proof2_rel.clone(),
            &proof2_path,
            &lf_path,
            None,
        );
        // Replay of exact valid_nonce1 (stateless accepts, stateful contract MUST reject!)
        add_case(
            "replayed_nonce1",
            "replayed",
            "Exact replay of already-verified nonce 1 proof (stateful replay guard must reject)",
            true,
            false,
            pi1_rel.clone(),
            &pi1_path,
            proof1_rel.clone(),
            &proof1_path,
            &lf_path,
            None,
        );

        // Corrupted: narg bitflip (after root offset so WHIR verification catches it)
        let mut p_narg_flip = proof1_bytes.clone();
        let narg_len = u32::from_be_bytes(p_narg_flip[6..10].try_into().unwrap()) as usize;
        let flip_idx = 10 + (narg_len / 2).max(120).min(narg_len - 1);
        p_narg_flip[flip_idx] ^= 0x01;
        let rel = format!("bin/{policy_id}_corrupt_narg.proof.bin");
        let path = out_dir.join(&rel);
        fs::write(&path, &p_narg_flip).unwrap();
        add_case(
            "corrupt_narg_bitflip",
            "corrupted",
            "1-bit flip inside WHIR narg_string transcript",
            false,
            false,
            pi1_rel.clone(),
            &pi1_path,
            rel,
            &path,
            &lf_path,
            None,
        );

        // Corrupted: hints bitflip (inside Merkle authentication paths)
        let mut p_hints_flip = proof1_bytes.clone();
        let hints_start = 10 + narg_len + 4;
        let h_idx = hints_start + (p_hints_flip.len() - hints_start) / 2;
        p_hints_flip[h_idx] ^= 0x80;
        let rel = format!("bin/{policy_id}_corrupt_hints.proof.bin");
        let path = out_dir.join(&rel);
        fs::write(&path, &p_hints_flip).unwrap();
        add_case(
            "corrupt_hints_bitflip",
            "corrupted",
            "1-bit flip inside WHIR Merkle decommitment hints",
            false,
            false,
            pi1_rel.clone(),
            &pi1_path,
            rel,
            &path,
            &lf_path,
            None,
        );

        // Corrupted: truncated proof
        let p_trunc = proof1_bytes[..proof1_bytes.len() - 17].to_vec();
        let rel = format!("bin/{policy_id}_corrupt_trunc.proof.bin");
        let path = out_dir.join(&rel);
        fs::write(&path, &p_trunc).unwrap();
        add_case(
            "corrupt_truncated",
            "corrupted",
            "Truncated proof envelope (-17 bytes)",
            false,
            false,
            pi1_rel.clone(),
            &pi1_path,
            rel,
            &path,
            &lf_path,
            None,
        );

        // Corrupted: trailing byte
        let mut p_trail = proof1_bytes.clone();
        p_trail.push(0x42);
        let rel = format!("bin/{policy_id}_corrupt_trailing.proof.bin");
        let path = out_dir.join(&rel);
        fs::write(&path, &p_trail).unwrap();
        add_case(
            "corrupt_trailing_byte",
            "corrupted",
            "Trailing unconsumed byte appended to valid proof",
            false,
            false,
            pi1_rel.clone(),
            &pi1_path,
            rel,
            &path,
            &lf_path,
            None,
        );

        // Wrong statement: claimed_eval + 1
        let mut pi_bad_eval = pi1_json.clone();
        pi_bad_eval.claimed_eval = Some(FieldElemJson::Base((expected_eval + 1) % GOLDILOCKS_MODULUS));
        let pi_rel_c = format!("inputs/{policy_id}_wrong_eval.json");
        let pi_path_c = out_dir.join(&pi_rel_c);
        fs::write(&pi_path_c, serde_json::to_vec_pretty(&pi_bad_eval).unwrap()).unwrap();
        add_case(
            "wrong_statement_claimed_eval",
            "wrong_statement",
            "Tampered claimed_eval (+1)",
            false,
            false,
            pi_rel_c,
            &pi_path_c,
            proof1_rel.clone(),
            &proof1_path,
            &lf_path,
            None,
        );

        // Wrong statement: non-zero extension limb c1 = 1
        let mut pi_ext = pi1_json.clone();
        pi_ext.claimed_eval = Some(FieldElemJson::Limbs([expected_eval, 1, 0]));
        let pi_rel_c = format!("inputs/{policy_id}_wrong_ext_limb.json");
        let pi_path_c = out_dir.join(&pi_rel_c);
        fs::write(&pi_path_c, serde_json::to_vec_pretty(&pi_ext).unwrap()).unwrap();
        add_case(
            "wrong_statement_nonzero_ext_limb",
            "wrong_statement",
            "Non-zero Field64_3 extension limb (c1=1) rejected by base-field predicate",
            false,
            false,
            pi_rel_c,
            &pi_path_c,
            proof1_rel.clone(),
            &proof1_path,
            &lf_path,
            None,
        );

        // Wrong statement: tampered payout_commitment
        let mut pi_bad_pay = pi1_json.clone();
        pi_bad_pay.payouts = None;
        let mut pc = hex::decode(pi1_json.payout_commitment.as_ref().unwrap()).unwrap();
        pc[0] ^= 0xff;
        pi_bad_pay.payout_commitment = Some(hex::encode(pc));
        let pi_rel_c = format!("inputs/{policy_id}_wrong_payout.json");
        let pi_path_c = out_dir.join(&pi_rel_c);
        fs::write(&pi_path_c, serde_json::to_vec_pretty(&pi_bad_pay).unwrap()).unwrap();
        add_case(
            "wrong_statement_payout_commitment",
            "wrong_statement",
            "Tampered payout_commitment (transcript Fiat-Shamir mismatch)",
            false,
            false,
            pi_rel_c,
            &pi_path_c,
            proof1_rel.clone(),
            &proof1_path,
            &lf_path,
            None,
        );

        // Wrong statement: mutated nonce
        let mut pi_bad_nonce = pi1_json.clone();
        pi_bad_nonce.nonce = 999;
        let pi_rel_c = format!("inputs/{policy_id}_wrong_nonce.json");
        let pi_path_c = out_dir.join(&pi_rel_c);
        fs::write(&pi_path_c, serde_json::to_vec_pretty(&pi_bad_nonce).unwrap()).unwrap();
        add_case(
            "wrong_statement_nonce",
            "wrong_statement",
            "Wrong nonce (999 vs 1) rejected by transcript instance binding",
            false,
            false,
            pi_rel_c,
            &pi_path_c,
            proof1_rel.clone(),
            &proof1_path,
            &lf_path,
            None,
        );

        // Wrong statement: mutated chain_id
        let mut pi_bad_chain = pi1_json.clone();
        pi_bad_chain.chain_id = "MAIN".to_owned();
        let pi_rel_c = format!("inputs/{policy_id}_wrong_chain_id.json");
        let pi_path_c = out_dir.join(&pi_rel_c);
        fs::write(&pi_path_c, serde_json::to_vec_pretty(&pi_bad_chain).unwrap()).unwrap();
        add_case(
            "wrong_statement_chain_id",
            "wrong_statement",
            "Wrong chain_id (MAIN vs REGT) rejected by domain separation",
            false,
            false,
            pi_rel_c,
            &pi_path_c,
            proof1_rel.clone(),
            &proof1_path,
            &lf_path,
            None,
        );

        // Wrong commitment root: rogue witness proof against pinned root
        add_case(
            "wrong_commitment_root",
            "wrong_statement",
            "Valid proof for unpinned rogue witness rejected by pinned_commitment_root check",
            false,
            false,
            pi1_rel.clone(),
            &pi1_path,
            rogue_proof_rel,
            &rogue_proof_path,
            &lf_path,
            None,
        );

        // Wrong linear form: rogue covector weights against pinned linear_form_hash
        let rogue_lf_bytes = fs::read(&rogue_compact_lf_path).unwrap();
        add_case(
            "wrong_linear_form_hash",
            "wrong_statement",
            "Rogue linear form weights rejected by pinned linear_form_hash check",
            false,
            false,
            pi1_rel.clone(),
            &pi1_path,
            proof1_rel.clone(),
            &proof1_path,
            &rogue_lf_json_work,
            Some((rogue_compact_lf_rel, rogue_lf_bytes)),
        );

        if zk {
            sad04_zk_assets = Some((pol_fix.clone(), pol_path, lf_path, state_path));
        } else {
            sad04_std_assets = Some((pol_fix.clone(), pol_path, lf_path, state_path));
        }
        policies.push(pol_fix);
    }

    // =========================================================================
    // 2. Gas Scaling Curve Fixtures (Zero Security Weakening)
    // =========================================================================
    let scaling_plan: &[(&str, usize, bool, bool)] = &[
        ("scale_std_cov_1024", 1024, false, false),
        ("scale_std_cov_2048", 2048, false, false),
        ("scale_std_cov_4096", 4096, false, false),
        ("scale_std_cov_8192", 8192, false, false),
        ("scale_std_cov_16384", 16384, false, false),
        ("scale_std_mle_1024", 1024, false, true),
        ("scale_std_mle_2048", 2048, false, true),
        ("scale_std_mle_4096", 4096, false, true),
        ("scale_std_mle_8192", 8192, false, true),
        ("scale_std_mle_16384", 16384, false, true),
        ("scale_std_mle_32768", 32768, false, true),
        ("scale_std_mle_65536", 65536, false, true),
        ("scale_std_mle_131072", 131072, false, true),
        ("scale_zk_cov_1024", 1024, true, false),
        ("scale_zk_cov_2048", 2048, true, false),
        ("scale_zk_cov_4096", 4096, true, false),
        ("scale_zk_cov_8192", 8192, true, false),
        ("scale_zk_mle_1024", 1024, true, true),
        ("scale_zk_mle_2048", 2048, true, true),
        ("scale_zk_mle_4096", 4096, true, true),
        ("scale_zk_mle_8192", 8192, true, true),
    ];

    for &(case_id, wsize, zk, is_mle) in scaling_plan {
        println!("[fixture-gen] scaling {case_id} (size={wsize}, zk={zk}, mle={is_mle})...");
        let (pol_fix, pol_path, lf_path, state_path, compact_lf_path, _) =
            commit_policy_with_upstream(
                &prover_bin,
                &work_dir,
                &out_dir,
                case_id,
                wsize,
                zk,
                is_mle,
                0,
                0,
            );
        let pi_in = PublicInputsJson {
            version: 1,
            slot_id: 1,
            chain_id: "REGT".to_owned(),
            vault_id: hex::encode([0x22u8; 32]),
            nonce: 1,
            vk_hash: None,
            payouts: Some(vec![PayoutEntry {
                address: "bench.sandbox".to_owned(),
                property_id: 1,
                amount: 1_000_000,
            }]),
            payout_commitment: None,
            claimed_eval: None,
        };
        let (pi_rel, proof_rel, pi_path, proof_path, prove_ms) = prove_with_upstream(
            &prover_bin,
            &work_dir,
            &out_dir,
            case_id,
            &pol_path,
            &lf_path,
            &state_path,
            &pi_in,
        );
        let policy_json: PolicyJson =
            serde_json::from_str(&fs::read_to_string(&pol_path).unwrap()).unwrap();
        let compact_lf = fs::read(&compact_lf_path).unwrap();
        let pi_json: PublicInputsJson =
            serde_json::from_str(&fs::read_to_string(&pi_path).unwrap()).unwrap();
        let proof_bytes = fs::read(&proof_path).unwrap();
        let (ok, err, med_ms, audit) =
            measure_extracted_verify(&policy_json, &compact_lf, &pi_json, &proof_bytes);
        assert!(ok, "scaling {case_id} failed native verify: {err:?}");
        assert!(
            verify_upstream_cli(
                &prover_bin,
                &pol_fix.vk_hash_hex,
                &pol_path,
                &lf_path,
                &pi_path,
                &proof_path
            ),
            "scaling {case_id} failed upstream verify"
        );
        println!(
            "    -> proof={} B, lf={} B, prove={:.1} ms, verify={:.2} ms",
            proof_bytes.len(),
            compact_lf.len(),
            prove_ms,
            med_ms
        );
        scaling_cases.push(ScalingCaseFixture {
            case_id: case_id.to_owned(),
            policy_id: pol_fix.policy_id.clone(),
            mode: pol_fix.mode.clone(),
            linear_form_kind: pol_fix.linear_form_kind.clone(),
            witness_size: wsize,
            pow_bits: SLOT01_DEFAULT_POW_BITS,
            starting_rate: SLOT01_DEFAULT_RATE,
            vk_hash_hex: pol_fix.vk_hash_hex.clone(),
            public_inputs_json_file: pi_rel,
            proof_file: proof_rel,
            proof_bytes_len: proof_bytes.len(),
            compact_lf_bytes_len: compact_lf.len(),
            native_prove_ms: prove_ms,
            native_verify_median_ms: med_ms,
            derived_config_audit: audit.unwrap(),
        });
        policies.push(pol_fix);
    }

    // =========================================================================
    // 3. Mock NEP-141 USDC Vault + Bitcoin Light Client + Reorg Suite
    // =========================================================================
    println!("[fixture-gen] building Bitcoin regtest PoW chain & USDC vault withdrawal proofs...");
    let (std_pol, std_pol_path, std_lf_path, std_state_path) = sad04_std_assets.unwrap();
    let (zk_pol, zk_pol_path, zk_lf_path, zk_state_path) = sad04_zk_assets.unwrap();

    let vault_id_hex = hex::encode([0x77u8; 32]);
    let base_time: u32 = 1_730_000_000;

    // Anchor block at height 100
    let cb100 = build_coinbase_tx(100, 0xa0);
    let (mr100, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb100)], 0);
    let h100 = mine_btc_header(
        "anchor_100",
        100,
        &hex::encode([0x00u8; 32]),
        mr100,
        base_time,
        BTC_REGTEST_BITS,
    );

    // Helper: create withdrawal statement skeleton (anchor_tag doesn't depend on btc_block_hash/btc_txid)
    let make_stmt = |vk_hash_hex: &str,
                     prev_byte: u8,
                     next_byte: u8,
                     nonce: u64,
                     recipient: &str,
                     amount: u128| {
        WithdrawalStatement {
            statement_kind: STATEMENT_KIND_SLOT01_LINEAR_FORM.to_owned(),
            chain_id: "REGT".to_owned(),
            btc_block_hash_hex: hex::encode([0u8; 32]),
            btc_height: 0,
            btc_txid_hex: hex::encode([0u8; 32]),
            tl_prev_state_root_hex: hex::encode([prev_byte; 32]),
            tl_next_state_root_hex: hex::encode([next_byte; 32]),
            tl_vault_id_hex: vault_id_hex.clone(),
            tl_nonce: nonce,
            tl_vk_hash_hex: vk_hash_hex.to_owned(),
            recipient: recipient.to_owned(),
            amount,
            asset_domain: ASSET_DOMAIN.to_owned(),
        }
    };

    // Prepare 4 withdrawals:
    // (1) Standard withdrawal at 101a (alice.sandbox, 250 mUSDC)
    let mut stmt_std = make_stmt(&std_pol.vk_hash_hex, 0x10, 0x11, 101, "alice.sandbox", 250_000_000);
    let tag_std = stmt_std.compute_btc_anchor_tag(native_keccak256).unwrap();
    let tx_std = build_tlnear01_anchor_tx(&tag_std, 0x31);
    let tx_64b = build_exact_64byte_stripped_tx();
    let cb101a = build_coinbase_tx(101, 0xa1);
    let txs_101a = vec![
        txid_le_of_raw_tx(&cb101a),
        txid_le_of_raw_tx(&tx_std),
        txid_le_of_raw_tx(&tx_64b),
    ];
    let (mr101a, branch_std) = compute_merkle_root_and_branch(&txs_101a, 1);
    let (_, branch_64b) = compute_merkle_root_and_branch(&txs_101a, 2);
    let h101a = mine_btc_header(
        "main_101a",
        101,
        &h100.block_hash_hex,
        mr101a,
        base_time + 600,
        BTC_REGTEST_BITS,
    );
    let parsed_std = verify_tlnear01_transaction_with(&tx_std, &tag_std, native_sha256).unwrap();
    stmt_std.btc_block_hash_hex = h101a.block_hash_hex.clone();
    stmt_std.btc_height = 101;
    stmt_std.btc_txid_hex = parsed_std.txid_hex.clone();

    // (2) ZK withdrawal at 102a (bob.sandbox, 125 mUSDC)
    let mut stmt_zk = make_stmt(&zk_pol.vk_hash_hex, 0x20, 0x21, 201, "bob.sandbox", 125_000_000);
    let tag_zk = stmt_zk.compute_btc_anchor_tag(native_keccak256).unwrap();
    let tx_zk = build_tlnear01_anchor_tx(&tag_zk, 0x32);
    let cb102a = build_coinbase_tx(102, 0xa2);
    let (mr102a, branch_zk) =
        compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb102a), txid_le_of_raw_tx(&tx_zk)], 1);
    let h102a = mine_btc_header(
        "main_102a",
        102,
        &h101a.block_hash_hex,
        mr102a,
        base_time + 1200,
        BTC_REGTEST_BITS,
    );
    let parsed_zk = verify_tlnear01_transaction_with(&tx_zk, &tag_zk, native_sha256).unwrap();
    stmt_zk.btc_block_hash_hex = h102a.block_hash_hex.clone();
    stmt_zk.btc_height = 102;
    stmt_zk.btc_txid_hex = parsed_zk.txid_hex.clone();

    // Confirmation blocks 103a & 104a
    let cb103a = build_coinbase_tx(103, 0xa3);
    let (mr103a, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb103a)], 0);
    let h103a = mine_btc_header(
        "main_103a",
        103,
        &h102a.block_hash_hex,
        mr103a,
        base_time + 1800,
        BTC_REGTEST_BITS,
    );
    let cb104a = build_coinbase_tx(104, 0xa4);
    let (mr104a, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb104a)], 0);
    let h104a = mine_btc_header(
        "main_104a",
        104,
        &h103a.block_hash_hex,
        mr104a,
        base_time + 2400,
        BTC_REGTEST_BITS,
    );

    // (3) Reorg-victim Standard withdrawal anchored in 105a (confirmed by 106a, 107a -> 3 confs on branch A, then ORPHANED by heavier fork B!)
    let mut stmt_reorg = make_stmt(&std_pol.vk_hash_hex, 0x30, 0x31, 102, "carol.sandbox", 75_000_000);
    let tag_reorg = stmt_reorg.compute_btc_anchor_tag(native_keccak256).unwrap();
    let tx_reorg = build_tlnear01_anchor_tx(&tag_reorg, 0x33);
    let cb105a = build_coinbase_tx(105, 0xa5);
    let (mr105a, branch_reorg) = compute_merkle_root_and_branch(
        &[txid_le_of_raw_tx(&cb105a), txid_le_of_raw_tx(&tx_reorg)],
        1,
    );
    let h105a = mine_btc_header(
        "main_105a_will_orphan",
        105,
        &h104a.block_hash_hex,
        mr105a,
        base_time + 3000,
        BTC_REGTEST_BITS,
    );
    let parsed_reorg = verify_tlnear01_transaction_with(&tx_reorg, &tag_reorg, native_sha256).unwrap();
    stmt_reorg.btc_block_hash_hex = h105a.block_hash_hex.clone();
    stmt_reorg.btc_height = 105;
    stmt_reorg.btc_txid_hex = parsed_reorg.txid_hex.clone();

    let cb106a = build_coinbase_tx(106, 0xa6);
    let (mr106a, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb106a)], 0);
    let h106a = mine_btc_header(
        "main_106a_will_orphan",
        106,
        &h105a.block_hash_hex,
        mr106a,
        base_time + 3600,
        BTC_REGTEST_BITS,
    );
    let cb107a = build_coinbase_tx(107, 0xa7);
    let (mr107a, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb107a)], 0);
    let h107a = mine_btc_header(
        "main_107a_will_orphan",
        107,
        &h106a.block_hash_hex,
        mr107a,
        base_time + 4200,
        BTC_REGTEST_BITS,
    );

    // (4) Competing heavier fork B from 104a: 105b, 106b, 107b, 108b (4 blocks > 3 blocks -> triggers reorg!)
    // Includes post-reorg canonical withdrawal in 105b for carol.sandbox (75 mUSDC, nonce 103)
    let mut stmt_post = make_stmt(&std_pol.vk_hash_hex, 0x30, 0x32, 103, "carol.sandbox", 75_000_000);
    let tag_post = stmt_post.compute_btc_anchor_tag(native_keccak256).unwrap();
    let tx_post = build_tlnear01_anchor_tx(&tag_post, 0x34);
    let cb105b = build_coinbase_tx(105, 0xb5);
    let (mr105b, branch_post) = compute_merkle_root_and_branch(
        &[txid_le_of_raw_tx(&cb105b), txid_le_of_raw_tx(&tx_post)],
        1,
    );
    let h105b = mine_btc_header(
        "fork_105b_canonical",
        105,
        &h104a.block_hash_hex,
        mr105b,
        base_time + 3100,
        BTC_REGTEST_BITS,
    );
    let parsed_post = verify_tlnear01_transaction_with(&tx_post, &tag_post, native_sha256).unwrap();
    stmt_post.btc_block_hash_hex = h105b.block_hash_hex.clone();
    stmt_post.btc_height = 105;
    stmt_post.btc_txid_hex = parsed_post.txid_hex.clone();

    let cb106b = build_coinbase_tx(106, 0xb6);
    let (mr106b, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb106b)], 0);
    let h106b = mine_btc_header(
        "fork_106b_canonical",
        106,
        &h105b.block_hash_hex,
        mr106b,
        base_time + 3700,
        BTC_REGTEST_BITS,
    );
    let cb107b = build_coinbase_tx(107, 0xb7);
    let (mr107b, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb107b)], 0);
    let h107b = mine_btc_header(
        "fork_107b_canonical",
        107,
        &h106b.block_hash_hex,
        mr107b,
        base_time + 4300,
        BTC_REGTEST_BITS,
    );
    let cb108b = build_coinbase_tx(108, 0xb8);
    let (mr108b, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb108b)], 0);
    let h108b = mine_btc_header(
        "fork_108b_canonical",
        108,
        &h107b.block_hash_hex,
        mr108b,
        base_time + 4900,
        BTC_REGTEST_BITS,
    );

    // Self-check BTC light client transitions & reorg natively before generating WHIR proofs
    let mut lc = BtcLightClient::from_trusted_anchor_header_with(
        BtcNetwork::Regtest,
        3,
        100,
        &hex::decode(&h100.raw_header_hex).unwrap(),
        native_sha256,
    )
    .unwrap();
    for h in [&h101a, &h102a, &h103a, &h104a, &h105a, &h106a, &h107a] {
        lc.submit_header_with(&hex::decode(&h.raw_header_hex).unwrap(), native_sha256)
            .unwrap();
    }
    lc.verify_tx_inclusion_with(
        &tx_std,
        &h101a.block_hash_hex,
        101,
        1,
        &branch_std,
        &tag_std,
        native_sha256,
    )
    .unwrap();
    lc.verify_tx_inclusion_with(
        &tx_zk,
        &h102a.block_hash_hex,
        102,
        1,
        &branch_zk,
        &tag_zk,
        native_sha256,
    )
    .unwrap();
    lc.verify_tx_inclusion_with(
        &tx_reorg,
        &h105a.block_hash_hex,
        105,
        1,
        &branch_reorg,
        &tag_reorg,
        native_sha256,
    )
    .unwrap();
    // 64-byte stripped tx MUST fail!
    assert!(lc
        .verify_tx_inclusion_with(
            &tx_64b,
            &h101a.block_hash_hex,
            101,
            2,
            &branch_64b,
            &tag_std,
            native_sha256,
        )
        .is_err());
    // Trigger reorg to heavier fork B
    for h in [&h105b, &h106b, &h107b, &h108b] {
        lc.submit_header_with(&hex::decode(&h.raw_header_hex).unwrap(), native_sha256)
            .unwrap();
    }
    assert_eq!(lc.tip_hash_hex, h108b.block_hash_hex);
    assert!(
        lc.verify_tx_inclusion_with(
            &tx_reorg,
            &h105a.block_hash_hex,
            105,
            1,
            &branch_reorg,
            &tag_reorg,
            native_sha256,
        )
        .is_err(),
        "reorged block 105a must be rejected!"
    );
    lc.verify_tx_inclusion_with(
        &tx_post,
        &h105b.block_hash_hex,
        105,
        1,
        &branch_post,
        &tag_post,
        native_sha256,
    )
    .unwrap();

    // Generate REAL Keccak-WHIR proofs binding each WithdrawalStatement's payout_commitment!
    let make_vault_withdrawal = |label: &str,
                                 pol: &PolicyFixture,
                                 pol_path: &Path,
                                 lf_path: &Path,
                                 state_path: &Path,
                                 stmt: WithdrawalStatement,
                                 raw_tx: &[u8],
                                 tx_index: u32,
                                 branch: &[[u8; 32]]|
     -> VaultWithdrawalFixture {
        let payout_comm = stmt.compute_payout_commitment(native_keccak256).unwrap();
        let nullifier = stmt.compute_global_nullifier(native_keccak256).unwrap();
        let anchor_tag = stmt.compute_btc_anchor_tag(native_keccak256).unwrap();
        let pi_in = PublicInputsJson {
            version: 1,
            slot_id: 1,
            chain_id: stmt.chain_id.clone(),
            vault_id: stmt.tl_vault_id_hex.clone(),
            nonce: stmt.tl_nonce,
            vk_hash: None,
            payouts: None,
            payout_commitment: Some(hex::encode(payout_comm)),
            claimed_eval: None,
        };
        let (pi_rel, proof_rel, pi_path, proof_path, _) = prove_with_upstream(
            &prover_bin,
            &work_dir,
            &out_dir,
            &format!("vault_{label}"),
            pol_path,
            lf_path,
            state_path,
            &pi_in,
        );
        let policy_json: PolicyJson =
            serde_json::from_str(&fs::read_to_string(pol_path).unwrap()).unwrap();
        let compact_lf = fs::read(out_dir.join(&pol.compact_lf_file)).unwrap();
        let pi_json: PublicInputsJson =
            serde_json::from_str(&fs::read_to_string(&pi_path).unwrap()).unwrap();
        let proof_bytes = fs::read(&proof_path).unwrap();
        let (ok, err, med_ms, _) =
            measure_extracted_verify(&policy_json, &compact_lf, &pi_json, &proof_bytes);
        assert!(ok, "vault proof {label} failed verify: {err:?}");
        VaultWithdrawalFixture {
            label: label.to_owned(),
            mode: pol.mode.clone(),
            policy_id: pol.policy_id.clone(),
            statement: stmt,
            payout_commitment_hex: hex::encode(payout_comm),
            global_nullifier_hex: hex::encode(nullifier),
            btc_anchor_tag_hex: hex::encode(anchor_tag),
            raw_btc_tx_hex: hex::encode(raw_tx),
            tx_index,
            merkle_branch_le_hex: branch.iter().map(hex::encode).collect(),
            public_inputs_json_file: pi_rel,
            proof_file: proof_rel,
            proof_bytes_len: proof_bytes.len(),
            native_verify_median_ms: med_ms,
        }
    };

    let valid_standard_withdrawal = make_vault_withdrawal(
        "std_alice_250usdc",
        &std_pol,
        &std_pol_path,
        &std_lf_path,
        &std_state_path,
        stmt_std,
        &tx_std,
        1,
        &branch_std,
    );
    let valid_zk_withdrawal = make_vault_withdrawal(
        "zk_bob_125usdc",
        &zk_pol,
        &zk_pol_path,
        &zk_lf_path,
        &zk_state_path,
        stmt_zk,
        &tx_zk,
        1,
        &branch_zk,
    );
    let reorg_orphaned_withdrawal = make_vault_withdrawal(
        "std_carol_reorg_orphaned",
        &std_pol,
        &std_pol_path,
        &std_lf_path,
        &std_state_path,
        stmt_reorg,
        &tx_reorg,
        1,
        &branch_reorg,
    );
    let post_reorg_canonical_withdrawal = make_vault_withdrawal(
        "std_carol_post_reorg_canonical",
        &std_pol,
        &std_pol_path,
        &std_lf_path,
        &std_state_path,
        stmt_post,
        &tx_post,
        1,
        &branch_post,
    );

    let vault_suite = VaultSuiteFixture {
        network: "regtest".to_owned(),
        min_confirmations: 3,
        anchor_header: h100,
        mainchain_headers_initial: vec![h101a.clone(), h102a, h103a, h104a, h105a, h106a, h107a],
        reorg_fork_headers: vec![h105b, h106b, h107b, h108b],
        valid_standard_withdrawal,
        valid_zk_withdrawal,
        reorg_orphaned_withdrawal,
        post_reorg_canonical_withdrawal,
        stripped_64b_tx_hex: hex::encode(&tx_64b),
        stripped_64b_block_hash_hex: h101a.block_hash_hex,
        stripped_64b_height: 101,
        stripped_64b_tx_index: 2,
        stripped_64b_merkle_branch_le_hex: branch_64b.iter().map(hex::encode).collect(),
    };

    let manifest = FixtureManifest {
        schema_version: "near-whir-01/fixtures/v1".to_owned(),
        pins: PinMetadata {
            qproofvm_sad04_commit: "57277c397c2ad71971cdeac9e190f804ff9812f3".to_owned(),
            worldfnd_whir_commit: "933192ec2f24bff41a6fd7712e367e98137c324a".to_owned(),
            hash_primitive: "Keccak".to_owned(),
            decoding_regime: "Johnson".to_owned(),
            security_bits: 128,
            pow_bits: SLOT01_DEFAULT_POW_BITS,
            starting_rate: SLOT01_DEFAULT_RATE,
            folds: [4, 4],
            rate_schedule: "Stepping".to_owned(),
        },
        policies,
        parity_cases,
        scaling_cases,
        vault_suite,
    };

    let manifest_path = out_dir.join("manifest.json");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    println!(
        "[fixture-gen] DONE! Wrote {} ({} policies, {} parity cases, {} scaling cases, 4 vault withdrawals).",
        manifest_path.display(),
        manifest.policies.len(),
        manifest.parity_cases.len(),
        manifest.scaling_cases.len()
    );
}
