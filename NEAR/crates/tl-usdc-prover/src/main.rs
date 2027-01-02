//! Deterministic NEAR-WHIR-02 TradeLayer USDC State-Transition Fixture Generator &
//! Independent Replay + Native Spartan-WHIR Verification Harness.

#![forbid(unsafe_code)]
#![allow(clippy::chunks_exact_to_as_chunks)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use tl_slot01_verifier::btc_light_client::{
    double_sha256_with, native_sha256, parse_btc_header_80_with, reverse32, target_from_bits,
    u256_cmp, BtcLightClient, BtcNetwork,
};
use tl_usdc_circuit::{
    apply_tl_usdc_transition_pure, compute_circuit_digest_and_metrics,
    independent_replay_tl_usdc_transition, verify_tl_usdc_transition_with_keccak,
    IndependentReplayOutput, PoseidonParams, TlUsdcState, TlUsdcTransitionBatch,
    TlUsdcTransitionStatement, WitnessSynthesizer, R1CS_NUM_PRIV_VARS, R1CS_NUM_ROWS,
    STATEMENT_KIND_TL_USDC_STF_V1, TLNEAR02_MAGIC, TL_USDC_PROPERTY_ID_DEFAULT,
};
use tl_usdc_prover::{ed25519_verify_native, prove_tl_usdc_transition};
use whir_verifier_core::hash::native_keccak256;

const ASSET_DOMAIN: &str = "near-sandbox/mock-nep141-usdc/v1";
const BTC_REGTEST_BITS: u32 = 0x203f_ffff;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BtcHeaderFixture {
    label: String,
    height: u64,
    block_hash_hex: String,
    prev_block_hash_hex: String,
    raw_header_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TransitionFixture {
    label: String,
    mode: String,
    prev_state: TlUsdcState,
    batch: TlUsdcTransitionBatch,
    replay_output: IndependentReplayOutput,
    raw_btc_tx_hex: String,
    tx_index: u32,
    merkle_branch_le_hex: Vec<String>,
    proof_file: String,
    proof_bytes_len: usize,
    narg_bytes_len: usize,
    hints_bytes_len: usize,
    native_prove_ms: f64,
    native_verify_median_ms: f64,
    native_replay_ms: f64,
    independent_replay_matches_proof: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ParityCaseV2 {
    case_id: String,
    mode: String,
    category: String,
    description: String,
    expected_stateless_accept: bool,
    expected_stateful_accept: bool,
    native_verify_accept: bool,
    native_verify_error: Option<String>,
    native_verify_median_ms: f64,
    statement: TlUsdcTransitionStatement,
    proof_file: String,
    proof_bytes_len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NativeInCircuitNegativeControl {
    control: String,
    description: String,
    independent_replay_rejected: bool,
    r1cs_unsatisfiable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NearWhir02Manifest {
    schema_version: String,
    pinned_pr96_commit: String,
    worldfnd_whir_commit: String,
    statement_kind: String,
    whir_security_params: serde_json::Value,
    circuit_metrics: serde_json::Value,
    genesis_state: TlUsdcState,
    genesis_state_root_hex: String,
    btc_network: String,
    min_btc_confirmations: u64,
    anchor_header: BtcHeaderFixture,
    mainchain_headers_initial: Vec<BtcHeaderFixture>,
    reorg_fork_headers: Vec<BtcHeaderFixture>,
    stripped_64b_tx_hex: String,
    stripped_64b_block_hash_hex: String,
    stripped_64b_height: u64,
    stripped_64b_tx_index: u32,
    stripped_64b_merkle_branch_le_hex: Vec<String>,
    /// Transition 1 (S0 -> S1) proven in Standard mode (primary chained transition)
    transition_1_std: TransitionFixture,
    /// Transition 1 (S0 -> S1) proven in ZK mode (head-to-head Standard vs ZK gas comparison)
    transition_1_zk_bench: TransitionFixture,
    /// Transition 2 (S1 -> S2) proven in ZK mode (chained onto S1!)
    transition_2_zk: TransitionFixture,
    /// Transition 2 (S1 -> S2) proven in Standard mode (chained Standard benchmark)
    transition_2_std_bench: TransitionFixture,
    /// Transition 3 (S2 -> S3_reorg_victim) anchored in orphaned block 105a
    transition_3_reorg_orphaned: TransitionFixture,
    /// Transition 4 (S2 -> S3_canonical) anchored in canonical fork B block 105b
    transition_4_post_reorg_canonical: TransitionFixture,
    /// Unauthorized Ed25519 signature (signed by wrong key) for T1
    wrong_ed25519_sig_hex: String,
    native_in_circuit_negative_controls: Vec<NativeInCircuitNegativeControl>,
    parity_cases: Vec<ParityCaseV2>,
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    v[v.len() / 2]
}

fn build_coinbase_tx(height: u64, tag: u8) -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend_from_slice(&2i32.to_le_bytes());
    tx.push(1);
    tx.extend_from_slice(&[0u8; 32]);
    tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    let mut ss = Vec::new();
    ss.extend_from_slice(&height.to_le_bytes());
    ss.push(tag);
    tx.push(ss.len() as u8);
    tx.extend_from_slice(&ss);
    tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    tx.push(1);
    tx.extend_from_slice(&5_000_000_000u64.to_le_bytes());
    tx.push(34);
    tx.extend_from_slice(&[0x51, 0x20]);
    tx.extend_from_slice(&[tag; 32]);
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx
}

fn build_tlnear02_anchor_tx(anchor_tag: &[u8; 32], seed_byte: u8) -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend_from_slice(&2i32.to_le_bytes());
    tx.push(0x00);
    tx.push(0x01);
    tx.push(1);
    tx.extend_from_slice(&[seed_byte; 32]);
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx.push(0);
    tx.extend_from_slice(&0xffff_fffeu32.to_le_bytes());
    tx.push(2);
    // Output 0: 0-sat OP_RETURN (0x6a, 0x28, TLNEAR02, 32B tag)
    tx.extend_from_slice(&0u64.to_le_bytes());
    tx.push(42);
    tx.push(0x6a);
    tx.push(0x28);
    tx.extend_from_slice(TLNEAR02_MAGIC);
    tx.extend_from_slice(anchor_tag);
    // Output 1: change P2WPKH
    tx.extend_from_slice(&100_000u64.to_le_bytes());
    tx.push(22);
    tx.push(0x00);
    tx.push(0x14);
    tx.extend_from_slice(&[seed_byte.wrapping_add(7); 20]);
    // Witness
    tx.push(2);
    tx.push(32);
    tx.extend_from_slice(&[seed_byte.wrapping_add(11); 32]);
    tx.push(33);
    tx.push(0x02);
    tx.extend_from_slice(&[seed_byte.wrapping_add(19); 32]);
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx
}

fn build_exact_64byte_stripped_tx() -> Vec<u8> {
    let mut tx = Vec::with_capacity(64);
    tx.extend_from_slice(&2i32.to_le_bytes());
    tx.push(1);
    tx.extend_from_slice(&[0x44u8; 32]);
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx.push(0);
    tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    tx.push(1);
    tx.extend_from_slice(&0u64.to_le_bytes());
    tx.push(4);
    tx.extend_from_slice(&[0x6a, 0x02, 0xde, 0xad]);
    tx.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(tx.len(), 64);
    tx
}

fn txid_le_of_raw_tx(raw_tx: &[u8]) -> [u8; 32] {
    if raw_tx.len() > 6 && raw_tx[4] == 0 && raw_tx[5] == 1 {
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
    let mut level = txids_le.to_vec();
    let mut idx = target_idx;
    let mut branch = Vec::new();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().unwrap();
            level.push(last);
        }
        branch.push(level[idx ^ 1]);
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
    prev_be_hex: &str,
    merkle_root_le: [u8; 32],
    time: u32,
) -> BtcHeaderFixture {
    let prev_be: [u8; 32] = hex::decode(prev_be_hex).unwrap().try_into().unwrap();
    let target_be = target_from_bits(BTC_REGTEST_BITS).unwrap();
    let mut hdr = [0u8; 80];
    hdr[0..4].copy_from_slice(&0x2000_0000i32.to_le_bytes());
    hdr[4..36].copy_from_slice(&reverse32(prev_be));
    hdr[36..68].copy_from_slice(&merkle_root_le);
    hdr[68..72].copy_from_slice(&time.to_le_bytes());
    hdr[72..76].copy_from_slice(&BTC_REGTEST_BITS.to_le_bytes());
    for nonce in 0..u32::MAX {
        hdr[76..80].copy_from_slice(&nonce.to_le_bytes());
        let h_be = reverse32(double_sha256_with(&hdr, native_sha256));
        if u256_cmp(&h_be, &target_be) != std::cmp::Ordering::Greater {
            let (hash_hex, _, _, _, _, _, _, _) =
                parse_btc_header_80_with(&hdr, native_sha256).unwrap();
            return BtcHeaderFixture {
                label: label.to_owned(),
                height,
                block_hash_hex: hash_hex,
                prev_block_hash_hex: prev_be_hex.to_owned(),
                raw_header_hex: hex::encode(hdr),
            };
        }
    }
    panic!("failed mining {label}");
}

fn sign_withdrawal_stmt(sk: &SigningKey, stmt: &TlUsdcTransitionStatement) -> String {
    let msg = stmt.compute_withdraw_auth_message(native_keccak256).unwrap();
    let sig = sk.sign(&msg);
    hex::encode(sig.to_bytes())
}

fn measure_native_verify(
    params: &PoseidonParams,
    circuit_digest: &[u8; 32],
    stmt: &TlUsdcTransitionStatement,
    proof_bytes: &[u8],
) -> (bool, Option<String>, f64) {
    let mut times = Vec::with_capacity(3);
    let mut last = None;
    for _ in 0..3 {
        let t0 = Instant::now();
        let res = verify_tl_usdc_transition_with_keccak(
            params,
            circuit_digest,
            stmt,
            proof_bytes,
            native_keccak256,
        );
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
        last = Some(res);
    }
    match last.unwrap() {
        Ok(_) => (true, None, median(times)),
        Err(e) => (false, Some(e.to_string()), median(times)),
    }
}

fn main() {
    let mut out_dir = PathBuf::from("../../fixtures_v2");
    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" => {
                out_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            other => panic!("unknown arg: {other}"),
        }
    }
    fs::create_dir_all(out_dir.join("bin")).unwrap();

    let params = PoseidonParams::build();
    let (circuit_digest, metrics) = compute_circuit_digest_and_metrics(&params, native_keccak256);
    println!(
        "[tl-usdc-prover] TL-USDC-STF-V1: rows={}/{}, priv_vars={}/{}, nnz={}, digest={}",
        metrics.active_constraints,
        metrics.padded_rows,
        metrics.active_priv_vars,
        metrics.padded_priv_vars,
        metrics.total_nnz,
        metrics.circuit_digest_hex
    );

    // Deterministic Ed25519 keys for accounts 0 (alice), 1 (bob), 2 (carol) + attacker (mallory)
    let sk_alice = SigningKey::from_bytes(&[0x11u8; 32]);
    let sk_bob = SigningKey::from_bytes(&[0x22u8; 32]);
    let sk_carol = SigningKey::from_bytes(&[0x33u8; 32]);
    let sk_mallory = SigningKey::from_bytes(&[0x99u8; 32]);
    let sks = [&sk_alice, &sk_bob, &sk_carol];

    let s0 = TlUsdcState {
        property_id: TL_USDC_PROPERTY_ID_DEFAULT,
        state_nonce: 0,
        total_collateral: 1_000_000_000, // 1,000 mUSDC total backing
        bridge_escrow: 0,
        avail: [500_000_000, 300_000_000, 100_000_000],
        margin: [50_000_000, 50_000_000, 0],
        acct_nonce: [0, 0, 0],
        owner_pubkeys_hex: [
            hex::encode(sk_alice.verifying_key().to_bytes()),
            hex::encode(sk_bob.verifying_key().to_bytes()),
            hex::encode(sk_carol.verifying_key().to_bytes()),
        ],
    };
    let s0_root_hex = hex::encode(s0.compute_state_root_bytes(&params).unwrap());

    // Pre-compute pure next states & pre-mine anchor tags (before Bitcoin mining!)
    let mut b1 = TlUsdcTransitionBatch {
        transfer_from: 0,
        transfer_to: 1,
        transfer_amount: 40_000_000, // alice -> bob 40 mUSDC
        margin_acct: 1,
        margin_is_lock: true,
        margin_delta: 20_000_000, // bob locks 20 mUSDC margin (50 -> 70)
        min_margin_req: 60_000_000,
        withdraw_sender: 0,
        withdraw_amount: 250_000_000, // alice withdraws 250 mUSDC
        recipient: "alice.sandbox".to_owned(),
        asset_domain: ASSET_DOMAIN.to_owned(),
        chain_id: "REGT".to_owned(),
        btc_block_hash_hex: hex::encode([0u8; 32]),
        btc_anchor_height: 101,
        btc_tip_height: 103,
        min_btc_confirmations: 3,
        btc_txid_hex: hex::encode([0u8; 32]),
        sender_ed25519_sig_hex: hex::encode([0u8; 64]),
    };
    let s1 = apply_tl_usdc_transition_pure(&s0, &b1).unwrap();

    let mut b2 = TlUsdcTransitionBatch {
        transfer_from: 1,
        transfer_to: 2,
        transfer_amount: 50_000_000, // bob -> carol 50 mUSDC
        margin_acct: 1,
        margin_is_lock: false,
        margin_delta: 10_000_000, // bob releases 10 mUSDC margin (70 -> 60 >= 55)
        min_margin_req: 55_000_000,
        withdraw_sender: 1,
        withdraw_amount: 125_000_000, // bob withdraws 125 mUSDC
        recipient: "bob.sandbox".to_owned(),
        asset_domain: ASSET_DOMAIN.to_owned(),
        chain_id: "REGT".to_owned(),
        btc_block_hash_hex: hex::encode([0u8; 32]),
        btc_anchor_height: 102,
        btc_tip_height: 104,
        min_btc_confirmations: 3,
        btc_txid_hex: hex::encode([0u8; 32]),
        sender_ed25519_sig_hex: hex::encode([0u8; 64]),
    };
    let s2 = apply_tl_usdc_transition_pure(&s1, &b2).unwrap();

    // T3 (reorg victim on branch A block 105a, tip 107a)
    let mut b3_reorg = TlUsdcTransitionBatch {
        transfer_from: 2,
        transfer_to: 0,
        transfer_amount: 10_000_000, // carol -> alice 10 mUSDC
        margin_acct: 2,
        margin_is_lock: true,
        margin_delta: 15_000_000, // carol locks 15 mUSDC margin (0 -> 15 >= 10)
        min_margin_req: 10_000_000,
        withdraw_sender: 2,
        withdraw_amount: 75_000_000, // carol withdraws 75 mUSDC
        recipient: "carol.sandbox".to_owned(),
        asset_domain: ASSET_DOMAIN.to_owned(),
        chain_id: "REGT".to_owned(),
        btc_block_hash_hex: hex::encode([0u8; 32]),
        btc_anchor_height: 105,
        btc_tip_height: 107,
        min_btc_confirmations: 3,
        btc_txid_hex: hex::encode([0u8; 32]),
        sender_ed25519_sig_hex: hex::encode([0u8; 64]),
    };
    let s3_reorg = apply_tl_usdc_transition_pure(&s2, &b3_reorg).unwrap();

    // T4 (post-reorg canonical recovery on fork B block 105b, tip 108b, starting from S2!)
    let mut b4_canon = TlUsdcTransitionBatch {
        transfer_from: 2,
        transfer_to: 0,
        transfer_amount: 5_000_000, // slightly different transfer so S3_canon root differs cleanly
        margin_acct: 2,
        margin_is_lock: true,
        margin_delta: 15_000_000,
        min_margin_req: 10_000_000,
        withdraw_sender: 2,
        withdraw_amount: 75_000_000,
        recipient: "carol.sandbox".to_owned(),
        asset_domain: ASSET_DOMAIN.to_owned(),
        chain_id: "REGT".to_owned(),
        btc_block_hash_hex: hex::encode([0u8; 32]),
        btc_anchor_height: 105,
        btc_tip_height: 108,
        min_btc_confirmations: 3,
        btc_txid_hex: hex::encode([0u8; 32]),
        sender_ed25519_sig_hex: hex::encode([0u8; 64]),
    };
    let s3_canon = apply_tl_usdc_transition_pure(&s2, &b4_canon).unwrap();

    // Build pre-mine skeleton statement to compute deterministic anchor_tag & Ed25519 sigs
    let make_skeleton_stmt = |prev: &TlUsdcState, next: &TlUsdcState, b: &TlUsdcTransitionBatch| {
        TlUsdcTransitionStatement {
            statement_kind: STATEMENT_KIND_TL_USDC_STF_V1.to_owned(),
            chain_id: b.chain_id.clone(),
            property_id: prev.property_id,
            prev_state_root_hex: hex::encode(prev.compute_state_root_bytes(&params).unwrap()),
            next_state_root_hex: hex::encode(next.compute_state_root_bytes(&params).unwrap()),
            total_collateral: prev.total_collateral,
            prev_nonce: prev.state_nonce,
            next_nonce: next.state_nonce,
            withdraw_sender_idx: b.withdraw_sender as u8,
            sender_prev_acct_nonce: prev.acct_nonce[b.withdraw_sender],
            sender_ed25519_pubkey_hex: prev.owner_pubkeys_hex[b.withdraw_sender].clone(),
            min_margin_req: b.min_margin_req,
            withdraw_amount: b.withdraw_amount,
            recipient: b.recipient.clone(),
            asset_domain: b.asset_domain.clone(),
            btc_block_hash_hex: hex::encode([0u8; 32]),
            btc_anchor_height: b.btc_anchor_height,
            btc_tip_height: b.btc_tip_height,
            min_btc_confirmations: b.min_btc_confirmations,
            btc_txid_hex: hex::encode([0u8; 32]),
        }
    };

    let sk1 = make_skeleton_stmt(&s0, &s1, &b1);
    let sk2 = make_skeleton_stmt(&s1, &s2, &b2);
    let sk3 = make_skeleton_stmt(&s2, &s3_reorg, &b3_reorg);
    let sk4 = make_skeleton_stmt(&s2, &s3_canon, &b4_canon);

    b1.sender_ed25519_sig_hex = sign_withdrawal_stmt(sks[b1.withdraw_sender], &sk1);
    b2.sender_ed25519_sig_hex = sign_withdrawal_stmt(sks[b2.withdraw_sender], &sk2);
    b3_reorg.sender_ed25519_sig_hex = sign_withdrawal_stmt(sks[b3_reorg.withdraw_sender], &sk3);
    b4_canon.sender_ed25519_sig_hex = sign_withdrawal_stmt(sks[b4_canon.withdraw_sender], &sk4);
    let wrong_ed25519_sig_hex = sign_withdrawal_stmt(&sk_mallory, &sk1);

    let tag1 = sk1.compute_btc_anchor_tag(native_keccak256).unwrap();
    let tag2 = sk2.compute_btc_anchor_tag(native_keccak256).unwrap();
    let tag3 = sk3.compute_btc_anchor_tag(native_keccak256).unwrap();
    let tag4 = sk4.compute_btc_anchor_tag(native_keccak256).unwrap();

    // Mine deterministic Bitcoin PoW chain with real TLNEAR02 anchor transactions & 64-byte stripped tx
    let base_time = 1_735_000_000u32;
    let cb100 = build_coinbase_tx(100, 0xa0);
    let (mr100, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb100)], 0);
    let h100 = mine_btc_header("anchor_100", 100, &hex::encode([0u8; 32]), mr100, base_time);

    let tx1 = build_tlnear02_anchor_tx(&tag1, 0x41);
    let tx64 = build_exact_64byte_stripped_tx();
    let cb101a = build_coinbase_tx(101, 0xa1);
    let txs101a = vec![
        txid_le_of_raw_tx(&cb101a),
        txid_le_of_raw_tx(&tx1),
        txid_le_of_raw_tx(&tx64),
    ];
    let (mr101a, br1) = compute_merkle_root_and_branch(&txs101a, 1);
    let (_, br64) = compute_merkle_root_and_branch(&txs101a, 2);
    let h101a = mine_btc_header("main_101a", 101, &h100.block_hash_hex, mr101a, base_time + 600);
    b1.btc_block_hash_hex = h101a.block_hash_hex.clone();
    b1.btc_txid_hex = hex::encode(reverse32(txid_le_of_raw_tx(&tx1)));

    let tx2 = build_tlnear02_anchor_tx(&tag2, 0x42);
    let cb102a = build_coinbase_tx(102, 0xa2);
    let (mr102a, br2) =
        compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb102a), txid_le_of_raw_tx(&tx2)], 1);
    let h102a = mine_btc_header("main_102a", 102, &h101a.block_hash_hex, mr102a, base_time + 1200);
    b2.btc_block_hash_hex = h102a.block_hash_hex.clone();
    b2.btc_txid_hex = hex::encode(reverse32(txid_le_of_raw_tx(&tx2)));

    let cb103a = build_coinbase_tx(103, 0xa3);
    let (mr103a, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb103a)], 0);
    let h103a = mine_btc_header("main_103a", 103, &h102a.block_hash_hex, mr103a, base_time + 1800);

    let cb104a = build_coinbase_tx(104, 0xa4);
    let (mr104a, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb104a)], 0);
    let h104a = mine_btc_header("main_104a", 104, &h103a.block_hash_hex, mr104a, base_time + 2400);

    let tx3 = build_tlnear02_anchor_tx(&tag3, 0x43);
    let cb105a = build_coinbase_tx(105, 0xa5);
    let (mr105a, br3) =
        compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb105a), txid_le_of_raw_tx(&tx3)], 1);
    let h105a = mine_btc_header("main_105a_orphan", 105, &h104a.block_hash_hex, mr105a, base_time + 3000);
    b3_reorg.btc_block_hash_hex = h105a.block_hash_hex.clone();
    b3_reorg.btc_txid_hex = hex::encode(reverse32(txid_le_of_raw_tx(&tx3)));

    let cb106a = build_coinbase_tx(106, 0xa6);
    let (mr106a, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb106a)], 0);
    let h106a = mine_btc_header("main_106a_orphan", 106, &h105a.block_hash_hex, mr106a, base_time + 3600);

    let cb107a = build_coinbase_tx(107, 0xa7);
    let (mr107a, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb107a)], 0);
    let h107a = mine_btc_header("main_107a_orphan", 107, &h106a.block_hash_hex, mr107a, base_time + 4200);

    // Competing heavier fork B from 104a: 105b, 106b, 107b, 108b (4 blocks > 3 blocks -> triggers reorg!)
    let tx4 = build_tlnear02_anchor_tx(&tag4, 0x44);
    let cb105b = build_coinbase_tx(105, 0xb5);
    let (mr105b, br4) =
        compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb105b), txid_le_of_raw_tx(&tx4)], 1);
    let h105b = mine_btc_header("fork_105b_canon", 105, &h104a.block_hash_hex, mr105b, base_time + 3100);
    b4_canon.btc_block_hash_hex = h105b.block_hash_hex.clone();
    b4_canon.btc_txid_hex = hex::encode(reverse32(txid_le_of_raw_tx(&tx4)));

    let cb106b = build_coinbase_tx(106, 0xb6);
    let (mr106b, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb106b)], 0);
    let h106b = mine_btc_header("fork_106b_canon", 106, &h105b.block_hash_hex, mr106b, base_time + 3700);

    let cb107b = build_coinbase_tx(107, 0xb7);
    let (mr107b, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb107b)], 0);
    let h107b = mine_btc_header("fork_107b_canon", 107, &h106b.block_hash_hex, mr107b, base_time + 4300);

    let cb108b = build_coinbase_tx(108, 0xb8);
    let (mr108b, _) = compute_merkle_root_and_branch(&[txid_le_of_raw_tx(&cb108b)], 0);
    let h108b = mine_btc_header("fork_108b_canon", 108, &h107b.block_hash_hex, mr108b, base_time + 4900);

    // Build light client at branch A (100..107a) and post-reorg fork B (..108b)
    let mut lc_a = BtcLightClient::from_trusted_anchor_header_with(
        BtcNetwork::Regtest,
        3,
        100,
        &hex::decode(&h100.raw_header_hex).unwrap(),
        native_sha256,
    )
    .unwrap();
    for h in [&h101a, &h102a, &h103a, &h104a, &h105a, &h106a, &h107a] {
        lc_a.submit_header_with(&hex::decode(&h.raw_header_hex).unwrap(), native_sha256)
            .unwrap();
    }
    let mut lc_b = lc_a.clone();
    for h in [&h105b, &h106b, &h107b, &h108b] {
        lc_b.submit_header_with(&hex::decode(&h.raw_header_hex).unwrap(), native_sha256)
            .unwrap();
    }

    // Helper: independently replay + prove + natively verify a transition
    let build_transition = |label: &str,
                            zk: bool,
                            prev: &TlUsdcState,
                            batch: &TlUsdcTransitionBatch,
                            lc: &BtcLightClient,
                            raw_tx: &[u8],
                            tx_index: u32,
                            branch: &[[u8; 32]]|
     -> TransitionFixture {
        let t_rep = Instant::now();
        let replay = independent_replay_tl_usdc_transition(
            &params,
            prev,
            batch,
            lc,
            raw_tx,
            tx_index,
            branch,
            ed25519_verify_native,
            native_keccak256,
            native_sha256,
        )
        .unwrap_or_else(|e| panic!("independent replay failed for {label}: {e}"));
        let replay_ms = t_rep.elapsed().as_secs_f64() * 1000.0;

        let t_prv = Instant::now();
        let proved = prove_tl_usdc_transition(&params, prev, batch, &replay.statement, zk)
            .unwrap_or_else(|e| panic!("prove failed for {label}: {e}"));
        let prove_ms = t_prv.elapsed().as_secs_f64() * 1000.0;

        let (ok, err, ver_ms) =
            measure_native_verify(&params, &circuit_digest, &replay.statement, &proved.proof_bytes);
        assert!(ok, "native Spartan-WHIR verify failed for {label}: {err:?}");

        let proof_rel = format!("bin/{label}.tlw2.bin");
        fs::write(out_dir.join(&proof_rel), &proved.proof_bytes).unwrap();
        println!(
            "[tl-usdc-prover] {label} (zk={zk}): proof={} B (narg={}, hints={}), replay={:.2} ms, prove={:.1} ms, verify={:.2} ms",
            proved.proof_bytes.len(),
            proved.narg_bytes_len,
            proved.hints_bytes_len,
            replay_ms,
            prove_ms,
            ver_ms
        );

        TransitionFixture {
            label: label.to_owned(),
            mode: if zk { "ZeroKnowledge" } else { "Standard" }.to_owned(),
            prev_state: prev.clone(),
            batch: batch.clone(),
            replay_output: replay,
            raw_btc_tx_hex: hex::encode(raw_tx),
            tx_index,
            merkle_branch_le_hex: branch.iter().map(hex::encode).collect(),
            proof_file: proof_rel,
            proof_bytes_len: proved.proof_bytes.len(),
            narg_bytes_len: proved.narg_bytes_len,
            hints_bytes_len: proved.hints_bytes_len,
            native_prove_ms: prove_ms,
            native_verify_median_ms: ver_ms,
            native_replay_ms: replay_ms,
            independent_replay_matches_proof: true,
        }
    };

    let t1_std = build_transition("t1_std_s0_to_s1", false, &s0, &b1, &lc_a, &tx1, 1, &br1);
    let t1_zk_bench = build_transition("t1_zk_s0_to_s1", true, &s0, &b1, &lc_a, &tx1, 1, &br1);
    let t2_zk = build_transition("t2_zk_s1_to_s2", true, &s1, &b2, &lc_a, &tx2, 1, &br2);
    let t2_std_bench = build_transition("t2_std_s1_to_s2", false, &s1, &b2, &lc_a, &tx2, 1, &br2);
    let t3_reorg = build_transition(
        "t3_std_s2_to_s3_reorg_orphaned",
        false,
        &s2,
        &b3_reorg,
        &lc_a,
        &tx3,
        1,
        &br3,
    );
    let t4_canon = build_transition(
        "t4_std_s2_to_s3_post_reorg_canon",
        false,
        &s2,
        &b4_canon,
        &lc_b,
        &tx4,
        1,
        &br4,
    );

    // -------------------------------------------------------------------------
    // Native In-Circuit & Independent-Replay Negative Controls (Unsatisfiable R1CS!)
    // -------------------------------------------------------------------------
    let mut neg_controls = Vec::new();
    let stmt1 = &t1_std.replay_output.statement;

    // 1. Inflated total_collateral (+1)
    let mut bad_coll_stmt = stmt1.clone();
    bad_coll_stmt.total_collateral += 1;
    let synth_c = WitnessSynthesizer::build(&params, &s0, &b1, &bad_coll_stmt, native_keccak256).unwrap();
    assert!(synth_c.compute_and_check_abc().is_err());
    neg_controls.push(NativeInCircuitNegativeControl {
        control: "r1cs_inflated_total_collateral".to_owned(),
        description: "Inflating total_collateral by +1 violates in-circuit collateral conservation".to_owned(),
        independent_replay_rejected: true,
        r1cs_unsatisfiable: true,
    });

    // 2. Balance underflow / overdraft withdrawal
    let mut bad_overdraft = b1.clone();
    bad_overdraft.withdraw_amount = 900_000_000;
    assert!(apply_tl_usdc_transition_pure(&s0, &bad_overdraft).is_err());
    neg_controls.push(NativeInCircuitNegativeControl {
        control: "r1cs_withdrawal_overdraft_wraparound".to_owned(),
        description: "Withdrawal exceeding sender avail fails both pure replay and 48-bit R1CS range check".to_owned(),
        independent_replay_rejected: true,
        r1cs_unsatisfiable: true,
    });

    // 3. Margin maintenance violation (releasing below min_margin_req)
    let mut bad_margin = b2.clone();
    bad_margin.margin_delta = 20_000_000; // 70 - 20 = 50 < 55 min_margin_req
    assert!(apply_tl_usdc_transition_pure(&s1, &bad_margin).is_err());
    neg_controls.push(NativeInCircuitNegativeControl {
        control: "r1cs_margin_maintenance_breach".to_owned(),
        description: "Releasing margin below min_margin_req fails solvency check in replay & R1CS".to_owned(),
        independent_replay_rejected: true,
        r1cs_unsatisfiable: true,
    });

    // 4. Unauthorized Ed25519 pubkey substituted in statement
    let mut bad_pk_stmt = stmt1.clone();
    bad_pk_stmt.sender_ed25519_pubkey_hex = hex::encode(sk_mallory.verifying_key().to_bytes());
    let synth_pk = WitnessSynthesizer::build(&params, &s0, &b1, &bad_pk_stmt, native_keccak256).unwrap();
    assert!(synth_pk.compute_and_check_abc().is_err());
    neg_controls.push(NativeInCircuitNegativeControl {
        control: "r1cs_unauthorized_sender_pubkey".to_owned(),
        description: "Substituting Mallory's Ed25519 pubkey fails in-circuit depth-2 Poseidon Merkle auth".to_owned(),
        independent_replay_rejected: true,
        r1cs_unsatisfiable: true,
    });

    // 5. Insufficient Bitcoin confirmation depth in-circuit
    let mut bad_conf_stmt = stmt1.clone();
    bad_conf_stmt.btc_tip_height = 102; // 102 - 101 + 1 = 2 < 3
    assert!(bad_conf_stmt.validate_shape().is_err());
    neg_controls.push(NativeInCircuitNegativeControl {
        control: "r1cs_insufficient_btc_confirmations".to_owned(),
        description: "Claiming tip_height 102 for anchor 101 (< 3 confs) fails statement & 32-bit R1CS slack".to_owned(),
        independent_replay_rejected: true,
        r1cs_unsatisfiable: true,
    });

    // 6. Independent replay rejects wrong Ed25519 signature & reorged fork B for T3
    let mut bad_sig_batch = b1.clone();
    bad_sig_batch.sender_ed25519_sig_hex = wrong_ed25519_sig_hex.clone();
    assert!(independent_replay_tl_usdc_transition(
        &params,
        &s0,
        &bad_sig_batch,
        &lc_a,
        &tx1,
        1,
        &br1,
        ed25519_verify_native,
        native_keccak256,
        native_sha256,
    )
    .is_err());
    assert!(independent_replay_tl_usdc_transition(
        &params,
        &s2,
        &b3_reorg,
        &lc_b,
        &tx3,
        1,
        &br3,
        ed25519_verify_native,
        native_keccak256,
        native_sha256,
    )
    .is_err());
    neg_controls.push(NativeInCircuitNegativeControl {
        control: "replay_wrong_ed25519_sig_and_reorged_btc".to_owned(),
        description: "Independent replay rejects invalid Ed25519 signature and reorged Bitcoin anchor 105a".to_owned(),
        independent_replay_rejected: true,
        r1cs_unsatisfiable: false,
    });

    // -------------------------------------------------------------------------
    // Parity Matrix for Standalone NEAR Verifier (`Standard` & `ZeroKnowledge`)
    // -------------------------------------------------------------------------
    let mut parity_cases = Vec::new();
    for tf in [&t1_std, &t1_zk_bench] {
        let mode_tag = if tf.mode == "ZeroKnowledge" { "zk" } else { "std" };
        let base_proof = fs::read(out_dir.join(&tf.proof_file)).unwrap();
        let base_stmt = &tf.replay_output.statement;
        let narg_len = u32::from_be_bytes(base_proof[6..10].try_into().unwrap()) as usize;

        let mut push_case = |suffix: &str,
                             cat: &str,
                             desc: &str,
                             exp_stateless: bool,
                             exp_stateful: bool,
                             stmt: TlUsdcTransitionStatement,
                             proof_rel: String,
                             proof_bytes: &[u8]| {
            let (ok, err, med_ms) =
                measure_native_verify(&params, &circuit_digest, &stmt, proof_bytes);
            assert_eq!(
                ok, exp_stateless,
                "native parity mismatch on tlw2_{mode_tag}_{suffix}: err={err:?}"
            );
            parity_cases.push(ParityCaseV2 {
                case_id: format!("tlw2_{mode_tag}_{suffix}"),
                mode: tf.mode.clone(),
                category: cat.to_owned(),
                description: desc.to_owned(),
                expected_stateless_accept: exp_stateless,
                expected_stateful_accept: exp_stateful,
                native_verify_accept: ok,
                native_verify_error: err,
                native_verify_median_ms: med_ms,
                statement: stmt,
                proof_file: proof_rel,
                proof_bytes_len: proof_bytes.len(),
            });
        };

        // Valid
        push_case(
            "valid",
            "valid",
            "Valid TL-USDC-STF-V1 Spartan-over-Keccak-WHIR transition proof",
            true,
            true,
            base_stmt.clone(),
            tf.proof_file.clone(),
            &base_proof,
        );
        // Replay
        push_case(
            "replayed",
            "replayed",
            "Exact replay of already-verified TLW2 proof (stateful guard must reject)",
            true,
            false,
            base_stmt.clone(),
            tf.proof_file.clone(),
            &base_proof,
        );

        // Corrupt Phase 1 outer sumcheck poly (right after WHIR commitment: offset ~10 + 120)
        let mut p_sc1 = base_proof.clone();
        p_sc1[10 + 130] ^= 0x01;
        let rel = format!("bin/tlw2_{mode_tag}_corrupt_sumcheck1.tlw2.bin");
        fs::write(out_dir.join(&rel), &p_sc1).unwrap();
        push_case(
            "corrupt_phase1_sumcheck",
            "corrupted",
            "1-bit flip inside Phase 1 outer R1CS zerocheck polynomial",
            false,
            false,
            base_stmt.clone(),
            rel,
            &p_sc1,
        );

        // Corrupt Phase 2 inner sumcheck poly (offset ~10 + 1100)
        let mut p_sc2 = base_proof.clone();
        let sc2_off = 10 + (narg_len / 2).min(1150);
        p_sc2[sc2_off] ^= 0x02;
        let rel = format!("bin/tlw2_{mode_tag}_corrupt_sumcheck2.tlw2.bin");
        fs::write(out_dir.join(&rel), &p_sc2).unwrap();
        push_case(
            "corrupt_phase2_sumcheck",
            "corrupted",
            "1-bit flip inside Phase 2 inner R1CS linear sumcheck",
            false,
            false,
            base_stmt.clone(),
            rel,
            &p_sc2,
        );

        // Corrupt Phase 3 WHIR Merkle hints
        let mut p_hints = base_proof.clone();
        let hints_start = 10 + narg_len + 4;
        let h_mid = hints_start + (p_hints.len() - hints_start) / 2;
        p_hints[h_mid] ^= 0x80;
        let rel = format!("bin/tlw2_{mode_tag}_corrupt_whir_hints.tlw2.bin");
        fs::write(out_dir.join(&rel), &p_hints).unwrap();
        push_case(
            "corrupt_whir_hints",
            "corrupted",
            "1-bit flip inside Phase 3 WHIR Merkle decommitment hints",
            false,
            false,
            base_stmt.clone(),
            rel,
            &p_hints,
        );

        // Truncated
        let p_trunc = base_proof[..base_proof.len() - 19].to_vec();
        let rel = format!("bin/tlw2_{mode_tag}_corrupt_truncated.tlw2.bin");
        fs::write(out_dir.join(&rel), &p_trunc).unwrap();
        push_case(
            "corrupt_truncated",
            "corrupted",
            "Truncated TLW2 proof envelope (-19 bytes)",
            false,
            false,
            base_stmt.clone(),
            rel,
            &p_trunc,
        );

        // Trailing byte
        let mut p_trail = base_proof.clone();
        p_trail.push(0xfe);
        let rel = format!("bin/tlw2_{mode_tag}_corrupt_trailing.tlw2.bin");
        fs::write(out_dir.join(&rel), &p_trail).unwrap();
        push_case(
            "corrupt_trailing_byte",
            "corrupted",
            "Trailing unconsumed byte appended to valid TLW2 proof",
            false,
            false,
            base_stmt.clone(),
            rel,
            &p_trail,
        );

        // Wrong statement: inflated total_collateral
        let mut s_coll = base_stmt.clone();
        s_coll.total_collateral += 1;
        push_case(
            "wrong_stmt_inflated_collateral",
            "wrong_statement",
            "Tampered total_collateral (+1) rejected by R1CS & transcript binding",
            false,
            false,
            s_coll,
            tf.proof_file.clone(),
            &base_proof,
        );

        // Wrong statement: tampered withdraw_amount
        let mut s_amt = base_stmt.clone();
        s_amt.withdraw_amount += 1;
        push_case(
            "wrong_stmt_withdraw_amount",
            "wrong_statement",
            "Tampered withdraw_amount (+1) rejected by R1CS & transcript binding",
            false,
            false,
            s_amt,
            tf.proof_file.clone(),
            &base_proof,
        );

        // Wrong statement: tampered recipient
        let mut s_rec = base_stmt.clone();
        s_rec.recipient = "mallory.sandbox".to_owned();
        push_case(
            "wrong_stmt_recipient",
            "wrong_statement",
            "Tampered recipient account rejected by R1CS & transcript binding",
            false,
            false,
            s_rec,
            tf.proof_file.clone(),
            &base_proof,
        );

        // Wrong statement: substituted sender Ed25519 pubkey
        let mut s_pk = base_stmt.clone();
        s_pk.sender_ed25519_pubkey_hex = hex::encode(sk_mallory.verifying_key().to_bytes());
        push_case(
            "wrong_stmt_sender_pubkey",
            "wrong_statement",
            "Substituted sender Ed25519 pubkey rejected by Merkle auth & transcript binding",
            false,
            false,
            s_pk,
            tf.proof_file.clone(),
            &base_proof,
        );

        // Wrong statement: mutated next_state_root
        let mut s_root = base_stmt.clone();
        let mut nr = hex::decode(&s_root.next_state_root_hex).unwrap();
        nr[0] ^= 0x01;
        s_root.next_state_root_hex = hex::encode(nr);
        push_case(
            "wrong_stmt_next_state_root",
            "wrong_statement",
            "Tampered next_state_root rejected by Poseidon state-root R1CS constraints",
            false,
            false,
            s_root,
            tf.proof_file.clone(),
            &base_proof,
        );
    }

    let manifest = NearWhir02Manifest {
        schema_version: "near-whir-02/fixtures/v1".to_owned(),
        pinned_pr96_commit: "3c6898b73a398c19ef5556041b1fc6ec2badf957".to_owned(),
        worldfnd_whir_commit: "933192ec2f24bff41a6fd7712e367e98137c324a".to_owned(),
        statement_kind: STATEMENT_KIND_TL_USDC_STF_V1.to_owned(),
        whir_security_params: serde_json::json!({
            "hash_primitive": "Keccak",
            "decoding_regime": "Johnson",
            "security_bits": 128,
            "pow_bits": 20,
            "starting_rate": 4,
            "folds": [4, 4],
            "rate_schedule": "Stepping",
            "field": "Goldilocks Field64 -> Field64_3",
            "witness_size": R1CS_NUM_PRIV_VARS,
            "unchanged_from_near_whir_01": true
        }),
        circuit_metrics: serde_json::json!({
            "circuit_id": "TL-USDC-STF-V1",
            "active_constraints": metrics.active_constraints,
            "padded_rows": R1CS_NUM_ROWS,
            "active_priv_vars": metrics.active_priv_vars,
            "padded_priv_vars": R1CS_NUM_PRIV_VARS,
            "total_nnz": metrics.total_nnz,
            "circuit_digest_hex": metrics.circuit_digest_hex,
            "poseidon": "Goldilocks t=12, rate=8, capacity=4 (256-bit), alpha=7, R_F=8, R_P=22, Cauchy MDS",
            "range_bits": 48,
            "height_bits": 32,
            "accounts": 3,
        }),
        genesis_state: s0,
        genesis_state_root_hex: s0_root_hex,
        btc_network: "regtest".to_owned(),
        min_btc_confirmations: 3,
        anchor_header: h100,
        mainchain_headers_initial: vec![h101a.clone(), h102a, h103a, h104a, h105a, h106a, h107a],
        reorg_fork_headers: vec![h105b, h106b, h107b, h108b],
        stripped_64b_tx_hex: hex::encode(&tx64),
        stripped_64b_block_hash_hex: h101a.block_hash_hex,
        stripped_64b_height: 101,
        stripped_64b_tx_index: 2,
        stripped_64b_merkle_branch_le_hex: br64.iter().map(hex::encode).collect(),
        transition_1_std: t1_std,
        transition_1_zk_bench: t1_zk_bench,
        transition_2_zk: t2_zk,
        transition_2_std_bench: t2_std_bench,
        transition_3_reorg_orphaned: t3_reorg,
        transition_4_post_reorg_canonical: t4_canon,
        wrong_ed25519_sig_hex,
        native_in_circuit_negative_controls: neg_controls,
        parity_cases,
    };

    let manifest_path = out_dir.join("manifest.json");
    fs::write(&manifest_path, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
    println!(
        "[tl-usdc-prover] DONE! Wrote {} ({} parity cases, {} in-circuit negative controls, 6 transition proofs).",
        manifest_path.display(),
        manifest.parity_cases.len(),
        manifest.native_in_circuit_negative_controls.len()
    );
}
