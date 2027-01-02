//! Unit tests for `tl-usdc-circuit`: Poseidon-Goldilocks, R1CS constraint/var counts,
//! WitnessSynthesizer vs StreamingVerifierEval identity, conservation & wraparound rejection.

use ark_ff::{AdditiveGroup, Field};
use tl_usdc_circuit::{
    apply_tl_usdc_transition_pure, bytes32_to_6_limbs, compute_circuit_digest_and_metrics,
    eval_deg2_at, eval_deg3_at, limbs6_to_bytes32, PoseidonParams, StreamingVerifierEval,
    TlUsdcState, TlUsdcTransitionBatch, TlUsdcTransitionStatement, WitnessSynthesizer,
    R1CS_NUM_PRIV_VARS, R1CS_NUM_ROWS, STATEMENT_KIND_TL_USDC_STF_V1,
    TL_USDC_PROPERTY_ID_DEFAULT, TL_USDC_STF_V1_CIRCUIT_DIGEST, TL_USDC_STF_V1_CIRCUIT_DIGEST_HEX,
};
use whir_verifier_core::{
    algebra::{
        eq_weights,
        fields::{Field64, Field64_3},
        multilinear_extend,
    },
    hash::native_keccak256,
};

fn sample_state_and_batch() -> (TlUsdcState, TlUsdcTransitionBatch, TlUsdcTransitionStatement) {
    let params = PoseidonParams::build();
    let prev = TlUsdcState {
        property_id: TL_USDC_PROPERTY_ID_DEFAULT,
        state_nonce: 0,
        total_collateral: 1_000_000_000, // 1,000 USDC
        bridge_escrow: 0,
        avail: [500_000_000, 300_000_000, 100_000_000],
        margin: [50_000_000, 50_000_000, 0],
        acct_nonce: [0, 0, 0],
        owner_pubkeys_hex: [
            hex::encode([0x11u8; 32]),
            hex::encode([0x22u8; 32]),
            hex::encode([0x33u8; 32]),
        ],
    };
    let batch = TlUsdcTransitionBatch {
        transfer_from: 0,
        transfer_to: 1,
        transfer_amount: 40_000_000, // alice -> bob 40 USDC
        margin_acct: 1,
        margin_is_lock: true,
        margin_delta: 20_000_000, // bob locks 20 USDC into margin
        min_margin_req: 60_000_000, // bob now has 70M margin >= 60M
        withdraw_sender: 0,
        withdraw_amount: 250_000_000, // alice withdraws 250 USDC to NEAR
        recipient: "alice.sandbox".to_owned(),
        asset_domain: "near-sandbox/mock-nep141-usdc/v1".to_owned(),
        chain_id: "REGT".to_owned(),
        btc_block_hash_hex: hex::encode([0xaa; 32]),
        btc_anchor_height: 101,
        btc_tip_height: 103,
        min_btc_confirmations: 3,
        btc_txid_hex: hex::encode([0xbb; 32]),
        sender_ed25519_sig_hex: hex::encode([0xcc; 64]),
    };
    let next = apply_tl_usdc_transition_pure(&prev, &batch).unwrap();
    let prev_root = prev.compute_state_root_bytes(&params).unwrap();
    let next_root = next.compute_state_root_bytes(&params).unwrap();
    let stmt = TlUsdcTransitionStatement {
        statement_kind: STATEMENT_KIND_TL_USDC_STF_V1.to_owned(),
        chain_id: batch.chain_id.clone(),
        property_id: prev.property_id,
        prev_state_root_hex: hex::encode(prev_root),
        next_state_root_hex: hex::encode(next_root),
        total_collateral: prev.total_collateral,
        prev_nonce: prev.state_nonce,
        next_nonce: next.state_nonce,
        withdraw_sender_idx: batch.withdraw_sender as u8,
        sender_prev_acct_nonce: prev.acct_nonce[batch.withdraw_sender],
        sender_ed25519_pubkey_hex: prev.owner_pubkeys_hex[batch.withdraw_sender].clone(),
        min_margin_req: batch.min_margin_req,
        withdraw_amount: batch.withdraw_amount,
        recipient: batch.recipient.clone(),
        asset_domain: batch.asset_domain.clone(),
        btc_block_hash_hex: batch.btc_block_hash_hex.clone(),
        btc_anchor_height: batch.btc_anchor_height,
        btc_tip_height: batch.btc_tip_height,
        min_btc_confirmations: batch.min_btc_confirmations,
        btc_txid_hex: batch.btc_txid_hex.clone(),
    };
    (prev, batch, stmt)
}

#[test]
fn bytes32_6_limbs_roundtrip() {
    let raw: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));
    let limbs = bytes32_to_6_limbs(&raw);
    assert_eq!(limbs6_to_bytes32(&limbs), raw);
}

#[test]
fn r1cs_satisfies_valid_transition_and_streaming_eval_matches_sparse() {
    let params = PoseidonParams::build();
    assert_eq!(PoseidonParams::precomputed(), params);
    let (digest, metrics) = compute_circuit_digest_and_metrics(&params, native_keccak256);
    assert_eq!(digest, TL_USDC_STF_V1_CIRCUIT_DIGEST);
    assert_eq!(metrics.circuit_digest_hex, TL_USDC_STF_V1_CIRCUIT_DIGEST_HEX);
    println!(
        "TL-USDC-STF-V1 metrics: rows={}/{}, priv_vars={}/{}, nnz={}, digest={}",
        metrics.active_constraints,
        metrics.padded_rows,
        metrics.active_priv_vars,
        metrics.padded_priv_vars,
        metrics.total_nnz,
        metrics.circuit_digest_hex
    );
    assert!(metrics.active_constraints <= R1CS_NUM_ROWS);
    assert!(metrics.active_priv_vars <= R1CS_NUM_PRIV_VARS);

    let (prev, batch, stmt) = sample_state_and_batch();
    let synth = WitnessSynthesizer::build(&params, &prev, &batch, &stmt, native_keccak256)
        .expect("witness synthesis");
    let (az, bz, cz) = synth
        .compute_and_check_abc()
        .expect("valid transition must satisfy every R1CS row");

    // Cross-check StreamingVerifierEval against explicit sparse evaluation at random points
    let r_x: Vec<Field64_3> = (0..12)
        .map(|i| {
            Field64_3::from_base_prime_field_elems([
                Field64::new(100 + i),
                Field64::new(200 + i * 3),
                Field64::new(300 + i * 7),
            ])
            .unwrap()
        })
        .collect();
    let r_y: Vec<Field64_3> = (0..12)
        .map(|i| {
            Field64_3::from_base_prime_field_elems([
                Field64::new(500 + i * 5),
                Field64::new(600 + i * 2),
                Field64::new(700 + i * 11),
            ])
            .unwrap()
        })
        .collect();
    let r_a = Field64_3::from_base_prime_field_elems([
        Field64::new(17),
        Field64::new(29),
        Field64::new(43),
    ])
    .unwrap();
    let r_b = Field64_3::from_base_prime_field_elems([
        Field64::new(53),
        Field64::new(71),
        Field64::new(89),
    ])
    .unwrap();
    let r_c = Field64_3::from_base_prime_field_elems([
        Field64::new(97),
        Field64::new(101),
        Field64::new(103),
    ])
    .unwrap();

    let eq_rx = eq_weights(&r_x);
    let eq_ry = eq_weights(&r_y);
    let (pub_a, pub_b, pub_c, l_priv_ry) =
        StreamingVerifierEval::evaluate(&params, &synth.pub_vec, &eq_rx, &eq_ry, r_a, r_b, r_c);

    let v_a = multilinear_extend(
        &az.iter()
            .map(|&x| Field64_3::from_base_prime_field(x))
            .collect::<Vec<_>>(),
        &r_x,
    );
    let v_b = multilinear_extend(
        &bz.iter()
            .map(|&x| Field64_3::from_base_prime_field(x))
            .collect::<Vec<_>>(),
        &r_x,
    );
    let v_c = multilinear_extend(
        &cz.iter()
            .map(|&x| Field64_3::from_base_prime_field(x))
            .collect::<Vec<_>>(),
        &r_x,
    );
    let w_priv = synth.padded_priv_witness();
    let v_w = multilinear_extend(
        &w_priv
            .iter()
            .map(|&x| Field64_3::from_base_prime_field(x))
            .collect::<Vec<_>>(),
        &r_y,
    );

    // Check L_priv(y) inner product equals target: sum_y L_priv(y) * w_priv(y) == target
    let mut l_priv_vec = vec![Field64_3::ZERO; R1CS_NUM_PRIV_VARS];
    for (row_idx, row) in synth.rows.iter().enumerate() {
        let w = eq_rx[row_idx];
        for &(v, c) in &row.a {
            if let tl_usdc_circuit::r1cs::Var::Priv(col) = v {
                l_priv_vec[col] += (w * r_a).mul_by_base_prime_field(&c);
            }
        }
        for &(v, c) in &row.b {
            if let tl_usdc_circuit::r1cs::Var::Priv(col) = v {
                l_priv_vec[col] += (w * r_b).mul_by_base_prime_field(&c);
            }
        }
        for &(v, c) in &row.c {
            if let tl_usdc_circuit::r1cs::Var::Priv(col) = v {
                l_priv_vec[col] += (w * r_c).mul_by_base_prime_field(&c);
            }
        }
    }
    assert_eq!(multilinear_extend(&l_priv_vec, &r_y), l_priv_ry);

    let inner_sum: Field64_3 = l_priv_vec
        .iter()
        .zip(&w_priv)
        .map(|(&l, &w)| l.mul_by_base_prime_field(&w))
        .sum();
    let target = r_a * (v_a - pub_a) + r_b * (v_b - pub_b) + r_c * (v_c - pub_c);
    assert_eq!(inner_sum, target);
    assert_ne!(v_w, Field64_3::from_base_prime_field(Field64::new(0)));
}

#[test]
fn r1cs_rejects_inflated_collateral_and_wrong_pubkey() {
    let params = PoseidonParams::build();
    let (prev, batch, mut bad_stmt) = sample_state_and_batch();

    // 1. Inflating total_collateral breaks R1CS conservation constraints
    bad_stmt.total_collateral += 1;
    let synth_infl = WitnessSynthesizer::build(&params, &prev, &batch, &bad_stmt, native_keccak256)
        .unwrap();
    assert!(
        synth_infl.compute_and_check_abc().is_err(),
        "inflated total_collateral MUST fail R1CS"
    );

    // 2. Substituting unauthorized Ed25519 pubkey breaks R1CS Merkle pubkey proof
    let (_, _, mut bad_pk_stmt) = sample_state_and_batch();
    bad_pk_stmt.sender_ed25519_pubkey_hex = hex::encode([0x99u8; 32]);
    let synth_pk =
        WitnessSynthesizer::build(&params, &prev, &batch, &bad_pk_stmt, native_keccak256).unwrap();
    assert!(
        synth_pk.compute_and_check_abc().is_err(),
        "unauthorized pubkey MUST fail R1CS Merkle proof"
    );

    // 3. Overdraft withdrawal fails pure transition & conservation
    let mut bad_batch = batch.clone();
    bad_batch.withdraw_amount = 999_000_000;
    assert!(apply_tl_usdc_transition_pure(&prev, &bad_batch).is_err());

    // 4. Releasing margin below min_margin_req fails solvency check
    let mut bad_margin = batch;
    bad_margin.margin_is_lock = false;
    bad_margin.margin_delta = 10_000_000;
    bad_margin.min_margin_req = 45_000_000;
    assert!(apply_tl_usdc_transition_pure(&prev, &bad_margin).is_err());
}

#[test]
fn lagrange_deg2_and_deg3_exactness() {
    let f = |x: Field64_3| {
        let c0 = Field64_3::from_base_prime_field(Field64::new(7));
        let c1 = Field64_3::from_base_prime_field(Field64::new(13));
        let c2 = Field64_3::from_base_prime_field(Field64::new(29));
        let c3 = Field64_3::from_base_prime_field(Field64::new(41));
        c0 + c1 * x + c2 * x * x + c3 * x * x * x
    };
    let q = |x: Field64_3| {
        let c0 = Field64_3::from_base_prime_field(Field64::new(11));
        let c1 = Field64_3::from_base_prime_field(Field64::new(19));
        let c2 = Field64_3::from_base_prime_field(Field64::new(37));
        c0 + c1 * x + c2 * x * x
    };
    let r = Field64_3::from_base_prime_field_elems([
        Field64::new(12345),
        Field64::new(67890),
        Field64::new(11111),
    ])
    .unwrap();
    let e = |n: u64| Field64_3::from_base_prime_field(Field64::new(n));
    assert_eq!(eval_deg2_at(q(e(0)), q(e(1)), q(e(2)), r), q(r));
    assert_eq!(eval_deg3_at(f(e(0)), f(e(1)), f(e(2)), f(e(3)), r), f(r));
}
