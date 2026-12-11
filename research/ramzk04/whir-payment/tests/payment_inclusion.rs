use std::path::PathBuf;

use p3_field::PrimeCharacteristicRing;
use ramzk04_whir_payment::{
    bitcoin_tx::{
        MAX_SCRIPT_PUBKEY_LEN, Ramzk03PaymentReceipt, build_synthetic_payment_fixture,
        ingest_ramzk03_receipt, parse_stripped_tx_bounded, strip_segwit_transaction,
    },
    compute_spark_op_summary, prove_and_verify_full_zk_cpu,
    r1cs::build_payment_inclusion_r1cs,
};
use spartan_whir::{engine::F, validate_satisfaction};

fn regtest_fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("fixtures")
        .join("ramzk03_honest_payment.json")
}

fn load_regtest_fixture() -> (
    ramzk04_whir_payment::bitcoin_tx::PublicPaymentStatement,
    ramzk04_whir_payment::bitcoin_tx::PaymentInclusionWitness,
) {
    let raw = std::fs::read_to_string(regtest_fixture_path()).expect("read regtest fixture");
    let receipt: Ramzk03PaymentReceipt = serde_json::from_str(&raw).expect("parse receipt");
    ingest_ramzk03_receipt(&receipt).expect("ingest regtest receipt")
}

#[test]
fn regtest_payment_r1cs_satisfies_and_is_shape_invariant() {
    let (stmt_regtest, wit_regtest) = load_regtest_fixture();
    let (shape_regtest, r1cs_wit, pub_inputs, acct) =
        build_payment_inclusion_r1cs(&stmt_regtest, &wit_regtest);
    validate_satisfaction(&shape_regtest, &r1cs_wit, &pub_inputs)
        .expect("regtest receipt must satisfy R1CS");
    let (_, digest_regtest) = compute_spark_op_summary(&shape_regtest).unwrap();

    eprintln!(
        "R1CS accounting: num_cons={} num_vars={} num_io={} nnz=({},{},{}) padded=({},{}) sha256_blocks={}",
        acct.num_cons,
        acct.num_vars,
        acct.num_io,
        acct.nnz_a,
        acct.nnz_b,
        acct.nnz_c,
        acct.padded_cons,
        acct.padded_vars,
        acct.sha256_compression_blocks,
    );

    // Test synthetic honest fixtures across depths 0..=4, 1..=2 inputs, 1..=4 outputs,
    // P2WPKH (22B) and P2TR (34B), and 2-block vs 3-block stripped tx lengths.
    let p2wpkh = hex::decode("001474e3a1da42d2fe9e759967543a2bf687f8a64f06").unwrap();
    let p2tr = hex::decode("51200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
        .unwrap();
    let cases = [
        (1usize, 0usize, 1usize, 1usize, 0u32, 10_000u64, p2wpkh.as_slice()), // depth 0, 82B (2 blocks)
        (3, 2, 1, 2, 1, 25_000, p2tr.as_slice()),                             // depth 2 odd tail, 125B (3 blocks!)
        (16, 11, 2, 3, 2, 10_000, p2wpkh.as_slice()),                         // depth 4, 2 inputs, 3 outputs, 185? check <=183: 4+1+82+1+93+4=185 -> use 2 inputs 2 outputs = 154B
    ];
    for (num_txs, tx_idx, n_in, n_out, vout, amt, script) in [
        cases[0],
        cases[1],
        (16, 11, 2, 2, 1, 10_000, p2wpkh.as_slice()), // depth 4, 2 inputs, 2 outputs = 154B (3 blocks)
        (9, 4, 1, 4, 3, 50_000, p2wpkh.as_slice()),   // depth 4 odd, 1 input, 4 outputs = 175B (3 blocks)
    ] {
        let (s, w) = build_synthetic_payment_fixture(num_txs, tx_idx, n_in, n_out, vout, amt, script)
            .expect("build synthetic fixture");
        let (sh, rw, pi, _) = build_payment_inclusion_r1cs(&s, &w);
        validate_satisfaction(&sh, &rw, &pi).expect("synthetic fixture must satisfy R1CS");
        let (_, digest_syn) = compute_spark_op_summary(&sh).unwrap();
        assert_eq!(
            digest_regtest, digest_syn,
            "R1CS relation digest must be invariant across all witnesses"
        );
    }
}

#[test]
fn negative_tamper_and_malformed_inputs_are_rejected() {
    let (stmt, wit) = load_regtest_fixture();
    let (shape, r1cs_wit, pub_inputs, _) = build_payment_inclusion_r1cs(&stmt, &wit);
    validate_satisfaction(&shape, &r1cs_wit, &pub_inputs).unwrap();

    // 1. Public input mutations must fail R1CS satisfaction.
    for (label, idx) in [
        ("blockhash", 0usize),
        ("output_index", 32),
        ("script_len", 36),
        ("script_byte", 37),
        ("script_padding_nonzero", 37 + MAX_SCRIPT_PUBKEY_LEN - 1),
        ("amount_sat", 71),
    ] {
        let mut bad_pub = pub_inputs.clone();
        bad_pub[idx] += F::ONE;
        assert!(
            validate_satisfaction(&shape, &r1cs_wit, &bad_pub).is_err(),
            "{label} public tamper unexpectedly satisfied R1CS"
        );
    }

    // 2. Witness header mutation must fail R1CS satisfaction.
    let mut bad_header_wit = wit.clone();
    bad_header_wit.header_80[79] ^= 0x01;
    let (sh, rw, pi, _) = build_payment_inclusion_r1cs(&stmt, &bad_header_wit);
    assert!(validate_satisfaction(&sh, &rw, &pi).is_err());

    // 3. Witness Merkle sibling mutation must fail R1CS satisfaction.
    let mut bad_sib_wit = wit.clone();
    bad_sib_wit.merkle_siblings[0][0] ^= 0x80;
    let (sh, rw, pi, _) = build_payment_inclusion_r1cs(&stmt, &bad_sib_wit);
    assert!(validate_satisfaction(&sh, &rw, &pi).is_err());

    // 4. Anti-CVE-2012-2459 duplicate-right Merkle attack must fail R1CS satisfaction.
    let mut dup_right_wit = wit.clone();
    dup_right_wit.merkle_siblings[0] = dup_right_wit.txid_internal;
    dup_right_wit.merkle_is_right[0] = true;
    dup_right_wit.merkle_active[0] = true;
    let (sh, rw, pi, _) = build_payment_inclusion_r1cs(&stmt, &dup_right_wit);
    assert!(validate_satisfaction(&sh, &rw, &pi).is_err());

    // 5. Non-monotonic merkle_active flags must fail R1CS satisfaction.
    let mut non_mono_wit = wit.clone();
    non_mono_wit.merkle_active = [false, true, false, false];
    let (sh, rw, pi, _) = build_payment_inclusion_r1cs(&stmt, &non_mono_wit);
    assert!(validate_satisfaction(&sh, &rw, &pi).is_err());

    // 6. Out-of-range vout index must fail R1CS satisfaction.
    let mut bad_vout_stmt = stmt.clone();
    bad_vout_stmt.output_index = 2; // regtest tx only has 2 outputs (0, 1)
    let (sh, rw, pi, _) = build_payment_inclusion_r1cs(&bad_vout_stmt, &wit);
    assert!(validate_satisfaction(&sh, &rw, &pi).is_err());

    // 7. Parser rejects 64-byte tx (Merkle node confusion) and unstripped SegWit marker.
    assert!(parse_stripped_tx_bounded(&[0u8; 64]).is_err());
    let raw_segwit = hex::decode(
        serde_json::from_str::<Ramzk03PaymentReceipt>(
            &std::fs::read_to_string(regtest_fixture_path()).unwrap(),
        )
        .unwrap()
        .raw_transaction_hex,
    )
    .unwrap();
    assert!(parse_stripped_tx_bounded(&raw_segwit).is_err());
    assert!(strip_segwit_transaction(&raw_segwit).is_ok());
    assert!(strip_segwit_transaction(&raw_segwit[..raw_segwit.len() - 1]).is_err());
}

#[test]
fn full_zk_spartan_whir_proves_and_verifies_regtest_payment() {
    let (stmt, wit) = load_regtest_fixture();
    let receipt = prove_and_verify_full_zk_cpu(&stmt, &wit, None)
        .expect("full-ZK WHIR payment proof must succeed");
    assert!(receipt.verified);
    assert!(receipt.zero_knowledge);
    assert!(receipt.proof_bytes > 0);
    assert!(receipt.tamper_checks.len() >= 6);
    assert!(receipt.tamper_checks.iter().all(|c| c.rejected));
}
