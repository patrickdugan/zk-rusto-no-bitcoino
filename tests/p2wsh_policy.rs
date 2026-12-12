use bitcoin::absolute::LockTime;
use bitcoin::consensus::serialize;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use rust_bitcoin_zk_adapter::p2wsh_policy::{
    compute_output_vector_hash_v2, inspect_script_metrics, verify_p2wsh_settlement_proposal,
    ExpectedOutputSpec, FundingSpec, PolicyVerifyError,
};

fn make_p2wpkh_spk(tag: u8) -> Vec<u8> {
    let mut spk = vec![0x00, 0x14];
    spk.extend_from_slice(&[tag; 20]);
    spk
}

fn make_p2wsh_spk(witness_script: &[u8]) -> Vec<u8> {
    let h = sha256::Hash::hash(witness_script).to_byte_array();
    let mut spk = vec![0x00, 0x20];
    spk.extend_from_slice(&h);
    spk
}

fn make_2of3_script() -> Vec<u8> {
    let mut s = vec![0x52]; // OP_2
    for tag in [0x02u8, 0x03, 0x04] {
        s.push(33);
        s.push(0x02);
        s.extend_from_slice(&[tag; 32]);
    }
    s.push(0x53); // OP_3
    s.push(0xae); // OP_CHECKMULTISIG
    s
}

#[test]
fn op_counter_enforces_checkmultisig_key_surcharge() {
    let s = make_2of3_script();
    let m = inspect_script_metrics(&s).expect("valid 2-of-3 script");
    assert_eq!(m.script_bytes, 105);
    assert_eq!(m.counted_ops, 4); // 1 (OP_CHECKMULTISIG) + 3 keys
    assert!(m.fits_standard_p2wsh_size);
    assert!(m.fits_consensus_ops);
}

#[test]
fn rejects_script_exceeding_201_ops_and_3600_bytes() {
    let mut over_ops = vec![0x61; 202]; // 202 OP_NOP
    let m_ops = inspect_script_metrics(&over_ops).expect("parses");
    assert_eq!(m_ops.counted_ops, 202);
    assert!(!m_ops.fits_consensus_ops);

    over_ops.clear();
    // 180 pushes of 20 bytes = 3,780 bytes (> 3,600) with 0 ops
    for _ in 0..180 {
        over_ops.push(20);
        over_ops.extend_from_slice(&[0xaa; 20]);
    }
    let m_big = inspect_script_metrics(&over_ops).expect("parses");
    assert_eq!(m_big.script_bytes, 3_780);
    assert!(!m_big.fits_standard_p2wsh_size);
    assert!(m_big.fits_consensus_ops);
}

#[test]
fn rejects_truncated_script_push() {
    let malformed = vec![0x20, 0x01, 0x02]; // declares 32-byte push, only 2 bytes follow
    assert_eq!(
        inspect_script_metrics(&malformed),
        Err(PolicyVerifyError::TruncatedScriptPush)
    );
}

#[test]
fn verifies_valid_p2wsh_settlement_and_rejects_mutations() {
    let witness_script = make_2of3_script();
    let funding_spk = make_p2wsh_spk(&witness_script);
    let payout_spk = make_p2wpkh_spk(0x11);
    let residual_spk = make_p2wsh_spk(&[0x51]);

    let outpoint = OutPoint::new(Txid::from_byte_array([0x42; 32]), 0);
    let mut wit = Witness::new();
    wit.push([]);
    wit.push([0x30; 71]);
    wit.push([0x30; 72]);
    wit.push(&witness_script);

    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: wit,
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(300_000),
                script_pubkey: ScriptBuf::from_bytes(payout_spk.clone()),
            },
            TxOut {
                value: Amount::from_sat(897_500),
                script_pubkey: ScriptBuf::from_bytes(residual_spk.clone()),
            },
        ],
    };

    let raw = serialize(&tx);
    let funding = vec![FundingSpec {
        outpoint,
        amount_sats: 1_200_000,
        script_pubkey: funding_spk.clone(),
    }];
    let expected = vec![
        ExpectedOutputSpec {
            amount_sats: 300_000,
            script_pubkey: payout_spk.clone(),
        },
        ExpectedOutputSpec {
            amount_sats: 897_500,
            script_pubkey: residual_spk.clone(),
        },
    ];

    let check = verify_p2wsh_settlement_proposal(&raw, &funding, &expected, 5_000, true)
        .expect("honest settlement must verify");
    assert_eq!(check.fee_sats, 2_500);
    assert_eq!(check.outputs_total_sats, 1_197_500);
    assert_eq!(check.funding_total_sats, 1_200_000);
    assert_eq!(
        check.outputs_hash,
        compute_output_vector_hash_v2(&tx.output)
    );
    assert!(check.all_witnesses_standard_p2wsh);
    assert!(check.fits_standard_weight);
    assert!(!check.is_zk_proof);
    assert!(!check.custody_qualified);
    assert_eq!(
        check.input_metrics[0].p2wsh_hash_matches_expected,
        Some(true)
    );

    // Negative 1: trailing garbage bytes rejected
    let mut trailing = raw.clone();
    trailing.push(0x00);
    assert!(matches!(
        verify_p2wsh_settlement_proposal(&trailing, &funding, &expected, 5_000, true),
        Err(PolicyVerifyError::MalformedTransaction(_) | PolicyVerifyError::TrailingBytes)
    ));

    // Negative 2: output amount tampered (+1 sat) rejected
    let mut bad_expected = expected.clone();
    bad_expected[0].amount_sats = 300_001;
    assert_eq!(
        verify_p2wsh_settlement_proposal(&raw, &funding, &bad_expected, 5_000, true),
        Err(PolicyVerifyError::OutputMismatch { index: 0 })
    );

    // Negative 3: fee cap exceeded rejected
    assert_eq!(
        verify_p2wsh_settlement_proposal(&raw, &funding, &expected, 1_000, true),
        Err(PolicyVerifyError::FeeExceedsCap {
            fee_sats: 2_500,
            max_fee_sats: 1_000,
        })
    );

    // Negative 4: wrong P2WSH funding scriptPubKey rejected
    let mut wrong_funding = funding.clone();
    wrong_funding[0].script_pubkey = make_p2wsh_spk(&[0x52]);
    assert_eq!(
        verify_p2wsh_settlement_proposal(&raw, &wrong_funding, &expected, 5_000, true),
        Err(PolicyVerifyError::WitnessScriptHashMismatch { index: 0 })
    );
}
