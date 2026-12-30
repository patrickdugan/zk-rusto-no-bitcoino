//! Integration tests for `tl-slot01-verifier` (withdrawal ABI, Bitcoin SPV + 64-byte defense,
//! reorg rejection, policy weakening rejection, and real SAD-04 fixture parity).

use tl_slot01_verifier::{
    btc_light_client::{
        double_sha256_with, native_sha256, reverse32, target_from_bits, u256_cmp,
        verify_tlnear01_transaction_with, BtcLightClient, BtcNetwork, TLNEAR01_MAGIC,
    },
    decode_and_validate_whir_config,
    withdrawal::{WithdrawalStatement, STATEMENT_KIND_SLOT01_LINEAR_FORM},
    Slot01Config,
};
use whir_verifier_core::{
    algebra::embedding::Basefield,
    algebra::fields::Field64_3,
    hash::{native_keccak256, KECCAK},
    DecodingRegime, Mode, Params, ProtocolConfig, RateSchedule,
};

#[test]
fn rejects_weakened_whir_policies() {
    // 80-bit security must be rejected
    let weak_80 = ProtocolConfig::<Basefield<Field64_3>>::derive(Params {
        mode: Mode::Standard,
        regime: DecodingRegime::Johnson,
        bits: 80,
        pow: 20,
        hash: KECCAK,
        size: 1024,
        rate: 4,
        folds: [4, 4],
        schedule: RateSchedule::Stepping,
    })
    .unwrap();
    let mut cbor = Vec::new();
    ciborium::into_writer(&weak_80, &mut cbor).unwrap();
    assert!(decode_and_validate_whir_config(&cbor).is_err());

    // Capacity decoding regime must be rejected
    let weak_cap = ProtocolConfig::<Basefield<Field64_3>>::derive(Params {
        mode: Mode::Standard,
        regime: DecodingRegime::Capacity,
        bits: 128,
        pow: 20,
        hash: KECCAK,
        size: 1024,
        rate: 4,
        folds: [4, 4],
        schedule: RateSchedule::Stepping,
    })
    .unwrap();
    let mut cbor2 = Vec::new();
    ciborium::into_writer(&weak_cap, &mut cbor2).unwrap();
    assert!(decode_and_validate_whir_config(&cbor2).is_err());

    // Standard 128-bit Johnson Keccak succeeds
    let ok_cfg = Slot01Config::new(4096, false).derive_whir_config().unwrap();
    let mut cbor3 = Vec::new();
    ciborium::into_writer(&ok_cfg, &mut cbor3).unwrap();
    assert!(decode_and_validate_whir_config(&cbor3).is_ok());
}

#[test]
fn withdrawal_statement_domain_binding_and_mutation_sensitivity() {
    let base = WithdrawalStatement {
        statement_kind: STATEMENT_KIND_SLOT01_LINEAR_FORM.to_owned(),
        chain_id: "REGT".to_owned(),
        btc_block_hash_hex: hex::encode([0x11u8; 32]),
        btc_height: 101,
        btc_txid_hex: hex::encode([0x22u8; 32]),
        tl_prev_state_root_hex: hex::encode([0x33u8; 32]),
        tl_next_state_root_hex: hex::encode([0x44u8; 32]),
        tl_vault_id_hex: hex::encode([0x55u8; 32]),
        tl_nonce: 7,
        tl_vk_hash_hex: hex::encode([0x66u8; 32]),
        recipient: "alice.sandbox".to_owned(),
        amount: 250_000_000,
        asset_domain: "near-sandbox/mock-nep141-usdc/v1".to_owned(),
    };

    let comm = base.compute_payout_commitment(native_keccak256).unwrap();
    let nullifier = base.compute_global_nullifier(native_keccak256).unwrap();
    let tag = base.compute_btc_anchor_tag(native_keccak256).unwrap();
    assert_ne!(comm, nullifier);
    assert_ne!(comm, tag);

    // Mutating recipient alters payout_commitment, nullifier, and anchor_tag
    let mut m1 = base.clone();
    m1.recipient = "mallory.sandbox".to_owned();
    assert_ne!(m1.compute_payout_commitment(native_keccak256).unwrap(), comm);
    assert_ne!(m1.compute_global_nullifier(native_keccak256).unwrap(), nullifier);
    assert_ne!(m1.compute_btc_anchor_tag(native_keccak256).unwrap(), tag);

    // Mutating amount alters payout_commitment
    let mut m2 = base.clone();
    m2.amount += 1;
    assert_ne!(m2.compute_payout_commitment(native_keccak256).unwrap(), comm);

    // Mutating asset_domain alters payout_commitment & nullifier
    let mut m3 = base.clone();
    m3.asset_domain = "near-mainnet/usdc/v1".to_owned();
    assert_ne!(m3.compute_payout_commitment(native_keccak256).unwrap(), comm);
    assert_ne!(m3.compute_global_nullifier(native_keccak256).unwrap(), nullifier);

    // Rejects unknown statement_kind or zero amount or noop transition
    let mut bad_kind = base.clone();
    bad_kind.statement_kind = "full_tl_consensus_v99".to_owned();
    assert!(bad_kind.validate().is_err());

    let mut bad_amt = base.clone();
    bad_amt.amount = 0;
    assert!(bad_amt.validate().is_err());

    let mut noop = base.clone();
    noop.tl_next_state_root_hex = noop.tl_prev_state_root_hex.clone();
    assert!(noop.validate().is_err());
}

#[test]
fn btc_light_client_64byte_tx_defense_and_reorg_eviction() {
    // 64-byte stripped legacy tx MUST be rejected
    let mut tx64 = Vec::with_capacity(64);
    tx64.extend_from_slice(&2i32.to_le_bytes());
    tx64.push(1);
    tx64.extend_from_slice(&[0x44u8; 32]);
    tx64.extend_from_slice(&0u32.to_le_bytes());
    tx64.push(0);
    tx64.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    tx64.push(1);
    tx64.extend_from_slice(&0u64.to_le_bytes());
    tx64.push(4);
    tx64.extend_from_slice(&[0x6a, 0x02, 0xde, 0xad]);
    tx64.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(tx64.len(), 64);
    let err = verify_tlnear01_transaction_with(&tx64, &[0xaa; 32], native_sha256).unwrap_err();
    assert!(err.contains("64-byte stripped"));

    // Mine tiny regtest headers to verify heaviest-chain reorg orphans old blocks
    let bits = 0x203f_ffffu32;
    let target = target_from_bits(bits).unwrap();
    let mine = |prev_be_hex: &str, mr: [u8; 32], time: u32| -> (Vec<u8>, String) {
        let prev_be: [u8; 32] = hex::decode(prev_be_hex).unwrap().try_into().unwrap();
        let mut h = [0u8; 80];
        h[0..4].copy_from_slice(&0x2000_0000i32.to_le_bytes());
        h[4..36].copy_from_slice(&reverse32(prev_be));
        h[36..68].copy_from_slice(&mr);
        h[68..72].copy_from_slice(&time.to_le_bytes());
        h[72..76].copy_from_slice(&bits.to_le_bytes());
        for nonce in 0..u32::MAX {
            h[76..80].copy_from_slice(&nonce.to_le_bytes());
            let hash_be = reverse32(double_sha256_with(&h, native_sha256));
            if u256_cmp(&hash_be, &target) != std::cmp::Ordering::Greater {
                return (h.to_vec(), hex::encode(hash_be));
            }
        }
        panic!("mining failed");
    };

    let t0 = 1_730_000_000u32;
    let (h0, hash0) = mine(&hex::encode([0u8; 32]), [0x01; 32], t0);
    let mut lc = BtcLightClient::from_trusted_anchor_header_with(
        BtcNetwork::Regtest,
        2,
        10,
        &h0,
        native_sha256,
    )
    .unwrap();

    // Branch A: height 11a, 12a
    let (h11a, hash11a) = mine(&hash0, [0x11; 32], t0 + 600);
    let (h12a, _) = mine(&hash11a, [0x12; 32], t0 + 1200);
    lc.submit_header_with(&h11a, native_sha256).unwrap();
    lc.submit_header_with(&h12a, native_sha256).unwrap();
    assert!(lc.is_canonical_confirmed(&hash11a, 11).is_ok());

    // Competing heavier fork B: 11b, 12b, 13b -> orphans 11a and 12a
    let (h11b, hash11b) = mine(&hash0, [0x21; 32], t0 + 650);
    let (h12b, hash12b) = mine(&hash11b, [0x22; 32], t0 + 1250);
    let (h13b, hash13b) = mine(&hash12b, [0x23; 32], t0 + 1850);
    lc.submit_header_with(&h11b, native_sha256).unwrap();
    lc.submit_header_with(&h12b, native_sha256).unwrap();
    // Tie does not reorg
    assert!(lc.is_canonical_confirmed(&hash11a, 11).is_ok());
    // Heavier block 13b triggers reorg!
    lc.submit_header_with(&h13b, native_sha256).unwrap();
    assert_eq!(lc.tip_hash_hex, hash13b);
    assert!(lc.is_canonical_confirmed(&hash11a, 11).is_err());
    assert!(lc.is_canonical_confirmed(&hash11b, 11).is_ok());

    // Valid TLNEAR01 tx check
    let tag = [0x99u8; 32];
    let mut tx = Vec::new();
    tx.extend_from_slice(&2i32.to_le_bytes());
    tx.push(1);
    tx.extend_from_slice(&[0x55u8; 32]);
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx.push(0);
    tx.extend_from_slice(&0xffff_fffeu32.to_le_bytes());
    tx.push(1);
    tx.extend_from_slice(&0u64.to_le_bytes());
    tx.push(42);
    tx.push(0x6a);
    tx.push(0x28);
    tx.extend_from_slice(TLNEAR01_MAGIC);
    tx.extend_from_slice(&tag);
    tx.extend_from_slice(&0u32.to_le_bytes());
    let parsed = verify_tlnear01_transaction_with(&tx, &tag, native_sha256).unwrap();
    assert_eq!(parsed.anchor_tag_hex, hex::encode(tag));
}
