//! Bitcoin Signet (BIP-325) header-continuity & coinbase commitment relations for RISC Zero 3.1.0.
//!
//! Domain-separated (`SGZK\x01`) from Testnet4 (`T4ZK\x01`). All Bitcoin hashes use internal
//! byte order; integers are little-endian.
//! - Mode 0 (`GENESIS_LEN = 401`): Official Signet genesis prefix `0..4` (`bits = 0x1e0377ae`).
//! - Mode 1 (`TIP_LEN = 1522`): Real public Signet tip window `334997..335009` (`bits = 0x1d1493b8`)
//!   plus 8-level Merkle inclusion of block #335008's stripped coinbase and BIP-325 `ecc7daa2`
//!   Signet commitment verification.
use risc0_zkvm::sha::{Impl, Sha256};

pub const GENESIS_LEN: usize = 1 + 5 * 80;
pub const CB_STRIPPED_LEN: usize = 225;
pub const MERKLE_SIBLINGS_LEN: usize = 8 * 32;
pub const TIP_LEN: usize = 1 + 13 * 80 + CB_STRIPPED_LEN + MERKLE_SIBLINGS_LEN;

pub const SIGNET_GENESIS: [u8; 32] = [
    0xf6, 0x1e, 0xee, 0x3b, 0x63, 0xa3, 0x80, 0xa4,
    0x77, 0xa0, 0x63, 0xaf, 0x32, 0xb2, 0xbb, 0xc9,
    0x7c, 0x9f, 0xf9, 0xf0, 0x1f, 0x2c, 0x42, 0x25,
    0xe9, 0x73, 0x98, 0x81, 0x08, 0x00, 0x00, 0x00,
];
const GENESIS_BITS: u32 = 0x1e0377ae;
const GENESIS_WORK_PER_BLK: u64 = 4_838_420;
const TIP_START_HEIGHT: u32 = 334_997;
const TIP_TARGET_HEIGHT: u32 = 335_008;
const TIP_BITS: u32 = 0x1d1493b8;
const TIP_WORK_PER_BLK: u64 = 208_726_334;

fn sha(x: &[u8]) -> [u8; 32] {
    Impl::hash_bytes(x).as_bytes().try_into().unwrap()
}

fn hash256(x: &[u8]) -> [u8; 32] {
    sha(&sha(x))
}

fn word(x: &[u8]) -> u32 {
    u32::from_le_bytes(x.try_into().unwrap())
}

fn compact_target(bits: u32) -> [u8; 32] {
    let mut target = [0u8; 32];
    let size = (bits >> 24) as usize;
    assert!((3..=32).contains(&size));
    let offset = size - 3;
    target[offset..offset + 3].copy_from_slice(&bits.to_le_bytes()[..3]);
    target
}

fn verify_headers(h: &[u8], tip_mode: bool, out: &mut Vec<u8>) {
    let (bits, work_per_blk, start) = if tip_mode {
        (TIP_BITS, TIP_WORK_PER_BLK, TIP_START_HEIGHT)
    } else {
        (GENESIS_BITS, GENESIS_WORK_PER_BLK, 0u32)
    };
    let target = compact_target(bits);
    let mut times: Vec<u64> = Vec::new();
    let mut prev = [0u8; 32];
    for (i, header) in h.chunks_exact(80).enumerate() {
        let id = hash256(header);
        let time = word(&header[68..72]);
        assert_eq!(word(&header[72..76]), bits, "signet nBits mismatch");
        assert!(id.iter().rev().cmp(target.iter().rev()).is_le(), "signet PoW check failed");
        if i == 0 {
            if !tip_mode {
                assert_eq!(id, SIGNET_GENESIS, "not official Signet genesis");
            }
            out.extend(start.to_le_bytes());
            out.extend(id);
        } else {
            assert_eq!(&header[4..36], &prev, "parent hash link mismatch");
            assert!((word(&header[..4]) as i32) >= 4, "block version < 4");
        }
        if i > 0 && (!tip_mode || i >= 11) {
            let mut past = times[i.saturating_sub(11)..].to_vec();
            past.sort_unstable();
            assert!((time as u64) > past[past.len() / 2], "MTP violation");
        }
        times.push(time as u64);
        prev = id;
    }
    out.extend((start + times.len() as u32 - 1).to_le_bytes());
    out.extend(prev);
    let count = if tip_mode { 2u64 } else { 5u64 };
    out.extend((work_per_blk * count).to_le_bytes());
}

fn verify_tip_bip325_coinbase(headers: &[u8], payload: &[u8], out: &mut Vec<u8>) {
    assert_eq!(payload.len(), CB_STRIPPED_LEN + MERKLE_SIBLINGS_LEN);
    let (cb, sibs) = payload.split_at(CB_STRIPPED_LEN);
    // Basic coinbase structural assertions: version=2, 1 null input, BIP-34 height = 335008 (0x051ca0)
    assert_eq!(&cb[..5], &[2, 0, 0, 0, 1]);
    assert_eq!(&cb[5..37], &[0u8; 32]);
    assert_eq!(word(&cb[37..41]), u32::MAX);
    assert_eq!(&cb[42..46], &[0x03, 0xa0, 0x1c, 0x05]);

    // Verify SegWit witness commitment OP_RETURN header (0x6a 0x24 aa21a9ed) & BIP-325 Signet magic (ecc7daa2)
    let wit_pos = cb
        .windows(6)
        .position(|w| w == [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed])
        .expect("missing segwit witness commitment");
    let p = wit_pos + 38;
    assert_eq!(cb[p], 0x4c, "expected OP_PUSHDATA1 for BIP-325 commitment");
    let commit_len = cb[p + 1] as usize;
    let commit_start = p + 2;
    let commit_end = commit_start + commit_len;
    assert!(commit_end <= cb.len(), "truncated BIP-325 commitment");
    let bip325_commit = &cb[commit_start..commit_end];
    assert_eq!(
        &bip325_commit[..4],
        &[0xec, 0xc7, 0xda, 0xa2],
        "missing BIP-325 ecc7daa2 Signet magic"
    );

    // Compute coinbase txid and verify 8-level Merkle inclusion at pos=0 into header #335008 (index 11)
    let txid = hash256(cb);
    let mut cur = txid;
    for sib in sibs.chunks_exact(32) {
        assert_ne!(cur.as_slice(), sib);
        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(&cur);
        pair[32..].copy_from_slice(sib);
        cur = hash256(&pair);
    }
    let target_hdr = &headers[11 * 80..12 * 80];
    assert_eq!(cur.as_slice(), &target_hdr[36..68], "coinbase Merkle root mismatch");

    out.extend(TIP_TARGET_HEIGHT.to_le_bytes());
    out.extend(hash256(target_hdr));
    out.extend(txid);
    out.extend(sha(bip325_commit));
}

pub fn evaluate(input: &[u8]) -> Vec<u8> {
    assert!(!input.is_empty());
    let mut out = b"SGZK\x01".to_vec();
    out.push(input[0]);
    out.extend(SIGNET_GENESIS);
    match input[0] {
        0 => {
            assert_eq!(input.len(), GENESIS_LEN);
            let hdrs = &input[1..];
            verify_headers(hdrs, false, &mut out);
            let mut msg = b"SGHDR01".to_vec();
            msg.extend_from_slice(hdrs);
            out.extend(sha(&msg));
        }
        1 => {
            assert_eq!(input.len(), TIP_LEN);
            let hdrs = &input[1..1 + 13 * 80];
            let payload = &input[1 + 13 * 80..];
            verify_headers(hdrs, true, &mut out);
            verify_tip_bip325_coinbase(hdrs, payload, &mut out);
        }
        _ => panic!("unsupported signet claim mode"),
    }
    out
}
