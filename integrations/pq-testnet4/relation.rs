//! Two deliberately small, fixed Testnet4 relations. Bitcoin hashes are in
//! internal byte order. Claim matching at the caller pins the chain and output.
use risc0_zkvm::sha::{Impl, Sha256};

pub const STATE_LEN: usize = 1 + 5 * 80 + 4 * 141;
pub const PAYMENT_LEN: usize = 1 + 13 * 80 + 113 + 32;
const GENESIS: [u8; 32] = [0x43, 0xf0, 0x8b, 0xda, 0xb0, 0x50, 0xe3, 0x5b, 0x56, 0x7c, 0x86, 0x4b, 0x91, 0xf4, 0x7f, 0x50, 0xae, 0x72, 0x5a, 0xe2, 0xde, 0x53, 0xbc, 0xfb, 0xba, 0xf2, 0x84, 0xda, 0x00, 0x00, 0x00, 0x00];

fn sha(x: &[u8]) -> [u8; 32] {
    Impl::hash_bytes(x).as_bytes().try_into().unwrap()
}
fn hash(x: &[u8]) -> [u8; 32] { sha(&sha(x)) }
fn word(x: &[u8]) -> u32 { u32::from_le_bytes(x.try_into().unwrap()) }
fn amount(x: &[u8]) -> u64 { u64::from_le_bytes(x.try_into().unwrap()) }

// Both windows are strictly inside one period, with no min-difficulty
// exception in the second. No target interpolation or free target input.
fn headers(h: &[u8], payment: bool, out: &mut Vec<u8>) {
    let (bits, work, start) = if payment {
        (0x1c3fffc0u32, 17180131332u64, 3980u32)
    } else {
        (0x1d00ffff, 4295032833, 0)
    };
    let mut target = [0u8; 32];
    let offset = ((bits >> 24) - 3) as usize;
    target[offset..offset+3].copy_from_slice(&bits.to_le_bytes()[..3]);
    let mut times = Vec::new();
    let mut prev = [0u8; 32];
    for (i, header) in h.chunks_exact(80).enumerate() {
        let id = hash(header);
        let time = word(&header[68..72]);
        assert_eq!(word(&header[72..76]), bits);
        assert!(id.iter().rev().cmp(target.iter().rev()).is_le());
        if i == 0 {
            if !payment { assert_eq!(id, GENESIS); }
            out.extend(start.to_le_bytes());
            out.extend(id);
        } else {
            assert_eq!(&header[4..36], &prev);
            assert!((word(&header[..4]) as i32) >= 4);
            if payment { assert!(time as u64 <= times[i-1] + 1200u64); }
        }
        if i > 0 && (!payment || i >= 11) {
            let mut past = times[i.saturating_sub(11)..].to_vec();
            past.sort_unstable();
            assert!(time as u64 > past[past.len()/2]);
        }
        times.push(time as u64);
        prev = id;
    }
    out.extend((start + times.len() as u32 - 1).to_le_bytes());
    out.extend(prev);
    // Includes genesis for chainstate. Only the two post-context headers
    // contribute to payment confirmation work.
    out.extend((work * if payment { 2 } else { 5 }).to_le_bytes());
}

// One coinbase per block. Genesis outputs never enter the spendable set.
// The entire non-OP_RETURN set is serialized in creation order, with
// height and coinbase bit. No digest of a host-supplied UTXO set is trusted.
fn state(h: &[u8], transactions: &[u8], out: &mut Vec<u8>) {
    let mut set = b"T4UTXO1".to_vec();
    let mut total = 0u64;
    let mut ids = Vec::new();
    for (i, tx) in transactions.chunks_exact(141).enumerate() {
        let height = (i + 1) as u32;
        let id = hash(tx);
        assert_eq!(id.as_slice(), &h[80*(i+1)+36..80*(i+1)+68]);
        assert!(!ids.contains(&id));
        ids.push(id);
        assert_eq!(&tx[..5], &[1,0,0,0,1]);
        assert_eq!(&tx[5..37], &[0; 32]);
        assert_eq!(word(&tx[37..41]), u32::MAX);
        assert_eq!(tx[41], 9);
        assert_eq!(tx[42], 0x50 + height as u8);
        assert_eq!(word(&tx[51..55]), u32::MAX);
        assert_eq!(tx[55], 2);
        let sats = amount(&tx[56..64]);
        assert_eq!(sats, 5_000_000_000);
        assert_eq!(&tx[64..68], &[25,0x76,0xa9,20]);
        assert_eq!(&tx[88..90], &[0x88,0xac]);
        assert_eq!(amount(&tx[90..98]), 0);
        assert_eq!(&tx[98..105], &[38,0x6a,36,0xaa,0x21,0xa9,0xed]);
        assert_eq!(word(&tx[137..]), 0);
        set.extend(id);
        set.extend(0u32.to_le_bytes());
        set.extend(height.to_le_bytes());
        set.push(1);
        set.extend(&tx[56..90]);
        total += sats;
    }
    out.extend((ids.len() as u32).to_le_bytes());
    out.extend(total.to_le_bytes());
    out.extend(sha(&set));
}

// Fixed non-witness serialization of a one-input, two-output payment.
// No signatures, witness bytes or ownership assumptions enter this claim.
fn payment(h: &[u8], data: &[u8], out: &mut Vec<u8>) {
    let (tx, sibling) = data.split_at(113);
    assert_eq!(&tx[..5], &[2,0,0,0,1]);
    assert_ne!(&tx[5..37], &[0; 32]);
    assert_eq!(tx[41], 0);
    assert_eq!(tx[46], 2);
    assert_eq!(&tx[55..58], &[22,0,20]);
    assert_eq!(&tx[86..89], &[22,0,20]);
    assert_eq!(word(&tx[109..]), 0);
    let sats = amount(&tx[78..86]);
    assert!(sats > 0 && amount(&tx[47..55]).checked_add(sats).unwrap() <= 2_100_000_000_000_000);
    let id = hash(tx);
    assert_ne!(id.as_slice(), sibling);
    let block = &h[880..960];
    assert_eq!(&hash(&[sibling, &id].concat()), &block[36..68]);
    out.extend(3991u32.to_le_bytes());
    out.extend(hash(block));
    out.extend(id);
    out.extend(1u32.to_le_bytes());
    out.extend(&tx[78..109]);
}

pub fn evaluate(input: &[u8]) -> Vec<u8> {
    let mut out = b"T4ZK\x01".to_vec();
    out.push(input[0]);
    out.extend(GENESIS);
    match input[0] {
        0 => {
            assert_eq!(input.len(), STATE_LEN);
            headers(&input[1..401], false, &mut out);
            state(&input[1..401], &input[401..], &mut out);
        }
        1 => {
            assert_eq!(input.len(), PAYMENT_LEN);
            headers(&input[1..1041], true, &mut out);
            payment(&input[1..1041], &input[1041..], &mut out);
        }
        _ => panic!("unsupported claim"),
    }
    out
}
