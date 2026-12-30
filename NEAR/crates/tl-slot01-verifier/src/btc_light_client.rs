//! Bitcoin PoW / MTP / cumulative-chainwork header light client and SPV inclusion verifier
//! modeled on `Near-One/btc-light-client-contract`, with pluggable `Sha256Fn` so NEAR WASM
//! contracts use the bit-for-bit equivalent `near_sdk::env::sha256` host precompile.
//!
//! Enforces:
//! - 80-byte Bitcoin header PoW target check (`double_sha256(header) <= target(nBits)`),
//! - Median-Time-Past (MTP) check across up to 11 ancestors,
//! - Cumulative U256 chainwork tracking and heaviest-chain selection with reorg orphan eviction,
//! - Confirmation depth `>= min_confirmations` on the current canonical mainchain,
//! - Witness-aware Bitcoin tx decoding with explicit 64-byte stripped-tx rejection
//!   (`Near-One/btc-light-client-contract` v2 Merkle inner-node forgery defense),
//! - Exact 40-byte `TLNEAR01 || anchor_tag32` `0`-sat `OP_RETURN` extraction.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const TLNEAR01_MAGIC: &[u8; 8] = b"TLNEAR01";

pub type Sha256Fn = fn(&[u8]) -> [u8; 32];

pub fn native_sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn double_sha256_with(data: &[u8], sha256: Sha256Fn) -> [u8; 32] {
    sha256(&sha256(data))
}

pub fn reverse32(mut b: [u8; 32]) -> [u8; 32] {
    b.reverse();
    b
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BtcNetwork {
    Mainnet,
    Testnet4,
    Regtest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedTlAnchorTx {
    pub txid_hex: String,
    pub wtxid_hex: String,
    pub stripped_len: usize,
    pub segwit: bool,
    pub anchor_tag_hex: String,
}

struct TxCursor<'a> {
    raw: &'a [u8],
    off: usize,
}

impl<'a> TxCursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.off.checked_add(n).ok_or("tx cursor overflow")?;
        let slice = self.raw.get(self.off..end).ok_or("truncated Bitcoin tx")?;
        self.off = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn compact_size(&mut self) -> Result<usize, String> {
        let a = self.u8()?;
        match a {
            0..=252 => Ok(a as usize),
            253 => {
                let v = u16::from_le_bytes(self.take(2)?.try_into().unwrap());
                if v < 253 {
                    return Err("noncanonical CompactSize u16".into());
                }
                Ok(v as usize)
            }
            254 => {
                let v = u32::from_le_bytes(self.take(4)?.try_into().unwrap());
                if v <= 0xffff {
                    return Err("noncanonical CompactSize u32".into());
                }
                Ok(v as usize)
            }
            255 => {
                let v = u64::from_le_bytes(self.take(8)?.try_into().unwrap());
                if v <= 0xffff_ffff || v > 1_000_000 {
                    return Err("out-of-range CompactSize u64".into());
                }
                Ok(v as usize)
            }
        }
    }

    fn script(&mut self, max_len: usize) -> Result<&'a [u8], String> {
        let n = self.compact_size()?;
        if n > max_len {
            return Err("oversized script".into());
        }
        self.take(n)
    }
}

/// Parses a raw legacy or SegWit Bitcoin transaction, explicitly rejects 64-byte stripped
/// transactions (CVE-2018-17144 / `Near-One/btc-light-client-contract` v2 mitigation),
/// and verifies exactly one `0`-sat `OP_RETURN (TLNEAR01 || expected_anchor_tag)` output.
pub fn verify_tlnear01_transaction_with(
    raw_tx: &[u8],
    expected_anchor_tag: &[u8; 32],
    sha256: Sha256Fn,
) -> Result<ParsedTlAnchorTx, String> {
    if !(10..=250_000).contains(&raw_tx.len()) {
        return Err("invalid Bitcoin transaction byte length".into());
    }
    let mut c = TxCursor { raw: raw_tx, off: 0 };
    let version = c.take(4)?;
    let mut segwit = false;
    if c.raw.get(c.off) == Some(&0) {
        if c.raw.get(c.off + 1) != Some(&1) {
            return Err("unsupported SegWit marker/flag".into());
        }
        segwit = true;
        c.take(2)?;
    }
    let vin_start = c.off;
    let n_vin = c.compact_size()?;
    if !(1..=256).contains(&n_vin) {
        return Err("invalid input count".into());
    }
    for _ in 0..n_vin {
        c.take(36)?;
        c.script(10_000)?;
        c.take(4)?;
    }
    let n_vout = c.compact_size()?;
    if !(1..=256).contains(&n_vout) {
        return Err("invalid output count".into());
    }
    let mut matched_tag: Option<[u8; 32]> = None;
    let mut tag_output_count = 0usize;
    for _ in 0..n_vout {
        let value_sats = u64::from_le_bytes(c.take(8)?.try_into().unwrap());
        let spk = c.script(10_000)?;
        if spk.len() >= 10 && spk[0] == 0x6a && spk[1] == 0x28 && &spk[2..10] == TLNEAR01_MAGIC {
            tag_output_count += 1;
            if spk.len() != 42 || value_sats != 0 {
                return Err("malformed TLNEAR01 OP_RETURN length or non-zero satoshi value".into());
            }
            let mut tag = [0u8; 32];
            tag.copy_from_slice(&spk[10..42]);
            matched_tag = Some(tag);
        }
    }
    let vout_end = c.off;
    if segwit {
        let mut any_nonempty_witness = false;
        for _ in 0..n_vin {
            let items = c.compact_size()?;
            if items > 256 {
                return Err("excessive witness stack items".into());
            }
            if items > 0 {
                any_nonempty_witness = true;
            }
            for _ in 0..items {
                let item_len = c.compact_size()?;
                if item_len > 150_000 {
                    return Err("oversized witness item".into());
                }
                c.take(item_len)?;
            }
        }
        if !any_nonempty_witness {
            return Err("SegWit flag set with empty witnesses".into());
        }
    }
    let locktime = c.take(4)?;
    if c.off != raw_tx.len() {
        return Err("trailing bytes after Bitcoin transaction".into());
    }

    let mut stripped = Vec::with_capacity(4 + (vout_end - vin_start) + 4);
    stripped.extend_from_slice(version);
    stripped.extend_from_slice(&raw_tx[vin_start..vout_end]);
    stripped.extend_from_slice(locktime);

    if stripped.len() == 64 {
        return Err(
            "64-byte stripped transaction forbidden (Merkle inner-node collision defense)".into(),
        );
    }
    if tag_output_count != 1 {
        return Err(format!(
            "expected exactly 1 TLNEAR01 output, found {tag_output_count}"
        ));
    }
    let tag = matched_tag.unwrap();
    if &tag != expected_anchor_tag {
        return Err("TLNEAR01 OP_RETURN anchor_tag mismatch".into());
    }

    let txid = reverse32(double_sha256_with(&stripped, sha256));
    let wtxid = reverse32(double_sha256_with(raw_tx, sha256));
    Ok(ParsedTlAnchorTx {
        txid_hex: hex::encode(txid),
        wtxid_hex: hex::encode(wtxid),
        stripped_len: stripped.len(),
        segwit,
        anchor_tag_hex: hex::encode(tag),
    })
}

pub fn u256_cmp(a: &[u8; 32], b: &[u8; 32]) -> std::cmp::Ordering {
    a.cmp(b)
}

pub fn u256_add(a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let s = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = (s & 0xff) as u8;
        carry = s >> 8;
    }
    if carry != 0 {
        None
    } else {
        Some(out)
    }
}

pub fn target_from_bits(bits: u32) -> Result<[u8; 32], String> {
    let exp = ((bits >> 24) & 0xff) as usize;
    let mant = bits & 0x00ff_ffff;
    if mant == 0 || (mant & 0x0080_0000) != 0 {
        return Err("invalid negative or zero compact nBits mantissa".into());
    }
    let mut target = [0u8; 32];
    let bytes = [
        ((mant >> 16) & 0xff) as u8,
        ((mant >> 8) & 0xff) as u8,
        (mant & 0xff) as u8,
    ];
    if exp <= 3 {
        let shift = 3 - exp;
        let v = mant >> (8 * shift);
        if v == 0 {
            return Err("zero PoW target".into());
        }
        target[29] = ((v >> 16) & 0xff) as u8;
        target[30] = ((v >> 8) & 0xff) as u8;
        target[31] = (v & 0xff) as u8;
    } else if exp <= 32 {
        let start = 32 - exp;
        for (j, &b) in bytes.iter().enumerate() {
            if start + j < 32 {
                target[start + j] = b;
            }
        }
    } else {
        return Err("compact nBits exponent > 32 overflows 256-bit target".into());
    }
    Ok(target)
}

pub fn work_from_bits(bits: u32) -> Result<[u8; 32], String> {
    let target = target_from_bits(bits)?;
    let first_nz = target.iter().position(|&b| b != 0).ok_or("zero target")?;
    let mut d_bytes = [0u8; 8];
    let take = (32 - first_nz).min(8);
    d_bytes[8 - take..8].copy_from_slice(&target[first_nz..first_nz + take]);
    let d = u128::from(u64::from_be_bytes(d_bytes)) + 1;
    let num: u128 = 1u128 << 96;
    let q = num / d;
    let rem_bytes = 32 - first_nz - take;
    let shift_bytes = 20usize.saturating_sub(rem_bytes);
    let q_be = q.to_be_bytes();
    let mut work = [0u8; 32];
    for (idx, &b) in q_be.iter().enumerate() {
        let rev_from_end = 15 - idx + shift_bytes;
        if rev_from_end < 32 {
            work[31 - rev_from_end] = b;
        }
    }
    if work.iter().all(|&b| b == 0) {
        work[31] = 1;
    }
    Ok(work)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredBtcHeader {
    pub block_hash_hex: String,
    pub prev_block_hash_hex: String,
    pub merkle_root_le: [u8; 32],
    pub version: i32,
    pub time: u32,
    pub bits: u32,
    pub nonce: u32,
    pub height: u64,
    pub cumulative_work_be: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BtcLightClient {
    pub network: BtcNetwork,
    pub min_confirmations: u64,
    pub initial_hash_hex: String,
    pub tip_hash_hex: String,
    pub headers_pool: BTreeMap<String, StoredBtcHeader>,
    pub mainchain_height_to_hash: BTreeMap<u64, String>,
    pub mainchain_hash_to_height: BTreeMap<String, u64>,
}

#[allow(clippy::type_complexity)]
pub fn parse_btc_header_80_with(
    raw80: &[u8],
    sha256: Sha256Fn,
) -> Result<(String, String, [u8; 32], i32, u32, u32, u32, [u8; 32]), String> {
    if raw80.len() != 80 {
        return Err("expected 80-byte Bitcoin block header".into());
    }
    let version = i32::from_le_bytes(raw80[0..4].try_into().unwrap());
    if version < 4 {
        return Err("bad-version: Bitcoin header version must be >= 4".into());
    }
    let mut prev_le: [u8; 32] = raw80[4..36].try_into().unwrap();
    prev_le.reverse();
    let prev_hex = hex::encode(prev_le);

    let merkle_root_le: [u8; 32] = raw80[36..68].try_into().unwrap();
    let time = u32::from_le_bytes(raw80[68..72].try_into().unwrap());
    let bits = u32::from_le_bytes(raw80[72..76].try_into().unwrap());
    let nonce = u32::from_le_bytes(raw80[76..80].try_into().unwrap());

    let hash_le = double_sha256_with(raw80, sha256);
    let hash_be = reverse32(hash_le);
    let target_be = target_from_bits(bits)?;
    if u256_cmp(&hash_be, &target_be) == std::cmp::Ordering::Greater {
        return Err("high-hash: Bitcoin header does not satisfy compact nBits PoW target".into());
    }
    let hash_hex = hex::encode(hash_be);
    Ok((
        hash_hex,
        prev_hex,
        merkle_root_le,
        version,
        time,
        bits,
        nonce,
        hash_be,
    ))
}

impl BtcLightClient {
    pub fn from_trusted_anchor_header_with(
        network: BtcNetwork,
        min_confirmations: u64,
        anchor_height: u64,
        raw_header_80: &[u8],
        sha256: Sha256Fn,
    ) -> Result<Self, String> {
        if min_confirmations == 0 || min_confirmations > 100 {
            return Err("min_confirmations must be in 1..=100".into());
        }
        let (hash_hex, prev_hex, merkle_root_le, version, time, bits, nonce, _) =
            parse_btc_header_80_with(raw_header_80, sha256)?;
        let work = work_from_bits(bits)?;
        let stored = StoredBtcHeader {
            block_hash_hex: hash_hex.clone(),
            prev_block_hash_hex: prev_hex,
            merkle_root_le,
            version,
            time,
            bits,
            nonce,
            height: anchor_height,
            cumulative_work_be: work,
        };
        let mut headers_pool = BTreeMap::new();
        headers_pool.insert(hash_hex.clone(), stored);
        let mut mainchain_height_to_hash = BTreeMap::new();
        mainchain_height_to_hash.insert(anchor_height, hash_hex.clone());
        let mut mainchain_hash_to_height = BTreeMap::new();
        mainchain_hash_to_height.insert(hash_hex.clone(), anchor_height);

        Ok(Self {
            network,
            min_confirmations,
            initial_hash_hex: hash_hex.clone(),
            tip_hash_hex: hash_hex,
            headers_pool,
            mainchain_height_to_hash,
            mainchain_hash_to_height,
        })
    }

    pub fn submit_header_with(
        &mut self,
        raw_header_80: &[u8],
        sha256: Sha256Fn,
    ) -> Result<StoredBtcHeader, String> {
        let (hash_hex, prev_hex, merkle_root_le, version, time, bits, nonce, _) =
            parse_btc_header_80_with(raw_header_80, sha256)?;
        if let Some(existing) = self.headers_pool.get(&hash_hex) {
            return Ok(existing.clone());
        }
        let parent = self
            .headers_pool
            .get(&prev_hex)
            .ok_or_else(|| format!("orphan header: parent {prev_hex} not found"))?
            .clone();

        // Median-Time-Past check across up to 11 ancestors
        let mut times = Vec::with_capacity(11);
        let mut cur_hash = prev_hex.clone();
        for _ in 0..11 {
            if let Some(h) = self.headers_pool.get(&cur_hash) {
                times.push(h.time);
                cur_hash = h.prev_block_hash_hex.clone();
            } else {
                break;
            }
        }
        if !times.is_empty() {
            times.sort_unstable();
            let mtp = times[times.len() / 2];
            if time <= mtp {
                return Err("time-too-old: header timestamp <= median-time-past".into());
            }
        }

        let work = work_from_bits(bits)?;
        let cumulative_work_be =
            u256_add(&parent.cumulative_work_be, &work).ok_or("cumulative chainwork overflow")?;
        let height = parent.height + 1;

        let stored = StoredBtcHeader {
            block_hash_hex: hash_hex.clone(),
            prev_block_hash_hex: prev_hex,
            merkle_root_le,
            version,
            time,
            bits,
            nonce,
            height,
            cumulative_work_be,
        };
        self.headers_pool.insert(hash_hex.clone(), stored.clone());

        let tip_work = self
            .headers_pool
            .get(&self.tip_hash_hex)
            .expect("tip must exist")
            .cumulative_work_be;
        if u256_cmp(&cumulative_work_be, &tip_work) == std::cmp::Ordering::Greater {
            self.reorg_mainchain_to(&hash_hex)?;
        }
        Ok(stored)
    }

    fn reorg_mainchain_to(&mut self, new_tip_hex: &str) -> Result<(), String> {
        let mut chain = Vec::new();
        let mut cur = new_tip_hex.to_owned();
        loop {
            let hdr = self
                .headers_pool
                .get(&cur)
                .ok_or("missing ancestor during reorg")?;
            chain.push((hdr.height, hdr.block_hash_hex.clone()));
            if cur == self.initial_hash_hex {
                break;
            }
            cur = hdr.prev_block_hash_hex.clone();
        }
        self.mainchain_height_to_hash.clear();
        self.mainchain_hash_to_height.clear();
        for (h, hash) in chain {
            self.mainchain_height_to_hash.insert(h, hash.clone());
            self.mainchain_hash_to_height.insert(hash, h);
        }
        self.tip_hash_hex = new_tip_hex.to_owned();
        Ok(())
    }

    pub fn tip_height(&self) -> u64 {
        self.headers_pool
            .get(&self.tip_hash_hex)
            .map(|h| h.height)
            .unwrap_or(0)
    }

    /// Returns `Some((height, confirmations))` if and only if `block_hash_hex` is currently
    /// on the heaviest canonical mainchain (not orphaned by a reorg).
    pub fn canonical_confirmations(&self, block_hash_hex: &str) -> Option<(u64, u64)> {
        let height = *self.mainchain_hash_to_height.get(block_hash_hex)?;
        let tip = self.tip_height();
        if tip < height {
            return None;
        }
        Some((height, tip - height + 1))
    }

    pub fn is_canonical_confirmed(&self, block_hash_hex: &str, expected_height: u64) -> Result<u64, String> {
        let (height, confs) = self
            .canonical_confirmations(block_hash_hex)
            .ok_or_else(|| "Bitcoin block is NOT on the canonical mainchain (orphaned/reorged or unknown)".to_owned())?;
        if height != expected_height {
            return Err(format!(
                "Bitcoin block height mismatch: canonical={height}, claimed={expected_height}"
            ));
        }
        if confs < self.min_confirmations {
            return Err(format!(
                "insufficient Bitcoin confirmations: {confs} < {}",
                self.min_confirmations
            ));
        }
        Ok(confs)
    }

    /// Verifies Bitcoin SPV Merkle inclusion of `raw_tx` inside canonical confirmed `block_hash_hex`,
    /// rejecting 64-byte stripped transactions and verifying `TLNEAR01 || expected_anchor_tag`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_tx_inclusion_with(
        &self,
        raw_tx: &[u8],
        block_hash_hex: &str,
        expected_height: u64,
        tx_index: u32,
        merkle_branch_le: &[[u8; 32]],
        expected_anchor_tag: &[u8; 32],
        sha256: Sha256Fn,
    ) -> Result<(ParsedTlAnchorTx, u64), String> {
        let confs = self.is_canonical_confirmed(block_hash_hex, expected_height)?;
        let hdr = self
            .headers_pool
            .get(block_hash_hex)
            .ok_or("header missing")?;
        let parsed = verify_tlnear01_transaction_with(raw_tx, expected_anchor_tag, sha256)?;
        let txid_be: [u8; 32] = hex::decode(&parsed.txid_hex)
            .map_err(|_| "txid hex".to_owned())?
            .try_into()
            .map_err(|_| "txid len".to_owned())?;
        let mut cur = reverse32(txid_be);
        let mut idx = tx_index;
        for sib in merkle_branch_le {
            let mut cat = [0u8; 64];
            if idx & 1 == 0 {
                cat[..32].copy_from_slice(&cur);
                cat[32..].copy_from_slice(sib);
            } else {
                cat[..32].copy_from_slice(sib);
                cat[32..].copy_from_slice(&cur);
            }
            cur = double_sha256_with(&cat, sha256);
            idx >>= 1;
        }
        if idx != 0 {
            return Err("tx_index exceeds Merkle branch depth".into());
        }
        if cur != hdr.merkle_root_le {
            return Err("Bitcoin SPV Merkle root mismatch".into());
        }
        Ok((parsed, confs))
    }
}
