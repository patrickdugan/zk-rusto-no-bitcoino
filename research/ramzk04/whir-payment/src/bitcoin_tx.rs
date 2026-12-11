//! Bounded Bitcoin transaction stripping, Merkle branch derivation, and
//! RAMZK-03 native payment receipt ingestion.
//!
//! All parsers are strictly bounded and reject non-canonical varints, trailing
//! bytes, truncated inputs, or mismatches against the authenticated Core receipt.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_TX_BLOCKS: usize = 3;
/// Maximum stripped (non-witness) Bitcoin transaction length in bytes (3 SHA-256 blocks).
pub const MAX_TX_BYTES: usize = MAX_TX_BLOCKS * 64 - 9; // 183 bytes
pub const MIN_TX_BYTES: usize = 60;
pub const MAX_INPUTS: usize = 2;
pub const MAX_OUTPUTS: usize = 4;
pub const MAX_SCRIPT_SIG_LEN: usize = 40;
pub const MAX_SCRIPT_PUBKEY_LEN: usize = 34;
pub const MAX_MERKLE_DEPTH: usize = 4;

/// Subset of the RAMZK-03 honest native payment receipt consumed by RAMZK-04.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ramzk03PaymentReceipt {
    pub schema: String,
    pub execution_layer: String,
    pub chain: String,
    pub txid: String,
    pub vout: u32,
    pub invoice_script_hex: String,
    pub amount_sat: u64,
    pub blockhash: String,
    pub height: u64,
    pub confirmations: u64,
    pub required_confirmations: u64,
    pub tip: String,
    pub transaction_count: usize,
    pub transaction_index: usize,
    pub block_txids: Vec<String>,
    pub merkle_root: String,
    pub header_hex: String,
    pub raw_transaction_hex: String,
    pub core_txoutproof_bytes: usize,
    pub core_inclusion_verified: bool,
    pub independent_merkle_root_verified: bool,
    pub exact_invoice_verified: bool,
    pub active_chain_snapshot_verified: bool,
    pub core_version: u64,
    pub binary_sha256: std::collections::BTreeMap<String, String>,
}

/// Public statement proved inside the R1CS payment inclusion relation.
///
/// External observations from Bitcoin Core (active-chain membership, cumulative
/// work, and >=6 confirmations) authenticate `blockhash_internal` separately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicPaymentStatement {
    /// Internal byte order of SHA256d(header_80) (reverse of Bitcoin display hex).
    pub blockhash_internal: [u8; 32],
    /// Target transaction output index (`vout`).
    pub output_index: u32,
    /// Exact length of `recipient_script` in `1..=MAX_SCRIPT_PUBKEY_LEN`.
    pub recipient_script_len: u8,
    /// Target `scriptPubKey` bytes, canonically zero-padded after `recipient_script_len`.
    pub recipient_script: [u8; MAX_SCRIPT_PUBKEY_LEN],
    /// Exact payment output amount in satoshis.
    pub amount_sat: u64,
}

impl PublicPaymentStatement {
    /// Canonical 79-byte serialization matching the exact public input wire order.
    pub fn to_public_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(79);
        out.extend_from_slice(&self.blockhash_internal);
        out.extend_from_slice(&self.output_index.to_le_bytes());
        out.push(self.recipient_script_len);
        out.extend_from_slice(&self.recipient_script);
        out.extend_from_slice(&self.amount_sat.to_le_bytes());
        debug_assert_eq!(out.len(), 79);
        out
    }

    pub fn blockhash_display_hex(&self) -> String {
        let mut rev = self.blockhash_internal;
        rev.reverse();
        hex::encode(rev)
    }

    pub fn recipient_script_hex(&self) -> String {
        hex::encode(&self.recipient_script[..self.recipient_script_len as usize])
    }
}

/// Private witness for the Bitcoin payment inclusion R1CS relation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentInclusionWitness {
    pub header_80: [u8; 80],
    pub stripped_tx: Vec<u8>,
    pub merkle_siblings: [[u8; 32]; MAX_MERKLE_DEPTH],
    pub merkle_is_right: [bool; MAX_MERKLE_DEPTH],
    pub merkle_active: [bool; MAX_MERKLE_DEPTH],
    pub merkle_depth: usize,
    pub txid_internal: [u8; 32],
    pub merkle_root_internal: [u8; 32],
    pub parsed_tx: ParsedStrippedTx,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedInput {
    pub offset: usize,
    pub script_sig_len: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedOutput {
    pub offset: usize,
    pub amount_sat: u64,
    pub script_pubkey_len: usize,
    pub script_pubkey: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedStrippedTx {
    pub version: [u8; 4],
    pub inputs: Vec<ParsedInput>,
    pub outputs: Vec<ParsedOutput>,
    pub locktime: [u8; 4],
    pub vout_count_offset: usize,
    pub locktime_offset: usize,
}

pub fn sha256d(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    Sha256::digest(first).into()
}

pub fn decode_hash_display_to_internal(hex_str: &str) -> Result<[u8; 32], String> {
    let mut bytes = hex::decode(hex_str).map_err(|e| format!("invalid hash hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("expected 32-byte hash, got {}", bytes.len()));
    }
    bytes.reverse();
    bytes
        .try_into()
        .map_err(|_| "hash slice conversion failed".to_owned())
}

fn read_compact_size_single_byte(data: &[u8], cursor: &mut usize) -> Result<usize, String> {
    if *cursor >= data.len() {
        return Err("unexpected EOF reading compact size".to_owned());
    }
    let val = data[*cursor];
    if val >= 0xfd {
        return Err(format!(
            "multi-byte compact size 0x{val:02x} exceeds bounded single-byte parser"
        ));
    }
    *cursor += 1;
    Ok(val as usize)
}

fn read_compact_size_general(data: &[u8], cursor: &mut usize) -> Result<usize, String> {
    if *cursor >= data.len() {
        return Err("unexpected EOF reading compact size".to_owned());
    }
    let prefix = data[*cursor];
    *cursor += 1;
    match prefix {
        0..=0xfc => Ok(prefix as usize),
        0xfd => {
            if *cursor + 2 > data.len() {
                return Err("truncated 2-byte compact size".to_owned());
            }
            let v = u16::from_le_bytes([data[*cursor], data[*cursor + 1]]) as usize;
            if v < 0xfd {
                return Err("non-canonical 2-byte compact size".to_owned());
            }
            *cursor += 2;
            Ok(v)
        }
        0xfe => {
            if *cursor + 4 > data.len() {
                return Err("truncated 4-byte compact size".to_owned());
            }
            let v = u32::from_le_bytes(data[*cursor..*cursor + 4].try_into().unwrap()) as usize;
            if v <= 0xffff {
                return Err("non-canonical 4-byte compact size".to_owned());
            }
            *cursor += 4;
            Ok(v)
        }
        0xff => Err("64-bit compact size exceeds bounded parser".to_owned()),
    }
}

/// Strip BIP-141 SegWit marker/flag/witness fields from a raw Bitcoin transaction,
/// returning the canonical non-witness serialization whose SHA256d is the txid.
pub fn strip_segwit_transaction(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() > 65_536 {
        return Err("raw transaction exceeds 64 KiB parser bound".to_owned());
    }
    if raw.len() < 10 {
        return Err("raw transaction too short".to_owned());
    }
    let mut cursor = 0usize;
    let version = &raw[0..4];
    cursor += 4;

    let is_segwit = raw[cursor] == 0x00 && raw[cursor + 1] == 0x01;
    if is_segwit {
        cursor += 2;
    }

    let body_start = cursor;
    let vin_count = read_compact_size_general(raw, &mut cursor)?;
    if vin_count == 0 || vin_count > 1024 {
        return Err(format!("invalid vin_count {vin_count}"));
    }
    for _ in 0..vin_count {
        if cursor + 36 > raw.len() {
            return Err("truncated tx input outpoint".to_owned());
        }
        cursor += 36;
        let script_len = read_compact_size_general(raw, &mut cursor)?;
        if cursor + script_len + 4 > raw.len() {
            return Err("truncated tx input scriptSig/sequence".to_owned());
        }
        cursor += script_len + 4;
    }

    let vout_count = read_compact_size_general(raw, &mut cursor)?;
    if vout_count == 0 || vout_count > 1024 {
        return Err(format!("invalid vout_count {vout_count}"));
    }
    for _ in 0..vout_count {
        if cursor + 8 > raw.len() {
            return Err("truncated tx output value".to_owned());
        }
        cursor += 8;
        let script_len = read_compact_size_general(raw, &mut cursor)?;
        if cursor + script_len > raw.len() {
            return Err("truncated tx output scriptPubKey".to_owned());
        }
        cursor += script_len;
    }
    let body_end = cursor;

    if is_segwit {
        for _ in 0..vin_count {
            let stack_items = read_compact_size_general(raw, &mut cursor)?;
            if stack_items > 1024 {
                return Err("witness stack exceeds parser bound".to_owned());
            }
            for _ in 0..stack_items {
                let item_len = read_compact_size_general(raw, &mut cursor)?;
                if cursor + item_len > raw.len() {
                    return Err("truncated witness stack item".to_owned());
                }
                cursor += item_len;
            }
        }
    }

    if cursor + 4 != raw.len() {
        return Err(format!(
            "trailing or missing locktime bytes: cursor={cursor}, len={}",
            raw.len()
        ));
    }
    let locktime = &raw[cursor..cursor + 4];

    let mut stripped = Vec::with_capacity(4 + (body_end - body_start) + 4);
    stripped.extend_from_slice(version);
    stripped.extend_from_slice(&raw[body_start..body_end]);
    stripped.extend_from_slice(locktime);
    Ok(stripped)
}

/// Strictly parse a stripped (non-witness) Bitcoin transaction within the circuit bounds.
pub fn parse_stripped_tx_bounded(stripped: &[u8]) -> Result<ParsedStrippedTx, String> {
    if stripped.len() < MIN_TX_BYTES || stripped.len() > MAX_TX_BYTES {
        return Err(format!(
            "stripped tx length {} outside [{MIN_TX_BYTES}, {MAX_TX_BYTES}]",
            stripped.len()
        ));
    }
    if stripped.len() == 64 {
        return Err("64-byte stripped transaction forbidden (Merkle leaf/node ambiguity)".to_owned());
    }
    let version: [u8; 4] = stripped[0..4].try_into().unwrap();
    let mut cursor = 4usize;

    let vin_count = read_compact_size_single_byte(stripped, &mut cursor)?;
    if !(1..=MAX_INPUTS).contains(&vin_count) {
        return Err(format!(
            "vin_count {vin_count} outside circuit bound 1..={MAX_INPUTS}"
        ));
    }

    let mut inputs = Vec::with_capacity(vin_count);
    for _ in 0..vin_count {
        let offset = cursor;
        if cursor + 36 >= stripped.len() {
            return Err("truncated input outpoint".to_owned());
        }
        cursor += 36;
        let script_sig_len = read_compact_size_single_byte(stripped, &mut cursor)?;
        if script_sig_len > MAX_SCRIPT_SIG_LEN {
            return Err(format!(
                "scriptSig_len {script_sig_len} exceeds circuit bound {MAX_SCRIPT_SIG_LEN}"
            ));
        }
        if cursor + script_sig_len + 4 > stripped.len() {
            return Err("truncated input scriptSig/sequence".to_owned());
        }
        cursor += script_sig_len + 4;
        inputs.push(ParsedInput {
            offset,
            script_sig_len,
        });
    }

    let vout_count_offset = cursor;
    let vout_count = read_compact_size_single_byte(stripped, &mut cursor)?;
    if !(1..=MAX_OUTPUTS).contains(&vout_count) {
        return Err(format!(
            "vout_count {vout_count} outside circuit bound 1..={MAX_OUTPUTS}"
        ));
    }

    let mut outputs = Vec::with_capacity(vout_count);
    for _ in 0..vout_count {
        let offset = cursor;
        if cursor + 9 > stripped.len() {
            return Err("truncated output header".to_owned());
        }
        let amount_sat = u64::from_le_bytes(stripped[cursor..cursor + 8].try_into().unwrap());
        cursor += 8;
        let script_pubkey_len = read_compact_size_single_byte(stripped, &mut cursor)?;
        if !(1..=MAX_SCRIPT_PUBKEY_LEN).contains(&script_pubkey_len) {
            return Err(format!(
                "scriptPubKey_len {script_pubkey_len} outside circuit bound 1..={MAX_SCRIPT_PUBKEY_LEN}"
            ));
        }
        if cursor + script_pubkey_len > stripped.len() {
            return Err("truncated output scriptPubKey".to_owned());
        }
        let script_pubkey = stripped[cursor..cursor + script_pubkey_len].to_vec();
        cursor += script_pubkey_len;
        outputs.push(ParsedOutput {
            offset,
            amount_sat,
            script_pubkey_len,
            script_pubkey,
        });
    }

    let locktime_offset = cursor;
    if cursor + 4 != stripped.len() {
        return Err(format!(
            "locktime alignment mismatch: locktime_offset={locktime_offset}, len={}",
            stripped.len()
        ));
    }
    let locktime: [u8; 4] = stripped[cursor..cursor + 4].try_into().unwrap();
    Ok(ParsedStrippedTx {
        version,
        inputs,
        outputs,
        locktime,
        vout_count_offset,
        locktime_offset,
    })
}

/// Compute Bitcoin Merkle root and authentication path for `tx_index` in `txids_internal`.
pub fn compute_merkle_branch(
    txids_internal: &[[u8; 32]],
    tx_index: usize,
) -> Result<([u8; 32], [[u8; 32]; MAX_MERKLE_DEPTH], [bool; MAX_MERKLE_DEPTH], [bool; MAX_MERKLE_DEPTH], usize), String> {
    if txids_internal.is_empty() || tx_index >= txids_internal.len() {
        return Err("invalid block txids or tx_index".to_owned());
    }
    if txids_internal.len() > (1usize << MAX_MERKLE_DEPTH) {
        return Err(format!(
            "block has {} txs, exceeding MAX_MERKLE_DEPTH={MAX_MERKLE_DEPTH} capacity ({})",
            txids_internal.len(),
            1usize << MAX_MERKLE_DEPTH
        ));
    }

    let mut siblings = [[0u8; 32]; MAX_MERKLE_DEPTH];
    let mut is_right = [false; MAX_MERKLE_DEPTH];
    let mut active = [false; MAX_MERKLE_DEPTH];

    let mut level = txids_internal.to_vec();
    let mut idx = tx_index;
    let mut depth = 0usize;

    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().unwrap();
            level.push(last);
        }
        let right = (idx & 1) == 1;
        let sib = if right { level[idx - 1] } else { level[idx + 1] };
        siblings[depth] = sib;
        is_right[depth] = right;
        active[depth] = true;

        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&pair[0]);
            buf[32..].copy_from_slice(&pair[1]);
            next.push(sha256d(&buf));
        }
        level = next;
        idx >>= 1;
        depth += 1;
    }

    Ok((level[0], siblings, is_right, active, depth))
}

/// Verify and convert a RAMZK-03 honest native payment receipt into the exact
/// public statement and private witness for the WHIR R1CS circuit.
pub fn ingest_ramzk03_receipt(
    receipt: &Ramzk03PaymentReceipt,
) -> Result<(PublicPaymentStatement, PaymentInclusionWitness), String> {
    if receipt.schema != "ramzk03.honest_native_payment.v1" {
        return Err(format!("unexpected receipt schema: {}", receipt.schema));
    }
    if receipt.chain != "regtest" {
        return Err(format!("regtest chain required, got {}", receipt.chain));
    }
    if receipt.confirmations < receipt.required_confirmations {
        return Err("confirmation policy unmet".to_owned());
    }
    if !(receipt.core_inclusion_verified
        && receipt.independent_merkle_root_verified
        && receipt.exact_invoice_verified
        && receipt.active_chain_snapshot_verified)
    {
        return Err("receipt verification flags are not all true".to_owned());
    }

    let header_bytes = hex::decode(&receipt.header_hex)
        .map_err(|e| format!("invalid header_hex: {e}"))?;
    let header_80: [u8; 80] = header_bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("expected 80-byte header, got {}", v.len()))?;

    let blockhash_internal = decode_hash_display_to_internal(&receipt.blockhash)?;
    if sha256d(&header_80) != blockhash_internal {
        return Err("SHA256d(header_80) != receipt.blockhash".to_owned());
    }

    let merkle_root_internal = decode_hash_display_to_internal(&receipt.merkle_root)?;
    if header_80[36..68] != merkle_root_internal {
        return Err("header[36..68] != receipt.merkle_root".to_owned());
    }

    let raw_tx = hex::decode(&receipt.raw_transaction_hex)
        .map_err(|e| format!("invalid raw_transaction_hex: {e}"))?;
    let stripped_tx = strip_segwit_transaction(&raw_tx)?;
    let txid_internal = decode_hash_display_to_internal(&receipt.txid)?;
    if sha256d(&stripped_tx) != txid_internal {
        return Err("SHA256d(stripped_tx) != receipt.txid".to_owned());
    }

    let parsed_tx = parse_stripped_tx_bounded(&stripped_tx)?;
    let vout_idx = receipt.vout as usize;
    let target_out = parsed_tx
        .outputs
        .get(vout_idx)
        .ok_or_else(|| format!("vout {vout_idx} out of range"))?;

    let expected_script = hex::decode(&receipt.invoice_script_hex)
        .map_err(|e| format!("invalid invoice_script_hex: {e}"))?;
    if target_out.amount_sat != receipt.amount_sat {
        return Err("parsed output amount mismatch".to_owned());
    }
    if target_out.script_pubkey != expected_script {
        return Err("parsed output scriptPubKey mismatch".to_owned());
    }

    let mut txids_internal = Vec::with_capacity(receipt.block_txids.len());
    for h in &receipt.block_txids {
        txids_internal.push(decode_hash_display_to_internal(h)?);
    }
    if txids_internal.get(receipt.transaction_index) != Some(&txid_internal) {
        return Err("block_txids[transaction_index] != txid".to_owned());
    }

    let (computed_root, merkle_siblings, merkle_is_right, merkle_active, merkle_depth) =
        compute_merkle_branch(&txids_internal, receipt.transaction_index)?;
    if computed_root != merkle_root_internal {
        return Err("recomputed Merkle root != header Merkle root".to_owned());
    }

    let mut recipient_script = [0u8; MAX_SCRIPT_PUBKEY_LEN];
    recipient_script[..expected_script.len()].copy_from_slice(&expected_script);

    let statement = PublicPaymentStatement {
        blockhash_internal,
        output_index: receipt.vout,
        recipient_script_len: expected_script.len() as u8,
        recipient_script,
        amount_sat: receipt.amount_sat,
    };
    let witness = PaymentInclusionWitness {
        header_80,
        stripped_tx,
        merkle_siblings,
        merkle_is_right,
        merkle_active,
        merkle_depth,
        txid_internal,
        merkle_root_internal,
        parsed_tx,
    };
    Ok((statement, witness))
}

/// Build an honest synthetic stripped Bitcoin transaction + block fixture at any
/// block size in `1..=16` (Merkle depths `0..=4`) for exhaustive circuit testing.
pub fn build_synthetic_payment_fixture(
    num_block_txs: usize,
    tx_index: usize,
    num_inputs: usize,
    num_outputs: usize,
    target_vout: u32,
    amount_sat: u64,
    script_pubkey: &[u8],
) -> Result<(PublicPaymentStatement, PaymentInclusionWitness), String> {
    if !(1..=(1usize << MAX_MERKLE_DEPTH)).contains(&num_block_txs) || tx_index >= num_block_txs {
        return Err("invalid synthetic block tx count or index".to_owned());
    }
    if !(1..=MAX_INPUTS).contains(&num_inputs) || !(1..=MAX_OUTPUTS).contains(&num_outputs) {
        return Err("invalid synthetic input/output counts".to_owned());
    }
    if target_vout as usize >= num_outputs {
        return Err("target_vout >= num_outputs".to_owned());
    }
    if !(1..=MAX_SCRIPT_PUBKEY_LEN).contains(&script_pubkey.len()) {
        return Err("invalid script_pubkey length".to_owned());
    }

    let mut stripped_tx = Vec::new();
    stripped_tx.extend_from_slice(&2u32.to_le_bytes()); // version
    stripped_tx.push(num_inputs as u8);
    for i in 0..num_inputs {
        let mut prev_txid = [0x11u8; 32];
        prev_txid[0] = (i as u8).wrapping_add(1);
        stripped_tx.extend_from_slice(&prev_txid);
        stripped_tx.extend_from_slice(&(i as u32).to_le_bytes());
        stripped_tx.push(0); // P2WPKH/P2TR empty scriptSig
        stripped_tx.extend_from_slice(&0xffff_fffdu32.to_le_bytes());
    }
    stripped_tx.push(num_outputs as u8);
    for j in 0..num_outputs {
        if j == target_vout as usize {
            stripped_tx.extend_from_slice(&amount_sat.to_le_bytes());
            stripped_tx.push(script_pubkey.len() as u8);
            stripped_tx.extend_from_slice(script_pubkey);
        } else {
            let change_sat = 49_990_000u64.saturating_sub(j as u64 * 1000);
            let mut change_script = [0u8; 22];
            change_script[0] = 0x00;
            change_script[1] = 0x14;
            change_script[2..22].fill(0x50u8.wrapping_add(j as u8));
            stripped_tx.extend_from_slice(&change_sat.to_le_bytes());
            stripped_tx.push(change_script.len() as u8);
            stripped_tx.extend_from_slice(&change_script);
        }
    }
    stripped_tx.extend_from_slice(&102u32.to_le_bytes()); // locktime

    let parsed_tx = parse_stripped_tx_bounded(&stripped_tx)?;
    let txid_internal = sha256d(&stripped_tx);

    let mut block_txids = Vec::with_capacity(num_block_txs);
    for k in 0..num_block_txs {
        if k == tx_index {
            block_txids.push(txid_internal);
        } else {
            let tag = format!("ramzk04-synthetic-sibling-{num_block_txs}-{k}");
            block_txids.push(sha256d(tag.as_bytes()));
        }
    }

    let (merkle_root_internal, merkle_siblings, merkle_is_right, merkle_active, merkle_depth) =
        compute_merkle_branch(&block_txids, tx_index)?;

    let mut header_80 = [0u8; 80];
    header_80[0..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    header_80[4..36].fill(0xAA);
    header_80[36..68].copy_from_slice(&merkle_root_internal);
    header_80[68..72].copy_from_slice(&1_733_875_200u32.to_le_bytes());
    header_80[72..76].copy_from_slice(&0x207f_ffffu32.to_le_bytes());
    header_80[76..80].copy_from_slice(&0u32.to_le_bytes());
    let blockhash_internal = sha256d(&header_80);

    let mut recipient_script = [0u8; MAX_SCRIPT_PUBKEY_LEN];
    recipient_script[..script_pubkey.len()].copy_from_slice(script_pubkey);

    let statement = PublicPaymentStatement {
        blockhash_internal,
        output_index: target_vout,
        recipient_script_len: script_pubkey.len() as u8,
        recipient_script,
        amount_sat,
    };
    let witness = PaymentInclusionWitness {
        header_80,
        stripped_tx,
        merkle_siblings,
        merkle_is_right,
        merkle_active,
        merkle_depth,
        txid_internal,
        merkle_root_internal,
        parsed_tx,
    };
    Ok((statement, witness))
}
