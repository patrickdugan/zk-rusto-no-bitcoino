//! Protocol-neutral P2WSH standardness and settlement-proposal structural verifier.
//!
//! Built directly on `rust-bitcoin`. Parses raw transactions under bounded caps,
//! checks P2WSH witnessScript hash binding and stock Bitcoin Core standard relay
//! limits (`<= 3,600 B`, `<= 201` counted ops, `<= 100` stack items, `<= 80 B`
//! witness stack item, `<= 400,000` weight units), and verifies exact funding
//! outpoint, ordered output vector, and satoshi conservation bindings.
//!
//! Claims boundary:
//! - This module performs deterministic structural and hash-commitment verification.
//! - It is NOT a zero-knowledge proof, NOT Bitcoin consensus execution, and NOT
//!   chain-finality or application economic validity verification.

#![forbid(unsafe_code)]

use bitcoin::consensus::deserialize;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::{OutPoint, ScriptBuf, Transaction, TxOut, Txid};

pub const MAX_RAW_TX_BYTES: usize = 400_000;
pub const MAX_INPUTS: usize = 512;
pub const MAX_OUTPUTS: usize = 512;
pub const MAX_WITNESS_SCRIPT_BYTES: usize = 10_000;
pub const MAX_STANDARD_P2WSH_SCRIPT_BYTES: usize = 3_600;
pub const MAX_SCRIPT_OPS_CONSENSUS: usize = 201;
pub const MAX_STANDARD_P2WSH_STACK_ITEMS: usize = 100;
pub const MAX_CONSENSUS_STACK_ITEMS: usize = 1_000;
pub const MAX_STANDARD_P2WSH_STACK_ITEM_BYTES: usize = 80;
pub const MAX_CONSENSUS_STACK_ITEM_BYTES: usize = 520;
pub const MAX_STANDARD_TX_WEIGHT: u64 = 400_000;
pub const MAX_CONSENSUS_BLOCK_WEIGHT: u64 = 4_000_000;
pub const MAX_MONEY_SATS: u64 = 2_100_000_000_000_000;
pub const MIN_STANDARD_DUST_SATS: u64 = 330;

const OP_0: u8 = 0x00;
const OP_1: u8 = 0x51;
const OP_16: u8 = 0x60;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
const OP_CHECKMULTISIG: u8 = 0xae;
const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyVerifyError {
    PayloadTooLarge,
    EmptyHex,
    InvalidHex,
    MalformedTransaction(String),
    TrailingBytes,
    TooManyInputs,
    TooManyOutputs,
    ScriptTooLarge,
    TruncatedScriptPush,
    MissingFundingOutpoint,
    DuplicateFundingOutpoint,
    InputCountMismatch {
        expected: usize,
        observed: usize,
    },
    InputOutpointMismatch {
        index: usize,
    },
    OutputCountMismatch {
        expected: usize,
        observed: usize,
    },
    OutputMismatch {
        index: usize,
    },
    InvalidAmount,
    DustOutput {
        index: usize,
        value_sats: u64,
    },
    ConservationViolation {
        funding_total: u64,
        outputs_plus_fee: u64,
    },
    FeeExceedsCap {
        fee_sats: u64,
        max_fee_sats: u64,
    },
    NonEmptyScriptSig {
        index: usize,
    },
    WitnessScriptHashMismatch {
        index: usize,
    },
}

impl std::fmt::Display for PolicyVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for PolicyVerifyError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptMetrics {
    pub script_bytes: usize,
    pub counted_ops: usize,
    pub fits_standard_p2wsh_size: bool,
    pub fits_consensus_ops: bool,
    pub p2wsh_script_pubkey: Vec<u8>,
    pub script_sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputWitnessMetrics {
    pub input_index: usize,
    pub has_witness: bool,
    pub stack_items_excluding_script: usize,
    pub max_stack_item_bytes: usize,
    pub witness_script_bytes: usize,
    pub witness_script_ops: usize,
    pub fits_standard_p2wsh_witness: bool,
    pub fits_consensus_p2wsh_witness: bool,
    pub p2wsh_hash_matches_expected: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FundingSpec {
    pub outpoint: OutPoint,
    pub amount_sats: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedOutputSpec {
    pub amount_sats: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementProposalCheck {
    pub txid: Txid,
    pub wtxid: [u8; 32],
    pub raw_tx_sha256: [u8; 32],
    pub weight_units: u64,
    pub vsize: u64,
    pub fits_standard_weight: bool,
    pub fits_consensus_weight: bool,
    pub funding_total_sats: u64,
    pub outputs_total_sats: u64,
    pub fee_sats: u64,
    pub outputs_hash: [u8; 32],
    pub native_receipt_sha256: [u8; 32],
    pub input_metrics: Vec<InputWitnessMetrics>,
    pub all_witnesses_standard_p2wsh: bool,
    pub all_witnesses_consensus_p2wsh: bool,
    /// Explicitly false: this native structural check is never a ZK proof or custody certificate.
    pub is_zk_proof: bool,
    pub custody_qualified: bool,
}

/// Count non-push opcodes in a Bitcoin script, including the `OP_CHECKMULTISIG[VERIFY]`
/// key-count surcharge enforced by Bitcoin Core `EvalScript`.
pub fn inspect_script_metrics(script: &[u8]) -> Result<ScriptMetrics, PolicyVerifyError> {
    if script.len() > MAX_WITNESS_SCRIPT_BYTES {
        return Err(PolicyVerifyError::ScriptTooLarge);
    }
    let mut i = 0usize;
    let mut ops = 0usize;
    let mut prev_small_int: Option<usize> = None;

    while i < script.len() {
        let op = script[i];
        i += 1;
        if op == OP_0 {
            prev_small_int = Some(0);
        } else if (1..=75).contains(&op) {
            let len = usize::from(op);
            if i.checked_add(len).is_none_or(|end| end > script.len()) {
                return Err(PolicyVerifyError::TruncatedScriptPush);
            }
            i += len;
            prev_small_int = None;
        } else if op == OP_PUSHDATA1 {
            if i >= script.len() {
                return Err(PolicyVerifyError::TruncatedScriptPush);
            }
            let len = usize::from(script[i]);
            i += 1;
            if i.checked_add(len).is_none_or(|end| end > script.len()) {
                return Err(PolicyVerifyError::TruncatedScriptPush);
            }
            i += len;
            prev_small_int = None;
        } else if op == OP_PUSHDATA2 {
            if i.checked_add(2).is_none_or(|end| end > script.len()) {
                return Err(PolicyVerifyError::TruncatedScriptPush);
            }
            let len = usize::from(u16::from_le_bytes([script[i], script[i + 1]]));
            i += 2;
            if i.checked_add(len).is_none_or(|end| end > script.len()) {
                return Err(PolicyVerifyError::TruncatedScriptPush);
            }
            i += len;
            prev_small_int = None;
        } else if op == OP_PUSHDATA4 {
            if i.checked_add(4).is_none_or(|end| end > script.len()) {
                return Err(PolicyVerifyError::TruncatedScriptPush);
            }
            let len = u32::from_le_bytes([script[i], script[i + 1], script[i + 2], script[i + 3]])
                as usize;
            i += 4;
            if i.checked_add(len).is_none_or(|end| end > script.len()) {
                return Err(PolicyVerifyError::TruncatedScriptPush);
            }
            i += len;
            prev_small_int = None;
        } else if (OP_1..=OP_16).contains(&op) {
            prev_small_int = Some(usize::from(op - 0x50));
        } else if op > OP_16 {
            ops = ops.saturating_add(1);
            if matches!(op, OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY) {
                if let Some(k) = prev_small_int {
                    ops = ops.saturating_add(k);
                }
            }
            prev_small_int = None;
        } else {
            prev_small_int = None;
        }
    }

    let script_sha256 = sha256::Hash::hash(script).to_byte_array();
    let mut spk = Vec::with_capacity(34);
    spk.push(0x00);
    spk.push(0x20);
    spk.extend_from_slice(&script_sha256);

    Ok(ScriptMetrics {
        script_bytes: script.len(),
        counted_ops: ops,
        fits_standard_p2wsh_size: script.len() <= MAX_STANDARD_P2WSH_SCRIPT_BYTES,
        fits_consensus_ops: ops <= MAX_SCRIPT_OPS_CONSENSUS,
        p2wsh_script_pubkey: spk,
        script_sha256,
    })
}

/// Strictly deserialize a bounded Bitcoin transaction rejecting trailing garbage bytes.
pub fn parse_bounded_transaction(raw: &[u8]) -> Result<Transaction, PolicyVerifyError> {
    if raw.len() > MAX_RAW_TX_BYTES {
        return Err(PolicyVerifyError::PayloadTooLarge);
    }
    let tx: Transaction =
        deserialize(raw).map_err(|e| PolicyVerifyError::MalformedTransaction(e.to_string()))?;
    let reencoded = bitcoin::consensus::serialize(&tx);
    if reencoded != raw {
        return Err(PolicyVerifyError::TrailingBytes);
    }
    if tx.input.len() > MAX_INPUTS {
        return Err(PolicyVerifyError::TooManyInputs);
    }
    if tx.output.len() > MAX_OUTPUTS {
        return Err(PolicyVerifyError::TooManyOutputs);
    }
    Ok(tx)
}

/// Compute the UTXORef-V2 compatible canonical output vector hash:
/// `SHA256("UTXOREF_OUTPUT_VECTOR_V2\0" || compact_size(len) || (u64_le(val) || compact_size(spk_len) || spk)*)`.
pub fn compute_output_vector_hash_v2(outputs: &[TxOut]) -> [u8; 32] {
    let mut buf = Vec::from(&b"UTXOREF_OUTPUT_VECTOR_V2\0"[..]);
    push_compact_size(&mut buf, outputs.len() as u64);
    for out in outputs {
        buf.extend_from_slice(&out.value.to_sat().to_le_bytes());
        let spk = out.script_pubkey.as_bytes();
        push_compact_size(&mut buf, spk.len() as u64);
        buf.extend_from_slice(spk);
    }
    sha256::Hash::hash(&buf).to_byte_array()
}

fn push_compact_size(out: &mut Vec<u8>, value: u64) {
    if value < 0xfd {
        out.push(value as u8);
    } else if value <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(value as u16).to_le_bytes());
    } else if value <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(value as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&value.to_le_bytes());
    }
}

/// Verify a raw (unsigned or signed) settlement transaction against explicit funding
/// inputs, ordered outputs, fee ceiling, and stock Bitcoin Core P2WSH standardness limits.
pub fn verify_p2wsh_settlement_proposal(
    raw_tx: &[u8],
    funding: &[FundingSpec],
    expected_outputs: &[ExpectedOutputSpec],
    max_fee_sats: u64,
    require_empty_script_sigs: bool,
) -> Result<SettlementProposalCheck, PolicyVerifyError> {
    if funding.is_empty() {
        return Err(PolicyVerifyError::MissingFundingOutpoint);
    }
    if funding.len() > MAX_INPUTS {
        return Err(PolicyVerifyError::TooManyInputs);
    }
    if expected_outputs.is_empty() || expected_outputs.len() > MAX_OUTPUTS {
        return Err(PolicyVerifyError::TooManyOutputs);
    }

    let tx = parse_bounded_transaction(raw_tx)?;
    if tx.input.len() != funding.len() {
        return Err(PolicyVerifyError::InputCountMismatch {
            expected: funding.len(),
            observed: tx.input.len(),
        });
    }
    if tx.output.len() != expected_outputs.len() {
        return Err(PolicyVerifyError::OutputCountMismatch {
            expected: expected_outputs.len(),
            observed: tx.output.len(),
        });
    }

    // Reject duplicate funding outpoints and sum funding_total_sats safely.
    let mut funding_total_sats = 0u64;
    for (idx, f) in funding.iter().enumerate() {
        if f.amount_sats == 0 || f.amount_sats > MAX_MONEY_SATS {
            return Err(PolicyVerifyError::InvalidAmount);
        }
        for prev in &funding[..idx] {
            if prev.outpoint == f.outpoint {
                return Err(PolicyVerifyError::DuplicateFundingOutpoint);
            }
        }
        funding_total_sats = funding_total_sats
            .checked_add(f.amount_sats)
            .filter(|&v| v <= MAX_MONEY_SATS)
            .ok_or(PolicyVerifyError::InvalidAmount)?;
        if tx.input[idx].previous_output != f.outpoint {
            return Err(PolicyVerifyError::InputOutpointMismatch { index: idx });
        }
        if require_empty_script_sigs && !tx.input[idx].script_sig.is_empty() {
            return Err(PolicyVerifyError::NonEmptyScriptSig { index: idx });
        }
    }

    // Check ordered outputs + dust floor + conservation.
    let mut outputs_total_sats = 0u64;
    for (idx, (actual, expected)) in tx.output.iter().zip(expected_outputs.iter()).enumerate() {
        let val = actual.value.to_sat();
        if val > MAX_MONEY_SATS {
            return Err(PolicyVerifyError::InvalidAmount);
        }
        if val < MIN_STANDARD_DUST_SATS {
            return Err(PolicyVerifyError::DustOutput {
                index: idx,
                value_sats: val,
            });
        }
        if val != expected.amount_sats
            || actual.script_pubkey.as_bytes() != expected.script_pubkey.as_slice()
        {
            return Err(PolicyVerifyError::OutputMismatch { index: idx });
        }
        outputs_total_sats = outputs_total_sats
            .checked_add(val)
            .filter(|&v| v <= MAX_MONEY_SATS)
            .ok_or(PolicyVerifyError::InvalidAmount)?;
    }

    let fee_sats = funding_total_sats.checked_sub(outputs_total_sats).ok_or(
        PolicyVerifyError::ConservationViolation {
            funding_total: funding_total_sats,
            outputs_plus_fee: outputs_total_sats,
        },
    )?;
    if fee_sats > max_fee_sats {
        return Err(PolicyVerifyError::FeeExceedsCap {
            fee_sats,
            max_fee_sats,
        });
    }

    // Inspect witnesses on every input.
    let mut input_metrics = Vec::with_capacity(tx.input.len());
    let mut all_witnesses_standard_p2wsh = true;
    let mut all_witnesses_consensus_p2wsh = true;
    for (idx, inp) in tx.input.iter().enumerate() {
        let wit_len = inp.witness.len();
        if wit_len == 0 {
            input_metrics.push(InputWitnessMetrics {
                input_index: idx,
                has_witness: false,
                stack_items_excluding_script: 0,
                max_stack_item_bytes: 0,
                witness_script_bytes: 0,
                witness_script_ops: 0,
                fits_standard_p2wsh_witness: true,
                fits_consensus_p2wsh_witness: true,
                p2wsh_hash_matches_expected: None,
            });
            continue;
        }
        let witness_script = inp.witness.last().unwrap_or(&[]);
        let sm = inspect_script_metrics(witness_script)?;
        let stack_items = wit_len - 1;
        let max_item = inp
            .witness
            .iter()
            .take(stack_items)
            .map(|item| item.len())
            .max()
            .unwrap_or(0);
        let expected_spk = &funding[idx].script_pubkey;
        let p2wsh_hash_matches_expected = if ScriptBuf::from_bytes(expected_spk.clone()).is_p2wsh()
        {
            let matches = sm.p2wsh_script_pubkey == *expected_spk;
            if !matches {
                return Err(PolicyVerifyError::WitnessScriptHashMismatch { index: idx });
            }
            Some(true)
        } else {
            None
        };
        let fits_std = sm.fits_standard_p2wsh_size
            && sm.fits_consensus_ops
            && stack_items <= MAX_STANDARD_P2WSH_STACK_ITEMS
            && max_item <= MAX_STANDARD_P2WSH_STACK_ITEM_BYTES;
        let fits_cons = sm.script_bytes <= MAX_WITNESS_SCRIPT_BYTES
            && sm.fits_consensus_ops
            && stack_items <= MAX_CONSENSUS_STACK_ITEMS
            && max_item <= MAX_CONSENSUS_STACK_ITEM_BYTES;
        if !fits_std {
            all_witnesses_standard_p2wsh = false;
        }
        if !fits_cons {
            all_witnesses_consensus_p2wsh = false;
        }
        input_metrics.push(InputWitnessMetrics {
            input_index: idx,
            has_witness: true,
            stack_items_excluding_script: stack_items,
            max_stack_item_bytes: max_item,
            witness_script_bytes: sm.script_bytes,
            witness_script_ops: sm.counted_ops,
            fits_standard_p2wsh_witness: fits_std,
            fits_consensus_p2wsh_witness: fits_cons,
            p2wsh_hash_matches_expected,
        });
    }

    let txid = tx.compute_txid();
    let wtxid = tx.compute_wtxid().to_byte_array();
    let raw_tx_sha256 = sha256::Hash::hash(raw_tx).to_byte_array();
    let weight_units = tx.weight().to_wu();
    let vsize = tx.vsize() as u64;
    let fits_standard_weight = weight_units <= MAX_STANDARD_TX_WEIGHT;
    let fits_consensus_weight = weight_units <= MAX_CONSENSUS_BLOCK_WEIGHT;
    let outputs_hash = compute_output_vector_hash_v2(&tx.output);

    let mut receipt_preimage = Vec::from(&b"RUST-BITCOIN-P2WSH-SETTLEMENT-RECEIPT-V1\0"[..]);
    receipt_preimage.extend_from_slice(&txid.to_byte_array());
    receipt_preimage.extend_from_slice(&raw_tx_sha256);
    receipt_preimage.extend_from_slice(&outputs_hash);
    receipt_preimage.extend_from_slice(&funding_total_sats.to_le_bytes());
    receipt_preimage.extend_from_slice(&outputs_total_sats.to_le_bytes());
    receipt_preimage.extend_from_slice(&fee_sats.to_le_bytes());
    let native_receipt_sha256 = sha256::Hash::hash(&receipt_preimage).to_byte_array();

    Ok(SettlementProposalCheck {
        txid,
        wtxid,
        raw_tx_sha256,
        weight_units,
        vsize,
        fits_standard_weight,
        fits_consensus_weight,
        funding_total_sats,
        outputs_total_sats,
        fee_sats,
        outputs_hash,
        native_receipt_sha256,
        input_metrics,
        all_witnesses_standard_p2wsh,
        all_witnesses_consensus_p2wsh,
        is_zk_proof: false,
        custody_qualified: false,
    })
}

pub fn decode_hex_strict(s: &str) -> Result<Vec<u8>, PolicyVerifyError> {
    let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if clean.is_empty() {
        return Err(PolicyVerifyError::EmptyHex);
    }
    if !clean.len().is_multiple_of(2) {
        return Err(PolicyVerifyError::InvalidHex);
    }
    let bytes = clean.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0]).ok_or(PolicyVerifyError::InvalidHex)?;
        let lo = hex_nibble(pair[1]).ok_or(PolicyVerifyError::InvalidHex)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}
