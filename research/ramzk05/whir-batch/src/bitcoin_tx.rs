//! Bounded stripped-Bitcoin-transaction parser and RAMZK-05 regtest batch workload loader.

use std::{collections::HashMap, fs, path::Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MIN_TX_BYTES: usize = 60;
pub const MAX_TX_BYTES: usize = 183;
pub const MAX_TX_BLOCKS: usize = 3;
pub const MAX_INPUTS: usize = 2;
pub const MAX_OUTPUTS: usize = 4;
pub const MAX_SCRIPT_SIG_LEN: usize = 40;
pub const MAX_SCRIPT_PUBKEY_LEN: usize = 34;

pub fn sha256d(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

pub fn decode_hex_fixed<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
    let raw = hex::decode(s).map_err(|e| format!("invalid hex for {label}: {e}"))?;
    if raw.len() != N {
        return Err(format!("{label}: expected {N} bytes, got {}", raw.len()));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn decode_display_hash_to_internal(s: &str, label: &str) -> Result<[u8; 32], String> {
    let mut h = decode_hex_fixed::<32>(s, label)?;
    h.reverse();
    Ok(h)
}

#[derive(Clone, Debug)]
pub struct ParsedInput {
    pub script_sig_len: usize,
}

#[derive(Clone, Debug)]
pub struct ParsedOutput {
    pub offset: usize,
    pub amount_sat: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ParsedStrippedTx {
    pub inputs: Vec<ParsedInput>,
    pub outputs: Vec<ParsedOutput>,
}

pub fn parse_stripped_tx(raw: &[u8]) -> Result<ParsedStrippedTx, String> {
    if raw.len() < MIN_TX_BYTES || raw.len() > MAX_TX_BYTES {
        return Err(format!(
            "stripped tx length {} outside [{MIN_TX_BYTES}, {MAX_TX_BYTES}]",
            raw.len()
        ));
    }
    if raw.len() == 64 {
        return Err("64-byte transactions are forbidden (CVE-2017-12842)".to_owned());
    }
    let mut pos = 4usize;
    let vin_count = *raw.get(pos).ok_or("missing vin_count")? as usize;
    if vin_count == 0 || vin_count > MAX_INPUTS {
        return Err(format!("vin_count {vin_count} outside 1..={MAX_INPUTS}"));
    }
    pos += 1;
    let mut inputs = Vec::with_capacity(vin_count);
    for _ in 0..vin_count {
        pos += 36;
        let script_sig_len = *raw.get(pos).ok_or("missing scriptSig_len")? as usize;
        if script_sig_len > MAX_SCRIPT_SIG_LEN {
            return Err(format!("scriptSig_len {script_sig_len} > {MAX_SCRIPT_SIG_LEN}"));
        }
        pos += 1 + script_sig_len + 4;
        if pos > raw.len() {
            return Err("input overruns tx".to_owned());
        }
        inputs.push(ParsedInput { script_sig_len });
    }
    let vout_count = *raw.get(pos).ok_or("missing vout_count")? as usize;
    if vout_count == 0 || vout_count > MAX_OUTPUTS {
        return Err(format!("vout_count {vout_count} outside 1..={MAX_OUTPUTS}"));
    }
    pos += 1;
    let mut outputs = Vec::with_capacity(vout_count);
    for _ in 0..vout_count {
        let offset = pos;
        if pos + 9 > raw.len() {
            return Err("output header overruns tx".to_owned());
        }
        let amount_sat = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
        let spk_len = raw[pos + 8] as usize;
        if spk_len == 0 || spk_len > MAX_SCRIPT_PUBKEY_LEN {
            return Err(format!("scriptPubKey len {spk_len} outside 1..={MAX_SCRIPT_PUBKEY_LEN}"));
        }
        pos += 9;
        if pos + spk_len > raw.len() {
            return Err("scriptPubKey overruns tx".to_owned());
        }
        let script_pubkey = raw[pos..pos + spk_len].to_vec();
        pos += spk_len;
        outputs.push(ParsedOutput {
            offset,
            amount_sat,
            script_pubkey,
        });
    }
    if pos + 4 != raw.len() {
        return Err(format!("locktime alignment mismatch: end={pos}+4 != {}", raw.len()));
    }
    Ok(ParsedStrippedTx { inputs, outputs })
}

// ---------------------------------------------------------------------------
// JSON schema for `research/ramzk05/fixtures/regtest_batch_workload.json`
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WorkloadFile {
    pub schema: String,
    pub same_block: SameBlockWorkload,
    pub multi_block: MultiBlockWorkload,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BlockRecord {
    pub blockhash: String,
    pub blockhash_internal_hex: String,
    pub height: u64,
    pub confirmations: u64,
    pub header_80_hex: String,
    pub merkle_root_internal_hex: String,
    pub block_tx_count: usize,
    pub merkle_depth: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PaymentRecord {
    pub payment_id: String,
    pub blockhash: String,
    pub block_height: u64,
    pub confirmations: u64,
    pub tx_index_in_block: usize,
    pub txid: String,
    pub vout: u32,
    pub amount_sat: u64,
    pub recipient_script_hex: String,
    pub stripped_tx_hex: String,
    pub merkle_depth: usize,
    pub merkle_branch_internal_hex: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MultiproofNodeJson {
    pub node_id: usize,
    pub level: usize,
    pub parent_idx: usize,
    pub left_idx: usize,
    pub right_idx: usize,
    pub is_trailing_dup: bool,
    pub left_source: (String, usize),
    pub right_source: (String, usize),
    pub expected_digest_internal_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MultiproofJson {
    pub block_tx_count: usize,
    pub merkle_depth: usize,
    pub leaf_indices: Vec<usize>,
    pub num_internal_sha256d_nodes: usize,
    pub num_external_siblings: usize,
    pub external_siblings_internal_hex: Vec<String>,
    pub nodes: Vec<MultiproofNodeJson>,
    pub root_internal_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SameBlockWorkload {
    pub block: BlockRecord,
    pub payments: Vec<PaymentRecord>,
    pub multiproofs_by_batch_size: HashMap<String, MultiproofJson>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MultiBlockBatchPlan {
    pub batch_size: usize,
    pub blocks_used: usize,
    pub payments_per_block: Vec<usize>,
    pub payment_ids: Vec<String>,
    pub per_block_multiproofs: Vec<PerBlockMultiproofEntry>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PerBlockMultiproofEntry {
    pub blockhash: String,
    pub payment_ids: Vec<String>,
    pub multiproof: MultiproofJson,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MultiBlockWorkload {
    pub blocks: Vec<BlockRecord>,
    pub payments: Vec<PaymentRecord>,
    pub batch_plans: HashMap<String, MultiBlockBatchPlan>,
}

// ---------------------------------------------------------------------------
// Decoded Batch Witness & Public Statements
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct SinglePaymentWitness {
    pub payment_id: String,
    pub block_slot: usize,
    pub header_80: [u8; 80],
    pub blockhash_internal: [u8; 32],
    pub stripped_tx: Vec<u8>,
    pub parsed_tx: ParsedStrippedTx,
    pub txid_internal: [u8; 32],
    pub output_index: u32,
    pub recipient_script_len: u8,
    pub recipient_script_padded: [u8; MAX_SCRIPT_PUBKEY_LEN],
    pub amount_sat: u64,
    pub tx_index_in_block: usize,
    pub merkle_depth: usize,
    pub merkle_branch: Vec<[u8; 32]>,
}

impl SinglePaymentWitness {
    /// Exact 79-byte RAMZK-04 single-payment public encoding.
    pub fn to_single_public_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(79);
        out.extend_from_slice(&self.blockhash_internal);
        out.extend_from_slice(&self.output_index.to_le_bytes());
        out.push(self.recipient_script_len);
        out.extend_from_slice(&self.recipient_script_padded);
        out.extend_from_slice(&self.amount_sat.to_le_bytes());
        out
    }

    /// Compact 48-byte per-payment public encoding when unique blockhashes are bound once.
    pub fn to_shared_block_payment_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48);
        out.push(self.block_slot as u8);
        out.extend_from_slice(&self.output_index.to_le_bytes());
        out.push(self.recipient_script_len);
        out.extend_from_slice(&self.recipient_script_padded);
        out.extend_from_slice(&self.amount_sat.to_le_bytes());
        out
    }
}

#[derive(Clone, Debug)]
pub enum NodeSource {
    Leaf(usize),
    Sibling(usize),
    Node(usize),
}

#[derive(Clone, Debug)]
pub struct DecodedMultiproofNode {
    pub is_trailing_dup: bool,
    pub left: NodeSource,
    pub right: NodeSource,
}

#[derive(Clone, Debug)]
pub struct BlockMultiproofWitness {
    pub block_slot: usize,
    pub header_80: [u8; 80],
    pub blockhash_internal: [u8; 32],
    pub payment_indices_in_batch: Vec<usize>,
    pub external_siblings: Vec<[u8; 32]>,
    pub nodes: Vec<DecodedMultiproofNode>,
}

#[derive(Clone, Debug)]
pub struct BatchWorkloadInstance {
    pub topology: String,
    pub batch_size: usize,
    pub blocks: Vec<BlockMultiproofWitness>,
    pub payments: Vec<SinglePaymentWitness>,
    pub max_merkle_depth: usize,
}

fn parse_node_source(src: &(String, usize)) -> Result<NodeSource, String> {
    match src.0.as_str() {
        "leaf" => Ok(NodeSource::Leaf(src.1)),
        "sibling" => Ok(NodeSource::Sibling(src.1)),
        "node" => Ok(NodeSource::Node(src.1)),
        other => Err(format!("unknown multiproof source kind: {other}")),
    }
}

fn decode_payment(
    rec: &PaymentRecord,
    block: &BlockRecord,
    block_slot: usize,
) -> Result<SinglePaymentWitness, String> {
    let header_80 = decode_hex_fixed::<80>(&block.header_80_hex, "header_80")?;
    let blockhash_internal = decode_display_hash_to_internal(&block.blockhash, "blockhash")?;
    if sha256d(&header_80) != blockhash_internal {
        return Err(format!("header hash mismatch for {}", block.blockhash));
    }
    let stripped_tx = hex::decode(&rec.stripped_tx_hex).map_err(|e| format!("tx hex: {e}"))?;
    let parsed_tx = parse_stripped_tx(&stripped_tx)?;
    let txid_internal = decode_display_hash_to_internal(&rec.txid, "txid")?;
    if sha256d(&stripped_tx) != txid_internal {
        return Err(format!("txid mismatch for {}", rec.payment_id));
    }
    let script = hex::decode(&rec.recipient_script_hex).map_err(|e| format!("script hex: {e}"))?;
    if script.is_empty() || script.len() > MAX_SCRIPT_PUBKEY_LEN {
        return Err("script length out of bounds".to_owned());
    }
    let mut padded = [0u8; MAX_SCRIPT_PUBKEY_LEN];
    padded[..script.len()].copy_from_slice(&script);

    let out = parsed_tx
        .outputs
        .get(rec.vout as usize)
        .ok_or("vout out of range")?;
    if out.amount_sat != rec.amount_sat || out.script_pubkey != script {
        return Err(format!("output mismatch for {}", rec.payment_id));
    }

    let mut merkle_branch = Vec::with_capacity(rec.merkle_branch_internal_hex.len());
    for h in &rec.merkle_branch_internal_hex {
        merkle_branch.push(decode_hex_fixed::<32>(h, "merkle sibling")?);
    }

    Ok(SinglePaymentWitness {
        payment_id: rec.payment_id.clone(),
        block_slot,
        header_80,
        blockhash_internal,
        stripped_tx,
        parsed_tx,
        txid_internal,
        output_index: rec.vout,
        recipient_script_len: script.len() as u8,
        recipient_script_padded: padded,
        amount_sat: rec.amount_sat,
        tx_index_in_block: rec.tx_index_in_block,
        merkle_depth: rec.merkle_depth,
        merkle_branch,
    })
}

pub fn load_batch_instance(
    workload_path: &Path,
    topology: &str,
    batch_size: usize,
) -> Result<BatchWorkloadInstance, String> {
    let raw = fs::read_to_string(workload_path)
        .map_err(|e| format!("read {}: {e}", workload_path.display()))?;
    let wf: WorkloadFile = serde_json::from_str(&raw).map_err(|e| format!("parse json: {e}"))?;
    let key = batch_size.to_string();

    match topology {
        "same_block" => {
            let mp = wf
                .same_block
                .multiproofs_by_batch_size
                .get(&key)
                .ok_or_else(|| format!("unsupported same_block batch size {batch_size}"))?;
            let blk = &wf.same_block.block;
            let mut payments = Vec::with_capacity(batch_size);
            for rec in wf.same_block.payments.iter().take(batch_size) {
                payments.push(decode_payment(rec, blk, 0)?);
            }
            let header_80 = decode_hex_fixed::<80>(&blk.header_80_hex, "header_80")?;
            let blockhash_internal =
                decode_display_hash_to_internal(&blk.blockhash, "blockhash")?;
            let mut ext_sibs = Vec::with_capacity(mp.external_siblings_internal_hex.len());
            for s in &mp.external_siblings_internal_hex {
                ext_sibs.push(decode_hex_fixed::<32>(s, "ext sibling")?);
            }
            let mut nodes = Vec::with_capacity(mp.nodes.len());
            for n in &mp.nodes {
                nodes.push(DecodedMultiproofNode {
                    is_trailing_dup: n.is_trailing_dup,
                    left: parse_node_source(&n.left_source)?,
                    right: parse_node_source(&n.right_source)?,
                });
            }
            Ok(BatchWorkloadInstance {
                topology: "same_block".to_owned(),
                batch_size,
                blocks: vec![BlockMultiproofWitness {
                    block_slot: 0,
                    header_80,
                    blockhash_internal,
                    payment_indices_in_batch: (0..batch_size).collect(),
                    external_siblings: ext_sibs,
                    nodes,
                }],
                payments,
                max_merkle_depth: blk.merkle_depth,
            })
        }
        "multi_block" => {
            let plan = wf
                .multi_block
                .batch_plans
                .get(&key)
                .ok_or_else(|| format!("unsupported multi_block batch size {batch_size}"))?;
            let blk_by_hash: HashMap<&str, &BlockRecord> = wf
                .multi_block
                .blocks
                .iter()
                .map(|b| (b.blockhash.as_str(), b))
                .collect();
            let pay_by_id: HashMap<&str, &PaymentRecord> = wf
                .multi_block
                .payments
                .iter()
                .map(|p| (p.payment_id.as_str(), p))
                .collect();

            let mut payments = Vec::with_capacity(batch_size);
            let mut blocks = Vec::with_capacity(plan.per_block_multiproofs.len());
            let mut max_depth = 0usize;

            for (slot, entry) in plan.per_block_multiproofs.iter().enumerate() {
                let blk = *blk_by_hash
                    .get(entry.blockhash.as_str())
                    .ok_or("missing block record")?;
                max_depth = max_depth.max(blk.merkle_depth);
                let mut payment_indices_in_batch = Vec::with_capacity(entry.payment_ids.len());
                for pid in &entry.payment_ids {
                    let rec = *pay_by_id.get(pid.as_str()).ok_or("missing payment record")?;
                    payment_indices_in_batch.push(payments.len());
                    payments.push(decode_payment(rec, blk, slot)?);
                }
                let header_80 = decode_hex_fixed::<80>(&blk.header_80_hex, "header_80")?;
                let blockhash_internal =
                    decode_display_hash_to_internal(&blk.blockhash, "blockhash")?;
                let mp = &entry.multiproof;
                let mut ext_sibs = Vec::with_capacity(mp.external_siblings_internal_hex.len());
                for s in &mp.external_siblings_internal_hex {
                    ext_sibs.push(decode_hex_fixed::<32>(s, "ext sibling")?);
                }
                let mut nodes = Vec::with_capacity(mp.nodes.len());
                for n in &mp.nodes {
                    nodes.push(DecodedMultiproofNode {
                        is_trailing_dup: n.is_trailing_dup,
                        left: parse_node_source(&n.left_source)?,
                        right: parse_node_source(&n.right_source)?,
                    });
                }
                blocks.push(BlockMultiproofWitness {
                    block_slot: slot,
                    header_80,
                    blockhash_internal,
                    payment_indices_in_batch,
                    external_siblings: ext_sibs,
                    nodes,
                });
            }
            Ok(BatchWorkloadInstance {
                topology: "multi_block".to_owned(),
                batch_size,
                blocks,
                payments,
                max_merkle_depth: max_depth,
            })
        }
        other => Err(format!("unknown topology '{other}' (expected same_block|multi_block)")),
    }
}
