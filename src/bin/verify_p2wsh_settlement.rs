//! Offline, protocol-neutral P2WSH settlement-proposal and standardness verifier CLI.
//!
//! Usage:
//!   verify_p2wsh_settlement --spec <path-to-keyvalue-spec>
//!
//! Input spec format (line-oriented UTF-8, bounded <= 1 MiB, zero external parser crates):
//!   raw_tx_hex=<hex>
//!   max_fee_sats=<u64>
//!   funding=<txid_hex>:<vout>:<amount_sats>:<script_pubkey_hex>
//!   output=<amount_sats>:<script_pubkey_hex>
//!
//! Outputs canonical JSON verdict to stdout. Never accesses the network or holds keys.
//! Explicitly sets `is_zk_proof: false` and `custody_qualified: false`.

#![forbid(unsafe_code)]

use bitcoin::{OutPoint, Txid};
use rust_bitcoin_zk_adapter::p2wsh_policy::{
    decode_hex_strict, encode_hex_lower, verify_p2wsh_settlement_proposal, ExpectedOutputSpec,
    FundingSpec,
};
use std::str::FromStr;
use std::{env, error::Error, fs, io::Read};

const MAX_SPEC_FILE_BYTES: u64 = 1_048_576;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().collect();
    let text = if args.len() == 3 && args[1] == "--spec" {
        if fs::metadata(&args[2])?.len() > MAX_SPEC_FILE_BYTES {
            return Err("spec file exceeds 1 MiB bound".into());
        }
        fs::read_to_string(&args[2])?
    } else if args.len() == 2 && args[1] == "--stdin" {
        let mut buf = String::new();
        std::io::stdin()
            .take(MAX_SPEC_FILE_BYTES + 1)
            .read_to_string(&mut buf)?;
        if buf.len() as u64 > MAX_SPEC_FILE_BYTES {
            return Err("stdin spec exceeds 1 MiB bound".into());
        }
        buf
    } else {
        return Err("usage: verify_p2wsh_settlement (--spec PATH | --stdin)".into());
    };

    let mut raw_tx_hex: Option<String> = None;
    let mut max_fee_sats: Option<u64> = None;
    let mut funding: Vec<FundingSpec> = Vec::new();
    let mut outputs: Vec<ExpectedOutputSpec> = Vec::new();

    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("line {}: expected key=value", line_no + 1))?;
        match k.trim() {
            "raw_tx_hex" => raw_tx_hex = Some(v.trim().to_string()),
            "max_fee_sats" => max_fee_sats = Some(v.trim().parse::<u64>()?),
            "funding" => {
                let parts: Vec<&str> = v.trim().split(':').collect();
                if parts.len() != 4 {
                    return Err(format!(
                        "line {}: funding expects txid:vout:sats:spk_hex",
                        line_no + 1
                    )
                    .into());
                }
                let txid = Txid::from_str(parts[0])?;
                let vout = parts[1].parse::<u32>()?;
                let amount_sats = parts[2].parse::<u64>()?;
                let script_pubkey = decode_hex_strict(parts[3])?;
                funding.push(FundingSpec {
                    outpoint: OutPoint::new(txid, vout),
                    amount_sats,
                    script_pubkey,
                });
            }
            "output" => {
                let parts: Vec<&str> = v.trim().split(':').collect();
                if parts.len() != 2 {
                    return Err(format!("line {}: output expects sats:spk_hex", line_no + 1).into());
                }
                let amount_sats = parts[0].parse::<u64>()?;
                let script_pubkey = decode_hex_strict(parts[1])?;
                outputs.push(ExpectedOutputSpec {
                    amount_sats,
                    script_pubkey,
                });
            }
            other => return Err(format!("line {}: unknown key {}", line_no + 1, other).into()),
        }
    }

    let raw_tx = decode_hex_strict(raw_tx_hex.as_deref().ok_or("missing raw_tx_hex")?)?;
    let max_fee = max_fee_sats.ok_or("missing max_fee_sats")?;
    let check = verify_p2wsh_settlement_proposal(&raw_tx, &funding, &outputs, max_fee, true)
        .map_err(|e| format!("verification rejected: {e:?}"))?;

    let mut inputs_json = String::from("[");
    for (i, m) in check.input_metrics.iter().enumerate() {
        if i > 0 {
            inputs_json.push(',');
        }
        let hash_match = match m.p2wsh_hash_matches_expected {
            Some(true) => "true",
            Some(false) => "false",
            None => "null",
        };
        inputs_json.push_str(&format!(
            "{{\"input_index\":{},\"has_witness\":{},\"stack_items_excluding_script\":{},\"max_stack_item_bytes\":{},\"witness_script_bytes\":{},\"witness_script_ops\":{},\"fits_standard_p2wsh_witness\":{},\"fits_consensus_p2wsh_witness\":{},\"p2wsh_hash_matches_expected\":{}}}",
            m.input_index,
            m.has_witness,
            m.stack_items_excluding_script,
            m.max_stack_item_bytes,
            m.witness_script_bytes,
            m.witness_script_ops,
            m.fits_standard_p2wsh_witness,
            m.fits_consensus_p2wsh_witness,
            hash_match
        ));
    }
    inputs_json.push(']');

    println!(
        "{{\"schema\":\"rust-bitcoin-p2wsh-settlement-check/v1\",\"ok\":true,\"txid\":\"{}\",\"wtxid\":\"{}\",\"raw_tx_sha256\":\"{}\",\"weight_units\":{},\"vsize\":{},\"fits_standard_weight\":{},\"fits_consensus_weight\":{},\"funding_total_sats\":{},\"outputs_total_sats\":{},\"fee_sats\":{},\"outputs_hash\":\"{}\",\"native_receipt_sha256\":\"{}\",\"all_witnesses_standard_p2wsh\":{},\"all_witnesses_consensus_p2wsh\":{},\"is_zk_proof\":{},\"custody_qualified\":{},\"input_metrics\":{}}}",
        check.txid,
        encode_hex_lower(&check.wtxid),
        encode_hex_lower(&check.raw_tx_sha256),
        check.weight_units,
        check.vsize,
        check.fits_standard_weight,
        check.fits_consensus_weight,
        check.funding_total_sats,
        check.outputs_total_sats,
        check.fee_sats,
        encode_hex_lower(&check.outputs_hash),
        encode_hex_lower(&check.native_receipt_sha256),
        check.all_witnesses_standard_p2wsh,
        check.all_witnesses_consensus_p2wsh,
        check.is_zk_proof,
        check.custody_qualified,
        inputs_json
    );
    Ok(())
}
