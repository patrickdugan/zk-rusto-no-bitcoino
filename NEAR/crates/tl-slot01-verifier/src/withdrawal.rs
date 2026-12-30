//! Canonical TradeLayer -> NEAR mock NEP-141 USDC Withdrawal Statement ABI & Global Nullifier.
//!
//! # Statement Boundary Disclosure
//! The currently verified WHIR relation is a **Slot 0x01 linear-form opening** (`<w, f> = y` for
//! pinned commitment root `C(w)`, pinned linear form `f`, and predicate `P(y)`), with the
//! `WithdrawalStatement` cryptographically bound into the WHIR Fiat-Shamir transcript via
//! `Slot01PublicInputs.payout_commitment`. It is **NOT** yet a full TradeLayer consensus validity
//! proof (UTXO/account balance conservation, TradeLayer tx decoding, and state transition circuit).
//! Full TradeLayer consensus validity proving is explicitly tracked as a separate increment.

use serde::{Deserialize, Serialize};
use whir_verifier_core::hash::Keccak256Fn;

use crate::{decode_hex_32, Slot01Error};

pub const WITHDRAWAL_STATEMENT_DOMAIN: &[u8] = b"TL_NEAR_WITHDRAWAL_STATEMENT_V1\0";
pub const GLOBAL_NULLIFIER_DOMAIN: &[u8] = b"TL_NEAR_GLOBAL_NULLIFIER_V1\0";
pub const BTC_ANCHOR_TAG_DOMAIN: &[u8] = b"TL_NEAR_BTC_ANCHOR_TAG_V1\0";

/// Explicit tag distinguishing the existing Slot 0x01 linear-form relation from a full
/// TradeLayer consensus validity proof.
pub const STATEMENT_KIND_SLOT01_LINEAR_FORM: &str =
    "slot01_linear_form_opening_v1_not_full_tl_consensus";

/// Canonical NEAR mock NEP-141 USDC withdrawal statement gated by:
/// 1. Canonical Bitcoin header reference (`btc_block_hash_hex`, `btc_height`) + SPV inclusion of `btc_txid_hex`,
/// 2. Authenticated TradeLayer transition (`tl_prev_state_root_hex -> tl_next_state_root_hex`, `tl_vault_id_hex`, `tl_nonce`, `tl_vk_hash_hex`),
/// 3. Verified Keccak-WHIR Slot 0x01 proof whose transcript commits to `compute_payout_commitment()`,
/// 4. Recipient (`recipient`), amount (`amount`), asset domain (`asset_domain`), and global nullifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalStatement {
    /// Explicit statement kind marker (must equal `STATEMENT_KIND_SLOT01_LINEAR_FORM`).
    pub statement_kind: String,
    /// 4-char ASCII chain ID bound in Slot 0x01 public inputs (e.g., `"REGT"`).
    pub chain_id: String,
    /// Canonical Bitcoin block hash (display BE hex, 64 lowercase hex chars).
    pub btc_block_hash_hex: String,
    /// Canonical Bitcoin block height of `btc_block_hash_hex`.
    pub btc_height: u64,
    /// Bitcoin anchor transaction ID (display BE hex) carrying `TLNEAR01 || anchor_tag32`.
    pub btc_txid_hex: String,
    /// TradeLayer state root prior to the withdrawal transition.
    pub tl_prev_state_root_hex: String,
    /// TradeLayer state root after the withdrawal transition.
    pub tl_next_state_root_hex: String,
    /// 32-byte TradeLayer Slot 0x01 vault identifier.
    pub tl_vault_id_hex: String,
    /// Monotonic TradeLayer vault nonce.
    pub tl_nonce: u64,
    /// 32-byte pinned Slot 0x01 `vk_hash`.
    pub tl_vk_hash_hex: String,
    /// NEAR recipient account ID (e.g., `"alice.sandbox"`).
    pub recipient: String,
    /// Mock NEP-141 USDC release amount in base units (6 decimals; must be > 0).
    pub amount: u128,
    /// Domain separator for the bridged asset (e.g., `"near-sandbox/mock-nep141-usdc/v1"`).
    pub asset_domain: String,
}

impl WithdrawalStatement {
    pub fn validate(&self) -> Result<(), Slot01Error> {
        if self.statement_kind != STATEMENT_KIND_SLOT01_LINEAR_FORM {
            return Err(Slot01Error::InvalidPolicy(format!(
                "unsupported statement_kind: expected {STATEMENT_KIND_SLOT01_LINEAR_FORM}, got {}",
                self.statement_kind
            )));
        }
        let cid = self.chain_id.as_bytes();
        if cid.len() != 4 || !cid.iter().all(|b| b.is_ascii_graphic()) {
            return Err(Slot01Error::InvalidChainId);
        }
        let _ = decode_hex_32("btc_block_hash_hex", &self.btc_block_hash_hex)?;
        let _ = decode_hex_32("btc_txid_hex", &self.btc_txid_hex)?;
        let prev = decode_hex_32("tl_prev_state_root_hex", &self.tl_prev_state_root_hex)?;
        let next = decode_hex_32("tl_next_state_root_hex", &self.tl_next_state_root_hex)?;
        if prev == next {
            return Err(Slot01Error::InvalidPolicy(
                "TradeLayer transition prev_state_root must differ from next_state_root".into(),
            ));
        }
        let _ = decode_hex_32("tl_vault_id_hex", &self.tl_vault_id_hex)?;
        let _ = decode_hex_32("tl_vk_hash_hex", &self.tl_vk_hash_hex)?;
        if self.recipient.is_empty() || self.recipient.len() > 64 {
            return Err(Slot01Error::InvalidPayout("invalid NEAR recipient account"));
        }
        if self.amount == 0 {
            return Err(Slot01Error::InvalidPayout("withdrawal amount must be > 0"));
        }
        if self.asset_domain.is_empty() || self.asset_domain.len() > 128 {
            return Err(Slot01Error::InvalidPolicy("invalid asset_domain".into()));
        }
        Ok(())
    }

    /// Computes canonical 32-byte Keccak-256 commitment bound into `Slot01PublicInputs.payout_commitment`.
    /// Any mutation to Bitcoin header ref, TradeLayer transition, recipient, amount, or asset domain
    /// alters this commitment and invalidates the Keccak-WHIR proof transcript!
    pub fn compute_payout_commitment(&self, keccak: Keccak256Fn) -> Result<[u8; 32], Slot01Error> {
        self.validate()?;
        let btc_block = decode_hex_32("btc_block_hash_hex", &self.btc_block_hash_hex)?;
        let btc_txid = decode_hex_32("btc_txid_hex", &self.btc_txid_hex)?;
        let prev = decode_hex_32("tl_prev_state_root_hex", &self.tl_prev_state_root_hex)?;
        let next = decode_hex_32("tl_next_state_root_hex", &self.tl_next_state_root_hex)?;
        let vault_id = decode_hex_32("tl_vault_id_hex", &self.tl_vault_id_hex)?;
        let vk_hash = decode_hex_32("tl_vk_hash_hex", &self.tl_vk_hash_hex)?;

        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(WITHDRAWAL_STATEMENT_DOMAIN);
        push_len_prefixed(&mut buf, self.statement_kind.as_bytes());
        buf.extend_from_slice(self.chain_id.as_bytes());
        buf.extend_from_slice(&btc_block);
        buf.extend_from_slice(&self.btc_height.to_be_bytes());
        buf.extend_from_slice(&btc_txid);
        buf.extend_from_slice(&prev);
        buf.extend_from_slice(&next);
        buf.extend_from_slice(&vault_id);
        buf.extend_from_slice(&self.tl_nonce.to_be_bytes());
        buf.extend_from_slice(&vk_hash);
        push_len_prefixed(&mut buf, self.recipient.as_bytes());
        buf.extend_from_slice(&self.amount.to_be_bytes());
        push_len_prefixed(&mut buf, self.asset_domain.as_bytes());
        Ok(keccak(&buf))
    }

    /// Computes canonical 32-byte global nullifier enforcing exactly-once mock USDC release.
    pub fn compute_global_nullifier(&self, keccak: Keccak256Fn) -> Result<[u8; 32], Slot01Error> {
        self.validate()?;
        let vault_id = decode_hex_32("tl_vault_id_hex", &self.tl_vault_id_hex)?;
        let next = decode_hex_32("tl_next_state_root_hex", &self.tl_next_state_root_hex)?;
        let btc_txid = decode_hex_32("btc_txid_hex", &self.btc_txid_hex)?;
        let vk_hash = decode_hex_32("tl_vk_hash_hex", &self.tl_vk_hash_hex)?;

        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(GLOBAL_NULLIFIER_DOMAIN);
        buf.extend_from_slice(self.chain_id.as_bytes());
        push_len_prefixed(&mut buf, self.asset_domain.as_bytes());
        buf.extend_from_slice(&vault_id);
        buf.extend_from_slice(&self.tl_nonce.to_be_bytes());
        buf.extend_from_slice(&vk_hash);
        buf.extend_from_slice(&next);
        buf.extend_from_slice(&btc_txid);
        push_len_prefixed(&mut buf, self.recipient.as_bytes());
        buf.extend_from_slice(&self.amount.to_be_bytes());
        Ok(keccak(&buf))
    }

    /// Computes the 32-byte Bitcoin `OP_RETURN` anchor payload (`TLNEAR01 || anchor_tag32`)
    /// committing to the authenticated TradeLayer transition, recipient, amount, and asset domain
    /// (independent of `btc_block_hash` and `btc_txid` so the tx can be mined into a Bitcoin block
    /// without a circular hash dependency!).
    pub fn compute_btc_anchor_tag(&self, keccak: Keccak256Fn) -> Result<[u8; 32], Slot01Error> {
        self.validate()?;
        let prev = decode_hex_32("tl_prev_state_root_hex", &self.tl_prev_state_root_hex)?;
        let next = decode_hex_32("tl_next_state_root_hex", &self.tl_next_state_root_hex)?;
        let vault_id = decode_hex_32("tl_vault_id_hex", &self.tl_vault_id_hex)?;
        let vk_hash = decode_hex_32("tl_vk_hash_hex", &self.tl_vk_hash_hex)?;

        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(BTC_ANCHOR_TAG_DOMAIN);
        buf.extend_from_slice(self.chain_id.as_bytes());
        buf.extend_from_slice(&prev);
        buf.extend_from_slice(&next);
        buf.extend_from_slice(&vault_id);
        buf.extend_from_slice(&self.tl_nonce.to_be_bytes());
        buf.extend_from_slice(&vk_hash);
        push_len_prefixed(&mut buf, self.recipient.as_bytes());
        buf.extend_from_slice(&self.amount.to_be_bytes());
        push_len_prefixed(&mut buf, self.asset_domain.as_bytes());
        Ok(keccak(&buf))
    }
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}
