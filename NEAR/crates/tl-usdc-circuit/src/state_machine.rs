//! Bounded TradeLayer USDC State Machine, Public Statement ABI, and Independent Replay Engine.
//!
//! Models a concrete 3-account TradeLayer USDC ledger (`avail`, `margin`, `acct_nonce`,
//! `owner_pubkeys`, `bridge_escrow`, `total_collateral`, `state_nonce`, `property_id`) with:
//! - Exact collateral conservation across internal USDC transfer, margin lock/release, and withdrawal,
//! - Strict 48-bit bounds (no field wraparound),
//! - Minimum margin maintenance check,
//! - Cryptographic Ed25519 withdrawal authorization bound to the committed owner pubkey Merkle tree,
//! - Canonical Bitcoin confirmation & `TLNEAR02` SPV inclusion verification.

#![allow(clippy::too_many_arguments)]

use ark_ff::{AdditiveGroup, PrimeField};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tl_slot01_verifier::{
    btc_light_client::{double_sha256_with, reverse32, BtcLightClient, Sha256Fn},
    decode_hex_32,
};
use whir_verifier_core::{
    algebra::fields::{Field64, GOLDILOCKS_MODULUS},
    hash::Keccak256Fn,
};

use crate::poseidon::{bytes32_to_digest4, digest4_to_bytes32, PoseidonParams, DOMAIN_STATE_ROOT};

pub const NUM_ACCOUNTS: usize = 3;
pub const MAX_U48: u64 = (1u64 << 48) - 1;
pub const MAX_PROP_OR_NONCE: u32 = (1u32 << 31) - 1;
pub const TL_USDC_PROPERTY_ID_DEFAULT: u32 = 31;

/// Statement kind proving an actual bounded TradeLayer USDC state transition via Spartan-WHIR.
pub const STATEMENT_KIND_TL_USDC_STF_V1: &str = "tl_usdc_state_transition_spartan_whir_v1";

pub const TLNEAR02_MAGIC: &[u8; 8] = b"TLNEAR02";
const WITHDRAW_AUTH_MSG_DOMAIN: &[u8] = b"TL_NEAR_WHIR02_WITHDRAW_AUTH_V1\0";
const BTC_ANCHOR_V2_DOMAIN: &[u8] = b"TL_NEAR_WHIR02_BTC_ANCHOR_V1\0";
const GLOBAL_NULLIFIER_V2_DOMAIN: &[u8] = b"TL_NEAR_WHIR02_GLOBAL_NULLIFIER_V1\0";
const STATEMENT_CANONICAL_DOMAIN: &[u8] = b"TL_NEAR_WHIR02_STATEMENT_V1\0";

pub type Ed25519VerifyFn = fn(sig64: &[u8; 64], msg: &[u8], pk32: &[u8; 32]) -> bool;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TlUsdcError {
    #[error("invalid statement kind: expected {expected}, got {got}")]
    InvalidStatementKind { expected: &'static str, got: String },

    #[error("invalid hex for {field}: {reason}")]
    InvalidHex { field: &'static str, reason: String },

    #[error("invalid account index {0} (must be < 3)")]
    InvalidAccountIndex(usize),

    #[error("collateral conservation violated: {0}")]
    CollateralConservationViolation(String),

    #[error("insufficient balance or margin: {0}")]
    InsufficientFunds(String),

    #[error("value exceeds 48-bit circuit range bound: {0}")]
    RangeOverflow(&'static str),

    #[error("withdrawal authorization failed: {0}")]
    AuthorizationFailed(String),

    #[error("Bitcoin confirmation or SPV check failed: {0}")]
    BitcoinConfirmationFailed(String),

    #[error("state root mismatch: {0}")]
    StateRootMismatch(String),

    #[error("proof envelope malformed: {0}")]
    MalformedProof(&'static str),

    #[error("trailing unconsumed proof bytes")]
    TrailingProofBytes,

    #[error("Spartan-over-WHIR verification failed: {0}")]
    ProofVerificationFailed(&'static str),
}

/// Losslessly packs an arbitrary 32-byte digest/key into `6` canonical Goldilocks limbs
/// (five 48-bit LE chunks + one 16-bit LE chunk; every limb is `< 2^48 < GOLDILOCKS_MODULUS`).
pub fn bytes32_to_6_limbs(bytes: &[u8; 32]) -> [Field64; 6] {
    let mut limbs = [Field64::ZERO; 6];
    for i in 0..5 {
        let mut buf = [0u8; 8];
        buf[..6].copy_from_slice(&bytes[i * 6..(i + 1) * 6]);
        limbs[i] = Field64::new(u64::from_le_bytes(buf));
    }
    let mut tail = [0u8; 8];
    tail[..2].copy_from_slice(&bytes[30..32]);
    limbs[5] = Field64::new(u64::from_le_bytes(tail));
    limbs
}

pub fn limbs6_to_bytes32(limbs: &[Field64; 6]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..5 {
        let v = limbs[i].into_bigint().0[0];
        out[i * 6..(i + 1) * 6].copy_from_slice(&v.to_le_bytes()[..6]);
    }
    let tail = limbs[5].into_bigint().0[0];
    out[30..32].copy_from_slice(&tail.to_le_bytes()[..2]);
    out
}

pub fn pack_prop_nonce(property_id: u32, state_nonce: u32) -> Result<Field64, TlUsdcError> {
    if property_id > MAX_PROP_OR_NONCE || state_nonce > MAX_PROP_OR_NONCE {
        return Err(TlUsdcError::RangeOverflow("property_id or state_nonce >= 2^31"));
    }
    let packed = u64::from(property_id) + (u64::from(state_nonce) << 31);
    debug_assert!(packed < GOLDILOCKS_MODULUS);
    Ok(Field64::new(packed))
}

/// Complete bounded TradeLayer USDC ledger snapshot (3 user accounts + bridge escrow).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlUsdcState {
    pub property_id: u32,
    pub state_nonce: u32,
    pub total_collateral: u64,
    pub bridge_escrow: u64,
    pub avail: [u64; NUM_ACCOUNTS],
    pub margin: [u64; NUM_ACCOUNTS],
    pub acct_nonce: [u64; NUM_ACCOUNTS],
    /// 32-byte Ed25519 public keys (hex) for each of the 3 TradeLayer accounts.
    pub owner_pubkeys_hex: [String; NUM_ACCOUNTS],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeysMerkleTree {
    pub leaves: [[Field64; 4]; 4],
    pub level1: [[Field64; 4]; 2],
    pub root: [Field64; 4],
}

impl KeysMerkleTree {
    pub fn build(params: &PoseidonParams, pubkeys: &[[u8; 32]; NUM_ACCOUNTS]) -> Self {
        let l0 = params.hash_pk_leaf(0, &bytes32_to_6_limbs(&pubkeys[0]));
        let l1 = params.hash_pk_leaf(1, &bytes32_to_6_limbs(&pubkeys[1]));
        let l2 = params.hash_pk_leaf(2, &bytes32_to_6_limbs(&pubkeys[2]));
        let l3 = params.hash_pk_leaf(3, &[Field64::ZERO; 6]);
        let n0 = params.hash_merkle_node(&l0, &l1);
        let n1 = params.hash_merkle_node(&l2, &l3);
        let root = params.hash_merkle_node(&n0, &n1);
        Self {
            leaves: [l0, l1, l2, l3],
            level1: [n0, n1],
            root,
        }
    }

    /// Returns `(sibling_level0, sibling_level1)` for account index `idx ∈ {0, 1, 2}`.
    pub fn opening(&self, idx: usize) -> Result<([Field64; 4], [Field64; 4]), TlUsdcError> {
        if idx >= NUM_ACCOUNTS {
            return Err(TlUsdcError::InvalidAccountIndex(idx));
        }
        let sib0 = self.leaves[idx ^ 1];
        let sib1 = self.level1[(idx >> 1) ^ 1];
        Ok((sib0, sib1))
    }
}

impl TlUsdcState {
    pub fn owner_pubkeys_bytes(&self) -> Result<[[u8; 32]; NUM_ACCOUNTS], TlUsdcError> {
        let mut out = [[0u8; 32]; NUM_ACCOUNTS];
        for (i, h) in self.owner_pubkeys_hex.iter().enumerate() {
            out[i] = decode_hex_32("owner_pubkey", h).map_err(|e| TlUsdcError::InvalidHex {
                field: "owner_pubkeys_hex",
                reason: e.to_string(),
            })?;
        }
        Ok(out)
    }

    pub fn validate_invariants(&self) -> Result<(), TlUsdcError> {
        if self.property_id > MAX_PROP_OR_NONCE || self.state_nonce > MAX_PROP_OR_NONCE {
            return Err(TlUsdcError::RangeOverflow("property_id/state_nonce"));
        }
        if self.total_collateral > MAX_U48 || self.bridge_escrow > MAX_U48 {
            return Err(TlUsdcError::RangeOverflow("total_collateral/bridge_escrow"));
        }
        let mut sum: u128 = u128::from(self.bridge_escrow);
        for i in 0..NUM_ACCOUNTS {
            if self.avail[i] > MAX_U48 || self.margin[i] > MAX_U48 || self.acct_nonce[i] > MAX_U48 {
                return Err(TlUsdcError::RangeOverflow("account balance/margin/nonce"));
            }
            sum += u128::from(self.avail[i]) + u128::from(self.margin[i]);
        }
        if sum != u128::from(self.total_collateral) {
            return Err(TlUsdcError::CollateralConservationViolation(format!(
                "sum(avail + margin) + escrow = {sum} != total_collateral {}",
                self.total_collateral
            )));
        }
        let _ = self.owner_pubkeys_bytes()?;
        Ok(())
    }

    pub fn keys_tree(&self, params: &PoseidonParams) -> Result<KeysMerkleTree, TlUsdcError> {
        let pks = self.owner_pubkeys_bytes()?;
        Ok(KeysMerkleTree::build(params, &pks))
    }

    pub fn compute_state_root_digest(
        &self,
        params: &PoseidonParams,
    ) -> Result<[Field64; 4], TlUsdcError> {
        self.validate_invariants()?;
        let tree = self.keys_tree(params)?;
        let packed = pack_prop_nonce(self.property_id, self.state_nonce)?;
        let inputs: [Field64; 16] = [
            packed,
            Field64::new(self.total_collateral),
            Field64::new(self.bridge_escrow),
            Field64::new(self.avail[0]),
            Field64::new(self.margin[0]),
            Field64::new(self.acct_nonce[0]),
            Field64::new(self.avail[1]),
            Field64::new(self.margin[1]),
            Field64::new(self.acct_nonce[1]),
            Field64::new(self.avail[2]),
            Field64::new(self.margin[2]),
            Field64::new(self.acct_nonce[2]),
            tree.root[0],
            tree.root[1],
            tree.root[2],
            tree.root[3],
        ];
        Ok(params.hash_16(DOMAIN_STATE_ROOT, &inputs))
    }

    pub fn compute_state_root_bytes(&self, params: &PoseidonParams) -> Result<[u8; 32], TlUsdcError> {
        Ok(digest4_to_bytes32(&self.compute_state_root_digest(params)?))
    }
}

/// Concrete TradeLayer USDC transition batch (internal transfer + margin update + NEAR withdrawal).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlUsdcTransitionBatch {
    pub transfer_from: usize,
    pub transfer_to: usize,
    pub transfer_amount: u64,
    pub margin_acct: usize,
    /// `true` locks USDC from `avail -> margin`; `false` releases from `margin -> avail`.
    pub margin_is_lock: bool,
    pub margin_delta: u64,
    /// Minimum post-transition margin requirement enforced on `margin_acct`.
    pub min_margin_req: u64,
    pub withdraw_sender: usize,
    pub withdraw_amount: u64,
    pub recipient: String,
    pub asset_domain: String,
    pub chain_id: String,
    pub btc_block_hash_hex: String,
    pub btc_anchor_height: u64,
    pub btc_tip_height: u64,
    pub min_btc_confirmations: u64,
    pub btc_txid_hex: String,
    /// 64-byte Ed25519 signature (hex) by `prev_state.owner_pubkeys_hex[withdraw_sender]`
    /// authorizing the withdrawal.
    pub sender_ed25519_sig_hex: String,
}

/// Public statement proven by the Spartan-over-Keccak-WHIR proof and checked on NEAR WASM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlUsdcTransitionStatement {
    pub statement_kind: String,
    pub chain_id: String,
    pub property_id: u32,
    pub prev_state_root_hex: String,
    pub next_state_root_hex: String,
    pub total_collateral: u64,
    pub prev_nonce: u32,
    pub next_nonce: u32,
    pub withdraw_sender_idx: u8,
    pub sender_prev_acct_nonce: u64,
    pub sender_ed25519_pubkey_hex: String,
    pub min_margin_req: u64,
    pub withdraw_amount: u64,
    pub recipient: String,
    pub asset_domain: String,
    pub btc_block_hash_hex: String,
    pub btc_anchor_height: u64,
    pub btc_tip_height: u64,
    pub min_btc_confirmations: u64,
    pub btc_txid_hex: String,
}

pub const NUM_PUBLIC_INPUTS: usize = 50;

impl TlUsdcTransitionStatement {
    pub fn validate_shape(&self) -> Result<(), TlUsdcError> {
        if self.statement_kind != STATEMENT_KIND_TL_USDC_STF_V1 {
            return Err(TlUsdcError::InvalidStatementKind {
                expected: STATEMENT_KIND_TL_USDC_STF_V1,
                got: self.statement_kind.clone(),
            });
        }
        let cid = self.chain_id.as_bytes();
        if cid.len() != 4 || !cid.iter().all(|b| b.is_ascii_graphic()) {
            return Err(TlUsdcError::AuthorizationFailed(
                "chain_id must be 4 ASCII graphic bytes".into(),
            ));
        }
        if usize::from(self.withdraw_sender_idx) >= NUM_ACCOUNTS {
            return Err(TlUsdcError::InvalidAccountIndex(usize::from(
                self.withdraw_sender_idx,
            )));
        }
        if self.property_id > MAX_PROP_OR_NONCE || self.next_nonce > MAX_PROP_OR_NONCE {
            return Err(TlUsdcError::RangeOverflow("property_id or next_nonce"));
        }
        if self.next_nonce != self.prev_nonce.saturating_add(1) {
            return Err(TlUsdcError::AuthorizationFailed(
                "next_nonce must equal prev_nonce + 1".into(),
            ));
        }
        if self.withdraw_amount == 0 || self.withdraw_amount > MAX_U48 {
            return Err(TlUsdcError::RangeOverflow("withdraw_amount must be in 1..=2^48-1"));
        }
        if self.total_collateral > MAX_U48
            || self.sender_prev_acct_nonce > MAX_U48
            || self.min_margin_req > MAX_U48
        {
            return Err(TlUsdcError::RangeOverflow("collateral/acct_nonce/min_margin_req"));
        }
        if self.recipient.is_empty() || self.recipient.len() > 64 {
            return Err(TlUsdcError::AuthorizationFailed("invalid recipient".into()));
        }
        if self.asset_domain.is_empty() || self.asset_domain.len() > 128 {
            return Err(TlUsdcError::AuthorizationFailed("invalid asset_domain".into()));
        }
        if self.min_btc_confirmations == 0 || self.btc_tip_height < self.btc_anchor_height {
            return Err(TlUsdcError::BitcoinConfirmationFailed(
                "invalid btc_anchor_height / btc_tip_height / min_btc_confirmations".into(),
            ));
        }
        let confs = self
            .btc_tip_height
            .saturating_sub(self.btc_anchor_height)
            .saturating_add(1);
        if confs < self.min_btc_confirmations {
            return Err(TlUsdcError::BitcoinConfirmationFailed(format!(
                "insufficient confirmations in statement: {confs} < {}",
                self.min_btc_confirmations
            )));
        }
        let prev_b = decode_hex32_err("prev_state_root_hex", &self.prev_state_root_hex)?;
        let next_b = decode_hex32_err("next_state_root_hex", &self.next_state_root_hex)?;
        let _ = bytes32_to_digest4(&prev_b)
            .map_err(|e| TlUsdcError::StateRootMismatch(e.to_owned()))?;
        let _ = bytes32_to_digest4(&next_b)
            .map_err(|e| TlUsdcError::StateRootMismatch(e.to_owned()))?;
        if prev_b == next_b {
            return Err(TlUsdcError::StateRootMismatch(
                "prev_state_root and next_state_root must differ".into(),
            ));
        }
        let _ = decode_hex32_err("sender_ed25519_pubkey_hex", &self.sender_ed25519_pubkey_hex)?;
        let _ = decode_hex32_err("btc_block_hash_hex", &self.btc_block_hash_hex)?;
        let _ = decode_hex32_err("btc_txid_hex", &self.btc_txid_hex)?;
        Ok(())
    }

    /// Canonical message signed by `sender_ed25519_pubkey` to authorize the NEAR withdrawal
    /// (independent of `btc_block_hash`/`btc_txid`/`btc_tip_height` so the user signs BEFORE
    /// the Bitcoin transaction is mined!).
    pub fn compute_withdraw_auth_message(&self, keccak: Keccak256Fn) -> Result<[u8; 32], TlUsdcError> {
        let pk = decode_hex32_err("sender_ed25519_pubkey_hex", &self.sender_ed25519_pubkey_hex)?;
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(WITHDRAW_AUTH_MSG_DOMAIN);
        buf.extend_from_slice(self.chain_id.as_bytes());
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        buf.push(self.withdraw_sender_idx);
        buf.extend_from_slice(&self.sender_prev_acct_nonce.to_be_bytes());
        buf.extend_from_slice(&pk);
        buf.extend_from_slice(&self.withdraw_amount.to_be_bytes());
        push_len_prefixed(&mut buf, self.recipient.as_bytes());
        push_len_prefixed(&mut buf, self.asset_domain.as_bytes());
        Ok(keccak(&buf))
    }

    /// 32-byte `TLNEAR02 || anchor_tag32` payload embedded in the Bitcoin `OP_RETURN` transaction
    /// (commits to `prev_state_root`, `next_state_root`, `property_id`, `total_collateral`,
    /// `prev_nonce -> next_nonce`, `sender_pubkey`, `withdraw_amount`, `recipient`, `asset_domain`;
    /// independent of `btc_block_hash`/`btc_txid` so it can be mined without circularity).
    pub fn compute_btc_anchor_tag(&self, keccak: Keccak256Fn) -> Result<[u8; 32], TlUsdcError> {
        let prev = decode_hex32_err("prev_state_root_hex", &self.prev_state_root_hex)?;
        let next = decode_hex32_err("next_state_root_hex", &self.next_state_root_hex)?;
        let pk = decode_hex32_err("sender_ed25519_pubkey_hex", &self.sender_ed25519_pubkey_hex)?;
        let mut buf = Vec::with_capacity(320);
        buf.extend_from_slice(BTC_ANCHOR_V2_DOMAIN);
        buf.extend_from_slice(self.chain_id.as_bytes());
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        buf.extend_from_slice(&prev);
        buf.extend_from_slice(&next);
        buf.extend_from_slice(&self.total_collateral.to_be_bytes());
        buf.extend_from_slice(&self.prev_nonce.to_be_bytes());
        buf.extend_from_slice(&self.next_nonce.to_be_bytes());
        buf.push(self.withdraw_sender_idx);
        buf.extend_from_slice(&self.sender_prev_acct_nonce.to_be_bytes());
        buf.extend_from_slice(&pk);
        buf.extend_from_slice(&self.withdraw_amount.to_be_bytes());
        push_len_prefixed(&mut buf, self.recipient.as_bytes());
        push_len_prefixed(&mut buf, self.asset_domain.as_bytes());
        Ok(keccak(&buf))
    }

    /// Global exactly-once withdrawal nullifier bound to chain, asset domain, state transition,
    /// sender nonce, Bitcoin txid, recipient, and amount.
    pub fn compute_global_nullifier(&self, keccak: Keccak256Fn) -> Result<[u8; 32], TlUsdcError> {
        let next = decode_hex32_err("next_state_root_hex", &self.next_state_root_hex)?;
        let txid = decode_hex32_err("btc_txid_hex", &self.btc_txid_hex)?;
        let pk = decode_hex32_err("sender_ed25519_pubkey_hex", &self.sender_ed25519_pubkey_hex)?;
        let mut buf = Vec::with_capacity(320);
        buf.extend_from_slice(GLOBAL_NULLIFIER_V2_DOMAIN);
        buf.extend_from_slice(self.chain_id.as_bytes());
        push_len_prefixed(&mut buf, self.asset_domain.as_bytes());
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        buf.extend_from_slice(&self.next_nonce.to_be_bytes());
        buf.push(self.withdraw_sender_idx);
        buf.extend_from_slice(&self.sender_prev_acct_nonce.to_be_bytes());
        buf.extend_from_slice(&pk);
        buf.extend_from_slice(&next);
        buf.extend_from_slice(&txid);
        push_len_prefixed(&mut buf, self.recipient.as_bytes());
        buf.extend_from_slice(&self.withdraw_amount.to_be_bytes());
        Ok(keccak(&buf))
    }

    /// Canonical byte serialization absorbed directly into the Spartan-WHIR `DomainSeparator`.
    pub fn canonical_transcript_bytes(&self, keccak: Keccak256Fn) -> Result<Vec<u8>, TlUsdcError> {
        self.validate_shape()?;
        let prev = decode_hex32_err("prev_state_root_hex", &self.prev_state_root_hex)?;
        let next = decode_hex32_err("next_state_root_hex", &self.next_state_root_hex)?;
        let pk = decode_hex32_err("sender_ed25519_pubkey_hex", &self.sender_ed25519_pubkey_hex)?;
        let bhash = decode_hex32_err("btc_block_hash_hex", &self.btc_block_hash_hex)?;
        let txid = decode_hex32_err("btc_txid_hex", &self.btc_txid_hex)?;
        let nullifier = self.compute_global_nullifier(keccak)?;

        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(STATEMENT_CANONICAL_DOMAIN);
        push_len_prefixed(&mut buf, self.statement_kind.as_bytes());
        buf.extend_from_slice(self.chain_id.as_bytes());
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        buf.extend_from_slice(&prev);
        buf.extend_from_slice(&next);
        buf.extend_from_slice(&self.total_collateral.to_be_bytes());
        buf.extend_from_slice(&self.prev_nonce.to_be_bytes());
        buf.extend_from_slice(&self.next_nonce.to_be_bytes());
        buf.push(self.withdraw_sender_idx);
        buf.extend_from_slice(&self.sender_prev_acct_nonce.to_be_bytes());
        buf.extend_from_slice(&pk);
        buf.extend_from_slice(&self.min_margin_req.to_be_bytes());
        buf.extend_from_slice(&self.withdraw_amount.to_be_bytes());
        push_len_prefixed(&mut buf, self.recipient.as_bytes());
        push_len_prefixed(&mut buf, self.asset_domain.as_bytes());
        buf.extend_from_slice(&bhash);
        buf.extend_from_slice(&self.btc_anchor_height.to_be_bytes());
        buf.extend_from_slice(&self.btc_tip_height.to_be_bytes());
        buf.extend_from_slice(&self.min_btc_confirmations.to_be_bytes());
        buf.extend_from_slice(&txid);
        buf.extend_from_slice(&nullifier);
        Ok(buf)
    }

    /// Derives the exact `50`-element Goldilocks public-input vector `[1, pub_1, ..., pub_49]`
    /// wired into the `TL-USDC-STF-V1` R1CS circuit.
    pub fn to_r1cs_public_inputs(
        &self,
        keccak: Keccak256Fn,
    ) -> Result<[Field64; NUM_PUBLIC_INPUTS], TlUsdcError> {
        self.validate_shape()?;
        let prev_b = decode_hex32_err("prev_state_root_hex", &self.prev_state_root_hex)?;
        let next_b = decode_hex32_err("next_state_root_hex", &self.next_state_root_hex)?;
        let prev_d = bytes32_to_digest4(&prev_b)
            .map_err(|e| TlUsdcError::StateRootMismatch(e.to_owned()))?;
        let next_d = bytes32_to_digest4(&next_b)
            .map_err(|e| TlUsdcError::StateRootMismatch(e.to_owned()))?;
        let pk_b = decode_hex32_err("sender_ed25519_pubkey_hex", &self.sender_ed25519_pubkey_hex)?;
        let bhash_b = decode_hex32_err("btc_block_hash_hex", &self.btc_block_hash_hex)?;
        let txid_b = decode_hex32_err("btc_txid_hex", &self.btc_txid_hex)?;
        let recip_h = keccak(self.recipient.as_bytes());
        let domain_h = keccak(self.asset_domain.as_bytes());

        let mut pub_vec = [Field64::ZERO; NUM_PUBLIC_INPUTS];
        pub_vec[0] = Field64::new(1);
        pub_vec[1..5].copy_from_slice(&prev_d);
        pub_vec[5..9].copy_from_slice(&next_d);
        pub_vec[9] = Field64::new(u64::from(self.property_id));
        pub_vec[10] = Field64::new(self.total_collateral);
        pub_vec[11] = Field64::new(u64::from(self.prev_nonce));
        pub_vec[12] = Field64::new(u64::from(self.next_nonce));
        pub_vec[13] = Field64::new(u64::from(self.withdraw_sender_idx));
        pub_vec[14] = Field64::new(self.withdraw_amount);
        pub_vec[15] = Field64::new(self.sender_prev_acct_nonce);
        pub_vec[16] = Field64::new(self.min_margin_req);
        pub_vec[17] = Field64::new(self.btc_anchor_height);
        pub_vec[18] = Field64::new(self.btc_tip_height);
        pub_vec[19] = Field64::new(self.min_btc_confirmations);
        pub_vec[20..26].copy_from_slice(&bytes32_to_6_limbs(&pk_b));
        pub_vec[26..32].copy_from_slice(&bytes32_to_6_limbs(&bhash_b));
        pub_vec[32..38].copy_from_slice(&bytes32_to_6_limbs(&txid_b));
        pub_vec[38..44].copy_from_slice(&bytes32_to_6_limbs(&recip_h));
        pub_vec[44..50].copy_from_slice(&bytes32_to_6_limbs(&domain_h));
        Ok(pub_vec)
    }
}

/// Parses a raw legacy or SegWit Bitcoin transaction for `TLNEAR02 || anchor_tag32` (40-byte
/// `0`-sat `OP_RETURN`), enforcing the `Near-One` v2 64-byte stripped-tx collision defense.
pub fn verify_tlnear02_btc_inclusion_with(
    lc: &BtcLightClient,
    raw_tx: &[u8],
    block_hash_hex: &str,
    expected_height: u64,
    tx_index: u32,
    merkle_branch_le: &[[u8; 32]],
    expected_anchor_tag: &[u8; 32],
    sha256: Sha256Fn,
) -> Result<(String, u64), TlUsdcError> {
    let confs = lc
        .is_canonical_confirmed(block_hash_hex, expected_height)
        .map_err(TlUsdcError::BitcoinConfirmationFailed)?;
    let hdr = lc
        .headers_pool
        .get(block_hash_hex)
        .ok_or_else(|| TlUsdcError::BitcoinConfirmationFailed("header missing".into()))?;

    let txid_hex = parse_and_check_tlnear02_tx(raw_tx, expected_anchor_tag, sha256)?;
    let txid_be = decode_hex32_err("txid_hex", &txid_hex)?;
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
        return Err(TlUsdcError::BitcoinConfirmationFailed(
            "tx_index exceeds Merkle branch depth".into(),
        ));
    }
    if cur != hdr.merkle_root_le {
        return Err(TlUsdcError::BitcoinConfirmationFailed(
            "Bitcoin SPV Merkle root mismatch".into(),
        ));
    }
    Ok((txid_hex, confs))
}

fn parse_and_check_tlnear02_tx(
    raw_tx: &[u8],
    expected_anchor_tag: &[u8; 32],
    sha256: Sha256Fn,
) -> Result<String, TlUsdcError> {
    if !(10..=250_000).contains(&raw_tx.len()) {
        return Err(TlUsdcError::BitcoinConfirmationFailed(
            "invalid Bitcoin tx byte length".into(),
        ));
    }
    let mut off = 0usize;
    let take = |off: &mut usize, n: usize| -> Result<&[u8], TlUsdcError> {
        let end = off
            .checked_add(n)
            .ok_or_else(|| TlUsdcError::BitcoinConfirmationFailed("tx offset overflow".into()))?;
        let s = raw_tx
            .get(*off..end)
            .ok_or_else(|| TlUsdcError::BitcoinConfirmationFailed("truncated Bitcoin tx".into()))?;
        *off = end;
        Ok(s)
    };
    let read_cs = |off: &mut usize| -> Result<usize, TlUsdcError> {
        let a = take(off, 1)?[0];
        match a {
            0..=252 => Ok(a as usize),
            253 => {
                let v = u16::from_le_bytes(take(off, 2)?.try_into().unwrap());
                if v < 253 {
                    return Err(TlUsdcError::BitcoinConfirmationFailed(
                        "noncanonical CompactSize u16".into(),
                    ));
                }
                Ok(v as usize)
            }
            254 => {
                let v = u32::from_le_bytes(take(off, 4)?.try_into().unwrap());
                if v <= 0xffff {
                    return Err(TlUsdcError::BitcoinConfirmationFailed(
                        "noncanonical CompactSize u32".into(),
                    ));
                }
                Ok(v as usize)
            }
            255 => Err(TlUsdcError::BitcoinConfirmationFailed(
                "oversized CompactSize u64".into(),
            )),
        }
    };

    let version = take(&mut off, 4)?;
    let mut segwit = false;
    if raw_tx.get(off) == Some(&0) {
        if raw_tx.get(off + 1) != Some(&1) {
            return Err(TlUsdcError::BitcoinConfirmationFailed(
                "unsupported SegWit marker/flag".into(),
            ));
        }
        segwit = true;
        let _ = take(&mut off, 2)?;
    }
    let vin_start = off;
    let n_vin = read_cs(&mut off)?;
    if !(1..=256).contains(&n_vin) {
        return Err(TlUsdcError::BitcoinConfirmationFailed(
            "invalid vin count".into(),
        ));
    }
    for _ in 0..n_vin {
        let _ = take(&mut off, 36)?;
        let slen = read_cs(&mut off)?;
        if slen > 10_000 {
            return Err(TlUsdcError::BitcoinConfirmationFailed(
                "oversized scriptSig".into(),
            ));
        }
        let _ = take(&mut off, slen)?;
        let _ = take(&mut off, 4)?;
    }
    let n_vout = read_cs(&mut off)?;
    if !(1..=256).contains(&n_vout) {
        return Err(TlUsdcError::BitcoinConfirmationFailed(
            "invalid vout count".into(),
        ));
    }
    let mut matched_tag: Option<[u8; 32]> = None;
    let mut tag_count = 0usize;
    for _ in 0..n_vout {
        let value_sats = u64::from_le_bytes(take(&mut off, 8)?.try_into().unwrap());
        let slen = read_cs(&mut off)?;
        if slen > 10_000 {
            return Err(TlUsdcError::BitcoinConfirmationFailed(
                "oversized scriptPubKey".into(),
            ));
        }
        let spk = take(&mut off, slen)?;
        if spk.len() >= 10 && spk[0] == 0x6a && spk[1] == 0x28 && &spk[2..10] == TLNEAR02_MAGIC {
            tag_count += 1;
            if spk.len() != 42 || value_sats != 0 {
                return Err(TlUsdcError::BitcoinConfirmationFailed(
                    "malformed TLNEAR02 OP_RETURN".into(),
                ));
            }
            let mut tag = [0u8; 32];
            tag.copy_from_slice(&spk[10..42]);
            matched_tag = Some(tag);
        }
    }
    let vout_end = off;
    if segwit {
        let mut any_nonempty = false;
        for _ in 0..n_vin {
            let items = read_cs(&mut off)?;
            if items > 256 {
                return Err(TlUsdcError::BitcoinConfirmationFailed(
                    "excessive witness items".into(),
                ));
            }
            if items > 0 {
                any_nonempty = true;
            }
            for _ in 0..items {
                let ilen = read_cs(&mut off)?;
                if ilen > 150_000 {
                    return Err(TlUsdcError::BitcoinConfirmationFailed(
                        "oversized witness item".into(),
                    ));
                }
                let _ = take(&mut off, ilen)?;
            }
        }
        if !any_nonempty {
            return Err(TlUsdcError::BitcoinConfirmationFailed(
                "SegWit flag set with empty witness".into(),
            ));
        }
    }
    let locktime = take(&mut off, 4)?;
    if off != raw_tx.len() {
        return Err(TlUsdcError::BitcoinConfirmationFailed(
            "trailing bytes after Bitcoin tx".into(),
        ));
    }

    let mut stripped = Vec::with_capacity(4 + (vout_end - vin_start) + 4);
    stripped.extend_from_slice(version);
    stripped.extend_from_slice(&raw_tx[vin_start..vout_end]);
    stripped.extend_from_slice(locktime);
    if stripped.len() == 64 {
        return Err(TlUsdcError::BitcoinConfirmationFailed(
            "64-byte stripped transaction forbidden (Merkle inner-node collision defense)".into(),
        ));
    }
    if tag_count != 1 {
        return Err(TlUsdcError::BitcoinConfirmationFailed(format!(
            "expected exactly 1 TLNEAR02 output, found {tag_count}"
        )));
    }
    let tag = matched_tag.unwrap();
    if &tag != expected_anchor_tag {
        return Err(TlUsdcError::BitcoinConfirmationFailed(
            "TLNEAR02 OP_RETURN anchor_tag mismatch".into(),
        ));
    }
    let txid = reverse32(double_sha256_with(&stripped, sha256));
    Ok(hex::encode(txid))
}

/// Output of the independent TradeLayer USDC state-transition replay engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndependentReplayOutput {
    pub next_state: TlUsdcState,
    pub statement: TlUsdcTransitionStatement,
    pub btc_confirmations: u64,
    pub btc_anchor_tag_hex: String,
    pub withdraw_auth_msg_hex: String,
    pub global_nullifier_hex: String,
    pub conservation_verified: bool,
    pub ed25519_auth_verified: bool,
    pub btc_spv_verified: bool,
}

/// Pure deterministic transition step (computes `next_state` and validates all TradeLayer USDC
/// collateral conservation, range, and margin invariants — without requiring Bitcoin/Ed25519
/// so prover and replay engine share zero R1CS code with the independent state transition!).
pub fn apply_tl_usdc_transition_pure(
    prev: &TlUsdcState,
    batch: &TlUsdcTransitionBatch,
) -> Result<TlUsdcState, TlUsdcError> {
    prev.validate_invariants()?;
    if batch.transfer_from >= NUM_ACCOUNTS
        || batch.transfer_to >= NUM_ACCOUNTS
        || batch.margin_acct >= NUM_ACCOUNTS
        || batch.withdraw_sender >= NUM_ACCOUNTS
    {
        return Err(TlUsdcError::InvalidAccountIndex(NUM_ACCOUNTS));
    }
    if batch.transfer_amount > MAX_U48
        || batch.margin_delta > MAX_U48
        || batch.min_margin_req > MAX_U48
        || batch.withdraw_amount == 0
        || batch.withdraw_amount > MAX_U48
    {
        return Err(TlUsdcError::RangeOverflow("batch amount exceeds 48-bit bound or withdraw==0"));
    }

    let mut avail = prev.avail;
    let mut margin = prev.margin;
    let mut acct_nonce = prev.acct_nonce;

    // 1. Internal TradeLayer USDC peer-to-peer transfer
    avail[batch.transfer_from] = avail[batch.transfer_from]
        .checked_sub(batch.transfer_amount)
        .ok_or_else(|| TlUsdcError::InsufficientFunds("transfer debit exceeds avail".into()))?;
    avail[batch.transfer_to] = avail[batch.transfer_to]
        .checked_add(batch.transfer_amount)
        .ok_or(TlUsdcError::RangeOverflow("transfer credit overflow"))?;
    if avail[batch.transfer_to] > MAX_U48 {
        return Err(TlUsdcError::RangeOverflow("transfer credit exceeds 48-bit bound"));
    }

    // 2. TradeLayer margin collateral lock or release + min-margin solvency check
    if batch.margin_is_lock {
        avail[batch.margin_acct] = avail[batch.margin_acct]
            .checked_sub(batch.margin_delta)
            .ok_or_else(|| TlUsdcError::InsufficientFunds("margin lock exceeds avail".into()))?;
        margin[batch.margin_acct] = margin[batch.margin_acct]
            .checked_add(batch.margin_delta)
            .ok_or(TlUsdcError::RangeOverflow("margin lock overflow"))?;
    } else {
        margin[batch.margin_acct] = margin[batch.margin_acct]
            .checked_sub(batch.margin_delta)
            .ok_or_else(|| TlUsdcError::InsufficientFunds("margin release exceeds locked".into()))?;
        avail[batch.margin_acct] = avail[batch.margin_acct]
            .checked_add(batch.margin_delta)
            .ok_or(TlUsdcError::RangeOverflow("margin release overflow"))?;
    }
    if margin[batch.margin_acct] < batch.min_margin_req {
        return Err(TlUsdcError::InsufficientFunds(format!(
            "post-transition margin {} < min_margin_req {}",
            margin[batch.margin_acct], batch.min_margin_req
        )));
    }

    // 3. Withdrawal debit -> bridge_escrow credit + per-account nonce increment
    avail[batch.withdraw_sender] = avail[batch.withdraw_sender]
        .checked_sub(batch.withdraw_amount)
        .ok_or_else(|| TlUsdcError::InsufficientFunds("withdrawal exceeds sender avail".into()))?;
    let bridge_escrow = prev
        .bridge_escrow
        .checked_add(batch.withdraw_amount)
        .ok_or(TlUsdcError::RangeOverflow("bridge_escrow overflow"))?;
    acct_nonce[batch.withdraw_sender] = acct_nonce[batch.withdraw_sender]
        .checked_add(1)
        .ok_or(TlUsdcError::RangeOverflow("acct_nonce overflow"))?;
    let next_nonce = prev
        .state_nonce
        .checked_add(1)
        .ok_or(TlUsdcError::RangeOverflow("state_nonce overflow"))?;

    let next = TlUsdcState {
        property_id: prev.property_id,
        state_nonce: next_nonce,
        total_collateral: prev.total_collateral,
        bridge_escrow,
        avail,
        margin,
        acct_nonce,
        owner_pubkeys_hex: prev.owner_pubkeys_hex.clone(),
    };
    next.validate_invariants()?;
    Ok(next)
}

/// Independent end-to-end replay engine for a TradeLayer USDC transition:
/// 1. Executes pure checked TradeLayer USDC state transition & verifies collateral conservation,
/// 2. Computes exact Poseidon-Goldilocks `prev_state_root` and `next_state_root`,
/// 3. Verifies Ed25519 withdrawal authorization signature against the committed owner pubkey,
/// 4. Verifies canonical Bitcoin confirmation & `TLNEAR02` SPV Merkle inclusion on `BtcLightClient`.
#[allow(clippy::too_many_arguments)]
pub fn independent_replay_tl_usdc_transition(
    params: &PoseidonParams,
    prev_state: &TlUsdcState,
    batch: &TlUsdcTransitionBatch,
    btc_lc: &BtcLightClient,
    raw_btc_tx: &[u8],
    tx_index: u32,
    merkle_branch_le: &[[u8; 32]],
    ed25519_verify: Ed25519VerifyFn,
    keccak: Keccak256Fn,
    sha256: Sha256Fn,
) -> Result<IndependentReplayOutput, TlUsdcError> {
    let next_state = apply_tl_usdc_transition_pure(prev_state, batch)?;
    let prev_root = prev_state.compute_state_root_bytes(params)?;
    let next_root = next_state.compute_state_root_bytes(params)?;
    let pubkeys = prev_state.owner_pubkeys_bytes()?;
    let sender_pk = pubkeys[batch.withdraw_sender];

    let statement = TlUsdcTransitionStatement {
        statement_kind: STATEMENT_KIND_TL_USDC_STF_V1.to_owned(),
        chain_id: batch.chain_id.clone(),
        property_id: prev_state.property_id,
        prev_state_root_hex: hex::encode(prev_root),
        next_state_root_hex: hex::encode(next_root),
        total_collateral: prev_state.total_collateral,
        prev_nonce: prev_state.state_nonce,
        next_nonce: next_state.state_nonce,
        withdraw_sender_idx: batch.withdraw_sender as u8,
        sender_prev_acct_nonce: prev_state.acct_nonce[batch.withdraw_sender],
        sender_ed25519_pubkey_hex: hex::encode(sender_pk),
        min_margin_req: batch.min_margin_req,
        withdraw_amount: batch.withdraw_amount,
        recipient: batch.recipient.clone(),
        asset_domain: batch.asset_domain.clone(),
        btc_block_hash_hex: batch.btc_block_hash_hex.clone(),
        btc_anchor_height: batch.btc_anchor_height,
        btc_tip_height: batch.btc_tip_height,
        min_btc_confirmations: batch.min_btc_confirmations,
        btc_txid_hex: batch.btc_txid_hex.clone(),
    };
    statement.validate_shape()?;

    // Verify Ed25519 withdrawal authorization signature
    let sig_bytes = decode_hex64_err("sender_ed25519_sig_hex", &batch.sender_ed25519_sig_hex)?;
    let auth_msg = statement.compute_withdraw_auth_message(keccak)?;
    if !ed25519_verify(&sig_bytes, &auth_msg, &sender_pk) {
        return Err(TlUsdcError::AuthorizationFailed(
            "Ed25519 withdrawal authorization signature invalid".into(),
        ));
    }

    // Verify canonical Bitcoin confirmation & TLNEAR02 SPV Merkle inclusion
    if batch.btc_tip_height > btc_lc.tip_height() {
        return Err(TlUsdcError::BitcoinConfirmationFailed(format!(
            "claimed btc_tip_height {} exceeds light client tip {}",
            batch.btc_tip_height,
            btc_lc.tip_height()
        )));
    }
    let anchor_tag = statement.compute_btc_anchor_tag(keccak)?;
    let (parsed_txid, confs) = verify_tlnear02_btc_inclusion_with(
        btc_lc,
        raw_btc_tx,
        &batch.btc_block_hash_hex,
        batch.btc_anchor_height,
        tx_index,
        merkle_branch_le,
        &anchor_tag,
        sha256,
    )?;
    if parsed_txid != batch.btc_txid_hex {
        return Err(TlUsdcError::BitcoinConfirmationFailed(format!(
            "parsed Bitcoin txid {parsed_txid} != batch.btc_txid_hex {}",
            batch.btc_txid_hex
        )));
    }
    let nullifier = statement.compute_global_nullifier(keccak)?;

    Ok(IndependentReplayOutput {
        next_state,
        statement,
        btc_confirmations: confs,
        btc_anchor_tag_hex: hex::encode(anchor_tag),
        withdraw_auth_msg_hex: hex::encode(auth_msg),
        global_nullifier_hex: hex::encode(nullifier),
        conservation_verified: true,
        ed25519_auth_verified: true,
        btc_spv_verified: true,
    })
}

pub fn decode_hex32_err(field: &'static str, s: &str) -> Result<[u8; 32], TlUsdcError> {
    decode_hex_32(field, s).map_err(|e| TlUsdcError::InvalidHex {
        field,
        reason: e.to_string(),
    })
}

pub fn decode_hex64_err(field: &'static str, s: &str) -> Result<[u8; 64], TlUsdcError> {
    let trimmed = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    let raw = hex::decode(trimmed).map_err(|e| TlUsdcError::InvalidHex {
        field,
        reason: e.to_string(),
    })?;
    if raw.len() != 64 {
        return Err(TlUsdcError::InvalidHex {
            field,
            reason: format!("expected 64 bytes, got {}", raw.len()),
        });
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}
