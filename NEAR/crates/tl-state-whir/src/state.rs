//! Bounded executable TradeLayer state-transition machine (`ZTB-W11`):
//! - `A = 4` authenticated account slots (`[u64; 4]`)
//! - `K = 2` ordered transactions per transition (`NoOp | DepositMint | Transfer | ExitBurn`)
//! - Symmetric 256-bit Goldilocks Poseidon2 authenticated state roots (`prev_state_root` -> `next_state_root`)
//! - Sequential ordered transaction hash chain (`tx_order_root`)
//! - Global nullifier accumulator (`nullifier_root_in` -> `nullifier_root_out`)
//! - Authenticated exit accumulator (`exit_acc_in` -> `exit_acc_out`) & public exit authorization binding
//! - Canonical 32-byte LE encoding of `[Field64; 4]` matching `TLSTMT02` roots directly.

#![forbid(unsafe_code)]

use ark_ff::PrimeField;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use whir_verifier_core::algebra::fields::{goldilocks::MODULUS as GOLDILOCKS_MODULUS, Field64};

use crate::poseidon2::{compress, sponge_4, RATE};

pub const NUM_ACCOUNTS: usize = 4;
pub const NUM_TX_SLOTS: usize = 2;
pub const MAX_AMOUNT_EXCLUSIVE: u64 = 1u64 << 60;
pub const MAX_COUNTER_EXCLUSIVE: u64 = 1u64 << 20;

pub const OP_NOOP: u8 = 0;
pub const OP_DEPOSIT_MINT: u8 = 1;
pub const OP_TRANSFER: u8 = 2;
pub const OP_EXIT_BURN: u8 = 3;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StateTransitionError {
    #[error("invalid opcode: {0}")]
    InvalidOpcode(u8),
    #[error("account slot out of bounds: {0}")]
    SlotOutOfBounds(u8),
    #[error("amount out of 60-bit range or zero for active tx: {0}")]
    InvalidAmount(u64),
    #[error("NoOp transaction must have zero amount and zero reference")]
    NonCanonicalNoOp,
    #[error("insufficient balance in slot {slot}: balance {balance} < amount {amount}")]
    InsufficientBalance { slot: u8, balance: u64, amount: u64 },
    #[error("counter or balance overflow")]
    Overflow,
    #[error("at most one ExitBurn is supported per bounded 2-tx transition step")]
    MultipleExitsInStep,
    #[error("non-canonical Goldilocks limb >= modulus: {0}")]
    NonCanonicalLimb(u64),
    #[error("state conservation invariant violated: {0}")]
    ConservationViolated(&'static str),
    #[error("public input validation failed: {0}")]
    InvalidPublicInputs(String),
}

pub type Digest4 = [Field64; RATE];

/// Encodes `[Field64; 4]` as 32 canonical little-endian bytes (`4 x u64le`).
pub fn digest4_to_bytes(d: &Digest4) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, elem) in d.iter().enumerate() {
        let v = elem.into_bigint().0[0];
        out[i * 8..(i + 1) * 8].copy_from_slice(&v.to_le_bytes());
    }
    out
}

/// Decodes 32 little-endian bytes into `[Field64; 4]`, rejecting any non-canonical limb `>= p`.
pub fn bytes_to_digest4(bytes: &[u8; 32]) -> Result<Digest4, StateTransitionError> {
    let mut out = [Field64::new(0); RATE];
    for i in 0..RATE {
        let v = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
        if v >= GOLDILOCKS_MODULUS {
            return Err(StateTransitionError::NonCanonicalLimb(v));
        }
        out[i] = Field64::new(v);
    }
    Ok(out)
}

/// Maps an arbitrary 32-byte SHA-256 hash (such as `domain`, `exit_id`, or `near_dest_hash`)
/// deterministically into 4 canonical Goldilocks limbs (`< p`) via domain-tagged SHA-256
/// reduction into 60-bit chunks (collision-free across 240 bits, canonical `< 2^60 < p`).
///
/// Specifically: `chunk[i] = u64le(sha256("TLSTATE-W11/BYTES-TO-GL4/V1\0" || tag || bytes || i)) & ((1<<60)-1)`.
pub fn hash_bytes32_to_digest4(tag: &[u8], bytes32: &[u8; 32]) -> Digest4 {
    let mask: u64 = (1u64 << 60) - 1;
    let mut out = [Field64::new(0); RATE];
    for (i, slot) in out.iter_mut().enumerate() {
        let mut h = Sha256::new();
        h.update(b"TLSTATE-W11/BYTES-TO-GL4/V1\0");
        h.update(tag);
        h.update([0u8]);
        h.update(bytes32);
        h.update([i as u8]);
        let d = h.finalize();
        let v = u64::from_le_bytes(d[0..8].try_into().unwrap()) & mask;
        *slot = Field64::new(v);
    }
    out
}

/// Packs `(epoch, dep_cnt, exit_cnt)` into one canonical `< 2^60` Goldilocks element.
pub fn pack_meta(epoch: u64, dep_cnt: u64, exit_cnt: u64) -> Result<Field64, StateTransitionError> {
    if epoch >= MAX_COUNTER_EXCLUSIVE
        || dep_cnt >= MAX_COUNTER_EXCLUSIVE
        || exit_cnt >= MAX_COUNTER_EXCLUSIVE
    {
        return Err(StateTransitionError::Overflow);
    }
    Ok(Field64::new(epoch + (dep_cnt << 20) + (exit_cnt << 40)))
}

/// Packs `(dep_cnt, exit_cnt)` into persistent column `18`.
pub fn pack_counts(dep_cnt: u64, exit_cnt: u64) -> Result<Field64, StateTransitionError> {
    if dep_cnt >= MAX_COUNTER_EXCLUSIVE || exit_cnt >= MAX_COUNTER_EXCLUSIVE {
        return Err(StateTransitionError::Overflow);
    }
    Ok(Field64::new(dep_cnt + (exit_cnt << 20)))
}

/// Packs `(op, from_slot, to_slot)` into `0..64` for `tx_order` absorption.
#[inline]
pub fn pack_op_slots(op: u8, from_slot: u8, to_slot: u8) -> Field64 {
    Field64::new(u64::from(op) + 4 * u64::from(from_slot) + 16 * u64::from(to_slot))
}

/// Encodes opcode into the persistent `col 19` flag `{0: NoOp, 1: ExitBurn, 2: DepositMint, 3: Transfer}`.
#[inline]
pub fn opcode_to_flag(op: u8) -> u64 {
    match op {
        OP_NOOP => 0,
        OP_EXIT_BURN => 1,
        OP_DEPOSIT_MINT => 2,
        OP_TRANSFER => 3,
        _ => 0,
    }
}

/// Full bounded TradeLayer bridge state at epoch boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlStateW11 {
    pub domain_bytes: [u8; 32],
    pub balances: [u64; NUM_ACCOUNTS],
    pub deposited: u64,
    pub minted: u64,
    pub burned: u64,
    pub paid: u64,
    pub epoch: u64,
    pub dep_cnt: u64,
    pub exit_cnt: u64,
    pub nullifier_root_bytes: [u8; 32],
    pub exit_acc_bytes: [u8; 32],
}

impl TlStateW11 {
    pub fn genesis(domain_bytes: [u8; 32]) -> Self {
        let init_null = hash_bytes32_to_digest4(b"NULLIFIER-INIT", &domain_bytes);
        let init_exit = hash_bytes32_to_digest4(b"EXIT-ACC-INIT", &domain_bytes);
        Self {
            domain_bytes,
            balances: [0; NUM_ACCOUNTS],
            deposited: 0,
            minted: 0,
            burned: 0,
            paid: 0,
            epoch: 0,
            dep_cnt: 0,
            exit_cnt: 0,
            nullifier_root_bytes: digest4_to_bytes(&init_null),
            exit_acc_bytes: digest4_to_bytes(&init_exit),
        }
    }

    pub fn validate(&self) -> Result<(), StateTransitionError> {
        let mut sum_bal: u64 = 0;
        for &b in &self.balances {
            if b >= MAX_AMOUNT_EXCLUSIVE {
                return Err(StateTransitionError::Overflow);
            }
            sum_bal = sum_bal.checked_add(b).ok_or(StateTransitionError::Overflow)?;
        }
        if self.deposited >= MAX_AMOUNT_EXCLUSIVE
            || self.minted >= MAX_AMOUNT_EXCLUSIVE
            || self.burned >= MAX_AMOUNT_EXCLUSIVE
            || self.paid >= MAX_AMOUNT_EXCLUSIVE
        {
            return Err(StateTransitionError::Overflow);
        }
        if self.deposited < self.minted || self.minted < self.burned || self.burned < self.paid {
            return Err(StateTransitionError::ConservationViolated(
                "D >= M >= B >= R violated",
            ));
        }
        if sum_bal != self.minted - self.burned {
            return Err(StateTransitionError::ConservationViolated(
                "sum(balances) != M - B",
            ));
        }
        let _ = pack_meta(self.epoch, self.dep_cnt, self.exit_cnt)?;
        let _ = bytes_to_digest4(&self.nullifier_root_bytes)?;
        let _ = bytes_to_digest4(&self.exit_acc_bytes)?;
        Ok(())
    }

    /// Computes the symmetric 4-permutation Goldilocks Poseidon2 authenticated state root.
    pub fn state_root(&self) -> Result<Digest4, StateTransitionError> {
        self.validate()?;
        let domain4 = hash_bytes32_to_digest4(b"DOMAIN", &self.domain_bytes);
        let null4 = bytes_to_digest4(&self.nullifier_root_bytes)?;
        let exit4 = bytes_to_digest4(&self.exit_acc_bytes)?;
        let meta = pack_meta(self.epoch, self.dep_cnt, self.exit_cnt)?;
        Ok(sponge_4(
            domain4,
            &[
                [
                    Field64::new(self.balances[0]),
                    Field64::new(self.balances[1]),
                    Field64::new(self.balances[2]),
                    Field64::new(self.balances[3]),
                ],
                [
                    Field64::new(self.deposited),
                    Field64::new(self.burned),
                    Field64::new(self.paid),
                    meta,
                ],
                null4,
                exit4,
            ],
        ))
    }

    pub fn state_root_bytes(&self) -> Result<[u8; 32], StateTransitionError> {
        Ok(digest4_to_bytes(&self.state_root()?))
    }
}

/// One ordered transaction inside a bounded 2-tx TradeLayer state transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlTxW11 {
    pub op: u8,
    pub from_slot: u8,
    pub to_slot: u8,
    pub amount: u64,
    /// 32-byte reference (`deposit_id` for DepositMint, `txid` for Transfer, `exit_id` for ExitBurn, `[0;32]` for NoOp).
    pub tx_ref_bytes: [u8; 32],
    /// 32-byte `named_hash("TLBRIDGE/NEAR-DEST/V1", near_dest)` for ExitBurn, `[0;32]` otherwise.
    pub near_dest_hash_bytes: [u8; 32],
}

impl TlTxW11 {
    pub fn noop() -> Self {
        Self {
            op: OP_NOOP,
            from_slot: 0,
            to_slot: 0,
            amount: 0,
            tx_ref_bytes: [0u8; 32],
            near_dest_hash_bytes: [0u8; 32],
        }
    }

    pub fn deposit_mint(to_slot: u8, amount: u64, deposit_id: [u8; 32]) -> Self {
        Self {
            op: OP_DEPOSIT_MINT,
            from_slot: 0,
            to_slot,
            amount,
            tx_ref_bytes: deposit_id,
            near_dest_hash_bytes: [0u8; 32],
        }
    }

    pub fn transfer(from_slot: u8, to_slot: u8, amount: u64, txid: [u8; 32]) -> Self {
        Self {
            op: OP_TRANSFER,
            from_slot,
            to_slot,
            amount,
            tx_ref_bytes: txid,
            near_dest_hash_bytes: [0u8; 32],
        }
    }

    pub fn exit_burn(
        from_slot: u8,
        amount: u64,
        exit_id: [u8; 32],
        near_dest_hash: [u8; 32],
    ) -> Self {
        Self {
            op: OP_EXIT_BURN,
            from_slot,
            to_slot: 0,
            amount,
            tx_ref_bytes: exit_id,
            near_dest_hash_bytes: near_dest_hash,
        }
    }

    pub fn tx_ref_digest4(&self) -> Digest4 {
        if self.op == OP_NOOP {
            [Field64::new(0); RATE]
        } else {
            hash_bytes32_to_digest4(b"TX-REF", &self.tx_ref_bytes)
        }
    }

    pub fn near_dest_digest4(&self) -> Digest4 {
        if self.op == OP_EXIT_BURN {
            hash_bytes32_to_digest4(b"NEAR-DEST", &self.near_dest_hash_bytes)
        } else {
            [Field64::new(0); RATE]
        }
    }
}

/// Complete public inputs for a verified `ZTB-W11` bounded state-transition proof.
/// Every field is derived directly on-chain by `ztb_escrow_vault.rs` from pinned vault storage,
/// 576-byte `TLSTMT02`, and `TLEXIT01` exit binding (zero caller spoofing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlStatePublicInputs {
    pub domain_hex: String,
    pub statement_hash_hex: String,
    pub tl_exit_root_sha256_hex: String,
    pub prev_state_root_hex: String,
    pub next_state_root_hex: String,
    pub nullifier_root_in_hex: String,
    pub nullifier_root_out_hex: String,
    pub exit_acc_in_hex: String,
    pub exit_acc_out_hex: String,
    pub tx_order_root_hex: String,
    pub authorized_exit_id_hex: String,
    pub authorized_near_dest_hash_hex: String,
    pub authorized_exit_amount: u64,
    pub deposited_in: u64,
    pub minted_in: u64,
    pub burned_in: u64,
    pub paid_in: u64,
    pub deposited_out: u64,
    pub minted_out: u64,
    pub burned_out: u64,
    pub paid_out: u64,
    pub prev_epoch: u64,
    pub next_epoch: u64,
    pub dep_cnt_in: u64,
    pub dep_cnt_out: u64,
    pub exit_cnt_in: u64,
    pub exit_cnt_out: u64,
}

/// Parsed field-level public inputs used directly inside the AIR / Zerocheck verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPublicInputs {
    pub domain_bytes: [u8; 32],
    pub statement_hash_bytes: [u8; 32],
    pub tl_exit_root_sha256_bytes: [u8; 32],
    pub domain4: Digest4,
    pub prev_state_root: Digest4,
    pub next_state_root: Digest4,
    pub null_in: Digest4,
    pub null_out: Digest4,
    pub exit_acc_in: Digest4,
    pub exit_acc_out: Digest4,
    pub tx_order_root: Digest4,
    pub auth_exit_id_bytes: [u8; 32],
    pub auth_dest_hash_bytes: [u8; 32],
    pub auth_exit_id4: Digest4,
    pub auth_dest_hash4: Digest4,
    pub auth_exit_amount: u64,
    pub deposited_in: u64,
    pub minted_in: u64,
    pub burned_in: u64,
    pub paid_in: u64,
    pub deposited_out: u64,
    pub minted_out: u64,
    pub burned_out: u64,
    pub paid_out: u64,
    pub prev_epoch: u64,
    pub next_epoch: u64,
    pub dep_cnt_in: u64,
    pub dep_cnt_out: u64,
    pub exit_cnt_in: u64,
    pub exit_cnt_out: u64,
    pub packed_meta_in: Field64,
    pub packed_meta_out: Field64,
    pub packed_cnt_in: Field64,
    pub packed_cnt_out: Field64,
}

fn decode_hex_32(field: &str, s: &str) -> Result<[u8; 32], StateTransitionError> {
    let raw = hex::decode(s.trim()).map_err(|e| {
        StateTransitionError::InvalidPublicInputs(format!("invalid hex for {field}: {e}"))
    })?;
    if raw.len() != 32 {
        return Err(StateTransitionError::InvalidPublicInputs(format!(
            "{field} must be 32 bytes, got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

impl TlStatePublicInputs {
    pub fn parse_and_validate(&self) -> Result<ParsedPublicInputs, StateTransitionError> {
        let domain_bytes = decode_hex_32("domain_hex", &self.domain_hex)?;
        let statement_hash_bytes = decode_hex_32("statement_hash_hex", &self.statement_hash_hex)?;
        let tl_exit_root_sha256_bytes =
            decode_hex_32("tl_exit_root_sha256_hex", &self.tl_exit_root_sha256_hex)?;
        let prev_root_b = decode_hex_32("prev_state_root_hex", &self.prev_state_root_hex)?;
        let next_root_b = decode_hex_32("next_state_root_hex", &self.next_state_root_hex)?;
        let null_in_b = decode_hex_32("nullifier_root_in_hex", &self.nullifier_root_in_hex)?;
        let null_out_b = decode_hex_32("nullifier_root_out_hex", &self.nullifier_root_out_hex)?;
        let exit_in_b = decode_hex_32("exit_acc_in_hex", &self.exit_acc_in_hex)?;
        let exit_out_b = decode_hex_32("exit_acc_out_hex", &self.exit_acc_out_hex)?;
        let tx_order_b = decode_hex_32("tx_order_root_hex", &self.tx_order_root_hex)?;
        let auth_exit_id_bytes =
            decode_hex_32("authorized_exit_id_hex", &self.authorized_exit_id_hex)?;
        let auth_dest_hash_bytes = decode_hex_32(
            "authorized_near_dest_hash_hex",
            &self.authorized_near_dest_hash_hex,
        )?;

        if prev_root_b == next_root_b {
            return Err(StateTransitionError::InvalidPublicInputs(
                "prev_state_root must differ from next_state_root".into(),
            ));
        }
        if self.next_epoch != self.prev_epoch.saturating_add(1) {
            return Err(StateTransitionError::InvalidPublicInputs(
                "next_epoch must equal prev_epoch + 1".into(),
            ));
        }
        if self.paid_out != self.paid_in {
            return Err(StateTransitionError::InvalidPublicInputs(
                "paid_out must equal paid_in during state step".into(),
            ));
        }
        if self.dep_cnt_out < self.dep_cnt_in || self.dep_cnt_out - self.dep_cnt_in > 2 {
            return Err(StateTransitionError::InvalidPublicInputs(
                "dep_cnt delta must be in 0..=2".into(),
            ));
        }
        if self.exit_cnt_out < self.exit_cnt_in || self.exit_cnt_out - self.exit_cnt_in > 1 {
            return Err(StateTransitionError::InvalidPublicInputs(
                "exit_cnt delta must be in 0..=1".into(),
            ));
        }
        let has_exit = self.exit_cnt_out - self.exit_cnt_in == 1;
        if has_exit {
            if self.authorized_exit_amount == 0
                || self.authorized_exit_amount >= MAX_AMOUNT_EXCLUSIVE
                || auth_exit_id_bytes == [0u8; 32]
                || auth_dest_hash_bytes == [0u8; 32]
            {
                return Err(StateTransitionError::InvalidPublicInputs(
                    "exit step requires non-zero authorized exit_id, dest_hash, and amount".into(),
                ));
            }
        } else if self.authorized_exit_amount != 0
            || auth_exit_id_bytes != [0u8; 32]
            || auth_dest_hash_bytes != [0u8; 32]
        {
            return Err(StateTransitionError::InvalidPublicInputs(
                "non-exit step must have zero authorized exit fields".into(),
            ));
        }

        let prev_state_root = bytes_to_digest4(&prev_root_b)?;
        let next_state_root = bytes_to_digest4(&next_root_b)?;
        let null_in = bytes_to_digest4(&null_in_b)?;
        let null_out = bytes_to_digest4(&null_out_b)?;
        let exit_acc_in = bytes_to_digest4(&exit_in_b)?;
        let exit_acc_out = bytes_to_digest4(&exit_out_b)?;
        let tx_order_root = bytes_to_digest4(&tx_order_b)?;

        let domain4 = hash_bytes32_to_digest4(b"DOMAIN", &domain_bytes);
        let auth_exit_id4 = if has_exit {
            hash_bytes32_to_digest4(b"TX-REF", &auth_exit_id_bytes)
        } else {
            [Field64::new(0); RATE]
        };
        let auth_dest_hash4 = if has_exit {
            hash_bytes32_to_digest4(b"NEAR-DEST", &auth_dest_hash_bytes)
        } else {
            [Field64::new(0); RATE]
        };

        let packed_meta_in = pack_meta(self.prev_epoch, self.dep_cnt_in, self.exit_cnt_in)?;
        let packed_meta_out = pack_meta(self.next_epoch, self.dep_cnt_out, self.exit_cnt_out)?;
        let packed_cnt_in = pack_counts(self.dep_cnt_in, self.exit_cnt_in)?;
        let packed_cnt_out = pack_counts(self.dep_cnt_out, self.exit_cnt_out)?;

        Ok(ParsedPublicInputs {
            domain_bytes,
            statement_hash_bytes,
            tl_exit_root_sha256_bytes,
            domain4,
            prev_state_root,
            next_state_root,
            null_in,
            null_out,
            exit_acc_in,
            exit_acc_out,
            tx_order_root,
            auth_exit_id_bytes,
            auth_dest_hash_bytes,
            auth_exit_id4,
            auth_dest_hash4,
            auth_exit_amount: self.authorized_exit_amount,
            deposited_in: self.deposited_in,
            minted_in: self.minted_in,
            burned_in: self.burned_in,
            paid_in: self.paid_in,
            deposited_out: self.deposited_out,
            minted_out: self.minted_out,
            burned_out: self.burned_out,
            paid_out: self.paid_out,
            prev_epoch: self.prev_epoch,
            next_epoch: self.next_epoch,
            dep_cnt_in: self.dep_cnt_in,
            dep_cnt_out: self.dep_cnt_out,
            exit_cnt_in: self.exit_cnt_in,
            exit_cnt_out: self.exit_cnt_out,
            packed_meta_in,
            packed_meta_out,
            packed_cnt_in,
            packed_cnt_out,
        })
    }

    /// Canonical fixed-length byte encoding absorbed into the Fiat-Shamir `DomainSeparator::instance`.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, StateTransitionError> {
        let p = self.parse_and_validate()?;
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(b"TLSTATE_W11_PI_V1\0");
        out.extend_from_slice(&p.domain_bytes);
        out.extend_from_slice(&p.statement_hash_bytes);
        out.extend_from_slice(&p.tl_exit_root_sha256_bytes);
        out.extend_from_slice(&digest4_to_bytes(&p.prev_state_root));
        out.extend_from_slice(&digest4_to_bytes(&p.next_state_root));
        out.extend_from_slice(&digest4_to_bytes(&p.null_in));
        out.extend_from_slice(&digest4_to_bytes(&p.null_out));
        out.extend_from_slice(&digest4_to_bytes(&p.exit_acc_in));
        out.extend_from_slice(&digest4_to_bytes(&p.exit_acc_out));
        out.extend_from_slice(&digest4_to_bytes(&p.tx_order_root));
        out.extend_from_slice(&p.auth_exit_id_bytes);
        out.extend_from_slice(&p.auth_dest_hash_bytes);
        for v in [
            p.auth_exit_amount,
            p.deposited_in,
            p.minted_in,
            p.burned_in,
            p.paid_in,
            p.deposited_out,
            p.minted_out,
            p.burned_out,
            p.paid_out,
            p.prev_epoch,
            p.next_epoch,
            p.dep_cnt_in,
            p.dep_cnt_out,
            p.exit_cnt_in,
            p.exit_cnt_out,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        Ok(out)
    }
}

/// Complete native execution output (post-state + witness + exact public inputs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlTransitionWitness {
    pub prev_state: TlStateW11,
    pub txs: [TlTxW11; NUM_TX_SLOTS],
    pub next_state: TlStateW11,
    pub public_inputs: TlStatePublicInputs,
}

/// Deterministic executable native reference replay for one bounded 2-tx TradeLayer state step.
pub fn execute_transition(
    prev_state: &TlStateW11,
    txs: [TlTxW11; NUM_TX_SLOTS],
    statement_hash_bytes: [u8; 32],
    tl_exit_root_sha256_bytes: [u8; 32],
) -> Result<TlTransitionWitness, StateTransitionError> {
    prev_state.validate()?;
    let prev_root = prev_state.state_root()?;
    let domain4 = hash_bytes32_to_digest4(b"DOMAIN", &prev_state.domain_bytes);

    let mut cur = prev_state.clone();
    let mut tx_order = prev_root;
    let mut null_root = bytes_to_digest4(&cur.nullifier_root_bytes)?;
    let mut exit_acc = bytes_to_digest4(&cur.exit_acc_bytes)?;

    let mut auth_exit_id_bytes = [0u8; 32];
    let mut auth_dest_hash_bytes = [0u8; 32];
    let mut auth_exit_amount: u64 = 0;
    let mut exits_in_step: u64 = 0;

    let mut last_ref_hash = [Field64::new(0); RATE];

    for (idx, tx) in txs.iter().enumerate() {
        if tx.from_slot as usize >= NUM_ACCOUNTS {
            return Err(StateTransitionError::SlotOutOfBounds(tx.from_slot));
        }
        if tx.to_slot as usize >= NUM_ACCOUNTS {
            return Err(StateTransitionError::SlotOutOfBounds(tx.to_slot));
        }
        let op_slot = pack_op_slots(tx.op, tx.from_slot, tx.to_slot);

        match tx.op {
            OP_NOOP => {
                if tx.amount != 0 || tx.tx_ref_bytes != [0u8; 32] || tx.near_dest_hash_bytes != [0u8; 32] {
                    return Err(StateTransitionError::NonCanonicalNoOp);
                }
            }
            OP_DEPOSIT_MINT => {
                if tx.amount == 0 || tx.amount >= MAX_AMOUNT_EXCLUSIVE {
                    return Err(StateTransitionError::InvalidAmount(tx.amount));
                }
                let next_bal = cur.balances[tx.to_slot as usize]
                    .checked_add(tx.amount)
                    .ok_or(StateTransitionError::Overflow)?;
                if next_bal >= MAX_AMOUNT_EXCLUSIVE {
                    return Err(StateTransitionError::Overflow);
                }
                cur.balances[tx.to_slot as usize] = next_bal;
                cur.deposited = cur
                    .deposited
                    .checked_add(tx.amount)
                    .ok_or(StateTransitionError::Overflow)?;
                cur.minted = cur
                    .minted
                    .checked_add(tx.amount)
                    .ok_or(StateTransitionError::Overflow)?;
                cur.dep_cnt = cur
                    .dep_cnt
                    .checked_add(1)
                    .ok_or(StateTransitionError::Overflow)?;
            }
            OP_TRANSFER => {
                if tx.amount == 0 || tx.amount >= MAX_AMOUNT_EXCLUSIVE {
                    return Err(StateTransitionError::InvalidAmount(tx.amount));
                }
                let from = tx.from_slot as usize;
                let to = tx.to_slot as usize;
                if cur.balances[from] < tx.amount {
                    return Err(StateTransitionError::InsufficientBalance {
                        slot: tx.from_slot,
                        balance: cur.balances[from],
                        amount: tx.amount,
                    });
                }
                cur.balances[from] -= tx.amount;
                let next_to = cur.balances[to]
                    .checked_add(tx.amount)
                    .ok_or(StateTransitionError::Overflow)?;
                if next_to >= MAX_AMOUNT_EXCLUSIVE {
                    return Err(StateTransitionError::Overflow);
                }
                cur.balances[to] = next_to;
            }
            OP_EXIT_BURN => {
                if tx.amount == 0 || tx.amount >= MAX_AMOUNT_EXCLUSIVE {
                    return Err(StateTransitionError::InvalidAmount(tx.amount));
                }
                if exits_in_step >= 1 {
                    return Err(StateTransitionError::MultipleExitsInStep);
                }
                let from = tx.from_slot as usize;
                if cur.balances[from] < tx.amount {
                    return Err(StateTransitionError::InsufficientBalance {
                        slot: tx.from_slot,
                        balance: cur.balances[from],
                        amount: tx.amount,
                    });
                }
                cur.balances[from] -= tx.amount;
                cur.burned = cur
                    .burned
                    .checked_add(tx.amount)
                    .ok_or(StateTransitionError::Overflow)?;
                cur.exit_cnt = cur
                    .exit_cnt
                    .checked_add(1)
                    .ok_or(StateTransitionError::Overflow)?;
                exits_in_step += 1;
                auth_exit_id_bytes = tx.tx_ref_bytes;
                auth_dest_hash_bytes = tx.near_dest_hash_bytes;
                auth_exit_amount = tx.amount;
            }
            other => return Err(StateTransitionError::InvalidOpcode(other)),
        }

        // Perm 4 (tx 0) / Perm 6 (tx 1): fold (op_slot, amount, D, B) into tx_order
        let cap_for_order = if idx == 0 { domain4 } else { null_root };
        tx_order = compress(
            [
                tx_order[0] + op_slot,
                tx_order[1] + Field64::new(tx.amount),
                tx_order[2] + Field64::new(cur.deposited),
                tx_order[3] + Field64::new(cur.burned),
            ],
            cap_for_order,
        );

        // Perm 5 (tx 0) / Perm 7 (tx 1): hash tx_ref with current null_root
        let tx_ref4 = tx.tx_ref_digest4();
        let ref_hash = compress(tx_ref4, null_root);
        if tx.op == OP_DEPOSIT_MINT || tx.op == OP_EXIT_BURN {
            null_root = ref_hash;
        }
        if idx == 0 {
            // Absorb tx_0 ref_hash into tx_order before tx_1 Perm 6 permutes it.
            for j in 0..RATE {
                tx_order[j] += ref_hash[j];
            }
        }
        last_ref_hash = ref_hash;
    }

    // Perm 8: finalize tx_order_root binding tx_order + tx1_ref_hash + null_root_out
    tx_order = compress(
        [
            tx_order[0] + last_ref_hash[0],
            tx_order[1] + last_ref_hash[1],
            tx_order[2] + last_ref_hash[2],
            tx_order[3] + last_ref_hash[3],
        ],
        null_root,
    );

    // Perm 9 & Perm 10: compute exit_leaf & conditional exit_acc update
    let auth_exit_id4 = if exits_in_step == 1 {
        hash_bytes32_to_digest4(b"TX-REF", &auth_exit_id_bytes)
    } else {
        [Field64::new(0); RATE]
    };
    let auth_dest_hash4 = if exits_in_step == 1 {
        hash_bytes32_to_digest4(b"NEAR-DEST", &auth_dest_hash_bytes)
    } else {
        [Field64::new(0); RATE]
    };
    let exit_leaf = compress(auth_exit_id4, auth_dest_hash4);
    let exit_acc_cand = compress(
        [
            exit_leaf[0],
            exit_leaf[1],
            exit_leaf[2],
            exit_leaf[3] + Field64::new(auth_exit_amount),
        ],
        exit_acc,
    );
    if exits_in_step == 1 {
        exit_acc = exit_acc_cand;
    }

    cur.epoch = cur
        .epoch
        .checked_add(1)
        .ok_or(StateTransitionError::Overflow)?;
    cur.nullifier_root_bytes = digest4_to_bytes(&null_root);
    cur.exit_acc_bytes = digest4_to_bytes(&exit_acc);
    cur.validate()?;

    let next_root = cur.state_root()?;

    let public_inputs = TlStatePublicInputs {
        domain_hex: hex::encode(prev_state.domain_bytes),
        statement_hash_hex: hex::encode(statement_hash_bytes),
        tl_exit_root_sha256_hex: hex::encode(tl_exit_root_sha256_bytes),
        prev_state_root_hex: hex::encode(digest4_to_bytes(&prev_root)),
        next_state_root_hex: hex::encode(digest4_to_bytes(&next_root)),
        nullifier_root_in_hex: hex::encode(prev_state.nullifier_root_bytes),
        nullifier_root_out_hex: hex::encode(cur.nullifier_root_bytes),
        exit_acc_in_hex: hex::encode(prev_state.exit_acc_bytes),
        exit_acc_out_hex: hex::encode(cur.exit_acc_bytes),
        tx_order_root_hex: hex::encode(digest4_to_bytes(&tx_order)),
        authorized_exit_id_hex: hex::encode(auth_exit_id_bytes),
        authorized_near_dest_hash_hex: hex::encode(auth_dest_hash_bytes),
        authorized_exit_amount: auth_exit_amount,
        deposited_in: prev_state.deposited,
        minted_in: prev_state.minted,
        burned_in: prev_state.burned,
        paid_in: prev_state.paid,
        deposited_out: cur.deposited,
        minted_out: cur.minted,
        burned_out: cur.burned,
        paid_out: cur.paid,
        prev_epoch: prev_state.epoch,
        next_epoch: cur.epoch,
        dep_cnt_in: prev_state.dep_cnt,
        dep_cnt_out: cur.dep_cnt,
        exit_cnt_in: prev_state.exit_cnt,
        exit_cnt_out: cur.exit_cnt,
    };
    let _ = public_inputs.parse_and_validate()?;

    Ok(TlTransitionWitness {
        prev_state: prev_state.clone(),
        txs,
        next_state: cur,
        public_inputs,
    })
}
