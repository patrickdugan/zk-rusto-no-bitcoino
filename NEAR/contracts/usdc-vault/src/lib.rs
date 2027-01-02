//! `NEAR-WHIR-02` — Mock NEP-141 USDC Vault gated by standalone `near_whir_verifier.wasm`
//! (`TL-USDC-STF-V1` Spartan-over-Keccak-WHIR state-transition proofs), NEAR native
//! `env::ed25519_verify` withdrawal authorization, and an embedded Bitcoin PoW / MTP /
//! cumulative-chainwork / SPV light client (`Near-One/btc-light-client-contract` architecture).
//!
//! # Scope & Safety Disclosures
//! - **Mock / Sandbox Only:** `mock_only = true`, `mainnet_ready = false`. Issues mock NEP-141
//!   `mUSDC` tokens inside a local `near-sandbox` environment with zero real funds.
//! - **Replaces Mock Linear-Form Opening:** Every withdrawal now requires a real transparent
//!   Spartan-over-Keccak-WHIR proof of a bounded TradeLayer USDC state transition
//!   (`current_tl_state_root -> next_state_root`):
//!   1. Strict state-root & nonce continuity (`prev_state_root == current_tl_state_root`,
//!      `prev_nonce == tl_state_nonce`, `next_nonce == prev_nonce + 1`),
//!   2. Exact USDC collateral conservation across available balances, locked margin, and bridge
//!      escrow with 48-bit no-wraparound range checks and minimum margin solvency (proven inside
//!      `TL-USDC-STF-V1` R1CS),
//!   3. Cryptographic withdrawal authorization: NEAR host `env::ed25519_verify` verifies the
//!      sender's Ed25519 signature over the canonical withdrawal message, while the R1CS proof
//!      authenticates that exact 32-byte Ed25519 pubkey via a depth-2 Poseidon-Goldilocks Merkle
//!      tree inside `prev_state_root`,
//!   4. Canonical Bitcoin confirmation & `TLNEAR02` SPV Merkle inclusion (with 64-byte stripped-tx
//!      defense and heavier-fork reorg eviction, re-checked in callback before release),
//!   5. Cross-contract verification by standalone `near_whir_verifier.wasm` (zero Groth16, zero
//!      pairings, zero trusted setup, zero committee attestation),
//!   6. Atomic state-root advancement (`current_tl_state_root = next_root`), global nullifier
//!      consumption (exactly-once release), and mock NEP-141 `mUSDC` transfer.

#![forbid(unsafe_code)]
#![allow(clippy::too_many_arguments)]

use near_sdk::{
    borsh::{self, BorshDeserialize, BorshSerialize},
    env, log, near_bindgen,
    store::{LookupMap, LookupSet},
    AccountId, BorshStorageKey, Gas, NearToken, PanicOnDefault, Promise, PromiseResult,
};
use serde::{Deserialize, Serialize};
use tl_slot01_verifier::{
    btc_light_client::{native_sha256, BtcLightClient, BtcNetwork},
    decode_hex_32,
};
use tl_usdc_circuit::{
    verify_tlnear02_btc_inclusion_with, TlUsdcTransitionStatement, VerifiedTlUsdcTransitionReceipt,
    STATEMENT_KIND_TL_USDC_STF_V1, TL_USDC_STF_V1_CIRCUIT_DIGEST_HEX,
};

fn near_keccak256(data: &[u8]) -> [u8; 32] {
    env::keccak256_array(data)
}

fn near_sha256(data: &[u8]) -> [u8; 32] {
    env::sha256_array(data)
}

#[derive(BorshSerialize, BorshStorageKey)]
#[borsh(crate = "near_sdk::borsh")]
enum StorageKey {
    Balances,
    SpentNullifiers,
    PendingNullifiers,
    WithdrawalReceipts,
}

/// Wire-compatible Borsh arguments matching `near-whir-verifier::VerifyTransitionArgs`.
#[derive(BorshSerialize)]
#[borsh(crate = "near_sdk::borsh")]
struct VerifierTransitionCallArgs {
    statement_json: String,
    proof_bytes: Vec<u8>,
}

/// Borsh arguments for submitting a proven TradeLayer USDC state transition + withdrawal.
#[derive(BorshDeserialize, BorshSerialize)]
#[borsh(crate = "near_sdk::borsh")]
pub struct SubmitTransitionWithdrawalArgs {
    pub statement_json: String,
    pub sender_ed25519_sig: [u8; 64],
    pub raw_btc_tx: Vec<u8>,
    pub tx_index: u32,
    pub merkle_branch_le: Vec<[u8; 32]>,
    pub proof_bytes: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct FtMetadata {
    pub spec: String,
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
    pub mock_only: bool,
    pub mainnet_ready: bool,
    pub statement_scope: String,
    pub bounded_tl_usdc_stf_verified: bool,
    pub full_l1_bitcoin_script_consensus_verified: bool,
}

#[derive(Serialize, Deserialize)]
pub struct BtcTipStatus {
    pub network: String,
    pub tip_hash_hex: String,
    pub tip_height: u64,
    pub min_confirmations: u64,
    pub stored_headers: usize,
    pub mainchain_headers: usize,
}

#[derive(Serialize, Deserialize)]
pub struct TransitionWithdrawalOutcome {
    pub released: bool,
    pub reason: String,
    pub global_nullifier_hex: String,
    pub prev_state_root_hex: String,
    pub next_state_root_hex: String,
    pub prev_nonce: u32,
    pub next_nonce: u32,
    pub total_collateral: u64,
    pub recipient: String,
    pub amount: String,
    pub btc_block_hash_hex: String,
    pub btc_confirmations: u64,
    pub proof_mode: Option<String>,
    pub proof_hash_hex: Option<String>,
    pub statement_scope: String,
    pub bounded_tl_usdc_stf_verified: bool,
}

#[derive(Serialize, Deserialize)]
pub struct HostSha256CheckResult {
    pub equal: bool,
    pub payload_len: usize,
    pub host_sha256_hex: String,
    pub rust_sha256_hex: String,
}

#[derive(Serialize, Deserialize)]
struct TransitionCallbackPayload {
    global_nullifier_hex: String,
    prev_state_root_hex: String,
    next_state_root_hex: String,
    total_collateral: u64,
    prev_nonce: u32,
    next_nonce: u32,
    withdraw_sender_idx: u8,
    withdraw_amount: u64,
    recipient: String,
    btc_block_hash_hex: String,
    btc_anchor_height: u64,
    btc_tip_height: u64,
}

#[near_bindgen]
#[derive(BorshDeserialize, BorshSerialize, PanicOnDefault)]
#[borsh(crate = "near_sdk::borsh")]
pub struct NearTlUsdcVault {
    whir_verifier_account: AccountId,
    asset_domain: String,
    tl_property_id: u32,
    expected_total_collateral: u64,
    current_tl_state_root: [u8; 32],
    tl_state_nonce: u32,
    pending_transition: bool,
    total_supply: u128,
    balances: LookupMap<AccountId, u128>,
    spent_nullifiers: LookupSet<[u8; 32]>,
    pending_nullifiers: LookupSet<[u8; 32]>,
    withdrawal_receipts: LookupMap<[u8; 32], Vec<u8>>,
    btc_light_client_json: Vec<u8>,
    released_count: u64,
    rejected_callback_count: u64,
}

#[near_bindgen]
impl NearTlUsdcVault {
    #[init]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        genesis_tl_state_root_hex: String,
        tl_property_id: u32,
        expected_total_collateral: u64,
        whir_verifier_account: AccountId,
        asset_domain: String,
        btc_network: String,
        min_confirmations: u64,
        anchor_btc_height: u64,
        anchor_btc_header_hex: String,
        initial_supply: String,
    ) -> Self {
        let genesis_root = decode_hex_32("genesis_tl_state_root_hex", &genesis_tl_state_root_hex)
            .unwrap_or_else(|e| env::panic_str(&format!("invalid genesis_tl_state_root_hex: {e}")));
        assert!(expected_total_collateral > 0, "expected_total_collateral must be > 0");

        let network = match btc_network.as_str() {
            "mainnet" => BtcNetwork::Mainnet,
            "testnet4" => BtcNetwork::Testnet4,
            "regtest" => BtcNetwork::Regtest,
            other => env::panic_str(&format!("unsupported btc_network: {other}")),
        };
        let raw_anchor = hex::decode(anchor_btc_header_hex.trim())
            .unwrap_or_else(|e| env::panic_str(&format!("invalid anchor_btc_header_hex: {e}")));
        let lc = BtcLightClient::from_trusted_anchor_header_with(
            network,
            min_confirmations,
            anchor_btc_height,
            &raw_anchor,
            near_sha256,
        )
        .unwrap_or_else(|e| env::panic_str(&format!("BTC anchor init failed: {e}")));

        let supply: u128 = initial_supply
            .parse()
            .unwrap_or_else(|_| env::panic_str("invalid initial_supply u128"));
        assert!(supply > 0, "initial_supply must be > 0");
        assert!(
            supply >= u128::from(expected_total_collateral),
            "initial_supply must cover expected_total_collateral"
        );

        let mut balances = LookupMap::new(StorageKey::Balances);
        balances.insert(env::current_account_id(), supply);

        Self {
            whir_verifier_account,
            asset_domain,
            tl_property_id,
            expected_total_collateral,
            current_tl_state_root: genesis_root,
            tl_state_nonce: 0,
            pending_transition: false,
            total_supply: supply,
            balances,
            spent_nullifiers: LookupSet::new(StorageKey::SpentNullifiers),
            pending_nullifiers: LookupSet::new(StorageKey::PendingNullifiers),
            withdrawal_receipts: LookupMap::new(StorageKey::WithdrawalReceipts),
            btc_light_client_json: serde_json::to_vec(&lc).unwrap(),
            released_count: 0,
            rejected_callback_count: 0,
        }
    }

    fn load_lc(&self) -> BtcLightClient {
        serde_json::from_slice(&self.btc_light_client_json).expect("corrupt btc_light_client")
    }

    fn save_lc(&mut self, lc: &BtcLightClient) {
        self.btc_light_client_json = serde_json::to_vec(lc).unwrap();
    }

    /// Proves bit-for-bit equivalence between NEAR's `env::sha256` host precompile and
    /// pure-Rust `sha2::Sha256` inside the live NEAR WASM runtime.
    pub fn check_host_sha256_equivalence(&self, payload_hex: String) -> String {
        let payload = hex::decode(payload_hex.trim())
            .unwrap_or_else(|e| env::panic_str(&format!("invalid payload_hex: {e}")));
        let host = near_sha256(&payload);
        let rust = native_sha256(&payload);
        assert_eq!(host, rust, "NEAR host sha256 diverged from sha2::Sha256");
        serde_json::to_string(&HostSha256CheckResult {
            equal: host == rust,
            payload_len: payload.len(),
            host_sha256_hex: hex::encode(host),
            rust_sha256_hex: hex::encode(rust),
        })
        .unwrap()
    }

    /// Exposes NEAR host `env::ed25519_verify` for direct sandbox parity audit against
    /// native `ed25519-dalek` strict verification.
    pub fn check_host_ed25519_verify(
        &self,
        sig_hex: String,
        msg_hex: String,
        pk_hex: String,
    ) -> bool {
        let sig_bytes = hex::decode(sig_hex.trim())
            .unwrap_or_else(|e| env::panic_str(&format!("invalid sig_hex: {e}")));
        let sig: [u8; 64] = sig_bytes
            .try_into()
            .unwrap_or_else(|_| env::panic_str("sig_hex must be 64 bytes"));
        let msg = hex::decode(msg_hex.trim())
            .unwrap_or_else(|e| env::panic_str(&format!("invalid msg_hex: {e}")));
        let pk = decode_hex_32("pk_hex", &pk_hex)
            .unwrap_or_else(|e| env::panic_str(&format!("invalid pk_hex: {e}")));
        env::ed25519_verify(&sig, &msg, &pk)
    }

    // -------------------------------------------------------------------------
    // Embedded Bitcoin Light Client (PoW / MTP / cumulative chainwork / reorg)
    // -------------------------------------------------------------------------

    pub fn submit_btc_header(&mut self, raw_header_hex: String) -> String {
        let raw = hex::decode(raw_header_hex.trim())
            .unwrap_or_else(|e| env::panic_str(&format!("invalid raw_header_hex: {e}")));
        let mut lc = self.load_lc();
        let stored = lc
            .submit_header_with(&raw, near_sha256)
            .unwrap_or_else(|e| env::panic_str(&format!("BTC header rejected: {e}")));
        self.save_lc(&lc);
        serde_json::to_string(&serde_json::json!({
            "accepted_hash_hex": stored.block_hash_hex,
            "accepted_height": stored.height,
            "tip_hash_hex": lc.tip_hash_hex,
            "tip_height": lc.tip_height(),
        }))
        .unwrap()
    }

    pub fn get_btc_tip(&self) -> String {
        let lc = self.load_lc();
        serde_json::to_string(&BtcTipStatus {
            network: format!("{:?}", lc.network).to_lowercase(),
            tip_hash_hex: lc.tip_hash_hex.clone(),
            tip_height: lc.tip_height(),
            min_confirmations: lc.min_confirmations,
            stored_headers: lc.headers_pool.len(),
            mainchain_headers: lc.mainchain_height_to_hash.len(),
        })
        .unwrap()
    }

    pub fn is_btc_block_canonical(&self, block_hash_hex: String, expected_height: u64) -> bool {
        let lc = self.load_lc();
        lc.is_canonical_confirmed(block_hash_hex.trim(), expected_height)
            .is_ok()
    }

    // -------------------------------------------------------------------------
    // Mock NEP-141 Fungible Token Interface (`mUSDC`, 6 decimals, sandbox only)
    // -------------------------------------------------------------------------

    pub fn ft_metadata(&self) -> String {
        serde_json::to_string(&FtMetadata {
            spec: "ft-1.0.0".to_owned(),
            name: "Mock TradeLayer USDC (Sandbox Only)".to_owned(),
            symbol: "mUSDC".to_owned(),
            decimals: 6,
            mock_only: true,
            mainnet_ready: false,
            statement_scope: STATEMENT_KIND_TL_USDC_STF_V1.to_owned(),
            bounded_tl_usdc_stf_verified: true,
            full_l1_bitcoin_script_consensus_verified: false,
        })
        .unwrap()
    }

    pub fn ft_total_supply(&self) -> String {
        self.total_supply.to_string()
    }

    pub fn ft_balance_of(&self, account_id: AccountId) -> String {
        self.balances
            .get(&account_id)
            .copied()
            .unwrap_or(0)
            .to_string()
    }

    pub fn ft_transfer(&mut self, receiver_id: AccountId, amount: String, memo: Option<String>) {
        let sender_id = env::predecessor_account_id();
        let amt: u128 = amount
            .parse()
            .unwrap_or_else(|_| env::panic_str("invalid transfer amount"));
        assert!(amt > 0, "transfer amount must be > 0");
        assert_ne!(sender_id, receiver_id, "sender and receiver must differ");
        self.internal_transfer(&sender_id, &receiver_id, amt, memo.as_deref());
    }

    fn internal_transfer(
        &mut self,
        sender: &AccountId,
        receiver: &AccountId,
        amount: u128,
        memo: Option<&str>,
    ) {
        let sender_bal = self.balances.get(sender).copied().unwrap_or(0);
        if sender_bal < amount {
            env::panic_str("insufficient mUSDC balance");
        }
        self.balances.insert(sender.clone(), sender_bal - amount);
        let recv_bal = self.balances.get(receiver).copied().unwrap_or(0);
        let new_recv = recv_bal
            .checked_add(amount)
            .unwrap_or_else(|| env::panic_str("balance overflow"));
        self.balances.insert(receiver.clone(), new_recv);

        let event = serde_json::json!({
            "standard": "nep141",
            "version": "1.0.0",
            "event": "ft_transfer",
            "data": [{
                "old_owner_id": sender.as_str(),
                "new_owner_id": receiver.as_str(),
                "amount": amount.to_string(),
                "memo": memo,
            }]
        });
        log!("EVENT_JSON:{}", event);
    }

    // -------------------------------------------------------------------------
    // NEAR-WHIR-02: Real TradeLayer USDC State-Transition Gated Withdrawal
    // -------------------------------------------------------------------------

    pub fn submit_transition_withdrawal(
        &mut self,
        #[serializer(borsh)] args: SubmitTransitionWithdrawalArgs,
    ) -> Promise {
        if self.pending_transition {
            env::panic_str("another TradeLayer state transition is currently pending verification");
        }

        // 1. Validate TlUsdcTransitionStatement shape, property_id, total_collateral, asset_domain
        let stmt: TlUsdcTransitionStatement = serde_json::from_str(&args.statement_json)
            .unwrap_or_else(|e| env::panic_str(&format!("invalid statement_json: {e}")));
        stmt.validate_shape()
            .unwrap_or_else(|e| env::panic_str(&format!("invalid transition statement: {e}")));
        if stmt.property_id != self.tl_property_id {
            env::panic_str(&format!(
                "property_id mismatch: expected {}, got {}",
                self.tl_property_id, stmt.property_id
            ));
        }
        if stmt.total_collateral != self.expected_total_collateral {
            env::panic_str(&format!(
                "total_collateral mismatch: expected {}, got {}",
                self.expected_total_collateral, stmt.total_collateral
            ));
        }
        if stmt.asset_domain != self.asset_domain {
            env::panic_str(&format!(
                "asset_domain mismatch: expected {}, got {}",
                self.asset_domain, stmt.asset_domain
            ));
        }
        let _recipient: AccountId = stmt
            .recipient
            .parse()
            .unwrap_or_else(|e| env::panic_str(&format!("invalid NEAR recipient: {e}")));

        // 2. Enforce strict chained TradeLayer state-root and global state-nonce continuity
        let prev_root = decode_hex_32("prev_state_root_hex", &stmt.prev_state_root_hex)
            .unwrap_or_else(|e| env::panic_str(&format!("invalid prev_state_root_hex: {e}")));
        if prev_root != self.current_tl_state_root {
            env::panic_str(&format!(
                "prev_state_root mismatch: on-chain current={}, claimed={}",
                hex::encode(self.current_tl_state_root),
                stmt.prev_state_root_hex
            ));
        }
        if stmt.prev_nonce != self.tl_state_nonce {
            env::panic_str(&format!(
                "prev_nonce mismatch: on-chain current={}, claimed={}",
                self.tl_state_nonce, stmt.prev_nonce
            ));
        }

        // 3. Enforce global nullifier uniqueness (spent + in-flight concurrency lock)
        let nullifier = stmt
            .compute_global_nullifier(near_keccak256)
            .unwrap_or_else(|e| env::panic_str(&format!("nullifier error: {e}")));
        if self.spent_nullifiers.contains(&nullifier) {
            env::panic_str(&format!(
                "withdrawal nullifier already spent (exactly-once violation): {}",
                hex::encode(nullifier)
            ));
        }
        if self.pending_nullifiers.contains(&nullifier) {
            env::panic_str(&format!(
                "withdrawal nullifier already pending verification: {}",
                hex::encode(nullifier)
            ));
        }

        // 4. Verify Ed25519 withdrawal authorization via NEAR host precompile (`env::ed25519_verify`)
        //    (The Spartan-WHIR proof binds `sender_ed25519_pubkey` into `prev_state_root`'s
        //    depth-2 Poseidon Merkle tree at `withdraw_sender_idx`!)
        let sender_pk = decode_hex_32("sender_ed25519_pubkey_hex", &stmt.sender_ed25519_pubkey_hex)
            .unwrap_or_else(|e| env::panic_str(&format!("invalid sender_ed25519_pubkey_hex: {e}")));
        let auth_msg = stmt
            .compute_withdraw_auth_message(near_keccak256)
            .unwrap_or_else(|e| env::panic_str(&format!("withdraw auth msg error: {e}")));
        if !env::ed25519_verify(&args.sender_ed25519_sig, &auth_msg, &sender_pk) {
            env::panic_str(
                "Ed25519 withdrawal authorization signature rejected by NEAR host env::ed25519_verify",
            );
        }

        // 5. Verify canonical Bitcoin finality & TLNEAR02 SPV Merkle inclusion (with 64B tx defense)
        let lc = self.load_lc();
        if stmt.min_btc_confirmations < lc.min_confirmations {
            env::panic_str(&format!(
                "statement min_btc_confirmations {} < light client policy {}",
                stmt.min_btc_confirmations, lc.min_confirmations
            ));
        }
        if stmt.btc_tip_height > lc.tip_height() {
            env::panic_str(&format!(
                "statement claims btc_tip_height {} ahead of canonical light client tip {}",
                stmt.btc_tip_height,
                lc.tip_height()
            ));
        }
        let expected_anchor_tag = stmt
            .compute_btc_anchor_tag(near_keccak256)
            .unwrap_or_else(|e| env::panic_str(&format!("anchor tag error: {e}")));
        let (parsed_txid_hex, _confs) = verify_tlnear02_btc_inclusion_with(
            &lc,
            &args.raw_btc_tx,
            &stmt.btc_block_hash_hex,
            stmt.btc_anchor_height,
            args.tx_index,
            &args.merkle_branch_le,
            &expected_anchor_tag,
            near_sha256,
        )
        .unwrap_or_else(|e| env::panic_str(&format!("Bitcoin SPV/finality rejected: {e}")));
        if parsed_txid_hex != stmt.btc_txid_hex {
            env::panic_str(&format!(
                "Bitcoin txid mismatch: statement={}, parsed={}",
                stmt.btc_txid_hex, parsed_txid_hex
            ));
        }

        // 6. Verify vault escrow liquidity before dispatching Spartan-WHIR verification
        let escrow_bal = self
            .balances
            .get(&env::current_account_id())
            .copied()
            .unwrap_or(0);
        if escrow_bal < u128::from(stmt.withdraw_amount) {
            env::panic_str("insufficient vault mUSDC escrow balance");
        }

        // 7. Lock state transition & invoke standalone near_whir_verifier.wasm::verify_transition_proof
        self.pending_transition = true;
        self.pending_nullifiers.insert(nullifier);

        let verify_args = VerifierTransitionCallArgs {
            statement_json: args.statement_json,
            proof_bytes: args.proof_bytes,
        };
        let verify_args_borsh =
            borsh::to_vec(&verify_args).expect("borsh serialize verify_transition_proof args");

        let cb_payload = TransitionCallbackPayload {
            global_nullifier_hex: hex::encode(nullifier),
            prev_state_root_hex: stmt.prev_state_root_hex,
            next_state_root_hex: stmt.next_state_root_hex,
            total_collateral: stmt.total_collateral,
            prev_nonce: stmt.prev_nonce,
            next_nonce: stmt.next_nonce,
            withdraw_sender_idx: stmt.withdraw_sender_idx,
            withdraw_amount: stmt.withdraw_amount,
            recipient: stmt.recipient,
            btc_block_hash_hex: stmt.btc_block_hash_hex,
            btc_anchor_height: stmt.btc_anchor_height,
            btc_tip_height: stmt.btc_tip_height,
        };
        let cb_args_json = serde_json::to_vec(&serde_json::json!({
            "payload_json": serde_json::to_string(&cb_payload).unwrap(),
        }))
        .unwrap();

        let callback_gas = Gas::from_tgas(25);
        let reserve_gas = Gas::from_tgas(10);
        let remaining = env::prepaid_gas().saturating_sub(env::used_gas());
        let verifier_gas = remaining
            .saturating_sub(callback_gas)
            .saturating_sub(reserve_gas);
        assert!(
            verifier_gas.as_gas() >= Gas::from_tgas(50).as_gas(),
            "attach >= 100 TGas (recommended 300 TGas) for cross-contract Spartan-WHIR verification"
        );

        Promise::new(self.whir_verifier_account.clone())
            .function_call(
                "verify_transition_proof".to_owned(),
                verify_args_borsh,
                NearToken::from_yoctonear(0),
                verifier_gas,
            )
            .then(Promise::new(env::current_account_id()).function_call(
                "on_transition_verified".to_owned(),
                cb_args_json,
                NearToken::from_yoctonear(0),
                callback_gas,
            ))
    }

    #[private]
    pub fn on_transition_verified(&mut self, payload_json: String) -> String {
        let cb: TransitionCallbackPayload =
            serde_json::from_str(&payload_json).expect("corrupt cb payload");
        let nullifier = decode_hex_32("global_nullifier_hex", &cb.global_nullifier_hex).unwrap();
        self.pending_transition = false;
        self.pending_nullifiers.remove(&nullifier);

        let reject = |this: &mut Self, reason: String| -> String {
            this.rejected_callback_count += 1;
            serde_json::to_string(&TransitionWithdrawalOutcome {
                released: false,
                reason,
                global_nullifier_hex: cb.global_nullifier_hex.clone(),
                prev_state_root_hex: cb.prev_state_root_hex.clone(),
                next_state_root_hex: cb.next_state_root_hex.clone(),
                prev_nonce: cb.prev_nonce,
                next_nonce: cb.next_nonce,
                total_collateral: cb.total_collateral,
                recipient: cb.recipient.clone(),
                amount: cb.withdraw_amount.to_string(),
                btc_block_hash_hex: cb.btc_block_hash_hex.clone(),
                btc_confirmations: 0,
                proof_mode: None,
                proof_hash_hex: None,
                statement_scope: STATEMENT_KIND_TL_USDC_STF_V1.to_owned(),
                bounded_tl_usdc_stf_verified: false,
            })
            .unwrap()
        };

        // 1. Require standalone near_whir_verifier.wasm succeeded and returned a matching receipt
        let receipt_bytes = match env::promise_result(0) {
            PromiseResult::Successful(b) => b,
            PromiseResult::Failed => {
                return reject(
                    self,
                    "standalone near_whir_verifier rejected TL-USDC-STF-V1 proof".to_owned(),
                );
            }
        };
        let receipt_str: String = match serde_json::from_slice(&receipt_bytes) {
            Ok(s) => s,
            Err(_) => {
                return reject(self, "malformed JSON string from verifier".to_owned());
            }
        };
        let receipt: VerifiedTlUsdcTransitionReceipt = match serde_json::from_str(&receipt_str) {
            Ok(r) => r,
            Err(_) => {
                return reject(
                    self,
                    "malformed VerifiedTlUsdcTransitionReceipt from verifier".to_owned(),
                );
            }
        };

        if receipt.statement_kind != STATEMENT_KIND_TL_USDC_STF_V1
            || receipt.circuit_digest_hex != TL_USDC_STF_V1_CIRCUIT_DIGEST_HEX
            || receipt.prev_state_root_hex != cb.prev_state_root_hex
            || receipt.next_state_root_hex != cb.next_state_root_hex
            || receipt.total_collateral != cb.total_collateral
            || receipt.prev_nonce != cb.prev_nonce
            || receipt.next_nonce != cb.next_nonce
            || receipt.withdraw_sender_idx != cb.withdraw_sender_idx
            || receipt.withdraw_amount != cb.withdraw_amount
            || receipt.recipient != cb.recipient
            || receipt.btc_block_hash_hex != cb.btc_block_hash_hex
            || receipt.btc_anchor_height != cb.btc_anchor_height
            || receipt.btc_tip_height != cb.btc_tip_height
            || receipt.global_nullifier_hex != cb.global_nullifier_hex
        {
            return reject(
                self,
                "verifier receipt fields or circuit_digest do not match submitted transition"
                    .to_owned(),
            );
        }

        // 2. Re-check state continuity, unspent nullifier, and canonical Bitcoin finality at callback time
        let prev_root = decode_hex_32("prev_state_root_hex", &cb.prev_state_root_hex).unwrap();
        let next_root = decode_hex_32("next_state_root_hex", &cb.next_state_root_hex).unwrap();
        if self.current_tl_state_root != prev_root || self.tl_state_nonce != cb.prev_nonce {
            return reject(
                self,
                "TradeLayer state root or nonce changed before callback".to_owned(),
            );
        }
        if self.spent_nullifiers.contains(&nullifier) {
            return reject(self, "nullifier spent before callback".to_owned());
        }
        let lc = self.load_lc();
        let confs = match lc.is_canonical_confirmed(&cb.btc_block_hash_hex, cb.btc_anchor_height) {
            Ok(c) => c,
            Err(e) => {
                return reject(self, format!("Bitcoin finality lost before callback: {e}"));
            }
        };

        // 3. Atomically advance TradeLayer USDC state root, consume nullifier, and release mUSDC
        self.current_tl_state_root = next_root;
        self.tl_state_nonce = cb.next_nonce;
        self.spent_nullifiers.insert(nullifier);

        let vault_id = env::current_account_id();
        let recipient: AccountId = cb.recipient.parse().expect("validated recipient");
        self.internal_transfer(
            &vault_id,
            &recipient,
            u128::from(cb.withdraw_amount),
            Some(&format!(
                "TL-WHIR-02 nonce:{} nullifier:{}",
                cb.next_nonce, cb.global_nullifier_hex
            )),
        );
        self.released_count += 1;

        let outcome = TransitionWithdrawalOutcome {
            released: true,
            reason: "verified_tl_usdc_stf_ed25519_and_btc_spv_released".to_owned(),
            global_nullifier_hex: cb.global_nullifier_hex,
            prev_state_root_hex: cb.prev_state_root_hex,
            next_state_root_hex: cb.next_state_root_hex,
            prev_nonce: cb.prev_nonce,
            next_nonce: cb.next_nonce,
            total_collateral: cb.total_collateral,
            recipient: cb.recipient,
            amount: cb.withdraw_amount.to_string(),
            btc_block_hash_hex: cb.btc_block_hash_hex,
            btc_confirmations: confs,
            proof_mode: Some(receipt.mode),
            proof_hash_hex: Some(receipt.proof_hash_hex),
            statement_scope: STATEMENT_KIND_TL_USDC_STF_V1.to_owned(),
            bounded_tl_usdc_stf_verified: true,
        };
        let out_json = serde_json::to_string(&outcome).unwrap();
        self.withdrawal_receipts
            .insert(nullifier, out_json.as_bytes().to_vec());
        out_json
    }

    pub fn is_nullifier_spent(&self, nullifier_hex: String) -> bool {
        let Ok(key) = decode_hex_32("nullifier_hex", &nullifier_hex) else {
            return false;
        };
        self.spent_nullifiers.contains(&key)
    }

    pub fn get_withdrawal_receipt(&self, nullifier_hex: String) -> Option<String> {
        let key = decode_hex_32("nullifier_hex", &nullifier_hex).ok()?;
        let bytes = self.withdrawal_receipts.get(&key)?;
        String::from_utf8(bytes.clone()).ok()
    }

    pub fn get_vault_stats(&self) -> String {
        let lc = self.load_lc();
        serde_json::to_string(&serde_json::json!({
            "whir_verifier_account": self.whir_verifier_account.as_str(),
            "asset_domain": self.asset_domain,
            "tl_property_id": self.tl_property_id,
            "expected_total_collateral": self.expected_total_collateral,
            "current_tl_state_root_hex": hex::encode(self.current_tl_state_root),
            "tl_state_nonce": self.tl_state_nonce,
            "pending_transition": self.pending_transition,
            "total_supply": self.total_supply.to_string(),
            "escrow_balance": self.balances.get(&env::current_account_id()).copied().unwrap_or(0).to_string(),
            "released_count": self.released_count,
            "rejected_callback_count": self.rejected_callback_count,
            "btc_tip_hash_hex": lc.tip_hash_hex,
            "btc_tip_height": lc.tip_height(),
            "storage_usage_bytes": env::storage_usage(),
            "mock_only": true,
            "mainnet_ready": false,
            "statement_scope": STATEMENT_KIND_TL_USDC_STF_V1,
            "bounded_tl_usdc_stf_verified": true,
            "full_l1_bitcoin_script_consensus_verified": false,
        }))
        .unwrap()
    }
}
