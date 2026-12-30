//! `NEAR-WHIR-01` — Mock NEP-141 USDC Vault gated by standalone `near_whir_verifier.wasm`
//! and an embedded Bitcoin PoW / MTP / chainwork / SPV light client (`Near-One/btc-light-client-contract`
//! architecture).
//!
//! # Scope & Safety Disclosures
//! - **Mock / Sandbox Only:** `mock_only = true`, `mainnet_ready = false`. Issues mock NEP-141
//!   `mUSDC` tokens inside a local `near-sandbox` environment with zero real funds.
//! - **Statement Boundary:** Releases mock USDC strictly upon:
//!   1. Canonical Bitcoin header finality (`>= min_confirmations` on heaviest chainwork mainchain;
//!      reorged/orphaned blocks rejected),
//!   2. Bitcoin SPV Merkle inclusion of a non-64-byte raw transaction carrying `TLNEAR01 || anchor_tag32`,
//!   3. Exact match of `WithdrawalStatement` fields (`btc_block_hash`, `btc_height`, `btc_txid`,
//!      `tl_prev_state_root -> tl_next_state_root`, `tl_vault_id`, `tl_nonce`, `tl_vk_hash`,
//!      `recipient`, `amount`, `asset_domain`) to `Slot01PublicInputs.payout_commitment`,
//!   4. Cross-contract verification by the independent standalone `near_whir_verifier.wasm` contract
//!      (zero Groth16, zero trusted setup, zero committee attestation),
//!   5. Unspent global nullifier (exactly-once release).
//! - The verified WHIR relation is a Slot 0x01 linear-form opening (`<w, f> = y`) with
//!   transcript-bound withdrawal statement — **NOT** yet a full TradeLayer consensus validity proof.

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
    withdrawal::{WithdrawalStatement, STATEMENT_KIND_SLOT01_LINEAR_FORM},
    PublicInputsJson, VerifiedSlot01Receipt,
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

/// Wire-compatible Borsh arguments matching `near-whir-verifier::VerifyProofArgs`.
#[derive(BorshSerialize)]
#[borsh(crate = "near_sdk::borsh")]
struct VerifierCallArgs {
    vk_hash: [u8; 32],
    public_inputs_json: String,
    proof_bytes: Vec<u8>,
    override_compact_lf: Option<Vec<u8>>,
}

#[derive(BorshDeserialize, BorshSerialize)]
#[borsh(crate = "near_sdk::borsh")]
pub struct ClaimWithdrawalArgs {
    pub statement_json: String,
    pub raw_btc_tx: Vec<u8>,
    pub tx_index: u32,
    pub merkle_branch_le: Vec<[u8; 32]>,
    pub public_inputs_json: String,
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
    pub full_tl_consensus_verified: bool,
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
pub struct WithdrawalOutcome {
    pub released: bool,
    pub reason: String,
    pub global_nullifier_hex: String,
    pub recipient: String,
    pub amount: String,
    pub btc_block_hash_hex: String,
    pub btc_confirmations: u64,
    pub proof_hash_hex: Option<String>,
    pub statement_scope: String,
    pub full_tl_consensus_verified: bool,
}

#[derive(Serialize, Deserialize)]
pub struct HostSha256CheckResult {
    pub equal: bool,
    pub payload_len: usize,
    pub host_sha256_hex: String,
    pub rust_sha256_hex: String,
}

#[derive(Serialize, Deserialize)]
struct CallbackPayload {
    global_nullifier_hex: String,
    expected_vk_hash_hex: String,
    expected_payout_commitment_hex: String,
    expected_nonce: u64,
    btc_block_hash_hex: String,
    btc_height: u64,
    recipient: String,
    amount: u128,
}

#[near_bindgen]
#[derive(BorshDeserialize, BorshSerialize, PanicOnDefault)]
#[borsh(crate = "near_sdk::borsh")]
pub struct NearTlUsdcVault {
    whir_verifier_account: AccountId,
    asset_domain: String,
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
        whir_verifier_account: AccountId,
        asset_domain: String,
        btc_network: String,
        min_confirmations: u64,
        anchor_btc_height: u64,
        anchor_btc_header_hex: String,
        initial_supply: String,
    ) -> Self {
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

        let mut balances = LookupMap::new(StorageKey::Balances);
        balances.insert(env::current_account_id(), supply);

        Self {
            whir_verifier_account,
            asset_domain,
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
            statement_scope: STATEMENT_KIND_SLOT01_LINEAR_FORM.to_owned(),
            full_tl_consensus_verified: false,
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
    // WHIR-Gated & Bitcoin-Finality-Gated Withdrawal Claim
    // -------------------------------------------------------------------------

    pub fn claim_withdrawal(&mut self, #[serializer(borsh)] args: ClaimWithdrawalArgs) -> Promise {
        // 1. Validate WithdrawalStatement ABI & asset domain
        let stmt: WithdrawalStatement = serde_json::from_str(&args.statement_json)
            .unwrap_or_else(|e| env::panic_str(&format!("invalid statement_json: {e}")));
        stmt.validate()
            .unwrap_or_else(|e| env::panic_str(&format!("invalid withdrawal statement: {e}")));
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

        // 2. Enforce global nullifier uniqueness (spent + in-flight concurrency lock)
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

        // 3. Verify canonical Bitcoin finality & SPV Merkle inclusion of TLNEAR01 anchor tx
        let expected_anchor_tag = stmt
            .compute_btc_anchor_tag(near_keccak256)
            .unwrap_or_else(|e| env::panic_str(&format!("anchor tag error: {e}")));
        let lc = self.load_lc();
        let (parsed_tx, _confs) = lc
            .verify_tx_inclusion_with(
                &args.raw_btc_tx,
                &stmt.btc_block_hash_hex,
                stmt.btc_height,
                args.tx_index,
                &args.merkle_branch_le,
                &expected_anchor_tag,
                near_sha256,
            )
            .unwrap_or_else(|e| env::panic_str(&format!("Bitcoin SPV/finality rejected: {e}")));
        if parsed_tx.txid_hex != stmt.btc_txid_hex {
            env::panic_str(&format!(
                "Bitcoin txid mismatch: statement={}, parsed={}",
                stmt.btc_txid_hex, parsed_tx.txid_hex
            ));
        }

        // 4. Bind WithdrawalStatement cryptographically to Slot 0x01 PublicInputs
        let expected_payout_commitment = stmt
            .compute_payout_commitment(near_keccak256)
            .unwrap_or_else(|e| env::panic_str(&format!("payout commitment error: {e}")));
        let expected_vk_hash = decode_hex_32("tl_vk_hash_hex", &stmt.tl_vk_hash_hex)
            .unwrap_or_else(|e| env::panic_str(&format!("vk_hash error: {e}")));
        let pi_json: PublicInputsJson = serde_json::from_str(&args.public_inputs_json)
            .unwrap_or_else(|e| env::panic_str(&format!("invalid public_inputs_json: {e}")));
        let pi = pi_json
            .to_public_inputs_with_keccak(expected_vk_hash, near_keccak256)
            .unwrap_or_else(|e| env::panic_str(&format!("invalid public inputs: {e}")));

        if pi.chain_id.as_slice() != stmt.chain_id.as_bytes() {
            env::panic_str("public_inputs.chain_id does not match WithdrawalStatement");
        }
        let stmt_vault_id = decode_hex_32("tl_vault_id_hex", &stmt.tl_vault_id_hex).unwrap();
        if pi.vault_id != stmt_vault_id {
            env::panic_str("public_inputs.vault_id does not match WithdrawalStatement");
        }
        if pi.nonce != stmt.tl_nonce {
            env::panic_str("public_inputs.nonce does not match WithdrawalStatement");
        }
        if pi.vk_hash != expected_vk_hash {
            env::panic_str("public_inputs.vk_hash does not match WithdrawalStatement");
        }
        if pi.payout_commitment != expected_payout_commitment {
            env::panic_str(&format!(
                "public_inputs.payout_commitment mismatch: expected {}, got {}",
                hex::encode(expected_payout_commitment),
                hex::encode(pi.payout_commitment)
            ));
        }

        // 5. Verify vault escrow liquidity before dispatching WHIR verification
        let escrow_bal = self
            .balances
            .get(&env::current_account_id())
            .copied()
            .unwrap_or(0);
        if escrow_bal < stmt.amount {
            env::panic_str("insufficient vault mUSDC escrow balance");
        }

        // 6. Lock pending nullifier & invoke standalone near_whir_verifier.wasm via cross-contract call
        self.pending_nullifiers.insert(nullifier);

        let verify_args = VerifierCallArgs {
            vk_hash: expected_vk_hash,
            public_inputs_json: args.public_inputs_json,
            proof_bytes: args.proof_bytes,
            override_compact_lf: None,
        };
        let verify_args_borsh = borsh::to_vec(&verify_args).expect("borsh serialize verify args");

        let cb_payload = CallbackPayload {
            global_nullifier_hex: hex::encode(nullifier),
            expected_vk_hash_hex: hex::encode(expected_vk_hash),
            expected_payout_commitment_hex: hex::encode(expected_payout_commitment),
            expected_nonce: stmt.tl_nonce,
            btc_block_hash_hex: stmt.btc_block_hash_hex,
            btc_height: stmt.btc_height,
            recipient: stmt.recipient,
            amount: stmt.amount,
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
            "attach >= 100 TGas (recommended 300 TGas) for cross-contract WHIR verification"
        );

        Promise::new(self.whir_verifier_account.clone())
            .function_call(
                "verify_proof".to_owned(),
                verify_args_borsh,
                NearToken::from_yoctonear(0),
                verifier_gas,
            )
            .then(Promise::new(env::current_account_id()).function_call(
                "on_whir_verified".to_owned(),
                cb_args_json,
                NearToken::from_yoctonear(0),
                callback_gas,
            ))
    }

    #[private]
    pub fn on_whir_verified(&mut self, payload_json: String) -> String {
        let cb: CallbackPayload = serde_json::from_str(&payload_json).expect("corrupt cb payload");
        let nullifier = decode_hex_32("global_nullifier_hex", &cb.global_nullifier_hex).unwrap();
        self.pending_nullifiers.remove(&nullifier);

        let reject = |this: &mut Self, reason: String| -> String {
            this.rejected_callback_count += 1;
            serde_json::to_string(&WithdrawalOutcome {
                released: false,
                reason,
                global_nullifier_hex: cb.global_nullifier_hex.clone(),
                recipient: cb.recipient.clone(),
                amount: cb.amount.to_string(),
                btc_block_hash_hex: cb.btc_block_hash_hex.clone(),
                btc_confirmations: 0,
                proof_hash_hex: None,
                statement_scope: STATEMENT_KIND_SLOT01_LINEAR_FORM.to_owned(),
                full_tl_consensus_verified: false,
            })
            .unwrap()
        };

        // 1. Require cross-contract WHIR verifier succeeded and returned a matching VerifiedSlot01Receipt
        let receipt_bytes = match env::promise_result(0) {
            PromiseResult::Successful(b) => b,
            PromiseResult::Failed => {
                return reject(self, "standalone near_whir_verifier rejected proof".to_owned());
            }
        };
        let receipt_str: String = match serde_json::from_slice(&receipt_bytes) {
            Ok(s) => s,
            Err(_) => {
                return reject(self, "malformed JSON string from verifier".to_owned());
            }
        };
        let receipt: VerifiedSlot01Receipt = match serde_json::from_str(&receipt_str) {
            Ok(r) => r,
            Err(_) => {
                return reject(self, "malformed VerifiedSlot01Receipt from verifier".to_owned());
            }
        };
        if receipt.vk_hash_hex != cb.expected_vk_hash_hex
            || receipt.payout_commitment_hex != cb.expected_payout_commitment_hex
            || receipt.nonce != cb.expected_nonce
        {
            return reject(
                self,
                "verifier receipt fields do not match WithdrawalStatement".to_owned(),
            );
        }

        // 2. Re-check canonical Bitcoin finality & unspent nullifier at callback execution time
        if self.spent_nullifiers.contains(&nullifier) {
            return reject(self, "nullifier spent before callback".to_owned());
        }
        let lc = self.load_lc();
        let confs = match lc.is_canonical_confirmed(&cb.btc_block_hash_hex, cb.btc_height) {
            Ok(c) => c,
            Err(e) => {
                return reject(self, format!("Bitcoin finality lost before callback: {e}"));
            }
        };

        // 3. Commit nullifier & release exact mock NEP-141 USDC amount
        self.spent_nullifiers.insert(nullifier);
        let vault_id = env::current_account_id();
        let recipient: AccountId = cb.recipient.parse().expect("validated recipient");
        self.internal_transfer(
            &vault_id,
            &recipient,
            cb.amount,
            Some(&format!("TL-WHIR-01 nullifier:{}", cb.global_nullifier_hex)),
        );
        self.released_count += 1;

        let outcome = WithdrawalOutcome {
            released: true,
            reason: "verified_whir_and_btc_spv_released".to_owned(),
            global_nullifier_hex: cb.global_nullifier_hex,
            recipient: cb.recipient,
            amount: cb.amount.to_string(),
            btc_block_hash_hex: cb.btc_block_hash_hex,
            btc_confirmations: confs,
            proof_hash_hex: Some(receipt.proof_hash_hex),
            statement_scope: STATEMENT_KIND_SLOT01_LINEAR_FORM.to_owned(),
            full_tl_consensus_verified: false,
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
            "total_supply": self.total_supply.to_string(),
            "escrow_balance": self.balances.get(&env::current_account_id()).copied().unwrap_or(0).to_string(),
            "released_count": self.released_count,
            "rejected_callback_count": self.rejected_callback_count,
            "btc_tip_hash_hex": lc.tip_hash_hex,
            "btc_tip_height": lc.tip_height(),
            "storage_usage_bytes": env::storage_usage(),
            "mock_only": true,
            "mainnet_ready": false,
            "statement_scope": STATEMENT_KIND_SLOT01_LINEAR_FORM,
            "full_tl_consensus_verified": false,
        }))
        .unwrap()
    }
}
