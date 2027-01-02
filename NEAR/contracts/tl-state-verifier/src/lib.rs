//! `ZTB-W11` — Standalone Companion NEAR WASM Verifier Contract for Bounded Executable
//! TradeLayer State-Transition Proofs over **100% Unchanged `whir-verifier-core` (`#96` @ `3c6898b7`)**.
//!
//! # Architecture
//! - Zero Groth16, zero pairings, zero trusted setup, zero committee attestation.
//! - Imports `whir-verifier-core` completely unchanged from `#96` (`3c6898b7`).
//! - Verifies HyperPlonk Gate Zerocheck (`m = 8`, degree `D = 9`) + Cyclic Shift Sumcheck
//!   (`m = 8`, degree `2`) + batched 2-point `MultilinearExtension` opening via unchanged
//!   `whir-verifier-core` (`128-bit Keccak-WHIR Johnson`, `pow_bits = 20`, `starting_rate = 4`,
//!   `folds = [4, 4]`, `RateSchedule::Stepping`, Goldilocks `Field64 -> Field64_3`, both
//!   `Standard` and `ZeroKnowledge` modes).
//! - Routes all Keccak-256 calls through NEAR's native host precompile `env::keccak256_array`.
//!
//! # Honest Epistemic Boundary
//! Proves a bounded 2-transaction, 4-account Poseidon2 TradeLayer state transition binding
//! prior/new roots, conservation, 60-bit non-underflow, processed tx order, global nullifier
//! accumulation, and exit authorization to `TLSTMT02` (`bounded_tl_state_transition_verified = true`,
//! `full_tl_consensus_verified = false`, `mainnet_ready = false`).

#![forbid(unsafe_code)]

use near_sdk::{
    borsh::{BorshDeserialize, BorshSerialize},
    env, near_bindgen,
    store::{LookupMap, LookupSet},
    BorshStorageKey, PanicOnDefault,
};
use serde::{Deserialize, Serialize};
use tl_state_whir::{
    state::TlStatePublicInputs,
    verifier::{
        verify_tl_state_proof_with_keccak, TlStateCircuitPolicy, VerifiedTlStateReceipt,
        W11_CIRCUIT_ID,
    },
};

fn near_keccak256(data: &[u8]) -> [u8; 32] {
    env::keccak256_array(data)
}

#[derive(BorshSerialize, BorshStorageKey)]
#[borsh(crate = "near_sdk::borsh")]
enum StorageKey {
    CircuitPolicies,
    ConsumedProofs,
    VerifiedReceipts,
}

#[derive(BorshDeserialize, BorshSerialize)]
#[borsh(crate = "near_sdk::borsh")]
pub struct RegisterCircuitVkArgs {
    pub policy_json: String,
}

#[derive(BorshDeserialize, BorshSerialize)]
#[borsh(crate = "near_sdk::borsh")]
pub struct VerifyStateTransitionArgs {
    pub vk_hash: [u8; 32],
    pub public_inputs_json: String,
    pub proof_bytes: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct RegisteredCircuitSummary {
    pub circuit_id: String,
    pub vk_hash_hex: String,
    pub mode: String,
    pub witness_size: usize,
    pub pow_bits: u32,
    pub starting_rate: u32,
    pub derived_config_audit: whir_verifier_core::whir::params::DerivedConfigAudit,
}

#[derive(Serialize, Deserialize)]
pub struct StateVerifierStats {
    pub circuit_id: String,
    pub policy_count: u64,
    pub verified_count: u64,
    pub storage_usage_bytes: u64,
    pub statement_scope: String,
    pub full_tl_consensus_verified: bool,
}

#[near_bindgen]
#[derive(BorshDeserialize, BorshSerialize, PanicOnDefault)]
#[borsh(crate = "near_sdk::borsh")]
pub struct NearTlStateVerifier {
    policies: LookupMap<[u8; 32], Vec<u8>>,
    consumed_proofs: LookupSet<[u8; 32]>,
    verified_receipts: LookupMap<[u8; 32], Vec<u8>>,
    policy_count: u64,
    verified_count: u64,
}

#[near_bindgen]
impl NearTlStateVerifier {
    #[init]
    pub fn new() -> Self {
        Self {
            policies: LookupMap::new(StorageKey::CircuitPolicies),
            consumed_proofs: LookupSet::new(StorageKey::ConsumedProofs),
            verified_receipts: LookupMap::new(StorageKey::VerifiedReceipts),
            policy_count: 0,
            verified_count: 0,
        }
    }

    /// Validates and pins a hardened `ZTB-W11` circuit verification key policy (`Standard` or
    /// `ZeroKnowledge`, 128-bit Keccak-WHIR Johnson, `pow_bits >= 20`, `starting_rate >= 4`).
    /// Rejects any weakened security parameter or non-canonical CBOR spec.
    pub fn register_circuit_vk(
        &mut self,
        #[serializer(borsh)] args: RegisterCircuitVkArgs,
    ) -> String {
        let policy: TlStateCircuitPolicy = serde_json::from_str(&args.policy_json)
            .unwrap_or_else(|e| env::panic_str(&format!("invalid policy_json: {e}")));
        let (whir_cfg, vk_hash, _) = policy
            .validate_and_resolve(near_keccak256)
            .unwrap_or_else(|e| env::panic_str(&format!("circuit policy rejected: {e}")));

        let is_new = !self.policies.contains_key(&vk_hash);
        self.policies
            .insert(vk_hash, args.policy_json.into_bytes());
        if is_new {
            self.policy_count += 1;
        }

        serde_json::to_string(&RegisteredCircuitSummary {
            circuit_id: policy.circuit_id,
            vk_hash_hex: hex::encode(vk_hash),
            mode: policy.mode,
            witness_size: policy.witness_size,
            pow_bits: policy.pow_bits,
            starting_rate: policy.starting_rate,
            derived_config_audit: whir_cfg.audit_snapshot(),
        })
        .unwrap()
    }

    /// Stateful verification of a bounded executable TradeLayer state-transition proof (`TLW2`).
    /// Panics atomically on any AIR/Zerocheck/Shift/WHIR/replay failure; records consumed
    /// `proof_hash` and returns canonical JSON `VerifiedTlStateReceipt` on success.
    pub fn verify_state_transition(
        &mut self,
        #[serializer(borsh)] args: VerifyStateTransitionArgs,
    ) -> String {
        let receipt = self.verify_inner(&args, true);
        let proof_hash: [u8; 32] = hex::decode(&receipt.proof_hash_hex)
            .unwrap()
            .try_into()
            .unwrap();
        self.consumed_proofs.insert(proof_hash);
        let receipt_json = serde_json::to_string(&receipt).unwrap();
        self.verified_receipts
            .insert(proof_hash, receipt_json.as_bytes().to_vec());
        self.verified_count += 1;

        env::log_str(&format!(
            "ZTB_W11_STATE_VERIFIED:{}:{}:{}:{}",
            receipt.mode,
            receipt.statement_hash_hex,
            receipt.next_state_root_hex,
            receipt.proof_hash_hex
        ));
        receipt_json
    }

    /// Stateless verification helper for gas benchmarking & negative parity auditing.
    pub fn verify_state_transition_stateless(
        &self,
        #[serializer(borsh)] args: VerifyStateTransitionArgs,
    ) -> String {
        let receipt = self.verify_inner(&args, false);
        serde_json::to_string(&receipt).unwrap()
    }

    pub fn get_stats(&self) -> String {
        serde_json::to_string(&StateVerifierStats {
            circuit_id: W11_CIRCUIT_ID.to_owned(),
            policy_count: self.policy_count,
            verified_count: self.verified_count,
            storage_usage_bytes: env::storage_usage(),
            statement_scope:
                "bounded_tl_state_transition_k2_a4_poseidon2_v1_not_full_tl_consensus".to_owned(),
            full_tl_consensus_verified: false,
        })
        .unwrap()
    }
}

impl NearTlStateVerifier {
    fn verify_inner(
        &self,
        args: &VerifyStateTransitionArgs,
        check_replay: bool,
    ) -> VerifiedTlStateReceipt {
        let raw_policy = self
            .policies
            .get(&args.vk_hash)
            .unwrap_or_else(|| env::panic_str("unregistered W11 circuit vk_hash"));
        let policy: TlStateCircuitPolicy = serde_json::from_slice(raw_policy)
            .unwrap_or_else(|e| env::panic_str(&format!("corrupt stored policy: {e}")));

        let proof_hash = near_keccak256(&args.proof_bytes);
        if check_replay && self.consumed_proofs.contains(&proof_hash) {
            env::panic_str("W11 state proof already consumed (replay rejected)");
        }

        let public_inputs: TlStatePublicInputs = serde_json::from_str(&args.public_inputs_json)
            .unwrap_or_else(|e| env::panic_str(&format!("invalid public_inputs_json: {e}")));

        verify_tl_state_proof_with_keccak(
            &policy,
            &args.vk_hash,
            &public_inputs,
            &args.proof_bytes,
            near_keccak256,
        )
        .unwrap_or_else(|e| env::panic_str(&format!("W11 state verification failed: {e}")))
    }
}
