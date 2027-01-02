//! `NEAR-WHIR-01` & `NEAR-WHIR-02` — Standalone Native Transparent Keccak-WHIR Verifier
//! Contract on NEAR WASM.
//!
//! Banked independently of any bridge vault or Bitcoin light client.
//!
//! # Properties
//! - Zero Groth16, zero pairing-based commitments, zero trusted setup, zero committee attestation.
//! - Exact transcript and serialization parity with `worldfnd/whir @ 933192ec` (`Keccak`,
//!   `Johnson`, `128-bit`, `pow_bits = 20`, `starting_rate = 4`, Goldilocks `Field64 -> Field64_3`,
//!   `folds = [4, 4]`, `RateSchedule::Stepping`, both `Standard` and `ZeroKnowledge`).
//! - Routes all Keccak-256 calls (WHIR Merkle leaf/node hashes, PoW hashes, statement hashes,
//!   nullifiers, `proof_hash`) through NEAR's native host precompile
//!   `near_sdk::env::keccak256_array` (bit-for-bit identical to `sha3::Keccak256`).
//! - Keeps NIST `SHA3-512` / `SHA3-256` domain separation and `TurboShake128` Fiat-Shamir sponge
//!   in exact pure Rust (`sha3` + `spongefish`).
//!
//! # Supported Verification Relations
//! 1. **NEAR-WHIR-02 (`verify_transition_proof` / `verify_transition_proof_stateless`):**
//!    Verifies a complete transparent **Spartan-over-Keccak-WHIR** proof (`TLW2`) for the bounded
//!    TradeLayer USDC state transition circuit (`TL-USDC-STF-V1`, `4,024 / 4,096` R1CS constraints,
//!    `4,011 / 4,096` private witness variables):
//!    - Exact 256-bit Poseidon-Goldilocks `prev_state_root` and `next_state_root`,
//!    - Exact USDC collateral conservation across available balances, locked margin, and escrow
//!      with 48-bit no-wraparound range decompositions and minimum margin solvency,
//!    - Strict global & per-account nonce increments,
//!    - Depth-2 Poseidon Merkle inclusion authenticating `sender_ed25519_pubkey`,
//!    - In-circuit Bitcoin confirmation depth bound (`btc_tip_height - btc_anchor_height + 1 >= min_confs`).
//! 2. **NEAR-WHIR-01 (`register_policy` / `verify_proof` / `verify_proof_stateless`):**
//!    Retained verbatim for backwards compatibility with TradeLayer Slot 0x01 linear-form proofs.

#![forbid(unsafe_code)]

use near_sdk::{
    borsh::{BorshDeserialize, BorshSerialize},
    env, near_bindgen,
    store::{LookupMap, LookupSet},
    BorshStorageKey, PanicOnDefault,
};
use serde::{Deserialize, Serialize};
use tl_slot01_verifier::{
    decode_compact_linear_form, decode_compact_linear_form_compiled_only,
    hash_query_vector_with_keccak, verify_slot01_compiled_with_keccak, PolicyJson, PublicInputsJson,
    VerifiedSlot01Receipt,
};
use tl_usdc_circuit::{
    derive_pinned_whir_config, verify_tl_usdc_transition_with_keccak, PoseidonParams,
    TlUsdcTransitionStatement, VerifiedTlUsdcTransitionReceipt, R1CS_NUM_PRIV_VARS, R1CS_NUM_ROWS,
    STATEMENT_KIND_TL_USDC_STF_V1, TL_USDC_STF_V1_CIRCUIT_DIGEST,
};
use whir_verifier_core::hash::native_keccak256;

fn near_keccak256(data: &[u8]) -> [u8; 32] {
    env::keccak256_array(data)
}

#[derive(BorshSerialize, BorshStorageKey)]
#[borsh(crate = "near_sdk::borsh")]
enum StorageKey {
    Policies,
    ConsumedProofs,
    VerifiedReceipts,
}

#[derive(BorshDeserialize, BorshSerialize, Clone)]
#[borsh(crate = "near_sdk::borsh")]
struct StoredPolicy {
    policy_json_bytes: Vec<u8>,
    compact_lf_bytes: Vec<u8>,
    witness_size: u32,
    zk: bool,
    linear_form_hash: [u8; 32],
    pinned_commitment_root: [u8; 32],
}

#[derive(BorshDeserialize, BorshSerialize)]
#[borsh(crate = "near_sdk::borsh")]
pub struct RegisterPolicyArgs {
    pub policy_json: String,
    pub compact_linear_form: Vec<u8>,
}

#[derive(BorshDeserialize, BorshSerialize)]
#[borsh(crate = "near_sdk::borsh")]
pub struct VerifyProofArgs {
    pub vk_hash: [u8; 32],
    pub public_inputs_json: String,
    pub proof_bytes: Vec<u8>,
    /// Optional adversarial override to test `LinearFormHashMismatch` rejection on-chain.
    pub override_compact_lf: Option<Vec<u8>>,
}

/// Borsh arguments for `NEAR-WHIR-02` bounded TradeLayer USDC state-transition verification.
#[derive(BorshDeserialize, BorshSerialize)]
#[borsh(crate = "near_sdk::borsh")]
pub struct VerifyTransitionArgs {
    pub statement_json: String,
    pub proof_bytes: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct HostKeccakCheckResult {
    pub equal: bool,
    pub payload_len: usize,
    pub host_keccak_hex: String,
    pub rust_keccak_hex: String,
}

#[derive(Serialize, Deserialize)]
pub struct RegisteredPolicySummary {
    pub vk_hash_hex: String,
    pub mode: String,
    pub witness_size: usize,
    pub pow_bits: u32,
    pub starting_rate: u32,
    pub pinned_commitment_root_hex: String,
    pub linear_form_hash_hex: String,
    pub compact_lf_bytes_len: usize,
    pub derived_config_audit: whir_verifier_core::whir::params::DerivedConfigAudit,
}

#[derive(Serialize, Deserialize)]
pub struct TlUsdcCircuitInfo {
    pub statement_kind: String,
    pub circuit_digest_hex: String,
    pub r1cs_rows_padded: usize,
    pub r1cs_priv_vars_padded: usize,
    pub standard_audit: whir_verifier_core::whir::params::DerivedConfigAudit,
    pub zk_audit: whir_verifier_core::whir::params::DerivedConfigAudit,
}

#[derive(Serialize, Deserialize)]
pub struct VerifierStats {
    pub policy_count: u64,
    pub verified_count: u64,
    pub storage_usage_bytes: u64,
    pub statement_scope: String,
}

#[near_bindgen]
#[derive(BorshDeserialize, BorshSerialize, PanicOnDefault)]
#[borsh(crate = "near_sdk::borsh")]
pub struct NearWhirVerifier {
    policies: LookupMap<[u8; 32], StoredPolicy>,
    consumed_proofs: LookupSet<[u8; 32]>,
    verified_receipts: LookupMap<[u8; 32], Vec<u8>>,
    policy_count: u64,
    verified_count: u64,
}

#[near_bindgen]
impl NearWhirVerifier {
    #[init]
    pub fn new() -> Self {
        Self {
            policies: LookupMap::new(StorageKey::Policies),
            consumed_proofs: LookupSet::new(StorageKey::ConsumedProofs),
            verified_receipts: LookupMap::new(StorageKey::VerifiedReceipts),
            policy_count: 0,
            verified_count: 0,
        }
    }

    /// Proves bit-for-bit equivalence between NEAR's `env::keccak256` host precompile and
    /// pure-Rust `sha3::Keccak256` inside the live NEAR WASM runtime.
    pub fn check_host_keccak_equivalence(&self, payload_hex: String) -> String {
        let payload = hex::decode(payload_hex.trim())
            .unwrap_or_else(|e| env::panic_str(&format!("invalid payload_hex: {e}")));
        let host = near_keccak256(&payload);
        let rust = native_keccak256(&payload);
        assert_eq!(host, rust, "NEAR host keccak256 diverged from sha3::Keccak256");
        serde_json::to_string(&HostKeccakCheckResult {
            equal: host == rust,
            payload_len: payload.len(),
            host_keccak_hex: hex::encode(host),
            rust_keccak_hex: hex::encode(rust),
        })
        .unwrap()
    }

    // -------------------------------------------------------------------------
    // NEAR-WHIR-02: Bounded TradeLayer USDC State-Transition Verifier (TLW2)
    // -------------------------------------------------------------------------

    /// Exposes the pinned `TL-USDC-STF-V1` circuit digest and `wasm32` `DerivedConfigAudit`
    /// snapshots for both Standard and ZeroKnowledge modes (proves `wasm32 == x86_64` parity).
    pub fn get_tl_usdc_circuit_info(&self) -> String {
        let std_cfg = derive_pinned_whir_config(false)
            .unwrap_or_else(|e| env::panic_str(&format!("standard WHIR derive failed: {e}")));
        let zk_cfg = derive_pinned_whir_config(true)
            .unwrap_or_else(|e| env::panic_str(&format!("zk WHIR derive failed: {e}")));
        serde_json::to_string(&TlUsdcCircuitInfo {
            statement_kind: STATEMENT_KIND_TL_USDC_STF_V1.to_owned(),
            circuit_digest_hex: hex::encode(TL_USDC_STF_V1_CIRCUIT_DIGEST),
            r1cs_rows_padded: R1CS_NUM_ROWS,
            r1cs_priv_vars_padded: R1CS_NUM_PRIV_VARS,
            standard_audit: std_cfg.audit_snapshot(),
            zk_audit: zk_cfg.audit_snapshot(),
        })
        .unwrap()
    }

    fn verify_transition_internal(
        &self,
        args: &VerifyTransitionArgs,
    ) -> Result<VerifiedTlUsdcTransitionReceipt, String> {
        let statement: TlUsdcTransitionStatement = serde_json::from_str(&args.statement_json)
            .map_err(|e| format!("invalid statement_json: {e}"))?;
        let params = PoseidonParams::precomputed();
        verify_tl_usdc_transition_with_keccak(
            &params,
            &TL_USDC_STF_V1_CIRCUIT_DIGEST,
            &statement,
            &args.proof_bytes,
            near_keccak256,
        )
        .map_err(|e| e.to_string())
    }

    /// Stateful single-call `TL-USDC-STF-V1` Spartan-over-Keccak-WHIR verification:
    /// enforces `consumed_proofs` replay protection, verifies all 4,024 R1CS constraints via
    /// streaming Spartan sumchecks + unmodified Keccak-WHIR opening, stores the verified receipt,
    /// and returns canonical `VerifiedTlUsdcTransitionReceipt` JSON. Panics atomically on failure.
    pub fn verify_transition_proof(
        &mut self,
        #[serializer(borsh)] args: VerifyTransitionArgs,
    ) -> String {
        let proof_hash = near_keccak256(&args.proof_bytes);
        if self.consumed_proofs.contains(&proof_hash) {
            env::panic_str(&format!(
                "transition proof replay rejected: proof_hash {} already verified",
                hex::encode(proof_hash)
            ));
        }
        let receipt = self
            .verify_transition_internal(&args)
            .unwrap_or_else(|e| env::panic_str(&format!("TL-USDC-STF-V1 proof rejected: {e}")));

        let receipt_json = serde_json::to_string(&receipt).unwrap();
        self.consumed_proofs.insert(proof_hash);
        self.verified_receipts
            .insert(proof_hash, receipt_json.as_bytes().to_vec());
        self.verified_count += 1;
        receipt_json
    }

    /// Stateless transaction-callable `TL-USDC-STF-V1` verification (does NOT mutate
    /// `consumed_proofs`) for repeatable parity verification and receipt-gas benchmarking.
    pub fn verify_transition_proof_stateless(
        &mut self,
        #[serializer(borsh)] args: VerifyTransitionArgs,
    ) -> String {
        let receipt = self
            .verify_transition_internal(&args)
            .unwrap_or_else(|e| env::panic_str(&format!("TL-USDC-STF-V1 proof rejected: {e}")));
        serde_json::to_string(&receipt).unwrap()
    }

    // -------------------------------------------------------------------------
    // NEAR-WHIR-01: Slot 0x01 Linear-Form Verifier (Backwards Compatible)
    // -------------------------------------------------------------------------

    /// Validates and pins a Slot 0x01 `PolicyJson` + compact binary linear form under its
    /// hardened `vk_hash`. Rejects weakened parameters (non-Keccak, non-Johnson, != 128 bits,
    /// wrong folds/schedule, non-canonical CBOR, or `linear_form_hash` mismatch).
    pub fn register_policy(&mut self, #[serializer(borsh)] args: RegisterPolicyArgs) -> String {
        let policy_json: PolicyJson = serde_json::from_str(&args.policy_json)
            .unwrap_or_else(|e| env::panic_str(&format!("invalid policy_json: {e}")));
        let (policy, vk_hash) = policy_json
            .to_policy_with_keccak(near_keccak256)
            .unwrap_or_else(|e| env::panic_str(&format!("policy validation failed: {e}")));
        let (cfg, whir_cfg) = policy
            .resolve_whir_config()
            .unwrap_or_else(|e| env::panic_str(&format!("whir config error: {e}")));

        let (_, query_vec) = decode_compact_linear_form(&args.compact_linear_form, cfg.witness_size)
            .unwrap_or_else(|e| env::panic_str(&format!("compact linear form decode failed: {e}")));
        let computed_lf_hash = hash_query_vector_with_keccak(&query_vec, near_keccak256);
        if computed_lf_hash != policy.linear_form_hash {
            env::panic_str(&format!(
                "linear_form_hash mismatch: expected {}, computed {}",
                hex::encode(policy.linear_form_hash),
                hex::encode(computed_lf_hash)
            ));
        }

        let is_new = !self.policies.contains_key(&vk_hash);
        self.policies.insert(
            vk_hash,
            StoredPolicy {
                policy_json_bytes: args.policy_json.into_bytes(),
                compact_lf_bytes: args.compact_linear_form.clone(),
                witness_size: cfg.witness_size as u32,
                zk: cfg.zk,
                linear_form_hash: policy.linear_form_hash,
                pinned_commitment_root: policy.pinned_commitment_root,
            },
        );
        if is_new {
            self.policy_count += 1;
        }

        serde_json::to_string(&RegisteredPolicySummary {
            vk_hash_hex: hex::encode(vk_hash),
            mode: if cfg.zk {
                "ZeroKnowledge".to_owned()
            } else {
                "Standard".to_owned()
            },
            witness_size: cfg.witness_size,
            pow_bits: cfg.pow_bits,
            starting_rate: cfg.starting_rate,
            pinned_commitment_root_hex: hex::encode(policy.pinned_commitment_root),
            linear_form_hash_hex: hex::encode(policy.linear_form_hash),
            compact_lf_bytes_len: args.compact_linear_form.len(),
            derived_config_audit: whir_cfg.audit_snapshot(),
        })
        .unwrap()
    }

    fn verify_internal(&self, args: &VerifyProofArgs) -> Result<VerifiedSlot01Receipt, String> {
        let stored = self
            .policies
            .get(&args.vk_hash)
            .ok_or_else(|| format!("unknown vk_hash: {}", hex::encode(args.vk_hash)))?;
        let policy_json: PolicyJson = serde_json::from_slice(&stored.policy_json_bytes)
            .map_err(|e| format!("corrupt stored policy: {e}"))?;
        let (policy, vk_hash) = policy_json
            .to_policy_with_keccak(near_keccak256)
            .map_err(|e| e.to_string())?;
        let witness_size = stored.witness_size as usize;

        let (compiled_form, computed_lf_hash) = if let Some(ref override_lf) = args.override_compact_lf
        {
            let (compiled, query_vec) =
                decode_compact_linear_form(override_lf, witness_size).map_err(|e| e.to_string())?;
            let h = hash_query_vector_with_keccak(&query_vec, near_keccak256);
            (compiled, h)
        } else {
            let compiled = decode_compact_linear_form_compiled_only(
                &stored.compact_lf_bytes,
                witness_size,
            )
            .map_err(|e| e.to_string())?;
            (compiled, stored.linear_form_hash)
        };

        let pi_json: PublicInputsJson = serde_json::from_str(&args.public_inputs_json)
            .map_err(|e| format!("invalid public_inputs_json: {e}"))?;
        let public_inputs = pi_json
            .to_public_inputs_with_keccak(vk_hash, near_keccak256)
            .map_err(|e| e.to_string())?;

        verify_slot01_compiled_with_keccak(
            &policy,
            &vk_hash,
            &compiled_form,
            &computed_lf_hash,
            &public_inputs,
            &args.proof_bytes,
            None,
            near_keccak256,
        )
        .map_err(|e| e.to_string())
    }

    pub fn verify_proof(&mut self, #[serializer(borsh)] args: VerifyProofArgs) -> String {
        let proof_hash = near_keccak256(&args.proof_bytes);
        if self.consumed_proofs.contains(&proof_hash) {
            env::panic_str(&format!(
                "proof replay rejected: proof_hash {} already verified",
                hex::encode(proof_hash)
            ));
        }

        let receipt = self
            .verify_internal(&args)
            .unwrap_or_else(|e| env::panic_str(&format!("WHIR verification rejected: {e}")));

        let receipt_json = serde_json::to_string(&receipt).unwrap();
        self.consumed_proofs.insert(proof_hash);
        self.verified_receipts
            .insert(proof_hash, receipt_json.as_bytes().to_vec());
        self.verified_count += 1;
        receipt_json
    }

    pub fn verify_proof_stateless(&mut self, #[serializer(borsh)] args: VerifyProofArgs) -> String {
        let receipt = self
            .verify_internal(&args)
            .unwrap_or_else(|e| env::panic_str(&format!("WHIR verification rejected: {e}")));
        serde_json::to_string(&receipt).unwrap()
    }

    pub fn get_verified_receipt(&self, proof_hash_hex: String) -> Option<String> {
        let raw = hex::decode(proof_hash_hex.trim()).ok()?;
        let key: [u8; 32] = raw.try_into().ok()?;
        let bytes = self.verified_receipts.get(&key)?;
        String::from_utf8(bytes.clone()).ok()
    }

    pub fn is_proof_consumed(&self, proof_hash_hex: String) -> bool {
        let Ok(raw) = hex::decode(proof_hash_hex.trim()) else {
            return false;
        };
        let Ok(key) = <[u8; 32]>::try_from(raw) else {
            return false;
        };
        self.consumed_proofs.contains(&key)
    }

    pub fn get_stats(&self) -> String {
        serde_json::to_string(&VerifierStats {
            policy_count: self.policy_count,
            verified_count: self.verified_count,
            storage_usage_bytes: env::storage_usage(),
            statement_scope: "slot01_linear_form_v1_and_tl_usdc_state_transition_spartan_whir_v1"
                .to_owned(),
        })
        .unwrap()
    }
}
