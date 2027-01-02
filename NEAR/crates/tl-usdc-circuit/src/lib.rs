//! `tl-usdc-circuit` — Bounded TradeLayer USDC State-Transition Machine, Poseidon-Goldilocks
//! R1CS Circuit (`TL-USDC-STF-V1`), and Transparent Spartan-over-Keccak-WHIR Verifier.
//!
//! Zero `unsafe`, zero `getrandom`, zero threading, `wasm32`-clean for direct compilation into
//! standalone `near_whir_verifier.wasm` and `near_tl_usdc_vault.wasm`.

#![forbid(unsafe_code)]
#![allow(clippy::manual_is_multiple_of, clippy::chunks_exact_to_as_chunks)]

pub mod poseidon;
mod poseidon_const;
pub mod r1cs;
pub mod spartan_whir;
pub mod state_machine;

pub use poseidon::PoseidonParams;
pub use r1cs::{
    compute_circuit_digest_and_metrics, CircuitMetrics, StreamingVerifierEval, WitnessSynthesizer,
    LOG_R1CS_PRIV_VARS, LOG_R1CS_ROWS, R1CS_NUM_PRIV_VARS, R1CS_NUM_ROWS,
    TL_USDC_STF_V1_CIRCUIT_DIGEST, TL_USDC_STF_V1_CIRCUIT_DIGEST_HEX,
};
pub use spartan_whir::{
    decode_tlw2_proof, derive_pinned_whir_config, encode_tlw2_proof, eval_deg2_at, eval_deg3_at,
    eq_eval, verify_tl_usdc_transition_native, verify_tl_usdc_transition_with_keccak,
    VerifiedTlUsdcTransitionReceipt, TLW2_MAGIC, TLW2_SESSION_TAG, TLW2_VERSION,
};
pub use state_machine::{
    apply_tl_usdc_transition_pure, bytes32_to_6_limbs, independent_replay_tl_usdc_transition,
    limbs6_to_bytes32, verify_tlnear02_btc_inclusion_with, Ed25519VerifyFn,
    IndependentReplayOutput, KeysMerkleTree, TlUsdcError, TlUsdcState, TlUsdcTransitionBatch,
    TlUsdcTransitionStatement, NUM_ACCOUNTS, NUM_PUBLIC_INPUTS, STATEMENT_KIND_TL_USDC_STF_V1,
    TLNEAR02_MAGIC, TL_USDC_PROPERTY_ID_DEFAULT,
};
