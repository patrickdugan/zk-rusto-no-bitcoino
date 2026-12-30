//! Verifier-only Keccak-WHIR library extracted from `worldfnd/whir` @ `933192ec2f24bff41a6fd7712e367e98137c324a`.
//!
//! Eliminates prover, CLI, native threading (`rayon`, `Mutex`/`RwLock`), BLAKE3/C build scripts,
//! and OS RNG (`getrandom` / `PrivateRng`) dependencies. Audits and fixes `wasm32` integer-width
//! assumptions (upstream issue #253: `u64` NTT subgroup orders, checked shifts, `Goldilocks`
//! `wasm32` direct reduction and manual widening multiply/square) while preserving bit-for-bit
//! transcript (`DomainSeparator` + `spongefish` `TurboShake128`) and CBOR serialization compatibility.
//!
//! Supports pluggable `Keccak256Fn` so native Rust uses `sha3::Keccak256` and NEAR WASM contracts
//! call the bit-for-bit equivalent `near_sdk::env::keccak256` host precompile.

#![forbid(unsafe_code)]
#![allow(clippy::manual_is_multiple_of, clippy::chunks_exact_to_as_chunks)]

pub mod algebra;
pub mod ark_serde;
pub mod bits;
pub mod decoding;
pub mod engines;
pub mod hash;
pub mod protocols;
pub mod transcript;
pub mod type_info;
pub mod utils;
pub mod whir;

pub use decoding::DecodingRegime;
pub use hash::{native_keccak256, Keccak256Fn, KECCAK};
pub use whir::{
    params::{DeriveError, KneeWeight, Mode, Params, ProtocolConfig, ProtocolSpec, RateSchedule},
    Commitment, FinalClaim,
};
