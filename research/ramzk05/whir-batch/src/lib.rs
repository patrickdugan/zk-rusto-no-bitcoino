#![forbid(unsafe_code)]
//! RAMZK-05 batched Bitcoin payment inclusion proofs (Full-ZK CPU, Transparent SPARK CPU/GPU,
//! GPU Hiding-WHIR PCS probe) and field-native KoalaBear ZetaProofs (`direct`, `field`, `crt`).

pub mod bitcoin_tx;
pub mod builder;
#[cfg(feature = "gpu")]
pub mod gpu_hiding_probe;
pub mod payment_batch;
pub mod whir_runner;
pub mod zeta_koalabear;
