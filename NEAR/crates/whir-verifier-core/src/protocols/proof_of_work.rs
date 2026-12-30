//! Proof-of-work verification using pluggable Keccak-256 backend.

use core::slice;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    bits::Bits,
    engines::EngineId,
    hash::{keccak_hash_many, Hash, Keccak256Fn, KECCAK},
    transcript::{
        codecs::U64, DuplexSpongeInterface, VerificationResult, VerifierMessage, VerifierState,
    },
    verify,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Config {
    pub hash_id: EngineId,
    pub threshold: u64,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum PowError {
    #[error("required {required} bits exceeds the {max} grind cap")]
    GapExceedsGrindCap { required: Bits, max: Bits },
}

pub const MAX_DIFFICULTY: f64 = 60.0;

pub fn threshold(difficulty: Bits) -> u64 {
    assert!((0.0..=MAX_DIFFICULTY).contains(&difficulty.into()));
    let threshold = (64.0 - f64::from(difficulty)).exp2().ceil();
    #[allow(clippy::cast_sign_loss)]
    if threshold >= u64::MAX as f64 {
        u64::MAX
    } else {
        threshold as u64
    }
}

pub fn difficulty(threshold: u64) -> Bits {
    Bits::from(64.0 - (threshold as f64).log2())
}

impl Config {
    pub const fn none() -> Self {
        Self {
            hash_id: KECCAK,
            threshold: u64::MAX,
        }
    }

    pub fn difficulty(&self) -> Bits {
        difficulty(self.threshold)
    }

    pub fn grind_to(
        target: Bits,
        analytic_error: Bits,
        hash_id: EngineId,
    ) -> Result<Self, PowError> {
        let gap = (f64::from(target) - f64::from(analytic_error)).max(0.0);
        if gap > MAX_DIFFICULTY {
            return Err(PowError::GapExceedsGrindCap {
                required: Bits::new(gap),
                max: Bits::new(MAX_DIFFICULTY),
            });
        }
        Ok(Self {
            hash_id,
            threshold: threshold(Bits::new(gap)),
        })
    }

    pub fn verify<H>(
        &self,
        verifier_state: &mut VerifierState<H>,
        keccak: Keccak256Fn,
    ) -> VerificationResult<()>
    where
        H: DuplexSpongeInterface<U = u8>,
    {
        if self.threshold == u64::MAX {
            return Ok(());
        }
        verify!(self.hash_id == KECCAK);
        let challenge: [u8; 32] = verifier_state.verifier_message();
        let nonce: U64 = verifier_state.prover_message()?;

        let mut input = [0u8; 64];
        input[..32].copy_from_slice(&challenge);
        input[32..40].copy_from_slice(&nonce.0.to_le_bytes());
        let mut output = Hash::default();
        keccak_hash_many(self.hash_id, 64, &input, slice::from_mut(&mut output), keccak)?;
        let value = u64::from_le_bytes(output.0[..8].try_into().unwrap());
        verify!(value < self.threshold);
        Ok(())
    }
}
