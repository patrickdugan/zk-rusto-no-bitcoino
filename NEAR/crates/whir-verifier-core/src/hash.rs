//! Keccak-256 hash engine and pluggable host backend (`sha3::Keccak256` on native,
//! `near_sdk::env::keccak256` on NEAR WASM).

use core::fmt;

use hex_literal::hex;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use spongefish::NargReader;
use static_assertions::assert_impl_all;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    engines::EngineId,
    transcript::{Encoding, FromNarg, ProverMessage, VerificationError, VerificationResult},
    utils::zip_strict,
};

/// Canonical `worldfnd/whir` Keccak-256 engine identifier:
/// `Sha3_256(b"whir::hash" || b"keccak")`.
pub const KECCAK: EngineId = EngineId::new(hex!(
    "ddd248964e320312a66775aee8e16c88c927734be59aca09b7af6deb0ad00e8c"
));

/// Pluggable Keccak-256 function pointer.
/// Native callers pass [`native_keccak256`]; NEAR WASM contracts pass a thin wrapper around
/// `near_sdk::env::keccak256`, which is bit-for-bit identical to Ethereum/Keccak-256.
pub type Keccak256Fn = fn(&[u8]) -> [u8; 32];

/// Pure-Rust Keccak-256 implementation (`sha3::Keccak256`).
pub fn native_keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Default,
    Serialize,
    Deserialize,
    KnownLayout,
    Immutable,
    Unaligned,
    FromBytes,
    IntoBytes,
)]
#[repr(transparent)]
pub struct Hash(pub [u8; 32]);

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl Encoding for Hash {
    type Encoded = [u8; 32];

    fn encode(&self) -> Self::Encoded {
        self.0
    }
}

impl FromNarg for Hash {
    fn from_narg(reader: &NargReader<'_>) -> VerificationResult<Self> {
        reader.take_array().map(Self)
    }
}

assert_impl_all!(Hash: ProverMessage);

/// Hashes `output.len()` concatenated fixed-size `size`-byte messages using `keccak`,
/// enforcing that `hash_id == KECCAK`.
pub fn keccak_hash_many(
    hash_id: EngineId,
    size: usize,
    input: &[u8],
    output: &mut [Hash],
    keccak: Keccak256Fn,
) -> VerificationResult<()> {
    if hash_id != KECCAK {
        return Err(VerificationError);
    }
    let expected_len = size.checked_mul(output.len()).ok_or(VerificationError)?;
    if input.len() != expected_len {
        return Err(VerificationError);
    }
    if size == 0 {
        let empty = Hash(keccak(&[]));
        output.fill(empty);
    } else {
        for (chunk, out) in zip_strict(input.chunks_exact(size), output.iter_mut()) {
            *out = Hash(keccak(chunk));
        }
    }
    Ok(())
}
