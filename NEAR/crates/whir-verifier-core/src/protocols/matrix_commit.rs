//! Verifier-only matrix row commitment verification using pluggable Keccak-256 backend.

use std::fmt;

use ark_ff::{Field, PrimeField};
use derive_where::derive_where;
use serde::{Deserialize, Serialize};
use zerocopy::IntoBytes;

use crate::{
    engines::EngineId,
    hash::{Hash, Keccak256Fn, KECCAK},
    protocols::merkle_tree,
    transcript::{DuplexSpongeInterface, VerificationResult, VerifierState},
    type_info::{Type, TypeInfo},
    verify,
};

pub trait Encodable {
    fn encoded_size() -> usize;
    fn encode_slice_into(values: &[Self], out: &mut Vec<u8>)
    where
        Self: Sized;
}

impl<F: Field> Encodable for F {
    fn encoded_size() -> usize {
        let base_bytes = (F::BasePrimeField::MODULUS_BIT_SIZE as usize).div_ceil(8);
        base_bytes * F::extension_degree() as usize
    }

    fn encode_slice_into(values: &[Self], out: &mut Vec<u8>) {
        #[cfg(not(target_endian = "little"))]
        compile_error!("This crate requires a little-endian target.");
        let base_bytes = (F::BasePrimeField::MODULUS_BIT_SIZE as usize).div_ceil(8);
        out.clear();
        for value in values {
            for coeff in value.to_base_prime_field_elements() {
                let bigint = coeff.into_bigint();
                let limbs = bigint.as_ref();
                let bytes = &limbs.as_bytes()[..base_bytes];
                out.extend_from_slice(bytes);
            }
        }
    }
}

#[derive_where(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
#[derive(Serialize, Deserialize)]
#[serde(bound = "T: TypeInfo")]
pub struct Config<T>
where
    T: TypeInfo + Encodable + Send + Sync,
{
    pub element_type: Type<T>,
    pub num_cols: usize,
    pub leaf_hash_id: EngineId,
    pub merkle_tree: merkle_tree::Config,
}

pub type Commitment = merkle_tree::Commitment;

impl<T: TypeInfo + Encodable + Send + Sync + Copy> Config<T> {
    pub fn with_hash(hash_id: EngineId, num_rows: usize, num_cols: usize) -> Self {
        Self {
            element_type: Type::new(),
            num_cols,
            leaf_hash_id: hash_id,
            merkle_tree: merkle_tree::Config::with_hash(hash_id, num_rows),
        }
    }

    pub const fn num_rows(&self) -> usize {
        self.merkle_tree.num_leaves
    }

    pub fn receive_commitment<H>(
        &self,
        verifier_state: &mut VerifierState<H>,
    ) -> VerificationResult<Commitment>
    where
        H: DuplexSpongeInterface<U = u8>,
    {
        self.merkle_tree.receive_commitment(verifier_state)
    }

    pub fn verify<H>(
        &self,
        verifier_state: &mut VerifierState<H>,
        commitment: &Commitment,
        indices: &[usize],
        matrix: &[T],
        keccak: Keccak256Fn,
    ) -> VerificationResult<()>
    where
        H: DuplexSpongeInterface<U = u8>,
    {
        let expected_len = self
            .num_cols
            .checked_mul(indices.len())
            .ok_or(crate::transcript::VerificationError)?;
        verify!(matrix.len() == expected_len);
        verify!(self.leaf_hash_id == KECCAK);

        let message_size = T::encoded_size()
            .checked_mul(self.num_cols)
            .ok_or(crate::transcript::VerificationError)?;

        let mut leaf_hashes = Vec::with_capacity(indices.len());
        if message_size == 0 {
            let empty_hash = Hash(keccak(&[]));
            leaf_hashes.resize(indices.len(), empty_hash);
        } else {
            let mut row_buf = Vec::with_capacity(message_size);
            for row in matrix.chunks_exact(self.num_cols) {
                T::encode_slice_into(row, &mut row_buf);
                leaf_hashes.push(Hash(keccak(&row_buf)));
            }
        }

        self.merkle_tree
            .verify(verifier_state, commitment, indices, &leaf_hashes, keccak)
    }
}

impl<T: TypeInfo + Encodable + Send + Sync + Copy> fmt::Display for Config<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MatrixCommit({} x {})", self.num_rows(), self.num_cols)
    }
}
