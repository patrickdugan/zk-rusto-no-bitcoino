//! Verifier-only Merkle tree inclusion verification using pluggable Keccak-256 backend.

use std::{fmt, mem::swap};

use serde::{Deserialize, Serialize};
use zerocopy::IntoBytes;

use crate::{
    engines::EngineId,
    hash::{keccak_hash_many, Hash, Keccak256Fn},
    transcript::{DuplexSpongeInterface, VerificationResult, VerifierState},
    utils::zip_strict,
    verify,
};

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash, Default, Serialize, Deserialize)]
pub struct Config {
    pub num_leaves: usize,
    pub layers: Vec<LayerConfig>,
}

#[derive(
    Clone, PartialEq, Eq, PartialOrd, Ord, Copy, Debug, Hash, Default, Serialize, Deserialize,
)]
pub struct LayerConfig {
    pub hash_id: EngineId,
}

impl fmt::Display for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MerkleTree(num_leaves: {})", self.num_leaves)
    }
}

#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash, Default, Serialize, Deserialize,
)]
#[must_use]
pub struct Commitment {
    hash: Hash,
}

impl Commitment {
    pub const fn root_bytes(&self) -> [u8; 32] {
        self.hash.0
    }
}

impl Config {
    pub fn with_hash(hash_id: EngineId, num_leaves: usize) -> Self {
        Self {
            num_leaves,
            layers: vec![LayerConfig { hash_id }; layers_for_size(num_leaves)],
        }
    }

    pub fn receive_commitment<H>(
        &self,
        verifier_state: &mut VerifierState<H>,
    ) -> VerificationResult<Commitment>
    where
        H: DuplexSpongeInterface<U = u8>,
    {
        let hash = verifier_state.prover_message()?;
        Ok(Commitment { hash })
    }

    pub fn verify<H>(
        &self,
        verifier_state: &mut VerifierState<H>,
        commitment: &Commitment,
        indices: &[usize],
        leaf_hashes: &[Hash],
        keccak: Keccak256Fn,
    ) -> VerificationResult<()>
    where
        H: DuplexSpongeInterface<U = u8>,
    {
        verify!(indices.len() == leaf_hashes.len());
        verify!(indices.iter().all(|&i| i < self.num_leaves));
        if indices.is_empty() {
            return Ok(());
        }

        let mut layer = zip_strict(indices.iter().copied(), leaf_hashes.iter().copied())
            .collect::<Vec<(usize, Hash)>>();
        layer.sort_unstable_by_key(|(i, _)| *i);

        for i in 1..layer.len() {
            if layer[i - 1].0 == layer[i].0 {
                verify!(layer[i - 1].1 == layer[i].1);
            }
        }
        layer.dedup_by_key(|(i, _)| *i);

        let mut indices = layer.iter().map(|(i, _)| *i).collect::<Vec<_>>();
        let mut hashes = layer.iter().map(|(_, h)| *h).collect::<Vec<_>>();
        let mut next_indices = Vec::with_capacity(layer.len());
        let mut input_hashes = Vec::with_capacity(layer.len() * 2);
        let mut next_hashes = Vec::with_capacity(layer.len());

        for layer_cfg in self.layers.iter().rev() {
            next_indices.clear();
            input_hashes.clear();
            next_hashes.clear();

            let mut indices_iter = indices.iter().copied().peekable();
            let mut hashes_iter = hashes.iter().copied();
            loop {
                match (indices_iter.next(), indices_iter.peek()) {
                    (Some(a), Some(&b)) if b == a ^ 1 => {
                        input_hashes.push(hashes_iter.next().unwrap());
                        input_hashes.push(hashes_iter.next().unwrap());
                        next_indices.push(a >> 1);
                        indices_iter.next();
                    }
                    (Some(a), _) => {
                        let hash = verifier_state.prover_hint()?;
                        if a & 1 == 0 {
                            input_hashes.push(hashes_iter.next().unwrap());
                            input_hashes.push(hash);
                        } else {
                            input_hashes.push(hash);
                            input_hashes.push(hashes_iter.next().unwrap());
                        }
                        next_indices.push(a >> 1);
                    }
                    (None, _) => break,
                }
            }

            next_hashes.resize(input_hashes.len() / 2, Hash::default());
            keccak_hash_many(
                layer_cfg.hash_id,
                64,
                input_hashes.as_bytes(),
                &mut next_hashes,
                keccak,
            )?;
            swap(&mut indices, &mut next_indices);
            swap(&mut hashes, &mut next_hashes);
        }

        verify!(indices == [0]);
        verify!(hashes == [commitment.hash]);
        Ok(())
    }
}

pub const fn layers_for_size(size: usize) -> usize {
    if size <= 1 {
        0
    } else {
        (u64::BITS - ((size as u64) - 1).leading_zeros()) as usize
    }
}
