//! Goldilocks `Field64` Poseidon permutation (`t = 12`, `rate = 8`, `capacity = 4`,
//! `alpha = 7`, `R_F = 8`, `R_P = 22`) for in-circuit 256-bit state roots and Merkle auth.
//!
//! - `capacity = 4 * 64 = 256 bits` -> 128-bit collision & preimage resistance.
//! - `gcd(7, 2^64 - 2^32) = 1` -> `x -> x^7` is a provable bijection over Goldilocks `Field64`.
//! - Round constants are derived deterministically via nothing-up-my-sleeve NIST `SHA3-256`.
//! - The `12 x 12` MDS matrix is the Cauchy matrix `M[i][j] = 1 / ((i + 1) + (j + 13))`
//!   over `Field64`, which is mathematically guaranteed MDS (all square minors non-zero).

use ark_ff::{AdditiveGroup, Field, PrimeField};
use sha3::{Digest, Sha3_256};
use whir_verifier_core::algebra::fields::{Field64, GOLDILOCKS_MODULUS};

pub const WIDTH: usize = 12;
pub const RATE: usize = 8;
pub const CAPACITY: usize = 4;
pub const FULL_ROUNDS: usize = 8;
pub const HALF_FULL_ROUNDS: usize = FULL_ROUNDS / 2;
pub const PARTIAL_ROUNDS: usize = 22;
pub const TOTAL_ROUNDS: usize = FULL_ROUNDS + PARTIAL_ROUNDS;

const RC_DOMAIN: &[u8] = b"TL_NEAR_WHIR02_POSEIDON12_RC_V1\0";

pub const DOMAIN_STATE_ROOT: u64 = 0x544c_5354_4154_4501; // "TLSTATE\x01"
pub const DOMAIN_PK_LEAF: u64 = 0x544c_504b_4c45_4146; // "TLPKLEAF"
pub const DOMAIN_MERKLE_NODE: u64 = 0x544c_4d52_4b4c_4e44; // "TLMRKLND"

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoseidonParams {
    pub round_constants: [[Field64; WIDTH]; TOTAL_ROUNDS],
    pub mds: [[Field64; WIDTH]; WIDTH],
}

impl PoseidonParams {
    /// Zero-hashing, zero-inversion constructor loading precomputed canonical Goldilocks constants.
    /// Verified bit-for-bit identical to [`Self::build`] in unit tests.
    pub fn precomputed() -> Self {
        use crate::poseidon_const::{POSEIDON_MDS_U64, POSEIDON_RC_U64};
        let mut round_constants = [[Field64::ZERO; WIDTH]; TOTAL_ROUNDS];
        for (r, row) in round_constants.iter_mut().enumerate() {
            for (c, cell) in row.iter_mut().enumerate() {
                *cell = Field64::new(POSEIDON_RC_U64[r][c]);
            }
        }
        let mut mds = [[Field64::ZERO; WIDTH]; WIDTH];
        for (i, row) in mds.iter_mut().enumerate() {
            for (j, cell) in row.iter_mut().enumerate() {
                *cell = Field64::new(POSEIDON_MDS_U64[i][j]);
            }
        }
        Self {
            round_constants,
            mds,
        }
    }

    pub fn build() -> Self {
        let mut round_constants = [[Field64::ZERO; WIDTH]; TOTAL_ROUNDS];
        for (r, row) in round_constants.iter_mut().enumerate() {
            for (c, cell) in row.iter_mut().enumerate() {
                let mut h = Sha3_256::new();
                h.update(RC_DOMAIN);
                h.update((r as u32).to_be_bytes());
                h.update((c as u32).to_be_bytes());
                let digest = h.finalize();
                let raw = u64::from_le_bytes(digest[0..8].try_into().unwrap());
                *cell = Field64::new(raw % GOLDILOCKS_MODULUS);
            }
        }

        // Provably-MDS 12x12 Cauchy matrix: M[i][j] = 1 / (x_i + y_j) with x_i = i+1, y_j = j+13
        let mut mds = [[Field64::ZERO; WIDTH]; WIDTH];
        for (i, row) in mds.iter_mut().enumerate() {
            let xi = Field64::new((i + 1) as u64);
            for (j, cell) in row.iter_mut().enumerate() {
                let yj = Field64::new((j + WIDTH + 1) as u64);
                *cell = (xi + yj)
                    .inverse()
                    .expect("Cauchy denominator x_i + y_j is non-zero in Goldilocks");
            }
        }

        Self {
            round_constants,
            mds,
        }
    }

    #[inline]
    pub fn sbox(x: Field64) -> Field64 {
        let x2 = x * x;
        let x4 = x2 * x2;
        let x6 = x4 * x2;
        x6 * x
    }

    pub fn permute(&self, state: &mut [Field64; WIDTH]) {
        for r in 0..TOTAL_ROUNDS {
            for (s, rc) in state.iter_mut().zip(&self.round_constants[r]) {
                *s += *rc;
            }
            let is_full = !(HALF_FULL_ROUNDS..HALF_FULL_ROUNDS + PARTIAL_ROUNDS).contains(&r);
            if is_full {
                for s in state.iter_mut() {
                    *s = Self::sbox(*s);
                }
            } else {
                state[0] = Self::sbox(state[0]);
            }
            let mut next = [Field64::ZERO; WIDTH];
            for (i, out) in next.iter_mut().enumerate() {
                let mut acc = Field64::ZERO;
                for (j, &s) in state.iter().enumerate() {
                    acc += self.mds[i][j] * s;
                }
                *out = acc;
            }
            *state = next;
        }
    }

    /// Fixed-length 1-permutation absorption of `8` elements with domain tag in `capacity[0]`.
    pub fn hash_8(&self, domain: u64, inputs: &[Field64; RATE]) -> [Field64; 4] {
        let mut state = [Field64::ZERO; WIDTH];
        state[..RATE].copy_from_slice(inputs);
        state[RATE] = Field64::new(domain);
        state[RATE + 1] = Field64::new(RATE as u64);
        self.permute(&mut state);
        [state[0], state[1], state[2], state[3]]
    }

    /// Fixed-length 2-permutation sponge absorption of `16` elements with domain tag in `capacity[0]`.
    pub fn hash_16(&self, domain: u64, inputs: &[Field64; 16]) -> [Field64; 4] {
        let mut state = [Field64::ZERO; WIDTH];
        state[..RATE].copy_from_slice(&inputs[0..RATE]);
        state[RATE] = Field64::new(domain);
        state[RATE + 1] = Field64::new(16u64);
        self.permute(&mut state);
        for i in 0..RATE {
            state[i] += inputs[RATE + i];
        }
        self.permute(&mut state);
        [state[0], state[1], state[2], state[3]]
    }

    pub fn hash_pk_leaf(&self, acct_idx: u64, pk_limbs: &[Field64; 6]) -> [Field64; 4] {
        let mut block = [Field64::ZERO; RATE];
        block[0] = Field64::new(acct_idx);
        block[1..7].copy_from_slice(pk_limbs);
        block[7] = Field64::ZERO;
        self.hash_8(DOMAIN_PK_LEAF, &block)
    }

    pub fn hash_merkle_node(&self, left: &[Field64; 4], right: &[Field64; 4]) -> [Field64; 4] {
        let mut block = [Field64::ZERO; RATE];
        block[0..4].copy_from_slice(left);
        block[4..8].copy_from_slice(right);
        self.hash_8(DOMAIN_MERKLE_NODE, &block)
    }
}

pub fn digest4_to_u64s(d: &[Field64; 4]) -> [u64; 4] {
    [
        d[0].into_bigint().0[0],
        d[1].into_bigint().0[0],
        d[2].into_bigint().0[0],
        d[3].into_bigint().0[0],
    ]
}

pub fn digest4_to_bytes32(d: &[Field64; 4]) -> [u8; 32] {
    let limbs = digest4_to_u64s(d);
    let mut out = [0u8; 32];
    for (i, limb) in limbs.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

pub fn bytes32_to_digest4(bytes: &[u8; 32]) -> Result<[Field64; 4], &'static str> {
    let mut out = [Field64::ZERO; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        let v = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
        if v >= GOLDILOCKS_MODULUS {
            return Err("non-canonical Goldilocks limb in 32-byte Poseidon root");
        }
        *slot = Field64::new(v);
    }
    Ok(out)
}
