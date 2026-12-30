//! Verifier-only NTT evaluation domain (`next_order`, `generator`, `evaluation_points`).
//!
//! Fixes `worldfnd/whir` WASM portability issue #253: stores subgroup orders and divisor tables
//! as explicit `u64` (never `usize`), so 2-adicity `32` (`3 << 32` for `Field64`, `1 << 32` for
//! `Field64_3`) is bit-identical across `wasm32` (`usize::BITS == 32`) and `x86_64` (`usize::BITS == 64`).
//! Eliminates prover NTT/INTT, twiddle caches, `RwLock`, `TypeMap`, and `unsafe` transposes.

use ark_ff::FftField;

const PRIMES: [u64; 2] = [2, 3];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttDomain<F: FftField> {
    order: u64,
    divisors: Vec<u64>,
    omega_order: F,
}

impl<F: FftField> NttDomain<F> {
    /// Constructs the deterministic `u64`-width NTT domain directly from `FftField` constants.
    /// Produces the exact same subgroup generators and divisors on `wasm32` and `x86_64`.
    pub fn from_fft_field() -> Self {
        let (mut omega, mut order) = if let (Some(mut omega), Some(b), Some(k)) = (
            F::LARGE_SUBGROUP_ROOT_OF_UNITY,
            F::SMALL_SUBGROUP_BASE,
            F::SMALL_SUBGROUP_BASE_ADICITY,
        ) {
            let mut order: u64 = 1;
            let mut remaining = u64::from(b)
                .checked_pow(k)
                .expect("small subgroup order overflows u64");
            for p in PRIMES {
                while remaining % p == 0 {
                    order = order.checked_mul(p).expect("NTT order overflows u64");
                    remaining /= p;
                }
            }
            omega = omega.pow([remaining]);
            (omega, order)
        } else {
            (F::TWO_ADIC_ROOT_OF_UNITY, 1u64)
        };

        let twos = F::TWO_ADICITY.min(order.leading_zeros());
        for _ in 0..(F::TWO_ADICITY - twos) {
            omega.square_in_place();
        }
        order <<= twos;

        Self {
            order,
            divisors: divisors_u64(order, &PRIMES),
            omega_order: omega,
        }
    }

    pub fn order(&self) -> u64 {
        self.order
    }

    pub fn next_order(&self, size: usize) -> Option<usize> {
        let size_u64 = size as u64;
        let idx = match self.divisors.binary_search(&size_u64) {
            Ok(i) | Err(i) => i,
        };
        let d = *self.divisors.get(idx)?;
        usize::try_from(d).ok()
    }

    pub fn generator(&self, codeword_length: usize) -> Option<F> {
        let cw = u64::try_from(codeword_length).ok()?;
        if cw == 0 || self.order % cw != 0 {
            return None;
        }
        Some(self.omega_order.pow([self.order / cw]))
    }

    /// Computes exact Reed-Solomon coset-NTT evaluation points matching `worldfnd/whir`
    /// `NttEngine::evaluation_points` bit-for-bit across 32-bit and 64-bit targets.
    pub fn evaluation_points(
        &self,
        poly_length: usize,
        codeword_length: usize,
        indices: &[usize],
    ) -> Option<Vec<F>> {
        if poly_length > codeword_length || codeword_length == 0 {
            return None;
        }
        let generator = self.generator(codeword_length)?;

        let mut coset_size = self.next_order(poly_length)?;
        while codeword_length % coset_size != 0 {
            coset_size = self.next_order(coset_size.checked_add(1)?)?;
        }
        let num_cosets = codeword_length / coset_size;

        let mut result = Vec::with_capacity(indices.len());
        for &index in indices {
            if index >= codeword_length {
                return None;
            }
            let permuted = transpose_permute(index, num_cosets, coset_size);
            result.push(generator.pow([permuted as u64]));
        }
        Some(result)
    }
}

#[inline]
fn transpose_permute(index: usize, rows: usize, cols: usize) -> usize {
    let (row, col) = (index / cols, index % cols);
    row + col * rows
}

fn divisors_u64(n: u64, primes: &[u64]) -> Vec<u64> {
    let mut result = vec![1u64];
    let mut remaining = n;
    for &p in primes {
        let mut pk = 1u64;
        let existing = result.clone();
        while remaining % p == 0 {
            pk *= p;
            remaining /= p;
            result.extend(existing.iter().map(|&d| d * pk));
        }
    }
    assert_eq!(remaining, 1);
    result.sort_unstable();
    result
}

pub fn next_order<F: FftField>(size: usize) -> Option<usize> {
    NttDomain::<F>::from_fft_field().next_order(size)
}

pub fn evaluation_points<F: FftField>(
    poly_length: usize,
    codeword_length: usize,
    indices: &[usize],
) -> Option<Vec<F>> {
    NttDomain::<F>::from_fft_field().evaluation_points(poly_length, codeword_length, indices)
}
