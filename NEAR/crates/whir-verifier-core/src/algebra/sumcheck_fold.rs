//! Verifier-only dense vector fold (used by `Kernel::dense` for non-succinct forms in ZK mode).

use ark_ff::Field;

use crate::algebra::scalar_mul;

pub fn fold<F: Field>(values: &mut Vec<F>, weight: F) {
    if values.len() <= 1 {
        return;
    }
    let half = values.len().next_power_of_two() >> 1;
    let (low, high) = values.split_at_mut(half);
    debug_assert!(low.len() >= high.len());
    let (low, tail) = low.split_at_mut(high.len());
    for (l, h) in low.iter_mut().zip(high) {
        *l += (*h - *l) * weight;
    }
    scalar_mul(tail, F::ONE - weight);
    values.truncate(half);
    values.shrink_to_fit();
}
