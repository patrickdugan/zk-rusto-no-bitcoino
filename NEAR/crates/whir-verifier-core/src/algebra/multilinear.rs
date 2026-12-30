//! Multilinear extensions and equality-polynomial weights (verifier-only, no rayon).

use ark_ff::{AdditiveGroup, Field};

use crate::algebra::embedding::{Embedding, Identity};

pub fn multilinear_extend<F: Field>(evals: &[F], point: &[F]) -> F {
    mixed_multilinear_extend(&Identity::<F>::new(), evals, point)
}

#[allow(clippy::too_many_lines)]
pub fn mixed_multilinear_extend<M: Embedding>(
    embedding: &M,
    evals: &[M::Source],
    point: &[M::Target],
) -> M::Target {
    #[inline]
    fn eval_exact<M: Embedding>(
        embedding: &M,
        evals: &[M::Source],
        point: &[M::Target],
    ) -> M::Target {
        debug_assert_eq!(evals.len(), 1usize << point.len());
        let mixed = |a, b, c| embedding.mixed_add(embedding.mixed_mul(c, b - a), a);

        match point {
            [] => embedding.map(evals[0]),
            [x] => mixed(evals[0], evals[1], *x),
            [x0, x1] => {
                let a0 = mixed(evals[0], evals[1], *x1);
                let a1 = mixed(evals[2], evals[3], *x1);
                a0 + (a1 - a0) * *x0
            }
            [x0, x1, x2] => {
                let a00 = mixed(evals[0], evals[1], *x2);
                let a01 = mixed(evals[2], evals[3], *x2);
                let a10 = mixed(evals[4], evals[5], *x2);
                let a11 = mixed(evals[6], evals[7], *x2);
                let a0 = a00 + (a01 - a00) * *x1;
                let a1 = a10 + (a11 - a10) * *x1;
                a0 + (a1 - a0) * *x0
            }
            [x0, x1, x2, x3] => {
                let a000 = mixed(evals[0], evals[1], *x3);
                let a001 = mixed(evals[2], evals[3], *x3);
                let a010 = mixed(evals[4], evals[5], *x3);
                let a011 = mixed(evals[6], evals[7], *x3);
                let a100 = mixed(evals[8], evals[9], *x3);
                let a101 = mixed(evals[10], evals[11], *x3);
                let a110 = mixed(evals[12], evals[13], *x3);
                let a111 = mixed(evals[14], evals[15], *x3);
                let a00 = a000 + (a001 - a000) * *x2;
                let a01 = a010 + (a011 - a010) * *x2;
                let a10 = a100 + (a101 - a100) * *x2;
                let a11 = a110 + (a111 - a110) * *x2;
                let a0 = a00 + (a01 - a00) * *x1;
                let a1 = a10 + (a11 - a10) * *x1;
                a0 + (a1 - a0) * *x0
            }
            [x, tail @ ..] => {
                let (f0, f1) = evals.split_at(evals.len() / 2);
                let f0 = eval_exact(embedding, f0, tail);
                let f1 = eval_exact(embedding, f1, tail);
                f0 + (f1 - f0) * *x
            }
        }
    }

    #[inline]
    fn eval_partial<M: Embedding>(
        embedding: &M,
        evals: &[M::Source],
        point: &[M::Target],
    ) -> M::Target {
        let size = 1usize << point.len();
        debug_assert!(evals.len() <= size);
        if evals.is_empty() {
            return M::Target::ZERO;
        }
        if evals.len() == size {
            return eval_exact(embedding, evals, point);
        }

        match point {
            [] => embedding.map(evals[0]),
            [x, tail @ ..] => {
                let half = size / 2;
                if evals.len() <= half {
                    let f0 = eval_partial(embedding, evals, tail);
                    return f0 * (M::Target::ONE - *x);
                }
                let (low, high) = evals.split_at(half);
                let f0 = eval_exact(embedding, low, tail);
                let f1 = eval_partial(embedding, high, tail);
                f0 + (f1 - f0) * *x
            }
        }
    }

    assert!(point.len() < usize::BITS as usize && evals.len() <= 1usize << point.len());
    eval_partial(embedding, evals, point)
}

pub fn eq_weights<F: Field>(point: &[F]) -> Vec<F> {
    assert!(point.len() < usize::BITS as usize);
    let mut result = vec![F::ZERO; 1usize << point.len()];
    eval_eq(&mut result, point, F::ONE);
    result
}

pub fn eval_eq<F: Field>(accumulator: &mut [F], point: &[F], scalar: F) {
    assert!(point.len() < usize::BITS as usize);
    assert_eq!(accumulator.len(), 1usize << point.len());
    if let [x0, xs @ ..] = point {
        let (acc_0, acc_1) = accumulator.split_at_mut(1usize << xs.len());
        let s1 = scalar * x0;
        let s0 = scalar - s1;
        eval_eq(acc_0, xs, s0);
        eval_eq(acc_1, xs, s1);
    } else {
        accumulator[0] += scalar;
    }
}
