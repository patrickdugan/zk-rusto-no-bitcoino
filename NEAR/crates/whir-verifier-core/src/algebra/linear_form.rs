//! Linear forms (`Covector`, `MultilinearExtension`, `UnivariateEvaluation`) and transcript encoding.

use std::any::Any;

use ark_ff::Field;

use crate::{
    algebra::{
        embedding::Embedding, eval_eq, mixed_dot, mixed_multilinear_extend,
        mixed_univariate_evaluate, multilinear_extend, scalar_mul_add,
    },
    transcript::{codecs::U64, Encoding},
    utils::zip_strict,
};

pub trait LinearForm<F: Field>: Encoding<Encoded = Vec<u8>> + Any + Send + Sync {
    fn size(&self) -> usize;

    fn is_succinct(&self) -> bool {
        false
    }

    fn mle_evaluate(&self, point: &[F]) -> F;

    fn accumulate(&self, accumulator: &mut [F], scalar: F);
}

pub trait Evaluate<M: Embedding>: LinearForm<M::Target> {
    fn evaluate(&self, embedding: &M, vector: &[M::Source]) -> M::Target;
}

pub fn encode_tag(out: &mut Vec<u8>, tag: &str) {
    out.extend_from_slice(&U64(tag.len() as u64).encode());
    out.extend_from_slice(tag.as_bytes());
}

pub fn encode_vector<F: Field>(out: &mut Vec<u8>, values: &[F]) {
    out.extend_from_slice(&U64(values.len() as u64).encode());
    out.reserve(values.first().map_or(0, F::compressed_size) * values.len());
    for value in values {
        value
            .serialize_compressed(&mut *out)
            .expect("writing to Vec cannot fail");
    }
}

/// Bit-width-independent `ceil(log2(n))` for `n >= 1` (0 when `n == 1`).
#[inline]
pub(crate) fn ceil_log2_u64(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    (u64::BITS - ((n as u64) - 1).leading_zeros()) as usize
}

pub(crate) fn evaluate_padded<F: Field>(form: &dyn LinearForm<F>, point: &[F]) -> F {
    if form.size() == 0 {
        return F::ZERO;
    }
    let dimensions = ceil_log2_u64(form.size());
    let (padding, point) = point.split_at(point.len() - dimensions);
    padding.iter().map(|&r| F::ONE - r).product::<F>() * form.mle_evaluate(point)
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Covector<F: Field> {
    pub vector: Vec<F>,
}

impl<F: Field> Covector<F> {
    pub const fn new(vector: Vec<F>) -> Self {
        Self { vector }
    }
}

impl<F: Field + Encoding> Encoding for Covector<F> {
    type Encoded = Vec<u8>;

    fn encode(&self) -> Self::Encoded {
        let mut out = Vec::new();
        encode_tag(&mut out, "whir/covector");
        encode_vector(&mut out, &self.vector);
        out
    }
}

impl<F: Field + Encoding> LinearForm<F> for Covector<F> {
    fn size(&self) -> usize {
        self.vector.len()
    }

    fn mle_evaluate(&self, point: &[F]) -> F {
        multilinear_extend(&self.vector, point)
    }

    fn accumulate(&self, accumulator: &mut [F], scalar: F) {
        scalar_mul_add(accumulator, scalar, &self.vector);
    }
}

impl<M: Embedding> Evaluate<M> for Covector<M::Target>
where
    M::Target: Encoding,
{
    fn evaluate(&self, embedding: &M, vector: &[M::Source]) -> M::Target {
        assert_eq!(self.vector.len(), vector.len());
        mixed_dot(embedding, &self.vector, vector)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct MultilinearExtension<F: Field> {
    pub point: Vec<F>,
}

impl<F: Field> MultilinearExtension<F> {
    pub const fn new(point: Vec<F>) -> Self {
        Self { point }
    }
}

impl<F: Field + Encoding> Encoding for MultilinearExtension<F> {
    type Encoded = Vec<u8>;

    fn encode(&self) -> Self::Encoded {
        let mut out = Vec::new();
        encode_tag(&mut out, "whir/multilinear-extension");
        encode_vector(&mut out, &self.point);
        out
    }
}

impl<F: Field + Encoding> LinearForm<F> for MultilinearExtension<F> {
    fn size(&self) -> usize {
        1usize
            .checked_shl(self.point.len() as u32)
            .expect("multilinear dimension exceeds target usize")
    }

    fn is_succinct(&self) -> bool {
        true
    }

    fn mle_evaluate(&self, point: &[F]) -> F {
        zip_strict(&self.point, point).fold(F::ONE, |acc, (&l, &r)| {
            acc * (l * r + (F::ONE - l) * (F::ONE - r))
        })
    }

    fn accumulate(&self, accumulator: &mut [F], scalar: F) {
        eval_eq(accumulator, &self.point, scalar);
    }
}

impl<M: Embedding> Evaluate<M> for MultilinearExtension<M::Target>
where
    M::Target: Encoding,
{
    fn evaluate(&self, embedding: &M, vector: &[M::Source]) -> M::Target {
        mixed_multilinear_extend(embedding, vector, &self.point)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct UnivariateEvaluation<F: Field> {
    pub size: usize,
    pub point: F,
}

impl<F: Field> UnivariateEvaluation<F> {
    pub const fn new(point: F, size: usize) -> Self {
        Self { size, point }
    }
}

impl<F: Field + Encoding> Encoding for UnivariateEvaluation<F> {
    type Encoded = Vec<u8>;

    fn encode(&self) -> Self::Encoded {
        let mut out = Vec::new();
        encode_tag(&mut out, "whir/univariate-evaluation");
        out.extend_from_slice(&U64(self.size as u64).encode());
        out.extend_from_slice(self.point.encode().as_ref());
        out
    }
}

impl<F: Field + Encoding> LinearForm<F> for UnivariateEvaluation<F> {
    fn size(&self) -> usize {
        self.size
    }

    fn is_succinct(&self) -> bool {
        true
    }

    fn mle_evaluate(&self, point: &[F]) -> F {
        if self.size == 0 {
            return F::ZERO;
        }
        let dimensions = ceil_log2_u64(self.size);
        assert!(point.len() >= dimensions);
        let (padding, point) = point.split_at(point.len() - dimensions);
        let truncated = !self.size.is_power_of_two();
        let mut bound = self.size;
        let mut x2i = self.point;
        let mut full = F::ONE;
        let mut prefix = F::ZERO;
        for &r in point.iter().rev() {
            let zero = F::ONE - r;
            let one = r * x2i;
            if truncated {
                prefix = if bound & 1 == 0 {
                    zero * prefix
                } else {
                    zero * full + one * prefix
                };
                bound >>= 1;
            }
            full *= zero + one;
            x2i.square_in_place();
        }
        let result = if truncated { prefix } else { full };
        padding
            .iter()
            .fold(result, |value, &r| value * (F::ONE - r))
    }

    fn accumulate(&self, accumulator: &mut [F], scalar: F) {
        assert_eq!(accumulator.len(), self.size);
        let mut power = scalar;
        for entry in accumulator {
            *entry += power;
            power *= self.point;
        }
    }
}

impl<M: Embedding> Evaluate<M> for UnivariateEvaluation<M::Target>
where
    M::Target: Encoding,
{
    fn evaluate(&self, embedding: &M, vector: &[M::Source]) -> M::Target {
        mixed_univariate_evaluate(embedding, vector, self.point)
    }
}
