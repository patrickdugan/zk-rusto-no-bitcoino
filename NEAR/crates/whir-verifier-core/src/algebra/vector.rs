//! Verifier-only dense vector arithmetic (no RNG, no rayon).

use ark_ff::{AdditiveGroup, Field};

use super::embedding::{self, Embedding};

pub fn geometric_sequence<F: Field>(current: F, base: F, length: usize) -> Vec<F> {
    let mut result = Vec::with_capacity(length);
    let mut current = current;
    for _ in 0..length {
        result.push(current);
        current *= base;
    }
    result
}

pub fn dot<F: Field>(a: &[F], b: &[F]) -> F {
    mixed_dot(&embedding::Identity::new(), a, b)
}

pub fn lift<M: Embedding>(embedding: &M, source: &[M::Source]) -> Vec<M::Target> {
    source.iter().map(|c| embedding.map(*c)).collect()
}

pub fn scalar_mul<F: Field>(vector: &mut [F], weight: F) {
    for value in vector.iter_mut() {
        *value *= weight;
    }
}

pub fn scalar_mul_add<F: Field>(accumulator: &mut [F], weight: F, vector: &[F]) {
    mixed_scalar_mul_add(
        &embedding::Identity::<F>::new(),
        accumulator,
        weight,
        vector,
    );
}

pub fn mixed_scalar_mul_add<M: Embedding>(
    embedding: &M,
    accumulator: &mut [M::Target],
    weight: M::Target,
    vector: &[M::Source],
) {
    assert_eq!(accumulator.len(), vector.len());
    for (acc, value) in accumulator.iter_mut().zip(vector) {
        *acc += embedding.mixed_mul(weight, *value);
    }
}

pub fn univariate_evaluate<F: Field>(coefficients: &[F], point: F) -> F {
    mixed_univariate_evaluate(&embedding::Identity::new(), coefficients, point)
}

pub fn mixed_univariate_evaluate<M: Embedding>(
    embedding: &M,
    coefficients: &[M::Source],
    point: M::Target,
) -> M::Target {
    let Some(mut acc) = coefficients.last().map(|c| embedding.map(*c)) else {
        return M::Target::ZERO;
    };
    for &c in coefficients.iter().rev().skip(1) {
        acc *= point;
        acc = embedding.mixed_add(acc, c);
    }
    acc
}

pub fn mixed_dot<F: Field, G: Field>(
    embedding: &impl Embedding<Source = F, Target = G>,
    a: &[G],
    b: &[F],
) -> G {
    assert_eq!(a.len(), b.len());
    a.iter()
        .zip(b)
        .map(|(a, b)| embedding.mixed_mul(*a, *b))
        .sum()
}

pub fn geometric_accumulate_prefixes<F: Field>(
    accumulator: &mut [F],
    scalars: &mut [F],
    points: &[F],
    prefix_length: usize,
    message_length: usize,
) {
    assert!(prefix_length > 0 && prefix_length <= message_length);
    assert_eq!(accumulator.len() % prefix_length, 0);
    assert_eq!(scalars.len(), points.len());
    let strides: Vec<_> = points
        .iter()
        .map(|&point| point.pow([message_length as u64]))
        .collect();
    let mut accumulation = GeometricAccumulator::new(points);
    for prefix in accumulator.chunks_exact_mut(prefix_length) {
        accumulation.accumulate(prefix, scalars);
        for (scalar, stride) in scalars.iter_mut().zip(&strides) {
            *scalar *= stride;
        }
    }
}

struct GeometricAccumulator<F: Field> {
    order: Vec<usize>,
    base: Vec<F::BasePrimeField>,
    extension: Vec<F>,
    scratch: Vec<F>,
}

impl<F: Field> GeometricAccumulator<F> {
    fn new(points: &[F]) -> Self {
        let one: Vec<_> = F::ONE.to_base_prime_field_elements().collect();
        let k = one
            .iter()
            .position(|&c| c != F::BasePrimeField::ZERO)
            .expect("one is nonzero");
        let scale = (one[k] != F::BasePrimeField::ONE)
            .then(|| one[k].inverse().expect("coordinate is nonzero"));
        let mut base = Vec::new();
        let mut base_order = Vec::new();
        let mut extension = Vec::new();
        let mut extension_order = Vec::new();
        for (index, &point) in points.iter().enumerate() {
            let coordinate = point
                .to_base_prime_field_elements()
                .nth(k)
                .expect("field has a coordinate");
            let candidate = scale.map_or(coordinate, |scale| coordinate * scale);
            if F::from_base_prime_field(candidate) == point {
                base.push(candidate);
                base_order.push(index);
            } else {
                extension.push(point);
                extension_order.push(index);
            }
        }
        base_order.extend(extension_order);
        Self {
            order: base_order,
            base,
            extension,
            scratch: vec![F::ZERO; points.len()],
        }
    }

    fn accumulate(&mut self, accumulator: &mut [F], scalars: &[F]) {
        for (scratch, &index) in self.scratch.iter_mut().zip(&self.order) {
            *scratch = scalars[index];
        }
        if self.scratch.is_empty() {
            return;
        }
        let (base_scalars, extension_scalars) = self.scratch.split_at_mut(self.base.len());
        for entry in accumulator {
            for (scalar, point) in base_scalars.iter_mut().zip(&self.base) {
                *entry += *scalar;
                *scalar = scalar.mul_by_base_prime_field(point);
            }
            for (scalar, point) in extension_scalars.iter_mut().zip(&self.extension) {
                *entry += *scalar;
                *scalar *= *point;
            }
        }
    }
}
