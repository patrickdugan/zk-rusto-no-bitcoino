//! Verifier's implicit kernel: input forms, fold challenges, and geometric query terms.

use std::any::Any;

use ark_ff::Field;

use crate::{
    algebra::{
        eq_weights, geometric_accumulate_prefixes,
        linear_form::{evaluate_padded, LinearForm, MultilinearExtension, UnivariateEvaluation},
        scalar_mul_add,
        sumcheck_fold::fold,
    },
    protocols::{basecase::Opening, code_switch::CovectorUpdateParams, sumcheck::SumcheckOpening},
    transcript::Encoding,
    whir::{params::WitnessMaskConfig, FinalClaim},
};

pub(super) struct Kernel<'a, F: Field> {
    pub(super) forms: &'a [&'a dyn LinearForm<F>],
    pub(super) claim_weights: Vec<F>,
    pub(super) challenges: Vec<F>,
    pub(super) initial_scale: F,
    pub(super) size: usize,
    terms: Vec<KernelTerm<F>>,
    dense: Option<Vec<F>>,
}

struct KernelTerm<F: Field> {
    form: UnivariateEvaluation<F>,
    weight: F,
    folded_multiplier: F,
    folded_through: usize,
    challenge_offset: usize,
}

impl<'a, F: Field> Kernel<'a, F> {
    pub(super) fn new(
        forms: &'a [&'a dyn LinearForm<F>],
        claim_weights: Vec<F>,
        size: usize,
    ) -> Self {
        Self {
            forms,
            claim_weights,
            challenges: Vec::new(),
            initial_scale: F::ONE,
            size,
            terms: Vec::new(),
            dense: None,
        }
    }
}

impl<F: Field + Encoding> Kernel<'_, F> {
    fn accumulate_multilinear_mask(
        &self,
        form: &MultilinearExtension<F>,
        mask: WitnessMaskConfig,
        scalar: F,
        coefficients: &mut [F],
    ) {
        let dimensions = self.challenges.len() + self.size.trailing_zeros() as usize;
        let mut point = vec![F::ZERO; dimensions - form.point.len()];
        point.extend_from_slice(&form.point);
        let (folded, remaining) = point.split_at(self.challenges.len());
        let scalar =
            scalar * MultilinearExtension::new(folded.to_vec()).mle_evaluate(&self.challenges);
        let (polynomial, message) =
            remaining.split_at(mask.num_polynomials.trailing_zeros() as usize);
        let prefix_dimensions = mask.coefficients_per_polynomial.next_power_of_two().ilog2();
        let (zero_prefix, varying) = message.split_at(message.len() - prefix_dimensions as usize);
        let scalar = zero_prefix
            .iter()
            .fold(scalar, |weight, &r| weight * (F::ONE - r));
        let prefix = eq_weights(varying);
        let polynomial_weights = eq_weights(polynomial);
        for (chunk, weight) in coefficients
            .chunks_exact_mut(mask.coefficients_per_polynomial)
            .zip(polynomial_weights)
        {
            scalar_mul_add(chunk, scalar * weight, &prefix[..chunk.len()]);
        }
    }

    fn initial_mask_coefficients(&mut self, mask: WitnessMaskConfig) -> Vec<F> {
        let message_length = self.size / mask.num_polynomials;
        let dimensions = self.size.trailing_zeros() as usize;
        let mut point = self.challenges.clone();
        point.resize(point.len() + dimensions, F::ZERO);
        let mut coefficients =
            vec![F::ZERO; mask.num_polynomials * mask.coefficients_per_polynomial];
        let build_dense = self.dense.is_none() && self.challenges.is_empty();
        for (&form, &weight) in self.forms.iter().zip(&self.claim_weights) {
            let scalar = self.initial_scale * weight;
            if let Some(form) = (form as &dyn Any).downcast_ref::<MultilinearExtension<F>>() {
                self.accumulate_multilinear_mask(form, mask, scalar, &mut coefficients);
                continue;
            }
            if !form.is_succinct() {
                if build_dense {
                    let dense = self.dense.get_or_insert_with(|| vec![F::ZERO; self.size]);
                    form.accumulate(&mut dense[..form.size()], weight);
                }
                if self.dense.is_some() {
                    continue;
                }
            }
            for (polynomial, chunk) in coefficients
                .chunks_exact_mut(mask.coefficients_per_polynomial)
                .enumerate()
            {
                for (coefficient, value) in chunk.iter_mut().enumerate() {
                    let index = polynomial * message_length + coefficient;
                    for (bit, coordinate) in
                        point[self.challenges.len()..].iter_mut().rev().enumerate()
                    {
                        *coordinate = F::from(((index >> bit) & 1) as u64);
                    }
                    *value += scalar * evaluate_padded(form, &point);
                }
            }
        }
        if let Some(dense) = &self.dense {
            for (polynomial, chunk) in coefficients
                .chunks_exact_mut(mask.coefficients_per_polynomial)
                .enumerate()
            {
                let start = polynomial * message_length;
                scalar_mul_add(
                    chunk,
                    self.initial_scale,
                    &dense[start..start + chunk.len()],
                );
            }
        }
        coefficients
    }

    pub(super) fn mask_coefficients(&mut self, mask: WitnessMaskConfig) -> Vec<F> {
        assert_eq!(self.size % mask.num_polynomials, 0);
        let message_length = self.size / mask.num_polynomials;
        assert!(mask.coefficients_per_polynomial <= message_length);
        let mut coefficients = self.initial_mask_coefficients(mask);
        for term in &mut self.terms {
            let challenges = &self.challenges[term.folded_through..];
            if challenges.is_empty() {
                continue;
            }
            let mut power = term.form.point.pow([self.size as u64]);
            for &challenge in challenges.iter().rev() {
                term.folded_multiplier *= F::ONE - challenge + power * challenge;
                power.square_in_place();
            }
            term.folded_through = self.challenges.len();
        }
        let points: Vec<_> = self.terms.iter().map(|term| term.form.point).collect();
        let mut scalars: Vec<_> = self
            .terms
            .iter()
            .map(|term| term.weight * term.folded_multiplier)
            .collect();
        geometric_accumulate_prefixes(
            &mut coefficients,
            &mut scalars,
            &points,
            mask.coefficients_per_polynomial,
            message_length,
        );
        coefficients
    }

    fn query_contribution(&self, point: &[F]) -> F {
        self.terms
            .iter()
            .map(|term| term.weight * term.form.mle_evaluate(&point[term.challenge_offset..]))
            .sum()
    }

    pub(super) fn finish(self, opening: &Opening<F>, original_size: usize) -> FinalClaim<F> {
        let point: Vec<_> = self
            .challenges
            .iter()
            .chain(&opening.evaluation_points)
            .copied()
            .collect();
        let contribution = opening.linear_form_evaluation - self.query_contribution(&point);
        let dimensions = original_size.trailing_zeros() as usize;
        let (padding, evaluation_point) = point.split_at(point.len() - dimensions);
        FinalClaim {
            evaluation_point: evaluation_point.to_vec(),
            initial_claim_scale: self.initial_scale
                * padding.iter().map(|&r| F::ONE - r).product::<F>(),
            linear_forms_contribution: contribution,
            rlc_coefficients: self.claim_weights,
        }
    }

    fn scale(&mut self, scalar: F) {
        self.initial_scale *= scalar;
        for term in &mut self.terms {
            term.weight *= scalar;
        }
    }

    pub(super) fn fold(&mut self, opening: &SumcheckOpening<F>) {
        self.scale(opening.mask_rlc);
        self.challenges.extend_from_slice(&opening.round_challenges);
        self.size >>= opening.round_challenges.len();
        if let Some(dense) = &mut self.dense {
            for &challenge in &opening.round_challenges {
                fold(dense, challenge);
            }
        }
    }

    pub(super) fn aggregate(&mut self, update: &CovectorUpdateParams<F>) {
        self.scale(update.original_sl_coeff);
        for (&weight, &point) in update
            .ood_rlc_coeffs
            .iter()
            .zip(&update.ood_eval_points)
            .chain(
                update
                    .in_domain_rlc_coeffs
                    .iter()
                    .zip(&update.in_domain_eval_points),
            )
        {
            self.terms.push(KernelTerm {
                form: UnivariateEvaluation::new(point, self.size),
                weight,
                folded_multiplier: F::ONE,
                folded_through: self.challenges.len(),
                challenge_offset: self.challenges.len(),
            });
        }
    }
}
