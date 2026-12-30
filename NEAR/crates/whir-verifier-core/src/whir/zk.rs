//! Verifier-only zero-knowledge mask binding and carried linear mask functional.

use std::ops::Range;

use ark_ff::Field;

use crate::{
    algebra::{
        embedding::{Embedding, Frobenius, Identity},
        geometric_accumulate_prefixes,
        linear_form::{Covector, Evaluate},
        univariate_evaluate,
    },
    protocols::{
        code_switch::CovectorUpdateParams, irs_commit::Commitment as IrsCommitment,
        sumcheck::SumcheckOpening,
    },
    transcript::{
        Codec, DuplexSpongeInterface, Encoding, FromUniform, VerificationResult, VerifierMessage,
        VerifierState,
    },
    whir::params::{JointMaskConfig, WitnessMaskConfig},
};

pub(in crate::whir) struct VerifierMasks<F: Field> {
    pub(in crate::whir) joint: IrsCommitment,
    pub(in crate::whir) binding: MaskBinding<F>,
    pub(in crate::whir) claims: MaskClaims<F>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::whir) struct MaskBinding<F: Field> {
    points: [F; 2],
    pub(in crate::whir) values: [F; 3],
}

impl<F: Field + Encoding> MaskBinding<F> {
    pub(in crate::whir) fn evaluate(
        &self,
        config: &JointMaskConfig<F>,
        coefficients: &[F],
    ) -> [F; 3] {
        assert_eq!(coefficients.len(), config.commit.vector_size());
        [
            univariate_evaluate(coefficients, self.points[0]),
            membership_evaluate(config, coefficients, self.points[0]),
            membership_evaluate(config, coefficients, self.points[1]),
        ]
    }
}

pub(in crate::whir) fn receive_binding<F, H>(
    source_degree: u64,
    vs: &mut VerifierState<H>,
) -> VerificationResult<MaskBinding<F>>
where
    F: Field + Codec,
    H: DuplexSpongeInterface<U = u8>,
{
    let point = binding_challenge(vs);
    let evaluation = vs.prover_message()?;
    let membership = vs.prover_message()?;
    Ok(MaskBinding {
        points: [point, Frobenius::new(source_degree).map(point)],
        values: [
            evaluation,
            membership,
            Frobenius::new(source_degree).map(membership),
        ],
    })
}

fn binding_challenge<F, T>(transcript: &mut T) -> F
where
    F: Field + FromUniform,
    T: VerifierMessage,
{
    loop {
        let point: F = transcript.verifier_message();
        if !point.is_zero() {
            return point;
        }
    }
}

fn membership_evaluate<F: Field>(config: &JointMaskConfig<F>, coefficients: &[F], point: F) -> F {
    let initial = &coefficients[config.witness_masks[0].clone()];
    let blinder = &coefficients[config.basefield_blinder.clone()];
    univariate_evaluate(initial, point)
        + point.pow([initial.len() as u64]) * univariate_evaluate(blinder, point)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::whir) struct MaskClaims<F: Field> {
    pub(in crate::whir) covector: Covector<F>,
}

impl<F: Field + Encoding> MaskClaims<F> {
    pub(in crate::whir) fn new(joint_size: usize) -> Self {
        Self {
            covector: Covector::new(vec![F::ZERO; joint_size]),
        }
    }

    pub(in crate::whir) fn evaluate(&self, coefficients: &[F]) -> F {
        self.covector.evaluate(&Identity::new(), coefficients)
    }

    pub(in crate::whir) fn subtract_witness_mask(
        &mut self,
        range: Range<usize>,
        mask: WitnessMaskConfig,
        message_length: usize,
        mut kernel_at: impl FnMut(usize) -> F,
    ) {
        assert_eq!(
            range.len(),
            mask.num_polynomials * mask.coefficients_per_polynomial
        );
        assert!(mask.coefficients_per_polynomial <= message_length);
        for (polynomial, weights) in self.covector.vector[range]
            .chunks_exact_mut(mask.coefficients_per_polynomial)
            .enumerate()
        {
            for (coefficient, weight) in weights.iter_mut().enumerate() {
                *weight -= kernel_at(polynomial * message_length + coefficient);
            }
        }
    }

    pub(in crate::whir) fn fold_sumcheck(
        &mut self,
        range: Range<usize>,
        remaining_size: usize,
        opening: &SumcheckOpening<F>,
    ) {
        let rounds = opening.round_challenges.len();
        assert_eq!(range.len(), 2 * rounds + 1);
        let divisor = F::BasePrimeField::from(2).pow([rounds as u64]);
        let inverse = F::BasePrimeField::ONE / divisor;
        let scale = opening.mask_rlc.mul_by_base_prime_field(&inverse);
        for weight in &mut self.covector.vector {
            *weight *= scale;
        }
        let scale = F::BasePrimeField::from(remaining_size as u64);
        let weights = &mut self.covector.vector[range];
        weights[0] += F::from_base_prime_field(scale);
        for (pair, &challenge) in weights[1..]
            .chunks_exact_mut(2)
            .zip(&opening.round_challenges)
        {
            pair[0] += challenge.mul_by_base_prime_field(&scale);
            pair[1] += challenge.square().mul_by_base_prime_field(&scale);
        }
    }

    pub(in crate::whir) fn subtract_target_mask(
        &mut self,
        range: Range<usize>,
        mask: WitnessMaskConfig,
        message_length: usize,
        update: &CovectorUpdateParams<F>,
        kernel_at: impl FnMut(usize) -> F,
    ) {
        assert_eq!(update.ood_rlc_coeffs.len(), update.ood_eval_points.len());
        if !update.original_sl_coeff.is_one() {
            for weight in &mut self.covector.vector {
                *weight *= update.original_sl_coeff;
            }
        }
        self.subtract_witness_mask(range.clone(), mask, message_length, kernel_at);
        geometric_accumulate_prefixes(
            &mut self.covector.vector[range],
            &mut update.ood_rlc_coeffs.clone(),
            &update.ood_eval_points,
            mask.coefficients_per_polynomial,
            message_length,
        );
    }
}
