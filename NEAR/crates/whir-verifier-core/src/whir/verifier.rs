//! Verifier-only WHIR top-level entry point (`verify_with_keccak` and `verify`).

use ark_ff::{FftField, Field, Zero};

use crate::{
    algebra::{
        embedding::{Embedding, Identity},
        linear_form::{evaluate_padded, LinearForm},
        multilinear_extend, univariate_evaluate,
    },
    hash::{native_keccak256, Keccak256Fn},
    protocols::{
        basecase::Opening,
        irs_commit::{Commitment as IrsCommitment, Config as IrsConfig},
    },
    transcript::{
        Codec, DuplexSpongeInterface, ProverMessage, VerificationError, VerificationResult,
        VerifierMessage, VerifierState,
    },
    utils::zip_strict,
    verify,
    whir::{
        commit::Commitment,
        params::ProtocolConfig,
        round::{reduce_verifier, VerifierRoundState},
    },
};

#[derive(Clone, Debug)]
pub struct FinalClaim<F: Field> {
    pub evaluation_point: Vec<F>,
    pub initial_claim_scale: F,
    pub linear_forms_contribution: F,
    pub rlc_coefficients: Vec<F>,
}

impl<M: Embedding + Default> ProtocolConfig<M>
where
    M::Source: FftField,
    M::Target: FftField,
{
    /// Verifies supplied linear evaluations against the received commitment using pure-Rust Keccak-256.
    pub fn verify<H>(
        &self,
        vs: &mut VerifierState<H>,
        commitment: Commitment<M::Target>,
        linear_forms: &[&dyn LinearForm<M::Target>],
        evaluations: &[M::Target],
    ) -> VerificationResult<FinalClaim<M::Target>>
    where
        M::Target: Codec,
        M::Source: ProverMessage,
        H: DuplexSpongeInterface<U = u8>,
    {
        self.verify_with_keccak(vs, commitment, linear_forms, evaluations, native_keccak256)
    }

    /// Verifies supplied linear evaluations against the received commitment using a caller-supplied
    /// Keccak-256 backend (e.g., `near_sdk::env::keccak256` on NEAR WASM).
    pub fn verify_with_keccak<H>(
        &self,
        vs: &mut VerifierState<H>,
        commitment: Commitment<M::Target>,
        linear_forms: &[&dyn LinearForm<M::Target>],
        evaluations: &[M::Target],
        keccak: Keccak256Fn,
    ) -> VerificationResult<FinalClaim<M::Target>>
    where
        M::Target: Codec,
        M::Source: ProverMessage,
        H: DuplexSpongeInterface<U = u8>,
    {
        let reduced = reduce_verifier(
            self,
            vs,
            commitment,
            linear_forms,
            evaluations,
            None,
            keccak,
        )?;
        self.verify_final_opening(vs, reduced, keccak)
    }

    fn verify_final_opening<H>(
        &self,
        vs: &mut VerifierState<H>,
        state: VerifierRoundState<'_, M::Target>,
        keccak: Keccak256Fn,
    ) -> VerificationResult<FinalClaim<M::Target>>
    where
        M::Target: Codec,
        H: DuplexSpongeInterface<U = u8>,
    {
        let basecase = self.basecase();
        let opening = if self.params().mode.is_zk() {
            let (message, mut sum) = self.receive_final_claim(vs, &state, keccak)?;
            let point = basecase
                .sumcheck()
                .verify(vs, &mut sum, keccak)?
                .round_challenges;
            let value = multilinear_extend(&message, &point);
            verify!(!value.is_zero());
            Opening {
                evaluation_points: point,
                linear_form_evaluation: sum / value,
            }
        } else {
            verify!(state.masks.is_none());
            basecase.verify(vs, &state.irs, state.sum, keccak)?
        };
        let forms = state.kernel.forms;
        let claim = state.kernel.finish(&opening, self.params().size);
        let form_mle_sum: M::Target = forms
            .iter()
            .zip(&claim.rlc_coefficients)
            .map(|(form, &g)| g * evaluate_padded(*form, &claim.evaluation_point))
            .sum();
        verify!(claim.initial_claim_scale * form_mle_sum == claim.linear_forms_contribution);
        Ok(claim)
    }

    fn receive_final_claim<H>(
        &self,
        vs: &mut VerifierState<H>,
        state: &VerifierRoundState<'_, M::Target>,
        keccak: Keccak256Fn,
    ) -> VerificationResult<(Vec<M::Target>, M::Target)>
    where
        M::Target: Codec,
        H: DuplexSpongeInterface<U = u8>,
    {
        let (Some(layout), Some(masks)) = (self.joint_masks(), state.masks.as_ref()) else {
            return Err(VerificationError);
        };
        let commit = self.final_commit();
        let witness_blind_commit = commit.receive_commitment(vs)?;
        let blind_sum: M::Target = vs.prover_message()?;
        let blind_binding: Vec<M::Target> = vs.prover_messages_vec(3)?;
        let lambda = vs.verifier_message::<M::Target>();
        let message = vs.prover_messages_vec(commit.vector_size())?;
        let mask_message = vs.prover_messages_vec(layout.commit.vector_size())?;
        verify_combination(
            commit,
            vs,
            &[&witness_blind_commit, &state.irs],
            &message,
            &[M::Target::ONE, lambda],
            keccak,
        )?;
        verify_combination(
            &layout.commit,
            vs,
            &[&masks.joint],
            &mask_message,
            &[lambda, M::Target::ONE],
            keccak,
        )?;
        for ((actual, &value), blind) in masks
            .binding
            .evaluate(layout, &mask_message)
            .into_iter()
            .zip(&masks.binding.values)
            .zip(blind_binding)
        {
            verify!(actual == blind + lambda * value);
        }
        let sum = blind_sum + lambda * state.sum - masks.claims.evaluate(&mask_message);
        Ok((message, sum))
    }
}

fn verify_combination<F, H>(
    config: &IrsConfig<Identity<F>>,
    vs: &mut VerifierState<H>,
    commitments: &[&IrsCommitment],
    message: &[F],
    weights: &[F],
    keccak: Keccak256Fn,
) -> VerificationResult<()>
where
    F: Field + Codec + FftField,
    H: DuplexSpongeInterface<U = u8>,
{
    verify!(config.interleaving_depth() == 1);
    verify!(config.num_messages() * commitments.len() == weights.len());
    verify!(config.mask_length() == 0);
    let evaluations = config.verify(vs, commitments, keccak)?;
    let values: Vec<F> = evaluations
        .points
        .iter()
        .map(|&point| univariate_evaluate(message, point))
        .collect();
    for (actual, expected) in zip_strict(values, evaluations.values(weights)) {
        verify!(actual == expected);
    }
    Ok(())
}
