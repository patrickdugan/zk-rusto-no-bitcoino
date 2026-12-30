//! Verifier-only code-switching IOR.

use std::{fmt, num::NonZeroUsize};

use ark_ff::{FftField, Field};
use serde::{Deserialize, Serialize};

use crate::{
    algebra::{
        dot,
        embedding::{Embedding, Identity},
        eq_weights, lift, mixed_dot,
    },
    hash::Keccak256Fn,
    protocols::{
        geometric_challenge::geometric_challenge,
        irs_commit::{Commitment as IrsCommitment, Config as IrsConfig},
        proof_of_work,
    },
    transcript::{
        Codec, DuplexSpongeInterface, ProverMessage, VerificationResult, VerifierMessage,
        VerifierState,
    },
    verify,
};

#[derive(Clone, PartialEq, Eq, Debug, Hash, Serialize, Deserialize)]
pub enum CodeSwitchMode {
    Standard,
    ZeroKnowledge { message_mask_length: NonZeroUsize },
}

#[must_use]
#[derive(Clone, PartialEq, Eq, Debug, Hash, Serialize)]
#[serde(bound = "")]
pub struct Config<'a, M: Embedding> {
    source: &'a IrsConfig<M>,
    target: &'a IrsConfig<Identity<M::Target>>,
    mode: CodeSwitchMode,
    out_domain_samples: usize,
    pow: proof_of_work::Config,
}

pub type Commitment = IrsCommitment;

#[must_use]
#[derive(Clone, Debug)]
pub struct CovectorUpdateParams<F: Field> {
    pub original_sl_coeff: F,
    pub ood_rlc_coeffs: Vec<F>,
    pub ood_eval_points: Vec<F>,
    pub in_domain_rlc_coeffs: Vec<F>,
    pub in_domain_eval_points: Vec<F>,
}

impl<'a, M: Embedding> Config<'a, M> {
    pub fn new(
        source_config: &'a IrsConfig<M>,
        target_config: &'a IrsConfig<Identity<M::Target>>,
        out_domain_samples: usize,
        mode: CodeSwitchMode,
        pow: proof_of_work::Config,
    ) -> Self {
        assert_eq!(source_config.num_vectors(), 1);
        assert_eq!(target_config.num_vectors(), 1);
        assert!(out_domain_samples > 0);
        assert_eq!(target_config.vector_size(), source_config.message_length());
        assert!(target_config.interleaving_depth().is_power_of_two());
        assert!(source_config.interleaving_depth().is_power_of_two());
        Self {
            source: source_config,
            target: target_config,
            mode,
            out_domain_samples,
            pow,
        }
    }

    pub const fn source(&self) -> &'a IrsConfig<M> {
        self.source
    }

    pub const fn target(&self) -> &'a IrsConfig<Identity<M::Target>> {
        self.target
    }

    pub const fn out_domain_samples(&self) -> usize {
        self.out_domain_samples
    }

    pub const fn pow(&self) -> proof_of_work::Config {
        self.pow
    }

    pub const fn is_zk(&self) -> bool {
        matches!(&self.mode, CodeSwitchMode::ZeroKnowledge { .. })
    }

    pub(crate) fn verify_for_implicit<H>(
        &self,
        verifier_state: &mut VerifierState<H>,
        sum: &mut M::Target,
        folding_randomness: &[M::Target],
        committed_source: &IrsConfig<M>,
        commitments: &[&IrsCommitment],
        keccak: Keccak256Fn,
    ) -> VerificationResult<(Commitment, CovectorUpdateParams<M::Target>)>
    where
        H: DuplexSpongeInterface<U = u8>,
        M::Target: Codec,
        M::Source: ProverMessage + FftField,
    {
        verify!(
            1usize.checked_shl(folding_randomness.len() as u32)
                == Some(self.source.interleaving_depth())
        );
        verify!(
            committed_source
                .interleaving_depth()
                .checked_mul(commitments.len())
                == Some(self.source.interleaving_depth())
        );
        let collapse_weights = eq_weights(folding_randomness);
        let target_commitment = self.target.receive_commitment(verifier_state)?;

        let ood_eval_points: Vec<M::Target> =
            verifier_state.verifier_message_vec(self.out_domain_samples);
        let ood_answers: Vec<M::Target> =
            verifier_state.prover_messages_vec(self.out_domain_samples)?;

        self.pow.verify(verifier_state, keccak)?;

        let source_evaluations = committed_source.verify(verifier_state, commitments, keccak)?;
        let collapsed_values: Vec<M::Target> = source_evaluations
            .matrix
            .chunks_exact(self.source.interleaving_depth())
            .map(|row| mixed_dot(self.source.embedding(), &collapse_weights, row))
            .collect();

        let num_ood = self.out_domain_samples;
        let num_in_domain = source_evaluations.points.len();
        let coeffs = geometric_challenge(verifier_state, 1 + num_ood + num_in_domain);
        let (&original_sl_coeff, all_rlc_coeffs) = coeffs.split_first().unwrap();
        let (ood_rlc_coeffs, in_domain_rlc_coeffs) = all_rlc_coeffs.split_at(num_ood);

        *sum = original_sl_coeff * *sum
            + dot(ood_rlc_coeffs, &ood_answers)
            + dot(in_domain_rlc_coeffs, &collapsed_values);

        let in_domain_eval_points = lift(self.source.embedding(), &source_evaluations.points);

        Ok((
            target_commitment,
            CovectorUpdateParams {
                original_sl_coeff,
                ood_rlc_coeffs: ood_rlc_coeffs.to_vec(),
                ood_eval_points,
                in_domain_rlc_coeffs: in_domain_rlc_coeffs.to_vec(),
                in_domain_eval_points,
            },
        ))
    }
}

impl<M: Embedding> fmt::Display for Config<'_, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CodeSwitch(source={}, target={}, ood={}, zk={})",
            self.source,
            self.target,
            self.out_domain_samples,
            self.is_zk(),
        )
    }
}
