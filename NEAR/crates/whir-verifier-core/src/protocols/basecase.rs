//! Verifier-only basecase non-succinct linear opening.

use ark_ff::{FftField, Field};
use serde::{Deserialize, Serialize};

use crate::{
    algebra::{embedding::Identity, multilinear_extend, univariate_evaluate},
    hash::Keccak256Fn,
    protocols::{irs_commit, proof_of_work, sumcheck},
    transcript::{
        Codec, DuplexSpongeInterface, VerificationResult, VerifierMessage, VerifierState,
    },
    utils::zip_strict,
    verify,
};

#[must_use]
pub struct Opening<F: Field> {
    pub evaluation_points: Vec<F>,
    pub linear_form_evaluation: F,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BasecaseMode {
    Standard,
    ZeroKnowledge,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(bound = "")]
pub struct Config<'a, F: Field> {
    commit: &'a irs_commit::Config<Identity<F>>,
    sumcheck: sumcheck::Config<F>,
    mode: BasecaseMode,
    pow: proof_of_work::Config,
}

impl<'a, F: Field> Config<'a, F> {
    pub const fn new(
        commit: &'a irs_commit::Config<Identity<F>>,
        sumcheck: sumcheck::Config<F>,
        mode: BasecaseMode,
        pow: proof_of_work::Config,
    ) -> Self {
        Self {
            commit,
            sumcheck,
            mode,
            pow,
        }
    }

    pub const fn commit(&self) -> &'a irs_commit::Config<Identity<F>> {
        self.commit
    }

    pub const fn sumcheck(&self) -> &sumcheck::Config<F> {
        &self.sumcheck
    }

    pub const fn pow(&self) -> proof_of_work::Config {
        self.pow
    }

    pub const fn size(&self) -> usize {
        self.sumcheck.initial_size()
    }

    pub const fn is_zk(&self) -> bool {
        matches!(self.mode, BasecaseMode::ZeroKnowledge)
    }

    pub fn verify<H>(
        &self,
        verifier_state: &mut VerifierState<H>,
        commitment: &irs_commit::Commitment,
        mut sum: F,
        keccak: Keccak256Fn,
    ) -> VerificationResult<Opening<F>>
    where
        H: DuplexSpongeInterface<U = u8>,
        F: Codec + FftField,
    {
        verify!(self.commit.interleaving_depth() == 1);
        verify!(self.commit.num_vectors() == 1);
        verify!(self.commit.vector_size() == self.sumcheck.initial_size());
        verify!(self.sumcheck.final_size() == 1.min(self.commit.vector_size()));
        if self.size() == 0 {
            return Ok(Opening {
                evaluation_points: Vec::new(),
                linear_form_evaluation: F::ZERO,
            });
        }

        let blind = self.maybe_receive_blind(verifier_state, &mut sum, keccak)?;
        let vector = verifier_state.prover_messages_vec(self.commit.vector_size())?;
        let irs_randomness = verifier_state
            .prover_messages_vec(self.commit.mask_length() * self.commit.num_messages())?;
        if !self.is_zk() {
            self.pow.verify(verifier_state, keccak)?;
        }

        let (commitments, weights): (Vec<&irs_commit::Commitment>, Vec<F>) = match &blind {
            Some((b, gamma)) => (vec![b, commitment], vec![F::ONE, *gamma]),
            None => (vec![commitment], vec![F::ONE]),
        };
        let evals = self.commit.verify(verifier_state, &commitments, keccak)?;

        for (&point, value) in zip_strict(&evals.points, evals.values(&weights)) {
            let expected = univariate_evaluate(&vector, point)
                + point.pow([self.commit.message_length() as u64])
                    * univariate_evaluate(&irs_randomness, point);
            verify!(value == expected);
        }

        let point = self
            .sumcheck
            .verify(verifier_state, &mut sum, keccak)?
            .round_challenges;

        let mle = multilinear_extend(&vector, &point);
        verify!(!mle.is_zero());
        let linear_mle = sum / mle;

        Ok(Opening {
            evaluation_points: point,
            linear_form_evaluation: linear_mle,
        })
    }

    fn maybe_receive_blind<H>(
        &self,
        verifier_state: &mut VerifierState<H>,
        sum: &mut F,
        keccak: Keccak256Fn,
    ) -> VerificationResult<Option<(irs_commit::Commitment, F)>>
    where
        H: DuplexSpongeInterface<U = u8>,
        F: Codec,
    {
        match self.mode {
            BasecaseMode::Standard => Ok(None),
            BasecaseMode::ZeroKnowledge => {
                let blinding_commitment = self.commit.receive_commitment(verifier_state)?;
                let blinding_inner_product: F = verifier_state.prover_message()?;
                self.pow.verify(verifier_state, keccak)?;
                let combination_randomness: F = verifier_state.verifier_message();
                verify!(!combination_randomness.is_zero());
                *sum = blinding_inner_product + combination_randomness * *sum;
                Ok(Some((blinding_commitment, combination_randomness)))
            }
        }
    }
}
