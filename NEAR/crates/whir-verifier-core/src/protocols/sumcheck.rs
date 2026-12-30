//! Verifier-only quadratic sumcheck protocol.

use std::fmt;

use ark_ff::Field;
use serde::{Deserialize, Serialize};

use crate::{
    algebra::univariate_evaluate,
    hash::Keccak256Fn,
    protocols::proof_of_work,
    transcript::{
        Codec, DuplexSpongeInterface, VerificationResult, VerifierMessage, VerifierState,
    },
    type_info::Type,
    verify,
};

#[must_use]
pub struct SumcheckOpening<F: Field> {
    pub round_challenges: Vec<F>,
    pub mask_rlc: F,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SumcheckMaskLen(usize);

impl SumcheckMaskLen {
    pub const MIN: usize = 3;

    pub const fn new(n: usize) -> Self {
        assert!(n >= Self::MIN);
        Self(n)
    }

    pub const fn get(self) -> usize {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SumcheckMode {
    Standard,
    ZeroKnowledge { mask_length: SumcheckMaskLen },
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct Config<F>
where
    F: Field,
{
    field: Type<F>,
    initial_size: usize,
    round_pow: proof_of_work::Config,
    num_rounds: usize,
    mode: SumcheckMode,
}

impl<F: Field> Config<F> {
    pub fn new(
        initial_size: usize,
        round_pow: proof_of_work::Config,
        num_rounds: usize,
        mode: SumcheckMode,
    ) -> Self {
        assert!(
            num_rounds == 0
                || 1usize
                    .checked_shl(num_rounds as u32)
                    .is_some_and(|pow| initial_size.next_power_of_two() >= pow)
        );
        if matches!(mode, SumcheckMode::ZeroKnowledge { .. }) {
            assert!(!F::ONE.double().is_zero(), "ZK sumcheck requires char(F) != 2");
        }
        Self {
            field: Type::new(),
            initial_size,
            round_pow,
            num_rounds,
            mode,
        }
    }

    pub const fn initial_size(&self) -> usize {
        self.initial_size
    }

    pub const fn round_pow(&self) -> proof_of_work::Config {
        self.round_pow
    }

    pub const fn num_rounds(&self) -> usize {
        self.num_rounds
    }

    const fn mask_length(&self) -> usize {
        match &self.mode {
            SumcheckMode::Standard => 0,
            SumcheckMode::ZeroKnowledge { mask_length } => mask_length.get(),
        }
    }

    pub fn final_size(&self) -> usize {
        if self.initial_size == 0 || self.num_rounds == 0 {
            self.initial_size
        } else {
            self.initial_size.next_power_of_two() >> self.num_rounds
        }
    }

    pub fn verify<H>(
        &self,
        verifier_state: &mut VerifierState<H>,
        sum: &mut F,
        keccak: Keccak256Fn,
    ) -> VerificationResult<SumcheckOpening<F>>
    where
        H: DuplexSpongeInterface<U = u8>,
        F: Codec,
    {
        verify!(
            self.num_rounds == 0
                || 1usize
                    .checked_shl(self.num_rounds as u32)
                    .is_some_and(|pow| self.initial_size.next_power_of_two() >= pow)
        );

        let mask_rlc = self.maybe_receive_initial_mask_sum(verifier_state, sum)?;

        let mut univariate = vec![F::ZERO; self.mask_length().max(3)];
        let mut round_challenges = Vec::with_capacity(self.num_rounds);
        for _ in 0..self.num_rounds {
            univariate[0] = verifier_state.prover_message()?;
            for c in &mut univariate[2..] {
                *c = verifier_state.prover_message()?;
            }
            univariate[1] = *sum - univariate[0].double() - univariate[2..].iter().sum::<F>();
            self.round_pow.verify(verifier_state, keccak)?;
            let round_challenge = verifier_state.verifier_message::<F>();
            round_challenges.push(round_challenge);
            *sum = univariate_evaluate(&univariate, round_challenge);
        }
        Ok(SumcheckOpening {
            round_challenges,
            mask_rlc,
        })
    }

    fn maybe_receive_initial_mask_sum<H>(
        &self,
        verifier_state: &mut VerifierState<H>,
        sum: &mut F,
    ) -> VerificationResult<F>
    where
        H: DuplexSpongeInterface<U = u8>,
        F: Codec,
    {
        match &self.mode {
            SumcheckMode::Standard => Ok(F::ONE),
            SumcheckMode::ZeroKnowledge { .. } => {
                if self.num_rounds == 0 {
                    return Ok(F::ONE);
                }
                let mask_sum: F = verifier_state.prover_message()?;
                let mask_rlc = verifier_state.verifier_message();
                *sum = mask_sum + mask_rlc * *sum;
                Ok(mask_rlc)
            }
        }
    }
}

impl<F: Field> fmt::Display for Config<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode_str = match &self.mode {
            SumcheckMode::Standard => "standard".to_string(),
            SumcheckMode::ZeroKnowledge { mask_length } => {
                format!("zk ℓ_zk={}", mask_length.get())
            }
        };
        write!(
            f,
            "size {} rounds {} pow {:.2} {}",
            self.initial_size,
            self.num_rounds,
            self.round_pow.difficulty(),
            mode_str,
        )
    }
}
