//! Verifier-only WHIR round loop.

use ark_ff::{FftField, Field};

use crate::{
    algebra::{embedding::Embedding, geometric_sequence, linear_form::LinearForm},
    hash::Keccak256Fn,
    protocols::irs_commit::{Commitment as IrsCommitment, Config as IrsConfig},
    transcript::{
        Codec, DuplexSpongeInterface, ProverMessage, VerificationResult, VerifierMessage,
        VerifierState,
    },
    verify,
    whir::{
        claims::Claims,
        commit::Commitment,
        kernel::Kernel,
        params::{JointMaskConfig, ProtocolConfig, RoundConfig, WitnessMaskConfig},
        zk::{MaskClaims, VerifierMasks},
    },
};

pub(super) struct VerifierRoundState<'a, F: Field> {
    pub(super) irs: IrsCommitment,
    pub(super) kernel: Kernel<'a, F>,
    pub(super) sum: F,
    pub(super) masks: Option<VerifierMasks<F>>,
}

pub(super) fn reduce_verifier<'a, M, H>(
    config: &ProtocolConfig<M>,
    vs: &mut VerifierState<H>,
    commitment: Commitment<M::Target>,
    forms: &'a [&'a dyn LinearForm<M::Target>],
    evaluations: &[M::Target],
    second: Option<(&IrsConfig<M>, &IrsCommitment)>,
    keccak: Keccak256Fn,
) -> VerificationResult<VerifierRoundState<'a, M::Target>>
where
    M: Embedding + Default,
    M::Source: ProverMessage + FftField,
    M::Target: Codec + FftField,
    H: DuplexSpongeInterface<U = u8>,
{
    verify!(forms.len() == evaluations.len());
    verify!(!forms.is_empty());
    verify!(forms.iter().all(|form| form.size() <= config.params().size));
    vs.public_message(&Claims { forms, evaluations });
    let claim_weights = geometric_sequence(M::Target::ONE, vs.verifier_message(), forms.len());
    let sum = evaluations
        .iter()
        .zip(&claim_weights)
        .map(|(&value, &weight)| value * weight)
        .sum();
    let mut kernel = Kernel::new(forms, claim_weights, config.padded_vector_size());
    let masks = match (
        config.joint_masks(),
        config.witness_mask(0),
        commitment.joint_masks,
        commitment.mask_binding,
    ) {
        (Some(layout), Some(mask), Some(joint), Some(binding)) => {
            let mut claims = MaskClaims::new(layout.commit.vector_size());
            let coefficients = kernel.mask_coefficients(mask);
            let message_length = config.padded_vector_size() / mask.num_polynomials;
            claims.subtract_witness_mask(
                layout.witness_masks[0].clone(),
                mask,
                message_length,
                |index| {
                    coefficients[index / message_length * mask.coefficients_per_polynomial
                        + index % message_length]
                },
            );
            Some(VerifierMasks {
                joint,
                binding,
                claims,
            })
        }
        (None, None, None, None) => None,
        _ => return Err(crate::transcript::VerificationError),
    };
    let mut state = VerifierRoundState {
        irs: commitment.irs,
        kernel,
        sum,
        masks,
    };
    if let Some(first) = config.first_round() {
        verify_round(
            &first,
            second,
            &mut state,
            config.joint_masks().zip(config.witness_mask(1)),
            vs,
            keccak,
        )?;
    }
    for round in config.tail_rounds() {
        verify_round(
            &round,
            None,
            &mut state,
            config
                .joint_masks()
                .zip(config.witness_mask(round.index + 1)),
            vs,
            keccak,
        )?;
    }
    Ok(state)
}

fn verify_round<M, H>(
    round: &RoundConfig<M>,
    second: Option<(&IrsConfig<M>, &IrsCommitment)>,
    state: &mut VerifierRoundState<M::Target>,
    mask_plan: Option<(&JointMaskConfig<M::Target>, WitnessMaskConfig)>,
    vs: &mut VerifierState<H>,
    keccak: Keccak256Fn,
) -> VerificationResult<()>
where
    M::Source: ProverMessage + FftField,
    M: Embedding,
    M::Target: Codec + FftField,
    H: DuplexSpongeInterface<U = u8>,
{
    verify!(state.masks.is_some() == mask_plan.is_some());
    let index = round.index;
    let opening = round.sumcheck.verify(vs, &mut state.sum, keccak)?;
    state.kernel.fold(&opening);
    if let Some((masks, (layout, _))) = state.masks.as_mut().zip(mask_plan) {
        masks.claims.fold_sumcheck(
            layout.sumcheck_masks[index].clone(),
            state.kernel.size,
            &opening,
        );
    }
    let (source, roots) = match second {
        Some((source, right)) => (source, vec![&state.irs, right]),
        None => (round.code_switch.source(), vec![&state.irs]),
    };
    let (irs, update) = round.code_switch.verify_for_implicit(
        vs,
        &mut state.sum,
        &opening.round_challenges,
        source,
        &roots,
        keccak,
    )?;
    state.kernel.aggregate(&update);
    if let Some((masks, (layout, next_mask))) = state.masks.as_mut().zip(mask_plan) {
        let coefficients = state.kernel.mask_coefficients(next_mask);
        let message_length = round.code_switch.target().message_length();
        masks.claims.subtract_target_mask(
            layout.witness_masks[index + 1].clone(),
            next_mask,
            message_length,
            &update,
            |index| {
                coefficients[index / message_length * next_mask.coefficients_per_polynomial
                    + index % message_length]
            },
        );
    }
    state.irs = irs;
    Ok(())
}
