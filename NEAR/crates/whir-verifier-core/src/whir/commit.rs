//! Verifier-only witness commitment reception (`ProtocolConfig::receive_commitment`).

use ark_ff::{FftField, Field};

use crate::{
    algebra::embedding::Embedding,
    protocols::irs_commit::Commitment as IrsCommitment,
    transcript::{Codec, DuplexSpongeInterface, VerificationResult, VerifierState},
    whir::{
        params::ProtocolConfig,
        zk::{receive_binding, MaskBinding},
    },
};

#[must_use]
#[derive(Clone, Debug)]
pub struct Commitment<F: Field> {
    pub(crate) irs: IrsCommitment,
    pub(crate) joint_masks: Option<IrsCommitment>,
    pub(super) mask_binding: Option<MaskBinding<F>>,
}

impl<F: Field> Commitment<F> {
    pub const fn witness_root_bytes(&self) -> [u8; 32] {
        self.irs.matrix_commitment.root_bytes()
    }
}

impl<M: Embedding + Default> ProtocolConfig<M>
where
    M::Source: FftField,
    M::Target: FftField,
{
    pub fn receive_commitment<H>(
        &self,
        vs: &mut VerifierState<H>,
    ) -> VerificationResult<Commitment<M::Target>>
    where
        H: DuplexSpongeInterface<U = u8>,
        M::Target: Codec,
    {
        let joint_masks = self
            .joint_masks()
            .map(|config| config.commit.receive_commitment(vs))
            .transpose()?;
        let mask_binding = self
            .joint_masks()
            .map(|_| receive_binding(self.mask_source_degree(), vs))
            .transpose()?;
        let irs = match self.first_round() {
            Some(round) => round.code_switch.source().receive_commitment(vs)?,
            None => self.final_commit().receive_commitment(vs)?,
        };
        Ok(Commitment {
            irs,
            joint_masks,
            mask_binding,
        })
    }

    fn mask_source_degree(&self) -> u64 {
        if self.has_rounds() {
            M::Source::extension_degree()
        } else {
            M::Target::extension_degree()
        }
    }
}
