//! Verifier-only Interleaved Reed-Solomon commitment protocol.

use std::{fmt, num::NonZeroUsize};

use ark_ff::{AdditiveGroup, FftField, Field};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    algebra::{dot, embedding::Embedding, fields::FieldWithSize, ntt_domain},
    decoding::{decoding_bounds, decoding_distance, DecodingRegime},
    engines::EngineId,
    hash::Keccak256Fn,
    protocols::{challenge_indices::challenge_indices, matrix_commit},
    transcript::{
        Codec, DuplexSpongeInterface, ProverMessage, VerificationError, VerificationResult,
        VerifierMessage, VerifierState,
    },
    type_info::Typed,
    utils::zip_strict,
};

#[derive(Clone, PartialEq, Eq, Debug, Hash, Serialize, Deserialize)]
pub enum IrsMode {
    Standard,
    ZeroKnowledge { mask_length: NonZeroUsize },
}

impl IrsMode {
    pub const fn mask_length(&self) -> usize {
        match self {
            Self::Standard => 0,
            Self::ZeroKnowledge { mask_length } => mask_length.get(),
        }
    }
}

#[must_use]
#[derive(Clone, PartialEq, Eq, Debug, Hash, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct Config<M: Embedding> {
    embedding: Typed<M>,
    num_vectors: usize,
    vector_size: usize,
    codeword_length: usize,
    interleaving_depth: usize,
    matrix_commit: matrix_commit::Config<M::Source>,
    regime: DecodingRegime,
    in_domain_samples: usize,
    deduplicate_in_domain: bool,
    mode: IrsMode,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash, Default, Serialize, Deserialize)]
#[must_use]
pub struct Commitment {
    pub matrix_commitment: matrix_commit::Commitment,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Evaluations<F> {
    pub points: Vec<F>,
    pub matrix: Vec<F>,
}

#[derive(Debug, Clone)]
pub struct IrsParams {
    pub security_target: f64,
    pub decoding_regime: DecodingRegime,
    pub hash_id: EngineId,
    pub num_vectors: usize,
    pub vector_size: usize,
    pub interleaving_depth: usize,
    pub rate: f64,
    pub mode: IrsMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("codeword length {length} exceeds the NTT engine's supported order")]
pub struct CodewordLengthError {
    pub length: usize,
}

impl<M: Embedding> Config<M> {
    pub fn try_new(params: IrsParams) -> Result<Self, CodewordLengthError>
    where
        M: Default,
        M::Source: FftField,
    {
        let IrsParams {
            security_target,
            decoding_regime,
            hash_id,
            num_vectors,
            vector_size,
            interleaving_depth,
            rate,
            mode,
        } = params;
        assert!(vector_size % interleaving_depth == 0);
        assert!(rate > 0. && rate <= 1.);
        let message_length = vector_size / interleaving_depth;
        let masked_message_length = message_length + mode.mask_length();

        #[allow(clippy::cast_sign_loss)]
        let codeword_length = {
            let unmasked_target = (message_length as f64 / rate).ceil() as usize;
            let unmasked =
                ntt_domain::next_order::<M::Source>(unmasked_target).ok_or(CodewordLengthError {
                    length: unmasked_target,
                })?;
            let fits_masked = unmasked >= masked_message_length;
            let effective_rate = masked_message_length as f64 / unmasked as f64;
            if fits_masked && effective_rate <= 1.2 * rate {
                unmasked
            } else {
                let masked_target = (masked_message_length as f64 / rate).ceil() as usize;
                ntt_domain::next_order::<M::Source>(masked_target).ok_or(CodewordLengthError {
                    length: masked_target,
                })?
            }
        };
        let rate = masked_message_length as f64 / codeword_length as f64;
        let in_domain_samples = num_in_domain_queries(decoding_regime, security_target, rate).get();

        Ok(Self {
            embedding: Typed::<M>::default(),
            num_vectors,
            vector_size,
            codeword_length,
            interleaving_depth,
            matrix_commit: matrix_commit::Config::with_hash(
                hash_id,
                codeword_length,
                interleaving_depth * num_vectors,
            ),
            regime: decoding_regime,
            in_domain_samples,
            deduplicate_in_domain: false,
            mode,
        })
    }

    pub const fn num_vectors(&self) -> usize {
        self.num_vectors
    }

    pub const fn vector_size(&self) -> usize {
        self.vector_size
    }

    pub const fn codeword_length(&self) -> usize {
        self.codeword_length
    }

    pub const fn interleaving_depth(&self) -> usize {
        self.interleaving_depth
    }

    pub const fn regime(&self) -> DecodingRegime {
        self.regime
    }

    pub const fn in_domain_samples(&self) -> usize {
        self.in_domain_samples
    }

    pub const fn mode(&self) -> &IrsMode {
        &self.mode
    }

    pub const fn num_cols(&self) -> usize {
        self.matrix_commit.num_cols
    }

    pub fn embedding(&self) -> &M {
        &self.embedding
    }

    pub const fn num_messages(&self) -> usize {
        self.interleaving_depth * self.num_vectors
    }

    pub fn message_length(&self) -> usize {
        assert!(self.vector_size % self.interleaving_depth == 0);
        self.vector_size / self.interleaving_depth
    }

    pub const fn mask_length(&self) -> usize {
        self.mode.mask_length()
    }

    pub fn masked_message_length(&self) -> usize {
        self.message_length() + self.mask_length()
    }

    pub fn evaluation_points(&self, indices: &[usize]) -> Option<Vec<M::Source>>
    where
        M::Source: FftField,
    {
        ntt_domain::evaluation_points::<M::Source>(
            self.masked_message_length(),
            self.codeword_length,
            indices,
        )
    }

    pub fn rate(&self) -> f64 {
        self.masked_message_length() as f64 / self.codeword_length as f64
    }

    fn decoding(&self) -> [f64; 3] {
        decoding_bounds(
            self.regime,
            self.rate(),
            self.masked_message_length(),
            M::Target::field_size_bits(),
        )
    }

    pub fn list_size(&self) -> f64 {
        self.decoding()[0]
    }

    pub fn rbr_queries(&self) -> f64 {
        -(self.in_domain_samples as f64) * decoding_distance(self.regime, self.rate())
    }

    pub fn rbr_soundness_fold_prox_gaps(&self) -> f64 {
        -self.decoding()[2]
    }

    pub fn receive_commitment<H>(
        &self,
        verifier_state: &mut VerifierState<H>,
    ) -> VerificationResult<Commitment>
    where
        H: DuplexSpongeInterface<U = u8>,
        M::Target: Codec,
    {
        let matrix_commitment = self.matrix_commit.receive_commitment(verifier_state)?;
        Ok(Commitment { matrix_commitment })
    }

    pub fn verify<H>(
        &self,
        verifier_state: &mut VerifierState<H>,
        commitments: &[&Commitment],
        keccak: Keccak256Fn,
    ) -> VerificationResult<Evaluations<M::Source>>
    where
        H: DuplexSpongeInterface<U = u8>,
        M::Source: ProverMessage + FftField,
    {
        let (indices, points) = self.in_domain_challenges(verifier_state)?;
        let stride = commitments
            .len()
            .checked_mul(self.num_cols())
            .ok_or(VerificationError)?;
        let total_elems = indices
            .len()
            .checked_mul(stride)
            .ok_or(VerificationError)?;
        let mut matrix = vec![M::Source::ZERO; total_elems];
        let mut matrix_col_offset = 0;

        for commitment in commitments {
            let sub_len = indices
                .len()
                .checked_mul(self.num_cols())
                .ok_or(VerificationError)?;
            let submatrix: Vec<M::Source> = verifier_state.prover_hints_vec(sub_len)?;
            self.matrix_commit.verify(
                verifier_state,
                &commitment.matrix_commitment,
                &indices,
                &submatrix,
                keccak,
            )?;
            if stride != 0 && self.num_cols() != 0 {
                for (dst, src) in zip_strict(
                    matrix.chunks_exact_mut(stride),
                    submatrix.chunks_exact(self.num_cols()),
                ) {
                    dst[matrix_col_offset..matrix_col_offset + self.num_cols()]
                        .copy_from_slice(src);
                }
            }
            matrix_col_offset += self.num_cols();
        }
        Ok(Evaluations { points, matrix })
    }

    fn in_domain_challenges<T>(
        &self,
        transcript: &mut T,
    ) -> VerificationResult<(Vec<usize>, Vec<M::Source>)>
    where
        T: VerifierMessage,
        M::Source: FftField,
    {
        let indices = challenge_indices(
            transcript,
            self.codeword_length,
            self.in_domain_samples,
            self.deduplicate_in_domain,
        );
        let points = self.evaluation_points(&indices).ok_or(VerificationError)?;
        Ok((indices, points))
    }
}

impl<F: Field> Evaluations<F> {
    pub const fn num_points(&self) -> usize {
        self.points.len()
    }

    pub fn num_columns(&self) -> usize {
        self.matrix
            .len()
            .checked_div(self.num_points())
            .unwrap_or_default()
    }

    pub fn rows(&self) -> impl Iterator<Item = &[F]> {
        let cols = self.num_columns();
        let matrix = self.matrix.as_slice();
        (0..self.num_points()).map(move |i| &matrix[i * cols..(i + 1) * cols])
    }

    pub fn values<'a>(&'a self, weights: &'a [F]) -> impl 'a + Iterator<Item = F> {
        self.rows().map(|row| dot(weights, row))
    }
}

impl<M: Embedding> fmt::Display for Config<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "size {}×{}/{}",
            self.num_vectors, self.vector_size, self.interleaving_depth,
        )?;
        write!(f, " rate 2⁻{:.2}", -self.rate().log2())?;
        write!(f, " samples {} in-domain", self.in_domain_samples)
    }
}

#[allow(clippy::cast_sign_loss)]
pub(crate) fn num_in_domain_queries(
    decoding_regime: DecodingRegime,
    security_target: f64,
    rate: f64,
) -> NonZeroUsize {
    let log_one_minus_delta = decoding_distance(decoding_regime, rate);
    assert!(
        log_one_minus_delta < 0.0,
        "rate too high for query soundness: 1 - δ >= 1 (log2 = {log_one_minus_delta})",
    );
    let q = (security_target / -log_one_minus_delta).ceil() as usize;
    NonZeroUsize::new(q).unwrap_or(NonZeroUsize::MIN)
}
