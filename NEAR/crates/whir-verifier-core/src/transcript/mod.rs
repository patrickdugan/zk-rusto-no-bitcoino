//! Verifier-only Fiat-Shamir transcript over `spongefish::VerifierState` (`TurboShake128`)
//! plus out-of-band hints (`NargReader`). Zero prover state, zero RNG, zero `getrandom`.

pub mod codecs;

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256, Sha3_512};
use spongefish::{derive_session_id, LengthPrefixed, NargReader, SessionId};
pub use spongefish::{DefaultHash, DuplexSpongeInit, DuplexSpongeInterface, VerificationError};

pub use self::codecs::{Codec, Encoding, FromNarg, FromUniform, ProverMessage};

pub type VerificationResult<T> = Result<T, VerificationError>;

#[macro_export]
macro_rules! verify {
    ($cond:expr) => {
        #[allow(clippy::neg_cmp_op_on_partial_ord)]
        if !$cond {
            return Err($crate::transcript::VerificationError);
        };
    };
}

#[derive(Clone, Copy, Debug)]
pub struct DomainSeparator<'a, I> {
    pub protocol_id: [u8; 64],
    pub session_id: [u8; 32],
    instance: &'a I,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub struct Proof {
    pub narg_string: Vec<u8>,
    pub hints: Vec<u8>,
}

pub struct VerifierState<'a, H = DefaultHash>
where
    H: DuplexSpongeInterface<U = u8>,
{
    inner: spongefish::VerifierState<'a, H>,
    hints: NargReader<'a>,
}

pub trait VerifierMessage {
    fn verifier_message<T>(&mut self) -> T
    where
        T: FromUniform;

    fn verifier_message_vec<T>(&mut self, count: usize) -> Vec<T>
    where
        T: FromUniform,
    {
        (0..count).map(|_| self.verifier_message()).collect()
    }
}

impl DomainSeparator<'static, ()> {
    /// Note: uses NIST `Sha3_512` (NOT Ethereum Keccak-256), matching `worldfnd/whir@933192ec`.
    pub fn protocol<C: Serialize>(config: &C) -> Self {
        const INSTANCE: &() = &();
        let mut buf = Vec::new();
        ciborium::into_writer(config, &mut buf).expect("Computing protocol hash failed");
        let mut hash = Sha3_512::new();
        hash.update(&buf);
        let protocol_id: [u8; 64] = hash.finalize().into();
        Self {
            protocol_id,
            session_id: [0; 32],
            instance: INSTANCE,
        }
    }

    /// Note: uses NIST `Sha3_256` (NOT Ethereum Keccak-256), matching `worldfnd/whir@933192ec`.
    #[must_use]
    pub fn session<S: Serialize>(self, session: &S) -> Self {
        let mut buf = Vec::new();
        ciborium::into_writer(session, &mut buf).expect("Computing session hash failed");
        let mut hash = Sha3_256::new();
        hash.update(&buf);
        let session_id: [u8; 32] = hash.finalize().into();
        Self { session_id, ..self }
    }

    pub const fn instance<I>(self, instance: &I) -> DomainSeparator<'_, I> {
        DomainSeparator {
            protocol_id: self.protocol_id,
            session_id: self.session_id,
            instance,
        }
    }
}

impl<I: Encoding> DomainSeparator<'_, I> {
    fn spongefish_session_id<H: DuplexSpongeInit<U = u8>>(&self) -> SessionId {
        let mut tag = [0; 96];
        tag[..64].copy_from_slice(&self.protocol_id);
        tag[64..].copy_from_slice(&self.session_id);
        derive_session_id::<H>(&tag)
    }
}

impl<'a, H> VerifierState<'a, H>
where
    H: DuplexSpongeInit<U = u8>,
{
    pub fn new<I: Encoding>(ds: &DomainSeparator<'_, I>, proof: &'a Proof) -> Self {
        let instance = ds.instance.encode();
        Self {
            inner: spongefish::VerifierState::new(
                &ds.spongefish_session_id::<H>(),
                &LengthPrefixed(instance.as_ref()),
                &proof.narg_string,
            ),
            hints: NargReader::new(proof.hints.as_slice()),
        }
    }
}

impl<'a> VerifierState<'a> {
    pub fn new_std<I: Encoding>(ds: &DomainSeparator<'_, I>, proof: &'a Proof) -> Self {
        Self::new(ds, proof)
    }
}

impl<'a, H> VerifierState<'a, H>
where
    H: DuplexSpongeInterface<U = u8>,
{
    pub fn check_eof(self) -> VerificationResult<()> {
        verify!(self.inner.check_eof().is_ok());
        verify!(self.hints.is_empty());
        Ok(())
    }

    pub fn prover_message<T>(&mut self) -> VerificationResult<T>
    where
        T: ProverMessage,
    {
        self.inner
            .prover_message_with(|reader| reader.read_with(T::from_narg), T::encode)
    }

    pub fn prover_messages_vec<T>(&mut self, len: usize) -> VerificationResult<Vec<T>>
    where
        T: ProverMessage,
    {
        let mut out = Vec::with_capacity(len.min(4096));
        for _ in 0..len {
            out.push(self.prover_message()?);
        }
        Ok(out)
    }

    pub fn public_message<T>(&mut self, message: &T)
    where
        T: Encoding + ?Sized,
    {
        message.encode_into(&mut |bytes| self.inner.public_message_as(bytes, |b| b));
    }

    pub fn prover_hint<T>(&mut self) -> VerificationResult<T>
    where
        T: FromNarg,
    {
        self.hints.read_with(T::from_narg)
    }

    pub fn prover_hints_vec<T>(&mut self, len: usize) -> VerificationResult<Vec<T>>
    where
        T: FromNarg,
    {
        let mut out = Vec::with_capacity(len.min(4096));
        for _ in 0..len {
            out.push(self.prover_hint()?);
        }
        Ok(out)
    }
}

impl<H> VerifierMessage for VerifierState<'_, H>
where
    H: DuplexSpongeInterface<U = u8>,
{
    fn verifier_message<T>(&mut self) -> T
    where
        T: FromUniform,
    {
        self.inner
            .verifier_message_as(T::UNIFORM_LEN, T::from_uniform)
    }
}
