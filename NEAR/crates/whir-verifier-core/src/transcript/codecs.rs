//! Transcript codecs matching `worldfnd/whir@933192ec` byte-for-byte.

use ark_ff::{Field, Fp3, Fp3Config, PrimeField};
use spongefish::NargReader;
use static_assertions::assert_impl_all;
use zerocopy::{FromBytes, IntoBytes, KnownLayout};

use super::{VerificationError, VerificationResult};
use crate::algebra::fields::Goldilocks;

pub trait Encoding {
    type Encoded: AsRef<[u8]>;

    fn encode(&self) -> Self::Encoded;

    fn encode_into(&self, out: &mut dyn FnMut(&[u8])) {
        out(self.encode().as_ref());
    }
}

pub trait FromNarg: Sized {
    fn from_narg(reader: &NargReader<'_>) -> VerificationResult<Self>;
}

pub trait FromUniform {
    const UNIFORM_LEN: usize;

    fn from_uniform(uniform: &[u8]) -> Self;
}

pub trait ProverMessage: Encoding + FromNarg {}
impl<T: Encoding + FromNarg> ProverMessage for T {}

pub trait Codec: ProverMessage + FromUniform {}
impl<T: ProverMessage + FromUniform> Codec for T {}

pub struct Empty;

impl Encoding for Empty {
    type Encoded = [u8; 0];
    fn encode(&self) -> Self::Encoded {
        []
    }
}

impl FromNarg for Empty {
    fn from_narg(_reader: &NargReader<'_>) -> VerificationResult<Self> {
        Ok(Self)
    }
}

impl FromUniform for Empty {
    const UNIFORM_LEN: usize = 0;
    fn from_uniform(_uniform: &[u8]) -> Self {
        Self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, FromBytes, KnownLayout, IntoBytes)]
#[repr(transparent)]
pub struct U64(pub u64);

impl Encoding for U64 {
    type Encoded = [u8; 8];
    fn encode(&self) -> Self::Encoded {
        self.0.to_le_bytes()
    }
}

impl FromNarg for U64 {
    fn from_narg(reader: &NargReader<'_>) -> VerificationResult<Self> {
        reader.take_array().map(u64::from_le_bytes).map(Self)
    }
}

impl FromUniform for U64 {
    const UNIFORM_LEN: usize = 8;
    fn from_uniform(uniform: &[u8]) -> Self {
        Self(u64::from_le_bytes(<[u8; 8]>::from_uniform(uniform)))
    }
}

impl Encoding for u8 {
    type Encoded = [Self; 1];
    fn encode(&self) -> Self::Encoded {
        [*self]
    }
}

impl FromNarg for u8 {
    fn from_narg(reader: &NargReader<'_>) -> VerificationResult<Self> {
        reader.take_array().map(|[byte]: [Self; 1]| byte)
    }
}

impl FromUniform for u8 {
    const UNIFORM_LEN: usize = 1;
    fn from_uniform(uniform: &[u8]) -> Self {
        uniform[0]
    }
}

impl<const N: usize> Encoding for [u8; N] {
    type Encoded = Self;
    fn encode(&self) -> Self::Encoded {
        *self
    }
}

impl<const N: usize> FromNarg for [u8; N] {
    fn from_narg(reader: &NargReader<'_>) -> VerificationResult<Self> {
        reader.take_array()
    }
}

impl<const N: usize> FromUniform for [u8; N] {
    const UNIFORM_LEN: usize = N;
    fn from_uniform(uniform: &[u8]) -> Self {
        let mut bytes = [0; N];
        bytes.copy_from_slice(uniform);
        bytes
    }
}

assert_impl_all!(Empty: Codec);
assert_impl_all!(U64: Codec);
assert_impl_all!(u8: Codec);
assert_impl_all!([u8; 32]: Codec);

const fn limb_len(modulus_bits: u32) -> usize {
    modulus_bits.div_ceil(8) as usize
}

const fn uniform_len(modulus_bits: u32, degree: usize) -> usize {
    degree * (limb_len(modulus_bits) + 32)
}

fn encode_field<F: Field>(value: &F) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(value.compressed_size());
    value
        .serialize_compressed(&mut bytes)
        .expect("writing to a Vec cannot fail");
    bytes
}

fn field_from_narg<F: Field>(reader: &NargReader<'_>) -> VerificationResult<F> {
    let len = limb_len(F::BasePrimeField::MODULUS_BIT_SIZE) * F::extension_degree() as usize;
    let bytes = reader.take(len)?;
    F::deserialize_compressed(bytes).map_err(|_| VerificationError)
}

fn field_from_uniform<F: Field>(uniform: &[u8]) -> F {
    let chunk = limb_len(F::BasePrimeField::MODULUS_BIT_SIZE) + 32;
    let limbs = uniform
        .chunks_exact(chunk)
        .map(F::BasePrimeField::from_le_bytes_mod_order);
    F::from_base_prime_field_elems(limbs).expect("uniform length matches the extension degree")
}

impl Encoding for Goldilocks<u64> {
    type Encoded = Vec<u8>;
    fn encode(&self) -> Self::Encoded {
        encode_field(self)
    }
}

impl FromNarg for Goldilocks<u64> {
    fn from_narg(reader: &NargReader<'_>) -> VerificationResult<Self> {
        field_from_narg(reader)
    }
}

impl FromUniform for Goldilocks<u64> {
    const UNIFORM_LEN: usize = uniform_len(<Self as PrimeField>::MODULUS_BIT_SIZE, 1);
    fn from_uniform(uniform: &[u8]) -> Self {
        field_from_uniform(uniform)
    }
}

impl<C: Fp3Config> Encoding for Fp3<C> {
    type Encoded = Vec<u8>;
    fn encode(&self) -> Self::Encoded {
        encode_field(self)
    }
}

impl<C: Fp3Config> FromNarg for Fp3<C> {
    fn from_narg(reader: &NargReader<'_>) -> VerificationResult<Self> {
        field_from_narg(reader)
    }
}

impl<C: Fp3Config> FromUniform for Fp3<C> {
    const UNIFORM_LEN: usize = uniform_len(<C::Fp as PrimeField>::MODULUS_BIT_SIZE, 3);
    fn from_uniform(uniform: &[u8]) -> Self {
        field_from_uniform(uniform)
    }
}
