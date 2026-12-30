//! Goldilocks base field (`Field64`) and cubic extension (`Field64_3`) for Keccak-WHIR Slot 0x01.

pub mod goldilocks;
mod goldilocks_ark;

use ark_ff::{Field, Fp3, Fp3Config, PrimeField};
use serde::{Deserialize, Serialize};
use zerocopy::IntoBytes;

pub use self::goldilocks::{Field64, Goldilocks, MODULUS as GOLDILOCKS_MODULUS};
use crate::type_info::TypeInfo;

pub trait FieldWithSize {
    fn field_size_bits() -> f64;
}

impl<F> FieldWithSize for F
where
    F: Field,
{
    fn field_size_bits() -> f64 {
        const BASE264: f64 = 18_446_744_073_709_551_616_f64;
        let modulus = F::BasePrimeField::MODULUS;
        let limbs_le = modulus.as_ref();
        let mut modulus = 0.0_f64;
        for limb in limbs_le.iter().rev() {
            modulus *= BASE264;
            modulus += *limb as f64;
        }
        modulus.log2() * F::extension_degree() as f64
    }
}

/// Type information for a finite field (matches `worldfnd/whir` CBOR/JSON encoding verbatim).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FieldInfo {
    #[serde(with = "crate::ark_serde::bytes")]
    characteristic: Vec<u8>,
    extension_degree: usize,
}

impl<F: Field> TypeInfo for F {
    type Info = FieldInfo;

    fn type_info() -> Self::Info {
        #[cfg(not(target_endian = "little"))]
        compile_error!("This crate requires a little-endian target.");
        let characteristic = F::characteristic().as_bytes();
        let characteristic = characteristic
            .iter()
            .copied()
            .rev()
            .skip_while(|&b| b == 0)
            .collect();
        FieldInfo {
            characteristic,
            extension_degree: F::extension_degree() as usize,
        }
    }
}

pub type Field64_3 = Fp3<F3Config64>;
pub struct F3Config64;

impl Fp3Config for F3Config64 {
    type Fp = Field64;

    const NONRESIDUE: Self::Fp = Goldilocks::new(2);

    const FROBENIUS_COEFF_FP3_C1: &'static [Self::Fp] = &[
        Goldilocks::new(1),
        // Fq(2)^(((q^1) - 1) / 3)
        Goldilocks::new(4_294_967_295),
        // Fq(2)^(((q^2) - 1) / 3)
        Goldilocks::new(18_446_744_065_119_617_025),
    ];

    const FROBENIUS_COEFF_FP3_C2: &'static [Self::Fp] = &[
        Goldilocks::new(1),
        // Fq(2)^(((2q^1) - 2) / 3)
        Goldilocks::new(18_446_744_065_119_617_025),
        // Fq(2)^(((2q^2) - 2) / 3)
        Goldilocks::new(4_294_967_295),
    ];

    // (q^3 - 1) = 2^32 * T where T = 1461501636310055817916238417282618014431694553085
    const TWO_ADICITY: u32 = 32;

    // 11^T
    const QUADRATIC_NONRESIDUE_TO_T: Fp3<Self> = Fp3::new(
        Goldilocks::new(5_944_137_876_247_729_999),
        Goldilocks::new(0),
        Goldilocks::new(0),
    );

    // (T - 1) / 2
    #[allow(clippy::unreadable_literal)]
    const TRACE_MINUS_ONE_DIV_TWO: &'static [u64] =
        &[0x80000002fffffffe, 0x80000002fffffffc, 0x7ffffffe];
}
