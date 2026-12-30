//! Unit and portability tests for `whir-verifier-core`.

use ark_ff::{AdditiveGroup, Field};
use whir_verifier_core::{
    algebra::{
        embedding::Basefield,
        fields::{Field64, Field64_3, GOLDILOCKS_MODULUS},
        ntt_domain::NttDomain,
    },
    hash::{native_keccak256, KECCAK},
    DecodingRegime, Mode, Params, ProtocolConfig, RateSchedule,
};

#[test]
fn goldilocks_modulus_and_arithmetic() {
    assert_eq!(GOLDILOCKS_MODULUS, 0xffff_ffff_0000_0001);
    let a = Field64::new(GOLDILOCKS_MODULUS - 1);
    let b = Field64::new(1);
    assert_eq!(a + b, Field64::ZERO);
    let x = Field64::new(123_456_789_012_345);
    let inv = x.inverse().expect("non-zero has inverse");
    assert_eq!(x * inv, Field64::ONE);
}

#[test]
fn field64_3_extension_arithmetic_and_inversion() {
    let x = Field64_3::from_base_prime_field_elems([
        Field64::new(17),
        Field64::new(31),
        Field64::new(53),
    ])
    .expect("3 limbs");
    let inv = x.inverse().expect("non-zero cubic ext elem has inverse");
    assert_eq!(x * inv, Field64_3::ONE);
}

#[test]
fn ntt_domain_u64_order_invariance_issue_253() {
    // Issue #253 regression test: on 32-bit targets (wasm32), usize::BITS == 32 previously
    // truncated Goldilocks multiplicative subgroup order from 3<<32 to 3<<30.
    // Our u64-backed NttDomain preserves exact full 64-bit subgroup orders and generators.
    let dom_f64 = NttDomain::<Field64>::from_fft_field();
    assert_eq!(dom_f64.order(), 3u64 << 32);
    let g_f64 = dom_f64.generator(1 << 16).expect("2^16 divides 3<<32");
    assert_eq!(g_f64.pow([1u64 << 16]), Field64::ONE);
    assert_ne!(g_f64.pow([1u64 << 15]), Field64::ONE);

    let dom_f64_3 = NttDomain::<Field64_3>::from_fft_field();
    assert_eq!(dom_f64_3.order(), 3u64 << 32);
    let g_f64_3 = dom_f64_3.generator(1 << 16).expect("2^16 divides 3<<32");
    assert_eq!(g_f64_3.pow([1u64 << 16]), Field64_3::ONE);
    assert_ne!(g_f64_3.pow([1u64 << 15]), Field64_3::ONE);
}

#[test]
fn sad04_standard_and_zk_config_derivation_deterministic() {
    for mode in [Mode::Standard, Mode::ZeroKnowledge] {
        let params = Params {
            mode,
            regime: DecodingRegime::Johnson,
            bits: 128,
            pow: 20,
            hash: KECCAK,
            size: 4096,
            rate: 4,
            folds: [4, 4],
            schedule: RateSchedule::Stepping,
        };
        let cfg = ProtocolConfig::<Basefield<Field64_3>>::derive(params)
            .expect("SAD-04 config derivation must succeed");
        let audit = cfg.audit_snapshot();
        assert_eq!(audit.padded_vector_size, 4096);
        assert!(audit.num_rounds >= 1);
        assert_eq!(audit.joint_mask_vector_size.is_some(), mode.is_zk());
    }
}

#[test]
fn keccak256_known_vector() {
    let empty = native_keccak256(b"");
    assert_eq!(
        hex::encode(empty),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
}
