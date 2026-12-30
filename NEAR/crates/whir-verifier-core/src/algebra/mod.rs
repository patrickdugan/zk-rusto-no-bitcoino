//! Verifier-only field algebra: Goldilocks (`Field64`), cubic extension (`Field64_3`),
//! embeddings, linear forms, multilinear extensions, `u64`-order NTT evaluation domains,
//! and vector arithmetic (no RNG, no rayon, no NTT prover transforms).

pub mod embedding;
pub mod fields;
pub mod linear_form;
pub mod multilinear;
pub mod ntt_domain;
pub mod sumcheck_fold;
pub mod vector;

pub use multilinear::{eq_weights, eval_eq, mixed_multilinear_extend, multilinear_extend};
pub(crate) use vector::geometric_accumulate_prefixes;
pub use vector::{
    dot, geometric_sequence, lift, mixed_dot, mixed_univariate_evaluate, scalar_mul,
    scalar_mul_add, univariate_evaluate,
};
