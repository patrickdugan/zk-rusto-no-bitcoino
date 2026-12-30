//! Draw geometric challenge vectors `[1, x, x^2, ...]` from a verifier transcript.

use ark_ff::Field;

use crate::{
    algebra::geometric_sequence,
    transcript::{FromUniform, VerifierMessage},
};

pub fn geometric_challenge<T, F>(transcript: &mut T, count: usize) -> Vec<F>
where
    T: VerifierMessage,
    F: Field + FromUniform,
{
    let base = if count > 1 {
        transcript.verifier_message()
    } else {
        F::ONE
    };
    geometric_sequence(F::ONE, base, count)
}
