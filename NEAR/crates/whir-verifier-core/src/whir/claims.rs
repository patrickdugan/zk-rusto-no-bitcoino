//! Opening claims absorbed as a public message before the RLC challenge.

use ark_ff::Field;

use crate::{
    algebra::linear_form::{encode_vector, LinearForm},
    transcript::{codecs::U64, Encoding},
};

pub(super) struct Claims<'a, F: Field> {
    pub forms: &'a [&'a dyn LinearForm<F>],
    pub evaluations: &'a [F],
}

impl<F: Field + Encoding> Encoding for Claims<'_, F> {
    type Encoded = Vec<u8>;

    fn encode(&self) -> Self::Encoded {
        let mut out = Vec::new();
        self.encode_into(&mut |bytes| out.extend_from_slice(bytes));
        out
    }

    fn encode_into(&self, out: &mut dyn FnMut(&[u8])) {
        out(&U64(self.forms.len() as u64).encode());
        for form in self.forms {
            let encoded = form.encode();
            out(&U64(encoded.len() as u64).encode());
            out(&encoded);
        }
        let mut evaluations = Vec::new();
        encode_vector(&mut evaluations, self.evaluations);
        out(&evaluations);
    }
}
