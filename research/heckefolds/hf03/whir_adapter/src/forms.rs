//! Compact descriptors for the same two linear functionals used by the dense arm.

use ark_ff::{AdditiveGroup, Field};
use serde_json::{json, Value};
use whir::{
    algebra::{
        fields::Field64,
        linear_form::{encode_tag, encode_vector, Covector, Evaluate, LinearForm},
        multilinear_extend,
    },
    transcript::{Encoding, VerifierMessage},
};

use super::{digest, Embed, Ext, FormMode, PublicData};

pub struct Queries {
    pub forms: QueryForms,
    pub boundary_value: Ext,
    pub outer_challenges_sha256: String,
}

pub enum QueryForms {
    Dense([Covector<Ext>; 2]),
    Structured { residual: ResidualForm, boundary: BoundaryForm },
}

impl QueryForms {
    pub fn refs(&self) -> [&dyn LinearForm<Ext>; 2] {
        match self {
            Self::Dense(forms) => [&forms[0], &forms[1]],
            Self::Structured { residual, boundary } => [residual, boundary],
        }
    }

    pub fn evaluate(&self, witness: &[Field64]) -> [Ext; 2] {
        let embed = Embed::default();
        match self {
            Self::Dense(forms) => [forms[0].evaluate(&embed, witness), forms[1].evaluate(&embed, witness)],
            Self::Structured { residual, boundary } => [
                residual.evaluate(&embed, witness), boundary.evaluate(&embed, witness),
            ],
        }
    }

    pub fn accounting(&self) -> Value {
        let (extension_elements, base_elements, index_elements, mle_scratch, materialized, work) = match self {
            Self::Dense(forms) => (
                forms.iter().map(|f| f.vector.len()).sum::<usize>(), 0, 0, 0,
                forms.iter().map(|f| f.vector.len()).sum::<usize>(),
                "O(N) encoding and deferred MLE; upstream MLE uses recursive evaluation",
            ),
            Self::Structured { residual: r, boundary: b } => (
                1 + r.projection.len() + r.adjoints.iter().map(Vec::len).sum::<usize>()
                    + b.weights.iter().map(Vec::len).sum::<usize>(),
                r.b.len(), r.schedule.len(), r.size / r.dimension + r.adjoints.len(), 0,
                "O(n + Kd) descriptor and deferred residual MLE, plus O(d + log T) boundary MLE",
            ),
        };
        json!({
            "stored_extension_elements": extension_elements,
            "stored_base_field_elements": base_elements,
            "stored_index_elements": index_elements,
            "materialized_dense_weight_elements": materialized,
            "deferred_mle_heap_scratch_extension_elements_upper_bound": mle_scratch,
            "extension_element_bytes_in_memory": std::mem::size_of::<Ext>(),
            "index_element_bytes_in_memory": std::mem::size_of::<usize>(),
            "scope": "application form vectors and MLE heap scratch; excludes public statement, Vec headers, transcript buffers, and WHIR common state",
            "verifier_work": work,
        })
    }
}

pub fn queries<T: VerifierMessage>(public: &PublicData, transcript: &mut T, mode: FormMode) -> Queries {
    let rho: Ext = transcript.verifier_message();
    let projection: Vec<Ext> = transcript.verifier_message_vec(public.dimension);
    let boundary: Vec<Ext> = transcript.verifier_message_vec(3 * public.dimension);
    from_challenges(public, rho, projection, boundary, mode)
}

fn from_challenges(public: &PublicData, rho: Ext, projection: Vec<Ext>, boundary: Vec<Ext>, mode: FormMode) -> Queries {
    let d = public.dimension;
    let n = public.transitions;
    let mut challenge_bytes = rho.encode();
    encode_vector(&mut challenge_bytes, &projection);
    encode_vector(&mut challenge_bytes, &boundary);
    let outer_challenges_sha256 = digest(&challenge_bytes);

    // Sort the active operator indices, then use a compact alphabet in the form.
    let mut used = vec![false; public.operators.len()];
    for &index in &public.statement.schedule { used[index] = true; }
    let active: Vec<usize> = used.iter().enumerate().filter_map(|(index, &active)|
        active.then_some(index)
    ).collect();
    let mut remap = vec![0; public.operators.len()];
    let mut adjoints: Vec<Vec<Ext>> = Vec::with_capacity(active.len());
    for (slot, &operator_index) in active.iter().enumerate() {
        remap[operator_index] = slot;
        let matrix = &public.operators[operator_index];
        adjoints.push((0..d).map(|i|
            (0..d).map(|j| projection[j] * Ext::from(matrix[j][i])).sum::<Ext>()
        ).collect());
    }
    let boundary_value = (0..d).map(|j|
        boundary[j] * Ext::from(public.initial0[j])
            + boundary[d + j] * Ext::from(public.initial1[j])
            + boundary[2*d + j] * Ext::from(public.terminal[j])
    ).sum();
    let forms = match mode {
        FormMode::Dense => {
            let mut residual_weights = vec![Ext::ZERO; public.padded_words];
            let mut boundary_weights = vec![Ext::ZERO; public.padded_words];
            let mut power = Ext::ONE;
            for r in 1..=n {
                let adjoint = &adjoints[remap[public.statement.schedule[r - 1]]];
                let b = Ext::from(public.b[r - 1]);
                for j in 0..d {
                    residual_weights[(r + 1)*d + j] += power * projection[j];
                    residual_weights[(r - 1)*d + j] += power * b * projection[j];
                    residual_weights[r*d + j] -= power * adjoint[j];
                }
                power *= rho;
            }
            for j in 0..d {
                boundary_weights[j] = boundary[j];
                boundary_weights[d + j] = boundary[d + j];
                boundary_weights[(n + 1)*d + j] = boundary[2*d + j];
            }
            QueryForms::Dense([Covector::new(residual_weights), Covector::new(boundary_weights)])
        }
        FormMode::Structured => QueryForms::Structured {
            residual: ResidualForm {
                size: public.padded_words, dimension: d, transitions: n,
                rho, projection, adjoints,
                schedule: public.statement.schedule.iter().map(|&index| remap[index]).collect(),
                b: public.b.clone(),
            },
            boundary: BoundaryForm {
                size: public.padded_words, dimension: d, terminal_row: n + 1,
                weights: [boundary[..d].to_vec(), boundary[d..2*d].to_vec(), boundary[2*d..].to_vec()],
            },
        },
    };
    Queries { forms, boundary_value, outer_challenges_sha256 }
}

fn encode_usize(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&(value as u64).to_le_bytes());
}

/// Equality weights in the MSB-first convention used by upstream WHIR.
fn time_basis(point: &[Ext]) -> Vec<Ext> {
    let mut weights = vec![Ext::ZERO; 1usize << point.len()];
    weights[0] = Ext::ONE;
    let mut filled = 1;
    for &coordinate in point {
        for i in (0..filled).rev() {
            let value = weights[i];
            weights[2*i] = value * (Ext::ONE - coordinate);
            weights[2*i + 1] = value * coordinate;
        }
        filled *= 2;
    }
    weights
}

fn time_basis_at(index: usize, point: &[Ext]) -> Ext {
    point.iter().enumerate().map(|(i, &coordinate)| {
        if (index >> (point.len() - 1 - i)) & 1 == 1 { coordinate }
        else { Ext::ONE - coordinate }
    }).product()
}

pub struct ResidualForm {
    size: usize,
    dimension: usize,
    transitions: usize,
    rho: Ext,
    projection: Vec<Ext>,
    adjoints: Vec<Vec<Ext>>,
    schedule: Vec<usize>,
    b: Vec<u64>,
}

impl Encoding for ResidualForm {
    type Encoded = Vec<u8>;
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_tag(&mut out, "heckefolds/hf03/residual-tensor/v1");
        encode_usize(&mut out, self.size);
        encode_usize(&mut out, self.dimension);
        encode_usize(&mut out, self.transitions);
        out.extend_from_slice(&self.rho.encode());
        encode_vector(&mut out, &self.projection);
        encode_usize(&mut out, self.adjoints.len());
        for adjoint in &self.adjoints { encode_vector(&mut out, adjoint); }
        encode_usize(&mut out, self.schedule.len());
        for &index in &self.schedule { encode_usize(&mut out, index); }
        encode_usize(&mut out, self.b.len());
        for &value in &self.b { out.extend_from_slice(&value.to_le_bytes()); }
        out
    }
}

impl LinearForm<Ext> for ResidualForm {
    fn size(&self) -> usize { self.size }

    fn mle_evaluate(&self, point: &[Ext]) -> Ext {
        assert_eq!(point.len(), self.size.ilog2() as usize);
        let time_bits = (self.size / self.dimension).ilog2() as usize;
        let (time, coordinate) = point.split_at(time_bits);
        let weights = time_basis(time);
        let mut common = Ext::ZERO;
        let mut operator_weights = vec![Ext::ZERO; self.adjoints.len()];
        let mut power = Ext::ONE;
        for r in 1..=self.transitions {
            common += power * (weights[r + 1] + Ext::from(self.b[r - 1]) * weights[r - 1]);
            operator_weights[self.schedule[r - 1]] += power * weights[r];
            power *= self.rho;
        }
        common * multilinear_extend(&self.projection, coordinate)
            - self.adjoints.iter().zip(operator_weights).map(|(adjoint, weight)|
                weight * multilinear_extend(adjoint, coordinate)
            ).sum::<Ext>()
    }

    fn accumulate(&self, accumulator: &mut [Ext], scalar: Ext) {
        assert_eq!(accumulator.len(), self.size);
        let d = self.dimension;
        let mut power = scalar;
        for r in 1..=self.transitions {
            let adjoint = &self.adjoints[self.schedule[r - 1]];
            let b = Ext::from(self.b[r - 1]);
            for j in 0..d {
                accumulator[(r + 1)*d + j] += power * self.projection[j];
                accumulator[(r - 1)*d + j] += power * b * self.projection[j];
                accumulator[r*d + j] -= power * adjoint[j];
            }
            power *= self.rho;
        }
    }
}

impl Evaluate<Embed> for ResidualForm {
    fn evaluate(&self, _: &Embed, witness: &[Field64]) -> Ext {
        assert_eq!(witness.len(), self.size);
        let d = self.dimension;
        let mut value = Ext::ZERO;
        let mut power = Ext::ONE;
        for r in 1..=self.transitions {
            let adjoint = &self.adjoints[self.schedule[r - 1]];
            let b = Ext::from(self.b[r - 1]);
            let mut row = Ext::ZERO;
            for j in 0..d {
                row += self.projection[j] * Ext::from_base_prime_field(witness[(r + 1)*d + j]);
                row += b * self.projection[j] * Ext::from_base_prime_field(witness[(r - 1)*d + j]);
                row -= adjoint[j] * Ext::from_base_prime_field(witness[r*d + j]);
            }
            value += power * row;
            power *= self.rho;
        }
        value
    }
}

pub struct BoundaryForm {
    size: usize,
    dimension: usize,
    terminal_row: usize,
    weights: [Vec<Ext>; 3],
}

impl Encoding for BoundaryForm {
    type Encoded = Vec<u8>;
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_tag(&mut out, "heckefolds/hf03/boundary-sparse/v1");
        encode_usize(&mut out, self.size);
        encode_usize(&mut out, self.dimension);
        encode_usize(&mut out, self.terminal_row);
        for weights in &self.weights { encode_vector(&mut out, weights); }
        out
    }
}

impl LinearForm<Ext> for BoundaryForm {
    fn size(&self) -> usize { self.size }

    fn mle_evaluate(&self, point: &[Ext]) -> Ext {
        assert_eq!(point.len(), self.size.ilog2() as usize);
        let time_bits = (self.size / self.dimension).ilog2() as usize;
        let (time, coordinate) = point.split_at(time_bits);
        [0, 1, self.terminal_row].iter().zip(&self.weights).map(|(&row, weights)|
            time_basis_at(row, time) * multilinear_extend(weights, coordinate)
        ).sum()
    }

    fn accumulate(&self, accumulator: &mut [Ext], scalar: Ext) {
        assert_eq!(accumulator.len(), self.size);
        for (&row, weights) in [0, 1, self.terminal_row].iter().zip(&self.weights) {
            for (j, &value) in weights.iter().enumerate() {
                accumulator[row*self.dimension + j] += scalar * value;
            }
        }
    }
}

impl Evaluate<Embed> for BoundaryForm {
    fn evaluate(&self, _: &Embed, witness: &[Field64]) -> Ext {
        assert_eq!(witness.len(), self.size);
        [0, 1, self.terminal_row].iter().zip(&self.weights).map(|(&row, weights)|
            weights.iter().enumerate().map(|(j, &value)|
                value * Ext::from_base_prime_field(witness[row*self.dimension + j])
            ).sum::<Ext>()
        ).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse, Request, SCHEMA};

    struct Generator(u64);
    impl Generator {
        fn word(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % super::super::BASE_MODULUS
        }
        fn field(&mut self) -> Ext {
            Ext::new(Field64::from(self.word()), Field64::from(self.word()), Field64::from(self.word()))
        }
    }

    fn fixture(d: usize, n: usize) -> PublicData {
        let operators: Vec<Vec<Vec<String>>> = (0..4).map(|k|
            (0..d).map(|i| (0..d).map(|j| ((i + 2*j + 3*k + 1) as u64).to_string()).collect()).collect()
        ).collect();
        let values: Vec<String> = (0..d).map(|j| (j + 1).to_string()).collect();
        let request: Request = serde_json::from_value(json!({"schema": SCHEMA, "statement": {
            "label": "independent-form-test", "operators": operators,
            "schedule": (0..n).map(|i| [2, 0, 2, 1][i % 4]).collect::<Vec<_>>(),
            "b": (0..n).map(|i| (i + 2).to_string()).collect::<Vec<_>>(),
            "initial0": values, "initial1": values, "terminal": values,
        }, "witness": vec!["0"; (n + 2)*d]})).unwrap();
        parse(request).unwrap().public
    }

    #[test]
    fn structured_forms_match_independent_recurrence_and_dense_mles() {
        let mut rng = Generator(0x5348_4543_4b45_3033);
        for d in [1, 2, 4, 8] {
            for n in [1, 3, 4, 6] {
                let public = fixture(d, n);
                let witness: Vec<Field64> = (0..public.padded_words).map(|_| Field64::from(rng.word())).collect();
                for zero_rho in [true, false] {
                    let rho = if zero_rho { Ext::ZERO } else { rng.field() };
                    let projection: Vec<Ext> = (0..d).map(|_| rng.field()).collect();
                    let boundary: Vec<Ext> = (0..3*d).map(|_| rng.field()).collect();
                    let dense = from_challenges(&public, rho, projection.clone(), boundary.clone(), FormMode::Dense);
                    let structured = from_challenges(&public, rho, projection.clone(), boundary.clone(), FormMode::Structured);
                    let mut expected_residual = Ext::ZERO;
                    let mut power = Ext::ONE;
                    // Independently multiply each matrix into the arbitrary trace row.
                    for r in 1..=n {
                        let matrix = &public.operators[public.statement.schedule[r - 1]];
                        for j in 0..d {
                            let product: Field64 = (0..d).map(|i|
                                Field64::from(matrix[j][i]) * witness[r*d + i]
                            ).sum();
                            let residual = witness[(r + 1)*d + j] - product
                                + Field64::from(public.b[r - 1]) * witness[(r - 1)*d + j];
                            expected_residual += power * projection[j] * Ext::from_base_prime_field(residual);
                        }
                        power *= rho;
                    }
                    let expected_boundary: Ext = (0..d).map(|j|
                        boundary[j] * Ext::from_base_prime_field(witness[j])
                            + boundary[d+j] * Ext::from_base_prime_field(witness[d+j])
                            + boundary[2*d+j] * Ext::from_base_prime_field(witness[(n+1)*d+j])
                    ).sum();
                    assert_eq!(dense.forms.evaluate(&witness), [expected_residual, expected_boundary]);
                    assert_eq!(structured.forms.evaluate(&witness), [expected_residual, expected_boundary]);
                    assert_eq!(dense.outer_challenges_sha256, structured.outer_challenges_sha256);
                    let dense_refs = dense.forms.refs();
                    let structured_refs = structured.forms.refs();
                    for form in 0..2 {
                        let scalar = rng.field();
                        let seed: Vec<Ext> = (0..public.padded_words).map(|_| rng.field()).collect();
                        let mut left = seed.clone();
                        let mut right = seed;
                        dense_refs[form].accumulate(&mut left, scalar);
                        structured_refs[form].accumulate(&mut right, scalar);
                        assert_eq!(left, right);
                        assert_ne!(dense_refs[form].encode(), structured_refs[form].encode());
                        for _ in 0..8 {
                            let point: Vec<Ext> = (0..public.padded_words.ilog2()).map(|_| rng.field()).collect();
                            assert_eq!(dense_refs[form].mle_evaluate(&point), structured_refs[form].mle_evaluate(&point));
                        }
                    }
                    for index in public.trace_words..public.padded_words {
                        let point: Vec<Ext> = (0..public.padded_words.ilog2()).rev()
                            .map(|bit| Ext::from(((index >> bit) & 1) as u64)).collect();
                        assert_eq!(structured_refs[0].mle_evaluate(&point), Ext::ZERO);
                        assert_eq!(structured_refs[1].mle_evaluate(&point), Ext::ZERO);
                    }
                }
            }
        }
    }

    #[test]
    fn time_basis_uses_most_significant_bit_first() {
        let point = [Ext::ONE, Ext::ZERO, Ext::ONE];
        let basis = time_basis(&point);
        for (index, &value) in basis.iter().enumerate() {
            assert_eq!(value, if index == 5 { Ext::ONE } else { Ext::ZERO });
            assert_eq!(value, time_basis_at(index, &point));
        }
    }
}
