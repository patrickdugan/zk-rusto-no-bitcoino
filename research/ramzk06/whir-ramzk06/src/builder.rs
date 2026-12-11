//! Compact KoalaBear R1CS Builder with exact SHA-256 (`t1`/`t2`-fused compact mode + RAMZK-05
//! baseline mode) and exact Plonky3 Poseidon2-16 gadgets (materialized compact mode + RAMZK-05
//! baseline mode) for paired A/B memory-ceiling benchmarking.

use p3_field::{Field, PrimeCharacteristicRing};
use p3_koala_bear::{
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
    KOALABEAR_POSEIDON2_RC_16_INTERNAL,
};
use spartan_whir_ramzk06::{R1csShape, R1csWitness, SparseMatEntry, SparseMatrix, engine::F};

pub const CONST: usize = usize::MAX;
pub type Term = (usize, F);
pub type Word = [Bit; 32];
pub type Byte = [Bit; 8];

#[derive(Clone, Copy, Debug)]
pub struct Bit {
    pub wire: Option<usize>,
    pub value: bool,
}

impl Bit {
    pub fn constant(value: bool) -> Self {
        Self { wire: None, value }
    }

    pub fn term(self, coefficient: F) -> Option<Term> {
        match self.wire {
            Some(wire) => Some((wire, coefficient)),
            None if self.value => Some((CONST, coefficient)),
            None => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct FieldVar {
    pub wire: usize,
    pub value: F,
}

#[derive(Clone, Debug)]
pub struct LinExpr {
    pub terms: Vec<Term>,
    pub value: F,
}

impl LinExpr {
    pub fn zero() -> Self {
        Self {
            terms: Vec::new(),
            value: F::ZERO,
        }
    }

    pub fn constant(c: F) -> Self {
        if c == F::ZERO {
            Self::zero()
        } else {
            Self {
                terms: vec![(CONST, c)],
                value: c,
            }
        }
    }

    pub fn from_var(v: FieldVar) -> Self {
        Self {
            terms: vec![(v.wire, F::ONE)],
            value: v.value,
        }
    }

    pub fn add_const(&mut self, c: F) {
        if c != F::ZERO {
            self.terms.push((CONST, c));
            self.value += c;
        }
    }

    pub fn add_scaled(&mut self, other: &LinExpr, scale: F) {
        if scale == F::ZERO {
            return;
        }
        for &(col, coeff) in &other.terms {
            let s = coeff * scale;
            if s != F::ZERO {
                self.terms.push((col, s));
            }
        }
        self.value += other.value * scale;
    }

    pub fn scaled(&self, scale: F) -> Self {
        if scale == F::ZERO {
            return Self::zero();
        }
        Self {
            terms: self
                .terms
                .iter()
                .map(|&(col, coeff)| (col, coeff * scale))
                .collect(),
            value: self.value * scale,
        }
    }

    pub fn compact(&mut self) {
        if self.terms.len() <= 1 {
            return;
        }
        self.terms.sort_unstable_by_key(|&(col, _)| col);
        let mut out: Vec<Term> = Vec::with_capacity(self.terms.len());
        for &(col, coeff) in &self.terms {
            if let Some(last) = out.last_mut()
                && last.0 == col
            {
                last.1 += coeff;
                continue;
            }
            out.push((col, coeff));
        }
        out.retain(|&(_, coeff)| coeff != F::ZERO);
        self.terms = out;
    }
}

pub fn terms(bits: &[(Bit, F)]) -> Vec<Term> {
    bits.iter()
        .filter_map(|&(bit, coefficient)| bit.term(coefficient))
        .collect()
}

pub fn f_u32(v: u32) -> F {
    F::from_u32(v)
}

pub fn byte_val_u8(byte: &Byte) -> u8 {
    byte.iter()
        .enumerate()
        .map(|(i, b)| (b.value as u8) << i)
        .sum()
}

pub fn byte_terms(byte: &Byte, scale: F) -> Vec<Term> {
    let mut out = Vec::with_capacity(8);
    for (i, bit) in byte.iter().enumerate() {
        let coeff = scale * F::from_u32(1u32 << i);
        if let Some(t) = bit.term(coeff) {
            out.push(t);
        }
    }
    out
}

fn word_half_u32(word: &Word, start: usize) -> u32 {
    let mut sum = 0u32;
    for b in 0..16 {
        if word[start + b].value {
            sum += 1 << b;
        }
    }
    sum
}

fn push_word_half_terms(dst: &mut Vec<Term>, word: &Word, start: usize) {
    for b in 0..16 {
        if let Some(t) = word[start + b].term(F::from_u32(1 << b)) {
            dst.push(t);
        }
    }
}

pub struct Builder {
    pub witness: Vec<F>,
    pub public: Vec<F>,
    pub a: Vec<SparseMatEntry<F>>,
    pub b: Vec<SparseMatEntry<F>>,
    pub c: Vec<SparseMatEntry<F>>,
    pub constraints: usize,
    pub sha256_blocks: usize,
    pub poseidon2_permutations: usize,
    pub compact_sha256: bool,
    pub compact_poseidon2: bool,
}

impl Default for Builder {
    fn default() -> Self {
        Self::new_compact()
    }
}

impl Builder {
    /// RAMZK-06 default: compact `t1`/`t2`-fused SHA-256 and compact materialized Poseidon2-16.
    pub fn new_compact() -> Self {
        Self {
            witness: Vec::new(),
            public: Vec::new(),
            a: Vec::new(),
            b: Vec::new(),
            c: Vec::new(),
            constraints: 0,
            sha256_blocks: 0,
            poseidon2_permutations: 0,
            compact_sha256: true,
            compact_poseidon2: true,
        }
    }

    /// RAMZK-05 baseline compatibility mode for paired A/B memory profiling.
    pub fn new_baseline() -> Self {
        Self {
            compact_sha256: false,
            compact_poseidon2: false,
            ..Self::new_compact()
        }
    }

    pub fn constrain(&mut self, a: Vec<Term>, b: Vec<Term>, c: Vec<Term>) {
        let row = self.constraints;
        for (dst, src) in [(&mut self.a, a), (&mut self.b, b), (&mut self.c, c)] {
            dst.extend(
                src.into_iter()
                    .filter(|(_, val)| *val != F::ZERO)
                    .map(|(col, val)| SparseMatEntry { row, col, val }),
            );
        }
        self.constraints += 1;
    }

    pub fn linear_zero(&mut self, expression: Vec<Term>) {
        self.constrain(expression, vec![(CONST, F::ONE)], vec![]);
    }

    /// Materialize a linear expression into a single witness `FieldVar` (`expr - v = 0`).
    pub fn materialize(&mut self, expr: &LinExpr) -> FieldVar {
        let v = self.allocate_field(expr.value);
        let mut eq = expr.terms.clone();
        eq.push((v.wire, -F::ONE));
        self.linear_zero(eq);
        v
    }

    pub fn allocate_bit(&mut self, value: bool, boolean: bool) -> Bit {
        let wire = self.witness.len();
        self.witness.push(if value { F::ONE } else { F::ZERO });
        if boolean {
            self.constrain(
                vec![(wire, F::ONE)],
                vec![(wire, F::ONE), (CONST, -F::ONE)],
                vec![],
            );
        }
        Bit {
            wire: Some(wire),
            value,
        }
    }

    pub fn allocate_field(&mut self, value: F) -> FieldVar {
        let wire = self.witness.len();
        self.witness.push(value);
        FieldVar { wire, value }
    }

    pub fn allocate_public(&mut self, value: F) -> (usize, F) {
        let public_index = self.public.len();
        self.public.push(value);
        (CONST - 1 - public_index, value)
    }

    pub fn bind_public_field(&mut self, mut expr: Vec<Term>, expected: F) {
        let (pub_col, _) = self.allocate_public(expected);
        expr.push((pub_col, -F::ONE));
        self.linear_zero(expr);
    }

    pub fn mul_terms(&mut self, a: Vec<Term>, a_val: F, b: Vec<Term>, b_val: F) -> FieldVar {
        let out = self.allocate_field(a_val * b_val);
        self.constrain(a, b, vec![(out.wire, F::ONE)]);
        out
    }

    pub fn mul_vars(&mut self, a: FieldVar, b: FieldVar) -> FieldVar {
        self.mul_terms(vec![(a.wire, F::ONE)], a.value, vec![(b.wire, F::ONE)], b.value)
    }

    pub fn input_byte(&mut self, value: u8) -> Byte {
        std::array::from_fn(|bit| self.allocate_bit((value >> bit) & 1 != 0, true))
    }

    pub fn input_bytes(&mut self, bytes: &[u8]) -> Vec<Byte> {
        bytes.iter().map(|&b| self.input_byte(b)).collect()
    }

    pub fn constant_byte(value: u8) -> Byte {
        std::array::from_fn(|bit| Bit::constant((value >> bit) & 1 != 0))
    }

    pub fn constant_bytes(bytes: &[u8]) -> Vec<Byte> {
        bytes.iter().map(|&b| Self::constant_byte(b)).collect()
    }

    pub fn bind_public_byte(&mut self, byte: &Byte, expected: u8) {
        let public_index = self.public.len();
        self.public.push(F::from_u8(expected));
        let mut expr = byte_terms(byte, F::ONE);
        expr.push((CONST - 1 - public_index, -F::ONE));
        self.linear_zero(expr);
    }

    pub fn bind_public_bytes(&mut self, bytes: &[Byte], expected: &[u8]) {
        assert_eq!(bytes.len(), expected.len());
        for (b, &e) in bytes.iter().zip(expected) {
            self.bind_public_byte(b, e);
        }
    }

    pub fn equal_bit(&mut self, a: Bit, b: Bit) {
        self.linear_zero(terms(&[(a, F::ONE), (b, -F::ONE)]));
    }

    pub fn equal_byte(&mut self, a: &Byte, b: &Byte) {
        for i in 0..8 {
            self.equal_bit(a[i], b[i]);
        }
    }

    pub fn xor(&mut self, a: Bit, b: Bit) -> Bit {
        if a.wire.is_none() && !a.value {
            return b;
        }
        if b.wire.is_none() && !b.value {
            return a;
        }
        if a.wire.is_none() && b.wire.is_none() {
            return Bit::constant(a.value ^ b.value);
        }
        let out = self.allocate_bit(a.value ^ b.value, false);
        self.constrain(
            terms(&[(a, F::TWO)]),
            terms(&[(b, F::ONE)]),
            terms(&[(a, F::ONE), (b, F::ONE), (out, -F::ONE)]),
        );
        out
    }

    pub fn and(&mut self, a: Bit, b: Bit) -> Bit {
        if a.wire.is_none() {
            return if a.value { b } else { Bit::constant(false) };
        }
        if b.wire.is_none() {
            return if b.value { a } else { Bit::constant(false) };
        }
        let out = self.allocate_bit(a.value & b.value, false);
        self.constrain(
            terms(&[(a, F::ONE)]),
            terms(&[(b, F::ONE)]),
            terms(&[(out, F::ONE)]),
        );
        out
    }

    pub fn choose(&mut self, sel: Bit, when_true: Bit, when_false: Bit) -> Bit {
        if sel.wire.is_none() {
            return if sel.value { when_true } else { when_false };
        }
        let out = self.allocate_bit(
            if sel.value {
                when_true.value
            } else {
                when_false.value
            },
            false,
        );
        self.constrain(
            terms(&[(sel, F::ONE)]),
            terms(&[(when_true, F::ONE), (when_false, -F::ONE)]),
            terms(&[(out, F::ONE), (when_false, -F::ONE)]),
        );
        out
    }

    pub fn choose_byte(&mut self, sel: Bit, when_true: &Byte, when_false: &Byte) -> Byte {
        std::array::from_fn(|i| self.choose(sel, when_true[i], when_false[i]))
    }

    pub fn majority(&mut self, a: Bit, b: Bit, c: Bit) -> Bit {
        let ab_xor = self.xor(a, b);
        let out = self.allocate_bit(
            (a.value & b.value) | (a.value & c.value) | (b.value & c.value),
            false,
        );
        let half = F::TWO.inverse();
        self.constrain(
            terms(&[(c, F::ONE)]),
            terms(&[(ab_xor, F::ONE)]),
            terms(&[(out, F::ONE), (a, -half), (b, -half), (ab_xor, half)]),
        );
        out
    }

    /// Integer sum modulo 2^32 using 16-bit limbs (strictly < 2^20 < P_KoalaBear).
    pub fn add_words(&mut self, inputs: &[Word]) -> Word {
        assert!((2..=5).contains(&inputs.len()));
        let carry_width = (usize::BITS - (inputs.len() - 1).leading_zeros()) as usize;
        let mut carry: Vec<Bit> = vec![];
        let mut carry_value = 0u32;
        let mut output = [Bit::constant(false); 32];
        for start in (0..32).step_by(16) {
            let mut sum = carry_value;
            let mut expression = Vec::new();
            for input in inputs {
                for bit in 0..16 {
                    if input[start + bit].value {
                        sum += 1 << bit;
                    }
                    if let Some(term) = input[start + bit].term(F::from_u32(1 << bit)) {
                        expression.push(term);
                    }
                }
            }
            for (bit, value) in carry.iter().enumerate() {
                if let Some(term) = value.term(F::from_u32(1 << bit)) {
                    expression.push(term);
                }
            }
            for bit in 0..16 {
                let out = self.allocate_bit(sum & (1 << bit) != 0, true);
                expression.push(out.term(-F::from_u32(1 << bit)).unwrap());
                output[start + bit] = out;
            }
            carry_value = sum >> 16;
            carry = (0..carry_width)
                .map(|bit| self.allocate_bit(carry_value & (1 << bit) != 0, true))
                .collect();
            for (bit, value) in carry.iter().enumerate() {
                expression.push(value.term(-F::from_u32(1 << (16 + bit))).unwrap());
            }
            self.linear_zero(expression);
        }
        output
    }

    /// Pack a `Word`'s two 16-bit halves into two `FieldVar`s (`lo16`, `hi16`) so words reused
    /// across multiple SHA-256 additions contribute 1 term per add instead of 16.
    fn pack_word_halves(&mut self, word: &Word) -> (FieldVar, FieldVar) {
        let lo_val = word_half_u32(word, 0);
        let lo = self.allocate_field(f_u32(lo_val));
        let mut lo_eq = Vec::with_capacity(17);
        push_word_half_terms(&mut lo_eq, word, 0);
        lo_eq.push((lo.wire, -F::ONE));
        self.linear_zero(lo_eq);

        let hi_val = word_half_u32(word, 16);
        let hi = self.allocate_field(f_u32(hi_val));
        let mut hi_eq = Vec::with_capacity(17);
        push_word_half_terms(&mut hi_eq, word, 16);
        hi_eq.push((hi.wire, -F::ONE));
        self.linear_zero(hi_eq);

        (lo, hi)
    }

    /// Decompose a 2-half sum `(lo_terms, lo_sum_u32)` and `(hi_terms, hi_sum_u32)` modulo `2^32`
    /// with `carry_width` Boolean carry bits per half (sound whenever `lo_sum_u32 < 2^(16+carry_width) < P_KB`).
    fn decompose_two_halves_mod32(
        &mut self,
        mut lo_eq: Vec<Term>,
        lo_sum: u32,
        mut hi_eq: Vec<Term>,
        hi_sum_without_carry: u32,
        carry_width: usize,
    ) -> Word {
        let mut output = [Bit::constant(false); 32];
        for b in 0..16 {
            let out = self.allocate_bit((lo_sum >> b) & 1 != 0, true);
            lo_eq.push(out.term(-f_u32(1 << b)).unwrap());
            output[b] = out;
        }
        let c_lo_val = lo_sum >> 16;
        debug_assert!(c_lo_val < (1u32 << carry_width));
        let mut c_lo_bits = Vec::with_capacity(carry_width);
        for b in 0..carry_width {
            let bit = self.allocate_bit((c_lo_val >> b) & 1 != 0, true);
            lo_eq.push(bit.term(-f_u32(1 << (16 + b))).unwrap());
            c_lo_bits.push(bit);
        }
        self.linear_zero(lo_eq);

        let hi_sum = hi_sum_without_carry + c_lo_val;
        for (b, bit) in c_lo_bits.iter().enumerate() {
            hi_eq.push(bit.term(f_u32(1 << b)).unwrap());
        }
        for b in 0..16 {
            let out = self.allocate_bit((hi_sum >> b) & 1 != 0, true);
            hi_eq.push(out.term(-f_u32(1 << b)).unwrap());
            output[16 + b] = out;
        }
        let c_hi_val = hi_sum >> 16;
        debug_assert!(c_hi_val < (1u32 << carry_width));
        for b in 0..carry_width {
            let bit = self.allocate_bit((c_hi_val >> b) & 1 != 0, true);
            hi_eq.push(bit.term(-f_u32(1 << (16 + b))).unwrap());
        }
        self.linear_zero(hi_eq);

        output
    }

    pub fn sigma(&mut self, a: Word, x: usize, y: usize, z: usize, shift: bool) -> Word {
        std::array::from_fn(|i| {
            let first = self.xor(a[(i + x) % 32], a[(i + y) % 32]);
            let last = if shift && i + z >= 32 {
                Bit::constant(false)
            } else {
                a[(i + z) % 32]
            };
            self.xor(first, last)
        })
    }

    pub fn sha256_compress(&mut self, mut state: [Word; 8], block: &[Byte]) -> [Word; 8] {
        assert_eq!(block.len(), 64);
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        self.sha256_blocks += 1;

        if !self.compact_sha256 {
            let word_const = |n: u32| std::array::from_fn(|i| Bit::constant(n & (1 << i) != 0));
            let mut schedule = Vec::<Word>::with_capacity(64);
            for bytes in block.chunks_exact(4) {
                schedule.push(std::array::from_fn(|i| bytes[3 - i / 8][i % 8]));
            }
            for i in 16..64 {
                let s0 = self.sigma(schedule[i - 15], 7, 18, 3, true);
                let s1 = self.sigma(schedule[i - 2], 17, 19, 10, true);
                schedule.push(self.add_words(&[schedule[i - 16], s0, schedule[i - 7], s1]));
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
            for i in 0..64 {
                let big_e = self.sigma(e, 6, 11, 25, false);
                let ch = std::array::from_fn(|j| self.choose(e[j], f[j], g[j]));
                let t1 = self.add_words(&[h, big_e, ch, word_const(K[i]), schedule[i]]);
                let big_a = self.sigma(a, 2, 13, 22, false);
                let maj = std::array::from_fn(|j| self.majority(a[j], b[j], c[j]));
                let t2 = self.add_words(&[big_a, maj]);
                h = g;
                g = f;
                f = e;
                e = self.add_words(&[d, t1]);
                d = c;
                c = b;
                b = a;
                a = self.add_words(&[t1, t2]);
            }
            for (previous, next) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
                *previous = self.add_words(&[*previous, next]);
            }
            return state;
        }

        // Compact RAMZK-06 SHA-256:
        // 1. Cache `(lo16, hi16)` FieldVars for schedule words `0..57` reused in 2–3 adds.
        // 2. Fuse `t1` and `t2` directly into `e_new = (d + t1_raw) mod 2^32` and
        //    `a_new = (t1_raw + big_a + maj) mod 2^32` without ever bit-decomposing `t1` or `t2`.
        //    Max 16-bit half sum <= 7 * 65535 + 6 = 458,751 < 2^19 << P_KoalaBear (zero wrap).
        let mut schedule = Vec::<Word>::with_capacity(64);
        let mut sched_halves: Vec<Option<(FieldVar, FieldVar)>> = Vec::with_capacity(64);
        for bytes in block.chunks_exact(4) {
            let w: Word = std::array::from_fn(|i| bytes[3 - i / 8][i % 8]);
            let halves = self.pack_word_halves(&w);
            schedule.push(w);
            sched_halves.push(Some(halves));
        }
        for i in 16..64 {
            let s0 = self.sigma(schedule[i - 15], 7, 18, 3, true);
            let s1 = self.sigma(schedule[i - 2], 17, 19, 10, true);
            let (w16_lo, w16_hi) = sched_halves[i - 16].unwrap();
            let (w7_lo, w7_hi) = sched_halves[i - 7].unwrap();
            let mut lo_eq = Vec::with_capacity(56);
            lo_eq.push((w16_lo.wire, F::ONE));
            lo_eq.push((w7_lo.wire, F::ONE));
            push_word_half_terms(&mut lo_eq, &s0, 0);
            push_word_half_terms(&mut lo_eq, &s1, 0);
            let lo_sum = word_half_u32(&schedule[i - 16], 0)
                + word_half_u32(&schedule[i - 7], 0)
                + word_half_u32(&s0, 0)
                + word_half_u32(&s1, 0);

            let mut hi_eq = Vec::with_capacity(56);
            hi_eq.push((w16_hi.wire, F::ONE));
            hi_eq.push((w7_hi.wire, F::ONE));
            push_word_half_terms(&mut hi_eq, &s0, 16);
            push_word_half_terms(&mut hi_eq, &s1, 16);
            let hi_sum = word_half_u32(&schedule[i - 16], 16)
                + word_half_u32(&schedule[i - 7], 16)
                + word_half_u32(&s0, 16)
                + word_half_u32(&s1, 16);

            let w_new = self.decompose_two_halves_mod32(lo_eq, lo_sum, hi_eq, hi_sum, 2);
            let halves = if i < 57 {
                Some(self.pack_word_halves(&w_new))
            } else {
                None
            };
            schedule.push(w_new);
            sched_halves.push(halves);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let big_e = self.sigma(e, 6, 11, 25, false);
            let ch = std::array::from_fn(|j| self.choose(e[j], f[j], g[j]));
            let k_lo = K[i] & 0xFFFF;
            let k_hi = K[i] >> 16;

            // Materialize t1_raw_lo = h_lo + big_e_lo + ch_lo + k_lo + W[i]_lo (<= 5*65535 < 2^19)
            let t1_lo_val = word_half_u32(&h, 0)
                + word_half_u32(&big_e, 0)
                + word_half_u32(&ch, 0)
                + k_lo
                + word_half_u32(&schedule[i], 0);
            let t1_lo = self.allocate_field(f_u32(t1_lo_val));
            let mut t1_lo_eq = Vec::with_capacity(68);
            push_word_half_terms(&mut t1_lo_eq, &h, 0);
            push_word_half_terms(&mut t1_lo_eq, &big_e, 0);
            push_word_half_terms(&mut t1_lo_eq, &ch, 0);
            if k_lo != 0 {
                t1_lo_eq.push((CONST, f_u32(k_lo)));
            }
            if let Some((w_lo, _)) = sched_halves[i] {
                t1_lo_eq.push((w_lo.wire, F::ONE));
            } else {
                push_word_half_terms(&mut t1_lo_eq, &schedule[i], 0);
            }
            t1_lo_eq.push((t1_lo.wire, -F::ONE));
            self.linear_zero(t1_lo_eq);

            let t1_hi_val = word_half_u32(&h, 16)
                + word_half_u32(&big_e, 16)
                + word_half_u32(&ch, 16)
                + k_hi
                + word_half_u32(&schedule[i], 16);
            let t1_hi = self.allocate_field(f_u32(t1_hi_val));
            let mut t1_hi_eq = Vec::with_capacity(68);
            push_word_half_terms(&mut t1_hi_eq, &h, 16);
            push_word_half_terms(&mut t1_hi_eq, &big_e, 16);
            push_word_half_terms(&mut t1_hi_eq, &ch, 16);
            if k_hi != 0 {
                t1_hi_eq.push((CONST, f_u32(k_hi)));
            }
            if let Some((_, w_hi)) = sched_halves[i] {
                t1_hi_eq.push((w_hi.wire, F::ONE));
            } else {
                push_word_half_terms(&mut t1_hi_eq, &schedule[i], 16);
            }
            t1_hi_eq.push((t1_hi.wire, -F::ONE));
            self.linear_zero(t1_hi_eq);

            // e_new = (d + t1_raw) mod 2^32 (max half sum <= 6*65535 + 5 < 2^19 -> 3-bit carry)
            let mut e_lo_eq = Vec::with_capacity(38);
            push_word_half_terms(&mut e_lo_eq, &d, 0);
            e_lo_eq.push((t1_lo.wire, F::ONE));
            let e_lo_sum = word_half_u32(&d, 0) + t1_lo_val;

            let mut e_hi_eq = Vec::with_capacity(41);
            push_word_half_terms(&mut e_hi_eq, &d, 16);
            e_hi_eq.push((t1_hi.wire, F::ONE));
            let e_hi_sum = word_half_u32(&d, 16) + t1_hi_val;
            let e_new = self.decompose_two_halves_mod32(e_lo_eq, e_lo_sum, e_hi_eq, e_hi_sum, 3);

            // a_new = (t1_raw + big_a + maj) mod 2^32 (max half sum <= 7*65535 + 6 < 2^19 -> 3-bit carry)
            let big_a = self.sigma(a, 2, 13, 22, false);
            let maj = std::array::from_fn(|j| self.majority(a[j], b[j], c[j]));
            let mut a_lo_eq = Vec::with_capacity(54);
            a_lo_eq.push((t1_lo.wire, F::ONE));
            push_word_half_terms(&mut a_lo_eq, &big_a, 0);
            push_word_half_terms(&mut a_lo_eq, &maj, 0);
            let a_lo_sum = t1_lo_val + word_half_u32(&big_a, 0) + word_half_u32(&maj, 0);

            let mut a_hi_eq = Vec::with_capacity(57);
            a_hi_eq.push((t1_hi.wire, F::ONE));
            push_word_half_terms(&mut a_hi_eq, &big_a, 16);
            push_word_half_terms(&mut a_hi_eq, &maj, 16);
            let a_hi_sum = t1_hi_val + word_half_u32(&big_a, 16) + word_half_u32(&maj, 16);
            let a_new = self.decompose_two_halves_mod32(a_lo_eq, a_lo_sum, a_hi_eq, a_hi_sum, 3);

            h = g;
            g = f;
            f = e;
            e = e_new;
            d = c;
            c = b;
            b = a;
            a = a_new;
        }
        for (previous, next) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *previous = self.add_words(&[*previous, next]);
        }
        state
    }

    pub fn sha256_initial_state() -> [Word; 8] {
        const INITIAL: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        INITIAL.map(|n| std::array::from_fn(|i| Bit::constant(n & (1 << i) != 0)))
    }

    pub fn state_to_bytes(state: [Word; 8]) -> [Byte; 32] {
        let mut out = [[Bit::constant(false); 8]; 32];
        for (w_idx, word) in state.into_iter().enumerate() {
            for b in 0..4 {
                out[w_idx * 4 + b] = std::array::from_fn(|j| word[(3 - b) * 8 + j]);
            }
        }
        out
    }

    pub fn sha256_fixed(&mut self, message: &[Byte]) -> [Byte; 32] {
        let mut padded = message.to_vec();
        padded.push(Self::constant_byte(0x80));
        while padded.len() % 64 != 56 {
            padded.push(Self::constant_byte(0));
        }
        padded.extend(Self::constant_bytes(
            &((message.len() as u64) * 8).to_be_bytes(),
        ));
        let mut state = Self::sha256_initial_state();
        for block in padded.chunks_exact(64) {
            state = self.sha256_compress(state, block);
        }
        Self::state_to_bytes(state)
    }

    pub fn sha256d_fixed(&mut self, message: &[Byte]) -> [Byte; 32] {
        let first = self.sha256_fixed(message);
        self.sha256_fixed(&first)
    }

    /// Enforce `0 <= value < 2^width` (`width <= 30`) by allocating `width` Boolean bits
    /// and constraining `expr == sum_b 2^b bit_b`.
    pub fn constrain_unsigned_bits(&mut self, expr: Vec<Term>, value: u32, width: usize) -> Vec<Bit> {
        assert!(width <= 30);
        let mut eq = expr;
        let mut bits = Vec::with_capacity(width);
        for b in 0..width {
            let bit = self.allocate_bit((value >> b) & 1 != 0, true);
            eq.push(bit.term(-f_u32(1u32 << b)).unwrap());
            bits.push(bit);
        }
        self.linear_zero(eq);
        bits
    }

    /// Enforce `0 <= value <= max_bound` where `max_bound < 2^width` (`width <= 30`).
    pub fn constrain_u8_range(&mut self, expr: Vec<Term>, value: u32, max_bound: u32, width: usize) {
        assert!(width <= 30 && max_bound < (1u32 << width));
        let mut lo_expr = expr.clone();
        for b in 0..width {
            let bit = self.allocate_bit((value >> b) & 1 != 0, true);
            lo_expr.push(bit.term(-f_u32(1 << b)).unwrap());
        }
        self.linear_zero(lo_expr);

        let diff = max_bound.saturating_sub(value);
        let mut hi_expr = vec![(CONST, f_u32(max_bound))];
        for (col, coeff) in expr {
            hi_expr.push((col, -coeff));
        }
        for b in 0..width {
            let bit = self.allocate_bit((diff >> b) & 1 != 0, true);
            hi_expr.push(bit.term(-f_u32(1 << b)).unwrap());
        }
        self.linear_zero(hi_expr);
    }

    pub fn allocate_onehot(
        &mut self,
        index_expr: Vec<Term>,
        index_val: usize,
        start: usize,
        end: usize,
    ) -> Vec<Bit> {
        let mut bits = Vec::with_capacity(end - start);
        let mut sum_expr = vec![(CONST, -F::ONE)];
        let mut weighted_expr = Vec::with_capacity(end - start + index_expr.len());
        for (col, coeff) in index_expr {
            weighted_expr.push((col, -coeff));
        }
        for k in start..end {
            let bit = self.allocate_bit(k == index_val, true);
            sum_expr.push(bit.term(F::ONE).unwrap());
            if k != 0 {
                weighted_expr.push(bit.term(f_u32(k as u32)).unwrap());
            }
            bits.push(bit);
        }
        self.linear_zero(sum_expr);
        self.linear_zero(weighted_expr);
        bits
    }

    pub fn dynamic_read_byte(
        &mut self,
        table: &[Byte],
        offset_expr: Vec<Term>,
        offset_val: usize,
        start: usize,
        end: usize,
    ) -> Byte {
        let sel = self.allocate_onehot(offset_expr, offset_val, start, end);
        let selected_val = if offset_val >= start && offset_val < end {
            byte_val_u8(&table[offset_val])
        } else {
            0
        };
        let out = self.input_byte(selected_val);
        let out_terms = byte_terms(&out, -F::ONE);
        for (i, &sel_bit) in sel.iter().enumerate() {
            let idx = start + i;
            let mut diff = byte_terms(&table[idx], F::ONE);
            diff.extend_from_slice(&out_terms);
            self.constrain(terms(&[(sel_bit, F::ONE)]), diff, vec![]);
        }
        out
    }

    pub fn bytes32_equal(&mut self, a: &[Byte; 32], b: &[Byte; 32]) -> Bit {
        let mut eq_bits = Vec::with_capacity(256);
        for i in 0..32 {
            for j in 0..8 {
                let x = self.xor(a[i][j], b[i][j]);
                let eq = self.allocate_bit(!x.value, false);
                self.linear_zero(terms(&[
                    (eq, F::ONE),
                    (x, F::ONE),
                    (Bit::constant(true), -F::ONE),
                ]));
                eq_bits.push(eq);
            }
        }
        while eq_bits.len() > 1 {
            let mut next = Vec::with_capacity(eq_bits.len().div_ceil(2));
            for chunk in eq_bits.chunks(2) {
                if chunk.len() == 2 {
                    next.push(self.and(chunk[0], chunk[1]));
                } else {
                    next.push(chunk[0]);
                }
            }
            eq_bits = next;
        }
        eq_bits[0]
    }

    // -----------------------------------------------------------------------
    // Exact Plonky3 KoalaBear Poseidon2-16 Permutation in R1CS
    // (baseline 296 cons/perm vs RAMZK-06 compact ~500 cons/perm, ~4–5x less nnz!)
    // -----------------------------------------------------------------------

    fn poseidon2_sbox(&mut self, x: &LinExpr) -> FieldVar {
        if self.compact_poseidon2 && x.terms.len() > 2 {
            let v = self.materialize(x);
            let x2 = self.allocate_field(v.value * v.value);
            self.constrain(
                vec![(v.wire, F::ONE)],
                vec![(v.wire, F::ONE)],
                vec![(x2.wire, F::ONE)],
            );
            let x3 = self.allocate_field(x2.value * v.value);
            self.constrain(
                vec![(x2.wire, F::ONE)],
                vec![(v.wire, F::ONE)],
                vec![(x3.wire, F::ONE)],
            );
            return x3;
        }
        let x2 = self.allocate_field(x.value * x.value);
        self.constrain(x.terms.clone(), x.terms.clone(), vec![(x2.wire, F::ONE)]);
        let x3 = self.allocate_field(x2.value * x.value);
        self.constrain(
            vec![(x2.wire, F::ONE)],
            x.terms.clone(),
            vec![(x3.wire, F::ONE)],
        );
        x3
    }

    fn apply_mds_mat4(x: &mut [LinExpr; 4]) {
        let [x0, x1, x2, x3] = x.clone();
        let make = |c0: u32, c1: u32, c2: u32, c3: u32| -> LinExpr {
            let mut acc = x0.scaled(f_u32(c0));
            acc.add_scaled(&x1, f_u32(c1));
            acc.add_scaled(&x2, f_u32(c2));
            acc.add_scaled(&x3, f_u32(c3));
            acc.compact();
            acc
        };
        x[0] = make(2, 3, 1, 1);
        x[1] = make(1, 2, 3, 1);
        x[2] = make(1, 1, 2, 3);
        x[3] = make(3, 1, 1, 2);
    }

    fn apply_external_mds_16(&mut self, state: &mut [LinExpr; 16]) {
        for chunk in state.chunks_exact_mut(4) {
            let mut blk: [LinExpr; 4] = [
                chunk[0].clone(),
                chunk[1].clone(),
                chunk[2].clone(),
                chunk[3].clone(),
            ];
            Self::apply_mds_mat4(&mut blk);
            chunk[0] = blk[0].clone();
            chunk[1] = blk[1].clone();
            chunk[2] = blk[2].clone();
            chunk[3] = blk[3].clone();
        }
        let mut sums: [LinExpr; 4] = std::array::from_fn(|_| LinExpr::zero());
        for k in 0..4 {
            for j in (k..16).step_by(4) {
                sums[k].add_scaled(&state[j], F::ONE);
            }
            sums[k].compact();
            if self.compact_poseidon2 && sums[k].terms.len() > 4 {
                let s_var = self.materialize(&sums[k]);
                sums[k] = LinExpr::from_var(s_var);
            }
        }
        for i in 0..16 {
            state[i].add_scaled(&sums[i % 4], F::ONE);
            state[i].compact();
        }
    }

    fn koalabear_internal_diag_16() -> [F; 16] {
        let inv2 = F::TWO.inverse();
        let inv8 = F::from_u32(8).inverse();
        let inv16 = F::from_u32(16).inverse();
        let inv256 = F::from_u32(256).inverse();
        let inv2_24 = F::from_u32(1u32 << 24).inverse();
        [
            -F::TWO,
            F::ONE,
            F::TWO,
            inv2,
            F::from_u32(3),
            F::from_u32(4),
            -inv2,
            -F::from_u32(3),
            -F::from_u32(4),
            inv256,
            inv8,
            inv2_24,
            -inv256,
            -inv8,
            -inv16,
            -inv2_24,
        ]
    }

    pub fn poseidon2_permute_16(&mut self, state: &mut [LinExpr; 16]) {
        self.poseidon2_permutations += 1;
        let diag = Self::koalabear_internal_diag_16();

        if self.compact_poseidon2 {
            // Materialize any wide input lanes (> 2 terms, e.g., 30-bit bit-packed chunks)
            // BEFORE external MDS so lanes stay O(1) width instead of exploding to 256 terms!
            for lane in state.iter_mut() {
                if lane.terms.len() > 2 {
                    let v = self.materialize(lane);
                    *lane = LinExpr::from_var(v);
                }
            }
        }

        self.apply_external_mds_16(state);

        for rc in KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL {
            for i in 0..16 {
                state[i].add_const(rc[i]);
                state[i].compact();
                let y = self.poseidon2_sbox(&state[i]);
                state[i] = LinExpr::from_var(y);
            }
            self.apply_external_mds_16(state);
        }

        for (round_idx, rc) in KOALABEAR_POSEIDON2_RC_16_INTERNAL.iter().enumerate() {
            state[0].add_const(*rc);
            state[0].compact();
            let y0 = self.poseidon2_sbox(&state[0]);
            state[0] = LinExpr::from_var(y0);

            let mut sum = LinExpr::zero();
            for s in state.iter() {
                sum.add_scaled(s, F::ONE);
            }
            sum.compact();
            if self.compact_poseidon2 && sum.terms.len() > 8 {
                let s_var = self.materialize(&sum);
                sum = LinExpr::from_var(s_var);
            }
            for i in 0..16 {
                let mut nxt = state[i].scaled(diag[i]);
                nxt.add_scaled(&sum, F::ONE);
                nxt.compact();
                state[i] = nxt;
            }
            if self.compact_poseidon2 && round_idx == 9 {
                for lane in state.iter_mut() {
                    if lane.terms.len() > 4 {
                        let v = self.materialize(lane);
                        *lane = LinExpr::from_var(v);
                    }
                }
            }
        }

        if self.compact_poseidon2 {
            for lane in state.iter_mut() {
                if lane.terms.len() > 4 {
                    let v = self.materialize(lane);
                    *lane = LinExpr::from_var(v);
                }
            }
        }

        for rc in KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL {
            for i in 0..16 {
                state[i].add_const(rc[i]);
                state[i].compact();
                let y = self.poseidon2_sbox(&state[i]);
                state[i] = LinExpr::from_var(y);
            }
            self.apply_external_mds_16(state);
        }
    }

    pub fn poseidon2_sponge_hash(&mut self, domain_tag: F, inputs: &[LinExpr]) -> [LinExpr; 8] {
        let mut state: [LinExpr; 16] = std::array::from_fn(|_| LinExpr::zero());
        state[8] = LinExpr::constant(domain_tag);
        state[9] = LinExpr::constant(f_u32(inputs.len() as u32));
        for chunk in inputs.chunks(8) {
            for (i, item) in chunk.iter().enumerate() {
                if self.compact_poseidon2 && item.terms.len() > 2 {
                    let v = self.materialize(item);
                    state[i].add_scaled(&LinExpr::from_var(v), F::ONE);
                } else {
                    state[i].add_scaled(item, F::ONE);
                }
                state[i].compact();
            }
            self.poseidon2_permute_16(&mut state);
        }
        if inputs.is_empty() {
            self.poseidon2_permute_16(&mut state);
        }
        std::array::from_fn(|i| state[i].clone())
    }

    pub fn finish(self) -> (R1csShape<F>, R1csWitness<F>, Vec<F>, usize, usize) {
        let num_vars = self.witness.len();
        let num_io = self.public.len();
        let matrix = |mut entries: Vec<SparseMatEntry<F>>| {
            for entry in &mut entries {
                if entry.col == CONST {
                    entry.col = num_vars;
                } else if entry.col >= CONST - num_io {
                    entry.col = num_vars + (CONST - entry.col);
                }
            }
            SparseMatrix {
                num_rows: self.constraints,
                num_cols: num_vars + num_io + 1,
                entries,
            }
        };
        (
            R1csShape {
                num_cons: self.constraints,
                num_vars,
                num_io,
                a: matrix(self.a),
                b: matrix(self.b),
                c: matrix(self.c),
            },
            R1csWitness { w: self.witness },
            self.public,
            self.sha256_blocks,
            self.poseidon2_permutations,
        )
    }
}

pub fn poseidon2_sponge_hash_plain(domain_tag: F, inputs: &[F]) -> [F; 8] {
    use p3_symmetric::Permutation;
    let perm = p3_koala_bear::default_koalabear_poseidon2_16();
    let mut state = [F::ZERO; 16];
    state[8] = domain_tag;
    state[9] = F::from_u32(inputs.len() as u32);
    for chunk in inputs.chunks(8) {
        for (i, &v) in chunk.iter().enumerate() {
            state[i] += v;
        }
        perm.permute_mut(&mut state);
    }
    if inputs.is_empty() {
        perm.permute_mut(&mut state);
    }
    std::array::from_fn(|i| state[i])
}
