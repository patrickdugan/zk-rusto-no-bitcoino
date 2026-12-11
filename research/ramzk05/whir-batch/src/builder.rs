//! Shared KoalaBear R1CS Builder with exact SHA-256 and exact Plonky3 Poseidon2-16 gadgets.

use p3_field::{Field, PrimeCharacteristicRing};
use p3_koala_bear::{
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
    KOALABEAR_POSEIDON2_RC_16_INTERNAL,
};
use spartan_whir::{R1csShape, R1csWitness, SparseMatEntry, SparseMatrix, engine::F};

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

/// Linear combination of R1CS witness/constant columns plus its concrete witness value.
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

    /// Merge duplicate column indices so sparse R1CS matrices stay minimal.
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

#[derive(Default)]
pub struct Builder {
    pub witness: Vec<F>,
    pub public: Vec<F>,
    pub a: Vec<SparseMatEntry<F>>,
    pub b: Vec<SparseMatEntry<F>>,
    pub c: Vec<SparseMatEntry<F>>,
    pub constraints: usize,
    pub sha256_blocks: usize,
    pub poseidon2_permutations: usize,
}

impl Builder {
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

    /// Allocate a public input column directly and return its virtual column index (`CONST - 1 - idx`).
    pub fn allocate_public(&mut self, value: F) -> (usize, F) {
        let public_index = self.public.len();
        self.public.push(value);
        (CONST - 1 - public_index, value)
    }

    /// Bind a linear expression `expr` to a newly allocated public input equal to `expected`.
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

    /// Integer sum modulo 2^32 using 16-bit columns (strictly < 2^20 < P_KoalaBear).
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

    /// Enforce `0 <= value <= max_bound` where `max_bound < 2^width` (`width <= 30`) via
    /// `width`-bit decompositions of both `value` and `max_bound - value`.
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

    /// Compute a single bit `1` iff all 32 bytes of `a` equal `b`.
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
    // Exact Plonky3 KoalaBear Poseidon2-16 Permutation in R1CS (296 constraints/perm)
    // -----------------------------------------------------------------------

    fn poseidon2_sbox(&mut self, x: &LinExpr) -> FieldVar {
        let x2 = self.allocate_field(x.value * x.value);
        self.constrain(x.terms.clone(), x.terms.clone(), vec![(x2.wire, F::ONE)]);
        let x3 = self.allocate_field(x2.value * x.value);
        self.constrain(vec![(x2.wire, F::ONE)], x.terms.clone(), vec![(x3.wire, F::ONE)]);
        x3
    }

    fn apply_mds_mat4(x: &mut [LinExpr; 4]) {
        // M_4 = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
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

    fn apply_external_mds_16(state: &mut [LinExpr; 16]) {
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

    /// Execute Plonky3's exact `default_koalabear_poseidon2_16()` permutation in R1CS
    /// (`8*16*2 + 20*2 = 296` constraints per permutation).
    pub fn poseidon2_permute_16(&mut self, state: &mut [LinExpr; 16]) {
        self.poseidon2_permutations += 1;
        let diag = Self::koalabear_internal_diag_16();

        // Initial external MDS layer (matches Plonky3 `external_initial_permute_state`).
        Self::apply_external_mds_16(state);

        // 4 initial full rounds.
        for rc in KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL {
            for i in 0..16 {
                state[i].add_const(rc[i]);
                state[i].compact();
                let y = self.poseidon2_sbox(&state[i]);
                state[i] = LinExpr::from_var(y);
            }
            Self::apply_external_mds_16(state);
        }

        // 20 partial rounds (S-box on lane 0 only; linear layer s -> (1 + Diag(V)) s).
        for rc in KOALABEAR_POSEIDON2_RC_16_INTERNAL {
            state[0].add_const(rc);
            state[0].compact();
            let y0 = self.poseidon2_sbox(&state[0]);
            state[0] = LinExpr::from_var(y0);

            let mut sum = LinExpr::zero();
            for s in state.iter() {
                sum.add_scaled(s, F::ONE);
            }
            sum.compact();
            for i in 0..16 {
                let mut nxt = state[i].scaled(diag[i]);
                nxt.add_scaled(&sum, F::ONE);
                nxt.compact();
                state[i] = nxt;
            }
        }

        // 4 terminal full rounds.
        for rc in KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL {
            for i in 0..16 {
                state[i].add_const(rc[i]);
                state[i].compact();
                let y = self.poseidon2_sbox(&state[i]);
                state[i] = LinExpr::from_var(y);
            }
            Self::apply_external_mds_16(state);
        }
    }

    /// Sponge hash over KoalaBear elements using Poseidon2-16 (rate = 8, capacity = 8 -> 248-bit capacity),
    /// matching plain `poseidon2_sponge_hash_16` bit-for-bit.
    pub fn poseidon2_sponge_hash(&mut self, domain_tag: F, inputs: &[LinExpr]) -> [LinExpr; 8] {
        let mut state: [LinExpr; 16] = std::array::from_fn(|_| LinExpr::zero());
        // Domain separation in capacity lanes (lanes 8..16).
        state[8] = LinExpr::constant(domain_tag);
        state[9] = LinExpr::constant(f_u32(inputs.len() as u32));
        for chunk in inputs.chunks(8) {
            for (i, item) in chunk.iter().enumerate() {
                state[i].add_scaled(item, F::ONE);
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

/// Out-of-circuit reference Poseidon2-16 sponge (rate = 8, capacity = 8) using Plonky3's
/// `default_koalabear_poseidon2_16()`, matching `Builder::poseidon2_sponge_hash` bit-for-bit.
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
