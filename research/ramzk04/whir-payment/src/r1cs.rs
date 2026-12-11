//! Sound Boolean & bounded-integer KoalaBear R1CS circuit for Bitcoin payment inclusion.
//!
//! Public statement (`79` field elements, each a canonical byte `0..255`):
//! - `blockhash_internal[32]` (`SHA256d(header_80)` in internal byte order)
//! - `output_index` (`u32` LE, 4 bytes)
//! - `recipient_script_len` (`u8`, 1 byte, enforced in `1..=34`)
//! - `recipient_script[34]` (canonically zero-padded beyond `recipient_script_len`)
//! - `amount_sat` (`u64` LE, 8 bytes)
//!
//! All other data (`header_80`, `merkle_root`, `txid`, stripped transaction bytes,
//! `vin`/`vout` structure, change outputs, Merkle siblings, transaction index) remain
//! private witness wires.

use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};
use spartan_whir::{R1csShape, R1csWitness, SparseMatEntry, SparseMatrix, engine::F};

use crate::bitcoin_tx::{
    MAX_INPUTS, MAX_MERKLE_DEPTH, MAX_OUTPUTS, MAX_SCRIPT_PUBKEY_LEN, MAX_SCRIPT_SIG_LEN,
    MAX_TX_BLOCKS, MAX_TX_BYTES, MIN_TX_BYTES, PaymentInclusionWitness, PublicPaymentStatement,
};

const CONST: usize = usize::MAX;
type Term = (usize, F);
type Word = [Bit; 32];
pub type Byte = [Bit; 8];

#[derive(Clone, Copy, Debug)]
pub struct Bit {
    wire: Option<usize>,
    value: bool,
}

impl Bit {
    fn constant(value: bool) -> Self {
        Self { wire: None, value }
    }

    fn term(self, coefficient: F) -> Option<Term> {
        match self.wire {
            Some(wire) => Some((wire, coefficient)),
            None if self.value => Some((CONST, coefficient)),
            None => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct FieldVar {
    wire: usize,
    value: F,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CircuitAccounting {
    pub num_cons: usize,
    pub num_vars: usize,
    pub num_io: usize,
    pub nnz_a: usize,
    pub nnz_b: usize,
    pub nnz_c: usize,
    pub padded_cons: usize,
    pub padded_vars: usize,
    pub sha256_compression_blocks: usize,
    pub header_sha256_blocks: usize,
    pub tx_sha256_blocks: usize,
    pub merkle_sha256_blocks: usize,
    pub max_tx_bytes: usize,
    pub max_inputs: usize,
    pub max_outputs: usize,
    pub max_merkle_depth: usize,
}

#[derive(Default)]
struct Builder {
    witness: Vec<F>,
    public: Vec<F>,
    a: Vec<SparseMatEntry<F>>,
    b: Vec<SparseMatEntry<F>>,
    c: Vec<SparseMatEntry<F>>,
    constraints: usize,
    sha256_blocks: usize,
}

fn terms(bits: &[(Bit, F)]) -> Vec<Term> {
    bits.iter()
        .filter_map(|&(bit, coefficient)| bit.term(coefficient))
        .collect()
}

fn f_u32(v: u32) -> F {
    F::from_u32(v)
}

fn byte_val_u8(byte: &Byte) -> u8 {
    byte.iter()
        .enumerate()
        .map(|(i, b)| (b.value as u8) << i)
        .sum()
}

fn byte_terms(byte: &Byte, scale: F) -> Vec<Term> {
    let mut out = Vec::with_capacity(8);
    for (i, bit) in byte.iter().enumerate() {
        let coeff = scale * F::from_u32(1u32 << i);
        if let Some(t) = bit.term(coeff) {
            out.push(t);
        }
    }
    out
}

impl Builder {
    fn constrain(&mut self, a: Vec<Term>, b: Vec<Term>, c: Vec<Term>) {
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

    fn linear_zero(&mut self, expression: Vec<Term>) {
        self.constrain(expression, vec![(CONST, F::ONE)], vec![]);
    }

    fn allocate_bit(&mut self, value: bool, boolean: bool) -> Bit {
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

    fn allocate_field(&mut self, value: F) -> FieldVar {
        let wire = self.witness.len();
        self.witness.push(value);
        FieldVar { wire, value }
    }

    fn mul_terms(&mut self, a: Vec<Term>, a_val: F, b: Vec<Term>, b_val: F) -> FieldVar {
        let out = self.allocate_field(a_val * b_val);
        self.constrain(a, b, vec![(out.wire, F::ONE)]);
        out
    }

    fn input_byte(&mut self, value: u8) -> Byte {
        std::array::from_fn(|bit| self.allocate_bit((value >> bit) & 1 != 0, true))
    }

    fn input_bytes(&mut self, bytes: &[u8]) -> Vec<Byte> {
        bytes.iter().map(|&b| self.input_byte(b)).collect()
    }

    fn constant_byte(value: u8) -> Byte {
        std::array::from_fn(|bit| Bit::constant((value >> bit) & 1 != 0))
    }

    fn constant_bytes(bytes: &[u8]) -> Vec<Byte> {
        bytes.iter().map(|&b| Self::constant_byte(b)).collect()
    }

    fn bind_public_byte(&mut self, byte: &Byte, expected: u8) {
        let public_index = self.public.len();
        self.public.push(F::from_u8(expected));
        let mut expr = byte_terms(byte, F::ONE);
        expr.push((CONST - 1 - public_index, -F::ONE));
        self.linear_zero(expr);
    }

    fn bind_public_bytes(&mut self, bytes: &[Byte], expected: &[u8]) {
        assert_eq!(bytes.len(), expected.len());
        for (b, &e) in bytes.iter().zip(expected) {
            self.bind_public_byte(b, e);
        }
    }

    fn equal_bit(&mut self, a: Bit, b: Bit) {
        self.linear_zero(terms(&[(a, F::ONE), (b, -F::ONE)]));
    }

    fn equal_byte(&mut self, a: &Byte, b: &Byte) {
        for i in 0..8 {
            self.equal_bit(a[i], b[i]);
        }
    }

    fn xor(&mut self, a: Bit, b: Bit) -> Bit {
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

    fn and(&mut self, a: Bit, b: Bit) -> Bit {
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

    fn choose(&mut self, sel: Bit, when_true: Bit, when_false: Bit) -> Bit {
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

    fn choose_byte(&mut self, sel: Bit, when_true: &Byte, when_false: &Byte) -> Byte {
        std::array::from_fn(|i| self.choose(sel, when_true[i], when_false[i]))
    }

    fn majority(&mut self, a: Bit, b: Bit, c: Bit) -> Bit {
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

    /// Integer sum modulo 2^width using 16-bit columns (strictly < 2^20 < P_KoalaBear).
    fn add_words(&mut self, inputs: &[Word]) -> Word {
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

    fn sigma(&mut self, a: Word, x: usize, y: usize, z: usize, shift: bool) -> Word {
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

    fn sha256_compress(&mut self, mut state: [Word; 8], block: &[Byte]) -> [Word; 8] {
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

    fn sha256_initial_state() -> [Word; 8] {
        const INITIAL: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        INITIAL.map(|n| std::array::from_fn(|i| Bit::constant(n & (1 << i) != 0)))
    }

    fn state_to_bytes(state: [Word; 8]) -> [Byte; 32] {
        let mut out = [[Bit::constant(false); 8]; 32];
        for (w_idx, word) in state.into_iter().enumerate() {
            for b in 0..4 {
                out[w_idx * 4 + b] = std::array::from_fn(|j| word[(3 - b) * 8 + j]);
            }
        }
        out
    }

    fn sha256_fixed(&mut self, message: &[Byte]) -> [Byte; 32] {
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

    fn sha256d_fixed(&mut self, message: &[Byte]) -> [Byte; 32] {
        let first = self.sha256_fixed(message);
        self.sha256_fixed(&first)
    }

    /// Enforce `0 <= value <= bound` where `bound < 2^width` via `width`-bit decompositions
    /// of both `value` and `bound - value`.
    fn constrain_u8_range(&mut self, expr: Vec<Term>, value: u32, max_bound: u32, width: usize) {
        assert!(max_bound < (1u32 << width));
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

    /// Allocate a one-hot vector over `start..end` matching `index_expr`.
    fn allocate_onehot(&mut self, index_expr: Vec<Term>, index_val: usize, start: usize, end: usize) -> Vec<Bit> {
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

    /// Dynamically read one byte from `table[start..end]` at `offset_expr` (must lie in `start..end`).
    fn dynamic_read_byte(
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

    /// Compute a single bit `1` iff all 32 bytes of `a` equal `b` (strictly deterministic).
    fn bytes32_equal(&mut self, a: &[Byte; 32], b: &[Byte; 32]) -> Bit {
        // Pack 2 bytes (16 bits) -> check bit-by-bit XNOR and AND-reduce 256 bits.
        // Using 256 XNORs (xnor(x,y) = 1 - xor(x,y)) + binary AND tree = 511 constraints.
        let mut eq_bits = Vec::with_capacity(256);
        for i in 0..32 {
            for j in 0..8 {
                let x = self.xor(a[i][j], b[i][j]);
                let eq = self.allocate_bit(!x.value, false);
                // eq = 1 - x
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

    fn finish(self) -> (R1csShape<F>, R1csWitness<F>, Vec<F>, usize) {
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
        )
    }
}

/// Build the complete KoalaBear R1CS shape, witness, public inputs, and accounting
/// for the RAMZK-04 Bitcoin payment inclusion statement.
pub fn build_payment_inclusion_r1cs(
    statement: &PublicPaymentStatement,
    witness: &PaymentInclusionWitness,
) -> (R1csShape<F>, R1csWitness<F>, Vec<F>, CircuitAccounting) {
    let mut b = Builder::default();

    // -----------------------------------------------------------------------
    // 1. Block Header Anchor: SHA256d(header_80) == public.blockhash_internal
    // -----------------------------------------------------------------------
    let header_bytes: [Byte; 80] = b
        .input_bytes(&witness.header_80)
        .try_into()
        .expect("80 header bytes");
    let header_blocks_before = b.sha256_blocks;
    let computed_blockhash = b.sha256d_fixed(&header_bytes);
    let header_sha256_blocks = b.sha256_blocks - header_blocks_before;
    b.bind_public_bytes(&computed_blockhash, &statement.blockhash_internal);

    let header_merkle_root: [Byte; 32] = header_bytes[36..68].try_into().unwrap();

    // -----------------------------------------------------------------------
    // 2. Stripped Bitcoin Transaction & Variable-Length SHA256d -> txid
    // -----------------------------------------------------------------------
    let tx_len = witness.stripped_tx.len();
    let mut tx_padded_raw = [0u8; MAX_TX_BYTES];
    let copy_len = tx_len.min(MAX_TX_BYTES);
    tx_padded_raw[..copy_len].copy_from_slice(&witness.stripped_tx[..copy_len]);

    let tx_bytes: Vec<Byte> = b.input_bytes(&tx_padded_raw);
    let tx_len_byte = b.input_byte(tx_len as u8);
    let tx_len_expr = byte_terms(&tx_len_byte, F::ONE);

    // One-hot length indicator over 0..=MAX_TX_BYTES (184 positions).
    let len_onehot = b.allocate_onehot(tx_len_expr.clone(), tx_len, 0, MAX_TX_BYTES + 1);
    // Prefix bits: lt[i] = 1 iff i < tx_len.
    // Iteratively: lt[0] = 1 - len_onehot[0]; lt[i] = lt[i-1] - len_onehot[i].
    let mut lt_bits = Vec::with_capacity(MAX_TX_BYTES + 1);
    for i in 0..=MAX_TX_BYTES {
        let lt_bit = b.allocate_bit(i < tx_len, false);
        if i == 0 {
            b.linear_zero(terms(&[
                (lt_bit, F::ONE),
                (len_onehot[0], F::ONE),
                (Bit::constant(true), -F::ONE),
            ]));
        } else {
            b.linear_zero(terms(&[
                (lt_bit, F::ONE),
                (len_onehot[i], F::ONE),
                (lt_bits[i - 1], -F::ONE),
            ]));
        }
        lt_bits.push(lt_bit);
    }

    // Enforce MIN_TX_BYTES (60) <= tx_len <= MAX_TX_BYTES (183) and tx_len != 64.
    b.equal_bit(lt_bits[MIN_TX_BYTES - 1], Bit::constant(true));
    b.equal_bit(len_onehot[64], Bit::constant(false));
    // Canonical zero-padding of tx_bytes[i] for i >= tx_len: (1 - lt[i]) * tx_val[i] == 0.
    for i in 0..MAX_TX_BYTES {
        b.constrain(
            terms(&[(Bit::constant(true), F::ONE), (lt_bits[i], -F::ONE)]),
            byte_terms(&tx_bytes[i], F::ONE),
            vec![],
        );
    }

    // use_3_blocks = (tx_len >= 120) == lt_bits[119].
    let use_3_blocks = lt_bits[119];
    // Bit-length big-endian 16-bit footer for tx_len * 8:
    // len_hi = tx_len >> 5 (bits 5..8), len_lo = (tx_len & 0x1f) << 3 (bits 0..5).
    let len_hi_val = ((tx_len * 8) >> 8) as u8;
    let len_lo_val = ((tx_len * 8) & 0xff) as u8;
    let mut len_hi_expr = Vec::new();
    for k in 0..3 {
        if let Some(t) = tx_len_byte[5 + k].term(f_u32(1 << k)) {
            len_hi_expr.push(t);
        }
    }
    let mut len_lo_expr = Vec::new();
    for k in 0..5 {
        if let Some(t) = tx_len_byte[k].term(f_u32(1 << (k + 3))) {
            len_lo_expr.push(t);
        }
    }

    // Construct exact padded 3-block (192-byte) SHA-256 input buffer.
    let mut sha_padded = Vec::with_capacity(MAX_TX_BLOCKS * 64);
    for i in 0..(MAX_TX_BLOCKS * 64) {
        let expected_pad_u8 = if i < tx_len {
            tx_padded_raw[i]
        } else if i == tx_len {
            0x80
        } else if !use_3_blocks.value && i == 126 {
            len_hi_val
        } else if !use_3_blocks.value && i == 127 {
            len_lo_val
        } else if use_3_blocks.value && i == 190 {
            len_hi_val
        } else if use_3_blocks.value && i == 191 {
            len_lo_val
        } else {
            0u8
        };
        let pad_byte = b.input_byte(expected_pad_u8);
        if i < MAX_TX_BYTES {
            let msg_prod = b.mul_terms(
                terms(&[(lt_bits[i], F::ONE)]),
                if lt_bits[i].value { F::ONE } else { F::ZERO },
                byte_terms(&tx_bytes[i], F::ONE),
                f_u32(tx_padded_raw[i] as u32),
            );
            let mut eq_expr = byte_terms(&pad_byte, F::ONE);
            eq_expr.push((msg_prod.wire, -F::ONE));
            eq_expr.push(len_onehot[i].term(-f_u32(128)).unwrap());
            if i == 126 {
                let f2 = b.mul_terms(
                    terms(&[(Bit::constant(true), F::ONE), (use_3_blocks, -F::ONE)]),
                    if !use_3_blocks.value { F::ONE } else { F::ZERO },
                    len_hi_expr.clone(),
                    f_u32(len_hi_val as u32),
                );
                eq_expr.push((f2.wire, -F::ONE));
            } else if i == 127 {
                let f2 = b.mul_terms(
                    terms(&[(Bit::constant(true), F::ONE), (use_3_blocks, -F::ONE)]),
                    if !use_3_blocks.value { F::ONE } else { F::ZERO },
                    len_lo_expr.clone(),
                    f_u32(len_lo_val as u32),
                );
                eq_expr.push((f2.wire, -F::ONE));
            }
            b.linear_zero(eq_expr);
        } else if i == MAX_TX_BYTES {
            // Byte 183: 0x80 iff tx_len == 183, else 0.
            let mut eq_expr = byte_terms(&pad_byte, F::ONE);
            eq_expr.push(len_onehot[MAX_TX_BYTES].term(-f_u32(128)).unwrap());
            b.linear_zero(eq_expr);
        } else if i == 190 {
            let f3 = b.mul_terms(
                terms(&[(use_3_blocks, F::ONE)]),
                if use_3_blocks.value { F::ONE } else { F::ZERO },
                len_hi_expr.clone(),
                f_u32(len_hi_val as u32),
            );
            let mut eq_expr = byte_terms(&pad_byte, F::ONE);
            eq_expr.push((f3.wire, -F::ONE));
            b.linear_zero(eq_expr);
        } else if i == 191 {
            let f3 = b.mul_terms(
                terms(&[(use_3_blocks, F::ONE)]),
                if use_3_blocks.value { F::ONE } else { F::ZERO },
                len_lo_expr.clone(),
                f_u32(len_lo_val as u32),
            );
            let mut eq_expr = byte_terms(&pad_byte, F::ONE);
            eq_expr.push((f3.wire, -F::ONE));
            b.linear_zero(eq_expr);
        } else {
            // Bytes 184..190 are always 0.
            let zero_b = Builder::constant_byte(0);
            b.equal_byte(&pad_byte, &zero_b);
        }
        sha_padded.push(pad_byte);
    }

    let tx_blocks_before = b.sha256_blocks;
    let s0 = Builder::sha256_initial_state();
    let s1 = b.sha256_compress(s0, &sha_padded[0..64]);
    let s2 = b.sha256_compress(s1, &sha_padded[64..128]);
    let s3 = b.sha256_compress(s2, &sha_padded[128..192]);
    let digest2 = Builder::state_to_bytes(s2);
    let digest3 = Builder::state_to_bytes(s3);
    let inner_tx_digest: [Byte; 32] =
        std::array::from_fn(|i| b.choose_byte(use_3_blocks, &digest3[i], &digest2[i]));
    let txid_bytes = b.sha256_fixed(&inner_tx_digest);
    let tx_sha256_blocks = b.sha256_blocks - tx_blocks_before;

    // -----------------------------------------------------------------------
    // 3. Structural Stripped-Transaction Parser & Output Binding
    // -----------------------------------------------------------------------
    let parsed = &witness.parsed_tx;
    let num_inputs = parsed.inputs.len();
    let has_in1 = b.allocate_bit(num_inputs == 2, true);
    // vin_count (byte 4) == 1 + has_in1 -> enforces 1 <= vin_count <= 2 and rejects SegWit 0x00 marker.
    let mut vin_eq = byte_terms(&tx_bytes[4], F::ONE);
    vin_eq.push((CONST, -F::ONE));
    vin_eq.push(has_in1.term(-F::ONE).unwrap());
    b.linear_zero(vin_eq);

    // Input 0 starts at offset 5; scriptSig_len is at fixed offset 5 + 36 = 41.
    let in0_script_len = parsed.inputs[0].script_sig_len;
    b.constrain_u8_range(
        byte_terms(&tx_bytes[41], F::ONE),
        in0_script_len as u32,
        MAX_SCRIPT_SIG_LEN as u32,
        6,
    );
    let pos_after_in0_val = 46 + in0_script_len;
    let pos_after_in0 = b.allocate_field(f_u32(pos_after_in0_val as u32));
    {
        let mut expr = byte_terms(&tx_bytes[41], F::ONE);
        expr.push((CONST, f_u32(46)));
        expr.push((pos_after_in0.wire, -F::ONE));
        b.linear_zero(expr);
    }

    // Input 1 (optional): scriptSig_len at offset pos_after_in0 + 36 (always in 82..=122).
    let in1_script_offset_val = pos_after_in0_val + 36;
    let in1_script_len_byte = b.dynamic_read_byte(
        &tx_bytes,
        vec![(pos_after_in0.wire, F::ONE), (CONST, f_u32(36))],
        in1_script_offset_val,
        82,
        123,
    );
    let in1_script_len_raw = byte_val_u8(&in1_script_len_byte) as usize;
    let in1_script_len_eff = if has_in1.value { in1_script_len_raw } else { 0 };
    let in1_script_len_masked = b.mul_terms(
        terms(&[(has_in1, F::ONE)]),
        if has_in1.value { F::ONE } else { F::ZERO },
        byte_terms(&in1_script_len_byte, F::ONE),
        f_u32(in1_script_len_raw as u32),
    );
    b.constrain_u8_range(
        vec![(in1_script_len_masked.wire, F::ONE)],
        in1_script_len_eff as u32,
        MAX_SCRIPT_SIG_LEN as u32,
        6,
    );

    // pos_vout_count = pos_after_in0 + 41 * has_in1 + in1_script_len_masked
    let pos_vout_count_val = pos_after_in0_val + if has_in1.value { 41 + in1_script_len_eff } else { 0 };
    let pos_vout_count = b.allocate_field(f_u32(pos_vout_count_val as u32));
    b.linear_zero(vec![
        (pos_after_in0.wire, F::ONE),
        has_in1.term(f_u32(41)).unwrap(),
        (in1_script_len_masked.wire, F::ONE),
        (pos_vout_count.wire, -F::ONE),
    ]);

    // Read vout_count at pos_vout_count (must lie in 0..MAX_TX_BYTES) and enforce 1 <= vout_count <= MAX_OUTPUTS.
    let vout_count_byte = b.dynamic_read_byte(
        &tx_bytes,
        vec![(pos_vout_count.wire, F::ONE)],
        pos_vout_count_val,
        0,
        MAX_TX_BYTES,
    );
    let vout_count = parsed.outputs.len();
    let vout_count_oh = b.allocate_onehot(
        byte_terms(&vout_count_byte, F::ONE),
        vout_count,
        1,
        MAX_OUTPUTS + 1,
    );
    // out_active[j] = 1 iff j < vout_count (for j in 0..MAX_OUTPUTS).
    let mut out_active = Vec::with_capacity(MAX_OUTPUTS);
    for j in 0..MAX_OUTPUTS {
        let act = b.allocate_bit(j < vout_count, false);
        let mut expr = vec![act.term(-F::ONE).unwrap()];
        for k in (j + 1)..=MAX_OUTPUTS {
            expr.push(vout_count_oh[k - 1].term(F::ONE).unwrap());
        }
        b.linear_zero(expr);
        out_active.push(act);
    }

    // Walk outputs 0..MAX_OUTPUTS tracking exact byte cursor out_start[0..=MAX_OUTPUTS].
    let mut out_starts = Vec::with_capacity(MAX_OUTPUTS + 1);
    let mut cur_out_offset_val = pos_vout_count_val + 1;
    let out0_start = b.allocate_field(f_u32(cur_out_offset_val as u32));
    b.linear_zero(vec![
        (pos_vout_count.wire, F::ONE),
        (CONST, F::ONE),
        (out0_start.wire, -F::ONE),
    ]);
    out_starts.push(out0_start);

    for j in 0..MAX_OUTPUTS {
        let act = out_active[j];
        let start_var = out_starts[j];
        // Effective script_len offset = act * (out_start[j] + 8) -> 0 when inactive (always in bounds!).
        let eff_len_off_val = if act.value { cur_out_offset_val + 8 } else { 0 };
        let eff_len_off = b.mul_terms(
            terms(&[(act, F::ONE)]),
            if act.value { F::ONE } else { F::ZERO },
            vec![(start_var.wire, F::ONE), (CONST, f_u32(8))],
            f_u32((cur_out_offset_val + 8) as u32),
        );
        let raw_slen_byte = b.dynamic_read_byte(
            &tx_bytes,
            vec![(eff_len_off.wire, F::ONE)],
            eff_len_off_val,
            0,
            MAX_TX_BYTES,
        );
        let raw_slen = byte_val_u8(&raw_slen_byte) as usize;
        let eff_slen_val = if act.value { raw_slen } else { 0 };
        let eff_slen = b.mul_terms(
            terms(&[(act, F::ONE)]),
            if act.value { F::ONE } else { F::ZERO },
            byte_terms(&raw_slen_byte, F::ONE),
            f_u32(raw_slen as u32),
        );
        // When active: 1 <= eff_slen <= 34  <=>  0 <= eff_slen - act <= 33 (6-bit range).
        let slen_minus_act_val = eff_slen_val.saturating_sub(act.value as usize);
        b.constrain_u8_range(
            vec![(eff_slen.wire, F::ONE), act.term(-F::ONE).unwrap()],
            slen_minus_act_val as u32,
            (MAX_SCRIPT_PUBKEY_LEN - 1) as u32,
            6,
        );

        let next_off_val = cur_out_offset_val + if act.value { 9 + eff_slen_val } else { 0 };
        let next_start = b.allocate_field(f_u32(next_off_val as u32));
        b.linear_zero(vec![
            (start_var.wire, F::ONE),
            act.term(f_u32(9)).unwrap(),
            (eff_slen.wire, F::ONE),
            (next_start.wire, -F::ONE),
        ]);
        out_starts.push(next_start);
        cur_out_offset_val = next_off_val;
    }

    // Exact end-of-transaction locktime alignment: out_starts[MAX_OUTPUTS] + 4 == tx_len.
    {
        let mut expr = tx_len_expr.clone();
        expr.push((out_starts[MAX_OUTPUTS].wire, -F::ONE));
        expr.push((CONST, -f_u32(4)));
        b.linear_zero(expr);
    }

    // -----------------------------------------------------------------------
    // 4. Target Output Index, Amount, and Script Binding (Public Statement)
    // -----------------------------------------------------------------------
    let output_index_le = statement.output_index.to_le_bytes();
    let out_idx_bytes = b.input_bytes(&output_index_le);
    b.bind_public_bytes(&out_idx_bytes, &output_index_le);
    // High 3 bytes of u32 output_index must be zero (output_index < MAX_OUTPUTS).
    let zero_byte = Builder::constant_byte(0);
    b.equal_byte(&out_idx_bytes[1], &zero_byte);
    b.equal_byte(&out_idx_bytes[2], &zero_byte);
    b.equal_byte(&out_idx_bytes[3], &zero_byte);

    let target_idx = statement.output_index as usize;
    let target_idx_oh = b.allocate_onehot(
        byte_terms(&out_idx_bytes[0], F::ONE),
        target_idx,
        0,
        MAX_OUTPUTS,
    );
    // Enforce output_index < vout_count: target_idx_oh[j] * (1 - out_active[j]) == 0.
    for j in 0..MAX_OUTPUTS {
        b.constrain(
            terms(&[(target_idx_oh[j], F::ONE)]),
            terms(&[(Bit::constant(true), F::ONE), (out_active[j], -F::ONE)]),
            vec![],
        );
    }

    // Compute target_offset = sum_j target_idx_oh[j] * out_starts[j].
    let target_offset_val = parsed
        .outputs
        .get(target_idx)
        .map(|o| o.offset)
        .unwrap_or(0);
    let mut target_offset_terms = Vec::with_capacity(MAX_OUTPUTS + 1);
    for j in 0..MAX_OUTPUTS {
        let prod = b.mul_terms(
            terms(&[(target_idx_oh[j], F::ONE)]),
            if target_idx_oh[j].value { F::ONE } else { F::ZERO },
            vec![(out_starts[j].wire, F::ONE)],
            out_starts[j].value,
        );
        target_offset_terms.push((prod.wire, F::ONE));
    }
    let target_offset = b.allocate_field(f_u32(target_offset_val as u32));
    target_offset_terms.push((target_offset.wire, -F::ONE));
    b.linear_zero(target_offset_terms);

    // Extract 43-byte output slice [amount(8) || script_len(1) || script(34)] at target_offset
    // via 15 3-byte (24-bit < P_KoalaBear) packed chunks.
    const OUT_SLICE_LEN: usize = 8 + 1 + MAX_SCRIPT_PUBKEY_LEN; // 43 bytes
    let mut raw_out_u8 = [0u8; OUT_SLICE_LEN];
    for d in 0..OUT_SLICE_LEN {
        if target_offset_val + d < MAX_TX_BYTES {
            raw_out_u8[d] = tx_padded_raw[target_offset_val + d];
        }
    }
    let raw_out_bytes: Vec<Byte> = b.input_bytes(&raw_out_u8);
    let target_sel = b.allocate_onehot(
        vec![(target_offset.wire, F::ONE)],
        target_offset_val,
        0,
        MAX_TX_BYTES,
    );

    const NUM_CHUNKS: usize = OUT_SLICE_LEN.div_ceil(3); // 15 chunks
    for c in 0..NUM_CHUNKS {
        let mut expected_chunk_neg = Vec::new();
        for lane in 0..3 {
            let d = c * 3 + lane;
            if d < OUT_SLICE_LEN {
                let scale = -f_u32(1u32 << (lane * 8));
                expected_chunk_neg.extend(byte_terms(&raw_out_bytes[d], scale));
            }
        }
        for (k, &sel_bit) in target_sel.iter().enumerate() {
            let mut diff = expected_chunk_neg.clone();
            for lane in 0..3 {
                let d = c * 3 + lane;
                if d < OUT_SLICE_LEN && k + d < MAX_TX_BYTES {
                    let scale = f_u32(1u32 << (lane * 8));
                    diff.extend(byte_terms(&tx_bytes[k + d], scale));
                }
            }
            b.constrain(terms(&[(sel_bit, F::ONE)]), diff, vec![]);
        }
    }

    // Bind recipient_script_len (1 byte) and enforce 1 <= recipient_script_len <= 34.
    let script_len_byte = raw_out_bytes[8];
    b.bind_public_byte(&script_len_byte, statement.recipient_script_len);
    let slen_oh = b.allocate_onehot(
        byte_terms(&script_len_byte, F::ONE),
        statement.recipient_script_len as usize,
        1,
        MAX_SCRIPT_PUBKEY_LEN + 1,
    );
    // Prefix active bits: script_byte_active[s] = 1 iff s < recipient_script_len.
    let mut script_byte_active = Vec::with_capacity(MAX_SCRIPT_PUBKEY_LEN);
    for s in 0..MAX_SCRIPT_PUBKEY_LEN {
        let act = b.allocate_bit(s < statement.recipient_script_len as usize, false);
        let mut expr = vec![act.term(-F::ONE).unwrap()];
        for l in (s + 1)..=MAX_SCRIPT_PUBKEY_LEN {
            expr.push(slen_oh[l - 1].term(F::ONE).unwrap());
        }
        b.linear_zero(expr);
        script_byte_active.push(act);
    }

    // Bind public recipient_script[34] with exact match on active bytes and canonical zero-padding.
    let mut masked_script_bytes = Vec::with_capacity(MAX_SCRIPT_PUBKEY_LEN);
    for s in 0..MAX_SCRIPT_PUBKEY_LEN {
        let raw_b = raw_out_bytes[9 + s];
        let masked_b: Byte = std::array::from_fn(|bit| b.and(script_byte_active[s], raw_b[bit]));
        masked_script_bytes.push(masked_b);
    }
    b.bind_public_bytes(&masked_script_bytes, &statement.recipient_script);

    // Bind public amount_sat (8 bytes LE).
    b.bind_public_bytes(&raw_out_bytes[0..8], &statement.amount_sat.to_le_bytes());

    // -----------------------------------------------------------------------
    // 5. Merkle Inclusion Path: txid -> header_merkle_root (depth <= 4)
    // -----------------------------------------------------------------------
    let merkle_active: [Bit; MAX_MERKLE_DEPTH] =
        std::array::from_fn(|l| b.allocate_bit(witness.merkle_active[l], true));
    let merkle_is_right: [Bit; MAX_MERKLE_DEPTH] =
        std::array::from_fn(|l| b.allocate_bit(witness.merkle_is_right[l], true));
    let merkle_siblings: [[Byte; 32]; MAX_MERKLE_DEPTH] = std::array::from_fn(|l| {
        b.input_bytes(&witness.merkle_siblings[l])
            .try_into()
            .unwrap()
    });

    // Enforce monotonic active flags: active[l+1] * (1 - active[l]) == 0.
    for l in 0..(MAX_MERKLE_DEPTH - 1) {
        b.constrain(
            terms(&[(merkle_active[l + 1], F::ONE)]),
            terms(&[(Bit::constant(true), F::ONE), (merkle_active[l], -F::ONE)]),
            vec![],
        );
    }
    // Enforce inactive levels have is_right == 0: (1 - active[l]) * is_right[l] == 0.
    for l in 0..MAX_MERKLE_DEPTH {
        b.constrain(
            terms(&[(Bit::constant(true), F::ONE), (merkle_active[l], -F::ONE)]),
            terms(&[(merkle_is_right[l], F::ONE)]),
            vec![],
        );
    }

    let merkle_blocks_before = b.sha256_blocks;
    let mut cur = txid_bytes;
    for l in 0..MAX_MERKLE_DEPTH {
        // Anti-CVE-2012-2459 duplicate-right guard: forbid (active && is_right && sibling == cur).
        let eq_sib = b.bytes32_equal(&cur, &merkle_siblings[l]);
        let act_and_right = b.and(merkle_active[l], merkle_is_right[l]);
        b.constrain(
            terms(&[(act_and_right, F::ONE)]),
            terms(&[(eq_sib, F::ONE)]),
            vec![],
        );

        let mut pair = Vec::with_capacity(64);
        for i in 0..32 {
            pair.push(b.choose_byte(merkle_is_right[l], &merkle_siblings[l][i], &cur[i]));
        }
        for i in 0..32 {
            pair.push(b.choose_byte(merkle_is_right[l], &cur[i], &merkle_siblings[l][i]));
        }
        let hashed = b.sha256d_fixed(&pair);
        cur = std::array::from_fn(|i| b.choose_byte(merkle_active[l], &hashed[i], &cur[i]));
    }
    let merkle_sha256_blocks = b.sha256_blocks - merkle_blocks_before;

    // Enforce final Merkle root equals header_80[36..68].
    for i in 0..32 {
        b.equal_byte(&cur[i], &header_merkle_root[i]);
    }

    let (shape, r1cs_witness, public_inputs, total_sha256_blocks) = b.finish();
    let accounting = CircuitAccounting {
        num_cons: shape.num_cons,
        num_vars: shape.num_vars,
        num_io: shape.num_io,
        nnz_a: shape.a.entries.len(),
        nnz_b: shape.b.entries.len(),
        nnz_c: shape.c.entries.len(),
        padded_cons: shape.num_cons.next_power_of_two(),
        padded_vars: shape.num_vars.max(shape.num_io + 1).next_power_of_two(),
        sha256_compression_blocks: total_sha256_blocks,
        header_sha256_blocks,
        tx_sha256_blocks,
        merkle_sha256_blocks,
        max_tx_bytes: MAX_TX_BYTES,
        max_inputs: MAX_INPUTS,
        max_outputs: MAX_OUTPUTS,
        max_merkle_depth: MAX_MERKLE_DEPTH,
    };
    debug_assert_eq!(public_inputs.len(), 79);
    debug_assert_eq!(
        public_inputs
            .iter()
            .map(|x| x.as_canonical_u32() as u8)
            .collect::<Vec<_>>(),
        statement.to_public_bytes()
    );
    (shape, r1cs_witness, public_inputs, accounting)
}
