//! Six Specialized BitVM3 Local Transition Circuits for Interactive WHIR-SPARK Trace Bisection
//! (`WHIR-BITVM-TRACE-03`, Requirement 5).
//!
//! Each circuit takes a canonical encoded `StepWitness` bit-vector (plus the committed
//! `(prev_state_hash, claimed_next_state_hash)` endpoints from bisection!) and outputs a
//! single Boolean wire `accept`:
//! - `accept == TRUE` iff `prev` opens `prev_state_hash`, `next` opens `claimed_next_state_hash`,
//!   all sub-hashes (`tr_hash`, `leaf24_hash`, `regs_hash`) and SHA-256 Merkle paths (`mem_root`,
//!   `proof_tape_root`) open validly, and the exact local transition rule holds!
//! - `accept == FALSE` on ANY invalid transition -> evaluator obtains `reject_label` and immediately
//!   slashes the cheating operator on Bitcoin L1 Taproot Leaf 1!
//!
//! Every single circuit stays well below `40 MiB` one-time garbled ciphertext (~25x-130x below
//! the `< 1 GiB` research target, and ~2,500x-15,000x smaller than the monolithic 6.299B-gate verifier).

use garbled_snark_verifier::{
    CircuitContext, WireId,
    circuit::{FALSE_WIRE, TRUE_WIRE},
};
use m12_gates::{self as g, W};
use m14_circuit::field::{self as f, Fe};

use crate::{
    fast_field as ff,
    poseidon,
    quintic::{self as q, Q},
    sha256_circuit::{
        ByteW, Digest256, Word32, const_byte, digest_to_bytes, digest256_eq, sha256_bytes,
        sha256_merkle_root_from_path, word32_to_le_bytes,
    },
    sumcheck,
    trace_vm::{
        MEM_DEPTH, MT_ASSERT_U_EQ, MT_HALT_ACCEPT, MT_MEM_LOAD, MT_MEM_STORE, MT_PROOF_READ_WORD,
        MT_REG_ROUTE, MT_SET_CONST_U0, MT_TR_OBSERVE_U0, MT_TR_POW_CHECK, MT_TR_SLOT_IO,
        MT_TR_SQUEEZE_U0, NativeDuplexState, PROOF_TAPE_DEPTH, QA_ADD, QA_EQ_ASSERT, QA_MUL,
        QA_MUL_BASE, QA_MUL_X, QA_SPARTAN_CUBIC, QA_SPARTAN_QUAD, QA_SQUARE, QA_SUB, QA_WHIR_QUAD,
        RR_CONST_TO_Q, RR_Q_COORD_TO_U0, RR_Q_TO_Q, RR_Q_TO_U, RR_U_TO_Q, RR_U_TO_U,
        RR_U0_TO_Q_COORD, RR_ZERO_U, StepKind, StepPayload, StepWitness, TAG_CKPT, TAG_L24,
        TAG_REGS, TAG_TR, VmCheckpointHeader, VmRegs, WF_FOLD_BASE, WF_FOLD_QUINTIC,
        WF_HORNER_BASE, WF_POW_BASE,
    },
};

// ---------------------------------------------------------------------------
// Bit Packing / Unpacking Helpers (exact LSB-first wire conventions)
// ---------------------------------------------------------------------------

fn push_bool(out: &mut Vec<bool>, v: bool) {
    out.push(v);
}

fn push_u8(out: &mut Vec<bool>, v: u8) {
    for i in 0..8 {
        out.push(((v >> i) & 1) == 1);
    }
}

fn push_u32(out: &mut Vec<bool>, v: u32) {
    for i in 0..32 {
        out.push(((v >> i) & 1) == 1);
    }
}

fn push_bytes32(out: &mut Vec<bool>, bs: &[u8; 32]) {
    for &b in bs {
        push_u8(out, b);
    }
}

fn push_u32_slice(out: &mut Vec<bool>, xs: &[u32]) {
    for &x in xs {
        push_u32(out, x);
    }
}

fn push_header(out: &mut Vec<bool>, h: &VmCheckpointHeader) {
    push_u32(out, h.pc);
    push_u32(out, h.proof_cursor);
    push_bool(out, h.acc_ok);
    push_bool(out, h.halted);
    push_bytes32(out, &h.proof_tape_root);
    push_bytes32(out, &h.statement_vk_root);
    push_bytes32(out, &h.mem_root);
    push_bytes32(out, &h.tr_hash);
    push_bytes32(out, &h.leaf24_hash);
    push_bytes32(out, &h.regs_hash);
}

fn push_regs(out: &mut Vec<bool>, r: &VmRegs) {
    for qv in &r.q {
        push_u32_slice(out, qv);
    }
    push_u32_slice(out, &r.u);
}

fn push_tr(out: &mut Vec<bool>, t: &NativeDuplexState) {
    push_u32_slice(out, &t.sponge);
    push_u32_slice(out, &t.input_buf);
    push_u32_slice(out, &t.output_buf);
    push_u8(out, t.input_len);
    push_u8(out, t.output_len);
}

struct WireReader<'a> {
    w: &'a [W],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(w: &'a [W]) -> Self {
        Self { w, pos: 0 }
    }

    fn bit(&mut self) -> W {
        let v = self.w[self.pos];
        self.pos += 1;
        v
    }

    fn byte(&mut self) -> ByteW {
        let out: ByteW = std::array::from_fn(|i| self.w[self.pos + i]);
        self.pos += 8;
        out
    }

    fn word32(&mut self) -> Word32 {
        let out: Word32 = std::array::from_fn(|i| self.w[self.pos + i]);
        self.pos += 32;
        out
    }

    fn digest256(&mut self) -> Digest256 {
        let out: Digest256 = std::array::from_fn(|i| self.w[self.pos + i]);
        self.pos += 256;
        out
    }

    fn word32_arr<const N: usize>(&mut self) -> [Word32; N] {
        std::array::from_fn(|_| self.word32())
    }

    fn header(&mut self) -> HeaderWires {
        HeaderWires {
            pc: self.word32(),
            proof_cursor: self.word32(),
            acc_ok: self.bit(),
            halted: self.bit(),
            proof_tape_root: self.digest256(),
            statement_vk_root: self.digest256(),
            mem_root: self.digest256(),
            tr_hash: self.digest256(),
            leaf24_hash: self.digest256(),
            regs_hash: self.digest256(),
        }
    }

    fn regs(&mut self) -> RegsWires {
        RegsWires {
            q: std::array::from_fn(|_| std::array::from_fn(|_| self.word32())),
            u: self.word32_arr::<8>(),
        }
    }

    fn tr(&mut self) -> TrWires {
        TrWires {
            sponge: self.word32_arr::<16>(),
            input_buf: self.word32_arr::<8>(),
            output_buf: self.word32_arr::<8>(),
            input_len: self.byte(),
            output_len: self.byte(),
        }
    }

    fn assert_exhausted(&self) {
        assert_eq!(self.pos, self.w.len(), "step circuit input bit length mismatch");
    }
}

struct HeaderWires {
    pc: Word32,
    proof_cursor: Word32,
    acc_ok: W,
    halted: W,
    proof_tape_root: Digest256,
    statement_vk_root: Digest256,
    mem_root: Digest256,
    tr_hash: Digest256,
    leaf24_hash: Digest256,
    regs_hash: Digest256,
}

#[derive(Clone)]
struct RegsWires {
    q: [[Word32; 5]; 4],
    u: [Word32; 8],
}

#[derive(Clone)]
struct TrWires {
    sponge: [Word32; 16],
    input_buf: [Word32; 8],
    output_buf: [Word32; 8],
    input_len: ByteW,
    output_len: ByteW,
}

// ---------------------------------------------------------------------------
// Circuit Equality, Selection & Hashing Sub-Gadgets
// ---------------------------------------------------------------------------

fn bits_eq<C: CircuitContext>(c: &mut C, a: &[W], b: &[W]) -> W {
    assert_eq!(a.len(), b.len());
    let eqs: Vec<W> = a
        .iter()
        .zip(b.iter())
        .map(|(&x, &y)| {
            let d = g::xor(c, x, y);
            g::not(c, d)
        })
        .collect();
    ff::and_all_safe(c, &eqs)
}

fn bit_eq<C: CircuitContext>(c: &mut C, a: W, b: W) -> W {
    let d = g::xor(c, a, b);
    g::not(c, d)
}

fn word32_eq<C: CircuitContext>(c: &mut C, a: &Word32, b: &Word32) -> W {
    bits_eq(c, a, b)
}

fn byte_eq_const<C: CircuitContext>(c: &mut C, b: &ByteW, val: u8) -> W {
    let k = const_byte(val);
    bits_eq(c, b, &k)
}

fn word32_plus_one<C: CircuitContext>(c: &mut C, a: &Word32) -> Word32 {
    let mut out = [FALSE_WIRE; 32];
    let mut carry = TRUE_WIRE;
    for i in 0..32 {
        out[i] = g::xor(c, a[i], carry);
        if i + 1 < 32 {
            carry = g::and(c, a[i], carry);
        }
    }
    out
}

fn word32_is_canonical_koala<C: CircuitContext>(c: &mut C, w: &Word32) -> W {
    let msb_zero = g::not(c, w[31]);
    let canon31 = f::is_canonical(c, &w[..31]);
    g::and(c, msb_zero, canon31)
}

fn word32_to_fe(w: &Word32) -> Fe {
    Fe::from_wires(&w[..31])
}

fn fe_to_word32(fe: &Fe) -> Word32 {
    let mut out = [FALSE_WIRE; 32];
    out[..31].copy_from_slice(&fe.0);
    out[31] = FALSE_WIRE;
    out
}

fn q_words_to_q(qw: &[Word32; 5]) -> Q {
    Q(std::array::from_fn(|i| word32_to_fe(&qw[i])))
}

fn q_to_q_words(qv: &Q) -> [Word32; 5] {
    std::array::from_fn(|i| fe_to_word32(&qv.0[i]))
}

fn select_word32<C: CircuitContext>(c: &mut C, sel: W, when_0: &Word32, when_1: &Word32) -> Word32 {
    std::array::from_fn(|i| g::mux(c, sel, when_0[i], when_1[i]))
}

fn select_q_words<C: CircuitContext>(
    c: &mut C,
    sel: W,
    when_0: &[Word32; 5],
    when_1: &[Word32; 5],
) -> [Word32; 5] {
    std::array::from_fn(|i| select_word32(c, sel, &when_0[i], &when_1[i]))
}

fn select_u8_words<C: CircuitContext>(
    c: &mut C,
    sel: W,
    when_0: &[Word32; 8],
    when_1: &[Word32; 8],
) -> [Word32; 8] {
    std::array::from_fn(|i| select_word32(c, sel, &when_0[i], &when_1[i]))
}

fn hash_header_circuit<C: CircuitContext>(c: &mut C, h: &HeaderWires) -> Digest256 {
    let mut msg: Vec<ByteW> = Vec::with_capacity(224);
    for &b in TAG_CKPT {
        msg.push(const_byte(b));
    }
    msg.extend_from_slice(&word32_to_le_bytes(&h.pc));
    msg.extend_from_slice(&word32_to_le_bytes(&h.proof_cursor));
    msg.push([
        h.acc_ok,
        FALSE_WIRE,
        FALSE_WIRE,
        FALSE_WIRE,
        FALSE_WIRE,
        FALSE_WIRE,
        FALSE_WIRE,
        FALSE_WIRE,
    ]);
    msg.push([
        h.halted,
        FALSE_WIRE,
        FALSE_WIRE,
        FALSE_WIRE,
        FALSE_WIRE,
        FALSE_WIRE,
        FALSE_WIRE,
        FALSE_WIRE,
    ]);
    msg.push(const_byte(0));
    msg.extend_from_slice(&digest_to_bytes(&h.proof_tape_root));
    msg.extend_from_slice(&digest_to_bytes(&h.statement_vk_root));
    msg.extend_from_slice(&digest_to_bytes(&h.mem_root));
    msg.extend_from_slice(&digest_to_bytes(&h.tr_hash));
    msg.extend_from_slice(&digest_to_bytes(&h.leaf24_hash));
    msg.extend_from_slice(&digest_to_bytes(&h.regs_hash));
    debug_assert_eq!(msg.len(), 224);
    sha256_bytes(c, &msg)
}

fn hash_regs_circuit<C: CircuitContext>(c: &mut C, r: &RegsWires) -> Digest256 {
    let mut msg: Vec<ByteW> = Vec::with_capacity(132);
    for &b in TAG_REGS {
        msg.push(const_byte(b));
    }
    for qv in &r.q {
        for w in qv {
            msg.extend_from_slice(&word32_to_le_bytes(w));
        }
    }
    for w in &r.u {
        msg.extend_from_slice(&word32_to_le_bytes(w));
    }
    debug_assert_eq!(msg.len(), 132);
    sha256_bytes(c, &msg)
}

fn hash_tr_circuit<C: CircuitContext>(c: &mut C, t: &TrWires) -> Digest256 {
    let mut msg: Vec<ByteW> = Vec::with_capacity(149);
    for &b in TAG_TR {
        msg.push(const_byte(b));
    }
    for w in &t.sponge {
        msg.extend_from_slice(&word32_to_le_bytes(w));
    }
    for w in &t.input_buf {
        msg.extend_from_slice(&word32_to_le_bytes(w));
    }
    for w in &t.output_buf {
        msg.extend_from_slice(&word32_to_le_bytes(w));
    }
    msg.push(t.input_len);
    msg.push(t.output_len);
    debug_assert_eq!(msg.len(), 149);
    sha256_bytes(c, &msg)
}

fn hash_leaf24_circuit<C: CircuitContext>(c: &mut C, s: &[Word32; 24]) -> Digest256 {
    let mut msg: Vec<ByteW> = Vec::with_capacity(116);
    for &b in TAG_L24 {
        msg.push(const_byte(b));
    }
    for w in s {
        msg.extend_from_slice(&word32_to_le_bytes(w));
    }
    debug_assert_eq!(msg.len(), 116);
    sha256_bytes(c, &msg)
}

fn hash_tagged_slot_circuit<C: CircuitContext>(
    c: &mut C,
    tag_byte: u8,
    idx: &Word32,
    words: &[Word32; 8],
) -> Digest256 {
    let mut msg: Vec<ByteW> = Vec::with_capacity(37);
    msg.push(const_byte(tag_byte));
    msg.extend_from_slice(&word32_to_le_bytes(idx));
    for w in words {
        msg.extend_from_slice(&word32_to_le_bytes(w));
    }
    debug_assert_eq!(msg.len(), 37);
    sha256_bytes(c, &msg)
}

fn regs_eq<C: CircuitContext>(c: &mut C, a: &RegsWires, b: &RegsWires) -> W {
    let mut checks = Vec::with_capacity(28);
    for qi in 0..4 {
        for ci in 0..5 {
            checks.push(word32_eq(c, &a.q[qi][ci], &b.q[qi][ci]));
        }
    }
    for ui in 0..8 {
        checks.push(word32_eq(c, &a.u[ui], &b.u[ui]));
    }
    ff::and_all_safe(c, &checks)
}

fn tr_eq<C: CircuitContext>(c: &mut C, a: &TrWires, b: &TrWires) -> W {
    let mut checks = Vec::with_capacity(34);
    for i in 0..16 {
        checks.push(word32_eq(c, &a.sponge[i], &b.sponge[i]));
    }
    for i in 0..8 {
        checks.push(word32_eq(c, &a.input_buf[i], &b.input_buf[i]));
        checks.push(word32_eq(c, &a.output_buf[i], &b.output_buf[i]));
    }
    checks.push(bits_eq(c, &a.input_len, &b.input_len));
    checks.push(bits_eq(c, &a.output_len, &b.output_len));
    ff::and_all_safe(c, &checks)
}

/// Common header authentication & invariant checks shared by every step circuit.
fn check_common_headers<C: CircuitContext>(
    c: &mut C,
    prev_state_hash: &Digest256,
    claimed_next_state_hash: &Digest256,
    prev: &HeaderWires,
    next: &HeaderWires,
    checks: &mut Vec<W>,
) {
    let got_prev = hash_header_circuit(c, prev);
    let got_next = hash_header_circuit(c, next);
    checks.push(digest256_eq(c, &got_prev, prev_state_hash));
    checks.push(digest256_eq(c, &got_next, claimed_next_state_hash));
    // prev must not already be halted; pc' == pc + 1; immutable roots preserved
    checks.push(g::not(c, prev.halted));
    let pc_p1 = word32_plus_one(c, &prev.pc);
    checks.push(word32_eq(c, &next.pc, &pc_p1));
    checks.push(digest256_eq(c, &next.proof_tape_root, &prev.proof_tape_root));
    checks.push(digest256_eq(c, &next.statement_vk_root, &prev.statement_vk_root));
}

// ---------------------------------------------------------------------------
// Canonical Bit Encoder for ANY `StepWitness` + Public Bisection Endpoints
// ---------------------------------------------------------------------------

/// Encode `(prev_state_hash, claimed_next_state_hash, witness)` into the exact input bit-vector
/// expected by the specialized BitVM3 circuit for `witness.kind`.
pub fn encode_step_witness_bits(
    prev_state_hash: &[u8; 32],
    claimed_next_state_hash: &[u8; 32],
    w: &StepWitness,
) -> Vec<bool> {
    let mut bits = Vec::with_capacity(8192);
    push_bytes32(&mut bits, prev_state_hash);
    push_bytes32(&mut bits, claimed_next_state_hash);
    push_u8(&mut bits, w.sub_op);
    push_header(&mut bits, &w.prev);
    push_header(&mut bits, &w.next);

    match (w.kind, &w.payload) {
        (StepKind::Poseidon2W16, StepPayload::Poseidon2W16 { prev_tr, next_tr }) => {
            push_tr(&mut bits, prev_tr);
            push_tr(&mut bits, next_tr);
        }
        (
            StepKind::Poseidon2W24,
            StepPayload::Poseidon2W24 {
                prev_leaf24,
                next_leaf24,
                slot_lo,
                slot_hi,
                addr_lo,
                addr_hi,
                path_lo,
                path_hi,
                absorb_len,
                reset_before,
                write_digest_to_u,
                prev_regs,
                next_regs,
            },
        ) => {
            push_u32_slice(&mut bits, prev_leaf24);
            push_u32_slice(&mut bits, next_leaf24);
            push_u32_slice(&mut bits, slot_lo);
            push_u32_slice(&mut bits, slot_hi);
            push_u32(&mut bits, *addr_lo);
            push_u32(&mut bits, *addr_hi);
            for sib in path_lo {
                push_bytes32(&mut bits, sib);
            }
            for sib in path_hi {
                push_bytes32(&mut bits, sib);
            }
            push_u8(&mut bits, *absorb_len);
            push_bool(&mut bits, *reset_before);
            push_bool(&mut bits, *write_digest_to_u);
            push_regs(&mut bits, prev_regs);
            push_regs(&mut bits, next_regs);
        }
        (
            StepKind::QuinticArith,
            StepPayload::QuinticArith {
                prev_regs,
                next_regs,
                aux_q,
            },
        ) => {
            push_regs(&mut bits, prev_regs);
            push_regs(&mut bits, next_regs);
            push_u32_slice(&mut bits, aux_q);
        }
        (
            StepKind::WhirFold,
            StepPayload::WhirFold {
                prev_regs,
                next_regs,
                exp_bits,
            },
        ) => {
            push_regs(&mut bits, prev_regs);
            push_regs(&mut bits, next_regs);
            push_u8(&mut bits, *exp_bits);
        }
        (
            StepKind::MerkleOpening,
            StepPayload::MerkleOpening {
                prev_regs,
                next_regs,
                sibling_digest,
                is_right_child,
                mem_addr,
                mem_path,
                check_root,
                expected_root,
            },
        ) => {
            push_regs(&mut bits, prev_regs);
            push_regs(&mut bits, next_regs);
            push_u32_slice(&mut bits, sibling_digest);
            push_bool(&mut bits, *is_right_child);
            push_u32(&mut bits, *mem_addr);
            for sib in mem_path {
                push_bytes32(&mut bits, sib);
            }
            push_bool(&mut bits, *check_root);
            push_u32_slice(&mut bits, expected_root);
        }
        (
            StepKind::MemAndTranscript,
            StepPayload::MemAndTranscript {
                prev_regs,
                next_regs,
                prev_tr,
                next_tr,
                mem_addr,
                mem_old_slot,
                mem_path,
                proof_chunk,
                proof_path,
                imm_u32,
                expected_u,
            },
        ) => {
            push_regs(&mut bits, prev_regs);
            push_regs(&mut bits, next_regs);
            push_tr(&mut bits, prev_tr);
            push_tr(&mut bits, next_tr);
            push_u32(&mut bits, *mem_addr);
            push_u32_slice(&mut bits, mem_old_slot);
            for sib in mem_path {
                push_bytes32(&mut bits, sib);
            }
            push_u32_slice(&mut bits, proof_chunk);
            for sib in proof_path {
                push_bytes32(&mut bits, sib);
            }
            push_u32(&mut bits, *imm_u32);
            push_u32_slice(&mut bits, expected_u);
        }
        _ => panic!("mismatched StepKind and StepPayload"),
    }
    bits
}

// ---------------------------------------------------------------------------
// 1. Specialized Circuit: `StepKind::Poseidon2W16` (Duplex Permutation)
// ---------------------------------------------------------------------------

pub fn step_circuit_poseidon2_w16<C: CircuitContext>(c: &mut C, wires: &Vec<WireId>) -> WireId {
    let mut rd = WireReader::new(wires);
    let prev_sh = rd.digest256();
    let next_sh = rd.digest256();
    let _sub_op = rd.byte();
    let prev = rd.header();
    let next = rd.header();
    let prev_tr = rd.tr();
    let next_tr = rd.tr();
    rd.assert_exhausted();

    let mut checks = Vec::new();
    check_common_headers(c, &prev_sh, &next_sh, &prev, &next, &mut checks);
    checks.push(digest256_eq(c, &next.mem_root, &prev.mem_root));
    checks.push(digest256_eq(c, &next.leaf24_hash, &prev.leaf24_hash));
    checks.push(digest256_eq(c, &next.regs_hash, &prev.regs_hash));
    checks.push(word32_eq(c, &next.proof_cursor, &prev.proof_cursor));
    checks.push(bit_eq(c, next.acc_ok, prev.acc_ok));
    checks.push(g::not(c, next.halted));

    let got_prev_tr = hash_tr_circuit(c, &prev_tr);
    let got_next_tr = hash_tr_circuit(c, &next_tr);
    checks.push(digest256_eq(c, &got_prev_tr, &prev.tr_hash));
    checks.push(digest256_eq(c, &got_next_tr, &next.tr_hash));

    // Check input_len <= 8 and canonical inputs
    let eq_len: [W; 9] = std::array::from_fn(|k| byte_eq_const(c, &prev_tr.input_len, k as u8));
    checks.push(ff::or_all_safe(c, &eq_len));
    let n_nonzero = g::not(c, eq_len[0]);

    for i in 0..16 {
        checks.push(word32_is_canonical_koala(c, &prev_tr.sponge[i]));
    }
    for i in 0..8 {
        checks.push(word32_is_canonical_koala(c, &prev_tr.input_buf[i]));
    }

    // Build absorbed Poseidon2-w16 input state matching Plonky3 DuplexChallenger::duplex!
    let mut s_fe: [Fe; 16] = std::array::from_fn(|i| word32_to_fe(&prev_tr.sponge[i]));
    for i in 0..8 {
        // if n > 0: if i < n -> input_buf[i], else -> 0; if n == 0 -> prev_tr.sponge[i]
        let i_lt_n = ff::or_all_safe(c, &eq_len[(i + 1)..9]);
        let mut in_or_zero = Fe::zero();
        let inp_fe = word32_to_fe(&prev_tr.input_buf[i]);
        for b in 0..31 {
            in_or_zero.0[b] = g::and(c, i_lt_n, inp_fe.0[b]);
        }
        s_fe[i] = f::select(c, n_nonzero, &s_fe[i], &in_or_zero);
    }
    // s_fe[8] += n (as 4-bit value from prev_tr.input_len[0..4])
    let mut n_bits = vec![FALSE_WIRE; 31];
    n_bits[0..4].copy_from_slice(&prev_tr.input_len[0..4]);
    let n_fe = Fe(n_bits);
    s_fe[8] = ff::add_mod(c, &s_fe[8], &n_fe);

    poseidon::permute(c, &mut s_fe);

    let zero_w32 = [FALSE_WIRE; 32];
    let exp_tr = TrWires {
        sponge: std::array::from_fn(|i| fe_to_word32(&s_fe[i])),
        input_buf: [zero_w32; 8],
        output_buf: std::array::from_fn(|i| fe_to_word32(&s_fe[i])),
        input_len: const_byte(0),
        output_len: const_byte(8),
    };
    checks.push(tr_eq(c, &next_tr, &exp_tr));
    ff::and_all_safe(c, &checks)
}

// ---------------------------------------------------------------------------
// 2. Specialized Circuit: `StepKind::Poseidon2W24` (WHIR Leaf Sponge + Auth Mem)
// ---------------------------------------------------------------------------

pub fn step_circuit_poseidon2_w24<C: CircuitContext>(c: &mut C, wires: &Vec<WireId>) -> WireId {
    let mut rd = WireReader::new(wires);
    let prev_sh = rd.digest256();
    let next_sh = rd.digest256();
    let _sub_op = rd.byte();
    let prev = rd.header();
    let next = rd.header();
    let prev_l24 = rd.word32_arr::<24>();
    let next_l24 = rd.word32_arr::<24>();
    let slot_lo = rd.word32_arr::<8>();
    let slot_hi = rd.word32_arr::<8>();
    let addr_lo = rd.word32();
    let addr_hi = rd.word32();
    let path_lo: [Digest256; MEM_DEPTH] = std::array::from_fn(|_| rd.digest256());
    let path_hi: [Digest256; MEM_DEPTH] = std::array::from_fn(|_| rd.digest256());
    let absorb_len = rd.byte();
    let reset_before = rd.bit();
    let write_digest_to_u = rd.bit();
    let prev_regs = rd.regs();
    let next_regs = rd.regs();
    rd.assert_exhausted();

    let mut checks = Vec::new();
    check_common_headers(c, &prev_sh, &next_sh, &prev, &next, &mut checks);
    checks.push(digest256_eq(c, &next.mem_root, &prev.mem_root));
    checks.push(digest256_eq(c, &next.tr_hash, &prev.tr_hash));
    checks.push(word32_eq(c, &next.proof_cursor, &prev.proof_cursor));
    checks.push(bit_eq(c, next.acc_ok, prev.acc_ok));
    checks.push(g::not(c, next.halted));

    let got_prev_l24 = hash_leaf24_circuit(c, &prev_l24);
    let got_next_l24 = hash_leaf24_circuit(c, &next_l24);
    let got_prev_regs = hash_regs_circuit(c, &prev_regs);
    let got_next_regs = hash_regs_circuit(c, &next_regs);
    checks.push(digest256_eq(c, &got_prev_l24, &prev.leaf24_hash));
    checks.push(digest256_eq(c, &got_next_l24, &next.leaf24_hash));
    checks.push(digest256_eq(c, &got_prev_regs, &prev.regs_hash));
    checks.push(digest256_eq(c, &got_next_regs, &next.regs_hash));

    // Check 1 <= absorb_len <= 16
    let eq_al: [W; 17] = std::array::from_fn(|k| byte_eq_const(c, &absorb_len, k as u8));
    checks.push(ff::or_all_safe(c, &eq_al[1..17]));
    let need_hi = ff::or_all_safe(c, &eq_al[9..17]);

    // Authenticate slot_lo (always) and slot_hi (if absorb_len > 8) against prev.mem_root!
    let leaf_lo = hash_tagged_slot_circuit(c, 0x00, &addr_lo, &slot_lo);
    let root_lo = sha256_merkle_root_from_path(c, &leaf_lo, &addr_lo[..MEM_DEPTH], &path_lo);
    checks.push(digest256_eq(c, &root_lo, &prev.mem_root));

    let leaf_hi = hash_tagged_slot_circuit(c, 0x00, &addr_hi, &slot_hi);
    let root_hi = sha256_merkle_root_from_path(c, &leaf_hi, &addr_hi[..MEM_DEPTH], &path_hi);
    let hi_root_ok = digest256_eq(c, &root_hi, &prev.mem_root);
    checks.push(g::mux(c, need_hi, TRUE_WIRE, hi_root_ok));

    let mut s_fe: [Fe; 24] = std::array::from_fn(|i| {
        checks.push(word32_is_canonical_koala(c, &prev_l24[i]));
        let base = word32_to_fe(&prev_l24[i]);
        f::select(c, reset_before, &base, &Fe::zero())
    });
    for i in 0..16 {
        let w = if i < 8 { &slot_lo[i] } else { &slot_hi[i - 8] };
        let i_lt_al = ff::or_all_safe(c, &eq_al[(i + 1)..17]);
        let canon = word32_is_canonical_koala(c, w);
        checks.push(g::mux(c, i_lt_al, TRUE_WIRE, canon));
        let w_fe = word32_to_fe(w);
        s_fe[i] = f::select(c, i_lt_al, &s_fe[i], &w_fe);
    }

    poseidon::permute(c, &mut s_fe);

    for i in 0..24 {
        let exp_w = fe_to_word32(&s_fe[i]);
        checks.push(word32_eq(c, &next_l24[i], &exp_w));
    }
    let dig_u: [Word32; 8] = std::array::from_fn(|i| fe_to_word32(&s_fe[i]));
    let mut exp_regs = prev_regs.clone();
    exp_regs.u = select_u8_words(c, write_digest_to_u, &prev_regs.u, &dig_u);
    checks.push(regs_eq(c, &next_regs, &exp_regs));
    ff::and_all_safe(c, &checks)
}

// ---------------------------------------------------------------------------
// 3. Specialized Circuit: `StepKind::QuinticArith` (All Quintic Ops & Sumchecks)
// ---------------------------------------------------------------------------

pub fn step_circuit_quintic_arith<C: CircuitContext>(c: &mut C, wires: &Vec<WireId>) -> WireId {
    let mut rd = WireReader::new(wires);
    let prev_sh = rd.digest256();
    let next_sh = rd.digest256();
    let sub_op = rd.byte();
    let prev = rd.header();
    let next = rd.header();
    let prev_regs = rd.regs();
    let next_regs = rd.regs();
    let aux_q_w: [Word32; 5] = std::array::from_fn(|_| rd.word32());
    rd.assert_exhausted();

    let mut checks = Vec::new();
    check_common_headers(c, &prev_sh, &next_sh, &prev, &next, &mut checks);
    checks.push(digest256_eq(c, &next.mem_root, &prev.mem_root));
    checks.push(digest256_eq(c, &next.tr_hash, &prev.tr_hash));
    checks.push(digest256_eq(c, &next.leaf24_hash, &prev.leaf24_hash));
    checks.push(word32_eq(c, &next.proof_cursor, &prev.proof_cursor));
    checks.push(g::not(c, next.halted));

    let got_pr = hash_regs_circuit(c, &prev_regs);
    let got_nr = hash_regs_circuit(c, &next_regs);
    checks.push(digest256_eq(c, &got_pr, &prev.regs_hash));
    checks.push(digest256_eq(c, &got_nr, &next.regs_hash));

    for qi in 0..4 {
        for ci in 0..5 {
            checks.push(word32_is_canonical_koala(c, &prev_regs.q[qi][ci]));
        }
    }
    for ci in 0..5 {
        checks.push(word32_is_canonical_koala(c, &aux_q_w[ci]));
    }
    checks.push(word32_is_canonical_koala(c, &prev_regs.u[0]));

    let q0 = q_words_to_q(&prev_regs.q[0]);
    let q1 = q_words_to_q(&prev_regs.q[1]);
    let q2 = q_words_to_q(&prev_regs.q[2]);
    let q3 = q_words_to_q(&prev_regs.q[3]);
    let aux_q = q_words_to_q(&aux_q_w);
    let u0_fe = word32_to_fe(&prev_regs.u[0]);

    let r_add = q_to_q_words(&q::add(c, &q0, &q1));
    let r_sub = q_to_q_words(&q::sub(c, &q0, &q1));
    let r_mul = q_to_q_words(&q::mul(c, &q0, &q1));
    let r_sq = q_to_q_words(&q::square(c, &q0));
    let r_mb = q_to_q_words(&q::mul_base(c, &q0, &u0_fe));
    let r_mx = {
        let c2 = ff::sub_mod(c, &q0.0[1], &q0.0[4]);
        let mx = Q([q0.0[4].clone(), q0.0[0].clone(), c2, q0.0[2].clone(), q0.0[3].clone()]);
        q_to_q_words(&mx)
    };
    let q_eq = q::eq(c, &q0, &q1);
    let r_sc_cubic = q_to_q_words(&sumcheck::spartan(
        c,
        &q0,
        &[q1.clone(), q2.clone(), q3.clone()],
        &aux_q,
    ));
    let r_sc_quad = q_to_q_words(&sumcheck::spartan(
        c,
        &q0,
        &[q1.clone(), q2.clone()],
        &q3,
    ));
    let r_whir_quad = q_to_q_words(&sumcheck::whir(c, &q0, &q1, &q2, &q3));

    let op_is: [W; 10] = std::array::from_fn(|k| byte_eq_const(c, &sub_op, k as u8));
    checks.push(ff::or_all_safe(c, &op_is));

    let mut out_q0 = prev_regs.q[0];
    let cands: [(u8, &[Word32; 5]); 9] = [
        (QA_ADD, &r_add),
        (QA_SUB, &r_sub),
        (QA_MUL, &r_mul),
        (QA_SQUARE, &r_sq),
        (QA_MUL_BASE, &r_mb),
        (QA_MUL_X, &r_mx),
        (QA_SPARTAN_CUBIC, &r_sc_cubic),
        (QA_SPARTAN_QUAD, &r_sc_quad),
        (QA_WHIR_QUAD, &r_whir_quad),
    ];
    for (op_code, cand) in cands {
        out_q0 = select_q_words(c, op_is[op_code as usize], &out_q0, cand);
    }

    let mut exp_regs = prev_regs.clone();
    exp_regs.q[0] = out_q0;
    checks.push(regs_eq(c, &next_regs, &exp_regs));

    let eq_and_ok = g::and(c, prev.acc_ok, q_eq);
    let exp_ok = g::mux(c, op_is[QA_EQ_ASSERT as usize], prev.acc_ok, eq_and_ok);
    checks.push(bit_eq(c, next.acc_ok, exp_ok));
    ff::and_all_safe(c, &checks)
}

// ---------------------------------------------------------------------------
// 4. Specialized Circuit: `StepKind::WhirFold` (Multilinear Fold + Domain Pow)
// ---------------------------------------------------------------------------

fn pow_var_base_24<C: CircuitContext>(
    c: &mut C,
    base: &Fe,
    exp_bits_w: &[W; 24],
    exp_bits_len: &ByteW,
) -> Fe {
    let mut acc = Fe::one();
    let mut cur = base.clone();
    let eq_len: [W; 25] = std::array::from_fn(|k| byte_eq_const(c, exp_bits_len, k as u8));
    for i in 0..24 {
        let active = ff::or_all_safe(c, &eq_len[(i + 1)..25]);
        let do_mul = g::and(c, active, exp_bits_w[i]);
        let prod = ff::mul_mod(c, &acc, &cur);
        acc = f::select(c, do_mul, &acc, &prod);
        if i + 1 < 24 {
            cur = ff::square_mod(c, &cur);
        }
    }
    acc
}

pub fn step_circuit_whir_fold<C: CircuitContext>(c: &mut C, wires: &Vec<WireId>) -> WireId {
    let mut rd = WireReader::new(wires);
    let prev_sh = rd.digest256();
    let next_sh = rd.digest256();
    let sub_op = rd.byte();
    let prev = rd.header();
    let next = rd.header();
    let prev_regs = rd.regs();
    let next_regs = rd.regs();
    let exp_bits = rd.byte();
    rd.assert_exhausted();

    let mut checks = Vec::new();
    check_common_headers(c, &prev_sh, &next_sh, &prev, &next, &mut checks);
    checks.push(digest256_eq(c, &next.mem_root, &prev.mem_root));
    checks.push(digest256_eq(c, &next.tr_hash, &prev.tr_hash));
    checks.push(digest256_eq(c, &next.leaf24_hash, &prev.leaf24_hash));
    checks.push(word32_eq(c, &next.proof_cursor, &prev.proof_cursor));
    checks.push(bit_eq(c, next.acc_ok, prev.acc_ok));
    checks.push(g::not(c, next.halted));

    let got_pr = hash_regs_circuit(c, &prev_regs);
    let got_nr = hash_regs_circuit(c, &next_regs);
    checks.push(digest256_eq(c, &got_pr, &prev.regs_hash));
    checks.push(digest256_eq(c, &got_nr, &next.regs_hash));

    for qi in 0..3 {
        for ci in 0..5 {
            checks.push(word32_is_canonical_koala(c, &prev_regs.q[qi][ci]));
        }
    }
    checks.push(word32_is_canonical_koala(c, &prev_regs.u[0]));
    checks.push(word32_is_canonical_koala(c, &prev_regs.u[1]));

    let q0 = q_words_to_q(&prev_regs.q[0]);
    let q1 = q_words_to_q(&prev_regs.q[1]);
    let q2 = q_words_to_q(&prev_regs.q[2]);
    let u0 = word32_to_fe(&prev_regs.u[0]);
    let u1 = word32_to_fe(&prev_regs.u[1]);

    // WF_FOLD_QUINTIC: q0 + q2 * (q1 - q0)
    let r_fq = {
        let diff = q::sub(c, &q1, &q0);
        let prod = q::mul(c, &q2, &diff);
        q_to_q_words(&q::add(c, &q0, &prod))
    };
    // WF_FOLD_BASE: [u0,0,0,0,0] + q2 * (u1 - u0)
    let r_fb = {
        let diff = ff::sub_mod(c, &u1, &u0);
        let mut out = q::mul_base(c, &q2, &diff);
        out.0[0] = ff::add_mod(c, &out.0[0], &u0);
        q_to_q_words(&out)
    };
    // WF_POW_BASE: u1 ^ (u2 & ((1 << exp_bits) - 1))
    let exp24: [W; 24] = std::array::from_fn(|i| prev_regs.u[2][i]);
    let r_pow_u0 = fe_to_word32(&pow_var_base_24(c, &u1, &exp24, &exp_bits));
    // WF_HORNER_BASE: q0 * u0 + q1
    let r_hb = {
        let prod = q::mul_base(c, &q0, &u0);
        q_to_q_words(&q::add(c, &prod, &q1))
    };

    let op_is: [W; 4] = std::array::from_fn(|k| byte_eq_const(c, &sub_op, k as u8));
    checks.push(ff::or_all_safe(c, &op_is));

    let mut out_q0 = prev_regs.q[0];
    out_q0 = select_q_words(c, op_is[WF_FOLD_QUINTIC as usize], &out_q0, &r_fq);
    out_q0 = select_q_words(c, op_is[WF_FOLD_BASE as usize], &out_q0, &r_fb);
    out_q0 = select_q_words(c, op_is[WF_HORNER_BASE as usize], &out_q0, &r_hb);

    let out_u0 = select_word32(c, op_is[WF_POW_BASE as usize], &prev_regs.u[0], &r_pow_u0);

    let mut exp_regs = prev_regs.clone();
    exp_regs.q[0] = out_q0;
    exp_regs.u[0] = out_u0;
    checks.push(regs_eq(c, &next_regs, &exp_regs));
    ff::and_all_safe(c, &checks)
}

// ---------------------------------------------------------------------------
// 5. Specialized Circuit: `StepKind::MerkleOpening` (Poseidon2-w16 Compress + Auth Sibling)
// ---------------------------------------------------------------------------

pub fn step_circuit_merkle_opening<C: CircuitContext>(c: &mut C, wires: &Vec<WireId>) -> WireId {
    let mut rd = WireReader::new(wires);
    let prev_sh = rd.digest256();
    let next_sh = rd.digest256();
    let _sub_op = rd.byte();
    let prev = rd.header();
    let next = rd.header();
    let prev_regs = rd.regs();
    let next_regs = rd.regs();
    let sib_digest = rd.word32_arr::<8>();
    let is_right_child = rd.bit();
    let mem_addr = rd.word32();
    let mem_path: [Digest256; MEM_DEPTH] = std::array::from_fn(|_| rd.digest256());
    let check_root = rd.bit();
    let expected_root = rd.word32_arr::<8>();
    rd.assert_exhausted();

    let mut checks = Vec::new();
    check_common_headers(c, &prev_sh, &next_sh, &prev, &next, &mut checks);
    checks.push(digest256_eq(c, &next.mem_root, &prev.mem_root));
    checks.push(digest256_eq(c, &next.tr_hash, &prev.tr_hash));
    checks.push(digest256_eq(c, &next.leaf24_hash, &prev.leaf24_hash));
    checks.push(word32_eq(c, &next.proof_cursor, &prev.proof_cursor));
    checks.push(g::not(c, next.halted));

    let got_pr = hash_regs_circuit(c, &prev_regs);
    let got_nr = hash_regs_circuit(c, &next_regs);
    checks.push(digest256_eq(c, &got_pr, &prev.regs_hash));
    checks.push(digest256_eq(c, &got_nr, &next.regs_hash));

    // Authenticate sibling digest at `mem_addr` in `prev.mem_root`!
    let sib_leaf = hash_tagged_slot_circuit(c, 0x00, &mem_addr, &sib_digest);
    let got_mem_root = sha256_merkle_root_from_path(c, &sib_leaf, &mem_addr[..MEM_DEPTH], &mem_path);
    checks.push(digest256_eq(c, &got_mem_root, &prev.mem_root));

    let cur_fe: [Fe; 8] = std::array::from_fn(|i| {
        checks.push(word32_is_canonical_koala(c, &prev_regs.u[i]));
        word32_to_fe(&prev_regs.u[i])
    });
    let sib_fe: [Fe; 8] = std::array::from_fn(|i| {
        checks.push(word32_is_canonical_koala(c, &sib_digest[i]));
        word32_to_fe(&sib_digest[i])
    });
    let left = poseidon::select_digest(c, is_right_child, &cur_fe, &sib_fe);
    let right = poseidon::select_digest(c, is_right_child, &sib_fe, &cur_fe);
    let parent_fe = poseidon::compress(c, &left, &right);
    let parent_w: [Word32; 8] = std::array::from_fn(|i| fe_to_word32(&parent_fe[i]));

    let mut exp_regs = prev_regs.clone();
    exp_regs.u = parent_w;
    checks.push(regs_eq(c, &next_regs, &exp_regs));

    let root_eq_bits: Vec<W> = (0..8)
        .map(|i| word32_eq(c, &parent_w[i], &expected_root[i]))
        .collect();
    let root_eq = ff::and_all_safe(c, &root_eq_bits);
    let ok_if_check = g::and(c, prev.acc_ok, root_eq);
    let exp_ok = g::mux(c, check_root, prev.acc_ok, ok_if_check);
    checks.push(bit_eq(c, next.acc_ok, exp_ok));
    ff::and_all_safe(c, &checks)
}

// ---------------------------------------------------------------------------
// 6. Specialized Circuit: `StepKind::MemAndTranscript` (Auth Mem, Proof Tape, Transcript, Halt)
// ---------------------------------------------------------------------------

pub fn step_circuit_mem_and_transcript<C: CircuitContext>(c: &mut C, wires: &Vec<WireId>) -> WireId {
    let mut rd = WireReader::new(wires);
    let prev_sh = rd.digest256();
    let next_sh = rd.digest256();
    let sub_op = rd.byte();
    let prev = rd.header();
    let next = rd.header();
    let prev_regs = rd.regs();
    let next_regs = rd.regs();
    let prev_tr = rd.tr();
    let next_tr = rd.tr();
    let mem_addr = rd.word32();
    let mem_old_slot = rd.word32_arr::<8>();
    let mem_path: [Digest256; MEM_DEPTH] = std::array::from_fn(|_| rd.digest256());
    let proof_chunk = rd.word32_arr::<8>();
    let proof_path: [Digest256; PROOF_TAPE_DEPTH] = std::array::from_fn(|_| rd.digest256());
    let imm_u32 = rd.word32();
    let expected_u = rd.word32_arr::<8>();
    rd.assert_exhausted();

    let mut checks = Vec::new();
    check_common_headers(c, &prev_sh, &next_sh, &prev, &next, &mut checks);
    checks.push(digest256_eq(c, &next.leaf24_hash, &prev.leaf24_hash));

    let got_pr = hash_regs_circuit(c, &prev_regs);
    let got_nr = hash_regs_circuit(c, &next_regs);
    let got_pt = hash_tr_circuit(c, &prev_tr);
    let got_nt = hash_tr_circuit(c, &next_tr);
    checks.push(digest256_eq(c, &got_pr, &prev.regs_hash));
    checks.push(digest256_eq(c, &got_nr, &next.regs_hash));
    checks.push(digest256_eq(c, &got_pt, &prev.tr_hash));
    checks.push(digest256_eq(c, &got_nt, &next.tr_hash));

    let op_is: [W; 11] = std::array::from_fn(|k| byte_eq_const(c, &sub_op, k as u8));
    checks.push(ff::or_all_safe(c, &op_is));

    let is_proof_read = op_is[MT_PROOF_READ_WORD as usize];
    let is_mem_load = op_is[MT_MEM_LOAD as usize];
    let is_mem_store = op_is[MT_MEM_STORE as usize];
    let is_tr_obs = op_is[MT_TR_OBSERVE_U0 as usize];
    let is_tr_sqz = op_is[MT_TR_SQUEEZE_U0 as usize];
    let is_pow_chk = op_is[MT_TR_POW_CHECK as usize];
    let is_u_eq = op_is[MT_ASSERT_U_EQ as usize];
    let is_halt = op_is[MT_HALT_ACCEPT as usize];
    let is_set_const = op_is[MT_SET_CONST_U0 as usize];
    let is_reg_route = op_is[MT_REG_ROUTE as usize];
    let is_tr_io = op_is[MT_TR_SLOT_IO as usize];

    // Proof cursor advances ONLY on MT_PROOF_READ_WORD
    let cur_p1 = word32_plus_one(c, &prev.proof_cursor);
    let exp_cur = select_word32(c, is_proof_read, &prev.proof_cursor, &cur_p1);
    checks.push(word32_eq(c, &next.proof_cursor, &exp_cur));

    // Halted becomes TRUE iff MT_HALT_ACCEPT
    checks.push(bit_eq(c, next.halted, is_halt));

    // 1) Proof-tape Merkle opening (`chunk_idx = proof_cursor >> 3`, `off = proof_cursor & 7`)
    let mut chunk_idx_w = [FALSE_WIRE; 32];
    chunk_idx_w[0..29].copy_from_slice(&prev.proof_cursor[3..32]);
    let proof_leaf = hash_tagged_slot_circuit(c, 0x02, &chunk_idx_w, &proof_chunk);
    let got_proof_root =
        sha256_merkle_root_from_path(c, &proof_leaf, &chunk_idx_w[..PROOF_TAPE_DEPTH], &proof_path);
    let proof_root_ok = digest256_eq(c, &got_proof_root, &prev.proof_tape_root);
    checks.push(g::mux(c, is_proof_read, TRUE_WIRE, proof_root_ok));

    // Select word `proof_chunk[proof_cursor & 7]`
    let mut proof_word = proof_chunk[0];
    for off in 1..8usize {
        let mut cond = TRUE_WIRE;
        for b in 0..3 {
            let want = ((off >> b) & 1) == 1;
            let bit = prev.proof_cursor[b];
            let m = if want { bit } else { g::not(c, bit) };
            cond = g::and(c, cond, m);
        }
        proof_word = select_word32(c, cond, &proof_word, &proof_chunk[off]);
    }
    let proof_canon = word32_is_canonical_koala(c, &proof_word);
    let proof_word_masked = select_word32(c, proof_canon, &[FALSE_WIRE; 32], &proof_word);

    // 2) Authenticated VM memory Merkle verification & update (`MEM_DEPTH = 13`)
    let old_mem_leaf = hash_tagged_slot_circuit(c, 0x00, &mem_addr, &mem_old_slot);
    let got_old_mem_root =
        sha256_merkle_root_from_path(c, &old_mem_leaf, &mem_addr[..MEM_DEPTH], &mem_path);
    let old_mem_ok = digest256_eq(c, &got_old_mem_root, &prev.mem_root);
    let need_old_mem = ff::or_all_safe(c, &[is_mem_load, is_mem_store]);
    checks.push(g::mux(c, need_old_mem, TRUE_WIRE, old_mem_ok));

    let new_mem_leaf = hash_tagged_slot_circuit(c, 0x00, &mem_addr, &prev_regs.u);
    let got_new_mem_root =
        sha256_merkle_root_from_path(c, &new_mem_leaf, &mem_addr[..MEM_DEPTH], &mem_path);
    let mem_root_eq_prev = digest256_eq(c, &next.mem_root, &prev.mem_root);
    let mem_root_eq_new = digest256_eq(c, &next.mem_root, &got_new_mem_root);
    checks.push(g::mux(c, is_mem_store, mem_root_eq_prev, mem_root_eq_new));

    // 3) MT_TR_OBSERVE_U0 & MT_TR_SQUEEZE_U0 & MT_TR_SLOT_IO
    let in_len_eq: [W; 8] = std::array::from_fn(|k| byte_eq_const(c, &prev_tr.input_len, k as u8));
    let in_len_lt8 = ff::or_all_safe(c, &in_len_eq);
    checks.push(g::mux(c, is_tr_obs, TRUE_WIRE, in_len_lt8));
    let out_len_eq: [W; 9] = std::array::from_fn(|k| byte_eq_const(c, &prev_tr.output_len, k as u8));
    let out_len_pos = ff::or_all_safe(c, &out_len_eq[1..9]);
    let can_sqz = g::and(c, out_len_pos, in_len_eq[0]);
    checks.push(g::mux(c, is_tr_sqz, TRUE_WIRE, can_sqz));

    let zero_w32 = [FALSE_WIRE; 32];
    let mut obs_tr = prev_tr.clone();
    obs_tr.output_len = const_byte(0);
    obs_tr.output_buf = [zero_w32; 8];
    for k in 0..8 {
        obs_tr.input_buf[k] = select_word32(c, in_len_eq[k], &prev_tr.input_buf[k], &prev_regs.u[0]);
    }
    let mut obs_in_len = const_byte(0);
    for k in 0..8u8 {
        let kp1 = const_byte(k + 1);
        for b in 0..8 {
            obs_in_len[b] = g::mux(c, in_len_eq[k as usize], obs_in_len[b], kp1[b]);
        }
    }
    obs_tr.input_len = obs_in_len;

    let mut sqz_tr = prev_tr.clone();
    let mut popped_u0 = zero_w32;
    let mut sqz_out_len = const_byte(0);
    for k in 1..=8usize {
        let km1 = k - 1;
        popped_u0 = select_word32(c, out_len_eq[k], &popped_u0, &prev_tr.output_buf[km1]);
        sqz_tr.output_buf[km1] = select_word32(c, out_len_eq[k], &sqz_tr.output_buf[km1], &zero_w32);
        let km1_b = const_byte(km1 as u8);
        for b in 0..8 {
            sqz_out_len[b] = g::mux(c, out_len_eq[k], sqz_out_len[b], km1_b[b]);
        }
    }
    sqz_tr.output_len = sqz_out_len;

    // MT_TR_SLOT_IO (`part = imm[0..4]`, `load_from_u = imm[4]`)
    let tr_load_from_u = imm_u32[4];
    let mut part_byte = [FALSE_WIRE; 8];
    part_byte[0..4].copy_from_slice(&imm_u32[0..4]);
    let part_is: [W; 5] = std::array::from_fn(|p| byte_eq_const(c, &part_byte, p as u8));
    let part_valid = ff::or_all_safe(c, &part_is);
    checks.push(g::mux(c, is_tr_io, TRUE_WIRE, part_valid));

    let mut io_tr = prev_tr.clone();
    let mut io_u = prev_regs.u;
    let do_save = g::not(c, tr_load_from_u);
    let do_load = tr_load_from_u;

    // Save: tr -> io_u
    let mut lens_u = [zero_w32; 8];
    lens_u[0][0..8].copy_from_slice(&prev_tr.input_len);
    lens_u[1][0..8].copy_from_slice(&prev_tr.output_len);
    let s0 = g::and(c, do_save, part_is[0]);
    let s1 = g::and(c, do_save, part_is[1]);
    let s2 = g::and(c, do_save, part_is[2]);
    let s3 = g::and(c, do_save, part_is[3]);
    let s4 = g::and(c, do_save, part_is[4]);
    let sp_lo: [Word32; 8] = std::array::from_fn(|i| prev_tr.sponge[i]);
    let sp_hi: [Word32; 8] = std::array::from_fn(|i| prev_tr.sponge[8 + i]);
    io_u = select_u8_words(c, s0, &io_u, &sp_lo);
    io_u = select_u8_words(c, s1, &io_u, &sp_hi);
    io_u = select_u8_words(c, s2, &io_u, &prev_tr.input_buf);
    io_u = select_u8_words(c, s3, &io_u, &prev_tr.output_buf);
    io_u = select_u8_words(c, s4, &io_u, &lens_u);

    // Load: prev_regs.u -> io_tr
    let l0 = g::and(c, do_load, part_is[0]);
    let l1 = g::and(c, do_load, part_is[1]);
    let l2 = g::and(c, do_load, part_is[2]);
    let l3 = g::and(c, do_load, part_is[3]);
    let l4 = g::and(c, do_load, part_is[4]);
    for i in 0..8 {
        io_tr.sponge[i] = select_word32(c, l0, &io_tr.sponge[i], &prev_regs.u[i]);
        io_tr.sponge[8 + i] = select_word32(c, l1, &io_tr.sponge[8 + i], &prev_regs.u[i]);
        io_tr.input_buf[i] = select_word32(c, l2, &io_tr.input_buf[i], &prev_regs.u[i]);
        io_tr.output_buf[i] = select_word32(c, l3, &io_tr.output_buf[i], &prev_regs.u[i]);
    }
    for b in 0..8 {
        io_tr.input_len[b] = g::mux(c, l4, io_tr.input_len[b], prev_regs.u[0][b]);
        io_tr.output_len[b] = g::mux(c, l4, io_tr.output_len[b], prev_regs.u[1][b]);
    }

    // Select expected `next_tr` across {prev_tr, obs_tr, sqz_tr, io_tr}
    let tr_eq_prev = tr_eq(c, &next_tr, &prev_tr);
    let tr_eq_obs = tr_eq(c, &next_tr, &obs_tr);
    let tr_eq_sqz = tr_eq(c, &next_tr, &sqz_tr);
    let tr_eq_io = tr_eq(c, &next_tr, &io_tr);
    let mut tr_ok = tr_eq_prev;
    tr_ok = g::mux(c, is_tr_obs, tr_ok, tr_eq_obs);
    tr_ok = g::mux(c, is_tr_sqz, tr_ok, tr_eq_sqz);
    tr_ok = g::mux(c, is_tr_io, tr_ok, tr_eq_io);
    checks.push(tr_ok);

    // 4) MT_SET_CONST_U0 canonicality check
    let imm_canon = word32_is_canonical_koala(c, &imm_u32);
    checks.push(g::mux(c, is_set_const, TRUE_WIRE, imm_canon));

    // 5) MT_REG_ROUTE (`mode = imm[0..8]`, `a = imm[8..12]`, `b = imm[16..20]`)
    let mode_b: ByteW = std::array::from_fn(|i| imm_u32[i]);
    let mut a_b = [FALSE_WIRE; 8];
    a_b[0..4].copy_from_slice(&imm_u32[8..12]);
    let mut b_b = [FALSE_WIRE; 8];
    b_b[0..4].copy_from_slice(&imm_u32[16..20]);
    let rr_is: [W; 8] = std::array::from_fn(|m| byte_eq_const(c, &mode_b, m as u8));
    let rr_valid = ff::or_all_safe(c, &rr_is);
    checks.push(g::mux(c, is_reg_route, TRUE_WIRE, rr_valid));

    let a_eq_u: [W; 8] = std::array::from_fn(|k| byte_eq_const(c, &a_b, k as u8));
    let b_eq_u: [W; 8] = std::array::from_fn(|k| byte_eq_const(c, &b_b, k as u8));

    let mut route_regs = prev_regs.clone();
    // RR_U_TO_U: u[a] = u[b]
    let mut src_ub = prev_regs.u[0];
    for k in 1..8 {
        src_ub = select_word32(c, b_eq_u[k], &src_ub, &prev_regs.u[k]);
    }
    for k in 0..8 {
        let do_w = g::and(c, rr_is[RR_U_TO_U as usize], a_eq_u[k]);
        route_regs.u[k] = select_word32(c, do_w, &route_regs.u[k], &src_ub);
    }
    // RR_U0_TO_Q_COORD: q[a][b] = u[0]
    for qi in 0..4 {
        for ci in 0..5 {
            let ab = g::and(c, a_eq_u[qi], b_eq_u[ci]);
            let do_w = g::and(c, rr_is[RR_U0_TO_Q_COORD as usize], ab);
            route_regs.q[qi][ci] = select_word32(c, do_w, &route_regs.q[qi][ci], &prev_regs.u[0]);
        }
    }
    // RR_Q_COORD_TO_U0: u[0] = q[a][b]
    let mut qab = prev_regs.q[0][0];
    for qi in 0..4 {
        for ci in 0..5 {
            let ab = g::and(c, a_eq_u[qi], b_eq_u[ci]);
            qab = select_word32(c, ab, &qab, &prev_regs.q[qi][ci]);
        }
    }
    route_regs.u[0] = select_word32(c, rr_is[RR_Q_COORD_TO_U0 as usize], &route_regs.u[0], &qab);
    // RR_Q_TO_Q: q[a] = q[b]
    let mut src_qb = prev_regs.q[0];
    for qi in 1..4 {
        src_qb = select_q_words(c, b_eq_u[qi], &src_qb, &prev_regs.q[qi]);
    }
    for qi in 0..4 {
        let do_w = g::and(c, rr_is[RR_Q_TO_Q as usize], a_eq_u[qi]);
        route_regs.q[qi] = select_q_words(c, do_w, &route_regs.q[qi], &src_qb);
    }
    // RR_U_TO_Q: q[a] = u[0..5]
    let u05: [Word32; 5] = std::array::from_fn(|i| prev_regs.u[i]);
    for qi in 0..4 {
        let do_w = g::and(c, rr_is[RR_U_TO_Q as usize], a_eq_u[qi]);
        route_regs.q[qi] = select_q_words(c, do_w, &route_regs.q[qi], &u05);
    }
    // RR_Q_TO_U: u[0..5] = q[a]; u[5..8] = 0
    let mut src_qa = prev_regs.q[0];
    for qi in 1..4 {
        src_qa = select_q_words(c, a_eq_u[qi], &src_qa, &prev_regs.q[qi]);
    }
    let qa_as_u: [Word32; 8] = std::array::from_fn(|i| if i < 5 { src_qa[i] } else { zero_w32 });
    route_regs.u = select_u8_words(c, rr_is[RR_Q_TO_U as usize], &route_regs.u, &qa_as_u);
    // RR_CONST_TO_Q: q[a] = [expected_u[0], 0, 0, 0, 0]
    let const_q: [Word32; 5] = [expected_u[0], zero_w32, zero_w32, zero_w32, zero_w32];
    for qi in 0..4 {
        let do_w = g::and(c, rr_is[RR_CONST_TO_Q as usize], a_eq_u[qi]);
        route_regs.q[qi] = select_q_words(c, do_w, &route_regs.q[qi], &const_q);
    }
    // RR_ZERO_U
    route_regs.u = select_u8_words(c, rr_is[RR_ZERO_U as usize], &route_regs.u, &[zero_w32; 8]);

    // Select final expected `next_regs`
    let mut exp_regs = prev_regs.clone();
    exp_regs.u[0] = select_word32(c, is_proof_read, &exp_regs.u[0], &proof_word_masked);
    exp_regs.u = select_u8_words(c, is_mem_load, &exp_regs.u, &mem_old_slot);
    exp_regs.u[0] = select_word32(c, is_tr_sqz, &exp_regs.u[0], &popped_u0);
    exp_regs.u[0] = select_word32(c, is_set_const, &exp_regs.u[0], &imm_u32);
    exp_regs.u = select_u8_words(c, is_tr_io, &exp_regs.u, &io_u);
    for qi in 0..4 {
        exp_regs.q[qi] = select_q_words(c, is_reg_route, &exp_regs.q[qi], &route_regs.q[qi]);
    }
    exp_regs.u = select_u8_words(c, is_reg_route, &exp_regs.u, &route_regs.u);
    checks.push(regs_eq(c, &next_regs, &exp_regs));

    // 6) `acc_ok` update across MT_PROOF_READ_WORD, MT_TR_POW_CHECK, MT_ASSERT_U_EQ, MT_HALT_ACCEPT
    // PoW check: low `imm_u32` (<= 30) bits of `prev_regs.u[0]` must all be 0!
    let pow_len_b: ByteW = std::array::from_fn(|i| imm_u32[i]);
    let pow_eq: [W; 31] = std::array::from_fn(|k| byte_eq_const(c, &pow_len_b, k as u8));
    let mut pow_any_one = FALSE_WIRE;
    for bit in 0..30 {
        let active = ff::or_all_safe(c, &pow_eq[(bit + 1)..31]);
        let hit = g::and(c, active, prev_regs.u[0][bit]);
        pow_any_one = ff::or_all_safe(c, &[pow_any_one, hit]);
    }
    let pow_ok = g::not(c, pow_any_one);

    // MT_ASSERT_U_EQ: prev_regs.u[0..count] == expected_u[0..count]
    let cnt_b: ByteW = std::array::from_fn(|i| imm_u32[i]);
    let cnt_eq: [W; 9] = std::array::from_fn(|k| byte_eq_const(c, &cnt_b, k as u8));
    let mut u_eq_all = TRUE_WIRE;
    for lane in 0..8 {
        let active = ff::or_all_safe(c, &cnt_eq[(lane + 1)..9]);
        let leq = word32_eq(c, &prev_regs.u[lane], &expected_u[lane]);
        let lane_ok = g::mux(c, active, TRUE_WIRE, leq);
        u_eq_all = g::and(c, u_eq_all, lane_ok);
    }

    // MT_HALT_ACCEPT: proof_cursor == imm_u32
    let halt_len_ok = word32_eq(c, &prev.proof_cursor, &imm_u32);

    let mut step_cond = TRUE_WIRE;
    step_cond = g::mux(c, is_proof_read, step_cond, proof_canon);
    step_cond = g::mux(c, is_pow_chk, step_cond, pow_ok);
    step_cond = g::mux(c, is_u_eq, step_cond, u_eq_all);
    step_cond = g::mux(c, is_halt, step_cond, halt_len_ok);
    let exp_ok = g::and(c, prev.acc_ok, step_cond);
    checks.push(bit_eq(c, next.acc_ok, exp_ok));

    ff::and_all_safe(c, &checks)
}

/// Dispatch helper invoking the specialized BitVM3 local transition circuit for `kind`.
pub fn run_step_circuit_by_kind<C: CircuitContext>(
    kind: StepKind,
    c: &mut C,
    wires: &Vec<WireId>,
) -> WireId {
    match kind {
        StepKind::Poseidon2W16 => step_circuit_poseidon2_w16(c, wires),
        StepKind::Poseidon2W24 => step_circuit_poseidon2_w24(c, wires),
        StepKind::QuinticArith => step_circuit_quintic_arith(c, wires),
        StepKind::WhirFold => step_circuit_whir_fold(c, wires),
        StepKind::MerkleOpening => step_circuit_merkle_opening(c, wires),
        StepKind::MemAndTranscript => step_circuit_mem_and_transcript(c, wires),
    }
}

/// Exact input bit count for each specialized `StepKind` circuit.
pub fn step_circuit_input_bits(kind: StepKind) -> usize {
    let header_bits = 32 + 32 + 1 + 1 + 6 * 256; // 1,602 bits
    let common = 256 + 256 + 8 + 2 * header_bits; // 3,724 bits
    let regs_bits = 28 * 32; // 896 bits
    let tr_bits = 32 * 32 + 16; // 1,040 bits
    match kind {
        StepKind::Poseidon2W16 => common + 2 * tr_bits,
        StepKind::Poseidon2W24 => {
            common
                + 24 * 32 * 2
                + 8 * 32 * 2
                + 32 * 2
                + MEM_DEPTH * 256 * 2
                + 8
                + 2
                + 2 * regs_bits
        }
        StepKind::QuinticArith => common + 2 * regs_bits + 5 * 32,
        StepKind::WhirFold => common + 2 * regs_bits + 8,
        StepKind::MerkleOpening => {
            common + 2 * regs_bits + 8 * 32 + 1 + 32 + MEM_DEPTH * 256 + 1 + 8 * 32
        }
        StepKind::MemAndTranscript => {
            common
                + 2 * regs_bits
                + 2 * tr_bits
                + 32
                + 8 * 32
                + MEM_DEPTH * 256
                + 8 * 32
                + PROOF_TAPE_DEPTH * 256
                + 32
                + 8 * 32
        }
    }
}
