//! Six Hardened, Instruction-Authenticated BitVM3 Local Transition Circuits for Trace-VM V2
//! (`WHIR-BITVM-TRACE-04B`, G1).
//!
//! Every circuit mirrors `trace_vm_v2::verify_step_v2_native` equation-for-equation:
//! - Authenticates `prev` -> `prev_state_hash` and `next` -> `claimed_next_state_hash`,
//! - Authenticates instruction fetch `code[prev.pc]` against `prev.code_root` (`CODE_DEPTH_V2 = 15`)
//!   with strict high-bit zero checks (`prev.pc < CODE_SLOTS_V2`),
//! - Enforces `inst.kind == THIS_CIRCUIT_KIND` and exact `next.pc` / `next.halted` / `next.step_index`,
//! - Derives all fixed opcodes, immediates, routing, and targets strictly from `inst`,
//! - Derives all dynamic addresses, challenges, loop counters, and branch conditions strictly from
//!   committed state (`prev_regs`, `prev_tr`, `prev.mem_root`, `prev.proof_tape_root`),
//! - Enforces canonical KoalaBear `< P`, canonical transcript buffer lengths `<= 8`, checked
//!   arithmetic with no silent wraparound, indexed Merkle openings, and sticky rejection latches.

use garbled_snark_verifier::{
    CircuitContext, WireId,
    circuit::{CircuitBuilder, CircuitInput, CircuitMode, EncodeInput, ExecuteMode, FALSE_WIRE, TRUE_WIRE},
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
        NativeDuplexState, QA_ADD, QA_EQ_ASSERT, QA_MUL, QA_MUL_BASE, QA_MUL_X, QA_SPARTAN_CUBIC,
        QA_SPARTAN_QUAD, QA_SQUARE, QA_SUB, QA_WHIR_QUAD, RR_CONST_TO_Q, RR_Q_COORD_TO_U0,
        RR_Q_TO_Q, RR_Q_TO_U, RR_U_TO_Q, RR_U_TO_U, RR_U0_TO_Q_COORD, RR_ZERO_U, StepKind,
        WF_FOLD_BASE, WF_FOLD_QUINTIC, WF_HORNER_BASE, WF_POW_BASE,
    },
    trace_vm_v2::{
        ALU_ADD, ALU_AND, ALU_SHL1, ALU_SHL3, ALU_SHR1, ALU_SUB, ALU_XOR,
        BR_ASSERT_EQ, BR_ASSERT_FALSE, BR_ASSERT_LE, BR_EQ, BR_GE, BR_LT, BR_NE,
        BR_TR_INPUT_FULL, BR_TR_NEED_DUPLEX, CODE_DEPTH_V2, InstructionV2, MEM_DEPTH_V2,
        MTV2_ASSERT_U_EQ_MEM, MTV2_ASSERT_U0_EQ_IMM, MTV2_BRANCH, MTV2_HALT, MTV2_MEM_LOAD,
        MTV2_MEM_STORE, MTV2_PROOF_READ_AT, MTV2_PROOF_READ_WORD, MTV2_R_ALU, MTV2_REG_ROUTE,
        MTV2_SET_CONST_U0, MTV2_TR_OBSERVE_U0, MTV2_TR_POW_CHECK, MTV2_TR_SLOT_IO,
        MTV2_TR_SQUEEZE_U0, PROOF_TAPE_DEPTH_V2, PROOF_TAPE_WORDS_V2, RR_R_TO_U, RR_U_TO_R,
        StepPayloadV2, StepWitnessV2, TAG_CKPT_V2, TAG_L24_V2, TAG_REGS_V2, TAG_TR_V2, VmHeaderV2,
        VmRegsV2,
    },
};

// ---------------------------------------------------------------------------
// Bit Packing / Unpacking Helpers (exact LSB-first wire conventions)
// ---------------------------------------------------------------------------

pub(crate) fn push_bool(out: &mut Vec<bool>, v: bool) {
    out.push(v);
}

pub(crate) fn push_u8(out: &mut Vec<bool>, v: u8) {
    for i in 0..8 {
        out.push(((v >> i) & 1) == 1);
    }
}

pub(crate) fn push_u32(out: &mut Vec<bool>, v: u32) {
    for i in 0..32 {
        out.push(((v >> i) & 1) == 1);
    }
}

pub(crate) fn push_bytes32(out: &mut Vec<bool>, bs: &[u8; 32]) {
    for &b in bs {
        push_u8(out, b);
    }
}

pub(crate) fn push_u32_slice(out: &mut Vec<bool>, xs: &[u32]) {
    for &x in xs {
        push_u32(out, x);
    }
}

pub(crate) fn push_header_v2(out: &mut Vec<bool>, h: &VmHeaderV2) {
    push_u32(out, h.step_index);
    push_u32(out, h.pc);
    push_u32(out, h.proof_cursor);
    push_u32(out, h.proof_len);
    push_bool(out, h.acc_ok);
    push_bool(out, h.halted);
    push_bytes32(out, &h.program_id);
    push_bytes32(out, &h.code_root);
    push_bytes32(out, &h.proof_tape_root);
    push_bytes32(out, &h.statement_vk_root);
    push_bytes32(out, &h.mem_root);
    push_bytes32(out, &h.tr_hash);
    push_bytes32(out, &h.leaf24_hash);
    push_bytes32(out, &h.regs_hash);
}

pub(crate) fn push_inst_v2(out: &mut Vec<bool>, inst: &InstructionV2) {
    push_u8(out, inst.kind);
    push_u8(out, inst.sub_op);
    push_u8(out, inst.flags);
    push_u8(out, inst.aux);
    push_u32(out, inst.imm0);
    push_u32(out, inst.imm1);
    push_u32(out, inst.next_pc);
    push_u32(out, inst.branch_pc);
}

pub(crate) fn push_regs_v2(out: &mut Vec<bool>, r: &VmRegsV2) {
    for qv in &r.q {
        push_u32_slice(out, qv);
    }
    push_u32_slice(out, &r.u);
    push_u32_slice(out, &r.r);
}

pub(crate) fn push_tr(out: &mut Vec<bool>, t: &NativeDuplexState) {
    push_u32_slice(out, &t.sponge);
    push_u32_slice(out, &t.input_buf);
    push_u32_slice(out, &t.output_buf);
    push_u8(out, t.input_len);
    push_u8(out, t.output_len);
}

pub(crate) struct WireReader<'a> {
    pub(crate) w: &'a [W],
    pub(crate) pos: usize,
}

impl<'a> WireReader<'a> {
    pub(crate) fn new(w: &'a [W]) -> Self {
        Self { w, pos: 0 }
    }

    pub(crate) fn bit(&mut self) -> W {
        let v = self.w[self.pos];
        self.pos += 1;
        v
    }

    pub(crate) fn byte(&mut self) -> ByteW {
        let out: ByteW = std::array::from_fn(|i| self.w[self.pos + i]);
        self.pos += 8;
        out
    }

    pub(crate) fn word32(&mut self) -> Word32 {
        let out: Word32 = std::array::from_fn(|i| self.w[self.pos + i]);
        self.pos += 32;
        out
    }

    pub(crate) fn digest256(&mut self) -> Digest256 {
        let out: Digest256 = std::array::from_fn(|i| self.w[self.pos + i]);
        self.pos += 256;
        out
    }

    pub(crate) fn word32_arr<const N: usize>(&mut self) -> [Word32; N] {
        std::array::from_fn(|_| self.word32())
    }

    pub(crate) fn header(&mut self) -> HeaderV2Wires {
        HeaderV2Wires {
            step_index: self.word32(),
            pc: self.word32(),
            proof_cursor: self.word32(),
            proof_len: self.word32(),
            acc_ok: self.bit(),
            halted: self.bit(),
            program_id: self.digest256(),
            code_root: self.digest256(),
            proof_tape_root: self.digest256(),
            statement_vk_root: self.digest256(),
            mem_root: self.digest256(),
            tr_hash: self.digest256(),
            leaf24_hash: self.digest256(),
            regs_hash: self.digest256(),
        }
    }

    pub(crate) fn inst(&mut self) -> InstV2Wires {
        InstV2Wires {
            kind: self.byte(),
            sub_op: self.byte(),
            flags: self.byte(),
            aux: self.byte(),
            imm0: self.word32(),
            imm1: self.word32(),
            next_pc: self.word32(),
            branch_pc: self.word32(),
        }
    }

    pub(crate) fn regs(&mut self) -> RegsV2Wires {
        RegsV2Wires {
            q: std::array::from_fn(|_| std::array::from_fn(|_| self.word32())),
            u: self.word32_arr::<8>(),
            r: self.word32_arr::<8>(),
        }
    }

    pub(crate) fn tr(&mut self) -> TrWires {
        TrWires {
            sponge: self.word32_arr::<16>(),
            input_buf: self.word32_arr::<8>(),
            output_buf: self.word32_arr::<8>(),
            input_len: self.byte(),
            output_len: self.byte(),
        }
    }

    pub(crate) fn assert_exhausted(&self) {
        assert_eq!(self.pos, self.w.len(), "V2 step circuit input bit length mismatch");
    }
}

#[derive(Clone)]
pub(crate) struct HeaderV2Wires {
    pub(crate) step_index: Word32,
    pub(crate) pc: Word32,
    pub(crate) proof_cursor: Word32,
    pub(crate) proof_len: Word32,
    pub(crate) acc_ok: W,
    pub(crate) halted: W,
    pub(crate) program_id: Digest256,
    pub(crate) code_root: Digest256,
    pub(crate) proof_tape_root: Digest256,
    pub(crate) statement_vk_root: Digest256,
    pub(crate) mem_root: Digest256,
    pub(crate) tr_hash: Digest256,
    pub(crate) leaf24_hash: Digest256,
    pub(crate) regs_hash: Digest256,
}

pub(crate) struct InstV2Wires {
    pub(crate) kind: ByteW,
    pub(crate) sub_op: ByteW,
    pub(crate) flags: ByteW,
    pub(crate) aux: ByteW,
    pub(crate) imm0: Word32,
    pub(crate) imm1: Word32,
    pub(crate) next_pc: Word32,
    pub(crate) branch_pc: Word32,
}

#[derive(Clone)]
pub(crate) struct RegsV2Wires {
    pub(crate) q: [[Word32; 5]; 4],
    pub(crate) u: [Word32; 8],
    pub(crate) r: [Word32; 8],
}

#[derive(Clone)]
pub(crate) struct TrWires {
    pub(crate) sponge: [Word32; 16],
    pub(crate) input_buf: [Word32; 8],
    pub(crate) output_buf: [Word32; 8],
    pub(crate) input_len: ByteW,
    pub(crate) output_len: ByteW,
}

// ---------------------------------------------------------------------------
// Boolean Arithmetic, Bounds, Canonicality, and Hashing Sub-Gadgets
// ---------------------------------------------------------------------------

pub(crate) fn const_word32(val: u32) -> Word32 {
    std::array::from_fn(|i| if ((val >> i) & 1) == 1 { TRUE_WIRE } else { FALSE_WIRE })
}

pub(crate) fn bits_eq<C: CircuitContext>(c: &mut C, a: &[W], b: &[W]) -> W {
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

pub(crate) fn bit_eq<C: CircuitContext>(c: &mut C, a: W, b: W) -> W {
    let d = g::xor(c, a, b);
    g::not(c, d)
}

pub(crate) fn word32_eq<C: CircuitContext>(c: &mut C, a: &Word32, b: &Word32) -> W {
    bits_eq(c, a, b)
}

pub(crate) fn byte_eq_const<C: CircuitContext>(c: &mut C, b: &ByteW, val: u8) -> W {
    let k = const_byte(val);
    bits_eq(c, b, &k)
}

pub(crate) fn bits_all_zero<C: CircuitContext>(c: &mut C, bits: &[W]) -> W {
    if bits.is_empty() {
        return TRUE_WIRE;
    }
    let any = ff::or_all_safe(c, bits);
    g::not(c, any)
}

pub(crate) fn word32_upper_zero<C: CircuitContext>(c: &mut C, w: &Word32, low_bits: usize) -> W {
    bits_all_zero(c, &w[low_bits..32])
}

pub(crate) fn word32_plus_one<C: CircuitContext>(c: &mut C, a: &Word32) -> (Word32, W) {
    let mut out = [FALSE_WIRE; 32];
    let mut carry = TRUE_WIRE;
    for i in 0..32 {
        out[i] = g::xor(c, a[i], carry);
        carry = g::and(c, a[i], carry);
    }
    (out, carry)
}

/// Checked 32-bit unsigned addition: returns `(sum, overflow_carry)`.
pub(crate) fn word32_add_checked<C: CircuitContext>(c: &mut C, a: &Word32, b: &Word32) -> (Word32, W) {
    let mut out = [FALSE_WIRE; 32];
    let mut carry = FALSE_WIRE;
    for i in 0..32 {
        let ab = g::xor(c, a[i], b[i]);
        out[i] = g::xor(c, ab, carry);
        let c1 = g::and(c, a[i], b[i]);
        let c2 = g::and(c, ab, carry);
        carry = g::xor(c, c1, c2);
    }
    (out, carry)
}

/// Checked 32-bit unsigned subtraction: returns `(diff, borrow)`.
/// Note: `borrow == 1` iff `a < b` (unsigned)!
pub(crate) fn word32_sub_checked<C: CircuitContext>(c: &mut C, a: &Word32, b: &Word32) -> (Word32, W) {
    let mut out = [FALSE_WIRE; 32];
    let mut borrow = FALSE_WIRE;
    for i in 0..32 {
        let ab = g::xor(c, a[i], b[i]);
        out[i] = g::xor(c, ab, borrow);
        let na = g::not(c, a[i]);
        let b1 = g::and(c, na, b[i]);
        let nab = g::not(c, ab);
        let b2 = g::and(c, nab, borrow);
        borrow = g::xor(c, b1, b2);
    }
    (out, borrow)
}

pub(crate) fn word32_lt<C: CircuitContext>(c: &mut C, a: &Word32, b: &Word32) -> W {
    let (_, borrow) = word32_sub_checked(c, a, b);
    borrow
}

pub(crate) fn word32_le<C: CircuitContext>(c: &mut C, a: &Word32, b: &Word32) -> W {
    let b_lt_a = word32_lt(c, b, a);
    g::not(c, b_lt_a)
}

pub(crate) fn word32_is_canonical_koala<C: CircuitContext>(c: &mut C, w: &Word32) -> W {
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

pub(crate) fn select_word32<C: CircuitContext>(c: &mut C, sel: W, when_0: &Word32, when_1: &Word32) -> Word32 {
    std::array::from_fn(|i| g::mux(c, sel, when_0[i], when_1[i]))
}

pub(crate) fn select_q_words<C: CircuitContext>(
    c: &mut C,
    sel: W,
    when_0: &[Word32; 5],
    when_1: &[Word32; 5],
) -> [Word32; 5] {
    std::array::from_fn(|i| select_word32(c, sel, &when_0[i], &when_1[i]))
}

pub(crate) fn select_u8_words<C: CircuitContext>(
    c: &mut C,
    sel: W,
    when_0: &[Word32; 8],
    when_1: &[Word32; 8],
) -> [Word32; 8] {
    std::array::from_fn(|i| select_word32(c, sel, &when_0[i], &when_1[i]))
}

pub(crate) fn select_r_reg<C: CircuitContext>(c: &mut C, r: &[Word32; 8], idx_bits: &[W; 3]) -> Word32 {
    let mut out = r[0];
    for k in 1..8usize {
        let mut cond = TRUE_WIRE;
        for b in 0..3 {
            let want = ((k >> b) & 1) == 1;
            let m = if want { idx_bits[b] } else { g::not(c, idx_bits[b]) };
            cond = g::and(c, cond, m);
        }
        out = select_word32(c, cond, &out, &r[k]);
    }
    out
}

pub(crate) fn hash_header_v2_circuit<C: CircuitContext>(c: &mut C, h: &HeaderV2Wires) -> Digest256 {
    let mut msg: Vec<ByteW> = Vec::with_capacity(298);
    for &b in TAG_CKPT_V2 {
        msg.push(const_byte(b));
    }
    msg.extend_from_slice(&word32_to_le_bytes(&h.step_index));
    msg.extend_from_slice(&word32_to_le_bytes(&h.pc));
    msg.extend_from_slice(&word32_to_le_bytes(&h.proof_cursor));
    msg.extend_from_slice(&word32_to_le_bytes(&h.proof_len));
    msg.push([
        h.acc_ok, FALSE_WIRE, FALSE_WIRE, FALSE_WIRE, FALSE_WIRE, FALSE_WIRE, FALSE_WIRE,
        FALSE_WIRE,
    ]);
    msg.push([
        h.halted, FALSE_WIRE, FALSE_WIRE, FALSE_WIRE, FALSE_WIRE, FALSE_WIRE, FALSE_WIRE,
        FALSE_WIRE,
    ]);
    msg.push(const_byte(0));
    msg.push(const_byte(0));
    msg.extend_from_slice(&digest_to_bytes(&h.program_id));
    msg.extend_from_slice(&digest_to_bytes(&h.code_root));
    msg.extend_from_slice(&digest_to_bytes(&h.proof_tape_root));
    msg.extend_from_slice(&digest_to_bytes(&h.statement_vk_root));
    msg.extend_from_slice(&digest_to_bytes(&h.mem_root));
    msg.extend_from_slice(&digest_to_bytes(&h.tr_hash));
    msg.extend_from_slice(&digest_to_bytes(&h.leaf24_hash));
    msg.extend_from_slice(&digest_to_bytes(&h.regs_hash));
    debug_assert_eq!(msg.len(), 298);
    sha256_bytes(c, &msg)
}

fn hash_code_inst_v2_circuit<C: CircuitContext>(
    c: &mut C,
    pc: &Word32,
    inst: &InstV2Wires,
) -> Digest256 {
    let mut msg: Vec<ByteW> = Vec::with_capacity(25);
    msg.push(const_byte(0x03));
    msg.extend_from_slice(&word32_to_le_bytes(pc));
    msg.push(inst.kind);
    msg.push(inst.sub_op);
    msg.push(inst.flags);
    msg.push(inst.aux);
    msg.extend_from_slice(&word32_to_le_bytes(&inst.imm0));
    msg.extend_from_slice(&word32_to_le_bytes(&inst.imm1));
    msg.extend_from_slice(&word32_to_le_bytes(&inst.next_pc));
    msg.extend_from_slice(&word32_to_le_bytes(&inst.branch_pc));
    debug_assert_eq!(msg.len(), 25);
    sha256_bytes(c, &msg)
}

pub(crate) fn hash_regs_v2_circuit<C: CircuitContext>(c: &mut C, r: &RegsV2Wires) -> Digest256 {
    let mut msg: Vec<ByteW> = Vec::with_capacity(165);
    for &b in TAG_REGS_V2 {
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
    for w in &r.r {
        msg.extend_from_slice(&word32_to_le_bytes(w));
    }
    debug_assert_eq!(msg.len(), 165);
    sha256_bytes(c, &msg)
}

pub(crate) fn hash_tr_v2_circuit<C: CircuitContext>(c: &mut C, t: &TrWires) -> Digest256 {
    let mut msg: Vec<ByteW> = Vec::with_capacity(150);
    for &b in TAG_TR_V2 {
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
    debug_assert_eq!(msg.len(), 150);
    sha256_bytes(c, &msg)
}

fn hash_leaf24_v2_circuit<C: CircuitContext>(c: &mut C, s: &[Word32; 24]) -> Digest256 {
    let mut msg: Vec<ByteW> = Vec::with_capacity(117);
    for &b in TAG_L24_V2 {
        msg.push(const_byte(b));
    }
    for w in s {
        msg.extend_from_slice(&word32_to_le_bytes(w));
    }
    debug_assert_eq!(msg.len(), 117);
    sha256_bytes(c, &msg)
}

pub(crate) fn hash_tagged_slot_circuit<C: CircuitContext>(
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

fn regs_v2_eq<C: CircuitContext>(c: &mut C, a: &RegsV2Wires, b: &RegsV2Wires) -> W {
    let mut checks = Vec::with_capacity(36);
    for qi in 0..4 {
        for ci in 0..5 {
            checks.push(word32_eq(c, &a.q[qi][ci], &b.q[qi][ci]));
        }
    }
    for ui in 0..8 {
        checks.push(word32_eq(c, &a.u[ui], &b.u[ui]));
    }
    for ri in 0..8 {
        checks.push(word32_eq(c, &a.r[ri], &b.r[ri]));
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

/// Shared V2 header + authenticated code ROM instruction fetch check for EVERY specialized circuit.
fn check_common_v2<C: CircuitContext>(
    c: &mut C,
    expected_kind: StepKind,
    prev_sh: &Digest256,
    next_sh: &Digest256,
    prev: &HeaderV2Wires,
    next: &HeaderV2Wires,
    inst: &InstV2Wires,
    code_path: &[Digest256; CODE_DEPTH_V2],
    checks: &mut Vec<W>,
) {
    check_common_v2_linked(c, expected_kind, prev_sh, next_sh, prev, next,
        inst, code_path, checks, true);
}

fn check_common_v2_linked<C: CircuitContext>(
    c: &mut C,
    expected_kind: StepKind,
    prev_sh: &Digest256,
    next_sh: &Digest256,
    prev: &HeaderV2Wires,
    next: &HeaderV2Wires,
    inst: &InstV2Wires,
    code_path: &[Digest256; CODE_DEPTH_V2],
    checks: &mut Vec<W>,
    authenticate_prev: bool,
) {
    // Only the private linked-path caller can omit a repeated previous
    // authentication, after requiring complete boundary equality.
    let got_prev = if authenticate_prev { Some(hash_header_v2_circuit(c, prev)) } else { None };
    let got_next = hash_header_v2_circuit(c, next);
    if let Some(got_prev) = got_prev {
        checks.push(digest256_eq(c, &got_prev, prev_sh));
    }
    checks.push(digest256_eq(c, &got_next, next_sh));

    // !prev.halted, step_index < u32::MAX, next.step_index == prev.step_index + 1
    checks.push(g::not(c, prev.halted));
    let (step_p1, step_ov) = word32_plus_one(c, &prev.step_index);
    checks.push(g::not(c, step_ov));
    checks.push(word32_eq(c, &next.step_index, &step_p1));

    // Strict PC & proof_len bounds (zero high-bit aliasing)
    checks.push(word32_upper_zero(c, &prev.pc, CODE_DEPTH_V2));
    checks.push(word32_upper_zero(c, &next.pc, CODE_DEPTH_V2));
    checks.push(word32_upper_zero(c, &inst.next_pc, CODE_DEPTH_V2));
    checks.push(word32_upper_zero(c, &inst.branch_pc, CODE_DEPTH_V2));
    let max_tape_w = const_word32(PROOF_TAPE_WORDS_V2 as u32);
    checks.push(word32_le(c, &prev.proof_len, &max_tape_w));

    // Immutable program/statement/tape bindings preserved across every step
    checks.push(word32_eq(c, &next.proof_len, &prev.proof_len));
    checks.push(digest256_eq(c, &next.program_id, &prev.program_id));
    checks.push(digest256_eq(c, &next.code_root, &prev.code_root));
    checks.push(digest256_eq(c, &next.proof_tape_root, &prev.proof_tape_root));
    checks.push(digest256_eq(c, &next.statement_vk_root, &prev.statement_vk_root));

    // Authenticate instruction fetch `code[prev.pc]` against fixed `prev.code_root`!
    let inst_leaf = hash_code_inst_v2_circuit(c, &prev.pc, inst);
    let got_code_root =
        sha256_merkle_root_from_path(c, &inst_leaf, &prev.pc[..CODE_DEPTH_V2], code_path);
    checks.push(digest256_eq(c, &got_code_root, &prev.code_root));
    checks.push(byte_eq_const(c, &inst.kind, expected_kind as u8));
}

// ---------------------------------------------------------------------------
// Canonical Bit Encoder for ANY `StepWitnessV2`
// ---------------------------------------------------------------------------

pub fn encode_step_witness_v2_bits(
    prev_state_hash: &[u8; 32],
    claimed_next_state_hash: &[u8; 32],
    w: &StepWitnessV2,
) -> Vec<bool> {
    let mut bits = Vec::with_capacity(16_384);
    push_bytes32(&mut bits, prev_state_hash);
    push_bytes32(&mut bits, claimed_next_state_hash);
    push_header_v2(&mut bits, &w.prev);
    push_header_v2(&mut bits, &w.next);
    push_inst_v2(&mut bits, &w.inst);
    for sib in &w.code_path {
        push_bytes32(&mut bits, sib);
    }

    match (w.kind, &w.payload) {
        (StepKind::Poseidon2W16, StepPayloadV2::Poseidon2W16 { prev_tr, next_tr }) => {
            push_tr(&mut bits, prev_tr);
            push_tr(&mut bits, next_tr);
        }
        (
            StepKind::Poseidon2W24,
            StepPayloadV2::Poseidon2W24 {
                prev_leaf24,
                next_leaf24,
                slot_lo,
                slot_hi,
                path_lo,
                path_hi,
                prev_regs,
                next_regs,
            },
        ) => {
            push_u32_slice(&mut bits, prev_leaf24);
            push_u32_slice(&mut bits, next_leaf24);
            push_u32_slice(&mut bits, slot_lo);
            push_u32_slice(&mut bits, slot_hi);
            for sib in path_lo {
                push_bytes32(&mut bits, sib);
            }
            for sib in path_hi {
                push_bytes32(&mut bits, sib);
            }
            push_regs_v2(&mut bits, prev_regs);
            push_regs_v2(&mut bits, next_regs);
        }
        (
            StepKind::QuinticArith,
            StepPayloadV2::QuinticArith {
                prev_regs,
                next_regs,
            },
        ) => {
            push_regs_v2(&mut bits, prev_regs);
            push_regs_v2(&mut bits, next_regs);
        }
        (
            StepKind::WhirFold,
            StepPayloadV2::WhirFold {
                prev_regs,
                next_regs,
            },
        ) => {
            push_regs_v2(&mut bits, prev_regs);
            push_regs_v2(&mut bits, next_regs);
        }
        (
            StepKind::MerkleOpening,
            StepPayloadV2::MerkleOpening {
                prev_regs,
                next_regs,
                sibling_digest,
                mem_path,
            },
        ) => {
            push_regs_v2(&mut bits, prev_regs);
            push_regs_v2(&mut bits, next_regs);
            push_u32_slice(&mut bits, sibling_digest);
            for sib in mem_path {
                push_bytes32(&mut bits, sib);
            }
        }
        (
            StepKind::MemAndTranscript,
            StepPayloadV2::MemAndTranscript {
                prev_regs,
                next_regs,
                prev_tr,
                next_tr,
                mem_old_slot,
                mem_path,
                proof_chunk,
                proof_path,
            },
        ) => {
            push_regs_v2(&mut bits, prev_regs);
            push_regs_v2(&mut bits, next_regs);
            push_tr(&mut bits, prev_tr);
            push_tr(&mut bits, next_tr);
            push_u32_slice(&mut bits, mem_old_slot);
            for sib in mem_path {
                push_bytes32(&mut bits, sib);
            }
            push_u32_slice(&mut bits, proof_chunk);
            for sib in proof_path {
                push_bytes32(&mut bits, sib);
            }
        }
        _ => panic!("mismatched StepKind and StepPayloadV2"),
    }
    bits
}

// ---------------------------------------------------------------------------
// 1. V2 Circuit: `StepKind::Poseidon2W16`
// ---------------------------------------------------------------------------

pub fn step_circuit_v2_poseidon2_w16<C: CircuitContext>(c: &mut C, wires: &Vec<WireId>) -> WireId {
    let mut rd = WireReader::new(wires);
    let prev_sh = rd.digest256();
    let next_sh = rd.digest256();
    let prev = rd.header();
    let next = rd.header();
    let inst = rd.inst();
    let code_path: [Digest256; CODE_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
    let prev_tr = rd.tr();
    let next_tr = rd.tr();
    rd.assert_exhausted();

    let mut checks = Vec::new();
    check_common_v2(
        c,
        StepKind::Poseidon2W16,
        &prev_sh,
        &next_sh,
        &prev,
        &next,
        &inst,
        &code_path,
        &mut checks,
    );
    checks.push(byte_eq_const(c, &inst.sub_op, 0));
    checks.push(byte_eq_const(c, &inst.flags, 0));
    checks.push(byte_eq_const(c, &inst.aux, 0));
    checks.push(word32_eq(c, &next.pc, &inst.next_pc));
    checks.push(digest256_eq(c, &next.mem_root, &prev.mem_root));
    checks.push(digest256_eq(c, &next.leaf24_hash, &prev.leaf24_hash));
    checks.push(digest256_eq(c, &next.regs_hash, &prev.regs_hash));
    checks.push(word32_eq(c, &next.proof_cursor, &prev.proof_cursor));
    checks.push(bit_eq(c, next.acc_ok, prev.acc_ok));
    checks.push(g::not(c, next.halted));

    let got_prev_tr = hash_tr_v2_circuit(c, &prev_tr);
    let got_next_tr = hash_tr_v2_circuit(c, &next_tr);
    checks.push(digest256_eq(c, &got_prev_tr, &prev.tr_hash));
    checks.push(digest256_eq(c, &got_next_tr, &next.tr_hash));

    let eq_in: [W; 9] = std::array::from_fn(|k| byte_eq_const(c, &prev_tr.input_len, k as u8));
    let eq_out: [W; 9] = std::array::from_fn(|k| byte_eq_const(c, &prev_tr.output_len, k as u8));
    checks.push(ff::or_all_safe(c, &eq_in));
    checks.push(ff::or_all_safe(c, &eq_out));
    let n_nonzero = g::not(c, eq_in[0]);

    for i in 0..16 {
        checks.push(word32_is_canonical_koala(c, &prev_tr.sponge[i]));
    }
    for i in 0..8 {
        checks.push(word32_is_canonical_koala(c, &prev_tr.input_buf[i]));
        checks.push(word32_is_canonical_koala(c, &prev_tr.output_buf[i]));
    }

    let mut s_fe: [Fe; 16] = std::array::from_fn(|i| word32_to_fe(&prev_tr.sponge[i]));
    for i in 0..8 {
        let i_lt_n = ff::or_all_safe(c, &eq_in[(i + 1)..9]);
        let mut in_or_zero = Fe::zero();
        let inp_fe = word32_to_fe(&prev_tr.input_buf[i]);
        for b in 0..31 {
            in_or_zero.0[b] = g::and(c, i_lt_n, inp_fe.0[b]);
        }
        s_fe[i] = f::select(c, n_nonzero, &s_fe[i], &in_or_zero);
    }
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
// 2. V2 Circuit: `StepKind::Poseidon2W24`
// ---------------------------------------------------------------------------

pub fn step_circuit_v2_poseidon2_w24<C: CircuitContext>(c: &mut C, wires: &Vec<WireId>) -> WireId {
    let mut rd = WireReader::new(wires);
    let prev_sh = rd.digest256();
    let next_sh = rd.digest256();
    let prev = rd.header();
    let next = rd.header();
    let inst = rd.inst();
    let code_path: [Digest256; CODE_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
    let prev_l24 = rd.word32_arr::<24>();
    let next_l24 = rd.word32_arr::<24>();
    let slot_lo = rd.word32_arr::<8>();
    let slot_hi = rd.word32_arr::<8>();
    let path_lo: [Digest256; MEM_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
    let path_hi: [Digest256; MEM_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
    let prev_regs = rd.regs();
    let next_regs = rd.regs();
    rd.assert_exhausted();

    let mut checks = Vec::new();
    check_common_v2(
        c,
        StepKind::Poseidon2W24,
        &prev_sh,
        &next_sh,
        &prev,
        &next,
        &inst,
        &code_path,
        &mut checks,
    );
    checks.push(byte_eq_const(c, &inst.sub_op, 0));
    checks.push(bits_all_zero(c, &inst.flags[2..8]));
    checks.push(word32_eq(c, &next.pc, &inst.next_pc));
    checks.push(digest256_eq(c, &next.mem_root, &prev.mem_root));
    checks.push(digest256_eq(c, &next.tr_hash, &prev.tr_hash));
    checks.push(word32_eq(c, &next.proof_cursor, &prev.proof_cursor));
    checks.push(bit_eq(c, next.acc_ok, prev.acc_ok));
    checks.push(g::not(c, next.halted));

    let got_prev_l24 = hash_leaf24_v2_circuit(c, &prev_l24);
    let got_next_l24 = hash_leaf24_v2_circuit(c, &next_l24);
    let got_prev_regs = hash_regs_v2_circuit(c, &prev_regs);
    let got_next_regs = hash_regs_v2_circuit(c, &next_regs);
    checks.push(digest256_eq(c, &got_prev_l24, &prev.leaf24_hash));
    checks.push(digest256_eq(c, &got_next_l24, &next.leaf24_hash));
    checks.push(digest256_eq(c, &got_prev_regs, &prev.regs_hash));
    checks.push(digest256_eq(c, &got_next_regs, &next.regs_hash));

    let absorb_len = inst.aux;
    let reset_before = inst.flags[0];
    let write_digest_to_u = inst.flags[1];
    let addr_lo = inst.imm0;
    let addr_hi = inst.imm1;

    let eq_al: [W; 17] = std::array::from_fn(|k| byte_eq_const(c, &absorb_len, k as u8));
    checks.push(ff::or_all_safe(c, &eq_al[1..17]));
    let need_hi = ff::or_all_safe(c, &eq_al[9..17]);

    // Strict indexed bounds on addr_lo and (if absorb_len > 8) addr_hi
    checks.push(word32_upper_zero(c, &addr_lo, MEM_DEPTH_V2));
    let hi_bounds_ok = word32_upper_zero(c, &addr_hi, MEM_DEPTH_V2);
    checks.push(g::mux(c, need_hi, TRUE_WIRE, hi_bounds_ok));

    let leaf_lo = hash_tagged_slot_circuit(c, 0x00, &addr_lo, &slot_lo);
    let root_lo = sha256_merkle_root_from_path(c, &leaf_lo, &addr_lo[..MEM_DEPTH_V2], &path_lo);
    checks.push(digest256_eq(c, &root_lo, &prev.mem_root));

    let leaf_hi = hash_tagged_slot_circuit(c, 0x00, &addr_hi, &slot_hi);
    let root_hi = sha256_merkle_root_from_path(c, &leaf_hi, &addr_hi[..MEM_DEPTH_V2], &path_hi);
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
    checks.push(regs_v2_eq(c, &next_regs, &exp_regs));
    ff::and_all_safe(c, &checks)
}

// ---------------------------------------------------------------------------
// 3. V2 Circuit: `StepKind::QuinticArith` (`QA_SPARTAN_CUBIC` reads `r` from `prev_regs.u[0..5]`)
// ---------------------------------------------------------------------------

pub fn step_circuit_v2_quintic_arith<C: CircuitContext>(c: &mut C, wires: &Vec<WireId>) -> WireId {
    let mut rd = WireReader::new(wires);
    let prev_sh = rd.digest256();
    let next_sh = rd.digest256();
    let prev = rd.header();
    let next = rd.header();
    let inst = rd.inst();
    let code_path: [Digest256; CODE_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
    let prev_regs = rd.regs();
    let next_regs = rd.regs();
    rd.assert_exhausted();

    let mut checks = Vec::new();
    check_common_v2(
        c,
        StepKind::QuinticArith,
        &prev_sh,
        &next_sh,
        &prev,
        &next,
        &inst,
        &code_path,
        &mut checks,
    );
    checks.push(byte_eq_const(c, &inst.flags, 0));
    checks.push(byte_eq_const(c, &inst.aux, 0));
    checks.push(word32_eq(c, &next.pc, &inst.next_pc));
    checks.push(digest256_eq(c, &next.mem_root, &prev.mem_root));
    checks.push(digest256_eq(c, &next.tr_hash, &prev.tr_hash));
    checks.push(digest256_eq(c, &next.leaf24_hash, &prev.leaf24_hash));
    checks.push(word32_eq(c, &next.proof_cursor, &prev.proof_cursor));
    checks.push(g::not(c, next.halted));

    let got_pr = hash_regs_v2_circuit(c, &prev_regs);
    let got_nr = hash_regs_v2_circuit(c, &next_regs);
    checks.push(digest256_eq(c, &got_pr, &prev.regs_hash));
    checks.push(digest256_eq(c, &got_nr, &next.regs_hash));

    let op_is: [W; 10] = std::array::from_fn(|k| byte_eq_const(c, &inst.sub_op, k as u8));
    checks.push(ff::or_all_safe(c, &op_is));

    for qi in 0..4 {
        for ci in 0..5 {
            checks.push(word32_is_canonical_koala(c, &prev_regs.q[qi][ci]));
        }
    }
    let need_u0 = ff::or_all_safe(
        c,
        &[op_is[QA_MUL_BASE as usize], op_is[QA_SPARTAN_CUBIC as usize]],
    );
    let u0_canon = word32_is_canonical_koala(c, &prev_regs.u[0]);
    checks.push(g::mux(c, need_u0, TRUE_WIRE, u0_canon));
    for ci in 1..5 {
        let uc = word32_is_canonical_koala(c, &prev_regs.u[ci]);
        checks.push(g::mux(c, op_is[QA_SPARTAN_CUBIC as usize], TRUE_WIRE, uc));
    }

    let q0 = q_words_to_q(&prev_regs.q[0]);
    let q1 = q_words_to_q(&prev_regs.q[1]);
    let q2 = q_words_to_q(&prev_regs.q[2]);
    let q3 = q_words_to_q(&prev_regs.q[3]);
    let u_q_words: [Word32; 5] = std::array::from_fn(|i| prev_regs.u[i]);
    let r_ext = q_words_to_q(&u_q_words);
    let u0_fe = word32_to_fe(&prev_regs.u[0]);

    let r_add = q_to_q_words(&q::add(c, &q0, &q1));
    let r_sub = q_to_q_words(&q::sub(c, &q0, &q1));
    let r_mul = q_to_q_words(&q::mul(c, &q0, &q1));
    let r_sq = q_to_q_words(&q::square(c, &q0));
    let r_mb = q_to_q_words(&q::mul_base(c, &q0, &u0_fe));
    let r_mx = {
        let c2 = ff::sub_mod(c, &q0.0[1], &q0.0[4]);
        let mx = Q([
            q0.0[4].clone(),
            q0.0[0].clone(),
            c2,
            q0.0[2].clone(),
            q0.0[3].clone(),
        ]);
        q_to_q_words(&mx)
    };
    let q_eq = q::eq(c, &q0, &q1);
    let r_sc_cubic = q_to_q_words(&sumcheck::spartan(
        c,
        &q0,
        &[q1.clone(), q2.clone(), q3.clone()],
        &r_ext,
    ));
    let r_sc_quad = q_to_q_words(&sumcheck::spartan(
        c,
        &q0,
        &[q1.clone(), q2.clone()],
        &q3,
    ));
    let r_whir_quad = q_to_q_words(&sumcheck::whir(c, &q0, &q1, &q2, &q3));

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
    checks.push(regs_v2_eq(c, &next_regs, &exp_regs));

    let eq_and_ok = g::and(c, prev.acc_ok, q_eq);
    let exp_ok = g::mux(c, op_is[QA_EQ_ASSERT as usize], prev.acc_ok, eq_and_ok);
    checks.push(bit_eq(c, next.acc_ok, exp_ok));
    ff::and_all_safe(c, &checks)
}

// ---------------------------------------------------------------------------
// 4. V2 Circuit: `StepKind::WhirFold`
// ---------------------------------------------------------------------------

fn pow_var_base_24<C: CircuitContext>(
    c: &mut C,
    base: &Fe,
    exp_bits_w: &[W; 24],
    exp_bits_len: &ByteW,
) -> (Fe, W) {
    let mut acc = Fe::one();
    let mut cur = base.clone();
    let eq_len: [W; 25] = std::array::from_fn(|k| byte_eq_const(c, exp_bits_len, k as u8));
    let len_valid = ff::or_all_safe(c, &eq_len);
    for i in 0..24 {
        let active = ff::or_all_safe(c, &eq_len[(i + 1)..25]);
        let do_mul = g::and(c, active, exp_bits_w[i]);
        let prod = ff::mul_mod(c, &acc, &cur);
        acc = f::select(c, do_mul, &acc, &prod);
        if i + 1 < 24 {
            cur = ff::square_mod(c, &cur);
        }
    }
    (acc, len_valid)
}

pub fn step_circuit_v2_whir_fold<C: CircuitContext>(c: &mut C, wires: &Vec<WireId>) -> WireId {
    let mut rd = WireReader::new(wires);
    let prev_sh = rd.digest256();
    let next_sh = rd.digest256();
    let prev = rd.header();
    let next = rd.header();
    let inst = rd.inst();
    let code_path: [Digest256; CODE_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
    let prev_regs = rd.regs();
    let next_regs = rd.regs();
    rd.assert_exhausted();

    let mut checks = Vec::new();
    check_common_v2(
        c,
        StepKind::WhirFold,
        &prev_sh,
        &next_sh,
        &prev,
        &next,
        &inst,
        &code_path,
        &mut checks,
    );
    checks.push(byte_eq_const(c, &inst.flags, 0));
    checks.push(word32_eq(c, &next.pc, &inst.next_pc));
    checks.push(digest256_eq(c, &next.mem_root, &prev.mem_root));
    checks.push(digest256_eq(c, &next.tr_hash, &prev.tr_hash));
    checks.push(digest256_eq(c, &next.leaf24_hash, &prev.leaf24_hash));
    checks.push(word32_eq(c, &next.proof_cursor, &prev.proof_cursor));
    checks.push(bit_eq(c, next.acc_ok, prev.acc_ok));
    checks.push(g::not(c, next.halted));

    let got_pr = hash_regs_v2_circuit(c, &prev_regs);
    let got_nr = hash_regs_v2_circuit(c, &next_regs);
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

    let r_fq = {
        let diff = q::sub(c, &q1, &q0);
        let prod = q::mul(c, &q2, &diff);
        q_to_q_words(&q::add(c, &q0, &prod))
    };
    let r_fb = {
        let diff = ff::sub_mod(c, &u1, &u0);
        let mut out = q::mul_base(c, &q2, &diff);
        out.0[0] = ff::add_mod(c, &out.0[0], &u0);
        q_to_q_words(&out)
    };
    let exp24: [W; 24] = std::array::from_fn(|i| prev_regs.u[2][i]);
    let (pow_fe, exp_len_valid) = pow_var_base_24(c, &u1, &exp24, &inst.aux);
    checks.push(exp_len_valid);
    let r_pow_u0 = fe_to_word32(&pow_fe);
    let r_hb = {
        let prod = q::mul_base(c, &q0, &u0);
        q_to_q_words(&q::add(c, &prod, &q1))
    };

    let op_is: [W; 4] = std::array::from_fn(|k| byte_eq_const(c, &inst.sub_op, k as u8));
    checks.push(ff::or_all_safe(c, &op_is));

    let mut out_q0 = prev_regs.q[0];
    out_q0 = select_q_words(c, op_is[WF_FOLD_QUINTIC as usize], &out_q0, &r_fq);
    out_q0 = select_q_words(c, op_is[WF_FOLD_BASE as usize], &out_q0, &r_fb);
    out_q0 = select_q_words(c, op_is[WF_HORNER_BASE as usize], &out_q0, &r_hb);
    let out_u0 = select_word32(c, op_is[WF_POW_BASE as usize], &prev_regs.u[0], &r_pow_u0);

    let mut exp_regs = prev_regs.clone();
    exp_regs.q[0] = out_q0;
    exp_regs.u[0] = out_u0;
    checks.push(regs_v2_eq(c, &next_regs, &exp_regs));
    ff::and_all_safe(c, &checks)
}

// ---------------------------------------------------------------------------
// 5. V2 Circuit: `StepKind::MerkleOpening` (Addr & Direction From Committed `r` or `inst`)
// ---------------------------------------------------------------------------

pub fn step_circuit_v2_merkle_opening<C: CircuitContext>(c: &mut C, wires: &Vec<WireId>) -> WireId {
    let mut rd = WireReader::new(wires);
    let prev_sh = rd.digest256();
    let next_sh = rd.digest256();
    let prev = rd.header();
    let next = rd.header();
    let inst = rd.inst();
    let code_path: [Digest256; CODE_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
    let prev_regs = rd.regs();
    let next_regs = rd.regs();
    let sib_digest = rd.word32_arr::<8>();
    let mem_path: [Digest256; MEM_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
    rd.assert_exhausted();

    let mut checks = Vec::new();
    check_common_v2(
        c,
        StepKind::MerkleOpening,
        &prev_sh,
        &next_sh,
        &prev,
        &next,
        &inst,
        &code_path,
        &mut checks,
    );
    checks.push(byte_eq_const(c, &inst.sub_op, 0));
    checks.push(bits_all_zero(c, &inst.flags[3..8]));
    checks.push(g::not(c, inst.aux[3]));
    checks.push(g::not(c, inst.aux[7]));
    checks.push(word32_eq(c, &next.pc, &inst.next_pc));
    checks.push(digest256_eq(c, &next.mem_root, &prev.mem_root));
    checks.push(digest256_eq(c, &next.tr_hash, &prev.tr_hash));
    checks.push(digest256_eq(c, &next.leaf24_hash, &prev.leaf24_hash));
    checks.push(word32_eq(c, &next.proof_cursor, &prev.proof_cursor));
    checks.push(bit_eq(c, next.acc_ok, prev.acc_ok));
    checks.push(g::not(c, next.halted));

    let got_pr = hash_regs_v2_circuit(c, &prev_regs);
    let got_nr = hash_regs_v2_circuit(c, &next_regs);
    checks.push(digest256_eq(c, &got_pr, &prev.regs_hash));
    checks.push(digest256_eq(c, &got_nr, &next.regs_hash));

    let use_reg_addr = inst.flags[0];
    let use_reg_dir = inst.flags[1];
    let static_dir = inst.flags[2];

    let reg_addr = select_r_reg(c, &prev_regs.r, &[inst.aux[0], inst.aux[1], inst.aux[2]]);
    let mem_addr = select_word32(c, use_reg_addr, &inst.imm0, &reg_addr);
    checks.push(word32_upper_zero(c, &mem_addr, MEM_DEPTH_V2));

    let reg_dir_word = select_r_reg(c, &prev_regs.r, &[inst.aux[4], inst.aux[5], inst.aux[6]]);
    let is_right_child = g::mux(c, use_reg_dir, static_dir, reg_dir_word[0]);

    let sib_leaf = hash_tagged_slot_circuit(c, 0x00, &mem_addr, &sib_digest);
    let got_mem_root =
        sha256_merkle_root_from_path(c, &sib_leaf, &mem_addr[..MEM_DEPTH_V2], &mem_path);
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
    checks.push(regs_v2_eq(c, &next_regs, &exp_regs));
    ff::and_all_safe(c, &checks)
}

// ---------------------------------------------------------------------------
// 6. V2 Circuit: `StepKind::MemAndTranscript` (All 15 Sub-Ops, Indexed Mem/Tape, ALU, Branch, Halt)
// ---------------------------------------------------------------------------

pub fn step_circuit_v2_mem_and_transcript<C: CircuitContext>(
    c: &mut C,
    wires: &Vec<WireId>,
) -> WireId {
    step_circuit_v2_mem_and_transcript_linked(c, wires, None, true)
}

fn step_circuit_v2_mem_and_transcript_linked<C: CircuitContext>(
    c: &mut C,
    wires: &Vec<WireId>,
    pinned: Option<&PinnedV2RomInstruction>,
    authenticate_prev: bool,
) -> WireId {
    let mut rd = WireReader::new(wires);
    let prev_sh = rd.digest256();
    let next_sh = rd.digest256();
    let prev = rd.header();
    let next = rd.header();
    let inst = rd.inst();
    let code_path: [Digest256; CODE_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
    let prev_regs = rd.regs();
    let next_regs = rd.regs();
    let prev_tr = rd.tr();
    let next_tr = rd.tr();
    let mem_old_slot = rd.word32_arr::<8>();
    let mem_path: [Digest256; MEM_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
    let proof_chunk = rd.word32_arr::<8>();
    let proof_path: [Digest256; PROOF_TAPE_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
    rd.assert_exhausted();

    let mut checks = Vec::new();
    if let Some(pinned) = pinned {
        check_common_v2_pinned_rom(c, &prev_sh, &next_sh, &prev, &next,
            &inst, &code_path, pinned, &mut checks, authenticate_prev);
    } else {
        check_common_v2_linked(c, StepKind::MemAndTranscript, &prev_sh,
            &next_sh, &prev, &next, &inst, &code_path, &mut checks, authenticate_prev);
    }
    checks.push(digest256_eq(c, &next.leaf24_hash, &prev.leaf24_hash));

    let got_pr = if authenticate_prev { Some(hash_regs_v2_circuit(c, &prev_regs)) } else { None };
    let got_nr = hash_regs_v2_circuit(c, &next_regs);
    let got_pt = if authenticate_prev { Some(hash_tr_v2_circuit(c, &prev_tr)) } else { None };
    let got_nt = hash_tr_v2_circuit(c, &next_tr);
    if let Some(got_pr) = got_pr {
        checks.push(digest256_eq(c, &got_pr, &prev.regs_hash));
    }
    checks.push(digest256_eq(c, &got_nr, &next.regs_hash));
    if let Some(got_pt) = got_pt {
        checks.push(digest256_eq(c, &got_pt, &prev.tr_hash));
    }
    checks.push(digest256_eq(c, &got_nt, &next.tr_hash));

    let op_is: [W; 15] = std::array::from_fn(|k| byte_eq_const(c, &inst.sub_op, k as u8));
    checks.push(ff::or_all_safe(c, &op_is));

    let is_proof_read = op_is[MTV2_PROOF_READ_WORD as usize];
    let is_proof_at = op_is[MTV2_PROOF_READ_AT as usize];
    let is_mem_load = op_is[MTV2_MEM_LOAD as usize];
    let is_mem_store = op_is[MTV2_MEM_STORE as usize];
    let is_tr_obs = op_is[MTV2_TR_OBSERVE_U0 as usize];
    let is_tr_sqz = op_is[MTV2_TR_SQUEEZE_U0 as usize];
    let is_pow_chk = op_is[MTV2_TR_POW_CHECK as usize];
    let is_u0_imm = op_is[MTV2_ASSERT_U0_EQ_IMM as usize];
    let is_u_mem = op_is[MTV2_ASSERT_U_EQ_MEM as usize];
    let is_halt = op_is[MTV2_HALT as usize];
    let is_set_const = op_is[MTV2_SET_CONST_U0 as usize];
    let is_reg_route = op_is[MTV2_REG_ROUTE as usize];
    let is_tr_io = op_is[MTV2_TR_SLOT_IO as usize];
    let is_r_alu = op_is[MTV2_R_ALU as usize];
    let is_branch = op_is[MTV2_BRANCH as usize];

    let zero_w32 = [FALSE_WIRE; 32];

    // Enforce flags/aux zero on ops that forbid flags/aux
    let flags_zero = bits_all_zero(c, &inst.flags);
    let aux_zero = bits_all_zero(c, &inst.aux);
    let no_flags_aux_op = ff::or_all_safe(
        c,
        &[
            is_proof_read,
            is_tr_obs,
            is_tr_sqz,
            is_pow_chk,
            is_u0_imm,
            is_halt,
            is_set_const,
            is_reg_route,
            is_tr_io,
        ],
    );
    let fa_zero = g::and(c, flags_zero, aux_zero);
    checks.push(g::mux(c, no_flags_aux_op, TRUE_WIRE, fa_zero));

    // Halted becomes TRUE iff MTV2_HALT!
    checks.push(bit_eq(c, next.halted, is_halt));

    // Shared indexed address resolution (`inst.imm0 + (flags[0] ? prev_regs.r[aux[0..3]] : 0)`)
    let use_idx = inst.flags[0];
    let idx_reg_val = select_r_reg(c, &prev_regs.r, &[inst.aux[0], inst.aux[1], inst.aux[2]]);
    let idx_addend = select_word32(c, use_idx, &zero_w32, &idx_reg_val);
    let (resolved_addr, resolved_ov) = word32_add_checked(c, &inst.imm0, &idx_addend);

    let flags_hi7_zero = bits_all_zero(c, &inst.flags[1..8]);
    let aux_hi5_zero = bits_all_zero(c, &inst.aux[3..8]);
    let aux_idx_ok = g::mux(c, use_idx, aux_zero, aux_hi5_zero);
    let addr_enc_ok = g::and(c, flags_hi7_zero, aux_idx_ok);

    // -----------------------------------------------------------------------
    // 1) Proof-tape read (`MTV2_PROOF_READ_WORD` & `MTV2_PROOF_READ_AT`)
    // -----------------------------------------------------------------------
    checks.push(g::mux(c, is_proof_at, TRUE_WIRE, addr_enc_ok));
    let cur_lt_len = word32_lt(c, &prev.proof_cursor, &prev.proof_len);
    let at_lt_len_raw = word32_lt(c, &resolved_addr, &prev.proof_len);
    let not_resolved_ov = g::not(c, resolved_ov);
    let at_in_bounds = g::and(c, not_resolved_ov, at_lt_len_raw);

    let tape_addr = select_word32(c, is_proof_at, &prev.proof_cursor, &resolved_addr);
    let tape_in_bounds = g::mux(c, is_proof_at, cur_lt_len, at_in_bounds);
    let any_proof_read = ff::or_all_safe(c, &[is_proof_read, is_proof_at]);
    let need_proof_merkle = g::and(c, any_proof_read, tape_in_bounds);

    let mut chunk_idx_w = [FALSE_WIRE; 32];
    chunk_idx_w[0..29].copy_from_slice(&tape_addr[3..32]);
    let proof_leaf = hash_tagged_slot_circuit(c, 0x02, &chunk_idx_w, &proof_chunk);
    let got_proof_root =
        sha256_merkle_root_from_path(c, &proof_leaf, &chunk_idx_w[..PROOF_TAPE_DEPTH_V2], &proof_path);
    let proof_root_ok = digest256_eq(c, &got_proof_root, &prev.proof_tape_root);
    checks.push(g::mux(c, need_proof_merkle, TRUE_WIRE, proof_root_ok));

    let mut proof_word = proof_chunk[0];
    for off in 1..8usize {
        let mut cond = TRUE_WIRE;
        for b in 0..3 {
            let want = ((off >> b) & 1) == 1;
            let bit = tape_addr[b];
            let m = if want { bit } else { g::not(c, bit) };
            cond = g::and(c, cond, m);
        }
        proof_word = select_word32(c, cond, &proof_word, &proof_chunk[off]);
    }
    let proof_canon = word32_is_canonical_koala(c, &proof_word);
    let proof_read_ok = g::and(c, tape_in_bounds, proof_canon);
    let proof_word_out = select_word32(c, proof_read_ok, &zero_w32, &proof_word);

    // Proof cursor advances ONLY on MTV2_PROOF_READ_WORD when prev.proof_cursor < prev.proof_len
    let (cur_p1, _cur_ov) = word32_plus_one(c, &prev.proof_cursor);
    let advance_cursor = g::and(c, is_proof_read, cur_lt_len);
    let exp_cursor = select_word32(c, advance_cursor, &prev.proof_cursor, &cur_p1);
    checks.push(word32_eq(c, &next.proof_cursor, &exp_cursor));

    // -----------------------------------------------------------------------
    // 2) Authenticated VM memory (`MTV2_MEM_LOAD`, `MTV2_MEM_STORE`, `MTV2_ASSERT_U_EQ_MEM`)
    // -----------------------------------------------------------------------
    let any_mem_op = ff::or_all_safe(c, &[is_mem_load, is_mem_store, is_u_mem]);
    let mem_upper_zero = word32_upper_zero(c, &resolved_addr, MEM_DEPTH_V2);
    let mem_no_ov_upper = g::and(c, not_resolved_ov, mem_upper_zero);
    let mem_bounds_ok = g::and(c, addr_enc_ok, mem_no_ov_upper);
    checks.push(g::mux(c, any_mem_op, TRUE_WIRE, mem_bounds_ok));

    let old_mem_leaf = hash_tagged_slot_circuit(c, 0x00, &resolved_addr, &mem_old_slot);
    let got_old_mem_root =
        sha256_merkle_root_from_path(c, &old_mem_leaf, &resolved_addr[..MEM_DEPTH_V2], &mem_path);
    let old_mem_ok = digest256_eq(c, &got_old_mem_root, &prev.mem_root);
    checks.push(g::mux(c, any_mem_op, TRUE_WIRE, old_mem_ok));

    let new_mem_leaf = hash_tagged_slot_circuit(c, 0x00, &resolved_addr, &prev_regs.u);
    let got_new_mem_root =
        sha256_merkle_root_from_path(c, &new_mem_leaf, &resolved_addr[..MEM_DEPTH_V2], &mem_path);
    let mem_root_eq_prev = digest256_eq(c, &next.mem_root, &prev.mem_root);
    let mem_root_eq_new = digest256_eq(c, &next.mem_root, &got_new_mem_root);
    checks.push(g::mux(c, is_mem_store, mem_root_eq_prev, mem_root_eq_new));

    // -----------------------------------------------------------------------
    // 3) Transcript Observe / Squeeze / Slot IO
    // -----------------------------------------------------------------------
    let in_len_eq: [W; 9] = std::array::from_fn(|k| byte_eq_const(c, &prev_tr.input_len, k as u8));
    let out_len_eq: [W; 9] =
        std::array::from_fn(|k| byte_eq_const(c, &prev_tr.output_len, k as u8));
    let in_len_le8 = ff::or_all_safe(c, &in_len_eq);
    let out_len_le8 = ff::or_all_safe(c, &out_len_eq);
    let tr_lens_le8 = g::and(c, in_len_le8, out_len_le8);

    let in_len_lt8 = ff::or_all_safe(c, &in_len_eq[0..8]);
    let u0_canon = word32_is_canonical_koala(c, &prev_regs.u[0]);
    let obs_valid = ff::and_all_safe(c, &[in_len_lt8, out_len_le8, u0_canon]);
    checks.push(g::mux(c, is_tr_obs, TRUE_WIRE, obs_valid));

    let out_len_pos = ff::or_all_safe(c, &out_len_eq[1..9]);
    let can_sqz = g::and(c, out_len_pos, in_len_eq[0]);
    checks.push(g::mux(c, is_tr_sqz, TRUE_WIRE, can_sqz));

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
    let popped_canon = word32_is_canonical_koala(c, &popped_u0);
    checks.push(g::mux(c, is_tr_sqz, TRUE_WIRE, popped_canon));

    // MTV2_TR_SLOT_IO
    let tr_load_from_u = inst.imm0[4];
    let tr_io_hi_zero = bits_all_zero(c, &inst.imm0[5..32]);
    let mut part_byte = [FALSE_WIRE; 8];
    part_byte[0..4].copy_from_slice(&inst.imm0[0..4]);
    let part_is: [W; 5] = std::array::from_fn(|p| byte_eq_const(c, &part_byte, p as u8));
    let part_any = ff::or_all_safe(c, &part_is);
    let part_valid = g::and(c, part_any, tr_io_hi_zero);
    checks.push(g::mux(c, is_tr_io, TRUE_WIRE, part_valid));

    let do_save = g::not(c, tr_load_from_u);
    let do_load = tr_load_from_u;
    let part_lt4 = ff::or_all_safe(c, &part_is[0..4]);

    // Check canonicality on TR_SLOT_IO load/save
    let u_all_canon = {
        let cs: Vec<W> = (0..8)
            .map(|i| word32_is_canonical_koala(c, &prev_regs.u[i]))
            .collect();
        ff::and_all_safe(c, &cs)
    };
    let u0_le8 = word32_le(c, &prev_regs.u[0], &const_word32(8));
    let u1_le8 = word32_le(c, &prev_regs.u[1], &const_word32(8));
    let load_lens_ok = g::and(c, u0_le8, u1_le8);
    let io_load_words_ok = g::mux(c, part_lt4, load_lens_ok, u_all_canon);
    let io_save_ok = g::mux(c, part_is[4], TRUE_WIRE, tr_lens_le8);
    let io_canon_ok = g::mux(c, do_load, io_save_ok, io_load_words_ok);
    checks.push(g::mux(c, is_tr_io, TRUE_WIRE, io_canon_ok));

    let mut io_tr = prev_tr.clone();
    let mut io_u = prev_regs.u;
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

    let tr_eq_prev = tr_eq(c, &next_tr, &prev_tr);
    let tr_eq_obs = tr_eq(c, &next_tr, &obs_tr);
    let tr_eq_sqz = tr_eq(c, &next_tr, &sqz_tr);
    let tr_eq_io = tr_eq(c, &next_tr, &io_tr);
    let mut tr_ok = tr_eq_prev;
    tr_ok = g::mux(c, is_tr_obs, tr_ok, tr_eq_obs);
    tr_ok = g::mux(c, is_tr_sqz, tr_ok, tr_eq_sqz);
    tr_ok = g::mux(c, is_tr_io, tr_ok, tr_eq_io);
    checks.push(tr_ok);

    // -----------------------------------------------------------------------
    // 4) MTV2_SET_CONST_U0
    // -----------------------------------------------------------------------
    let imm0_canon = word32_is_canonical_koala(c, &inst.imm0);
    checks.push(g::mux(c, is_set_const, TRUE_WIRE, imm0_canon));

    // -----------------------------------------------------------------------
    // 5) MTV2_REG_ROUTE (10 modes including RR_U_TO_R and RR_R_TO_U, strict high-bit & canonical checks!)
    // -----------------------------------------------------------------------
    let rr_hi_lo = bits_all_zero(c, &inst.imm0[12..16]);
    let rr_hi_hi = bits_all_zero(c, &inst.imm0[20..32]);
    let rr_hi_zero = g::and(c, rr_hi_lo, rr_hi_hi);
    let mode_b: ByteW = std::array::from_fn(|i| inst.imm0[i]);
    let mut a_b = [FALSE_WIRE; 8];
    a_b[0..4].copy_from_slice(&inst.imm0[8..12]);
    let mut b_b = [FALSE_WIRE; 8];
    b_b[0..4].copy_from_slice(&inst.imm0[16..20]);
    let rr_is: [W; 10] = std::array::from_fn(|m| byte_eq_const(c, &mode_b, m as u8));
    let a_eq: [W; 8] = std::array::from_fn(|k| byte_eq_const(c, &a_b, k as u8));
    let b_eq: [W; 8] = std::array::from_fn(|k| byte_eq_const(c, &b_b, k as u8));
    let a_lt8 = ff::or_all_safe(c, &a_eq[0..8]);
    let b_lt8 = ff::or_all_safe(c, &b_eq[0..8]);
    let a_lt4 = ff::or_all_safe(c, &a_eq[0..4]);
    let b_lt4 = ff::or_all_safe(c, &b_eq[0..4]);
    let b_lt5 = ff::or_all_safe(c, &b_eq[0..5]);

    let u05_canon = {
        let cs: Vec<W> = (0..5)
            .map(|i| word32_is_canonical_koala(c, &prev_regs.u[i]))
            .collect();
        ff::and_all_safe(c, &cs)
    };
    let imm1_canon = word32_is_canonical_koala(c, &inst.imm1);

    let rr_m0 = ff::and_all_safe(c, &[rr_is[RR_U_TO_U as usize], a_lt8, b_lt8]);
    let rr_m1 = ff::and_all_safe(c, &[rr_is[RR_U0_TO_Q_COORD as usize], a_lt4, b_lt5, u0_canon]);
    let rr_m2 = ff::and_all_safe(c, &[rr_is[RR_Q_COORD_TO_U0 as usize], a_lt4, b_lt5]);
    let rr_m3 = ff::and_all_safe(c, &[rr_is[RR_Q_TO_Q as usize], a_lt4, b_lt4]);
    let rr_m4 = ff::and_all_safe(c, &[rr_is[RR_U_TO_Q as usize], a_lt4, b_eq[0], u05_canon]);
    let rr_m5 = ff::and_all_safe(c, &[rr_is[RR_Q_TO_U as usize], a_lt4, b_eq[0]]);
    let rr_m6 = ff::and_all_safe(c, &[rr_is[RR_CONST_TO_Q as usize], a_lt4, b_eq[0], imm1_canon]);
    let rr_m7 = ff::and_all_safe(c, &[rr_is[RR_ZERO_U as usize], a_eq[0], b_eq[0]]);
    let rr_m8 = ff::and_all_safe(c, &[rr_is[RR_U_TO_R as usize], a_lt8, b_lt8]);
    let rr_m9 = ff::and_all_safe(c, &[rr_is[RR_R_TO_U as usize], a_lt8, b_lt8]);
    let rr_mode_ok = ff::or_all_safe(
        c,
        &[rr_m0, rr_m1, rr_m2, rr_m3, rr_m4, rr_m5, rr_m6, rr_m7, rr_m8, rr_m9],
    );
    let rr_valid = g::and(c, rr_hi_zero, rr_mode_ok);
    checks.push(g::mux(c, is_reg_route, TRUE_WIRE, rr_valid));

    let mut route_regs = prev_regs.clone();
    // RR_U_TO_U
    let mut src_ub = prev_regs.u[0];
    for k in 1..8 {
        src_ub = select_word32(c, b_eq[k], &src_ub, &prev_regs.u[k]);
    }
    for k in 0..8 {
        let do_w = g::and(c, rr_is[RR_U_TO_U as usize], a_eq[k]);
        route_regs.u[k] = select_word32(c, do_w, &route_regs.u[k], &src_ub);
    }
    // RR_U0_TO_Q_COORD
    for qi in 0..4 {
        for ci in 0..5 {
            let ab = g::and(c, a_eq[qi], b_eq[ci]);
            let do_w = g::and(c, rr_is[RR_U0_TO_Q_COORD as usize], ab);
            route_regs.q[qi][ci] = select_word32(c, do_w, &route_regs.q[qi][ci], &prev_regs.u[0]);
        }
    }
    // RR_Q_COORD_TO_U0
    let mut qab = prev_regs.q[0][0];
    for qi in 0..4 {
        for ci in 0..5 {
            let ab = g::and(c, a_eq[qi], b_eq[ci]);
            qab = select_word32(c, ab, &qab, &prev_regs.q[qi][ci]);
        }
    }
    route_regs.u[0] = select_word32(c, rr_is[RR_Q_COORD_TO_U0 as usize], &route_regs.u[0], &qab);
    // RR_Q_TO_Q
    let mut src_qb = prev_regs.q[0];
    for qi in 1..4 {
        src_qb = select_q_words(c, b_eq[qi], &src_qb, &prev_regs.q[qi]);
    }
    for qi in 0..4 {
        let do_w = g::and(c, rr_is[RR_Q_TO_Q as usize], a_eq[qi]);
        route_regs.q[qi] = select_q_words(c, do_w, &route_regs.q[qi], &src_qb);
    }
    // RR_U_TO_Q
    let u05: [Word32; 5] = std::array::from_fn(|i| prev_regs.u[i]);
    for qi in 0..4 {
        let do_w = g::and(c, rr_is[RR_U_TO_Q as usize], a_eq[qi]);
        route_regs.q[qi] = select_q_words(c, do_w, &route_regs.q[qi], &u05);
    }
    // RR_Q_TO_U
    let mut src_qa = prev_regs.q[0];
    for qi in 1..4 {
        src_qa = select_q_words(c, a_eq[qi], &src_qa, &prev_regs.q[qi]);
    }
    let qa_as_u: [Word32; 8] = std::array::from_fn(|i| if i < 5 { src_qa[i] } else { zero_w32 });
    route_regs.u = select_u8_words(c, rr_is[RR_Q_TO_U as usize], &route_regs.u, &qa_as_u);
    // RR_CONST_TO_Q (uses inst.imm1, strictly checked < P!)
    let const_q: [Word32; 5] = [inst.imm1, zero_w32, zero_w32, zero_w32, zero_w32];
    for qi in 0..4 {
        let do_w = g::and(c, rr_is[RR_CONST_TO_Q as usize], a_eq[qi]);
        route_regs.q[qi] = select_q_words(c, do_w, &route_regs.q[qi], &const_q);
    }
    // RR_ZERO_U
    route_regs.u = select_u8_words(c, rr_is[RR_ZERO_U as usize], &route_regs.u, &[zero_w32; 8]);
    // RR_U_TO_R: r[a] = u[b]
    for k in 0..8 {
        let do_w = g::and(c, rr_is[RR_U_TO_R as usize], a_eq[k]);
        route_regs.r[k] = select_word32(c, do_w, &route_regs.r[k], &src_ub);
    }
    // RR_R_TO_U: u[a] = r[b]
    let mut src_rb_rr = prev_regs.r[0];
    for k in 1..8 {
        src_rb_rr = select_word32(c, b_eq[k], &src_rb_rr, &prev_regs.r[k]);
    }
    for k in 0..8 {
        let do_w = g::and(c, rr_is[RR_R_TO_U as usize], a_eq[k]);
        route_regs.u[k] = select_word32(c, do_w, &route_regs.u[k], &src_rb_rr);
    }

    // -----------------------------------------------------------------------
    // 6) MTV2_R_ALU (checked 32-bit integer arithmetic on r[0..8], zero wraparound)
    // -----------------------------------------------------------------------
    let alu_f46_zero = bits_all_zero(c, &inst.flags[4..7]);
    let alu_aux3_zero = g::not(c, inst.aux[3]);
    let alu_aux7_zero = g::not(c, inst.aux[7]);
    let alu_hi_ok = ff::and_all_safe(c, &[alu_f46_zero, alu_aux3_zero, alu_aux7_zero]);
    let mut alu_op_b = [FALSE_WIRE; 8];
    alu_op_b[0..4].copy_from_slice(&inst.flags[0..4]);
    let alu_is: [W; 8] = std::array::from_fn(|k| byte_eq_const(c, &alu_op_b, k as u8));
    let alu_op_valid = ff::or_all_safe(c, &alu_is);

    let alu_dst_bits = [inst.aux[0], inst.aux[1], inst.aux[2]];
    let alu_src_bits = [inst.aux[4], inst.aux[5], inst.aux[6]];
    let alu_lhs = select_r_reg(c, &prev_regs.r, &alu_dst_bits);
    let alu_src_val = select_r_reg(c, &prev_regs.r, &alu_src_bits);
    let alu_rhs = select_word32(c, inst.flags[7], &inst.imm0, &alu_src_val);

    let (alu_add_v, alu_add_ov) = word32_add_checked(c, &alu_lhs, &alu_rhs);
    let (alu_sub_v, alu_sub_uv) = word32_sub_checked(c, &alu_lhs, &alu_rhs);
    let alu_shl1_v: Word32 =
        std::array::from_fn(|i| if i == 0 { FALSE_WIRE } else { alu_lhs[i - 1] });
    let alu_shl1_ok = g::not(c, alu_lhs[31]);
    let alu_shr1_v: Word32 =
        std::array::from_fn(|i| if i == 31 { FALSE_WIRE } else { alu_lhs[i + 1] });
    let alu_and_v: Word32 = std::array::from_fn(|i| g::and(c, alu_lhs[i], alu_rhs[i]));
    let alu_xor_v: Word32 = std::array::from_fn(|i| g::xor(c, alu_lhs[i], alu_rhs[i]));
    let alu_shl3_v: Word32 =
        std::array::from_fn(|i| if i < 3 { FALSE_WIRE } else { alu_lhs[i - 3] });
    let alu_shl3_ok = bits_all_zero(c, &alu_lhs[29..32]);

    let mut alu_res = alu_rhs; // ALU_MOV
    alu_res = select_word32(c, alu_is[ALU_ADD as usize], &alu_res, &alu_add_v);
    alu_res = select_word32(c, alu_is[ALU_SUB as usize], &alu_res, &alu_sub_v);
    alu_res = select_word32(c, alu_is[ALU_SHL1 as usize], &alu_res, &alu_shl1_v);
    alu_res = select_word32(c, alu_is[ALU_SHR1 as usize], &alu_res, &alu_shr1_v);
    alu_res = select_word32(c, alu_is[ALU_AND as usize], &alu_res, &alu_and_v);
    alu_res = select_word32(c, alu_is[ALU_XOR as usize], &alu_res, &alu_xor_v);
    alu_res = select_word32(c, alu_is[ALU_SHL3 as usize], &alu_res, &alu_shl3_v);

    let alu_add_no_ov = g::not(c, alu_add_ov);
    let alu_sub_no_uv = g::not(c, alu_sub_uv);
    let mut alu_no_ov = TRUE_WIRE;
    alu_no_ov = g::mux(c, alu_is[ALU_ADD as usize], alu_no_ov, alu_add_no_ov);
    alu_no_ov = g::mux(c, alu_is[ALU_SUB as usize], alu_no_ov, alu_sub_no_uv);
    alu_no_ov = g::mux(c, alu_is[ALU_SHL1 as usize], alu_no_ov, alu_shl1_ok);
    alu_no_ov = g::mux(c, alu_is[ALU_SHL3 as usize], alu_no_ov, alu_shl3_ok);
    let alu_all_ok = ff::and_all_safe(c, &[alu_hi_ok, alu_op_valid, alu_no_ov]);
    checks.push(g::mux(c, is_r_alu, TRUE_WIRE, alu_all_ok));

    let mut alu_r_out = prev_regs.r;
    for k in 0..8usize {
        let mut is_k = TRUE_WIRE;
        for b in 0..3 {
            let want = ((k >> b) & 1) == 1;
            let m = if want {
                alu_dst_bits[b]
            } else {
                g::not(c, alu_dst_bits[b])
            };
            is_k = g::and(c, is_k, m);
        }
        alu_r_out[k] = select_word32(c, is_k, &prev_regs.r[k], &alu_res);
    }

    // -----------------------------------------------------------------------
    // 7) Select final expected `next_regs`
    // -----------------------------------------------------------------------
    let mut exp_regs = prev_regs.clone();
    exp_regs.u[0] = select_word32(c, any_proof_read, &exp_regs.u[0], &proof_word_out);
    exp_regs.u = select_u8_words(c, is_mem_load, &exp_regs.u, &mem_old_slot);
    exp_regs.u[0] = select_word32(c, is_tr_sqz, &exp_regs.u[0], &popped_u0);
    exp_regs.u[0] = select_word32(c, is_set_const, &exp_regs.u[0], &inst.imm0);
    exp_regs.u = select_u8_words(c, is_tr_io, &exp_regs.u, &io_u);
    for qi in 0..4 {
        exp_regs.q[qi] = select_q_words(c, is_reg_route, &exp_regs.q[qi], &route_regs.q[qi]);
    }
    exp_regs.u = select_u8_words(c, is_reg_route, &exp_regs.u, &route_regs.u);
    exp_regs.r = select_u8_words(c, is_reg_route, &exp_regs.r, &route_regs.r);
    exp_regs.r = select_u8_words(c, is_r_alu, &exp_regs.r, &alu_r_out);
    checks.push(regs_v2_eq(c, &next_regs, &exp_regs));

    // -----------------------------------------------------------------------
    // 8) MTV2_BRANCH & PC update
    // -----------------------------------------------------------------------
    let br_f57_zero = bits_all_zero(c, &inst.flags[5..8]);
    let br_aux3_zero = g::not(c, inst.aux[3]);
    let br_aux7_zero = g::not(c, inst.aux[7]);
    let br_hi_ok = ff::and_all_safe(c, &[br_f57_zero, br_aux3_zero, br_aux7_zero]);
    let mut br_op_b = [FALSE_WIRE; 8];
    br_op_b[0..4].copy_from_slice(&inst.flags[0..4]);
    let br_is: [W; 9] = std::array::from_fn(|k| byte_eq_const(c, &br_op_b, k as u8));
    let br_op_valid = ff::or_all_safe(c, &br_is);
    let br_uses_tr = ff::or_all_safe(
        c,
        &[
            br_is[BR_TR_INPUT_FULL as usize],
            br_is[BR_TR_NEED_DUPLEX as usize],
        ],
    );
    let br_tr_ok = g::mux(c, br_uses_tr, TRUE_WIRE, tr_lens_le8);
    let br_valid = ff::and_all_safe(c, &[br_hi_ok, br_op_valid, br_tr_ok]);
    checks.push(g::mux(c, is_branch, TRUE_WIRE, br_valid));

    let br_lhs = select_r_reg(c, &prev_regs.r, &[inst.aux[0], inst.aux[1], inst.aux[2]]);
    let br_rb = select_r_reg(c, &prev_regs.r, &[inst.aux[4], inst.aux[5], inst.aux[6]]);
    let br_rhs = select_word32(c, inst.flags[4], &inst.imm0, &br_rb);

    let br_eq_v = word32_eq(c, &br_lhs, &br_rhs);
    let br_ne_v = g::not(c, br_eq_v);
    let br_lt_v = word32_lt(c, &br_lhs, &br_rhs);
    let br_ge_v = g::not(c, br_lt_v);
    let br_le_v = word32_le(c, &br_lhs, &br_rhs);
    let tr_in_full = in_len_eq[8];
    let in_len_nonzero = g::not(c, in_len_eq[0]);
    let tr_need_dup = ff::or_all_safe(c, &[in_len_nonzero, out_len_eq[0]]);

    let mut br_taken = FALSE_WIRE;
    br_taken = g::mux(c, br_is[BR_EQ as usize], br_taken, br_eq_v);
    br_taken = g::mux(c, br_is[BR_NE as usize], br_taken, br_ne_v);
    br_taken = g::mux(c, br_is[BR_LT as usize], br_taken, br_lt_v);
    br_taken = g::mux(c, br_is[BR_GE as usize], br_taken, br_ge_v);
    br_taken = g::mux(c, br_is[BR_TR_INPUT_FULL as usize], br_taken, tr_in_full);
    br_taken = g::mux(c, br_is[BR_TR_NEED_DUPLEX as usize], br_taken, tr_need_dup);

    let do_branch_pc = g::and(c, is_branch, br_taken);
    let exp_pc = select_word32(c, do_branch_pc, &inst.next_pc, &inst.branch_pc);
    checks.push(word32_eq(c, &next.pc, &exp_pc));

    let mut br_step_ok = TRUE_WIRE;
    br_step_ok = g::mux(c, br_is[BR_ASSERT_EQ as usize], br_step_ok, br_eq_v);
    br_step_ok = g::mux(c, br_is[BR_ASSERT_LE as usize], br_step_ok, br_le_v);
    br_step_ok = g::mux(c, br_is[BR_ASSERT_FALSE as usize], br_step_ok, FALSE_WIRE);

    // -----------------------------------------------------------------------
    // 9) Sticky `acc_ok` update across all asserting sub-ops
    // -----------------------------------------------------------------------
    // MTV2_TR_POW_CHECK (`inst.imm0 <= 30`)
    let pow_hi_zero = bits_all_zero(c, &inst.imm0[5..32]);
    let mut pow_len_b = [FALSE_WIRE; 8];
    pow_len_b[0..5].copy_from_slice(&inst.imm0[0..5]);
    let pow_eq: [W; 31] = std::array::from_fn(|k| byte_eq_const(c, &pow_len_b, k as u8));
    let pow_any_eq = ff::or_all_safe(c, &pow_eq);
    let pow_valid = g::and(c, pow_hi_zero, pow_any_eq);
    checks.push(g::mux(c, is_pow_chk, TRUE_WIRE, pow_valid));
    let mut pow_any_one = FALSE_WIRE;
    for bit in 0..30 {
        let active = ff::or_all_safe(c, &pow_eq[(bit + 1)..31]);
        let hit = g::and(c, active, prev_regs.u[0][bit]);
        pow_any_one = ff::or_all_safe(c, &[pow_any_one, hit]);
    }
    let pow_ok = g::not(c, pow_any_one);

    // MTV2_ASSERT_U0_EQ_IMM
    let u0_imm_ok = word32_eq(c, &prev_regs.u[0], &inst.imm0);

    // MTV2_ASSERT_U_EQ_MEM (`1 <= inst.imm1 <= 8`)
    let cnt_hi_zero = bits_all_zero(c, &inst.imm1[4..32]);
    let mut cnt_b = [FALSE_WIRE; 8];
    cnt_b[0..4].copy_from_slice(&inst.imm1[0..4]);
    let cnt_eq: [W; 9] = std::array::from_fn(|k| byte_eq_const(c, &cnt_b, k as u8));
    let cnt_any_eq = ff::or_all_safe(c, &cnt_eq[1..9]);
    let cnt_valid = g::and(c, cnt_hi_zero, cnt_any_eq);
    checks.push(g::mux(c, is_u_mem, TRUE_WIRE, cnt_valid));
    let mut u_mem_ok = TRUE_WIRE;
    for lane in 0..8 {
        let active = ff::or_all_safe(c, &cnt_eq[(lane + 1)..9]);
        let leq = word32_eq(c, &prev_regs.u[lane], &mem_old_slot[lane]);
        let lane_ok = g::mux(c, active, TRUE_WIRE, leq);
        u_mem_ok = g::and(c, u_mem_ok, lane_ok);
    }

    // MTV2_HALT: exact proof_cursor == proof_len!
    let halt_len_ok = word32_eq(c, &prev.proof_cursor, &prev.proof_len);

    let mut step_cond = TRUE_WIRE;
    step_cond = g::mux(c, any_proof_read, step_cond, proof_read_ok);
    step_cond = g::mux(c, is_pow_chk, step_cond, pow_ok);
    step_cond = g::mux(c, is_u0_imm, step_cond, u0_imm_ok);
    step_cond = g::mux(c, is_u_mem, step_cond, u_mem_ok);
    step_cond = g::mux(c, is_halt, step_cond, halt_len_ok);
    step_cond = g::mux(c, is_branch, step_cond, br_step_ok);

    let exp_ok = g::and(c, prev.acc_ok, step_cond);
    checks.push(bit_eq(c, next.acc_ok, exp_ok));
    ff::and_all_safe(c, &checks)
}

/// A construction-time ROM opening from an independently pinned program.
/// Fields are private: construct using the checked factory, never from witness data.
/// This is a research circuit descriptor; it is not an on-chain circuit ID or a
/// proof that the setup party selected the correct circuit for a funded dispute.
#[derive(Clone, Debug)]
pub struct PinnedV2RomInstruction {
    pub(crate) program_id: [u8; 32],
    pub(crate) code_root: [u8; 32],
    pub(crate) pc: u32,
    pub(crate) inst: InstructionV2,
    pub(crate) code_path: [[u8; 32]; CODE_DEPTH_V2],
}

impl PinnedV2RomInstruction {
    pub fn checked(
        program: &crate::trace_vm_v2::ProgramImageV2,
        expected_program_id: [u8; 32],
        pc: u32,
    ) -> Result<Self, String> {
        let pin = Self::checked_any(program, expected_program_id, pc)?;
        if pin.inst.kind != StepKind::MemAndTranscript as u8
            || !matches!(pin.inst.sub_op, MTV2_REG_ROUTE | MTV2_R_ALU | MTV2_BRANCH)
        {
            return Err("unsupported pinned ROM instruction family".into());
        }
        Ok(pin)
    }

    /// Research cost-ledger factory for every authenticated memory opcode.
    /// The independent program identity and exact ROM opening remain required.
    pub fn checked_memory(
        program: &crate::trace_vm_v2::ProgramImageV2,
        expected_program_id: [u8; 32],
        pc: u32,
    ) -> Result<Self, String> {
        let pin = Self::checked_any(program, expected_program_id, pc)?;
        if pin.inst.kind != StepKind::MemAndTranscript as u8 {
            return Err("not a memory/transcript instruction".into());
        }
        Ok(pin)
    }

    // Used by the linked macro constructor to authenticate the generic
    // fallback instructions and the short-path exit instruction.
    pub(crate) fn checked_any(
        program: &crate::trace_vm_v2::ProgramImageV2,
        expected_program_id: [u8; 32],
        pc: u32,
    ) -> Result<Self, String> {
        use crate::trace_vm_v2::{hash_code_inst_v2, verify_indexed_sha256_path};
        if program.program_id != expected_program_id
            || program.descriptor.compute_program_id() != expected_program_id
            || program.descriptor.code_depth != CODE_DEPTH_V2 as u32
            || program.descriptor.code_len as usize != program.rom.code_len
            || program.rom.root() != program.descriptor.code_root
            || (pc as usize) >= program.rom.code_len
            || (pc as usize) >= (1usize << CODE_DEPTH_V2)
            || (pc as usize) >= program.rom.instructions.len()
        {
            return Err("pinned ROM descriptor / PC mismatch".into());
        }
        let inst = program.rom.fetch(pc as usize);
        if inst.kind > StepKind::MemAndTranscript as u8
            || (inst.kind == StepKind::MemAndTranscript as u8 && inst.sub_op > MTV2_BRANCH)
        {
            return Err("unsupported ROM instruction encoding".into());
        }
        let code_path = program.rom.merkle_path(pc as usize);
        let code_root = program.descriptor.code_root;
        if !verify_indexed_sha256_path::<CODE_DEPTH_V2>(
            hash_code_inst_v2(pc, &inst), pc, &code_path, code_root,
        ) {
            return Err("pinned ROM opening failed native authentication".into());
        }
        Ok(Self { program_id: expected_program_id, code_root, pc, inst, code_path })
    }

    pub fn opcode(&self) -> u8 { self.inst.sub_op }

    /// Domain-separated descriptor digest, for experiment provenance only.
    pub fn descriptor_id(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"WHIR-TRACE-05C/pinned-rom-local/v1");
        h.update(self.program_id);
        h.update(self.code_root);
        h.update(self.pc.to_le_bytes());
        for word in self.inst.to_words() { h.update(word.to_le_bytes()); }
        for sibling in &self.code_path { h.update(sibling); }
        h.finalize().into()
    }
}

pub(crate) fn pinned_digest_eq<C: CircuitContext>(c: &mut C, actual: &Digest256, expected: &[u8; 32]) -> W {
    let constant: Digest256 = std::array::from_fn(|i|
        if (expected[i / 8] >> (i % 8)) & 1 != 0 { TRUE_WIRE } else { FALSE_WIRE });
    bits_eq(c, actual, &constant)
}

/// Same common state checks as V2. Replace the in-circuit ROM computation by
/// equality to an already authenticated construction-time opening. Preserve
/// the original code-path witness ABI and explicitly check every sibling.
/// The verifier must choose this descriptor independently of the claimant.
fn check_common_v2_pinned_rom<C: CircuitContext>(
    c: &mut C,
    prev_sh: &Digest256,
    next_sh: &Digest256,
    prev: &HeaderV2Wires,
    next: &HeaderV2Wires,
    inst: &InstV2Wires,
    code_path: &[Digest256; CODE_DEPTH_V2],
    pinned: &PinnedV2RomInstruction,
    checks: &mut Vec<W>,
    authenticate_prev: bool,
) {
    // Only the private linked-path caller can omit a repeated previous
    // authentication, after requiring complete boundary equality.
    let got_prev = if authenticate_prev { Some(hash_header_v2_circuit(c, prev)) } else { None };
    let got_next = hash_header_v2_circuit(c, next);
    if let Some(got_prev) = got_prev {
        checks.push(digest256_eq(c, &got_prev, prev_sh));
    }
    checks.push(digest256_eq(c, &got_next, next_sh));

    // !prev.halted, step_index < u32::MAX, next.step_index == prev.step_index + 1
    checks.push(g::not(c, prev.halted));
    let (step_p1, step_ov) = word32_plus_one(c, &prev.step_index);
    checks.push(g::not(c, step_ov));
    checks.push(word32_eq(c, &next.step_index, &step_p1));

    // Strict PC & proof_len bounds (zero high-bit aliasing)
    checks.push(word32_upper_zero(c, &prev.pc, CODE_DEPTH_V2));
    checks.push(word32_upper_zero(c, &next.pc, CODE_DEPTH_V2));
    checks.push(word32_upper_zero(c, &inst.next_pc, CODE_DEPTH_V2));
    checks.push(word32_upper_zero(c, &inst.branch_pc, CODE_DEPTH_V2));
    let max_tape_w = const_word32(PROOF_TAPE_WORDS_V2 as u32);
    checks.push(word32_le(c, &prev.proof_len, &max_tape_w));

    // Immutable program/statement/tape bindings preserved across every step
    checks.push(word32_eq(c, &next.proof_len, &prev.proof_len));
    checks.push(digest256_eq(c, &next.program_id, &prev.program_id));
    checks.push(digest256_eq(c, &next.code_root, &prev.code_root));
    checks.push(digest256_eq(c, &next.proof_tape_root, &prev.proof_tape_root));
    checks.push(digest256_eq(c, &next.statement_vk_root, &prev.statement_vk_root));

    checks.push(pinned_digest_eq(c, &prev.program_id, &pinned.program_id));
    checks.push(pinned_digest_eq(c, &prev.code_root, &pinned.code_root));
    checks.push(word32_eq(c, &prev.pc, &const_word32(pinned.pc)));
    checks.push(byte_eq_const(c, &inst.kind, pinned.inst.kind));
    checks.push(byte_eq_const(c, &inst.sub_op, pinned.inst.sub_op));
    checks.push(byte_eq_const(c, &inst.flags, pinned.inst.flags));
    checks.push(byte_eq_const(c, &inst.aux, pinned.inst.aux));
    checks.push(word32_eq(c, &inst.imm0, &const_word32(pinned.inst.imm0)));
    checks.push(word32_eq(c, &inst.imm1, &const_word32(pinned.inst.imm1)));
    checks.push(word32_eq(c, &inst.next_pc, &const_word32(pinned.inst.next_pc)));
    checks.push(word32_eq(c, &inst.branch_pc, &const_word32(pinned.inst.branch_pc)));
    for (actual, expected) in code_path.iter().zip(&pinned.code_path) {
        checks.push(pinned_digest_eq(c, actual, expected));
    }
}

/// Opt-in local circuit with the checked, proof-independent ROM descriptor.
/// Instruction wires remain variable after equality checks: this experiment
/// isolates ROM authentication removal, rather than constant-folding ALU logic.
pub fn step_circuit_v2_mem_pinned_rom<C: CircuitContext>(
    pinned: &PinnedV2RomInstruction,
    c: &mut C,
    wires: &Vec<WireId>,
) -> WireId {
    step_circuit_v2_mem_specialized_impl(pinned.opcode(), Some(pinned), c, wires, true)
}

/// Fully authenticated single-step reference for the exact pinned local
/// circuit chosen by the macro. No omitted previous-boundary authentication
/// is exposed through this public interface.
pub fn step_circuit_v2_mem_pinned_local<C: CircuitContext>(
    pinned: &PinnedV2RomInstruction, c: &mut C, wires: &Vec<WireId>
) -> WireId {
    assert_eq!(pinned.inst.kind, StepKind::MemAndTranscript as u8);
    let op=pinned.opcode();
    if matches!(op, MTV2_REG_ROUTE | MTV2_R_ALU | MTV2_BRANCH) {
        step_circuit_v2_mem_specialized_impl(op,Some(pinned),c,wires,true)
    } else {
        step_circuit_v2_mem_and_transcript_linked(c,wires,Some(pinned),true)
    }
}

/// Experimental fixed-family memory/transcript specialization (TRACE-05C-B).
/// Preserves the full V2 witness ABI and common authentication checks. The
/// opcode argument is a circuit-construction constant, AND the authenticated
/// instruction byte is constrained to equal it. No unrelated RAM/tape hashing
/// is required for these three families. The default V2 dispatch is unchanged.
/// This is a local relation candidate; terminal protocol/circuit IDs must
/// explicitly bind the family before using it in a funded dispute.
pub fn step_circuit_v2_mem_specialized<C: CircuitContext>(
    opcode: u8,
    c: &mut C,
    wires: &Vec<WireId>,
) -> WireId {
    step_circuit_v2_mem_specialized_impl(opcode, None, c, wires, true)
}

fn step_circuit_v2_mem_specialized_impl<C: CircuitContext>(
    opcode: u8,
    pinned: Option<&PinnedV2RomInstruction>,
    c: &mut C,
    wires: &Vec<WireId>,
    authenticate_prev: bool,
) -> WireId {
    assert!(matches!(opcode, MTV2_REG_ROUTE | MTV2_R_ALU | MTV2_BRANCH));
    let mut rd = WireReader::new(wires);
    let prev_sh = rd.digest256();
    let next_sh = rd.digest256();
    let prev = rd.header();
    let next = rd.header();
    let inst = rd.inst();
    let code_path: [Digest256; CODE_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
    let prev_regs = rd.regs();
    let next_regs = rd.regs();
    let prev_tr = rd.tr();
    let next_tr = rd.tr();
    let _mem_old_slot = rd.word32_arr::<8>();
    let _mem_path: [Digest256; MEM_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
    let _proof_chunk = rd.word32_arr::<8>();
    let _proof_path: [Digest256; PROOF_TAPE_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
    rd.assert_exhausted();

    let mut checks = Vec::new();
    if let Some(pinned) = pinned {
        assert_eq!(pinned.opcode(), opcode);
        check_common_v2_pinned_rom(c, &prev_sh, &next_sh, &prev, &next, &inst,
            &code_path, pinned, &mut checks, authenticate_prev);
    } else {
        check_common_v2_linked(
            c,
            StepKind::MemAndTranscript,
            &prev_sh,
            &next_sh,
            &prev,
            &next,
            &inst,
            &code_path,
            &mut checks,
            authenticate_prev,
        );
    }
    checks.push(digest256_eq(c, &next.leaf24_hash, &prev.leaf24_hash));

    let got_pr = if authenticate_prev { Some(hash_regs_v2_circuit(c, &prev_regs)) } else { None };
    let got_nr = hash_regs_v2_circuit(c, &next_regs);
    let got_pt = if authenticate_prev { Some(hash_tr_v2_circuit(c, &prev_tr)) } else { None };
    let got_nt = hash_tr_v2_circuit(c, &next_tr);
    if let Some(got_pr) = got_pr {
        checks.push(digest256_eq(c, &got_pr, &prev.regs_hash));
    }
    checks.push(digest256_eq(c, &got_nr, &next.regs_hash));
    if let Some(got_pt) = got_pt {
        checks.push(digest256_eq(c, &got_pt, &prev.tr_hash));
    }
    checks.push(digest256_eq(c, &got_nt, &next.tr_hash));


    checks.push(byte_eq_const(c, &inst.sub_op, opcode));
    checks.push(g::not(c, next.halted));
    checks.push(word32_eq(c, &next.proof_cursor, &prev.proof_cursor));
    checks.push(digest256_eq(c, &next.mem_root, &prev.mem_root));
    checks.push(tr_eq(c, &next_tr, &prev_tr));

    match opcode {
        MTV2_REG_ROUTE => {
            checks.push(bits_all_zero(c, &inst.flags));
            checks.push(bits_all_zero(c, &inst.aux));
            let zero_w32 = [FALSE_WIRE; 32];
            let u0_canon = word32_is_canonical_koala(c, &prev_regs.u[0]);
            let rr_hi_lo = bits_all_zero(c, &inst.imm0[12..16]);
            let rr_hi_hi = bits_all_zero(c, &inst.imm0[20..32]);
            let rr_hi_zero = g::and(c, rr_hi_lo, rr_hi_hi);
            let mode_b: ByteW = std::array::from_fn(|i| inst.imm0[i]);
            let mut a_b = [FALSE_WIRE; 8];
            a_b[0..4].copy_from_slice(&inst.imm0[8..12]);
            let mut b_b = [FALSE_WIRE; 8];
            b_b[0..4].copy_from_slice(&inst.imm0[16..20]);
            let rr_is: [W; 10] = std::array::from_fn(|m| byte_eq_const(c, &mode_b, m as u8));
            let a_eq: [W; 8] = std::array::from_fn(|k| byte_eq_const(c, &a_b, k as u8));
            let b_eq: [W; 8] = std::array::from_fn(|k| byte_eq_const(c, &b_b, k as u8));
            let a_lt8 = ff::or_all_safe(c, &a_eq[0..8]);
            let b_lt8 = ff::or_all_safe(c, &b_eq[0..8]);
            let a_lt4 = ff::or_all_safe(c, &a_eq[0..4]);
            let b_lt4 = ff::or_all_safe(c, &b_eq[0..4]);
            let b_lt5 = ff::or_all_safe(c, &b_eq[0..5]);

            let u05_canon = {
                let cs: Vec<W> = (0..5)
                    .map(|i| word32_is_canonical_koala(c, &prev_regs.u[i]))
                    .collect();
                ff::and_all_safe(c, &cs)
            };
            let imm1_canon = word32_is_canonical_koala(c, &inst.imm1);

            let rr_m0 = ff::and_all_safe(c, &[rr_is[RR_U_TO_U as usize], a_lt8, b_lt8]);
            let rr_m1 = ff::and_all_safe(c, &[rr_is[RR_U0_TO_Q_COORD as usize], a_lt4, b_lt5, u0_canon]);
            let rr_m2 = ff::and_all_safe(c, &[rr_is[RR_Q_COORD_TO_U0 as usize], a_lt4, b_lt5]);
            let rr_m3 = ff::and_all_safe(c, &[rr_is[RR_Q_TO_Q as usize], a_lt4, b_lt4]);
            let rr_m4 = ff::and_all_safe(c, &[rr_is[RR_U_TO_Q as usize], a_lt4, b_eq[0], u05_canon]);
            let rr_m5 = ff::and_all_safe(c, &[rr_is[RR_Q_TO_U as usize], a_lt4, b_eq[0]]);
            let rr_m6 = ff::and_all_safe(c, &[rr_is[RR_CONST_TO_Q as usize], a_lt4, b_eq[0], imm1_canon]);
            let rr_m7 = ff::and_all_safe(c, &[rr_is[RR_ZERO_U as usize], a_eq[0], b_eq[0]]);
            let rr_m8 = ff::and_all_safe(c, &[rr_is[RR_U_TO_R as usize], a_lt8, b_lt8]);
            let rr_m9 = ff::and_all_safe(c, &[rr_is[RR_R_TO_U as usize], a_lt8, b_lt8]);
            let rr_mode_ok = ff::or_all_safe(
                c,
                &[rr_m0, rr_m1, rr_m2, rr_m3, rr_m4, rr_m5, rr_m6, rr_m7, rr_m8, rr_m9],
            );
            let rr_valid = g::and(c, rr_hi_zero, rr_mode_ok);
            checks.push(rr_valid);

            let mut route_regs = prev_regs.clone();
            // RR_U_TO_U
            let mut src_ub = prev_regs.u[0];
            for k in 1..8 {
                src_ub = select_word32(c, b_eq[k], &src_ub, &prev_regs.u[k]);
            }
            for k in 0..8 {
                let do_w = g::and(c, rr_is[RR_U_TO_U as usize], a_eq[k]);
                route_regs.u[k] = select_word32(c, do_w, &route_regs.u[k], &src_ub);
            }
            // RR_U0_TO_Q_COORD
            for qi in 0..4 {
                for ci in 0..5 {
                    let ab = g::and(c, a_eq[qi], b_eq[ci]);
                    let do_w = g::and(c, rr_is[RR_U0_TO_Q_COORD as usize], ab);
                    route_regs.q[qi][ci] = select_word32(c, do_w, &route_regs.q[qi][ci], &prev_regs.u[0]);
                }
            }
            // RR_Q_COORD_TO_U0
            let mut qab = prev_regs.q[0][0];
            for qi in 0..4 {
                for ci in 0..5 {
                    let ab = g::and(c, a_eq[qi], b_eq[ci]);
                    qab = select_word32(c, ab, &qab, &prev_regs.q[qi][ci]);
                }
            }
            route_regs.u[0] = select_word32(c, rr_is[RR_Q_COORD_TO_U0 as usize], &route_regs.u[0], &qab);
            // RR_Q_TO_Q
            let mut src_qb = prev_regs.q[0];
            for qi in 1..4 {
                src_qb = select_q_words(c, b_eq[qi], &src_qb, &prev_regs.q[qi]);
            }
            for qi in 0..4 {
                let do_w = g::and(c, rr_is[RR_Q_TO_Q as usize], a_eq[qi]);
                route_regs.q[qi] = select_q_words(c, do_w, &route_regs.q[qi], &src_qb);
            }
            // RR_U_TO_Q
            let u05: [Word32; 5] = std::array::from_fn(|i| prev_regs.u[i]);
            for qi in 0..4 {
                let do_w = g::and(c, rr_is[RR_U_TO_Q as usize], a_eq[qi]);
                route_regs.q[qi] = select_q_words(c, do_w, &route_regs.q[qi], &u05);
            }
            // RR_Q_TO_U
            let mut src_qa = prev_regs.q[0];
            for qi in 1..4 {
                src_qa = select_q_words(c, a_eq[qi], &src_qa, &prev_regs.q[qi]);
            }
            let qa_as_u: [Word32; 8] = std::array::from_fn(|i| if i < 5 { src_qa[i] } else { zero_w32 });
            route_regs.u = select_u8_words(c, rr_is[RR_Q_TO_U as usize], &route_regs.u, &qa_as_u);
            // RR_CONST_TO_Q (uses inst.imm1, strictly checked < P!)
            let const_q: [Word32; 5] = [inst.imm1, zero_w32, zero_w32, zero_w32, zero_w32];
            for qi in 0..4 {
                let do_w = g::and(c, rr_is[RR_CONST_TO_Q as usize], a_eq[qi]);
                route_regs.q[qi] = select_q_words(c, do_w, &route_regs.q[qi], &const_q);
            }
            // RR_ZERO_U
            route_regs.u = select_u8_words(c, rr_is[RR_ZERO_U as usize], &route_regs.u, &[zero_w32; 8]);
            // RR_U_TO_R: r[a] = u[b]
            for k in 0..8 {
                let do_w = g::and(c, rr_is[RR_U_TO_R as usize], a_eq[k]);
                route_regs.r[k] = select_word32(c, do_w, &route_regs.r[k], &src_ub);
            }
            // RR_R_TO_U: u[a] = r[b]
            let mut src_rb_rr = prev_regs.r[0];
            for k in 1..8 {
                src_rb_rr = select_word32(c, b_eq[k], &src_rb_rr, &prev_regs.r[k]);
            }
            for k in 0..8 {
                let do_w = g::and(c, rr_is[RR_R_TO_U as usize], a_eq[k]);
                route_regs.u[k] = select_word32(c, do_w, &route_regs.u[k], &src_rb_rr);
            }


            checks.push(regs_v2_eq(c, &next_regs, &route_regs));
            checks.push(word32_eq(c, &next.pc, &inst.next_pc));
            checks.push(bit_eq(c, next.acc_ok, prev.acc_ok));
        }
        MTV2_R_ALU => {
            let alu_f46_zero = bits_all_zero(c, &inst.flags[4..7]);
            let alu_aux3_zero = g::not(c, inst.aux[3]);
            let alu_aux7_zero = g::not(c, inst.aux[7]);
            let alu_hi_ok = ff::and_all_safe(c, &[alu_f46_zero, alu_aux3_zero, alu_aux7_zero]);
            let mut alu_op_b = [FALSE_WIRE; 8];
            alu_op_b[0..4].copy_from_slice(&inst.flags[0..4]);
            let alu_is: [W; 8] = std::array::from_fn(|k| byte_eq_const(c, &alu_op_b, k as u8));
            let alu_op_valid = ff::or_all_safe(c, &alu_is);

            let alu_dst_bits = [inst.aux[0], inst.aux[1], inst.aux[2]];
            let alu_src_bits = [inst.aux[4], inst.aux[5], inst.aux[6]];
            let alu_lhs = select_r_reg(c, &prev_regs.r, &alu_dst_bits);
            let alu_src_val = select_r_reg(c, &prev_regs.r, &alu_src_bits);
            let alu_rhs = select_word32(c, inst.flags[7], &inst.imm0, &alu_src_val);

            let (alu_add_v, alu_add_ov) = word32_add_checked(c, &alu_lhs, &alu_rhs);
            let (alu_sub_v, alu_sub_uv) = word32_sub_checked(c, &alu_lhs, &alu_rhs);
            let alu_shl1_v: Word32 =
                std::array::from_fn(|i| if i == 0 { FALSE_WIRE } else { alu_lhs[i - 1] });
            let alu_shl1_ok = g::not(c, alu_lhs[31]);
            let alu_shr1_v: Word32 =
                std::array::from_fn(|i| if i == 31 { FALSE_WIRE } else { alu_lhs[i + 1] });
            let alu_and_v: Word32 = std::array::from_fn(|i| g::and(c, alu_lhs[i], alu_rhs[i]));
            let alu_xor_v: Word32 = std::array::from_fn(|i| g::xor(c, alu_lhs[i], alu_rhs[i]));
            let alu_shl3_v: Word32 =
                std::array::from_fn(|i| if i < 3 { FALSE_WIRE } else { alu_lhs[i - 3] });
            let alu_shl3_ok = bits_all_zero(c, &alu_lhs[29..32]);

            let mut alu_res = alu_rhs; // ALU_MOV
            alu_res = select_word32(c, alu_is[ALU_ADD as usize], &alu_res, &alu_add_v);
            alu_res = select_word32(c, alu_is[ALU_SUB as usize], &alu_res, &alu_sub_v);
            alu_res = select_word32(c, alu_is[ALU_SHL1 as usize], &alu_res, &alu_shl1_v);
            alu_res = select_word32(c, alu_is[ALU_SHR1 as usize], &alu_res, &alu_shr1_v);
            alu_res = select_word32(c, alu_is[ALU_AND as usize], &alu_res, &alu_and_v);
            alu_res = select_word32(c, alu_is[ALU_XOR as usize], &alu_res, &alu_xor_v);
            alu_res = select_word32(c, alu_is[ALU_SHL3 as usize], &alu_res, &alu_shl3_v);

            let alu_add_no_ov = g::not(c, alu_add_ov);
            let alu_sub_no_uv = g::not(c, alu_sub_uv);
            let mut alu_no_ov = TRUE_WIRE;
            alu_no_ov = g::mux(c, alu_is[ALU_ADD as usize], alu_no_ov, alu_add_no_ov);
            alu_no_ov = g::mux(c, alu_is[ALU_SUB as usize], alu_no_ov, alu_sub_no_uv);
            alu_no_ov = g::mux(c, alu_is[ALU_SHL1 as usize], alu_no_ov, alu_shl1_ok);
            alu_no_ov = g::mux(c, alu_is[ALU_SHL3 as usize], alu_no_ov, alu_shl3_ok);
            let alu_all_ok = ff::and_all_safe(c, &[alu_hi_ok, alu_op_valid, alu_no_ov]);
            checks.push(alu_all_ok);

            let mut alu_r_out = prev_regs.r;
            for k in 0..8usize {
                let mut is_k = TRUE_WIRE;
                for b in 0..3 {
                    let want = ((k >> b) & 1) == 1;
                    let m = if want {
                        alu_dst_bits[b]
                    } else {
                        g::not(c, alu_dst_bits[b])
                    };
                    is_k = g::and(c, is_k, m);
                }
                alu_r_out[k] = select_word32(c, is_k, &prev_regs.r[k], &alu_res);
            }


            let mut exp_regs = prev_regs.clone();
            exp_regs.r = alu_r_out;
            checks.push(regs_v2_eq(c, &next_regs, &exp_regs));
            checks.push(word32_eq(c, &next.pc, &inst.next_pc));
            checks.push(bit_eq(c, next.acc_ok, prev.acc_ok));
        }
        MTV2_BRANCH => {
            let in_len_eq: [W; 9] = std::array::from_fn(|k| byte_eq_const(c, &prev_tr.input_len, k as u8));
            let out_len_eq: [W; 9] = std::array::from_fn(|k| byte_eq_const(c, &prev_tr.output_len, k as u8));
            let in_len_le8 = ff::or_all_safe(c, &in_len_eq);
            let out_len_le8 = ff::or_all_safe(c, &out_len_eq);
            let tr_lens_le8 = g::and(c, in_len_le8, out_len_le8);
            let br_f57_zero = bits_all_zero(c, &inst.flags[5..8]);
            let br_aux3_zero = g::not(c, inst.aux[3]);
            let br_aux7_zero = g::not(c, inst.aux[7]);
            let br_hi_ok = ff::and_all_safe(c, &[br_f57_zero, br_aux3_zero, br_aux7_zero]);
            let mut br_op_b = [FALSE_WIRE; 8];
            br_op_b[0..4].copy_from_slice(&inst.flags[0..4]);
            let br_is: [W; 9] = std::array::from_fn(|k| byte_eq_const(c, &br_op_b, k as u8));
            let br_op_valid = ff::or_all_safe(c, &br_is);
            let br_uses_tr = ff::or_all_safe(
                c,
                &[
                    br_is[BR_TR_INPUT_FULL as usize],
                    br_is[BR_TR_NEED_DUPLEX as usize],
                ],
            );
            let br_tr_ok = g::mux(c, br_uses_tr, TRUE_WIRE, tr_lens_le8);
            let br_valid = ff::and_all_safe(c, &[br_hi_ok, br_op_valid, br_tr_ok]);
            checks.push(br_valid);

            let br_lhs = select_r_reg(c, &prev_regs.r, &[inst.aux[0], inst.aux[1], inst.aux[2]]);
            let br_rb = select_r_reg(c, &prev_regs.r, &[inst.aux[4], inst.aux[5], inst.aux[6]]);
            let br_rhs = select_word32(c, inst.flags[4], &inst.imm0, &br_rb);

            let br_eq_v = word32_eq(c, &br_lhs, &br_rhs);
            let br_ne_v = g::not(c, br_eq_v);
            let br_lt_v = word32_lt(c, &br_lhs, &br_rhs);
            let br_ge_v = g::not(c, br_lt_v);
            let br_le_v = word32_le(c, &br_lhs, &br_rhs);
            let tr_in_full = in_len_eq[8];
            let in_len_nonzero = g::not(c, in_len_eq[0]);
            let tr_need_dup = ff::or_all_safe(c, &[in_len_nonzero, out_len_eq[0]]);

            let mut br_taken = FALSE_WIRE;
            br_taken = g::mux(c, br_is[BR_EQ as usize], br_taken, br_eq_v);
            br_taken = g::mux(c, br_is[BR_NE as usize], br_taken, br_ne_v);
            br_taken = g::mux(c, br_is[BR_LT as usize], br_taken, br_lt_v);
            br_taken = g::mux(c, br_is[BR_GE as usize], br_taken, br_ge_v);
            br_taken = g::mux(c, br_is[BR_TR_INPUT_FULL as usize], br_taken, tr_in_full);
            br_taken = g::mux(c, br_is[BR_TR_NEED_DUPLEX as usize], br_taken, tr_need_dup);

            let exp_pc = select_word32(c, br_taken, &inst.next_pc, &inst.branch_pc);
            checks.push(word32_eq(c, &next.pc, &exp_pc));

            let mut br_step_ok = TRUE_WIRE;
            br_step_ok = g::mux(c, br_is[BR_ASSERT_EQ as usize], br_step_ok, br_eq_v);
            br_step_ok = g::mux(c, br_is[BR_ASSERT_LE as usize], br_step_ok, br_le_v);
            br_step_ok = g::mux(c, br_is[BR_ASSERT_FALSE as usize], br_step_ok, FALSE_WIRE);


            checks.push(regs_v2_eq(c, &next_regs, &prev_regs));
            let exp_ok = g::and(c, prev.acc_ok, br_step_ok);
            checks.push(bit_eq(c, next.acc_ok, exp_ok));
        }
        _ => unreachable!("unsupported specialization"),
    }
    ff::and_all_safe(c, &checks)
}

/// Fixed path descriptor for a bounded, branch-inclusive MemAndTranscript
/// macro. All ROM openings are checked in the host constructor. A local
/// circuit is not evidence that the funded protocol selected this descriptor
/// correctly: independent descriptor derivation/commitment remains required.
#[derive(Clone, Debug)]
pub struct CheckedV2MemPath {
    pins: Vec<PinnedV2RomInstruction>,
    exit: PinnedV2RomInstruction,
    start_step: u32,
}

impl CheckedV2MemPath {
    pub const WIDTH: usize = 8;

    pub fn checked(
        program: &crate::trace_vm_v2::ProgramImageV2,
        expected_program_id: [u8; 32],
        start_step: u32,
        pcs: &[u32],
        exit_pc: u32,
    ) -> Result<Self, String> {
        if pcs.is_empty() || pcs.len() > Self::WIDTH
            || start_step.checked_add(pcs.len() as u32).is_none() {
            return Err("invalid bounded macro length or index".into());
        }
        let pins = pcs.iter().map(|&pc| PinnedV2RomInstruction::checked_any(
            program, expected_program_id, pc
        )).collect::<Result<Vec<_>,_>>()?;
        let exit = PinnedV2RomInstruction::checked_any(program, expected_program_id, exit_pc)?;
        for (i, pin) in pins.iter().enumerate() {
            let inst = &pin.inst;
            if inst.kind != StepKind::MemAndTranscript as u8 {
                return Err("non-memory kind in bounded memory path".into());
            }
            let last = i + 1 == pins.len();
            let next_pc = if last { exit_pc } else { pins[i+1].pc };
            if next_pc != inst.next_pc
                && !(inst.sub_op == MTV2_BRANCH && next_pc == inst.branch_pc) {
                return Err("path contains non-ROM control-flow edge".into());
            }
            if inst.sub_op == MTV2_HALT && (!last || pin.pc != program.descriptor.terminal_pc) {
                return Err("interior or unprescribed halt".into());
            }
        }
        let last = &pins[pins.len()-1];
        if pins.len() < Self::WIDTH && last.inst.sub_op != MTV2_HALT
            && exit.inst.kind == StepKind::MemAndTranscript as u8 {
            return Err("short path without authenticated kind or terminal boundary".into());
        }
        Ok(Self { pins, exit, start_step })
    }

    pub fn len(&self) -> usize { self.pins.len() }
    pub fn is_empty(&self) -> bool { self.pins.is_empty() }
    pub fn descriptor_id(&self) -> [u8;32] {
        use sha2::{Digest,Sha256};
        let mut h=Sha256::new();
        h.update(b"WHIR-TRACE-05C/linked-mem-path/v1");
        h.update((Self::WIDTH as u32).to_le_bytes());
        h.update(self.start_step.to_le_bytes());
        h.update((self.len() as u32).to_le_bytes());
        for pin in &self.pins { h.update(pin.descriptor_id()); }
        h.update(self.exit.descriptor_id());
        h.finalize().into()
    }
}

// Full V2 wire ABI, including redundant interior boundary fields. Compare
// all of them rather than just adjacent claimed checkpoint digests.
const PATH_DIGEST_BITS: usize = 256;
const PATH_HEADER_BITS: usize = 4*32+2+8*256;
const PATH_REG_BITS: usize = 36*32;
const PATH_TR_BITS: usize = 32*32+16;
const PATH_COMMON_BITS: usize = 2*PATH_DIGEST_BITS+2*PATH_HEADER_BITS+160+CODE_DEPTH_V2*256;

fn linked_mem_boundary<C: CircuitContext>(c:&mut C,left:&[W],right:&[W])->W {
    let h=2*PATH_DIGEST_BITS;
    let r=PATH_COMMON_BITS;
    let t=r+2*PATH_REG_BITS;
    let checks=[
        bits_eq(c,&left[PATH_DIGEST_BITS..h],&right[..PATH_DIGEST_BITS]),
        bits_eq(c,&left[h+PATH_HEADER_BITS..h+2*PATH_HEADER_BITS],&right[h..h+PATH_HEADER_BITS]),
        bits_eq(c,&left[r+PATH_REG_BITS..r+2*PATH_REG_BITS],&right[r..r+PATH_REG_BITS]),
        bits_eq(c,&left[t+PATH_TR_BITS..t+2*PATH_TR_BITS],&right[t..t+PATH_TR_BITS]),
    ];
    ff::and_all_safe(c,&checks)
}

/// Concatenate complete V2 witness encodings. For tests, deliberately keep
/// independently supplied duplicate boundary fields so the circuit can reject
/// a mutation of either copy. Endpoint hashes are first and last V2 hashes.
pub fn encode_v2_mem_path_bits(witnesses:&[StepWitnessV2])->Result<Vec<bool>,String> {
    if witnesses.is_empty()||witnesses.len()>CheckedV2MemPath::WIDTH
        || witnesses.iter().any(|w|w.kind!=StepKind::MemAndTranscript) {
        return Err("invalid bounded memory witness list".into());
    }
    let mut out=Vec::with_capacity(witnesses.len()*step_circuit_v2_input_bits(StepKind::MemAndTranscript));
    for w in witnesses {
        out.extend(encode_step_witness_v2_bits(&w.prev.state_hash(),&w.next.state_hash(),w));
    }
    Ok(out)
}

/// The exact same pinned path and per-opcode local relation in both arms.
/// In the shared arm, each interior previous header/register/transcript hash
/// has already been checked as the preceding successor; exact full-field
/// equality is enforced before accepting the conjunction. No semantic checks,
/// RAM/tape openings or sticky-rejection checks are omitted. The generic
/// fallback remains pinned to the authenticated ROM instruction.
pub fn step_circuit_v2_mem_path<C:CircuitContext>(
    path:&CheckedV2MemPath,
    share_authentication:bool,
    c:&mut C,
    wires:&Vec<WireId>,
)->WireId {
    let stride=step_circuit_v2_input_bits(StepKind::MemAndTranscript);
    assert_eq!(wires.len(),stride*path.len());
    assert_eq!(PATH_COMMON_BITS+2*PATH_REG_BITS+2*PATH_TR_BITS+512+
        (MEM_DEPTH_V2+PROOF_TAPE_DEPTH_V2)*256,stride);
    let mut checks=Vec::new();
    for (i,pin) in path.pins.iter().enumerate() {
        let part=&wires[i*stride..(i+1)*stride];
        if i>0 {
            checks.push(linked_mem_boundary(c,&wires[(i-1)*stride..i*stride],part));
        }
        let local=part.to_vec();
        let authenticate_prev=!share_authentication||i==0;
        let op=pin.opcode();
        let result=if matches!(op,MTV2_REG_ROUTE|MTV2_R_ALU|MTV2_BRANCH) {
            step_circuit_v2_mem_specialized_impl(op,Some(pin),c,&local,authenticate_prev)
        }else{
            step_circuit_v2_mem_and_transcript_linked(c,&local,Some(pin),authenticate_prev)
        };
        checks.push(result);
    }
    // Bind the dynamic start step and the actual exit PC. Host construction
    // authenticates a short group's next instruction or terminal halt.
    let initial_step:Word32=std::array::from_fn(|i|wires[2*PATH_DIGEST_BITS+i]);
    let final_base=(path.len()-1)*stride+2*PATH_DIGEST_BITS+PATH_HEADER_BITS;
    let exit_pc:Word32=std::array::from_fn(|i|wires[final_base+32+i]);
    checks.push(word32_eq(c,&initial_step,&const_word32(path.start_step)));
    checks.push(word32_eq(c,&exit_pc,&const_word32(path.exit.pc)));
    ff::and_all_safe(c,&checks)
}

// ---------------------------------------------------------------------------
// Dispatch, Exact Bit Counts, and Plain `ExecuteMode` Evaluation Helper
// ---------------------------------------------------------------------------

pub fn run_step_circuit_v2_by_kind<C: CircuitContext>(
    kind: StepKind,
    c: &mut C,
    wires: &Vec<WireId>,
) -> WireId {
    match kind {
        StepKind::Poseidon2W16 => step_circuit_v2_poseidon2_w16(c, wires),
        StepKind::Poseidon2W24 => step_circuit_v2_poseidon2_w24(c, wires),
        StepKind::QuinticArith => step_circuit_v2_quintic_arith(c, wires),
        StepKind::WhirFold => step_circuit_v2_whir_fold(c, wires),
        StepKind::MerkleOpening => step_circuit_v2_merkle_opening(c, wires),
        StepKind::MemAndTranscript => step_circuit_v2_mem_and_transcript(c, wires),
    }
}

pub fn step_circuit_v2_input_bits(kind: StepKind) -> usize {
    let header_bits = 4 * 32 + 2 + 8 * 256; // 2,178 bits
    let inst_bits = 4 * 8 + 4 * 32; // 160 bits
    let common = 256 + 256 + 2 * header_bits + inst_bits + CODE_DEPTH_V2 * 256; // 8,868 bits
    let regs_bits = 36 * 32; // 1,152 bits
    let tr_bits = 32 * 32 + 16; // 1,040 bits
    match kind {
        StepKind::Poseidon2W16 => common + 2 * tr_bits,
        StepKind::Poseidon2W24 => {
            common + 24 * 32 * 2 + 8 * 32 * 2 + MEM_DEPTH_V2 * 256 * 2 + 2 * regs_bits
        }
        StepKind::QuinticArith => common + 2 * regs_bits,
        StepKind::WhirFold => common + 2 * regs_bits,
        StepKind::MerkleOpening => common + 2 * regs_bits + 8 * 32 + MEM_DEPTH_V2 * 256,
        StepKind::MemAndTranscript => {
            common
                + 2 * regs_bits
                + 2 * tr_bits
                + 8 * 32
                + MEM_DEPTH_V2 * 256
                + 8 * 32
                + PROOF_TAPE_DEPTH_V2 * 256
        }
    }
}

pub(crate) struct PlainBitsInV2(pub(crate) Vec<bool>);

impl CircuitInput for PlainBitsInV2 {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
        (0..self.0.len()).map(|_| issue()).collect()
    }
    fn collect_wire_ids(r: &Vec<WireId>) -> Vec<WireId> {
        r.clone()
    }
}

impl EncodeInput<ExecuteMode> for PlainBitsInV2 {
    fn encode(&self, w: &Vec<WireId>, mode: &mut ExecuteMode) {
        for (id, &b) in w.iter().zip(self.0.iter()) {
            mode.feed_wire(*id, b);
        }
    }
}

/// Evaluate the hardened BitVM3 V2 circuit in plain `ExecuteMode` (`< 20 ms`/step) for
/// differential native == circuit verification across valid & adversarial witnesses!
pub fn eval_step_circuit_v2_plain(
    prev_state_hash: &[u8; 32],
    claimed_next_state_hash: &[u8; 32],
    w: &StepWitnessV2,
) -> bool {
    let bits = encode_step_witness_v2_bits(prev_state_hash, claimed_next_state_hash, w);
    assert_eq!(bits.len(), step_circuit_v2_input_bits(w.kind));
    let kind = w.kind;
    let res = CircuitBuilder::run_streaming(
        PlainBitsInV2(bits),
        ExecuteMode::with_capacity(1 << 20),
        move |ctx, wires| run_step_circuit_v2_by_kind(kind, ctx, wires),
    );
    res.output_value
}


/// Standalone cost diagnostic. No changes to the actual transition relation.
#[cfg(test)]
#[test]
fn trace08a_authentication_cost_inventory() {
    use crate::trace_vm_v2::{hash_tr_v2, hash_leaf24_v2};
    use garbled_snark_verifier::circuit::StreamingResult;
    use serde_json::json;
    let mut rows = Vec::new();
    for (name, message_bytes, blocks) in [
        ("header", 298usize, 5usize),
        ("registers", 165, 3),
        ("transcript", 150, 3),
        ("leaf24", 117, 2),
    ] {
        assert_eq!((message_bytes + 9).div_ceil(64), blocks);
        let mut counts = Vec::new();
        let mut positives = 0;
        let mut negatives = 0;
        for pattern in 0u32..2 {
            let word = |i: u32| if pattern == 0 { 0 } else { i.wrapping_mul(0x10203).wrapping_add(17) };
            let digest = |i: u32| std::array::from_fn::<u8, 32, _>(|j| word(i + j as u32) as u8);
            let mut bits = Vec::new();
            let expected = match name {
                "header" => {
                    let h = VmHeaderV2 {
                        step_index: word(1), pc: word(2), proof_cursor: word(3), proof_len: word(4),
                        acc_ok: pattern != 0, halted: false,
                        program_id: digest(10), code_root: digest(20), proof_tape_root: digest(30),
                        statement_vk_root: digest(40), mem_root: digest(50), tr_hash: digest(60),
                        leaf24_hash: digest(70), regs_hash: digest(80),
                    };
                    push_header_v2(&mut bits, &h);
                    h.state_hash()
                }
                "registers" => {
                    let mut r = VmRegsV2::default();
                    for (i, q) in r.q.iter_mut().enumerate() {
                        for (j, w) in q.iter_mut().enumerate() { *w = word((5*i+j) as u32); }
                    }
                    for (i, w) in r.u.iter_mut().enumerate() { *w = word(20+i as u32); }
                    for (i, w) in r.r.iter_mut().enumerate() { *w = word(28+i as u32); }
                    push_regs_v2(&mut bits, &r);
                    r.hash()
                }
                "transcript" => {
                    let mut t = NativeDuplexState::default();
                    for (i, w) in t.sponge.iter_mut().enumerate() { *w = word(i as u32); }
                    for (i, w) in t.input_buf.iter_mut().enumerate() { *w = word(16+i as u32); }
                    for (i, w) in t.output_buf.iter_mut().enumerate() { *w = word(24+i as u32); }
                    t.input_len = pattern as u8 * 3;
                    t.output_len = pattern as u8 * 5;
                    push_tr(&mut bits, &t);
                    hash_tr_v2(&t)
                }
                "leaf24" => {
                    let a: [u32;24] = std::array::from_fn(|i| word(i as u32));
                    push_u32_slice(&mut bits, &a);
                    hash_leaf24_v2(&a)
                }
                _ => unreachable!(),
            };
            for bad in [false, true] {
                let mut input = bits.clone();
                let mut supplied = expected;
                if bad { supplied[0] ^= 1; }
                push_bytes32(&mut input, &supplied);
                let result: StreamingResult<_, _, bool> = CircuitBuilder::run_streaming(
                    PlainBitsInV2(input), ExecuteMode::with_capacity(1 << 20),
                    |c, wires| {
                        let mut rd = WireReader::new(wires);
                        let actual = match name {
                            "header" => hash_header_v2_circuit(c, &rd.header()),
                            "registers" => hash_regs_v2_circuit(c, &rd.regs()),
                            "transcript" => hash_tr_v2_circuit(c, &rd.tr()),
                            "leaf24" => hash_leaf24_v2_circuit(c, &rd.word32_arr::<24>()),
                            _ => unreachable!(),
                        };
                        let target = rd.digest256();
                        rd.assert_exhausted();
                        digest256_eq(c, &actual, &target)
                    });
                assert_eq!(result.output_value, !bad, "{name} pattern {pattern} bad {bad}");
                counts.push(result.gate_count.nonfree_gate_count());
                if bad { negatives += 1; } else { positives += 1; }
            }
        }
        assert_eq!(counts.len(), 4);
        assert!(counts.iter().all(|&n| n == counts[0]));
        assert!(counts[0] > 0);
        rows.push(json!({"gadget":name,"message_bytes":message_bytes,"sha256_blocks":blocks,
            "nonfree_gate_count":counts[0],"estimated_ciphertext_bytes":16*counts[0],
            "native_parity":positives,"wrong_digest_rejected":negatives}));
    }
    let projected_nonfree: u64 = 9 * rows.iter().filter(|r| r["gadget"] != "leaf24")
        .map(|r| r["nonfree_gate_count"].as_u64().unwrap()).sum::<u64>();
    println!("TRACE08A_RECEIPT {}", json!({
        "schema":"whir-trace08a/authentication-cost/v1","gadgets":rows,
        "shared_macro_authentication_calls":27,"sha256_blocks":99,
        "standalone_projected_nonfree":projected_nonfree,
        "standalone_projected_ciphertext_bytes":16*projected_nonfree,
        "measured_macro_ciphertext_bytes":[164691888u64,132399392u64],
        "exact_marginal_attribution":false,"verifier_changed":false,"security_promoted":false
    }));
}

#[cfg(test)]
#[path = "trace08c_rom_constant_diagnostic.rs"]
mod trace08c_rom_constant_diagnostic;

#[cfg(test)]
#[path = "trace08d_set_constant_local.rs"]
mod trace08d_set_constant_local;

#[cfg(test)]
#[path = "trace08e_set_constant_macro.rs"]
mod trace08e_set_constant_macro;

#[cfg(test)]
#[path = "trace08g_proof_read_local.rs"]
mod trace08g_proof_read_local;

#[cfg(test)]
#[path = "whir_gpu_zoo_01_audit.rs"]
mod whir_gpu_zoo_01_audit;

#[cfg(test)]
#[path = "whir_gpu_zoo_02_lab.rs"]
mod whir_gpu_zoo_02_lab;
