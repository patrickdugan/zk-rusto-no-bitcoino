//! Trace-VM V2: Deterministic, Instruction-Authenticated Verifier ISA (`WHIR-BITVM-TRACE-04B`, G1).
//!
//! Closes the witness-selected-step soundness gap exposed in `tests/trace04_soundness.rs`:
//! - Every program is bound by a canonical domain-separated `program_id` committing to the exact
//!   relation, verifier profile, pinned VK SHA-256, proof framing version, ISA version, fixed
//!   indexed SHA-256 `code_root`, `code_len`, `initial_pc = 0`, `terminal_pc`, expected framed
//!   proof word length, and step cap (`max_steps`).
//! - Every single VM transition authenticates the instruction at `prev.pc` against `prev.code_root`
//!   using strict indexed SHA-256 Merkle verification (`prev.pc < CODE_SLOTS_V2`, zero high-bit
//!   aliasing).
//! - Fixed opcodes, immediates, expected constants, operand routing, and jump targets are derived
//!   strictly from the authenticated instruction at `prev.pc`.
//! - Dynamic memory addresses, proof-tape indices, branch conditions, loop counters, Fiat-Shamir
//!   challenges, query indices, and Merkle sibling directions are derived solely from committed VM
//!   state (`prev_regs`, `prev_tr`, `prev.mem_root`, `prev.proof_tape_root`).
//! - Witnesses supply only preimage/Merkle openings against committed roots — zero unconstrained
//!   control or data witness parameters remain.

use std::{collections::BTreeSet, sync::OnceLock};

use m14_circuit::field::{P, addp, subp};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    bitvm3::{merkle_root_from_leaves, CheckpointMerkleFrontier},
    trace_vm::{
        NativeDuplexState, PROOF_TAPE_CHUNKS, PROOF_TAPE_DEPTH, ProofTapeTree, QA_ADD,
        QA_EQ_ASSERT, QA_MUL, QA_MUL_BASE, QA_MUL_X, QA_SPARTAN_CUBIC, QA_SPARTAN_QUAD, QA_SQUARE,
        QA_SUB, QA_WHIR_QUAD, QVal, RR_CONST_TO_Q, RR_Q_COORD_TO_U0, RR_Q_TO_Q, RR_Q_TO_U,
        RR_U_TO_Q, RR_U_TO_U, RR_U0_TO_Q_COORD, RR_ZERO_U, StepKind, WF_FOLD_BASE, WF_FOLD_QUINTIC,
        WF_HORNER_BASE, WF_POW_BASE, hash_mem_slot, hash_proof_chunk, poseidon2_compress_16,
        poseidon2_permute_16, poseidon2_permute_24, powp, q_add, q_mul, q_mul_base, q_mul_x,
        q_square, q_sub, sha256_merkle_node_native, spartan_sumcheck_step,
        verify_sha256_merkle_path, whir_sumcheck_step,
    },
};

pub const TRACE_VM_V2_ISA_VERSION: u32 = 2;
pub const TRACE_VM_V2_FRAMING_VERSION: u32 = 2;

pub const CODE_DEPTH_V2: usize = 17;
pub const CODE_SLOTS_V2: usize = 1 << CODE_DEPTH_V2; // 131,072 instructions
pub const MEM_DEPTH_V2: usize = 14;
pub const MEM_SLOTS_V2: usize = 1 << MEM_DEPTH_V2; // 16,384 slots = 512 KiB authenticated RAM
pub const PROOF_TAPE_DEPTH_V2: usize = PROOF_TAPE_DEPTH; // 16 -> 65,536 chunks = 524,288 words
pub const PROOF_TAPE_WORDS_V2: usize = PROOF_TAPE_CHUNKS * 8;

/// Depth-14 authenticated VM memory (`16,384 x [u32; 8]`) with `O(log M)` incremental root updates
/// and `OnceLock`-cached zero tree initialization.
#[derive(Clone)]
pub struct AuthenticatedMemoryV2 {
    slots: Vec<[u32; 8]>,
    nodes: Vec<[u8; 32]>,
}

impl AuthenticatedMemoryV2 {
    pub fn new() -> Self {
        static EMPTY: OnceLock<AuthenticatedMemoryV2> = OnceLock::new();
        EMPTY
            .get_or_init(|| {
                let slots = vec![[0u32; 8]; MEM_SLOTS_V2];
                let mut nodes = vec![[0u8; 32]; 2 * MEM_SLOTS_V2];
                for i in 0..MEM_SLOTS_V2 {
                    nodes[MEM_SLOTS_V2 + i] = hash_mem_slot(i as u32, &[0u32; 8]);
                }
                for i in (1..MEM_SLOTS_V2).rev() {
                    nodes[i] = sha256_merkle_node_native(&nodes[2 * i], &nodes[2 * i + 1]);
                }
                Self { slots, nodes }
            })
            .clone()
    }

    pub fn root(&self) -> [u8; 32] {
        self.nodes[1]
    }

    pub fn read(&self, addr: usize) -> [u32; 8] {
        self.slots[addr]
    }

    pub fn merkle_path(&self, addr: usize) -> [[u8; 32]; MEM_DEPTH_V2] {
        let mut path = [[0u8; 32]; MEM_DEPTH_V2];
        let mut idx = MEM_SLOTS_V2 + addr;
        for level in 0..MEM_DEPTH_V2 {
            path[level] = self.nodes[idx ^ 1];
            idx >>= 1;
        }
        path
    }

    pub fn write(&mut self, addr: usize, val: [u32; 8]) -> ([u32; 8], [[u8; 32]; MEM_DEPTH_V2]) {
        let old = self.slots[addr];
        let path = self.merkle_path(addr);
        self.slots[addr] = val;
        let mut idx = MEM_SLOTS_V2 + addr;
        self.nodes[idx] = hash_mem_slot(addr as u32, &val);
        idx >>= 1;
        while idx >= 1 {
            self.nodes[idx] =
                sha256_merkle_node_native(&self.nodes[2 * idx], &self.nodes[2 * idx + 1]);
            idx >>= 1;
        }
        (old, path)
    }
}

impl Default for AuthenticatedMemoryV2 {
    fn default() -> Self {
        Self::new()
    }
}

// Domain tags (exact lengths mirrored in `trace_step_circuits_v2.rs`)
pub const TAG_CKPT_V2: &[u8; 22] = b"WHIR-TRACE-04B/ckpt/v2";
pub const TAG_TR_V2: &[u8; 20] = b"WHIR-TRACE-04B/tr/v2";
pub const TAG_L24_V2: &[u8; 21] = b"WHIR-TRACE-04B/l24/v2";
pub const TAG_REGS_V2: &[u8; 21] = b"WHIR-TRACE-04B/reg/v2";
pub const TAG_PROG_V2: &[u8; 22] = b"WHIR-TRACE-04B/prg/v2\0";
pub const TAG_STMT_V2: &[u8; 23] = b"WHIR-TRACE-04B/stmt/v2\0";

// V2 MemAndTranscript sub-opcodes (`0..=14`)
pub const MTV2_PROOF_READ_WORD: u8 = 0;
pub const MTV2_PROOF_READ_AT: u8 = 1;
pub const MTV2_MEM_LOAD: u8 = 2;
pub const MTV2_MEM_STORE: u8 = 3;
pub const MTV2_TR_OBSERVE_U0: u8 = 4;
pub const MTV2_TR_SQUEEZE_U0: u8 = 5;
pub const MTV2_TR_POW_CHECK: u8 = 6;
pub const MTV2_ASSERT_U0_EQ_IMM: u8 = 7;
pub const MTV2_ASSERT_U_EQ_MEM: u8 = 8;
pub const MTV2_HALT: u8 = 9;
pub const MTV2_SET_CONST_U0: u8 = 10;
pub const MTV2_REG_ROUTE: u8 = 11;
pub const MTV2_TR_SLOT_IO: u8 = 12;
pub const MTV2_R_ALU: u8 = 13;
pub const MTV2_BRANCH: u8 = 14;

// Additional V2 register-routing modes (extending V1 modes 0..=7)
pub const RR_U_TO_R: u8 = 8; // r[a] = u[b]
pub const RR_R_TO_U: u8 = 9; // u[a] = r[b]

// V2 `MTV2_R_ALU` ops (`inst.flags & 0x0F`, `use_src_reg = (inst.flags & 0x80) != 0`)
pub const ALU_MOV: u8 = 0;
pub const ALU_ADD: u8 = 1;
pub const ALU_SUB: u8 = 2;
pub const ALU_SHL1: u8 = 3;
pub const ALU_SHR1: u8 = 4;
pub const ALU_AND: u8 = 5;
pub const ALU_XOR: u8 = 6;
pub const ALU_SHL3: u8 = 7;
pub const ALU_FLAG_USE_SRC: u8 = 0x80;

// V2 `MTV2_BRANCH` ops (`inst.flags & 0x0F`, `use_rb = (inst.flags & 0x10) != 0`)
pub const BR_EQ: u8 = 0;
pub const BR_NE: u8 = 1;
pub const BR_LT: u8 = 2;
pub const BR_GE: u8 = 3;
pub const BR_TR_INPUT_FULL: u8 = 4;
pub const BR_TR_NEED_DUPLEX: u8 = 5;
pub const BR_ASSERT_EQ: u8 = 6;
pub const BR_ASSERT_LE: u8 = 7;
pub const BR_ASSERT_FALSE: u8 = 8;
pub const BR_FLAG_USE_RB: u8 = 0x10;

// Reserved initial memory slots for statement/public-input binding
pub const MEM_SLOT_Q_ZERO: usize = 0;
pub const MEM_SLOT_Q_ONE: usize = 1;
pub const MEM_SLOT_META_RAW_LEN: usize = 2; // [raw_word_len, num_io, 0, ..]
pub const MEM_SLOT_SAVED_TR_BASE: usize = 3; // 3..8 (5 slots)
pub const MEM_SLOT_LEAF_S0: usize = 8;
pub const MEM_SLOT_LEAF_S1: usize = 9;
pub const MEM_SLOT_SCRATCH_0: usize = 10;
pub const MEM_SLOT_SCRATCH_1: usize = 11;
pub const MEM_SLOT_SCRATCH_2: usize = 12;
pub const MEM_SLOT_SCRATCH_3: usize = 13;
pub const MEM_SLOT_SCRATCH_4: usize = 14;
pub const MEM_SLOT_SCRATCH_5: usize = 15;
pub const MEM_SLOT_PI_BASE: usize = 16; // 16 .. 16 + num_io (1 word per slot, [pi, 0..0])

// ---------------------------------------------------------------------------
// Authenticated Instruction Encoding & Code ROM Merkle Tree
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionV2 {
    pub kind: u8,
    pub sub_op: u8,
    pub flags: u8,
    pub aux: u8,
    pub imm0: u32,
    pub imm1: u32,
    pub next_pc: u32,
    pub branch_pc: u32,
}

impl InstructionV2 {
    pub const fn nop_invalid() -> Self {
        Self {
            kind: 0xFF,
            sub_op: 0xFF,
            flags: 0xFF,
            aux: 0xFF,
            imm0: 0,
            imm1: 0,
            next_pc: 0,
            branch_pc: 0,
        }
    }

    #[inline]
    pub const fn pack_w0(&self) -> u32 {
        (self.kind as u32)
            | ((self.sub_op as u32) << 8)
            | ((self.flags as u32) << 16)
            | ((self.aux as u32) << 24)
    }

    #[inline]
    pub const fn to_words(&self) -> [u32; 5] {
        [
            self.pack_w0(),
            self.imm0,
            self.imm1,
            self.next_pc,
            self.branch_pc,
        ]
    }
}

/// Domain-separated 1-block SHA-256 leaf hash of instruction `pc` (`1 + 4 + 20 = 25 bytes`).
#[inline]
pub fn hash_code_inst_v2(pc: u32, inst: &InstructionV2) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x03u8]);
    h.update(pc.to_le_bytes());
    for w in inst.to_words() {
        h.update(w.to_le_bytes());
    }
    h.finalize().into()
}

/// Depth-15 fixed indexed SHA-256 Merkle tree committing to the entire pinned program bytecode.
/// Unused PCs beyond `code_len` are padded with `InstructionV2::nop_invalid()` (`kind = 0xFF`),
/// which NO transition circuit accepts!
#[derive(Clone)]
pub struct CodeRomTree {
    pub code_len: usize,
    pub instructions: Vec<InstructionV2>,
    nodes: Vec<[u8; 32]>,
}

impl CodeRomTree {
    pub fn build(program: &[InstructionV2]) -> Self {
        assert!(
            !program.is_empty() && program.len() <= CODE_SLOTS_V2,
            "program len {} out of bounds 1..={}",
            program.len(),
            CODE_SLOTS_V2
        );
        let mut instructions = vec![InstructionV2::nop_invalid(); CODE_SLOTS_V2];
        instructions[..program.len()].copy_from_slice(program);
        let mut nodes = vec![[0u8; 32]; 2 * CODE_SLOTS_V2];
        for pc in 0..CODE_SLOTS_V2 {
            nodes[CODE_SLOTS_V2 + pc] = hash_code_inst_v2(pc as u32, &instructions[pc]);
        }
        for i in (1..CODE_SLOTS_V2).rev() {
            nodes[i] = sha256_merkle_node_native(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        Self {
            code_len: program.len(),
            instructions,
            nodes,
        }
    }

    pub fn root(&self) -> [u8; 32] {
        self.nodes[1]
    }

    pub fn fetch(&self, pc: usize) -> InstructionV2 {
        self.instructions[pc]
    }

    pub fn merkle_path(&self, pc: usize) -> [[u8; 32]; CODE_DEPTH_V2] {
        let mut path = [[0u8; 32]; CODE_DEPTH_V2];
        let mut idx = CODE_SLOTS_V2 + pc;
        for level in 0..CODE_DEPTH_V2 {
            path[level] = self.nodes[idx ^ 1];
            idx >>= 1;
        }
        path
    }
}

/// Strictly indexed Merkle path check rejecting ANY high-bit index aliasing (`idx >> D != 0`).
#[inline]
pub fn verify_indexed_sha256_path<const D: usize>(
    leaf: [u8; 32],
    idx: u32,
    siblings: &[[u8; 32]; D],
    expected_root: [u8; 32],
) -> bool {
    if (idx as u64) >= (1u64 << D) {
        return false;
    }
    verify_sha256_merkle_path::<D>(leaf, idx as usize, siblings, expected_root)
}

// ---------------------------------------------------------------------------
// Canonical Program Descriptor & Domain-Separated `program_id`
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramDescriptorV2 {
    pub isa_version: u32,
    pub framing_version: u32,
    pub relation_id: String,
    pub profile_id: String,
    pub vk_sha256: [u8; 32],
    pub code_depth: u32,
    pub code_len: u32,
    pub code_root: [u8; 32],
    pub initial_pc: u32,
    pub terminal_pc: u32,
    pub expected_framed_proof_words: u32,
    pub num_io: u32,
    pub max_steps: u32,
}

impl ProgramDescriptorV2 {
    pub fn compute_program_id(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(TAG_PROG_V2);
        h.update(self.isa_version.to_le_bytes());
        h.update(self.framing_version.to_le_bytes());
        h.update((self.relation_id.len() as u32).to_le_bytes());
        h.update(self.relation_id.as_bytes());
        h.update((self.profile_id.len() as u32).to_le_bytes());
        h.update(self.profile_id.as_bytes());
        h.update(self.vk_sha256);
        h.update(self.code_depth.to_le_bytes());
        h.update(self.code_len.to_le_bytes());
        h.update(self.code_root);
        h.update(self.initial_pc.to_le_bytes());
        h.update(self.terminal_pc.to_le_bytes());
        h.update(self.expected_framed_proof_words.to_le_bytes());
        h.update(self.num_io.to_le_bytes());
        h.update(self.max_steps.to_le_bytes());
        h.finalize().into()
    }
}

/// Complete compiled, proof-independent, public-input-independent Trace-VM V2 program image.
#[derive(Clone)]
pub struct ProgramImageV2 {
    pub descriptor: ProgramDescriptorV2,
    pub program_id: [u8; 32],
    pub rom: CodeRomTree,
}

impl ProgramImageV2 {
    pub fn build(
        relation_id: impl Into<String>,
        profile_id: impl Into<String>,
        vk_sha256: [u8; 32],
        instructions: Vec<InstructionV2>,
        terminal_pc: u32,
        expected_framed_proof_words: u32,
        num_io: u32,
        max_steps: u32,
    ) -> Self {
        let rom = CodeRomTree::build(&instructions);
        assert!((terminal_pc as usize) < rom.code_len);
        assert_eq!(
            instructions[terminal_pc as usize].kind,
            StepKind::MemAndTranscript as u8
        );
        assert_eq!(instructions[terminal_pc as usize].sub_op, MTV2_HALT);
        // Ensure ONLY terminal_pc contains MTV2_HALT!
        for (pc, inst) in instructions.iter().enumerate() {
            if inst.kind == StepKind::MemAndTranscript as u8 && inst.sub_op == MTV2_HALT {
                assert_eq!(
                    pc as u32, terminal_pc,
                    "duplicate MTV2_HALT at pc={pc}, only terminal_pc={terminal_pc} allowed"
                );
            }
        }
        let descriptor = ProgramDescriptorV2 {
            isa_version: TRACE_VM_V2_ISA_VERSION,
            framing_version: TRACE_VM_V2_FRAMING_VERSION,
            relation_id: relation_id.into(),
            profile_id: profile_id.into(),
            vk_sha256,
            code_depth: CODE_DEPTH_V2 as u32,
            code_len: rom.code_len as u32,
            code_root: rom.root(),
            initial_pc: 0,
            terminal_pc,
            expected_framed_proof_words,
            num_io,
            max_steps,
        };
        let program_id = descriptor.compute_program_id();
        Self {
            descriptor,
            program_id,
            rom,
        }
    }
}

// ---------------------------------------------------------------------------
// Trace-VM V2 Registers, Sub-State Hashes, and Canonical Checkpoint Header
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmRegsV2 {
    pub q: [QVal; 4],
    pub u: [u32; 8],
    pub r: [u32; 8],
}

impl Default for VmRegsV2 {
    fn default() -> Self {
        Self {
            q: [[0; 5]; 4],
            u: [0; 8],
            r: [0; 8],
        }
    }
}

impl VmRegsV2 {
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(TAG_REGS_V2);
        for qv in &self.q {
            for &w in qv {
                h.update(w.to_le_bytes());
            }
        }
        for &w in &self.u {
            h.update(w.to_le_bytes());
        }
        for &w in &self.r {
            h.update(w.to_le_bytes());
        }
        h.finalize().into()
    }
}

pub fn hash_tr_v2(tr: &NativeDuplexState) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TAG_TR_V2);
    for &w in &tr.sponge {
        h.update(w.to_le_bytes());
    }
    for &w in &tr.input_buf {
        h.update(w.to_le_bytes());
    }
    for &w in &tr.output_buf {
        h.update(w.to_le_bytes());
    }
    h.update([tr.input_len, tr.output_len]);
    h.finalize().into()
}

pub fn hash_leaf24_v2(state: &[u32; 24]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TAG_L24_V2);
    for &w in state {
        h.update(w.to_le_bytes());
    }
    h.finalize().into()
}

pub fn compute_statement_vk_root_v2(
    program_id: &[u8; 32],
    vk_sha256: &[u8; 32],
    public_inputs: &[u32],
    raw_word_len: u32,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TAG_STMT_V2);
    h.update(program_id);
    h.update(vk_sha256);
    h.update((public_inputs.len() as u32).to_le_bytes());
    for &pi in public_inputs {
        h.update(pi.to_le_bytes());
    }
    h.update(raw_word_len.to_le_bytes());
    h.finalize().into()
}

/// Deterministic initial authenticated memory populated solely from public statement inputs
/// (`Q::zero`, `Q::one`, `raw_word_len`, `public_inputs[0..num_io]`).
pub fn build_initial_memory_v2(public_inputs: &[u32], raw_word_len: u32) -> AuthenticatedMemoryV2 {
    assert!(
        MEM_SLOT_PI_BASE + public_inputs.len() <= 512,
        "public inputs overflow reserved initial memory region"
    );
    let mut mem = AuthenticatedMemoryV2::new();
    mem.write(MEM_SLOT_Q_ZERO, [0; 8]);
    mem.write(MEM_SLOT_Q_ONE, [1, 0, 0, 0, 0, 0, 0, 0]);
    mem.write(
        MEM_SLOT_META_RAW_LEN,
        [raw_word_len, public_inputs.len() as u32, 0, 0, 0, 0, 0, 0],
    );
    for (i, &pi) in public_inputs.iter().enumerate() {
        mem.write(MEM_SLOT_PI_BASE + i, [pi, 0, 0, 0, 0, 0, 0, 0]);
    }
    mem
}

/// Top-level 298-byte (`5` SHA-256 blocks) instruction-authenticated Trace-VM V2 header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmHeaderV2 {
    pub step_index: u32,
    pub pc: u32,
    pub proof_cursor: u32,
    pub proof_len: u32,
    pub acc_ok: bool,
    pub halted: bool,
    pub program_id: [u8; 32],
    pub code_root: [u8; 32],
    pub proof_tape_root: [u8; 32],
    pub statement_vk_root: [u8; 32],
    pub mem_root: [u8; 32],
    pub tr_hash: [u8; 32],
    pub leaf24_hash: [u8; 32],
    pub regs_hash: [u8; 32],
}

impl VmHeaderV2 {
    pub fn state_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(TAG_CKPT_V2);
        h.update(self.step_index.to_le_bytes());
        h.update(self.pc.to_le_bytes());
        h.update(self.proof_cursor.to_le_bytes());
        h.update(self.proof_len.to_le_bytes());
        h.update([u8::from(self.acc_ok), u8::from(self.halted), 0u8, 0u8]);
        h.update(self.program_id);
        h.update(self.code_root);
        h.update(self.proof_tape_root);
        h.update(self.statement_vk_root);
        h.update(self.mem_root);
        h.update(self.tr_hash);
        h.update(self.leaf24_hash);
        h.update(self.regs_hash);
        h.finalize().into()
    }
}

/// Construct the canonical initial V2 checkpoint header for `(program, public_inputs, tape)`.
/// Fails closed if `public_inputs` contains any noncanonical word `>= P` or wrong length.
pub fn build_initial_header_v2(
    program: &ProgramImageV2,
    public_inputs: &[u32],
    proof_tape_root: [u8; 32],
    proof_len: u32,
    raw_word_len: u32,
) -> Result<(VmHeaderV2, AuthenticatedMemoryV2), String> {
    if public_inputs.len() != program.descriptor.num_io as usize {
        return Err(format!(
            "public_inputs len {} != program.num_io {}",
            public_inputs.len(),
            program.descriptor.num_io
        ));
    }
    if (proof_len as usize) > PROOF_TAPE_WORDS_V2 {
        return Err(format!(
            "proof_len {proof_len} exceeds PROOF_TAPE_WORDS_V2 {PROOF_TAPE_WORDS_V2}"
        ));
    }
    let all_pi_canon = public_inputs.iter().all(|&w| w < P);
    let len_matches_spec = proof_len == program.descriptor.expected_framed_proof_words;
    let mem = build_initial_memory_v2(public_inputs, raw_word_len);
    let tr = NativeDuplexState::default();
    let leaf24 = [0u32; 24];
    let regs = VmRegsV2::default();
    let statement_vk_root = compute_statement_vk_root_v2(
        &program.program_id,
        &program.descriptor.vk_sha256,
        public_inputs,
        raw_word_len,
    );
    let hdr = VmHeaderV2 {
        step_index: 0,
        pc: program.descriptor.initial_pc,
        proof_cursor: 0,
        proof_len,
        acc_ok: all_pi_canon && len_matches_spec,
        halted: false,
        program_id: program.program_id,
        code_root: program.descriptor.code_root,
        proof_tape_root,
        statement_vk_root,
        mem_root: mem.root(),
        tr_hash: hash_tr_v2(&tr),
        leaf24_hash: hash_leaf24_v2(&leaf24),
        regs_hash: regs.hash(),
    };
    Ok((hdr, mem))
}

/// Strictly verify an asserted initial V2 header against pinned `(program, public_inputs, tape_root, proof_len, raw_word_len)`.
pub fn verify_initial_header_v2(
    program: &ProgramImageV2,
    public_inputs: &[u32],
    proof_tape_root: [u8; 32],
    proof_len: u32,
    raw_word_len: u32,
    claimed_initial: &VmHeaderV2,
) -> bool {
    let Ok((expected, _)) =
        build_initial_header_v2(program, public_inputs, proof_tape_root, proof_len, raw_word_len)
    else {
        return false;
    };
    claimed_initial == &expected
}

/// Strictly verify terminal acceptance of a V2 final checkpoint header against `program`.
pub fn verify_terminal_acceptance_v2(
    program: &ProgramImageV2,
    expected_proof_tape_root: &[u8; 32],
    expected_statement_vk_root: &[u8; 32],
    final_hdr: &VmHeaderV2,
) -> bool {
    final_hdr.halted
        && final_hdr.acc_ok
        && final_hdr.program_id == program.program_id
        && final_hdr.code_root == program.descriptor.code_root
        && &final_hdr.proof_tape_root == expected_proof_tape_root
        && &final_hdr.statement_vk_root == expected_statement_vk_root
        && final_hdr.pc == program.descriptor.terminal_pc
        && final_hdr.proof_len == program.descriptor.expected_framed_proof_words
        && final_hdr.proof_cursor == program.descriptor.expected_framed_proof_words
        && final_hdr.step_index > 0
        && final_hdr.step_index <= program.descriptor.max_steps
}

// ---------------------------------------------------------------------------
// Instruction-Authenticated Step Witness & Pure Local Verifier (`verify_step_v2_native`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StepWitnessV2 {
    pub kind: StepKind,
    pub prev: VmHeaderV2,
    pub next: VmHeaderV2,
    /// Authenticated instruction fetched at `prev.pc` against `prev.code_root`.
    pub inst: InstructionV2,
    pub code_path: [[u8; 32]; CODE_DEPTH_V2],
    pub payload: StepPayloadV2,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum StepPayloadV2 {
    Poseidon2W16 {
        prev_tr: NativeDuplexState,
        next_tr: NativeDuplexState,
    },
    Poseidon2W24 {
        prev_leaf24: [u32; 24],
        next_leaf24: [u32; 24],
        slot_lo: [u32; 8],
        slot_hi: [u32; 8],
        path_lo: [[u8; 32]; MEM_DEPTH_V2],
        path_hi: [[u8; 32]; MEM_DEPTH_V2],
        prev_regs: VmRegsV2,
        next_regs: VmRegsV2,
    },
    QuinticArith {
        prev_regs: VmRegsV2,
        next_regs: VmRegsV2,
    },
    WhirFold {
        prev_regs: VmRegsV2,
        next_regs: VmRegsV2,
    },
    MerkleOpening {
        prev_regs: VmRegsV2,
        next_regs: VmRegsV2,
        sibling_digest: [u32; 8],
        mem_path: [[u8; 32]; MEM_DEPTH_V2],
    },
    MemAndTranscript {
        prev_regs: VmRegsV2,
        next_regs: VmRegsV2,
        prev_tr: NativeDuplexState,
        next_tr: NativeDuplexState,
        mem_old_slot: [u32; 8],
        mem_path: [[u8; 32]; MEM_DEPTH_V2],
        proof_chunk: [u32; 8],
        proof_path: [[u8; 32]; PROOF_TAPE_DEPTH_V2],
    },
}

#[inline]
fn tr_is_canonical(tr: &NativeDuplexState) -> bool {
    if tr.input_len > 8 || tr.output_len > 8 {
        return false;
    }
    tr.sponge.iter().all(|&w| w < P)
        && tr.input_buf.iter().all(|&w| w < P)
        && tr.output_buf.iter().all(|&w| w < P)
}

#[inline]
fn resolve_mem_addr_v2(inst: &InstructionV2, regs: &VmRegsV2) -> Option<u32> {
    if (inst.flags & !1u8) != 0 {
        return None;
    }
    let use_idx = (inst.flags & 1) != 0;
    let addr_u64 = if use_idx {
        if (inst.aux & !7u8) != 0 {
            return None;
        }
        (inst.imm0 as u64) + (regs.r[(inst.aux & 7) as usize] as u64)
    } else {
        if inst.aux != 0 {
            return None;
        }
        inst.imm0 as u64
    };
    if addr_u64 >= MEM_SLOTS_V2 as u64 {
        return None;
    }
    Some(addr_u64 as u32)
}

/// Pure, instruction-authenticated local transition verifier for Trace-VM V2.
/// Mirrors the 6 hardened BitVM3 circuits in `trace_step_circuits_v2.rs` equation-for-equation!
pub fn verify_step_v2_native(
    prev_state_hash: &[u8; 32],
    claimed_next_state_hash: &[u8; 32],
    w: &StepWitnessV2,
) -> bool {
    // 0. Authenticate top-level state hashes
    if &w.prev.state_hash() != prev_state_hash || &w.next.state_hash() != claimed_next_state_hash {
        return false;
    }
    // 1. Common step progression, immutability, and bounds checks
    if w.prev.halted || w.prev.step_index == u32::MAX {
        return false;
    }
    if w.next.step_index != w.prev.step_index + 1 {
        return false;
    }
    if w.prev.pc as usize >= CODE_SLOTS_V2 || w.next.pc as usize >= CODE_SLOTS_V2 {
        return false;
    }
    if w.prev.proof_len as usize > PROOF_TAPE_WORDS_V2
        || w.next.proof_len != w.prev.proof_len
        || w.next.program_id != w.prev.program_id
        || w.next.code_root != w.prev.code_root
        || w.next.proof_tape_root != w.prev.proof_tape_root
        || w.next.statement_vk_root != w.prev.statement_vk_root
    {
        return false;
    }
    // 2. Authenticate instruction fetch at `prev.pc` against fixed `prev.code_root`!
    let inst_leaf = hash_code_inst_v2(w.prev.pc, &w.inst);
    if !verify_indexed_sha256_path::<CODE_DEPTH_V2>(
        inst_leaf,
        w.prev.pc,
        &w.code_path,
        w.prev.code_root,
    ) {
        return false;
    }
    if w.inst.kind != w.kind as u8 {
        return false;
    }
    if w.inst.next_pc as usize >= CODE_SLOTS_V2 || w.inst.branch_pc as usize >= CODE_SLOTS_V2 {
        return false;
    }

    match (w.kind, &w.payload) {
        (StepKind::Poseidon2W16, StepPayloadV2::Poseidon2W16 { prev_tr, next_tr }) => {
            if w.inst.sub_op != 0 || w.inst.flags != 0 || w.inst.aux != 0 {
                return false;
            }
            if w.next.pc != w.inst.next_pc
                || w.next.mem_root != w.prev.mem_root
                || w.next.leaf24_hash != w.prev.leaf24_hash
                || w.next.regs_hash != w.prev.regs_hash
                || w.next.proof_cursor != w.prev.proof_cursor
                || w.next.acc_ok != w.prev.acc_ok
                || w.next.halted
            {
                return false;
            }
            if hash_tr_v2(prev_tr) != w.prev.tr_hash || hash_tr_v2(next_tr) != w.next.tr_hash {
                return false;
            }
            if !tr_is_canonical(prev_tr) {
                return false;
            }
            let n = prev_tr.input_len as usize;
            let mut s = prev_tr.sponge;
            if n != 0 {
                for i in 0..n {
                    s[i] = prev_tr.input_buf[i];
                }
                for i in n..8 {
                    s[i] = 0;
                }
                s[8] = addp(s[8], n as u32);
            }
            poseidon2_permute_16(&mut s);
            let mut expected = NativeDuplexState::default();
            expected.sponge = s;
            expected.output_buf.copy_from_slice(&s[..8]);
            expected.input_len = 0;
            expected.output_len = 8;
            *next_tr == expected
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
            if w.inst.sub_op != 0 || (w.inst.flags & !3u8) != 0 {
                return false;
            }
            let absorb_len = w.inst.aux as usize;
            if absorb_len == 0 || absorb_len > 16 {
                return false;
            }
            let reset_before = (w.inst.flags & 1) != 0;
            let write_digest_to_u = (w.inst.flags & 2) != 0;
            let addr_lo = w.inst.imm0;
            let addr_hi = w.inst.imm1;
            if addr_lo as usize >= MEM_SLOTS_V2
                || (absorb_len > 8 && addr_hi as usize >= MEM_SLOTS_V2)
            {
                return false;
            }
            if w.next.pc != w.inst.next_pc
                || w.next.mem_root != w.prev.mem_root
                || w.next.tr_hash != w.prev.tr_hash
                || w.next.proof_cursor != w.prev.proof_cursor
                || w.next.acc_ok != w.prev.acc_ok
                || w.next.halted
            {
                return false;
            }
            if hash_leaf24_v2(prev_leaf24) != w.prev.leaf24_hash
                || hash_leaf24_v2(next_leaf24) != w.next.leaf24_hash
                || prev_regs.hash() != w.prev.regs_hash
                || next_regs.hash() != w.next.regs_hash
            {
                return false;
            }
            if prev_leaf24.iter().any(|&v| v >= P) {
                return false;
            }
            if !verify_indexed_sha256_path::<MEM_DEPTH_V2>(
                hash_mem_slot(addr_lo, slot_lo),
                addr_lo,
                path_lo,
                w.prev.mem_root,
            ) {
                return false;
            }
            if absorb_len > 8
                && !verify_indexed_sha256_path::<MEM_DEPTH_V2>(
                    hash_mem_slot(addr_hi, slot_hi),
                    addr_hi,
                    path_hi,
                    w.prev.mem_root,
                )
            {
                return false;
            }
            let mut s = if reset_before {
                [0u32; 24]
            } else {
                *prev_leaf24
            };
            for i in 0..absorb_len {
                let word = if i < 8 { slot_lo[i] } else { slot_hi[i - 8] };
                if word >= P {
                    return false;
                }
                s[i] = word;
            }
            poseidon2_permute_24(&mut s);
            if s != *next_leaf24 {
                return false;
            }
            let mut exp_regs = prev_regs.clone();
            if write_digest_to_u {
                exp_regs.u.copy_from_slice(&s[..8]);
            }
            *next_regs == exp_regs
        }
        (
            StepKind::QuinticArith,
            StepPayloadV2::QuinticArith {
                prev_regs,
                next_regs,
            },
        ) => {
            if w.inst.flags != 0 || w.inst.aux != 0 {
                return false;
            }
            if w.next.pc != w.inst.next_pc
                || w.next.mem_root != w.prev.mem_root
                || w.next.tr_hash != w.prev.tr_hash
                || w.next.leaf24_hash != w.prev.leaf24_hash
                || w.next.proof_cursor != w.prev.proof_cursor
                || w.next.halted
            {
                return false;
            }
            if prev_regs.hash() != w.prev.regs_hash || next_regs.hash() != w.next.regs_hash {
                return false;
            }
            for qv in &prev_regs.q {
                if qv.iter().any(|&v| v >= P) {
                    return false;
                }
            }
            let mut exp_regs = prev_regs.clone();
            let mut exp_ok = w.prev.acc_ok;
            match w.inst.sub_op {
                QA_ADD => exp_regs.q[0] = q_add(&prev_regs.q[0], &prev_regs.q[1]),
                QA_SUB => exp_regs.q[0] = q_sub(&prev_regs.q[0], &prev_regs.q[1]),
                QA_MUL => exp_regs.q[0] = q_mul(&prev_regs.q[0], &prev_regs.q[1]),
                QA_SQUARE => exp_regs.q[0] = q_square(&prev_regs.q[0]),
                QA_MUL_BASE => {
                    if prev_regs.u[0] >= P {
                        return false;
                    }
                    exp_regs.q[0] = q_mul_base(&prev_regs.q[0], prev_regs.u[0]);
                }
                QA_MUL_X => exp_regs.q[0] = q_mul_x(&prev_regs.q[0]),
                QA_EQ_ASSERT => exp_ok = exp_ok && (prev_regs.q[0] == prev_regs.q[1]),
                QA_SPARTAN_CUBIC => {
                    if prev_regs.u[..5].iter().any(|&v| v >= P) {
                        return false;
                    }
                    let r_ext: QVal = prev_regs.u[..5].try_into().unwrap();
                    exp_regs.q[0] = spartan_sumcheck_step(
                        &prev_regs.q[0],
                        &[prev_regs.q[1], prev_regs.q[2], prev_regs.q[3]],
                        &r_ext,
                    );
                }
                QA_SPARTAN_QUAD => {
                    exp_regs.q[0] = spartan_sumcheck_step(
                        &prev_regs.q[0],
                        &[prev_regs.q[1], prev_regs.q[2]],
                        &prev_regs.q[3],
                    );
                }
                QA_WHIR_QUAD => {
                    exp_regs.q[0] = whir_sumcheck_step(
                        &prev_regs.q[0],
                        &prev_regs.q[1],
                        &prev_regs.q[2],
                        &prev_regs.q[3],
                    );
                }
                _ => return false,
            }
            *next_regs == exp_regs && w.next.acc_ok == exp_ok
        }
        (
            StepKind::WhirFold,
            StepPayloadV2::WhirFold {
                prev_regs,
                next_regs,
            },
        ) => {
            if w.inst.flags != 0 || w.inst.aux > 24 {
                return false;
            }
            if w.next.pc != w.inst.next_pc
                || w.next.mem_root != w.prev.mem_root
                || w.next.tr_hash != w.prev.tr_hash
                || w.next.leaf24_hash != w.prev.leaf24_hash
                || w.next.proof_cursor != w.prev.proof_cursor
                || w.next.acc_ok != w.prev.acc_ok
                || w.next.halted
            {
                return false;
            }
            if prev_regs.hash() != w.prev.regs_hash || next_regs.hash() != w.next.regs_hash {
                return false;
            }
            for qi in 0..3 {
                if prev_regs.q[qi].iter().any(|&v| v >= P) {
                    return false;
                }
            }
            if prev_regs.u[0] >= P || prev_regs.u[1] >= P {
                return false;
            }
            let mut exp_regs = prev_regs.clone();
            match w.inst.sub_op {
                WF_FOLD_QUINTIC => {
                    let diff = q_sub(&prev_regs.q[1], &prev_regs.q[0]);
                    let prod = q_mul(&prev_regs.q[2], &diff);
                    exp_regs.q[0] = q_add(&prev_regs.q[0], &prod);
                }
                WF_FOLD_BASE => {
                    let diff = subp(prev_regs.u[1], prev_regs.u[0]);
                    let mut out = q_mul_base(&prev_regs.q[2], diff);
                    out[0] = addp(out[0], prev_regs.u[0]);
                    exp_regs.q[0] = out;
                }
                WF_POW_BASE => {
                    let bits = w.inst.aux as usize;
                    let mask = if bits == 0 { 0 } else { (1u32 << bits) - 1 };
                    exp_regs.u[0] = powp(prev_regs.u[1], prev_regs.u[2] & mask);
                }
                WF_HORNER_BASE => {
                    let prod = q_mul_base(&prev_regs.q[0], prev_regs.u[0]);
                    exp_regs.q[0] = q_add(&prod, &prev_regs.q[1]);
                }
                _ => return false,
            }
            *next_regs == exp_regs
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
            if w.inst.sub_op != 0 || (w.inst.flags & !7u8) != 0 || (w.inst.aux & 0x88) != 0 {
                return false;
            }
            if w.next.pc != w.inst.next_pc
                || w.next.mem_root != w.prev.mem_root
                || w.next.tr_hash != w.prev.tr_hash
                || w.next.leaf24_hash != w.prev.leaf24_hash
                || w.next.proof_cursor != w.prev.proof_cursor
                || w.next.acc_ok != w.prev.acc_ok
                || w.next.halted
            {
                return false;
            }
            if prev_regs.hash() != w.prev.regs_hash || next_regs.hash() != w.next.regs_hash {
                return false;
            }
            let use_reg_addr = (w.inst.flags & 1) != 0;
            let use_reg_dir = (w.inst.flags & 2) != 0;
            let mem_addr = if use_reg_addr {
                prev_regs.r[(w.inst.aux & 7) as usize]
            } else {
                w.inst.imm0
            };
            if mem_addr as usize >= MEM_SLOTS_V2 {
                return false;
            }
            let is_right_child = if use_reg_dir {
                (prev_regs.r[((w.inst.aux >> 4) & 7) as usize] & 1) != 0
            } else {
                (w.inst.flags & 4) != 0
            };
            if prev_regs.u.iter().any(|&v| v >= P) || sibling_digest.iter().any(|&v| v >= P) {
                return false;
            }
            let leaf = hash_mem_slot(mem_addr, sibling_digest);
            if !verify_indexed_sha256_path::<MEM_DEPTH_V2>(leaf, mem_addr, mem_path, w.prev.mem_root)
            {
                return false;
            }
            let (left, right) = if is_right_child {
                (*sibling_digest, prev_regs.u)
            } else {
                (prev_regs.u, *sibling_digest)
            };
            let parent = poseidon2_compress_16(&left, &right);
            let mut exp_regs = prev_regs.clone();
            exp_regs.u = parent;
            *next_regs == exp_regs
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
            if w.next.leaf24_hash != w.prev.leaf24_hash {
                return false;
            }
            if prev_regs.hash() != w.prev.regs_hash
                || next_regs.hash() != w.next.regs_hash
                || hash_tr_v2(prev_tr) != w.prev.tr_hash
                || hash_tr_v2(next_tr) != w.next.tr_hash
            {
                return false;
            }
            let sub = w.inst.sub_op;
            if sub != MTV2_BRANCH && w.next.pc != w.inst.next_pc {
                return false;
            }
            if sub != MTV2_HALT && w.next.halted {
                return false;
            }

            match sub {
                MTV2_PROOF_READ_WORD => {
                    if w.inst.flags != 0 || w.inst.aux != 0 {
                        return false;
                    }
                    let mut exp_regs = prev_regs.clone();
                    let (exp_cursor, exp_ok) = if w.prev.proof_cursor < w.prev.proof_len {
                        let cur = w.prev.proof_cursor;
                        let chunk_idx = cur >> 3;
                        let off = (cur & 7) as usize;
                        let leaf = hash_proof_chunk(chunk_idx, proof_chunk);
                        if !verify_indexed_sha256_path::<PROOF_TAPE_DEPTH_V2>(
                            leaf,
                            chunk_idx,
                            proof_path,
                            w.prev.proof_tape_root,
                        ) {
                            return false;
                        }
                        let word = proof_chunk[off];
                        let canon = word < P;
                        exp_regs.u[0] = if canon { word } else { 0 };
                        (cur + 1, w.prev.acc_ok && canon)
                    } else {
                        exp_regs.u[0] = 0;
                        (w.prev.proof_cursor, false)
                    };
                    *next_regs == exp_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == exp_cursor
                        && w.next.acc_ok == exp_ok
                }
                MTV2_PROOF_READ_AT => {
                    if (w.inst.flags & !1u8) != 0 {
                        return false;
                    }
                    let use_idx = (w.inst.flags & 1) != 0;
                    let addr_u64 = if use_idx {
                        if (w.inst.aux & !7u8) != 0 {
                            return false;
                        }
                        (w.inst.imm0 as u64) + (prev_regs.r[(w.inst.aux & 7) as usize] as u64)
                    } else {
                        if w.inst.aux != 0 {
                            return false;
                        }
                        w.inst.imm0 as u64
                    };
                    let mut exp_regs = prev_regs.clone();
                    let exp_ok = if addr_u64 < w.prev.proof_len as u64 {
                        let addr = addr_u64 as u32;
                        let chunk_idx = addr >> 3;
                        let off = (addr & 7) as usize;
                        let leaf = hash_proof_chunk(chunk_idx, proof_chunk);
                        if !verify_indexed_sha256_path::<PROOF_TAPE_DEPTH_V2>(
                            leaf,
                            chunk_idx,
                            proof_path,
                            w.prev.proof_tape_root,
                        ) {
                            return false;
                        }
                        let word = proof_chunk[off];
                        let canon = word < P;
                        exp_regs.u[0] = if canon { word } else { 0 };
                        w.prev.acc_ok && canon
                    } else {
                        exp_regs.u[0] = 0;
                        false
                    };
                    *next_regs == exp_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == exp_ok
                }
                MTV2_MEM_LOAD => {
                    let Some(mem_addr) = resolve_mem_addr_v2(&w.inst, prev_regs) else {
                        return false;
                    };
                    let leaf = hash_mem_slot(mem_addr, mem_old_slot);
                    if !verify_indexed_sha256_path::<MEM_DEPTH_V2>(
                        leaf,
                        mem_addr,
                        mem_path,
                        w.prev.mem_root,
                    ) {
                        return false;
                    }
                    let mut exp_regs = prev_regs.clone();
                    exp_regs.u = *mem_old_slot;
                    *next_regs == exp_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == w.prev.acc_ok
                }
                MTV2_MEM_STORE => {
                    let Some(mem_addr) = resolve_mem_addr_v2(&w.inst, prev_regs) else {
                        return false;
                    };
                    let old_leaf = hash_mem_slot(mem_addr, mem_old_slot);
                    if !verify_indexed_sha256_path::<MEM_DEPTH_V2>(
                        old_leaf,
                        mem_addr,
                        mem_path,
                        w.prev.mem_root,
                    ) {
                        return false;
                    }
                    let new_leaf = hash_mem_slot(mem_addr, &prev_regs.u);
                    if !verify_indexed_sha256_path::<MEM_DEPTH_V2>(
                        new_leaf,
                        mem_addr,
                        mem_path,
                        w.next.mem_root,
                    ) {
                        return false;
                    }
                    *next_regs == *prev_regs
                        && *next_tr == *prev_tr
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == w.prev.acc_ok
                }
                MTV2_TR_OBSERVE_U0 => {
                    if w.inst.flags != 0 || w.inst.aux != 0 {
                        return false;
                    }
                    if prev_tr.input_len >= 8 || prev_tr.output_len > 8 || prev_regs.u[0] >= P {
                        return false;
                    }
                    let mut exp_tr = prev_tr.clone();
                    exp_tr.output_len = 0;
                    exp_tr.output_buf = [0; 8];
                    exp_tr.input_buf[prev_tr.input_len as usize] = prev_regs.u[0];
                    exp_tr.input_len += 1;
                    *next_regs == *prev_regs
                        && *next_tr == exp_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == w.prev.acc_ok
                }
                MTV2_TR_SQUEEZE_U0 => {
                    if w.inst.flags != 0 || w.inst.aux != 0 {
                        return false;
                    }
                    if prev_tr.input_len != 0
                        || prev_tr.output_len == 0
                        || prev_tr.output_len > 8
                    {
                        return false;
                    }
                    let mut exp_tr = prev_tr.clone();
                    exp_tr.output_len -= 1;
                    let popped = exp_tr.output_buf[exp_tr.output_len as usize];
                    if popped >= P {
                        return false;
                    }
                    exp_tr.output_buf[exp_tr.output_len as usize] = 0;
                    let mut exp_regs = prev_regs.clone();
                    exp_regs.u[0] = popped;
                    *next_regs == exp_regs
                        && *next_tr == exp_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == w.prev.acc_ok
                }
                MTV2_TR_POW_CHECK => {
                    if w.inst.flags != 0 || w.inst.aux != 0 || w.inst.imm0 > 30 {
                        return false;
                    }
                    let bits = w.inst.imm0 as usize;
                    let mask = if bits == 0 { 0 } else { (1u32 << bits) - 1 };
                    let pow_ok = (prev_regs.u[0] & mask) == 0;
                    *next_regs == *prev_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == (w.prev.acc_ok && pow_ok)
                }
                MTV2_ASSERT_U0_EQ_IMM => {
                    if w.inst.flags != 0 || w.inst.aux != 0 {
                        return false;
                    }
                    let eq = prev_regs.u[0] == w.inst.imm0;
                    *next_regs == *prev_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == (w.prev.acc_ok && eq)
                }
                MTV2_ASSERT_U_EQ_MEM => {
                    let Some(mem_addr) = resolve_mem_addr_v2(&w.inst, prev_regs) else {
                        return false;
                    };
                    if w.inst.imm1 == 0 || w.inst.imm1 > 8 {
                        return false;
                    }
                    let leaf = hash_mem_slot(mem_addr, mem_old_slot);
                    if !verify_indexed_sha256_path::<MEM_DEPTH_V2>(
                        leaf,
                        mem_addr,
                        mem_path,
                        w.prev.mem_root,
                    ) {
                        return false;
                    }
                    let count = w.inst.imm1 as usize;
                    let eq = prev_regs.u[..count] == mem_old_slot[..count];
                    *next_regs == *prev_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == (w.prev.acc_ok && eq)
                }
                MTV2_HALT => {
                    if w.inst.flags != 0 || w.inst.aux != 0 {
                        return false;
                    }
                    let len_ok = w.prev.proof_cursor == w.prev.proof_len;
                    *next_regs == *prev_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == (w.prev.acc_ok && len_ok)
                        && w.next.halted
                }
                MTV2_SET_CONST_U0 => {
                    if w.inst.flags != 0 || w.inst.aux != 0 || w.inst.imm0 >= P {
                        return false;
                    }
                    let mut exp_regs = prev_regs.clone();
                    exp_regs.u[0] = w.inst.imm0;
                    *next_regs == exp_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == w.prev.acc_ok
                }
                MTV2_REG_ROUTE => {
                    if w.inst.flags != 0 || w.inst.aux != 0 {
                        return false;
                    }
                    if (w.inst.imm0 & 0xFFF0_F000) != 0 {
                        return false;
                    }
                    let mode = (w.inst.imm0 & 0xFF) as u8;
                    let a = ((w.inst.imm0 >> 8) & 0xF) as usize;
                    let b = ((w.inst.imm0 >> 16) & 0xF) as usize;
                    let mut exp_regs = prev_regs.clone();
                    match mode {
                        RR_U_TO_U if a < 8 && b < 8 => exp_regs.u[a] = prev_regs.u[b],
                        RR_U0_TO_Q_COORD if a < 4 && b < 5 => {
                            if prev_regs.u[0] >= P {
                                return false;
                            }
                            exp_regs.q[a][b] = prev_regs.u[0];
                        }
                        RR_Q_COORD_TO_U0 if a < 4 && b < 5 => exp_regs.u[0] = prev_regs.q[a][b],
                        RR_Q_TO_Q if a < 4 && b < 4 => exp_regs.q[a] = prev_regs.q[b],
                        RR_U_TO_Q if a < 4 && b == 0 => {
                            if prev_regs.u[..5].iter().any(|&v| v >= P) {
                                return false;
                            }
                            exp_regs.q[a].copy_from_slice(&prev_regs.u[..5]);
                        }
                        RR_Q_TO_U if a < 4 && b == 0 => {
                            exp_regs.u = [0; 8];
                            exp_regs.u[..5].copy_from_slice(&prev_regs.q[a]);
                        }
                        RR_CONST_TO_Q if a < 4 && b == 0 => {
                            if w.inst.imm1 >= P {
                                return false;
                            }
                            exp_regs.q[a] = [w.inst.imm1, 0, 0, 0, 0];
                        }
                        RR_ZERO_U if a == 0 && b == 0 => exp_regs.u = [0; 8],
                        RR_U_TO_R if a < 8 && b < 8 => exp_regs.r[a] = prev_regs.u[b],
                        RR_R_TO_U if a < 8 && b < 8 => exp_regs.u[a] = prev_regs.r[b],
                        _ => return false,
                    }
                    *next_regs == exp_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == w.prev.acc_ok
                }
                MTV2_TR_SLOT_IO => {
                    if w.inst.flags != 0 || w.inst.aux != 0 || (w.inst.imm0 & !0x1Fu32) != 0 {
                        return false;
                    }
                    let part = (w.inst.imm0 & 0xF) as u8;
                    let load_from_u = ((w.inst.imm0 >> 4) & 1) == 1;
                    let mut exp_regs = prev_regs.clone();
                    let mut exp_tr = prev_tr.clone();
                    match (part, load_from_u) {
                        (0, false) => exp_regs.u.copy_from_slice(&prev_tr.sponge[0..8]),
                        (1, false) => exp_regs.u.copy_from_slice(&prev_tr.sponge[8..16]),
                        (2, false) => exp_regs.u.copy_from_slice(&prev_tr.input_buf),
                        (3, false) => exp_regs.u.copy_from_slice(&prev_tr.output_buf),
                        (4, false) => {
                            if prev_tr.input_len > 8 || prev_tr.output_len > 8 {
                                return false;
                            }
                            exp_regs.u = [
                                prev_tr.input_len as u32,
                                prev_tr.output_len as u32,
                                0,
                                0,
                                0,
                                0,
                                0,
                                0,
                            ];
                        }
                        (0, true) => {
                            if prev_regs.u.iter().any(|&v| v >= P) {
                                return false;
                            }
                            exp_tr.sponge[0..8].copy_from_slice(&prev_regs.u);
                        }
                        (1, true) => {
                            if prev_regs.u.iter().any(|&v| v >= P) {
                                return false;
                            }
                            exp_tr.sponge[8..16].copy_from_slice(&prev_regs.u);
                        }
                        (2, true) => {
                            if prev_regs.u.iter().any(|&v| v >= P) {
                                return false;
                            }
                            exp_tr.input_buf.copy_from_slice(&prev_regs.u);
                        }
                        (3, true) => {
                            if prev_regs.u.iter().any(|&v| v >= P) {
                                return false;
                            }
                            exp_tr.output_buf.copy_from_slice(&prev_regs.u);
                        }
                        (4, true) => {
                            if prev_regs.u[0] > 8 || prev_regs.u[1] > 8 {
                                return false;
                            }
                            exp_tr.input_len = prev_regs.u[0] as u8;
                            exp_tr.output_len = prev_regs.u[1] as u8;
                        }
                        _ => return false,
                    }
                    *next_regs == exp_regs
                        && *next_tr == exp_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == w.prev.acc_ok
                }
                MTV2_R_ALU => {
                    if (w.inst.flags & 0x70) != 0 || (w.inst.aux & 0x88) != 0 {
                        return false;
                    }
                    let op = w.inst.flags & 0x0F;
                    let use_src = (w.inst.flags & ALU_FLAG_USE_SRC) != 0;
                    let dst = (w.inst.aux & 7) as usize;
                    let src = ((w.inst.aux >> 4) & 7) as usize;
                    let lhs = prev_regs.r[dst];
                    let rhs = if use_src {
                        prev_regs.r[src]
                    } else {
                        w.inst.imm0
                    };
                    let (out, ok) = match op {
                        ALU_MOV => (rhs, true),
                        ALU_ADD => {
                            let (v, ov) = lhs.overflowing_add(rhs);
                            (v, !ov)
                        }
                        ALU_SUB => {
                            let (v, uv) = lhs.overflowing_sub(rhs);
                            (v, !uv)
                        }
                        ALU_SHL1 => (lhs << 1, (lhs >> 31) == 0),
                        ALU_SHR1 => (lhs >> 1, true),
                        ALU_AND => (lhs & rhs, true),
                        ALU_XOR => (lhs ^ rhs, true),
                        ALU_SHL3 => (lhs << 3, (lhs >> 29) == 0),
                        _ => return false,
                    };
                    if !ok {
                        return false;
                    }
                    let mut exp_regs = prev_regs.clone();
                    exp_regs.r[dst] = out;
                    *next_regs == exp_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == w.prev.acc_ok
                }
                MTV2_BRANCH => {
                    if (w.inst.flags & 0xE0) != 0 || (w.inst.aux & 0x88) != 0 {
                        return false;
                    }
                    let op = w.inst.flags & 0x0F;
                    let use_rb = (w.inst.flags & BR_FLAG_USE_RB) != 0;
                    let ra = (w.inst.aux & 7) as usize;
                    let rb = ((w.inst.aux >> 4) & 7) as usize;
                    let lhs = prev_regs.r[ra];
                    let rhs = if use_rb {
                        prev_regs.r[rb]
                    } else {
                        w.inst.imm0
                    };
                    let (taken, step_ok) = match op {
                        BR_EQ => (lhs == rhs, true),
                        BR_NE => (lhs != rhs, true),
                        BR_LT => (lhs < rhs, true),
                        BR_GE => (lhs >= rhs, true),
                        BR_TR_INPUT_FULL => {
                            if prev_tr.input_len > 8 || prev_tr.output_len > 8 {
                                return false;
                            }
                            (prev_tr.input_len == 8, true)
                        }
                        BR_TR_NEED_DUPLEX => {
                            if prev_tr.input_len > 8 || prev_tr.output_len > 8 {
                                return false;
                            }
                            (prev_tr.input_len != 0 || prev_tr.output_len == 0, true)
                        }
                        BR_ASSERT_EQ => (false, lhs == rhs),
                        BR_ASSERT_LE => (false, lhs <= rhs),
                        BR_ASSERT_FALSE => (false, false),
                        _ => return false,
                    };
                    let exp_pc = if taken {
                        w.inst.branch_pc
                    } else {
                        w.inst.next_pc
                    };
                    w.next.pc == exp_pc
                        && *next_regs == *prev_regs
                        && *next_tr == *prev_tr
                        && w.next.mem_root == w.prev.mem_root
                        && w.next.proof_cursor == w.prev.proof_cursor
                        && w.next.acc_ok == (w.prev.acc_ok && step_ok)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Trace-VM V2 Execution Engine (Interprets Pinned `ProgramImageV2` Directly!)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum CapturePolicyV2 {
    None,
    SingleStep(u32),
    FirstOfEachKind,
    /// Capture the first executed witness of EVERY distinct `(kind, sub_op, variant)` signature!
    FirstOfEachOpcodeSignature,
    CaptureSteps(BTreeSet<u32>),
    VerifyAllNative,
}

/// Canonical opcode signature key `(kind, sub_op, variant)` for exhaustive operation-class coverage.
pub fn instruction_op_signature_v2(inst: &InstructionV2) -> (u8, u8, u8) {
    let variant = match (inst.kind, inst.sub_op) {
        (1, _) => inst.flags & 0x03, // Poseidon2W24: reset_before | write_digest_to_u
        (4, _) => inst.flags & 0x07, // MerkleOpening: reg_addr | reg_dir | static_dir
        (5, MTV2_REG_ROUTE) => (inst.imm0 & 0xFF) as u8, // RR_* mode
        (5, MTV2_TR_SLOT_IO) => (inst.imm0 & 0x1F) as u8, // part | load_from_u
        (5, MTV2_R_ALU) => inst.flags & 0x8F, // alu_op | use_src
        (5, MTV2_BRANCH) => inst.flags & 0x1F, // br_op | use_rb
        (5, MTV2_MEM_LOAD | MTV2_MEM_STORE | MTV2_PROOF_READ_AT | MTV2_ASSERT_U_EQ_MEM) => {
            inst.flags & 0x01
        }
        _ => 0,
    };
    (inst.kind, inst.sub_op, variant)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TraceExecutionSummaryV2 {
    pub accepted: bool,
    pub halted: bool,
    pub acc_ok: bool,
    pub total_steps: usize,
    pub final_pc: u32,
    pub final_proof_cursor: u32,
    pub expected_proof_len: u32,
    pub program_id: [u8; 32],
    pub code_root: [u8; 32],
    pub initial_state_hash: [u8; 32],
    pub final_state_hash: [u8; 32],
    pub proof_tape_root: [u8; 32],
    pub statement_vk_root: [u8; 32],
    pub checkpoint_merkle_root: [u8; 32],
    pub step_counts: [u64; 6],
    pub native_self_check_failures: u64,
}

pub struct TraceRunV2 {
    pub summary: TraceExecutionSummaryV2,
    pub initial_header: VmHeaderV2,
    pub final_header: VmHeaderV2,
    pub checkpoint_hashes: Vec<[u8; 32]>,
    pub step_kinds: Vec<StepKind>,
    pub captured_witnesses: Vec<StepWitnessV2>,
}

/// Explicit window-only result. Checkpoint index zero corresponds to
/// window_start, rather than the initial state. The summary binds the full
/// executed trace and its transition count.
pub struct WindowTraceRunV2 {
    pub summary: TraceExecutionSummaryV2,
    pub initial_header: VmHeaderV2,
    pub final_header: VmHeaderV2,
    pub window_start: u32,
    pub window_checkpoints: Vec<[u8; 32]>,
    pub captured_witnesses: Vec<StepWitnessV2>,
}

/// Full execution with bounded retention of an inclusive checkpoint window.
/// All transitions still execute and every checkpoint enters the full root.
pub fn execute_program_v2_window(
    program: &ProgramImageV2,
    public_inputs: &[u32],
    tape: &ProofTapeTree,
    start: u32,
    end: u32,
) -> Result<WindowTraceRunV2, String> {
    if end <= start || end - start > 4096 || end > program.descriptor.max_steps {
        return Err("invalid bounded checkpoint window".into());
    }
    let run = execute_program_v2_inner(
        program, public_inputs, tape, CapturePolicyV2::CaptureSteps((start..end).collect()),
        |_, _, _, _| Ok(()), Some((start, end)),
    )?;
    if run.checkpoint_hashes.len() != (end - start + 1) as usize ||
        run.captured_witnesses.len() != (end - start) as usize {
        return Err("checkpoint window extends past execution".into());
    }
    Ok(WindowTraceRunV2 {
        summary: run.summary, initial_header: run.initial_header, final_header: run.final_header,
        window_start: start, window_checkpoints: run.checkpoint_hashes,
        captured_witnesses: run.captured_witnesses,
    })
}

/// Execute ANY pinned `ProgramImageV2` deterministically from `pc = 0` until `MTV2_HALT`
/// (or `max_steps`). Every state change occurs strictly via authenticated bytecode instructions!
pub fn execute_program_v2(
    program: &ProgramImageV2,
    public_inputs: &[u32],
    tape: &ProofTapeTree,
    policy: CapturePolicyV2,
) -> Result<TraceRunV2, String> {
    execute_program_v2_with_observer(program, public_inputs, tape, policy, |_, _, _, _| Ok(()))
}

/// Research instrumentation: observe the authenticated instruction and immutable
/// pre-state before each native microstep. The callback cannot change VM state.
/// The normal executor delegates to this with a no-op observer; all transition,
/// commitment, acceptance and capture logic below is shared.
pub fn execute_program_v2_with_observer<F>(
    program: &ProgramImageV2,
    public_inputs: &[u32],
    tape: &ProofTapeTree,
    policy: CapturePolicyV2,
    observe: F,
) -> Result<TraceRunV2, String>
where
    F: FnMut(&InstructionV2, &VmHeaderV2, &VmRegsV2, &AuthenticatedMemoryV2)
        -> Result<(), String>,
{
    execute_program_v2_inner(program, public_inputs, tape, policy, observe, None)
}

// The partial-retention TraceRunV2 is private to the shared executor; only
// the explicit WindowTraceRunV2 wrapper exposes window-indexed checkpoints.
fn execute_program_v2_inner<F>(
    program: &ProgramImageV2,
    public_inputs: &[u32],
    tape: &ProofTapeTree,
    policy: CapturePolicyV2,
    mut observe: F,
    window: Option<(u32, u32)>,
) -> Result<TraceRunV2, String>
where
    F: FnMut(&InstructionV2, &VmHeaderV2, &VmRegsV2, &AuthenticatedMemoryV2)
        -> Result<(), String>,
{
    let proof_len = tape.total_words as u32;
    let raw_word_len = tape.raw_word_len;
    let (init_hdr, mut mem) =
        build_initial_header_v2(program, public_inputs, tape.root(), proof_len, raw_word_len)?;

    let mut tr = NativeDuplexState::default();
    let mut leaf24 = [0u32; 24];
    let mut regs = VmRegsV2::default();
    let mut tr_hash = init_hdr.tr_hash;
    let mut leaf24_hash = init_hdr.leaf24_hash;
    let mut regs_hash = init_hdr.regs_hash;
    let mut step_index = 0u32;
    let mut pc = init_hdr.pc;
    let mut proof_cursor = 0u32;
    let mut acc_ok = init_hdr.acc_ok;
    let mut halted = false;

    let mut checkpoint_hashes = Vec::with_capacity(
        window.map_or(65_536, |(a, b)| (b - a + 1) as usize));
    let mut step_kinds = Vec::with_capacity(if window.is_none() { 65_536 } else { 0 });
    let mut frontier = window.map(|_| CheckpointMerkleFrontier::default());
    let mut step_counts = [0u64; 6];
    let mut seen_kinds = [false; 6];
    let mut seen_op_sigs: BTreeSet<(u8, u8, u8)> = BTreeSet::new();
    let mut captured_witnesses = Vec::new();
    let mut native_self_check_failures = 0u64;

    let init_hash = init_hdr.state_hash();
    if let Some(f) = frontier.as_mut() { f.push(init_hash); }
    if window.is_none_or(|(a, _)| a == 0) { checkpoint_hashes.push(init_hash); }
    let mut prev_hdr = init_hdr.clone();
    let mut prev_hash = init_hash;

    while !halted && step_index < program.descriptor.max_steps {
        let inst = program.rom.fetch(pc as usize);
        let kind = match inst.kind {
            0 => StepKind::Poseidon2W16,
            1 => StepKind::Poseidon2W24,
            2 => StepKind::QuinticArith,
            3 => StepKind::WhirFold,
            4 => StepKind::MerkleOpening,
            5 => StepKind::MemAndTranscript,
            other => {
                return Err(format!(
                    "invalid instruction kind {other} at pc={pc}, step={step_index}"
                ));
            }
        };
        observe(&inst, &prev_hdr, &regs, &mem)?;
        let op_sig = instruction_op_signature_v2(&inst);
        let want = match &policy {
            CapturePolicyV2::None => false,
            CapturePolicyV2::SingleStep(target) => step_index == *target,
            CapturePolicyV2::FirstOfEachKind => !seen_kinds[kind as usize],
            CapturePolicyV2::FirstOfEachOpcodeSignature => !seen_op_sigs.contains(&op_sig),
            CapturePolicyV2::CaptureSteps(set) => set.contains(&step_index),
            CapturePolicyV2::VerifyAllNative => true,
        };

        let mut next_pc = inst.next_pc;
        let payload = match kind {
            StepKind::Poseidon2W16 => {
                let prev_tr = if want { Some(tr.clone()) } else { None };
                let n = tr.input_len as usize;
                if n != 0 {
                    for i in 0..n {
                        tr.sponge[i] = tr.input_buf[i];
                    }
                    for i in n..8 {
                        tr.sponge[i] = 0;
                    }
                    tr.sponge[8] = addp(tr.sponge[8], n as u32);
                }
                poseidon2_permute_16(&mut tr.sponge);
                tr.input_buf = [0; 8];
                tr.input_len = 0;
                tr.output_buf.copy_from_slice(&tr.sponge[..8]);
                tr.output_len = 8;
                tr_hash = hash_tr_v2(&tr);
                prev_tr.map(|pt| StepPayloadV2::Poseidon2W16 {
                    prev_tr: pt,
                    next_tr: tr.clone(),
                })
            }
            StepKind::Poseidon2W24 => {
                let prev_l24 = if want { Some(leaf24) } else { None };
                let prev_r = if want { Some(regs.clone()) } else { None };
                let absorb_len = inst.aux as usize;
                let reset_before = (inst.flags & 1) != 0;
                let write_digest_to_u = (inst.flags & 2) != 0;
                let addr_lo = inst.imm0 as usize;
                let addr_hi = inst.imm1 as usize;
                let slot_lo = mem.read(addr_lo);
                let slot_hi = if absorb_len > 8 {
                    mem.read(addr_hi)
                } else {
                    [0u32; 8]
                };
                if reset_before {
                    leaf24 = [0; 24];
                }
                for i in 0..absorb_len {
                    leaf24[i] = if i < 8 { slot_lo[i] } else { slot_hi[i - 8] };
                }
                poseidon2_permute_24(&mut leaf24);
                leaf24_hash = hash_leaf24_v2(&leaf24);
                if write_digest_to_u {
                    regs.u.copy_from_slice(&leaf24[..8]);
                    regs_hash = regs.hash();
                }
                prev_l24.map(|pl| StepPayloadV2::Poseidon2W24 {
                    prev_leaf24: pl,
                    next_leaf24: leaf24,
                    slot_lo,
                    slot_hi,
                    path_lo: mem.merkle_path(addr_lo),
                    path_hi: if absorb_len > 8 {
                        mem.merkle_path(addr_hi)
                    } else {
                        [[0; 32]; MEM_DEPTH_V2]
                    },
                    prev_regs: prev_r.unwrap(),
                    next_regs: regs.clone(),
                })
            }
            StepKind::QuinticArith => {
                let prev_r = if want { Some(regs.clone()) } else { None };
                match inst.sub_op {
                    QA_ADD => regs.q[0] = q_add(&regs.q[0], &regs.q[1]),
                    QA_SUB => regs.q[0] = q_sub(&regs.q[0], &regs.q[1]),
                    QA_MUL => regs.q[0] = q_mul(&regs.q[0], &regs.q[1]),
                    QA_SQUARE => regs.q[0] = q_square(&regs.q[0]),
                    QA_MUL_BASE => regs.q[0] = q_mul_base(&regs.q[0], regs.u[0]),
                    QA_MUL_X => regs.q[0] = q_mul_x(&regs.q[0]),
                    QA_EQ_ASSERT => acc_ok = acc_ok && (regs.q[0] == regs.q[1]),
                    QA_SPARTAN_CUBIC => {
                        let r_ext: QVal = regs.u[..5].try_into().unwrap();
                        regs.q[0] = spartan_sumcheck_step(
                            &regs.q[0],
                            &[regs.q[1], regs.q[2], regs.q[3]],
                            &r_ext,
                        );
                    }
                    QA_SPARTAN_QUAD => {
                        regs.q[0] = spartan_sumcheck_step(
                            &regs.q[0],
                            &[regs.q[1], regs.q[2]],
                            &regs.q[3],
                        );
                    }
                    QA_WHIR_QUAD => {
                        regs.q[0] =
                            whir_sumcheck_step(&regs.q[0], &regs.q[1], &regs.q[2], &regs.q[3]);
                    }
                    other => return Err(format!("invalid QA sub_op {other} at pc={pc}")),
                }
                regs_hash = regs.hash();
                prev_r.map(|pr| StepPayloadV2::QuinticArith {
                    prev_regs: pr,
                    next_regs: regs.clone(),
                })
            }
            StepKind::WhirFold => {
                let prev_r = if want { Some(regs.clone()) } else { None };
                match inst.sub_op {
                    WF_FOLD_QUINTIC => {
                        let diff = q_sub(&regs.q[1], &regs.q[0]);
                        let prod = q_mul(&regs.q[2], &diff);
                        regs.q[0] = q_add(&regs.q[0], &prod);
                    }
                    WF_FOLD_BASE => {
                        let diff = subp(regs.u[1], regs.u[0]);
                        let mut out = q_mul_base(&regs.q[2], diff);
                        out[0] = addp(out[0], regs.u[0]);
                        regs.q[0] = out;
                    }
                    WF_POW_BASE => {
                        let bits = inst.aux as usize;
                        let mask = if bits == 0 { 0 } else { (1u32 << bits) - 1 };
                        regs.u[0] = powp(regs.u[1], regs.u[2] & mask);
                    }
                    WF_HORNER_BASE => {
                        let prod = q_mul_base(&regs.q[0], regs.u[0]);
                        regs.q[0] = q_add(&prod, &regs.q[1]);
                    }
                    other => return Err(format!("invalid WF sub_op {other} at pc={pc}")),
                }
                regs_hash = regs.hash();
                prev_r.map(|pr| StepPayloadV2::WhirFold {
                    prev_regs: pr,
                    next_regs: regs.clone(),
                })
            }
            StepKind::MerkleOpening => {
                let prev_r = if want { Some(regs.clone()) } else { None };
                let use_reg_addr = (inst.flags & 1) != 0;
                let use_reg_dir = (inst.flags & 2) != 0;
                let mem_addr = if use_reg_addr {
                    regs.r[(inst.aux & 7) as usize] as usize
                } else {
                    inst.imm0 as usize
                };
                if mem_addr >= MEM_SLOTS_V2 {
                    return Err(format!("MerkleOpening mem_addr {mem_addr} OOB at pc={pc}"));
                }
                let is_right = if use_reg_dir {
                    (regs.r[((inst.aux >> 4) & 7) as usize] & 1) != 0
                } else {
                    (inst.flags & 4) != 0
                };
                let sib = mem.read(mem_addr);
                let mem_path = if want {
                    mem.merkle_path(mem_addr)
                } else {
                    [[0; 32]; MEM_DEPTH_V2]
                };
                let (left, right) = if is_right { (sib, regs.u) } else { (regs.u, sib) };
                regs.u = poseidon2_compress_16(&left, &right);
                regs_hash = regs.hash();
                prev_r.map(|pr| StepPayloadV2::MerkleOpening {
                    prev_regs: pr,
                    next_regs: regs.clone(),
                    sibling_digest: sib,
                    mem_path,
                })
            }
            StepKind::MemAndTranscript => {
                let prev_r = if want { Some(regs.clone()) } else { None };
                let prev_t = if want { Some(tr.clone()) } else { None };
                let mut mem_old_slot = [0u32; 8];
                let mut mem_path = [[0u8; 32]; MEM_DEPTH_V2];
                let mut proof_chunk = [0u32; 8];
                let mut proof_path = [[0u8; 32]; PROOF_TAPE_DEPTH_V2];

                match inst.sub_op {
                    MTV2_PROOF_READ_WORD => {
                        if proof_cursor < proof_len {
                            let cur = proof_cursor as usize;
                            let chunk_idx = cur >> 3;
                            let off = cur & 7;
                            let chunk = tape.chunk(chunk_idx);
                            let word = chunk[off];
                            let canon = word < P;
                            regs.u[0] = if canon { word } else { 0 };
                            acc_ok = acc_ok && canon;
                            proof_cursor += 1;
                            if want {
                                proof_chunk = chunk;
                                proof_path = tape.merkle_path(chunk_idx);
                            }
                        } else {
                            regs.u[0] = 0;
                            acc_ok = false;
                        }
                        regs_hash = regs.hash();
                    }
                    MTV2_PROOF_READ_AT => {
                        let use_idx = (inst.flags & 1) != 0;
                        let addr_u64 = if use_idx {
                            (inst.imm0 as u64) + (regs.r[(inst.aux & 7) as usize] as u64)
                        } else {
                            inst.imm0 as u64
                        };
                        if addr_u64 < proof_len as u64 {
                            let addr = addr_u64 as usize;
                            let chunk_idx = addr >> 3;
                            let off = addr & 7;
                            let chunk = tape.chunk(chunk_idx);
                            let word = chunk[off];
                            let canon = word < P;
                            regs.u[0] = if canon { word } else { 0 };
                            acc_ok = acc_ok && canon;
                            if want {
                                proof_chunk = chunk;
                                proof_path = tape.merkle_path(chunk_idx);
                            }
                        } else {
                            regs.u[0] = 0;
                            acc_ok = false;
                        }
                        regs_hash = regs.hash();
                    }
                    MTV2_MEM_LOAD => {
                        let addr = resolve_mem_addr_v2(&inst, &regs)
                            .ok_or_else(|| format!("MTV2_MEM_LOAD OOB at pc={pc}"))?
                            as usize;
                        let slot = mem.read(addr);
                        if want {
                            mem_old_slot = slot;
                            mem_path = mem.merkle_path(addr);
                        }
                        regs.u = slot;
                        regs_hash = regs.hash();
                    }
                    MTV2_MEM_STORE => {
                        let addr = resolve_mem_addr_v2(&inst, &regs)
                            .ok_or_else(|| format!("MTV2_MEM_STORE OOB at pc={pc}"))?
                            as usize;
                        let (old_s, path) = mem.write(addr, regs.u);
                        if want {
                            mem_old_slot = old_s;
                            mem_path = path;
                        }
                    }
                    MTV2_TR_OBSERVE_U0 => {
                        if tr.input_len >= 8 || regs.u[0] >= P {
                            return Err(format!(
                                "MTV2_TR_OBSERVE_U0 invalid input_len={} u0={} at pc={pc}",
                                tr.input_len, regs.u[0]
                            ));
                        }
                        tr.output_len = 0;
                        tr.output_buf = [0; 8];
                        tr.input_buf[tr.input_len as usize] = regs.u[0];
                        tr.input_len += 1;
                        tr_hash = hash_tr_v2(&tr);
                    }
                    MTV2_TR_SQUEEZE_U0 => {
                        if tr.input_len != 0 || tr.output_len == 0 {
                            return Err(format!(
                                "MTV2_TR_SQUEEZE_U0 invalid len ({},{}) at pc={pc}",
                                tr.input_len, tr.output_len
                            ));
                        }
                        tr.output_len -= 1;
                        let popped = tr.output_buf[tr.output_len as usize];
                        tr.output_buf[tr.output_len as usize] = 0;
                        tr_hash = hash_tr_v2(&tr);
                        regs.u[0] = popped;
                        regs_hash = regs.hash();
                    }
                    MTV2_TR_POW_CHECK => {
                        let bits = inst.imm0 as usize;
                        let mask = if bits == 0 { 0 } else { (1u32 << bits) - 1 };
                        acc_ok = acc_ok && ((regs.u[0] & mask) == 0);
                    }
                    MTV2_ASSERT_U0_EQ_IMM => {
                        acc_ok = acc_ok && (regs.u[0] == inst.imm0);
                    }
                    MTV2_ASSERT_U_EQ_MEM => {
                        let addr = resolve_mem_addr_v2(&inst, &regs)
                            .ok_or_else(|| format!("MTV2_ASSERT_U_EQ_MEM OOB at pc={pc}"))?
                            as usize;
                        let slot = mem.read(addr);
                        if want {
                            mem_old_slot = slot;
                            mem_path = mem.merkle_path(addr);
                        }
                        let count = inst.imm1 as usize;
                        acc_ok = acc_ok && (regs.u[..count] == slot[..count]);
                    }
                    MTV2_HALT => {
                        acc_ok = acc_ok && (proof_cursor == proof_len);
                        halted = true;
                    }
                    MTV2_SET_CONST_U0 => {
                        regs.u[0] = inst.imm0;
                        regs_hash = regs.hash();
                    }
                    MTV2_REG_ROUTE => {
                        let mode = (inst.imm0 & 0xFF) as u8;
                        let a = ((inst.imm0 >> 8) & 0xF) as usize;
                        let b = ((inst.imm0 >> 16) & 0xF) as usize;
                        match mode {
                            RR_U_TO_U => regs.u[a] = regs.u[b],
                            RR_U0_TO_Q_COORD => regs.q[a][b] = regs.u[0],
                            RR_Q_COORD_TO_U0 => regs.u[0] = regs.q[a][b],
                            RR_Q_TO_Q => regs.q[a] = regs.q[b],
                            RR_U_TO_Q => regs.q[a].copy_from_slice(&regs.u[..5]),
                            RR_Q_TO_U => {
                                regs.u = [0; 8];
                                regs.u[..5].copy_from_slice(&regs.q[a]);
                            }
                            RR_CONST_TO_Q => regs.q[a] = [inst.imm1, 0, 0, 0, 0],
                            RR_ZERO_U => regs.u = [0; 8],
                            RR_U_TO_R => regs.r[a] = regs.u[b],
                            RR_R_TO_U => regs.u[a] = regs.r[b],
                            other => return Err(format!("invalid RR mode {other} at pc={pc}")),
                        }
                        regs_hash = regs.hash();
                    }
                    MTV2_TR_SLOT_IO => {
                        let part = (inst.imm0 & 0xF) as u8;
                        let load_from_u = ((inst.imm0 >> 4) & 1) == 1;
                        match (part, load_from_u) {
                            (0, false) => regs.u.copy_from_slice(&tr.sponge[0..8]),
                            (1, false) => regs.u.copy_from_slice(&tr.sponge[8..16]),
                            (2, false) => regs.u.copy_from_slice(&tr.input_buf),
                            (3, false) => regs.u.copy_from_slice(&tr.output_buf),
                            (4, false) => {
                                regs.u = [tr.input_len as u32, tr.output_len as u32, 0, 0, 0, 0, 0, 0];
                            }
                            (0, true) => tr.sponge[0..8].copy_from_slice(&regs.u),
                            (1, true) => tr.sponge[8..16].copy_from_slice(&regs.u),
                            (2, true) => tr.input_buf.copy_from_slice(&regs.u),
                            (3, true) => tr.output_buf.copy_from_slice(&regs.u),
                            (4, true) => {
                                tr.input_len = regs.u[0] as u8;
                                tr.output_len = regs.u[1] as u8;
                            }
                            _ => return Err(format!("invalid TR_SLOT_IO at pc={pc}")),
                        }
                        regs_hash = regs.hash();
                        tr_hash = hash_tr_v2(&tr);
                    }
                    MTV2_R_ALU => {
                        let op = inst.flags & 0x0F;
                        let use_src = (inst.flags & ALU_FLAG_USE_SRC) != 0;
                        let dst = (inst.aux & 7) as usize;
                        let src = ((inst.aux >> 4) & 7) as usize;
                        let lhs = regs.r[dst];
                        let rhs = if use_src { regs.r[src] } else { inst.imm0 };
                        let (out, ok) = match op {
                            ALU_MOV => (rhs, true),
                            ALU_ADD => {
                                let (v, ov) = lhs.overflowing_add(rhs);
                                (v, !ov)
                            }
                            ALU_SUB => {
                                let (v, uv) = lhs.overflowing_sub(rhs);
                                (v, !uv)
                            }
                            ALU_SHL1 => (lhs << 1, (lhs >> 31) == 0),
                            ALU_SHR1 => (lhs >> 1, true),
                            ALU_AND => (lhs & rhs, true),
                            ALU_XOR => (lhs ^ rhs, true),
                            ALU_SHL3 => (lhs << 3, (lhs >> 29) == 0),
                            other => return Err(format!("invalid ALU op {other} at pc={pc}")),
                        };
                        if !ok {
                            return Err(format!("MTV2_R_ALU checked overflow at pc={pc}"));
                        }
                        regs.r[dst] = out;
                        regs_hash = regs.hash();
                    }
                    MTV2_BRANCH => {
                        let op = inst.flags & 0x0F;
                        let use_rb = (inst.flags & BR_FLAG_USE_RB) != 0;
                        let ra = (inst.aux & 7) as usize;
                        let rb = ((inst.aux >> 4) & 7) as usize;
                        let lhs = regs.r[ra];
                        let rhs = if use_rb { regs.r[rb] } else { inst.imm0 };
                        let (taken, step_ok) = match op {
                            BR_EQ => (lhs == rhs, true),
                            BR_NE => (lhs != rhs, true),
                            BR_LT => (lhs < rhs, true),
                            BR_GE => (lhs >= rhs, true),
                            BR_TR_INPUT_FULL => (tr.input_len == 8, true),
                            BR_TR_NEED_DUPLEX => (tr.input_len != 0 || tr.output_len == 0, true),
                            BR_ASSERT_EQ => (false, lhs == rhs),
                            BR_ASSERT_LE => (false, lhs <= rhs),
                            BR_ASSERT_FALSE => (false, false),
                            other => return Err(format!("invalid BR op {other} at pc={pc}")),
                        };
                        if taken {
                            next_pc = inst.branch_pc;
                        }
                        acc_ok = acc_ok && step_ok;
                    }
                    other => return Err(format!("invalid MT sub_op {other} at pc={pc}")),
                }
                prev_r.map(|pr| StepPayloadV2::MemAndTranscript {
                    prev_regs: pr,
                    next_regs: regs.clone(),
                    prev_tr: prev_t.unwrap(),
                    next_tr: tr.clone(),
                    mem_old_slot,
                    mem_path,
                    proof_chunk,
                    proof_path,
                })
            }
        };

        let old_pc = pc;
        step_index += 1;
        pc = next_pc;
        let next_hdr = VmHeaderV2 {
            step_index,
            pc,
            proof_cursor,
            proof_len,
            acc_ok,
            halted,
            program_id: program.program_id,
            code_root: program.descriptor.code_root,
            proof_tape_root: tape.root(),
            statement_vk_root: init_hdr.statement_vk_root,
            mem_root: mem.root(),
            tr_hash,
            leaf24_hash,
            regs_hash,
        };
        let next_hash = next_hdr.state_hash();
        if let Some(f) = frontier.as_mut() { f.push(next_hash); }
        if window.is_none_or(|(a, b)| a <= step_index && step_index <= b) {
            checkpoint_hashes.push(next_hash);
        }
        if window.is_none() { step_kinds.push(kind); }
        step_counts[kind as usize] += 1;

        if let Some(p) = payload {
            let witness = StepWitnessV2 {
                kind,
                prev: prev_hdr,
                next: next_hdr.clone(),
                inst,
                code_path: program.rom.merkle_path(old_pc as usize),
                payload: p,
            };
            let valid = verify_step_v2_native(&prev_hash, &next_hash, &witness);
            match &policy {
                CapturePolicyV2::VerifyAllNative => {
                    if !valid {
                        native_self_check_failures += 1;
                    }
                }
                CapturePolicyV2::FirstOfEachKind => {
                    if !valid {
                        return Err(format!(
                            "V2 self-check failed at step {} pc {} kind {:?}",
                            witness.prev.step_index, old_pc, kind
                        ));
                    }
                    seen_kinds[kind as usize] = true;
                    captured_witnesses.push(witness);
                }
                CapturePolicyV2::FirstOfEachOpcodeSignature => {
                    if !valid {
                        return Err(format!(
                            "V2 op-sig self-check failed at step {} pc {} sig {:?}",
                            witness.prev.step_index, old_pc, op_sig
                        ));
                    }
                    seen_op_sigs.insert(op_sig);
                    captured_witnesses.push(witness);
                }
                CapturePolicyV2::SingleStep(_) | CapturePolicyV2::CaptureSteps(_) => {
                    if !valid {
                        return Err(format!(
                            "V2 captured self-check failed at step {} pc {} kind {:?}",
                            witness.prev.step_index, old_pc, kind
                        ));
                    }
                    captured_witnesses.push(witness);
                }
                CapturePolicyV2::None => {}
            }
        }
        prev_hdr = next_hdr;
        prev_hash = next_hash;
    }

    let accepted = verify_terminal_acceptance_v2(
        program,
        &tape.root(),
        &init_hdr.statement_vk_root,
        &prev_hdr,
    );
    let checkpoint_merkle_root = match frontier {
        Some(f) => f.finish(),
        None => merkle_root_from_leaves(&checkpoint_hashes),
    };
    let summary = TraceExecutionSummaryV2 {
        accepted,
        halted: prev_hdr.halted,
        acc_ok: prev_hdr.acc_ok,
        total_steps: step_index as usize,
        final_pc: prev_hdr.pc,
        final_proof_cursor: prev_hdr.proof_cursor,
        expected_proof_len: program.descriptor.expected_framed_proof_words,
        program_id: program.program_id,
        code_root: program.descriptor.code_root,
        initial_state_hash: init_hash,
        final_state_hash: prev_hash,
        proof_tape_root: tape.root(),
        statement_vk_root: init_hdr.statement_vk_root,
        checkpoint_merkle_root,
        step_counts,
        native_self_check_failures,
    };

    Ok(TraceRunV2 {
        summary,
        initial_header: init_hdr,
        final_header: prev_hdr,
        checkpoint_hashes,
        step_kinds,
        captured_witnesses,
    })
}

// ---------------------------------------------------------------------------
// Clean Labeled Assembler (`ProgramBuilderV2`) & Minimal Fixed Test Program (G1a)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Label(pub usize);

struct Fixup {
    inst_idx: usize,
    is_branch: bool,
    label: Label,
}

pub struct ProgramBuilderV2 {
    insts: Vec<InstructionV2>,
    labels: Vec<Option<u32>>,
    fixups: Vec<Fixup>,
    terminal_pc: Option<u32>,
}

impl Default for ProgramBuilderV2 {
    fn default() -> Self {
        Self::new()
    }
}

impl ProgramBuilderV2 {
    pub fn new() -> Self {
        Self {
            insts: Vec::with_capacity(4096),
            labels: Vec::new(),
            fixups: Vec::new(),
            terminal_pc: None,
        }
    }

    pub fn cur_pc(&self) -> u32 {
        self.insts.len() as u32
    }

    pub fn new_label(&mut self) -> Label {
        let id = self.labels.len();
        self.labels.push(None);
        Label(id)
    }

    pub fn bind(&mut self, lbl: Label) {
        assert!(self.labels[lbl.0].is_none(), "label {} bound twice", lbl.0);
        self.labels[lbl.0] = Some(self.cur_pc());
    }

    fn push_fallthrough(
        &mut self,
        kind: StepKind,
        sub_op: u8,
        flags: u8,
        aux: u8,
        imm0: u32,
        imm1: u32,
    ) -> usize {
        let idx = self.insts.len();
        let next = (idx + 1) as u32;
        self.insts.push(InstructionV2 {
            kind: kind as u8,
            sub_op,
            flags,
            aux,
            imm0,
            imm1,
            next_pc: next,
            branch_pc: next,
        });
        idx
    }

    pub fn emit_duplex(&mut self) {
        self.push_fallthrough(StepKind::Poseidon2W16, 0, 0, 0, 0, 0);
    }

    pub fn emit_leaf24(
        &mut self,
        addr_lo: u32,
        addr_hi: u32,
        absorb_len: u8,
        reset_before: bool,
        write_digest_to_u: bool,
    ) {
        assert!((1..=16).contains(&absorb_len));
        let flags = u8::from(reset_before) | (u8::from(write_digest_to_u) << 1);
        self.push_fallthrough(
            StepKind::Poseidon2W24,
            0,
            flags,
            absorb_len,
            addr_lo,
            addr_hi,
        );
    }

    pub fn emit_qa(&mut self, sub_op: u8) {
        self.push_fallthrough(StepKind::QuinticArith, sub_op, 0, 0, 0, 0);
    }

    pub fn emit_wf(&mut self, sub_op: u8, exp_bits: u8) {
        assert!(exp_bits <= 24);
        self.push_fallthrough(StepKind::WhirFold, sub_op, 0, exp_bits, 0, 0);
    }

    pub fn emit_merkle_open_static(&mut self, mem_addr: u32, is_right: bool) {
        let flags = if is_right { 4 } else { 0 };
        self.push_fallthrough(StepKind::MerkleOpening, 0, flags, 0, mem_addr, 0);
    }

    pub fn emit_merkle_open_reg(&mut self, addr_reg: u8, dir_reg: u8) {
        assert!(addr_reg < 8 && dir_reg < 8);
        self.push_fallthrough(
            StepKind::MerkleOpening,
            0,
            3,
            addr_reg | (dir_reg << 4),
            0,
            0,
        );
    }

    pub fn emit_proof_read_word(&mut self) {
        self.push_fallthrough(StepKind::MemAndTranscript, MTV2_PROOF_READ_WORD, 0, 0, 0, 0);
    }

    pub fn emit_proof_read_at_imm(&mut self, offset: u32) {
        self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_PROOF_READ_AT,
            0,
            0,
            offset,
            0,
        );
    }

    pub fn emit_proof_read_at_idx(&mut self, base: u32, idx_reg: u8) {
        assert!(idx_reg < 8);
        self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_PROOF_READ_AT,
            1,
            idx_reg,
            base,
            0,
        );
    }

    pub fn emit_mem_load(&mut self, addr: u32) {
        assert!((addr as usize) < MEM_SLOTS_V2);
        self.push_fallthrough(StepKind::MemAndTranscript, MTV2_MEM_LOAD, 0, 0, addr, 0);
    }

    pub fn emit_mem_load_idx(&mut self, base: u32, idx_reg: u8) {
        assert!(idx_reg < 8);
        self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_MEM_LOAD,
            1,
            idx_reg,
            base,
            0,
        );
    }

    pub fn emit_mem_store(&mut self, addr: u32) {
        assert!((addr as usize) < MEM_SLOTS_V2);
        self.push_fallthrough(StepKind::MemAndTranscript, MTV2_MEM_STORE, 0, 0, addr, 0);
    }

    pub fn emit_mem_store_idx(&mut self, base: u32, idx_reg: u8) {
        assert!(idx_reg < 8);
        self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_MEM_STORE,
            1,
            idx_reg,
            base,
            0,
        );
    }

    pub fn emit_tr_observe_u0(&mut self) {
        let after_dup = self.new_label();
        let do_dup = self.new_label();
        self.push_fallthrough(StepKind::MemAndTranscript, MTV2_TR_OBSERVE_U0, 0, 0, 0, 0);
        self.emit_branch_tr_input_full(do_dup);
        self.emit_jump(after_dup);
        self.bind(do_dup);
        self.emit_duplex();
        self.bind(after_dup);
    }

    /// Raw single-step observe without automatic duplex branch (used when caller checks/duplexes).
    pub fn emit_tr_observe_u0_raw(&mut self) {
        self.push_fallthrough(StepKind::MemAndTranscript, MTV2_TR_OBSERVE_U0, 0, 0, 0, 0);
    }

    pub fn emit_tr_squeeze_u0(&mut self) {
        let do_sqz = self.new_label();
        let do_dup = self.new_label();
        self.emit_branch_tr_need_duplex(do_dup);
        self.emit_jump(do_sqz);
        self.bind(do_dup);
        self.emit_duplex();
        self.bind(do_sqz);
        self.push_fallthrough(StepKind::MemAndTranscript, MTV2_TR_SQUEEZE_U0, 0, 0, 0, 0);
    }

    pub fn emit_tr_pow_check(&mut self, pow_bits: u32) {
        assert!(pow_bits <= 30);
        self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_TR_POW_CHECK,
            0,
            0,
            pow_bits,
            0,
        );
    }

    pub fn emit_assert_u0_eq_imm(&mut self, expected: u32) {
        self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_ASSERT_U0_EQ_IMM,
            0,
            0,
            expected,
            0,
        );
    }

    pub fn emit_assert_u_eq_mem(&mut self, addr: u32, count: u32) {
        assert!((1..=8).contains(&count));
        self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_ASSERT_U_EQ_MEM,
            0,
            0,
            addr,
            count,
        );
    }

    pub fn emit_assert_u_eq_mem_idx(&mut self, base: u32, idx_reg: u8, count: u32) {
        assert!(idx_reg < 8 && (1..=8).contains(&count));
        self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_ASSERT_U_EQ_MEM,
            1,
            idx_reg,
            base,
            count,
        );
    }

    pub fn emit_set_const_u0(&mut self, val: u32) {
        assert!(val < P, "noncanonical constant {val}");
        self.push_fallthrough(StepKind::MemAndTranscript, MTV2_SET_CONST_U0, 0, 0, val, 0);
    }

    pub fn emit_reg_route(&mut self, mode: u8, a: u8, b: u8, const_val: u32) {
        assert!(mode <= 9 && a < 8 && b < 8);
        if mode == RR_CONST_TO_Q {
            assert!(const_val < P);
        }
        let packed = (mode as u32) | ((a as u32) << 8) | ((b as u32) << 16);
        self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_REG_ROUTE,
            0,
            0,
            packed,
            const_val,
        );
    }

    pub fn emit_tr_slot_io(&mut self, part: u8, load_from_u: bool) {
        assert!(part <= 4);
        let packed = (part as u32) | ((u32::from(load_from_u)) << 4);
        self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_TR_SLOT_IO,
            0,
            0,
            packed,
            0,
        );
    }

    pub fn emit_r_alu_imm(&mut self, op: u8, dst: u8, imm: u32) {
        assert!(op <= 7 && dst < 8);
        self.push_fallthrough(StepKind::MemAndTranscript, MTV2_R_ALU, op, dst, imm, 0);
    }

    pub fn emit_r_alu_reg(&mut self, op: u8, dst: u8, src: u8) {
        assert!(op <= 7 && dst < 8 && src < 8);
        self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_R_ALU,
            op | ALU_FLAG_USE_SRC,
            dst | (src << 4),
            0,
            0,
        );
    }

    pub fn emit_branch_imm(&mut self, op: u8, ra: u8, imm: u32, target: Label) {
        assert!(op <= 3 && ra < 8);
        let idx = self.push_fallthrough(StepKind::MemAndTranscript, MTV2_BRANCH, op, ra, imm, 0);
        self.fixups.push(Fixup {
            inst_idx: idx,
            is_branch: true,
            label: target,
        });
    }

    pub fn emit_branch_reg(&mut self, op: u8, ra: u8, rb: u8, target: Label) {
        assert!(op <= 3 && ra < 8 && rb < 8);
        let idx = self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_BRANCH,
            op | BR_FLAG_USE_RB,
            ra | (rb << 4),
            0,
            0,
        );
        self.fixups.push(Fixup {
            inst_idx: idx,
            is_branch: true,
            label: target,
        });
    }

    pub fn emit_branch_tr_input_full(&mut self, target: Label) {
        let idx = self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_BRANCH,
            BR_TR_INPUT_FULL,
            0,
            0,
            0,
        );
        self.fixups.push(Fixup {
            inst_idx: idx,
            is_branch: true,
            label: target,
        });
    }

    pub fn emit_branch_tr_need_duplex(&mut self, target: Label) {
        let idx = self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_BRANCH,
            BR_TR_NEED_DUPLEX,
            0,
            0,
            0,
        );
        self.fixups.push(Fixup {
            inst_idx: idx,
            is_branch: true,
            label: target,
        });
    }

    /// Unconditional jump (`BR_EQ r0, r0 -> target`, always taken).
    pub fn emit_jump(&mut self, target: Label) {
        self.emit_branch_reg(BR_EQ, 0, 0, target);
    }

    pub fn emit_assert_r_eq_imm(&mut self, ra: u8, imm: u32) {
        assert!(ra < 8);
        self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_BRANCH,
            BR_ASSERT_EQ,
            ra,
            imm,
            0,
        );
    }

    pub fn emit_assert_r_eq_reg(&mut self, ra: u8, rb: u8) {
        assert!(ra < 8 && rb < 8);
        self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_BRANCH,
            BR_ASSERT_EQ | BR_FLAG_USE_RB,
            ra | (rb << 4),
            0,
            0,
        );
    }

    pub fn emit_assert_r_le_imm(&mut self, ra: u8, imm: u32) {
        assert!(ra < 8);
        self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_BRANCH,
            BR_ASSERT_LE,
            ra,
            imm,
            0,
        );
    }

    pub fn emit_assert_false(&mut self) {
        self.push_fallthrough(
            StepKind::MemAndTranscript,
            MTV2_BRANCH,
            BR_ASSERT_FALSE,
            0,
            0,
            0,
        );
    }

    pub fn emit_halt(&mut self) {
        assert!(self.terminal_pc.is_none(), "emit_halt called twice");
        let pc = self.cur_pc();
        self.terminal_pc = Some(pc);
        // Terminal HALT keeps `next_pc = pc` so final_hdr.pc == terminal_pc!
        self.insts.push(InstructionV2 {
            kind: StepKind::MemAndTranscript as u8,
            sub_op: MTV2_HALT,
            flags: 0,
            aux: 0,
            imm0: 0,
            imm1: 0,
            next_pc: pc,
            branch_pc: pc,
        });
    }

    pub fn build(
        mut self,
        relation_id: impl Into<String>,
        profile_id: impl Into<String>,
        vk_sha256: [u8; 32],
        expected_framed_proof_words: u32,
        num_io: u32,
        max_steps: u32,
    ) -> ProgramImageV2 {
        let terminal_pc = self.terminal_pc.expect("program must end with emit_halt()");
        for fx in &self.fixups {
            let target_pc = self.labels[fx.label.0]
                .unwrap_or_else(|| panic!("unbound label {}", fx.label.0));
            if fx.is_branch {
                self.insts[fx.inst_idx].branch_pc = target_pc;
            } else {
                self.insts[fx.inst_idx].next_pc = target_pc;
            }
        }
        ProgramImageV2::build(
            relation_id,
            profile_id,
            vk_sha256,
            self.insts,
            terminal_pc,
            expected_framed_proof_words,
            num_io,
            max_steps,
        )
    }
}

/// Gate G1a minimal fixed program exercising ALL 6 specialized circuits (`Poseidon2W16`,
/// `Poseidon2W24`, `QuinticArith`, `WhirFold`, `MerkleOpening`, `MemAndTranscript`), loops,
/// indexed memory, proof-tape reads, transcript challenges, assertions, and exact terminal HALT.
///
/// Proof tape format (expected length = `4` words): `[w0, w1, w2, w3]`
/// Public input (`num_io = 1`): `[pi0]`
/// Checks:
/// 1. `w0 == pi0` (binds public input via initial memory)
/// 2. Loop `i = 0..2`: reads `w1, w2`, absorbs into transcript, stores into indexed RAM `100 + i`
/// 3. Squeezes transcript challenge `c`, hashes `[w0, w1]` via `Poseidon2W24`, compresses via `MerkleOpening`
/// 4. Computes quintic sum `(q0 + q1)` and `WF_FOLD_BASE`, asserts `w3 == w1 + w2 (mod P)` via `QA_EQ_ASSERT`
/// 5. Exact terminal `MTV2_HALT` at `terminal_pc` checking `proof_cursor == 4`.
pub fn build_minimal_test_program_v2(vk_sha256: [u8; 32]) -> ProgramImageV2 {
    let mut b = ProgramBuilderV2::new();

    // 1. Read w0, assert w0 == public_inputs[0] (MEM_SLOT_PI_BASE)
    b.emit_proof_read_word();
    b.emit_assert_u_eq_mem(MEM_SLOT_PI_BASE as u32, 1);
    b.emit_tr_observe_u0();
    b.emit_mem_store(MEM_SLOT_LEAF_S0 as u32);

    // 2. Loop r0 = 0..2: read proof word into u[0], observe, store at 100 + r0
    b.emit_r_alu_imm(ALU_MOV, 0, 0);
    let loop_hdr = b.new_label();
    let loop_done = b.new_label();
    b.bind(loop_hdr);
    b.emit_branch_imm(BR_GE, 0, 2, loop_done);
    b.emit_proof_read_word();
    b.emit_tr_observe_u0();
    b.emit_mem_store_idx(100, 0);
    b.emit_r_alu_imm(ALU_ADD, 0, 1);
    b.emit_jump(loop_hdr);
    b.bind(loop_done);

    // 3. Squeeze transcript (forces Poseidon2W16 duplex!) and load into q[2][0]
    b.emit_tr_squeeze_u0();
    b.emit_reg_route(RR_U0_TO_Q_COORD, 2, 0, 0);

    // 4. Poseidon2W24 over MEM_SLOT_LEAF_S0 and slot 100, then MerkleOpening with slot 101
    b.emit_leaf24(MEM_SLOT_LEAF_S0 as u32, 100, 9, true, true);
    b.emit_r_alu_imm(ALU_MOV, 1, 101);
    b.emit_r_alu_imm(ALU_MOV, 2, 1); // right child
    b.emit_merkle_open_reg(1, 2);

    // 5. WhirFold (WF_FOLD_BASE) on u[0], u[1]
    b.emit_mem_load(100);
    b.emit_reg_route(RR_U_TO_U, 1, 0, 0);
    b.emit_mem_load(101);
    b.emit_wf(WF_FOLD_BASE, 0);

    // 6. QuinticArith: check w3 == w1 + w2 (mod P) via q[0] = [w1,0..], q[1] = [w2,0..], QA_ADD, compare to q[1]=[w3,0..]
    b.emit_mem_load(100);
    b.emit_reg_route(RR_U_TO_Q, 0, 0, 0);
    b.emit_mem_load(101);
    b.emit_reg_route(RR_U_TO_Q, 1, 0, 0);
    b.emit_qa(QA_ADD);
    b.emit_proof_read_word();
    b.emit_reg_route(RR_CONST_TO_Q, 1, 0, 0);
    b.emit_reg_route(RR_U0_TO_Q_COORD, 1, 0, 0);
    b.emit_qa(QA_EQ_ASSERT);

    // 7. Terminal HALT
    b.emit_halt();

    b.build(
        "trace04b-minimal-fixed-program/v2",
        "minimal-unit-profile/v2",
        vk_sha256,
        4,
        1,
        1024,
    )
}
