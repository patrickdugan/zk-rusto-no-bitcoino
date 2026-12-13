//! WHIR-GPU-ZOO-02: Audited 1-to-64-Step Fused Macro Compiler for Trace-VM V2.
//!
//! Compiles any contiguous `W`-step (`1 <= W <= 64`) `MemAndTranscript` ROM path
//! into a single cryptographically complete Boolean transition circuit verifying
//! `entry_state_hash -> exit_state_hash` with four independently toggleable
//! soundness-preserving optimization passes:
//! 1. **Boundary-only state authentication (Algebraic CSE)**: authenticates
//!    `(header, regs, tr)` SHA-256 hashes strictly once at window entry and once
//!    at window exit, propagating live VM state directly in Boolean wires across
//!    all `W - 1` interior transitions.
//! 2. **Compile-time constant propagation & opcode fusion**: specializes each step
//!    to the exact authenticated ROM instruction `(sub_op, flags, aux, imm0, imm1,
//!    next_pc, branch_pc)` with zero dead-opcode muxing and zero redundant ROM
//!    Merkle openings (ROM integrity is bound via `entry.program_id` +
//!    `entry.code_root` matching the host-verified `FusedMemPathV2`).
//! 3. **Authenticated memory access aggregation**: static-address read-after-read
//!    CSE, store-to-load forwarding, and dead-store write-back coalescing with
//!    strict pre-dynamic-op flush barriers so dynamic aliasing is impossible.
//! 4. **Sequential proof-tape 2-chunk batching**: batches runs of `2..=8`
//!    `MTV2_PROOF_READ_WORD` steps into at most 2 authenticated 8-word
//!    `ProofTapeTree` chunk openings (`chunk_0 = c0 >> 3`, `chunk_1 = chunk_0 + 1`).
//!
//! Note: Local circuit soundness verifies exact equivalence to `W` steps of
//! `trace_vm_v2::verify_step_v2_native`. Funded protocol deployment additionally
//! requires independent descriptor commitment and dispute-protocol binding.

use std::collections::{BTreeMap, BTreeSet};

use garbled_snark_verifier::{
    CircuitContext, WireId,
    circuit::{CircuitBuilder, ExecuteMode, FALSE_WIRE, StreamingResult, TRUE_WIRE},
};
use m12_gates::{self as g, W};
use m14_circuit::field::P;
use sha2::{Digest, Sha256};

use crate::{
    fast_field as ff,
    sha256_circuit::{
        Digest256, Word32, const_byte, digest256_eq, sha256_merkle_root_from_path,
    },
    trace_step_circuits_v2::{
        HeaderV2Wires, PinnedV2RomInstruction, PlainBitsInV2, WireReader,
        bits_all_zero, byte_eq_const, const_word32, hash_header_v2_circuit,
        hash_regs_v2_circuit, hash_tagged_slot_circuit, hash_tr_v2_circuit, pinned_digest_eq,
        push_bytes32, push_header_v2, push_regs_v2, push_tr, push_u32_slice, select_u8_words,
        select_word32, word32_add_checked, word32_eq, word32_is_canonical_koala, word32_le,
        word32_lt, word32_plus_one, word32_sub_checked, word32_upper_zero,
    },
    trace_vm::{
        ProofTapeTree, RR_CONST_TO_Q, RR_Q_COORD_TO_U0, RR_Q_TO_Q, RR_Q_TO_U, RR_U_TO_Q,
        RR_U_TO_U, RR_U0_TO_Q_COORD, RR_ZERO_U, StepKind,
    },
    trace_vm_v2::{
        ALU_ADD, ALU_AND, ALU_MOV, ALU_SHL1, ALU_SHL3, ALU_SHR1, ALU_SUB, ALU_XOR,
        AuthenticatedMemoryV2, BR_ASSERT_EQ, BR_ASSERT_FALSE, BR_ASSERT_LE, BR_EQ, BR_GE, BR_LT,
        BR_NE, BR_TR_INPUT_FULL, BR_TR_NEED_DUPLEX, InstructionV2, MEM_DEPTH_V2,
        MTV2_ASSERT_U_EQ_MEM, MTV2_ASSERT_U0_EQ_IMM, MTV2_BRANCH, MTV2_HALT, MTV2_MEM_LOAD,
        MTV2_MEM_STORE, MTV2_PROOF_READ_AT, MTV2_PROOF_READ_WORD, MTV2_R_ALU, MTV2_REG_ROUTE,
        MTV2_SET_CONST_U0, MTV2_TR_OBSERVE_U0, MTV2_TR_POW_CHECK, MTV2_TR_SLOT_IO,
        MTV2_TR_SQUEEZE_U0, PROOF_TAPE_DEPTH_V2, PROOF_TAPE_WORDS_V2, ProgramImageV2, RR_R_TO_U,
        RR_U_TO_R, StepPayloadV2, StepWitnessV2,
    },
};

pub const MAX_FUSED_MACRO_WIDTH: usize = 64;

/// Independently toggleable compiler optimization passes for controlled ablation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacroOptConfig {
    /// Static-address read-after-read CSE, store-to-load forwarding, and dead-store write-back.
    pub mem_access_aggregation: bool,
    /// Batch runs of 2..=8 sequential `MTV2_PROOF_READ_WORD` instructions into <=2 chunk proofs.
    pub proof_chunk_batching: bool,
}

impl MacroOptConfig {
    pub const FULL: Self = Self {
        mem_access_aggregation: true,
        proof_chunk_batching: true,
    };
    pub const FUSED_ONLY: Self = Self {
        mem_access_aggregation: false,
        proof_chunk_batching: false,
    };
    pub const MEM_AGG_ONLY: Self = Self {
        mem_access_aggregation: true,
        proof_chunk_batching: false,
    };
    pub const PROOF_BATCH_ONLY: Self = Self {
        mem_access_aggregation: false,
        proof_chunk_batching: true,
    };
}

/// Host-authenticated contiguous `MemAndTranscript` ROM path of width `1..=64`.
#[derive(Clone, Debug)]
pub struct FusedMemPathV2 {
    pub program_id: [u8; 32],
    pub code_root: [u8; 32],
    pub start_step: u32,
    pub pins: Vec<PinnedV2RomInstruction>,
    pub exit: PinnedV2RomInstruction,
}

impl FusedMemPathV2 {
    pub fn checked(
        program: &ProgramImageV2,
        expected_program_id: [u8; 32],
        start_step: u32,
        pcs: &[u32],
        exit_pc: u32,
    ) -> Result<Self, String> {
        if pcs.is_empty()
            || pcs.len() > MAX_FUSED_MACRO_WIDTH
            || start_step.checked_add(pcs.len() as u32).is_none()
        {
            return Err(format!(
                "invalid fused macro width {} or start_step {start_step}",
                pcs.len()
            ));
        }
        let pins = pcs
            .iter()
            .map(|&pc| PinnedV2RomInstruction::checked_any(program, expected_program_id, pc))
            .collect::<Result<Vec<_>, _>>()?;
        let exit = PinnedV2RomInstruction::checked_any(program, expected_program_id, exit_pc)?;
        for (i, pin) in pins.iter().enumerate() {
            let inst = &pin.inst;
            if inst.kind != StepKind::MemAndTranscript as u8 {
                return Err(format!("non-memory kind {} at offset {i}", inst.kind));
            }
            validate_static_mem_inst(inst)?;
            let last = i + 1 == pins.len();
            let next_pc = if last { exit_pc } else { pins[i + 1].pc };
            let is_asserting_branch = inst.sub_op == MTV2_BRANCH
                && matches!(
                    inst.flags & 0x0F,
                    BR_ASSERT_EQ | BR_ASSERT_LE | BR_ASSERT_FALSE
                );
            let allows_branch_edge = inst.sub_op == MTV2_BRANCH && !is_asserting_branch;
            if next_pc != inst.next_pc && !(allows_branch_edge && next_pc == inst.branch_pc) {
                return Err(format!(
                    "non-ROM control edge at offset {i}: pc={} -> {next_pc} (asserting_branch={is_asserting_branch})",
                    pin.pc
                ));
            }
            if inst.sub_op == MTV2_HALT && (!last || pin.pc != program.descriptor.terminal_pc) {
                return Err("interior or unprescribed halt in fused path".into());
            }
        }
        Ok(Self {
            program_id: expected_program_id,
            code_root: program.descriptor.code_root,
            start_step,
            pins,
            exit,
        })
    }

    pub fn len(&self) -> usize {
        self.pins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }

    pub fn next_pc_at(&self, i: usize) -> u32 {
        if i + 1 < self.pins.len() {
            self.pins[i + 1].pc
        } else {
            self.exit.pc
        }
    }

    pub fn descriptor_id(&self, opt: MacroOptConfig) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"WHIR-GPU-ZOO-03/fused-mem-path/v2");
        h.update(self.program_id);
        h.update(self.code_root);
        h.update([
            opt.mem_access_aggregation as u8,
            opt.proof_chunk_batching as u8,
        ]);
        h.update(self.start_step.to_le_bytes());
        h.update((self.pins.len() as u32).to_le_bytes());
        for pin in &self.pins {
            h.update(pin.descriptor_id());
        }
        h.update(self.exit.descriptor_id());
        h.finalize().into()
    }
}

/// Compile-time validation of static instruction encoding invariants matching `verify_step_v2_native`.
fn validate_static_mem_inst(inst: &InstructionV2) -> Result<(), String> {
    let check_no_fa = || {
        if inst.flags != 0 || inst.aux != 0 {
            Err(format!("nonzero flags/aux for sub_op {}", inst.sub_op))
        } else {
            Ok(())
        }
    };
    let check_addr_enc = || {
        let use_idx = (inst.flags & 1) != 0;
        if (inst.flags & !1) != 0 {
            return Err("invalid address flags".into());
        }
        if use_idx {
            if (inst.aux & !7) != 0 {
                return Err("invalid indexed aux".into());
            }
        } else if inst.aux != 0 {
            return Err("nonzero aux on static address".into());
        }
        Ok(())
    };
    match inst.sub_op {
        MTV2_PROOF_READ_WORD | MTV2_TR_OBSERVE_U0 | MTV2_TR_SQUEEZE_U0 | MTV2_ASSERT_U0_EQ_IMM
        | MTV2_HALT => check_no_fa(),
        MTV2_SET_CONST_U0 => {
            check_no_fa()?;
            if inst.imm0 >= P {
                return Err("non-canonical SET_CONST_U0 imm0".into());
            }
            Ok(())
        }
        MTV2_PROOF_READ_AT | MTV2_MEM_LOAD | MTV2_MEM_STORE => check_addr_enc(),
        MTV2_ASSERT_U_EQ_MEM => {
            check_addr_enc()?;
            if inst.imm1 < 1 || inst.imm1 > 8 {
                return Err("invalid ASSERT_U_EQ_MEM count".into());
            }
            Ok(())
        }
        MTV2_TR_POW_CHECK => {
            check_no_fa()?;
            if inst.imm0 > 30 {
                return Err("invalid TR_POW_CHECK bits".into());
            }
            Ok(())
        }
        MTV2_TR_SLOT_IO => {
            check_no_fa()?;
            if (inst.imm0 >> 5) != 0 || (inst.imm0 & 0x0F) > 4 {
                return Err("invalid TR_SLOT_IO imm0".into());
            }
            Ok(())
        }
        MTV2_REG_ROUTE => {
            check_no_fa()?;
            if ((inst.imm0 >> 12) & 0xF) != 0 || (inst.imm0 >> 20) != 0 {
                return Err("invalid REG_ROUTE high bits".into());
            }
            let mode = (inst.imm0 & 0xFF) as u8;
            let a = ((inst.imm0 >> 8) & 0xF) as usize;
            let b = ((inst.imm0 >> 16) & 0xF) as usize;
            let ok = match mode {
                RR_U_TO_U | RR_U_TO_R | RR_R_TO_U => a < 8 && b < 8,
                RR_U0_TO_Q_COORD | RR_Q_COORD_TO_U0 => a < 4 && b < 5,
                RR_Q_TO_Q => a < 4 && b < 4,
                RR_U_TO_Q | RR_Q_TO_U => a < 4 && b == 0,
                RR_CONST_TO_Q => a < 4 && b == 0 && inst.imm1 < P,
                RR_ZERO_U => a == 0 && b == 0,
                _ => false,
            };
            if !ok {
                return Err(format!("invalid REG_ROUTE mode={mode} a={a} b={b}"));
            }
            Ok(())
        }
        MTV2_R_ALU => {
            if (inst.flags & 0x70) != 0 || (inst.aux & 0x88) != 0 || (inst.flags & 0x0F) > ALU_SHL3
            {
                return Err("invalid R_ALU encoding".into());
            }
            Ok(())
        }
        MTV2_BRANCH => {
            if (inst.flags & 0xE0) != 0
                || (inst.aux & 0x88) != 0
                || (inst.flags & 0x0F) > BR_ASSERT_FALSE
            {
                return Err("invalid BRANCH encoding".into());
            }
            Ok(())
        }
        other => Err(format!("unknown MemAndTranscript sub_op {other}")),
    }
}

// ---------------------------------------------------------------------------
// Compile-Time Witness & Optimization Plan (Strictly Derived From ROM Path!)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum MemStepPlan {
    None,
    CacheHitRead { addr: u32 },
    CacheWrite { addr: u32 },
    StaticMerkleLoad { addr: u32, cache_insert: bool },
    StaticMerkleStore { addr: u32 },
    DynamicMerkleOp { flush_addrs: Vec<u32> },
}

#[derive(Clone, Debug)]
enum ProofStepPlan {
    None,
    /// Start a 2-chunk batch covering `batch_len` (2..=8) sequential `PROOF_READ_WORD` steps.
    BatchStart { batch_id: usize, batch_len: usize },
    /// Consume word `offset` (1..batch_len) from an active 2-chunk batch.
    BatchMember { batch_id: usize, offset: usize },
    /// Unbatched single `PROOF_READ_WORD` or `MTV2_PROOF_READ_AT`.
    SingleProofMerkle,
}

#[derive(Clone, Debug)]
pub struct CompiledMacroPlan {
    pub opt: MacroOptConfig,
    /// ZOO-03 path/plan cryptographic binding fields (fail-closed in encoder & circuit synthesis).
    pub program_id: [u8; 32],
    pub code_root: [u8; 32],
    pub start_step: u32,
    pub path_len: usize,
    pub path_descriptor_id: [u8; 32],
    pub plan_digest: [u8; 32],
    mem_steps: Vec<MemStepPlan>,
    final_mem_flushes: Vec<u32>,
    proof_steps: Vec<ProofStepPlan>,
    pub total_mem_merkle_openings: usize,
    pub mem_cache_read_hits: usize,
    pub mem_cache_write_hits: usize,
    pub total_proof_merkle_openings: usize,
    pub proof_batched_reads: usize,
    pub proof_batches: usize,
}

fn compute_plan_digest(
    path_descriptor_id: &[u8; 32],
    mem_steps: &[MemStepPlan],
    final_mem_flushes: &[u32],
    proof_steps: &[ProofStepPlan],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"WHIR-GPU-ZOO-03/compiled-macro-plan/v1");
    h.update(path_descriptor_id);
    h.update((mem_steps.len() as u32).to_le_bytes());
    for ms in mem_steps {
        match ms {
            MemStepPlan::None => h.update([0u8]),
            MemStepPlan::CacheHitRead { addr } => {
                h.update([1u8]);
                h.update(addr.to_le_bytes());
            }
            MemStepPlan::CacheWrite { addr } => {
                h.update([2u8]);
                h.update(addr.to_le_bytes());
            }
            MemStepPlan::StaticMerkleLoad { addr, cache_insert } => {
                h.update([3u8, *cache_insert as u8]);
                h.update(addr.to_le_bytes());
            }
            MemStepPlan::StaticMerkleStore { addr } => {
                h.update([4u8]);
                h.update(addr.to_le_bytes());
            }
            MemStepPlan::DynamicMerkleOp { flush_addrs } => {
                h.update([5u8]);
                h.update((flush_addrs.len() as u32).to_le_bytes());
                for a in flush_addrs {
                    h.update(a.to_le_bytes());
                }
            }
        }
    }
    h.update((final_mem_flushes.len() as u32).to_le_bytes());
    for a in final_mem_flushes {
        h.update(a.to_le_bytes());
    }
    h.update((proof_steps.len() as u32).to_le_bytes());
    for ps in proof_steps {
        match ps {
            ProofStepPlan::None => h.update([0u8]),
            ProofStepPlan::BatchStart { batch_id, batch_len } => {
                h.update([1u8]);
                h.update((*batch_id as u32).to_le_bytes());
                h.update((*batch_len as u32).to_le_bytes());
            }
            ProofStepPlan::BatchMember { batch_id, offset } => {
                h.update([2u8]);
                h.update((*batch_id as u32).to_le_bytes());
                h.update((*offset as u32).to_le_bytes());
            }
            ProofStepPlan::SingleProofMerkle => h.update([3u8]),
        }
    }
    h.finalize().into()
}

impl CompiledMacroPlan {
    pub fn compile(path: &FusedMemPathV2, opt: MacroOptConfig) -> Self {
        let n = path.len();

        // Pass 1: Memory access plan (static cache + strict dynamic barriers)
        let mut mem_steps = vec![MemStepPlan::None; n];
        let mut static_cached: BTreeSet<u32> = BTreeSet::new();
        let mut static_dirty: BTreeSet<u32> = BTreeSet::new();
        let mut total_mem_merkle_openings = 0usize;
        let mut mem_cache_read_hits = 0usize;
        let mut mem_cache_write_hits = 0usize;

        for (i, pin) in path.pins.iter().enumerate() {
            let inst = &pin.inst;
            let is_mem_read = matches!(inst.sub_op, MTV2_MEM_LOAD | MTV2_ASSERT_U_EQ_MEM);
            let is_mem_store = inst.sub_op == MTV2_MEM_STORE;
            if !is_mem_read && !is_mem_store {
                continue;
            }
            let is_dynamic = (inst.flags & 1) != 0;
            if is_dynamic {
                let flush_addrs: Vec<u32> = static_dirty.iter().copied().collect();
                total_mem_merkle_openings += flush_addrs.len();
                static_dirty.clear();
                static_cached.clear();
                total_mem_merkle_openings += 1;
                mem_steps[i] = MemStepPlan::DynamicMerkleOp { flush_addrs };
            } else {
                let addr = inst.imm0;
                if is_mem_read {
                    if opt.mem_access_aggregation && static_cached.contains(&addr) {
                        mem_cache_read_hits += 1;
                        mem_steps[i] = MemStepPlan::CacheHitRead { addr };
                    } else {
                        total_mem_merkle_openings += 1;
                        if opt.mem_access_aggregation {
                            static_cached.insert(addr);
                        }
                        mem_steps[i] = MemStepPlan::StaticMerkleLoad {
                            addr,
                            cache_insert: opt.mem_access_aggregation,
                        };
                    }
                } else if opt.mem_access_aggregation {
                    if static_dirty.contains(&addr) {
                        mem_cache_write_hits += 1;
                    }
                    static_cached.insert(addr);
                    static_dirty.insert(addr);
                    mem_steps[i] = MemStepPlan::CacheWrite { addr };
                } else {
                    total_mem_merkle_openings += 1;
                    mem_steps[i] = MemStepPlan::StaticMerkleStore { addr };
                }
            }
        }
        let final_mem_flushes: Vec<u32> = static_dirty.iter().copied().collect();
        total_mem_merkle_openings += final_mem_flushes.len();

        // Pass 2: Sequential `MTV2_PROOF_READ_WORD` 2-chunk batching (up to 8 reads per batch)
        let mut proof_steps = vec![ProofStepPlan::None; n];
        let mut total_proof_merkle_openings = 0usize;
        let mut proof_batched_reads = 0usize;
        let mut proof_batches = 0usize;

        let seq_read_indices: Vec<usize> = path
            .pins
            .iter()
            .enumerate()
            .filter_map(|(i, p)| {
                if p.inst.sub_op == MTV2_PROOF_READ_WORD {
                    Some(i)
                } else {
                    None
                }
            })
            .collect();

        if opt.proof_chunk_batching {
            for (batch_id, chunk) in seq_read_indices.chunks(8).enumerate() {
                if chunk.len() >= 2 {
                    proof_batches += 1;
                    proof_batched_reads += chunk.len();
                    total_proof_merkle_openings += 2; // <= 2 consecutive 8-word chunks!
                    proof_steps[chunk[0]] = ProofStepPlan::BatchStart {
                        batch_id,
                        batch_len: chunk.len(),
                    };
                    for (off, &step_i) in chunk.iter().enumerate().skip(1) {
                        proof_steps[step_i] = ProofStepPlan::BatchMember {
                            batch_id,
                            offset: off,
                        };
                    }
                } else {
                    total_proof_merkle_openings += 1;
                    proof_steps[chunk[0]] = ProofStepPlan::SingleProofMerkle;
                }
            }
        } else {
            for &step_i in &seq_read_indices {
                total_proof_merkle_openings += 1;
                proof_steps[step_i] = ProofStepPlan::SingleProofMerkle;
            }
        }

        for (i, pin) in path.pins.iter().enumerate() {
            if pin.inst.sub_op == MTV2_PROOF_READ_AT {
                total_proof_merkle_openings += 1;
                proof_steps[i] = ProofStepPlan::SingleProofMerkle;
            }
        }

        let path_descriptor_id = path.descriptor_id(opt);
        let plan_digest = compute_plan_digest(
            &path_descriptor_id,
            &mem_steps,
            &final_mem_flushes,
            &proof_steps,
        );
        Self {
            opt,
            program_id: path.program_id,
            code_root: path.code_root,
            start_step: path.start_step,
            path_len: n,
            path_descriptor_id,
            plan_digest,
            mem_steps,
            final_mem_flushes,
            proof_steps,
            total_mem_merkle_openings,
            mem_cache_read_hits,
            mem_cache_write_hits,
            total_proof_merkle_openings,
            proof_batched_reads,
            proof_batches,
        }
    }

    /// ZOO-03 fail-closed cryptographic path/plan binding verification.
    /// Rejects any mismatched `program_id`, `code_root`, `start_step`, path length,
    /// PC/ROM sequence (`path_descriptor_id`), or tampered internal plan schedule (`plan_digest`).
    pub fn verify_bound_to(&self, path: &FusedMemPathV2) -> Result<(), String> {
        if self.program_id != path.program_id {
            return Err("CompiledMacroPlan program_id mismatch against FusedMemPathV2".into());
        }
        if self.code_root != path.code_root {
            return Err("CompiledMacroPlan code_root mismatch against FusedMemPathV2".into());
        }
        if self.start_step != path.start_step {
            return Err(format!(
                "CompiledMacroPlan start_step {} != FusedMemPathV2 start_step {}",
                self.start_step, path.start_step
            ));
        }
        if self.path_len != path.len()
            || self.mem_steps.len() != path.len()
            || self.proof_steps.len() != path.len()
        {
            return Err(format!(
                "CompiledMacroPlan length {} != FusedMemPathV2 length {}",
                self.path_len,
                path.len()
            ));
        }
        let expected_path_id = path.descriptor_id(self.opt);
        if self.path_descriptor_id != expected_path_id {
            return Err("CompiledMacroPlan path_descriptor_id mismatch against FusedMemPathV2".into());
        }
        let expected_plan_digest = compute_plan_digest(
            &expected_path_id,
            &self.mem_steps,
            &self.final_mem_flushes,
            &self.proof_steps,
        );
        if self.plan_digest != expected_plan_digest {
            return Err("CompiledMacroPlan internal plan_digest mismatch (tampered schedule)".into());
        }
        Ok(())
    }

    pub fn witness_bit_len(&self) -> usize {
        // entry_sh (256) + exit_sh (256) + entry_header (2178) + entry_regs (1152) + entry_tr (1040)
        // + mem_openings * (256 + MEM_DEPTH_V2 * 256) + proof_openings * (256 + PROOF_TAPE_DEPTH_V2 * 256)
        let header_bits = 4 * 32 + 2 + 8 * 256;
        let regs_bits = 36 * 32;
        let tr_bits = 32 * 32 + 16;
        let mem_open_bits = 8 * 32 + MEM_DEPTH_V2 * 256;
        let proof_open_bits = 8 * 32 + PROOF_TAPE_DEPTH_V2 * 256;
        2 * 256
            + header_bits
            + regs_bits
            + tr_bits
            + self.total_mem_merkle_openings * mem_open_bits
            + self.total_proof_merkle_openings * proof_open_bits
    }
}

/// Host witness encoder for a `FusedMemPathV2` given the exact `W` native `StepWitnessV2`s,
/// a clone of `AuthenticatedMemoryV2` captured right BEFORE step 0 of the window, and the
/// `ProofTapeTree`.
pub fn encode_fused_macro_witness_bits(
    path: &FusedMemPathV2,
    plan: &CompiledMacroPlan,
    witnesses: &[StepWitnessV2],
    mem_before_window: &AuthenticatedMemoryV2,
    tape: &ProofTapeTree,
) -> Result<Vec<bool>, String> {
    plan.verify_bound_to(path)?;
    if witnesses.len() != path.len() {
        return Err("witness length != path length".into());
    }
    let first = &witnesses[0];
    let last = &witnesses[witnesses.len() - 1];
    if first.prev.program_id != path.program_id || first.prev.code_root != path.code_root {
        return Err("witness program_id/code_root mismatch against FusedMemPathV2".into());
    }
    if first.prev.step_index != path.start_step {
        return Err(format!(
            "witness start step_index {} != FusedMemPathV2 start_step {}",
            first.prev.step_index, path.start_step
        ));
    }
    for (i, w) in witnesses.iter().enumerate() {
        if w.prev.pc != path.pins[i].pc {
            return Err(format!(
                "witness pc {} != FusedMemPathV2 pin pc {} at offset {i}",
                w.prev.pc, path.pins[i].pc
            ));
        }
        if w.prev.step_index != path.start_step + i as u32 {
            return Err(format!(
                "witness step_index {} != expected {} at offset {i}",
                w.prev.step_index,
                path.start_step + i as u32
            ));
        }
    }
    if last.next.pc != path.exit.pc {
        return Err(format!(
            "witness exit pc {} != FusedMemPathV2 exit pc {}",
            last.next.pc, path.exit.pc
        ));
    }
    if first.prev.mem_root != mem_before_window.root() {
        return Err("pre-window AuthenticatedMemoryV2 root mismatch".into());
    }

    let StepPayloadV2::MemAndTranscript {
        prev_regs: first_prev_regs,
        prev_tr: first_prev_tr,
        ..
    } = &first.payload
    else {
        return Err("first step payload is not MemAndTranscript".into());
    };

    let mut out = Vec::with_capacity(plan.witness_bit_len());
    push_bytes32(&mut out, &first.prev.state_hash());
    push_bytes32(&mut out, &last.next.state_hash());
    push_header_v2(&mut out, &first.prev);
    push_regs_v2(&mut out, first_prev_regs);
    push_tr(&mut out, first_prev_tr);

    // Replay memory operations against a live clone of `mem_before_window` so every
    // flushed Merkle path is 100% consistent with the exact sorted flush schedule!
    let mut live_mem = mem_before_window.clone();
    let mut pending_dirty: BTreeMap<u32, [u32; 8]> = BTreeMap::new();

    for (i, w) in witnesses.iter().enumerate() {
        let StepPayloadV2::MemAndTranscript {
            prev_regs: w_prev_regs,
            proof_chunk: w_proof_chunk,
            proof_path: w_proof_path,
            ..
        } = &w.payload
        else {
            return Err(format!("step {i} payload is not MemAndTranscript"));
        };
        // 1) Proof-tape witness material for step `i`
        match plan.proof_steps[i] {
            ProofStepPlan::None | ProofStepPlan::BatchMember { .. } => {}
            ProofStepPlan::BatchStart { .. } => {
                let c0 = w.prev.proof_cursor;
                let ch0 = (c0 >> 3) as usize;
                let ch1 = ch0 + 1;
                for ch in [ch0, ch1] {
                    if ch < (1usize << PROOF_TAPE_DEPTH_V2) {
                        let chunk_words = tape.chunk(ch);
                        let p = tape.merkle_path(ch);
                        push_u32_slice(&mut out, &chunk_words);
                        for sib in &p {
                            push_bytes32(&mut out, sib);
                        }
                    } else {
                        push_u32_slice(&mut out, &[0u32; 8]);
                        for _ in 0..PROOF_TAPE_DEPTH_V2 {
                            push_bytes32(&mut out, &[0u8; 32]);
                        }
                    }
                }
            }
            ProofStepPlan::SingleProofMerkle => {
                push_u32_slice(&mut out, w_proof_chunk);
                for sib in w_proof_path {
                    push_bytes32(&mut out, sib);
                }
            }
        }

        // 2) Memory witness material for step `i`
        match &plan.mem_steps[i] {
            MemStepPlan::None | MemStepPlan::CacheHitRead { .. } => {}
            MemStepPlan::CacheWrite { addr } => {
                pending_dirty.insert(*addr, w_prev_regs.u);
            }
            MemStepPlan::StaticMerkleLoad { addr, .. } => {
                let a = *addr as usize;
                let slot = live_mem.read(a);
                let mp = live_mem.merkle_path(a);
                push_u32_slice(&mut out, &slot);
                for sib in &mp {
                    push_bytes32(&mut out, sib);
                }
            }
            MemStepPlan::StaticMerkleStore { addr } => {
                let a = *addr as usize;
                let (old, mp) = live_mem.write(a, w_prev_regs.u);
                push_u32_slice(&mut out, &old);
                for sib in &mp {
                    push_bytes32(&mut out, sib);
                }
            }
            MemStepPlan::DynamicMerkleOp { flush_addrs } => {
                for &fa in flush_addrs {
                    let val = pending_dirty
                        .remove(&fa)
                        .expect("dirty static slot missing during flush");
                    let (old, mp) = live_mem.write(fa as usize, val);
                    push_u32_slice(&mut out, &old);
                    for sib in &mp {
                        push_bytes32(&mut out, sib);
                    }
                }
                let inst = &path.pins[i].inst;
                let idx_reg = (inst.aux & 7) as usize;
                let resolved = inst
                    .imm0
                    .checked_add(w_prev_regs.r[idx_reg])
                    .ok_or("dynamic addr overflow")? as usize;
                if inst.sub_op == MTV2_MEM_STORE {
                    let (old, mp) = live_mem.write(resolved, w_prev_regs.u);
                    push_u32_slice(&mut out, &old);
                    for sib in &mp {
                        push_bytes32(&mut out, sib);
                    }
                } else {
                    let slot = live_mem.read(resolved);
                    let mp = live_mem.merkle_path(resolved);
                    push_u32_slice(&mut out, &slot);
                    for sib in &mp {
                        push_bytes32(&mut out, sib);
                    }
                }
            }
        }
    }

    // Final sorted flush of remaining dirty static addresses
    for &fa in &plan.final_mem_flushes {
        let val = pending_dirty
            .remove(&fa)
            .expect("final dirty static slot missing");
        let (old, mp) = live_mem.write(fa as usize, val);
        push_u32_slice(&mut out, &old);
        for sib in &mp {
            push_bytes32(&mut out, sib);
        }
    }
    if live_mem.root() != last.next.mem_root {
        return Err("post-window live_mem root != last.next.mem_root".into());
    }
    assert_eq!(out.len(), plan.witness_bit_len());
    Ok(out)
}

// ---------------------------------------------------------------------------
// Fused Macro Boolean Circuit Synthesis
// ---------------------------------------------------------------------------

struct ActiveProofBatch {
    words: [Word32; 16],
    c0_low3: [W; 3],
    /// In-bounds flag for the `t`-th word is computed dynamically against `cur_cursor < proof_len`.
    _len: usize,
}

fn mux_word32_16<C: CircuitContext>(
    c: &mut C,
    words: &[Word32; 16],
    idx: &[W; 4],
) -> Word32 {
    let mut lvl1: [Word32; 8] = std::array::from_fn(|k| {
        select_word32(c, idx[0], &words[2 * k], &words[2 * k + 1])
    });
    let mut lvl2: [Word32; 4] = std::array::from_fn(|k| {
        select_word32(c, idx[1], &lvl1[2 * k], &lvl1[2 * k + 1])
    });
    let lvl3: [Word32; 2] = std::array::from_fn(|k| {
        select_word32(c, idx[2], &lvl2[2 * k], &lvl2[2 * k + 1])
    });
    let _ = (&mut lvl1, &mut lvl2);
    select_word32(c, idx[3], &lvl3[0], &lvl3[1])
}

fn mux_word32_8<C: CircuitContext>(c: &mut C, words: &[Word32; 8], idx: &[W; 3]) -> Word32 {
    let lvl1: [Word32; 4] =
        std::array::from_fn(|k| select_word32(c, idx[0], &words[2 * k], &words[2 * k + 1]));
    let lvl2: [Word32; 2] =
        std::array::from_fn(|k| select_word32(c, idx[1], &lvl1[2 * k], &lvl1[2 * k + 1]));
    select_word32(c, idx[2], &lvl2[0], &lvl2[1])
}

fn add_u4_const<C: CircuitContext>(c: &mut C, a: &[W; 3], k: u8) -> [W; 4] {
    let kb: [W; 4] = std::array::from_fn(|i| if ((k >> i) & 1) == 1 { TRUE_WIRE } else { FALSE_WIRE });
    let ab: [W; 4] = [a[0], a[1], a[2], FALSE_WIRE];
    let mut out = [FALSE_WIRE; 4];
    let mut carry = FALSE_WIRE;
    for i in 0..4 {
        let s = g::xor(c, ab[i], kb[i]);
        out[i] = g::xor(c, s, carry);
        let c1 = g::and(c, ab[i], kb[i]);
        let c2 = g::and(c, s, carry);
        carry = g::xor(c, c1, c2);
    }
    out
}

/// Emit the fused `W`-step (`1..=64`) Boolean verifier circuit for `path` under `plan`.
/// Enforces ZOO-03 fail-closed cryptographic path/plan binding before reading any wire.
pub fn step_circuit_v2_fused_macro<C: CircuitContext>(
    path: &FusedMemPathV2,
    plan: &CompiledMacroPlan,
    c: &mut C,
    wires: &Vec<WireId>,
) -> WireId {
    plan.verify_bound_to(path)
        .expect("ZOO-03 fail-closed: CompiledMacroPlan is not bound to FusedMemPathV2");
    assert_eq!(wires.len(), plan.witness_bit_len());
    let mut rd = WireReader::new(wires);
    let entry_sh = rd.digest256();
    let exit_sh = rd.digest256();
    let entry = rd.header();
    let mut regs = rd.regs();
    let mut tr = rd.tr();

    let mut checks: Vec<W> = Vec::with_capacity(64 + path.len() * 8);
    let zero_w32 = [FALSE_WIRE; 32];

    // 1. Entry boundary authentication (ONCE for all W steps!)
    let got_entry_sh = hash_header_v2_circuit(c, &entry);
    checks.push(digest256_eq(c, &got_entry_sh, &entry_sh));
    let got_entry_regs = hash_regs_v2_circuit(c, &regs);
    checks.push(digest256_eq(c, &got_entry_regs, &entry.regs_hash));
    let got_entry_tr = hash_tr_v2_circuit(c, &tr);
    checks.push(digest256_eq(c, &got_entry_tr, &entry.tr_hash));

    // Bind entry header to the authenticated ROM path & start_step!
    checks.push(g::not(c, entry.halted));
    checks.push(pinned_digest_eq(c, &entry.program_id, &path.program_id));
    checks.push(pinned_digest_eq(c, &entry.code_root, &path.code_root));
    checks.push(word32_eq(c, &entry.pc, &const_word32(path.pins[0].pc)));
    checks.push(word32_eq(
        c,
        &entry.step_index,
        &const_word32(path.start_step),
    ));
    checks.push(word32_le(
        c,
        &entry.proof_len,
        &const_word32(PROOF_TAPE_WORDS_V2 as u32),
    ));

    // Live VM state carried purely in circuit wires across all W steps!
    let mut cur_cursor = entry.proof_cursor;
    let mut cur_acc_ok = entry.acc_ok;
    let mut cur_halted = FALSE_WIRE;
    let mut cur_mem_root = entry.mem_root;

    // Static-address write-back / read-through wire cache (only populated when mem_access_aggregation=true)
    let mut mem_cache: BTreeMap<u32, [Word32; 8]> = BTreeMap::new();
    let mut proof_batches: BTreeMap<usize, ActiveProofBatch> = BTreeMap::new();

    let flush_static_slot =
        |c: &mut C,
         rd: &mut WireReader<'_>,
         checks: &mut Vec<W>,
         mem_root: &mut Digest256,
         addr: u32,
         new_val: &[Word32; 8]| {
            let old_slot = rd.word32_arr::<8>();
            let mem_path: [Digest256; MEM_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
            let addr_w = const_word32(addr);
            let old_leaf = hash_tagged_slot_circuit(c, 0x00, &addr_w, &old_slot);
            let got_old =
                sha256_merkle_root_from_path(c, &old_leaf, &addr_w[..MEM_DEPTH_V2], &mem_path);
            checks.push(digest256_eq(c, &got_old, mem_root));
            let new_leaf = hash_tagged_slot_circuit(c, 0x00, &addr_w, new_val);
            *mem_root =
                sha256_merkle_root_from_path(c, &new_leaf, &addr_w[..MEM_DEPTH_V2], &mem_path);
        };

    // 2. Execute all W steps directly in wires with compile-time specialized datapaths!
    for (i, pin) in path.pins.iter().enumerate() {
        let inst = &pin.inst;
        let next_pc_expected = path.next_pc_at(i);

        // 2a. Proof-tape batch fetch if this step opens a 2-chunk batch
        if let ProofStepPlan::BatchStart { batch_id, batch_len } = plan.proof_steps[i] {
            let chunk0 = rd.word32_arr::<8>();
            let path0: [Digest256; PROOF_TAPE_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
            let chunk1 = rd.word32_arr::<8>();
            let path1: [Digest256; PROOF_TAPE_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());

            let c0_lt_len = word32_lt(c, &cur_cursor, &entry.proof_len);
            let mut ch0_idx = [FALSE_WIRE; 32];
            ch0_idx[0..29].copy_from_slice(&cur_cursor[3..32]);
            let leaf0 = hash_tagged_slot_circuit(c, 0x02, &ch0_idx, &chunk0);
            let root0 = sha256_merkle_root_from_path(
                c,
                &leaf0,
                &ch0_idx[..PROOF_TAPE_DEPTH_V2],
                &path0,
            );
            let r0_ok = digest256_eq(c, &root0, &entry.proof_tape_root);
            checks.push(g::mux(c, c0_lt_len, TRUE_WIRE, r0_ok));

            // Determine whether any in-bounds read in this batch crosses into chunk1 = ch0_idx + 1!
            let (ch1_idx, ch1_ov) = word32_plus_one(c, &ch0_idx);
            let ch1_start_word: Word32 = std::array::from_fn(|b| {
                if b < 3 {
                    FALSE_WIRE
                } else {
                    ch1_idx[b - 3]
                }
            });
            let ch1_in_len = word32_lt(c, &ch1_start_word, &entry.proof_len);
            let c0_low3 = [cur_cursor[0], cur_cursor[1], cur_cursor[2]];
            let end_off = add_u4_const(c, &c0_low3, (batch_len - 1) as u8);
            let crosses_chunk = end_off[3]; // true iff (c0 & 7) + (batch_len - 1) >= 8
            let not_ch1_ov = g::not(c, ch1_ov);
            let need_ch1 = ff::and_all_safe(
                c,
                &[c0_lt_len, crosses_chunk, not_ch1_ov, ch1_in_len],
            );
            let leaf1 = hash_tagged_slot_circuit(c, 0x02, &ch1_idx, &chunk1);
            let root1 = sha256_merkle_root_from_path(
                c,
                &leaf1,
                &ch1_idx[..PROOF_TAPE_DEPTH_V2],
                &path1,
            );
            let r1_ok = digest256_eq(c, &root1, &entry.proof_tape_root);
            checks.push(g::mux(c, need_ch1, TRUE_WIRE, r1_ok));

            let mut words = [zero_w32; 16];
            words[0..8].copy_from_slice(&chunk0);
            words[8..16].copy_from_slice(&chunk1);
            proof_batches.insert(
                batch_id,
                ActiveProofBatch {
                    words,
                    c0_low3,
                    _len: batch_len,
                },
            );
        }

        // 2b. Specialized opcode execution
        match inst.sub_op {
            MTV2_SET_CONST_U0 => {
                // ZERO non-free gates! Compile-time verified `inst.imm0 < P`.
                regs.u[0] = const_word32(inst.imm0);
            }
            MTV2_REG_ROUTE => {
                let mode = (inst.imm0 & 0xFF) as u8;
                let a = ((inst.imm0 >> 8) & 0xF) as usize;
                let b = ((inst.imm0 >> 16) & 0xF) as usize;
                match mode {
                    RR_U_TO_U => regs.u[a] = regs.u[b],
                    RR_U0_TO_Q_COORD => {
                        checks.push(word32_is_canonical_koala(c, &regs.u[0]));
                        regs.q[a][b] = regs.u[0];
                    }
                    RR_Q_COORD_TO_U0 => regs.u[0] = regs.q[a][b],
                    RR_Q_TO_Q => regs.q[a] = regs.q[b],
                    RR_U_TO_Q => {
                        for k in 0..5 {
                            checks.push(word32_is_canonical_koala(c, &regs.u[k]));
                            regs.q[a][k] = regs.u[k];
                        }
                    }
                    RR_Q_TO_U => {
                        for k in 0..5 {
                            regs.u[k] = regs.q[a][k];
                        }
                        for k in 5..8 {
                            regs.u[k] = zero_w32;
                        }
                    }
                    RR_CONST_TO_Q => {
                        regs.q[a] = [
                            const_word32(inst.imm1),
                            zero_w32,
                            zero_w32,
                            zero_w32,
                            zero_w32,
                        ];
                    }
                    RR_ZERO_U => regs.u = [zero_w32; 8],
                    RR_U_TO_R => regs.r[a] = regs.u[b],
                    RR_R_TO_U => regs.u[a] = regs.r[b],
                    _ => unreachable!("validated at compile time"),
                }
            }
            MTV2_R_ALU => {
                let op = inst.flags & 0x0F;
                let use_src = (inst.flags & 0x80) != 0;
                let dst = (inst.aux & 7) as usize;
                let src = ((inst.aux >> 4) & 7) as usize;
                let lhs = regs.r[dst];
                let rhs = if use_src {
                    regs.r[src]
                } else {
                    const_word32(inst.imm0)
                };
                let res = match op {
                    ALU_MOV => rhs,
                    ALU_ADD => {
                        let (v, ov) = word32_add_checked(c, &lhs, &rhs);
                        checks.push(g::not(c, ov));
                        v
                    }
                    ALU_SUB => {
                        let (v, uv) = word32_sub_checked(c, &lhs, &rhs);
                        checks.push(g::not(c, uv));
                        v
                    }
                    ALU_SHL1 => {
                        checks.push(g::not(c, lhs[31]));
                        std::array::from_fn(|k| if k == 0 { FALSE_WIRE } else { lhs[k - 1] })
                    }
                    ALU_SHR1 => {
                        std::array::from_fn(|k| if k == 31 { FALSE_WIRE } else { lhs[k + 1] })
                    }
                    ALU_AND => std::array::from_fn(|k| g::and(c, lhs[k], rhs[k])),
                    ALU_XOR => std::array::from_fn(|k| g::xor(c, lhs[k], rhs[k])),
                    ALU_SHL3 => {
                        checks.push(bits_all_zero(c, &lhs[29..32]));
                        std::array::from_fn(|k| if k < 3 { FALSE_WIRE } else { lhs[k - 3] })
                    }
                    _ => unreachable!(),
                };
                regs.r[dst] = res;
            }
            MTV2_BRANCH => {
                let op = inst.flags & 0x0F;
                let use_rb = (inst.flags & 0x10) != 0;
                let ra = (inst.aux & 7) as usize;
                let rb = ((inst.aux >> 4) & 7) as usize;
                let lhs = regs.r[ra];
                let rhs = if use_rb {
                    regs.r[rb]
                } else {
                    const_word32(inst.imm0)
                };
                if matches!(op, BR_TR_INPUT_FULL | BR_TR_NEED_DUPLEX) {
                    let in_eq: [W; 9] =
                        std::array::from_fn(|k| byte_eq_const(c, &tr.input_len, k as u8));
                    let out_eq: [W; 9] =
                        std::array::from_fn(|k| byte_eq_const(c, &tr.output_len, k as u8));
                    let in_le8 = ff::or_all_safe(c, &in_eq);
                    let out_le8 = ff::or_all_safe(c, &out_eq);
                    checks.push(g::and(c, in_le8, out_le8));
                }
                let cond_val = match op {
                    BR_EQ | BR_ASSERT_EQ => word32_eq(c, &lhs, &rhs),
                    BR_NE => {
                        let e = word32_eq(c, &lhs, &rhs);
                        g::not(c, e)
                    }
                    BR_LT => word32_lt(c, &lhs, &rhs),
                    BR_GE => {
                        let lt = word32_lt(c, &lhs, &rhs);
                        g::not(c, lt)
                    }
                    BR_ASSERT_LE => word32_le(c, &lhs, &rhs),
                    BR_ASSERT_FALSE => FALSE_WIRE,
                    BR_TR_INPUT_FULL => byte_eq_const(c, &tr.input_len, 8),
                    BR_TR_NEED_DUPLEX => {
                        let in_zero = byte_eq_const(c, &tr.input_len, 0);
                        let out_zero = byte_eq_const(c, &tr.output_len, 0);
                        let in_nz = g::not(c, in_zero);
                        ff::or_all_safe(c, &[in_nz, out_zero])
                    }
                    _ => unreachable!(),
                };
                if matches!(op, BR_ASSERT_EQ | BR_ASSERT_LE | BR_ASSERT_FALSE) {
                    // Asserting branches always fall through to `inst.next_pc` and fold into `acc_ok`!
                    assert_eq!(next_pc_expected, inst.next_pc);
                    cur_acc_ok = g::and(c, cur_acc_ok, cond_val);
                } else {
                    // Conditional branch: check that `cond_val` selects `next_pc_expected`!
                    if inst.next_pc != inst.branch_pc {
                        if next_pc_expected == inst.branch_pc {
                            checks.push(cond_val);
                        } else {
                            checks.push(g::not(c, cond_val));
                        }
                    }
                }
            }
            MTV2_PROOF_READ_WORD => {
                let cur_lt_len = word32_lt(c, &cur_cursor, &entry.proof_len);
                let proof_word = match plan.proof_steps[i] {
                    ProofStepPlan::BatchStart { batch_id, .. } => {
                        let b = &proof_batches[&batch_id];
                        let off_w = [b.c0_low3[0], b.c0_low3[1], b.c0_low3[2], FALSE_WIRE];
                        mux_word32_16(c, &b.words, &off_w)
                    }
                    ProofStepPlan::BatchMember { batch_id, offset } => {
                        let b = &proof_batches[&batch_id];
                        let off_w = add_u4_const(c, &b.c0_low3, offset as u8);
                        mux_word32_16(c, &b.words, &off_w)
                    }
                    ProofStepPlan::SingleProofMerkle => {
                        let proof_chunk = rd.word32_arr::<8>();
                        let proof_path: [Digest256; PROOF_TAPE_DEPTH_V2] =
                            std::array::from_fn(|_| rd.digest256());
                        let mut chunk_idx = [FALSE_WIRE; 32];
                        chunk_idx[0..29].copy_from_slice(&cur_cursor[3..32]);
                        let leaf = hash_tagged_slot_circuit(c, 0x02, &chunk_idx, &proof_chunk);
                        let got = sha256_merkle_root_from_path(
                            c,
                            &leaf,
                            &chunk_idx[..PROOF_TAPE_DEPTH_V2],
                            &proof_path,
                        );
                        let ok = digest256_eq(c, &got, &entry.proof_tape_root);
                        checks.push(g::mux(c, cur_lt_len, TRUE_WIRE, ok));
                        mux_word32_8(
                            c,
                            &proof_chunk,
                            &[cur_cursor[0], cur_cursor[1], cur_cursor[2]],
                        )
                    }
                    ProofStepPlan::None => unreachable!(),
                };
                let canon = word32_is_canonical_koala(c, &proof_word);
                let read_ok = g::and(c, cur_lt_len, canon);
                regs.u[0] = select_word32(c, read_ok, &zero_w32, &proof_word);
                let (cur_p1, _) = word32_plus_one(c, &cur_cursor);
                cur_cursor = select_word32(c, cur_lt_len, &cur_cursor, &cur_p1);
                cur_acc_ok = g::and(c, cur_acc_ok, read_ok);
            }
            MTV2_PROOF_READ_AT => {
                let proof_chunk = rd.word32_arr::<8>();
                let proof_path: [Digest256; PROOF_TAPE_DEPTH_V2] =
                    std::array::from_fn(|_| rd.digest256());
                let (tape_addr, ov) = if (inst.flags & 1) != 0 {
                    word32_add_checked(
                        c,
                        &const_word32(inst.imm0),
                        &regs.r[(inst.aux & 7) as usize],
                    )
                } else {
                    (const_word32(inst.imm0), FALSE_WIRE)
                };
                let in_len = word32_lt(c, &tape_addr, &entry.proof_len);
                let not_ov = g::not(c, ov);
                let in_bounds = g::and(c, not_ov, in_len);
                let mut chunk_idx = [FALSE_WIRE; 32];
                chunk_idx[0..29].copy_from_slice(&tape_addr[3..32]);
                let leaf = hash_tagged_slot_circuit(c, 0x02, &chunk_idx, &proof_chunk);
                let got = sha256_merkle_root_from_path(
                    c,
                    &leaf,
                    &chunk_idx[..PROOF_TAPE_DEPTH_V2],
                    &proof_path,
                );
                let root_ok = digest256_eq(c, &got, &entry.proof_tape_root);
                checks.push(g::mux(c, in_bounds, TRUE_WIRE, root_ok));
                let word = mux_word32_8(
                    c,
                    &proof_chunk,
                    &[tape_addr[0], tape_addr[1], tape_addr[2]],
                );
                let canon = word32_is_canonical_koala(c, &word);
                let read_ok = g::and(c, in_bounds, canon);
                regs.u[0] = select_word32(c, read_ok, &zero_w32, &word);
                cur_acc_ok = g::and(c, cur_acc_ok, read_ok);
            }
            MTV2_MEM_LOAD | MTV2_ASSERT_U_EQ_MEM => {
                let slot_val: [Word32; 8] = match &plan.mem_steps[i] {
                    MemStepPlan::CacheHitRead { addr } => mem_cache[addr],
                    MemStepPlan::StaticMerkleLoad { addr, cache_insert } => {
                        let slot = rd.word32_arr::<8>();
                        let mp: [Digest256; MEM_DEPTH_V2] =
                            std::array::from_fn(|_| rd.digest256());
                        assert!((*addr as usize) < (1usize << MEM_DEPTH_V2));
                        let addr_w = const_word32(*addr);
                        let leaf = hash_tagged_slot_circuit(c, 0x00, &addr_w, &slot);
                        let got = sha256_merkle_root_from_path(
                            c,
                            &leaf,
                            &addr_w[..MEM_DEPTH_V2],
                            &mp,
                        );
                        checks.push(digest256_eq(c, &got, &cur_mem_root));
                        if *cache_insert {
                            mem_cache.insert(*addr, slot);
                        }
                        slot
                    }
                    MemStepPlan::DynamicMerkleOp { flush_addrs } => {
                        for &fa in flush_addrs {
                            let val = mem_cache[&fa];
                            flush_static_slot(c, &mut rd, &mut checks, &mut cur_mem_root, fa, &val);
                        }
                        mem_cache.clear();
                        let slot = rd.word32_arr::<8>();
                        let mp: [Digest256; MEM_DEPTH_V2] =
                            std::array::from_fn(|_| rd.digest256());
                        let (addr_w, ov) = word32_add_checked(
                            c,
                            &const_word32(inst.imm0),
                            &regs.r[(inst.aux & 7) as usize],
                        );
                        checks.push(g::not(c, ov));
                        checks.push(word32_upper_zero(c, &addr_w, MEM_DEPTH_V2));
                        let leaf = hash_tagged_slot_circuit(c, 0x00, &addr_w, &slot);
                        let got = sha256_merkle_root_from_path(
                            c,
                            &leaf,
                            &addr_w[..MEM_DEPTH_V2],
                            &mp,
                        );
                        checks.push(digest256_eq(c, &got, &cur_mem_root));
                        slot
                    }
                    _ => unreachable!(),
                };
                if inst.sub_op == MTV2_MEM_LOAD {
                    regs.u = slot_val;
                } else {
                    let cnt = inst.imm1 as usize;
                    let mut eq_all = TRUE_WIRE;
                    for lane in 0..cnt {
                        let leq = word32_eq(c, &regs.u[lane], &slot_val[lane]);
                        eq_all = g::and(c, eq_all, leq);
                    }
                    cur_acc_ok = g::and(c, cur_acc_ok, eq_all);
                }
            }
            MTV2_MEM_STORE => match &plan.mem_steps[i] {
                MemStepPlan::CacheWrite { addr } => {
                    assert!((*addr as usize) < (1usize << MEM_DEPTH_V2));
                    mem_cache.insert(*addr, regs.u);
                }
                MemStepPlan::StaticMerkleStore { addr } => {
                    assert!((*addr as usize) < (1usize << MEM_DEPTH_V2));
                    let new_val = regs.u;
                    flush_static_slot(c, &mut rd, &mut checks, &mut cur_mem_root, *addr, &new_val);
                }
                MemStepPlan::DynamicMerkleOp { flush_addrs } => {
                    for &fa in flush_addrs {
                        let val = mem_cache[&fa];
                        flush_static_slot(c, &mut rd, &mut checks, &mut cur_mem_root, fa, &val);
                    }
                    mem_cache.clear();
                    let old_slot = rd.word32_arr::<8>();
                    let mp: [Digest256; MEM_DEPTH_V2] = std::array::from_fn(|_| rd.digest256());
                    let (addr_w, ov) = word32_add_checked(
                        c,
                        &const_word32(inst.imm0),
                        &regs.r[(inst.aux & 7) as usize],
                    );
                    checks.push(g::not(c, ov));
                    checks.push(word32_upper_zero(c, &addr_w, MEM_DEPTH_V2));
                    let old_leaf = hash_tagged_slot_circuit(c, 0x00, &addr_w, &old_slot);
                    let got_old = sha256_merkle_root_from_path(
                        c,
                        &old_leaf,
                        &addr_w[..MEM_DEPTH_V2],
                        &mp,
                    );
                    checks.push(digest256_eq(c, &got_old, &cur_mem_root));
                    let new_leaf = hash_tagged_slot_circuit(c, 0x00, &addr_w, &regs.u);
                    cur_mem_root = sha256_merkle_root_from_path(
                        c,
                        &new_leaf,
                        &addr_w[..MEM_DEPTH_V2],
                        &mp,
                    );
                }
                _ => unreachable!(),
            },
            MTV2_TR_OBSERVE_U0 => {
                let in_eq: [W; 8] =
                    std::array::from_fn(|k| byte_eq_const(c, &tr.input_len, k as u8));
                let out_eq: [W; 9] =
                    std::array::from_fn(|k| byte_eq_const(c, &tr.output_len, k as u8));
                checks.push(ff::or_all_safe(c, &in_eq));
                checks.push(ff::or_all_safe(c, &out_eq));
                checks.push(word32_is_canonical_koala(c, &regs.u[0]));
                tr.output_len = const_byte(0);
                tr.output_buf = [zero_w32; 8];
                for k in 0..8 {
                    tr.input_buf[k] = select_word32(c, in_eq[k], &tr.input_buf[k], &regs.u[0]);
                }
                let mut new_len = const_byte(0);
                for k in 0..8u8 {
                    let kp1 = const_byte(k + 1);
                    for b in 0..8 {
                        new_len[b] = g::mux(c, in_eq[k as usize], new_len[b], kp1[b]);
                    }
                }
                tr.input_len = new_len;
            }
            MTV2_TR_SQUEEZE_U0 => {
                let out_eq: [W; 9] =
                    std::array::from_fn(|k| byte_eq_const(c, &tr.output_len, k as u8));
                checks.push(byte_eq_const(c, &tr.input_len, 0));
                checks.push(ff::or_all_safe(c, &out_eq[1..9]));
                let mut popped = zero_w32;
                let mut new_len = const_byte(0);
                for k in 1..=8usize {
                    let km1 = k - 1;
                    popped = select_word32(c, out_eq[k], &popped, &tr.output_buf[km1]);
                    tr.output_buf[km1] =
                        select_word32(c, out_eq[k], &tr.output_buf[km1], &zero_w32);
                    let km1_b = const_byte(km1 as u8);
                    for b in 0..8 {
                        new_len[b] = g::mux(c, out_eq[k], new_len[b], km1_b[b]);
                    }
                }
                tr.output_len = new_len;
                checks.push(word32_is_canonical_koala(c, &popped));
                regs.u[0] = popped;
            }
            MTV2_TR_POW_CHECK => {
                let pow_bits = inst.imm0 as usize;
                let pow_ok = if pow_bits == 0 {
                    TRUE_WIRE
                } else {
                    bits_all_zero(c, &regs.u[0][0..pow_bits])
                };
                cur_acc_ok = g::and(c, cur_acc_ok, pow_ok);
            }
            MTV2_ASSERT_U0_EQ_IMM => {
                let ok = word32_eq(c, &regs.u[0], &const_word32(inst.imm0));
                cur_acc_ok = g::and(c, cur_acc_ok, ok);
            }
            MTV2_TR_SLOT_IO => {
                let part = (inst.imm0 & 0x0F) as usize;
                let is_load = ((inst.imm0 >> 4) & 1) != 0;
                if !is_load {
                    match part {
                        0 => regs.u = std::array::from_fn(|k| tr.sponge[k]),
                        1 => regs.u = std::array::from_fn(|k| tr.sponge[8 + k]),
                        2 => regs.u = tr.input_buf,
                        3 => regs.u = tr.output_buf,
                        4 => {
                            let in_eq: [W; 9] =
                                std::array::from_fn(|k| byte_eq_const(c, &tr.input_len, k as u8));
                            let out_eq: [W; 9] =
                                std::array::from_fn(|k| byte_eq_const(c, &tr.output_len, k as u8));
                            let in_le8 = ff::or_all_safe(c, &in_eq);
                            let out_le8 = ff::or_all_safe(c, &out_eq);
                            checks.push(g::and(c, in_le8, out_le8));
                            let mut lens = [zero_w32; 8];
                            lens[0][0..8].copy_from_slice(&tr.input_len);
                            lens[1][0..8].copy_from_slice(&tr.output_len);
                            regs.u = select_u8_words(c, TRUE_WIRE, &regs.u, &lens);
                        }
                        _ => unreachable!(),
                    }
                } else {
                    match part {
                        0..=3 => {
                            for k in 0..8 {
                                checks.push(word32_is_canonical_koala(c, &regs.u[k]));
                            }
                            match part {
                                0 => tr.sponge[0..8].copy_from_slice(&regs.u),
                                1 => tr.sponge[8..16].copy_from_slice(&regs.u),
                                2 => tr.input_buf = regs.u,
                                3 => tr.output_buf = regs.u,
                                _ => unreachable!(),
                            }
                        }
                        4 => {
                            checks.push(word32_le(c, &regs.u[0], &const_word32(8)));
                            checks.push(word32_le(c, &regs.u[1], &const_word32(8)));
                            tr.input_len.copy_from_slice(&regs.u[0][0..8]);
                            tr.output_len.copy_from_slice(&regs.u[1][0..8]);
                        }
                        _ => unreachable!(),
                    }
                }
            }
            MTV2_HALT => {
                let len_ok = word32_eq(c, &cur_cursor, &entry.proof_len);
                cur_acc_ok = g::and(c, cur_acc_ok, len_ok);
                cur_halted = TRUE_WIRE;
            }
            _ => unreachable!(),
        }
    }

    // 3. Final flush of remaining dirty static memory slots
    for &fa in &plan.final_mem_flushes {
        let val = mem_cache[&fa];
        flush_static_slot(c, &mut rd, &mut checks, &mut cur_mem_root, fa, &val);
    }
    rd.assert_exhausted();

    // 4. Exit boundary authentication (ONCE for all W steps!)
    let exit_regs_hash = hash_regs_v2_circuit(c, &regs);
    let exit_tr_hash = hash_tr_v2_circuit(c, &tr);
    let exit_header = HeaderV2Wires {
        step_index: const_word32(path.start_step + path.len() as u32),
        pc: const_word32(path.exit.pc),
        proof_cursor: cur_cursor,
        proof_len: entry.proof_len,
        acc_ok: cur_acc_ok,
        halted: cur_halted,
        program_id: entry.program_id,
        code_root: entry.code_root,
        proof_tape_root: entry.proof_tape_root,
        statement_vk_root: entry.statement_vk_root,
        mem_root: cur_mem_root,
        tr_hash: exit_tr_hash,
        leaf24_hash: entry.leaf24_hash,
        regs_hash: exit_regs_hash,
    };
    let got_exit_sh = hash_header_v2_circuit(c, &exit_header);
    checks.push(digest256_eq(c, &got_exit_sh, &exit_sh));

    ff::and_all_safe(c, &checks)
}

/// Fallible plain evaluation enforcing ZOO-03 path/plan binding without panicking on mismatch.
pub fn try_eval_fused_macro_plain(
    path: &FusedMemPathV2,
    plan: &CompiledMacroPlan,
    bits: Vec<bool>,
) -> Result<(bool, u64), String> {
    plan.verify_bound_to(path)?;
    if bits.len() != plan.witness_bit_len() {
        return Err(format!(
            "witness bit len {} != plan witness_bit_len {}",
            bits.len(),
            plan.witness_bit_len()
        ));
    }
    let r: StreamingResult<_, _, bool> = CircuitBuilder::run_streaming(
        PlainBitsInV2(bits),
        ExecuteMode::with_capacity(1 << 20),
        |c, w| step_circuit_v2_fused_macro(path, plan, c, w),
    );
    Ok((r.output_value, r.gate_count.nonfree_gate_count()))
}

/// Evaluate a fused macro circuit in plain `ExecuteMode` and return `(verdict, nonfree_gates)`.
pub fn eval_fused_macro_plain(
    path: &FusedMemPathV2,
    plan: &CompiledMacroPlan,
    bits: Vec<bool>,
) -> (bool, u64) {
    try_eval_fused_macro_plain(path, plan, bits)
        .expect("ZOO-03 fail-closed: path/plan binding or witness length failed")
}

#[cfg(test)]
mod zoo03_path_plan_binding_tests {
    use super::*;
    use crate::trace_vm::StepKind;
    use crate::trace_vm_v2::{
        BR_ASSERT_EQ, InstructionV2, MTV2_BRANCH, MTV2_HALT, MTV2_R_ALU, MTV2_SET_CONST_U0,
        ProgramImageV2,
    };

    fn synthetic_test_program() -> ProgramImageV2 {
        let insts = vec![
            InstructionV2 {
                kind: StepKind::MemAndTranscript as u8,
                sub_op: MTV2_SET_CONST_U0,
                flags: 0,
                aux: 0,
                imm0: 42,
                imm1: 0,
                next_pc: 1,
                branch_pc: 1,
            },
            InstructionV2 {
                kind: StepKind::MemAndTranscript as u8,
                sub_op: MTV2_SET_CONST_U0,
                flags: 0,
                aux: 0,
                imm0: 99,
                imm1: 0,
                next_pc: 2,
                branch_pc: 2,
            },
            InstructionV2 {
                kind: StepKind::MemAndTranscript as u8,
                sub_op: MTV2_BRANCH,
                flags: BR_ASSERT_EQ,
                aux: 0,
                imm0: 0,
                imm1: 0,
                next_pc: 3,
                branch_pc: 1, // deliberately distinct from next_pc for asserting-branch test!
            },
            InstructionV2 {
                kind: StepKind::MemAndTranscript as u8,
                sub_op: MTV2_R_ALU,
                flags: 0,
                aux: 0,
                imm0: 7,
                imm1: 0,
                next_pc: 4,
                branch_pc: 4,
            },
            InstructionV2 {
                kind: StepKind::MemAndTranscript as u8,
                sub_op: MTV2_HALT,
                flags: 0,
                aux: 0,
                imm0: 0,
                imm1: 0,
                next_pc: 4,
                branch_pc: 4,
            },
        ];
        ProgramImageV2::build(
            "test/zoo03-binding/v1",
            "test-profile",
            [0x11u8; 32],
            insts,
            4,
            0,
            0,
            16,
        )
    }

    #[test]
    fn zoo03_rejects_mismatched_path_plan_start_step_opt_and_tampered_digest() {
        let prog = synthetic_test_program();
        let path_a = FusedMemPathV2::checked(&prog, prog.program_id, 0, &[0, 1], 2).unwrap();
        let path_b = FusedMemPathV2::checked(&prog, prog.program_id, 0, &[1, 2], 3).unwrap();
        let path_shifted = FusedMemPathV2::checked(&prog, prog.program_id, 5, &[0, 1], 2).unwrap();

        let plan_a = CompiledMacroPlan::compile(&path_a, MacroOptConfig::FULL);
        assert!(plan_a.verify_bound_to(&path_a).is_ok());

        // 1. Mismatched PC sequence of identical width MUST fail!
        assert!(plan_a.verify_bound_to(&path_b).is_err());
        assert!(try_eval_fused_macro_plain(&path_b, &plan_a, vec![false; plan_a.witness_bit_len()]).is_err());

        // 2. Mismatched start_step MUST fail!
        assert!(plan_a.verify_bound_to(&path_shifted).is_err());

        // 3. Mismatched program_id / code_root MUST fail!
        let mut bad_prog_path = path_a.clone();
        bad_prog_path.program_id[0] ^= 1;
        assert!(plan_a.verify_bound_to(&bad_prog_path).is_err());
        let mut bad_code_path = path_a.clone();
        bad_code_path.code_root[0] ^= 1;
        assert!(plan_a.verify_bound_to(&bad_code_path).is_err());

        // 4. Mismatched MacroOptConfig produces distinct descriptor_id & plan_digest!
        let plan_fused_only = CompiledMacroPlan::compile(&path_a, MacroOptConfig::FUSED_ONLY);
        assert_ne!(plan_a.path_descriptor_id, plan_fused_only.path_descriptor_id);
        assert_ne!(plan_a.plan_digest, plan_fused_only.plan_digest);

        // 5. Tampered plan_digest MUST fail!
        let mut tampered_plan = plan_a.clone();
        tampered_plan.plan_digest[0] ^= 0xFF;
        assert!(tampered_plan.verify_bound_to(&path_a).is_err());

        // 6. Asserting branch taking `branch_pc != next_pc` MUST be rejected at `FusedMemPathV2::checked`!
        assert!(
            FusedMemPathV2::checked(&prog, prog.program_id, 0, &[1, 2], 1).is_err(),
            "asserting branch taking branch_pc must be rejected cleanly without panic"
        );
        // Valid fallthrough (`2 -> 3`) succeeds!
        assert!(FusedMemPathV2::checked(&prog, prog.program_id, 0, &[1, 2], 3).is_ok());
    }
}
