//! Complete Proof-Independent Compiler lowering the pinned 116-bit `k=1` SPARK-Spartan-WHIR
//! verifier (`SparkVerifierSpec`, `vk_sha256`) into a deterministic, instruction-authenticated
//! `ProgramImageV2` (`WHIR-BITVM-TRACE-04B`, G1).
//!
//! Key soundness properties:
//! - `compile_spark_verifier_program_v2(spec, vk_sha256, ...)` takes ONLY trusted VK/profile
//!   parameters — NEVER proof bytes or public inputs.
//! - Therefore `program_id` and `code_root` are bit-for-bit identical across independent valid
//!   executions (`shard0`, `shard1`, ...) and across all malformed/truncated proof attempts.
//! - Zero proof-derived values ever enter via `MTV2_SET_CONST_U0`; all proof rows, pruned Merkle
//!   siblings, commitments, OOD answers, sumcheck polynomials, PoW witnesses, and transcript
//!   seals reside strictly inside authenticated `proof_tape_root` and `mem_root`.
//! - Public inputs and `raw_word_len` are bound strictly through `statement_vk_root` and the
//!   deterministic initial memory image (`MEM_SLOT_PI_BASE`, `MEM_SLOT_META_RAW_LEN`).

use spartan_whir::{PoseidonProof, QuinticExtension as EF};

use crate::{
    poseidon::{MAX_SINGLE_SAMPLE_BITS, sampling_bits_threshold},
    spark_verifier::{
        FIXED_AUDIT_COLUMN_BITS, FIXED_VALUE_COLUMN_BITS, FramedSparkProofWords, LVSP_MAGIC,
        LVSP_VERSION, SPARK_OPENING_BRANCH_DOMAIN, SPARK_OPENING_BRANCH_END,
        SPARK_OPENING_BRANCH_MERGE, SparkVerifierSpec,
    },
    trace_vm::{
        ProofTapeTree, QA_ADD, QA_EQ_ASSERT, QA_MUL, QA_MUL_BASE, QA_MUL_X, QA_SPARTAN_CUBIC,
        QA_SPARTAN_QUAD, QA_SQUARE, QA_SUB, QA_WHIR_QUAD, RR_CONST_TO_Q, RR_Q_COORD_TO_U0,
        RR_Q_TO_Q, RR_Q_TO_U, RR_U_TO_Q, RR_U_TO_U, RR_U0_TO_Q_COORD, RR_ZERO_U, SCRATCH_BASE,
        WF_FOLD_BASE, WF_FOLD_QUINTIC, WF_HORNER_BASE, WF_POW_BASE,
        decode_bincode_public_inputs_u32, frame_poseidon_spark_proof,
    },
    trace_vm_v2::{
        ALU_ADD, ALU_AND, ALU_MOV, ALU_SHL3, ALU_SHR1, ALU_SUB, BR_EQ, BR_GE, BR_LT, BR_NE,
        CapturePolicyV2, MEM_SLOT_LEAF_S0, MEM_SLOT_LEAF_S1, MEM_SLOT_META_RAW_LEN,
        MEM_SLOT_PI_BASE, MEM_SLOT_Q_ONE, MEM_SLOT_Q_ZERO, MEM_SLOT_SAVED_TR_BASE,
        MEM_SLOT_SCRATCH_0, MEM_SLOT_SCRATCH_1, MEM_SLOT_SCRATCH_2, MEM_SLOT_SCRATCH_3,
        MEM_SLOT_SCRATCH_4, MEM_SLOT_SCRATCH_5, ProgramBuilderV2, ProgramImageV2, RR_R_TO_U,
        RR_U_TO_R, TraceRunV2, WindowTraceRunV2, execute_program_v2, execute_program_v2_window,
    },
    verifier::WhirOpeningSpec,
};
use crate::codec::{TAG_NONE, TAG_QUERY_BASE, TAG_QUERY_EXTENSION, TAG_SOME};

pub const SHZ_K1_RELATION_ID_V2: &str = "shz-k1-clearing-spark-r1cs/v1";
pub const SHZ_K1_PROFILE_ID_V2: &str = "r1_f6_4_p16-116b-johnson/v1";

// Dedicated WHIR scratch layout inside `SCRATCH_BASE..MEM_SLOTS` (4096..8192)
const WHIR_CLAIMED: u32 = SCRATCH_BASE as u32; // +0
const WHIR_PREV_COMM: u32 = SCRATCH_BASE as u32 + 1; // +1
const WHIR_SIB_SCRATCH: u32 = SCRATCH_BASE as u32 + 2; // +2
const WHIR_GRAND_SLOT: u32 = SCRATCH_BASE as u32 + 3; // +3
// Merkle multiproof loop state vars (+4..+16)
const WHIR_M_CLAIMED_SC: u32 = SCRATCH_BASE as u32 + 4;
const WHIR_M_BUF_TOG: u32 = SCRATCH_BASE as u32 + 5;
const WHIR_M_CUR_META: u32 = SCRATCH_BASE as u32 + 6;
const WHIR_M_NEXT_META: u32 = SCRATCH_BASE as u32 + 7;
const WHIR_M_NEXT_DIG: u32 = SCRATCH_BASE as u32 + 8;
const WHIR_M_CUR_NODE: u32 = SCRATCH_BASE as u32 + 9; // [idx, addr]
const WHIR_M_DST_ADDR: u32 = SCRATCH_BASE as u32 + 10;
const WHIR_M_SIB_ADDR: u32 = SCRATCH_BASE as u32 + 11;
const WHIR_M_TMP_VAL: u32 = SCRATCH_BASE as u32 + 12;
const WHIR_M_TAPE_CUR: u32 = SCRATCH_BASE as u32 + 13;
const WHIR_GAMMA_BASE: u32 = SCRATCH_BASE as u32 + 16; // +16..+64 (up to 48 gammas)

const WHIR_QUERY_IDX_BASE: u32 = SCRATCH_BASE as u32 + 64; // +64..+576 (512)
const WHIR_LEAF_BASE: u32 = SCRATCH_BASE as u32 + 576; // +576..+1088 (512)
const WHIR_FOLD_BASE: u32 = SCRATCH_BASE as u32 + 1088; // +1088..+1600 (512)
const WHIR_DIG_BUF0: u32 = SCRATCH_BASE as u32 + 1600; // +1600..+2112 (512)
const WHIR_DIG_BUF1: u32 = SCRATCH_BASE as u32 + 2112; // +2112..+2624 (512)
const WHIR_META_BUF0: u32 = SCRATCH_BASE as u32 + 2624; // +2624..+3136 (512)
const WHIR_META_BUF1: u32 = SCRATCH_BASE as u32 + 3136; // +3136..+3648 (512)
const WHIR_ROW_SCRATCH: u32 = SCRATCH_BASE as u32 + 3648; // +3648..+4160 (512)
const WHIR_STIR_VARS_BASE: u32 = SCRATCH_BASE as u32 + 4160; // +4160..+6208 (2,048)
const WHIR_FULL_RAND_BASE: u32 = SCRATCH_BASE as u32 + 6208; // +6208..+6336 (128 contiguous)
const WHIR_OOD_PTS_BASE: u32 = SCRATCH_BASE as u32 + 6336; // +6336..+12288 (5,952)

struct CompiledOpeningsLayout {
    is_base: bool,
    target_queries: usize,
    row_width: usize,
    words_per_row: usize,
    rows_tape_base: u32,
    sib_count_addr: u32,
    sibs_tape_base: u32,
}

struct CompiledWhirRoundLayout {
    comm_addr: u32,
    ood_answers: Vec<u32>,
    pow_addr: u32,
    openings: CompiledOpeningsLayout,
    sc_polys: Vec<[u32; 2]>,
    sc_pows: Vec<u32>,
}

struct CompiledWhirOpeningLayout {
    initial_ood_answers: Vec<u32>,
    initial_sc_polys: Vec<[u32; 2]>,
    initial_sc_pows: Vec<u32>,
    rounds: Vec<CompiledWhirRoundLayout>,
    final_poly: Vec<u32>,
    final_pow_addr: u32,
    final_openings: CompiledOpeningsLayout,
    final_sc_polys: Vec<[u32; 2]>,
    final_sc_pows: Vec<u32>,
}

struct CompiledSparkLayerLayout {
    rounds: Vec<[u32; 3]>,
    product_left: [u32; 4],
    product_right: [u32; 4],
    dp_left: Vec<u32>,
    dp_right: Vec<u32>,
    dp_weight: Vec<u32>,
}

struct CompiledWhirConstraint {
    gamma_addr: u32,
    first_power: usize,
    num_variables: usize,
    eq_point_addrs: Vec<Vec<u32>>,
    stir_vars_base: u32,
    stir_vars_len: usize,
}

struct SparkCompilerV2 {
    b: ProgramBuilderV2,
    persist_ptr: u32,
    tape_cursor: u32,
    total_sib_count_addr: u32,
}

impl SparkCompilerV2 {
    fn new(num_io: usize) -> Self {
        let mut persist_ptr = (MEM_SLOT_PI_BASE + num_io) as u32;
        let total_sib_count_addr = persist_ptr;
        persist_ptr += 1;
        Self {
            b: ProgramBuilderV2::new(),
            persist_ptr,
            tape_cursor: 0,
            total_sib_count_addr,
        }
    }

    fn alloc_persist(&mut self, n: u32) -> u32 {
        let a = self.persist_ptr;
        self.persist_ptr += n;
        assert!(
            (self.persist_ptr as usize) <= SCRATCH_BASE,
            "persistent VM memory overflow at {}",
            self.persist_ptr
        );
        a
    }

    // --- Primitive codegen helpers ---

    fn store_q(&mut self, addr: u32, q_reg: u8) {
        self.b.emit_reg_route(RR_Q_TO_U, q_reg, 0, 0);
        self.b.emit_mem_store(addr);
    }

    fn load_q(&mut self, addr: u32, q_reg: u8) {
        self.b.emit_mem_load(addr);
        self.b.emit_reg_route(RR_U_TO_Q, q_reg, 0, 0);
    }

    fn store_q_alloc(&mut self, q_reg: u8) -> u32 {
        let a = self.alloc_persist(1);
        self.store_q(a, q_reg);
        a
    }

    fn set_q_scalar(&mut self, q_reg: u8, val: u32) {
        self.b.emit_reg_route(RR_CONST_TO_Q, q_reg, 0, val);
    }

    fn read_word(&mut self) {
        self.b.emit_proof_read_word();
        self.tape_cursor += 1;
    }

    fn expect_proof_const(&mut self, expected: u32) {
        self.read_word();
        self.b.emit_assert_u0_eq_imm(expected);
    }

    fn read_proof_q(&mut self, dst_q: u8) {
        for ci in 0..5u8 {
            self.read_word();
            self.b.emit_reg_route(RR_U0_TO_Q_COORD, dst_q, ci, 0);
        }
    }

    fn read_proof_q_alloc(&mut self) -> u32 {
        self.read_proof_q(0);
        self.store_q_alloc(0)
    }

    fn read_proof_digest_to_u(&mut self) {
        self.read_word();
        self.b.emit_reg_route(RR_U0_TO_Q_COORD, 3, 0, 0);
        for i in 1..8u8 {
            self.read_word();
            self.b.emit_reg_route(RR_U_TO_U, i, 0, 0);
        }
        self.b.emit_reg_route(RR_Q_COORD_TO_U0, 3, 0, 0);
    }

    fn read_proof_digest_alloc(&mut self) -> u32 {
        self.read_proof_digest_to_u();
        let a = self.alloc_persist(1);
        self.b.emit_mem_store(a);
        a
    }

    fn read_proof_scalar_alloc(&mut self) -> u32 {
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.read_word();
        let a = self.alloc_persist(1);
        self.b.emit_mem_store(a);
        a
    }

    fn tr_observe_const(&mut self, val: u32) {
        self.b.emit_set_const_u0(val);
        self.b.emit_tr_observe_u0();
    }

    fn tr_observe_tag(&mut self, tag: &[u8]) {
        self.tr_observe_const(tag.len() as u32);
        for &byte in tag {
            self.tr_observe_const(byte as u32);
        }
    }

    fn tr_observe_q(&mut self, q_reg: u8) {
        for ci in 0..5u8 {
            self.b.emit_reg_route(RR_Q_COORD_TO_U0, q_reg, ci, 0);
            self.b.emit_tr_observe_u0();
        }
    }

    fn tr_observe_mem_digest(&mut self, addr: u32) {
        // Observe 8 words of digest stored in mem[addr] without mutating mem[addr]
        self.b.emit_mem_load(addr);
        self.b.emit_tr_observe_u0();
        for i in 1..8u8 {
            self.b.emit_mem_load(addr);
            self.b.emit_reg_route(RR_U_TO_U, 0, i, 0);
            self.b.emit_tr_observe_u0();
        }
    }

    fn tr_sample_ext(&mut self, dst_q: u8) {
        for ci in 0..5u8 {
            self.b.emit_tr_squeeze_u0();
            self.b.emit_reg_route(RR_U0_TO_Q_COORD, dst_q, ci, 0);
        }
    }

    fn tr_check_pow_from_mem(&mut self, pow_bits: usize, pow_addr: u32) {
        if pow_bits == 0 {
            return;
        }
        self.b.emit_mem_load(pow_addr);
        self.b.emit_tr_observe_u0();
        self.b.emit_tr_squeeze_u0();
        self.b.emit_tr_pow_check(pow_bits as u32);
    }

    fn save_tr_to_mem(&mut self, base: u32) {
        for part in 0..5u8 {
            self.b.emit_tr_slot_io(part, false);
            self.b.emit_mem_store(base + part as u32);
        }
    }

    fn load_tr_from_mem(&mut self, base: u32) {
        for part in 0..5u8 {
            self.b.emit_mem_load(base + part as u32);
            self.b.emit_tr_slot_io(part, true);
        }
    }

    /// Parse contiguous `n` quintics via a compact loop into `base..base+n`!
    fn parse_contiguous_qs_loop(&mut self, n: usize) -> Vec<u32> {
        let base = self.alloc_persist(n as u32);
        if n == 0 {
            return vec![];
        }
        self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
        let lp = self.b.new_label();
        let done = self.b.new_label();
        self.b.bind(lp);
        self.b.emit_branch_imm(BR_GE, 0, n as u32, done);
        for ci in 0..5u8 {
            self.b.emit_proof_read_word();
            self.b.emit_reg_route(RR_U0_TO_Q_COORD, 0, ci, 0);
        }
        self.b.emit_reg_route(RR_Q_TO_U, 0, 0, 0);
        self.b.emit_mem_store_idx(base, 0);
        self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
        self.b.emit_jump(lp);
        self.b.bind(done);
        self.tape_cursor += (n * 5) as u32;
        (0..n).map(|i| base + i as u32).collect()
    }

    fn parse_whir_sumcheck(&mut self, rounds: usize, pow_bits: usize) -> (Vec<[u32; 2]>, Vec<u32>) {
        self.expect_proof_const(rounds as u32);
        let flat = self.parse_contiguous_qs_loop(rounds * 2);
        let polys: Vec<[u32; 2]> = (0..rounds).map(|i| [flat[2 * i], flat[2 * i + 1]]).collect();
        let pow_len = if pow_bits > 0 { rounds } else { 0 };
        self.expect_proof_const(pow_len as u32);
        let mut pows = Vec::with_capacity(pow_len);
        for _ in 0..pow_len {
            pows.push(self.read_proof_scalar_alloc());
        }
        (polys, pows)
    }

    fn parse_whir_openings(
        &mut self,
        is_base: bool,
        target_queries: usize,
        row_width: usize,
        max_pruned_siblings: usize,
    ) -> CompiledOpeningsLayout {
        self.expect_proof_const(if is_base {
            TAG_QUERY_BASE
        } else {
            TAG_QUERY_EXTENSION
        });
        self.expect_proof_const(target_queries as u32);

        let words_per_row = if is_base { row_width } else { row_width * 5 };
        let rows_tape_base = self.tape_cursor;

        // Compact nested loop: validates every row_width header and checks `< P` on EVERY word!
        self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
        let q_lp = self.b.new_label();
        let q_done = self.b.new_label();
        self.b.bind(q_lp);
        self.b.emit_branch_imm(BR_GE, 0, target_queries as u32, q_done);
        self.b.emit_proof_read_word();
        self.b.emit_assert_u0_eq_imm(row_width as u32);
        self.b.emit_r_alu_imm(ALU_MOV, 1, 0);
        let w_lp = self.b.new_label();
        let w_done = self.b.new_label();
        self.b.bind(w_lp);
        self.b.emit_branch_imm(BR_GE, 1, words_per_row as u32, w_done);
        self.b.emit_proof_read_word();
        self.b.emit_r_alu_imm(ALU_ADD, 1, 1);
        self.b.emit_jump(w_lp);
        self.b.bind(w_done);
        self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
        self.b.emit_jump(q_lp);
        self.b.bind(q_done);
        self.tape_cursor += (target_queries * (1 + words_per_row)) as u32;

        // Read sib_count -> store in persistent slot & accumulate into total_sib_count (overflow-safe!)
        let sib_count_addr = self.read_proof_scalar_alloc();
        self.b.emit_reg_route(RR_U_TO_R, 0, 0, 0); // r0 = sib_count
        self.b.emit_assert_r_le_imm(0, max_pruned_siblings as u32);
        // Clamp r2 = (r0 <= max_pruned_siblings) ? r0 : 0 so malformed sc never overflows total!
        let sc_ok = self.b.new_label();
        let sc_after_clamp = self.b.new_label();
        self.b
            .emit_branch_imm(BR_LT, 0, (max_pruned_siblings + 1) as u32, sc_ok);
        self.b.emit_r_alu_imm(ALU_MOV, 2, 0);
        self.b.emit_jump(sc_after_clamp);
        self.b.bind(sc_ok);
        self.b.emit_r_alu_reg(ALU_MOV, 2, 0);
        self.b.bind(sc_after_clamp);
        self.b.emit_mem_load(self.total_sib_count_addr);
        self.b.emit_reg_route(RR_U_TO_R, 3, 0, 0);
        self.b.emit_r_alu_reg(ALU_ADD, 3, 2);
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.b.emit_reg_route(RR_R_TO_U, 0, 3, 0);
        self.b.emit_mem_store(self.total_sib_count_addr);

        let sibs_tape_base = self.tape_cursor;
        // Loop r1 = 0..max_pruned_siblings: read 8 words, check `< P`, assert zero-padded if r1 >= r0!
        self.b.emit_r_alu_imm(ALU_MOV, 1, 0);
        let s_lp = self.b.new_label();
        let s_done = self.b.new_label();
        self.b.bind(s_lp);
        self.b
            .emit_branch_imm(BR_GE, 1, max_pruned_siblings as u32, s_done);
        // Read 8 words into u[0..8]
        self.b.emit_proof_read_word();
        self.b.emit_reg_route(RR_U0_TO_Q_COORD, 3, 0, 0);
        for wi in 1..8u8 {
            self.b.emit_proof_read_word();
            self.b.emit_reg_route(RR_U_TO_U, wi, 0, 0);
        }
        self.b.emit_reg_route(RR_Q_COORD_TO_U0, 3, 0, 0);
        // If r1 < r0 (active sibling), skip zero check; else assert u[0..8] == [0; 8]
        let s_next = self.b.new_label();
        self.b.emit_branch_reg(BR_LT, 1, 0, s_next);
        self.b.emit_assert_u_eq_mem(MEM_SLOT_Q_ZERO as u32, 8);
        self.b.bind(s_next);
        self.b.emit_r_alu_imm(ALU_ADD, 1, 1);
        self.b.emit_jump(s_lp);
        self.b.bind(s_done);
        self.tape_cursor += (max_pruned_siblings * 8) as u32;

        CompiledOpeningsLayout {
            is_base,
            target_queries,
            row_width,
            words_per_row,
            rows_tape_base,
            sib_count_addr,
            sibs_tape_base,
        }
    }

    fn parse_whir_opening(&mut self, spec: &WhirOpeningSpec) -> CompiledWhirOpeningLayout {
        self.expect_proof_const(spec.commitment_ood_samples as u32);
        let initial_ood_answers = self.parse_contiguous_qs_loop(spec.commitment_ood_samples);
        let (initial_sc_polys, initial_sc_pows) = self.parse_whir_sumcheck(
            spec.initial_folding_factor,
            spec.starting_folding_pow_bits,
        );
        self.expect_proof_const(spec.rounds.len() as u32);
        let mut rounds = Vec::with_capacity(spec.rounds.len());
        for (idx, rspec) in spec.rounds.iter().enumerate() {
            self.expect_proof_const(TAG_SOME);
            self.expect_proof_const(1);
            let comm_addr = self.read_proof_digest_alloc();
            self.expect_proof_const(rspec.ood_samples as u32);
            let ood_answers = self.parse_contiguous_qs_loop(rspec.ood_samples);
            let pow_addr = self.read_proof_scalar_alloc();
            let openings = self.parse_whir_openings(
                idx == 0,
                rspec.target_queries(),
                rspec.row_width(),
                rspec.max_pruned_siblings,
            );
            let (sc_polys, sc_pows) =
                self.parse_whir_sumcheck(rspec.next_folding_factor, rspec.folding_pow_bits);
            rounds.push(CompiledWhirRoundLayout {
                comm_addr,
                ood_answers,
                pow_addr,
                openings,
                sc_polys,
                sc_pows,
            });
        }
        let fr = &spec.final_round;
        self.expect_proof_const(TAG_SOME);
        self.expect_proof_const(fr.final_poly_len() as u32);
        let final_poly = self.parse_contiguous_qs_loop(fr.final_poly_len());
        let final_pow_addr = self.read_proof_scalar_alloc();
        let final_openings = self.parse_whir_openings(
            spec.rounds.is_empty(),
            fr.target_queries(),
            fr.row_width(),
            fr.max_pruned_siblings,
        );
        let (final_sc_polys, final_sc_pows) = if fr.final_sumcheck_rounds == 0 {
            self.expect_proof_const(TAG_NONE);
            (vec![], vec![])
        } else {
            self.expect_proof_const(TAG_SOME);
            self.parse_whir_sumcheck(fr.final_sumcheck_rounds, fr.final_folding_pow_bits)
        };
        CompiledWhirOpeningLayout {
            initial_ood_answers,
            initial_sc_polys,
            initial_sc_pows,
            rounds,
            final_poly,
            final_pow_addr,
            final_openings,
            final_sc_polys,
            final_sc_pows,
        }
    }

    // --- Algebraic & WHIR in-VM routines ---

    /// `expand_from_univariate(z in q[0], n)` -> stores `[z^(2^(n-1)), ..., z]` into `dst_addrs`.
    fn emit_expand_from_univariate_into(&mut self, dst_addrs: &[u32]) {
        for (rev_i, &slot) in dst_addrs.iter().rev().enumerate() {
            self.store_q(slot, 0);
            if rev_i + 1 < dst_addrs.len() {
                self.b.emit_qa(QA_SQUARE);
            }
        }
    }

    fn emit_expand_from_univariate_persist(&mut self, n: usize) -> Vec<u32> {
        let base = self.alloc_persist(n as u32);
        let addrs: Vec<u32> = (0..n).map(|i| base + i as u32).collect();
        self.emit_expand_from_univariate_into(&addrs);
        addrs
    }

    /// Compute `eq(a_addrs, b_addrs)` into `q[0]`. Uses `MEM_SLOT_SCRATCH_0`.
    fn emit_eq_point_eval(&mut self, a_addrs: &[u32], b_addrs: &[u32]) {
        assert_eq!(a_addrs.len(), b_addrs.len());
        if a_addrs.is_empty() {
            self.set_q_scalar(0, 1);
            return;
        }
        let acc_slot = MEM_SLOT_SCRATCH_0 as u32;
        // Check if both slices are contiguous ascending -> emit compact loop!
        let a_contig = a_addrs.windows(2).all(|w| w[1] == w[0] + 1);
        let b_contig = b_addrs.windows(2).all(|w| w[1] == w[0] + 1);
        if a_contig && b_contig && a_addrs.len() >= 4 {
            let a0 = a_addrs[0];
            let b0 = b_addrs[0];
            let n = a_addrs.len() as u32;
            self.set_q_scalar(0, 1);
            self.store_q(acc_slot, 0);
            self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
            let lp = self.b.new_label();
            let done = self.b.new_label();
            self.b.bind(lp);
            self.b.emit_branch_imm(BR_GE, 0, n, done);
            self.b.emit_mem_load_idx(a0, 0);
            self.b.emit_reg_route(RR_U_TO_Q, 0, 0, 0);
            self.b.emit_mem_load_idx(b0, 0);
            self.b.emit_reg_route(RR_U_TO_Q, 1, 0, 0);
            self.b.emit_qa(QA_MUL);
            self.b.emit_reg_route(RR_Q_TO_Q, 1, 0, 0);
            self.b.emit_qa(QA_ADD);
            self.b.emit_mem_load_idx(a0, 0);
            self.b.emit_reg_route(RR_U_TO_Q, 1, 0, 0);
            self.b.emit_qa(QA_SUB);
            self.b.emit_mem_load_idx(b0, 0);
            self.b.emit_reg_route(RR_U_TO_Q, 1, 0, 0);
            self.b.emit_qa(QA_SUB);
            self.set_q_scalar(1, 1);
            self.b.emit_qa(QA_ADD);
            self.load_q(acc_slot, 1);
            self.b.emit_qa(QA_MUL);
            self.store_q(acc_slot, 0);
            self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
            self.b.emit_jump(lp);
            self.b.bind(done);
            self.load_q(acc_slot, 0);
            return;
        }
        for i in 0..a_addrs.len() {
            self.load_q(a_addrs[i], 0);
            self.load_q(b_addrs[i], 1);
            self.b.emit_qa(QA_MUL);
            self.b.emit_reg_route(RR_Q_TO_Q, 1, 0, 0);
            self.b.emit_qa(QA_ADD);
            self.load_q(a_addrs[i], 1);
            self.b.emit_qa(QA_SUB);
            self.load_q(b_addrs[i], 1);
            self.b.emit_qa(QA_SUB);
            self.set_q_scalar(1, 1);
            self.b.emit_qa(QA_ADD);
            if i == 0 {
                self.store_q(acc_slot, 0);
            } else {
                self.load_q(acc_slot, 1);
                self.b.emit_qa(QA_MUL);
                self.store_q(acc_slot, 0);
            }
        }
        self.load_q(acc_slot, 0);
    }

    /// Compute `eval_select(var_in_mem[var_base + r_var], contiguous_point[pt_base..pt_base+n])` into `q[0]`.
    /// Preserves `r_var` (uses `r1` for loop counter, `MEM_SLOT_SCRATCH_0` for acc, `MEM_SLOT_SCRATCH_1` for cur).
    fn emit_eval_select_dynamic(&mut self, var_base: u32, var_reg: u8, pt_base: u32, n: usize) {
        let acc_slot = MEM_SLOT_SCRATCH_0 as u32;
        let cur_slot = MEM_SLOT_SCRATCH_1 as u32;
        assert!(var_reg != 1);
        // Load var into cur_slot as quintic [var, 0, 0, 0, 0]
        self.b.emit_mem_load_idx(var_base, var_reg);
        self.b.emit_reg_route(RR_CONST_TO_Q, 0, 0, 0);
        self.b.emit_reg_route(RR_U0_TO_Q_COORD, 0, 0, 0);
        self.store_q(cur_slot, 0);
        self.set_q_scalar(0, 1);
        self.store_q(acc_slot, 0);

        // Loop r1 = n..0 descending (processing pt_base + n - 1 down to pt_base + 0)
        self.b.emit_r_alu_imm(ALU_MOV, 1, n as u32);
        let lp = self.b.new_label();
        let done = self.b.new_label();
        self.b.bind(lp);
        self.b.emit_branch_imm(BR_EQ, 1, 0, done);
        self.b.emit_r_alu_imm(ALU_SUB, 1, 1);
        // u[0] = (cur - 1) mod P
        self.load_q(cur_slot, 0);
        self.set_q_scalar(1, 1);
        self.b.emit_qa(QA_SUB);
        self.b.emit_reg_route(RR_Q_COORD_TO_U0, 0, 0, 0);
        // q[0] = pt[pt_base + r1] * u[0] + 1
        self.b.emit_reg_route(RR_U_TO_R, 2, 0, 0); // save vm1 in r2
        self.b.emit_mem_load_idx(pt_base, 1);
        self.b.emit_reg_route(RR_U_TO_Q, 0, 0, 0);
        self.b.emit_reg_route(RR_R_TO_U, 0, 2, 0);
        self.b.emit_qa(QA_MUL_BASE);
        self.set_q_scalar(1, 1);
        self.b.emit_qa(QA_ADD);
        self.load_q(acc_slot, 1);
        self.b.emit_qa(QA_MUL);
        self.store_q(acc_slot, 0);
        // cur = cur^2 mod P (harmless extra square on final iteration)
        self.load_q(cur_slot, 0);
        self.b.emit_qa(QA_SQUARE);
        self.store_q(cur_slot, 0);
        self.b.emit_jump(lp);
        self.b.bind(done);
        self.load_q(acc_slot, 0);
    }

    /// Combine arbitrary `eval_addrs` with `gamma_addr` starting at `first_power` via Horner into `q[0]`.
    fn emit_combine_evals_with_gamma(
        &mut self,
        eval_addrs: &[u32],
        gamma_addr: u32,
        first_power: usize,
    ) {
        if eval_addrs.is_empty() {
            self.set_q_scalar(0, 0);
            return;
        }
        let contig = eval_addrs.windows(2).all(|w| w[1] == w[0] + 1);
        if contig && eval_addrs.len() >= 4 {
            self.emit_combine_contiguous_with_gamma(
                eval_addrs[0],
                eval_addrs.len(),
                gamma_addr,
                first_power,
            );
            return;
        }
        self.load_q(*eval_addrs.last().unwrap(), 0);
        for &addr in eval_addrs[..eval_addrs.len() - 1].iter().rev() {
            self.load_q(gamma_addr, 1);
            self.b.emit_qa(QA_MUL);
            self.load_q(addr, 1);
            self.b.emit_qa(QA_ADD);
        }
        for _ in 0..first_power {
            self.load_q(gamma_addr, 1);
            self.b.emit_qa(QA_MUL);
        }
    }

    fn emit_combine_contiguous_with_gamma(
        &mut self,
        base: u32,
        len: usize,
        gamma_addr: u32,
        first_power: usize,
    ) {
        if len == 0 {
            self.set_q_scalar(0, 0);
            return;
        }
        self.load_q(base + (len as u32) - 1, 0);
        if len > 1 {
            self.b.emit_r_alu_imm(ALU_MOV, 0, (len - 1) as u32);
            let lp = self.b.new_label();
            let done = self.b.new_label();
            self.b.bind(lp);
            self.b.emit_branch_imm(BR_EQ, 0, 0, done);
            self.b.emit_r_alu_imm(ALU_SUB, 0, 1);
            self.load_q(gamma_addr, 1);
            self.b.emit_qa(QA_MUL);
            self.b.emit_mem_load_idx(base, 0);
            self.b.emit_reg_route(RR_U_TO_Q, 1, 0, 0);
            self.b.emit_qa(QA_ADD);
            self.b.emit_jump(lp);
            self.b.bind(done);
        }
        for _ in 0..first_power {
            self.load_q(gamma_addr, 1);
            self.b.emit_qa(QA_MUL);
        }
    }

    /// Combine `[prefix_addrs..., contiguous_base..contiguous_base+contig_len]` with `gamma_addr`!
    fn emit_combine_prefix_and_contig_with_gamma(
        &mut self,
        prefix_addrs: &[u32],
        contig_base: u32,
        contig_len: usize,
        gamma_addr: u32,
        first_power: usize,
    ) {
        if contig_len == 0 {
            self.emit_combine_evals_with_gamma(prefix_addrs, gamma_addr, first_power);
            return;
        }
        self.emit_combine_contiguous_with_gamma(contig_base, contig_len, gamma_addr, 0);
        for &addr in prefix_addrs.iter().rev() {
            self.load_q(gamma_addr, 1);
            self.b.emit_qa(QA_MUL);
            self.load_q(addr, 1);
            self.b.emit_qa(QA_ADD);
        }
        for _ in 0..first_power {
            self.load_q(gamma_addr, 1);
            self.b.emit_qa(QA_MUL);
        }
    }

    /// Fold `len` quintics at `WHIR_ROW_SCRATCH` by `fold_rand_addrs` via `WF_FOLD_QUINTIC` into `q[0]`.
    /// Clobbers `r1, r2`.
    fn emit_fold_quintic_slots(&mut self, mut len: usize, fold_rand_addrs: &[u32]) {
        for &r_addr in fold_rand_addrs {
            let half = len / 2;
            self.load_q(r_addr, 2);
            self.b.emit_r_alu_imm(ALU_MOV, 1, 0);
            let lp = self.b.new_label();
            let done = self.b.new_label();
            self.b.bind(lp);
            self.b.emit_branch_imm(BR_GE, 1, half as u32, done);
            self.b.emit_mem_load_idx(WHIR_ROW_SCRATCH, 1);
            self.b.emit_reg_route(RR_U_TO_Q, 0, 0, 0);
            self.b
                .emit_mem_load_idx(WHIR_ROW_SCRATCH + half as u32, 1);
            self.b.emit_reg_route(RR_U_TO_Q, 1, 0, 0);
            self.b.emit_wf(WF_FOLD_QUINTIC, 0);
            self.b.emit_reg_route(RR_Q_TO_U, 0, 0, 0);
            self.b.emit_mem_store_idx(WHIR_ROW_SCRATCH, 1);
            self.b.emit_r_alu_imm(ALU_ADD, 1, 1);
            self.b.emit_jump(lp);
            self.b.bind(done);
            len = half;
        }
        self.load_q(WHIR_ROW_SCRATCH, 0);
    }

    /// Read `count` (1..=8) words from `proof_tape` starting at `r[5]` into `u[0..count]` (zeroing rest),
    /// advancing `r[5] += count`! Clobbers `q[3][0]`, `u`.
    fn emit_read_tape_chunk_to_u(&mut self, count: usize) {
        assert!((1..=8).contains(&count));
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.b.emit_proof_read_at_idx(0, 5);
        self.b.emit_r_alu_imm(ALU_ADD, 5, 1);
        if count > 1 {
            self.b.emit_reg_route(RR_U0_TO_Q_COORD, 3, 0, 0);
            for i in 1..count as u8 {
                self.b.emit_proof_read_at_idx(0, 5);
                self.b.emit_r_alu_imm(ALU_ADD, 5, 1);
                self.b.emit_reg_route(RR_U_TO_U, i, 0, 0);
            }
            self.b.emit_reg_route(RR_Q_COORD_TO_U0, 3, 0, 0);
        }
    }

    /// Hash `words_per_row` words starting at `proof_tape[r[5]]` via Poseidon2-w24 into `regs.u`!
    /// Advances `r[5] += words_per_row`. Preserves `r[0]`. Clobbers `r[1], r[5]`.
    fn emit_poseidon2_leaf_from_tape(&mut self, words_per_row: usize) {
        assert!(words_per_row > 0);
        let num_chunks = words_per_row.div_ceil(16);
        let last_len = words_per_row - (num_chunks - 1) * 16;

        let emit_one_chunk = |this: &mut Self, clen: usize, reset: bool, write_u: bool| {
            let lo = clen.min(8);
            this.emit_read_tape_chunk_to_u(lo);
            this.b.emit_mem_store(MEM_SLOT_LEAF_S0 as u32);
            if clen > 8 {
                let hi = clen - 8;
                this.emit_read_tape_chunk_to_u(hi);
                this.b.emit_mem_store(MEM_SLOT_LEAF_S1 as u32);
            }
            this.b.emit_leaf24(
                MEM_SLOT_LEAF_S0 as u32,
                MEM_SLOT_LEAF_S1 as u32,
                clen as u8,
                reset,
                write_u,
            );
        };

        if num_chunks == 1 {
            emit_one_chunk(self, last_len, true, true);
        } else {
            // Chunk 0 (reset=true, write=false)
            emit_one_chunk(self, 16, true, false);
            // Middle chunks 1..num_chunks-1 (all 16 words, reset=false, write=false)
            if num_chunks > 2 {
                self.b.emit_r_alu_imm(ALU_MOV, 1, 0);
                let lp = self.b.new_label();
                let done = self.b.new_label();
                self.b.bind(lp);
                self.b
                    .emit_branch_imm(BR_GE, 1, (num_chunks - 2) as u32, done);
                emit_one_chunk(self, 16, false, false);
                self.b.emit_r_alu_imm(ALU_ADD, 1, 1);
                self.b.emit_jump(lp);
                self.b.bind(done);
            }
            // Final chunk (reset=false, write=true)
            emit_one_chunk(self, last_len, false, true);
        }
    }

    /// Hash AND fold all `target_queries` rows of a WHIR opening from `proof_tape`, storing
    /// leaf digests in `WHIR_LEAF_BASE + qi` and folded quintics in `WHIR_FOLD_BASE + qi`!
    fn emit_hash_and_fold_openings(
        &mut self,
        openings: &CompiledOpeningsLayout,
        fold_rand_addrs: &[u32],
    ) {
        let stride = (1 + openings.words_per_row) as u32;
        // r0 = qi, WHIR_M_TAPE_CUR stores current row's tape start (`rows_tape_base + 1 + qi * stride`)
        self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
        self.b.emit_r_alu_imm(ALU_MOV, 5, openings.rows_tape_base + 1);
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.b.emit_reg_route(RR_R_TO_U, 0, 5, 0);
        self.b.emit_mem_store(WHIR_M_TAPE_CUR);

        let q_lp = self.b.new_label();
        let q_done = self.b.new_label();
        self.b.bind(q_lp);
        self.b
            .emit_branch_imm(BR_GE, 0, openings.target_queries as u32, q_done);

        // 1) Poseidon2-w24 leaf hash starting at WHIR_M_TAPE_CUR
        self.b.emit_mem_load(WHIR_M_TAPE_CUR);
        self.b.emit_reg_route(RR_U_TO_R, 5, 0, 0);
        self.emit_poseidon2_leaf_from_tape(openings.words_per_row);
        self.b.emit_mem_store_idx(WHIR_LEAF_BASE, 0);

        // 2) Fold row starting again at WHIR_M_TAPE_CUR
        self.b.emit_mem_load(WHIR_M_TAPE_CUR);
        self.b.emit_reg_route(RR_U_TO_R, 5, 0, 0);
        if openings.is_base {
            let half = openings.row_width / 2;
            self.load_q(fold_rand_addrs[0], 2);
            self.b.emit_r_alu_imm(ALU_MOV, 1, 0);
            let f_lp = self.b.new_label();
            let f_done = self.b.new_label();
            self.b.bind(f_lp);
            self.b.emit_branch_imm(BR_GE, 1, half as u32, f_done);
            // r6 = r5 + half
            self.b.emit_r_alu_reg(ALU_MOV, 6, 5);
            self.b.emit_r_alu_imm(ALU_ADD, 6, half as u32);
            self.b.emit_proof_read_at_idx(0, 6);
            self.b.emit_reg_route(RR_U_TO_U, 1, 0, 0);
            self.b.emit_proof_read_at_idx(0, 5);
            self.b.emit_wf(WF_FOLD_BASE, 0);
            self.b.emit_reg_route(RR_Q_TO_U, 0, 0, 0);
            self.b.emit_mem_store_idx(WHIR_ROW_SCRATCH, 1);
            self.b.emit_r_alu_imm(ALU_ADD, 5, 1);
            self.b.emit_r_alu_imm(ALU_ADD, 1, 1);
            self.b.emit_jump(f_lp);
            self.b.bind(f_done);
            self.emit_fold_quintic_slots(half, &fold_rand_addrs[1..]);
        } else {
            self.b.emit_r_alu_imm(ALU_MOV, 1, 0);
            let e_lp = self.b.new_label();
            let e_done = self.b.new_label();
            self.b.bind(e_lp);
            self.b.emit_branch_imm(BR_GE, 1, openings.row_width as u32, e_done);
            self.emit_read_tape_chunk_to_u(5);
            self.b.emit_mem_store_idx(WHIR_ROW_SCRATCH, 1);
            self.b.emit_r_alu_imm(ALU_ADD, 1, 1);
            self.b.emit_jump(e_lp);
            self.b.bind(e_done);
            self.emit_fold_quintic_slots(openings.row_width, fold_rand_addrs);
        }
        self.b.emit_reg_route(RR_Q_TO_U, 0, 0, 0);
        self.b.emit_mem_store_idx(WHIR_FOLD_BASE, 0);

        // Advance WHIR_M_TAPE_CUR += stride and r0 += 1
        self.b.emit_mem_load(WHIR_M_TAPE_CUR);
        self.b.emit_reg_route(RR_U_TO_R, 5, 0, 0);
        self.b.emit_r_alu_imm(ALU_ADD, 5, stride);
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.b.emit_reg_route(RR_R_TO_U, 0, 5, 0);
        self.b.emit_mem_store(WHIR_M_TAPE_CUR);
        self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
        self.b.emit_jump(q_lp);
        self.b.bind(q_done);
    }

    /// Exact Plonky3 `get_challenge_stir_queries` + insertion sort strictly inside Trace-VM V2!
    /// Writes sorted unique indices to `WHIR_QUERY_IDX_BASE .. WHIR_QUERY_IDX_BASE + target`.
    fn emit_sample_stir_queries(
        &mut self,
        domain_size: usize,
        folding_factor: usize,
        num_queries: usize,
        max_draws: usize,
    ) {
        let folded_domain_size = domain_size >> folding_factor;
        let target = num_queries.min(folded_domain_size);
        let k = folded_domain_size.ilog2() as usize;
        assert!(k <= MAX_SINGLE_SAMPLE_BITS);
        let m = sampling_bits_threshold(k);
        let mask = (1u32 << k) - 1;

        // r0 = collected_len, r1 = draws
        self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
        self.b.emit_r_alu_imm(ALU_MOV, 1, 0);
        let draw_lp = self.b.new_label();
        let draw_done = self.b.new_label();
        self.b.bind(draw_lp);
        self.b.emit_branch_imm(BR_GE, 0, target as u32, draw_done);
        self.b.emit_branch_imm(BR_GE, 1, max_draws as u32, draw_done);
        self.b.emit_tr_squeeze_u0();
        self.b.emit_r_alu_imm(ALU_ADD, 1, 1);
        self.b.emit_reg_route(RR_U_TO_R, 2, 0, 0); // r2 = raw squeezed word
        self.b.emit_branch_imm(BR_GE, 2, m, draw_lp); // rejection sampling!
        self.b.emit_r_alu_imm(ALU_AND, 2, mask); // r2 = candidate idx

        // Dedup scan r3 = 0..r0
        self.b.emit_r_alu_imm(ALU_MOV, 3, 0);
        let dup_lp = self.b.new_label();
        let dup_ok = self.b.new_label();
        self.b.bind(dup_lp);
        self.b.emit_branch_reg(BR_GE, 3, 0, dup_ok);
        self.b.emit_mem_load_idx(WHIR_QUERY_IDX_BASE, 3);
        self.b.emit_reg_route(RR_U_TO_R, 4, 0, 0);
        self.b.emit_branch_reg(BR_EQ, 4, 2, draw_lp); // duplicate!
        self.b.emit_r_alu_imm(ALU_ADD, 3, 1);
        self.b.emit_jump(dup_lp);
        self.b.bind(dup_ok);

        // Append r2 to WHIR_QUERY_IDX_BASE + r0
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.b.emit_reg_route(RR_R_TO_U, 0, 2, 0);
        self.b.emit_mem_store_idx(WHIR_QUERY_IDX_BASE, 0);
        self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
        self.b.emit_jump(draw_lp);
        self.b.bind(draw_done);

        // Fail closed if max_draws exhausted before collecting `target` unique queries!
        self.b.emit_assert_r_eq_imm(0, target as u32);
        // Zero-pad any missing slots on malformed/exhausted execution so sort still works cleanly
        let pad_lp = self.b.new_label();
        let pad_done = self.b.new_label();
        self.b.bind(pad_lp);
        self.b.emit_branch_imm(BR_GE, 0, target as u32, pad_done);
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.b.emit_mem_store_idx(WHIR_QUERY_IDX_BASE, 0);
        self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
        self.b.emit_jump(pad_lp);
        self.b.bind(pad_done);

        // Deterministic in-VM insertion sort over WHIR_QUERY_IDX_BASE[0..target]
        if target > 1 {
            self.b.emit_r_alu_imm(ALU_MOV, 0, 1); // r0 = i = 1..target
            let outer = self.b.new_label();
            let outer_done = self.b.new_label();
            self.b.bind(outer);
            self.b.emit_branch_imm(BR_GE, 0, target as u32, outer_done);
            self.b.emit_mem_load_idx(WHIR_QUERY_IDX_BASE, 0);
            self.b.emit_reg_route(RR_U_TO_R, 2, 0, 0); // r2 = key
            self.b.emit_r_alu_reg(ALU_MOV, 1, 0); // r1 = j = i
            let inner = self.b.new_label();
            let inner_done = self.b.new_label();
            self.b.bind(inner);
            self.b.emit_branch_imm(BR_EQ, 1, 0, inner_done);
            self.b.emit_r_alu_reg(ALU_MOV, 3, 1);
            self.b.emit_r_alu_imm(ALU_SUB, 3, 1); // r3 = j - 1
            self.b.emit_mem_load_idx(WHIR_QUERY_IDX_BASE, 3);
            self.b.emit_reg_route(RR_U_TO_R, 4, 0, 0); // r4 = arr[j-1]
            self.b.emit_branch_reg(BR_LT, 4, 2, inner_done);
            self.b.emit_branch_reg(BR_EQ, 4, 2, inner_done);
            // arr[j] = arr[j-1]
            self.b.emit_mem_store_idx(WHIR_QUERY_IDX_BASE, 1);
            self.b.emit_r_alu_reg(ALU_MOV, 1, 3); // j = j - 1
            self.b.emit_jump(inner);
            self.b.bind(inner_done);
            self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
            self.b.emit_reg_route(RR_R_TO_U, 0, 2, 0);
            self.b.emit_mem_store_idx(WHIR_QUERY_IDX_BASE, 1);
            self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
            self.b.emit_jump(outer);
            self.b.bind(outer_done);
        }
    }

    /// Complete deterministic in-VM Plonky3 `PrunedMerklePaths` verifier!
    /// Uses `WHIR_LEAF_BASE`, `WHIR_QUERY_IDX_BASE`, `WHIR_PREV_COMM`, `openings.sib_count_addr`,
    /// and reads pruned siblings straight from `proof_tape` at `openings.sibs_tape_base`!
    fn emit_verify_pruned_merkle_multiproof(
        &mut self,
        depth: usize,
        openings: &CompiledOpeningsLayout,
    ) {
        if depth == 0 {
            self.b.emit_mem_load(WHIR_LEAF_BASE);
            self.b.emit_assert_u_eq_mem(WHIR_PREV_COMM, 8);
            self.b.emit_mem_load(openings.sib_count_addr);
            self.b.emit_assert_u0_eq_imm(0);
            return;
        }
        // Copy claimed_sib_count -> WHIR_M_CLAIMED_SC
        self.b.emit_mem_load(openings.sib_count_addr);
        self.b.emit_mem_store(WHIR_M_CLAIMED_SC);

        // Init active_meta[0..target_queries] in WHIR_META_BUF0: [q_idx, WHIR_LEAF_BASE + qi]
        self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
        let init_lp = self.b.new_label();
        let init_done = self.b.new_label();
        self.b.bind(init_lp);
        self.b
            .emit_branch_imm(BR_GE, 0, openings.target_queries as u32, init_done);
        self.b.emit_mem_load_idx(WHIR_QUERY_IDX_BASE, 0);
        self.b.emit_reg_route(RR_U_TO_R, 6, 0, 0); // q_idx
        self.b.emit_r_alu_reg(ALU_MOV, 7, 0);
        self.b.emit_r_alu_imm(ALU_ADD, 7, WHIR_LEAF_BASE);
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.b.emit_reg_route(RR_R_TO_U, 0, 6, 0);
        self.b.emit_reg_route(RR_R_TO_U, 1, 7, 0);
        self.b.emit_mem_store_idx(WHIR_META_BUF0, 0);
        self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
        self.b.emit_jump(init_lp);
        self.b.bind(init_done);

        // WHIR_M_BUF_TOG = 0
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.b.emit_mem_store(WHIR_M_BUF_TOG);

        // r1 = active_len, r3 = sib_pos, r4 = level
        self.b.emit_r_alu_imm(ALU_MOV, 1, openings.target_queries as u32);
        self.b.emit_r_alu_imm(ALU_MOV, 3, 0);
        self.b.emit_r_alu_imm(ALU_MOV, 4, 0);

        let lvl_lp = self.b.new_label();
        let lvl_done = self.b.new_label();
        let abort_lbl = self.b.new_label();
        self.b.bind(lvl_lp);
        self.b.emit_branch_imm(BR_GE, 4, depth as u32, lvl_done);

        // Select ping-pong buffer bases based on WHIR_M_BUF_TOG
        let tog_is_1 = self.b.new_label();
        let tog_done = self.b.new_label();
        self.b.emit_mem_load(WHIR_M_BUF_TOG);
        self.b.emit_reg_route(RR_U_TO_R, 6, 0, 0);
        self.b.emit_branch_imm(BR_NE, 6, 0, tog_is_1);
        // buf_toggle == 0: cur_meta=BUF0, next_meta=BUF1, next_dig=DIG_BUF0
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.b.emit_r_alu_imm(ALU_MOV, 6, WHIR_META_BUF0);
        self.b.emit_reg_route(RR_R_TO_U, 0, 6, 0);
        self.b.emit_mem_store(WHIR_M_CUR_META);
        self.b.emit_r_alu_imm(ALU_MOV, 6, WHIR_META_BUF1);
        self.b.emit_reg_route(RR_R_TO_U, 0, 6, 0);
        self.b.emit_mem_store(WHIR_M_NEXT_META);
        self.b.emit_r_alu_imm(ALU_MOV, 6, WHIR_DIG_BUF0);
        self.b.emit_reg_route(RR_R_TO_U, 0, 6, 0);
        self.b.emit_mem_store(WHIR_M_NEXT_DIG);
        self.b.emit_jump(tog_done);
        self.b.bind(tog_is_1);
        // buf_toggle == 1: cur_meta=BUF1, next_meta=BUF0, next_dig=DIG_BUF1
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.b.emit_r_alu_imm(ALU_MOV, 6, WHIR_META_BUF1);
        self.b.emit_reg_route(RR_R_TO_U, 0, 6, 0);
        self.b.emit_mem_store(WHIR_M_CUR_META);
        self.b.emit_r_alu_imm(ALU_MOV, 6, WHIR_META_BUF0);
        self.b.emit_reg_route(RR_R_TO_U, 0, 6, 0);
        self.b.emit_mem_store(WHIR_M_NEXT_META);
        self.b.emit_r_alu_imm(ALU_MOV, 6, WHIR_DIG_BUF1);
        self.b.emit_reg_route(RR_R_TO_U, 0, 6, 0);
        self.b.emit_mem_store(WHIR_M_NEXT_DIG);
        self.b.bind(tog_done);

        // r0 = i = 0, r2 = next_len = 0
        self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
        self.b.emit_r_alu_imm(ALU_MOV, 2, 0);
        let node_lp = self.b.new_label();
        let node_done = self.b.new_label();
        self.b.bind(node_lp);
        self.b.emit_branch_reg(BR_GE, 0, 1, node_done);

        // Load active[i] = [idx, addr] -> save to WHIR_M_CUR_NODE
        self.b.emit_mem_load(WHIR_M_CUR_META);
        self.b.emit_reg_route(RR_U_TO_R, 6, 0, 0);
        self.b.emit_r_alu_reg(ALU_ADD, 6, 0);
        self.b.emit_mem_load_idx(0, 6);
        self.b.emit_mem_store(WHIR_M_CUR_NODE);
        self.b.emit_reg_route(RR_U_TO_R, 6, 0, 0); // r6 = idx

        // Compute dst_addr = next_dig_base + r2 -> save in WHIR_M_DST_ADDR
        self.b.emit_mem_load(WHIR_M_NEXT_DIG);
        self.b.emit_reg_route(RR_U_TO_R, 7, 0, 0);
        self.b.emit_r_alu_reg(ALU_ADD, 7, 2);
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.b.emit_reg_route(RR_R_TO_U, 0, 7, 0);
        self.b.emit_mem_store(WHIR_M_DST_ADDR);

        // Test pair condition: (idx & 1) == 0 && (i + 1) < active_len && active[i+1].idx == idx + 1
        let single_sib = self.b.new_label();
        self.b.emit_r_alu_reg(ALU_MOV, 7, 6);
        self.b.emit_r_alu_imm(ALU_AND, 7, 1);
        self.b.emit_branch_imm(BR_NE, 7, 0, single_sib);
        self.b.emit_r_alu_reg(ALU_MOV, 7, 0);
        self.b.emit_r_alu_imm(ALU_ADD, 7, 1);
        self.b.emit_branch_reg(BR_GE, 7, 1, single_sib);
        // Load active[i+1]
        self.b.emit_mem_load(WHIR_M_CUR_META);
        self.b.emit_reg_route(RR_U_TO_R, 5, 0, 0);
        self.b.emit_r_alu_reg(ALU_ADD, 5, 7);
        self.b.emit_mem_load_idx(0, 5);
        self.b.emit_reg_route(RR_U_TO_R, 5, 0, 0); // next_idx
        self.b.emit_reg_route(RR_U_TO_R, 7, 1, 0); // sib_addr
        self.b.emit_r_alu_imm(ALU_ADD, 6, 1); // idx + 1
        self.b.emit_branch_reg(BR_NE, 5, 6, single_sib);

        // --- PAIR CASE ---
        // Save sib_addr to WHIR_M_SIB_ADDR
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.b.emit_reg_route(RR_R_TO_U, 0, 7, 0);
        self.b.emit_mem_store(WHIR_M_SIB_ADDR);
        // Load cur_dig into u from mem[cur_node.addr]
        self.b.emit_mem_load(WHIR_M_CUR_NODE);
        self.b.emit_reg_route(RR_U_TO_R, 6, 1, 0);
        self.b.emit_mem_load_idx(0, 6);
        // Set r6 = sib_addr, r7 = 0 (left child), compress!
        self.b.emit_mem_store(WHIR_M_TMP_VAL); // briefly save cur_dig
        self.b.emit_mem_load(WHIR_M_SIB_ADDR);
        self.b.emit_reg_route(RR_U_TO_R, 6, 0, 0);
        self.b.emit_r_alu_imm(ALU_MOV, 7, 0);
        self.b.emit_mem_load(WHIR_M_TMP_VAL);
        self.b.emit_merkle_open_reg(6, 7);

        let after_compress_pair = self.b.new_label();
        let pair_store = self.b.new_label();
        self.b
            .emit_branch_imm(BR_LT, 4, (depth - 1) as u32, pair_store);
        self.b.emit_assert_u_eq_mem(WHIR_PREV_COMM, 8);
        self.b.emit_jump(after_compress_pair);
        self.b.bind(pair_store);
        self.b.emit_mem_store(WHIR_M_TMP_VAL);
        self.b.emit_mem_load(WHIR_M_DST_ADDR);
        self.b.emit_reg_route(RR_U_TO_R, 6, 0, 0);
        self.b.emit_mem_load(WHIR_M_TMP_VAL);
        self.b.emit_mem_store_idx(0, 6);
        self.b.bind(after_compress_pair);

        // Push (idx >> 1, dst_addr) to next_meta[r2]
        self.b.emit_mem_load(WHIR_M_CUR_NODE);
        self.b.emit_reg_route(RR_U_TO_R, 6, 0, 0);
        self.b.emit_r_alu_imm(ALU_SHR1, 6, 0);
        self.b.emit_mem_load(WHIR_M_DST_ADDR);
        self.b.emit_reg_route(RR_U_TO_R, 7, 0, 0);
        self.b.emit_mem_load(WHIR_M_NEXT_META);
        self.b.emit_reg_route(RR_U_TO_R, 5, 0, 0);
        self.b.emit_r_alu_reg(ALU_ADD, 5, 2);
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.b.emit_reg_route(RR_R_TO_U, 0, 6, 0);
        self.b.emit_reg_route(RR_R_TO_U, 1, 7, 0);
        self.b.emit_mem_store_idx(0, 5);
        self.b.emit_r_alu_imm(ALU_ADD, 2, 1);
        self.b.emit_r_alu_imm(ALU_ADD, 0, 2);
        self.b.emit_jump(node_lp);

        // --- SINGLE EXTERNAL SIBLING CASE ---
        self.b.bind(single_sib);
        self.b.emit_mem_load(WHIR_M_CLAIMED_SC);
        self.b.emit_reg_route(RR_U_TO_R, 7, 0, 0);
        let sib_in_bounds = self.b.new_label();
        self.b.emit_branch_reg(BR_LT, 3, 7, sib_in_bounds);
        self.b.emit_assert_false();
        self.b.emit_jump(abort_lbl);
        self.b.bind(sib_in_bounds);

        // Read 8 words of sibling[r3] from proof_tape[sibs_tape_base + (r3 << 3)] -> WHIR_SIB_SCRATCH
        self.b.emit_r_alu_reg(ALU_MOV, 5, 3);
        self.b.emit_r_alu_imm(ALU_SHL3, 5, 0);
        self.b.emit_r_alu_imm(ALU_ADD, 5, openings.sibs_tape_base);
        self.emit_read_tape_chunk_to_u(8);
        self.b.emit_mem_store(WHIR_SIB_SCRATCH);
        self.b.emit_r_alu_imm(ALU_ADD, 3, 1);

        // Load cur_node -> idx (r7, bit 0 = is_right!), addr (r6), load cur_dig, compress with WHIR_SIB_SCRATCH!
        self.b.emit_mem_load(WHIR_M_CUR_NODE);
        self.b.emit_reg_route(RR_U_TO_R, 7, 0, 0); // r7 = idx (LSB is is_right!)
        self.b.emit_reg_route(RR_U_TO_R, 6, 1, 0); // r6 = cur_addr
        self.b.emit_mem_load_idx(0, 6);
        self.b.emit_r_alu_imm(ALU_MOV, 6, WHIR_SIB_SCRATCH);
        self.b.emit_merkle_open_reg(6, 7);

        let after_compress_single = self.b.new_label();
        let single_store = self.b.new_label();
        self.b
            .emit_branch_imm(BR_LT, 4, (depth - 1) as u32, single_store);
        self.b.emit_assert_u_eq_mem(WHIR_PREV_COMM, 8);
        self.b.emit_jump(after_compress_single);
        self.b.bind(single_store);
        self.b.emit_mem_store(WHIR_M_TMP_VAL);
        self.b.emit_mem_load(WHIR_M_DST_ADDR);
        self.b.emit_reg_route(RR_U_TO_R, 6, 0, 0);
        self.b.emit_mem_load(WHIR_M_TMP_VAL);
        self.b.emit_mem_store_idx(0, 6);
        self.b.bind(after_compress_single);

        // Push (idx >> 1, dst_addr) to next_meta[r2]
        self.b.emit_r_alu_imm(ALU_SHR1, 7, 0); // r7 = idx >> 1
        self.b.emit_mem_load(WHIR_M_DST_ADDR);
        self.b.emit_reg_route(RR_U_TO_R, 6, 0, 0); // r6 = dst_addr
        self.b.emit_mem_load(WHIR_M_NEXT_META);
        self.b.emit_reg_route(RR_U_TO_R, 5, 0, 0);
        self.b.emit_r_alu_reg(ALU_ADD, 5, 2);
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.b.emit_reg_route(RR_R_TO_U, 0, 7, 0);
        self.b.emit_reg_route(RR_R_TO_U, 1, 6, 0);
        self.b.emit_mem_store_idx(0, 5);
        self.b.emit_r_alu_imm(ALU_ADD, 2, 1);
        self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
        self.b.emit_jump(node_lp);

        self.b.bind(node_done);
        // Flip WHIR_M_BUF_TOG ^= 1
        self.b.emit_mem_load(WHIR_M_BUF_TOG);
        self.b.emit_reg_route(RR_U_TO_R, 6, 0, 0);
        self.b
            .emit_r_alu_imm(crate::trace_vm_v2::ALU_XOR, 6, 1);
        self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        self.b.emit_reg_route(RR_R_TO_U, 0, 6, 0);
        self.b.emit_mem_store(WHIR_M_BUF_TOG);
        self.b.emit_r_alu_reg(ALU_MOV, 1, 2); // active_len = next_len
        self.b.emit_r_alu_imm(ALU_ADD, 4, 1); // level += 1
        self.b.emit_jump(lvl_lp);

        self.b.bind(lvl_done);
        // Assert exact sibling consumption: sib_pos == claimed_sib_count
        self.b.emit_mem_load(WHIR_M_CLAIMED_SC);
        self.b.emit_reg_route(RR_U_TO_R, 7, 0, 0);
        self.b.emit_assert_r_eq_reg(3, 7);
        self.b.bind(abort_lbl);
    }

    fn emit_whir_sc_rounds(
        &mut self,
        polys: &[[u32; 2]],
        pows: &[u32],
        pow_bits: usize,
        full_rand_ptr: &mut u32,
    ) -> Vec<u32> {
        let mut out = Vec::with_capacity(polys.len());
        for (i, &[a0, ainf]) in polys.iter().enumerate() {
            self.load_q(a0, 1);
            self.tr_observe_q(1);
            self.load_q(ainf, 2);
            self.tr_observe_q(2);
            if pow_bits > 0 {
                self.tr_check_pow_from_mem(pow_bits, pows[i]);
            }
            self.tr_sample_ext(3);
            let r_addr = *full_rand_ptr;
            *full_rand_ptr += 1;
            self.store_q(r_addr, 3);
            self.load_q(WHIR_CLAIMED, 0);
            self.b.emit_qa(QA_WHIR_QUAD);
            self.store_q(WHIR_CLAIMED, 0);
            out.push(r_addr);
        }
        out
    }

    /// Lower ONE complete WHIR opening (`verify_whir_opening_core`) to V2 bytecode!
    fn emit_verify_whir_opening(
        &mut self,
        spec: &WhirOpeningSpec,
        initial_root_addr: u32,
        init_eq_point_addrs: Vec<Vec<u32>>,
        init_eq_eval_addrs: Vec<u32>,
        layout: &CompiledWhirOpeningLayout,
    ) {
        let mut gamma_ptr = WHIR_GAMMA_BASE;
        let mut alloc_gamma = || -> u32 {
            let a = gamma_ptr;
            gamma_ptr += 1;
            assert!(gamma_ptr <= WHIR_QUERY_IDX_BASE);
            a
        };
        let mut full_rand_ptr = WHIR_FULL_RAND_BASE;
        let mut ood_ptr = WHIR_OOD_PTS_BASE;
        let mut stir_ptr = WHIR_STIR_VARS_BASE;

        // Initial gamma & claimed eval
        self.tr_sample_ext(0);
        let gamma0_addr = alloc_gamma();
        self.store_q(gamma0_addr, 0);
        self.emit_combine_evals_with_gamma(&init_eq_eval_addrs, gamma0_addr, 0);
        self.store_q(WHIR_CLAIMED, 0);

        let mut constraints = vec![CompiledWhirConstraint {
            gamma_addr: gamma0_addr,
            first_power: 0,
            num_variables: spec.num_variables,
            eq_point_addrs: init_eq_point_addrs,
            stir_vars_base: 0,
            stir_vars_len: 0,
        }];

        let mut round_fold_rands: Vec<Vec<u32>> = Vec::with_capacity(spec.rounds.len() + 2);
        let fold_0 = self.emit_whir_sc_rounds(
            &layout.initial_sc_polys,
            &layout.initial_sc_pows,
            spec.starting_folding_pow_bits,
            &mut full_rand_ptr,
        );
        round_fold_rands.push(fold_0);

        // Initialize WHIR_PREV_COMM from initial_root_addr
        self.b.emit_mem_load(initial_root_addr);
        self.b.emit_mem_store(WHIR_PREV_COMM);

        for (rspec, rlay) in spec.rounds.iter().zip(layout.rounds.iter()) {
            self.tr_observe_mem_digest(rlay.comm_addr);
            let mut r_ood_pts = Vec::with_capacity(rspec.ood_samples);
            for &ans_addr in &rlay.ood_answers {
                self.tr_sample_ext(0);
                let pt: Vec<u32> = (0..rspec.num_variables)
                    .map(|_| {
                        let s = ood_ptr;
                        ood_ptr += 1;
                        assert!((ood_ptr as usize) <= crate::trace_vm_v2::MEM_SLOTS_V2);
                        s
                    })
                    .collect();
                self.emit_expand_from_univariate_into(&pt);
                self.load_q(ans_addr, 0);
                self.tr_observe_q(0);
                r_ood_pts.push(pt);
            }
            if rspec.pow_bits > 0 {
                self.tr_check_pow_from_mem(rspec.pow_bits, rlay.pow_addr);
            }
            // Checkpoint squeeze
            self.b.emit_tr_squeeze_u0();

            self.emit_sample_stir_queries(
                rspec.domain_size,
                rspec.folding_factor,
                rspec.num_queries,
                rspec.max_query_draws,
            );
            self.tr_sample_ext(0);
            let gamma_addr = alloc_gamma();
            self.store_q(gamma_addr, 0);

            let cur_fold_rand = round_fold_rands.last().unwrap().clone();
            self.emit_hash_and_fold_openings(&rlay.openings, &cur_fold_rand);
            self.emit_verify_pruned_merkle_multiproof(rspec.tree_depth(), &rlay.openings);

            // Compute STIR vars = gen ^ q_idx for all queries, storing into stir_vars_base[0..target]
            let stir_base = stir_ptr;
            let tq = rlay.openings.target_queries;
            stir_ptr += tq as u32;
            assert!(stir_ptr <= WHIR_FULL_RAND_BASE);
            let exp_bits = rspec.tree_depth().max(1) as u8;
            self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
            let p_lp = self.b.new_label();
            let p_done = self.b.new_label();
            self.b.bind(p_lp);
            self.b.emit_branch_imm(BR_GE, 0, tq as u32, p_done);
            self.b.emit_mem_load_idx(WHIR_QUERY_IDX_BASE, 0);
            self.b.emit_reg_route(RR_U_TO_U, 2, 0, 0); // u[2] = q_idx
            self.b.emit_set_const_u0(rspec.folded_domain_gen);
            self.b.emit_reg_route(RR_U_TO_U, 1, 0, 0); // u[1] = gen
            self.b.emit_wf(WF_POW_BASE, exp_bits);
            self.b.emit_reg_route(RR_U_TO_R, 1, 0, 0);
            self.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
            self.b.emit_reg_route(RR_R_TO_U, 0, 1, 0);
            self.b.emit_mem_store_idx(stir_base, 0);
            self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
            self.b.emit_jump(p_lp);
            self.b.bind(p_done);

            // Combine [ood_answers..., WHIR_FOLD_BASE[0..tq]] with gamma (first_power = 1) and add to claimed
            self.emit_combine_prefix_and_contig_with_gamma(
                &rlay.ood_answers,
                WHIR_FOLD_BASE,
                tq,
                gamma_addr,
                1,
            );
            self.load_q(WHIR_CLAIMED, 1);
            self.b.emit_qa(QA_ADD);
            self.store_q(WHIR_CLAIMED, 0);

            constraints.push(CompiledWhirConstraint {
                gamma_addr,
                first_power: 1,
                num_variables: rspec.num_variables,
                eq_point_addrs: r_ood_pts,
                stir_vars_base: stir_base,
                stir_vars_len: tq,
            });

            let next_fold = self.emit_whir_sc_rounds(
                &rlay.sc_polys,
                &rlay.sc_pows,
                rspec.folding_pow_bits,
                &mut full_rand_ptr,
            );
            round_fold_rands.push(next_fold);

            // Update WHIR_PREV_COMM = round commitment
            self.b.emit_mem_load(rlay.comm_addr);
            self.b.emit_mem_store(WHIR_PREV_COMM);
        }

        // Observe final_poly
        let fp_base = layout.final_poly[0];
        let fp_len = layout.final_poly.len();
        self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
        let fp_lp = self.b.new_label();
        let fp_done = self.b.new_label();
        self.b.bind(fp_lp);
        self.b.emit_branch_imm(BR_GE, 0, fp_len as u32, fp_done);
        self.b.emit_mem_load_idx(fp_base, 0);
        self.b.emit_reg_route(RR_U_TO_Q, 0, 0, 0);
        self.tr_observe_q(0);
        self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
        self.b.emit_jump(fp_lp);
        self.b.bind(fp_done);

        let fr = &spec.final_round;
        if fr.pow_bits > 0 {
            self.tr_check_pow_from_mem(fr.pow_bits, layout.final_pow_addr);
        }
        self.emit_sample_stir_queries(
            fr.domain_size,
            fr.folding_factor,
            fr.num_queries,
            fr.max_query_draws,
        );

        let last_fold_rand = round_fold_rands.last().unwrap().clone();
        self.emit_hash_and_fold_openings(&layout.final_openings, &last_fold_rand);
        self.emit_verify_pruned_merkle_multiproof(fr.tree_depth(), &layout.final_openings);

        // Final query Horner evaluation loop over qi = 0..final_target_queries
        let ftq = layout.final_openings.target_queries;
        let f_exp_bits = fr.tree_depth().max(1) as u8;
        self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
        let h_outer = self.b.new_label();
        let h_outer_done = self.b.new_label();
        self.b.bind(h_outer);
        self.b.emit_branch_imm(BR_GE, 0, ftq as u32, h_outer_done);
        self.b.emit_mem_load_idx(WHIR_QUERY_IDX_BASE, 0);
        self.b.emit_reg_route(RR_U_TO_U, 2, 0, 0);
        self.b.emit_set_const_u0(fr.folded_domain_gen);
        self.b.emit_reg_route(RR_U_TO_U, 1, 0, 0);
        self.b.emit_wf(WF_POW_BASE, f_exp_bits);
        self.b.emit_reg_route(RR_U_TO_R, 2, 0, 0); // r2 = z_val
        self.load_q(*layout.final_poly.last().unwrap(), 0);
        if fp_len > 1 {
            self.b.emit_r_alu_imm(ALU_MOV, 1, (fp_len - 1) as u32);
            let h_in = self.b.new_label();
            let h_in_done = self.b.new_label();
            self.b.bind(h_in);
            self.b.emit_branch_imm(BR_EQ, 1, 0, h_in_done);
            self.b.emit_r_alu_imm(ALU_SUB, 1, 1);
            self.b.emit_mem_load_idx(fp_base, 1);
            self.b.emit_reg_route(RR_U_TO_Q, 1, 0, 0);
            self.b.emit_reg_route(RR_R_TO_U, 0, 2, 0);
            self.b.emit_wf(WF_HORNER_BASE, 0);
            self.b.emit_jump(h_in);
            self.b.bind(h_in_done);
        }
        self.b.emit_mem_load_idx(WHIR_FOLD_BASE, 0);
        self.b.emit_reg_route(RR_U_TO_Q, 1, 0, 0);
        self.b.emit_qa(QA_EQ_ASSERT);
        self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
        self.b.emit_jump(h_outer);
        self.b.bind(h_outer_done);

        let final_sc_rand = self.emit_whir_sc_rounds(
            &layout.final_sc_polys,
            &layout.final_sc_pows,
            fr.final_folding_pow_bits,
            &mut full_rand_ptr,
        );
        let total_vars = (full_rand_ptr - WHIR_FULL_RAND_BASE) as usize;

        // Grand combined constraint weight sum
        self.set_q_scalar(0, 0);
        self.store_q(WHIR_GRAND_SLOT, 0);
        for con in &constraints {
            let local_base = WHIR_FULL_RAND_BASE + (total_vars - con.num_variables) as u32;
            let local_addrs: Vec<u32> = (0..con.num_variables)
                .map(|i| local_base + i as u32)
                .collect();
            let mut w_slot = WHIR_LEAF_BASE;
            let eq_cnt = con.eq_point_addrs.len();
            for pt_addrs in &con.eq_point_addrs {
                self.emit_eq_point_eval(pt_addrs, &local_addrs);
                self.store_q(w_slot, 0);
                w_slot += 1;
            }
            if con.stir_vars_len > 0 {
                // Loop r0 = 0..stir_vars_len computing eval_select(stir_vars[r0], local_base..+num_variables)
                self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
                let s_lp = self.b.new_label();
                let s_done = self.b.new_label();
                self.b.bind(s_lp);
                self.b
                    .emit_branch_imm(BR_GE, 0, con.stir_vars_len as u32, s_done);
                self.emit_eval_select_dynamic(con.stir_vars_base, 0, local_base, con.num_variables);
                self.b.emit_reg_route(RR_Q_TO_U, 0, 0, 0);
                self.b.emit_mem_store_idx(w_slot, 0);
                self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
                self.b.emit_jump(s_lp);
                self.b.bind(s_done);
            }
            let total_w = eq_cnt + con.stir_vars_len;
            self.emit_combine_contiguous_with_gamma(
                WHIR_LEAF_BASE,
                total_w,
                con.gamma_addr,
                con.first_power,
            );
            self.load_q(WHIR_GRAND_SLOT, 1);
            self.b.emit_qa(QA_ADD);
            self.store_q(WHIR_GRAND_SLOT, 0);
        }

        // Copy final_poly -> WHIR_ROW_SCRATCH, fold by final_sc_rand, check * grand == claimed!
        self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
        let cp_lp = self.b.new_label();
        let cp_done = self.b.new_label();
        self.b.bind(cp_lp);
        self.b.emit_branch_imm(BR_GE, 0, fp_len as u32, cp_done);
        self.b.emit_mem_load_idx(fp_base, 0);
        self.b.emit_mem_store_idx(WHIR_ROW_SCRATCH, 0);
        self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
        self.b.emit_jump(cp_lp);
        self.b.bind(cp_done);

        self.emit_fold_quintic_slots(fp_len, &final_sc_rand);
        self.load_q(WHIR_GRAND_SLOT, 1);
        self.b.emit_qa(QA_MUL);
        self.load_q(WHIR_CLAIMED, 1);
        self.b.emit_qa(QA_EQ_ASSERT);
    }

    /// Lower `verify_spark_batched_product` to V2 bytecode (uses `QA_SPARTAN_CUBIC` reading `r` from `u[0..5]`!).
    fn emit_verify_spark_batched_product(
        &mut self,
        root_addrs: &[u32; 4],
        dp_claim_addrs: &[u32],
        layers: &[CompiledSparkLayerLayout],
    ) -> (Vec<u32>, Vec<u32>, [u32; 4], Vec<u32>, Vec<u32>, Vec<u32>) {
        let mut claim_addrs: Vec<u32> = root_addrs.to_vec();
        let mut parent_point_addrs: Vec<u32> = Vec::new();
        let mut dp_point_addrs: Vec<u32> = Vec::new();
        let mut leaf_dp_l = Vec::new();
        let mut leaf_dp_r = Vec::new();
        let mut leaf_dp_w = Vec::new();

        for (layer_idx, layer) in layers.iter().enumerate() {
            let include_dp = layer_idx + 1 == layers.len() && !dp_claim_addrs.is_empty();
            if include_dp {
                claim_addrs.extend_from_slice(dp_claim_addrs);
            }
            for &ca in &claim_addrs {
                self.load_q(ca, 0);
                self.tr_observe_q(0);
            }
            let mut coeff_addrs = Vec::with_capacity(claim_addrs.len());
            for j in 0..claim_addrs.len() {
                self.tr_sample_ext(0);
                let ca = SCRATCH_BASE as u32 + j as u32;
                self.store_q(ca, 0);
                coeff_addrs.push(ca);
            }
            let claim_slot = SCRATCH_BASE as u32 + 22;
            self.set_q_scalar(0, 0);
            self.store_q(claim_slot, 0);
            for (&cla, &coa) in claim_addrs.iter().zip(coeff_addrs.iter()) {
                self.load_q(cla, 0);
                self.load_q(coa, 1);
                self.b.emit_qa(QA_MUL);
                self.load_q(claim_slot, 1);
                self.b.emit_qa(QA_ADD);
                self.store_q(claim_slot, 0);
            }
            self.load_q(claim_slot, 0);
            self.tr_observe_q(0);

            let mut alpha_addrs = Vec::with_capacity(layer.rounds.len());
            if !layer.rounds.is_empty() {
                // Contiguous round triples starting at layer.rounds[0][0]!
                let r0_base = layer.rounds[0][0];
                let num_r = layer.rounds.len();
                let alpha_base = SCRATCH_BASE as u32 + 52;
                for ri in 0..num_r {
                    alpha_addrs.push(alpha_base + ri as u32);
                }
                // Loop r0 = 0..num_r, r1 = 3*r0
                self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
                self.b.emit_r_alu_imm(ALU_MOV, 1, 0);
                let rl = self.b.new_label();
                let rd = self.b.new_label();
                self.b.bind(rl);
                self.b.emit_branch_imm(BR_GE, 0, num_r as u32, rd);
                self.b.emit_mem_load_idx(r0_base, 1);
                self.b.emit_reg_route(RR_U_TO_Q, 1, 0, 0);
                self.tr_observe_q(1);
                self.b.emit_mem_load_idx(r0_base + 1, 1);
                self.b.emit_reg_route(RR_U_TO_Q, 2, 0, 0);
                self.tr_observe_q(2);
                self.b.emit_mem_load_idx(r0_base + 2, 1);
                self.b.emit_reg_route(RR_U_TO_Q, 3, 0, 0);
                self.tr_observe_q(3);
                // Sample r_ext into q[0], store to alpha_base + r0, AND keep in u[0..5] for QA_SPARTAN_CUBIC!
                self.tr_sample_ext(0);
                self.b.emit_reg_route(RR_Q_TO_U, 0, 0, 0);
                self.b.emit_mem_store_idx(alpha_base, 0);
                // Reload claim into q[0] without clobbering u[0..5]: load claim via mem -> u? No, save u?
                // Wait: MEM_LOAD overwrites u! So load claim BEFORE sampling or store r_ext at alpha_base+r0,
                // load claim into q[0], then reload r_ext into u[0..5]!
                self.load_q(claim_slot, 0);
                self.b.emit_mem_load_idx(alpha_base, 0); // u[0..5] = r_ext!
                self.b.emit_qa(QA_SPARTAN_CUBIC);
                self.store_q(claim_slot, 0);
                self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
                self.b.emit_r_alu_imm(ALU_ADD, 1, 3);
                self.b.emit_jump(rl);
                self.b.bind(rd);
            }

            let eq_slot = SCRATCH_BASE as u32 + 23;
            if parent_point_addrs.is_empty() {
                self.set_q_scalar(0, 1);
            } else {
                self.emit_eq_point_eval(&parent_point_addrs, &alpha_addrs);
            }
            self.store_q(eq_slot, 0);

            let exp_prod_slot = SCRATCH_BASE as u32 + 24;
            self.set_q_scalar(0, 0);
            self.store_q(exp_prod_slot, 0);
            for k in 0..4 {
                self.load_q(layer.product_left[k], 0);
                self.load_q(layer.product_right[k], 1);
                self.b.emit_qa(QA_MUL);
                self.load_q(coeff_addrs[k], 1);
                self.b.emit_qa(QA_MUL);
                self.load_q(exp_prod_slot, 1);
                self.b.emit_qa(QA_ADD);
                self.store_q(exp_prod_slot, 0);
            }
            self.load_q(eq_slot, 0);
            self.load_q(exp_prod_slot, 1);
            self.b.emit_qa(QA_MUL);
            let exp_slot = SCRATCH_BASE as u32 + 25;
            self.store_q(exp_slot, 0);

            for j in 0..layer.dp_left.len() {
                self.load_q(layer.dp_left[j], 0);
                self.load_q(layer.dp_right[j], 1);
                self.b.emit_qa(QA_MUL);
                self.load_q(layer.dp_weight[j], 1);
                self.b.emit_qa(QA_MUL);
                self.load_q(coeff_addrs[4 + j], 1);
                self.b.emit_qa(QA_MUL);
                self.load_q(exp_slot, 1);
                self.b.emit_qa(QA_ADD);
                self.store_q(exp_slot, 0);
            }
            self.load_q(claim_slot, 0);
            self.load_q(exp_slot, 1);
            self.b.emit_qa(QA_EQ_ASSERT);

            for &a in &layer.product_left {
                self.load_q(a, 0);
                self.tr_observe_q(0);
            }
            for &a in &layer.product_right {
                self.load_q(a, 0);
                self.tr_observe_q(0);
            }
            for &a in &layer.dp_left {
                self.load_q(a, 0);
                self.tr_observe_q(0);
            }
            for &a in &layer.dp_right {
                self.load_q(a, 0);
                self.tr_observe_q(0);
            }
            for &a in &layer.dp_weight {
                self.load_q(a, 0);
                self.tr_observe_q(0);
            }
            self.tr_sample_ext(2);
            let combine_slot = SCRATCH_BASE as u32 + 26;
            self.store_q(combine_slot, 2);

            let mut next_claims = Vec::with_capacity(4);
            for k in 0..4 {
                self.load_q(layer.product_left[k], 0);
                self.load_q(layer.product_right[k], 1);
                self.load_q(combine_slot, 2);
                self.b.emit_wf(WF_FOLD_QUINTIC, 0);
                let nc = SCRATCH_BASE as u32 + 32 + k as u32;
                self.store_q(nc, 0);
                next_claims.push(nc);
            }
            claim_addrs = next_claims;

            let is_last = layer_idx + 1 == layers.len();
            let dst_base = if is_last {
                self.alloc_persist((alpha_addrs.len() + 1) as u32)
            } else {
                SCRATCH_BASE as u32 + 152
            };
            let mut next_parent = Vec::with_capacity(alpha_addrs.len() + 1);
            if !alpha_addrs.is_empty() {
                let src_base = alpha_addrs[0];
                let n = alpha_addrs.len() as u32;
                self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
                let clp = self.b.new_label();
                let cdone = self.b.new_label();
                self.b.bind(clp);
                self.b.emit_branch_imm(BR_GE, 0, n, cdone);
                self.b.emit_mem_load_idx(src_base, 0);
                self.b.emit_mem_store_idx(dst_base, 0);
                self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
                self.b.emit_jump(clp);
                self.b.bind(cdone);
                for ai in 0..alpha_addrs.len() {
                    next_parent.push(dst_base + ai as u32);
                }
            }
            if include_dp {
                dp_point_addrs = next_parent.clone();
                leaf_dp_l = layer.dp_left.clone();
                leaf_dp_r = layer.dp_right.clone();
                leaf_dp_w = layer.dp_weight.clone();
            }
            self.load_q(combine_slot, 0);
            let comb_dst = dst_base + alpha_addrs.len() as u32;
            self.store_q(comb_dst, 0);
            next_parent.push(comb_dst);
            parent_point_addrs = next_parent;
        }

        let mut final_evals = [0u32; 4];
        for k in 0..4 {
            self.load_q(claim_addrs[k], 0);
            final_evals[k] = self.store_q_alloc(0);
        }
        (
            parent_point_addrs,
            dp_point_addrs,
            final_evals,
            leaf_dp_l,
            leaf_dp_r,
            leaf_dp_w,
        )
    }

    fn emit_recombine_5(&mut self, coord_addrs: &[u32; 5]) {
        self.load_q(coord_addrs[4], 0);
        for k in (0..4).rev() {
            self.b.emit_qa(QA_MUL_X);
            self.load_q(coord_addrs[k], 1);
            self.b.emit_qa(QA_ADD);
        }
    }

    fn emit_spark_tuple_hash(
        &mut self,
        addr_s: u32,
        val_s: u32,
        ts_s: u32,
        beta_s: u32,
        beta_sq_s: u32,
    ) {
        self.load_q(beta_s, 0);
        self.load_q(val_s, 1);
        self.b.emit_qa(QA_MUL);
        self.store_q(MEM_SLOT_SCRATCH_2 as u32, 0);
        self.load_q(beta_sq_s, 0);
        self.load_q(ts_s, 1);
        self.b.emit_qa(QA_MUL);
        self.load_q(MEM_SLOT_SCRATCH_2 as u32, 1);
        self.b.emit_qa(QA_ADD);
        self.load_q(addr_s, 1);
        self.b.emit_qa(QA_ADD);
    }

    fn emit_padded_virtual_memory_term(
        &mut self,
        memory_size: usize,
        padded_point: &[u32],
        memory_point: &[u32],
        ts_addr: Option<u32>,
        beta_s: u32,
        beta_sq_s: u32,
        gamma_s: u32,
    ) {
        let mem_bits = memory_size.ilog2() as usize;
        let prefix_len = padded_point.len() - mem_bits;
        let lbw_slot = SCRATCH_BASE as u32;
        self.set_q_scalar(0, 1);
        self.store_q(lbw_slot, 0);
        for &ca in &padded_point[..prefix_len] {
            self.set_q_scalar(0, 1);
            self.load_q(ca, 1);
            self.b.emit_qa(QA_SUB);
            self.load_q(lbw_slot, 1);
            self.b.emit_qa(QA_MUL);
            self.store_q(lbw_slot, 0);
        }
        let real_pt = &padded_point[prefix_len..];
        let n = real_pt.len();
        let addr_eval_slot = SCRATCH_BASE as u32 + 1;
        self.set_q_scalar(0, 0);
        self.store_q(addr_eval_slot, 0);
        for (i, &ca) in real_pt.iter().enumerate() {
            let weight = 1u32 << (n - i - 1);
            self.load_q(ca, 0);
            self.b.emit_set_const_u0(weight);
            self.b.emit_qa(QA_MUL_BASE);
            self.load_q(addr_eval_slot, 1);
            self.b.emit_qa(QA_ADD);
            self.store_q(addr_eval_slot, 0);
        }
        self.emit_eq_point_eval(memory_point, real_pt);
        let val_eval_slot = SCRATCH_BASE as u32 + 2;
        self.store_q(val_eval_slot, 0);
        let ts_slot = ts_addr.unwrap_or(MEM_SLOT_Q_ZERO as u32);
        self.emit_spark_tuple_hash(addr_eval_slot, val_eval_slot, ts_slot, beta_s, beta_sq_s);
        self.load_q(gamma_s, 1);
        self.b.emit_qa(QA_SUB);
        self.load_q(lbw_slot, 1);
        self.b.emit_qa(QA_MUL);
        self.store_q(SCRATCH_BASE as u32 + 4, 0);
        self.set_q_scalar(0, 1);
        self.load_q(lbw_slot, 1);
        self.b.emit_qa(QA_SUB);
        self.load_q(SCRATCH_BASE as u32 + 4, 1);
        self.b.emit_qa(QA_ADD);
    }

    fn emit_evaluate_public_half(&mut self, num_io: usize, point: &[u32]) {
        let active_len = (num_io + 1).next_power_of_two();
        let active_vars = active_len.ilog2() as usize;
        let fixed_zero_vars = point.len() - active_vars;
        let fzw_slot = SCRATCH_BASE as u32;
        self.set_q_scalar(0, 1);
        self.store_q(fzw_slot, 0);
        for &ra in &point[..fixed_zero_vars] {
            self.set_q_scalar(0, 1);
            self.load_q(ra, 1);
            self.b.emit_qa(QA_SUB);
            self.load_q(fzw_slot, 1);
            self.b.emit_qa(QA_MUL);
            self.store_q(fzw_slot, 0);
        }

        // eq_evals_from_point(&point[fixed_zero_vars..], SCRATCH_BASE + 52)
        let eq_base = SCRATCH_BASE as u32 + 52;
        self.set_q_scalar(0, 1);
        self.store_q(eq_base, 0);
        let mut len = 1u32;
        for &r_addr in point[fixed_zero_vars..].iter().rev() {
            self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
            let elp = self.b.new_label();
            let edone = self.b.new_label();
            self.b.bind(elp);
            self.b.emit_branch_imm(BR_GE, 0, len, edone);
            self.b.emit_mem_load_idx(eq_base, 0);
            self.b.emit_reg_route(RR_U_TO_Q, 0, 0, 0);
            if len == 1 {
                self.load_q(r_addr, 1);
            } else {
                self.load_q(r_addr, 1);
                self.b.emit_qa(QA_MUL);
                self.b.emit_reg_route(RR_Q_TO_Q, 1, 0, 0);
                self.b.emit_mem_load_idx(eq_base, 0);
                self.b.emit_reg_route(RR_U_TO_Q, 0, 0, 0);
            }
            self.b.emit_qa(QA_SUB);
            self.b.emit_reg_route(RR_Q_TO_U, 0, 0, 0);
            self.b.emit_mem_store_idx(eq_base, 0);
            self.b.emit_reg_route(RR_Q_TO_U, 1, 0, 0);
            self.b.emit_mem_store_idx(eq_base + len, 0);
            self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
            self.b.emit_jump(elp);
            self.b.bind(edone);
            len *= 2;
        }

        // acc = eq[0] + sum_{i=0..num_io} pi[i] * eq[i+1] (reading pi[i] from MEM_SLOT_PI_BASE + i!)
        let acc_slot = SCRATCH_BASE as u32 + 1;
        self.load_q(eq_base, 0);
        self.store_q(acc_slot, 0);
        self.b.emit_r_alu_imm(ALU_MOV, 0, 0);
        let plp = self.b.new_label();
        let pdone = self.b.new_label();
        self.b.bind(plp);
        self.b.emit_branch_imm(BR_GE, 0, num_io as u32, pdone);
        self.b.emit_mem_load_idx(eq_base + 1, 0);
        self.b.emit_reg_route(RR_U_TO_Q, 0, 0, 0);
        self.b.emit_mem_load_idx(MEM_SLOT_PI_BASE as u32, 0); // u[0] = public_inputs[r0]
        self.b.emit_qa(QA_MUL_BASE);
        self.load_q(acc_slot, 1);
        self.b.emit_qa(QA_ADD);
        self.store_q(acc_slot, 0);
        self.b.emit_r_alu_imm(ALU_ADD, 0, 1);
        self.b.emit_jump(plp);
        self.b.bind(pdone);

        self.load_q(acc_slot, 0);
        if fixed_zero_vars > 0 {
            self.load_q(fzw_slot, 1);
            self.b.emit_qa(QA_MUL);
        }
    }
}

/// Compile the COMPLETE 116-bit SPARK-Spartan-WHIR verifier (`SparkVerifierSpec`, `vk_sha256`)
/// into a 100% proof-independent, public-input-independent `ProgramImageV2`!
pub fn compile_spark_verifier_program_v2(
    spec: &SparkVerifierSpec,
    vk_sha256: [u8; 32],
    relation_id: impl Into<String>,
    profile_id: impl Into<String>,
) -> ProgramImageV2 {
    let mut c = SparkCompilerV2::new(spec.num_io);
    let q_zero_addr = MEM_SLOT_Q_ZERO as u32;
    let q_one_addr = MEM_SLOT_Q_ONE as u32;

    // Store pinned VK fixed_value_root (and fixed_audit_root if not embedded) into persistent memory
    let vk_fv_root_addr = c.alloc_persist(1);
    c.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
    for j in (0..8usize).rev() {
        c.b.emit_set_const_u0(spec.fixed_value_root[j]);
        if j > 0 {
            c.b.emit_reg_route(RR_U_TO_U, j as u8, 0, 0);
        }
    }
    c.b.emit_mem_store(vk_fv_root_addr);

    let vk_fa_root_addr = if let Some(ar) = spec.fixed_audit_root {
        let a = c.alloc_persist(1);
        c.b.emit_reg_route(RR_ZERO_U, 0, 0, 0);
        for j in (0..8usize).rev() {
            c.b.emit_set_const_u0(ar[j]);
            if j > 0 {
                c.b.emit_reg_route(RR_U_TO_U, j as u8, 0, 0);
            }
        }
        c.b.emit_mem_store(a);
        Some(a)
    } else {
        None
    };

    // -----------------------------------------------------------------------
    // Stage 0: Canonical Parse + Statement & VK Binding
    // -----------------------------------------------------------------------
    for &m in &LVSP_MAGIC {
        c.expect_proof_const(m);
    }
    c.expect_proof_const(LVSP_VERSION);

    // Loop r0 = 0..num_io: read proof word and assert == public_inputs[r0] (MEM_SLOT_PI_BASE + r0)!
    c.b.emit_r_alu_imm(ALU_MOV, 0, 0);
    let pi_lp = c.b.new_label();
    let pi_done = c.b.new_label();
    c.b.bind(pi_lp);
    c.b.emit_branch_imm(BR_GE, 0, spec.num_io as u32, pi_done);
    c.b.emit_proof_read_word();
    c.b.emit_assert_u_eq_mem_idx(MEM_SLOT_PI_BASE as u32, 0, 1);
    c.b.emit_r_alu_imm(ALU_ADD, 0, 1);
    c.b.emit_jump(pi_lp);
    c.b.bind(pi_done);
    c.tape_cursor += spec.num_io as u32;

    let witness_comm_addr = c.read_proof_digest_alloc();

    let outer_flat = c.parse_contiguous_qs_loop(spec.num_rounds_x() * 3);
    let outer_rounds: Vec<[u32; 3]> = (0..spec.num_rounds_x())
        .map(|i| [outer_flat[3 * i], outer_flat[3 * i + 1], outer_flat[3 * i + 2]])
        .collect();
    let outer_claims_vec = c.parse_contiguous_qs_loop(3);
    let outer_claims: [u32; 3] = outer_claims_vec.try_into().unwrap();
    let inner_flat = c.parse_contiguous_qs_loop(spec.num_rounds_y() * 2);
    let inner_rounds: Vec<[u32; 2]> = (0..spec.num_rounds_y())
        .map(|i| [inner_flat[2 * i], inner_flat[2 * i + 1]])
        .collect();
    let witness_eval_addr = c.read_proof_q_alloc();

    let row_roots: [u32; 4] = c.parse_contiguous_qs_loop(4).try_into().unwrap();
    let col_roots: [u32; 4] = c.parse_contiguous_qs_loop(4).try_into().unwrap();
    let dotproduct_claims: [u32; 6] = c.parse_contiguous_qs_loop(6).try_into().unwrap();

    let ops_l = spec.ops_layer_count();
    let mut ops_layers = Vec::with_capacity(ops_l);
    for l in 0..ops_l {
        let r_flat = c.parse_contiguous_qs_loop(l * 3);
        let rounds = (0..l)
            .map(|i| [r_flat[3 * i], r_flat[3 * i + 1], r_flat[3 * i + 2]])
            .collect();
        let product_left: [u32; 4] = c.parse_contiguous_qs_loop(4).try_into().unwrap();
        let product_right: [u32; 4] = c.parse_contiguous_qs_loop(4).try_into().unwrap();
        let (dp_left, dp_right, dp_weight) = if l + 1 == ops_l {
            (
                c.parse_contiguous_qs_loop(6),
                c.parse_contiguous_qs_loop(6),
                c.parse_contiguous_qs_loop(6),
            )
        } else {
            (vec![], vec![], vec![])
        };
        ops_layers.push(CompiledSparkLayerLayout {
            rounds,
            product_left,
            product_right,
            dp_left,
            dp_right,
            dp_weight,
        });
    }

    let mem_l = spec.mem_layer_count();
    let mut mem_layers = Vec::with_capacity(mem_l);
    for l in 0..mem_l {
        let r_flat = c.parse_contiguous_qs_loop(l * 3);
        let rounds = (0..l)
            .map(|i| [r_flat[3 * i], r_flat[3 * i + 1], r_flat[3 * i + 2]])
            .collect();
        let product_left: [u32; 4] = c.parse_contiguous_qs_loop(4).try_into().unwrap();
        let product_right: [u32; 4] = c.parse_contiguous_qs_loop(4).try_into().unwrap();
        mem_layers.push(CompiledSparkLayerLayout {
            rounds,
            product_left,
            product_right,
            dp_left: vec![],
            dp_right: vec![],
            dp_weight: vec![],
        });
    }

    // Fixed value & optional fixed audit commitments checked against pinned VK roots in memory!
    let fixed_value_comm_addr = c.read_proof_digest_alloc();
    c.b.emit_mem_load(fixed_value_comm_addr);
    c.b.emit_assert_u_eq_mem(vk_fv_root_addr, 8);
    let fixed_audit_comm_addr = if spec.audit_embedded {
        None
    } else {
        let a = c.read_proof_digest_alloc();
        c.b.emit_mem_load(a);
        c.b.emit_assert_u_eq_mem(vk_fa_root_addr.expect("vk_fa_root_addr"), 8);
        Some(a)
    };
    let fixed_evals: [u32; 12] = c.parse_contiguous_qs_loop(12).try_into().unwrap();

    let fixed_value_proof = c.parse_whir_opening(&spec.fixed_value_whir);
    let fixed_audit_proof = spec
        .fixed_audit_whir
        .as_ref()
        .map(|aud| c.parse_whir_opening(aud));

    let mut read_groups_parsed = Vec::with_capacity(spec.read_groups.len());
    for gspec in &spec.read_groups {
        let comm_addr = c.read_proof_digest_alloc();
        let mut evals = Vec::with_capacity(gspec.requests.len());
        for req in &gspec.requests {
            evals.push(c.parse_contiguous_qs_loop(req.columns.len()));
        }
        let proof = c.parse_whir_opening(&gspec.whir);
        read_groups_parsed.push((comm_addr, evals, proof));
    }
    let witness_proof = c.parse_whir_opening(&spec.witness_whir);

    assert_eq!(
        c.tape_cursor as usize,
        spec.total_framed_proof_words(),
        "compile-time tape_cursor mismatch vs spec.total_framed_proof_words()"
    );

    // Exact raw_word_len consumption check: fixed_word_count + total_sib_count * 8 == mem[META_RAW_LEN][0]
    c.b.emit_mem_load(c.total_sib_count_addr);
    c.b.emit_reg_route(RR_U_TO_R, 0, 0, 0);
    c.b.emit_r_alu_imm(ALU_SHL3, 0, 0);
    c.b.emit_r_alu_imm(ALU_ADD, 0, spec.fixed_word_count() as u32);
    c.b.emit_mem_load(MEM_SLOT_META_RAW_LEN as u32);
    c.b.emit_reg_route(RR_U_TO_R, 1, 0, 0);
    c.b.emit_assert_r_eq_reg(0, 1);

    // -----------------------------------------------------------------------
    // Stage 1: Spartan Context + Witness OOD
    // -----------------------------------------------------------------------
    for &byte in &spec.spartan_domain_separator_bytes {
        c.tr_observe_const(byte as u32);
    }
    // Loop r0 = 0..num_io: observe public_inputs[r0] from MEM_SLOT_PI_BASE + r0
    c.b.emit_r_alu_imm(ALU_MOV, 0, 0);
    let pio_lp = c.b.new_label();
    let pio_done = c.b.new_label();
    c.b.bind(pio_lp);
    c.b.emit_branch_imm(BR_GE, 0, spec.num_io as u32, pio_done);
    c.b.emit_mem_load_idx(MEM_SLOT_PI_BASE as u32, 0);
    c.b.emit_tr_observe_u0();
    c.b.emit_r_alu_imm(ALU_ADD, 0, 1);
    c.b.emit_jump(pio_lp);
    c.b.bind(pio_done);

    for &w in &spec.witness_whir.whir_domain_separator {
        c.tr_observe_const(w);
    }
    c.tr_observe_mem_digest(witness_comm_addr);

    let mut witness_ood_pts = Vec::with_capacity(spec.witness_whir.commitment_ood_samples);
    for &ans_addr in &witness_proof.initial_ood_answers {
        c.tr_sample_ext(0);
        let pt = c.emit_expand_from_univariate_persist(spec.witness_whir.num_variables);
        c.load_q(ans_addr, 0);
        c.tr_observe_q(0);
        witness_ood_pts.push(pt);
    }

    // -----------------------------------------------------------------------
    // Stage 2: Spartan Outer Sumcheck
    // -----------------------------------------------------------------------
    let num_rounds_x = spec.num_rounds_x();
    let tau_base = c.alloc_persist(num_rounds_x as u32);
    let tau_addrs: Vec<u32> = (0..num_rounds_x).map(|i| tau_base + i as u32).collect();
    c.b.emit_r_alu_imm(ALU_MOV, 0, 0);
    let t_lp = c.b.new_label();
    let t_done = c.b.new_label();
    c.b.bind(t_lp);
    c.b.emit_branch_imm(BR_GE, 0, num_rounds_x as u32, t_done);
    c.tr_sample_ext(0);
    c.b.emit_reg_route(RR_Q_TO_U, 0, 0, 0);
    c.b.emit_mem_store_idx(tau_base, 0);
    c.b.emit_r_alu_imm(ALU_ADD, 0, 1);
    c.b.emit_jump(t_lp);
    c.b.bind(t_done);

    c.set_q_scalar(0, 0);
    c.tr_observe_q(0);
    let outer_claim_slot = c.store_q_alloc(0);

    let rx_base = c.alloc_persist(num_rounds_x as u32);
    let r_x_addrs: Vec<u32> = (0..num_rounds_x).map(|i| rx_base + i as u32).collect();
    let or_base = outer_rounds[0][0];
    c.b.emit_r_alu_imm(ALU_MOV, 0, 0);
    c.b.emit_r_alu_imm(ALU_MOV, 1, 0);
    let ox_lp = c.b.new_label();
    let ox_done = c.b.new_label();
    c.b.bind(ox_lp);
    c.b.emit_branch_imm(BR_GE, 0, num_rounds_x as u32, ox_done);
    c.b.emit_mem_load_idx(or_base, 1);
    c.b.emit_reg_route(RR_U_TO_Q, 1, 0, 0);
    c.tr_observe_q(1);
    c.b.emit_mem_load_idx(or_base + 1, 1);
    c.b.emit_reg_route(RR_U_TO_Q, 2, 0, 0);
    c.tr_observe_q(2);
    c.b.emit_mem_load_idx(or_base + 2, 1);
    c.b.emit_reg_route(RR_U_TO_Q, 3, 0, 0);
    c.tr_observe_q(3);
    c.tr_sample_ext(0);
    c.b.emit_reg_route(RR_Q_TO_U, 0, 0, 0);
    c.b.emit_mem_store_idx(rx_base, 0);
    c.load_q(outer_claim_slot, 0);
    c.b.emit_mem_load_idx(rx_base, 0); // u[0..5] = r_x[r0]
    c.b.emit_qa(QA_SPARTAN_CUBIC);
    c.store_q(outer_claim_slot, 0);
    c.b.emit_r_alu_imm(ALU_ADD, 0, 1);
    c.b.emit_r_alu_imm(ALU_ADD, 1, 3);
    c.b.emit_jump(ox_lp);
    c.b.bind(ox_done);

    c.emit_eq_point_eval(&tau_addrs, &r_x_addrs);
    let eq_tau_rx_slot = c.store_q_alloc(0);
    c.load_q(outer_claims[0], 0);
    c.load_q(outer_claims[1], 1);
    c.b.emit_qa(QA_MUL);
    c.load_q(outer_claims[2], 1);
    c.b.emit_qa(QA_SUB);
    c.load_q(eq_tau_rx_slot, 1);
    c.b.emit_qa(QA_MUL);
    c.load_q(outer_claim_slot, 1);
    c.b.emit_qa(QA_EQ_ASSERT);

    // -----------------------------------------------------------------------
    // Stage 3: Spartan Inner Sumcheck
    // -----------------------------------------------------------------------
    for &oca in &outer_claims {
        c.load_q(oca, 0);
        c.tr_observe_q(0);
    }
    c.tr_sample_ext(0);
    let r_batch_addr = c.store_q_alloc(0);
    c.b.emit_qa(QA_SQUARE);
    let r_sq_addr = c.store_q_alloc(0);

    c.load_q(r_batch_addr, 0);
    c.load_q(outer_claims[1], 1);
    c.b.emit_qa(QA_MUL);
    let rb1_addr = c.store_q_alloc(0);
    c.load_q(r_sq_addr, 0);
    c.load_q(outer_claims[2], 1);
    c.b.emit_qa(QA_MUL);
    c.load_q(rb1_addr, 1);
    c.b.emit_qa(QA_ADD);
    c.load_q(outer_claims[0], 1);
    c.b.emit_qa(QA_ADD);
    c.tr_observe_q(0);
    let inner_claim_slot = c.store_q_alloc(0);

    let num_rounds_y = spec.num_rounds_y();
    let ry_base = c.alloc_persist(num_rounds_y as u32);
    let r_y_addrs: Vec<u32> = (0..num_rounds_y).map(|i| ry_base + i as u32).collect();
    let ir_base = inner_rounds[0][0];
    c.b.emit_r_alu_imm(ALU_MOV, 0, 0);
    c.b.emit_r_alu_imm(ALU_MOV, 1, 0);
    let iy_lp = c.b.new_label();
    let iy_done = c.b.new_label();
    c.b.bind(iy_lp);
    c.b.emit_branch_imm(BR_GE, 0, num_rounds_y as u32, iy_done);
    c.b.emit_mem_load_idx(ir_base, 1);
    c.b.emit_reg_route(RR_U_TO_Q, 1, 0, 0);
    c.tr_observe_q(1);
    c.b.emit_mem_load_idx(ir_base + 1, 1);
    c.b.emit_reg_route(RR_U_TO_Q, 2, 0, 0);
    c.tr_observe_q(2);
    c.tr_sample_ext(3);
    c.b.emit_reg_route(RR_Q_TO_U, 3, 0, 0);
    c.b.emit_mem_store_idx(ry_base, 0);
    c.load_q(inner_claim_slot, 0);
    c.b.emit_qa(QA_SPARTAN_QUAD);
    c.store_q(inner_claim_slot, 0);
    c.b.emit_r_alu_imm(ALU_ADD, 0, 1);
    c.b.emit_r_alu_imm(ALU_ADD, 1, 2);
    c.b.emit_jump(iy_lp);
    c.b.bind(iy_done);

    // -----------------------------------------------------------------------
    // Stage 4: SPARK Fixed & Read Table Commitments
    // -----------------------------------------------------------------------
    for &w in &spec.fixed_value_whir.whir_domain_separator {
        c.tr_observe_const(w);
    }
    c.tr_observe_mem_digest(fixed_value_comm_addr);
    let mut fixed_val_ood_pts = Vec::with_capacity(spec.fixed_value_whir.commitment_ood_samples);
    for &ans_addr in &fixed_value_proof.initial_ood_answers {
        c.tr_sample_ext(0);
        let pt = c.emit_expand_from_univariate_persist(spec.fixed_value_whir.num_variables);
        c.load_q(ans_addr, 0);
        c.tr_observe_q(0);
        fixed_val_ood_pts.push(pt);
    }
    let mut fixed_aud_ood_pts = Vec::new();
    if let (Some(aud_spec), Some(aud_comm_addr), Some(aud_proof)) = (
        &spec.fixed_audit_whir,
        fixed_audit_comm_addr,
        &fixed_audit_proof,
    ) {
        for &w in &aud_spec.whir_domain_separator {
            c.tr_observe_const(w);
        }
        c.tr_observe_mem_digest(aud_comm_addr);
        for &ans_addr in &aud_proof.initial_ood_answers {
            c.tr_sample_ext(0);
            let pt = c.emit_expand_from_univariate_persist(aud_spec.num_variables);
            c.load_q(ans_addr, 0);
            c.tr_observe_q(0);
            fixed_aud_ood_pts.push(pt);
        }
    }
    for (gspec, (comm_addr, _, _)) in spec.read_groups.iter().zip(read_groups_parsed.iter()) {
        for &w in &gspec.whir.whir_domain_separator {
            c.tr_observe_const(w);
        }
        c.tr_observe_mem_digest(*comm_addr);
    }

    // -----------------------------------------------------------------------
    // Stage 5: SPARK Batched Memory Products (Ops + Mem + Grand Product)
    // -----------------------------------------------------------------------
    let meta = &spec.spark_metadata;
    for &val in &[
        meta.row_memory_size as u32,
        meta.col_memory_size as u32,
        meta.value_domain_size as u32,
        meta.matrix_nnz_padded as u32,
        meta.layout_tag,
    ] {
        c.set_q_scalar(0, val);
        c.tr_observe_q(0);
    }
    c.tr_sample_ext(0);
    let beta_addr = c.store_q_alloc(0);
    c.tr_sample_ext(0);
    let gamma_addr = c.store_q_alloc(0);
    c.load_q(beta_addr, 0);
    c.b.emit_qa(QA_SQUARE);
    let beta_sq_addr = c.store_q_alloc(0);

    let ops_roots = [row_roots[1], row_roots[2], col_roots[1], col_roots[2]];
    let mem_roots = [row_roots[0], row_roots[3], col_roots[0], col_roots[3]];
    let matrix_eval_addrs: [u32; 3] = std::array::from_fn(|j| {
        c.load_q(dotproduct_claims[2 * j], 0);
        c.load_q(dotproduct_claims[2 * j + 1], 1);
        c.b.emit_qa(QA_ADD);
        c.store_q_alloc(0)
    });

    let (ops_prod_pt, ops_dp_pt, ops_prod_evals, ops_dp_l, ops_dp_r, ops_dp_w) =
        c.emit_verify_spark_batched_product(&ops_roots, &dotproduct_claims, &ops_layers);
    let (mem_prod_pt, _, mem_prod_evals, _, _, _) =
        c.emit_verify_spark_batched_product(&mem_roots, &[], &mem_layers);

    for roots in [&row_roots, &col_roots] {
        c.load_q(roots[0], 0);
        c.load_q(roots[2], 1);
        c.b.emit_qa(QA_MUL);
        let lhs = c.store_q_alloc(0);
        c.load_q(roots[1], 0);
        c.load_q(roots[3], 1);
        c.b.emit_qa(QA_MUL);
        c.load_q(lhs, 1);
        c.b.emit_qa(QA_EQ_ASSERT);
    }

    // -----------------------------------------------------------------------
    // Stage 6: Branched SPARK WHIR Openings (Fixed & Read + Seal & Merge)
    // -----------------------------------------------------------------------
    c.tr_observe_tag(SPARK_OPENING_BRANCH_DOMAIN);
    c.tr_observe_const(2);
    c.save_tr_to_mem(MEM_SLOT_SAVED_TR_BASE as u32);

    // Fixed branch (branch 0)
    c.tr_observe_const(0);

    let mut dot_low = Vec::with_capacity(ops_dp_pt.len() + 1);
    dot_low.push(q_zero_addr);
    dot_low.extend_from_slice(&ops_dp_pt);
    let mut dot_high = Vec::with_capacity(ops_dp_pt.len() + 1);
    dot_high.push(q_one_addr);
    dot_high.extend_from_slice(&ops_dp_pt);

    let rect_pt = |col: usize, col_bits: usize, base: &[u32]| -> Vec<u32> {
        let mut pt = Vec::with_capacity(col_bits + base.len());
        for i in 0..col_bits {
            let bit = (col >> (col_bits - i - 1)) & 1;
            pt.push(if bit == 0 { q_zero_addr } else { q_one_addr });
        }
        pt.extend_from_slice(base);
        pt
    };
    let low_blk_pt = |padded: &[u32], mem_sz: usize, target_len: usize| -> Vec<u32> {
        let mb = mem_sz.ilog2() as usize;
        let mut pt = vec![q_zero_addr; target_len - mb];
        pt.extend_from_slice(&padded[padded.len() - mb..]);
        pt
    };

    let mut fv_claims: Vec<(Vec<u32>, u32)> = vec![
        (rect_pt(0, FIXED_VALUE_COLUMN_BITS, &ops_prod_pt), fixed_evals[6]),
        (rect_pt(1, FIXED_VALUE_COLUMN_BITS, &ops_prod_pt), fixed_evals[7]),
        (rect_pt(2, FIXED_VALUE_COLUMN_BITS, &dot_low), fixed_evals[0]),
        (rect_pt(2, FIXED_VALUE_COLUMN_BITS, &dot_high), fixed_evals[1]),
        (rect_pt(3, FIXED_VALUE_COLUMN_BITS, &dot_low), fixed_evals[2]),
        (rect_pt(3, FIXED_VALUE_COLUMN_BITS, &dot_high), fixed_evals[3]),
        (rect_pt(4, FIXED_VALUE_COLUMN_BITS, &dot_low), fixed_evals[4]),
        (rect_pt(4, FIXED_VALUE_COLUMN_BITS, &dot_high), fixed_evals[5]),
        (rect_pt(5, FIXED_VALUE_COLUMN_BITS, &ops_prod_pt), fixed_evals[8]),
        (rect_pt(6, FIXED_VALUE_COLUMN_BITS, &ops_prod_pt), fixed_evals[9]),
    ];
    if spec.audit_embedded {
        let value_bits = spec.fixed_value_whir.num_variables - FIXED_VALUE_COLUMN_BITS;
        let mem_bits = mem_prod_pt.len();
        let prefix_len = value_bits - (mem_bits + 1);
        let row_mp = low_blk_pt(&mem_prod_pt, meta.row_memory_size, mem_bits);
        let col_mp = low_blk_pt(&mem_prod_pt, meta.col_memory_size, mem_bits);
        let mut r_base = vec![q_zero_addr; prefix_len];
        r_base.push(q_zero_addr);
        r_base.extend(row_mp);
        let mut c_base = vec![q_zero_addr; prefix_len];
        c_base.push(q_one_addr);
        c_base.extend(col_mp);
        fv_claims.push((rect_pt(7, FIXED_VALUE_COLUMN_BITS, &r_base), fixed_evals[10]));
        fv_claims.push((rect_pt(7, FIXED_VALUE_COLUMN_BITS, &c_base), fixed_evals[11]));
    }
    c.tr_observe_const(fv_claims.len() as u32);
    for (pt, va) in &fv_claims {
        for &ca in pt {
            c.load_q(ca, 0);
            c.tr_observe_q(0);
        }
        c.load_q(*va, 0);
        c.tr_observe_q(0);
    }
    let mut fv_pts: Vec<Vec<u32>> = fv_claims.iter().map(|(p, _)| p.clone()).collect();
    fv_pts.extend(fixed_val_ood_pts);
    let mut fv_evals: Vec<u32> = fv_claims.iter().map(|(_, v)| *v).collect();
    fv_evals.extend(fixed_value_proof.initial_ood_answers.iter().copied());
    c.emit_verify_whir_opening(
        &spec.fixed_value_whir,
        fixed_value_comm_addr,
        fv_pts,
        fv_evals,
        &fixed_value_proof,
    );

    if let (Some(aud_spec), Some(aud_comm_addr), Some(aud_proof)) = (
        &spec.fixed_audit_whir,
        fixed_audit_comm_addr,
        &fixed_audit_proof,
    ) {
        let aud_mem_bits = aud_spec.num_variables - FIXED_AUDIT_COLUMN_BITS;
        let row_pt = low_blk_pt(&mem_prod_pt, meta.row_memory_size, aud_mem_bits);
        let col_pt = low_blk_pt(&mem_prod_pt, meta.col_memory_size, aud_mem_bits);
        let aud_claims = vec![
            (rect_pt(0, FIXED_AUDIT_COLUMN_BITS, &row_pt), fixed_evals[10]),
            (rect_pt(1, FIXED_AUDIT_COLUMN_BITS, &col_pt), fixed_evals[11]),
        ];
        c.tr_observe_const(aud_claims.len() as u32);
        for (pt, va) in &aud_claims {
            for &ca in pt {
                c.load_q(ca, 0);
                c.tr_observe_q(0);
            }
            c.load_q(*va, 0);
            c.tr_observe_q(0);
        }
        let mut fa_pts: Vec<Vec<u32>> = aud_claims.iter().map(|(p, _)| p.clone()).collect();
        fa_pts.extend(fixed_aud_ood_pts);
        let mut fa_evals: Vec<u32> = aud_claims.iter().map(|(_, v)| *v).collect();
        fa_evals.extend(aud_proof.initial_ood_answers.iter().copied());
        c.emit_verify_whir_opening(aud_spec, aud_comm_addr, fa_pts, fa_evals, aud_proof);
    }

    c.tr_observe_tag(SPARK_OPENING_BRANCH_END);
    // Squeeze 8-word fixed_seal directly into persistent memory slot!
    let fixed_seal_addr = c.alloc_persist(1);
    c.b.emit_tr_squeeze_u0();
    c.b.emit_reg_route(RR_U0_TO_Q_COORD, 3, 0, 0);
    for i in 1..8u8 {
        c.b.emit_tr_squeeze_u0();
        c.b.emit_reg_route(RR_U_TO_U, i, 0, 0);
    }
    c.b.emit_reg_route(RR_Q_COORD_TO_U0, 3, 0, 0);
    c.b.emit_mem_store(fixed_seal_addr);

    // Restore saved main transcript for Read branch (branch 1)
    c.load_tr_from_mem(MEM_SLOT_SAVED_TR_BASE as u32);
    c.tr_observe_const(1);

    let read_points: [&[u32]; 6] = [
        &dot_low,
        &dot_high,
        &ops_prod_pt,
        &dot_low,
        &dot_high,
        &ops_prod_pt,
    ];
    let lift_read_pt = |col: usize, col_bits: usize, base: &[u32]| -> Vec<u32> {
        let mut pt = base.to_vec();
        for i in 0..col_bits {
            let bit = (col >> i) & 1;
            pt.push(if bit == 0 { q_zero_addr } else { q_one_addr });
        }
        pt
    };
    let mut coord_eval_addrs: [[u32; 5]; 6] = [[0; 5]; 6];
    for (gspec, (gcomm_addr, gevals, gproof)) in
        spec.read_groups.iter().zip(read_groups_parsed.iter())
    {
        let col_bits = gspec.column_count.ilog2() as usize;
        let mut ood_pts = Vec::with_capacity(gspec.whir.commitment_ood_samples);
        for &ans_addr in &gproof.initial_ood_answers {
            c.tr_sample_ext(0);
            let pt = c.emit_expand_from_univariate_persist(gspec.whir.num_variables);
            c.load_q(ans_addr, 0);
            c.tr_observe_q(0);
            ood_pts.push(pt);
        }
        let mut eq_pts = Vec::new();
        let mut eq_evals = Vec::new();
        for (req, batch_addrs) in gspec.requests.iter().zip(gevals.iter()) {
            for &ea in batch_addrs {
                c.load_q(ea, 0);
                c.tr_observe_q(0);
            }
            for (&local_col, &ea) in req.columns.iter().zip(batch_addrs.iter()) {
                eq_pts.push(lift_read_pt(
                    local_col,
                    col_bits,
                    read_points[req.logical_opening],
                ));
                eq_evals.push(ea);
                let global_col = gspec.column_start + local_col;
                let coord = if req.logical_opening < 3 {
                    global_col
                } else {
                    global_col - 5
                };
                coord_eval_addrs[req.logical_opening][coord] = ea;
            }
        }
        eq_pts.extend(ood_pts);
        eq_evals.extend(gproof.initial_ood_answers.iter().copied());
        c.emit_verify_whir_opening(&gspec.whir, *gcomm_addr, eq_pts, eq_evals, gproof);
    }

    c.tr_observe_tag(SPARK_OPENING_BRANCH_END);
    let read_seal_addr = c.alloc_persist(1);
    c.b.emit_tr_squeeze_u0();
    c.b.emit_reg_route(RR_U0_TO_Q_COORD, 3, 0, 0);
    for i in 1..8u8 {
        c.b.emit_tr_squeeze_u0();
        c.b.emit_reg_route(RR_U_TO_U, i, 0, 0);
    }
    c.b.emit_reg_route(RR_Q_COORD_TO_U0, 3, 0, 0);
    c.b.emit_mem_store(read_seal_addr);

    // Restore main transcript and merge both branch seals strictly from memory!
    c.load_tr_from_mem(MEM_SLOT_SAVED_TR_BASE as u32);
    c.tr_observe_tag(SPARK_OPENING_BRANCH_MERGE);
    c.tr_observe_const(0);
    c.tr_observe_mem_digest(fixed_seal_addr);
    c.tr_observe_const(1);
    c.tr_observe_mem_digest(read_seal_addr);

    // -----------------------------------------------------------------------
    // Stage 7: SPARK Memory Leaf Claims & Inner Terminal Identity
    // -----------------------------------------------------------------------
    let recomb_addrs: [u32; 6] = std::array::from_fn(|slot| {
        c.emit_recombine_5(&coord_eval_addrs[slot]);
        c.store_q_alloc(0)
    });
    let [erow_low, erow_high, erow_ops, ecol_low, ecol_high, ecol_ops] = recomb_addrs;

    c.load_q(fixed_evals[8], 0);
    c.set_q_scalar(1, 1);
    c.b.emit_qa(QA_ADD);
    let row_rts_p1 = c.store_q_alloc(0);

    c.load_q(fixed_evals[9], 0);
    c.set_q_scalar(1, 1);
    c.b.emit_qa(QA_ADD);
    let col_rts_p1 = c.store_q_alloc(0);

    let ops_specs = [
        (fixed_evals[6], erow_ops, fixed_evals[8]),
        (fixed_evals[6], erow_ops, row_rts_p1),
        (fixed_evals[7], ecol_ops, fixed_evals[9]),
        (fixed_evals[7], ecol_ops, col_rts_p1),
    ];
    for (k, &(a_s, v_s, t_s)) in ops_specs.iter().enumerate() {
        c.emit_spark_tuple_hash(a_s, v_s, t_s, beta_addr, beta_sq_addr);
        c.load_q(gamma_addr, 1);
        c.b.emit_qa(QA_SUB);
        c.load_q(ops_prod_evals[k], 1);
        c.b.emit_qa(QA_EQ_ASSERT);
    }

    let exp_dp_l = [erow_low, erow_high, erow_low, erow_high, erow_low, erow_high];
    let exp_dp_r = [ecol_low, ecol_high, ecol_low, ecol_high, ecol_low, ecol_high];
    for j in 0..6 {
        c.load_q(ops_dp_l[j], 0);
        c.load_q(exp_dp_l[j], 1);
        c.b.emit_qa(QA_EQ_ASSERT);
        c.load_q(ops_dp_r[j], 0);
        c.load_q(exp_dp_r[j], 1);
        c.b.emit_qa(QA_EQ_ASSERT);
        c.load_q(ops_dp_w[j], 0);
        c.load_q(fixed_evals[j], 1);
        c.b.emit_qa(QA_EQ_ASSERT);
    }

    let mem_specs = [
        (meta.row_memory_size, &r_x_addrs[..], None),
        (meta.row_memory_size, &r_x_addrs[..], Some(fixed_evals[10])),
        (meta.col_memory_size, &r_y_addrs[..], None),
        (meta.col_memory_size, &r_y_addrs[..], Some(fixed_evals[11])),
    ];
    for (k, &(msz, mpt, ts_opt)) in mem_specs.iter().enumerate() {
        c.emit_padded_virtual_memory_term(
            msz,
            &mem_prod_pt,
            mpt,
            ts_opt,
            beta_addr,
            beta_sq_addr,
            gamma_addr,
        );
        c.load_q(mem_prod_evals[k], 1);
        c.b.emit_qa(QA_EQ_ASSERT);
    }

    // Stage 8: Spartan Inner Terminal Identity
    c.emit_evaluate_public_half(spec.num_io, &r_y_addrs[1..]);
    let eval_x_slot = c.store_q_alloc(0);
    c.set_q_scalar(0, 1);
    c.load_q(r_y_addrs[0], 1);
    c.b.emit_qa(QA_SUB);
    c.load_q(witness_eval_addr, 1);
    c.b.emit_qa(QA_MUL);
    let zw_slot = c.store_q_alloc(0);
    c.load_q(r_y_addrs[0], 0);
    c.load_q(eval_x_slot, 1);
    c.b.emit_qa(QA_MUL);
    c.load_q(zw_slot, 1);
    c.b.emit_qa(QA_ADD);
    let eval_z_slot = c.store_q_alloc(0);

    c.load_q(r_batch_addr, 0);
    c.load_q(matrix_eval_addrs[1], 1);
    c.b.emit_qa(QA_MUL);
    let rb_eb = c.store_q_alloc(0);
    c.load_q(r_sq_addr, 0);
    c.load_q(matrix_eval_addrs[2], 1);
    c.b.emit_qa(QA_MUL);
    c.load_q(rb_eb, 1);
    c.b.emit_qa(QA_ADD);
    c.load_q(matrix_eval_addrs[0], 1);
    c.b.emit_qa(QA_ADD);
    c.load_q(eval_z_slot, 1);
    c.b.emit_qa(QA_MUL);
    c.load_q(inner_claim_slot, 1);
    c.b.emit_qa(QA_EQ_ASSERT);

    // -----------------------------------------------------------------------
    // Stage 9: Witness WHIR Opening Verification
    // -----------------------------------------------------------------------
    let w_pt_base = r_y_addrs[1..].to_vec();
    c.tr_observe_const(1);
    for &ca in &w_pt_base {
        c.load_q(ca, 0);
        c.tr_observe_q(0);
    }
    c.load_q(witness_eval_addr, 0);
    c.tr_observe_q(0);
    let mut w_pts = vec![w_pt_base];
    w_pts.extend(witness_ood_pts);
    let mut w_evals = vec![witness_eval_addr];
    w_evals.extend(witness_proof.initial_ood_answers.iter().copied());
    c.emit_verify_whir_opening(
        &spec.witness_whir,
        witness_comm_addr,
        w_pts,
        w_evals,
        &witness_proof,
    );

    // -----------------------------------------------------------------------
    // Stage 10: Unique Prescribed Terminal HALT
    // -----------------------------------------------------------------------
    c.b.emit_halt();

    // Generous deterministic step budget (`max_steps = 25_000_000`)
    let _ = (MEM_SLOT_SCRATCH_3, MEM_SLOT_SCRATCH_4, MEM_SLOT_SCRATCH_5);
    c.b.build(
        relation_id,
        profile_id,
        vk_sha256,
        spec.total_framed_proof_words() as u32,
        spec.num_io as u32,
        25_000_000,
    )
}

/// Fail-closed canonical verification of a raw `spark_proof.bin` + `public_inputs.bin` against
/// a pinned `ProgramImageV2` + `SparkVerifierSpec`.
/// Rejects trailing proof bytes, bincode malformation, length mismatch, or any VM failure!
pub fn verify_pinned_spark_proof_v2(
    program: &ProgramImageV2,
    spec: &SparkVerifierSpec,
    proof_bytes: &[u8],
    public_inputs_bytes: &[u8],
    policy: CapturePolicyV2,
) -> Result<TraceRunV2, String> {
    let (pub_u32,tape)=decode_pinned_reference_inputs(spec,proof_bytes,public_inputs_bytes)?;
    execute_program_v2(program, &pub_u32, &tape, policy)
}

/// Verify the same pinned proof, retaining only the requested reference window.
pub fn verify_pinned_spark_proof_v2_window(
    program: &ProgramImageV2,
    spec: &SparkVerifierSpec,
    proof_bytes: &[u8],
    public_inputs_bytes: &[u8],
    start: u32,
    end: u32,
) -> Result<WindowTraceRunV2, String> {
    let (pub_u32,tape)=decode_pinned_reference_inputs(spec,proof_bytes,public_inputs_bytes)?;
    execute_program_v2_window(program, &pub_u32, &tape, start, end)
}

fn decode_pinned_reference_inputs(
    spec: &SparkVerifierSpec,
    proof_bytes: &[u8],
    public_inputs_bytes: &[u8],
) -> Result<(Vec<u32>, ProofTapeTree), String> {
    let pub_u32 = decode_bincode_public_inputs_u32(public_inputs_bytes)?;
    if pub_u32.len() != spec.num_io {
        return Err(format!(
            "public_inputs len {} != spec.num_io {}",
            pub_u32.len(),
            spec.num_io
        ));
    }
    // Fail closed on trailing proof bytes using exact serialized size check!
    let mut cursor = std::io::Cursor::new(proof_bytes);
    let poseidon_proof: PoseidonProof<EF> =
        bincode::deserialize_from(&mut cursor).map_err(|e| format!("proof bincode: {e}"))?;
    if cursor.position() as usize != proof_bytes.len() {
        return Err(format!(
            "trailing proof bytes rejected: consumed {} of {}",
            cursor.position(),
            proof_bytes.len()
        ));
    }
    let framed = frame_poseidon_spark_proof(spec, &pub_u32, &poseidon_proof)?;
    let tape = ProofTapeTree::from_framed(&framed);
    Ok((pub_u32,tape))
}

/// Helper to execute a raw `FramedSparkProofWords` (including adversarially truncated or mutated
/// tapes!) directly through `ProgramImageV2` to test deterministic sticky rejection without panic.
pub fn execute_framed_spark_proof_v2(
    program: &ProgramImageV2,
    public_inputs: &[u32],
    framed: &FramedSparkProofWords,
    policy: CapturePolicyV2,
) -> Result<TraceRunV2, String> {
    let tape = ProofTapeTree::from_framed(framed);
    execute_program_v2(program, public_inputs, &tape, policy)
}
