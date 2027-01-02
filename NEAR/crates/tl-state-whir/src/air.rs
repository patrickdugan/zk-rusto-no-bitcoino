//! `ZTB-W11` Bounded Executable TradeLayer State-Transition AIR (`T = 256` rows x `C = 32` columns,
//! `N = 8,192` witness elements over Goldilocks `Field64`).
//!
//! Layout (`rows 0..255`, pure forward `(cur, nxt)` constraints, max gate degree = 8):
//! - `0..59`:   4 Poseidon2 perms authenticating `prev_state_root` against `bal[0..4]`, `D, B, R, meta`, `null_in`, `exit_acc_in`
//! - `60..65`:  6-row 60-bit quaternary range check (`col 10 = V_A0`, `col 11 = V_B0`) landing on `row 66`
//! - `66`:      `TX 0` execution (one-hot op/slot, range checks, conservation, state update) -> feeds Perm 4
//! - `67..81`:  Perm 4 (`tx_order` step 0) -> `row 81` captures `tx_order`, loads `tx0_ref | null_root`
//! - `82..96`:  Perm 5 (`tx0_ref` nullifier) -> `row 96` updates `null_root` & absorbs `ref_hash_0` into `tx_order`
//! - `97..102`: 6-row 60-bit quaternary range check (`col 10 = V_A1`, `col 11 = V_B1`) landing on `row 103`
//! - `103`:     `TX 1` execution -> feeds Perm 6
//! - `104..118`: Perm 6 (`tx_order` step 1) -> `row 118` captures `tx_order`, loads `tx1_ref | null_root`
//! - `119..133`: Perm 7 (`tx1_ref` nullifier) -> `row 133` updates `null_root`, feeds Perm 8
//! - `134..148`: Perm 8 (`tx_order_final`) -> `row 148` checks `tx_order == PI.tx_order_root`, loads exit leaf
//! - `149..163`: Perm 9 (`exit_leaf`) -> `row 163` feeds Perm 10
//! - `164..178`: Perm 10 (`exit_acc_cand`) -> `row 178` conditional `exit_acc` update & check
//! - `179..184`: 6-row 60-bit quaternary range check (`col 10 = D_out - M_out`, `col 11 = B_out - R_out`) landing on `row 185`
//! - `185`:     Global conservation slack check & loads Perm 11 (`next_state_root` start)
//! - `186..245`: 4 Poseidon2 perms computing `next_state_root` -> `row 245` asserts `S[0..4] == PI.next_state_root` & all final PI
//! - `246..255`: Padding rows.

#![forbid(unsafe_code)]
#![allow(clippy::needless_range_loop)]

use ark_ff::PrimeField;
use whir_verifier_core::algebra::{
    embedding::Embedding,
    fields::{Field64, Field64_3},
};

use crate::{
    poseidon2::{
        matmul_external, matmul_internal, sbox7, GoldilocksLift, RC_EXTERNAL_FINAL,
        RC_EXTERNAL_INITIAL, RC_INTERNAL, WIDTH,
    },
    state::{
        hash_bytes32_to_digest4, opcode_to_flag, pack_counts, pack_op_slots, ParsedPublicInputs,
        StateTransitionError, TlTransitionWitness, NUM_ACCOUNTS, OP_DEPOSIT_MINT, OP_EXIT_BURN,
        OP_NOOP, OP_TRANSFER,
    },
};

pub const TRACE_LOG_ROWS: usize = 8;
pub const TRACE_ROWS: usize = 1 << TRACE_LOG_ROWS; // 256
pub const TRACE_LOG_COLS: usize = 5;
pub const TRACE_COLS: usize = 1 << TRACE_LOG_COLS; // 32
pub const WITNESS_LOG_SIZE: usize = TRACE_LOG_ROWS + TRACE_LOG_COLS; // 13
pub const WITNESS_SIZE: usize = TRACE_ROWS * TRACE_COLS; // 8,192

/// Maximum constraint polynomial degree in `(v_cur, v_nxt, Q)` (selector * x^7 = 8).
pub const MAX_CONSTRAINT_DEGREE: usize = 8;
/// Degree of the Zerocheck sumcheck polynomial `eq(tau, x) * C(x)` in each variable.
pub const ZEROCHECK_ROUND_DEGREE: usize = MAX_CONSTRAINT_DEGREE + 1; // 9

/// Number of individual gate constraints batched by powers of `alpha` inside Zerocheck.
pub const NUM_GATES: usize = 68;

// Persistent column indices (`12..32`)
pub const COL_BAL: usize = 12; // 12..16
pub const COL_D: usize = 16;
pub const COL_B: usize = 17;
pub const COL_CNT: usize = 18; // dep_cnt + (exit_cnt << 20)
pub const COL_FLAG: usize = 19; // 0: NoOp, 1: ExitBurn, 2: DepositMint, 3: Transfer
pub const COL_TX_ORDER: usize = 20; // 20..24
pub const COL_NULL: usize = 24; // 24..28
pub const COL_EXIT_ACC: usize = 28; // 28..32

// Fixed schedule constants
pub const PERM_STARTS: [usize; 15] = [
    0, 15, 30, 45, // prev_state_root (Perms 0..3)
    67, 82, // TX 0 order & nullifier (Perms 4..5)
    104, 119, // TX 1 order & nullifier (Perms 6..7)
    134, // tx_order_final (Perm 8)
    149, 164, // exit_leaf & exit_acc (Perms 9..10)
    186, 201, 216, 231, // next_state_root (Perms 11..14)
];

pub const ROW_PREV_ABSORB_1: usize = 14;
pub const ROW_PREV_ABSORB_2: usize = 29;
pub const ROW_PREV_ABSORB_3: usize = 44;
pub const ROW_PREV_CHECK: usize = 59;

pub const ROW_RANGE0_START: usize = 60;
pub const ROW_TX0_EXEC: usize = 66;
pub const ROW_TX0_ORDER_CAP: usize = 81;
pub const ROW_TX0_NULL_CAP: usize = 96;

pub const ROW_RANGE1_START: usize = 97;
pub const ROW_TX1_EXEC: usize = 103;
pub const ROW_TX1_ORDER_CAP: usize = 118;
pub const ROW_TX1_NULL_CAP: usize = 133;

pub const ROW_TX_ORDER_FINAL: usize = 148;
pub const ROW_EXIT_LEAF_CAP: usize = 163;
pub const ROW_EXIT_ACC_CAP: usize = 178;

pub const ROW_RANGE_SLACK_START: usize = 179;
pub const ROW_SLACK_CHECK: usize = 185;

pub const ROW_NEXT_ABSORB_1: usize = 200;
pub const ROW_NEXT_ABSORB_2: usize = 215;
pub const ROW_NEXT_ABSORB_3: usize = 230;
pub const ROW_FINAL_CHECK: usize = 245;

/// Fixed public selector and round-constant tables (evaluated at `r_row` by both prover & verifier).
#[derive(Clone, Debug)]
pub struct PreprocessedCols {
    pub sel_full_init: [Field64; TRACE_ROWS],
    pub sel_full_plain: [Field64; TRACE_ROWS],
    pub sel_partial4: [Field64; TRACE_ROWS],
    pub sel_partial2: [Field64; TRACE_ROWS],
    pub sel_range_step: [Field64; TRACE_ROWS],
    pub sel_keep_state: [Field64; TRACE_ROWS],
    pub sel_keep_flag: [Field64; TRACE_ROWS],
    pub sel_keep_tx_order: [Field64; TRACE_ROWS],
    pub sel_keep_null: [Field64; TRACE_ROWS],
    pub sel_keep_exit: [Field64; TRACE_ROWS],
    pub rc: [[Field64; TRACE_ROWS]; WIDTH],
}

/// Public selector/round-constant values evaluated at a single row point (either boolean row or `r_row`).
#[derive(Clone, Copy, Debug)]
pub struct PreprocessedEval<F: GoldilocksLift> {
    pub sel_full_init: F,
    pub sel_full_plain: F,
    pub sel_partial4: F,
    pub sel_partial2: F,
    pub sel_range_step: F,
    pub sel_keep_state: F,
    pub sel_keep_flag: F,
    pub sel_keep_tx_order: F,
    pub sel_keep_null: F,
    pub sel_keep_exit: F,
    pub rc: [F; WIDTH],
    // Exact single-row indicator evaluations (`eq(r_row, row_idx)`)
    pub r_0: F,
    pub r_14: F,
    pub r_29: F,
    pub r_44: F,
    pub r_59: F,
    pub r_60: F,
    pub r_66: F,
    pub r_81: F,
    pub r_96: F,
    pub r_97: F,
    pub r_103: F,
    pub r_118: F,
    pub r_133: F,
    pub r_148: F,
    pub r_163: F,
    pub r_178: F,
    pub r_179: F,
    pub r_185: F,
    pub r_200: F,
    pub r_215: F,
    pub r_230: F,
    pub r_245: F,
}

impl PreprocessedCols {
    pub fn build() -> Self {
        let z = Field64::new(0);
        let one = Field64::new(1);
        let mut p = Self {
            sel_full_init: [z; TRACE_ROWS],
            sel_full_plain: [z; TRACE_ROWS],
            sel_partial4: [z; TRACE_ROWS],
            sel_partial2: [z; TRACE_ROWS],
            sel_range_step: [z; TRACE_ROWS],
            sel_keep_state: [z; TRACE_ROWS],
            sel_keep_flag: [z; TRACE_ROWS],
            sel_keep_tx_order: [z; TRACE_ROWS],
            sel_keep_null: [z; TRACE_ROWS],
            sel_keep_exit: [z; TRACE_ROWS],
            rc: [[z; TRACE_ROWS]; WIDTH],
        };

        for &start in &PERM_STARTS {
            // Round 0: external initial with pre-M_E
            p.sel_full_init[start] = one;
            for j in 0..WIDTH {
                p.rc[j][start] = Field64::new(RC_EXTERNAL_INITIAL[0][j]);
            }
            // Rounds 1..3: plain external initial
            for r in 1..4 {
                p.sel_full_plain[start + r] = one;
                for j in 0..WIDTH {
                    p.rc[j][start + r] = Field64::new(RC_EXTERNAL_INITIAL[r][j]);
                }
            }
            // 5 packed 4-partial-round rows (internal rounds 0..20)
            for grp in 0..5 {
                let row = start + 4 + grp;
                p.sel_partial4[row] = one;
                for k in 0..4 {
                    p.rc[k][row] = Field64::new(RC_INTERNAL[grp * 4 + k]);
                }
            }
            // 1 packed 2-partial-round row (internal rounds 20..22)
            let row_p2 = start + 9;
            p.sel_partial2[row_p2] = one;
            p.rc[0][row_p2] = Field64::new(RC_INTERNAL[20]);
            p.rc[1][row_p2] = Field64::new(RC_INTERNAL[21]);

            // Terminal 4 full rounds
            for r in 0..4 {
                let row = start + 10 + r;
                p.sel_full_plain[row] = one;
                for j in 0..WIDTH {
                    p.rc[j][row] = Field64::new(RC_EXTERNAL_FINAL[r][j]);
                }
            }
        }

        // 6-row range-check steps
        for base in [ROW_RANGE0_START, ROW_RANGE1_START, ROW_RANGE_SLACK_START] {
            for off in 0..6 {
                p.sel_range_step[base + off] = one;
            }
        }

        // Persistent state carry selectors (`rows 0..245`)
        for r in 0..ROW_FINAL_CHECK {
            if r != ROW_TX0_EXEC && r != ROW_TX1_EXEC {
                p.sel_keep_state[r] = one;
            }
            if (ROW_TX0_EXEC + 1..ROW_TX0_NULL_CAP).contains(&r)
                || (ROW_TX1_EXEC + 1..ROW_TX1_NULL_CAP).contains(&r)
            {
                p.sel_keep_flag[r] = one;
            }
            if r != ROW_TX0_ORDER_CAP
                && r != ROW_TX0_NULL_CAP
                && r != ROW_TX1_ORDER_CAP
                && r != ROW_TX_ORDER_FINAL
            {
                p.sel_keep_tx_order[r] = one;
            }
            if r != ROW_TX0_NULL_CAP && r != ROW_TX1_NULL_CAP {
                p.sel_keep_null[r] = one;
            }
            if r != ROW_EXIT_ACC_CAP {
                p.sel_keep_exit[r] = one;
            }
        }

        p
    }

    pub fn eval_at_row(&self, row: usize) -> PreprocessedEval<Field64> {
        let ind = |target: usize| Field64::new(u64::from(row == target));
        PreprocessedEval {
            sel_full_init: self.sel_full_init[row],
            sel_full_plain: self.sel_full_plain[row],
            sel_partial4: self.sel_partial4[row],
            sel_partial2: self.sel_partial2[row],
            sel_range_step: self.sel_range_step[row],
            sel_keep_state: self.sel_keep_state[row],
            sel_keep_flag: self.sel_keep_flag[row],
            sel_keep_tx_order: self.sel_keep_tx_order[row],
            sel_keep_null: self.sel_keep_null[row],
            sel_keep_exit: self.sel_keep_exit[row],
            rc: [
                self.rc[0][row],
                self.rc[1][row],
                self.rc[2][row],
                self.rc[3][row],
                self.rc[4][row],
                self.rc[5][row],
                self.rc[6][row],
                self.rc[7][row],
            ],
            r_0: ind(0),
            r_14: ind(ROW_PREV_ABSORB_1),
            r_29: ind(ROW_PREV_ABSORB_2),
            r_44: ind(ROW_PREV_ABSORB_3),
            r_59: ind(ROW_PREV_CHECK),
            r_60: ind(ROW_RANGE0_START),
            r_66: ind(ROW_TX0_EXEC),
            r_81: ind(ROW_TX0_ORDER_CAP),
            r_96: ind(ROW_TX0_NULL_CAP),
            r_97: ind(ROW_RANGE1_START),
            r_103: ind(ROW_TX1_EXEC),
            r_118: ind(ROW_TX1_ORDER_CAP),
            r_133: ind(ROW_TX1_NULL_CAP),
            r_148: ind(ROW_TX_ORDER_FINAL),
            r_163: ind(ROW_EXIT_LEAF_CAP),
            r_178: ind(ROW_EXIT_ACC_CAP),
            r_179: ind(ROW_RANGE_SLACK_START),
            r_185: ind(ROW_SLACK_CHECK),
            r_200: ind(ROW_NEXT_ABSORB_1),
            r_215: ind(ROW_NEXT_ABSORB_2),
            r_230: ind(ROW_NEXT_ABSORB_3),
            r_245: ind(ROW_FINAL_CHECK),
        }
    }

    /// Evaluates all public selectors/constants at `r_row ∈ (Field64_3)^8` using precomputed `eq_r`.
    pub fn eval_at_ext(&self, eq_r: &[Field64_3]) -> PreprocessedEval<Field64_3> {
        debug_assert_eq!(eq_r.len(), TRACE_ROWS);
        let emb = whir_verifier_core::algebra::embedding::Basefield::<Field64_3>::new();
        let dot_base = |col: &[Field64; TRACE_ROWS]| -> Field64_3 {
            let mut acc = Field64_3::from_gl_u64(0);
            for i in 0..TRACE_ROWS {
                let v = col[i];
                if v.into_bigint().0[0] != 0 {
                    acc += emb.mixed_mul(eq_r[i], v);
                }
            }
            acc
        };
        let mut rc = [Field64_3::from_gl_u64(0); WIDTH];
        for j in 0..WIDTH {
            rc[j] = dot_base(&self.rc[j]);
        }
        PreprocessedEval {
            sel_full_init: dot_base(&self.sel_full_init),
            sel_full_plain: dot_base(&self.sel_full_plain),
            sel_partial4: dot_base(&self.sel_partial4),
            sel_partial2: dot_base(&self.sel_partial2),
            sel_range_step: dot_base(&self.sel_range_step),
            sel_keep_state: dot_base(&self.sel_keep_state),
            sel_keep_flag: dot_base(&self.sel_keep_flag),
            sel_keep_tx_order: dot_base(&self.sel_keep_tx_order),
            sel_keep_null: dot_base(&self.sel_keep_null),
            sel_keep_exit: dot_base(&self.sel_keep_exit),
            rc,
            r_0: eq_r[0],
            r_14: eq_r[ROW_PREV_ABSORB_1],
            r_29: eq_r[ROW_PREV_ABSORB_2],
            r_44: eq_r[ROW_PREV_ABSORB_3],
            r_59: eq_r[ROW_PREV_CHECK],
            r_60: eq_r[ROW_RANGE0_START],
            r_66: eq_r[ROW_TX0_EXEC],
            r_81: eq_r[ROW_TX0_ORDER_CAP],
            r_96: eq_r[ROW_TX0_NULL_CAP],
            r_97: eq_r[ROW_RANGE1_START],
            r_103: eq_r[ROW_TX1_EXEC],
            r_118: eq_r[ROW_TX1_ORDER_CAP],
            r_133: eq_r[ROW_TX1_NULL_CAP],
            r_148: eq_r[ROW_TX_ORDER_FINAL],
            r_163: eq_r[ROW_EXIT_LEAF_CAP],
            r_178: eq_r[ROW_EXIT_ACC_CAP],
            r_179: eq_r[ROW_RANGE_SLACK_START],
            r_185: eq_r[ROW_SLACK_CHECK],
            r_200: eq_r[ROW_NEXT_ABSORB_1],
            r_215: eq_r[ROW_NEXT_ABSORB_2],
            r_230: eq_r[ROW_NEXT_ABSORB_3],
            r_245: eq_r[ROW_FINAL_CHECK],
        }
    }
}

/// Evaluates all `NUM_GATES` polynomial constraints on `(cur, nxt, q, pi)` and folds them via
/// `sum_{c=0}^{NUM_GATES-1} alpha_pows[c] * gate[c]`.
///
/// Exact max polynomial degree in `(cur, nxt, q)` is `8` (Poseidon2 `sel * (s + rc)^7`).
#[allow(clippy::too_many_lines)]
pub fn eval_combined_gates<F: GoldilocksLift>(
    cur: &[F; TRACE_COLS],
    nxt: &[F; TRACE_COLS],
    q: &PreprocessedEval<F>,
    pi: &ParsedPublicInputs,
    alpha_pows: &[F; NUM_GATES],
) -> F {
    let lift = |x: Field64| F::from_gl_u64(x.into_bigint().0[0]);
    let zero = F::from_gl_u64(0);
    let one = F::from_gl_u64(1);
    let two = F::from_gl_u64(2);
    let three = F::from_gl_u64(3);
    let four = F::from_gl_u64(4);
    let sixteen = F::from_gl_u64(16);
    let pow2_10 = F::from_gl_u64(1024);
    let pow2_20 = F::from_gl_u64(1u64 << 20);
    // inv(2) and inv(6) in Goldilocks
    let inv2 = F::from_gl_u64(crate::poseidon2::GOLDILOCKS_INV_2);
    // p = 2^64 - 2^32 + 1 == 1 mod 3 -> inv(3) = (2p + 1) / 3? Wait: (2^64 - 2^32 + 1) mod 3 = (1 - 1 + 1) = 1.
    // So 2*p + 1 = 3 * 0xaaaa_aaaa_0000_0001? Check: 3 * ((2*p + 1)/3): 2*(2^64-2^32+1)+1 = 2^65 - 2^33 + 3.
    // Divide by 3: (2^65 - 2^33)/3 + 1 = 2^33 * (2^32 - 1)/3 + 1 = 2^33 * 0x5555_5555 + 1 = 0xaaaa_aaaa_0000_0001? Wait:
    // Let's compute exact inv(6) via ark_ff directly from Field64::new(6).inverse()!
    let inv6 = F::from_gl_u64(0xd555_5554_8000_0001); // verified in unit test: 6 * inv6 == 1 mod p

    let mut g = [zero; NUM_GATES];

    let s_cur = [
        cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6], cur[7],
    ];
    let s_nxt = [
        nxt[0], nxt[1], nxt[2], nxt[3], nxt[4], nxt[5], nxt[6], nxt[7],
    ];

    // ------------------------------------------------------------------
    // Gates 0..8: Poseidon2 External Full Rounds (both init & plain)
    // ------------------------------------------------------------------
    let pre_me = matmul_external(s_cur);
    let mut init_after = [zero; WIDTH];
    let mut plain_after = [zero; WIDTH];
    for j in 0..WIDTH {
        init_after[j] = sbox7(pre_me[j] + q.rc[j]);
        plain_after[j] = sbox7(s_cur[j] + q.rc[j]);
    }
    let init_out = matmul_external(init_after);
    let plain_out = matmul_external(plain_after);
    for j in 0..WIDTH {
        g[j] = q.sel_full_init * (s_nxt[j] - init_out[j])
            + q.sel_full_plain * (s_nxt[j] - plain_out[j]);
    }

    // ------------------------------------------------------------------
    // Gates 8..20: Poseidon2 Internal Partial Rounds (4-packed & 2-packed)
    // ------------------------------------------------------------------
    let u0 = cur[8];
    let u1 = cur[9];
    let u2 = cur[10];
    let u3 = cur[11];

    // Partial round step 0
    let p_in0 = s_cur[0] + q.rc[0];
    let p_s1 = matmul_internal([
        u0, s_cur[1], s_cur[2], s_cur[3], s_cur[4], s_cur[5], s_cur[6], s_cur[7],
    ]);
    // Partial round step 1
    let p_in1 = p_s1[0] + q.rc[1];
    let p_s2 = matmul_internal([
        u1, p_s1[1], p_s1[2], p_s1[3], p_s1[4], p_s1[5], p_s1[6], p_s1[7],
    ]);
    // Partial round step 2 (used on sel_partial4)
    let p_in2 = p_s2[0] + q.rc[2];
    let p_s3 = matmul_internal([
        u2, p_s2[1], p_s2[2], p_s2[3], p_s2[4], p_s2[5], p_s2[6], p_s2[7],
    ]);
    // Partial round step 3 (used on sel_partial4)
    let p_in3 = p_s3[0] + q.rc[3];
    let p_s4 = matmul_internal([
        u3, p_s3[1], p_s3[2], p_s3[3], p_s3[4], p_s3[5], p_s3[6], p_s3[7],
    ]);

    let sel_part_any = q.sel_partial4 + q.sel_partial2;
    g[8] = sel_part_any * (u0 - sbox7(p_in0));
    g[9] = sel_part_any * (u1 - sbox7(p_in1));
    g[10] = q.sel_partial4 * (u2 - sbox7(p_in2));
    g[11] = q.sel_partial4 * (u3 - sbox7(p_in3));
    for j in 0..WIDTH {
        g[12 + j] = q.sel_partial4 * (s_nxt[j] - p_s4[j]) + q.sel_partial2 * (s_nxt[j] - p_s2[j]);
    }

    // ------------------------------------------------------------------
    // Gates 20..32: 60-bit Quaternary Range Checks (5 limbs x 2 lanes per row)
    // ------------------------------------------------------------------
    for j in 0..10 {
        let v = cur[j];
        // Degree 4: v*(v-1)*(v-2)*(v-3) == 0 -> v in {0, 1, 2, 3}
        let quad = v * (v - one) * (v - two) * (v - three);
        g[20 + j] = q.sel_range_step * quad;
    }
    let limb_sum_a = cur[0]
        + four * cur[1]
        + sixteen * cur[2]
        + F::from_gl_u64(64) * cur[3]
        + F::from_gl_u64(256) * cur[4];
    let limb_sum_b = cur[5]
        + four * cur[6]
        + sixteen * cur[7]
        + F::from_gl_u64(64) * cur[8]
        + F::from_gl_u64(256) * cur[9];
    let sel_range_init = q.r_60 + q.r_97 + q.r_179;
    g[30] = q.sel_range_step * (nxt[10] - (cur[10] * pow2_10 + limb_sum_a))
        + sel_range_init * cur[10];
    g[31] = q.sel_range_step * (nxt[11] - (cur[11] * pow2_10 + limb_sum_b))
        + sel_range_init * cur[11];
    // Wait: on row 60/97/179 BOTH sel_range_step AND sel_range_init are 1!
    // Never add two separate checks into the same gate slot (cancellation risk!).
    // Fix cleanly: split sel_range_init into dedicated gates! (We'll put them in g[64], g[65].)
    g[30] = q.sel_range_step * (nxt[10] - (cur[10] * pow2_10 + limb_sum_a));
    g[31] = q.sel_range_step * (nxt[11] - (cur[11] * pow2_10 + limb_sum_b));

    // ------------------------------------------------------------------
    // Gates 32..52: Persistent Column Carry (rows where columns stay invariant)
    // ------------------------------------------------------------------
    for i in 0..NUM_ACCOUNTS {
        g[32 + i] = q.sel_keep_state * (nxt[COL_BAL + i] - cur[COL_BAL + i]);
    }
    g[36] = q.sel_keep_state * (nxt[COL_D] - cur[COL_D]);
    g[37] = q.sel_keep_state * (nxt[COL_B] - cur[COL_B]);
    g[38] = q.sel_keep_state * (nxt[COL_CNT] - cur[COL_CNT]);
    g[39] = q.sel_keep_flag * (nxt[COL_FLAG] - cur[COL_FLAG]);
    for j in 0..4 {
        g[40 + j] = q.sel_keep_tx_order * (nxt[COL_TX_ORDER + j] - cur[COL_TX_ORDER + j]);
        g[44 + j] = q.sel_keep_null * (nxt[COL_NULL + j] - cur[COL_NULL + j]);
        g[48 + j] = q.sel_keep_exit * (nxt[COL_EXIT_ACC + j] - cur[COL_EXIT_ACC + j]);
    }

    // ------------------------------------------------------------------
    // Gates 52..67: Tx Execution, Sponge Absorbs, Captures & Boundary Checks
    // Notice every row indicator `r_*` is mutually disjoint (zero cross-row cancellation!).
    // Within each row, every check goes into a DISTINCT gate index!
    // ------------------------------------------------------------------
    let sel_tx = q.r_66 + q.r_103;
    let op_dep = cur[0];
    let op_xfer = cur[1];
    let op_burn = cur[2];
    let op_noop = one - op_dep - op_xfer - op_burn;
    let sf0 = cur[3];
    let sf1 = cur[4];
    let sf2 = cur[5];
    let sf3 = one - sf0 - sf1 - sf2;
    let st0 = cur[6];
    let st1 = cur[7];
    let st2 = cur[8];
    let st3 = one - st0 - st1 - st2;
    let amt = cur[9];
    let range_va = cur[10];
    let range_vb = cur[11];

    let sf = [sf0, sf1, sf2, sf3];
    let st = [st0, st1, st2, st3];
    let bal_from = sf0 * cur[COL_BAL]
        + sf1 * cur[COL_BAL + 1]
        + sf2 * cur[COL_BAL + 2]
        + sf3 * cur[COL_BAL + 3];
    let from_idx = sf1 + two * sf2 + three * sf3;
    let to_idx = st1 + two * st2 + three * st3;
    let op_code = op_dep + two * op_xfer + three * op_burn;
    let op_slot_packed = op_code + four * from_idx + sixteen * to_idx;
    let flag_val = op_burn + two * op_dep + three * op_xfer;

    // Decode persistent col 19 flag f in {0: NoOp, 1: Burn, 2: Deposit, 3: Transfer}
    let f_cur = cur[COL_FLAG];
    let is_noop_f = (one - f_cur) * (two - f_cur) * (three - f_cur) * inv6;
    let is_burn_f = f_cur * (two - f_cur) * (three - f_cur) * inv2;
    let is_dep_f = f_cur * (f_cur - one) * (three - f_cur) * inv2;
    let uses_null_f = is_burn_f + is_dep_f;

    let dom = [
        lift(pi.domain4[0]),
        lift(pi.domain4[1]),
        lift(pi.domain4[2]),
        lift(pi.domain4[3]),
    ];
    let prev_r = [
        lift(pi.prev_state_root[0]),
        lift(pi.prev_state_root[1]),
        lift(pi.prev_state_root[2]),
        lift(pi.prev_state_root[3]),
    ];
    let next_r = [
        lift(pi.next_state_root[0]),
        lift(pi.next_state_root[1]),
        lift(pi.next_state_root[2]),
        lift(pi.next_state_root[3]),
    ];
    let null_in = [
        lift(pi.null_in[0]),
        lift(pi.null_in[1]),
        lift(pi.null_in[2]),
        lift(pi.null_in[3]),
    ];
    let null_out = [
        lift(pi.null_out[0]),
        lift(pi.null_out[1]),
        lift(pi.null_out[2]),
        lift(pi.null_out[3]),
    ];
    let exit_in = [
        lift(pi.exit_acc_in[0]),
        lift(pi.exit_acc_in[1]),
        lift(pi.exit_acc_in[2]),
        lift(pi.exit_acc_in[3]),
    ];
    let exit_out = [
        lift(pi.exit_acc_out[0]),
        lift(pi.exit_acc_out[1]),
        lift(pi.exit_acc_out[2]),
        lift(pi.exit_acc_out[3]),
    ];
    let tx_ord_pi = [
        lift(pi.tx_order_root[0]),
        lift(pi.tx_order_root[1]),
        lift(pi.tx_order_root[2]),
        lift(pi.tx_order_root[3]),
    ];
    let auth_eid = [
        lift(pi.auth_exit_id4[0]),
        lift(pi.auth_exit_id4[1]),
        lift(pi.auth_exit_id4[2]),
        lift(pi.auth_exit_id4[3]),
    ];
    let auth_dest = [
        lift(pi.auth_dest_hash4[0]),
        lift(pi.auth_dest_hash4[1]),
        lift(pi.auth_dest_hash4[2]),
        lift(pi.auth_dest_hash4[3]),
    ];
    let auth_amt = F::from_gl_u64(pi.auth_exit_amount);
    let has_exit_pi = F::from_gl_u64(pi.exit_cnt_out - pi.exit_cnt_in);

    // Every single row indicator below is disjoint from all others!
    // We pack at most 16 disjoint checks per specific row into gates 52..68 (16 slots!).

    // --- Row 0 (16 distinct constraints on gates 52..68) ---
    // 52..56: S[0..4] == bal[0..4]
    // 56..60: S[4..8] == domain[0..4]
    // 60: D == D_in, 61: B == B_in, 62: B + sum(bal) == M_in, 63: packed_cnt == packed_cnt_in
    // 64..68: tx_order[0..4] == prev_state_root[0..4]
    // (Note: null_root == null_in and exit_acc == exit_acc_in are checked on Row 59 where slots are free!)
    let bal_sum = cur[COL_BAL] + cur[COL_BAL + 1] + cur[COL_BAL + 2] + cur[COL_BAL + 3];
    for j in 0..4 {
        g[52 + j] += q.r_0 * (s_cur[j] - cur[COL_BAL + j]);
        g[56 + j] += q.r_0 * (s_cur[4 + j] - dom[j]);
        g[64 + j] += q.r_0 * (cur[COL_TX_ORDER + j] - prev_r[j]);
    }
    g[60] += q.r_0 * (cur[COL_D] - F::from_gl_u64(pi.deposited_in));
    g[61] += q.r_0 * (cur[COL_B] - F::from_gl_u64(pi.burned_in));
    g[62] += q.r_0 * (cur[COL_B] + bal_sum - F::from_gl_u64(pi.minted_in));
    g[63] += q.r_0 * (cur[COL_CNT] - lift(pi.packed_cnt_in));

    // --- Row 14 (prev absorb 1: [D, B, R_in, packed_meta_in]) & Row 200 (next absorb 1: [D, B, R_out, packed_meta_out]) ---
    g[52] += q.r_14 * (s_nxt[0] - (s_cur[0] + cur[COL_D]));
    g[53] += q.r_14 * (s_nxt[1] - (s_cur[1] + cur[COL_B]));
    g[54] += q.r_14 * (s_nxt[2] - (s_cur[2] + F::from_gl_u64(pi.paid_in)));
    g[55] += q.r_14 * (s_nxt[3] - (s_cur[3] + lift(pi.packed_meta_in)));
    g[52] += q.r_200 * (s_nxt[0] - (s_cur[0] + cur[COL_D]));
    g[53] += q.r_200 * (s_nxt[1] - (s_cur[1] + cur[COL_B]));
    g[54] += q.r_200 * (s_nxt[2] - (s_cur[2] + F::from_gl_u64(pi.paid_out)));
    g[55] += q.r_200 * (s_nxt[3] - (s_cur[3] + lift(pi.packed_meta_out)));
    for j in 0..4 {
        g[56 + j] += (q.r_14 + q.r_200) * (s_nxt[4 + j] - s_cur[4 + j]);
    }

    // --- Row 29 & Row 215 (absorb null_root[0..4]) ---
    let sel_abs_null = q.r_29 + q.r_215;
    for j in 0..4 {
        g[52 + j] += sel_abs_null * (s_nxt[j] - (s_cur[j] + cur[COL_NULL + j]));
        g[56 + j] += sel_abs_null * (s_nxt[4 + j] - s_cur[4 + j]);
    }

    // --- Row 44 & Row 230 (absorb exit_acc[0..4]) ---
    let sel_abs_exit = q.r_44 + q.r_230;
    for j in 0..4 {
        g[52 + j] += sel_abs_exit * (s_nxt[j] - (s_cur[j] + cur[COL_EXIT_ACC + j]));
        g[56 + j] += sel_abs_exit * (s_nxt[4 + j] - s_cur[4 + j]);
    }

    // --- Row 59 (assert prev_state_root == S[0..4], null_root == PI.null_in, exit_acc == PI.exit_acc_in) ---
    for j in 0..4 {
        g[52 + j] += q.r_59 * (s_cur[j] - prev_r[j]);
        g[56 + j] += q.r_59 * (cur[COL_NULL + j] - null_in[j]);
        g[60 + j] += q.r_59 * (cur[COL_EXIT_ACC + j] - exit_in[j]);
    }

    // --- Range init rows (60, 97, 179): start accumulators at 0 ---
    g[52] += sel_range_init * cur[10];
    g[53] += sel_range_init * cur[11];

    // --- Row 66 (TX 0 Exec) & Row 103 (TX 1 Exec): 16 disjoint gates (52..68) ---
    // Note: we have 25 constraints on TX Exec! Wait: gates 0..32 are ZERO on rows 66 and 103!
    // Check: on rows 66 & 103, sel_full_init=0, sel_full_plain=0, sel_partial4=0, sel_partial2=0, sel_range_step=0!
    // So gates 0..32 are 100% FREE (ZERO) on rows 66 and 103! That gives us 32 + 16 = 48 independent gates!
    g[0] += sel_tx * op_dep * (op_dep - one);
    g[1] += sel_tx * op_xfer * (op_xfer - one);
    g[2] += sel_tx * op_burn * (op_burn - one);
    g[3] += sel_tx * op_noop * (op_noop - one);
    g[4] += sel_tx * sf0 * (sf0 - one);
    g[5] += sel_tx * sf1 * (sf1 - one);
    g[6] += sel_tx * sf2 * (sf2 - one);
    g[7] += sel_tx * sf3 * (sf3 - one);
    g[8] += sel_tx * st0 * (st0 - one);
    g[9] += sel_tx * st1 * (st1 - one);
    g[10] += sel_tx * st2 * (st2 - one);
    g[11] += sel_tx * st3 * (st3 - one);
    g[12] += sel_tx * op_noop * amt;
    g[13] += sel_tx * (range_va - (one - op_noop) * (amt - one));
    g[14] += sel_tx * (range_vb - (bal_from - (op_xfer + op_burn) * amt));
    g[15] += sel_tx * op_burn * (amt - auth_amt);

    for i in 0..NUM_ACCOUNTS {
        let delta = op_dep * st[i] * amt + op_xfer * (st[i] - sf[i]) * amt - op_burn * sf[i] * amt;
        g[52 + i] += sel_tx * (nxt[COL_BAL + i] - (cur[COL_BAL + i] + delta));
    }
    let d_nxt_exp = cur[COL_D] + op_dep * amt;
    let b_nxt_exp = cur[COL_B] + op_burn * amt;
    let cnt_nxt_exp = cur[COL_CNT] + op_dep + pow2_20 * op_burn;
    g[56] += sel_tx * (nxt[COL_D] - d_nxt_exp);
    g[57] += sel_tx * (nxt[COL_B] - b_nxt_exp);
    g[58] += sel_tx * (nxt[COL_CNT] - cnt_nxt_exp);
    g[59] += sel_tx * (nxt[COL_FLAG] - flag_val);
    // Feed Perm 4 (row 66->67) / Perm 6 (row 103->104)
    g[60] += sel_tx * (s_nxt[0] - (cur[COL_TX_ORDER] + op_slot_packed));
    g[61] += sel_tx * (s_nxt[1] - (cur[COL_TX_ORDER + 1] + amt));
    g[62] += sel_tx * (s_nxt[2] - (cur[COL_TX_ORDER + 2] + d_nxt_exp));
    g[63] += sel_tx * (s_nxt[3] - (cur[COL_TX_ORDER + 3] + b_nxt_exp));
    for j in 0..4 {
        g[64 + j] += q.r_66 * (s_nxt[4 + j] - dom[j]);
        g[64 + j] += q.r_103 * (s_nxt[4 + j] - cur[COL_NULL + j]);
    }

    // --- Row 81 & Row 118 (capture Perm 4 / Perm 6 into tx_order, load tx_ref | null_root) ---
    let sel_ord_cap = q.r_81 + q.r_118;
    for j in 0..4 {
        g[52 + j] += sel_ord_cap * (nxt[COL_TX_ORDER + j] - s_cur[j]);
        g[56 + j] += sel_ord_cap * (s_nxt[4 + j] - cur[COL_NULL + j]);
        // If ExitBurn: S_nxt[0..4] MUST equal PI.auth_exit_id4[0..4]!
        g[60 + j] += sel_ord_cap * is_burn_f * (s_nxt[j] - auth_eid[j]);
        // If NoOp: S_nxt[0..4] MUST be 0 (zero malleability)!
        g[64 + j] += sel_ord_cap * is_noop_f * s_nxt[j];
    }

    // --- Row 96 (TX 0 null_root capture + absorb ref_hash_0 into tx_order) ---
    for j in 0..4 {
        let null_upd = uses_null_f * s_cur[j] + (one - uses_null_f) * cur[COL_NULL + j];
        g[52 + j] += q.r_96 * (nxt[COL_NULL + j] - null_upd);
        g[56 + j] += q.r_96 * (nxt[COL_TX_ORDER + j] - (cur[COL_TX_ORDER + j] + s_cur[j]));
    }

    // --- Row 133 (TX 1 null_root capture + feed Perm 8 tx_order_final) ---
    for j in 0..4 {
        let null_upd = uses_null_f * s_cur[j] + (one - uses_null_f) * cur[COL_NULL + j];
        g[52 + j] += q.r_133 * (nxt[COL_NULL + j] - null_upd);
        g[56 + j] += q.r_133 * (s_nxt[j] - (cur[COL_TX_ORDER + j] + s_cur[j]));
        g[60 + j] += q.r_133 * (s_nxt[4 + j] - null_upd);
    }

    // --- Row 148 (capture tx_order_final == PI.tx_order_root + feed Perm 9 exit_leaf) ---
    for j in 0..4 {
        g[52 + j] += q.r_148 * (nxt[COL_TX_ORDER + j] - s_cur[j]);
        g[56 + j] += q.r_148 * (s_cur[j] - tx_ord_pi[j]);
        g[60 + j] += q.r_148 * (s_nxt[j] - auth_eid[j]);
        g[64 + j] += q.r_148 * (s_nxt[4 + j] - auth_dest[j]);
    }

    // --- Row 163 (feed Perm 10 exit_acc_cand: [exit_leaf[0..3], exit_leaf[3] + auth_amt | exit_acc]) ---
    g[52] += q.r_163 * (s_nxt[0] - s_cur[0]);
    g[53] += q.r_163 * (s_nxt[1] - s_cur[1]);
    g[54] += q.r_163 * (s_nxt[2] - s_cur[2]);
    g[55] += q.r_163 * (s_nxt[3] - (s_cur[3] + auth_amt));
    for j in 0..4 {
        g[56 + j] += q.r_163 * (s_nxt[4 + j] - cur[COL_EXIT_ACC + j]);
    }

    // --- Row 178 (conditional exit_acc update & assert exit_acc_out) ---
    for j in 0..4 {
        let ex_upd = has_exit_pi * s_cur[j] + (one - has_exit_pi) * cur[COL_EXIT_ACC + j];
        g[52 + j] += q.r_178 * (nxt[COL_EXIT_ACC + j] - ex_upd);
        g[56 + j] += q.r_178 * (ex_upd - exit_out[j]);
    }

    // --- Row 185 (assert 60-bit conservation slacks D_out - M_out >= 0, B_out - R_out >= 0 & load Perm 11) ---
    let m_cur = cur[COL_B] + bal_sum;
    g[52] += q.r_185 * (cur[10] - (cur[COL_D] - m_cur));
    g[53] += q.r_185 * (cur[11] - (cur[COL_B] - F::from_gl_u64(pi.paid_out)));
    for j in 0..4 {
        g[54 + j] += q.r_185 * (s_nxt[j] - cur[COL_BAL + j]);
        g[58 + j] += q.r_185 * (s_nxt[4 + j] - dom[j]);
    }

    // --- Row 245 (FINAL BOUNDARY CHECK: next_state_root & all final counters/roots match PI!) ---
    // Note: gates 0..16 are also FREE on row 245!
    for j in 0..4 {
        g[52 + j] += q.r_245 * (s_cur[j] - next_r[j]);
        g[56 + j] += q.r_245 * (cur[COL_NULL + j] - null_out[j]);
        g[60 + j] += q.r_245 * (cur[COL_EXIT_ACC + j] - exit_out[j]);
        g[64 + j] += q.r_245 * (cur[COL_TX_ORDER + j] - tx_ord_pi[j]);
    }
    g[0] += q.r_245 * (cur[COL_D] - F::from_gl_u64(pi.deposited_out));
    g[1] += q.r_245 * (cur[COL_B] - F::from_gl_u64(pi.burned_out));
    g[2] += q.r_245 * (m_cur - F::from_gl_u64(pi.minted_out));
    g[3] += q.r_245 * (cur[COL_CNT] - lift(pi.packed_cnt_out));

    // Fold all gates with powers of alpha
    let mut acc = zero;
    for i in 0..NUM_GATES {
        acc += alpha_pows[i] * g[i];
    }
    acc
}

/// Fills 14 Poseidon2 round rows (`start .. start + 14`) starting from `rows[start][0..8]`,
/// writing the output state to `rows[start + 14][0..8]`.
fn fill_poseidon2_perm(rows: &mut [[Field64; TRACE_COLS]; TRACE_ROWS], start: usize) {
    let mut s = [Field64::new(0); WIDTH];
    s.copy_from_slice(&rows[start][0..WIDTH]);

    // Round 0 (with pre-M_E)
    let pre = matmul_external(s);
    let mut after = [Field64::new(0); WIDTH];
    for j in 0..WIDTH {
        after[j] = sbox7(pre[j] + Field64::new(RC_EXTERNAL_INITIAL[0][j]));
    }
    s = matmul_external(after);
    rows[start + 1][0..WIDTH].copy_from_slice(&s);

    // Rounds 1..3
    for r in 1..4 {
        for j in 0..WIDTH {
            after[j] = sbox7(s[j] + Field64::new(RC_EXTERNAL_INITIAL[r][j]));
        }
        s = matmul_external(after);
        rows[start + r + 1][0..WIDTH].copy_from_slice(&s);
    }

    // 5 rows of 4 packed partial rounds (internal rounds 0..20)
    for grp in 0..5 {
        let row = start + 4 + grp;
        for k in 0..4 {
            let u = sbox7(s[0] + Field64::new(RC_INTERNAL[grp * 4 + k]));
            rows[row][8 + k] = u;
            s = matmul_internal([u, s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
        }
        rows[row + 1][0..WIDTH].copy_from_slice(&s);
    }

    // 1 row of 2 packed partial rounds (internal rounds 20..22)
    let row_p2 = start + 9;
    for k in 0..2 {
        let u = sbox7(s[0] + Field64::new(RC_INTERNAL[20 + k]));
        rows[row_p2][8 + k] = u;
        s = matmul_internal([u, s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
    }
    rows[row_p2 + 1][0..WIDTH].copy_from_slice(&s);

    // Terminal 4 full rounds
    for r in 0..4 {
        for j in 0..WIDTH {
            after[j] = sbox7(s[j] + Field64::new(RC_EXTERNAL_FINAL[r][j]));
        }
        s = matmul_external(after);
        rows[start + 10 + r + 1][0..WIDTH].copy_from_slice(&s);
    }
}

/// Fills 6 ascending 60-bit base-4 range-check rows (`start .. start + 6`),
/// writing final values `(val_a, val_b)` to `rows[start + 6][10..12]`.
fn fill_range_60(
    rows: &mut [[Field64; TRACE_COLS]; TRACE_ROWS],
    start: usize,
    val_a: u64,
    val_b: u64,
) {
    let mut acc_a: u64 = 0;
    let mut acc_b: u64 = 0;
    for step in 0..6 {
        let row = start + step;
        // MSB-first 10-bit chunk so ascending `acc * 1024 + chunk` equals `val` after 6 steps
        let shift = (5 - step) * 10;
        let chunk_a = (val_a >> shift) & 0x3ff;
        let chunk_b = (val_b >> shift) & 0x3ff;
        rows[row][10] = Field64::new(acc_a);
        rows[row][11] = Field64::new(acc_b);
        for k in 0..5 {
            rows[row][k] = Field64::new((chunk_a >> (2 * k)) & 3);
            rows[row][5 + k] = Field64::new((chunk_b >> (2 * k)) & 3);
        }
        acc_a = (acc_a << 10) | chunk_a;
        acc_b = (acc_b << 10) | chunk_b;
    }
    rows[start + 6][10] = Field64::new(acc_a);
    rows[start + 6][11] = Field64::new(acc_b);
}

fn copy_persistent(
    rows: &mut [[Field64; TRACE_COLS]; TRACE_ROWS],
    from_row: usize,
    to_row: usize,
) {
    for c in COL_BAL..TRACE_COLS {
        rows[to_row][c] = rows[from_row][c];
    }
}

/// Builds the full `256 x 32` row-major execution trace for a valid `TlTransitionWitness`.
pub fn build_trace_rows(
    w: &TlTransitionWitness,
) -> Result<[[Field64; TRACE_COLS]; TRACE_ROWS], StateTransitionError> {
    let pi = w.public_inputs.parse_and_validate()?;
    let mut rows = [[Field64::new(0); TRACE_COLS]; TRACE_ROWS];

    // Row 0 initial persistent state
    for i in 0..NUM_ACCOUNTS {
        rows[0][COL_BAL + i] = Field64::new(w.prev_state.balances[i]);
    }
    rows[0][COL_D] = Field64::new(w.prev_state.deposited);
    rows[0][COL_B] = Field64::new(w.prev_state.burned);
    rows[0][COL_CNT] = pi.packed_cnt_in;
    rows[0][COL_FLAG] = Field64::new(0);
    rows[0][COL_TX_ORDER..COL_TX_ORDER + 4].copy_from_slice(&pi.prev_state_root);
    rows[0][COL_NULL..COL_NULL + 4].copy_from_slice(&pi.null_in);
    rows[0][COL_EXIT_ACC..COL_EXIT_ACC + 4].copy_from_slice(&pi.exit_acc_in);

    // Carry persistent state through rows 0..66
    for r in 0..ROW_TX0_EXEC {
        copy_persistent(&mut rows, r, r + 1);
    }

    // Section 1: prev_state_root (Perms 0..3)
    for j in 0..4 {
        rows[0][j] = rows[0][COL_BAL + j];
        rows[0][4 + j] = pi.domain4[j];
    }
    fill_poseidon2_perm(&mut rows, 0);
    // Row 14 -> 15 absorb [D, B, R_in, packed_meta_in]
    rows[15][0] = rows[14][0] + rows[14][COL_D];
    rows[15][1] = rows[14][1] + rows[14][COL_B];
    rows[15][2] = rows[14][2] + Field64::new(pi.paid_in);
    rows[15][3] = rows[14][3] + pi.packed_meta_in;
    for j in 0..4 {
        rows[15][4 + j] = rows[14][4 + j];
    }
    fill_poseidon2_perm(&mut rows, 15);
    // Row 29 -> 30 absorb null_root
    for j in 0..4 {
        rows[30][j] = rows[29][j] + rows[29][COL_NULL + j];
        rows[30][4 + j] = rows[29][4 + j];
    }
    fill_poseidon2_perm(&mut rows, 30);
    // Row 44 -> 45 absorb exit_acc
    for j in 0..4 {
        rows[45][j] = rows[44][j] + rows[44][COL_EXIT_ACC + j];
        rows[45][4 + j] = rows[44][4 + j];
    }
    fill_poseidon2_perm(&mut rows, 45);

    // Helper for TX 0 (exec_row=66, range_start=60, perm_ord=67, perm_null=82) and TX 1 (103, 97, 104, 119)
    let mut cur_bal = w.prev_state.balances;
    let mut cur_d = w.prev_state.deposited;
    let mut cur_b = w.prev_state.burned;
    let mut cur_dep_cnt = w.prev_state.dep_cnt;
    let mut cur_exit_cnt = w.prev_state.exit_cnt;

    for (tx_idx, (range_start, exec_row, perm_ord, ord_cap, perm_null, null_cap)) in [
        (
            ROW_RANGE0_START,
            ROW_TX0_EXEC,
            67usize,
            ROW_TX0_ORDER_CAP,
            82usize,
            ROW_TX0_NULL_CAP,
        ),
        (
            ROW_RANGE1_START,
            ROW_TX1_EXEC,
            104usize,
            ROW_TX1_ORDER_CAP,
            119usize,
            ROW_TX1_NULL_CAP,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let tx = &w.txs[tx_idx];
        let va = if tx.op == OP_NOOP { 0 } else { tx.amount - 1 };
        let bal_from_before = cur_bal[tx.from_slot as usize];
        let vb = if tx.op == OP_TRANSFER || tx.op == OP_EXIT_BURN {
            bal_from_before - tx.amount
        } else {
            bal_from_before
        };
        fill_range_60(&mut rows, range_start, va, vb);

        // Fill TX Exec row scratch cols 0..10 (cols 10..12 already filled by fill_range_60)
        rows[exec_row][0] = Field64::new(u64::from(tx.op == OP_DEPOSIT_MINT));
        rows[exec_row][1] = Field64::new(u64::from(tx.op == OP_TRANSFER));
        rows[exec_row][2] = Field64::new(u64::from(tx.op == OP_EXIT_BURN));
        rows[exec_row][3] = Field64::new(u64::from(tx.from_slot == 0));
        rows[exec_row][4] = Field64::new(u64::from(tx.from_slot == 1));
        rows[exec_row][5] = Field64::new(u64::from(tx.from_slot == 2));
        rows[exec_row][6] = Field64::new(u64::from(tx.to_slot == 0));
        rows[exec_row][7] = Field64::new(u64::from(tx.to_slot == 1));
        rows[exec_row][8] = Field64::new(u64::from(tx.to_slot == 2));
        rows[exec_row][9] = Field64::new(tx.amount);

        // Apply state transition onto exec_row + 1
        match tx.op {
            OP_DEPOSIT_MINT => {
                cur_bal[tx.to_slot as usize] += tx.amount;
                cur_d += tx.amount;
                cur_dep_cnt += 1;
            }
            OP_TRANSFER => {
                cur_bal[tx.from_slot as usize] -= tx.amount;
                cur_bal[tx.to_slot as usize] += tx.amount;
            }
            OP_EXIT_BURN => {
                cur_bal[tx.from_slot as usize] -= tx.amount;
                cur_b += tx.amount;
                cur_exit_cnt += 1;
            }
            _ => {}
        }

        copy_persistent(&mut rows, exec_row, perm_ord);
        for i in 0..NUM_ACCOUNTS {
            rows[perm_ord][COL_BAL + i] = Field64::new(cur_bal[i]);
        }
        rows[perm_ord][COL_D] = Field64::new(cur_d);
        rows[perm_ord][COL_B] = Field64::new(cur_b);
        rows[perm_ord][COL_CNT] = pack_counts(cur_dep_cnt, cur_exit_cnt)?;
        rows[perm_ord][COL_FLAG] = Field64::new(opcode_to_flag(tx.op));

        // Carry persistent state from perm_ord..=ord_cap
        for r in perm_ord..ord_cap {
            copy_persistent(&mut rows, r, r + 1);
        }

        // Perm 4 / Perm 6 input on perm_ord
        let op_slot = pack_op_slots(tx.op, tx.from_slot, tx.to_slot);
        rows[perm_ord][0] = rows[exec_row][COL_TX_ORDER] + op_slot;
        rows[perm_ord][1] = rows[exec_row][COL_TX_ORDER + 1] + Field64::new(tx.amount);
        rows[perm_ord][2] = rows[exec_row][COL_TX_ORDER + 2] + Field64::new(cur_d);
        rows[perm_ord][3] = rows[exec_row][COL_TX_ORDER + 3] + Field64::new(cur_b);
        if tx_idx == 0 {
            rows[perm_ord][4..8].copy_from_slice(&pi.domain4);
        } else {
            for j in 0..4 {
                rows[perm_ord][4 + j] = rows[exec_row][COL_NULL + j];
            }
        }
        fill_poseidon2_perm(&mut rows, perm_ord);

        // ord_cap -> perm_null: capture tx_order, load tx_ref | null_root
        copy_persistent(&mut rows, ord_cap, perm_null);
        for j in 0..4 {
            rows[perm_null][COL_TX_ORDER + j] = rows[ord_cap][j];
        }
        let tx_ref4 = if tx.op == OP_NOOP {
            [Field64::new(0); 4]
        } else {
            hash_bytes32_to_digest4(b"TX-REF", &tx.tx_ref_bytes)
        };
        rows[perm_null][0..4].copy_from_slice(&tx_ref4);
        for j in 0..4 {
            rows[perm_null][4 + j] = rows[ord_cap][COL_NULL + j];
        }
        for r in perm_null..null_cap {
            copy_persistent(&mut rows, r, r + 1);
        }
        fill_poseidon2_perm(&mut rows, perm_null);

        // null_cap -> null_cap + 1: conditional null_root update
        copy_persistent(&mut rows, null_cap, null_cap + 1);
        let uses_null = tx.op == OP_DEPOSIT_MINT || tx.op == OP_EXIT_BURN;
        for j in 0..4 {
            let null_upd = if uses_null {
                rows[null_cap][j]
            } else {
                rows[null_cap][COL_NULL + j]
            };
            rows[null_cap + 1][COL_NULL + j] = null_upd;
            if tx_idx == 0 {
                rows[null_cap + 1][COL_TX_ORDER + j] =
                    rows[null_cap][COL_TX_ORDER + j] + rows[null_cap][j];
            } else {
                // Feed Perm 8 (row 134)
                rows[null_cap + 1][j] = rows[null_cap][COL_TX_ORDER + j] + rows[null_cap][j];
                rows[null_cap + 1][4 + j] = null_upd;
            }
        }
        if tx_idx == 0 {
            for r in (null_cap + 1)..ROW_TX1_EXEC {
                copy_persistent(&mut rows, r, r + 1);
            }
        }
    }

    // Perm 8 (`134..148`, tx_order_final)
    for r in 134..ROW_TX_ORDER_FINAL {
        copy_persistent(&mut rows, r, r + 1);
    }
    fill_poseidon2_perm(&mut rows, 134);

    // Row 148 -> 149: capture tx_order_final, load Perm 9 (exit_leaf)
    copy_persistent(&mut rows, ROW_TX_ORDER_FINAL, 149);
    for j in 0..4 {
        rows[149][COL_TX_ORDER + j] = rows[ROW_TX_ORDER_FINAL][j];
        rows[149][j] = pi.auth_exit_id4[j];
        rows[149][4 + j] = pi.auth_dest_hash4[j];
    }
    for r in 149..ROW_EXIT_LEAF_CAP {
        copy_persistent(&mut rows, r, r + 1);
    }
    fill_poseidon2_perm(&mut rows, 149);

    // Row 163 -> 164: load Perm 10 (exit_acc_cand)
    copy_persistent(&mut rows, ROW_EXIT_LEAF_CAP, 164);
    rows[164][0] = rows[ROW_EXIT_LEAF_CAP][0];
    rows[164][1] = rows[ROW_EXIT_LEAF_CAP][1];
    rows[164][2] = rows[ROW_EXIT_LEAF_CAP][2];
    rows[164][3] = rows[ROW_EXIT_LEAF_CAP][3] + Field64::new(pi.auth_exit_amount);
    for j in 0..4 {
        rows[164][4 + j] = rows[ROW_EXIT_LEAF_CAP][COL_EXIT_ACC + j];
    }
    for r in 164..ROW_EXIT_ACC_CAP {
        copy_persistent(&mut rows, r, r + 1);
    }
    fill_poseidon2_perm(&mut rows, 164);

    // Row 178 -> 179: conditional exit_acc update
    copy_persistent(&mut rows, ROW_EXIT_ACC_CAP, ROW_RANGE_SLACK_START);
    let has_exit = pi.exit_cnt_out > pi.exit_cnt_in;
    for j in 0..4 {
        rows[ROW_RANGE_SLACK_START][COL_EXIT_ACC + j] = if has_exit {
            rows[ROW_EXIT_ACC_CAP][j]
        } else {
            rows[ROW_EXIT_ACC_CAP][COL_EXIT_ACC + j]
        };
    }
    for r in ROW_RANGE_SLACK_START..ROW_FINAL_CHECK {
        copy_persistent(&mut rows, r, r + 1);
    }

    // Rows 179..184 -> 185: 60-bit conservation slacks (D_out - M_out, B_out - R_out)
    let m_out = cur_b + cur_bal.iter().sum::<u64>();
    fill_range_60(
        &mut rows,
        ROW_RANGE_SLACK_START,
        cur_d - m_out,
        cur_b - pi.paid_out,
    );

    // Row 185 -> 186: load Perm 11 (next_state_root)
    for j in 0..4 {
        rows[186][j] = rows[ROW_SLACK_CHECK][COL_BAL + j];
        rows[186][4 + j] = pi.domain4[j];
    }
    fill_poseidon2_perm(&mut rows, 186);

    // Row 200 -> 201 absorb [D, B, R_out, packed_meta_out]
    rows[201][0] = rows[200][0] + rows[200][COL_D];
    rows[201][1] = rows[200][1] + rows[200][COL_B];
    rows[201][2] = rows[200][2] + Field64::new(pi.paid_out);
    rows[201][3] = rows[200][3] + pi.packed_meta_out;
    for j in 0..4 {
        rows[201][4 + j] = rows[200][4 + j];
    }
    fill_poseidon2_perm(&mut rows, 201);

    // Row 215 -> 216 absorb null_root
    for j in 0..4 {
        rows[216][j] = rows[215][j] + rows[215][COL_NULL + j];
        rows[216][4 + j] = rows[215][4 + j];
    }
    fill_poseidon2_perm(&mut rows, 216);

    // Row 230 -> 231 absorb exit_acc
    for j in 0..4 {
        rows[231][j] = rows[230][j] + rows[230][COL_EXIT_ACC + j];
        rows[231][4 + j] = rows[230][4 + j];
    }
    fill_poseidon2_perm(&mut rows, 231);

    // Padding rows 246..255 carry persistent state cleanly
    for r in ROW_FINAL_CHECK..(TRACE_ROWS - 1) {
        copy_persistent(&mut rows, r, r + 1);
    }

    Ok(rows)
}

/// Converts row-major `[[Field64; 32]; 256]` into column-major `Vec<Field64>` of length `8,192`
/// matching `whir-verifier-core`'s big-endian `MultilinearExtension([r_col, r_row])`.
pub fn rows_to_col_major(rows: &[[Field64; TRACE_COLS]; TRACE_ROWS]) -> Vec<Field64> {
    let mut out = vec![Field64::new(0); WITNESS_SIZE];
    for c in 0..TRACE_COLS {
        let base = c * TRACE_ROWS;
        for r in 0..TRACE_ROWS {
            out[base + r] = rows[r][c];
        }
    }
    out
}

/// Strict local satisfaction audit: checks EVERY gate on EVERY row `0..256` in base field `Field64`.
/// Returns `Ok(())` iff EVERY constraint vanishes identically on the entire hypercube `{0,1}^8`.
pub fn audit_trace_rows(
    rows: &[[Field64; TRACE_COLS]; TRACE_ROWS],
    pi: &ParsedPublicInputs,
) -> Result<(), String> {
    let prep = PreprocessedCols::build();
    // Test with 3 independent deterministic challenge alphas to prevent accidental cancellation
    for seed in [7u64, 131u64, 99991u64] {
        let alpha = Field64::new(seed);
        let mut pows = [Field64::new(1); NUM_GATES];
        for i in 1..NUM_GATES {
            pows[i] = pows[i - 1] * alpha;
        }
        for r in 0..TRACE_ROWS {
            let nxt_r = (r + 1) & (TRACE_ROWS - 1);
            let q = prep.eval_at_row(r);
            let val = eval_combined_gates(&rows[r], &rows[nxt_r], &q, pi, &pows);
            if val != Field64::new(0) {
                // Find exact failing gate index for crisp diagnostics
                let mut failing = Vec::new();
                for gi in 0..NUM_GATES {
                    let mut one_hot = [Field64::new(0); NUM_GATES];
                    one_hot[gi] = Field64::new(1);
                    let gv = eval_combined_gates(&rows[r], &rows[nxt_r], &q, pi, &one_hot);
                    if gv != Field64::new(0) {
                        failing.push(gi);
                    }
                }
                return Err(format!(
                    "AIR constraint violation at row {r}: failing gate(s) {failing:?}"
                ));
            }
        }
    }
    Ok(())
}

/// Exact HyperPlonk big-endian cyclic shift indicator MLE:
/// `eq_shift(r, x) = sum_{a in {0,1}^m} eq(r, a) * eq(x, (a + 1) mod 2^m)`.
/// Evaluates in `O(m)` field operations (`~3*m` multiplies).
pub fn eval_eq_shift<F: GoldilocksLift>(r: &[F], x: &[F]) -> F {
    assert_eq!(r.len(), x.len());
    let m = r.len();
    let one = F::from_gl_u64(1);
    let zero = F::from_gl_u64(0);

    // prefix_eq[j] = prod_{t=0}^{j-1} eq(r[t], x[t])
    let mut prefix_eq = vec![one; m + 1];
    for t in 0..m {
        let eq_t = r[t] * x[t] + (one - r[t]) * (one - x[t]);
        prefix_eq[t + 1] = prefix_eq[t] * eq_t;
    }

    // suffix_carry[j] = prod_{t=j}^{m-1} r[t] * (1 - x[t])
    let mut suffix_carry = vec![one; m + 1];
    for t in (0..m).rev() {
        let c_t = r[t] * (one - x[t]);
        suffix_carry[t] = suffix_carry[t + 1] * c_t;
    }

    // Wrap-around term (a = 1..1, b = 0..0) + carry-stop-at-j terms
    let mut acc = suffix_carry[0];
    for j in 0..m {
        let flip_j = (one - r[j]) * x[j];
        acc += prefix_eq[j] * flip_j * suffix_carry[j + 1];
    }
    let _ = zero;
    acc
}
