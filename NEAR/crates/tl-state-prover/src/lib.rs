//! `tl-state-prover` — Native HyperPlonk Gate Zerocheck + Cyclic Shift Sumcheck +
//! `worldfnd/whir @ 933192ec` PCS prover (Standard & ZeroKnowledge) for `ZTB-W11`.
//!
//! Also provides `prove_unchecked_trace` so integration and live NEAR sandbox tests can
//! explicitly attempt to prove deliberately invalid state witnesses (balance underflow,
//! unbacked mint, modular wrap-around, forged roots, reordered txs, forged exits, wrong
//! nullifiers, non-canonical NoOp) and verify that BOTH native `tl-state-whir` AND live
//! NEAR WASM `near_tl_state_verifier.wasm` (built on unchanged `whir-verifier-core`) reject
//! every single invalid witness.

#![forbid(unsafe_code)]
#![allow(clippy::needless_range_loop)]

use ark_ff::{Field, PrimeField};
use thiserror::Error;
use tl_state_whir::{
    air::{
        audit_trace_rows, build_trace_rows, eval_combined_gates, PreprocessedCols,
        PreprocessedEval, NUM_GATES, ROW_EXIT_ACC_CAP, ROW_EXIT_LEAF_CAP, ROW_FINAL_CHECK,
        ROW_NEXT_ABSORB_1, ROW_NEXT_ABSORB_2, ROW_NEXT_ABSORB_3, ROW_PREV_ABSORB_1,
        ROW_PREV_ABSORB_2, ROW_PREV_ABSORB_3, ROW_PREV_CHECK, ROW_RANGE0_START, ROW_RANGE1_START,
        ROW_RANGE_SLACK_START, ROW_SLACK_CHECK, ROW_TX0_EXEC, ROW_TX0_NULL_CAP, ROW_TX0_ORDER_CAP,
        ROW_TX1_EXEC, ROW_TX1_NULL_CAP, ROW_TX1_ORDER_CAP, ROW_TX_ORDER_FINAL, TRACE_COLS,
        TRACE_LOG_COLS, TRACE_LOG_ROWS, TRACE_ROWS, WITNESS_SIZE, ZEROCHECK_ROUND_DEGREE,
    },
    poseidon2::{GoldilocksLift, WIDTH},
    state::{ParsedPublicInputs, StateTransitionError, TlStatePublicInputs, TlTransitionWitness},
    verifier::{
        encode_w11_proof, TlStateCircuitPolicy, VerifyW11Error, W11_DEFAULT_POW_BITS,
        W11_DEFAULT_RATE, W11_FOLDS, W11_SECURITY_BITS,
    },
};
use whir::{
    algebra::{
        embedding::Basefield as ProverBasefield,
        fields::{Field64 as ProverBase, Field64_3 as ProverExt},
        linear_form::{LinearForm as ProverLinearForm, MultilinearExtension as ProverMle},
    },
    buffer::Buffer,
    hash::KECCAK as PROVER_KECCAK,
    transcript::{DomainSeparator, Encoding, ProverState, VerifierMessage},
    DecodingRegime as ProverDecodingRegime, Mode as ProverMode, Params as ProverParams,
    ProtocolConfig as ProverProtocolConfig, RateSchedule as ProverRateSchedule,
};
use whir_verifier_core::{
    algebra::{
        eq_weights,
        fields::{Field64 as CoreBase, Field64_3 as CoreExt},
        multilinear_extend,
    },
    hash::native_keccak256,
};

const TRANSCRIPT_SESSION_TAG: &str = "tradelayer/w11-tlstate/keccak-whir-johnson/v1";
const NUM_ZC_EVAL_PTS: usize = ZEROCHECK_ROUND_DEGREE + 1; // 10

#[derive(Debug, Error)]
pub enum ProveW11Error {
    #[error("policy error: {0}")]
    Policy(#[from] VerifyW11Error),
    #[error("state error: {0}")]
    State(#[from] StateTransitionError),
    #[error("WHIR derive error: {0}")]
    WhirDerive(String),
    #[error("AIR trace satisfaction check failed before proving: {0}")]
    TraceUnsatisfied(String),
}

#[derive(Debug, Clone)]
pub struct ProvedW11Transition {
    pub policy: TlStateCircuitPolicy,
    pub public_inputs: TlStatePublicInputs,
    pub proof_bytes: Vec<u8>,
    pub narg_len: usize,
    pub hints_len: usize,
}

#[inline]
fn core_base_to_prover(x: CoreBase) -> ProverBase {
    ProverBase::new(x.into_bigint().0[0])
}

#[inline]
fn core_ext_to_prover(x: CoreExt) -> ProverExt {
    ProverExt::new(
        core_base_to_prover(x.c0),
        core_base_to_prover(x.c1),
        core_base_to_prover(x.c2),
    )
}

#[inline]
fn prover_ext_to_core(x: ProverExt) -> CoreExt {
    CoreExt::new(
        CoreBase::new(x.c0.into_bigint().0[0]),
        CoreBase::new(x.c1.into_bigint().0[0]),
        CoreBase::new(x.c2.into_bigint().0[0]),
    )
}

struct ProverCanonicalInstance(Vec<u8>);

impl Encoding for ProverCanonicalInstance {
    type Encoded = Vec<u8>;
    fn encode(&self) -> Self::Encoded {
        self.0.clone()
    }
}

fn derive_prover_whir_config(
    zk: bool,
) -> Result<ProverProtocolConfig<ProverBasefield<ProverExt>>, ProveW11Error> {
    let params = ProverParams {
        mode: if zk {
            ProverMode::ZeroKnowledge
        } else {
            ProverMode::Standard
        },
        regime: ProverDecodingRegime::Johnson,
        bits: W11_SECURITY_BITS,
        pow: W11_DEFAULT_POW_BITS,
        hash: PROVER_KECCAK,
        size: WITNESS_SIZE,
        rate: W11_DEFAULT_RATE,
        folds: W11_FOLDS,
        schedule: ProverRateSchedule::Stepping,
    };
    ProverProtocolConfig::derive(params).map_err(|e| ProveW11Error::WhirDerive(format!("{e}")))
}

/// Exact inverse Vandermonde matrix for interpolation at `X = 0, 1, ..., 9` over `CoreBase`.
fn vandermonde_inverse_10() -> [[CoreBase; NUM_ZC_EVAL_PTS]; NUM_ZC_EVAL_PTS] {
    const N: usize = NUM_ZC_EVAL_PTS;
    const TWO_N: usize = 2 * NUM_ZC_EVAL_PTS;
    let zero = CoreBase::new(0);
    let one = CoreBase::new(1);
    let mut aug = [[zero; TWO_N]; N];
    for r in 0..N {
        let x = CoreBase::new(r as u64);
        let mut xp = one;
        for c in 0..N {
            aug[r][c] = xp;
            xp *= x;
        }
        aug[r][N + r] = one;
    }

    for col in 0..N {
        let mut pivot = col;
        while pivot < N && aug[pivot][col] == zero {
            pivot += 1;
        }
        assert!(pivot < N, "singular Vandermonde matrix");
        if pivot != col {
            aug.swap(pivot, col);
        }
        let inv_piv = aug[col][col].inverse().expect("non-zero pivot");
        for c in col..TWO_N {
            aug[col][c] *= inv_piv;
        }
        for r in 0..N {
            if r != col && aug[r][col] != zero {
                let factor = aug[r][col];
                for c in col..TWO_N {
                    let sub = factor * aug[col][c];
                    aug[r][c] -= sub;
                }
            }
        }
    }

    let mut inv = [[zero; N]; N];
    for r in 0..N {
        for c in 0..N {
            inv[r][c] = aug[r][N + c];
        }
    }
    inv
}

/// Mutable folded arrays of all 40 preprocessed selector/RC/indicator columns during Zerocheck.
struct FoldedPreprocessed {
    sel_full_init: Vec<CoreExt>,
    sel_full_plain: Vec<CoreExt>,
    sel_partial4: Vec<CoreExt>,
    sel_partial2: Vec<CoreExt>,
    sel_range_step: Vec<CoreExt>,
    sel_keep_state: Vec<CoreExt>,
    sel_keep_flag: Vec<CoreExt>,
    sel_keep_tx_order: Vec<CoreExt>,
    sel_keep_null: Vec<CoreExt>,
    sel_keep_exit: Vec<CoreExt>,
    rc: [Vec<CoreExt>; WIDTH],
    ind: [Vec<CoreExt>; 22],
}

const IND_ROWS: [usize; 22] = [
    0,
    ROW_PREV_ABSORB_1,
    ROW_PREV_ABSORB_2,
    ROW_PREV_ABSORB_3,
    ROW_PREV_CHECK,
    ROW_RANGE0_START,
    ROW_TX0_EXEC,
    ROW_TX0_ORDER_CAP,
    ROW_TX0_NULL_CAP,
    ROW_RANGE1_START,
    ROW_TX1_EXEC,
    ROW_TX1_ORDER_CAP,
    ROW_TX1_NULL_CAP,
    ROW_TX_ORDER_FINAL,
    ROW_EXIT_LEAF_CAP,
    ROW_EXIT_ACC_CAP,
    ROW_RANGE_SLACK_START,
    ROW_SLACK_CHECK,
    ROW_NEXT_ABSORB_1,
    ROW_NEXT_ABSORB_2,
    ROW_NEXT_ABSORB_3,
    ROW_FINAL_CHECK,
];

fn lift_base_col(col: &[CoreBase; TRACE_ROWS]) -> Vec<CoreExt> {
    col.iter()
        .map(|x| CoreExt::from_gl_u64(x.into_bigint().0[0]))
        .collect()
}

fn fold_vec(v: &mut Vec<CoreExt>, r: CoreExt) {
    let half = v.len() / 2;
    let mut next = Vec::with_capacity(half);
    for i in 0..half {
        next.push(v[i] + r * (v[i + half] - v[i]));
    }
    *v = next;
}

impl FoldedPreprocessed {
    fn from_preprocessed(p: &PreprocessedCols) -> Self {
        let rc = std::array::from_fn(|j| lift_base_col(&p.rc[j]));
        let ind = std::array::from_fn(|k| {
            let mut v = vec![CoreExt::from_gl_u64(0); TRACE_ROWS];
            v[IND_ROWS[k]] = CoreExt::from_gl_u64(1);
            v
        });
        Self {
            sel_full_init: lift_base_col(&p.sel_full_init),
            sel_full_plain: lift_base_col(&p.sel_full_plain),
            sel_partial4: lift_base_col(&p.sel_partial4),
            sel_partial2: lift_base_col(&p.sel_partial2),
            sel_range_step: lift_base_col(&p.sel_range_step),
            sel_keep_state: lift_base_col(&p.sel_keep_state),
            sel_keep_flag: lift_base_col(&p.sel_keep_flag),
            sel_keep_tx_order: lift_base_col(&p.sel_keep_tx_order),
            sel_keep_null: lift_base_col(&p.sel_keep_null),
            sel_keep_exit: lift_base_col(&p.sel_keep_exit),
            rc,
            ind,
        }
    }

    #[inline]
    fn eval_line(&self, i: usize, half: usize, k_ext: CoreExt) -> PreprocessedEval<CoreExt> {
        let at = |v: &[CoreExt]| v[i] + k_ext * (v[i + half] - v[i]);
        let rc = std::array::from_fn(|j| at(&self.rc[j]));
        PreprocessedEval {
            sel_full_init: at(&self.sel_full_init),
            sel_full_plain: at(&self.sel_full_plain),
            sel_partial4: at(&self.sel_partial4),
            sel_partial2: at(&self.sel_partial2),
            sel_range_step: at(&self.sel_range_step),
            sel_keep_state: at(&self.sel_keep_state),
            sel_keep_flag: at(&self.sel_keep_flag),
            sel_keep_tx_order: at(&self.sel_keep_tx_order),
            sel_keep_null: at(&self.sel_keep_null),
            sel_keep_exit: at(&self.sel_keep_exit),
            rc,
            r_0: at(&self.ind[0]),
            r_14: at(&self.ind[1]),
            r_29: at(&self.ind[2]),
            r_44: at(&self.ind[3]),
            r_59: at(&self.ind[4]),
            r_60: at(&self.ind[5]),
            r_66: at(&self.ind[6]),
            r_81: at(&self.ind[7]),
            r_96: at(&self.ind[8]),
            r_97: at(&self.ind[9]),
            r_103: at(&self.ind[10]),
            r_118: at(&self.ind[11]),
            r_133: at(&self.ind[12]),
            r_148: at(&self.ind[13]),
            r_163: at(&self.ind[14]),
            r_178: at(&self.ind[15]),
            r_179: at(&self.ind[16]),
            r_185: at(&self.ind[17]),
            r_200: at(&self.ind[18]),
            r_215: at(&self.ind[19]),
            r_230: at(&self.ind[20]),
            r_245: at(&self.ind[21]),
        }
    }

    fn fold(&mut self, r: CoreExt) {
        fold_vec(&mut self.sel_full_init, r);
        fold_vec(&mut self.sel_full_plain, r);
        fold_vec(&mut self.sel_partial4, r);
        fold_vec(&mut self.sel_partial2, r);
        fold_vec(&mut self.sel_range_step, r);
        fold_vec(&mut self.sel_keep_state, r);
        fold_vec(&mut self.sel_keep_flag, r);
        fold_vec(&mut self.sel_keep_tx_order, r);
        fold_vec(&mut self.sel_keep_null, r);
        fold_vec(&mut self.sel_keep_exit, r);
        for c in &mut self.rc {
            fold_vec(c, r);
        }
        for c in &mut self.ind {
            fold_vec(c, r);
        }
    }
}

/// Strategy used by `prove_unchecked_trace` when constructing adversarial proofs from invalid traces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgeryMode {
    /// Honest proving (requires trace to satisfy every AIR gate).
    Honest,
    /// Best-effort forged round-0 constant shift so round-0..7 sum checks pass, forcing the
    /// verifier to catch the invalid witness at the final AIR gate check (`ZerocheckFinalCheckFailed`).
    ForcingRoundSums,
    /// Corrupt `v_cur[0]` after Zerocheck to satisfy final gate if possible (or force WHIR opening mismatch).
    CorruptClaimedEval,
}

/// Proves a valid `TlTransitionWitness` (first auditing every AIR gate locally).
pub fn prove_transition(
    witness: &TlTransitionWitness,
    zk: bool,
) -> Result<ProvedW11Transition, ProveW11Error> {
    let pi_parsed = witness.public_inputs.parse_and_validate()?;
    let rows = build_trace_rows(witness)?;
    audit_trace_rows(&rows, &pi_parsed).map_err(ProveW11Error::TraceUnsatisfied)?;
    prove_trace_internal(&rows, &witness.public_inputs, &pi_parsed, zk, ForgeryMode::Honest)
}

/// Adversarial/unchecked prover that bypasses `audit_trace_rows` to test that the verifier
/// cryptographically rejects deliberately invalid state witnesses!
pub fn prove_unchecked_trace(
    rows: &[[CoreBase; TRACE_COLS]; TRACE_ROWS],
    public_inputs: &TlStatePublicInputs,
    zk: bool,
    forgery: ForgeryMode,
) -> Result<ProvedW11Transition, ProveW11Error> {
    let pi_parsed = public_inputs.parse_and_validate()?;
    prove_trace_internal(rows, public_inputs, &pi_parsed, zk, forgery)
}

#[allow(clippy::too_many_lines)]
fn prove_trace_internal(
    rows: &[[CoreBase; TRACE_COLS]; TRACE_ROWS],
    public_inputs: &TlStatePublicInputs,
    pi_parsed: &ParsedPublicInputs,
    zk: bool,
    forgery: ForgeryMode,
) -> Result<ProvedW11Transition, ProveW11Error> {
    let policy = TlStateCircuitPolicy::build(zk, native_keccak256)?;
    let (_, vk_hash, _) = policy.validate_and_resolve(native_keccak256)?;
    let whir_cfg = derive_prover_whir_config(zk)?;

    let instance_bytes = public_inputs.to_canonical_bytes()?;
    let session = (TRANSCRIPT_SESSION_TAG, vk_hash);
    let canonical_inst = ProverCanonicalInstance(instance_bytes);
    let ds = DomainSeparator::protocol(&whir_cfg)
        .session(&session)
        .instance(&canonical_inst);

    let mut ps = ProverState::new_std(&ds);

    // ------------------------------------------------------------------
    // Phase 0: Commit column-major witness `[C][T]` via upstream worldfnd/whir
    // ------------------------------------------------------------------
    let mut col_major = vec![ProverBase::new(0); WITNESS_SIZE];
    for c in 0..TRACE_COLS {
        let base = c * TRACE_ROWS;
        for r in 0..TRACE_ROWS {
            col_major[base + r] = core_base_to_prover(rows[r][c]);
        }
    }
    let committed = whir_cfg.commit(&mut ps, Buffer::from(col_major));

    // ------------------------------------------------------------------
    // Phase 1: Gate Zerocheck Prover (`m = 8` rounds, degree `D = 9`)
    // ------------------------------------------------------------------
    let tau_prover: Vec<ProverExt> = ps.verifier_message_vec(TRACE_LOG_ROWS);
    let alpha_prover: ProverExt = ps.verifier_message();
    let tau: Vec<CoreExt> = tau_prover.into_iter().map(prover_ext_to_core).collect();
    let alpha = prover_ext_to_core(alpha_prover);

    let mut alpha_pows = [CoreExt::from_gl_u64(1); NUM_GATES];
    for i in 1..NUM_GATES {
        alpha_pows[i] = alpha_pows[i - 1] * alpha;
    }

    let inv_v = vandermonde_inverse_10();
    let inv2 = CoreExt::from_gl_u64(tl_state_whir::poseidon2::GOLDILOCKS_INV_2);

    // Initialize folded arrays (big-endian variable order matching `eq_weights`)
    let mut eq_tau: Vec<CoreExt> = eq_weights(&tau);
    let mut cur_cols: [Vec<CoreExt>; TRACE_COLS] = std::array::from_fn(|c| {
        (0..TRACE_ROWS)
            .map(|r| CoreExt::from_gl_u64(rows[r][c].into_bigint().0[0]))
            .collect()
    });
    let mut nxt_cols: [Vec<CoreExt>; TRACE_COLS] = std::array::from_fn(|c| {
        (0..TRACE_ROWS)
            .map(|r| CoreExt::from_gl_u64(rows[(r + 1) & (TRACE_ROWS - 1)][c].into_bigint().0[0]))
            .collect()
    });
    let prep_base = PreprocessedCols::build();
    let mut prep = FoldedPreprocessed::from_preprocessed(&prep_base);

    let mut claimed_sum = CoreExt::from_gl_u64(0);
    let mut r_row: Vec<CoreExt> = Vec::with_capacity(TRACE_LOG_ROWS);
    let k_exts: [CoreExt; NUM_ZC_EVAL_PTS] =
        std::array::from_fn(|k| CoreExt::from_gl_u64(k as u64));

    for round in 0..TRACE_LOG_ROWS {
        let half = eq_tau.len() / 2;
        let mut evals = [CoreExt::from_gl_u64(0); NUM_ZC_EVAL_PTS];

        for i in 0..half {
            let eq0 = eq_tau[i];
            let eq_d = eq_tau[i + half] - eq0;
            let mut cur_v = [CoreExt::from_gl_u64(0); TRACE_COLS];
            let mut cur_d = [CoreExt::from_gl_u64(0); TRACE_COLS];
            let mut nxt_v = [CoreExt::from_gl_u64(0); TRACE_COLS];
            let mut nxt_d = [CoreExt::from_gl_u64(0); TRACE_COLS];
            for c in 0..TRACE_COLS {
                cur_v[c] = cur_cols[c][i];
                cur_d[c] = cur_cols[c][i + half] - cur_v[c];
                nxt_v[c] = nxt_cols[c][i];
                nxt_d[c] = nxt_cols[c][i + half] - nxt_v[c];
            }

            let mut eq_k = eq0;
            for k in 0..NUM_ZC_EVAL_PTS {
                let q_k = prep.eval_line(i, half, k_exts[k]);
                let g_k = eval_combined_gates(&cur_v, &nxt_v, &q_k, pi_parsed, &alpha_pows);
                evals[k] += eq_k * g_k;

                if k + 1 < NUM_ZC_EVAL_PTS {
                    eq_k += eq_d;
                    for c in 0..TRACE_COLS {
                        cur_v[c] += cur_d[c];
                        nxt_v[c] += nxt_d[c];
                    }
                }
            }
        }

        // Convert `evals[0..10]` at `X = 0..9` into exact monomial coefficients `[c0..c9]`
        let mut coeffs = [CoreExt::from_gl_u64(0); NUM_ZC_EVAL_PTS];
        for deg in 0..NUM_ZC_EVAL_PTS {
            let mut acc = CoreExt::from_gl_u64(0);
            for pt in 0..NUM_ZC_EVAL_PTS {
                let w = CoreExt::from_gl_u64(inv_v[deg][pt].into_bigint().0[0]);
                acc += w * evals[pt];
            }
            coeffs[deg] = acc;
        }

        let sum_01 = coeffs[0] + coeffs.iter().copied().sum::<CoreExt>();
        if sum_01 != claimed_sum {
            if forgery == ForgeryMode::Honest {
                return Err(ProveW11Error::TraceUnsatisfied(format!(
                    "internal zerocheck sum mismatch at round {round}"
                )));
            } else if forgery == ForgeryMode::ForcingRoundSums {
                // Shift `c0` so `g(0) + g(1) == claimed_sum` holds on round `round`!
                let diff = claimed_sum - sum_01;
                coeffs[0] += diff * inv2;
            }
        }

        let coeffs_prover: Vec<ProverExt> = coeffs.iter().copied().map(core_ext_to_prover).collect();
        ps.prover_messages(&coeffs_prover);

        let r_i_prover: ProverExt = ps.verifier_message();
        let r_i = prover_ext_to_core(r_i_prover);
        r_row.push(r_i);
        claimed_sum = tl_state_whir::verifier::eval_univariate(&coeffs, r_i);

        fold_vec(&mut eq_tau, r_i);
        for c in 0..TRACE_COLS {
            fold_vec(&mut cur_cols[c], r_i);
            fold_vec(&mut nxt_cols[c], r_i);
        }
        prep.fold(r_i);
    }

    // Send `v_cur[0..32]` and `v_nxt[0..32]`
    let mut v_cur: [CoreExt; TRACE_COLS] = std::array::from_fn(|c| cur_cols[c][0]);
    let v_nxt: [CoreExt; TRACE_COLS] = std::array::from_fn(|c| nxt_cols[c][0]);
    if forgery == ForgeryMode::CorruptClaimedEval {
        v_cur[0] += CoreExt::from_gl_u64(1);
    }
    let v_cur_prover: Vec<ProverExt> = v_cur.iter().copied().map(core_ext_to_prover).collect();
    let v_nxt_prover: Vec<ProverExt> = v_nxt.iter().copied().map(core_ext_to_prover).collect();
    ps.prover_messages(&v_cur_prover);
    ps.prover_messages(&v_nxt_prover);

    // ------------------------------------------------------------------
    // Phase 2: Column Batching + Cyclic Shift Sumcheck (`m = 8` rounds, degree `2`)
    // ------------------------------------------------------------------
    let r_col_prover: Vec<ProverExt> = ps.verifier_message_vec(TRACE_LOG_COLS);
    let r_col: Vec<CoreExt> = r_col_prover.iter().copied().map(prover_ext_to_core).collect();
    let eval_cur = multilinear_extend(&v_cur, &r_col);

    // Build `W_col[r] = sum_{c=0..31} eq(r_col, c) * rows[r][c]` and `eq_shift_vec[(a+1)&255] = eq(r_row, a)`
    let eq_c = eq_weights(&r_col);
    let mut w_col = vec![CoreExt::from_gl_u64(0); TRACE_ROWS];
    for r in 0..TRACE_ROWS {
        let mut acc = CoreExt::from_gl_u64(0);
        for c in 0..TRACE_COLS {
            let val = rows[r][c].into_bigint().0[0];
            if val != 0 {
                acc += eq_c[c] * CoreExt::from_gl_u64(val);
            }
        }
        w_col[r] = acc;
    }

    let eq_r = eq_weights(&r_row);
    let mut eq_s = vec![CoreExt::from_gl_u64(0); TRACE_ROWS];
    for a in 0..TRACE_ROWS {
        eq_s[(a + 1) & (TRACE_ROWS - 1)] = eq_r[a];
    }

    let mut r_shift_prover: Vec<ProverExt> = Vec::with_capacity(TRACE_LOG_ROWS);
    let two = CoreExt::from_gl_u64(2);
    for _round in 0..TRACE_LOG_ROWS {
        let half = w_col.len() / 2;
        let mut y0 = CoreExt::from_gl_u64(0);
        let mut y1 = CoreExt::from_gl_u64(0);
        let mut y2 = CoreExt::from_gl_u64(0);
        for i in 0..half {
            let a0 = eq_s[i];
            let a1 = eq_s[i + half];
            let a2 = a1 + (a1 - a0);
            let w0 = w_col[i];
            let w1 = w_col[i + half];
            let w2 = w1 + (w1 - w0);
            y0 += a0 * w0;
            y1 += a1 * w1;
            y2 += a2 * w2;
        }
        let c0 = y0;
        let c2 = (y2 - two * y1 + y0) * inv2;
        let c1 = y1 - y0 - c2;
        let coeffs_prover = [
            core_ext_to_prover(c0),
            core_ext_to_prover(c1),
            core_ext_to_prover(c2),
        ];
        ps.prover_messages(&coeffs_prover);

        let r_i_prover: ProverExt = ps.verifier_message();
        let r_i = prover_ext_to_core(r_i_prover);
        r_shift_prover.push(r_i_prover);
        fold_vec(&mut eq_s, r_i);
        fold_vec(&mut w_col, r_i);
    }

    let eval_shift = w_col[0];

    // ------------------------------------------------------------------
    // Phase 3: Batch-Open `[r_col, r_row]` and `[r_col, r_shift]` via upstream `worldfnd/whir`
    // ------------------------------------------------------------------
    let mut pt_cur = Vec::with_capacity(TRACE_LOG_COLS + TRACE_LOG_ROWS);
    pt_cur.extend_from_slice(&r_col_prover);
    pt_cur.extend(r_row.iter().copied().map(core_ext_to_prover));

    let mut pt_shift = Vec::with_capacity(TRACE_LOG_COLS + TRACE_LOG_ROWS);
    pt_shift.extend_from_slice(&r_col_prover);
    pt_shift.extend_from_slice(&r_shift_prover);

    let mle_cur = ProverMle::new(pt_cur);
    let mle_shift = ProverMle::new(pt_shift);
    let forms: [&dyn ProverLinearForm<ProverExt>; 2] = [&mle_cur, &mle_shift];
    let evals = [core_ext_to_prover(eval_cur), core_ext_to_prover(eval_shift)];

    let _claim = whir_cfg.prove(&mut ps, committed, &forms, &evals);
    let proof = ps.proof();
    let proof_bytes = encode_w11_proof(&proof.narg_string, &proof.hints);

    Ok(ProvedW11Transition {
        policy,
        public_inputs: public_inputs.clone(),
        narg_len: proof.narg_string.len(),
        hints_len: proof.hints.len(),
        proof_bytes,
    })
}

/// Supported deliberate invalid-state-witness attacks for negative soundness & live sandbox verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidWitnessAttack {
    /// Attempt to withdraw/burn more than account balance (underflow / modular wrap-around in Goldilocks).
    BalanceUnderflow,
    /// Attempt unbacked mint (credit balance without matching `D` deposit or conservation slack).
    UnbackedMint,
    /// Attempt to forge `prev_state_root` in public inputs while keeping honest trace.
    ForgedPrevRoot,
    /// Attempt to forge `next_state_root` in public inputs while keeping honest trace.
    ForgedNextRoot,
    /// Attempt to tamper `tx_order_root` (simulating reordered transactions).
    ReorderedTxOrderRoot,
    /// Attempt to claim a higher `authorized_exit_amount` than the actually burned amount.
    ForgedExitAmount,
    /// Attempt to redirect `authorized_near_dest_hash` to an attacker account.
    ForgedExitDest,
    /// Attempt to substitute a different `authorized_exit_id`.
    ForgedExitId,
    /// Attempt to tamper `nullifier_root_out` (replaying/omitting nullifier absorption).
    ForgedNullifierRoot,
    /// Attempt to put non-zero amount in a NoOp transaction row.
    NonCanonicalNoOp,
    /// Attempt to lie about `v_cur[0]` evaluation after Zerocheck (caught by unchanged WHIR PCS).
    LiedWhirOpeningEval,
}

impl InvalidWitnessAttack {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "underflow" | "balance_underflow" => Some(Self::BalanceUnderflow),
            "unbacked_mint" => Some(Self::UnbackedMint),
            "wrong_prev_root" | "forged_prev_root" => Some(Self::ForgedPrevRoot),
            "wrong_next_root" | "forged_next_root" => Some(Self::ForgedNextRoot),
            "reordered_txs" | "reordered_tx_order_root" => Some(Self::ReorderedTxOrderRoot),
            "forged_exit_amount" => Some(Self::ForgedExitAmount),
            "forged_exit_dest" => Some(Self::ForgedExitDest),
            "forged_exit_id" => Some(Self::ForgedExitId),
            "wrong_nullifier" | "forged_nullifier_root" => Some(Self::ForgedNullifierRoot),
            "non_canonical_noop" => Some(Self::NonCanonicalNoOp),
            "lied_whir_eval" => Some(Self::LiedWhirOpeningEval),
            _ => None,
        }
    }

    pub const ALL: [(&'static str, Self); 11] = [
        ("balance_underflow", Self::BalanceUnderflow),
        ("unbacked_mint", Self::UnbackedMint),
        ("forged_prev_root", Self::ForgedPrevRoot),
        ("forged_next_root", Self::ForgedNextRoot),
        ("reordered_tx_order_root", Self::ReorderedTxOrderRoot),
        ("forged_exit_amount", Self::ForgedExitAmount),
        ("forged_exit_dest", Self::ForgedExitDest),
        ("forged_exit_id", Self::ForgedExitId),
        ("forged_nullifier_root", Self::ForgedNullifierRoot),
        ("non_canonical_noop", Self::NonCanonicalNoOp),
        ("lied_whir_eval", Self::LiedWhirOpeningEval),
    ];
}

fn flip_low_limb_hex(root_hex: &str) -> String {
    let mut b = hex::decode(root_hex).expect("valid 32B hex");
    b[0] ^= 0x01;
    hex::encode(b)
}

/// Builds a forged `TLW2` proof from a deliberately invalid witness/PI derived from a base valid witness.
pub fn build_invalid_witness_proof(
    base: &TlTransitionWitness,
    attack: InvalidWitnessAttack,
    zk: bool,
) -> Result<ProvedW11Transition, ProveW11Error> {
    let mut rows = build_trace_rows(base)?;
    let mut pi = base.public_inputs.clone();
    let mut forgery = ForgeryMode::ForcingRoundSums;

    match attack {
        InvalidWitnessAttack::BalanceUnderflow => {
            // Corrupt TX1 (or TX0) balance subtraction to wrap around modulo Goldilocks p
            let exec_row = if base.txs[1].op != 0 {
                ROW_TX1_EXEC
            } else {
                ROW_TX0_EXEC
            };
            let huge = CoreBase::new(1u64 << 59);
            rows[exec_row][9] += huge; // increase amount past balance
            rows[exec_row + 1][12] -= huge; // wrap balance modulo p
        }
        InvalidWitnessAttack::UnbackedMint => {
            // Credit account 0 balance by +1_000_000 without any matching deposit D!
            let bonus = CoreBase::new(1_000_000);
            for r in (ROW_TX0_EXEC + 1)..TRACE_ROWS {
                rows[r][12] += bonus;
            }
            pi.minted_out += 1_000_000;
        }
        InvalidWitnessAttack::ForgedPrevRoot => {
            pi.prev_state_root_hex = flip_low_limb_hex(&pi.prev_state_root_hex);
        }
        InvalidWitnessAttack::ForgedNextRoot => {
            pi.next_state_root_hex = flip_low_limb_hex(&pi.next_state_root_hex);
        }
        InvalidWitnessAttack::ReorderedTxOrderRoot => {
            pi.tx_order_root_hex = flip_low_limb_hex(&pi.tx_order_root_hex);
        }
        InvalidWitnessAttack::ForgedExitAmount => {
            // Inflate authorized exit amount by +1 (or +500_000) without burning more tokens
            if pi.authorized_exit_amount > 0 {
                pi.authorized_exit_amount += 500_000;
            } else {
                rows[ROW_TX0_EXEC][9] += CoreBase::new(500_000);
            }
        }
        InvalidWitnessAttack::ForgedExitDest => {
            if pi.authorized_exit_amount > 0 {
                pi.authorized_near_dest_hash_hex = flip_low_limb_hex(&pi.authorized_near_dest_hash_hex);
            } else {
                rows[ROW_EXIT_LEAF_CAP][0] += CoreBase::new(1);
            }
        }
        InvalidWitnessAttack::ForgedExitId => {
            if pi.authorized_exit_amount > 0 {
                pi.authorized_exit_id_hex = flip_low_limb_hex(&pi.authorized_exit_id_hex);
            } else {
                rows[ROW_EXIT_LEAF_CAP][1] += CoreBase::new(1);
            }
        }
        InvalidWitnessAttack::ForgedNullifierRoot => {
            pi.nullifier_root_out_hex = flip_low_limb_hex(&pi.nullifier_root_out_hex);
        }
        InvalidWitnessAttack::NonCanonicalNoOp => {
            // Inject non-zero amount into a NoOp slot (or mutate TX1 op/amount consistency)
            let target_row = if base.txs[1].op == 0 {
                ROW_TX1_EXEC
            } else {
                ROW_TX0_EXEC
            };
            rows[target_row][9] += CoreBase::new(12345);
        }
        InvalidWitnessAttack::LiedWhirOpeningEval => {
            // Honest witness, honest Zerocheck, but corrupt v_cur[0] opening claim
            forgery = ForgeryMode::CorruptClaimedEval;
        }
    }

    prove_unchecked_trace(&rows, &pi, zk, forgery)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tl_state_whir::{
        state::{execute_transition, TlStateW11, TlTxW11},
        verifier::verify_tl_state_proof,
    };

    #[test]
    fn vandermonde_inverse_interpolates_degree_9_exactly() {
        let inv = vandermonde_inverse_10();
        let poly: [CoreExt; NUM_ZC_EVAL_PTS] =
            std::array::from_fn(|i| CoreExt::from_gl_u64(13 * (i as u64 + 1) * (i as u64 + 3)));
        let evals: [CoreExt; NUM_ZC_EVAL_PTS] = std::array::from_fn(|x| {
            tl_state_whir::verifier::eval_univariate(&poly, CoreExt::from_gl_u64(x as u64))
        });
        for deg in 0..NUM_ZC_EVAL_PTS {
            let mut acc = CoreExt::from_gl_u64(0);
            for pt in 0..NUM_ZC_EVAL_PTS {
                acc += CoreExt::from_gl_u64(inv[deg][pt].into_bigint().0[0]) * evals[pt];
            }
            assert_eq!(acc, poly[deg]);
        }
    }

    #[test]
    fn whir_protocol_config_cbor_matches_verifier_core_byte_for_byte() {
        for zk in [false, true] {
            let pol = TlStateCircuitPolicy::build(zk, native_keccak256).unwrap();
            let prover_cfg = derive_prover_whir_config(zk).unwrap();
            let mut prover_cbor = Vec::new();
            ciborium::into_writer(&prover_cfg, &mut prover_cbor).unwrap();
            assert_eq!(hex::encode(&prover_cbor), pol.whir_config_cbor_hex);
        }
    }

    #[test]
    fn end_to_end_standard_and_zk_valid_and_all_11_invalid_witnesses() {
        let domain = [0x42u8; 32];
        let s0 = TlStateW11::genesis(domain);

        // Epoch 1: smallest valid 1-tx DepositMint
        let w1 = execute_transition(
            &s0,
            [
                TlTxW11::deposit_mint(0, 5_000_000, [0x11u8; 32]),
                TlTxW11::noop(),
            ],
            [0xaau8; 32],
            [0xbbu8; 32],
        )
        .unwrap();

        // Epoch 2: chained 2-tx Transfer(0->1, 2M) + ExitBurn(1, 2M)
        let w2 = execute_transition(
            &w1.next_state,
            [
                TlTxW11::transfer(0, 1, 2_000_000, [0x22u8; 32]),
                TlTxW11::exit_burn(1, 2_000_000, [0x33u8; 32], [0x44u8; 32]),
            ],
            [0xccu8; 32],
            [0xddu8; 32],
        )
        .unwrap();

        // Smallest valid 1-tx ExitBurn directly from Epoch 1 state
        let w_min_exit = execute_transition(
            &w1.next_state,
            [
                TlTxW11::exit_burn(0, 1_000_000, [0x55u8; 32], [0x66u8; 32]),
                TlTxW11::noop(),
            ],
            [0xeeu8; 32],
            [0xffu8; 32],
        )
        .unwrap();

        for zk in [false, true] {
            for (label, witness) in [
                ("epoch1_1tx_deposit", &w1),
                ("epoch2_2tx_transfer_exit", &w2),
                ("smallest_1tx_exit", &w_min_exit),
            ] {
                let proved = prove_transition(witness, zk)
                    .unwrap_or_else(|e| panic!("{label} zk={zk} prove failed: {e}"));
                let vk: [u8; 32] = hex::decode(&proved.policy.vk_hash)
                    .unwrap()
                    .try_into()
                    .unwrap();
                let receipt = verify_tl_state_proof(
                    &proved.policy,
                    &vk,
                    &proved.public_inputs,
                    &proved.proof_bytes,
                )
                .unwrap_or_else(|e| panic!("{label} zk={zk} verify failed: {e}"));
                assert!(!receipt.full_tl_consensus_verified);
                assert_eq!(receipt.next_epoch, witness.public_inputs.next_epoch);
                assert_eq!(
                    receipt.authorized_exit_amount,
                    witness.public_inputs.authorized_exit_amount
                );
            }

            // ALL 11 deliberately invalid state witness attacks MUST be rejected!
            for (attack_name, attack) in InvalidWitnessAttack::ALL {
                let target_w = if attack == InvalidWitnessAttack::NonCanonicalNoOp {
                    &w_min_exit
                } else {
                    &w2
                };
                let forged = build_invalid_witness_proof(target_w, attack, zk)
                    .unwrap_or_else(|e| panic!("build forged {attack_name} zk={zk}: {e}"));
                let vk: [u8; 32] = hex::decode(&forged.policy.vk_hash)
                    .unwrap()
                    .try_into()
                    .unwrap();
                let res = verify_tl_state_proof(
                    &forged.policy,
                    &vk,
                    &forged.public_inputs,
                    &forged.proof_bytes,
                );
                assert!(
                    res.is_err(),
                    "SECURITY FAILURE: invalid witness {attack_name} (zk={zk}) was NOT rejected!"
                );
            }
        }
    }
}
