//! Procedural R1CS circuit for `TL-USDC-STF-V1` (Bounded TradeLayer USDC State Transition).
//!
//! Single source of truth driving three `R1csSink` instantiations over the exact same
//! `synthesize_tl_usdc_stf` circuit topology:
//! 1. `WitnessSynthesizer` (`type Lc = Lc`): builds `w_priv` (`len = 4096`), sparse `(A, B, C)`
//!    (`rows = 4096`), and asserts `Az ∘ Bz == Cz` on every constraint row.
//! 2. `StreamingVerifierEval` (`type Lc = EvalLc`, 32-byte `Copy`, **zero heap allocations**):
//!    evaluates linear combinations homomorphically directly into `(Field64_3, Field64)` inner
//!    products against `(eq_ry, pub_vec)`, computing `(pub_a, pub_b, pub_c, L_priv(r_y))` in a
//!    single stack-only streaming pass ideal for NEAR WASM gas budgets.
//! 3. `CircuitDigestSink` (`type Lc = Lc`): computes canonical Keccak-256 `circuit_digest`
//!    binding exact topology and constants into the Spartan-over-WHIR `DomainSeparator`.

use ark_ff::{AdditiveGroup, Field, PrimeField};
use whir_verifier_core::{
    algebra::fields::{Field64, Field64_3},
    hash::Keccak256Fn,
};

use crate::{
    poseidon::{
        PoseidonParams, DOMAIN_MERKLE_NODE, DOMAIN_PK_LEAF, DOMAIN_STATE_ROOT, HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS, RATE, TOTAL_ROUNDS, WIDTH,
    },
    state_machine::{
        apply_tl_usdc_transition_pure, TlUsdcError, TlUsdcState, TlUsdcTransitionBatch,
        TlUsdcTransitionStatement, NUM_ACCOUNTS, NUM_PUBLIC_INPUTS,
    },
};

pub const LOG_R1CS_ROWS: usize = 12;
pub const R1CS_NUM_ROWS: usize = 1usize << LOG_R1CS_ROWS; // 4,096
pub const LOG_R1CS_PRIV_VARS: usize = 12;
pub const R1CS_NUM_PRIV_VARS: usize = 1usize << LOG_R1CS_PRIV_VARS; // 4,096
pub const RANGE_BITS: usize = 48; // [0, 2^48 - 1] = up to $281,474,976.710655 USDC (6 decimals)
pub const HEIGHT_BITS: usize = 32; // [0, 2^32 - 1] Bitcoin block heights

/// Pinned canonical Keccak-256 topology digest of the fixed `TL-USDC-STF-V1` R1CS circuit
/// (`4,024 / 4,096` active rows, `4,011 / 4,096` active priv vars, `51,540` NNZ).
pub const TL_USDC_STF_V1_CIRCUIT_DIGEST: [u8; 32] = [
    0xc1, 0xdf, 0xea, 0x1f, 0xcd, 0x65, 0x1b, 0x3c, 0x3c, 0x5c, 0x21, 0xa5, 0x71, 0x78, 0xfe, 0x1b,
    0x09, 0xbe, 0x2b, 0x7f, 0x91, 0x54, 0x4a, 0xfc, 0x7a, 0x71, 0x26, 0x01, 0xe0, 0xd9, 0xbb, 0x84,
];
pub const TL_USDC_STF_V1_CIRCUIT_DIGEST_HEX: &str =
    "c1dfea1fcd651b3c3c5c21a57178fe1b09be2b7f91544afc7a712601e0d9bb84";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Var {
    Pub(usize),
    Priv(usize),
}

/// Symbolic linear combination over `Var` with `Field64` coefficients (used off-chain by
/// `WitnessSynthesizer` and `CircuitDigestSink`).
#[derive(Clone, Debug, Default)]
pub struct Lc {
    pub terms: Vec<(Var, Field64)>,
}

impl Lc {
    pub fn zero() -> Self {
        Self { terms: Vec::new() }
    }

    pub fn from_var(v: Var) -> Self {
        Self {
            terms: vec![(v, Field64::ONE)],
        }
    }

    pub fn from_scaled(v: Var, coeff: Field64) -> Self {
        if coeff == Field64::ZERO {
            Self::zero()
        } else {
            Self {
                terms: vec![(v, coeff)],
            }
        }
    }

    pub fn from_const(c: Field64) -> Self {
        Self::from_scaled(Var::Pub(0), c)
    }

    pub fn add_term(&mut self, v: Var, coeff: Field64) {
        if coeff == Field64::ZERO {
            return;
        }
        for (ev, ec) in &mut self.terms {
            if *ev == v {
                *ec += coeff;
                return;
            }
        }
        self.terms.push((v, coeff));
    }

    pub fn add_scaled_lc(&mut self, other: &Self, scale: Field64) {
        if scale == Field64::ZERO {
            return;
        }
        for &(v, c) in &other.terms {
            self.add_term(v, c * scale);
        }
    }

    pub fn add_lc(&mut self, other: &Self) {
        for &(v, c) in &other.terms {
            self.add_term(v, c);
        }
    }

    pub fn sub_lc(&mut self, other: &Self) {
        for &(v, c) in &other.terms {
            self.add_term(v, -c);
        }
    }
}

/// Zero-allocation stack-only homomorphic linear combination evaluator for NEAR WASM.
/// Represents `(sum_{priv} c_i * eq_ry[i], sum_{pub} c_p * pub_vec[p])`.
#[derive(Clone, Copy, Debug)]
pub struct EvalLc {
    pub priv_dot: Field64_3,
    pub pub_dot: Field64,
}

impl EvalLc {
    #[inline]
    pub fn zero() -> Self {
        Self {
            priv_dot: Field64_3::ZERO,
            pub_dot: Field64::ZERO,
        }
    }
}

pub trait R1csSink {
    type Lc: Clone;

    fn lc_zero(&self) -> Self::Lc;
    fn lc_var(&self, v: Var) -> Self::Lc;
    fn lc_scaled(&self, v: Var, coeff: Field64) -> Self::Lc;
    fn lc_const(&self, c: Field64) -> Self::Lc {
        self.lc_scaled(Var::Pub(0), c)
    }
    fn lc_add_term(&self, lc: &mut Self::Lc, v: Var, coeff: Field64);
    fn lc_add(&self, lc: &mut Self::Lc, other: &Self::Lc);
    fn lc_sub(&self, lc: &mut Self::Lc, other: &Self::Lc);
    fn lc_add_scaled(&self, lc: &mut Self::Lc, other: &Self::Lc, scale: Field64);

    fn alloc_priv(&mut self, value: Option<Field64>) -> Var;
    fn eval_lc_val(&self, lc: &Self::Lc) -> Option<Field64>;
    fn enforce(&mut self, a: &Self::Lc, b: &Self::Lc, c: &Self::Lc);

    /// Optimized path when `A == B` (e.g., Poseidon `x^2 = x * x` squarings).
    fn enforce_square(&mut self, a: &Self::Lc, c: &Self::Lc) {
        self.enforce(a, a, c);
    }
}

/// Optional prover-only witness inputs for `synthesize_tl_usdc_stf`.
pub struct ProverWitnessInputs<'a> {
    pub prev_state: &'a TlUsdcState,
    pub batch: &'a TlUsdcTransitionBatch,
    pub next_state: &'a TlUsdcState,
    pub statement: &'a TlUsdcTransitionStatement,
}

#[derive(Clone, Debug)]
pub struct CircuitMetrics {
    pub active_constraints: usize,
    pub active_priv_vars: usize,
    pub padded_rows: usize,
    pub padded_priv_vars: usize,
    pub total_nnz: usize,
    pub circuit_digest_hex: String,
}

fn decompose_bits<S: R1csSink>(sink: &mut S, val_lc: &S::Lc, bits: usize) {
    let raw_val = sink.eval_lc_val(val_lc).map(|f| f.into_bigint().0[0]);
    let mut recon = sink.lc_zero();
    let one = sink.lc_const(Field64::ONE);
    let zero = sink.lc_zero();
    let mut pow2 = 1u64;
    for bit_idx in 0..bits {
        let b_val = raw_val.map(|v| Field64::new((v >> bit_idx) & 1));
        let b_var = sink.alloc_priv(b_val);
        let b_lc = sink.lc_var(b_var);
        let mut one_minus_b = one.clone();
        sink.lc_sub(&mut one_minus_b, &b_lc);
        // b * (1 - b) = 0
        sink.enforce(&b_lc, &one_minus_b, &zero);
        sink.lc_add_term(&mut recon, b_var, Field64::new(pow2));
        pow2 = pow2.wrapping_shl(1);
    }
    // (recon - val_lc) * 1 = 0
    sink.lc_sub(&mut recon, val_lc);
    sink.enforce(&recon, &one, &zero);
}

fn enforce_eq_lc<S: R1csSink>(sink: &mut S, lhs: &S::Lc, rhs: &S::Lc) {
    let mut diff = lhs.clone();
    sink.lc_sub(&mut diff, rhs);
    let one = sink.lc_const(Field64::ONE);
    let zero = sink.lc_zero();
    sink.enforce(&diff, &one, &zero);
}

fn enforce_bool<S: R1csSink>(sink: &mut S, v: Var) {
    let v_lc = sink.lc_var(v);
    let mut one_minus_v = sink.lc_const(Field64::ONE);
    sink.lc_sub(&mut one_minus_v, &v_lc);
    let zero = sink.lc_zero();
    sink.enforce(&v_lc, &one_minus_v, &zero);
}

fn enforce_mul<S: R1csSink>(sink: &mut S, a: &S::Lc, b: &S::Lc) -> Var {
    let val = match (sink.eval_lc_val(a), sink.eval_lc_val(b)) {
        (Some(va), Some(vb)) => Some(va * vb),
        _ => None,
    };
    let out = sink.alloc_priv(val);
    let out_lc = sink.lc_var(out);
    sink.enforce(a, b, &out_lc);
    out
}

fn poseidon_sbox_gadget<S: R1csSink>(sink: &mut S, x: &S::Lc) -> Var {
    let xv = sink.eval_lc_val(x);
    let x2_var = sink.alloc_priv(xv.map(|v| v * v));
    let x2_lc = sink.lc_var(x2_var);
    sink.enforce_square(x, &x2_lc);

    let x4_var = sink.alloc_priv(xv.map(|v| {
        let v2 = v * v;
        v2 * v2
    }));
    let x4_lc = sink.lc_var(x4_var);
    sink.enforce_square(&x2_lc, &x4_lc);

    let x6_var = sink.alloc_priv(xv.map(|v| {
        let v2 = v * v;
        let v4 = v2 * v2;
        v4 * v2
    }));
    let x6_lc = sink.lc_var(x6_var);
    sink.enforce(&x4_lc, &x2_lc, &x6_lc);

    let x7_var = sink.alloc_priv(xv.map(PoseidonParams::sbox));
    let x7_lc = sink.lc_var(x7_var);
    sink.enforce(&x6_lc, x, &x7_lc);
    x7_var
}

fn poseidon_permute_gadget<S: R1csSink>(
    sink: &mut S,
    params: &PoseidonParams,
    state: &mut [S::Lc; WIDTH],
) {
    for r in 0..TOTAL_ROUNDS {
        for (lane, &rc) in state.iter_mut().zip(&params.round_constants[r]) {
            sink.lc_add_term(lane, Var::Pub(0), rc);
        }
        let is_full = !(HALF_FULL_ROUNDS..HALF_FULL_ROUNDS + PARTIAL_ROUNDS).contains(&r);
        if is_full {
            for lane in state.iter_mut() {
                let y = poseidon_sbox_gadget(sink, lane);
                *lane = sink.lc_var(y);
            }
        } else {
            let y0 = poseidon_sbox_gadget(sink, &state[0]);
            state[0] = sink.lc_var(y0);
        }

        let mut next: [S::Lc; WIDTH] = core::array::from_fn(|_| sink.lc_zero());
        for (i, out) in next.iter_mut().enumerate() {
            for (j, lane) in state.iter().enumerate() {
                sink.lc_add_scaled(out, lane, params.mds[i][j]);
            }
        }
        *state = next;
    }
}

fn poseidon_hash_8_gadget<S: R1csSink>(
    sink: &mut S,
    params: &PoseidonParams,
    domain: u64,
    inputs: &[S::Lc; RATE],
) -> [S::Lc; 4] {
    let mut state: [S::Lc; WIDTH] = core::array::from_fn(|i| {
        if i < RATE {
            inputs[i].clone()
        } else if i == RATE {
            sink.lc_const(Field64::new(domain))
        } else if i == RATE + 1 {
            sink.lc_const(Field64::new(RATE as u64))
        } else {
            sink.lc_zero()
        }
    });
    poseidon_permute_gadget(sink, params, &mut state);
    [
        state[0].clone(),
        state[1].clone(),
        state[2].clone(),
        state[3].clone(),
    ]
}

fn poseidon_hash_16_gadget<S: R1csSink>(
    sink: &mut S,
    params: &PoseidonParams,
    domain: u64,
    inputs: &[S::Lc; 16],
) -> [S::Lc; 4] {
    let mut state: [S::Lc; WIDTH] = core::array::from_fn(|i| {
        if i < RATE {
            inputs[i].clone()
        } else if i == RATE {
            sink.lc_const(Field64::new(domain))
        } else if i == RATE + 1 {
            sink.lc_const(Field64::new(16u64))
        } else {
            sink.lc_zero()
        }
    });
    poseidon_permute_gadget(sink, params, &mut state);
    for i in 0..RATE {
        sink.lc_add(&mut state[i], &inputs[RATE + i]);
    }
    poseidon_permute_gadget(sink, params, &mut state);
    [
        state[0].clone(),
        state[1].clone(),
        state[2].clone(),
        state[3].clone(),
    ]
}

/// Synthesizes the complete `TL-USDC-STF-V1` bounded TradeLayer USDC state-transition circuit.
pub fn synthesize_tl_usdc_stf<S: R1csSink>(
    sink: &mut S,
    params: &PoseidonParams,
    witness: Option<&ProverWitnessInputs<'_>>,
) {
    let pub_one = Var::Pub(0);
    let pub_prev_root: [Var; 4] = core::array::from_fn(|i| Var::Pub(1 + i));
    let pub_next_root: [Var; 4] = core::array::from_fn(|i| Var::Pub(5 + i));
    let pub_property_id = Var::Pub(9);
    let pub_total_collateral = Var::Pub(10);
    let pub_prev_nonce = Var::Pub(11);
    let pub_next_nonce = Var::Pub(12);
    let pub_withdraw_sender_idx = Var::Pub(13);
    let pub_withdraw_amount = Var::Pub(14);
    let pub_sender_prev_acct_nonce = Var::Pub(15);
    let pub_min_margin_req = Var::Pub(16);
    let pub_btc_anchor_height = Var::Pub(17);
    let pub_btc_tip_height = Var::Pub(18);
    let pub_min_btc_confirmations = Var::Pub(19);
    let pub_sender_pk: [Var; 6] = core::array::from_fn(|i| Var::Pub(20 + i));
    let pub_extra_bound: [Var; 24] = core::array::from_fn(|i| Var::Pub(26 + i));

    let tree_opt = witness.map(|w| w.prev_state.keys_tree(params).expect("valid prev keys"));

    // 1. Pre-state witness variables & keys_root
    let prev_avail: [Var; NUM_ACCOUNTS] = core::array::from_fn(|i| {
        sink.alloc_priv(witness.map(|w| Field64::new(w.prev_state.avail[i])))
    });
    let prev_margin: [Var; NUM_ACCOUNTS] = core::array::from_fn(|i| {
        sink.alloc_priv(witness.map(|w| Field64::new(w.prev_state.margin[i])))
    });
    let prev_acct_nonce: [Var; NUM_ACCOUNTS] = core::array::from_fn(|i| {
        sink.alloc_priv(witness.map(|w| Field64::new(w.prev_state.acct_nonce[i])))
    });
    let prev_escrow =
        sink.alloc_priv(witness.map(|w| Field64::new(w.prev_state.bridge_escrow)));
    let keys_root: [Var; 4] = core::array::from_fn(|i| {
        sink.alloc_priv(tree_opt.as_ref().map(|t| t.root[i]))
    });

    // 2. Action witness variables & one-hot selectors
    let alloc_onehot = |sink: &mut S, idx_opt: Option<usize>| -> [Var; NUM_ACCOUNTS] {
        let sels: [Var; NUM_ACCOUNTS] = core::array::from_fn(|i| {
            let v = idx_opt.map(|idx| Field64::new(u64::from(i == idx)));
            let var = sink.alloc_priv(v);
            enforce_bool(sink, var);
            var
        });
        let mut sum = sink.lc_zero();
        for &s in &sels {
            sink.lc_add_term(&mut sum, s, Field64::ONE);
        }
        let one_lc = sink.lc_var(pub_one);
        enforce_eq_lc(sink, &sum, &one_lc);
        sels
    };

    let t_from_sel = alloc_onehot(sink, witness.map(|w| w.batch.transfer_from));
    let t_to_sel = alloc_onehot(sink, witness.map(|w| w.batch.transfer_to));
    let m_acct_sel = alloc_onehot(sink, witness.map(|w| w.batch.margin_acct));
    let w_sender_sel = alloc_onehot(sink, witness.map(|w| w.batch.withdraw_sender));

    let transfer_amount =
        sink.alloc_priv(witness.map(|w| Field64::new(w.batch.transfer_amount)));
    let margin_delta =
        sink.alloc_priv(witness.map(|w| Field64::new(w.batch.margin_delta)));
    let margin_is_lock = sink.alloc_priv(
        witness.map(|w| Field64::new(u64::from(w.batch.margin_is_lock))),
    );
    enforce_bool(sink, margin_is_lock);

    // Bind `w_sender_sel` to public `withdraw_sender_idx`
    let mut sender_idx_lc = sink.lc_zero();
    sink.lc_add_term(&mut sender_idx_lc, w_sender_sel[1], Field64::new(1));
    sink.lc_add_term(&mut sender_idx_lc, w_sender_sel[2], Field64::new(2));
    let pub_w_idx_lc = sink.lc_var(pub_withdraw_sender_idx);
    enforce_eq_lc(sink, &sender_idx_lc, &pub_w_idx_lc);

    // Bind `sender_prev_acct_nonce`
    let mut selected_prev_nonce_lc = sink.lc_zero();
    for i in 0..NUM_ACCOUNTS {
        let a = sink.lc_var(w_sender_sel[i]);
        let b = sink.lc_var(prev_acct_nonce[i]);
        let term = enforce_mul(sink, &a, &b);
        sink.lc_add_term(&mut selected_prev_nonce_lc, term, Field64::ONE);
    }
    let pub_prev_acct_nonce_lc = sink.lc_var(pub_sender_prev_acct_nonce);
    enforce_eq_lc(sink, &selected_prev_nonce_lc, &pub_prev_acct_nonce_lc);

    // Bind `prev_avail[transfer_from] - transfer_amount >= 0`
    let mut selected_t_from_avail = sink.lc_zero();
    for i in 0..NUM_ACCOUNTS {
        let a = sink.lc_var(t_from_sel[i]);
        let b = sink.lc_var(prev_avail[i]);
        let term = enforce_mul(sink, &a, &b);
        sink.lc_add_term(&mut selected_t_from_avail, term, Field64::ONE);
    }
    let mut t_from_rem = selected_t_from_avail;
    sink.lc_add_term(&mut t_from_rem, transfer_amount, -Field64::ONE);
    decompose_bits(sink, &t_from_rem, RANGE_BITS);

    // Signed margin delta: `m_signed = (2 * margin_is_lock - 1) * margin_delta`
    let mut two_lock_minus_1 = sink.lc_scaled(margin_is_lock, Field64::new(2));
    sink.lc_add_term(&mut two_lock_minus_1, pub_one, -Field64::ONE);
    let md_lc = sink.lc_var(margin_delta);
    let m_signed = enforce_mul(sink, &two_lock_minus_1, &md_lc);

    let mut next_avail_lc: [S::Lc; NUM_ACCOUNTS] = core::array::from_fn(|_| sink.lc_zero());
    let mut next_margin_lc: [S::Lc; NUM_ACCOUNTS] = core::array::from_fn(|_| sink.lc_zero());
    let mut next_acct_nonce_lc: [S::Lc; NUM_ACCOUNTS] = core::array::from_fn(|_| sink.lc_zero());

    let ta_lc = sink.lc_var(transfer_amount);
    let ms_lc = sink.lc_var(m_signed);
    let wa_lc = sink.lc_var(pub_withdraw_amount);

    for i in 0..NUM_ACCOUNTS {
        let mut t_coeff = sink.lc_var(t_to_sel[i]);
        sink.lc_add_term(&mut t_coeff, t_from_sel[i], -Field64::ONE);
        let t_delta_i = enforce_mul(sink, &t_coeff, &ta_lc);

        let m_sel_lc = sink.lc_var(m_acct_sel[i]);
        let m_delta_i = enforce_mul(sink, &m_sel_lc, &ms_lc);

        let w_sel_lc = sink.lc_var(w_sender_sel[i]);
        let w_debit_i = enforce_mul(sink, &w_sel_lc, &wa_lc);

        let mut na = sink.lc_var(prev_avail[i]);
        sink.lc_add_term(&mut na, t_delta_i, Field64::ONE);
        sink.lc_add_term(&mut na, m_delta_i, -Field64::ONE);
        sink.lc_add_term(&mut na, w_debit_i, -Field64::ONE);
        next_avail_lc[i] = na;

        let mut nm = sink.lc_var(prev_margin[i]);
        sink.lc_add_term(&mut nm, m_delta_i, Field64::ONE);
        next_margin_lc[i] = nm;

        let mut nn = sink.lc_var(prev_acct_nonce[i]);
        sink.lc_add_term(&mut nn, w_sender_sel[i], Field64::ONE);
        next_acct_nonce_lc[i] = nn;
    }

    // Escrow increment: next_escrow = prev_escrow + pub_withdraw_amount
    let mut next_escrow_lc = sink.lc_var(prev_escrow);
    sink.lc_add_term(&mut next_escrow_lc, pub_withdraw_amount, Field64::ONE);

    // Nonce increment: pub_next_nonce == pub_prev_nonce + 1
    let mut prev_nonce_plus_1 = sink.lc_var(pub_prev_nonce);
    sink.lc_add_term(&mut prev_nonce_plus_1, pub_one, Field64::ONE);
    let pub_next_nonce_lc = sink.lc_var(pub_next_nonce);
    enforce_eq_lc(sink, &prev_nonce_plus_1, &pub_next_nonce_lc);

    // 3. Exact Collateral Conservation + Margin Maintenance + Range Decompositions
    let mut prev_sum = sink.lc_var(prev_escrow);
    let mut next_sum = next_escrow_lc.clone();
    for i in 0..NUM_ACCOUNTS {
        sink.lc_add_term(&mut prev_sum, prev_avail[i], Field64::ONE);
        sink.lc_add_term(&mut prev_sum, prev_margin[i], Field64::ONE);
        sink.lc_add(&mut next_sum, &next_avail_lc[i]);
        sink.lc_add(&mut next_sum, &next_margin_lc[i]);
    }
    let pub_tc_lc = sink.lc_var(pub_total_collateral);
    enforce_eq_lc(sink, &prev_sum, &pub_tc_lc);
    enforce_eq_lc(sink, &next_sum, &pub_tc_lc);

    let mut selected_next_margin = sink.lc_zero();
    for i in 0..NUM_ACCOUNTS {
        let m_sel_lc = sink.lc_var(m_acct_sel[i]);
        let term = enforce_mul(sink, &m_sel_lc, &next_margin_lc[i]);
        sink.lc_add_term(&mut selected_next_margin, term, Field64::ONE);
    }
    let mut margin_slack = selected_next_margin;
    sink.lc_add_term(&mut margin_slack, pub_min_margin_req, -Field64::ONE);

    decompose_bits(sink, &ta_lc, RANGE_BITS);
    decompose_bits(sink, &md_lc, RANGE_BITS);
    let mut withdraw_minus_1 = sink.lc_var(pub_withdraw_amount);
    sink.lc_add_term(&mut withdraw_minus_1, pub_one, -Field64::ONE);
    decompose_bits(sink, &withdraw_minus_1, RANGE_BITS);
    for i in 0..NUM_ACCOUNTS {
        decompose_bits(sink, &next_avail_lc[i], RANGE_BITS);
        decompose_bits(sink, &next_margin_lc[i], RANGE_BITS);
    }
    decompose_bits(sink, &next_escrow_lc, RANGE_BITS);
    decompose_bits(sink, &margin_slack, RANGE_BITS);

    // 4. In-Circuit Bitcoin Confirmation Depth & Public Input Wiring
    let mut btc_height_delta = sink.lc_var(pub_btc_tip_height);
    sink.lc_add_term(&mut btc_height_delta, pub_btc_anchor_height, -Field64::ONE);
    decompose_bits(sink, &btc_height_delta, HEIGHT_BITS);

    let mut btc_conf_slack = btc_height_delta;
    sink.lc_add_term(&mut btc_conf_slack, pub_one, Field64::ONE);
    sink.lc_add_term(&mut btc_conf_slack, pub_min_btc_confirmations, -Field64::ONE);
    decompose_bits(sink, &btc_conf_slack, HEIGHT_BITS);

    let mut extra_bind = sink.lc_zero();
    for (k, &v) in pub_extra_bound.iter().enumerate() {
        sink.lc_add_term(&mut extra_bind, v, Field64::new((k as u64) + 1));
    }
    let one_lc = sink.lc_var(pub_one);
    let extra_bind_var = enforce_mul(sink, &extra_bind, &one_lc);
    let extra_bind_var_lc = sink.lc_var(extra_bind_var);
    enforce_eq_lc(sink, &extra_bind_var_lc, &extra_bind);

    // 5. Depth-2 Poseidon Merkle Inclusion Authenticating `sender_ed25519_pubkey`
    let merkle_open = witness.map(|w| {
        tree_opt
            .as_ref()
            .unwrap()
            .opening(w.batch.withdraw_sender)
            .expect("valid sender index")
    });
    let idx_b0 = sink.alloc_priv(
        witness.map(|w| Field64::new((w.batch.withdraw_sender as u64) & 1)),
    );
    let idx_b1 = sink.alloc_priv(
        witness.map(|w| Field64::new(((w.batch.withdraw_sender as u64) >> 1) & 1)),
    );
    enforce_bool(sink, idx_b0);
    enforce_bool(sink, idx_b1);
    let mut idx_rebuilt = sink.lc_var(idx_b0);
    sink.lc_add_term(&mut idx_rebuilt, idx_b1, Field64::new(2));
    enforce_eq_lc(sink, &idx_rebuilt, &pub_w_idx_lc);

    let sib0: [Var; 4] = core::array::from_fn(|i| {
        sink.alloc_priv(merkle_open.map(|(s0, _)| s0[i]))
    });
    let sib1: [Var; 4] = core::array::from_fn(|i| {
        sink.alloc_priv(merkle_open.map(|(_, s1)| s1[i]))
    });

    let pk_leaf_in: [S::Lc; RATE] = [
        sink.lc_var(pub_withdraw_sender_idx),
        sink.lc_var(pub_sender_pk[0]),
        sink.lc_var(pub_sender_pk[1]),
        sink.lc_var(pub_sender_pk[2]),
        sink.lc_var(pub_sender_pk[3]),
        sink.lc_var(pub_sender_pk[4]),
        sink.lc_var(pub_sender_pk[5]),
        sink.lc_zero(),
    ];
    let leaf_hash = poseidon_hash_8_gadget(sink, params, DOMAIN_PK_LEAF, &pk_leaf_in);

    let idx_b0_lc = sink.lc_var(idx_b0);
    let mut lvl0_in: [S::Lc; RATE] = core::array::from_fn(|_| sink.lc_zero());
    for i in 0..4 {
        let mut diff = sink.lc_var(sib0[i]);
        sink.lc_sub(&mut diff, &leaf_hash[i]);
        let swap = enforce_mul(sink, &idx_b0_lc, &diff);
        let mut left = leaf_hash[i].clone();
        sink.lc_add_term(&mut left, swap, Field64::ONE);
        let mut right = sink.lc_var(sib0[i]);
        sink.lc_add_term(&mut right, swap, -Field64::ONE);
        lvl0_in[i] = left;
        lvl0_in[4 + i] = right;
    }
    let node_l1 = poseidon_hash_8_gadget(sink, params, DOMAIN_MERKLE_NODE, &lvl0_in);

    let idx_b1_lc = sink.lc_var(idx_b1);
    let mut lvl1_in: [S::Lc; RATE] = core::array::from_fn(|_| sink.lc_zero());
    for i in 0..4 {
        let mut diff = sink.lc_var(sib1[i]);
        sink.lc_sub(&mut diff, &node_l1[i]);
        let swap = enforce_mul(sink, &idx_b1_lc, &diff);
        let mut left = node_l1[i].clone();
        sink.lc_add_term(&mut left, swap, Field64::ONE);
        let mut right = sink.lc_var(sib1[i]);
        sink.lc_add_term(&mut right, swap, -Field64::ONE);
        lvl1_in[i] = left;
        lvl1_in[4 + i] = right;
    }
    let computed_keys_root = poseidon_hash_8_gadget(sink, params, DOMAIN_MERKLE_NODE, &lvl1_in);
    for i in 0..4 {
        let kr_lc = sink.lc_var(keys_root[i]);
        enforce_eq_lc(sink, &computed_keys_root[i], &kr_lc);
    }

    // 6. Full 256-Bit Poseidon-Goldilocks `prev_state_root` and `next_state_root`
    let shift31 = Field64::new(1u64 << 31);
    let mut packed_prev = sink.lc_var(pub_property_id);
    sink.lc_add_term(&mut packed_prev, pub_prev_nonce, shift31);
    let mut packed_next = sink.lc_var(pub_property_id);
    sink.lc_add_term(&mut packed_next, pub_next_nonce, shift31);

    let prev_inputs: [S::Lc; 16] = [
        packed_prev,
        sink.lc_var(pub_total_collateral),
        sink.lc_var(prev_escrow),
        sink.lc_var(prev_avail[0]),
        sink.lc_var(prev_margin[0]),
        sink.lc_var(prev_acct_nonce[0]),
        sink.lc_var(prev_avail[1]),
        sink.lc_var(prev_margin[1]),
        sink.lc_var(prev_acct_nonce[1]),
        sink.lc_var(prev_avail[2]),
        sink.lc_var(prev_margin[2]),
        sink.lc_var(prev_acct_nonce[2]),
        sink.lc_var(keys_root[0]),
        sink.lc_var(keys_root[1]),
        sink.lc_var(keys_root[2]),
        sink.lc_var(keys_root[3]),
    ];
    let prev_root_calc = poseidon_hash_16_gadget(sink, params, DOMAIN_STATE_ROOT, &prev_inputs);
    for i in 0..4 {
        let pr_lc = sink.lc_var(pub_prev_root[i]);
        enforce_eq_lc(sink, &prev_root_calc[i], &pr_lc);
    }

    let next_inputs: [S::Lc; 16] = [
        packed_next,
        sink.lc_var(pub_total_collateral),
        next_escrow_lc,
        next_avail_lc[0].clone(),
        next_margin_lc[0].clone(),
        next_acct_nonce_lc[0].clone(),
        next_avail_lc[1].clone(),
        next_margin_lc[1].clone(),
        next_acct_nonce_lc[1].clone(),
        next_avail_lc[2].clone(),
        next_margin_lc[2].clone(),
        next_acct_nonce_lc[2].clone(),
        sink.lc_var(keys_root[0]),
        sink.lc_var(keys_root[1]),
        sink.lc_var(keys_root[2]),
        sink.lc_var(keys_root[3]),
    ];
    let next_root_calc = poseidon_hash_16_gadget(sink, params, DOMAIN_STATE_ROOT, &next_inputs);
    for i in 0..4 {
        let nr_lc = sink.lc_var(pub_next_root[i]);
        enforce_eq_lc(sink, &next_root_calc[i], &nr_lc);
    }
}

// =============================================================================
// 1. Prover / Audit Witness & Sparse Matrix Synthesizer
// =============================================================================

#[derive(Clone, Debug)]
pub struct SparseRow {
    pub a: Vec<(Var, Field64)>,
    pub b: Vec<(Var, Field64)>,
    pub c: Vec<(Var, Field64)>,
}

pub struct WitnessSynthesizer {
    pub pub_vec: [Field64; NUM_PUBLIC_INPUTS],
    pub priv_vals: Vec<Field64>,
    pub rows: Vec<SparseRow>,
}

impl WitnessSynthesizer {
    pub fn build(
        params: &PoseidonParams,
        prev_state: &TlUsdcState,
        batch: &TlUsdcTransitionBatch,
        statement: &TlUsdcTransitionStatement,
        keccak: Keccak256Fn,
    ) -> Result<Self, TlUsdcError> {
        let next_state = apply_tl_usdc_transition_pure(prev_state, batch)?;
        let pub_vec = statement.to_r1cs_public_inputs(keccak)?;
        let mut synth = Self {
            pub_vec,
            priv_vals: Vec::with_capacity(R1CS_NUM_PRIV_VARS),
            rows: Vec::with_capacity(R1CS_NUM_ROWS),
        };
        let inputs = ProverWitnessInputs {
            prev_state,
            batch,
            next_state: &next_state,
            statement,
        };
        synthesize_tl_usdc_stf(&mut synth, params, Some(&inputs));
        assert!(
            synth.priv_vals.len() <= R1CS_NUM_PRIV_VARS,
            "priv vars {} > {}",
            synth.priv_vals.len(),
            R1CS_NUM_PRIV_VARS
        );
        assert!(
            synth.rows.len() <= R1CS_NUM_ROWS,
            "rows {} > {}",
            synth.rows.len(),
            R1CS_NUM_ROWS
        );
        Ok(synth)
    }

    pub fn eval_var(&self, v: Var) -> Field64 {
        match v {
            Var::Pub(i) => self.pub_vec[i],
            Var::Priv(i) => self.priv_vals[i],
        }
    }

    pub fn eval_terms(&self, terms: &[(Var, Field64)]) -> Field64 {
        let mut acc = Field64::ZERO;
        for &(v, c) in terms {
            acc += c * self.eval_var(v);
        }
        acc
    }

    /// Evaluates padded `(Az, Bz, Cz)` tables (`len = R1CS_NUM_ROWS`) and verifies every row `Az[i] * Bz[i] == Cz[i]`.
    #[allow(clippy::type_complexity)]
    pub fn compute_and_check_abc(
        &self,
    ) -> Result<(Vec<Field64>, Vec<Field64>, Vec<Field64>), usize> {
        let mut az = vec![Field64::ZERO; R1CS_NUM_ROWS];
        let mut bz = vec![Field64::ZERO; R1CS_NUM_ROWS];
        let mut cz = vec![Field64::ZERO; R1CS_NUM_ROWS];
        for (i, row) in self.rows.iter().enumerate() {
            let a = self.eval_terms(&row.a);
            let b = self.eval_terms(&row.b);
            let c = self.eval_terms(&row.c);
            if a * b != c {
                return Err(i);
            }
            az[i] = a;
            bz[i] = b;
            cz[i] = c;
        }
        Ok((az, bz, cz))
    }

    pub fn padded_priv_witness(&self) -> Vec<Field64> {
        let mut w = vec![Field64::ZERO; R1CS_NUM_PRIV_VARS];
        w[..self.priv_vals.len()].copy_from_slice(&self.priv_vals);
        w
    }
}

impl R1csSink for WitnessSynthesizer {
    type Lc = Lc;

    fn lc_zero(&self) -> Lc {
        Lc::zero()
    }
    fn lc_var(&self, v: Var) -> Lc {
        Lc::from_var(v)
    }
    fn lc_scaled(&self, v: Var, coeff: Field64) -> Lc {
        Lc::from_scaled(v, coeff)
    }
    fn lc_add_term(&self, lc: &mut Lc, v: Var, coeff: Field64) {
        lc.add_term(v, coeff);
    }
    fn lc_add(&self, lc: &mut Lc, other: &Lc) {
        lc.add_lc(other);
    }
    fn lc_sub(&self, lc: &mut Lc, other: &Lc) {
        lc.sub_lc(other);
    }
    fn lc_add_scaled(&self, lc: &mut Lc, other: &Lc, scale: Field64) {
        lc.add_scaled_lc(other, scale);
    }

    fn alloc_priv(&mut self, value: Option<Field64>) -> Var {
        let idx = self.priv_vals.len();
        self.priv_vals.push(value.expect("prover witness missing value"));
        Var::Priv(idx)
    }

    fn eval_lc_val(&self, lc: &Lc) -> Option<Field64> {
        Some(self.eval_terms(&lc.terms))
    }

    fn enforce(&mut self, a: &Lc, b: &Lc, c: &Lc) {
        self.rows.push(SparseRow {
            a: a.terms.clone(),
            b: b.terms.clone(),
            c: c.terms.clone(),
        });
    }
}

// =============================================================================
// 2. Zero-Allocation Homomorphic Streaming NEAR WASM Verifier Evaluator
// =============================================================================

pub struct StreamingVerifierEval<'a> {
    pub pub_vec: &'a [Field64; NUM_PUBLIC_INPUTS],
    pub eq_rx: &'a [Field64_3],
    pub eq_ry: &'a [Field64_3],
    pub r_a: Field64_3,
    pub r_b: Field64_3,
    pub r_c: Field64_3,
    pub r_ab: Field64_3,
    pub pub_a: Field64_3,
    pub pub_b: Field64_3,
    pub pub_c: Field64_3,
    pub l_priv_ry: Field64_3,
    row_idx: usize,
    priv_idx: usize,
}

impl<'a> StreamingVerifierEval<'a> {
    pub fn evaluate(
        params: &PoseidonParams,
        pub_vec: &'a [Field64; NUM_PUBLIC_INPUTS],
        eq_rx: &'a [Field64_3],
        eq_ry: &'a [Field64_3],
        r_a: Field64_3,
        r_b: Field64_3,
        r_c: Field64_3,
    ) -> (Field64_3, Field64_3, Field64_3, Field64_3) {
        let mut ev = Self {
            pub_vec,
            eq_rx,
            eq_ry,
            r_a,
            r_b,
            r_c,
            r_ab: r_a + r_b,
            pub_a: Field64_3::ZERO,
            pub_b: Field64_3::ZERO,
            pub_c: Field64_3::ZERO,
            l_priv_ry: Field64_3::ZERO,
            row_idx: 0,
            priv_idx: 0,
        };
        synthesize_tl_usdc_stf(&mut ev, params, None);
        (ev.pub_a, ev.pub_b, ev.pub_c, ev.l_priv_ry)
    }
}

impl R1csSink for StreamingVerifierEval<'_> {
    type Lc = EvalLc;

    #[inline]
    fn lc_zero(&self) -> EvalLc {
        EvalLc::zero()
    }

    #[inline]
    fn lc_var(&self, v: Var) -> EvalLc {
        match v {
            Var::Priv(col) => EvalLc {
                priv_dot: self.eq_ry[col],
                pub_dot: Field64::ZERO,
            },
            Var::Pub(p) => EvalLc {
                priv_dot: Field64_3::ZERO,
                pub_dot: self.pub_vec[p],
            },
        }
    }

    #[inline]
    fn lc_scaled(&self, v: Var, coeff: Field64) -> EvalLc {
        if coeff == Field64::ZERO {
            return EvalLc::zero();
        }
        match v {
            Var::Priv(col) => EvalLc {
                priv_dot: if coeff == Field64::ONE {
                    self.eq_ry[col]
                } else {
                    self.eq_ry[col].mul_by_base_prime_field(&coeff)
                },
                pub_dot: Field64::ZERO,
            },
            Var::Pub(p) => EvalLc {
                priv_dot: Field64_3::ZERO,
                pub_dot: coeff * self.pub_vec[p],
            },
        }
    }

    #[inline]
    fn lc_const(&self, c: Field64) -> EvalLc {
        // pub_vec[0] is always 1
        EvalLc {
            priv_dot: Field64_3::ZERO,
            pub_dot: c,
        }
    }

    #[inline]
    fn lc_add_term(&self, lc: &mut EvalLc, v: Var, coeff: Field64) {
        if coeff == Field64::ZERO {
            return;
        }
        match v {
            Var::Priv(col) => {
                if coeff == Field64::ONE {
                    lc.priv_dot += self.eq_ry[col];
                } else if coeff == -Field64::ONE {
                    lc.priv_dot -= self.eq_ry[col];
                } else {
                    lc.priv_dot += self.eq_ry[col].mul_by_base_prime_field(&coeff);
                }
            }
            Var::Pub(p) => {
                lc.pub_dot += coeff * self.pub_vec[p];
            }
        }
    }

    #[inline]
    fn lc_add(&self, lc: &mut EvalLc, other: &EvalLc) {
        lc.priv_dot += other.priv_dot;
        lc.pub_dot += other.pub_dot;
    }

    #[inline]
    fn lc_sub(&self, lc: &mut EvalLc, other: &EvalLc) {
        lc.priv_dot -= other.priv_dot;
        lc.pub_dot -= other.pub_dot;
    }

    #[inline]
    fn lc_add_scaled(&self, lc: &mut EvalLc, other: &EvalLc, scale: Field64) {
        if scale == Field64::ZERO {
            return;
        }
        lc.priv_dot += other.priv_dot.mul_by_base_prime_field(&scale);
        lc.pub_dot += other.pub_dot * scale;
    }

    #[inline]
    fn alloc_priv(&mut self, _value: Option<Field64>) -> Var {
        let idx = self.priv_idx;
        self.priv_idx += 1;
        Var::Priv(idx)
    }

    #[inline]
    fn eval_lc_val(&self, _lc: &EvalLc) -> Option<Field64> {
        None
    }

    #[inline]
    fn enforce(&mut self, a: &EvalLc, b: &EvalLc, c: &EvalLc) {
        let w = self.eq_rx[self.row_idx];
        self.row_idx += 1;
        if a.pub_dot != Field64::ZERO {
            self.pub_a += w.mul_by_base_prime_field(&a.pub_dot);
        }
        if b.pub_dot != Field64::ZERO {
            self.pub_b += w.mul_by_base_prime_field(&b.pub_dot);
        }
        if c.pub_dot != Field64::ZERO {
            self.pub_c += w.mul_by_base_prime_field(&c.pub_dot);
        }
        let mut row_priv = Field64_3::ZERO;
        if a.priv_dot != Field64_3::ZERO {
            row_priv += self.r_a * a.priv_dot;
        }
        if b.priv_dot != Field64_3::ZERO {
            row_priv += self.r_b * b.priv_dot;
        }
        if c.priv_dot != Field64_3::ZERO {
            row_priv += self.r_c * c.priv_dot;
        }
        if row_priv != Field64_3::ZERO {
            self.l_priv_ry += w * row_priv;
        }
    }

    #[inline]
    fn enforce_square(&mut self, a: &EvalLc, c: &EvalLc) {
        let w = self.eq_rx[self.row_idx];
        self.row_idx += 1;
        if a.pub_dot != Field64::ZERO {
            let scaled = w.mul_by_base_prime_field(&a.pub_dot);
            self.pub_a += scaled;
            self.pub_b += scaled;
        }
        if c.pub_dot != Field64::ZERO {
            self.pub_c += w.mul_by_base_prime_field(&c.pub_dot);
        }
        let mut row_priv = Field64_3::ZERO;
        if a.priv_dot != Field64_3::ZERO {
            row_priv += self.r_ab * a.priv_dot;
        }
        if c.priv_dot != Field64_3::ZERO {
            row_priv += self.r_c * c.priv_dot;
        }
        if row_priv != Field64_3::ZERO {
            self.l_priv_ry += w * row_priv;
        }
    }
}

// =============================================================================
// 3. Deterministic Circuit Topology Digest
// =============================================================================

struct CircuitDigestSink {
    buf: Vec<u8>,
    rows: usize,
    priv_vars: usize,
    nnz: usize,
}

impl CircuitDigestSink {
    fn write_lc(&mut self, lc: &Lc) {
        self.nnz += lc.terms.len();
        self.buf
            .extend_from_slice(&(lc.terms.len() as u32).to_be_bytes());
        for &(v, c) in &lc.terms {
            match v {
                Var::Pub(i) => {
                    self.buf.push(0);
                    self.buf.extend_from_slice(&(i as u32).to_be_bytes());
                }
                Var::Priv(i) => {
                    self.buf.push(1);
                    self.buf.extend_from_slice(&(i as u32).to_be_bytes());
                }
            }
            self.buf
                .extend_from_slice(&c.into_bigint().0[0].to_le_bytes());
        }
    }
}

impl R1csSink for CircuitDigestSink {
    type Lc = Lc;

    fn lc_zero(&self) -> Lc {
        Lc::zero()
    }
    fn lc_var(&self, v: Var) -> Lc {
        Lc::from_var(v)
    }
    fn lc_scaled(&self, v: Var, coeff: Field64) -> Lc {
        Lc::from_scaled(v, coeff)
    }
    fn lc_add_term(&self, lc: &mut Lc, v: Var, coeff: Field64) {
        lc.add_term(v, coeff);
    }
    fn lc_add(&self, lc: &mut Lc, other: &Lc) {
        lc.add_lc(other);
    }
    fn lc_sub(&self, lc: &mut Lc, other: &Lc) {
        lc.sub_lc(other);
    }
    fn lc_add_scaled(&self, lc: &mut Lc, other: &Lc, scale: Field64) {
        lc.add_scaled_lc(other, scale);
    }

    fn alloc_priv(&mut self, _value: Option<Field64>) -> Var {
        let idx = self.priv_vars;
        self.priv_vars += 1;
        Var::Priv(idx)
    }

    fn eval_lc_val(&self, _lc: &Lc) -> Option<Field64> {
        None
    }

    fn enforce(&mut self, a: &Lc, b: &Lc, c: &Lc) {
        self.rows += 1;
        self.write_lc(a);
        self.write_lc(b);
        self.write_lc(c);
    }
}

pub fn compute_circuit_digest_and_metrics(
    params: &PoseidonParams,
    keccak: Keccak256Fn,
) -> ([u8; 32], CircuitMetrics) {
    let mut sink = CircuitDigestSink {
        buf: Vec::with_capacity(256 * 1024),
        rows: 0,
        priv_vars: 0,
        nnz: 0,
    };
    sink.buf.extend_from_slice(b"TL_USDC_STF_V1_R1CS_DIGEST\0");
    synthesize_tl_usdc_stf(&mut sink, params, None);
    let digest = keccak(&sink.buf);
    let metrics = CircuitMetrics {
        active_constraints: sink.rows,
        active_priv_vars: sink.priv_vars,
        padded_rows: R1CS_NUM_ROWS,
        padded_priv_vars: R1CS_NUM_PRIV_VARS,
        total_nnz: sink.nnz,
        circuit_digest_hex: hex::encode(digest),
    };
    (digest, metrics)
}
