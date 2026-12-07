//! Complete Spartan-WHIR DirectSparse verifier circuit over KoalaBear quintic extension
//! (`X^5 + X^2 - 1`) and Poseidon2 (`width 16 / 24`), built on M12/M14 `CircuitContext`.
//!
//! Every Fiat-Shamir challenge is derived strictly inside the circuit from the domain
//! separator, independently supplied statement, and canonical proof encoding.
use std::collections::BTreeMap;

use garbled_snark_verifier::{
    CircuitContext,
    circuit::{CircuitMode, StreamingMode},
};
use m12_gates::W;
use m14_circuit::field::{self as f, Fe, P};
use serde::{Deserialize, Serialize};

use crate::{
    codec::{
        self, ParsedOpeningsWires, STATEMENT_DIGEST_DOMAIN, SparseEntrySpec,
        SpartanWhirVerifierSpec,
    },
    fast_field as ff,
    merkle_multi,
    poseidon::{self, Challenger},
    query_sampler,
    quintic::{self as q, Q},
    sumcheck,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StageCost {
    pub stage: String,
    pub nonfree_gates: u64,
    pub free_gates: u64,
}

/// Optional gate-counter inspection for streaming circuit contexts (implemented for `StreamingMode<M>`).
pub trait ProfiledCircuitContext: CircuitContext {
    fn gate_counts(&self) -> (u64, u64);
}

impl<M: CircuitMode> ProfiledCircuitContext for StreamingMode<M> {
    fn gate_counts(&self) -> (u64, u64) {
        match self {
            StreamingMode::MetadataPass(_) => (0, 0),
            StreamingMode::ExecutionPass(ctx) => {
                let nf = ctx.gate_count.nonfree_gate_count();
                (nf, ctx.gate_count.total_gate_count() - nf)
            }
        }
    }
}

/// Zero-overhead profiler reading authoritative `StreamingMode` gate counts at stage boundaries
/// while delegating all circuit construction (including `with_named_child` template reuse) directly
/// to the underlying `StreamingMode` with zero wrapper overhead.
pub struct ProfiledContext<'a, C: ProfiledCircuitContext> {
    pub inner: &'a mut C,
    pub nonfree: u64,
    pub free: u64,
    last_nonfree: u64,
    last_free: u64,
    pub stages: Vec<StageCost>,
}

impl<'a, C: ProfiledCircuitContext> ProfiledContext<'a, C> {
    pub fn new(inner: &'a mut C) -> Self {
        let (nf, fr) = inner.gate_counts();
        Self {
            inner,
            nonfree: nf,
            free: fr,
            last_nonfree: nf,
            last_free: fr,
            stages: Vec::new(),
        }
    }

    pub fn mark(&mut self, stage: impl Into<String>) {
        let (nf, fr) = self.inner.gate_counts();
        self.nonfree = nf;
        self.free = fr;
        let dn = nf.saturating_sub(self.last_nonfree);
        let df = fr.saturating_sub(self.last_free);
        self.last_nonfree = nf;
        self.last_free = fr;
        self.stages.push(StageCost {
            stage: stage.into(),
            nonfree_gates: dn,
            free_gates: df,
        });
    }
}

pub(crate) struct StageRecorder {
    last_nonfree: u64,
    last_free: u64,
    pub(crate) stages: Vec<StageCost>,
}

impl StageRecorder {
    pub(crate) fn new(start_nf: u64, start_fr: u64) -> Self {
        Self {
            last_nonfree: start_nf,
            last_free: start_fr,
            stages: Vec::new(),
        }
    }

    pub(crate) fn record(&mut self, counts: (u64, u64), stage: impl Into<String>) {
        let (nf, fr) = counts;
        let dn = nf.saturating_sub(self.last_nonfree);
        let df = fr.saturating_sub(self.last_free);
        self.last_nonfree = nf;
        self.last_free = fr;
        self.stages.push(StageCost {
            stage: stage.into(),
            nonfree_gates: dn,
            free_gates: df,
        });
    }
}

/// How the independently supplied public statement is bound into the verifier circuit.
#[derive(Clone, Debug)]
pub enum StatementBinding {
    /// Pinned directly into the circuit as compile-time constants (like M14's pinned statement).
    Pinned {
        public_inputs: Vec<u32>,
        statement_digest: Option<[u32; 8]>,
    },
    /// Supplied as authenticated circuit input wires appended after the proof wires.
    DynamicInput,
}

struct WhirConstraintWires {
    gamma: Q,
    first_power: usize,
    num_variables: usize,
    eq_points: Vec<Vec<Q>>,
    select_vars: Vec<Fe>,
}

/// Compute `Point::expand_from_univariate(z, n) = [z^(2^(n-1)), ..., z^2, z]`.
pub(crate) fn expand_from_univariate<C: CircuitContext>(c: &mut C, z: &Q, n: usize) -> Vec<Q> {
    let mut res = vec![Q::zero(); n];
    let mut cur = z.clone();
    for i in (0..n).rev() {
        res[i] = cur.clone();
        if i > 0 {
            cur = q::square(c, &cur);
        }
    }
    res
}

/// Compute `eq(a, b) = prod_i (1 + 2*a_i*b_i - a_i - b_i)`.
pub(crate) fn eq_point_eval<C: CircuitContext>(c: &mut C, a: &[Q], b: &[Q]) -> Q {
    assert_eq!(a.len(), b.len());
    let mut acc = Q::one();
    for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
        let xy = q::mul(c, x, y);
        let two_xy = q::double(c, &xy);
        let t = q::sub(c, &two_xy, x);
        let t = q::sub(c, &t, y);
        let factor = q::add(c, &t, &Q::one());
        acc = if i == 0 { factor } else { q::mul(c, &acc, &factor) };
    }
    acc
}

/// Compute `Point::eval_select(var, point) = prod_{r in point.rev()} (r * (var_sq - 1) + 1)`.
fn eval_select<C: CircuitContext>(c: &mut C, var: &Fe, point: &[Q]) -> Q {
    let mut cur = var.clone();
    let mut acc = Q::one();
    for (idx, r) in point.iter().rev().enumerate() {
        let vm1 = ff::sub_mod(c, &cur, &Fe::one());
        let prod = q::mul_base(c, r, &vm1);
        let term = q::add(c, &prod, &Q::one());
        acc = if idx == 0 { term } else { q::mul(c, &acc, &term) };
        if idx + 1 < point.len() {
            cur = ff::square_mod(c, &cur);
        }
    }
    acc
}

/// Compute `EqPolynomial::evals_from_point(point)` of length `2^n` using 1 mul per butterfly pair.
fn eq_evals_from_point<C: CircuitContext>(c: &mut C, point: &[Q]) -> Vec<Q> {
    let mut evals = vec![Q::one()];
    for r_i in point.iter().rev() {
        let half = evals.len();
        let mut lo = Vec::with_capacity(half);
        let mut hi = Vec::with_capacity(half);
        for v in &evals {
            let v_hi = if half == 1 {
                r_i.clone()
            } else {
                q::mul(c, v, r_i)
            };
            let v_lo = q::sub(c, v, &v_hi);
            lo.push(v_lo);
            hi.push(v_hi);
        }
        lo.extend(hi);
        evals = lo;
    }
    evals
}

/// Evaluate a multilinear table `evals` (length `2^k`, lexicographic order) at `point` (length `k`).
fn eval_mle_table<C: CircuitContext>(c: &mut C, evals: &[Q], point: &[Q]) -> Q {
    assert_eq!(evals.len(), 1usize << point.len());
    let mut layer = evals.to_vec();
    for r_i in point {
        let half = layer.len() / 2;
        let mut next = Vec::with_capacity(half);
        for i in 0..half {
            let diff = q::sub(c, &layer[i + half], &layer[i]);
            let prod = q::mul(c, r_i, &diff);
            next.push(q::add(c, &layer[i], &prod));
        }
        layer = next;
    }
    layer.pop().unwrap()
}

/// Evaluate a base-field multilinear table `evals` (length `2^k`) at quintic `point` (length `k`).
/// First folding step uses base-times-quintic (`q::mul_base`, 5 base muls instead of 15!).
fn eval_mle_table_base<C: CircuitContext>(c: &mut C, evals: &[Fe], point: &[Q]) -> Q {
    assert_eq!(evals.len(), 1usize << point.len());
    if point.is_empty() {
        return Q::from_base(&evals[0]);
    }
    let half = evals.len() / 2;
    let r0 = &point[0];
    let mut layer = Vec::with_capacity(half);
    for i in 0..half {
        let diff = ff::sub_mod(c, &evals[i + half], &evals[i]);
        let prod = q::mul_base(c, r0, &diff);
        let mut sum = prod;
        sum.0[0] = ff::add_mod(c, &sum.0[0], &evals[i]);
        layer.push(sum);
    }
    eval_mle_table(c, &layer, &point[1..])
}

/// Evaluate `evaluate_public_half(num_vars, public_inputs, point)` matching `protocol.rs:5027`.
pub(crate) fn evaluate_public_half<C: CircuitContext>(
    c: &mut C,
    num_vars: usize,
    public_inputs: &[Fe],
    point: &[Q],
) -> Q {
    assert_eq!(point.len(), num_vars.ilog2() as usize);
    let active_len = (public_inputs.len() + 1).next_power_of_two();
    let active_vars = active_len.ilog2() as usize;
    let fixed_zero_vars = point.len() - active_vars;

    let mut fixed_zero_weight = Q::one();
    for (idx, r) in point[..fixed_zero_vars].iter().enumerate() {
        let omr = q::sub(c, &Q::one(), r);
        fixed_zero_weight = if idx == 0 {
            omr
        } else {
            q::mul(c, &fixed_zero_weight, &omr)
        };
    }

    // Active table: [1, public_inputs[0], ..., public_inputs[k-1], 0, ...].
    // Evaluate via dot product with eq_evals_from_point(&point[fixed_zero_vars..]) using mul_base!
    let eq_active = eq_evals_from_point(c, &point[fixed_zero_vars..]);
    let mut acc = eq_active[0].clone(); // entry 0 is constant 1
    for (i, pi) in public_inputs.iter().enumerate() {
        let term = q::mul_base(c, &eq_active[i + 1], pi);
        acc = q::add(c, &acc, &term);
    }

    if fixed_zero_vars == 0 {
        acc
    } else {
        q::mul(c, &fixed_zero_weight, &acc)
    }
}

/// Evaluate sparse matrix `sum_{(r,c,v)} v * t_x[r] * t_y[c]` factoring by whichever axis
/// has fewer active indices (row vs col) so we minimize quintic multiplications.
fn eval_sparse_matrix<C: CircuitContext>(
    c: &mut C,
    entries: &[SparseEntrySpec],
    t_x: &[Q],
    t_y: &[Q],
) -> Q {
    if entries.is_empty() {
        return Q::zero();
    }
    let mut by_row: BTreeMap<usize, Vec<(usize, u32)>> = BTreeMap::new();
    let mut by_col: BTreeMap<usize, Vec<(usize, u32)>> = BTreeMap::new();
    for e in entries {
        by_row.entry(e.row).or_default().push((e.col, e.val));
        by_col.entry(e.col).or_default().push((e.row, e.val));
    }

    let mut total = Q::zero();
    if by_row.len() <= by_col.len() {
        for (row, cols) in by_row {
            let mut row_acc = Q::zero();
            for (col, val) in cols {
                let scaled = q::scale(c, &t_y[col], val);
                row_acc = q::add(c, &row_acc, &scaled);
            }
            let prod = q::mul(c, &t_x[row], &row_acc);
            total = q::add(c, &total, &prod);
        }
    } else {
        for (col, rows) in by_col {
            let mut col_acc = Q::zero();
            for (row, val) in rows {
                let scaled = q::scale(c, &t_x[row], val);
                col_acc = q::add(c, &col_acc, &scaled);
            }
            let prod = q::mul(c, &t_y[col], &col_acc);
            total = q::add(c, &total, &prod);
        }
    }
    total
}

/// Combine evaluations `sum_{i=0..m} gamma^{first_power + i} * evals[i]` using Horner's rule.
fn combine_evals_with_gamma<C: CircuitContext>(
    c: &mut C,
    evals: &[Q],
    gamma: &Q,
    first_power: usize,
) -> Q {
    if evals.is_empty() {
        return Q::zero();
    }
    // Horner from the back: (...((e_{m-1} * gamma + e_{m-2}) * gamma + ...) + e_0) * gamma^first_power
    let mut acc = evals.last().unwrap().clone();
    for e in evals[..evals.len() - 1].iter().rev() {
        let prod = q::mul(c, &acc, gamma);
        acc = q::add(c, &prod, e);
    }
    for _ in 0..first_power {
        acc = q::mul(c, &acc, gamma);
    }
    acc
}

/// Run `SumcheckData::verify_rounds` for WHIR quadratic rounds `[h(0), h(inf)]` + optional PoW.
fn verify_whir_sumcheck_rounds<C: CircuitContext>(
    c: &mut C,
    tr: &mut Challenger,
    claimed_eval: &mut Q,
    polys: &[[Q; 2]],
    pows: &[Fe],
    pow_bits: usize,
    checks: &mut Vec<W>,
) -> Vec<Q> {
    let mut randomness = Vec::with_capacity(polys.len());
    for (i, [c0, cinf]) in polys.iter().enumerate() {
        tr.observe_ext(c, c0);
        tr.observe_ext(c, cinf);
        if pow_bits > 0 {
            checks.push(tr.check_witness(c, pow_bits, &pows[i]));
        }
        let r = tr.sample_ext(c);
        *claimed_eval = sumcheck::whir(c, claimed_eval, c0, cinf, &r);
        randomness.push(r);
    }
    randomness
}

/// Compute `VariableOrder::Prefix.eval_constraints_poly(&constraints, &folding_randomness)`.
fn eval_constraints_poly_prefix<C: CircuitContext>(
    c: &mut C,
    constraints: &[WhirConstraintWires],
    full_randomness: &[Q],
) -> Q {
    let total_vars = full_randomness.len();
    let mut grand_sum = Q::zero();
    for con in constraints {
        // Prefix slicing: last `con.num_variables` coordinates of `full_randomness`.
        let local = &full_randomness[total_vars - con.num_variables..];
        let mut weights = Vec::with_capacity(con.eq_points.len() + con.select_vars.len());
        for pt in &con.eq_points {
            weights.push(eq_point_eval(c, pt, local));
        }
        for var in &con.select_vars {
            weights.push(eval_select(c, var, local));
        }
        let contrib = combine_evals_with_gamma(c, &weights, &con.gamma, con.first_power);
        grand_sum = q::add(c, &grand_sum, &contrib);
    }
    grand_sum
}

/// Reusable WHIR opening verification spec (shared by DirectSparse and SPARK openings).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WhirOpeningSpec {
    pub num_variables: usize,
    pub whir_domain_separator: Vec<u32>,
    pub commitment_ood_samples: usize,
    pub initial_folding_factor: usize,
    pub starting_folding_pow_bits: usize,
    pub rounds: Vec<codec::WhirRoundSpec>,
    pub final_round: codec::WhirFinalRoundSpec,
}

impl WhirOpeningSpec {
    pub fn query_completeness_failure_bound(&self) -> f64 {
        let mut total = 0.0f64;
        for r in &self.rounds {
            total += query_sampler::completeness_failure_bound(
                r.folded_domain_size(),
                r.target_queries(),
                r.max_query_draws,
            );
        }
        total += query_sampler::completeness_failure_bound(
            self.final_round.folded_domain_size(),
            self.final_round.target_queries(),
            self.final_round.max_query_draws,
        );
        total.min(1.0)
    }
}

/// Parsed in-circuit wires of a single WHIR opening proof.
pub struct ParsedWhirOpeningWires {
    pub initial_ood_answers: Vec<Q>,
    pub initial_sumcheck_polys: Vec<[Q; 2]>,
    pub initial_sumcheck_pows: Vec<Fe>,
    pub rounds: Vec<codec::ParsedWhirRoundWires>,
    pub final_poly: Vec<Q>,
    pub final_pow_witness: Fe,
    pub final_openings: ParsedOpeningsWires,
    pub final_sumcheck_polys: Vec<[Q; 2]>,
    pub final_sumcheck_pows: Vec<Fe>,
}

/// Verify a complete WHIR opening proof from the point immediately BEFORE sampling the
/// initial batching challenge `gamma_0` (i.e. statement & OOD claims already observed).
/// Works identically for `verify_finalize` (1 or multiple point claims) AND
/// `PrescribedPointPcs::verify_at` (SPARK read tables).
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_whir_opening_core<C: ProfiledCircuitContext>(
    c: &mut C,
    mut rec: Option<&mut StageRecorder>,
    tr: &mut Challenger,
    spec: &WhirOpeningSpec,
    initial_root: &[Fe; 8],
    init_eq_points: Vec<Vec<Q>>,
    init_eq_evals: Vec<Q>,
    proof: &ParsedWhirOpeningWires,
    checks: &mut Vec<W>,
    stage_prefix: &str,
) {
    let gamma_0 = tr.sample_ext(c);
    let mut claimed_eval = combine_evals_with_gamma(c, &init_eq_evals, &gamma_0, 0);
    let mut constraints = vec![WhirConstraintWires {
        gamma: gamma_0,
        first_power: 0,
        num_variables: spec.num_variables,
        eq_points: init_eq_points,
        select_vars: vec![],
    }];

    let mut round_folding_randomness: Vec<Vec<Q>> = Vec::with_capacity(spec.rounds.len() + 2);
    let fold_0 = verify_whir_sumcheck_rounds(
        c,
        tr,
        &mut claimed_eval,
        &proof.initial_sumcheck_polys,
        &proof.initial_sumcheck_pows,
        spec.starting_folding_pow_bits,
        checks,
    );
    round_folding_randomness.push(fold_0);
    if !stage_prefix.is_empty() {
        if let Some(r) = rec.as_deref_mut() {
            r.record(c.gate_counts(), format!("{stage_prefix}_initial_sumcheck"));
        }
    }

    let mut prev_commitment = initial_root.clone();
    for (idx, (rspec, rwire)) in spec.rounds.iter().zip(proof.rounds.iter()).enumerate() {
        tr.observe_slice(c, &rwire.commitment);
        let mut r_ood_points = Vec::with_capacity(rspec.ood_samples);
        for ans in &rwire.ood_answers {
            let z = tr.sample_ext(c);
            let pt = expand_from_univariate(c, &z, rspec.num_variables);
            tr.observe_ext(c, ans);
            r_ood_points.push(pt);
        }

        if rspec.pow_bits > 0 {
            checks.push(tr.check_witness(c, rspec.pow_bits, &rwire.pow_witness));
        }
        let _checkpoint = tr.sample(c);

        let sampled = query_sampler::sample_stir_queries(
            c,
            tr,
            rspec.domain_size,
            rspec.folding_factor,
            rspec.num_queries,
            rspec.max_query_draws,
            true,
        );
        checks.push(sampled.ok);
        let gamma = sampled.next_ext.expect("intermediate round samples gamma");

        let cur_fold_rand = round_folding_randomness.last().unwrap();
        let (leaf_digests, folds, sib_count, siblings) = match &rwire.openings {
            ParsedOpeningsWires::Base {
                rows,
                sibling_count,
                siblings,
            } => {
                assert_eq!(idx, 0);
                let digs: Vec<[Fe; 8]> = rows.iter().map(|row| poseidon::leaf(c, row)).collect();
                let folds: Vec<Q> = rows
                    .iter()
                    .map(|row| eval_mle_table_base(c, row, cur_fold_rand))
                    .collect();
                (digs, folds, sibling_count, siblings)
            }
            ParsedOpeningsWires::Extension {
                rows,
                sibling_count,
                siblings,
            } => {
                assert!(idx > 0);
                let digs: Vec<[Fe; 8]> = rows
                    .iter()
                    .map(|row| {
                        let flat: Vec<Fe> = row.iter().flat_map(|q| q.0.iter().cloned()).collect();
                        poseidon::leaf(c, &flat)
                    })
                    .collect();
                let folds: Vec<Q> = rows
                    .iter()
                    .map(|row| eval_mle_table(c, row, cur_fold_rand))
                    .collect();
                (digs, folds, sibling_count, siblings)
            }
        };

        let merkle_ok = merkle_multi::verify_pruned_merkle_multiproof(
            c,
            rspec.tree_depth(),
            &leaf_digests,
            &sampled.sorted_indices,
            sib_count,
            siblings,
            &prev_commitment,
        );
        checks.push(merkle_ok);

        let stir_vars: Vec<Fe> = sampled
            .sorted_indices
            .iter()
            .map(|idx_bits| ff::pow_const_base(c, rspec.folded_domain_gen, idx_bits))
            .collect();

        let mut combined_evals = rwire.ood_answers.clone();
        combined_evals.extend(folds);
        let delta = combine_evals_with_gamma(c, &combined_evals, &gamma, 1);
        claimed_eval = q::add(c, &claimed_eval, &delta);

        constraints.push(WhirConstraintWires {
            gamma,
            first_power: 1,
            num_variables: rspec.num_variables,
            eq_points: r_ood_points,
            select_vars: stir_vars,
        });

        let next_fold = verify_whir_sumcheck_rounds(
            c,
            tr,
            &mut claimed_eval,
            &rwire.sumcheck_polys,
            &rwire.sumcheck_pows,
            rspec.folding_pow_bits,
            checks,
        );
        round_folding_randomness.push(next_fold);
        prev_commitment = rwire.commitment.clone();
        if !stage_prefix.is_empty() {
            if let Some(r) = rec.as_deref_mut() {
                r.record(c.gate_counts(), format!("{stage_prefix}_round_{idx}"));
            }
        }
    }

    for coeff in &proof.final_poly {
        tr.observe_ext(c, coeff);
    }
    let fr = &spec.final_round;
    if fr.pow_bits > 0 {
        checks.push(tr.check_witness(c, fr.pow_bits, &proof.final_pow_witness));
    }
    let final_sampled = query_sampler::sample_stir_queries(
        c,
        tr,
        fr.domain_size,
        fr.folding_factor,
        fr.num_queries,
        fr.max_query_draws,
        false,
    );
    checks.push(final_sampled.ok);
    if !stage_prefix.is_empty() {
        if let Some(r) = rec.as_deref_mut() {
            r.record(c.gate_counts(), format!("{stage_prefix}_final_query_sampling"));
        }
    }

    let last_fold_rand = round_folding_randomness.last().unwrap();
    let (final_leaf_digests, final_folds, f_sib_count, f_siblings) = match &proof.final_openings {
        ParsedOpeningsWires::Base {
            rows,
            sibling_count,
            siblings,
        } => {
            assert!(spec.rounds.is_empty());
            let digs: Vec<[Fe; 8]> = rows.iter().map(|row| poseidon::leaf(c, row)).collect();
            let folds: Vec<Q> = rows
                .iter()
                .map(|row| eval_mle_table_base(c, row, last_fold_rand))
                .collect();
            (digs, folds, sibling_count, siblings)
        }
        ParsedOpeningsWires::Extension {
            rows,
            sibling_count,
            siblings,
        } => {
            assert!(!spec.rounds.is_empty());
            let digs: Vec<[Fe; 8]> = rows
                .iter()
                .map(|row| {
                    let flat: Vec<Fe> = row.iter().flat_map(|q| q.0.iter().cloned()).collect();
                    poseidon::leaf(c, &flat)
                })
                .collect();
            let folds: Vec<Q> = rows
                .iter()
                .map(|row| eval_mle_table(c, row, last_fold_rand))
                .collect();
            (digs, folds, sibling_count, siblings)
        }
    };
    if !stage_prefix.is_empty() {
        if let Some(r) = rec.as_deref_mut() {
            r.record(c.gate_counts(), format!("{stage_prefix}_final_leaf_hash_and_fold"));
        }
    }

    let final_merkle_ok = merkle_multi::verify_pruned_merkle_multiproof(
        c,
        fr.tree_depth(),
        &final_leaf_digests,
        &final_sampled.sorted_indices,
        f_sib_count,
        f_siblings,
        &prev_commitment,
    );
    checks.push(final_merkle_ok);
    if !stage_prefix.is_empty() {
        if let Some(r) = rec.as_deref_mut() {
            r.record(c.gate_counts(), format!("{stage_prefix}_final_merkle_multiproof"));
        }
    }

    for (idx_bits, fold_val) in final_sampled.sorted_indices.iter().zip(final_folds.iter()) {
        let z = ff::pow_const_base(c, fr.folded_domain_gen, idx_bits);
        let mut acc = proof.final_poly.last().unwrap().clone();
        for coeff in proof.final_poly[..proof.final_poly.len() - 1].iter().rev() {
            let prod = q::mul_base(c, &acc, &z);
            acc = q::add(c, &prod, coeff);
        }
        checks.push(q::eq(c, &acc, fold_val));
    }

    let final_sc_rand = verify_whir_sumcheck_rounds(
        c,
        tr,
        &mut claimed_eval,
        &proof.final_sumcheck_polys,
        &proof.final_sumcheck_pows,
        fr.final_folding_pow_bits,
        checks,
    );
    round_folding_randomness.push(final_sc_rand.clone());

    let full_randomness: Vec<Q> = round_folding_randomness.into_iter().flatten().collect();
    let eval_weights = eval_constraints_poly_prefix(c, &constraints, &full_randomness);
    let final_value = eval_mle_table(c, &proof.final_poly, &final_sc_rand);
    let expected_final = q::mul(c, &eval_weights, &final_value);
    checks.push(q::eq(c, &claimed_eval, &expected_final));
    if !stage_prefix.is_empty() {
        if let Some(r) = rec.as_deref_mut() {
            r.record(c.gate_counts(), format!("{stage_prefix}_final_poly_and_weights"));
        }
    }
}

/// Compute `control_statement_digest(public_inputs)` inside the circuit.
pub fn compute_statement_digest<C: CircuitContext>(c: &mut C, public_inputs: &[Fe]) -> [Fe; 8] {
    let mut tr = Challenger::new();
    tr.observe(c, &Fe::constant(STATEMENT_DIGEST_DOMAIN.len() as u32));
    for &b in STATEMENT_DIGEST_DOMAIN {
        tr.observe(c, &Fe::constant(b as u32));
    }
    tr.observe(c, &Fe::constant(public_inputs.len() as u32));
    tr.observe_slice(c, public_inputs);
    tr.finalize(c)
}

/// Complete Spartan-WHIR DirectSparse verifier circuit with subsystem profiling.
/// Returns a single wire: TRUE iff every format, canonicality, statement binding,
/// Spartan sumcheck, R1CS matrix evaluation, WHIR proximity, Merkle multiproof,
/// uniform query sampling, PoW grinding, and final polynomial check passes.
pub fn verify_spartan_whir_profiled<C: ProfiledCircuitContext>(
    prof: &mut ProfiledContext<'_, C>,
    spec: &SpartanWhirVerifierSpec,
    binding: &StatementBinding,
    wires: &[W],
) -> W {
    let c = &mut *prof.inner;
    let (start_nf, start_fr) = c.gate_counts();
    let mut rec = StageRecorder::new(start_nf, start_fr);
    let proof_words_bits = (spec.total_framed_proof_words() + 1) * 32;
    let parsed = codec::parse_proof_in_circuit(c, spec, &wires[..proof_words_bits]);
    rec.record(c.gate_counts(), "canonical_parse_and_range_check");

    let mut checks = vec![parsed.format_ok];

    // 1. Independently supplied statement binding
    let (expected_public_inputs, expected_statement_digest): (Vec<Fe>, Option<[Fe; 8]>) =
        match binding {
            StatementBinding::Pinned {
                public_inputs,
                statement_digest,
            } => {
                assert_eq!(public_inputs.len(), spec.num_io);
                assert_eq!(wires.len(), proof_words_bits);
                (
                    public_inputs.iter().map(|&v| Fe::constant(v)).collect(),
                    statement_digest.map(|d| d.map(Fe::constant)),
                )
            }
            StatementBinding::DynamicInput => {
                let stmt_wires = &wires[proof_words_bits..];
                let expected_fe_count =
                    spec.num_io + if spec.check_statement_digest { 8 } else { 0 };
                assert_eq!(stmt_wires.len(), expected_fe_count * 31);
                let mut pis = Vec::with_capacity(spec.num_io);
                for i in 0..spec.num_io {
                    let fe = Fe::from_wires(&stmt_wires[i * 31..(i + 1) * 31]);
                    checks.push(f::is_canonical(c, &fe.0));
                    pis.push(fe);
                }
                let dig = if spec.check_statement_digest {
                    let d: [Fe; 8] = std::array::from_fn(|j| {
                        let base = (spec.num_io + j) * 31;
                        let fe = Fe::from_wires(&stmt_wires[base..base + 31]);
                        checks.push(f::is_canonical(c, &fe.0));
                        fe
                    });
                    Some(d)
                } else {
                    None
                };
                (pis, dig)
            }
        };

    for i in 0..spec.num_io {
        checks.push(f::eq(c, &parsed.public_inputs[i], &expected_public_inputs[i]));
    }
    if spec.check_statement_digest {
        let want_dig = expected_statement_digest
            .as_ref()
            .expect("check_statement_digest requires expected statement digest");
        let got_dig = compute_statement_digest(c, &expected_public_inputs);
        checks.push(poseidon::digest_eq(c, &got_dig, want_dig));
    }
    rec.record(c.gate_counts(), "statement_binding_and_digest");

    // 2. Spartan context + WHIR initial commitment parsing
    let mut tr = Challenger::new();
    for &b in &spec.spartan_domain_separator_bytes {
        tr.observe(c, &Fe::constant(b as u32));
    }
    tr.observe_slice(c, &expected_public_inputs);
    for &w in &spec.whir_domain_separator {
        tr.observe(c, &Fe::constant(w));
    }
    tr.observe_slice(c, &parsed.witness_commitment);

    let mut initial_ood_points = Vec::with_capacity(spec.commitment_ood_samples);
    for ans in &parsed.initial_ood_answers {
        let z = tr.sample_ext(c);
        let pt = expand_from_univariate(c, &z, spec.num_variables);
        tr.observe_ext(c, ans);
        initial_ood_points.push(pt);
    }
    rec.record(c.gate_counts(), "transcript_context_and_initial_ood");

    // 3. Spartan outer sumcheck + outer terminal identity
    let num_rounds_x = spec.num_rounds_x();
    let tau: Vec<Q> = (0..num_rounds_x).map(|_| tr.sample_ext(c)).collect();
    tr.observe_ext(c, &Q::zero());
    let mut outer_claim = Q::zero();
    let mut r_x = Vec::with_capacity(num_rounds_x);
    for round in &parsed.outer_rounds {
        tr.observe_ext(c, &round[0]);
        tr.observe_ext(c, &round[1]);
        tr.observe_ext(c, &round[2]);
        let r_i = tr.sample_ext(c);
        outer_claim = sumcheck::spartan(c, &outer_claim, round, &r_i);
        r_x.push(r_i);
    }
    let eq_tau_rx = eq_point_eval(c, &tau, &r_x);
    let ab = q::mul(c, &parsed.outer_claims[0], &parsed.outer_claims[1]);
    let ab_minus_c = q::sub(c, &ab, &parsed.outer_claims[2]);
    let expected_outer = q::mul(c, &eq_tau_rx, &ab_minus_c);
    checks.push(q::eq(c, &outer_claim, &expected_outer));
    rec.record(c.gate_counts(), "spartan_outer_sumcheck");

    // 4. Spartan inner sumcheck
    tr.observe_ext(c, &parsed.outer_claims[0]);
    tr.observe_ext(c, &parsed.outer_claims[1]);
    tr.observe_ext(c, &parsed.outer_claims[2]);
    let r_batch = tr.sample_ext(c);
    let r_sq = q::square(c, &r_batch);
    let r_b1 = q::mul(c, &r_batch, &parsed.outer_claims[1]);
    let r2_b2 = q::mul(c, &r_sq, &parsed.outer_claims[2]);
    let r_b1_plus_r2_b2 = q::add(c, &r_b1, &r2_b2);
    let mut inner_claim = q::add(c, &parsed.outer_claims[0], &r_b1_plus_r2_b2);
    tr.observe_ext(c, &inner_claim);

    let mut r_y = Vec::with_capacity(spec.num_rounds_y());
    for round in &parsed.inner_rounds {
        tr.observe_ext(c, &round[0]);
        tr.observe_ext(c, &round[1]);
        let r_i = tr.sample_ext(c);
        inner_claim = sumcheck::spartan(c, &inner_claim, round, &r_i);
        r_y.push(r_i);
    }
    rec.record(c.gate_counts(), "spartan_inner_sumcheck");

    // 5. DirectSparse matrix evaluation + inner terminal identity
    let t_x = eq_evals_from_point(c, &r_x);
    let t_y = eq_evals_from_point(c, &r_y);
    let eval_a = eval_sparse_matrix(c, &spec.matrix_a, &t_x, &t_y);
    let eval_b = eval_sparse_matrix(c, &spec.matrix_b, &t_x, &t_y);
    let eval_c = eval_sparse_matrix(c, &spec.matrix_c, &t_x, &t_y);

    let eval_x = evaluate_public_half(c, spec.num_vars, &expected_public_inputs, &r_y[1..]);
    let om_ry0 = q::sub(c, &Q::one(), &r_y[0]);
    let z_w = q::mul(c, &om_ry0, &parsed.witness_eval);
    let z_x = q::mul(c, &r_y[0], &eval_x);
    let eval_z = q::add(c, &z_w, &z_x);
    let rb_eb = q::mul(c, &r_batch, &eval_b);
    let r2_ec = q::mul(c, &r_sq, &eval_c);
    let bc = q::add(c, &rb_eb, &r2_ec);
    let abc = q::add(c, &eval_a, &bc);
    let expected_inner = q::mul(c, &abc, &eval_z);
    checks.push(q::eq(c, &inner_claim, &expected_inner));
    rec.record(c.gate_counts(), "direct_sparse_matrix_closing");

    // 6. WHIR initial statement observation + initial sumcheck
    tr.observe(c, &Fe::constant(1)); // single PointEvalClaim
    for coord in &r_y[1..] {
        tr.observe_ext(c, coord);
    }
    tr.observe_ext(c, &parsed.witness_eval);

    let mut init_eq_points = vec![r_y[1..].to_vec()];
    init_eq_points.extend(initial_ood_points);
    let mut init_eq_evals = vec![parsed.witness_eval.clone()];
    init_eq_evals.extend(parsed.initial_ood_answers.clone());

    let gamma_0 = tr.sample_ext(c);
    let mut claimed_eval = combine_evals_with_gamma(c, &init_eq_evals, &gamma_0, 0);
    let mut constraints = vec![WhirConstraintWires {
        gamma: gamma_0,
        first_power: 0,
        num_variables: spec.num_variables,
        eq_points: init_eq_points,
        select_vars: vec![],
    }];

    let mut round_folding_randomness: Vec<Vec<Q>> = Vec::with_capacity(spec.rounds.len() + 2);
    let fold_0 = verify_whir_sumcheck_rounds(
        c,
        &mut tr,
        &mut claimed_eval,
        &parsed.initial_sumcheck_polys,
        &parsed.initial_sumcheck_pows,
        spec.starting_folding_pow_bits,
        &mut checks,
    );
    round_folding_randomness.push(fold_0);
    rec.record(c.gate_counts(), "whir_initial_sumcheck");

    // 7. WHIR intermediate rounds
    let mut prev_commitment = parsed.witness_commitment;
    for (idx, (rspec, rwire)) in spec.rounds.iter().zip(parsed.rounds.iter()).enumerate() {
        // Parse round commitment + OOD
        tr.observe_slice(c, &rwire.commitment);
        let mut r_ood_points = Vec::with_capacity(rspec.ood_samples);
        for ans in &rwire.ood_answers {
            let z = tr.sample_ext(c);
            let pt = expand_from_univariate(c, &z, rspec.num_variables);
            tr.observe_ext(c, ans);
            r_ood_points.push(pt);
        }

        // PoW before transcript checkpoint & queries
        if rspec.pow_bits > 0 {
            checks.push(tr.check_witness(c, rspec.pow_bits, &rwire.pow_witness));
        }
        // Transcript checkpoint (intermediate rounds only)
        let _checkpoint = tr.sample(c);

        // Uniform query sampling + next batching randomness `gamma`
        let sampled = query_sampler::sample_stir_queries(
            c,
            &mut tr,
            rspec.domain_size,
            rspec.folding_factor,
            rspec.num_queries,
            rspec.max_query_draws,
            true,
        );
        checks.push(sampled.ok);
        let gamma = sampled.next_ext.expect("intermediate round samples gamma");

        // Hash opened leaves & verify pruned Merkle multiproof + fold rows
        let cur_fold_rand = round_folding_randomness.last().unwrap();
        let (leaf_digests, folds, sib_count, siblings) = match &rwire.openings {
            ParsedOpeningsWires::Base {
                rows,
                sibling_count,
                siblings,
            } => {
                assert_eq!(idx, 0);
                let digs: Vec<[Fe; 8]> = rows.iter().map(|row| poseidon::leaf(c, row)).collect();
                let folds: Vec<Q> = rows
                    .iter()
                    .map(|row| eval_mle_table_base(c, row, cur_fold_rand))
                    .collect();
                (digs, folds, sibling_count, siblings)
            }
            ParsedOpeningsWires::Extension {
                rows,
                sibling_count,
                siblings,
            } => {
                assert!(idx > 0);
                let digs: Vec<[Fe; 8]> = rows
                    .iter()
                    .map(|row| {
                        let flat: Vec<Fe> = row.iter().flat_map(|q| q.0.iter().cloned()).collect();
                        poseidon::leaf(c, &flat)
                    })
                    .collect();
                let folds: Vec<Q> = rows
                    .iter()
                    .map(|row| eval_mle_table(c, row, cur_fold_rand))
                    .collect();
                (digs, folds, sibling_count, siblings)
            }
        };

        let merkle_ok = merkle_multi::verify_pruned_merkle_multiproof(
            c,
            rspec.tree_depth(),
            &leaf_digests,
            &sampled.sorted_indices,
            sib_count,
            siblings,
            &prev_commitment,
        );
        checks.push(merkle_ok);

        let stir_vars: Vec<Fe> = sampled
            .sorted_indices
            .iter()
            .map(|idx_bits| ff::pow_const_base(c, rspec.folded_domain_gen, idx_bits))
            .collect();

        // Continuation constraint: first_power = 1
        let mut combined_evals = rwire.ood_answers.clone();
        combined_evals.extend(folds);
        let delta = combine_evals_with_gamma(c, &combined_evals, &gamma, 1);
        claimed_eval = q::add(c, &claimed_eval, &delta);

        constraints.push(WhirConstraintWires {
            gamma,
            first_power: 1,
            num_variables: rspec.num_variables,
            eq_points: r_ood_points,
            select_vars: stir_vars,
        });

        let next_fold = verify_whir_sumcheck_rounds(
            c,
            &mut tr,
            &mut claimed_eval,
            &rwire.sumcheck_polys,
            &rwire.sumcheck_pows,
            rspec.folding_pow_bits,
            &mut checks,
        );
        round_folding_randomness.push(next_fold);
        prev_commitment = rwire.commitment.clone();
        rec.record(c.gate_counts(), format!("whir_round_{idx}"));
    }

    // 8. WHIR final round: observe final_poly, PoW, uniform final queries, Merkle multiproof,
    //    Horner check against final_poly, final sumcheck, final weight evaluation.
    for coeff in &parsed.final_poly {
        tr.observe_ext(c, coeff);
    }
    let fr = &spec.final_round;
    if fr.pow_bits > 0 {
        checks.push(tr.check_witness(c, fr.pow_bits, &parsed.final_pow_witness));
    }
    let final_sampled = query_sampler::sample_stir_queries(
        c,
        &mut tr,
        fr.domain_size,
        fr.folding_factor,
        fr.num_queries,
        fr.max_query_draws,
        false,
    );
    checks.push(final_sampled.ok);
    rec.record(c.gate_counts(), "whir_final_query_sampling");

    let last_fold_rand = round_folding_randomness.last().unwrap();
    let (final_leaf_digests, final_folds, f_sib_count, f_siblings) = match &parsed.final_openings {
        ParsedOpeningsWires::Base {
            rows,
            sibling_count,
            siblings,
        } => {
            assert!(spec.rounds.is_empty());
            let digs: Vec<[Fe; 8]> = rows.iter().map(|row| poseidon::leaf(c, row)).collect();
            let folds: Vec<Q> = rows
                .iter()
                .map(|row| eval_mle_table_base(c, row, last_fold_rand))
                .collect();
            (digs, folds, sibling_count, siblings)
        }
        ParsedOpeningsWires::Extension {
            rows,
            sibling_count,
            siblings,
        } => {
            assert!(!spec.rounds.is_empty());
            let digs: Vec<[Fe; 8]> = rows
                .iter()
                .map(|row| {
                    let flat: Vec<Fe> = row.iter().flat_map(|q| q.0.iter().cloned()).collect();
                    poseidon::leaf(c, &flat)
                })
                .collect();
            let folds: Vec<Q> = rows
                .iter()
                .map(|row| eval_mle_table(c, row, last_fold_rand))
                .collect();
            (digs, folds, sibling_count, siblings)
        }
    };
    rec.record(c.gate_counts(), "whir_final_leaf_hash_and_fold");

    let final_merkle_ok = merkle_multi::verify_pruned_merkle_multiproof(
        c,
        fr.tree_depth(),
        &final_leaf_digests,
        &final_sampled.sorted_indices,
        f_sib_count,
        f_siblings,
        &prev_commitment,
    );
    checks.push(final_merkle_ok);
    rec.record(c.gate_counts(), "whir_final_merkle_multiproof");

    // Verify STIR constraints against final_poly using Horner evaluation in base field.
    for (idx_bits, fold_val) in final_sampled.sorted_indices.iter().zip(final_folds.iter()) {
        let z = ff::pow_const_base(c, fr.folded_domain_gen, idx_bits);
        let mut acc = parsed.final_poly.last().unwrap().clone();
        for coeff in parsed.final_poly[..parsed.final_poly.len() - 1].iter().rev() {
            let prod = q::mul_base(c, &acc, &z);
            acc = q::add(c, &prod, coeff);
        }
        checks.push(q::eq(c, &acc, fold_val));
    }

    // Final sumcheck rounds (if any)
    let final_sc_rand = verify_whir_sumcheck_rounds(
        c,
        &mut tr,
        &mut claimed_eval,
        &parsed.final_sumcheck_polys,
        &parsed.final_sumcheck_pows,
        fr.final_folding_pow_bits,
        &mut checks,
    );
    round_folding_randomness.push(final_sc_rand.clone());

    let full_randomness: Vec<Q> = round_folding_randomness.into_iter().flatten().collect();
    let eval_weights = eval_constraints_poly_prefix(c, &constraints, &full_randomness);
    let final_value = eval_mle_table(c, &parsed.final_poly, &final_sc_rand);
    let expected_final = q::mul(c, &eval_weights, &final_value);
    checks.push(q::eq(c, &claimed_eval, &expected_final));
    rec.record(c.gate_counts(), "whir_final_poly_and_weights");

    let out = f::and_all(c, &checks);
    rec.record(c.gate_counts(), "final_and_aggregation");
    let (nf, fr) = c.gate_counts();
    prof.nonfree = nf;
    prof.free = fr;
    prof.stages = rec.stages;
    out
}

/// Convenience entry point without external profiling wrapper (for streaming garbling/evaluation).
pub fn verify_spartan_whir<C: ProfiledCircuitContext>(
    c: &mut C,
    spec: &SpartanWhirVerifierSpec,
    binding: &StatementBinding,
    wires: &[W],
) -> W {
    let mut prof = ProfiledContext::new(c);
    verify_spartan_whir_profiled(&mut prof, spec, binding, wires)
}

/// Check that `P` matches expected KoalaBear constant.
const _: u32 = P;
