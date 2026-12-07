//! Uniform STIR query sampling with exact rejection threshold, bounded resampling,
//! duplicate rejection, fail-closed completeness accounting, and Batcher sorting network.
use garbled_snark_verifier::{
    CircuitContext,
    circuit::{FALSE_WIRE, TRUE_WIRE},
};
use m12_gates::{self as g, W};
use m14_circuit::field::{self as f, Fe, P};

use crate::{
    poseidon::{self, Challenger, MAX_SINGLE_SAMPLE_BITS},
    quintic::Q,
};

/// Result of in-circuit `get_challenge_stir_queries` (optionally followed by
/// the intermediate-round `sample_algebra_element` batching challenge `gamma`).
pub struct SampledStirQueries {
    /// Strictly ascending, pairwise distinct `k`-bit query indices (little-endian bits).
    pub sorted_indices: Vec<Vec<W>>,
    /// If `sample_next_ext` was true, the exact quintic element drawn immediately after queries.
    pub next_ext: Option<Q>,
    /// TRUE iff all `target` distinct in-range indices were collected within `max_draws`.
    /// Must be ANDed into the verifier's accept wire (fail-closed).
    pub ok: W,
}

/// Exact upper bound on completeness failure probability when collecting `target` distinct
/// indices in `[0, 2^k)` within `max_draws` raw draws (including field rejection `1/P`).
pub fn completeness_failure_bound(folded_domain_size: usize, target: usize, max_draws: usize) -> f64 {
    if target == 0 {
        return 0.0;
    }
    if max_draws < target {
        return 1.0;
    }
    // Dynamic programming over exact coupon-collector + field-rejection Markov chain:
    // At state `s` (0 <= s < target), each draw succeeds with prob
    // p_s = ((P - 1) / P) * ((folded_domain_size - s) / folded_domain_size).
    let p_field = (P as f64 - 1.0) / (P as f64);
    let mut dp = vec![0.0f64; target + 1];
    dp[0] = 1.0;
    for _ in 0..max_draws {
        let mut next = vec![0.0f64; target + 1];
        next[target] = dp[target];
        for s in 0..target {
            if dp[s] == 0.0 {
                continue;
            }
            let p_succ = p_field * ((folded_domain_size - s) as f64 / folded_domain_size as f64);
            next[s + 1] += dp[s] * p_succ;
            next[s] += dp[s] * (1.0 - p_succ);
        }
        dp = next;
    }
    (1.0 - dp[target]).max(0.0)
}

/// Recommended `max_draws` so completeness failure probability is below `1e-10` (or cap).
pub fn recommended_max_draws(folded_domain_size: usize, num_queries: usize) -> usize {
    let target = num_queries.min(folded_domain_size);
    if target == 0 {
        return 0;
    }
    let mut b = target;
    let cap = target + 128;
    while b < cap && completeness_failure_bound(folded_domain_size, target, b) > 1e-10 {
        b += 1;
    }
    b
}

/// Compare two `k`-bit little-endian wire vectors for equality.
fn eq_bits<C: CircuitContext>(c: &mut C, a: &[W], b: &[W]) -> W {
    assert_eq!(a.len(), b.len());
    let diffs: Vec<W> = a.iter().zip(b.iter()).map(|(&x, &y)| g::xor(c, x, y)).collect();
    let any_diff = f::or_all(c, &diffs);
    g::not(c, any_diff)
}

/// Compare-swap two `k`-bit little-endian unsigned integers in place so `a <= b`.
/// Uses `k` ANDs for comparator + `k` ANDs for simultaneous min/max = `2k` ANDs total.
pub fn compare_swap_bits<C: CircuitContext>(c: &mut C, a: &mut [W], b: &mut [W]) {
    let k = a.len();
    assert_eq!(b.len(), k);
    let (_, a_ge_b) = g::sub(c, a, b, k);
    for i in 0..k {
        let diff = g::xor(c, a[i], b[i]);
        let swap = g::and(c, a_ge_b, diff);
        a[i] = g::xor(c, a[i], swap);
        b[i] = g::xor(c, b[i], swap);
    }
}

/// Batcher odd-even mergesort network (works for any length `n`, not just powers of two).
pub fn sort_bits_ascending<C: CircuitContext>(c: &mut C, items: &mut [Vec<W>]) {
    let n = items.len();
    if n <= 1 {
        return;
    }
    let m = n.next_power_of_two();
    let mut p = 1usize;
    while p < m {
        let mut k = p;
        while k >= 1 {
            let mut j = k % p;
            while j + k < m {
                let limit = k.min(m - j - k);
                for i in 0..limit {
                    let lo = i + j;
                    let hi = i + j + k;
                    if (lo / (p * 2)) == (hi / (p * 2)) && hi < n {
                        let (left, right) = items.split_at_mut(hi);
                        compare_swap_bits(c, &mut left[lo], &mut right[0]);
                    }
                }
                j += 2 * k;
            }
            k >>= 1;
        }
        p <<= 1;
    }
}

/// Select one `Fe` from `candidates` using one-hot selector wires `sel` (at most one TRUE).
/// When `sel` is guaranteed one-hot (or all-zero), XOR of `(sel[i] & cand[i])` is exact and
/// uses `31 * sel.len()` AND gates.
fn select_fe_one_hot<C: CircuitContext>(c: &mut C, sel: &[W], candidates: &[Fe]) -> Fe {
    assert_eq!(sel.len(), candidates.len());
    let mut acc = vec![FALSE_WIRE; f::BITS];
    for (&s, cand) in sel.iter().zip(candidates.iter()) {
        if s == FALSE_WIRE {
            continue;
        }
        for bit in 0..f::BITS {
            let masked = g::and(c, s, cand.0[bit]);
            acc[bit] = g::xor(c, acc[bit], masked);
        }
    }
    Fe(acc)
}

/// Exact in-circuit implementation of Plonky3's `get_challenge_stir_queries` for KoalaBear
/// (`domain_size_bits <= 24`, so every draw has exact threshold `SAMPLING_BITS_M[k] = P - 1`).
///
/// Precondition: the immediately following challenger operation (after optional `next_ext`)
/// MUST be `observe(...)` (which clears `output_buffer`) or end-of-transcript. This holds in
/// every intermediate and final WHIR round (`verify_rounds` / `verify_final_sumcheck_rounds`).
pub fn sample_stir_queries<C: CircuitContext>(
    c: &mut C,
    challenger: &mut Challenger,
    domain_size: usize,
    folding_factor: usize,
    num_queries: usize,
    max_draws: usize,
    sample_next_ext: bool,
) -> SampledStirQueries {
    let folded_domain_size = domain_size >> folding_factor;
    assert!(folded_domain_size.is_power_of_two());
    let k = folded_domain_size.ilog2() as usize;
    assert!(
        k <= MAX_SINGLE_SAMPLE_BITS,
        "folded_domain_size bits {k} exceeds KoalaBear MAX_SINGLE_SAMPLE_BITS={MAX_SINGLE_SAMPLE_BITS}"
    );
    let target = num_queries.min(folded_domain_size);
    assert!(max_draws >= target);

    // Special case: k == 0 means folded_domain_size == 1, target == 1, index is [0] with 0 draws.
    // Plonky3's sample_uniform_bits(0) returns Ok(0) immediately without calling sample()!
    if k == 0 {
        let next_ext = if sample_next_ext {
            Some(challenger.sample_ext(c))
        } else {
            None
        };
        return SampledStirQueries {
            sorted_indices: vec![vec![]],
            next_ext,
            ok: TRUE_WIRE,
        };
    }

    // Ensure output buffer is populated before generating the raw draw stream.
    if !challenger.input.is_empty() || challenger.output.is_empty() {
        challenger.duplex(c);
    }

    let extra_ext_draws = if sample_next_ext { 5 } else { 0 };
    let total_draws = max_draws + extra_ext_draws;

    // Pre-generate `total_draws` raw field samples and snapshot sponge state after each permute.
    let mut block_states: Vec<[Fe; 16]> = vec![challenger.state.clone()];
    let mut draws: Vec<Fe> = Vec::with_capacity(total_draws);
    // state_block_after_d[d] = index into block_states after consuming exactly `d` draws (d >= 1).
    let mut state_block_after_d: Vec<usize> = vec![0; total_draws + 1];

    let mut cur_block = 0usize;
    for d in 1..=total_draws {
        if challenger.output.is_empty() {
            challenger.duplex(c);
            block_states.push(challenger.state.clone());
            cur_block += 1;
        }
        draws.push(challenger.output.pop().unwrap());
        state_block_after_d[d] = cur_block;
    }

    let threshold = poseidon::sampling_bits_threshold(k);

    // Bounded resampling + duplicate skipping loop over raw draws 0..max_draws.
    let mut queries: Vec<Vec<W>> = vec![vec![FALSE_WIRE; k]; target];
    let mut filled: Vec<W> = vec![FALSE_WIRE; target];
    let mut stopped_at: Vec<W> = vec![FALSE_WIRE; max_draws];

    for t in 0..max_draws {
        let in_range = poseidon::lt_const(c, &draws[t], threshold);
        let q_t = &draws[t].0[..k];

        // Check duplicate against all slots that could possibly be filled so far (slots 0..min(t, target)).
        let active_slots = t.min(target);
        let mut dup_terms = Vec::with_capacity(active_slots);
        for j in 0..active_slots {
            let eq_j = eq_bits(c, &queries[j], q_t);
            dup_terms.push(g::and(c, filled[j], eq_j));
        }
        let is_dup = f::or_all(c, &dup_terms);
        let not_dup = g::not(c, is_dup);
        let not_done = g::not(c, filled[target - 1]);
        let valid_draw = g::and(c, in_range, not_dup);
        let accept_draw = g::and(c, not_done, valid_draw);

        // Write `q_t` into the first unfilled slot `j` (only j <= t can become filled at step t).
        let max_j = t.min(target - 1);
        // Compute write_slot[j] BEFORE mutating `filled`!
        let mut write_slot = vec![FALSE_WIRE; max_j + 1];
        for j in 0..=max_j {
            let prev_filled = if j == 0 { TRUE_WIRE } else { filled[j - 1] };
            let not_cur = g::not(c, filled[j]);
            let is_first_empty = g::and(c, prev_filled, not_cur);
            write_slot[j] = g::and(c, accept_draw, is_first_empty);
        }

        for j in 0..=max_j {
            let wj = write_slot[j];
            if wj != FALSE_WIRE {
                for bit in 0..k {
                    queries[j][bit] = g::mux(c, wj, queries[j][bit], q_t[bit]);
                }
                filled[j] = g::xor(c, filled[j], wj);
            }
        }

        if t + 1 >= target {
            stopped_at[t] = write_slot[target - 1];
        }
    }

    let ok = filled[target - 1];

    // Extract `next_ext` (if requested) from draws[t + 1 .. t + 6] using one-hot `stopped_at`.
    let next_ext = if sample_next_ext {
        let valid_ts: Vec<usize> = (target - 1..max_draws).collect();
        let sel: Vec<W> = valid_ts.iter().map(|&t| stopped_at[t]).collect();
        let coords: [Fe; 5] = std::array::from_fn(|coord| {
            let cands: Vec<Fe> = valid_ts
                .iter()
                .map(|&t| draws[t + 1 + coord].clone())
                .collect();
            select_fe_one_hot(c, &sel, &cands)
        });
        Some(Q(coords))
    } else {
        None
    };

    // Restore exact challenger sponge_state for the draw count D = (t + 1) + extra_ext_draws.
    // Aggregate one-hot `stopped_at[t]` by block index (free XOR since stopped_at is one-hot!).
    let num_blocks = block_states.len();
    let mut block_sel = vec![FALSE_WIRE; num_blocks];
    for t in (target - 1)..max_draws {
        let b = state_block_after_d[t + 1 + extra_ext_draws];
        block_sel[b] = g::xor(c, block_sel[b], stopped_at[t]);
    }
    for lane in 0..16 {
        let cands: Vec<Fe> = block_states.iter().map(|st| st[lane].clone()).collect();
        challenger.state[lane] = select_fe_one_hot(c, &block_sel, &cands);
    }
    challenger.input.clear();
    challenger.output.clear();

    // Sort the `target` distinct indices ascending.
    sort_bits_ascending(c, &mut queries);

    SampledStirQueries {
        sorted_indices: queries,
        next_ext,
        ok,
    }
}
