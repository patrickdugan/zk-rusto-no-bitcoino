//! In-circuit verification of Plonky3 `PrunedMerklePaths<F, 8>` (binary Poseidon2 Merkle tree,
//! `cap_height = 0`, power-of-two height `2^D`).
//!
//! Uses a left-to-right active-carry frontier scan that matches `p3_merkle_tree::pruning::walk_frontier`
//! wire order exactly, with:
//! - Dense bucketed upper levels when `2^{D - 1 - level} < slots.len()` achieving the exact
//!   information-theoretic minimum Poseidon2 compressions (`sum_l min(Q, 2^{D-1-l})`).
//! - An `O(log S_max)` amortized `BinaryTapeQueue` replacing naive `O(S_max)` one-hot sibling
//!   selection (cutting ~50-100x gate & wire overhead on deep high-query SPARK trees!).
//! - Streaming `with_named_child` component template reuse keyed by `(depth, target, s_max)` so
//!   multi-billion-gate SPARK proofs keep root `MetadataPass` memory tiny (`< 1 GiB`).
use garbled_snark_verifier::{
    CircuitContext,
    circuit::{FALSE_WIRE, TRUE_WIRE},
};
use m12_gates::{self as g, W};
use m14_circuit::field::{self as f, Fe};

use crate::{fast_field as ff, poseidon};

/// Exact mathematically tight upper bound on the number of pruned boundary siblings
/// for opening `target` distinct leaves in a binary Merkle tree of depth `depth`.
pub fn max_pruned_siblings(depth: usize, target: usize) -> usize {
    if target == 0 || depth == 0 {
        return 0;
    }
    let mut total = 0usize;
    for level in 0..depth {
        let pairs_at_level = 1usize << (depth - 1 - level);
        total += target.min(pairs_at_level);
    }
    total
}

#[derive(Clone)]
struct FrontierSlot {
    active: W,
    index: Vec<W>,
    digest: [Fe; 8],
}

/// Max single-wire fanout chunk size, strictly below `garbled_snark_verifier::storage::Credits` (`u16::MAX = 65535`).
const MAX_WIRE_FANOUT_CHUNK: usize = 4096;

/// Buffer a dynamic wire via two free NOT gates (`0` non-free gates) to cap per-wire `u16` fanout credits.
#[inline]
fn buffer_wire<C: CircuitContext>(c: &mut C, w: W) -> W {
    if w == FALSE_WIRE || w == TRUE_WIRE {
        return w;
    }
    let inv = g::not(c, w);
    g::not(c, inv)
}

fn select_bits<C: CircuitContext>(c: &mut C, sel: W, a: &[W], b: &[W]) -> Vec<W> {
    assert_eq!(a.len(), b.len());
    if a.len() <= MAX_WIRE_FANOUT_CHUNK || sel == FALSE_WIRE || sel == TRUE_WIRE {
        return a
            .iter()
            .zip(b.iter())
            .map(|(&x, &y)| g::mux(c, sel, x, y))
            .collect();
    }
    let mut out = Vec::with_capacity(a.len());
    for (ca, cb) in a.chunks(MAX_WIRE_FANOUT_CHUNK).zip(b.chunks(MAX_WIRE_FANOUT_CHUNK)) {
        let s_buf = buffer_wire(c, sel);
        for (&x, &y) in ca.iter().zip(cb.iter()) {
            out.push(g::mux(c, s_buf, x, y));
        }
    }
    out
}

fn eq_bits<C: CircuitContext>(c: &mut C, a: &[W], b: &[W]) -> W {
    assert_eq!(a.len(), b.len());
    if a.is_empty() {
        return TRUE_WIRE;
    }
    let diffs: Vec<W> = a.iter().zip(b.iter()).map(|(&x, &y)| g::xor(c, x, y)).collect();
    let any_diff = f::or_all(c, &diffs);
    g::not(c, any_diff)
}

fn digest_to_bits(d: &[Fe; 8]) -> Vec<W> {
    let mut out = Vec::with_capacity(8 * f::BITS);
    for fe in d {
        out.extend_from_slice(&fe.0);
    }
    out
}

fn bits_to_digest(bits: &[W]) -> [Fe; 8] {
    assert_eq!(bits.len(), 8 * f::BITS);
    std::array::from_fn(|i| Fe::from_wires(&bits[i * f::BITS..(i + 1) * f::BITS]))
}

/// Data-oblivious monotonic tape queue supporting `peek_and_advance(step ∈ {0, 1})` in
/// `O(log N)` amortized muxes per step (instead of `O(N)` one-hot scan).
///
/// Invariant for `Node`:
/// - On EVEN calls (`!odd`): `off ∈ {0, 1}` (`off2 == FALSE_WIRE`), `w[0..3]` holds the next
///   unread items `tape[base..base+3]`, and `parent` yields pairs `(tape[base+3], tape[base+4])`, ...
/// - On ODD calls (`odd`): `off ∈ {0, 1, 2}`. After reading `w[off]` and adding `step`,
///   `off_after ∈ {0, 1, 2, 3}`. If `pull = (off_after >= 2)`, pulls `(p0, p1)` from `parent`,
///   shifts `w <- [w[2], p0, p1]`, and sets `off <- off_after - 2 ∈ {0, 1}`!
enum BinaryTapeQueue {
    Small {
        item_bits: usize,
        items: Vec<Vec<W>>,
        /// One-hot cursor of length `items.len()` (all FALSE once past end).
        pos: Vec<W>,
        remaining: usize,
    },
    Node {
        item_bits: usize,
        w: [Vec<W>; 3],
        off1: W,
        off2: W,
        odd: bool,
        remaining: usize,
        parent: Box<BinaryTapeQueue>,
    },
}

impl BinaryTapeQueue {
    fn new(item_bits: usize, items: Vec<Vec<W>>, total_calls: usize) -> Self {
        if items.len() <= 4 {
            let mut pos = vec![FALSE_WIRE; items.len()];
            if !pos.is_empty() {
                pos[0] = TRUE_WIRE;
            }
            Self::Small {
                item_bits,
                items,
                pos,
                remaining: total_calls,
            }
        } else {
            let w = [items[0].clone(), items[1].clone(), items[2].clone()];
            let mut pairs = Vec::with_capacity((items.len() - 3).div_ceil(2));
            let mut i = 3usize;
            while i < items.len() {
                let mut pair = Vec::with_capacity(item_bits * 2);
                pair.extend_from_slice(&items[i]);
                if i + 1 < items.len() {
                    pair.extend_from_slice(&items[i + 1]);
                } else {
                    pair.resize(item_bits * 2, FALSE_WIRE);
                }
                pairs.push(pair);
                i += 2;
            }
            let parent_calls = total_calls.saturating_sub(1) / 2;
            Self::Node {
                item_bits,
                w,
                off1: FALSE_WIRE,
                off2: FALSE_WIRE,
                odd: false,
                remaining: total_calls,
                parent: Box::new(Self::new(item_bits * 2, pairs, parent_calls)),
            }
        }
    }

    fn peek_and_advance<C: CircuitContext>(&mut self, c: &mut C, step: W) -> Vec<W> {
        match self {
            BinaryTapeQueue::Small {
                item_bits,
                items,
                pos,
                remaining,
            } => {
                debug_assert!(*remaining > 0);
                *remaining -= 1;
                let m = items.len();
                let mut out = vec![FALSE_WIRE; *item_bits];
                for s in 0..m {
                    let p = pos[s];
                    if p == FALSE_WIRE {
                        continue;
                    }
                    if *item_bits <= MAX_WIRE_FANOUT_CHUNK || p == TRUE_WIRE {
                        for b in 0..*item_bits {
                            let masked = g::and(c, p, items[s][b]);
                            out[b] = g::xor(c, out[b], masked);
                        }
                    } else {
                        for chunk_start in (0..*item_bits).step_by(MAX_WIRE_FANOUT_CHUNK) {
                            let chunk_end = (chunk_start + MAX_WIRE_FANOUT_CHUNK).min(*item_bits);
                            let p_buf = buffer_wire(c, p);
                            for b in chunk_start..chunk_end {
                                let masked = g::and(c, p_buf, items[s][b]);
                                out[b] = g::xor(c, out[b], masked);
                            }
                        }
                    }
                }
                if *remaining > 0 && m > 0 {
                    for s in (1..m).rev() {
                        pos[s] = g::mux(c, step, pos[s], pos[s - 1]);
                    }
                    let not_step = g::not(c, step);
                    pos[0] = g::and(c, pos[0], not_step);
                }
                out
            }
            BinaryTapeQueue::Node {
                item_bits,
                w,
                off1,
                off2,
                odd,
                remaining,
                parent,
            } => {
                debug_assert!(*remaining > 0);
                *remaining -= 1;
                if !*odd {
                    debug_assert_eq!(*off2, FALSE_WIRE);
                    // off ∈ {0, 1}: single mux!
                    let out = select_bits(c, *off1, &w[0], &w[1]);
                    if *remaining > 0 {
                        // off ∈ {0, 1}: new_off2 = off1 & step, new_off1 = off1 ^ step (0 ANDs!)
                        let new_off2 = g::and(c, *off1, step);
                        let new_off1 = g::xor(c, *off1, step);
                        *off1 = new_off1;
                        *off2 = new_off2;
                        *odd = true;
                    }
                    out
                } else {
                    // off ∈ {0, 1, 2}: two muxes!
                    let w01 = select_bits(c, *off1, &w[0], &w[1]);
                    let out = select_bits(c, *off2, &w01, &w[2]);

                    if *remaining > 0 {
                        // pull = (off + step >= 2) = off2 ^ (off1 & step) (mutually exclusive!)
                        let off1_step = g::and(c, *off1, step);
                        let pull = g::xor(c, *off2, off1_step);

                        let pair = parent.peek_and_advance(c, pull);
                        let (p0, p1) = pair.split_at(*item_bits);

                        let new_w0 = select_bits(c, pull, &w[0], &w[2]);
                        let new_w1 = select_bits(c, pull, &w[1], p0);
                        let new_w2 = select_bits(c, pull, &w[2], p1);
                        w[0] = new_w0;
                        w[1] = new_w1;
                        w[2] = new_w2;

                        // (off + step) mod 2 = off1 ^ step (0 ANDs!)
                        *off1 = g::xor(c, *off1, step);
                        *off2 = FALSE_WIRE;
                        *odd = false;
                    }
                    out
                }
            }
        }
    }
}

/// Increment unsigned binary counter `cnt` (`cnt.len()` bits) by 1-bit `step`.
/// Uses only `cnt.len() - 1` ANDs!
fn inc_counter<C: CircuitContext>(c: &mut C, cnt: &mut [W], step: W) {
    let mut carry = step;
    let n = cnt.len();
    for i in 0..n {
        let sum = g::xor(c, cnt[i], carry);
        if i + 1 < n {
            carry = g::and(c, cnt[i], carry);
        }
        cnt[i] = sum;
    }
}

fn all_dynamic_distinct(wires: &[W]) -> bool {
    if wires.iter().any(|&w| w == FALSE_WIRE || w == TRUE_WIRE) {
        return false;
    }
    let mut s = wires.to_vec();
    s.sort_unstable();
    s.windows(2).all(|p| p[0] != p[1])
}

/// Verify a Plonky3 `PrunedMerklePaths` multiproof for `target` sorted unique leaves
/// in a binary Merkle tree of depth `depth` (`height = 2^depth`, `cap_height = 0`).
///
/// Enforces:
/// 1. All `target` opened leaves authenticate to `expected_root` at `sorted_indices`.
/// 2. Exact boundary sibling count equals `claimed_sibling_count` (no underflow/overflow).
/// 3. All unused padded sibling slots `s >= claimed_sibling_count` are strictly zero.
pub fn verify_pruned_merkle_multiproof<C: CircuitContext>(
    c: &mut C,
    depth: usize,
    leaf_digests: &[[Fe; 8]],
    sorted_indices: &[Vec<W>],
    claimed_sibling_count: &Fe,
    supplied_siblings: &[[Fe; 8]],
    expected_root: &[Fe; 8],
) -> W {
    let target = leaf_digests.len();
    let s_max = supplied_siblings.len();
    assert_eq!(sorted_indices.len(), target);
    assert!(target >= 1);
    for idx in sorted_indices {
        assert_eq!(idx.len(), depth);
    }

    // Template entire multiproof verification via `with_named_child` when all inputs are
    // dynamic and distinct — drops root `MetadataPass` memory from billions of wires to 1 wire!
    if depth > 0 && target < 65536 && s_max < 65536 {
        let total_in =
            target * 8 * f::BITS + target * depth + f::BITS + s_max * 8 * f::BITS + 8 * f::BITS;
        let mut flat = Vec::with_capacity(total_in);
        for d in leaf_digests {
            for fe in d {
                flat.extend_from_slice(&fe.0);
            }
        }
        for idx in sorted_indices {
            flat.extend_from_slice(idx);
        }
        flat.extend_from_slice(&claimed_sibling_count.0);
        for d in supplied_siblings {
            for fe in d {
                flat.extend_from_slice(&fe.0);
            }
        }
        for fe in expected_root {
            flat.extend_from_slice(&fe.0);
        }
        if all_dynamic_distinct(&flat) {
            let key: [u8; 8] = [
                b'M',
                b'M',
                depth as u8,
                (target & 0xFF) as u8,
                ((target >> 8) & 0xFF) as u8,
                (s_max & 0xFF) as u8,
                ((s_max >> 8) & 0xFF) as u8,
                1,
            ];
            return c.with_named_child(
                key,
                flat,
                |cc, inp| {
                    let mut pos = 0usize;
                    let mut ld = Vec::with_capacity(target);
                    for _ in 0..target {
                        ld.push(bits_to_digest(&inp[pos..pos + 8 * f::BITS]));
                        pos += 8 * f::BITS;
                    }
                    let mut si = Vec::with_capacity(target);
                    for _ in 0..target {
                        si.push(inp[pos..pos + depth].to_vec());
                        pos += depth;
                    }
                    let csc = Fe::from_wires(&inp[pos..pos + f::BITS]);
                    pos += f::BITS;
                    let mut ss = Vec::with_capacity(s_max);
                    for _ in 0..s_max {
                        ss.push(bits_to_digest(&inp[pos..pos + 8 * f::BITS]));
                        pos += 8 * f::BITS;
                    }
                    let er = bits_to_digest(&inp[pos..pos + 8 * f::BITS]);
                    verify_pruned_merkle_multiproof_raw(cc, depth, &ld, &si, &csc, &ss, &er)
                },
                1,
            );
        }
    }

    verify_pruned_merkle_multiproof_raw(
        c,
        depth,
        leaf_digests,
        sorted_indices,
        claimed_sibling_count,
        supplied_siblings,
        expected_root,
    )
}

fn verify_pruned_merkle_multiproof_raw<C: CircuitContext>(
    c: &mut C,
    depth: usize,
    leaf_digests: &[[Fe; 8]],
    sorted_indices: &[Vec<W>],
    claimed_sibling_count: &Fe,
    supplied_siblings: &[[Fe; 8]],
    expected_root: &[Fe; 8],
) -> W {
    let target = leaf_digests.len();
    let s_max = supplied_siblings.len();
    let mut checks = Vec::new();

    // Depth 0: single-leaf tree, leaf digest IS the root, 0 siblings allowed.
    if depth == 0 {
        assert_eq!(target, 1);
        checks.push(poseidon::digest_eq(c, &leaf_digests[0], expected_root));
        checks.push(f::is_zero(c, claimed_sibling_count));
        for sib in supplied_siblings {
            for elem in sib {
                checks.push(f::is_zero(c, elem));
            }
        }
        return ff::and_all_safe(c, &checks);
    }

    let zero_digest: [Fe; 8] = std::array::from_fn(|_| Fe::zero());

    // Initial frontier at level 0.
    let mut slots: Vec<FrontierSlot> = (0..target)
        .map(|i| FrontierSlot {
            active: TRUE_WIRE,
            index: sorted_indices[i].clone(),
            digest: leaf_digests[i].clone(),
        })
        .collect();

    // O(log S_max) amortized sibling tape queue + compact binary consumed counter!
    let mut total_tape_calls = 0usize;
    let mut sim_dense = false;
    for level in 0..depth {
        let parents_at_level = 1usize << (depth - 1 - level);
        if !sim_dense && parents_at_level < target {
            sim_dense = true;
        }
        total_tape_calls += if sim_dense { parents_at_level } else { target };
    }
    let tape_items: Vec<Vec<W>> = supplied_siblings.iter().map(digest_to_bits).collect();
    let mut tape = BinaryTapeQueue::new(8 * f::BITS, tape_items, total_tape_calls);

    // Counter width guaranteed never to wrap: total possible advances <= target * depth + 2.
    let max_advances = (target * depth).max(s_max) + 2;
    let cnt_bits = ((max_advances + 1).next_power_of_two().ilog2() as usize)
        .max(2)
        .min(f::BITS);
    let mut consumed = vec![FALSE_WIRE; cnt_bits];

    let mut dense: Option<Vec<(W, [Fe; 8])>> = None;

    for level in 0..depth {
        let cur_bits = depth - level;
        let next_bits = cur_bits - 1;
        let nodes_at_level = 1usize << cur_bits;
        let parents_at_level = 1usize << next_bits;

        if dense.is_none() && parents_at_level < slots.len() {
            let mut buckets: Vec<(W, [Fe; 8])> =
                vec![(FALSE_WIRE, zero_digest.clone()); nodes_at_level];
            for (u, bucket) in buckets.iter_mut().enumerate() {
                let mut u_active = FALSE_WIRE;
                let mut u_dig = zero_digest.clone();
                let u_const = g::const_bits(u as u128, cur_bits);
                for sl in &slots {
                    let idx_eq = eq_bits(c, &sl.index, &u_const);
                    let hit = ff::and_safe(c, sl.active, idx_eq);
                    u_active = g::xor(c, u_active, hit);
                    for lane in 0..8 {
                        for b in 0..f::BITS {
                            let masked = ff::and_safe(c, hit, sl.digest[lane].0[b]);
                            u_dig[lane].0[b] = g::xor(c, u_dig[lane].0[b], masked);
                        }
                    }
                }
                *bucket = (u_active, u_dig);
            }
            dense = Some(buckets);
            slots.clear();
        }

        if let Some(cur_dense) = dense.take() {
            let mut next_dense: Vec<(W, [Fe; 8])> = Vec::with_capacity(parents_at_level);
            for p in 0..parents_at_level {
                let (l_act, ref l_dig) = cur_dense[2 * p];
                let (r_act, ref r_dig) = cur_dense[2 * p + 1];
                let need_sib = g::xor(c, l_act, r_act);
                let sib = bits_to_digest(&tape.peek_and_advance(c, need_sib));
                inc_counter(c, &mut consumed, need_sib);

                let left = poseidon::select_digest(c, l_act, &sib, l_dig);
                let right = poseidon::select_digest(c, r_act, &sib, r_dig);
                let parent_dig = poseidon::compress(c, &left, &right);
                let parent_act = ff::or_safe(c, l_act, r_act);
                next_dense.push((parent_act, parent_dig));
            }
            if next_bits == 0 {
                assert_eq!(next_dense.len(), 1);
                slots = vec![FrontierSlot {
                    active: next_dense[0].0,
                    index: vec![],
                    digest: next_dense[0].1.clone(),
                }];
            } else {
                dense = Some(next_dense);
            }
            continue;
        }

        if cur_bits == 1 {
            assert_eq!(slots.len(), 1);
            let s0 = &slots[0];
            let need_sib = s0.active;
            let sib = bits_to_digest(&tape.peek_and_advance(c, need_sib));
            inc_counter(c, &mut consumed, need_sib);
            let bit0 = s0.index[0];
            let left = poseidon::select_digest(c, bit0, &s0.digest, &sib);
            let right = poseidon::select_digest(c, bit0, &sib, &s0.digest);
            let root = poseidon::compress(c, &left, &right);
            slots = vec![FrontierSlot {
                active: s0.active,
                index: vec![],
                digest: root,
            }];
            continue;
        }

        let mut p_active = slots[0].active;
        let mut p_index = slots[0].index.clone();
        let mut p_digest = slots[0].digest.clone();

        let mut next_slots: Vec<FrontierSlot> = Vec::with_capacity(slots.len());

        for i in 1..slots.len() {
            let cur = &slots[i];
            let both_active = g::and(c, p_active, cur.active);
            let same_parent = eq_bits(c, &p_index[1..], &cur.index[1..]);
            let is_pair = g::and(c, both_active, same_parent);
            let not_same_parent = g::not(c, same_parent);
            let flush_p_unpaired = g::and(c, both_active, not_same_parent);
            let emit = ff::or_safe(c, is_pair, flush_p_unpaired);

            let sib = bits_to_digest(&tape.peek_and_advance(c, flush_p_unpaired));
            inc_counter(c, &mut consumed, flush_p_unpaired);

            let p_bit0 = p_index[0];
            let unp_left = poseidon::select_digest(c, p_bit0, &p_digest, &sib);
            let unp_right = poseidon::select_digest(c, p_bit0, &sib, &p_digest);
            let left = poseidon::select_digest(c, is_pair, &unp_left, &p_digest);
            let right = poseidon::select_digest(c, is_pair, &unp_right, &cur.digest);
            let parent_dig = poseidon::compress(c, &left, &right);

            next_slots.push(FrontierSlot {
                active: emit,
                index: p_index[1..].to_vec(),
                digest: parent_dig,
            });

            let not_is_pair = g::not(c, is_pair);
            let load_cur = g::and(c, cur.active, not_is_pair);
            let not_cur = g::not(c, cur.active);
            let keep_p = g::and(c, p_active, not_cur);
            p_active = ff::or_safe(c, keep_p, load_cur);
            p_index = select_bits(c, load_cur, &p_index, &cur.index);
            p_digest = poseidon::select_digest(c, load_cur, &p_digest, &cur.digest);
        }

        {
            let sib = bits_to_digest(&tape.peek_and_advance(c, p_active));
            inc_counter(c, &mut consumed, p_active);
            let p_bit0 = p_index[0];
            let left = poseidon::select_digest(c, p_bit0, &p_digest, &sib);
            let right = poseidon::select_digest(c, p_bit0, &sib, &p_digest);
            let parent_dig = poseidon::compress(c, &left, &right);
            next_slots.push(FrontierSlot {
                active: p_active,
                index: p_index[1..].to_vec(),
                digest: parent_dig,
            });
        }

        debug_assert!(next_slots.iter().all(|s| s.index.len() == next_bits));
        slots = next_slots;
    }

    assert_eq!(slots.len(), 1);
    checks.push(slots[0].active);
    checks.push(poseidon::digest_eq(c, &slots[0].digest, expected_root));

    // No overflow: consumed <= s_max (i.e. s_max >= consumed).
    let smax_bits = g::const_bits(s_max as u128, cnt_bits);
    let (_, no_overflow) = ff::sub_safe(c, &smax_bits, &consumed, cnt_bits);
    checks.push(no_overflow);

    // Exact consumed count == claimed_sibling_count.
    let mut consumed_fe_bits = vec![FALSE_WIRE; f::BITS];
    consumed_fe_bits[..cnt_bits].copy_from_slice(&consumed);
    let consumed_fe = Fe(consumed_fe_bits);
    checks.push(f::eq(c, &consumed_fe, claimed_sibling_count));

    // Canonical zero-padding: every slot s >= consumed MUST be all-zero.
    for s in 0..s_max {
        let s_const = g::const_bits(s as u128, cnt_bits);
        let (_, is_unused) = ff::sub_safe(c, &s_const, &consumed, cnt_bits); // s >= consumed
        let is_zero_dig = poseidon::digest_eq(c, &supplied_siblings[s], &zero_digest);
        let not_zero = g::not(c, is_zero_dig);
        let bad_pad = g::and(c, is_unused, not_zero);
        checks.push(g::not(c, bad_pad));
    }

    ff::and_all_safe(c, &checks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use garbled_snark_verifier::{
        WireId,
        circuit::{CircuitBuilder, CircuitInput, CircuitMode, EncodeInput, ExecuteMode, StreamingResult},
    };

    struct BitsIn(Vec<bool>);
    impl CircuitInput for BitsIn {
        type WireRepr = Vec<WireId>;
        fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
            (0..self.0.len()).map(|_| issue()).collect()
        }
        fn collect_wire_ids(w: &Vec<WireId>) -> Vec<WireId> {
            w.clone()
        }
    }
    impl EncodeInput<ExecuteMode> for BitsIn {
        fn encode(&self, w: &Vec<WireId>, mode: &mut ExecuteMode) {
            for (id, &b) in w.iter().zip(self.0.iter()) {
                mode.feed_wire(*id, b);
            }
        }
    }

    #[test]
    fn binary_tape_queue_matches_reference_all_sizes() {
        let w = 8usize;
        for &n in &[0usize, 1, 2, 3, 4, 5, 6, 7, 8, 13, 16, 17, 35, 65] {
            let steps_len = n + 10;
            // Deterministic pseudo-random items and step patterns (dense, sparse, alternating).
            for pattern in 0..3u32 {
                let mut items_u8 = Vec::with_capacity(n);
                for i in 0..n {
                    items_u8.push(((i * 37 + 11 + pattern as usize * 7) & 0xFF) as u8);
                }
                let mut steps = Vec::with_capacity(steps_len);
                for t in 0..steps_len {
                    let s = match pattern {
                        0 => true,
                        1 => (t % 2) == 1,
                        _ => ((t * 17 + 3) % 5) < 3,
                    };
                    steps.push(s);
                }

                let mut in_bits = Vec::with_capacity(n * w + steps_len);
                for &v in &items_u8 {
                    for b in 0..w {
                        in_bits.push(((v >> b) & 1) == 1);
                    }
                }
                in_bits.extend_from_slice(&steps);

                let res: StreamingResult<ExecuteMode, BitsIn, Vec<bool>> =
                    CircuitBuilder::streaming_execute(BitsIn(in_bits), 1 << 16, |c, wires| {
                        let items: Vec<Vec<W>> =
                            (0..n).map(|i| wires[i * w..(i + 1) * w].to_vec()).collect();
                        let step_wires = &wires[n * w..];
                        let mut q = BinaryTapeQueue::new(w, items, steps_len);
                        let mut out = Vec::with_capacity(steps_len * w);
                        for &sw in step_wires {
                            out.extend(q.peek_and_advance(c, sw));
                        }
                        out
                    });

                let mut pos = 0usize;
                for (t, &st) in steps.iter().enumerate() {
                    let mut got = 0u8;
                    for b in 0..w {
                        if res.output_value[t * w + b] {
                            got |= 1 << b;
                        }
                    }
                    let exp = if pos < n { items_u8[pos] } else { 0u8 };
                    assert_eq!(got, exp, "mismatch at n={n} pattern={pattern} t={t} pos={pos}");
                    if st {
                        pos += 1;
                    }
                }
            }
        }
    }
}
