//! WHIR profile: canonical Poseidon2 over KoalaBear (widths 16 and 24),
//! heavily optimized in Phase 3 while preserving bit-for-bit equality with Plonky3
//! and exact ExecuteMode == GarbleMode ciphertext parity.
//!
//! Phase 3 optimizations inside `permute`:
//! 1. Semi-canonical `[0, 2^31)` internal state across all 28 (w16) / 30 (w24) rounds;
//!    canonicalization to `[0, P)` happens once at the end of `permute`.
//! 2. `cube_u31`: dedicated Karatsuba+Dadda 31-bit squarer + Karatsuba+Dadda multiplier +
//!    Solinas `reduce62_to_u31` (skipping canonical `< P` checks inside every S-box).
//! 3. External linear layer fused with next round constant: Plonky3's `apply_mat4`
//!    (unreduced `< 7*2^31`) + unreduced 4-lane cross-block sums + next `rc` -> ONE
//!    `reduce_small_to_u31` per lane!
//! 4. Internal linear layer: Dadda-compressed unreduced state sum + ONE `reduce_small_to_u31`,
//!    exact zero-reduction `div_pow2_u31` for every inverse power of 2 in `DIAG_16`/`DIAG_24`,
//!    `127 * x = (x << 7) - x` for `±1/2^24`, and `sub_u31_to_u31(sum, |diag[i]|*s[i])`
//!    for every negative diagonal entry!
use garbled_snark_verifier::{
    CircuitContext,
    circuit::{FALSE_WIRE, TRUE_WIRE},
};
use m12_gates::{self as g, W};
use m14_circuit::field::{self as f, BITS, Fe, P, addp, mulp};

use crate::{constants::*, fast_field as ff, quintic::Q};

/// KoalaBearParameters::MAX_SINGLE_SAMPLE_BITS = 24.
pub const MAX_SINGLE_SAMPLE_BITS: usize = 24;

/// KoalaBearParameters::SAMPLING_BITS_M[bits] = P & !((1 << bits) - 1) for bits > 0.
pub const fn sampling_bits_threshold(bits: usize) -> u32 {
    if bits == 0 {
        P
    } else {
        let mask = !((1u64 << bits) - 1);
        ((P as u64) & mask) as u32
    }
}

/// Unreduced `apply_mat4` on 4 semi-canonical 31-bit lanes `[x0, x1, x2, x3]`,
/// returning 4 unreduced 34-bit integers (`< 7 * 2^31`).
///
/// Exact matrix `[[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]`:
///   t01 = x0 + x1         (32 bits)
///   t23 = x2 + x3         (32 bits)
///   t0123 = t01 + t23     (33 bits)
///   t01123 = t0123 + x1   (33 bits)
///   t01233 = t0123 + x3   (33 bits)
///   y3 = t01233 + 2*x0    (34 bits)  = 3*x0 + x1 + x2 + 2*x3
///   y1 = t01123 + 2*x2    (34 bits)  = x0 + 2*x1 + 3*x2 + x3
///   y0 = t01123 + t01     (34 bits)  = 2*x0 + 3*x1 + x2 + x3
///   y2 = t01233 + t23     (34 bits)  = x0 + x1 + 2*x2 + 3*x3
fn apply_mat4_unreduced<C: CircuitContext>(c: &mut C, blk: &[Vec<W>]) -> [Vec<W>; 4] {
    let x0 = &blk[0];
    let x1 = &blk[1];
    let x2 = &blk[2];
    let x3 = &blk[3];

    let t01 = ff::add_safe(c, x0, x1, 32);
    let t23 = ff::add_safe(c, x2, x3, 32);
    let t0123 = ff::add_safe(c, &t01, &t23, 33);
    let t01123 = ff::add_safe(c, &t0123, x1, 34);
    let t01233 = ff::add_safe(c, &t0123, x3, 34);

    let mut x0_2 = vec![FALSE_WIRE; 32];
    x0_2[1..32].copy_from_slice(x0);
    let mut x2_2 = vec![FALSE_WIRE; 32];
    x2_2[1..32].copy_from_slice(x2);

    let y0 = ff::add_safe(c, &t01123, &t01, 34);
    let y1 = ff::add_safe(c, &t01123, &x2_2, 34);
    let y2 = ff::add_safe(c, &t01233, &t23, 34);
    let y3 = ff::add_safe(c, &t01233, &x0_2, 34);
    [y0, y1, y2, y3]
}

/// Fused external linear layer + optional next round constants `next_rc` (width 16 or 24).
///
/// Computes `y[i] = mat4_block[i] + sum_{b} mat4_block[4b + i%4] + next_rc[i]` in unreduced
/// integers (`< 36*2^31 < 2^37` for w16; `< 50*2^31 < 2^37` for w24), then calls ONE
/// `reduce_small_to_u31` per lane! Constant lanes fold with 0 ANDs.
fn external_fused_u31<C: CircuitContext>(
    c: &mut C,
    s: &mut [Vec<W>],
    next_rc: Option<&[u32]>,
    active_out_lanes: usize,
) {
    let w = s.len();
    assert!(w == 16 || w == 24);
    // Fast path: if entire state is compile-time constant, compute natively (0 gates!).
    if s.iter().all(|v| ff::as_const_u31(v).is_some()) {
        let mut vals: Vec<u32> = s.iter().map(|v| ff::as_const_u31(v).unwrap() % P).collect();
        let mat = [[2u32, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]];
        for blk in vals.chunks_exact_mut(4) {
            let old = [blk[0], blk[1], blk[2], blk[3]];
            for i in 0..4 {
                let mut acc = 0u32;
                for j in 0..4 {
                    acc = addp(acc, mulp(old[j], mat[i][j]));
                }
                blk[i] = acc;
            }
        }
        let mut col_sums = [0u32; 4];
        for i in 0..w {
            col_sums[i % 4] = addp(col_sums[i % 4], vals[i]);
        }
        for i in 0..w {
            let mut v = addp(vals[i], col_sums[i % 4]);
            if let Some(rc) = next_rc {
                v = addp(v, rc[i]);
            }
            s[i] = g::const_bits(v as u128, BITS);
        }
        return;
    }

    let num_blocks = w / 4;
    let mut blocks: Vec<[Vec<W>; 4]> = Vec::with_capacity(num_blocks);
    for blk in s.chunks_exact(4) {
        blocks.push(apply_mat4_unreduced(c, blk));
    }

    // Column sums across blocks: w=16 -> 4 terms of <7*2^31 (<28*2^31, 36 bits);
    // w=24 -> 6 terms of <7*2^31 (<42*2^31, 37 bits).
    let sum_w = if w == 16 { 36 } else { 37 };
    let mut col_sums: [Vec<W>; 4] = std::array::from_fn(|k| {
        let mut cols: Vec<Vec<W>> = vec![Vec::new(); sum_w];
        for b in &blocks {
            for (bit, &wire) in b[k].iter().enumerate() {
                if wire != FALSE_WIRE {
                    cols[bit].push(wire);
                }
            }
        }
        ff::compress_columns(c, cols, sum_w)
    });

    // Final lane: blocks[b][k] + col_sums[k] + next_rc[i] -> fits in 37 bits (< 50 * 2^31 < 2^37)!
    // Skip computing lanes >= active_out_lanes (used by truncated compress/leaf final round!).
    let out_w = 37;
    for b_idx in 0..num_blocks {
        for k in 0..4 {
            let i = b_idx * 4 + k;
            if i >= active_out_lanes {
                continue;
            }
            let rc_val = next_rc.map(|r| r[i]).unwrap_or(0);
            let mut cols: Vec<Vec<W>> = vec![Vec::new(); out_w];
            for (bit, &wire) in blocks[b_idx][k].iter().enumerate() {
                if wire != FALSE_WIRE {
                    cols[bit].push(wire);
                }
            }
            for (bit, &wire) in col_sums[k].iter().enumerate() {
                if wire != FALSE_WIRE {
                    cols[bit].push(wire);
                }
            }
            if rc_val != 0 {
                for bit in 0..BITS {
                    if (rc_val >> bit) & 1 == 1 {
                        cols[bit].push(TRUE_WIRE);
                    }
                }
            }
            let raw = ff::compress_columns(c, cols, out_w);
            s[i] = ff::reduce_small_to_u31(c, &raw);
        }
    }
    let _ = &mut col_sums;
}

/// Symbolic specification of every KoalaBear Poseidon2 internal diagonal entry (`DIAG_16`, `DIAG_24`).
#[derive(Clone, Copy)]
enum DiagOp {
    PosSmall(u32), // +1, +2, +3, +4
    NegSmall(u32), // -2, -3, -4
    PosInvPow2(usize), // +1 / 2^k
    NegInvPow2(usize), // -1 / 2^k
    Pos127,        // -1 / 2^24 ≡ +127 mod p
    Neg127,        // +1 / 2^24 ≡ -127 mod p
}

const DIAG_OPS_16: [DiagOp; 16] = [
    DiagOp::NegSmall(2),    // 0: -2
    DiagOp::PosSmall(1),    // 1: 1
    DiagOp::PosSmall(2),    // 2: 2
    DiagOp::PosInvPow2(1),  // 3: 1/2
    DiagOp::PosSmall(3),    // 4: 3
    DiagOp::PosSmall(4),    // 5: 4
    DiagOp::NegInvPow2(1),  // 6: -1/2
    DiagOp::NegSmall(3),    // 7: -3
    DiagOp::NegSmall(4),    // 8: -4
    DiagOp::PosInvPow2(8),  // 9: 1/2^8
    DiagOp::PosInvPow2(3),  // 10: 1/2^3
    DiagOp::Neg127,         // 11: 1/2^24 = -127
    DiagOp::NegInvPow2(8),  // 12: -1/2^8
    DiagOp::NegInvPow2(3),  // 13: -1/2^3
    DiagOp::NegInvPow2(4),  // 14: -1/2^4
    DiagOp::Pos127,         // 15: -1/2^24 = +127
];

const DIAG_OPS_24: [DiagOp; 24] = [
    DiagOp::NegSmall(2),    // 0: -2
    DiagOp::PosSmall(1),    // 1: 1
    DiagOp::PosSmall(2),    // 2: 2
    DiagOp::PosInvPow2(1),  // 3: 1/2
    DiagOp::PosSmall(3),    // 4: 3
    DiagOp::PosSmall(4),    // 5: 4
    DiagOp::NegInvPow2(1),  // 6: -1/2
    DiagOp::NegSmall(3),    // 7: -3
    DiagOp::NegSmall(4),    // 8: -4
    DiagOp::PosInvPow2(8),  // 9: 1/2^8
    DiagOp::PosInvPow2(2),  // 10: 1/2^2
    DiagOp::PosInvPow2(3),  // 11: 1/2^3
    DiagOp::PosInvPow2(4),  // 12: 1/2^4
    DiagOp::PosInvPow2(5),  // 13: 1/2^5
    DiagOp::PosInvPow2(6),  // 14: 1/2^6
    DiagOp::Neg127,         // 15: 1/2^24 = -127
    DiagOp::NegInvPow2(8),  // 16: -1/2^8
    DiagOp::NegInvPow2(3),  // 17: -1/2^3
    DiagOp::NegInvPow2(4),  // 18: -1/2^4
    DiagOp::NegInvPow2(5),  // 19: -1/2^5
    DiagOp::NegInvPow2(6),  // 20: -1/2^6
    DiagOp::NegInvPow2(7),  // 21: -1/2^7
    DiagOp::NegInvPow2(9),  // 22: -1/2^9
    DiagOp::Pos127,         // 23: -1/2^24 = +127
];

/// Compute `sum + rc + op * x mod p` as a semi-canonical 31-bit value `< 2^31`,
/// where `sum` is canonical `< P`, `rc < P` is an optional fused next round constant,
/// and `x` is semi-canonical `< 2^31`.
fn apply_diag_lane_u31<C: CircuitContext>(
    c: &mut C,
    sum: &[W],
    x: &[W],
    op: DiagOp,
    rc: u32,
) -> Vec<W> {
    let push_rc = |cols: &mut [Vec<W>], rc_val: u32| {
        if rc_val != 0 {
            for bit in 0..BITS {
                if (rc_val >> bit) & 1 == 1 {
                    cols[bit].push(TRUE_WIRE);
                }
            }
        }
    };
    match op {
        DiagOp::PosSmall(1) => {
            if rc == 0 {
                let (s, cy) = ff::add_c_safe(c, sum, x, FALSE_WIRE, BITS, true);
                let mut s32 = s;
                s32.push(cy);
                ff::reduce32_lt_p_plus_2p31(c, &s32)
            } else {
                let mut cols: Vec<Vec<W>> = vec![Vec::new(); 33];
                for i in 0..BITS {
                    if sum[i] != FALSE_WIRE {
                        cols[i].push(sum[i]);
                    }
                    if x[i] != FALSE_WIRE {
                        cols[i].push(x[i]);
                    }
                }
                push_rc(&mut cols, rc);
                let raw = ff::compress_columns(c, cols, 33);
                ff::reduce_small_to_u31(c, &raw)
            }
        }
        DiagOp::PosSmall(2) => {
            let mut cols: Vec<Vec<W>> = vec![Vec::new(); 33];
            for i in 0..BITS {
                if sum[i] != FALSE_WIRE {
                    cols[i].push(sum[i]);
                }
                if x[i] != FALSE_WIRE {
                    cols[i + 1].push(x[i]);
                }
            }
            push_rc(&mut cols, rc);
            let raw = ff::compress_columns(c, cols, 33);
            ff::reduce_small_to_u31(c, &raw)
        }
        DiagOp::PosSmall(3) => {
            let w = if rc == 0 { 33usize } else { 34usize };
            let mut cols: Vec<Vec<W>> = vec![Vec::new(); w];
            for i in 0..BITS {
                if sum[i] != FALSE_WIRE {
                    cols[i].push(sum[i]);
                }
                if x[i] != FALSE_WIRE {
                    cols[i].push(x[i]);
                    cols[i + 1].push(x[i]);
                }
            }
            push_rc(&mut cols, rc);
            let raw = ff::compress_columns(c, cols, w);
            ff::reduce_small_to_u31(c, &raw)
        }
        DiagOp::PosSmall(4) => {
            let mut cols: Vec<Vec<W>> = vec![Vec::new(); 34];
            for i in 0..BITS {
                if sum[i] != FALSE_WIRE {
                    cols[i].push(sum[i]);
                }
                if x[i] != FALSE_WIRE {
                    cols[i + 2].push(x[i]);
                }
            }
            push_rc(&mut cols, rc);
            let raw = ff::compress_columns(c, cols, 34);
            ff::reduce_small_to_u31(c, &raw)
        }
        DiagOp::NegSmall(2) => {
            // sum + rc + 3*P - 2*x in (0, 5*P) ⊂ (0, 2^34) (or < 2^33 when rc == 0)
            let w = if rc == 0 { 33usize } else { 34usize };
            let mask: u64 = (1u64 << w) - 1;
            let mut cols: Vec<Vec<W>> = vec![Vec::new(); w];
            for i in 0..BITS {
                if sum[i] != FALSE_WIRE {
                    cols[i].push(sum[i]);
                }
            }
            let mut const_acc: u64 = (3u64 * P as u64 + rc as u64 + 2) & mask;
            for pos in 1..w {
                let idx = pos - 1;
                if idx < BITS {
                    let nb = g::not(c, x[idx]);
                    if nb == TRUE_WIRE {
                        const_acc = const_acc.wrapping_add(1u64 << pos) & mask;
                    } else if nb != FALSE_WIRE {
                        cols[pos].push(nb);
                    }
                } else {
                    const_acc = const_acc.wrapping_add(1u64 << pos) & mask;
                }
            }
            for pos in 0..w {
                if (const_acc >> pos) & 1 == 1 {
                    cols[pos].push(TRUE_WIRE);
                }
            }
            let raw = ff::compress_columns(c, cols, w);
            ff::reduce_small_to_u31(c, &raw)
        }
        DiagOp::NegSmall(3) => {
            // sum + rc + 4*P - x - 2*x in (0, 6*P) ⊂ (0, 2^34)
            const W34: usize = 34;
            const M34: u64 = (1u64 << W34) - 1;
            let mut cols: Vec<Vec<W>> = vec![Vec::new(); W34];
            for i in 0..BITS {
                if sum[i] != FALSE_WIRE {
                    cols[i].push(sum[i]);
                }
            }
            let mut const_acc: u64 = (4u64 * P as u64 + rc as u64 + 1 + 2) & M34;
            for pos in 0..W34 {
                if pos < BITS {
                    let nb = g::not(c, x[pos]);
                    if nb == TRUE_WIRE {
                        const_acc = const_acc.wrapping_add(1u64 << pos) & M34;
                    } else if nb != FALSE_WIRE {
                        cols[pos].push(nb);
                    }
                } else {
                    const_acc = const_acc.wrapping_add(1u64 << pos) & M34;
                }
                if pos >= 1 {
                    let idx = pos - 1;
                    if idx < BITS {
                        let nb = g::not(c, x[idx]);
                        if nb == TRUE_WIRE {
                            const_acc = const_acc.wrapping_add(1u64 << pos) & M34;
                        } else if nb != FALSE_WIRE {
                            cols[pos].push(nb);
                        }
                    } else {
                        const_acc = const_acc.wrapping_add(1u64 << pos) & M34;
                    }
                }
            }
            for pos in 0..W34 {
                if (const_acc >> pos) & 1 == 1 {
                    cols[pos].push(TRUE_WIRE);
                }
            }
            let raw = ff::compress_columns(c, cols, W34);
            ff::reduce_small_to_u31(c, &raw)
        }
        DiagOp::NegSmall(4) => {
            // sum + rc + 5*P - 4*x in (0, 7*P) ⊂ (0, 2^34)
            const W34: usize = 34;
            const M34: u64 = (1u64 << W34) - 1;
            let mut cols: Vec<Vec<W>> = vec![Vec::new(); W34];
            for i in 0..BITS {
                if sum[i] != FALSE_WIRE {
                    cols[i].push(sum[i]);
                }
            }
            let mut const_acc: u64 = (5u64 * P as u64 + rc as u64 + 4) & M34;
            for pos in 2..W34 {
                let idx = pos - 2;
                if idx < BITS {
                    let nb = g::not(c, x[idx]);
                    if nb == TRUE_WIRE {
                        const_acc = const_acc.wrapping_add(1u64 << pos) & M34;
                    } else if nb != FALSE_WIRE {
                        cols[pos].push(nb);
                    }
                } else {
                    const_acc = const_acc.wrapping_add(1u64 << pos) & M34;
                }
            }
            for pos in 0..W34 {
                if (const_acc >> pos) & 1 == 1 {
                    cols[pos].push(TRUE_WIRE);
                }
            }
            let raw = ff::compress_columns(c, cols, W34);
            ff::reduce_small_to_u31(c, &raw)
        }
        DiagOp::PosInvPow2(k) => ff::add_div_pow2_rc_u31(c, sum, x, k, rc),
        DiagOp::NegInvPow2(k) => ff::sub_div_pow2_rc_u31(c, sum, x, k, rc),
        DiagOp::Pos127 => ff::add_127_rc_u31(c, sum, x, rc),
        DiagOp::Neg127 => ff::sub_127_rc_u31(c, sum, x, rc),
        _ => unreachable!(),
    }
}

/// Optimized Poseidon2 permutation (widths 16 and 24).
pub fn permute<C: CircuitContext>(c: &mut C, state: &mut [Fe]) {
    let w = state.len();
    permute_with_out_lanes(c, state, w);
}

/// Optimized Poseidon2 permutation computing only the first `out_lanes` canonical outputs
/// (skips discarded final external-layer reductions & canonicalizations for `compress` and `leaf`).
fn permute_with_out_lanes<C: CircuitContext>(c: &mut C, state: &mut [Fe], out_lanes: usize) {
    let w = state.len();
    assert!(out_lanes <= w);
    let (rc_init, rc_int, rc_final): (&[u32], &[u32], &[u32]) = match w {
        16 => (
            &RC_16_EXTERNAL_INITIAL,
            &RC_16_INTERNAL,
            &RC_16_EXTERNAL_FINAL,
        ),
        24 => (
            &RC_24_EXTERNAL_INITIAL,
            &RC_24_INTERNAL,
            &RC_24_EXTERNAL_FINAL,
        ),
        _ => panic!("unsupported Poseidon2 width {w}"),
    };

    // Fast path: if entire input state is compile-time constant, compute natively (0 ANDs!).
    if state.iter().all(|fe| fe.as_constant().is_some()) {
        let diag: &[u32] = if w == 16 { &DIAG_16 } else { &DIAG_24 };
        let mut s: Vec<u32> = state.iter().map(|fe| fe.as_constant().unwrap()).collect();
        let ext_native = |s: &mut [u32]| {
            let mat = [[2u32, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]];
            for blk in s.chunks_exact_mut(4) {
                let old = [blk[0], blk[1], blk[2], blk[3]];
                for i in 0..4 {
                    let mut a = 0u32;
                    for j in 0..4 {
                        a = addp(a, mulp(old[j], mat[i][j]));
                    }
                    blk[i] = a;
                }
            }
            let mut cs = [0u32; 4];
            for i in 0..s.len() {
                cs[i % 4] = addp(cs[i % 4], s[i]);
            }
            for i in 0..s.len() {
                s[i] = addp(s[i], cs[i % 4]);
            }
        };
        ext_native(&mut s);
        for row in rc_init.chunks_exact(w) {
            for i in 0..w {
                let a = addp(s[i], row[i]);
                s[i] = mulp(mulp(a, a), a);
            }
            ext_native(&mut s);
        }
        for &rc in rc_int {
            let a = addp(s[0], rc);
            s[0] = mulp(mulp(a, a), a);
            let mut sum = 0u32;
            for &v in &s {
                sum = addp(sum, v);
            }
            for i in 0..w {
                s[i] = addp(sum, mulp(s[i], diag[i]));
            }
        }
        for row in rc_final.chunks_exact(w) {
            for i in 0..w {
                let a = addp(s[i], row[i]);
                s[i] = mulp(mulp(a, a), a);
            }
            ext_native(&mut s);
        }
        for i in 0..w {
            state[i] = Fe::constant(s[i]);
        }
        return;
    }

    // Streaming component template reuse: when every lane is either constant `Fe::zero()` or
    // fully dynamic non-constant wires and all dynamic wires are mutually distinct, execute
    // inside `with_named_child` keyed by `(width, out_lanes, zero_mask)`. This eliminates
    // multi-billion-wire root MetadataPass allocations while preserving the exact circuit!
    let mut zero_mask: u32 = 0;
    let mut can_template = true;
    let mut dyn_wires: Vec<W> = Vec::with_capacity(w * BITS);
    for (i, fe) in state.iter().enumerate() {
        if fe.0.iter().all(|&b| b == FALSE_WIRE) {
            zero_mask |= 1u32 << i;
        } else if fe.0.iter().all(|&b| b != FALSE_WIRE && b != TRUE_WIRE) {
            dyn_wires.extend_from_slice(&fe.0);
        } else {
            can_template = false;
            break;
        }
    }
    if can_template && !dyn_wires.is_empty() {
        let mut sorted = dyn_wires.clone();
        sorted.sort_unstable();
        if sorted.windows(2).all(|p| p[0] != p[1]) {
            let key: [u8; 8] = [
                b'P',
                w as u8,
                out_lanes as u8,
                0,
                (zero_mask & 0xFF) as u8,
                ((zero_mask >> 8) & 0xFF) as u8,
                ((zero_mask >> 16) & 0xFF) as u8,
                ((zero_mask >> 24) & 0xFF) as u8,
            ];
            let out_arity = out_lanes * BITS;
            let out_wires: Vec<W> = c.with_named_child(
                key,
                dyn_wires,
                |child_c, inp_w| {
                    let mut child_state: Vec<Fe> = Vec::with_capacity(w);
                    let mut pos = 0usize;
                    for i in 0..w {
                        if (zero_mask >> i) & 1 == 1 {
                            child_state.push(Fe::zero());
                        } else {
                            child_state.push(Fe::from_wires(&inp_w[pos..pos + BITS]));
                            pos += BITS;
                        }
                    }
                    permute_with_out_lanes_raw(child_c, &mut child_state, out_lanes);
                    let mut flat = Vec::with_capacity(out_arity);
                    for fe in child_state.iter().take(out_lanes) {
                        flat.extend_from_slice(&fe.0);
                    }
                    flat
                },
                out_arity,
            );
            for i in 0..out_lanes {
                state[i] = Fe::from_wires(&out_wires[i * BITS..(i + 1) * BITS]);
            }
            return;
        }
    }

    permute_with_out_lanes_raw(c, state, out_lanes);
}

fn permute_with_out_lanes_raw<C: CircuitContext>(c: &mut C, state: &mut [Fe], out_lanes: usize) {
    let w = state.len();
    let (rc_init, rc_int, rc_final, diag_ops): (&[u32], &[u32], &[u32], &[DiagOp]) = match w {
        16 => (
            &RC_16_EXTERNAL_INITIAL,
            &RC_16_INTERNAL,
            &RC_16_EXTERNAL_FINAL,
            &DIAG_OPS_16,
        ),
        24 => (
            &RC_24_EXTERNAL_INITIAL,
            &RC_24_INTERNAL,
            &RC_24_EXTERNAL_FINAL,
            &DIAG_OPS_24,
        ),
        _ => panic!("unsupported Poseidon2 width {w}"),
    };

    let mut s: Vec<Vec<W>> = state.iter().map(|fe| fe.0.clone()).collect();

    // Initial external linear layer fused with rc_init[0..w]!
    external_fused_u31(c, &mut s, Some(&rc_init[0..w]), w);

    // 4 initial full rounds: cube each lane, then external fused with NEXT round constant!
    // On r == 3, fuse rc_int[0] directly into lane 0 (eliminating the first internal add_const)!
    let mut rc_int0_vec = vec![0u32; w];
    rc_int0_vec[0] = rc_int[0];
    for r in 0..4 {
        for lane in &mut s {
            *lane = ff::cube_u31(c, lane);
        }
        let next_rc: Option<&[u32]> = if r + 1 < 4 {
            Some(&rc_init[(r + 1) * w..(r + 2) * w])
        } else {
            Some(&rc_int0_vec)
        };
        external_fused_u31(c, &mut s, next_rc, w);
    }

    // Internal rounds (20 for w16, 23 for w24):
    // `s[0]` ALREADY has `rc_int[r]` fused in from the previous round!
    // Fuse `rc_int[r+1]` into lane 0 (or `rc_final[0..w]` into ALL lanes on the last internal round!).
    let sum_bits = if w == 16 { 35 } else { 36 };
    let n_int = rc_int.len();
    for r in 0..n_int {
        s[0] = ff::cube_u31(c, &s[0]);

        // Unreduced Dadda sum of all w semi-canonical 31-bit lanes -> ONE reduce_small_canonical!
        let mut cols: Vec<Vec<W>> = vec![Vec::new(); sum_bits];
        for lane in &s {
            for (bit, &wire) in lane.iter().enumerate() {
                if wire != FALSE_WIRE {
                    cols[bit].push(wire);
                }
            }
        }
        let sum_raw = ff::compress_columns(c, cols, sum_bits);
        let sum_canon = ff::reduce_small_canonical(c, &sum_raw).0;

        for i in 0..w {
            let next_lane_rc = if r + 1 < n_int {
                if i == 0 { rc_int[r + 1] } else { 0 }
            } else {
                rc_final[i]
            };
            s[i] = apply_diag_lane_u31(c, &sum_canon, &s[i], diag_ops[i], next_lane_rc);
        }
    }

    // 4 final full rounds (`rc_final[0..w]` ALREADY fused into `s` on the last internal round!):
    for r in 0..4 {
        for lane in &mut s {
            *lane = ff::cube_u31(c, lane);
        }
        let (next_rc, active) = if r + 1 < 4 {
            (Some(&rc_final[(r + 1) * w..(r + 2) * w]), w)
        } else {
            (None, out_lanes)
        };
        external_fused_u31(c, &mut s, next_rc, active);
    }

    // Canonicalize ONLY the active output lanes strictly to [0, P)!
    for i in 0..out_lanes {
        state[i] = ff::canonicalize_u31(c, &s[i]);
    }
}

/// Phase 1 baseline Poseidon2 permutation (preserved for A/B ablation).
pub fn permute_baseline<C: CircuitContext>(c: &mut C, s: &mut [Fe]) {
    fn add_fe<C: CircuitContext>(c: &mut C, a: &Fe, b: &Fe) -> Fe {
        match (a.as_constant(), b.as_constant()) {
            (Some(x), Some(y)) => Fe::constant(addp(x, y)),
            _ => f::add(c, a, b),
        }
    }
    fn mul_const_safe<C: CircuitContext>(c: &mut C, a: &Fe, k: u32) -> Fe {
        if let Some(x) = a.as_constant() {
            return Fe::constant(mulp(x, k));
        }
        if k == 2 {
            return f::double(c, a);
        }
        if k == P - 2 {
            let d = f::double(c, a);
            return f::neg(c, &d);
        }
        f::mul_const(c, a, k)
    }
    fn cube<C: CircuitContext>(c: &mut C, a: &Fe) -> Fe {
        if let Some(x) = a.as_constant() {
            return Fe::constant(mulp(mulp(x, x), x));
        }
        let t = f::square(c, a);
        f::mul(c, &t, a)
    }
    fn external<C: CircuitContext>(c: &mut C, s: &mut [Fe]) {
        let mat = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]];
        for block in s.chunks_exact_mut(4) {
            let old = block.to_vec();
            for i in 0..4 {
                let mut a = Fe::zero();
                for j in 0..4 {
                    let t = mul_const_safe(c, &old[j], mat[i][j]);
                    a = add_fe(c, &a, &t);
                }
                block[i] = a;
            }
        }
        let sums: [Fe; 4] = std::array::from_fn(|k| {
            let mut a = Fe::zero();
            for j in (k..s.len()).step_by(4) {
                a = add_fe(c, &a, &s[j]);
            }
            a
        });
        for i in 0..s.len() {
            s[i] = add_fe(c, &s[i], &sums[i % 4]);
        }
    }
    let (a, b, d, diag): (&[u32], &[u32], &[u32], &[u32]) = match s.len() {
        16 => (&RC_16_EXTERNAL_INITIAL, &RC_16_INTERNAL, &RC_16_EXTERNAL_FINAL, &DIAG_16),
        24 => (&RC_24_EXTERNAL_INITIAL, &RC_24_INTERNAL, &RC_24_EXTERNAL_FINAL, &DIAG_24),
        _ => panic!("width"),
    };
    external(c, s);
    for row in a.chunks_exact(s.len()) {
        for i in 0..s.len() {
            let t = add_fe(c, &s[i], &Fe::constant(row[i]));
            s[i] = cube(c, &t);
        }
        external(c, s);
    }
    for &r in b {
        let x = add_fe(c, &s[0], &Fe::constant(r));
        s[0] = cube(c, &x);
        let mut sum = Fe::zero();
        for x in s.iter() {
            sum = add_fe(c, &sum, x);
        }
        for i in 0..s.len() {
            let x = mul_const_safe(c, &s[i], diag[i]);
            s[i] = add_fe(c, &sum, &x);
        }
    }
    for row in d.chunks_exact(s.len()) {
        for i in 0..s.len() {
            let t = add_fe(c, &s[i], &Fe::constant(row[i]));
            s[i] = cube(c, &t);
        }
        external(c, s);
    }
}

/// Fixed-length leaf hash only. Width 24, rate 16, output 8 (`PaddingFreeSponge<Poseidon24, 24, 16, 8>`).
pub fn leaf<C: CircuitContext>(c: &mut C, input: &[Fe]) -> [Fe; 8] {
    let mut s: [Fe; 24] = std::array::from_fn(|_| Fe::zero());
    let num_chunks = input.len().div_ceil(16);
    for (ci, chunk) in input.chunks(16).enumerate() {
        s[..chunk.len()].clone_from_slice(chunk);
        let out_lanes = if ci + 1 == num_chunks { 8 } else { 24 };
        permute_with_out_lanes(c, &mut s, out_lanes);
    }
    std::array::from_fn(|i| s[i].clone())
}

/// 2-to-1 Merkle node compression (`TruncatedPermutation<Poseidon16, 2, 8, 16>`).
pub fn compress<C: CircuitContext>(c: &mut C, a: &[Fe; 8], b: &[Fe; 8]) -> [Fe; 8] {
    let mut s = a.to_vec();
    s.extend_from_slice(b);
    permute_with_out_lanes(c, &mut s, 8);
    std::array::from_fn(|i| s[i].clone())
}

pub fn digest_eq<C: CircuitContext>(c: &mut C, a: &[Fe; 8], b: &[Fe; 8]) -> W {
    let eqs: Vec<W> = (0..8).map(|i| f::eq(c, &a[i], &b[i])).collect();
    ff::and_all_safe(c, &eqs)
}

pub fn select_digest<C: CircuitContext>(c: &mut C, s: W, a: &[Fe; 8], b: &[Fe; 8]) -> [Fe; 8] {
    std::array::from_fn(|i| f::select(c, s, &a[i], &b[i]))
}

/// Recompute Merkle root from leaf digest, little-endian bit path `index_bits`, and sibling digests.
pub fn merkle_path_root<C: CircuitContext>(
    c: &mut C,
    leaf_digest: &[Fe; 8],
    index_bits: &[W],
    siblings: &[[Fe; 8]],
) -> [Fe; 8] {
    assert_eq!(index_bits.len(), siblings.len());
    let mut cur = leaf_digest.clone();
    for (bit, sib) in index_bits.iter().zip(siblings.iter()) {
        let left = select_digest(c, *bit, &cur, sib);
        let right = select_digest(c, *bit, sib, &cur);
        cur = compress(c, &left, &right);
    }
    cur
}

/// Return TRUE wire iff 31-bit canonical field element `x < bound` (`bound <= P`).
pub fn lt_const<C: CircuitContext>(c: &mut C, x: &Fe, bound: u32) -> W {
    if bound >= P {
        return TRUE_WIRE;
    }
    if bound == 0 {
        return FALSE_WIRE;
    }
    if bound == P - 1 {
        let is_max = f::eq(c, x, &Fe::constant(P - 1));
        return g::not(c, is_max);
    }
    let kb = g::const_bits(bound as u128, BITS);
    let (_, ge) = ff::sub_safe(c, &x.0, &kb, BITS);
    g::not(c, ge)
}

#[derive(Clone, Debug)]
pub struct Challenger {
    pub state: [Fe; 16],
    pub input: Vec<Fe>,
    pub output: Vec<Fe>,
}

impl Challenger {
    pub fn new() -> Self {
        Self {
            state: std::array::from_fn(|_| Fe::zero()),
            input: vec![],
            output: vec![],
        }
    }

    pub(crate) fn duplex<C: CircuitContext>(&mut self, c: &mut C) {
        let n = self.input.len();
        assert!(n <= 8);
        if n != 0 {
            self.state[..n].clone_from_slice(&self.input);
            for i in n..8 {
                self.state[i] = Fe::zero();
            }
            self.state[8] = ff::add_mod(c, &self.state[8], &Fe::constant(n as u32));
        }
        self.input.clear();
        permute(c, &mut self.state);
        self.output = self.state[..8].to_vec();
    }

    pub fn observe<C: CircuitContext>(&mut self, c: &mut C, x: &Fe) {
        self.output.clear();
        self.input.push(x.clone());
        if self.input.len() == 8 {
            self.duplex(c);
        }
    }

    pub fn observe_slice<C: CircuitContext>(&mut self, c: &mut C, xs: &[Fe]) {
        for x in xs {
            self.observe(c, x);
        }
    }

    pub fn observe_ext<C: CircuitContext>(&mut self, c: &mut C, x: &Q) {
        for a in &x.0 {
            self.observe(c, a);
        }
    }

    pub fn sample<C: CircuitContext>(&mut self, c: &mut C) -> Fe {
        if !self.input.is_empty() || self.output.is_empty() {
            self.duplex(c);
        }
        self.output.pop().unwrap()
    }

    pub fn sample_ext<C: CircuitContext>(&mut self, c: &mut C) -> Q {
        Q(std::array::from_fn(|_| self.sample(c)))
    }

    /// Biased sampler matching `CanSampleBits::sample_bits` (used by PoW `check_witness`).
    pub fn sample_bits<C: CircuitContext>(&mut self, c: &mut C, n: usize) -> Vec<W> {
        assert!(n <= 30);
        if n == 0 {
            return vec![];
        }
        self.sample(c).0[..n].to_vec()
    }

    /// Exact Plonky3 `GrindingChallenger::check_witness(bits, witness)`.
    pub fn check_witness<C: CircuitContext>(&mut self, c: &mut C, bits: usize, witness: &Fe) -> W {
        assert!(bits <= 30);
        if bits == 0 {
            return TRUE_WIRE;
        }
        self.observe(c, witness);
        let low = self.sample_bits(c, bits);
        let any_one = ff::or_all_safe(c, &low);
        g::not(c, any_one)
    }

    /// Exact single-draw fail-closed uniform bit sampler matching `KoalaBear::SAMPLING_BITS_M`.
    pub fn sample_uniform_bits_fail_closed<C: CircuitContext>(
        &mut self,
        c: &mut C,
        bits: usize,
    ) -> (Vec<W>, W) {
        assert!(bits <= 30);
        if bits == 0 {
            return (vec![], TRUE_WIRE);
        }
        if bits <= MAX_SINGLE_SAMPLE_BITS {
            let m = sampling_bits_threshold(bits);
            let r = self.sample(c);
            let ok = lt_const(c, &r, m);
            (r.0[..bits].to_vec(), ok)
        } else {
            let h1 = bits / 2;
            let h2 = bits - h1;
            let (mut b1, ok1) = self.sample_uniform_bits_fail_closed(c, h1);
            let (b2, ok2) = self.sample_uniform_bits_fail_closed(c, h2);
            b1.extend(b2);
            (b1, ff::and_safe(c, ok1, ok2))
        }
    }

    pub fn finalize<C: CircuitContext>(mut self, c: &mut C) -> [Fe; 8] {
        self.duplex(c);
        std::array::from_fn(|i| self.state[i].clone())
    }
}

impl Default for Challenger {
    fn default() -> Self {
        Self::new()
    }
}
