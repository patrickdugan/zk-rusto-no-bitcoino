//! Phase 3 optimized KoalaBear (`p = 2^31 - 2^24 + 1`) arithmetic primitives.
//!
//! All gadgets preserve exact ExecuteMode == GarbleMode ciphertext parity (no degenerate
//! `AND(x, x)` or `AND(x, !x)` gates) and are bit-for-bit equivalent to Plonky3 KoalaBear.
//!
//! Key optimizations:
//! - Safe constant-folding & duplicate-wire-folding half/full adders and Dadda compressor trees.
//! - Dedicated 31-bit binary squarer (`square_raw31`, Karatsuba + Dadda, ~45% fewer ANDs than mul).
//! - 2-level Karatsuba + Dadda 31-bit multiplier (`mul_raw31`).
//! - Exact KoalaBear Solinas reduction (`2^31 ≡ 2^24 - 1 mod p`) for 62-bit, 32..38-bit, and
//!   up to 69-bit wide integers, including semi-canonical `[0, 2^31)` fast path (`reduce62_to_u31`)
//!   used inside Poseidon2 rounds.
//! - Zero-reduction exact `div_pow2(x, k)` for `1 <= k <= 24` exploiting `p = 127 * 2^24 + 1`.
//! - Masked KoalaBear `add_mod` / `sub_mod` / `canonicalize_u31` using `+p = 0x7f00_0001` and
//!   `-p mod 2^31 = 0x00ff_ffff`.
use garbled_snark_verifier::{
    CircuitContext,
    circuit::{FALSE_WIRE, TRUE_WIRE},
};
use m12_gates::{self as g, W};
use m14_circuit::field::{self as f, BITS, Fe, P, addp, mulp, subp};

/// Garbler-safe AND: collapses constants AND identical inputs (`x & x = x`) so ExecuteMode
/// non-free gate counts always match GarbleMode ciphertext counts 1:1.
#[inline]
pub fn and_safe<C: CircuitContext>(c: &mut C, a: W, b: W) -> W {
    if a == FALSE_WIRE || b == FALSE_WIRE {
        return FALSE_WIRE;
    }
    if a == TRUE_WIRE {
        return b;
    }
    if b == TRUE_WIRE {
        return a;
    }
    if a == b {
        return a;
    }
    g::and(c, a, b)
}

#[inline]
pub fn or_safe<C: CircuitContext>(c: &mut C, a: W, b: W) -> W {
    if a == TRUE_WIRE || b == TRUE_WIRE {
        return TRUE_WIRE;
    }
    if a == FALSE_WIRE {
        return b;
    }
    if b == FALSE_WIRE {
        return a;
    }
    if a == b {
        return a;
    }
    let na = g::not(c, a);
    let nb = g::not(c, b);
    let t = and_safe(c, na, nb);
    g::not(c, t)
}

#[inline]
pub fn mux_safe<C: CircuitContext>(c: &mut C, sel: W, a: W, b: W) -> W {
    if sel == FALSE_WIRE {
        return a;
    }
    if sel == TRUE_WIRE {
        return b;
    }
    if a == b {
        return a;
    }
    let d = g::xor(c, a, b);
    let t = and_safe(c, sel, d);
    g::xor(c, a, t)
}

/// Half adder: `(sum, carry)` using at most 1 AND.
#[inline]
fn ha<C: CircuitContext>(c: &mut C, a: W, b: W) -> (W, W) {
    (g::xor(c, a, b), and_safe(c, a, b))
}

/// Full adder: `(sum, carry)` using at most 1 AND (`carry = cin ^ ((a ^ cin) & (b ^ cin))`).
/// Explicitly folds `FALSE_WIRE`, `TRUE_WIRE`, and equal-wire pairs so no two distinct WireIds
/// with identical garbler labels ever enter an AND gate.
#[inline]
fn fa<C: CircuitContext>(c: &mut C, a: W, b: W, cin: W) -> (W, W) {
    if cin == FALSE_WIRE {
        return ha(c, a, b);
    }
    if a == FALSE_WIRE {
        return ha(c, b, cin);
    }
    if b == FALSE_WIRE {
        return ha(c, a, cin);
    }
    if a == TRUE_WIRE {
        let x = g::xor(c, b, cin);
        return (g::not(c, x), or_safe(c, b, cin));
    }
    if b == TRUE_WIRE {
        let x = g::xor(c, a, cin);
        return (g::not(c, x), or_safe(c, a, cin));
    }
    if cin == TRUE_WIRE {
        let x = g::xor(c, a, b);
        return (g::not(c, x), or_safe(c, a, b));
    }
    if a == b {
        return (cin, a);
    }
    if a == cin {
        return (b, a);
    }
    if b == cin {
        return (a, b);
    }
    let t1 = g::xor(c, a, cin);
    let t2 = g::xor(c, b, cin);
    let sum = g::xor(c, a, t2);
    let t = and_safe(c, t1, t2);
    let carry = g::xor(c, cin, t);
    (sum, carry)
}

/// Safe ripple-carry addition `a + b + cin` over `w` bits.
pub fn add_c_safe<C: CircuitContext>(
    c: &mut C,
    a: &[W],
    b: &[W],
    cin: W,
    w: usize,
    want_carry: bool,
) -> (Vec<W>, W) {
    let mut carry = cin;
    let mut out = Vec::with_capacity(w);
    for i in 0..w {
        let x = a.get(i).copied().unwrap_or(FALSE_WIRE);
        let y = b.get(i).copied().unwrap_or(FALSE_WIRE);
        let last = i + 1 == w && !want_carry;
        if last {
            let s1 = g::xor(c, x, y);
            out.push(g::xor(c, s1, carry));
            carry = FALSE_WIRE;
        } else {
            let (s, cy) = fa(c, x, y, carry);
            out.push(s);
            carry = cy;
        }
    }
    (out, carry)
}

pub fn add_safe<C: CircuitContext>(c: &mut C, a: &[W], b: &[W], w: usize) -> Vec<W> {
    add_c_safe(c, a, b, FALSE_WIRE, w, false).0
}

pub fn sub_safe<C: CircuitContext>(c: &mut C, a: &[W], b: &[W], w: usize) -> (Vec<W>, W) {
    let nb: Vec<W> = (0..w)
        .map(|i| g::not(c, b.get(i).copied().unwrap_or(FALSE_WIRE)))
        .collect();
    let av: Vec<W> = (0..w)
        .map(|i| a.get(i).copied().unwrap_or(FALSE_WIRE))
        .collect();
    add_c_safe(c, &av, &nb, TRUE_WIRE, w, true)
}

/// Subtract `a - b mod 2^w` without emitting an unused borrow/carry-out gate.
pub fn sub_no_borrow_safe<C: CircuitContext>(c: &mut C, a: &[W], b: &[W], w: usize) -> Vec<W> {
    let nb: Vec<W> = (0..w)
        .map(|i| g::not(c, b.get(i).copied().unwrap_or(FALSE_WIRE)))
        .collect();
    let av: Vec<W> = (0..w)
        .map(|i| a.get(i).copied().unwrap_or(FALSE_WIRE))
        .collect();
    add_c_safe(c, &av, &nb, TRUE_WIRE, w, false).0
}

/// Compress bit columns `cols[0..out_len]` using a greedy Wallace/Dadda 3:2 & 2:2 compressor tree
/// until every column has height `<= 2`, then finish with a single ripple-carry adder.
pub fn compress_columns<C: CircuitContext>(
    c: &mut C,
    mut cols: Vec<Vec<W>>,
    out_len: usize,
) -> Vec<W> {
    cols.resize(out_len, Vec::new());
    // Strip FALSE_WIREs and pair TRUE_WIREs cleanly (0 ANDs!).
    loop {
        let mut changed = false;
        for bit in 0..out_len {
            let col = &mut cols[bit];
            col.retain(|&w| w != FALSE_WIRE);
            let mut trues = 0usize;
            col.retain(|&w| {
                if w == TRUE_WIRE {
                    trues += 1;
                    false
                } else {
                    true
                }
            });
            if trues & 1 == 1 {
                col.push(TRUE_WIRE);
            }
            if trues >= 2 && bit + 1 < out_len {
                for _ in 0..(trues / 2) {
                    cols[bit + 1].push(TRUE_WIRE);
                }
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Pure 3:2 Full-Adder compression (ZERO wasteful half adders inside the tree!):
    // Every FA reduces total wire count by exactly 1 bit per AND gate, terminating
    // with every column at height <= 2 for the single final ripple-carry adder.
    let mut progress = true;
    while progress {
        progress = false;
        for bit in 0..out_len {
            while cols[bit].len() >= 3 {
                let a = cols[bit].remove(0);
                let b = cols[bit].remove(0);
                let d = cols[bit].remove(0);
                let (s, cy) = fa(c, a, b, d);
                if s != FALSE_WIRE {
                    cols[bit].push(s);
                }
                if cy != FALSE_WIRE && bit + 1 < out_len {
                    cols[bit + 1].push(cy);
                }
                progress = true;
            }
        }
    }

    // Final ripple-carry add over height <= 2 columns
    let mut a_row = vec![FALSE_WIRE; out_len];
    let mut b_row = vec![FALSE_WIRE; out_len];
    for bit in 0..out_len {
        if let Some(&w0) = cols[bit].first() {
            a_row[bit] = w0;
        }
        if let Some(&w1) = cols[bit].get(1) {
            b_row[bit] = w1;
        }
    }
    add_safe(c, &a_row, &b_row, out_len)
}

/// Dadda-tree unsigned multiplier for arbitrary bit widths `a.len()` and `b.len()`.
pub fn mul_dadda<C: CircuitContext>(c: &mut C, a: &[W], b: &[W]) -> Vec<W> {
    let out_len = a.len() + b.len();
    let mut cols: Vec<Vec<W>> = vec![Vec::new(); out_len];
    for (i, &ai) in a.iter().enumerate() {
        if ai == FALSE_WIRE {
            continue;
        }
        for (j, &bj) in b.iter().enumerate() {
            if bj == FALSE_WIRE {
                continue;
            }
            let prod = and_safe(c, ai, bj);
            if prod != FALSE_WIRE {
                cols[i + j].push(prod);
            }
        }
    }
    compress_columns(c, cols, out_len)
}

/// Compute `(|x0 - x1|, x0 < x1)` for `x0.len() = lo >= hi = x1.len()` using ONLY
/// `lo + (hi - 1)` AND gates (no 17th carry bit!).
fn abs_diff_safe<C: CircuitContext>(c: &mut C, x0: &[W], x1: &[W]) -> (Vec<W>, W) {
    let lo = x0.len();
    let hi = x1.len();
    assert!(lo >= hi && hi >= 1);
    let (d, ge) = sub_safe(c, x0, x1, lo);
    let neg = g::not(c, ge);
    let mut abs_d = vec![FALSE_WIRE; lo];
    abs_d[0] = d[0];
    if hi > 1 {
        let nd0 = g::not(c, d[0]);
        let mut carry = and_safe(c, nd0, neg);
        for i in 1..hi {
            let dxi = g::xor(c, d[i], neg);
            if i + 1 == hi {
                abs_d[i] = g::xor(c, dxi, carry);
            } else {
                let (s, cy) = ha(c, dxi, carry);
                abs_d[i] = s;
                carry = cy;
            }
        }
    }
    for i in hi..lo {
        abs_d[i] = g::xor(c, d[i], neg);
    }
    (abs_d, neg)
}

/// Signed Karatsuba + Karatsuba-Ofman shared overlap (`t = p0_hi + p1_lo`) multiplier!
/// Eliminates the carry bit `sa_c/sb_c` explosion and shares `p0_hi + p1_lo` across shifts `lo` and `2*lo`.
pub fn mul_signed_karatsuba_thresh<C: CircuitContext>(
    c: &mut C,
    a: &[W],
    b: &[W],
    thresh: usize,
) -> Vec<W> {
    assert_eq!(a.len(), b.len());
    let n = a.len();
    if n <= thresh {
        return mul_dadda(c, a, b);
    }
    let lo = n.div_ceil(2);
    let (a0, a1) = a.split_at(lo);
    let (b0, b1) = b.split_at(lo);

    let p0 = mul_signed_karatsuba_thresh(c, a0, b0, thresh); // 2*lo bits
    let p1 = mul_signed_karatsuba_thresh(c, a1, b1, thresh); // 2*hi bits
    let (da, sa) = abs_diff_safe(c, a0, a1);
    let (db, sb) = abs_diff_safe(c, b0, b1);
    let pm = mul_signed_karatsuba_thresh(c, &da, &db, thresh); // 2*lo bits

    // Shared overlap: p0 + B*(p0 + p1 + s*pm) + B^2*p1
    //   = p0_lo + B*(p0_lo + t + s*pm + B*(t + p1_hi) + B^2*p1_hi), where t = p0_hi + p1_lo.
    let p0_lo = &p0[..lo];
    let p0_hi = &p0[lo..];
    let p1_lo = &p1[..lo];
    let p1_hi = &p1[lo..];
    let t = add_safe(c, p0_hi, p1_lo, lo + 1);

    let top_w = 2 * n - lo;
    let diff_sign = g::xor(c, sa, sb);
    let sub_pm = g::not(c, diff_sign);
    let mut cols: Vec<Vec<W>> = vec![Vec::new(); top_w];
    for (i, &w) in p0_lo.iter().enumerate() {
        if w != FALSE_WIRE {
            cols[i].push(w);
        }
    }
    for (i, &w) in t.iter().enumerate() {
        if w != FALSE_WIRE {
            if i < top_w {
                cols[i].push(w);
            }
            if lo + i < top_w {
                cols[lo + i].push(w);
            }
        }
    }
    for (i, &w) in p1_hi.iter().enumerate() {
        if w != FALSE_WIRE {
            if lo + i < top_w {
                cols[lo + i].push(w);
            }
            if 2 * lo + i < top_w {
                cols[2 * lo + i].push(w);
            }
        }
    }
    for i in 0..top_w {
        let b_w = pm.get(i).copied().unwrap_or(FALSE_WIRE);
        let w = g::xor(c, b_w, sub_pm);
        if w != FALSE_WIRE {
            cols[i].push(w);
        }
    }
    if sub_pm != FALSE_WIRE {
        cols[0].push(sub_pm);
    }

    let hi_out = compress_columns(c, cols, top_w);
    let mut out = Vec::with_capacity(2 * n);
    out.extend_from_slice(p0_lo);
    out.extend_from_slice(&hi_out);
    out
}

/// Signed Karatsuba + shared overlap squarer (`(a0 - a1)^2` is always subtracted!).
pub fn square_signed_karatsuba_thresh<C: CircuitContext>(
    c: &mut C,
    a: &[W],
    thresh: usize,
) -> Vec<W> {
    let n = a.len();
    if n <= thresh {
        return square_dadda(c, a);
    }
    let lo = n.div_ceil(2);
    let (a0, a1) = a.split_at(lo);

    let s0 = square_signed_karatsuba_thresh(c, a0, thresh); // 2*lo bits
    let s1 = square_signed_karatsuba_thresh(c, a1, thresh); // 2*hi bits
    let (da, _) = abs_diff_safe(c, a0, a1);
    let sm = square_signed_karatsuba_thresh(c, &da, thresh); // 2*lo bits

    let s0_lo = &s0[..lo];
    let s0_hi = &s0[lo..];
    let s1_lo = &s1[..lo];
    let s1_hi = &s1[lo..];
    let t = add_safe(c, s0_hi, s1_lo, lo + 1);

    let top_w = 2 * n - lo;
    let mut cols: Vec<Vec<W>> = vec![Vec::new(); top_w];
    for (i, &w) in s0_lo.iter().enumerate() {
        if w != FALSE_WIRE {
            cols[i].push(w);
        }
    }
    for (i, &w) in t.iter().enumerate() {
        if w != FALSE_WIRE {
            if i < top_w {
                cols[i].push(w);
            }
            if lo + i < top_w {
                cols[lo + i].push(w);
            }
        }
    }
    for (i, &w) in s1_hi.iter().enumerate() {
        if w != FALSE_WIRE {
            if lo + i < top_w {
                cols[lo + i].push(w);
            }
            if 2 * lo + i < top_w {
                cols[2 * lo + i].push(w);
            }
        }
    }
    // Always subtract sm: add (~sm) + (1s in sm.len()..top_w) + 1.
    for (i, &w) in sm.iter().enumerate() {
        let nw = g::not(c, w);
        if nw != FALSE_WIRE {
            cols[i].push(nw);
        }
    }
    for slot in &mut cols[sm.len()..top_w] {
        slot.push(TRUE_WIRE);
    }
    cols[0].push(TRUE_WIRE);

    let hi_out = compress_columns(c, cols, top_w);
    let mut out = Vec::with_capacity(2 * n);
    out.extend_from_slice(s0_lo);
    out.extend_from_slice(&hi_out);
    out
}

/// Parameterized Karatsuba + Dadda multiplier with `(n + 1)`-bit fused `cross` tree
/// (avoids both the 2 extra ripple adders of unfused Karatsuba AND the `2n`-bit sign-extension bloat!).
pub fn mul_karatsuba_dadda_thresh<C: CircuitContext>(
    c: &mut C,
    a: &[W],
    b: &[W],
    thresh: usize,
) -> Vec<W> {
    assert_eq!(a.len(), b.len());
    let n = a.len();
    if n <= thresh {
        return mul_dadda(c, a, b);
    }
    let lo = n / 2;
    let hi = n - lo;
    let (a0, a1) = a.split_at(lo);
    let (b0, b1) = b.split_at(lo);

    let p0 = mul_karatsuba_dadda_thresh(c, a0, b0, thresh); // 2*lo bits
    let p1 = mul_karatsuba_dadda_thresh(c, a1, b1, thresh); // 2*hi bits

    let (sa, sa_c) = add_c_safe(c, a0, a1, FALSE_WIRE, hi, true);
    let (sb, sb_c) = add_c_safe(c, b0, b1, FALSE_WIRE, hi, true);
    // Compute low `cross_w = n + 1` bits of (sa + sa_c*2^hi) * (sb + sb_c*2^hi),
    // then `cross = pm - (p0 + p1)` (clean ripple path uses fewer ANDs than 4-row compression).
    let cross_w = n + 1;
    let pm_lo = mul_karatsuba_dadda_thresh(c, &sa, &sb, thresh); // 2*hi bits
    let mut pm_cols: Vec<Vec<W>> = vec![Vec::new(); cross_w];
    for (i, &w) in pm_lo.iter().enumerate() {
        if i < cross_w && w != FALSE_WIRE {
            pm_cols[i].push(w);
        }
    }
    for i in 0..hi {
        if hi + i < cross_w {
            let t1 = and_safe(c, sa_c, sb[i]);
            let t2 = and_safe(c, sb_c, sa[i]);
            if t1 != FALSE_WIRE {
                pm_cols[hi + i].push(t1);
            }
            if t2 != FALSE_WIRE {
                pm_cols[hi + i].push(t2);
            }
        }
    }
    if 2 * hi < cross_w {
        let cc = and_safe(c, sa_c, sb_c);
        if cc != FALSE_WIRE {
            pm_cols[2 * hi].push(cc);
        }
    }
    let pm = compress_columns(c, pm_cols, cross_w);
    let p0_plus_p1 = add_safe(c, &p0, &p1, cross_w);
    let cross = sub_no_borrow_safe(c, &pm, &p0_plus_p1, cross_w);

    // Final combine: (p0 || p1) + (cross << lo) — p0 and p1 are disjoint!
    let out_len = 2 * n;
    let mut base = Vec::with_capacity(out_len);
    base.extend_from_slice(&p0);
    base.extend_from_slice(&p1);
    let mut out = Vec::with_capacity(out_len);
    out.extend_from_slice(&base[..lo]);
    let hi_sum = add_safe(c, &base[lo..], &cross, out_len - lo);
    out.extend_from_slice(&hi_sum);
    out
}

pub fn mul_karatsuba_dadda<C: CircuitContext>(c: &mut C, a: &[W], b: &[W]) -> Vec<W> {
    mul_signed_karatsuba_thresh(c, a, b, 8)
}

/// Dadda-tree dedicated unsigned squarer: diagonal `a[i]^2 = a[i]` costs 0 ANDs,
/// off-diagonal `2 * a[i] * a[j]` (`i < j`) costs only `n*(n-1)/2` ANDs.
pub fn square_dadda<C: CircuitContext>(c: &mut C, a: &[W]) -> Vec<W> {
    let n = a.len();
    let out_len = 2 * n;
    let mut cols: Vec<Vec<W>> = vec![Vec::new(); out_len];
    for i in 0..n {
        if a[i] == FALSE_WIRE {
            continue;
        }
        cols[2 * i].push(a[i]);
        for j in (i + 1)..n {
            if a[j] == FALSE_WIRE {
                continue;
            }
            let p = and_safe(c, a[i], a[j]);
            if p != FALSE_WIRE {
                cols[i + j + 1].push(p);
            }
        }
    }
    compress_columns(c, cols, out_len)
}

/// Parameterized Karatsuba + Dadda squarer with `(n + 1)`-bit fused `cross` tree.
pub fn square_karatsuba_dadda_thresh<C: CircuitContext>(
    c: &mut C,
    a: &[W],
    thresh: usize,
) -> Vec<W> {
    let n = a.len();
    if n <= thresh {
        return square_dadda(c, a);
    }
    let lo = n / 2;
    let hi = n - lo;
    let (a0, a1) = a.split_at(lo);

    let s0 = square_karatsuba_dadda_thresh(c, a0, thresh);
    let s1 = square_karatsuba_dadda_thresh(c, a1, thresh);
    let (sa, sa_c) = add_c_safe(c, a0, a1, FALSE_WIRE, hi, true);
    let cross_w = n + 1;
    let sm_lo = square_karatsuba_dadda_thresh(c, &sa, thresh);
    let mut sm_cols: Vec<Vec<W>> = vec![Vec::new(); cross_w];
    for (i, &w) in sm_lo.iter().enumerate() {
        if i < cross_w && w != FALSE_WIRE {
            sm_cols[i].push(w);
        }
    }
    for i in 0..hi {
        if hi + 1 + i < cross_w {
            let t = and_safe(c, sa_c, sa[i]);
            if t != FALSE_WIRE {
                sm_cols[hi + 1 + i].push(t);
            }
        }
    }
    if 2 * hi < cross_w && sa_c != FALSE_WIRE {
        sm_cols[2 * hi].push(sa_c);
    }
    let sm = compress_columns(c, sm_cols, cross_w);
    let s0_plus_s1 = add_safe(c, &s0, &s1, cross_w);
    let cross = sub_no_borrow_safe(c, &sm, &s0_plus_s1, cross_w);

    let out_len = 2 * n;
    let mut base = Vec::with_capacity(out_len);
    base.extend_from_slice(&s0);
    base.extend_from_slice(&s1);
    let mut out = Vec::with_capacity(out_len);
    out.extend_from_slice(&base[..lo]);
    let hi_sum = add_safe(c, &base[lo..], &cross, out_len - lo);
    out.extend_from_slice(&hi_sum);
    out
}

pub fn square_karatsuba_dadda<C: CircuitContext>(c: &mut C, a: &[W]) -> Vec<W> {
    square_signed_karatsuba_thresh(c, a, 16)
}

/// Constant-folded unreduced 31x31 -> 62-bit product.
pub fn mul_raw31<C: CircuitContext>(c: &mut C, a: &[W], b: &[W]) -> Vec<W> {
    assert_eq!(a.len(), BITS);
    assert_eq!(b.len(), BITS);
    match (as_const_u31(a), as_const_u31(b)) {
        (Some(x), Some(y)) => g::const_bits(x as u128 * y as u128, 62),
        (Some(k), None) => raw_const_dadda(c, b, k, 62),
        (None, Some(k)) => raw_const_dadda(c, a, k, 62),
        (None, None) => {
            if a == b {
                square_raw31(c, a)
            } else {
                mul_karatsuba_dadda(c, a, b)
            }
        }
    }
}

/// Constant-folded unreduced 31-bit squaring -> 62-bit product.
pub fn square_raw31<C: CircuitContext>(c: &mut C, a: &[W]) -> Vec<W> {
    assert_eq!(a.len(), BITS);
    if let Some(x) = as_const_u31(a) {
        return g::const_bits(x as u128 * x as u128, 62);
    }
    square_karatsuba_dadda(c, a)
}

fn raw_const_dadda<C: CircuitContext>(c: &mut C, a: &[W], k: u32, out_len: usize) -> Vec<W> {
    if k == 0 {
        return vec![FALSE_WIRE; out_len];
    }
    let mut cols: Vec<Vec<W>> = vec![Vec::new(); out_len];
    for i in 0..32 {
        if (k >> i) & 1 == 1 {
            for (j, &aj) in a.iter().enumerate() {
                if i + j < out_len && aj != FALSE_WIRE {
                    cols[i + j].push(aj);
                }
            }
        }
    }
    compress_columns(c, cols, out_len)
}

#[inline]
pub fn as_const_u31(a: &[W]) -> Option<u32> {
    let mut v = 0u32;
    for (i, &w) in a.iter().enumerate() {
        if w == TRUE_WIRE {
            v |= 1u32 << i;
        } else if w != FALSE_WIRE {
            return None;
        }
    }
    Some(v)
}

/// Check `x >= P` for a 31-bit wire vector (`x >= 0x7f00_0001` iff `x[24..31] == 0x7f && x[0..24] != 0`).
pub fn is_ge_p_u31<C: CircuitContext>(c: &mut C, x: &[W]) -> W {
    assert_eq!(x.len(), BITS);
    let top = and_all_safe(c, &x[24..31]);
    let low = or_all_safe(c, &x[..24]);
    and_safe(c, top, low)
}

pub fn or_all_safe<C: CircuitContext>(c: &mut C, ws: &[W]) -> W {
    let mut layer: Vec<W> = ws.iter().copied().filter(|&w| w != FALSE_WIRE).collect();
    if layer.is_empty() {
        return FALSE_WIRE;
    }
    if layer.contains(&TRUE_WIRE) {
        return TRUE_WIRE;
    }
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            next.push(if pair.len() == 2 {
                or_safe(c, pair[0], pair[1])
            } else {
                pair[0]
            });
        }
        layer = next;
    }
    layer[0]
}

pub fn and_all_safe<C: CircuitContext>(c: &mut C, ws: &[W]) -> W {
    let mut layer: Vec<W> = ws.iter().copied().filter(|&w| w != TRUE_WIRE).collect();
    if layer.is_empty() {
        return TRUE_WIRE;
    }
    if layer.contains(&FALSE_WIRE) {
        return FALSE_WIRE;
    }
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            next.push(if pair.len() == 2 {
                and_safe(c, pair[0], pair[1])
            } else {
                pair[0]
            });
        }
        layer = next;
    }
    layer[0]
}

/// Canonicalize a semi-canonical 31-bit value `x in [0, 2^31)` into `[0, P)` using ONLY ~60 ANDs:
/// if `x >= P`, adds `-P mod 2^31 = 0x00ff_ffff` (just `[ge_p; 24] ++ [0; 7]`).
pub fn canonicalize_u31<C: CircuitContext>(c: &mut C, x: &[W]) -> Fe {
    assert_eq!(x.len(), BITS);
    if let Some(v) = as_const_u31(x) {
        return Fe::constant(v % P);
    }
    let ge_p = is_ge_p_u31(c, x);
    let mut neg_p_mask = vec![FALSE_WIRE; BITS];
    for b in &mut neg_p_mask[..24] {
        *b = ge_p;
    }
    Fe(add_safe(c, x, &neg_p_mask, BITS))
}

/// Given `u in [0, 2^31)` and `v in [0, 2^31)`, return `(u - v) mod p` as a semi-canonical
/// 31-bit value in `[0, 2^31)` using ONLY ~68 ANDs!
///
/// Exactness theorem (for all `u, v in [0, 2^31)`):
/// Let `(d, ge) = u - v mod 2^31`, `borrow = !ge`.
/// - If `borrow == 0`: `u - v = d in [0, 2^31)`. Add 0.
/// - If `borrow == 1` and `d[24..31] != 0`: `d >= 2^24`, so `u - v = d - 2^31 in [-p+1, -1]`.
///   Adding `p = 0x7f00_0001` mod `2^31` gives `u - v + p in [1, p - 1]`.
/// - If `borrow == 1` and `d[24..31] == 0`: `0 <= d <= 2^24 - 1`, so
///   `u - v = d - 2^31 in [-p - 2^24 + 1, -p]`.
///   Adding `2p mod 2^31 = 0x7e00_0002` gives `u - v + 2p in [p - 2^24 + 1, p] ⊂ [0, 2^31)`.
pub fn sub_u31_to_u31<C: CircuitContext>(c: &mut C, u: &[W], v: &[W]) -> Vec<W> {
    assert_eq!(u.len(), BITS);
    assert_eq!(v.len(), BITS);
    let (d, ge) = sub_safe(c, u, v, BITS);
    let borrow = g::not(c, ge);
    let top_nonzero = or_all_safe(c, &d[24..31]);
    let top_zero = g::not(c, top_nonzero);
    let need_2p = and_safe(c, borrow, top_zero);
    // Since need_2p => borrow, need_1p = borrow & !need_2p = borrow ^ need_2p (FREE XOR!)
    let need_1p = g::xor(c, borrow, need_2p);

    // corr = 0 (borrow=0), P = 0x7f00_0001 (need_1p=1), or 2P mod 2^31 = 0x7e00_0002 (need_2p=1)
    let mut corr = vec![FALSE_WIRE; BITS];
    corr[0] = need_1p;
    corr[1] = need_2p;
    corr[24] = need_1p;
    for b in &mut corr[25..31] {
        *b = borrow;
    }
    add_safe(c, &d, &corr, BITS)
}

/// Exact Solinas reduction of ANY 62-bit unsigned integer `x < 2^62` to a semi-canonical
/// 31-bit residue in `[0, 2^31)` using ONLY ~150 ANDs (vs ~320+ for Barrett)!
///
/// Uses `2^{31 + 7k} ≡ 2^{24} - sum_{j=0..=k} 2^{7j} (mod p)`:
/// Split `x = a + b*2^24 + c*2^31 + d*2^38 + e*2^45 + f*2^52 + g*2^59`.
pub fn reduce62_to_u31<C: CircuitContext>(c: &mut C, x: &[W]) -> Vec<W> {
    assert_eq!(x.len(), 62);
    // Fast constant check
    if x.iter().all(|&w| w == FALSE_WIRE || w == TRUE_WIRE) {
        let mut val = 0u64;
        for (i, &w) in x.iter().enumerate() {
            if w == TRUE_WIRE {
                val |= 1u64 << i;
            }
        }
        return g::const_bits((val % P as u64) as u128, BITS);
    }

    let a = &x[0..24];
    let b = &x[24..31];
    let cc = &x[31..38];
    let d = &x[38..45];
    let e = &x[45..52];
    let ff = &x[52..59];
    let gg = &x[59..62];

    // Prefix sums of the 7-bit high limbs:
    // s4 = g (3 bits, <= 7)
    // s3 = f + s4 (8 bits, <= 134)
    // s2 = e + s3 (9 bits, <= 261)
    // s1 = d + s2 (9 bits, <= 388)
    // s0 = c + s1 (10 bits, <= 515)
    // s_hi = b + s0 (10 bits, <= 642)
    let s4 = gg;
    let s3 = add_safe(c, ff, s4, 8);
    let s2 = add_safe(c, e, &s3, 9);
    let s1 = add_safe(c, d, &s2, 9);
    let s0 = add_safe(c, cc, &s1, 10);
    let s_hi = add_safe(c, b, &s0, 10);

    // Fold s_hi * 2^24: write s_hi = r_hi + q_hi * 2^7 (r_hi: 7 bits <= 127, q_hi: 3 bits <= 5).
    // s_hi * 2^24 ≡ (r_hi + q_hi) * 2^24 - q_hi (mod p).
    let r_hi = &s_hi[0..7];
    let q_hi = &s_hi[7..10];
    let (r1, c1) = add_c_safe(c, r_hi, q_hi, FALSE_WIRE, 7, true);
    // If c1 == 1, r1 <= 4, so r1 + c1 <= 5 < 8 — bits 3..7 of r1 NEVER change!
    let mut r2 = r1.clone();
    let lo3 = add_safe(c, &r1[..3], &[c1], 3);
    r2[..3].copy_from_slice(&lo3);
    // U = a || r2 in [0, 2^31) — ZERO ANDs!
    let mut u = Vec::with_capacity(BITS);
    u.extend_from_slice(a);
    u.extend_from_slice(&r2);

    // Fused 33-bit two's-complement Dadda tree for:
    //   Z = U + P - (s0 + s1*2^7 + s2*2^14 + s3*2^21 + s4*2^28 + q_hi + c1)  (mod 2^33)
    // Eliminates assembling V, reducing V[31], and subtracting U - V' separately!
    // Exact range of signed Z for ALL x < 2^62:
    //   [-33,686,535,  2^32 - 2^24]
    // - Z < 0            <=> Z[32]==1 (and Z[31]==1): add +P = 0x7f00_0001  -> [P - 33.7M, P - 1]
    // - Z >= 2^31        <=> Z[32]==0 && Z[31]==1:    add -P = 0x00ff_ffff  -> [2^24 - 1, 2^31 - 1]
    // - 0 <= Z < 2^31    <=> Z[32]==0 && Z[31]==0:    add 0                 -> [0, 2^31 - 1]
    const W33: usize = 33;
    const M33: u64 = (1u64 << W33) - 1;
    let mut cols: Vec<Vec<W>> = vec![Vec::new(); W33];
    for (i, &w) in u.iter().enumerate() {
        if w != FALSE_WIRE {
            cols[i].push(w);
        }
    }
    let mut const_acc: u64 = P as u64;
    let mut sub_shifted = |bits: &[W], shift: usize| {
        // -(bits << shift) mod 2^33 = (~bits_shifted) + (1 << shift)
        const_acc = const_acc.wrapping_add(1u64 << shift) & M33;
        for pos in shift..W33 {
            let idx = pos - shift;
            if idx < bits.len() {
                let nb = g::not(c, bits[idx]);
                if nb == TRUE_WIRE {
                    const_acc = const_acc.wrapping_add(1u64 << pos) & M33;
                } else if nb != FALSE_WIRE {
                    cols[pos].push(nb);
                }
            } else {
                const_acc = const_acc.wrapping_add(1u64 << pos) & M33;
            }
        }
    };
    sub_shifted(&s0, 0);
    sub_shifted(&s1, 7);
    sub_shifted(&s2, 14);
    sub_shifted(&s3, 21);
    sub_shifted(s4, 28);
    sub_shifted(q_hi, 0);
    sub_shifted(&[c1], 0);
    for pos in 0..W33 {
        if (const_acc >> pos) & 1 == 1 {
            cols[pos].push(TRUE_WIRE);
        }
    }
    let z = compress_columns(c, cols, W33);

    let add_p = z[32];
    let not_z32 = g::not(c, z[32]);
    let sub_p = and_safe(c, not_z32, z[31]);
    // corr = add_p ? 0x7f00_0001 : (sub_p ? 0x00ff_ffff : 0).
    // Note add_p => z[31]==1, so (add_p | sub_p) == z[31] (0 ANDs!).
    let mut corr = vec![FALSE_WIRE; BITS];
    corr[0] = z[31];
    for slot in &mut corr[1..24] {
        *slot = sub_p;
    }
    for slot in &mut corr[24..31] {
        *slot = add_p;
    }
    add_safe(c, &z[..BITS], &corr, BITS)
}

/// Exact Solinas reduction of ANY 62-bit unsigned integer `x < 2^62` to canonical `[0, P)`.
pub fn reduce62_canonical<C: CircuitContext>(c: &mut C, x: &[W]) -> Fe {
    let u31 = reduce62_to_u31(c, x);
    canonicalize_u31(c, &u31)
}

/// Exact Solinas reduction of a `w`-bit unsigned integer (`31 <= w <= 38`, i.e., `x < 2^38 = 128*2^31`)
/// to a semi-canonical 31-bit residue in `[0, 2^31)` using ONLY ~75–95 ANDs!
///
/// Write `x = a + b*2^24 + cc*2^31` (`a`: 24 bits, `b`: 7 bits, `cc`: <= 7 bits).
/// `x ≡ a + (b + cc)*2^24 - cc (mod p)`.
pub fn reduce_small_to_u31<C: CircuitContext>(c: &mut C, x: &[W]) -> Vec<W> {
    assert!(x.len() >= BITS && x.len() <= 38);
    if x.len() == BITS {
        return x.to_vec();
    }
    if x.iter().all(|&w| w == FALSE_WIRE || w == TRUE_WIRE) {
        let mut val = 0u64;
        for (i, &w) in x.iter().enumerate() {
            if w == TRUE_WIRE {
                val |= 1u64 << i;
            }
        }
        return g::const_bits((val % P as u64) as u128, BITS);
    }

    let a = &x[0..24];
    let b = &x[24..31];
    let cc = &x[31..]; // k = 1..=7 bits, <= 2^k - 1
    let k = cc.len();
    let (r1, c1) = add_c_safe(c, b, cc, FALSE_WIRE, 7, true);
    // When c1 == 1, r1 <= 2^k - 2, so r1 + c1 < 2^k: bits k..7 of r1 NEVER change!
    let mut r2 = r1.clone();
    let r2_lo = add_safe(c, &r1[..k], &[c1], k);
    r2[..k].copy_from_slice(&r2_lo);
    let mut u = Vec::with_capacity(BITS);
    u.extend_from_slice(a);
    u.extend_from_slice(&r2);

    // v = cc + c1 <= 2^k -> fits in vb = k + 1 <= 8 bits!
    let vb = k + 1;
    let v_lo = add_safe(c, cc, &[c1], vb);
    let mut v = vec![FALSE_WIRE; BITS];
    v[..vb].copy_from_slice(&v_lo);
    // Subtract d = (u - v) mod 2^31.
    // Exact zero-ripple KoalaBear +P correction (saves 22..27 ANDs per call!):
    // When borrow == 1 (u < v <= 2^k), u - v in [-2^k, -1], so d[vb..31] are ALL 1s!
    // Adding +P = 0x7f00_0001 only needs a vb-bit increment `d[0..vb] + borrow -> (lo, cy)`:
    // - bits vb..24: `d[i] ^ cy` (0 ANDs!)
    // - bit 24: `d[24] ^ (borrow ^ cy)` (0 ANDs!)
    // - bits 25..31: `d[25..31]` unchanged (0 gates!)
    let (d, ge) = sub_safe(c, &u, &v, BITS);
    let borrow = g::not(c, ge);
    let (out_lo, cy) = add_c_safe(c, &d[..vb], &[borrow], FALSE_WIRE, vb, true);
    let flip24 = g::xor(c, borrow, cy);
    let mut out = Vec::with_capacity(BITS);
    out.extend_from_slice(&out_lo);
    for i in vb..24 {
        out.push(g::xor(c, d[i], cy));
    }
    out.push(g::xor(c, d[24], flip24));
    out.extend_from_slice(&d[25..BITS]);
    out
}

pub fn reduce_small_canonical<C: CircuitContext>(c: &mut C, x: &[W]) -> Fe {
    let u31 = reduce_small_to_u31(c, x);
    canonicalize_u31(c, &u31)
}

/// Exact Solinas reduction of ANY wide unsigned integer `x` of up to 69 bits to canonical `[0, P)`.
/// Splits `x = x_lo (62 bits) + x_hi (<= 7 bits) * 2^62`, reduces `x_lo` via Solinas,
/// folds `x_hi * 2^62 mod p` via `2^62 ≡ 2^24 - 2^17 - 2^10 - 2^3 - ...`, or ANF table + add.
pub fn reduce_wide_canonical<C: CircuitContext>(c: &mut C, x: &[W]) -> Fe {
    assert!(x.len() <= 69);
    if x.len() <= 38 {
        let mut padded = x.to_vec();
        if padded.len() < BITS {
            padded.resize(BITS, FALSE_WIRE);
        }
        return reduce_small_canonical(c, &padded);
    }
    if x.len() <= 62 {
        let mut padded = x.to_vec();
        padded.resize(62, FALSE_WIRE);
        return reduce62_canonical(c, &padded);
    }
    // Split into low 62 bits + high k <= 7 bits.
    let lo_u31 = reduce62_to_u31(c, &x[..62]);
    let hi = &x[62..];
    // 2^62 mod p:
    let two62 = ((1u128 << 62) % P as u128) as u32;
    // hi is <= 7 bits (< 128), so hi * two62 < 128 * p < 2^38!
    // Compute hi * two62 in 38 bits via Dadda (ONLY hi.len() <= 7 rows!) and add to lo_u31,
    // then ONE reduce_small_canonical!
    let mut cols: Vec<Vec<W>> = vec![Vec::new(); 38];
    for (i, &w) in lo_u31.iter().enumerate() {
        cols[i].push(w);
    }
    for (i, &hi_bit) in hi.iter().enumerate() {
        if hi_bit == FALSE_WIRE {
            continue;
        }
        for bit in 0..BITS {
            if (two62 >> bit) & 1 == 1 {
                cols[i + bit].push(hi_bit);
            }
        }
    }
    let sum38 = compress_columns(c, cols, 38);
    reduce_small_canonical(c, &sum38)
}

/// Canonical `a + b mod p` using masked `-P mod 2^31 = 0x00ff_ffff` (~90 ANDs).
pub fn add_mod<C: CircuitContext>(c: &mut C, a: &Fe, b: &Fe) -> Fe {
    match (a.as_constant(), b.as_constant()) {
        (Some(x), Some(y)) => return Fe::constant(addp(x, y)),
        (Some(0), None) => return b.clone(),
        (None, Some(0)) => return a.clone(),
        _ => {}
    }
    if a.0 == b.0 {
        return double_mod(c, a);
    }
    let (s, cy) = add_c_safe(c, &a.0, &b.0, FALSE_WIRE, BITS, true);
    let ge_low = is_ge_p_u31(c, &s);
    let ge = or_safe(c, cy, ge_low);
    let mut neg_p = vec![FALSE_WIRE; BITS];
    for slot in &mut neg_p[..24] {
        *slot = ge;
    }
    Fe(add_safe(c, &s, &neg_p, BITS))
}

/// Canonical `a - b mod p` using masked `+P = 0x7f00_0001` (ONLY **61 ANDs** vs 93 in M14!).
pub fn sub_mod<C: CircuitContext>(c: &mut C, a: &Fe, b: &Fe) -> Fe {
    match (a.as_constant(), b.as_constant()) {
        (Some(x), Some(y)) => return Fe::constant(subp(x, y)),
        (None, Some(0)) => return a.clone(),
        _ => {}
    }
    if a.0 == b.0 {
        return Fe::zero();
    }
    let (d, ge) = sub_safe(c, &a.0, &b.0, BITS);
    let borrow = g::not(c, ge);
    let mut p_mask = vec![FALSE_WIRE; BITS];
    p_mask[0] = borrow;
    for slot in &mut p_mask[24..31] {
        *slot = borrow;
    }
    Fe(add_safe(c, &d, &p_mask, BITS))
}

/// Canonical `2 * a mod p` (~59 ANDs).
pub fn double_mod<C: CircuitContext>(c: &mut C, a: &Fe) -> Fe {
    if let Some(x) = a.as_constant() {
        return Fe::constant(addp(x, x));
    }
    let cy = a.0[30];
    let mut s = Vec::with_capacity(BITS);
    s.push(FALSE_WIRE);
    s.extend_from_slice(&a.0[..30]);
    let ge_low = is_ge_p_u31(c, &s);
    let ge = or_safe(c, cy, ge_low);
    let mut neg_p = vec![FALSE_WIRE; BITS];
    for slot in &mut neg_p[..24] {
        *slot = ge;
    }
    Fe(add_safe(c, &s, &neg_p, BITS))
}

pub fn neg_mod<C: CircuitContext>(c: &mut C, a: &Fe) -> Fe {
    if let Some(x) = a.as_constant() {
        return Fe::constant(subp(0, x));
    }
    sub_mod(c, &Fe::zero(), a)
}

/// Optimized canonical `a * b mod p` (Karatsuba+Dadda + Solinas).
pub fn mul_mod<C: CircuitContext>(c: &mut C, a: &Fe, b: &Fe) -> Fe {
    match (a.as_constant(), b.as_constant()) {
        (Some(x), Some(y)) => return Fe::constant(mulp(x, y)),
        (Some(0), None) | (None, Some(0)) => return Fe::zero(),
        (Some(1), None) => return b.clone(),
        (None, Some(1)) => return a.clone(),
        (Some(2), None) => return double_mod(c, b),
        (None, Some(2)) => return double_mod(c, a),
        (Some(k), None) => return mul_const_fast(c, b, k),
        (None, Some(k)) => return mul_const_fast(c, a, k),
        _ => {}
    }
    if a.0 == b.0 {
        return square_mod(c, a);
    }
    let raw = mul_raw31(c, &a.0, &b.0);
    reduce62_canonical(c, &raw)
}

/// Optimized canonical `a^2 mod p` (dedicated Karatsuba+Dadda squarer + Solinas).
pub fn square_mod<C: CircuitContext>(c: &mut C, a: &Fe) -> Fe {
    if let Some(x) = a.as_constant() {
        return Fe::constant(mulp(x, x));
    }
    let raw = square_raw31(c, &a.0);
    reduce62_canonical(c, &raw)
}

/// Semi-canonical cube `x^3 mod p` taking `x in [0, 2^31)` and returning `y in [0, 2^31)`.
/// Skips canonical `< p` reduction on BOTH `x^2` and `x^3` (~120 ANDs saved per S-box!).
pub fn cube_u31<C: CircuitContext>(c: &mut C, x: &[W]) -> Vec<W> {
    assert_eq!(x.len(), BITS);
    if let Some(v) = as_const_u31(x) {
        let vm = v % P;
        return g::const_bits(mulp(mulp(vm, vm), vm) as u128, BITS);
    }
    let x2_raw = square_raw31(c, x);
    let x2 = reduce62_to_u31(c, &x2_raw);
    let x3_raw = mul_raw31(c, &x2, x);
    reduce62_to_u31(c, &x3_raw)
}

/// Exact zero-reduction `x / 2^k mod p` for `1 <= k <= 24`!
///
/// Works for BOTH canonical `x in [0, p)` (output guaranteed `< p`!) AND semi-canonical
/// `x in [0, 2^31)` (output guaranteed `< 2^31`!).
///
/// Proof (`p = 127 * 2^24 + 1`):
/// Write `x = q * 2^k + r` (`0 <= r < 2^k`). Let `m = (2^k - r) mod 2^k` and `nz = (r != 0)`.
/// Then `r + m = nz * 2^k`, and:
///   `y = (x + m * p) / 2^k = q + nz + m * 127 * 2^{24 - k}`.
/// Clearly `2^k * y ≡ x (mod p)`. Moreover:
/// - If `x < p`: `2^k * y <= (p - 1) + (2^k - 1)*p = 2^k*p - 1  =>  y < p`.
/// - If `x < 2^31`: `2^k * y <= (2^31 - 1) + (2^k - 1)*p < 2^k * 2^31  =>  y < 2^31`.
pub fn div_pow2_u31<C: CircuitContext>(c: &mut C, x: &[W], k: usize) -> Vec<W> {
    assert!((1..=24).contains(&k));
    assert_eq!(x.len(), BITS);
    if let Some(v) = as_const_u31(x) {
        let inv2 = (P + 1) / 2;
        let mut cur = v % P;
        for _ in 0..k {
            cur = mulp(cur, inv2);
        }
        return g::const_bits(cur as u128, BITS);
    }
    if k == 1 {
        // Specialized halve: m = r = x[0], nz = x[0], y = (x >> 1) + x[0] * (127 * 2^23 + 1)
        let r0 = x[0];
        let mut q = Vec::with_capacity(BITS);
        q.extend_from_slice(&x[1..BITS]);
        q.push(FALSE_WIRE);
        let half = (P + 1) / 2; // 0x3f80_0001
        let add_bits: Vec<W> = (0..BITS)
            .map(|i| if (half >> i) & 1 == 1 { r0 } else { FALSE_WIRE })
            .collect();
        return add_safe(c, &q, &add_bits, BITS);
    }

    let r = &x[0..k];
    let q = &x[k..BITS]; // 31 - k bits
    let nz = or_all_safe(c, r);

    // m = (-r) mod 2^k = (~r + 1) mod 2^k
    let neg_r: Vec<W> = r.iter().map(|&w| g::not(c, w)).collect();
    let m = add_c_safe(c, &neg_r, &vec![FALSE_WIRE; k], TRUE_WIRE, k, false).0;

    // m * 127 = (m << 7) - m  (exact width k + 7 bits, non-negative since m >= 0)
    let mut m_sh7 = vec![FALSE_WIRE; k + 7];
    m_sh7[7..7 + k].copy_from_slice(&m);
    let m127 = sub_no_borrow_safe(c, &m_sh7, &m, k + 7);

    // y = q + nz + (m127 << (24 - k))  (fits strictly in 31 bits!)
    let shift = 24 - k;
    let mut cols: Vec<Vec<W>> = vec![Vec::new(); BITS];
    for (i, &w) in q.iter().enumerate() {
        cols[i].push(w);
    }
    cols[0].push(nz);
    for (i, &w) in m127.iter().enumerate() {
        cols[shift + i].push(w);
    }
    compress_columns(c, cols, BITS)
}

/// Fast 32-bit -> u31 reduction when input `x < P + 2^31` (e.g., `canon_sum + u31_term`):
/// if `x[31] == 1`, `x[0..31] < P`, so `x - P = x[0..31] + (2^24 - 1) < 2^31` in ONLY **30 ANDs**!
pub fn reduce32_lt_p_plus_2p31<C: CircuitContext>(c: &mut C, x: &[W]) -> Vec<W> {
    assert_eq!(x.len(), 32);
    let cy = x[31];
    let mut adj = vec![FALSE_WIRE; BITS];
    for slot in &mut adj[..24] {
        *slot = cy;
    }
    add_safe(c, &x[..BITS], &adj, BITS)
}

/// Shared 33-bit two's-complement -> semi-canonical `u31` correction for any signed
/// `Z in [-(P - 1), 2^32 - 2^24]`.
/// Since `Z < 0 => Z > -2^31`, `z[32] == 1` implies `z[31] == 1`, so `add_p | sub_p == z[31]`.
#[inline]
fn signed33_to_u31<C: CircuitContext>(c: &mut C, z: &[W]) -> Vec<W> {
    assert_eq!(z.len(), 33);
    let add_p = z[32];
    let not_z32 = g::not(c, z[32]);
    let sub_p = and_safe(c, not_z32, z[31]);
    let mut corr = vec![FALSE_WIRE; BITS];
    corr[0] = z[31];
    for slot in &mut corr[1..24] {
        *slot = sub_p;
    }
    for slot in &mut corr[24..31] {
        *slot = add_p;
    }
    add_safe(c, &z[..BITS], &corr, BITS)
}

/// Fused `sum_canon + rc + (x / 2^k) mod p` (`1 <= k <= 24`, `sum < P`, `rc < P`, `x < 2^31`)
/// using the exact KoalaBear identity `x / 2^k ≡ q + r*2^{24-k} - r*2^{31-k} (mod p)`
/// (ZERO `nz`, ZERO `m = -r mod 2^k`, ZERO `m127`!).
pub fn add_div_pow2_rc_u31<C: CircuitContext>(
    c: &mut C,
    sum: &[W],
    x: &[W],
    k: usize,
    rc: u32,
) -> Vec<W> {
    assert!((1..=24).contains(&k));
    const W33: usize = 33;
    const M33: u64 = (1u64 << W33) - 1;
    let r = &x[0..k];
    let q = &x[k..BITS];
    let sh_pos = 24 - k;
    let sh_neg = 31 - k;

    let mut cols: Vec<Vec<W>> = vec![Vec::new(); W33];
    for (i, &w) in sum.iter().enumerate() {
        if w != FALSE_WIRE {
            cols[i].push(w);
        }
    }
    for (i, &w) in q.iter().enumerate() {
        if w != FALSE_WIRE {
            cols[i].push(w);
        }
    }
    for (i, &w) in r.iter().enumerate() {
        if w != FALSE_WIRE {
            cols[sh_pos + i].push(w);
        }
    }
    let mut const_acc: u64 = if rc == 0 {
        0
    } else {
        (rc as u64 + P as u64) & M33
    };
    // Subtract (r << sh_neg) mod 2^33
    const_acc = const_acc.wrapping_add(1u64 << sh_neg) & M33;
    for pos in sh_neg..W33 {
        let idx = pos - sh_neg;
        if idx < k {
            let nb = g::not(c, r[idx]);
            if nb == TRUE_WIRE {
                const_acc = const_acc.wrapping_add(1u64 << pos) & M33;
            } else if nb != FALSE_WIRE {
                cols[pos].push(nb);
            }
        } else {
            const_acc = const_acc.wrapping_add(1u64 << pos) & M33;
        }
    }
    for pos in 0..W33 {
        if (const_acc >> pos) & 1 == 1 {
            cols[pos].push(TRUE_WIRE);
        }
    }
    let z = compress_columns(c, cols, W33);
    if rc == 0 {
        signed33_to_u31(c, &z)
    } else {
        reduce_small_to_u31(c, &z)
    }
}

pub fn add_div_pow2_u31<C: CircuitContext>(
    c: &mut C,
    sum: &[W],
    x: &[W],
    k: usize,
) -> Vec<W> {
    add_div_pow2_rc_u31(c, sum, x, k, 0)
}

/// Fused `sum_canon + rc - (x / 2^k) mod p` (`1 <= k <= 24`, `sum < P`, `rc < P`, `x < 2^31`)
/// using `-x / 2^k ≡ -q - r*2^{24-k} + r*2^{31-k} (mod p)` (ZERO `nz`, ZERO `m`, ZERO `m127`!).
pub fn sub_div_pow2_rc_u31<C: CircuitContext>(
    c: &mut C,
    sum: &[W],
    x: &[W],
    k: usize,
    rc: u32,
) -> Vec<W> {
    assert!((1..=24).contains(&k));
    const W33: usize = 33;
    const M33: u64 = (1u64 << W33) - 1;
    let r = &x[0..k];
    let q = &x[k..BITS];
    let sh_neg = 24 - k;
    let sh_pos = 31 - k;

    let mut cols: Vec<Vec<W>> = vec![Vec::new(); W33];
    for (i, &w) in sum.iter().enumerate() {
        if w != FALSE_WIRE {
            cols[i].push(w);
        }
    }
    for (i, &w) in r.iter().enumerate() {
        if w != FALSE_WIRE {
            cols[sh_pos + i].push(w);
        }
    }
    let mut const_acc: u64 = if rc == 0 {
        0
    } else {
        (rc as u64 + P as u64) & M33
    };
    let mut sub_shifted = |bits: &[W], shift: usize| {
        const_acc = const_acc.wrapping_add(1u64 << shift) & M33;
        for pos in shift..W33 {
            let idx = pos - shift;
            if idx < bits.len() {
                let nb = g::not(c, bits[idx]);
                if nb == TRUE_WIRE {
                    const_acc = const_acc.wrapping_add(1u64 << pos) & M33;
                } else if nb != FALSE_WIRE {
                    cols[pos].push(nb);
                }
            } else {
                const_acc = const_acc.wrapping_add(1u64 << pos) & M33;
            }
        }
    };
    sub_shifted(q, 0);
    sub_shifted(r, sh_neg);
    for pos in 0..W33 {
        if (const_acc >> pos) & 1 == 1 {
            cols[pos].push(TRUE_WIRE);
        }
    }
    let z = compress_columns(c, cols, W33);
    if rc == 0 {
        signed33_to_u31(c, &z)
    } else {
        reduce_small_to_u31(c, &z)
    }
}

pub fn sub_div_pow2_u31<C: CircuitContext>(
    c: &mut C,
    sum: &[W],
    x: &[W],
    k: usize,
) -> Vec<W> {
    sub_div_pow2_rc_u31(c, sum, x, k, 0)
}

/// Fused `sum_canon + rc + 127 * x mod p` using `127 * 2^24 ≡ -1 (mod p)`:
/// `127 * x ≡ (x_lo << 7) - x_lo - x_hi (mod p)` (fits in 33 bits directly, ZERO 38-bit reduction!).
pub fn add_127_rc_u31<C: CircuitContext>(
    c: &mut C,
    sum: &[W],
    x: &[W],
    rc: u32,
) -> Vec<W> {
    const W33: usize = 33;
    const M33: u64 = (1u64 << W33) - 1;
    let x_lo = &x[0..24];
    let x_hi = &x[24..BITS];

    let mut cols: Vec<Vec<W>> = vec![Vec::new(); W33];
    for (i, &w) in sum.iter().enumerate() {
        if w != FALSE_WIRE {
            cols[i].push(w);
        }
    }
    for (i, &w) in x_lo.iter().enumerate() {
        if w != FALSE_WIRE {
            cols[i + 7].push(w);
        }
    }
    let mut const_acc: u64 = if rc == 0 {
        0
    } else {
        (rc as u64 + P as u64) & M33
    };
    let mut sub_bits = |bits: &[W]| {
        const_acc = const_acc.wrapping_add(1) & M33;
        for pos in 0..W33 {
            if pos < bits.len() {
                let nb = g::not(c, bits[pos]);
                if nb == TRUE_WIRE {
                    const_acc = const_acc.wrapping_add(1u64 << pos) & M33;
                } else if nb != FALSE_WIRE {
                    cols[pos].push(nb);
                }
            } else {
                const_acc = const_acc.wrapping_add(1u64 << pos) & M33;
            }
        }
    };
    sub_bits(x_lo);
    sub_bits(x_hi);
    for pos in 0..W33 {
        if (const_acc >> pos) & 1 == 1 {
            cols[pos].push(TRUE_WIRE);
        }
    }
    let z = compress_columns(c, cols, W33);
    if rc == 0 {
        signed33_to_u31(c, &z)
    } else {
        reduce_small_to_u31(c, &z)
    }
}

/// Fused `sum_canon + rc - 127 * x mod p` using `-127 * x ≡ -(x_lo << 7) + x_lo + x_hi (mod p)`.
/// When `rc == 0`, `Z in [-(P - 128), P + 126] ⊂ [-2^31, 2^31)` — fits in 32-bit signed!
pub fn sub_127_rc_u31<C: CircuitContext>(
    c: &mut C,
    sum: &[W],
    x: &[W],
    rc: u32,
) -> Vec<W> {
    let x_lo = &x[0..24];
    let x_hi = &x[24..BITS];
    let w = if rc == 0 { 32usize } else { 33usize };
    let mask: u64 = (1u64 << w) - 1;

    let mut cols: Vec<Vec<W>> = vec![Vec::new(); w];
    for (i, &w_bit) in sum.iter().enumerate() {
        if w_bit != FALSE_WIRE {
            cols[i].push(w_bit);
        }
    }
    for (i, &w_bit) in x_lo.iter().enumerate() {
        if w_bit != FALSE_WIRE {
            cols[i].push(w_bit);
        }
    }
    for (i, &w_bit) in x_hi.iter().enumerate() {
        if w_bit != FALSE_WIRE {
            cols[i].push(w_bit);
        }
    }
    let mut const_acc: u64 = if rc == 0 {
        0
    } else {
        (rc as u64 + P as u64) & mask
    };
    // Subtract (x_lo << 7) mod 2^w
    const_acc = const_acc.wrapping_add(1u64 << 7) & mask;
    for pos in 7..w {
        let idx = pos - 7;
        if idx < x_lo.len() {
            let nb = g::not(c, x_lo[idx]);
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
    let z = compress_columns(c, cols, w);
    if rc == 0 {
        // z[31] == 1 iff Z < 0; add +P = 0x7f00_0001
        let neg = z[31];
        let mut p_mask = vec![FALSE_WIRE; BITS];
        p_mask[0] = neg;
        for slot in &mut p_mask[24..31] {
            *slot = neg;
        }
        add_safe(c, &z[..BITS], &p_mask, BITS)
    } else {
        reduce_small_to_u31(c, &z)
    }
}

/// Fast multiplication by a compile-time constant `k < P` with specialized paths for
/// small integers, powers of 2, negative small integers, and inverse powers of 2 (Poseidon2!).
pub fn mul_const_fast<C: CircuitContext>(c: &mut C, a: &Fe, k: u32) -> Fe {
    let k = k % P;
    if let Some(x) = a.as_constant() {
        return Fe::constant(mulp(x, k));
    }
    if k == 0 {
        return Fe::zero();
    }
    if k == 1 {
        return a.clone();
    }
    if k == P - 1 {
        return neg_mod(c, a);
    }
    if k == 2 {
        return double_mod(c, a);
    }
    if k == P - 2 {
        let d = double_mod(c, a);
        return neg_mod(c, &d);
    }
    if k == 4 {
        let mut sh = vec![FALSE_WIRE; 33];
        sh[2..33].copy_from_slice(&a.0);
        return reduce_small_canonical(c, &sh);
    }
    if k == 3 {
        let mut cols = vec![Vec::new(); 33];
        for i in 0..BITS {
            cols[i].push(a.0[i]);
            cols[i + 1].push(a.0[i]);
        }
        let s = compress_columns(c, cols, 33);
        return reduce_small_canonical(c, &s);
    }
    if k == 127 {
        // 127 * a = (a << 7) - a < 127p < 2^38
        let mut sh7 = vec![FALSE_WIRE; 38];
        sh7[7..38].copy_from_slice(&a.0);
        let diff = sub_no_borrow_safe(c, &sh7, &a.0, 38);
        return reduce_small_canonical(c, &diff);
    }
    if k == P - 127 {
        let t = mul_const_fast(c, a, 127);
        return neg_mod(c, &t);
    }
    // Check if k == 1/2^e or -1/2^e for 1 <= e <= 24 (exact Poseidon2 diagonal entries!)
    let inv2 = (P + 1) / 2;
    let mut cur = 1u32;
    for e in 1..=24 {
        cur = mulp(cur, inv2);
        if k == cur {
            return Fe(div_pow2_u31(c, &a.0, e));
        }
        if k == P - cur {
            let pos = Fe(div_pow2_u31(c, &a.0, e));
            return neg_mod(c, &pos);
        }
    }
    // General constant: pick min popcount between k and P - k, Dadda + Solinas!
    let neg_k = P - k;
    if neg_k.count_ones() + 2 < k.count_ones() {
        let t = mul_const_dadda(c, &a.0, neg_k);
        return neg_mod(c, &t);
    }
    mul_const_dadda(c, &a.0, k)
}

fn mul_const_dadda<C: CircuitContext>(c: &mut C, a: &[W], k: u32) -> Fe {
    let nb = (32 - k.leading_zeros()) as usize;
    let w = (BITS + nb).min(62);
    let raw = raw_const_dadda(c, a, k, w);
    if w <= 38 {
        reduce_small_canonical(c, &raw)
    } else {
        let mut padded = raw;
        padded.resize(62, FALSE_WIRE);
        reduce62_canonical(c, &padded)
    }
}

/// Fast `base^exp mod p` for compile-time constant `base` and wire bits `exp_bits` (LE).
/// For `exp_bits.len() <= 7`, evaluates via ANF `const_table` (ONLY `2^k - k - 1` ANDs,
/// e.g. 120 ANDs for 7 bits vs ~7,000 ANDs for square-and-multiply!).
/// For `exp_bits.len() > 7`, splits into 6-bit chunks (57 ANDs per table) + `mul_mod`.
pub fn pow_const_base<C: CircuitContext>(c: &mut C, base: u32, exp_bits: &[W]) -> Fe {
    let k = exp_bits.len();
    if k == 0 {
        return Fe::one();
    }
    if k <= 7 {
        let mut table = Vec::with_capacity(1 << k);
        let mut cur = 1u32;
        for _ in 0..(1usize << k) {
            table.push(cur);
            cur = mulp(cur, base);
        }
        return f::const_table(c, exp_bits, &table);
    }
    let chunk = 6usize;
    let mut acc = pow_const_base(c, base, &exp_bits[..chunk]);
    let mut b_pow = f::powp(base, 1u64 << chunk);
    let mut pos = chunk;
    while pos < k {
        let take = (k - pos).min(chunk);
        let part = pow_const_base(c, b_pow, &exp_bits[pos..pos + take]);
        acc = mul_mod(c, &acc, &part);
        b_pow = f::powp(b_pow, 1u64 << take);
        pos += take;
    }
    acc
}

/// Helper keeping `f::BITS` referenced cleanly.
const _: usize = f::BITS;
