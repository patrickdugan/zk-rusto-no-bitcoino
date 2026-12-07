//! Quintic trinomial extension F_{p^5} = F_p[X] / (X^5 + X^2 - 1), KoalaBear p = 2^31 - 2^24 + 1.
//!
//! Phase 3 optimizations:
//! - Lazy-reduction 15-product multiplication (`mul`): 5 unreduced 62-bit diagonal products
//!   `a_i * b_i` + 10 unreduced 64-bit pair products `(a_i+a_j)(b_i+b_j)`, recombined in wide
//!   integers mod `X^5 + X^2 - 1` with ONLY 5 Solinas wide reductions (instead of 15 Barrett).
//! - Dedicated lazy-reduction 15-squaring (`square`): exploits `(a_i+a_j)^2 - a_i^2 - a_j^2 = 2 a_i a_j`
//!   so ALL 10 cross-terms become cheap binary squarings (~16k ANDs vs 36k baseline!).
//! - Fast KoalaBear `add_mod` / `sub_mod` / `double_mod` / `mul_const_fast`.
//! - Baseline 25-product (`mul_school`) and Phase 1 15-product (`mul_baseline_15`) preserved for A/B ablation.
use garbled_snark_verifier::{
    CircuitContext,
    circuit::{FALSE_WIRE, TRUE_WIRE},
};
use m12_gates::{self as g, W};
use m14_circuit::field::{self as f, BITS, Fe, P, addp, mulp, subp};

use crate::fast_field as ff;

#[derive(Clone, Debug)]
pub struct Q(pub [Fe; 5]);

impl Q {
    pub fn constant(v: [u32; 5]) -> Self {
        Q(std::array::from_fn(|i| Fe::constant(v[i])))
    }
    pub fn zero() -> Self {
        Q::constant([0; 5])
    }
    pub fn one() -> Self {
        Q::constant([1, 0, 0, 0, 0])
    }
    pub fn scalar(v: u32) -> Self {
        Q::constant([v, 0, 0, 0, 0])
    }
    pub fn from_base(a: &Fe) -> Self {
        Q([a.clone(), Fe::zero(), Fe::zero(), Fe::zero(), Fe::zero()])
    }
    pub fn from_wires(w: &[W]) -> Self {
        assert_eq!(w.len(), 5 * BITS);
        Q(std::array::from_fn(|i| {
            Fe::from_wires(&w[i * BITS..(i + 1) * BITS])
        }))
    }
    pub fn flatten(&self) -> Vec<W> {
        self.0.iter().flat_map(|x| x.0.iter().copied()).collect()
    }
    pub fn as_constant(&self) -> Option<[u32; 5]> {
        let mut out = [0u32; 5];
        for i in 0..5 {
            out[i] = self.0[i].as_constant()?;
        }
        Some(out)
    }
}

pub fn canonical<C: CircuitContext>(c: &mut C, a: &Q) -> W {
    let cs: Vec<W> = a.0.iter().map(|x| f::is_canonical(c, &x.0)).collect();
    ff::and_all_safe(c, &cs)
}

pub fn eq<C: CircuitContext>(c: &mut C, a: &Q, b: &Q) -> W {
    let es: Vec<W> = (0..5).map(|i| f::eq(c, &a.0[i], &b.0[i])).collect();
    ff::and_all_safe(c, &es)
}

pub fn select<C: CircuitContext>(c: &mut C, s: W, a: &Q, b: &Q) -> Q {
    Q(std::array::from_fn(|i| f::select(c, s, &a.0[i], &b.0[i])))
}

pub fn add<C: CircuitContext>(c: &mut C, a: &Q, b: &Q) -> Q {
    Q(std::array::from_fn(|i| ff::add_mod(c, &a.0[i], &b.0[i])))
}

pub fn sub<C: CircuitContext>(c: &mut C, a: &Q, b: &Q) -> Q {
    Q(std::array::from_fn(|i| ff::sub_mod(c, &a.0[i], &b.0[i])))
}

pub fn neg<C: CircuitContext>(c: &mut C, a: &Q) -> Q {
    Q(std::array::from_fn(|i| ff::neg_mod(c, &a.0[i])))
}

pub fn double<C: CircuitContext>(c: &mut C, a: &Q) -> Q {
    Q(std::array::from_fn(|i| ff::double_mod(c, &a.0[i])))
}

pub fn scale<C: CircuitContext>(c: &mut C, a: &Q, k: u32) -> Q {
    Q(std::array::from_fn(|i| ff::mul_const_fast(c, &a.0[i], k)))
}

fn all_dynamic_distinct(wires: &[W]) -> bool {
    if wires.iter().any(|&w| w == FALSE_WIRE || w == TRUE_WIRE) {
        return false;
    }
    let mut s = wires.to_vec();
    s.sort_unstable();
    s.windows(2).all(|p| p[0] != p[1])
}

pub fn mul_base<C: CircuitContext>(c: &mut C, a: &Q, b: &Fe) -> Q {
    let mut flat = Vec::with_capacity(6 * BITS);
    for fe in &a.0 {
        flat.extend_from_slice(&fe.0);
    }
    flat.extend_from_slice(&b.0);
    if all_dynamic_distinct(&flat) {
        let out_w: Vec<W> = c.with_named_child(
            *b"QMULBASE",
            flat,
            |cc, inp| {
                let qa = Q::from_wires(&inp[..5 * BITS]);
                let fb = Fe::from_wires(&inp[5 * BITS..6 * BITS]);
                let r = Q(std::array::from_fn(|i| ff::mul_mod(cc, &qa.0[i], &fb)));
                r.flatten()
            },
            5 * BITS,
        );
        return Q::from_wires(&out_w);
    }
    Q(std::array::from_fn(|i| ff::mul_mod(c, &a.0[i], b)))
}

/// Native quintic multiplication mod `X^5 + X^2 - 1`.
fn mul_native(a: [u32; 5], b: [u32; 5]) -> [u32; 5] {
    let mut c = [0u32; 9];
    for i in 0..5 {
        for j in 0..5 {
            c[i + j] = addp(c[i + j], mulp(a[i], b[j]));
        }
    }
    [
        subp(addp(c[0], c[5]), c[8]),
        addp(c[1], c[6]),
        addp(addp(subp(c[2], c[5]), c[7]), c[8]),
        addp(subp(c[3], c[6]), c[8]),
        subp(c[4], c[7]),
    ]
}

/// Helper: add unsigned bit vectors + optional constant offset, minus unsigned subtrahends,
/// into an exact `out_w`-bit non-negative unsigned integer via a single Dadda compression tree.
/// Caller guarantees `sum(pos) + offset >= sum(neg)` and result `< 2^{out_w}`.
fn wide_lincomb<C: CircuitContext>(
    c: &mut C,
    pos: &[&[W]],
    neg: &[&[W]],
    offset_const: u128,
    out_w: usize,
) -> Vec<W> {
    let mut cols: Vec<Vec<W>> = vec![Vec::new(); out_w];
    for term in pos {
        for (i, &w) in term.iter().enumerate() {
            if i < out_w && w != FALSE_WIRE {
                cols[i].push(w);
            }
        }
    }
    // Two's complement: -x mod 2^{out_w} = (~x mod 2^{out_w}) + 1
    let const_total = offset_const.wrapping_add(neg.len() as u128);
    for i in 0..out_w {
        if (const_total >> i) & 1 == 1 {
            cols[i].push(TRUE_WIRE);
        }
    }
    for term in neg {
        for i in 0..out_w {
            let b = term.get(i).copied().unwrap_or(FALSE_WIRE);
            let nb = g::not(c, b);
            if nb != FALSE_WIRE {
                cols[i].push(nb);
            }
        }
    }
    ff::compress_columns(c, cols, out_w)
}

/// Combine 5 diagonal products `d[0..5]` (62 bits, `< p^2`) and 10 cross sums `e[(i,j)]`
/// (63 bits, `< 2 p^2`) mod `X^5 + X^2 - 1` using ONLY 5 Solinas wide reductions!
fn finish_quintic_from_de<C: CircuitContext>(
    c: &mut C,
    d: &[Vec<W>; 5],
    e: &[[Option<Vec<W>>; 5]; 5],
) -> Q {
    let eg = |i: usize, j: usize| -> &[W] { e[i][j].as_ref().unwrap().as_slice() };
    let p_u128 = P as u128;
    // Multiples of p * 2^31 (≡ 0 mod p) chosen so every r_k is strictly positive and < 2^66:
    // r0 = d0 + e14 + e23 - d4 + 1*p*2^31  (< 6p^2 + p*2^31 < 2^65)
    // r1 = e01 + e24 + d3                  (< 5p^2 < 2^65)
    // r2 = e02 + d1 + e34 + d4 - e14 - e23 + 4*p*2^31 (< 10p^2 < 2^66)
    // r3 = e03 + e12 + d4 - e24 - d3 + 3*p*2^31       (< 8p^2 < 2^66)
    // r4 = e04 + e13 + d2 - e34 + 2*p*2^31            (< 7p^2 < 2^65)
    let m1 = p_u128 << 31;
    let m2 = p_u128 << 32;
    let m3 = (3 * p_u128) << 31;
    let m4 = p_u128 << 33;

    let r0_w = wide_lincomb(c, &[&d[0], eg(1, 4), eg(2, 3)], &[&d[4]], m1, 65);
    let r1_w = wide_lincomb(c, &[eg(0, 1), eg(2, 4), &d[3]], &[], 0, 65);
    let r2_w = wide_lincomb(
        c,
        &[eg(0, 2), &d[1], eg(3, 4), &d[4]],
        &[eg(1, 4), eg(2, 3)],
        m4,
        66,
    );
    let r3_w = wide_lincomb(
        c,
        &[eg(0, 3), eg(1, 2), &d[4]],
        &[eg(2, 4), &d[3]],
        m3,
        66,
    );
    let r4_w = wide_lincomb(c, &[eg(0, 4), eg(1, 3), &d[2]], &[eg(3, 4)], m2, 65);

    Q([
        ff::reduce_wide_canonical(c, &r0_w),
        ff::reduce_wide_canonical(c, &r1_w),
        ff::reduce_wide_canonical(c, &r2_w),
        ff::reduce_wide_canonical(c, &r3_w),
        ff::reduce_wide_canonical(c, &r4_w),
    ])
}

/// Optimized lazy-reduction 15-product quintic multiplication mod `X^5 + X^2 - 1`.
/// Computes 5 unreduced 31x31 products + 10 unreduced 32x32 pair products, then reduces only 5 times!
pub fn mul<C: CircuitContext>(c: &mut C, a: &Q, b: &Q) -> Q {
    if let (Some(av), Some(bv)) = (a.as_constant(), b.as_constant()) {
        return Q::constant(mul_native(av, bv));
    }
    if a.0.iter().zip(b.0.iter()).all(|(x, y)| x.0 == y.0) {
        return square(c, a);
    }
    // Check if either operand is actually a base-field element (coords 1..5 are constant 0)!
    if b.0[1..].iter().all(|x| x.as_constant() == Some(0)) {
        return mul_base(c, a, &b.0[0]);
    }
    if a.0[1..].iter().all(|x| x.as_constant() == Some(0)) {
        return mul_base(c, b, &a.0[0]);
    }

    let mut flat = Vec::with_capacity(10 * BITS);
    for fe in &a.0 {
        flat.extend_from_slice(&fe.0);
    }
    for fe in &b.0 {
        flat.extend_from_slice(&fe.0);
    }
    if all_dynamic_distinct(&flat) {
        let out_w: Vec<W> = c.with_named_child(
            *b"QMUL15LA",
            flat,
            |cc, inp| {
                let qa = Q::from_wires(&inp[..5 * BITS]);
                let qb = Q::from_wires(&inp[5 * BITS..10 * BITS]);
                mul_raw(cc, &qa, &qb).flatten()
            },
            5 * BITS,
        );
        return Q::from_wires(&out_w);
    }
    mul_raw(c, a, b)
}

fn mul_raw<C: CircuitContext>(c: &mut C, a: &Q, b: &Q) -> Q {
    let d: [Vec<W>; 5] = std::array::from_fn(|i| ff::mul_raw31(c, &a.0[i].0, &b.0[i].0));
    let mut e: [[Option<Vec<W>>; 5]; 5] = Default::default();
    for i in 0..5 {
        for j in (i + 1)..5 {
            // Unreduced 32-bit sums sa = a_i + a_j, sb = b_i + b_j (only 31 ANDs each!)
            let (sa, sa_c) = ff::add_c_safe(c, &a.0[i].0, &a.0[j].0, FALSE_WIRE, BITS, true);
            let (sb, sb_c) = ff::add_c_safe(c, &b.0[i].0, &b.0[j].0, FALSE_WIRE, BITS, true);
            // Compute e_{i,j} = (sa + sa_c*2^31)*(sb + sb_c*2^31) - d_i - d_j mod 2^63
            // in ONE fused Dadda compressor tree (e_{i,j} in [0, 2(p-1)^2] < 2^63, zero dead bits!).
            let p_lo = ff::mul_raw31(c, &sa, &sb); // 62 bits
            let mut cols: Vec<Vec<W>> = vec![Vec::new(); 63];
            for (k, &w) in p_lo.iter().enumerate() {
                if w != FALSE_WIRE {
                    cols[k].push(w);
                }
            }
            for k in 0..BITS {
                let t1 = ff::and_safe(c, sa_c, sb[k]);
                let t2 = ff::and_safe(c, sb_c, sa[k]);
                if t1 != FALSE_WIRE {
                    cols[BITS + k].push(t1);
                }
                if t2 != FALSE_WIRE {
                    cols[BITS + k].push(t2);
                }
            }
            let cc = ff::and_safe(c, sa_c, sb_c);
            if cc != FALSE_WIRE {
                cols[62].push(cc);
            }
            // Subtract d_i and d_j via two's complement mod 2^63: + (~d_i) + (~d_j) + 2
            cols[1].push(TRUE_WIRE); // +2
            for k in 0..63 {
                let bi = d[i].get(k).copied().unwrap_or(FALSE_WIRE);
                let bj = d[j].get(k).copied().unwrap_or(FALSE_WIRE);
                let nbi = g::not(c, bi);
                let nbj = g::not(c, bj);
                if nbi != FALSE_WIRE {
                    cols[k].push(nbi);
                }
                if nbj != FALSE_WIRE {
                    cols[k].push(nbj);
                }
            }
            e[i][j] = Some(ff::compress_columns(c, cols, 63));
        }
    }
    finish_quintic_from_de(c, &d, &e)
}

/// Dedicated lazy-reduction 15-squaring quintic squarer mod `X^5 + X^2 - 1`!
/// Uses `(a_i + a_j)^2 - a_i^2 - a_j^2 = 2 a_i a_j` so ALL 10 cross-terms are cheap binary squarings
/// (~16k ANDs vs ~36k baseline!).
pub fn square<C: CircuitContext>(c: &mut C, a: &Q) -> Q {
    if let Some(av) = a.as_constant() {
        return Q::constant(mul_native(av, av));
    }
    if a.0[1..].iter().all(|x| x.as_constant() == Some(0)) {
        return Q::from_base(&ff::square_mod(c, &a.0[0]));
    }

    let flat = a.flatten();
    if all_dynamic_distinct(&flat) {
        let out_w: Vec<W> = c.with_named_child(
            *b"QSQ15LAZ",
            flat,
            |cc, inp| {
                let qa = Q::from_wires(inp);
                square_raw(cc, &qa).flatten()
            },
            5 * BITS,
        );
        return Q::from_wires(&out_w);
    }
    square_raw(c, a)
}

fn square_raw<C: CircuitContext>(c: &mut C, a: &Q) -> Q {
    let d: [Vec<W>; 5] = std::array::from_fn(|i| ff::square_raw31(c, &a.0[i].0));
    let mut e: [[Option<Vec<W>>; 5]; 5] = Default::default();
    for i in 0..5 {
        for j in (i + 1)..5 {
            let (sa, sa_c) = ff::add_c_safe(c, &a.0[i].0, &a.0[j].0, FALSE_WIRE, BITS, true);
            // Fused e_{i,j} = (sa + sa_c*2^31)^2 - d_i - d_j mod 2^63 in ONE Dadda tree!
            let sq_lo = ff::square_raw31(c, &sa); // 62 bits
            let mut cols: Vec<Vec<W>> = vec![Vec::new(); 63];
            for (k, &w) in sq_lo.iter().enumerate() {
                if w != FALSE_WIRE {
                    cols[k].push(w);
                }
            }
            for k in 0..BITS {
                let t = ff::and_safe(c, sa_c, sa[k]);
                if t != FALSE_WIRE {
                    cols[BITS + 1 + k].push(t);
                }
            }
            if sa_c != FALSE_WIRE {
                cols[62].push(sa_c);
            }
            cols[1].push(TRUE_WIRE); // +2
            for k in 0..63 {
                let bi = d[i].get(k).copied().unwrap_or(FALSE_WIRE);
                let bj = d[j].get(k).copied().unwrap_or(FALSE_WIRE);
                let nbi = g::not(c, bi);
                let nbj = g::not(c, bj);
                if nbi != FALSE_WIRE {
                    cols[k].push(nbi);
                }
                if nbj != FALSE_WIRE {
                    cols[k].push(nbj);
                }
            }
            e[i][j] = Some(ff::compress_columns(c, cols, 63));
        }
    }
    finish_quintic_from_de(c, &d, &e)
}

/// Phase 1 baseline 15-product (15 reduced M14 `f::mul`s), preserved for A/B ablation.
pub fn mul_baseline_15<C: CircuitContext>(c: &mut C, a: &Q, b: &Q) -> Q {
    let d: [Fe; 5] = std::array::from_fn(|i| f::mul(c, &a.0[i], &b.0[i]));
    let mut e: [[Option<Fe>; 5]; 5] = Default::default();
    for i in 0..5 {
        for j in (i + 1)..5 {
            let sa = f::add(c, &a.0[i], &a.0[j]);
            let sb = f::add(c, &b.0[i], &b.0[j]);
            let p = f::mul(c, &sa, &sb);
            let t = f::sub(c, &p, &d[i]);
            e[i][j] = Some(f::sub(c, &t, &d[j]));
        }
    }
    let e = |i: usize, j: usize| e[i][j].as_ref().unwrap();
    let c0 = d[0].clone();
    let c1 = e(0, 1).clone();
    let c2 = f::add(c, e(0, 2), &d[1]);
    let c3 = f::add(c, e(0, 3), e(1, 2));
    let c4 = {
        let t = f::add(c, e(0, 4), e(1, 3));
        f::add(c, &t, &d[2])
    };
    let c5 = f::add(c, e(1, 4), e(2, 3));
    let c6 = f::add(c, e(2, 4), &d[3]);
    let c7 = e(3, 4).clone();
    let c8 = d[4].clone();
    let r0 = {
        let t = f::add(c, &c0, &c5);
        f::sub(c, &t, &c8)
    };
    let r1 = f::add(c, &c1, &c6);
    let r2 = {
        let t = f::sub(c, &c2, &c5);
        let t = f::add(c, &t, &c7);
        f::add(c, &t, &c8)
    };
    let r3 = {
        let t = f::sub(c, &c3, &c6);
        f::add(c, &t, &c8)
    };
    let r4 = f::sub(c, &c4, &c7);
    Q([r0, r1, r2, r3, r4])
}

/// Phase 1 baseline 25-product schoolbook, preserved for A/B ablation.
pub fn mul_school<C: CircuitContext>(c: &mut C, a: &Q, b: &Q) -> Q {
    let mut t: [Fe; 9] = std::array::from_fn(|_| Fe::zero());
    for i in 0..5 {
        for j in 0..5 {
            let p = f::mul(c, &a.0[i], &b.0[j]);
            t[i + j] = f::add(c, &t[i + j], &p);
        }
    }
    let r0 = {
        let s = f::add(c, &t[0], &t[5]);
        f::sub(c, &s, &t[8])
    };
    let r1 = f::add(c, &t[1], &t[6]);
    let r2 = {
        let s = f::sub(c, &t[2], &t[5]);
        let s = f::add(c, &s, &t[7]);
        f::add(c, &s, &t[8])
    };
    let r3 = {
        let s = f::sub(c, &t[3], &t[6]);
        f::add(c, &s, &t[8])
    };
    let r4 = f::sub(c, &t[4], &t[7]);
    Q([r0, r1, r2, r3, r4])
}
