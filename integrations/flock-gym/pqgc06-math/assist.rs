//! Clear XOR/AND arithmetic for the packed-column Frobenius reduction.
use super::{inv, mul, tensor};

pub fn dot(a: &[u128], b: &[u128]) -> u128 {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b).fold(0, |s, (&x, &y)| s ^ mul(x, y))
}

pub fn eq(x: &[u128], y: &[u128]) -> u128 {
    assert_eq!(x.len(), y.len());
    x.iter().zip(y).fold(1, |p, (&a, &b)| mul(p, 1 ^ a ^ b))
}

/// For the polynomial basis X^i mod P, the trace-dual element i is
/// (sum_{k>i} P_k X^(k-i-1)) / P'(X). Here P'=X^6+1.
/// Expand bit_i(x)=Tr(dual_i * x) to get all 128 linearized coefficients.
pub fn coefficients(images: &[u128]) -> Vec<u128> {
    let scale = inv(65);
    let mut dual: Vec<_> = (0..128).map(|i| {
        let mut x = 0;
        for k in [1, 2, 7, 128] {
            if k > i { x ^= 1u128 << (k - i - 1); }
        }
        mul(x, scale)
    }).collect();
    (0..128).map(|_| {
        let c = dot(images, &dual);
        for x in &mut dual { *x = mul(*x, *x); }
        c
    }).collect()
}

/// Powers indexed by j give the inverse 2^j Frobenius, via a forward orbit.
pub fn orbit(rho: &[u128]) -> Vec<Vec<u128>> {
    let mut point = rho.to_vec();
    let mut out: Vec<_> = (0..128).map(|_| {
        let current = point.clone();
        for x in &mut point { *x = mul(*x, *x); }
        current
    }).collect();
    out[1..].reverse();
    out
}

/// Evaluate the multilinear extension of [b=a+c and b<d] with a forward
/// two-bit state (carry of a+c, borrow of b-d). Sum over a,c,d and derive b.
/// The final layer is the extra high bit of the column boundaries.
pub fn boundary(row: &[u128], index: &[u128], sigma: &[u128]) -> u128 {
    assert!(row.len() <= index.len() && index.len() <= 15);
    assert_eq!(sigma.len(), 2 * (index.len() + 1));
    let mut state = [1, 0, 0, 0];
    for (i, cd) in sigma.chunks_exact(2).enumerate() {
        let q = |z: &[u128]| z.get(i).copied().unwrap_or(0);
        let weights = tensor(&[1], &[q(row), q(index), cd[0], cd[1]]);
        let mut next = [0; 4];
        for (s, &v) in state.iter().enumerate() {
            for a in 0..2 {
                for c in 0..2 {
                    let sum = a + c + (s & 1);
                    let b = sum & 1;
                    for d in 0..2 {
                        let borrow = usize::from(b < d + (s >> 1));
                        let w = weights[a + 2*b + 4*c + 8*d];
                        next[(sum >> 1) + 2*borrow] ^= mul(v, w);
                    }
                }
            }
        }
        state = next;
    }
    state[2]
}

/// Column factor at the interleaved (start,end) challenges, without
/// compressing repeated empty columns. Both endpoints use m+1 bits.
pub fn columns(heights: &[usize], sigma: &[u128]) -> Vec<u128> {
    assert!(sigma.len() <= 32 && sigma.len() >= 2 && sigma.len()%2 == 0);
    let mut start = 0usize;
    heights.iter().map(|&h| {
        let end = start.checked_add(h).unwrap();
        assert!(end <= 1usize << (sigma.len()/2-1));
        let mut w = 1;
        for (i, cd) in sigma.chunks_exact(2).enumerate() {
            for (n, r) in [(start, cd[0]), (end, cd[1])] {
                w = mul(w, 1 ^ r ^ ((n >> i) & 1) as u128);
            }
        }
        start = end;
        w
    }).collect()
}

/// Explicit dense-rank reference. Reuse weights across the two RS claims.
/// Only materialize the occupied prefix of the padded power-of-two domain.
pub fn prefix(point: &[u128], len: usize) -> Vec<u128> {
    assert!(point.len() <= 15 && len > 0 && len <= 1 << point.len());
    let mut v = vec![1];
    for &r in point {
        let n = v.len();
        for j in 0..n {
            let hi = mul(v[j], r);
            v[j] ^= hi;
            if n+j < len { v.push(hi); }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_basis_images() {
        let images: Vec<u128> = (0..128).map(|i| (i+17u128).pow(5)).collect();
        let coeff = coefficients(&images);
        for (i, &expected) in images.iter().enumerate() {
            let mut p = 1u128 << i;
            let mut value = 0;
            for &c in &coeff {
                value ^= mul(c, p);
                p = mul(p, p);
            }
            assert_eq!(value, expected);
        }
    }

    #[test]
    fn carry_borrow_truth_table() {
        for a in 0..4usize {
            for b in 0..4usize {
                for c in 0..5usize {
                    for d in 0..5usize {
                        let bits = |x: usize| [(x&1) as u128, (x>>1) as u128];
                        let s: Vec<_> = (0..3).flat_map(|i| [c,d].map(|x| ((x>>i)&1) as u128)).collect();
                        let w = boundary(&bits(a), &bits(b), &s);
                        assert_eq!(w, u128::from(a+c==b && b<d));
                    }
                }
            }
        }
    }

    #[test]
    fn prefix_and_empty_columns() {
        let p = [3, 7, 11, 17];
        for len in 1..=16 {
            assert_eq!(prefix(&p, len), tensor(&[1], &p)[..len]);
        }
        // The high endpoint 4 must not alias 0.
        assert_eq!(columns(&[0, 4, 0, 0], &[0,0,0,0,0,1]), [0,1,0,0]);
        let t = orbit(&p);
        for i in 0..128 {
            for j in 0..4 { assert_eq!(mul(t[i][j], t[i][j]), t[(i+127)%128][j]); }
        }
    }
}
