//! Clear XOR/AND components for the split PCS. The two coordinates of E
//! are in the polynomial basis, in transcript order (constant, u).
use super::{inv, mul, parent, tree};
use std::ops::{BitXor, Mul};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct E(pub u128, pub u128);
pub const ONE: E = E(1, 0);
pub const ZERO: E = E(0, 0);
pub const U: E = E(0, 1);

impl BitXor for E {
    type Output = E;
    fn bitxor(self, rhs: E) -> E { E(self.0 ^ rhs.0, self.1 ^ rhs.1) }
}

impl Mul<u128> for E {
    type Output = E;
    fn mul(self, rhs: u128) -> E { E(mul(self.0, rhs), mul(self.1, rhs)) }
}

impl Mul for E {
    type Output = E;
    fn mul(self, rhs: E) -> E {
        // u^2 = u + X^-1. Karatsuba over the base field.
        let a = mul(self.0, rhs.0);
        let b = mul(self.1, rhs.1);
        let s = mul(self.0 ^ self.1, rhs.0 ^ rhs.1);
        E(a ^ mul(b, (1 << 127) ^ 0x43), s ^ a)
    }
}

pub fn equality(point: &[u128], fixed: &[E], y: usize, remaining: usize) -> E {
    assert_eq!(fixed.len() + remaining, point.len());
    let mut v = ONE;
    for (&x, &r) in point.iter().zip(fixed) { v = v * (E(1 ^ x, 0) ^ r); }
    for (j, &x) in point[fixed.len()..].iter().enumerate() {
        v = v * (x ^ 1 ^ ((y >> j) & 1) as u128);
    }
    v
}

/// Evaluate the normalized additive basis at a query. Build each
/// vanishing polynomial directly as the product over its binary subspace.
pub fn novel(query: usize, log_cols: usize) -> Vec<u128> {
    assert!(log_cols <= 9);
    (0..log_cols).map(|i| {
        let vanish = |x: usize| (0..1<<i).fold(1, |a, j| mul(a, (x ^ j) as u128));
        mul(vanish(query), inv(vanish(1<<i)))
    }).collect()
}

/// Evaluate a multilinear polynomial with these novel-basis coefficients
/// at a fixed extension-field prefix and a Boolean suffix.
pub fn residual(w: &[u128], fixed: &[E], y: usize) -> E {
    assert!(fixed.len() <= w.len());
    let mut p = ONE;
    for (&r, &x) in fixed.iter().zip(w) { p = p * (ONE ^ r * (1 ^ x)); }
    for (i, &x) in w[fixed.len()..].iter().enumerate() {
        if y >> i & 1 == 1 { p = p * x; }
    }
    p
}

pub type Hash = [u8; 32];
fn cv(words: [u32; 8]) -> Hash {
    words.map(u32::to_le_bytes).as_flattened().try_into().unwrap()
}
fn words(bytes: Hash) -> [u32; 8] {
    std::array::from_fn(|i| u32::from_le_bytes(bytes[4*i..4*i+4].try_into().unwrap()))
}

/// Non-root BLAKE3 chaining values. Index bits choose the input order
/// with XOR/AND multiplexers, including the cap lookup.
pub fn path(row: &[u8], index: usize, siblings: &[Hash], cap: &[Hash]) -> bool {
    if row.is_empty() || !cap.len().is_power_of_two() || siblings.len() > 15 ||
       index >> siblings.len() >= cap.len() { return false; }
    let mut h = cv(tree(row, 0).value());
    for (i, sibling) in siblings.iter().enumerate() {
        let mut left = h;
        let mut right = *sibling;
        let mask = 0u8.wrapping_sub(((index >> i) & 1) as u8);
        for j in 0..32 {
            let swap = (left[j] ^ right[j]) & mask;
            left[j] ^= swap;
            right[j] ^= swap;
        }
        h = cv(parent(words(left), words(right)).value());
    }
    let mut candidates = cap.to_vec();
    for bit in 0..cap.len().ilog2() {
        let mask = 0u8.wrapping_sub(((index >> (siblings.len()+bit as usize)) & 1) as u8);
        for i in 0..candidates.len()/2 {
            let a = candidates[2*i];
            let b = candidates[2*i+1];
            candidates[i] = std::array::from_fn(|j| a[j] ^ ((a[j]^b[j]) & mask));
        }
        candidates.truncate(candidates.len()/2);
    }
    h == candidates[0]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extension() {
        assert_eq!(U*U, U ^ E(inv(2),0));
        for x in [U, ONE, ZERO, E(7, u128::MAX)] {
            let mut y = x;
            for _ in 0..128 { y = y*y; }
            assert_eq!(y, E(x.0 ^ x.1,x.1));
        }
    }
    #[test]
    fn capped_tree() {
        let leaves = [b'a', b'b', b'c', b'd'].map(|x| tree(&[x],0).value());
        let cap = [cv(parent(leaves[0],leaves[1]).value()),cv(parent(leaves[2],leaves[3]).value())];
        for i in 0..4 {
            let sibling = [cv(leaves[i^1])];
            assert!(path(&[b'a'+i as u8],i,&sibling,&cap));
            assert!(!path(&[b'a'+i as u8],i^1,&sibling,&cap));
            assert!(!path(&[b'a'+i as u8],i^2,&sibling,&cap));
        }
        assert!(!path(b"a",2,&[],&cap));
    }
    #[test]
    fn subspaces() {
        for k in 0..5 {
            for x in 0..=1<<k {
                assert_eq!(novel(x,k+1)[k],u128::from(x==1<<k));
            }
        }
    }
}
