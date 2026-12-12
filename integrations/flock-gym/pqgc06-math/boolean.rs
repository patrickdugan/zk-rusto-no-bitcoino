//! Clear XOR/AND differential backend for a binary field and BLAKE3.
//! All data-path loop bounds and wiring depend only on public lengths.
//! No garbling and no physical table estimates.
use std::array::from_fn;

#[path = "assist.rs"]
pub mod assist;
#[path = "split.rs"]
pub mod split;

pub fn mul(mut x: u128, mut y: u128) -> u128 {
    let mut z = 0;
    for _ in 0..128 {
        let top = x >> 127;
        // Broadcast the low input bit to every wire.
        let mut mask = y & 1;
        for shift in [1, 2, 4, 8, 16, 32, 64] {
            mask ^= mask << shift;
        }
        z ^= x & mask;
        x = (x << 1) ^ top ^ (top << 1) ^ (top << 2) ^ (top << 7);
        y >>= 1;
    }
    z
}

pub fn inv(x: u128) -> u128 {
    // x^(2^128 - 2). Caller checks x != 0.
    let mut a = x;
    for _ in 1..127 {
        a = mul(mul(a, a), x);
    }
    mul(a, a)
}

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn add(x: u32, y: u32) -> u32 {
    // Parallel prefix carry generation. Shifts and rotations are wire moves.
    let mut p = x ^ y;
    let mut g = x & y;
    for d in [1, 2, 4, 8, 16] {
        g ^= p & (g << d);
        p &= p << d;
    }
    x ^ y ^ (g << 1)
}

fn mix(v: &mut [u32; 16], [a,b,c,d]: [usize; 4], x: u32, y: u32) {
    for (word, i, j) in [(x,16,12), (y,8,7)] {
        v[a] = add(add(v[a],v[b]),word);
        v[d] = (v[d] ^ v[a]).rotate_right(i);
        v[c] = add(v[c],v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(j);
    }
}

#[derive(Clone)]
struct Output {
    cv: [u32;8],
    block: [u32;16],
    index: u64,
    len: u32,
    flags: u32,
}
impl Output {
    fn compress(&self, root: Option<u64>) -> [u32;16] {
        let ctr = root.unwrap_or(self.index);
        let mut v = [0;16];
        v[..8].copy_from_slice(&self.cv);
        v[8..12].copy_from_slice(&IV[..4]);
        v[12..].copy_from_slice(&[ctr as u32, (ctr >> 32) as u32,
            self.len, self.flags ^ if root.is_some() {8} else {0}]);
        let mut m = self.block;
        for _ in 0..7 {
            for (i,ids) in [[0,4,8,12],[1,5,9,13],[2,6,10,14],[3,7,11,15],
                             [0,5,10,15],[1,6,11,12],[2,7,8,13],[3,4,9,14]]
                            .into_iter().enumerate() {
                mix(&mut v,ids,m[2*i],m[2*i+1]);
            }
            m = [2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8].map(|i|m[i]);
        }
        for i in 0..8 {
            v[i] ^= v[i+8];
            v[i+8] ^= self.cv[i];
        }
        v
    }
    fn value(&self) -> [u32;8] {
        self.compress(None)[..8].try_into().unwrap()
    }
}

fn chunk(input: &[u8], index: u64) -> Output {
    assert!(!input.is_empty() && input.len()<=1024);
    let mut cv = IV;
    for (i,b) in input.chunks(64).enumerate() {
        let mut tmp = [0;64];
        tmp[..b.len()].copy_from_slice(b);
        let end = (i+1)*64 >= input.len();
        let out = Output {cv, index, len:b.len() as u32,
            flags: u32::from(i==0) ^ (u32::from(end)<<1),
            block:from_fn(|j|u32::from_le_bytes(tmp[4*j..4*j+4].try_into().unwrap()))};
        if end {return out}
        cv = out.value();
    }
    unreachable!()
}

fn parent(left: [u32;8], right: [u32;8]) -> Output {
    let mut block = [0;16];
    block[..8].copy_from_slice(&left);
    block[8..].copy_from_slice(&right);
    Output {cv:IV, block, index:0, len:64, flags:4}
}

fn tree(input:&[u8], index:u64) -> Output {
    if input.len()<=1024 {return chunk(input,index)}
    let mid = input.len().next_power_of_two()/2;
    parent(tree(&input[..mid],index).value(),
           tree(&input[mid..],index+(mid/1024) as u64).value())
}

pub fn xof(input:&[u8], n:usize) -> Vec<u8> {
    let root = tree(input,0);
    (0..n.div_ceil(64)).flat_map(|i|root.compress(Some(i as u64)))
        .flat_map(u32::to_le_bytes).take(n).collect()
}

// Flock's public vector folds *independent* non-root chunks left to right.
pub fn public_digest(input:&[u8]) -> Vec<u8> {
    input.chunks(1024).map(|b|chunk(b,0).value())
        .reduce(|l,r|parent(l,r).value()).unwrap().into_iter()
        .flat_map(u32::to_le_bytes).collect()
}

/// Public, distinct interpolation nodes. Direct products also work when
/// the challenge equals a node. There is no inversion of a secret input.
pub fn lagrange(nodes: &[u128], z: u128) -> Vec<u128> {
    assert!(!nodes.is_empty() && nodes.len() <= 256);
    nodes.iter().enumerate().map(|(i, &x)| {
        let (mut num, mut den) = (1, 1);
        for (j, &y) in nodes.iter().enumerate() {
            if i != j {
                num = mul(num, z ^ y);
                den = mul(den, x ^ y);
            }
        }
        assert_ne!(den, 0);
        mul(num, inv(den))
    }).collect()
}

/// low[i] * eq(high, j) at i + low.len() * j, little-endian coordinates.
pub fn tensor(low: &[u128], high: &[u128]) -> Vec<u128> {
    assert!(low.len().is_power_of_two() && low.len().ilog2() as usize + high.len() <= 16);
    let mut out = low.to_vec();
    for &r in high {
        let n = out.len();
        for i in 0..n {
            let t = mul(r, out[i]);
            out[i] ^= t;
            out.push(t);
        }
    }
    out
}

/// Public binary row supports from the local relation. Fold by row,
/// independently of the verifier's compressed-column implementation.
pub fn bilinear(rows: &[Vec<usize>], left: &[u128], right: &[u128]) -> u128 {
    assert_eq!(rows.len(), left.len());
    rows.iter().zip(left).fold(0, |acc, (cols, &w)| {
        let sum = cols.iter().fold(0, |v, &j| v ^ right[j]);
        acc ^ mul(w, sum)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interpolation() {
        let nodes = [0, 1, 7, 6];
        for z in [0, 1, 7, 6, u128::MAX] {
            let weights = lagrange(&nodes, z);
            let poly = |x| mul(mul(x, x), x) ^ x ^ 9;
            assert_eq!(nodes.iter().zip(weights).fold(0, |v, (&x, w)| v ^ mul(poly(x), w)), poly(z));
        }
    }
    #[test]
    fn coordinates() {
        assert_eq!(tensor(&[7, 9], &[1, 0]), [0, 0, 7, 9, 0, 0, 0, 0]);
        let w = tensor(&[3], &[2, 4]);
        assert_eq!(w, [mul(3, mul(3, 5)), mul(3, mul(2, 5)), mul(3, mul(3, 4)), mul(3, mul(2, 4))]);
    }
    #[test]
    fn sparse() {
        let rows = [vec![0, 2], vec![], vec![1, 1, 2]];
        assert_eq!(bilinear(&rows, &[9, 3, 7], &[2, 4, 1]), mul(9, 3) ^ 7);
    }
    #[test]
    fn field() {
        assert_eq!(mul(1<<127,2),0x87);
        assert_eq!(mul(0,1),0);
        for x in [1,3,0xabcd,u128::MAX,1<<127] {
            assert_eq!(mul(x,inv(x)),1);
        }
    }
    #[test]
    fn prefix() {
        for a in [0,1,0x1234abcd,u32::MAX,1<<31] {
            for b in [1,0x22222222,u32::MAX] {
                assert_eq!(add(a,b),a.wrapping_add(b));
            }
        }
    }
    #[test]
    fn abc() {
        assert_eq!(xof(b"abc",8), [0x64,0x37,0xb3,0xac,0x38,0x46,0x51,0x33]);
    }
}
