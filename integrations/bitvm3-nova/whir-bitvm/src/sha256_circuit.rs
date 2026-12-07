//! Exact FIPS 180-4 SHA-256 Boolean circuit & Merkle path gadgets for BitVM3 trace-step
//! checkpoint authentication, proof-tape openings, and authenticated VM memory updates.
//!
//! Bit layout conventions:
//! - Every byte `[W; 8]` is LSB-first (`b[0]` = bit `0`, `b[7]` = bit `7`).
//! - Every 32-byte digest `[W; 256]` packs `32` bytes sequentially (`digest[i*8 .. (i+1)*8]`).
//! - Matches `sha2::Sha256::digest` and `bitvm3::merkle_root_from_leaves` bit-for-bit.
//! - Uses `1` AND/bit for `Ch`, `1` AND/bit for `Maj`, and `31` ANDs per 32-bit modular add,
//!   yielding `~22,200` non-free gates per 64-byte compression block (cached as named child).

use garbled_snark_verifier::{
    CircuitContext,
    circuit::{FALSE_WIRE, TRUE_WIRE},
};
use m12_gates::{self as g, W};

use crate::fast_field as ff;

pub type Word32 = [W; 32];
pub type ByteW = [W; 8];
pub type Digest256 = [W; 256];

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[inline]
pub fn const_byte(v: u8) -> ByteW {
    std::array::from_fn(|i| if ((v >> i) & 1) == 1 { TRUE_WIRE } else { FALSE_WIRE })
}

#[inline]
pub fn const_word32(v: u32) -> Word32 {
    std::array::from_fn(|i| if ((v >> i) & 1) == 1 { TRUE_WIRE } else { FALSE_WIRE })
}

#[inline]
pub fn const_digest(bytes: &[u8; 32]) -> Digest256 {
    std::array::from_fn(|bit| {
        let byte = bytes[bit / 8];
        if ((byte >> (bit % 8)) & 1) == 1 {
            TRUE_WIRE
        } else {
            FALSE_WIRE
        }
    })
}

#[inline]
pub fn digest_to_bytes(d: &Digest256) -> [ByteW; 32] {
    std::array::from_fn(|i| std::array::from_fn(|b| d[i * 8 + b]))
}

#[inline]
pub fn bytes_to_digest(bs: &[ByteW; 32]) -> Digest256 {
    std::array::from_fn(|bit| bs[bit / 8][bit % 8])
}

#[inline]
pub fn word32_to_le_bytes(w: &Word32) -> [ByteW; 4] {
    std::array::from_fn(|i| std::array::from_fn(|b| w[i * 8 + b]))
}

#[inline]
fn bytes_be_to_word32(b0: &ByteW, b1: &ByteW, b2: &ByteW, b3: &ByteW) -> Word32 {
    let mut out = [FALSE_WIRE; 32];
    out[0..8].copy_from_slice(b3);
    out[8..16].copy_from_slice(b2);
    out[16..24].copy_from_slice(b1);
    out[24..32].copy_from_slice(b0);
    out
}

#[inline]
fn word32_to_bytes_be(w: &Word32) -> [ByteW; 4] {
    let mut b0 = [FALSE_WIRE; 8];
    let mut b1 = [FALSE_WIRE; 8];
    let mut b2 = [FALSE_WIRE; 8];
    let mut b3 = [FALSE_WIRE; 8];
    b3.copy_from_slice(&w[0..8]);
    b2.copy_from_slice(&w[8..16]);
    b1.copy_from_slice(&w[16..24]);
    b0.copy_from_slice(&w[24..32]);
    [b0, b1, b2, b3]
}

#[inline]
fn rotr32(w: &Word32, n: usize) -> Word32 {
    std::array::from_fn(|i| w[(i + n) % 32])
}

#[inline]
fn shr32(w: &Word32, n: usize) -> Word32 {
    std::array::from_fn(|i| if i + n < 32 { w[i + n] } else { FALSE_WIRE })
}

#[inline]
fn xor3_32<C: CircuitContext>(c: &mut C, a: &Word32, b: &Word32, d: &Word32) -> Word32 {
    std::array::from_fn(|i| {
        let ab = g::xor(c, a[i], b[i]);
        g::xor(c, ab, d[i])
    })
}

/// `Ch(x, y, z) = z ^ (x & (y ^ z))` (32 ANDs).
#[inline]
fn ch32<C: CircuitContext>(c: &mut C, x: &Word32, y: &Word32, z: &Word32) -> Word32 {
    std::array::from_fn(|i| {
        let yz = g::xor(c, y[i], z[i]);
        let a = g::and(c, x[i], yz);
        g::xor(c, z[i], a)
    })
}

/// `Maj(x, y, z) = x ^ ((x ^ y) & (x ^ z))` (32 ANDs).
#[inline]
fn maj32<C: CircuitContext>(c: &mut C, x: &Word32, y: &Word32, z: &Word32) -> Word32 {
    std::array::from_fn(|i| {
        let xy = g::xor(c, x[i], y[i]);
        let xz = g::xor(c, x[i], z[i]);
        let a = g::and(c, xy, xz);
        g::xor(c, x[i], a)
    })
}

/// Exact 32-bit addition mod `2^32` using 31 AND gates (1 half-adder + 30 full-adders + 1 XOR).
fn add32_mod<C: CircuitContext>(c: &mut C, a: &Word32, b: &Word32) -> Word32 {
    let mut sum = [FALSE_WIRE; 32];
    sum[0] = g::xor(c, a[0], b[0]);
    let mut carry = g::and(c, a[0], b[0]);
    for i in 1..31 {
        let axc = g::xor(c, a[i], carry);
        let bxc = g::xor(c, b[i], carry);
        sum[i] = g::xor(c, axc, b[i]);
        let ab = g::and(c, axc, bxc);
        carry = g::xor(c, carry, ab);
    }
    let s31 = g::xor(c, a[31], b[31]);
    sum[31] = g::xor(c, s31, carry);
    sum
}

/// Add a 32-bit wire word with a compile-time `u32` constant (folds zero bits cleanly).
fn add32_const<C: CircuitContext>(c: &mut C, a: &Word32, k: u32) -> Word32 {
    let kb = const_word32(k);
    add32_mod(c, a, &kb)
}

fn sha256_compress_body<C: CircuitContext>(
    c: &mut C,
    iv: &[Word32; 8],
    block: &[Word32; 16],
) -> [Word32; 8] {
    let mut w = [[FALSE_WIRE; 32]; 64];
    w[..16].copy_from_slice(block);
    for i in 16..64 {
        let s0 = xor3_32(
            c,
            &rotr32(&w[i - 15], 7),
            &rotr32(&w[i - 15], 18),
            &shr32(&w[i - 15], 3),
        );
        let s1 = xor3_32(
            c,
            &rotr32(&w[i - 2], 17),
            &rotr32(&w[i - 2], 19),
            &shr32(&w[i - 2], 10),
        );
        let t1 = add32_mod(c, &w[i - 16], &s0);
        let t2 = add32_mod(c, &w[i - 7], &s1);
        w[i] = add32_mod(c, &t1, &t2);
    }

    let [mut a, mut b, mut cv, mut d, mut e, mut f, mut gv, mut h] = *iv;
    for i in 0..64 {
        let big_s1 = xor3_32(c, &rotr32(&e, 6), &rotr32(&e, 11), &rotr32(&e, 25));
        let ch = ch32(c, &e, &f, &gv);
        let t1a = add32_mod(c, &h, &big_s1);
        let t1b = add32_mod(c, &ch, &w[i]);
        let t1c = add32_const(c, &t1b, SHA256_K[i]);
        let temp1 = add32_mod(c, &t1a, &t1c);

        let big_s0 = xor3_32(c, &rotr32(&a, 2), &rotr32(&a, 13), &rotr32(&a, 22));
        let maj = maj32(c, &a, &b, &cv);
        let temp2 = add32_mod(c, &big_s0, &maj);

        h = gv;
        gv = f;
        f = e;
        e = add32_mod(c, &d, &temp1);
        d = cv;
        cv = b;
        b = a;
        a = add32_mod(c, &temp1, &temp2);
    }

    let out_raw = [a, b, cv, d, e, f, gv, h];
    std::array::from_fn(|i| add32_mod(c, &iv[i], &out_raw[i]))
}

fn try_const_word(w: &Word32) -> Option<u32> {
    let mut v = 0u32;
    for i in 0..32 {
        if w[i] == TRUE_WIRE {
            v |= 1u32 << i;
        } else if w[i] != FALSE_WIRE {
            return None;
        }
    }
    Some(v)
}

fn sha256_compress_native(iv: [u32; 8], block: [u32; 16]) -> [u32; 8] {
    let mut w = [0u32; 64];
    w[..16].copy_from_slice(&block);
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut cv, mut d, mut e, mut f, mut gv, mut h] = iv;
    for i in 0..64 {
        let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & gv);
        let temp1 = h
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & cv) ^ (b & cv);
        let temp2 = big_s0.wrapping_add(maj);
        h = gv;
        gv = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = cv;
        cv = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    [
        iv[0].wrapping_add(a),
        iv[1].wrapping_add(b),
        iv[2].wrapping_add(cv),
        iv[3].wrapping_add(d),
        iv[4].wrapping_add(e),
        iv[5].wrapping_add(f),
        iv[6].wrapping_add(gv),
        iv[7].wrapping_add(h),
    ]
}

fn all_distinct_dynamic(wires: &[W]) -> bool {
    if wires.is_empty() {
        return false;
    }
    if wires.iter().any(|&w| w == FALSE_WIRE || w == TRUE_WIRE) {
        return false;
    }
    let mut s = wires.to_vec();
    s.sort_unstable();
    s.windows(2).all(|p| p[0] != p[1])
}

/// SHA-256 64-byte compression with named-child template caching (`SHA256I1`/`SHA256C1`) when all
/// input wires are distinct non-constants, and direct constant-folding otherwise.
pub fn sha256_compress<C: CircuitContext>(
    c: &mut C,
    iv: &[Word32; 8],
    block: &[Word32; 16],
) -> [Word32; 8] {
    if let (Some(iv_c), Some(blk_c)) = (
        iv.iter().map(try_const_word).collect::<Option<Vec<u32>>>(),
        block.iter().map(try_const_word).collect::<Option<Vec<u32>>>(),
    ) {
        let out = sha256_compress_native(iv_c.try_into().unwrap(), blk_c.try_into().unwrap());
        return std::array::from_fn(|i| const_word32(out[i]));
    }

    let iv_is_std = iv
        .iter()
        .enumerate()
        .all(|(i, w)| try_const_word(w) == Some(SHA256_IV[i]));

    if iv_is_std {
        let mut flat_in = Vec::with_capacity(512);
        for w in block {
            flat_in.extend_from_slice(w);
        }
        if all_distinct_dynamic(&flat_in) {
            let flat_out = c.with_named_child(
                *b"SHA256I1",
                flat_in,
                |sub, inp| {
                    let blk: [Word32; 16] =
                        std::array::from_fn(|i| std::array::from_fn(|b| inp[i * 32 + b]));
                    let std_iv: [Word32; 8] = std::array::from_fn(|i| const_word32(SHA256_IV[i]));
                    let res = sha256_compress_body(sub, &std_iv, &blk);
                    let mut o = Vec::with_capacity(256);
                    for w in &res {
                        o.extend_from_slice(w);
                    }
                    o
                },
                256,
            );
            return std::array::from_fn(|i| std::array::from_fn(|b| flat_out[i * 32 + b]));
        }
        return sha256_compress_body(c, iv, block);
    }

    let mut flat_in = Vec::with_capacity(768);
    for w in iv {
        flat_in.extend_from_slice(w);
    }
    for w in block {
        flat_in.extend_from_slice(w);
    }
    if all_distinct_dynamic(&flat_in) {
        let flat_out = c.with_named_child(
            *b"SHA256C1",
            flat_in,
            |sub, inp| {
                let iv_w: [Word32; 8] =
                    std::array::from_fn(|i| std::array::from_fn(|b| inp[i * 32 + b]));
                let blk: [Word32; 16] =
                    std::array::from_fn(|i| std::array::from_fn(|b| inp[256 + i * 32 + b]));
                let res = sha256_compress_body(sub, &iv_w, &blk);
                let mut o = Vec::with_capacity(256);
                for w in &res {
                    o.extend_from_slice(w);
                }
                o
            },
            256,
        );
        return std::array::from_fn(|i| std::array::from_fn(|b| flat_out[i * 32 + b]));
    }
    sha256_compress_body(c, iv, block)
}

/// Complete FIPS 180-4 SHA-256 over arbitrary fixed-length byte array `msg_bytes`.
pub fn sha256_bytes<C: CircuitContext>(c: &mut C, msg_bytes: &[ByteW]) -> Digest256 {
    let bit_len = (msg_bytes.len() as u64) * 8;
    let mut padded = msg_bytes.to_vec();
    padded.push(const_byte(0x80));
    while padded.len() % 64 != 56 {
        padded.push(const_byte(0x00));
    }
    for b in bit_len.to_be_bytes() {
        padded.push(const_byte(b));
    }
    debug_assert_eq!(padded.len() % 64, 0);

    let mut state: [Word32; 8] = std::array::from_fn(|i| const_word32(SHA256_IV[i]));
    for chunk in padded.chunks_exact(64) {
        let blk: [Word32; 16] = std::array::from_fn(|i| {
            bytes_be_to_word32(
                &chunk[i * 4],
                &chunk[i * 4 + 1],
                &chunk[i * 4 + 2],
                &chunk[i * 4 + 3],
            )
        });
        state = sha256_compress(c, &state, &blk);
    }

    let mut out_bytes = [[FALSE_WIRE; 8]; 32];
    for i in 0..8 {
        let bs = word32_to_bytes_be(&state[i]);
        out_bytes[i * 4..i * 4 + 4].copy_from_slice(&bs);
    }
    bytes_to_digest(&out_bytes)
}

/// Domain-separated SHA-256 Merkle internal node: `SHA256(0x01 || left || right)`.
/// Bit-for-bit identical to `bitvm3::merkle_root_from_leaves` and `shard_dispute::verify_merkle_inclusion`.
pub fn sha256_merkle_node<C: CircuitContext>(
    c: &mut C,
    left: &Digest256,
    right: &Digest256,
) -> Digest256 {
    let mut flat_in = Vec::with_capacity(512);
    flat_in.extend_from_slice(left);
    flat_in.extend_from_slice(right);
    if all_distinct_dynamic(&flat_in) {
        let out = c.with_named_child(
            *b"SHA256MN",
            flat_in,
            |sub, inp| {
                let l: Digest256 = std::array::from_fn(|i| inp[i]);
                let r: Digest256 = std::array::from_fn(|i| inp[256 + i]);
                let mut msg = Vec::with_capacity(65);
                msg.push(const_byte(0x01));
                msg.extend_from_slice(&digest_to_bytes(&l));
                msg.extend_from_slice(&digest_to_bytes(&r));
                sha256_bytes(sub, &msg).to_vec()
            },
            256,
        );
        return std::array::from_fn(|i| out[i]);
    }
    let mut msg = Vec::with_capacity(65);
    msg.push(const_byte(0x01));
    msg.extend_from_slice(&digest_to_bytes(left));
    msg.extend_from_slice(&digest_to_bytes(right));
    sha256_bytes(c, &msg)
}

/// Conditional swap of two 256-bit digests (`sel == 0 => (a, b)`, `sel == 1 => (b, a)`).
pub fn cond_swap_digest<C: CircuitContext>(
    c: &mut C,
    sel: W,
    a: &Digest256,
    b: &Digest256,
) -> (Digest256, Digest256) {
    let mut left = [FALSE_WIRE; 256];
    let mut right = [FALSE_WIRE; 256];
    for i in 0..256 {
        let d = g::xor(c, a[i], b[i]);
        let m = g::and(c, sel, d);
        left[i] = g::xor(c, a[i], m);
        right[i] = g::xor(c, b[i], m);
    }
    (left, right)
}

/// Compute SHA-256 Merkle root from `(leaf, index_bits_lsb, siblings)`.
pub fn sha256_merkle_root_from_path<C: CircuitContext>(
    c: &mut C,
    leaf: &Digest256,
    index_bits_lsb: &[W],
    siblings: &[Digest256],
) -> Digest256 {
    assert_eq!(index_bits_lsb.len(), siblings.len());
    let mut cur = *leaf;
    for (bit, sib) in index_bits_lsb.iter().zip(siblings.iter()) {
        let (l, r) = cond_swap_digest(c, *bit, &cur, sib);
        cur = sha256_merkle_node(c, &l, &r);
    }
    cur
}

/// Compute 256-bit digest equality wire (`1` iff all 256 bits match).
pub fn digest256_eq<C: CircuitContext>(c: &mut C, a: &Digest256, b: &Digest256) -> W {
    let eq_bits: Vec<W> = (0..256)
        .map(|i| {
            let d = g::xor(c, a[i], b[i]);
            g::not(c, d)
        })
        .collect();
    ff::and_all_safe(c, &eq_bits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use garbled_snark_verifier::{
        WireId,
        circuit::{CircuitBuilder, CircuitInput, CircuitMode, EncodeInput, ExecuteMode},
    };
    use sha2::{Digest, Sha256};

    struct BitsIn(Vec<bool>);
    impl CircuitInput for BitsIn {
        type WireRepr = Vec<WireId>;
        fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
            (0..self.0.len()).map(|_| issue()).collect()
        }
        fn collect_wire_ids(r: &Vec<WireId>) -> Vec<WireId> {
            r.clone()
        }
    }
    impl EncodeInput<ExecuteMode> for BitsIn {
        fn encode(&self, w: &Vec<WireId>, mode: &mut ExecuteMode) {
            for (id, &b) in w.iter().zip(self.0.iter()) {
                mode.feed_wire(*id, b);
            }
        }
    }

    fn bytes_to_bits(bs: &[u8]) -> Vec<bool> {
        let mut out = Vec::with_capacity(bs.len() * 8);
        for &b in bs {
            for i in 0..8 {
                out.push(((b >> i) & 1) == 1);
            }
        }
        out
    }

    fn bits_to_bytes(bits: &[bool]) -> Vec<u8> {
        bits.chunks_exact(8)
            .map(|ch| {
                let mut v = 0u8;
                for (i, &b) in ch.iter().enumerate() {
                    if b {
                        v |= 1u8 << i;
                    }
                }
                v
            })
            .collect()
    }

    #[test]
    fn sha256_circuit_matches_nist_vectors_and_merkle_node() {
        for msg in [
            b"".as_slice(),
            b"abc".as_slice(),
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_slice(),
            &[0x42u8; 65],
        ] {
            let expected: [u8; 32] = Sha256::digest(msg).into();
            let inp = BitsIn(bytes_to_bits(msg));
            let res: garbled_snark_verifier::circuit::StreamingResult<ExecuteMode, BitsIn, Vec<bool>> =
                CircuitBuilder::streaming_execute(inp, 1 << 18, |c, w| {
                    let bytes: Vec<ByteW> = w
                        .chunks_exact(8)
                        .map(|ch| std::array::from_fn(|i| ch[i]))
                        .collect();
                    sha256_bytes(c, &bytes).to_vec()
                });
            let got = bits_to_bytes(&res.output_value);
            assert_eq!(got.as_slice(), expected.as_slice(), "SHA256 mismatch for len={}", msg.len());
        }

        // Merkle node parity against bitvm3::merkle_root_from_leaves
        let l = [0x11u8; 32];
        let r = [0x22u8; 32];
        let expected_root = crate::bitvm3::merkle_root_from_leaves(&[l, r]);
        let mut bits = bytes_to_bits(&l);
        bits.extend(bytes_to_bits(&r));
        let res: garbled_snark_verifier::circuit::StreamingResult<ExecuteMode, BitsIn, Vec<bool>> =
            CircuitBuilder::streaming_execute(BitsIn(bits), 1 << 18, |c, w| {
                let ld: Digest256 = std::array::from_fn(|i| w[i]);
                let rd: Digest256 = std::array::from_fn(|i| w[256 + i]);
                sha256_merkle_node(c, &ld, &rd).to_vec()
            });
        assert_eq!(bits_to_bytes(&res.output_value).as_slice(), expected_root.as_slice());
    }
}
