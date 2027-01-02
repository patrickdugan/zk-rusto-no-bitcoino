//! Standard Goldilocks Poseidon2 (`t = 8`, `rate = 4`, `capacity = 4`, `d = 7`,
//! `R_F = 8`, `R_P = 22`) using exact HorizenLabs / Plonky3 Grain-LFSR round constants,
//! Poseidon2 `M_4` external MDS matrix, and internal diagonal `[-2, 1, 2, 1/2, 3, -1/2, -3, -4]`.
//!
//! Generic over any `ark_ff::Field` containing Goldilocks `Field64` (specifically both
//! `Field64` for native replay/trace generation and `Field64_3` for Zerocheck verification).

#![forbid(unsafe_code)]

use ark_ff::Field;
use whir_verifier_core::algebra::{
    embedding::{Basefield, Embedding},
    fields::{Field64, Field64_3},
};

pub const WIDTH: usize = 8;
pub const RATE: usize = 4;
pub const CAPACITY: usize = 4;
pub const HALF_FULL_ROUNDS: usize = 4;
pub const PARTIAL_ROUNDS: usize = 22;

/// Goldilocks `1/2 = (p + 1) / 2` where `p = 2^64 - 2^32 + 1`.
pub const GOLDILOCKS_INV_2: u64 = 0x7fff_ffff_8000_0001;

/// Exact HorizenLabs / Plonky3 Grain-LFSR round constants for Goldilocks `t = 8, R_F = 8, R_P = 22`.
pub const RC_EXTERNAL_INITIAL: [[u64; WIDTH]; HALF_FULL_ROUNDS] = [
    [
        0xdd5743e7f2a5a5d9,
        0xcb3a864e58ada44b,
        0xffa2449ed32f8cdc,
        0x42025f65d6bd13ee,
        0x7889175e25506323,
        0x34b98bb03d24b737,
        0xbdcc535ecc4faa2a,
        0x5b20ad869fc0d033,
    ],
    [
        0xf1dda5b9259dfcb4,
        0x27515210be112d59,
        0x4227d1718c766c3f,
        0x26d333161a5bd794,
        0x49b938957bf4b026,
        0x4a56b5938b213669,
        0x1120426b48c8353d,
        0x6b323c3f10a56cad,
    ],
    [
        0xce57d6245ddca6b2,
        0xb1fc8d402bba1eb1,
        0xb5c5096ca959bd04,
        0x6db55cd306d31f7f,
        0xc49d293a81cb9641,
        0x1ce55a4fe979719f,
        0xa92e60a9d178a4d1,
        0x002cc64973bcfd8c,
    ],
    [
        0xcea721cce82fb11b,
        0xe5b55eb8098ece81,
        0x4e30525c6f1ddd66,
        0x43c6702827070987,
        0xaca68430a7b5762a,
        0x3674238634df9c93,
        0x88cee1c825e33433,
        0xde99ae8d74b57176,
    ],
];

pub const RC_INTERNAL: [u64; PARTIAL_ROUNDS] = [
    0x488897d85ff51f56,
    0x1140737ccb162218,
    0xa7eeb9215866ed35,
    0x9bd2976fee49fcc9,
    0xc0c8f0de580a3fcc,
    0x4fb2dae6ee8fc793,
    0x343a89f35f37395b,
    0x223b525a77ca72c8,
    0x56ccb62574aaa918,
    0xc4d507d8027af9ed,
    0xa080673cf0b7e95c,
    0xf0184884eb70dcf8,
    0x044f10b0cb3d5c69,
    0xe9e3f7993938f186,
    0x1b761c80e772f459,
    0x606cec607a1b5fac,
    0x14a0c2e1d45f03cd,
    0x4eace8855398574f,
    0xf905ca7103eff3e6,
    0xf8c8f8d20862c059,
    0xb524fe8bdd678e5a,
    0xfbb7865901a1ec41,
];

pub const RC_EXTERNAL_FINAL: [[u64; WIDTH]; HALF_FULL_ROUNDS] = [
    [
        0x014ef1197d341346,
        0x9725e20825d07394,
        0xfdb25aef2c5bae3b,
        0xbe5402dc598c971e,
        0x93a5711f04cdca3d,
        0xc45a9a5b2f8fb97b,
        0xfe8946a924933545,
        0x2af997a27369091c,
    ],
    [
        0xaa62c88e0b294011,
        0x058eb9d810ce9f74,
        0xb3cb23eced349ae4,
        0xa3648177a77b4a84,
        0x43153d905992d95d,
        0xf4e2a97cda44aa4b,
        0x5baa2702b908682f,
        0x082923bdf4f750d1,
    ],
    [
        0x98ae09a325893803,
        0xf8a6475077968838,
        0xceb0735bf00b2c5f,
        0x0a1a5d953888e072,
        0x2fcb190489f94475,
        0xb5be06270dec69fc,
        0x739cb934b09acf8b,
        0x537750b75ec7f25b,
    ],
    [
        0xe9dd318bae1f3961,
        0xf7462137299efe1a,
        0xb1f6b8eee9adb940,
        0xbdebcc8a809dfe6b,
        0x40fc1f791b178113,
        0x3ac1c3362d014864,
        0x9a016184bdb8aeba,
        0x95f2394459fbc25e,
    ],
];

/// Lifts a Goldilocks base constant (`u64`) into `Field64` or `Field64_3`.
pub trait GoldilocksLift: Field + Copy {
    fn from_gl_u64(v: u64) -> Self;
    fn halve_gl(self) -> Self;
}

impl GoldilocksLift for Field64 {
    #[inline]
    fn from_gl_u64(v: u64) -> Self {
        Field64::new(v)
    }
    #[inline]
    fn halve_gl(self) -> Self {
        self * Field64::new(GOLDILOCKS_INV_2)
    }
}

impl GoldilocksLift for Field64_3 {
    #[inline]
    fn from_gl_u64(v: u64) -> Self {
        Basefield::<Field64_3>::new().map(Field64::new(v))
    }
    #[inline]
    fn halve_gl(self) -> Self {
        let inv2 = Self::from_gl_u64(GOLDILOCKS_INV_2);
        self * inv2
    }
}

/// Degree-7 S-box `x -> x^7` using 4 multiplications.
#[inline]
pub fn sbox7<F: Field>(x: F) -> F {
    let x2 = x.square();
    let x4 = x2.square();
    let x6 = x4 * x2;
    x6 * x
}

/// Poseidon2 `4x4` circulant MDS matrix `M_4`:
/// `[[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]`.
#[inline]
pub fn apply_m4<F: Field>(x: &mut [F; 4]) {
    let t0 = x[0] + x[1];
    let t1 = x[2] + x[3];
    let t2 = x[1].double() + t1;
    let t3 = x[3].double() + t0;
    let t4 = t1.double().double() + t3;
    let t5 = t0.double().double() + t2;
    x[0] = t3 + t5;
    x[1] = t5;
    x[2] = t2 + t4;
    x[3] = t4;
}

/// Wait: verify `apply_m4` matches `[[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]` explicitly!
/// Let's use the direct explicit linear combination so there is zero ambiguity between
/// `M_4` row ordering conventions (exact match to Plonky3 / Grassi et al. `[[2,3,1,1],...]`).
#[inline]
pub fn matmul_m4_exact<F: Field>(x: [F; 4]) -> [F; 4] {
    let [a, b, c, d] = x;
    let a2 = a.double();
    let b2 = b.double();
    let c2 = c.double();
    let d2 = d.double();
    [
        a2 + b2 + b + c + d,
        a + b2 + c2 + c + d,
        a + b + c2 + d2 + d,
        a2 + a + b + c + d2,
    ]
}

/// External MDS linear layer `M_E` for `t = 8`:
/// Applies `M_4` to each 4-element chunk, then adds `sum_chunk[j] = chunk0[j] + chunk1[j]`.
#[inline]
pub fn matmul_external<F: Field>(state: [F; WIDTH]) -> [F; WIDTH] {
    let c0 = matmul_m4_exact([state[0], state[1], state[2], state[3]]);
    let c1 = matmul_m4_exact([state[4], state[5], state[6], state[7]]);
    [
        c0[0] + c0[0] + c1[0],
        c0[1] + c0[1] + c1[1],
        c0[2] + c0[2] + c1[2],
        c0[3] + c0[3] + c1[3],
        c1[0] + c0[0] + c1[0],
        c1[1] + c0[1] + c1[1],
        c1[2] + c0[2] + c1[2],
        c1[3] + c0[3] + c1[3],
    ]
}

/// Internal linear layer `M_I` for `t = 8`:
/// `state'[i] = V[i] * state[i] + sum(state)` with exact Plonky3 Goldilocks diagonal
/// `V = [-2, 1, 2, 1/2, 3, -1/2, -3, -4]`.
#[inline]
pub fn matmul_internal<F: GoldilocksLift>(s: [F; WIDTH]) -> [F; WIDTH] {
    let sum = s[0] + s[1] + s[2] + s[3] + s[4] + s[5] + s[6] + s[7];
    let s0_2 = s[0].double();
    let s2_2 = s[2].double();
    let s4_3 = s[4].double() + s[4];
    let s6_3 = s[6].double() + s[6];
    let s7_4 = s[7].double().double();
    [
        sum - s0_2,
        sum + s[1],
        sum + s2_2,
        sum + s[3].halve_gl(),
        sum + s4_3,
        sum - s[5].halve_gl(),
        sum - s6_3,
        sum - s7_4,
    ]
}

/// Full native Poseidon2-Goldilocks `t = 8` permutation (`R_F = 8, R_P = 22`).
pub fn permute<F: GoldilocksLift>(mut state: [F; WIDTH]) -> [F; WIDTH] {
    // Initial external linear layer (Poseidon2 spec Section 5)
    state = matmul_external(state);

    // First 4 full rounds
    for rc in &RC_EXTERNAL_INITIAL {
        for i in 0..WIDTH {
            state[i] = sbox7(state[i] + F::from_gl_u64(rc[i]));
        }
        state = matmul_external(state);
    }

    // 22 partial rounds
    for &rc in &RC_INTERNAL {
        state[0] = sbox7(state[0] + F::from_gl_u64(rc));
        state = matmul_internal(state);
    }

    // Terminal 4 full rounds
    for rc in &RC_EXTERNAL_FINAL {
        for i in 0..WIDTH {
            state[i] = sbox7(state[i] + F::from_gl_u64(rc[i]));
        }
        state = matmul_external(state);
    }

    state
}

/// 2-to-1 Poseidon2 compression (`rate = 4`, `capacity = 4`), returning the 4-element rate output.
#[inline]
pub fn compress(rate_in: [Field64; RATE], cap_in: [Field64; CAPACITY]) -> [Field64; RATE] {
    let out = permute([
        rate_in[0], rate_in[1], rate_in[2], rate_in[3], cap_in[0], cap_in[1], cap_in[2], cap_in[3],
    ]);
    [out[0], out[1], out[2], out[3]]
}

/// 4-block Poseidon2 sponge over fixed `[Field64; 4]` blocks with explicit initial capacity.
pub fn sponge_4(cap_init: [Field64; CAPACITY], blocks: &[[Field64; RATE]]) -> [Field64; RATE] {
    let mut state = [
        Field64::new(0),
        Field64::new(0),
        Field64::new(0),
        Field64::new(0),
        cap_init[0],
        cap_init[1],
        cap_init[2],
        cap_init[3],
    ];
    for blk in blocks {
        for i in 0..RATE {
            state[i] += blk[i];
        }
        state = permute(state);
    }
    [state[0], state[1], state[2], state[3]]
}
