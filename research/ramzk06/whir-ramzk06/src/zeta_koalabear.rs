//! Field-Native ZetaProofs in KoalaBear R1CS (`P = 2^31 - 2^24 + 1 = 2,130,706,433`).
//!
//! Common bounded-integer relation across all three modes (`direct`, `field`, `crt`):
//! - Private signed 16-bit integer matrices `A, B in [-32768, 32767]^{n x n}` (`n in {4, 8, 16, 32, 64, 128}`).
//! - Shared hiding Poseidon2-16 commitment `Com(A, B; salt)` (8 KoalaBear public elements,
//!   248-bit sponge capacity -> 124-bit collision security, 248-bit random blinding salt).
//! - Exact non-wrapping integer product `A * B = C` over Z (`|C[i][j]| <= n * 2^30 <= 2^37`).
//! - Public transcript challenges derived deterministically via Poseidon2 Fiat-Shamir from
//!   `(mode, n, Com(A, B; salt), C)` so a cheating prover cannot adapt `(A, B)` to challenges.
//!
//! Zero-wrap certification:
//! Every linear and quadratic equation in all three modes has proved worst-case integer
//! magnitude strictly below `P_KB / 2 = 1,065,353,216`, preventing KoalaBear modular wrap attacks.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};
use spartan_whir_ramzk06::{R1csShape, R1csWitness, engine::F};

use crate::builder::{Builder, FieldVar, LinExpr, CONST, f_u32, poseidon2_sponge_hash_plain};

pub const KOALABEAR_P: u64 = 2_130_706_433;
pub const KOALABEAR_HALF_P: u64 = KOALABEAR_P / 2;
pub const SIGNED_SHIFT: i64 = 1 << 15; // 32,768
pub const INPUT_BITS: usize = 16;

/// Twelve 13-bit primes (`p in [7823, 7919]`) certifying:
/// 1. For all `n <= 128`, `H = 2 * n * 2^30 <= 2^38 < 7823 * 7829 * 7841 = 4.80e11`,
///    so at most 2 primes divide any nonzero integer residual `D[i][j]`.
/// 2. At least 10 primes do not divide `D[i][j]`, giving exact integer CRT Freivalds
///    soundness error `<= prod_{10 smallest} (1/p) <= 7823^-10 ≈ 2^-129.33 < 2^-128`.
/// 3. Max unsigned accumulation `n * 511 * (p-1) + (p-1) + p * 65535 <= 1,036.9M < P_KB / 2`,
///    certifying zero KoalaBear wrapping up to `n = 128`!
pub const CRT_PRIMES_12: [u32; 12] = [
    7919, 7907, 7901, 7883, 7879, 7877, 7873, 7867, 7853, 7841, 7829, 7823,
];

const DOMAIN_COM_AB: u32 = 0x5A45_5401; // "ZET\x01"
const DOMAIN_FS_FIELD: u32 = 0x5A45_5402;
const DOMAIN_FS_CRT: u32 = 0x5A45_5403;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZetaMode {
    Direct,
    Field,
    Crt,
}

impl ZetaMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Field => "field",
            Self::Crt => "crt",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "direct" => Ok(Self::Direct),
            "field" => Ok(Self::Field),
            "crt" => Ok(Self::Crt),
            other => Err(format!("unknown zeta mode '{other}' (expected direct|field|crt)")),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ZetaMatrixInstance {
    pub n: usize,
    pub a: Vec<Vec<i64>>,
    pub b: Vec<Vec<i64>>,
    pub c: Vec<Vec<i64>>,
    pub salt: [F; 8],
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ZetaCircuitAccounting {
    pub mode: String,
    pub dimension: usize,
    pub input_bits: usize,
    pub num_cons: usize,
    pub num_vars: usize,
    pub num_io: usize,
    pub nnz_a: usize,
    pub nnz_b: usize,
    pub nnz_c: usize,
    pub padded_cons: usize,
    pub padded_vars: usize,
    pub poseidon2_permutations: usize,
    pub shared_input_range_cons: usize,
    pub poseidon2_commit_cons: usize,
    pub core_arithmetic_cons: usize,
    pub residue_and_quotient_linkage_cons: usize,
    pub carry_and_output_binding_cons: usize,
    pub integer_residual_bound_h: u64,
    pub max_equation_abs_bound: u64,
    pub koalabear_half_modulus: u64,
    pub zero_wrap_certified: bool,
    pub algebraic_soundness_error_desc: String,
    pub algebraic_soundness_bits: Option<f64>,
    pub commitment_hex: String,
    pub r1cs_muls: usize,
    pub r1cs_linear_entries: usize,
}

/// Deterministic honest signed 16-bit integer matrix fixture exercising negative, zero, and
/// large-magnitude values (`[-32768, 32767]`) whose products genuinely wrap mod `P_KoalaBear`.
pub fn generate_honest_matrix_instance(n: usize, seed: u64) -> ZetaMatrixInstance {
    assert!((2..=128).contains(&n) && n.is_power_of_two());
    let mut state = seed ^ ((n as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let mut next_u64 = || -> u64 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state
    };
    let mut a = vec![vec![0i64; n]; n];
    let mut b = vec![vec![0i64; n]; n];
    for i in 0..n {
        for j in 0..n {
            // Mix full 16-bit signed range including positive & negative extremal blocks so
            // `C[0][0] > +P_KB` and `C[1][1] < -P_KB` genuinely wrap mod KoalaBear for every `n >= 4`!
            if i == 0 && j < 4 {
                a[i][j] = if j % 2 == 0 { 32_767 } else { -32_768 };
            } else if i == 1 && j < 4 {
                a[i][j] = -32_768;
            } else {
                a[i][j] = ((next_u64() >> 16) & 0xFFFF) as i64 - SIGNED_SHIFT;
            }
            if j == 0 && i < 4 {
                b[i][j] = if i % 2 == 0 { 32_767 } else { -32_768 };
            } else if j == 1 && i < 4 {
                b[i][j] = 32_767;
            } else {
                b[i][j] = ((next_u64() >> 16) & 0xFFFF) as i64 - SIGNED_SHIFT;
            }
        }
    }
    let mut c = vec![vec![0i64; n]; n];
    for i in 0..n {
        for j in 0..n {
            let mut acc = 0i128;
            for k in 0..n {
                acc += (a[i][k] as i128) * (b[k][j] as i128);
            }
            c[i][j] = acc as i64;
        }
    }
    let salt: [F; 8] = std::array::from_fn(|_| {
        let v = (next_u64() % (KOALABEAR_P - 1)) as u32 + 1;
        F::from_u32(v)
    });
    ZetaMatrixInstance { n, a, b, c, salt }
}

/// Pack `uA, uB` (`2 n^2` 16-bit unsigned entries) into 30-bit KoalaBear elements (`15` entries per
/// `8` KoalaBear elements = `240` bits per Poseidon2-16 rate block) and compute plain commitment.
pub fn compute_plain_commitment(inst: &ZetaMatrixInstance) -> [F; 8] {
    let mut flat_u16 = Vec::with_capacity(2 * inst.n * inst.n);
    for i in 0..inst.n {
        for j in 0..inst.n {
            flat_u16.push((inst.a[i][j] + SIGNED_SHIFT) as u32);
        }
    }
    for i in 0..inst.n {
        for j in 0..inst.n {
            flat_u16.push((inst.b[i][j] + SIGNED_SHIFT) as u32);
        }
    }
    let mut sponge_in = Vec::with_capacity(8 + flat_u16.len().div_ceil(15) * 8);
    sponge_in.extend_from_slice(&inst.salt);
    for chunk in flat_u16.chunks(15) {
        let mut bits = [false; 240];
        for (idx, &val) in chunk.iter().enumerate() {
            for bit in 0..16 {
                bits[idx * 16 + bit] = ((val >> bit) & 1) != 0;
            }
        }
        for lane in 0..8 {
            let mut acc = 0u32;
            for bit in 0..30 {
                if bits[lane * 30 + bit] {
                    acc |= 1u32 << bit;
                }
            }
            sponge_in.push(F::from_u32(acc));
        }
    }
    poseidon2_sponge_hash_plain(F::from_u32(DOMAIN_COM_AB), &sponge_in)
}

/// Split signed integer `c_val` (`|c_val| <= n * 2^30`) into canonical 20-bit low and high limbs
/// representing `C_shift = c_val + n * 2^30 >= 0`.
pub fn encode_c_shift_limbs(n: usize, c_val: i64) -> (u32, u32) {
    let shift: i128 = (n as i128) * (1i128 << 30);
    let shifted = (c_val as i128) + shift;
    assert!(shifted >= 0, "C_shift negative (input out of signed 16-bit bounds)");
    let lo = (shifted & ((1 << 20) - 1)) as u32;
    let hi = (shifted >> 20) as u32;
    (lo, hi)
}

/// Derive deterministic Fiat-Shamir challenges for `field` mode (`gamma in F_P^5`, `r in (F_P^5)^n`)
/// from public `(n, com_ab, C)` using Plonky3 Poseidon2-16 sponge.
pub fn derive_field_challenges(
    n: usize,
    com_ab: &[F; 8],
    c: &[Vec<i64>],
) -> ([F; 5], Vec<[F; 5]>) {
    let mut seed_in = Vec::with_capacity(1 + 8 + 2 * n * n);
    seed_in.push(F::from_u32(n as u32));
    seed_in.extend_from_slice(com_ab);
    for i in 0..n {
        for j in 0..n {
            let (lo, hi) = encode_c_shift_limbs(n, c[i][j]);
            seed_in.push(F::from_u32(lo));
            seed_in.push(F::from_u32(hi));
        }
    }
    let root = poseidon2_sponge_hash_plain(F::from_u32(DOMAIN_FS_FIELD), &seed_in);
    let mut blocks_needed = (1 + n) * 5;
    let mut elems = Vec::with_capacity(blocks_needed + 8);
    let mut ctr = 0u32;
    while elems.len() < blocks_needed {
        let mut blk_in = [F::ZERO; 9];
        blk_in[..8].copy_from_slice(&root);
        blk_in[8] = F::from_u32(ctr);
        let out = poseidon2_sponge_hash_plain(F::from_u32(DOMAIN_FS_FIELD ^ 0xFF), &blk_in);
        elems.extend_from_slice(&out);
        ctr += 1;
    }
    blocks_needed = 5;
    let gamma: [F; 5] = elems[0..blocks_needed].try_into().unwrap();
    let mut r = Vec::with_capacity(n);
    for j in 0..n {
        let base = 5 + j * 5;
        r.push(elems[base..base + 5].try_into().unwrap());
    }
    (gamma, r)
}

/// Derive deterministic Fiat-Shamir challenges for `crt` mode (`r[s][k] in [0, p_s - 1]` for `s in 0..12`)
/// from public `(n, com_ab, C)`.
pub fn derive_crt_challenges(n: usize, com_ab: &[F; 8], c: &[Vec<i64>]) -> Vec<Vec<u32>> {
    let mut seed_in = Vec::with_capacity(1 + 8 + 2 * n * n);
    seed_in.push(F::from_u32(n as u32));
    seed_in.extend_from_slice(com_ab);
    for i in 0..n {
        for j in 0..n {
            let (lo, hi) = encode_c_shift_limbs(n, c[i][j]);
            seed_in.push(F::from_u32(lo));
            seed_in.push(F::from_u32(hi));
        }
    }
    let root = poseidon2_sponge_hash_plain(F::from_u32(DOMAIN_FS_CRT), &seed_in);
    let mut challenges = Vec::with_capacity(CRT_PRIMES_12.len());
    let mut ctr = 0u32;
    for &p in &CRT_PRIMES_12 {
        let mut row = Vec::with_capacity(n);
        while row.len() < n {
            let mut blk_in = [F::ZERO; 9];
            blk_in[..8].copy_from_slice(&root);
            blk_in[8] = F::from_u32(ctr);
            let out = poseidon2_sponge_hash_plain(F::from_u32(DOMAIN_FS_CRT ^ 0xFF), &blk_in);
            ctr += 1;
            for v in out {
                if row.len() < n {
                    row.push(v.as_canonical_u32() % p);
                }
            }
        }
        challenges.push(row);
    }
    challenges
}

/// Quintic extension multiplication in `F_P[X] / (X^5 + X^2 - 1)` (matching `spartan_whir_ramzk06::QuinticExtension`
/// trinomial `X^5 = 1 - X^2`! Exact irreducible quintic over KoalaBear: `X^5 + X^2 - 1`).
fn ext5_mul_plain(x: [F; 5], y: [F; 5]) -> [F; 5] {
    let mut t = [F::ZERO; 9];
    for i in 0..5 {
        for j in 0..5 {
            t[i + j] += x[i] * y[j];
        }
    }
    // Reduce X^5 = 1 - X^2:
    // X^5 -> +1, -X^2
    // X^6 -> +X, -X^3
    // X^7 -> +X^2, -X^4
    // X^8 -> +X^3 - X^5 = +X^3 - 1 + X^2
    let mut out = [F::ZERO; 5];
    out[0] = t[0] + t[5] - t[8];
    out[1] = t[1] + t[6];
    out[2] = t[2] - t[5] + t[7] + t[8];
    out[3] = t[3] - t[6] + t[8];
    out[4] = t[4] - t[7];
    out
}

/// Allocate `uA, uB` (`32 n^2` Boolean wires) and compute & bind public `Com(A, B; salt)`.
/// Returns `(a0, a1, b0, b1, com_ab_plain, range_cons, commit_cons)`.
struct SharedInputs {
    a0: Vec<Vec<LinExpr>>,
    a1: Vec<Vec<LinExpr>>,
    b0: Vec<Vec<LinExpr>>,
    b1: Vec<Vec<LinExpr>>,
    a0_u32: Vec<Vec<u32>>,
    a1_u32: Vec<Vec<u32>>,
    b0_u32: Vec<Vec<u32>>,
    b1_u32: Vec<Vec<u32>>,
    com_ab: [F; 8],
    range_cons: usize,
    commit_cons: usize,
}

fn emit_shared_inputs_and_commit(b: &mut Builder, inst: &ZetaMatrixInstance) -> SharedInputs {
    let n = inst.n;
    let c0 = b.constraints;

    let mut all_bits = Vec::with_capacity(2 * n * n * 16);
    let mut a0 = vec![vec![LinExpr::zero(); n]; n];
    let mut a1 = vec![vec![LinExpr::zero(); n]; n];
    let mut b0 = vec![vec![LinExpr::zero(); n]; n];
    let mut b1 = vec![vec![LinExpr::zero(); n]; n];
    let mut a0_u32 = vec![vec![0u32; n]; n];
    let mut a1_u32 = vec![vec![0u32; n]; n];
    let mut b0_u32 = vec![vec![0u32; n]; n];
    let mut b1_u32 = vec![vec![0u32; n]; n];

    let mut alloc_16 = |b: &mut Builder, shifted: i64| -> (LinExpr, LinExpr, u32, u32) {
        let u = shifted as u32;
        let vlo = u & 0xFF;
        let vhi = (u >> 8) & 0xFF;
        let mut lo_terms = Vec::with_capacity(9);
        let mut hi_terms = Vec::with_capacity(9);
        for bit_idx in 0..16 {
            let bit = b.allocate_bit(((u >> bit_idx) & 1) != 0, true);
            all_bits.push(bit);
            let w = bit.wire.unwrap();
            if bit_idx < 8 {
                lo_terms.push((w, f_u32(1u32 << bit_idx)));
            } else {
                hi_terms.push((w, f_u32(1u32 << (bit_idx - 8))));
            }
        }
        // Materialize 8-bit limbs into single FieldVars so downstream O(n^3) / O(n^2) products
        // have nnz = 1 per operand instead of 8-16 (8x-10x smaller SPARK value domain!).
        let lo_var = b.allocate_field(f_u32(vlo));
        lo_terms.push((lo_var.wire, -F::ONE));
        b.linear_zero(lo_terms);
        let hi_var = b.allocate_field(f_u32(vhi));
        hi_terms.push((hi_var.wire, -F::ONE));
        b.linear_zero(hi_terms);
        (LinExpr::from_var(lo_var), LinExpr::from_var(hi_var), vlo, vhi)
    };

    for i in 0..n {
        for j in 0..n {
            let (lo, hi, vlo, vhi) = alloc_16(b, inst.a[i][j] + SIGNED_SHIFT);
            a0[i][j] = lo;
            a1[i][j] = hi;
            a0_u32[i][j] = vlo;
            a1_u32[i][j] = vhi;
        }
    }
    for i in 0..n {
        for j in 0..n {
            let (lo, hi, vlo, vhi) = alloc_16(b, inst.b[i][j] + SIGNED_SHIFT);
            b0[i][j] = lo;
            b1[i][j] = hi;
            b0_u32[i][j] = vlo;
            b1_u32[i][j] = vhi;
        }
    }
    let range_cons = b.constraints - c0;

    // Pack 15 x 16 = 240 bits into 8 x 30-bit linear combinations (0 extra constraints!) + 8 salt wires.
    let c1 = b.constraints;
    let mut sponge_in = Vec::with_capacity(8 + (2 * n * n).div_ceil(15) * 8);
    for &s_val in &inst.salt {
        let sv = b.allocate_field(s_val);
        sponge_in.push(LinExpr::from_var(sv));
    }
    for chunk_bits in all_bits.chunks(240) {
        for lane in 0..8 {
            let mut acc = LinExpr::zero();
            for bit_pos in 0..30 {
                let idx = lane * 30 + bit_pos;
                if idx < chunk_bits.len() {
                    let bit = chunk_bits[idx];
                    let scale = f_u32(1u32 << bit_pos);
                    acc.terms.push((bit.wire.unwrap(), scale));
                    if bit.value {
                        acc.value += scale;
                    }
                }
            }
            sponge_in.push(acc);
        }
    }
    let com_exprs = b.poseidon2_sponge_hash(f_u32(DOMAIN_COM_AB), &sponge_in);
    let com_ab = compute_plain_commitment(inst);
    for lane in 0..8 {
        debug_assert_eq!(com_exprs[lane].value, com_ab[lane]);
        b.bind_public_field(com_exprs[lane].terms.clone(), com_ab[lane]);
    }
    let commit_cons = b.constraints - c1;

    SharedInputs {
        a0,
        a1,
        b0,
        b1,
        a0_u32,
        a1_u32,
        b0_u32,
        b1_u32,
        com_ab,
        range_cons,
        commit_cons,
    }
}

/// Emit exact non-wrapping 2-column integer carry recombination binding limb matrices `(S0, S1, S2)`
/// and `(RA, CB)` to public two-limb `C_shift[i][j] = (c_lo, c_hi)` (20-bit base).
/// Also proves `S0 < 2^(8 + s0_hi_bits)`, `S1 < 2^(12 + s1_hi_bits)`, `S2 < 2^(4 + s2_hi_bits)`!
fn emit_limb_carry_and_c_binding(
    b: &mut Builder,
    inst: &ZetaMatrixInstance,
    shared: &SharedInputs,
    s0_exprs: &[Vec<LinExpr>],
    s1_exprs: &[Vec<LinExpr>],
    s2_exprs: &[Vec<LinExpr>],
    s0_vals: &[Vec<u32>],
    s1_vals: &[Vec<u32>],
    s2_vals: &[Vec<u32>],
) {
    let n = inst.n;
    let log_n = n.ilog2() as usize;
    let s0_hi_bits = 8 + log_n; // max (n * 255^2) >> 8 < 2^(8 + log_n)
    let s1_hi_bits = 5 + log_n; // max (2n * 255^2 + s0_hi) >> 12 < 2^(5 + log_n)
    let s2_hi_bits = 12 + log_n; // max (n * 255^2) >> 4 < 2^(12 + log_n)
    let rc_hi_bits = 11 + log_n; // max (n * 65535) >> 5 < 2^(11 + log_n)

    // Pre-split O(n) row sums RA[i] and col sums CB[j] at bit 5 (`ra = ra_lo + 2^5 ra_hi`).
    let mut ra_lo_terms = Vec::with_capacity(n);
    let mut ra_hi_terms = Vec::with_capacity(n);
    let mut ra_lo_u32 = Vec::with_capacity(n);
    let mut ra_hi_u32 = Vec::with_capacity(n);
    for i in 0..n {
        let mut ra_expr = LinExpr::zero();
        let mut ra_val = 0u32;
        for k in 0..n {
            ra_expr.add_scaled(&shared.a0[i][k], F::ONE);
            ra_expr.add_scaled(&shared.a1[i][k], f_u32(256));
            ra_val += shared.a0_u32[i][k] + 256 * shared.a1_u32[i][k];
        }
        ra_expr.compact();
        let lo = ra_val & 31;
        let hi = ra_val >> 5;
        let lo_v = b.allocate_field(f_u32(lo));
        let hi_v = b.allocate_field(f_u32(hi));
        b.constrain_unsigned_bits(vec![(lo_v.wire, F::ONE)], lo, 5);
        b.constrain_unsigned_bits(vec![(hi_v.wire, F::ONE)], hi, rc_hi_bits);
        let mut eq = ra_expr.terms;
        eq.push((lo_v.wire, -F::ONE));
        eq.push((hi_v.wire, -f_u32(32)));
        b.linear_zero(eq);
        ra_lo_terms.push(lo_v.wire);
        ra_hi_terms.push(hi_v.wire);
        ra_lo_u32.push(lo);
        ra_hi_u32.push(hi);
    }

    let mut cb_lo_terms = Vec::with_capacity(n);
    let mut cb_hi_terms = Vec::with_capacity(n);
    let mut cb_lo_u32 = Vec::with_capacity(n);
    let mut cb_hi_u32 = Vec::with_capacity(n);
    for j in 0..n {
        let mut cb_expr = LinExpr::zero();
        let mut cb_val = 0u32;
        for k in 0..n {
            cb_expr.add_scaled(&shared.b0[k][j], F::ONE);
            cb_expr.add_scaled(&shared.b1[k][j], f_u32(256));
            cb_val += shared.b0_u32[k][j] + 256 * shared.b1_u32[k][j];
        }
        cb_expr.compact();
        let lo = cb_val & 31;
        let hi = cb_val >> 5;
        let lo_v = b.allocate_field(f_u32(lo));
        let hi_v = b.allocate_field(f_u32(hi));
        b.constrain_unsigned_bits(vec![(lo_v.wire, F::ONE)], lo, 5);
        b.constrain_unsigned_bits(vec![(hi_v.wire, F::ONE)], hi, rc_hi_bits);
        let mut eq = cb_expr.terms;
        eq.push((lo_v.wire, -F::ONE));
        eq.push((hi_v.wire, -f_u32(32)));
        b.linear_zero(eq);
        cb_lo_terms.push(lo_v.wire);
        cb_hi_terms.push(hi_v.wire);
        cb_lo_u32.push(lo);
        cb_hi_u32.push(hi);
    }

    // For every (i, j), split S0, S1+s0_hi, S2 and check low/high 20-bit columns against public (c_lo, c_hi).
    let bias_hi = (2 * n * 1024) as u32; // 2*n*2^30 / 2^20 = 2*n*2^10
    for i in 0..n {
        for j in 0..n {
            let (c_lo, c_hi) = encode_c_shift_limbs(n, inst.c[i][j]);
            let (c_lo_col, _) = b.allocate_public(f_u32(c_lo));
            let (c_hi_col, _) = b.allocate_public(f_u32(c_hi));

            let s0_v = s0_vals[i][j];
            let s0_lo = s0_v & 0xFF;
            let s0_hi = s0_v >> 8;
            let s0_lo_w = b.allocate_field(f_u32(s0_lo));
            let s0_hi_w = b.allocate_field(f_u32(s0_hi));
            b.constrain_unsigned_bits(vec![(s0_lo_w.wire, F::ONE)], s0_lo, 8);
            b.constrain_unsigned_bits(vec![(s0_hi_w.wire, F::ONE)], s0_hi, s0_hi_bits);
            let mut eq0 = s0_exprs[i][j].terms.clone();
            eq0.push((s0_lo_w.wire, -F::ONE));
            eq0.push((s0_hi_w.wire, -f_u32(256)));
            b.linear_zero(eq0);

            let t1_v = s1_vals[i][j] + s0_hi;
            let s1_lo = t1_v & 0xFFF;
            let s1_hi = t1_v >> 12;
            let s1_lo_w = b.allocate_field(f_u32(s1_lo));
            let s1_hi_w = b.allocate_field(f_u32(s1_hi));
            b.constrain_unsigned_bits(vec![(s1_lo_w.wire, F::ONE)], s1_lo, 12);
            b.constrain_unsigned_bits(vec![(s1_hi_w.wire, F::ONE)], s1_hi, s1_hi_bits);
            let mut eq1 = s1_exprs[i][j].terms.clone();
            eq1.push((s0_hi_w.wire, F::ONE));
            eq1.push((s1_lo_w.wire, -F::ONE));
            eq1.push((s1_hi_w.wire, -f_u32(4096)));
            b.linear_zero(eq1);

            let s2_v = s2_vals[i][j];
            let s2_lo4 = s2_v & 0xF;
            let s2_hi = s2_v >> 4;
            let s2_lo4_w = b.allocate_field(f_u32(s2_lo4));
            let s2_hi_w = b.allocate_field(f_u32(s2_hi));
            b.constrain_unsigned_bits(vec![(s2_lo4_w.wire, F::ONE)], s2_lo4, 4);
            b.constrain_unsigned_bits(vec![(s2_hi_w.wire, F::ONE)], s2_hi, s2_hi_bits);
            let mut eq2 = s2_exprs[i][j].terms.clone();
            eq2.push((s2_lo4_w.wire, -F::ONE));
            eq2.push((s2_hi_w.wire, -f_u32(16)));
            b.linear_zero(eq2);

            // Low 20-bit column with +3*2^20 unsigned bias so carry0 in [0, 5] (3 bits unsigned):
            // (s0_lo + 2^8 s1_lo + 2^16 s2_lo4) + 3*2^20 == c_lo + 2^15 (ra_lo + cb_lo) + 2^20 * carry0
            let lhs_lo: u64 = (s0_lo as u64)
                + ((s1_lo as u64) << 8)
                + ((s2_lo4 as u64) << 16)
                + (3u64 << 20);
            let rhs_lo_base: u64 =
                (c_lo as u64) + (((ra_lo_u32[i] + cb_lo_u32[j]) as u64) << 15);
            let diff_lo = lhs_lo.wrapping_sub(rhs_lo_base);
            let carry0 = (diff_lo >> 20) as u32;
            let carry0_w = b.allocate_field(f_u32(carry0));
            b.constrain_unsigned_bits(vec![(carry0_w.wire, F::ONE)], carry0, 3);

            b.linear_zero(vec![
                (s0_lo_w.wire, F::ONE),
                (s1_lo_w.wire, f_u32(1 << 8)),
                (s2_lo4_w.wire, f_u32(1 << 16)),
                (CONST, f_u32(3 << 20)),
                (c_lo_col, -F::ONE),
                (ra_lo_terms[i], -f_u32(1 << 15)),
                (cb_lo_terms[j], -f_u32(1 << 15)),
                (carry0_w.wire, -f_u32(1 << 20)),
            ]);

            // High column: s1_hi + s2_hi + bias_hi + carry0 - 3 == c_hi + ra_hi + cb_hi
            b.linear_zero(vec![
                (s1_hi_w.wire, F::ONE),
                (s2_hi_w.wire, F::ONE),
                (CONST, f_u32(bias_hi - 3)),
                (carry0_w.wire, F::ONE),
                (c_hi_col, -F::ONE),
                (ra_hi_terms[i], -F::ONE),
                (cb_hi_terms[j], -F::ONE),
            ]);
        }
    }
}

/// Build the field-native KoalaBear ZetaProofs R1CS for `direct`, `field`, or `crt`.
pub fn build_zeta_koalabear_r1cs(
    inst: &ZetaMatrixInstance,
    mode: ZetaMode,
) -> (R1csShape<F>, R1csWitness<F>, Vec<F>, ZetaCircuitAccounting) {
    build_zeta_koalabear_r1cs_mode(inst, mode, true)
}

pub fn build_zeta_koalabear_r1cs_mode(
    inst: &ZetaMatrixInstance,
    mode: ZetaMode,
    compact: bool,
) -> (R1csShape<F>, R1csWitness<F>, Vec<F>, ZetaCircuitAccounting) {
    let n = inst.n;
    let mut b = if compact {
        Builder::new_compact()
    } else {
        Builder::new_baseline()
    };
    let shared = emit_shared_inputs_and_commit(&mut b, inst);
    let com_hex: String = shared
        .com_ab
        .iter()
        .map(|x| format!("{:08x}", x.as_canonical_u32()))
        .collect();

    let h_bound = 2u64 * (n as u64) * (1u64 << 30);
    let mut core_arithmetic_cons = 0usize;
    let mut residue_and_quotient_linkage_cons = 0usize;
    let mut carry_and_output_binding_cons = 0usize;
    let max_equation_abs_bound: u64;
    let algebraic_soundness_error_desc: String;
    let algebraic_soundness_bits: Option<f64>;

    match mode {
        ZetaMode::Direct => {
            // Exact integer Karatsuba 8-bit limb multiplication (3 n^3 muls, 0 algebraic error).
            let c_arith = b.constraints;
            let mut s0_exprs = vec![vec![LinExpr::zero(); n]; n];
            let mut s1_exprs = vec![vec![LinExpr::zero(); n]; n];
            let mut s2_exprs = vec![vec![LinExpr::zero(); n]; n];
            let mut s0_vals = vec![vec![0u32; n]; n];
            let mut s1_vals = vec![vec![0u32; n]; n];
            let mut s2_vals = vec![vec![0u32; n]; n];

            // Materialize (a0 + a1) and (b0 + b1) into single FieldVars so all 3 n^3 Karatsuba muls have nnz=1/operand!
            let mut a_sum = vec![vec![LinExpr::zero(); n]; n];
            let mut b_sum = vec![vec![LinExpr::zero(); n]; n];
            for i in 0..n {
                for j in 0..n {
                    let av = b.allocate_field(shared.a0[i][j].value + shared.a1[i][j].value);
                    let mut ea = shared.a0[i][j].terms.clone();
                    ea.extend_from_slice(&shared.a1[i][j].terms);
                    ea.push((av.wire, -F::ONE));
                    b.linear_zero(ea);
                    a_sum[i][j] = LinExpr::from_var(av);

                    let bv = b.allocate_field(shared.b0[i][j].value + shared.b1[i][j].value);
                    let mut eb = shared.b0[i][j].terms.clone();
                    eb.extend_from_slice(&shared.b1[i][j].terms);
                    eb.push((bv.wire, -F::ONE));
                    b.linear_zero(eb);
                    b_sum[i][j] = LinExpr::from_var(bv);
                }
            }

            for i in 0..n {
                for j in 0..n {
                    let mut acc0 = LinExpr::zero();
                    let mut acc1 = LinExpr::zero();
                    let mut acc2 = LinExpr::zero();
                    let mut v0 = 0u32;
                    let mut v1 = 0u32;
                    let mut v2 = 0u32;
                    for k in 0..n {
                        let p0 = b.mul_terms(
                            shared.a0[i][k].terms.clone(),
                            shared.a0[i][k].value,
                            shared.b0[k][j].terms.clone(),
                            shared.b0[k][j].value,
                        );
                        let p2 = b.mul_terms(
                            shared.a1[i][k].terms.clone(),
                            shared.a1[i][k].value,
                            shared.b1[k][j].terms.clone(),
                            shared.b1[k][j].value,
                        );
                        let pm = b.mul_terms(
                            a_sum[i][k].terms.clone(),
                            a_sum[i][k].value,
                            b_sum[k][j].terms.clone(),
                            b_sum[k][j].value,
                        );
                        acc0.terms.push((p0.wire, F::ONE));
                        acc0.value += p0.value;
                        acc2.terms.push((p2.wire, F::ONE));
                        acc2.value += p2.value;
                        // a0*b1 + a1*b0 = pm - p0 - p2
                        acc1.terms.push((pm.wire, F::ONE));
                        acc1.terms.push((p0.wire, -F::ONE));
                        acc1.terms.push((p2.wire, -F::ONE));
                        acc1.value += pm.value - p0.value - p2.value;

                        let a0v = shared.a0_u32[i][k];
                        let a1v = shared.a1_u32[i][k];
                        let b0v = shared.b0_u32[k][j];
                        let b1v = shared.b1_u32[k][j];
                        v0 += a0v * b0v;
                        v1 += a0v * b1v + a1v * b0v;
                        v2 += a1v * b1v;
                    }
                    acc0.compact();
                    acc1.compact();
                    acc2.compact();
                    s0_exprs[i][j] = acc0;
                    s1_exprs[i][j] = acc1;
                    s2_exprs[i][j] = acc2;
                    s0_vals[i][j] = v0;
                    s1_vals[i][j] = v1;
                    s2_vals[i][j] = v2;
                }
            }
            core_arithmetic_cons = b.constraints - c_arith;

            let c_carry = b.constraints;
            emit_limb_carry_and_c_binding(
                &mut b, inst, &shared, &s0_exprs, &s1_exprs, &s2_exprs, &s0_vals, &s1_vals,
                &s2_vals,
            );
            carry_and_output_binding_cons = b.constraints - c_carry;

            max_equation_abs_bound = (n as u64) * 510 * 510 + (6u64 << 20);
            algebraic_soundness_error_desc = "0 (exact deterministic integer Karatsuba identity)".to_owned();
            algebraic_soundness_bits = None;
        }

        ZetaMode::Field => {
            // Exact-integer limb-batched Freivalds over KoalaBear quintic extension F_{P^5}:
            // (A_0 + gamma*A_1) * (B_0 + gamma*B_1) * r == (M_0 + gamma*M_1 + gamma^2*M_2) * r.
            // Challenges (gamma, r) are public inputs derived via Poseidon2 Fiat-Shamir from (Com(A,B), C).
            let (gamma, r_vec) = derive_field_challenges(n, &shared.com_ab, &inst.c);
            let gamma2 = ext5_mul_plain(gamma, gamma);

            // Compute honest limb-product matrices M0, M1, M2 in Z.
            let mut m0_vals = vec![vec![0u32; n]; n];
            let mut m1_vals = vec![vec![0u32; n]; n];
            let mut m2_vals = vec![vec![0u32; n]; n];
            for i in 0..n {
                for j in 0..n {
                    let (mut v0, mut v1, mut v2) = (0u32, 0u32, 0u32);
                    for k in 0..n {
                        let a0v = shared.a0_u32[i][k];
                        let a1v = shared.a1_u32[i][k];
                        let b0v = shared.b0_u32[k][j];
                        let b1v = shared.b1_u32[k][j];
                        v0 += a0v * b0v;
                        v1 += a0v * b1v + a1v * b0v;
                        v2 += a1v * b1v;
                    }
                    m0_vals[i][j] = v0;
                    m1_vals[i][j] = v1;
                    m2_vals[i][j] = v2;
                }
            }

            // Allocate witness matrices M0, M1, M2 and simultaneously range-check + carry-bind to public C.
            let c_carry = b.constraints;
            let mut m0_exprs = vec![vec![LinExpr::zero(); n]; n];
            let mut m1_exprs = vec![vec![LinExpr::zero(); n]; n];
            let mut m2_exprs = vec![vec![LinExpr::zero(); n]; n];
            for i in 0..n {
                for j in 0..n {
                    m0_exprs[i][j] = LinExpr::from_var(b.allocate_field(f_u32(m0_vals[i][j])));
                    m1_exprs[i][j] = LinExpr::from_var(b.allocate_field(f_u32(m1_vals[i][j])));
                    m2_exprs[i][j] = LinExpr::from_var(b.allocate_field(f_u32(m2_vals[i][j])));
                }
            }
            emit_limb_carry_and_c_binding(
                &mut b, inst, &shared, &m0_exprs, &m1_exprs, &m2_exprs, &m0_vals, &m1_vals,
                &m2_vals,
            );
            carry_and_output_binding_cons = b.constraints - c_carry;

            // Core F_{P^5} Freivalds check (35 n^2 base-field muls + O(n) ext5 muls).
            let c_arith = b.constraints;
            let gamma_pub: [(usize, F); 5] = std::array::from_fn(|c| b.allocate_public(gamma[c]));
            let gamma2_pub: [(usize, F); 5] = std::array::from_fn(|c| b.allocate_public(gamma2[c]));
            // Enforce gamma2_pub == gamma_pub^2 in F_{P^5} (trivial 25 muls).
            let ext5_mul_r1cs = |b: &mut Builder,
                                 x: &[LinExpr; 5],
                                 y: &[LinExpr; 5]|
             -> [LinExpr; 5] {
                let mut t: [LinExpr; 9] = std::array::from_fn(|_| LinExpr::zero());
                for i in 0..5 {
                    for j in 0..5 {
                        let p = b.mul_terms(
                            x[i].terms.clone(),
                            x[i].value,
                            y[j].terms.clone(),
                            y[j].value,
                        );
                        t[i + j].terms.push((p.wire, F::ONE));
                        t[i + j].value += p.value;
                    }
                }
                let mut out: [LinExpr; 5] = std::array::from_fn(|_| LinExpr::zero());
                // X^5 = 1 - X^2
                out[0].add_scaled(&t[0], F::ONE);
                out[0].add_scaled(&t[5], F::ONE);
                out[0].add_scaled(&t[8], -F::ONE);
                out[1].add_scaled(&t[1], F::ONE);
                out[1].add_scaled(&t[6], F::ONE);
                out[2].add_scaled(&t[2], F::ONE);
                out[2].add_scaled(&t[5], -F::ONE);
                out[2].add_scaled(&t[7], F::ONE);
                out[2].add_scaled(&t[8], F::ONE);
                out[3].add_scaled(&t[3], F::ONE);
                out[3].add_scaled(&t[6], -F::ONE);
                out[3].add_scaled(&t[8], F::ONE);
                out[4].add_scaled(&t[4], F::ONE);
                out[4].add_scaled(&t[7], -F::ONE);
                for o in &mut out {
                    o.compact();
                }
                out
            };

            let gamma_lin: [LinExpr; 5] = std::array::from_fn(|c| LinExpr {
                terms: vec![(gamma_pub[c].0, F::ONE)],
                value: gamma_pub[c].1,
            });
            let gamma2_lin: [LinExpr; 5] = std::array::from_fn(|c| LinExpr {
                terms: vec![(gamma2_pub[c].0, F::ONE)],
                value: gamma2_pub[c].1,
            });
            let g2_check = ext5_mul_r1cs(&mut b, &gamma_lin, &gamma_lin);
            for c in 0..5 {
                let mut diff = g2_check[c].terms.clone();
                diff.push((gamma2_pub[c].0, -F::ONE));
                b.linear_zero(diff);
            }

            let mut r_lin: Vec<[LinExpr; 5]> = Vec::with_capacity(n);
            for j in 0..n {
                let entry: [LinExpr; 5] = std::array::from_fn(|c| {
                    let (col, val) = b.allocate_public(r_vec[j][c]);
                    LinExpr {
                        terms: vec![(col, F::ONE)],
                        value: val,
                    }
                });
                r_lin.push(entry);
            }

            let mat_vec_ext5 = |b: &mut Builder,
                                mat: &[Vec<LinExpr>],
                                vec_ext: &[[LinExpr; 5]]|
             -> Vec<[LinExpr; 5]> {
                let mut res = Vec::with_capacity(n);
                for row in mat {
                    let mut out: [LinExpr; 5] = std::array::from_fn(|_| LinExpr::zero());
                    for k in 0..n {
                        for c in 0..5 {
                            let p = b.mul_terms(
                                row[k].terms.clone(),
                                row[k].value,
                                vec_ext[k][c].terms.clone(),
                                vec_ext[k][c].value,
                            );
                            out[c].terms.push((p.wire, F::ONE));
                            out[c].value += p.value;
                        }
                    }
                    for o in &mut out {
                        o.compact();
                    }
                    res.push(out);
                }
                res
            };

            // v = B0*r + gamma * (B1*r)
            let b0r = mat_vec_ext5(&mut b, &shared.b0, &r_lin);
            let b1r = mat_vec_ext5(&mut b, &shared.b1, &r_lin);
            let mut v_vec = Vec::with_capacity(n);
            for k in 0..n {
                let gb1 = ext5_mul_r1cs(&mut b, &gamma_lin, &b1r[k]);
                let mut sum: [LinExpr; 5] = std::array::from_fn(|c| {
                    let mut e = b0r[k][c].clone();
                    e.add_scaled(&gb1[c], F::ONE);
                    e.compact();
                    e
                });
                // Materialize v[k] into 5 FieldVars so A0*v, A1*v stay sparse!
                for c in 0..5 {
                    let fv = b.allocate_field(sum[c].value);
                    let mut eq = sum[c].terms.clone();
                    eq.push((fv.wire, -F::ONE));
                    b.linear_zero(eq);
                    sum[c] = LinExpr::from_var(fv);
                }
                v_vec.push(sum);
            }

            // lhs = A0*v + gamma * (A1*v)
            let a0v = mat_vec_ext5(&mut b, &shared.a0, &v_vec);
            let a1v = mat_vec_ext5(&mut b, &shared.a1, &v_vec);

            // rhs = M0*r + gamma*(M1*r) + gamma^2*(M2*r)
            let m0r = mat_vec_ext5(&mut b, &m0_exprs, &r_lin);
            let m1r = mat_vec_ext5(&mut b, &m1_exprs, &r_lin);
            let m2r = mat_vec_ext5(&mut b, &m2_exprs, &r_lin);

            for i in 0..n {
                let ga1v = ext5_mul_r1cs(&mut b, &gamma_lin, &a1v[i]);
                let gm1r = ext5_mul_r1cs(&mut b, &gamma_lin, &m1r[i]);
                let g2m2r = ext5_mul_r1cs(&mut b, &gamma2_lin, &m2r[i]);
                for c in 0..5 {
                    let mut diff = a0v[i][c].clone();
                    diff.add_scaled(&ga1v[c], F::ONE);
                    diff.add_scaled(&m0r[i][c], -F::ONE);
                    diff.add_scaled(&gm1r[c], -F::ONE);
                    diff.add_scaled(&g2m2r[c], -F::ONE);
                    diff.compact();
                    b.linear_zero(diff.terms);
                }
            }
            core_arithmetic_cons = b.constraints - c_arith;

            max_equation_abs_bound = (n as u64) * 2 * 255 * 255 + (6u64 << 20);
            algebraic_soundness_error_desc = "3 / P_KoalaBear^5 (degree-2 gamma batching + F_P^5 Freivalds)".to_owned();
            algebraic_soundness_bits = Some(5.0 * (KOALABEAR_P as f64).log2() - 3.0f64.log2());
        }

        ZetaMode::Crt => {
            // 12-prime small-prime CRT Freivalds (`p in [7823, 7919]`) with explicit canonical
            // `< p_s` and unsigned quotient range proofs and zero KoalaBear wrapping up to n=128.
            let challenges = derive_crt_challenges(n, &shared.com_ab, &inst.c);
            let mut max_bound = 0u64;

            for (s, &p) in CRT_PRIMES_12.iter().enumerate() {
                let p_u64 = p as u64;
                let r_row = &challenges[s];
                // Precompute public-derived shifted challenge scalars r' = (256*r) mod p, r'' = (-32768*r) mod p.
                let neg_shift_mod_p = (p_u64 - ((SIGNED_SHIFT as u64) % p_u64)) % p_u64;

                let c_a0 = b.constraints;
                let mut r_pub = Vec::with_capacity(n);
                let mut r_hi_pub = Vec::with_capacity(n);
                let mut r_bias_pub = Vec::with_capacity(n);
                let mut r_hi_u32 = Vec::with_capacity(n);
                let mut r_bias_u32 = Vec::with_capacity(n);
                for k in 0..n {
                    let rk = r_row[k];
                    let rk_hi = ((256u64 * (rk as u64)) % p_u64) as u32;
                    let rk_bias = ((neg_shift_mod_p * (rk as u64)) % p_u64) as u32;
                    r_pub.push(b.allocate_public(f_u32(rk)));
                    r_hi_pub.push(b.allocate_public(f_u32(rk_hi)));
                    r_bias_pub.push(b.allocate_public(f_u32(rk_bias)));
                    r_hi_u32.push(rk_hi);
                    r_bias_u32.push(rk_bias);
                }

                // B_link: sum_k (b0[j,k]*r[k] + b1[j,k]*r_hi[k] + r_bias[k]) == V[s,j] + p * QB[s,j]
                let mut v_vars: Vec<FieldVar> = Vec::with_capacity(n);
                let mut v_hi_vars: Vec<FieldVar> = Vec::with_capacity(n);
                let mut v_bias_vars: Vec<FieldVar> = Vec::with_capacity(n);
                let mut v_u32 = Vec::with_capacity(n);
                let mut v_hi_u32 = Vec::with_capacity(n);
                let mut v_bias_u32 = Vec::with_capacity(n);
                let mut b_sums_terms = Vec::with_capacity(n);
                let mut b_sums_u64 = Vec::with_capacity(n);

                for j in 0..n {
                    let mut sum_expr = LinExpr::zero();
                    let mut sum_val = 0u64;
                    for k in 0..n {
                        let p0 = b.mul_terms(
                            shared.b0[j][k].terms.clone(),
                            shared.b0[j][k].value,
                            vec![(r_pub[k].0, F::ONE)],
                            r_pub[k].1,
                        );
                        let p1 = b.mul_terms(
                            shared.b1[j][k].terms.clone(),
                            shared.b1[j][k].value,
                            vec![(r_hi_pub[k].0, F::ONE)],
                            r_hi_pub[k].1,
                        );
                        sum_expr.terms.push((p0.wire, F::ONE));
                        sum_expr.terms.push((p1.wire, F::ONE));
                        sum_expr.terms.push((r_bias_pub[k].0, F::ONE));
                        sum_expr.value += p0.value + p1.value + r_bias_pub[k].1;
                        sum_val += (shared.b0_u32[j][k] as u64) * (r_row[k] as u64)
                            + (shared.b1_u32[j][k] as u64) * (r_hi_u32[k] as u64)
                            + (r_bias_u32[k] as u64);
                    }
                    sum_expr.compact();
                    b_sums_terms.push(sum_expr);
                    b_sums_u64.push(sum_val);
                }
                core_arithmetic_cons += b.constraints - c_a0;

                // Residue & quotient linkage for V, V_hi, V_bias, QB (O(n) per prime!).
                let c_link = b.constraints;
                let qb_bits = (n * 511).next_power_of_two().ilog2() as usize; // <= 16 bits at n=128
                let q_max = (1u64 << qb_bits) - 1;
                let shard_bound = (n as u64) * 511 * (p_u64 - 1) + (p_u64 - 1) + p_u64 * q_max;
                max_bound = max_bound.max(shard_bound);
                assert!(
                    shard_bound < KOALABEAR_HALF_P,
                    "CRT shard bound {shard_bound} exceeds P_KB/2"
                );

                for j in 0..n {
                    let sum_val = b_sums_u64[j];
                    let vj = (sum_val % p_u64) as u32;
                    let qbj = (sum_val / p_u64) as u32;
                    let vj_var = b.allocate_field(f_u32(vj));
                    let qbj_var = b.allocate_field(f_u32(qbj));
                    // Canonical 0 <= V < p (13-bit range + complement range) and 0 <= QB < 2^qb_bits.
                    b.constrain_u8_range(vec![(vj_var.wire, F::ONE)], vj, p - 1, 13);
                    b.constrain_unsigned_bits(vec![(qbj_var.wire, F::ONE)], qbj, qb_bits);
                    let mut eq = b_sums_terms[j].terms.clone();
                    eq.push((vj_var.wire, -F::ONE));
                    eq.push((qbj_var.wire, -f_u32(p)));
                    b.linear_zero(eq);

                    // Derived V_hi = (256 * V) mod p and V_bias = (neg_shift_mod_p * V) mod p:
                    let vh_tot = 256u64 * (vj as u64);
                    let vh = (vh_tot % p_u64) as u32;
                    let qvh = (vh_tot / p_u64) as u32;
                    let vh_var = b.allocate_field(f_u32(vh));
                    let qvh_var = b.allocate_field(f_u32(qvh));
                    b.constrain_u8_range(vec![(vh_var.wire, F::ONE)], vh, p - 1, 13);
                    b.constrain_unsigned_bits(vec![(qvh_var.wire, F::ONE)], qvh, 8);
                    b.linear_zero(vec![
                        (vj_var.wire, f_u32(256)),
                        (vh_var.wire, -F::ONE),
                        (qvh_var.wire, -f_u32(p)),
                    ]);

                    let vb_tot = neg_shift_mod_p * (vj as u64);
                    let vb = (vb_tot % p_u64) as u32;
                    let qvb = (vb_tot / p_u64) as u32;
                    let vb_var = b.allocate_field(f_u32(vb));
                    let qvb_var = b.allocate_field(f_u32(qvb));
                    b.constrain_u8_range(vec![(vb_var.wire, F::ONE)], vb, p - 1, 13);
                    b.constrain_unsigned_bits(vec![(qvb_var.wire, F::ONE)], qvb, 13);
                    b.linear_zero(vec![
                        (vj_var.wire, f_u32(neg_shift_mod_p as u32)),
                        (vb_var.wire, -F::ONE),
                        (qvb_var.wire, -f_u32(p)),
                    ]);

                    v_vars.push(vj_var);
                    v_hi_vars.push(vh_var);
                    v_bias_vars.push(vb_var);
                    v_u32.push(vj);
                    v_hi_u32.push(vh);
                    v_bias_u32.push(vb);
                }
                residue_and_quotient_linkage_cons += b.constraints - c_link;

                // A_link: sum_j (a0[i,j]*V[j] + a1[i,j]*V_hi[j] + V_bias[j]) == target[s,i] + p * QA[s,i]
                let c_a1 = b.constraints;
                let mut a_sums_terms = Vec::with_capacity(n);
                let mut a_sums_u64 = Vec::with_capacity(n);
                for i in 0..n {
                    let mut sum_expr = LinExpr::zero();
                    let mut sum_val = 0u64;
                    for j in 0..n {
                        let p0 = b.mul_terms(
                            shared.a0[i][j].terms.clone(),
                            shared.a0[i][j].value,
                            vec![(v_vars[j].wire, F::ONE)],
                            v_vars[j].value,
                        );
                        let p1 = b.mul_terms(
                            shared.a1[i][j].terms.clone(),
                            shared.a1[i][j].value,
                            vec![(v_hi_vars[j].wire, F::ONE)],
                            v_hi_vars[j].value,
                        );
                        sum_expr.terms.push((p0.wire, F::ONE));
                        sum_expr.terms.push((p1.wire, F::ONE));
                        sum_expr.terms.push((v_bias_vars[j].wire, F::ONE));
                        sum_expr.value += p0.value + p1.value + v_bias_vars[j].value;
                        sum_val += (shared.a0_u32[i][j] as u64) * (v_u32[j] as u64)
                            + (shared.a1_u32[i][j] as u64) * (v_hi_u32[j] as u64)
                            + (v_bias_u32[j] as u64);
                    }
                    sum_expr.compact();
                    a_sums_terms.push(sum_expr);
                    a_sums_u64.push(sum_val);
                }
                core_arithmetic_cons += b.constraints - c_a1;

                let c_out = b.constraints;
                for i in 0..n {
                    let mut target_i: i128 = 0;
                    for k in 0..n {
                        target_i += (inst.c[i][k] as i128) * (r_row[k] as i128);
                    }
                    let target_mod_p = target_i.rem_euclid(p_u64 as i128) as u32;
                    let (tgt_col, _) = b.allocate_public(f_u32(target_mod_p));
                    let qa_i = ((a_sums_u64[i].saturating_sub(target_mod_p as u64)) / p_u64) as u32;
                    let qa_var = b.allocate_field(f_u32(qa_i));
                    b.constrain_unsigned_bits(vec![(qa_var.wire, F::ONE)], qa_i, qb_bits);
                    let mut eq = a_sums_terms[i].terms.clone();
                    eq.push((tgt_col, -F::ONE));
                    eq.push((qa_var.wire, -f_u32(p)));
                    b.linear_zero(eq);
                }
                residue_and_quotient_linkage_cons += b.constraints - c_out;
            }

            max_equation_abs_bound = max_bound;
            // Exact integer CRT error: at most 2 primes divide any nonzero |D| <= 2*n*2^30 <= 2^38
            // (since 7823*7829*7841 = 4.80e11 > 2^38 = 2.75e11), so >= 10 primes do not divide D.
            let min_10_log2: f64 = CRT_PRIMES_12[2..].iter().map(|&p| (p as f64).log2()).sum();
            algebraic_soundness_error_desc =
                "<= (7919 * 7907) / prod_{12 primes} p_s = prod_{10 smallest} (1/p_s) (exact integer CRT)"
                    .to_owned();
            algebraic_soundness_bits = Some(min_10_log2);
        }
    }

    let (shape, witness, public_inputs, _, poseidon2_permutations) = b.finish();
    let acc = ZetaCircuitAccounting {
        mode: mode.as_str().to_owned(),
        dimension: n,
        input_bits: INPUT_BITS,
        num_cons: shape.num_cons,
        num_vars: shape.num_vars,
        num_io: shape.num_io,
        nnz_a: shape.a.entries.len(),
        nnz_b: shape.b.entries.len(),
        nnz_c: shape.c.entries.len(),
        padded_cons: shape.num_cons.next_power_of_two(),
        padded_vars: shape.num_vars.max(shape.num_io + 1).next_power_of_two(),
        poseidon2_permutations,
        shared_input_range_cons: shared.range_cons,
        poseidon2_commit_cons: shared.commit_cons,
        core_arithmetic_cons,
        residue_and_quotient_linkage_cons,
        carry_and_output_binding_cons,
        integer_residual_bound_h: h_bound,
        max_equation_abs_bound,
        koalabear_half_modulus: KOALABEAR_HALF_P,
        zero_wrap_certified: max_equation_abs_bound < KOALABEAR_HALF_P,
        algebraic_soundness_error_desc,
        algebraic_soundness_bits,
        commitment_hex: com_hex,
        r1cs_muls: shape.num_cons,
        r1cs_linear_entries: shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len(),
    };
    (shape, witness, public_inputs, acc)
}
