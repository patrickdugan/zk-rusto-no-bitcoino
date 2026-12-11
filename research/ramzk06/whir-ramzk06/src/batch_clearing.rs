//! RAMZK-06 Objective D: Synthetic Multi-Asset Batch-Clearing Application Workload.
//!
//! Models an honest private clearing batch with `n` accounts, `n` instruments, and `n` clearing
//! buckets (`n in {8, 16, 32, 64}`):
//! - Private signed 16-bit order fills `Q in [-32768, 32767]^{n x n}` with per-instrument fill
//!   conservation `sum_i Q[i][k] = 0`.
//! - Private signed 16-bit mark/execution prices `P in [-32768, 32767]^{n x n}`.
//! - Private exact integer price-times-quantity settlement legs `E = Q * P` (`|E[i][j]| <= n*2^30`).
//! - Private signed initial balances `B_init[i] in [-2^39, 2^39 - 1]` (permitting negative starting
//!   margin deficits covered by clearing gains across `n in {8, 16, 32, 64}`).
//! - Post-clearing balances `B_post[i] = B_init[i] + sum_j E[i][j]`.
//! - Strict solvency `0 <= B_post[i] < 2^42` (non-negative bit-decomposed 2-limb integer).
//! - Conservation checks:
//!   1. `sum_i Q[i][k] = 0` for all instruments `k`
//!   2. `sum_i Delta_i = sum_{i,j} E[i][j] = 0`
//!   3. `sum_i B_post[i] = sum_i B_init[i] = TotalInitialBalance` (anchored publicly).
//! - Public hiding commitments (`Com_pre(Q, P, B_init; salt_pre)`, `Com_E(E; salt_e)`,
//!   `Com_post(B_post; salt_post)`) + public `TotalInitialBalance = (tot_lo, tot_hi)`.
//!
//! Compares `direct` (Karatsuba), `field` (`F_P^5` Freivalds), and `crt` (12-prime CRT Freivalds)
//! on IDENTICAL clearing workloads with explicit per-component constraint decomposition.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};
use spartan_whir_ramzk06::{R1csShape, R1csWitness, engine::F};

use crate::{
    builder::{Builder, FieldVar, LinExpr, CONST, f_u32, poseidon2_sponge_hash_plain},
    zeta_koalabear::{
        CRT_PRIMES_12, KOALABEAR_HALF_P, KOALABEAR_P, SIGNED_SHIFT, ZetaMode,
        encode_c_shift_limbs,
    },
};

const DOMAIN_CLR_PRE: u32 = 0x434C_5201; // "CLR\x01"
const DOMAIN_CLR_E: u32 = 0x434C_5202;
const DOMAIN_CLR_POST: u32 = 0x434C_5203;
const DOMAIN_CLR_FS_FIELD: u32 = 0x434C_5204;
const DOMAIN_CLR_FS_CRT: u32 = 0x434C_5205;

pub const BAL_INIT_SHIFT_HI: u64 = 1u64 << 19; // 2^39 / 2^20 = 524,288
pub const BAL_INIT_SHIFT: i128 = 1i128 << 39;

#[derive(Clone, Debug)]
pub struct BatchClearingInstance {
    pub n: usize,
    pub q: Vec<Vec<i64>>,
    pub p: Vec<Vec<i64>>,
    pub e: Vec<Vec<i64>>,
    pub b_init: Vec<i64>,
    pub b_post: Vec<i64>,
    pub salt_pre: [F; 8],
    pub salt_e: [F; 8],
    pub salt_post: [F; 8],
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BatchClearingAccounting {
    pub mode: String,
    pub dimension: usize,
    pub num_cons: usize,
    pub num_vars: usize,
    pub num_io: usize,
    pub nnz_a: usize,
    pub nnz_b: usize,
    pub nnz_c: usize,
    pub padded_cons: usize,
    pub padded_vars: usize,
    pub poseidon2_permutations: usize,
    pub input_qp_range_cons: usize,
    pub settlement_e_range_cons: usize,
    pub balance_and_solvency_cons: usize,
    pub conservation_cons: usize,
    pub commitment_linkage_cons: usize,
    pub matrix_core_cons: usize,
    pub matrix_linkage_and_carry_cons: usize,
    pub matrix_benefiting_fraction: f64,
    pub max_equation_abs_bound: u64,
    pub koalabear_half_modulus: u64,
    pub zero_wrap_certified: bool,
    pub algebraic_soundness_error_desc: String,
    pub algebraic_soundness_bits: Option<f64>,
    pub com_pre_hex: String,
    pub com_e_hex: String,
    pub com_post_hex: String,
    pub total_initial_balance: i64,
    pub r1cs_muls: usize,
    pub r1cs_linear_entries: usize,
}

fn hex_digest(d: &[F; 8]) -> String {
    d.iter()
        .map(|x| format!("{:08x}", x.as_canonical_u32()))
        .collect()
}

fn ext5_mul_plain(x: [F; 5], y: [F; 5]) -> [F; 5] {
    let mut t = [F::ZERO; 9];
    for i in 0..5 {
        for j in 0..5 {
            t[i + j] += x[i] * y[j];
        }
    }
    [
        t[0] + t[5] - t[8],
        t[1] + t[6],
        t[2] - t[5] + t[7] + t[8],
        t[3] - t[6] + t[8],
        t[4] - t[7],
    ]
}

/// Generate a deterministic, honest synthetic multi-asset batch-clearing instance (`n in {4..=64}`):
/// - Balanced signed 16-bit order fills (`sum_i Q[i][k] = 0`), exercising extremal values so
///   `E[0][0]` genuinely exceeds `+P_KB` and `E[1][0]` goes below `-P_KB` (testing zero-wrap).
/// - Includes at least one account with negative `B_init[i] < 0` that clears into positive solvency
///   `B_post[i] >= 0`, verifying signed initial balance handling.
pub fn generate_honest_clearing_instance(n: usize, seed: u64) -> BatchClearingInstance {
    assert!((4..=64).contains(&n) && n.is_power_of_two());
    let mut state = seed ^ ((n as u64).wrapping_mul(0xD1B5_4A32_D192_ED03));
    let mut next_u64 = || -> u64 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state
    };

    let mut q = vec![vec![0i64; n]; n];
    let mut p = vec![vec![0i64; n]; n];

    // Generate pairs of opposite fills across rows so sum_i Q[i][k] == 0 strictly for every k,
    // while exercising full 16-bit signed extremal values!
    for k in 0..n {
        for pair in 0..(n / 2) {
            let i0 = 2 * pair;
            let i1 = 2 * pair + 1;
            let val = if pair == 0 && k < 4 {
                32_000
            } else {
                (((next_u64() >> 16) % 65_535) as i64) - 32_767
            };
            q[i0][k] = val;
            q[i1][k] = -val;
        }
    }
    for k in 0..n {
        for j in 0..n {
            p[k][j] = if j == 0 && k < 4 {
                32_000
            } else {
                (((next_u64() >> 16) % 65_535) as i64) - 32_767
            };
        }
    }

    let mut e = vec![vec![0i64; n]; n];
    let mut deltas = vec![0i128; n];
    for i in 0..n {
        for j in 0..n {
            let mut acc = 0i128;
            for k in 0..n {
                acc += (q[i][k] as i128) * (p[k][j] as i128);
            }
            e[i][j] = acc as i64;
            deltas[i] += acc;
        }
    }
    let delta_sum: i128 = deltas.iter().sum();
    assert_eq!(delta_sum, 0, "balanced fills must conserve net clearing value");

    let mut b_init = vec![0i64; n];
    let mut b_post = vec![0i64; n];
    for i in 0..n {
        // Choose B_init[i] so every account is strictly solvent (`B_post[i] >= 0`), and when
        // `deltas[i] > 1_000_000`, give account `i` a negative initial margin balance covered by its gain!
        let bi: i128 = if deltas[i] > 10_000_000 {
            -5_000_000
        } else {
            (-deltas[i]).max(0) + 50_000_000 + ((next_u64() % 10_000_000) as i128)
        };
        assert!(bi >= -BAL_INIT_SHIFT && bi < BAL_INIT_SHIFT);
        let bp = bi + deltas[i];
        assert!(bp >= 0 && bp < (1i128 << 42));
        b_init[i] = bi as i64;
        b_post[i] = bp as i64;
    }

    let mut mk_salt = || -> [F; 8] {
        std::array::from_fn(|_| F::from_u32((next_u64() % (KOALABEAR_P - 1)) as u32 + 1))
    };
    BatchClearingInstance {
        n,
        q,
        p,
        e,
        b_init,
        b_post,
        salt_pre: mk_salt(),
        salt_e: mk_salt(),
        salt_post: mk_salt(),
    }
}

pub fn encode_b_init_limbs(bi: i64) -> (u32, u32) {
    let shifted = (bi as i128) + BAL_INIT_SHIFT;
    assert!(shifted >= 0 && shifted < (1i128 << 40));
    ((shifted & ((1 << 20) - 1)) as u32, (shifted >> 20) as u32)
}

pub fn encode_b_post_limbs(bp: i64) -> (u32, u32) {
    assert!(bp >= 0 && (bp as i128) < (1i128 << 42));
    let u = bp as u64;
    ((u & ((1 << 20) - 1)) as u32, (u >> 20) as u32)
}

pub fn compute_clearing_commitments(
    inst: &BatchClearingInstance,
) -> ([F; 8], [F; 8], [F; 8], (u32, u32)) {
    let n = inst.n;
    // 1. Com_pre(salt_pre, packed(uQ, uP), b_init limbs)
    let mut flat_u16 = Vec::with_capacity(2 * n * n);
    for i in 0..n {
        for k in 0..n {
            flat_u16.push((inst.q[i][k] + SIGNED_SHIFT) as u32);
        }
    }
    for k in 0..n {
        for j in 0..n {
            flat_u16.push((inst.p[k][j] + SIGNED_SHIFT) as u32);
        }
    }
    let mut pre_in = Vec::new();
    pre_in.extend_from_slice(&inst.salt_pre);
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
            pre_in.push(F::from_u32(acc));
        }
    }
    for i in 0..n {
        let (lo, hi) = encode_b_init_limbs(inst.b_init[i]);
        pre_in.push(F::from_u32(lo));
        pre_in.push(F::from_u32(hi));
    }
    let com_pre = poseidon2_sponge_hash_plain(F::from_u32(DOMAIN_CLR_PRE), &pre_in);

    // 2. Com_E(salt_e, e_lo, e_hi)
    let mut e_in = Vec::with_capacity(8 + 2 * n * n);
    e_in.extend_from_slice(&inst.salt_e);
    for i in 0..n {
        for j in 0..n {
            let (lo, hi) = encode_c_shift_limbs(n, inst.e[i][j]);
            e_in.push(F::from_u32(lo));
            e_in.push(F::from_u32(hi));
        }
    }
    let com_e = poseidon2_sponge_hash_plain(F::from_u32(DOMAIN_CLR_E), &e_in);

    // 3. Com_post(salt_post, bp_lo, bp_hi)
    let mut post_in = Vec::with_capacity(8 + 2 * n);
    post_in.extend_from_slice(&inst.salt_post);
    for i in 0..n {
        let (lo, hi) = encode_b_post_limbs(inst.b_post[i]);
        post_in.push(F::from_u32(lo));
        post_in.push(F::from_u32(hi));
    }
    let com_post = poseidon2_sponge_hash_plain(F::from_u32(DOMAIN_CLR_POST), &post_in);

    let total_init: i128 = inst.b_init.iter().map(|&v| v as i128).sum();
    assert!(total_init >= 0 && total_init < (1i128 << 48));
    let tot_lo = (total_init as u64 & ((1 << 20) - 1)) as u32;
    let tot_hi = ((total_init as u64) >> 20) as u32;

    (com_pre, com_e, com_post, (tot_lo, tot_hi))
}

fn derive_clearing_field_challenges(
    n: usize,
    com_pre: &[F; 8],
    com_e: &[F; 8],
    com_post: &[F; 8],
    tot: (u32, u32),
) -> ([F; 5], Vec<[F; 5]>) {
    let mut seed = Vec::with_capacity(1 + 24 + 2);
    seed.push(F::from_u32(n as u32));
    seed.extend_from_slice(com_pre);
    seed.extend_from_slice(com_e);
    seed.extend_from_slice(com_post);
    seed.push(F::from_u32(tot.0));
    seed.push(F::from_u32(tot.1));
    let root = poseidon2_sponge_hash_plain(F::from_u32(DOMAIN_CLR_FS_FIELD), &seed);
    let need = (1 + n) * 5;
    let mut elems = Vec::with_capacity(need + 8);
    let mut ctr = 0u32;
    while elems.len() < need {
        let mut blk = [F::ZERO; 9];
        blk[..8].copy_from_slice(&root);
        blk[8] = F::from_u32(ctr);
        elems.extend_from_slice(&poseidon2_sponge_hash_plain(
            F::from_u32(DOMAIN_CLR_FS_FIELD ^ 0xFF),
            &blk,
        ));
        ctr += 1;
    }
    let gamma: [F; 5] = elems[0..5].try_into().unwrap();
    let r = (0..n)
        .map(|j| elems[5 + j * 5..10 + j * 5].try_into().unwrap())
        .collect();
    (gamma, r)
}

fn derive_clearing_crt_challenges(
    n: usize,
    com_pre: &[F; 8],
    com_e: &[F; 8],
    com_post: &[F; 8],
    tot: (u32, u32),
) -> Vec<Vec<u32>> {
    let mut seed = Vec::with_capacity(1 + 24 + 2);
    seed.push(F::from_u32(n as u32));
    seed.extend_from_slice(com_pre);
    seed.extend_from_slice(com_e);
    seed.extend_from_slice(com_post);
    seed.push(F::from_u32(tot.0));
    seed.push(F::from_u32(tot.1));
    let root = poseidon2_sponge_hash_plain(F::from_u32(DOMAIN_CLR_FS_CRT), &seed);
    let mut out = Vec::with_capacity(CRT_PRIMES_12.len());
    let mut ctr = 0u32;
    for &p in &CRT_PRIMES_12 {
        let mut row = Vec::with_capacity(n);
        while row.len() < n {
            let mut blk = [F::ZERO; 9];
            blk[..8].copy_from_slice(&root);
            blk[8] = F::from_u32(ctr);
            ctr += 1;
            for v in poseidon2_sponge_hash_plain(F::from_u32(DOMAIN_CLR_FS_CRT ^ 0xFF), &blk) {
                if row.len() < n {
                    row.push(v.as_canonical_u32() % p);
                }
            }
        }
        out.push(row);
    }
    out
}

/// Build the complete batch-clearing R1CS for `direct`, `field`, or `crt` on an identical instance.
pub fn build_batch_clearing_r1cs(
    inst: &BatchClearingInstance,
    mode: ZetaMode,
) -> (R1csShape<F>, R1csWitness<F>, Vec<F>, BatchClearingAccounting) {
    let n = inst.n;
    let mut b = Builder::new_compact();
    let (com_pre_plain, com_e_plain, com_post_plain, (tot_lo_u32, tot_hi_u32)) =
        compute_clearing_commitments(inst);

    // -----------------------------------------------------------------------
    // 1. Shared Input Range Constraints: Q, P in [-32768, 32767] (32 n^2 bits)
    // -----------------------------------------------------------------------
    let c0 = b.constraints;
    let mut all_qp_bits = Vec::with_capacity(32 * n * n);
    let mut q0 = vec![vec![LinExpr::zero(); n]; n];
    let mut q1 = vec![vec![LinExpr::zero(); n]; n];
    let mut p0 = vec![vec![LinExpr::zero(); n]; n];
    let mut p1 = vec![vec![LinExpr::zero(); n]; n];
    let mut q0_u32 = vec![vec![0u32; n]; n];
    let mut q1_u32 = vec![vec![0u32; n]; n];
    let mut p0_u32 = vec![vec![0u32; n]; n];
    let mut p1_u32 = vec![vec![0u32; n]; n];

    for i in 0..n {
        for k in 0..n {
            let uq = (inst.q[i][k] + SIGNED_SHIFT) as u32;
            let lo = uq & 0xFF;
            let hi = uq >> 8;
            q0_u32[i][k] = lo;
            q1_u32[i][k] = hi;
            let mut e_lo = LinExpr::zero();
            let mut e_hi = LinExpr::zero();
            for bit_idx in 0..16 {
                let bit = b.allocate_bit(((uq >> bit_idx) & 1) != 0, true);
                all_qp_bits.push(bit);
                if bit_idx < 8 {
                    let c = f_u32(1 << bit_idx);
                    e_lo.terms.push(bit.term(c).unwrap());
                    if bit.value {
                        e_lo.value += c;
                    }
                } else {
                    let c = f_u32(1 << (bit_idx - 8));
                    e_hi.terms.push(bit.term(c).unwrap());
                    if bit.value {
                        e_hi.value += c;
                    }
                }
            }
            let v_lo = b.materialize(&e_lo);
            let v_hi = b.materialize(&e_hi);
            q0[i][k] = LinExpr::from_var(v_lo);
            q1[i][k] = LinExpr::from_var(v_hi);
        }
    }
    for k in 0..n {
        for j in 0..n {
            let up = (inst.p[k][j] + SIGNED_SHIFT) as u32;
            let lo = up & 0xFF;
            let hi = up >> 8;
            p0_u32[k][j] = lo;
            p1_u32[k][j] = hi;
            let mut e_lo = LinExpr::zero();
            let mut e_hi = LinExpr::zero();
            for bit_idx in 0..16 {
                let bit = b.allocate_bit(((up >> bit_idx) & 1) != 0, true);
                all_qp_bits.push(bit);
                if bit_idx < 8 {
                    let c = f_u32(1 << bit_idx);
                    e_lo.terms.push(bit.term(c).unwrap());
                    if bit.value {
                        e_lo.value += c;
                    }
                } else {
                    let c = f_u32(1 << (bit_idx - 8));
                    e_hi.terms.push(bit.term(c).unwrap());
                    if bit.value {
                        e_hi.value += c;
                    }
                }
            }
            let v_lo = b.materialize(&e_lo);
            let v_hi = b.materialize(&e_hi);
            p0[k][j] = LinExpr::from_var(v_lo);
            p1[k][j] = LinExpr::from_var(v_hi);
        }
    }
    let input_qp_range_cons = b.constraints - c0;

    // -----------------------------------------------------------------------
    // 2. Private Settlement Legs E[i][j] Range-Certified (e_lo: 20b, e_hi: hi_bits)
    //    Also keep 5 zero-wrap CRT chunks (8,8,8,7,7 bits) directly from the exact bits of E!
    // -----------------------------------------------------------------------
    let c_er = b.constraints;
    let e_hi_bits = ((2 * n * 1024) as u32).next_power_of_two().ilog2() as usize + 1; // 15..18 bits
    assert!(e_hi_bits <= 18);
    let mut e_lo_vars = vec![vec![FieldVar { wire: 0, value: F::ZERO }; n]; n];
    let mut e_hi_vars = vec![vec![FieldVar { wire: 0, value: F::ZERO }; n]; n];
    let mut e_lo_u32 = vec![vec![0u32; n]; n];
    let mut e_hi_u32 = vec![vec![0u32; n]; n];
    // Five bit-slices of uE = e_lo + 2^20 * e_hi for CRT mode (0..8, 8..16, 16..24, 24..31, 31..38)
    let mut e_chunks_vars: Vec<Vec<[FieldVar; 5]>> = Vec::with_capacity(n);
    let mut e_chunks_u32: Vec<Vec<[u32; 5]>> = Vec::with_capacity(n);

    for i in 0..n {
        let mut row_cv = Vec::with_capacity(n);
        let mut row_cu = Vec::with_capacity(n);
        for j in 0..n {
            let (elo, ehi) = encode_c_shift_limbs(n, inst.e[i][j]);
            e_lo_u32[i][j] = elo;
            e_hi_u32[i][j] = ehi;
            let lo_v = b.allocate_field(f_u32(elo));
            let hi_v = b.allocate_field(f_u32(ehi));
            let lo_bits = b.constrain_unsigned_bits(vec![(lo_v.wire, F::ONE)], elo, 20);
            let hi_bits = b.constrain_unsigned_bits(vec![(hi_v.wire, F::ONE)], ehi, e_hi_bits);
            e_lo_vars[i][j] = lo_v;
            e_hi_vars[i][j] = hi_v;

            if mode == ZetaMode::Crt {
                // Pack the 38 bits (20 lo + up to 18 hi) into 5 FieldVars: [0..8, 8..16, 16..24, 24..31, 31..38]
                let mut all_e_bits = Vec::with_capacity(38);
                all_e_bits.extend_from_slice(&lo_bits);
                all_e_bits.extend_from_slice(&hi_bits);
                let ranges = [(0, 8), (8, 16), (16, 24), (24, 31), (31, 38)];
                let mut cv = [FieldVar { wire: 0, value: F::ZERO }; 5];
                let mut cu = [0u32; 5];
                for (c_idx, &(s, t)) in ranges.iter().enumerate() {
                    let mut expr = LinExpr::zero();
                    let mut val = 0u32;
                    for pos in s..t.min(all_e_bits.len()) {
                        let bit = all_e_bits[pos];
                        let w = 1u32 << (pos - s);
                        if bit.value {
                            val |= w;
                            expr.value += f_u32(w);
                        }
                        if let Some(term) = bit.term(f_u32(w)) {
                            expr.terms.push(term);
                        }
                    }
                    cv[c_idx] = b.materialize(&expr);
                    cu[c_idx] = val;
                }
                row_cv.push(cv);
                row_cu.push(cu);
            }
        }
        if mode == ZetaMode::Crt {
            e_chunks_vars.push(row_cv);
            e_chunks_u32.push(row_cu);
        }
    }
    let settlement_e_range_cons = b.constraints - c_er;

    // -----------------------------------------------------------------------
    // 3. Balances (B_init signed 36b, Delta_i = sum_j E[i][j], B_post >= 0 Solvency 42b)
    // -----------------------------------------------------------------------
    let c_bal = b.constraints;
    let mut bi_lo_vars = Vec::with_capacity(n);
    let mut bi_hi_vars = Vec::with_capacity(n);
    let mut bp_lo_vars = Vec::with_capacity(n);
    let mut bp_hi_vars = Vec::with_capacity(n);
    let mut d_lo_vars = Vec::with_capacity(n);
    let mut d_hi_vars = Vec::with_capacity(n);
    let mut d_lo_u32 = Vec::with_capacity(n);
    let mut d_hi_u32 = Vec::with_capacity(n);

    let shift_e_hi_per_entry: u64 = (n as u64) * 1024; // n * 2^30 / 2^20
    let shift_total_hi: u64 = BAL_INIT_SHIFT_HI + (n as u64) * shift_e_hi_per_entry;
    let carry_d_bits = n.next_power_of_two().ilog2() as usize; // <= 6 bits at n=64

    for i in 0..n {
        let (bi_lo, bi_hi) = encode_b_init_limbs(inst.b_init[i]);
        let bi_lo_v = b.allocate_field(f_u32(bi_lo));
        let bi_hi_v = b.allocate_field(f_u32(bi_hi));
        b.constrain_unsigned_bits(vec![(bi_lo_v.wire, F::ONE)], bi_lo, 20);
        b.constrain_unsigned_bits(vec![(bi_hi_v.wire, F::ONE)], bi_hi, 20);
        bi_lo_vars.push(bi_lo_v);
        bi_hi_vars.push(bi_hi_v);

        // Delta_i = sum_j uE[i][j] in 20-bit limbs
        let mut sum_lo: u64 = 0;
        let mut sum_hi: u64 = 0;
        let mut lo_eq = Vec::with_capacity(n + 2);
        let mut hi_eq = Vec::with_capacity(n + 2);
        for j in 0..n {
            sum_lo += e_lo_u32[i][j] as u64;
            sum_hi += e_hi_u32[i][j] as u64;
            lo_eq.push((e_lo_vars[i][j].wire, F::ONE));
            hi_eq.push((e_hi_vars[i][j].wire, F::ONE));
        }
        let d_lo = (sum_lo & ((1 << 20) - 1)) as u32;
        let carry_d = (sum_lo >> 20) as u32;
        let d_hi = (sum_hi + carry_d as u64) as u32;
        let d_lo_v = b.allocate_field(f_u32(d_lo));
        let c_d_v = b.allocate_field(f_u32(carry_d));
        let d_hi_v = b.allocate_field(f_u32(d_hi));
        b.constrain_unsigned_bits(vec![(d_lo_v.wire, F::ONE)], d_lo, 20);
        b.constrain_unsigned_bits(vec![(c_d_v.wire, F::ONE)], carry_d, carry_d_bits.max(1));
        lo_eq.push((d_lo_v.wire, -F::ONE));
        lo_eq.push((c_d_v.wire, -f_u32(1 << 20)));
        b.linear_zero(lo_eq);

        hi_eq.push((c_d_v.wire, F::ONE));
        hi_eq.push((d_hi_v.wire, -F::ONE));
        b.linear_zero(hi_eq);

        d_lo_vars.push(d_lo_v);
        d_hi_vars.push(d_hi_v);
        d_lo_u32.push(d_lo);
        d_hi_u32.push(d_hi);

        // Solvency: B_post[i] = B_init[i] + Delta_i in [0, 2^42)
        let (bp_lo, bp_hi) = encode_b_post_limbs(inst.b_post[i]);
        let bp_lo_v = b.allocate_field(f_u32(bp_lo));
        let bp_hi_v = b.allocate_field(f_u32(bp_hi));
        b.constrain_unsigned_bits(vec![(bp_lo_v.wire, F::ONE)], bp_lo, 20);
        b.constrain_unsigned_bits(vec![(bp_hi_v.wire, F::ONE)], bp_hi, 22);
        let c_bp_val = ((bi_lo as u64 + d_lo as u64) >> 20) as u32;
        let c_bp_bit = b.allocate_bit(c_bp_val != 0, true);
        b.linear_zero(vec![
            (bi_lo_v.wire, F::ONE),
            (d_lo_v.wire, F::ONE),
            (bp_lo_v.wire, -F::ONE),
            c_bp_bit.term(-f_u32(1 << 20)).unwrap(),
        ]);
        b.linear_zero(vec![
            (bi_hi_v.wire, F::ONE),
            (d_hi_v.wire, F::ONE),
            c_bp_bit.term(F::ONE).unwrap(),
            (CONST, -f_u32(shift_total_hi as u32)),
            (bp_hi_v.wire, -F::ONE),
        ]);
        bp_lo_vars.push(bp_lo_v);
        bp_hi_vars.push(bp_hi_v);
    }
    let balance_and_solvency_cons = b.constraints - c_bal;

    // -----------------------------------------------------------------------
    // 4. Three Conservation Checks (Fill, Net Delta, Total Collateral)
    // -----------------------------------------------------------------------
    let c_cons = b.constraints;
    // 4a. Per-instrument quantity conservation: sum_i uQ[i][k] = n * 32768
    let q_target = (n as u32) * (SIGNED_SHIFT as u32);
    for k in 0..n {
        let mut eq = Vec::with_capacity(2 * n + 1);
        for i in 0..n {
            eq.push((q0[i][k].terms[0].0, F::ONE));
            eq.push((q1[i][k].terms[0].0, f_u32(256)));
        }
        eq.push((CONST, -f_u32(q_target)));
        b.linear_zero(eq);
    }
    // 4b. Net clearing delta conservation: sum_i uDelta_i = n^2 * S_E
    let sum_d_lo: u64 = d_lo_u32.iter().map(|&v| v as u64).sum();
    let c_d_cons = (sum_d_lo >> 20) as u32;
    let c_d_cons_v = b.allocate_field(f_u32(c_d_cons));
    b.constrain_unsigned_bits(vec![(c_d_cons_v.wire, F::ONE)], c_d_cons, carry_d_bits.max(1));
    let mut eq_dlo = Vec::with_capacity(n + 1);
    for i in 0..n {
        eq_dlo.push((d_lo_vars[i].wire, F::ONE));
    }
    eq_dlo.push((c_d_cons_v.wire, -f_u32(1 << 20)));
    b.linear_zero(eq_dlo);

    let net_shift_hi = (n as u64) * (n as u64) * shift_e_hi_per_entry;
    let mut eq_dhi = Vec::with_capacity(n + 2);
    for i in 0..n {
        eq_dhi.push((d_hi_vars[i].wire, F::ONE));
    }
    eq_dhi.push((c_d_cons_v.wire, F::ONE));
    eq_dhi.push((CONST, -f_u32(net_shift_hi as u32)));
    b.linear_zero(eq_dhi);

    // 4c. Total collateral conservation bound to public TotalInitialBalance = (tot_lo, tot_hi)
    let (tot_lo_col, _) = b.allocate_public(f_u32(tot_lo_u32));
    let (tot_hi_col, _) = b.allocate_public(f_u32(tot_hi_u32));
    let sum_bi_lo: u64 = inst.b_init.iter().map(|&v| encode_b_init_limbs(v).0 as u64).sum();
    let c_bi_tot = (sum_bi_lo >> 20) as u32;
    let c_bi_v = b.allocate_field(f_u32(c_bi_tot));
    b.constrain_unsigned_bits(vec![(c_bi_v.wire, F::ONE)], c_bi_tot, carry_d_bits.max(1));
    let mut eq_bi_lo = Vec::with_capacity(n + 2);
    let mut eq_bi_hi = Vec::with_capacity(n + 3);
    for i in 0..n {
        eq_bi_lo.push((bi_lo_vars[i].wire, F::ONE));
        eq_bi_hi.push((bi_hi_vars[i].wire, F::ONE));
    }
    eq_bi_lo.push((tot_lo_col, -F::ONE));
    eq_bi_lo.push((c_bi_v.wire, -f_u32(1 << 20)));
    b.linear_zero(eq_bi_lo);
    eq_bi_hi.push((c_bi_v.wire, F::ONE));
    eq_bi_hi.push((CONST, -f_u32((n as u64 * BAL_INIT_SHIFT_HI) as u32)));
    eq_bi_hi.push((tot_hi_col, -F::ONE));
    b.linear_zero(eq_bi_hi);

    let sum_bp_lo: u64 = inst.b_post.iter().map(|&v| encode_b_post_limbs(v).0 as u64).sum();
    let c_bp_tot = (sum_bp_lo >> 20) as u32;
    let c_bp_v = b.allocate_field(f_u32(c_bp_tot));
    b.constrain_unsigned_bits(vec![(c_bp_v.wire, F::ONE)], c_bp_tot, carry_d_bits.max(1));
    let mut eq_bp_lo = Vec::with_capacity(n + 2);
    let mut eq_bp_hi = Vec::with_capacity(n + 2);
    for i in 0..n {
        eq_bp_lo.push((bp_lo_vars[i].wire, F::ONE));
        eq_bp_hi.push((bp_hi_vars[i].wire, F::ONE));
    }
    eq_bp_lo.push((tot_lo_col, -F::ONE));
    eq_bp_lo.push((c_bp_v.wire, -f_u32(1 << 20)));
    b.linear_zero(eq_bp_lo);
    eq_bp_hi.push((c_bp_v.wire, F::ONE));
    eq_bp_hi.push((tot_hi_col, -F::ONE));
    b.linear_zero(eq_bp_hi);

    let conservation_cons = b.constraints - c_cons;

    // -----------------------------------------------------------------------
    // 5. Shared Hiding Poseidon2-16 Commitments: Com_pre, Com_E, Com_post
    // -----------------------------------------------------------------------
    let c_com = b.constraints;
    let mut pre_sponge = Vec::new();
    for &sv in &inst.salt_pre {
        pre_sponge.push(LinExpr::from_var(b.allocate_field(sv)));
    }
    for chunk in all_qp_bits.chunks(240) {
        for lane in 0..8 {
            let mut expr = LinExpr::zero();
            for bit in 0..30 {
                let idx = lane * 30 + bit;
                if idx < chunk.len() {
                    let c = f_u32(1u32 << bit);
                    if let Some(t) = chunk[idx].term(c) {
                        expr.terms.push(t);
                    }
                    if chunk[idx].value {
                        expr.value += c;
                    }
                }
            }
            expr.compact();
            pre_sponge.push(expr);
        }
    }
    for i in 0..n {
        pre_sponge.push(LinExpr::from_var(bi_lo_vars[i]));
        pre_sponge.push(LinExpr::from_var(bi_hi_vars[i]));
    }
    let com_pre_out = b.poseidon2_sponge_hash(f_u32(DOMAIN_CLR_PRE), &pre_sponge);
    for k in 0..8 {
        b.bind_public_field(com_pre_out[k].terms.clone(), com_pre_plain[k]);
    }

    let mut e_sponge = Vec::with_capacity(8 + 2 * n * n);
    for &sv in &inst.salt_e {
        e_sponge.push(LinExpr::from_var(b.allocate_field(sv)));
    }
    for i in 0..n {
        for j in 0..n {
            e_sponge.push(LinExpr::from_var(e_lo_vars[i][j]));
            e_sponge.push(LinExpr::from_var(e_hi_vars[i][j]));
        }
    }
    let com_e_out = b.poseidon2_sponge_hash(f_u32(DOMAIN_CLR_E), &e_sponge);
    for k in 0..8 {
        b.bind_public_field(com_e_out[k].terms.clone(), com_e_plain[k]);
    }

    let mut post_sponge = Vec::with_capacity(8 + 2 * n);
    for &sv in &inst.salt_post {
        post_sponge.push(LinExpr::from_var(b.allocate_field(sv)));
    }
    for i in 0..n {
        post_sponge.push(LinExpr::from_var(bp_lo_vars[i]));
        post_sponge.push(LinExpr::from_var(bp_hi_vars[i]));
    }
    let com_post_out = b.poseidon2_sponge_hash(f_u32(DOMAIN_CLR_POST), &post_sponge);
    for k in 0..8 {
        b.bind_public_field(com_post_out[k].terms.clone(), com_post_plain[k]);
    }
    let commitment_linkage_cons = b.constraints - c_com;

    // -----------------------------------------------------------------------
    // 6. Matrix Settlement Relation E = Q * P (`direct` vs `field` vs `crt`)
    // -----------------------------------------------------------------------
    let mut matrix_core_cons = 0usize;
    let mut matrix_linkage_and_carry_cons = 0usize;
    let max_equation_abs_bound: u64;
    let algebraic_soundness_error_desc: String;
    let algebraic_soundness_bits: Option<f64>;

    // Helper: carry-bind (s0, s1, s2) to private (e_lo_vars, e_hi_vars) for `direct` and `field`!
    let emit_carry_to_private_e =
        |b: &mut Builder,
         s0_exprs: &[Vec<LinExpr>],
         s1_exprs: &[Vec<LinExpr>],
         s2_exprs: &[Vec<LinExpr>],
         s0_vals: &[Vec<u32>],
         s1_vals: &[Vec<u32>],
         s2_vals: &[Vec<u32>]| {
            let s0_hi_bits = (n * 255).next_power_of_two().ilog2() as usize;
            let s1_hi_bits = (n * 32 + 2).next_power_of_two().ilog2() as usize;
            let s2_hi_bits = (n * 4096).next_power_of_two().ilog2() as usize;
            let rc_hi_bits = (n * 2048).next_power_of_two().ilog2() as usize;

            let mut rq_lo = Vec::with_capacity(n);
            let mut rq_hi = Vec::with_capacity(n);
            let mut rq_lo_u32 = Vec::with_capacity(n);
            for i in 0..n {
                let mut expr = LinExpr::zero();
                let mut val = 0u32;
                for k in 0..n {
                    expr.add_scaled(&q0[i][k], F::ONE);
                    expr.add_scaled(&q1[i][k], f_u32(256));
                    val += q0_u32[i][k] + 256 * q1_u32[i][k];
                }
                expr.compact();
                let lo = val & 31;
                let hi = val >> 5;
                let lo_v = b.allocate_field(f_u32(lo));
                let hi_v = b.allocate_field(f_u32(hi));
                b.constrain_unsigned_bits(vec![(lo_v.wire, F::ONE)], lo, 5);
                b.constrain_unsigned_bits(vec![(hi_v.wire, F::ONE)], hi, rc_hi_bits);
                let mut eq = expr.terms;
                eq.push((lo_v.wire, -F::ONE));
                eq.push((hi_v.wire, -f_u32(32)));
                b.linear_zero(eq);
                rq_lo.push(lo_v.wire);
                rq_hi.push(hi_v.wire);
                rq_lo_u32.push(lo);
            }
            let mut cp_lo = Vec::with_capacity(n);
            let mut cp_hi = Vec::with_capacity(n);
            let mut cp_lo_u32 = Vec::with_capacity(n);
            for j in 0..n {
                let mut expr = LinExpr::zero();
                let mut val = 0u32;
                for k in 0..n {
                    expr.add_scaled(&p0[k][j], F::ONE);
                    expr.add_scaled(&p1[k][j], f_u32(256));
                    val += p0_u32[k][j] + 256 * p1_u32[k][j];
                }
                expr.compact();
                let lo = val & 31;
                let hi = val >> 5;
                let lo_v = b.allocate_field(f_u32(lo));
                let hi_v = b.allocate_field(f_u32(hi));
                b.constrain_unsigned_bits(vec![(lo_v.wire, F::ONE)], lo, 5);
                b.constrain_unsigned_bits(vec![(hi_v.wire, F::ONE)], hi, rc_hi_bits);
                let mut eq = expr.terms;
                eq.push((lo_v.wire, -F::ONE));
                eq.push((hi_v.wire, -f_u32(32)));
                b.linear_zero(eq);
                cp_lo.push(lo_v.wire);
                cp_hi.push(hi_v.wire);
                cp_lo_u32.push(lo);
            }
            let bias_hi = (2 * n * 1024) as u32;
            for i in 0..n {
                for j in 0..n {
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

                    let lhs_lo: u64 = (s0_lo as u64)
                        + ((s1_lo as u64) << 8)
                        + ((s2_lo4 as u64) << 16)
                        + (3u64 << 20);
                    let rhs_lo_base: u64 = (e_lo_u32[i][j] as u64)
                        + (((rq_lo_u32[i] + cp_lo_u32[j]) as u64) << 15);
                    let carry0 = (lhs_lo.wrapping_sub(rhs_lo_base) >> 20) as u32;
                    let carry0_w = b.allocate_field(f_u32(carry0));
                    b.constrain_unsigned_bits(vec![(carry0_w.wire, F::ONE)], carry0, 3);

                    b.linear_zero(vec![
                        (s0_lo_w.wire, F::ONE),
                        (s1_lo_w.wire, f_u32(1 << 8)),
                        (s2_lo4_w.wire, f_u32(1 << 16)),
                        (CONST, f_u32(3 << 20)),
                        (e_lo_vars[i][j].wire, -F::ONE),
                        (rq_lo[i], -f_u32(1 << 15)),
                        (cp_lo[j], -f_u32(1 << 15)),
                        (carry0_w.wire, -f_u32(1 << 20)),
                    ]);
                    b.linear_zero(vec![
                        (s1_hi_w.wire, F::ONE),
                        (s2_hi_w.wire, F::ONE),
                        (CONST, f_u32(bias_hi - 3)),
                        (carry0_w.wire, F::ONE),
                        (e_hi_vars[i][j].wire, -F::ONE),
                        (rq_hi[i], -F::ONE),
                        (cp_hi[j], -F::ONE),
                    ]);
                }
            }
        };

    match mode {
        ZetaMode::Direct => {
            let c_m = b.constraints;
            let mut s0_exprs = vec![vec![LinExpr::zero(); n]; n];
            let mut s1_exprs = vec![vec![LinExpr::zero(); n]; n];
            let mut s2_exprs = vec![vec![LinExpr::zero(); n]; n];
            let mut s0_vals = vec![vec![0u32; n]; n];
            let mut s1_vals = vec![vec![0u32; n]; n];
            let mut s2_vals = vec![vec![0u32; n]; n];

            let mut q_sum = vec![vec![LinExpr::zero(); n]; n];
            let mut p_sum = vec![vec![LinExpr::zero(); n]; n];
            for i in 0..n {
                for j in 0..n {
                    let mut eq = q0[i][j].clone();
                    eq.add_scaled(&q1[i][j], F::ONE);
                    q_sum[i][j] = LinExpr::from_var(b.materialize(&eq));
                    let mut ep = p0[i][j].clone();
                    ep.add_scaled(&p1[i][j], F::ONE);
                    p_sum[i][j] = LinExpr::from_var(b.materialize(&ep));
                }
            }
            for i in 0..n {
                for j in 0..n {
                    let (mut v0, mut v1, mut v2) = (0u32, 0u32, 0u32);
                    for k in 0..n {
                        let m0 = b.mul_terms(
                            q0[i][k].terms.clone(),
                            q0[i][k].value,
                            p0[k][j].terms.clone(),
                            p0[k][j].value,
                        );
                        let m2 = b.mul_terms(
                            q1[i][k].terms.clone(),
                            q1[i][k].value,
                            p1[k][j].terms.clone(),
                            p1[k][j].value,
                        );
                        let ms = b.mul_terms(
                            q_sum[i][k].terms.clone(),
                            q_sum[i][k].value,
                            p_sum[k][j].terms.clone(),
                            p_sum[k][j].value,
                        );
                        s0_exprs[i][j].terms.push((m0.wire, F::ONE));
                        s0_exprs[i][j].value += m0.value;
                        s2_exprs[i][j].terms.push((m2.wire, F::ONE));
                        s2_exprs[i][j].value += m2.value;
                        s1_exprs[i][j].terms.push((ms.wire, F::ONE));
                        s1_exprs[i][j].terms.push((m0.wire, -F::ONE));
                        s1_exprs[i][j].terms.push((m2.wire, -F::ONE));
                        s1_exprs[i][j].value += ms.value - m0.value - m2.value;
                        v0 += q0_u32[i][k] * p0_u32[k][j];
                        v1 += q0_u32[i][k] * p1_u32[k][j] + q1_u32[i][k] * p0_u32[k][j];
                        v2 += q1_u32[i][k] * p1_u32[k][j];
                    }
                    s0_vals[i][j] = v0;
                    s1_vals[i][j] = v1;
                    s2_vals[i][j] = v2;
                }
            }
            matrix_core_cons = b.constraints - c_m;

            let c_l = b.constraints;
            emit_carry_to_private_e(
                &mut b, &s0_exprs, &s1_exprs, &s2_exprs, &s0_vals, &s1_vals, &s2_vals,
            );
            matrix_linkage_and_carry_cons = b.constraints - c_l;
            max_equation_abs_bound = (n as u64) * 510 * 510 + (6u64 << 20);
            algebraic_soundness_error_desc =
                "0 (exact deterministic integer Karatsuba settlement identity)".to_owned();
            algebraic_soundness_bits = None;
        }

        ZetaMode::Field => {
            let (gamma, r_vec) = derive_clearing_field_challenges(
                n,
                &com_pre_plain,
                &com_e_plain,
                &com_post_plain,
                (tot_lo_u32, tot_hi_u32),
            );
            let gamma2 = ext5_mul_plain(gamma, gamma);

            let mut m0_vals = vec![vec![0u32; n]; n];
            let mut m1_vals = vec![vec![0u32; n]; n];
            let mut m2_vals = vec![vec![0u32; n]; n];
            for i in 0..n {
                for j in 0..n {
                    let (mut v0, mut v1, mut v2) = (0u32, 0u32, 0u32);
                    for k in 0..n {
                        v0 += q0_u32[i][k] * p0_u32[k][j];
                        v1 += q0_u32[i][k] * p1_u32[k][j] + q1_u32[i][k] * p0_u32[k][j];
                        v2 += q1_u32[i][k] * p1_u32[k][j];
                    }
                    m0_vals[i][j] = v0;
                    m1_vals[i][j] = v1;
                    m2_vals[i][j] = v2;
                }
            }

            let c_l = b.constraints;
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
            emit_carry_to_private_e(
                &mut b, &m0_exprs, &m1_exprs, &m2_exprs, &m0_vals, &m1_vals, &m2_vals,
            );
            matrix_linkage_and_carry_cons = b.constraints - c_l;

            let c_m = b.constraints;
            let gamma_pub: [(usize, F); 5] = std::array::from_fn(|c| b.allocate_public(gamma[c]));
            let gamma2_pub: [(usize, F); 5] = std::array::from_fn(|c| b.allocate_public(gamma2[c]));

            let ext5_mul = |b: &mut Builder, x: &[LinExpr; 5], y: &[LinExpr; 5]| -> [LinExpr; 5] {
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
            let g2_chk = ext5_mul(&mut b, &gamma_lin, &gamma_lin);
            for c in 0..5 {
                let mut diff = g2_chk[c].terms.clone();
                diff.push((gamma2_pub[c].0, -F::ONE));
                b.linear_zero(diff);
            }
            let r_lin: Vec<[LinExpr; 5]> = (0..n)
                .map(|j| {
                    std::array::from_fn(|c| {
                        let (col, val) = b.allocate_public(r_vec[j][c]);
                        LinExpr {
                            terms: vec![(col, F::ONE)],
                            value: val,
                        }
                    })
                })
                .collect();

            let mat_vec = |b: &mut Builder,
                           mat: &[Vec<LinExpr>],
                           vec_ext: &[[LinExpr; 5]]|
             -> Vec<[LinExpr; 5]> {
                mat.iter()
                    .map(|row| {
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
                        out
                    })
                    .collect()
            };

            let p0r = mat_vec(&mut b, &p0, &r_lin);
            let p1r = mat_vec(&mut b, &p1, &r_lin);
            let mut v_vec = Vec::with_capacity(n);
            for k in 0..n {
                let gp1 = ext5_mul(&mut b, &gamma_lin, &p1r[k]);
                let sum: [LinExpr; 5] = std::array::from_fn(|c| {
                    let mut e = p0r[k][c].clone();
                    e.add_scaled(&gp1[c], F::ONE);
                    e.compact();
                    LinExpr::from_var(b.materialize(&e))
                });
                v_vec.push(sum);
            }
            let q0v = mat_vec(&mut b, &q0, &v_vec);
            let q1v = mat_vec(&mut b, &q1, &v_vec);
            let m0r = mat_vec(&mut b, &m0_exprs, &r_lin);
            let m1r = mat_vec(&mut b, &m1_exprs, &r_lin);
            let m2r = mat_vec(&mut b, &m2_exprs, &r_lin);

            for i in 0..n {
                let gq1 = ext5_mul(&mut b, &gamma_lin, &q1v[i]);
                let gm1 = ext5_mul(&mut b, &gamma_lin, &m1r[i]);
                let g2m2 = ext5_mul(&mut b, &gamma2_lin, &m2r[i]);
                for c in 0..5 {
                    let mut diff = q0v[i][c].clone();
                    diff.add_scaled(&gq1[c], F::ONE);
                    diff.add_scaled(&m0r[i][c], -F::ONE);
                    diff.add_scaled(&gm1[c], -F::ONE);
                    diff.add_scaled(&g2m2[c], -F::ONE);
                    diff.compact();
                    b.linear_zero(diff.terms);
                }
            }
            matrix_core_cons = b.constraints - c_m;
            max_equation_abs_bound = (n as u64) * 2 * 255 * 255 + (6u64 << 20);
            algebraic_soundness_error_desc =
                "3 / P_KoalaBear^5 (degree-2 gamma batching + F_P^5 Freivalds on private clearing legs)"
                    .to_owned();
            algebraic_soundness_bits = Some(5.0 * (KOALABEAR_P as f64).log2() - 3.0f64.log2());
        }

        ZetaMode::Crt => {
            let challenges = derive_clearing_crt_challenges(
                n,
                &com_pre_plain,
                &com_e_plain,
                &com_post_plain,
                (tot_lo_u32, tot_hi_u32),
            );
            let mut max_bound = 0u64;
            let shift_e_u128 = (n as u128) * (1u128 << 30);
            let chunk_shifts: [u32; 5] = [0, 8, 16, 24, 31];
            let qb_bits = (n * 511).next_power_of_two().ilog2() as usize; // <= 15 at n=64
            let qe_bits = (n * 1024).next_power_of_two().ilog2() as usize; // <= 16 at n=64

            for (s, &p) in CRT_PRIMES_12.iter().enumerate() {
                let p_u64 = p as u64;
                let r_row = &challenges[s];
                let neg_shift_mod_p = (p_u64 - ((SIGNED_SHIFT as u64) % p_u64)) % p_u64;
                let neg_e_shift_mod_p = (p_u64 - ((shift_e_u128 % p_u64 as u128) as u64)) % p_u64;

                let c_m0 = b.constraints;
                let mut r_pub = Vec::with_capacity(n);
                let mut r_hi_pub = Vec::with_capacity(n);
                let mut r_bias_pub = Vec::with_capacity(n);
                let mut r_hi_u32 = Vec::with_capacity(n);
                let mut r_bias_u32 = Vec::with_capacity(n);
                let mut re_pub: Vec<[(usize, F); 5]> = Vec::with_capacity(n);
                let mut re_u32: Vec<[u32; 5]> = Vec::with_capacity(n);
                let mut re_bias_pub = Vec::with_capacity(n);
                let mut re_bias_u32 = Vec::with_capacity(n);

                for k in 0..n {
                    let rk = r_row[k];
                    let rk_hi = ((256u64 * rk as u64) % p_u64) as u32;
                    let rk_bias = ((neg_shift_mod_p * rk as u64) % p_u64) as u32;
                    r_pub.push(b.allocate_public(f_u32(rk)));
                    r_hi_pub.push(b.allocate_public(f_u32(rk_hi)));
                    r_bias_pub.push(b.allocate_public(f_u32(rk_bias)));
                    r_hi_u32.push(rk_hi);
                    r_bias_u32.push(rk_bias);

                    let mut rp = [(0usize, F::ZERO); 5];
                    let mut ru = [0u32; 5];
                    for (ci, &sh) in chunk_shifts.iter().enumerate() {
                        let sc = (((1u64 << sh) % p_u64) * (rk as u64) % p_u64) as u32;
                        rp[ci] = b.allocate_public(f_u32(sc));
                        ru[ci] = sc;
                    }
                    re_pub.push(rp);
                    re_u32.push(ru);
                    let reb = ((neg_e_shift_mod_p * rk as u64) % p_u64) as u32;
                    re_bias_pub.push(b.allocate_public(f_u32(reb)));
                    re_bias_u32.push(reb);
                }

                // P_link: sum_k (p0[j,k]*r[k] + p1[j,k]*r_hi[k] + r_bias[k]) = V[j] + p*QP[j]
                let mut p_sums_terms = Vec::with_capacity(n);
                let mut p_sums_u64 = Vec::with_capacity(n);
                for j in 0..n {
                    let mut sum_expr = LinExpr::zero();
                    let mut sum_val = 0u64;
                    for k in 0..n {
                        let m0 = b.mul_terms(
                            p0[j][k].terms.clone(),
                            p0[j][k].value,
                            vec![(r_pub[k].0, F::ONE)],
                            r_pub[k].1,
                        );
                        let m1 = b.mul_terms(
                            p1[j][k].terms.clone(),
                            p1[j][k].value,
                            vec![(r_hi_pub[k].0, F::ONE)],
                            r_hi_pub[k].1,
                        );
                        sum_expr.terms.push((m0.wire, F::ONE));
                        sum_expr.terms.push((m1.wire, F::ONE));
                        sum_expr.terms.push((r_bias_pub[k].0, F::ONE));
                        sum_expr.value += m0.value + m1.value + r_bias_pub[k].1;
                        sum_val += (p0_u32[j][k] as u64) * (r_row[k] as u64)
                            + (p1_u32[j][k] as u64) * (r_hi_u32[k] as u64)
                            + (r_bias_u32[k] as u64);
                    }
                    sum_expr.compact();
                    p_sums_terms.push(sum_expr);
                    p_sums_u64.push(sum_val);
                }
                matrix_core_cons += b.constraints - c_m0;

                let c_l0 = b.constraints;
                let mut v_vars = Vec::with_capacity(n);
                let mut v_hi_vars = Vec::with_capacity(n);
                let mut v_bias_vars = Vec::with_capacity(n);
                let mut v_u32 = Vec::with_capacity(n);
                let mut v_hi_u32 = Vec::with_capacity(n);
                let mut v_bias_u32 = Vec::with_capacity(n);
                for j in 0..n {
                    let sum_val = p_sums_u64[j];
                    let vj = (sum_val % p_u64) as u32;
                    let qpj = (sum_val / p_u64) as u32;
                    let vj_var = b.allocate_field(f_u32(vj));
                    let qpj_var = b.allocate_field(f_u32(qpj));
                    b.constrain_u8_range(vec![(vj_var.wire, F::ONE)], vj, p - 1, 13);
                    b.constrain_unsigned_bits(vec![(qpj_var.wire, F::ONE)], qpj, qb_bits);
                    let mut eq = p_sums_terms[j].terms.clone();
                    eq.push((vj_var.wire, -F::ONE));
                    eq.push((qpj_var.wire, -f_u32(p)));
                    b.linear_zero(eq);

                    let vh = ((256u64 * vj as u64) % p_u64) as u32;
                    let qvh = ((256u64 * vj as u64) / p_u64) as u32;
                    let vh_var = b.allocate_field(f_u32(vh));
                    let qvh_var = b.allocate_field(f_u32(qvh));
                    b.constrain_u8_range(vec![(vh_var.wire, F::ONE)], vh, p - 1, 13);
                    b.constrain_unsigned_bits(vec![(qvh_var.wire, F::ONE)], qvh, 8);
                    b.linear_zero(vec![
                        (vj_var.wire, f_u32(256)),
                        (vh_var.wire, -F::ONE),
                        (qvh_var.wire, -f_u32(p)),
                    ]);

                    let vb = ((neg_shift_mod_p * vj as u64) % p_u64) as u32;
                    let qvb = ((neg_shift_mod_p * vj as u64) / p_u64) as u32;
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
                matrix_linkage_and_carry_cons += b.constraints - c_l0;

                // Q_link (LHS) and private E_link (RHS) reduced to identical canonical residue T[i] < p!
                let c_m1 = b.constraints;
                let mut q_sums_terms = Vec::with_capacity(n);
                let mut q_sums_u64 = Vec::with_capacity(n);
                let mut e_sums_terms = Vec::with_capacity(n);
                let mut e_sums_u64 = Vec::with_capacity(n);

                for i in 0..n {
                    let mut q_expr = LinExpr::zero();
                    let mut q_val = 0u64;
                    let mut e_expr = LinExpr::zero();
                    let mut e_val = 0u64;
                    for j in 0..n {
                        let m0 = b.mul_terms(
                            q0[i][j].terms.clone(),
                            q0[i][j].value,
                            vec![(v_vars[j].wire, F::ONE)],
                            v_vars[j].value,
                        );
                        let m1 = b.mul_terms(
                            q1[i][j].terms.clone(),
                            q1[i][j].value,
                            vec![(v_hi_vars[j].wire, F::ONE)],
                            v_hi_vars[j].value,
                        );
                        q_expr.terms.push((m0.wire, F::ONE));
                        q_expr.terms.push((m1.wire, F::ONE));
                        q_expr.terms.push((v_bias_vars[j].wire, F::ONE));
                        q_expr.value += m0.value + m1.value + v_bias_vars[j].value;
                        q_val += (q0_u32[i][j] as u64) * (v_u32[j] as u64)
                            + (q1_u32[i][j] as u64) * (v_hi_u32[j] as u64)
                            + (v_bias_u32[j] as u64);

                        for ci in 0..5 {
                            let me = b.mul_terms(
                                vec![(e_chunks_vars[i][j][ci].wire, F::ONE)],
                                e_chunks_vars[i][j][ci].value,
                                vec![(re_pub[j][ci].0, F::ONE)],
                                re_pub[j][ci].1,
                            );
                            e_expr.terms.push((me.wire, F::ONE));
                            e_expr.value += me.value;
                            e_val += (e_chunks_u32[i][j][ci] as u64) * (re_u32[j][ci] as u64);
                        }
                        e_expr.terms.push((re_bias_pub[j].0, F::ONE));
                        e_expr.value += re_bias_pub[j].1;
                        e_val += re_bias_u32[j] as u64;
                    }
                    q_expr.compact();
                    e_expr.compact();
                    q_sums_terms.push(q_expr);
                    q_sums_u64.push(q_val);
                    e_sums_terms.push(e_expr);
                    e_sums_u64.push(e_val);
                }
                matrix_core_cons += b.constraints - c_m1;

                let c_l1 = b.constraints;
                let e_max_eq = (n as u64) * 1020 * (p_u64 - 1) + (p_u64 - 1) + p_u64 * ((1u64 << qe_bits) - 1);
                max_bound = max_bound.max(e_max_eq);
                assert!(e_max_eq < KOALABEAR_HALF_P, "clearing CRT bound {e_max_eq} >= P_KB/2");

                for i in 0..n {
                    let ti = (q_sums_u64[i] % p_u64) as u32;
                    debug_assert_eq!(ti, (e_sums_u64[i] % p_u64) as u32);
                    let qq = (q_sums_u64[i] / p_u64) as u32;
                    let qe = (e_sums_u64[i] / p_u64) as u32;

                    let ti_v = b.allocate_field(f_u32(ti));
                    let qq_v = b.allocate_field(f_u32(qq));
                    let qe_v = b.allocate_field(f_u32(qe));
                    b.constrain_u8_range(vec![(ti_v.wire, F::ONE)], ti, p - 1, 13);
                    b.constrain_unsigned_bits(vec![(qq_v.wire, F::ONE)], qq, qb_bits);
                    b.constrain_unsigned_bits(vec![(qe_v.wire, F::ONE)], qe, qe_bits);

                    let mut eq_q = q_sums_terms[i].terms.clone();
                    eq_q.push((ti_v.wire, -F::ONE));
                    eq_q.push((qq_v.wire, -f_u32(p)));
                    b.linear_zero(eq_q);

                    let mut eq_e = e_sums_terms[i].terms.clone();
                    eq_e.push((ti_v.wire, -F::ONE));
                    eq_e.push((qe_v.wire, -f_u32(p)));
                    b.linear_zero(eq_e);
                }
                matrix_linkage_and_carry_cons += b.constraints - c_l1;
            }

            max_equation_abs_bound = max_bound;
            let min_10_log2: f64 = CRT_PRIMES_12[2..].iter().map(|&p| (p as f64).log2()).sum();
            algebraic_soundness_error_desc =
                "<= prod_{10 smallest} (1/p_s) (exact integer 12-prime CRT on private clearing legs)"
                    .to_owned();
            algebraic_soundness_bits = Some(min_10_log2);
        }
    }

    let (shape, witness, public_inputs, _, poseidon2_permutations) = b.finish();
    let matrix_total = matrix_core_cons + matrix_linkage_and_carry_cons;
    let total_init: i64 = inst.b_init.iter().sum();

    let acc = BatchClearingAccounting {
        mode: mode.as_str().to_owned(),
        dimension: n,
        num_cons: shape.num_cons,
        num_vars: shape.num_vars,
        num_io: shape.num_io,
        nnz_a: shape.a.entries.len(),
        nnz_b: shape.b.entries.len(),
        nnz_c: shape.c.entries.len(),
        padded_cons: shape.num_cons.next_power_of_two(),
        padded_vars: shape.num_vars.max(shape.num_io + 1).next_power_of_two(),
        poseidon2_permutations,
        input_qp_range_cons,
        settlement_e_range_cons,
        balance_and_solvency_cons,
        conservation_cons,
        commitment_linkage_cons,
        matrix_core_cons,
        matrix_linkage_and_carry_cons,
        matrix_benefiting_fraction: matrix_total as f64 / shape.num_cons as f64,
        max_equation_abs_bound,
        koalabear_half_modulus: KOALABEAR_HALF_P,
        zero_wrap_certified: max_equation_abs_bound < KOALABEAR_HALF_P,
        algebraic_soundness_error_desc,
        algebraic_soundness_bits,
        com_pre_hex: hex_digest(&com_pre_plain),
        com_e_hex: hex_digest(&com_e_plain),
        com_post_hex: hex_digest(&com_post_plain),
        total_initial_balance: total_init,
        r1cs_muls: shape.num_cons,
        r1cs_linear_entries: shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len(),
    };
    (shape, witness, public_inputs, acc)
}
