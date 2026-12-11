# RAMZK-04 Separate RamFRI Coding Research Arm: Proximity & Evaluation-Binding Requirements

Date: 2026-12-11.

**Research boundary:** RamFRI remains strictly a separate coding-theory research arm (`replaces_whir: false`). It does NOT participate in proving or verifying the confirmed Bitcoin regtest payment.

## 1. Exact Finite Tester Redesign on `PG(2,3)` `[52, 3, 24]` over `F_257`

RAMZK-02 proved that the uniform single-vertex tester on `PG(2,3)` has exact global soundness constant `alpha = 2/43`, attained by distance-`43/52` words failing a single vertex (`3` or `16`). RAMZK-04 extends that exact finite classification to two richer local testers on the same `[52, 3, 24]` code:

| Local Tester | Tests `M` | Vertices / Test | Edges / Test | `b = 1` Reject Prob | `b >= 2` Ratio Floor | Exact Global `alpha` | 128-bit i.i.d. Queries `t` | Opened Symbols |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Single-vertex baseline (RAMZK-02) | 26 | 1 | 4 | `1/26` | `4/49` | **`2/43`** | **2,263** | `52 / 52` (100%) |
| Edge-pair (`e = (u, v)`) | 52 | 2 | 7 | `4/52 = 1/13` | `7/49 = 1/7` | **`4/43`** | **1,109** | `52 / 52` (100%) |
| Closed-star (`{v} U N(v)`) | 26 | 5 | 16 | `5/26` | `16/49` | **`10/43`** | **416** | `52 / 52` (100%) |

Because every pair of distinct vertices in `PG(2,3)` has closed-neighborhood union size at least `8` (attained by adjacent point-line pairs), any word failing `b >= 2` vertices is rejected by at least `8/26` stars, giving `(8/26)/(49/52) = 16/49 > 10/43`. Hence `alpha_star = 10/43` is globally exact. Although closed-star queries improve `alpha` by `5×` and cut 128-bit query count by `5.44×` (`2,263 -> 416`), each star touches `16` edges so the schedule still opens all `52/52` symbols.

## 2. Folding Structure & Correlated Agreement

- **Non-dyadic family sizes:** `PG(2, q)` for `q ∈ {2, 3, 5, 7}` has edge counts `21, 52, 186, 456` — none is a power of two, and no canonical 2-to-1 self-similar folding tower `PG(2, q) -> PG(2, q')` exists.
- **2-fold linear combinations on `PG(2,3)`:** Sweeping all `257` scalars `alpha ∈ F_257` confirms that `c_0 + alpha * d_v3` stays at exact distance `43/52` for all `256` nonzero `alpha`, and `d_v3 + alpha * d_v16` fails `2` vertices for all `256` nonzero `alpha` (with high exact nearest-codeword distance across all decoded samples).

## 3. Evaluation-Binding Attack, Dual Check, and Reed-Solomon Quotient Control

- **Unbound equivocation attack (executed):** Committing a `PG(2,3)` codeword under Merkle root `R` and checking only local vertex tests allows an adversary to claim two distinct linear evaluations `y != y'` against the same root `R`.
- **PG(2,3) dual-vector projection (executed):** Solving `G * d = q` binds `<d, c> = <q, u> = y` for true codewords and rejects `y + 1`, but only AFTER full proximity to `C` is established (opening all `52/52` symbols on `PG(2,3)`).
- **Reed-Solomon quotient control `RS[16, 4, 13]` over `F_257` (executed):** For out-of-domain point `z = 100`, the quotient `(f(x) - y) / (x - z)` has exact distance **`0`** to `RS[16, 3]` for the true `y = f(z)`, and exact MDS distance **`13/16` (`81.25%`)** for forged `y' = f(z) + 1`. This illustrates the algebraic quotient property that `PG(2,q)` Tanner codes lack.

## 4. Explicit Promotion Gates Before Any PCS Integration

| Gate | Requirement | `PG(2,3)` Status |
|---|---|---|
| `RAMFRI-REQ-1` | Sublinear opened symbols (`o(N)`) at `2^-128` algebraic soundness error | **FAIL** (`52/52` opened) |
| `RAMFRI-REQ-2` | Self-similar `O(log N)`-round folding tower with proved correlated agreement | **FAIL** (non-dyadic `PG(2,q)`) |
| `RAMFRI-REQ-3` | Algebraic / sumcheck out-of-domain evaluation binding with `o(N)` openings | **FAIL** (equivocation without full scan) |
| `RAMFRI-REQ-4` | End-to-end composed error `<= 2^-128` with Fiat-Shamir & ZK hiding | **OPEN** (blocked on REQ-1..REQ-3) |
| `RAMFRI-REQ-5` | BitVM Boolean verifier gate competitiveness (compiled in BitVMArena) | **SEPARATE_BENCHMARK** |

**Decision:** `KEEP_SEPARATE_CODING_RESEARCH_ARM_DO_NOT_REPLACE_WHIR`.
