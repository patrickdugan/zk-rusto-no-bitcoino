# PQGC-01B V29: shared residual-prefix products

## Verified V28 entry

Exact head abf6b109225a0f7b4c8bb32158e34fc68de655f0, run 48240213082: all three hosted jobs passed. Native source-site audit verified all twelve matched proof arms and 3,564 native query-column comparisons. The four nonzero restricted affine scalar fragments passed 128 actual garbling trials. The actual ciphertexts were 5,632, 6,144, 2,048 and 9,344 bytes respectively. V28 native/garbling receipts are archived in native_v28_native_receipt.json and native_v28_garble_receipt.json. ZIP digests are GitHub-reported; the archives were not independently downloaded/rehashed.

V28's supported conditional Slim/chain component ledger is 1,090,630,320 B. It includes the V27 top-parent sharing and the source-verified V28 restricted scalar costs. No additional overlap discount.

## V29 shared-challenge factorization

Within one residual level, the fixed challenge coordinates p_k are shared across all query slots. Write the prefix factor as F_k=1+p_k*(1+w_k(q)), where p_k is an F256 coordinate, w_k is the normalized F128 subspace evaluation at the actual derived query, and the configured stratum fixes the high query bits. For an interval I of t prefix factors,

prod_{k in I} F_k = 1 + sum_{nonempty S subset I} P_S * a_S(q),

where P_S=prod_{k in S} p_k and a_S(q)=prod_{k in S}(1+w_k(q)). Precompute each nonsingleton P_S once for the interval, using exactly 2^t-1-t full extension products; singleton coordinates already exist. All coefficients a_S(q) become fixed field constants for any assignment of the relevant variable query bits. Scaling P_S by such a constant uses XOR-only maps on its two F128 coordinates.

For an interval beginning at k=start, the first start low query columns vanish in every factor's subspace map, so the relevant bit count is m=max(0,lo-start), lo=d-c. Restrict the candidate sweep to m<=5. For each configured slot and interval, evaluate the complete coefficient vectors for all 2^m patterns, subtract the base vector, and rank-factor the differences over GF(2). Verify exact reconstruction of every coefficient vector. Möbius-transform the selector truth tables and verify their inverse on every pattern. Compare the 256-bit table multiplexer (256*(2^m-1) ANDs) with rank-dependent coefficient selection (256*rank plus every shared nonlinear query monomial gate). Retain V28 at slots with no local saving. Enumerate every interval partition of the at-most-six fixed factors. Charge the full nonsingleton precomputation per used interval at 1443 ANDs each, separately per residual level. Products between intervals and other residual operations are unchanged. All selection choices depend only on the public schedule, not on actual query values or a particular proof.

The exact registered sweep covers 5,252 candidate blocks and passed 116,122 assertions. Its conditional nonlinear ledger:

| Profile | V28 prefix ANDs | V29 prefix ANDs | Net saved ANDs | Table saving at 16 B/AND | Conditional candidate bytes |
|---|---:|---:|---:|---:|---:|
| Slim | 1656311 | 1297819 | 358492 | 5735872 | 1084894448 |
| Fast | 2718524 | 1247766 | 1470758 | 23532128 | 1470544496 |

Slim L0 selects interval [2,6) for 112 configured slots and charges eleven shared extension products. Slim L1 selects [1,3) for 32 slots and charges one shared extension product. L2 has no prefix factors. The selected Fast L0 interval is [1,6), and Fast L1 is [0,3). See prefix_batch_v29_receipt.json for every partition score and selected slot. This is a construction-based minimum among the registered interval alternatives, not a global optimality claim. The entire workload's fixed linear maps have not yet been synthesized or timed.

## Concrete eight-slot comparison

Take the first eight actual Slim L0 depth-six strata (j=0..7), query low width 5, shared prefix interval [2,6). Inputs are four common F256 challenges (1,024 bits) and five low query bits per slot (40 bits). Outputs are all eight exact 256-bit prefix products (2,048 bits). Compare:

1. Baseline V28: four affine restricted scalar factors per slot, then three full F256 products per slot (24 total).
2. Shared table: eleven nonsingleton challenge products once, eight fixed coefficient-vector evaluations per slot, then a three-bit 256-bit mux tree.
3. Direct Boolean ANF: the same shared challenge products; coefficientwise Möbius transform of the eight table rows, exact fixed linear maps for the resulting coefficients, and gates for the seven nonconstant Boolean monomials, sharing their four nonlinear monomial-generation ANDs per slot. Check inverse reconstruction of every ANF coefficient.

All fixed linear maps use the same deterministic width-8 block-subset compiler with exact symbolic output-mask checks. The 1443-AND extension primitive uses the pinned V20 concrete Bristol construction. The local macro parser executes all compiled linear and explicit binary gates, with the extension products evaluated using exact tower field arithmetic. The expected outputs come from an independent subspace-product definition. The sixteen deterministic fixtures include zero, one, high-coordinate one, all-one and arbitrary challenges, and varying low query bits. Each arm passed 32,768 output-bit comparisons, 98,304 across the three arms. Parsed macro assertions: 372,017, plus 18 fixture setup assertions.

| Arm | Full F256 products | ANDs | XORs | Expanded gates | Conditional table bytes |
|---|---:|---:|---:|---:|---:|
| baseline | 24 | 46920 | 1956258 | 2003178 | 750720 |
| shared | 11 | 30209 | 5301102 | 5331311 | 483344 |
| anf | 11 | 30241 | 2857906 | 2888147 | 483856 |

The ANF alternative saves 16,679 ANDs relative to V28 in this batch (266,864 B), and removes 2,443,196 XORs relative to the shared-table arm, at a premium of 32 ANDs (512 B). The ANF arm still has more XORs than V28 baseline. Treat actual evaluation and garbling time as decision criteria, not just table bytes. Do not substitute the representative ANF cost for the full-workload minimum before a complete schedule-level reweighting.

The first local macro check encountered an overly small provisional operation cap (20,000). The shared table contains 43,211 macro operations. Raised the bounded parser cap to 60,000, retaining exact dimensions and topology checks, and reran successfully. This was a construction tooling limit, not an arithmetic discrepancy.

## Hosted actual gate

Replay the exact V28 restricted and V20 F256 certificates, V29 sweep and three representative macro receipts. At every full-extension call site, independently evaluate the emitted F256 Bristol bit gates on the same fixture lanes and compare against the tower reference. Expand all three macro programs deterministically into the bounded binary PQGCPB01 format with explicit output-wire mapping and sequential gate indices. Audit every expanded gate's topology and exact counts against the registered receipt. Each expanded file and its source manifests enter SHA256SUMS. The Rust parser admits only the three registered dimensions, exact file lengths and gate counts; reject malformed magic, dimensions, truncation, extension, gate topology and opcode.

Garble all three expanded circuits on pinned TRACE05B and GSV with the original lock. Sixteen matched deterministic fixtures per arm (48 total), independently reconstructed in Rust using the subspace product and ordinary tower multiplication. All 1,064 indexed input proofs and 2,048 output labels must authenticate in each trial. Cache the input commitment levels using the V27 method and check four original-generator proof paths per trial. Preserve ordinary/trace evaluation parity, label and index mutation controls, cross-session label rejection, output commitment mutation, seed replay and corrupted/truncated/extended ciphertext checks. Require exact byte counts and matched input/output digests in a separate audit. No temporary ciphertexts, raw labels or seeds retained.

Local macro tests passed; full expanded bit-level replay, actual Rust compilation and garbling remain pending. We retain V28's source-verified 1,090,630,320 B conditional ledger until the new construction is measured. V29's prospective full-workload count is 1,084,894,448 B. Complete residual synthesis, complete Flock verifier composition, all statement/transcript bindings, setup/dispute costs, malicious-garbling and post-quantum qualification remain outstanding. No proof parameter changes or upstream writes; no live funds.
