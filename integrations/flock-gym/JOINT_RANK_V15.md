# V15: joint A/B slice-rank contraction

## Verified V14 entry gate

Exact head 39db6b2188de564c0cf176ba4e55ea1eeaa7a20b, run 48071039501, native job 147493634589. Both hosted jobs and root Rust CI passed. All 12 native arms, 272 boundary cases, 128 equality cases, 84 warmed repetitions and strict file/log audit passed; targeted Frobenius dual/anchor mutations rejected. The archived native_v14_receipt.json retains all native rows and comparison, plus GitHub-reported ZIP digest (not independently rehashed).

Slim/chain V14 confirmed the predicted 4928-product reduction: endpoint factors 5760 -> 1920, boundary products 1664 -> 576, assist raw products 30239 -> 25311. Matrix stage stayed 34460, including 11801 row-tensor products. Remaining unclassified noninverse base products: 58158; inversions: 20; hash AND proxy: 35105882. Conditional ciphertext estimate at 16 B/AND: 1340813888 B. Warm median in V14's instrumented matched run 2587 -> 2394 us. These timings are native, not garbled.

## Matrix pencil factorization

The verified transpose maps the row tensor u to A^T u and B^T u. Write a_i, b_i for these marginals. The existing final contraction is sum_i (alpha*a_i+b_i)*z[i mod 64]*e[i div 64] plus the constant-pin term beta*z[p mod 64]*e[p div 64]. The V14 body charges 11083 A support scalings, 11195 pair/pin contractions, 255 high equality products and 64 final dot products: 22597 base products (to be replayed by V15 native counter). The 11801 row-tensor products and other 62 matrix-stage products are unchanged.

For slice width W=64*2^k, factor the column equality tensor into its k low high-coordinate bits and the remaining 8-k high bits. Pre-scale the 64 z entries by alpha once. Expand the interleaved scaled/unscaled seeds along the k inner coordinates. In each slice h, all A and B column forms lie in a joint GF(2)-linear span. Select independent original column forms d_j by deterministic highest-pivot Gaussian elimination. Every column form f_i has a fixed binary representation sum_j C[i,j]*d_j. If x_i is the corresponding inner tensor coefficient (scaled for A, unscaled for B), the slice sum becomes sum_j d_j(u)*(sum_i C[i,j]*x_i). The inner coefficient maps are XOR-only. Add beta times the unscaled inner weight at the pin in its owning slice, then multiply the entire slice by its outer equality weight and XOR across slices. All tensor positions are in original little-endian order. This preserves the complete original scalar, including pin, rather than deferring a matrix claim.

## Static sweep and selected plans

Reconstruct symbolic column forms from the exact V11 source-derived transpose compiler (whose actual upstream matrix equivalence passed in V11). Sweep k=0..5. The compiler derives ranks with exact GF(2) elimination; count all inner tensor expansions, scaling, outer equality products, active outer contractions and the pin. The original 22597 body cost is the reference. Select k=2 by minimum body count in this tested family; do not claim global optimality.

| Width | Joint basis terms | Predicted body products |
|---:|---:|---:|
| 64 | 20507 | 21001 |
| 128 | 19651 | 20058 |
| 256 | 19156 | 19712 |
| 512 | 18830 | 19844 |
| 1024 | 17959 | 19970 |
| 2048 | 16387 | 20432 |

Retain 64 and 256 plans, as a simpler control and lowest-cost candidate. For each, independently reconstruct all 32768 source column forms from its basis and coefficient masks, including zero and padding columns. All checks passed in local JS. Compare four arbitrary F128 contractions per plan against dense reference, including zero/one challenges, a pin-only row vector, and arbitrary beta. Eight comparisons passed. The 64 plan has 48678 coefficient references / 28171 coefficient word XORs; 256 has 70946 / 51790. Count bit XORs as 128 times word XORs. This excludes common transpose and tensor XOR work; it is a construction count, not garbler runtime. Highest-pivot elimination costs are offline. The plans are fixed by public matrix shape; no field-value-dependent branching.

V15 conditional prediction if native exact count matches: 2885 base products saved, total matrix stage 31575, conditional Slim/chain table proxy 1302177968 B (38635920 B saved). These are prospective numbers, not measured full-verifier ciphertext or bounds. The added coefficient-XOR network trades execution costs for fewer nonlinear gates.

## Native integration and strict gate

Compile both reproducible bounded PQGCRNK1 programs, with width, block count, per-block selected original column IDs and ordered lists of local coefficient references. Independently parse and hash the programs. Native installation reconstructs every column support from the actual owning immutable CSC, using exact 16384-bit masks for all 32768 interleaved A/B forms per plan. Do not rely on a digest or rank number for correctness. Only install after full support equality. The native parser caps file size, width, block counts, coefficient refs and indices, and rejects duplicate basis IDs or unordered/repeated coefficient refs. For each plan and shape, reject bad magic, out-of-range ref, trailing byte and a well-formed deletion of a nonzero basis term. These last cases test the actual semantic support check. The rank certificate establishes equality; independence/minimality of selected basis follows from the separate exact source-derived elimination, not the parser alone.

All three native arms use V14's balanced DAG, row tensor DP, lane and novel-basis optimizations, factored Frobenius assist. Compare V14 factored-boundary baseline, rank64 and rank256 on identical proof bytes per shape. Reuse the original single-slot scope guard; unmatched shapes or absent plans keep the exact original path. Require installed rank plan use in each optimized arm. The old pair-group loop is bypassed only in rank arms, so pair-group execution count becomes zero; preserve all actual support counts. Check direct numeric contractions on four additional row/tensor cases per shape, both plans (32 comparisons) including absent beta. All existing proof and plan mutations retained. Exact counter audit enforces original 22597 body, predicted optimized body counts, unchanged other stages, full claim/hash parity and actual V14 baseline replay, plus all 84 warmed repetitions. The audit reports one-time certification costs separately and retains every timing sample. Native execution and actual storage proxy update remain pending at publication.

## Scope

No altered proof bytes, query/grinding/security parameters, new upstream writes, production funds or post-quantum qualification. The local Rust runtime remains unavailable. Complete verifier synthesis and actual garbling remain open; the latest confirmed proxy is V14's 1.341 GB. The native comparison is useful to decide whether the extra XOR plan is worth the measured nonlinear reduction. Next target: inspect the remaining Frobenius/ring-switch operation ledger and the overall hash cost, then synthesize a larger concrete verifier fragment before making deployment claims.
