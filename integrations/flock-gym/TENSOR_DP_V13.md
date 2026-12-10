# V13: Static row-tensor scheduling

## V12 accepted

Exact V12 head db896c07b0af2b990dbae194c7c48e62fe4bb54c passed both hosted jobs and root Rust CI, run 48065586421. All 12 native proof arms, 84 timed verifications, two exact symbolic certifications per shape and 16 plan mutations passed. native_v12_receipt.json archives the exact log rows and comparison; the artifact ZIP digest is GitHub-reported, not independently rehashed.

The balanced transpose uses 88095 word XORs, 11276160 bit XORs, 182 logical depth, and 835872 serialized bytes. Slim/chain warmed median verification was 30023 us for the support-pruned V9 path, 3228 us for the sequential transpose and 3220 us for the balanced transpose. Balanced certification took 185258 us separately. Timings are from sequential blocks of seven repetitions per arm, with instrumentation, on one hosted runner. They are not garbled evaluation timings. The conditional ciphertext proxy remains 1467328112 B.

## V13 identity and static schedule

The existing matrix contraction builds a sparse tensor with seed weights s_i (the 64 skip weights) and row equality factors r_j or 1+r_j for eight high coordinates. Only static live matrix rows need materialized weights. The original LSB-first expansion applies each coordinate to the current active parents, using one variable multiplication for a surviving child or child pair. For the pair, high=w*r and low=w+high. For a low-only child, multiply w by 1+r.

For a mask S of already processed high coordinates, project each live row onto its original low index and the high indices in S. Let p(S) be the number of distinct projected live positions. Expanding an additional coordinate costs exactly p(S) field products. The minimum remaining cost within this expansion family obeys

D(full)=0; D(S)=p(S)+min_{j outside S} D(S union {j}).

An alternate initial shared prefix S builds the entire high-coordinate equality table for that subset once (2^|S|-2 products for nonempty S, since the first coordinate is directly r and 1+r), then multiplies the projected live entries by their corresponding seed weights, costing p(S). Minimize the combined initial and remaining costs over all prefix masks, including an empty prefix with zero initial cost. This is an exact minimum within the stated family of full shared-prefix tables followed by one-coordinate expansions; it is not a lower bound for arbitrary tensor circuits.

All support projections, prefix choices and coordinate orders use only static CSC indices and public dimensions. Original bit positions are maintained. No pruning based on field values. Cache the selected schedules on the owning immutable CSC. Original row-tensor and matrix verification paths remain available. V13 uses the already certified balanced DAG for every arm. The alpha, beta pin, column contraction, PCS opening, hash schedule and all proof checks remain unchanged.

## Independent reference

tensor_dp_probe.mjs passed 144 fixtures, 816 assertions and comparisons with 9960 exhaustively enumerated candidate schedules. It checks dense reference equality, exact product counts and optimality within the family for small dimensions; fixtures include empty/sparse/full support and zero/one challenge values.

For a contiguous active-row prefix of 11707 in the 16384-row BLAKE3 layout, the local cost prediction is:

| Schedule | Row-tensor multiplications |
|---|---:|
| Existing sparse LSB-first | 16320 |
| Shared all high factors | 11961 |
| DP shared prefix | 11801 |

The DP selects prefix mask 248 (bits 3..7), then coordinates 1,2,0 (encoded 306). The actual CSC support pattern must independently reproduce those counts and the full same-proof verification result in CI. The registered audit fails if the prediction does not match. Predicted savings vs V12: 4519 base products, 34460 total matrix products, 60518448 B lower conditional table proxy, 1406809664 B Slim/chain. These are prospective accounting predictions and not native results or a full garbling measurement.

## Native gate

Three registered arms across Fast/Slim and tree/chain: balanced-dag (V12 baseline), shared-all, tensor-dp. Repeat the native microtests on 144 fixtures with all three tensor modes; compare outputs against the original sparse expansion and exact counters. Each full proof arm checks identical claim, hash transcript and all stage counts outside the row tensor, actual certified DAG use, plan mutations, all five proof mutations, exact file/log concordance and seven warmed timings. Report one-time plan construction separately. Archive all twelve rows, including regressions.

The latest measured V12 result is green. V13 native compilation and experiment pending at publication; local JS passed. No upstream writes, root crate changes, proof-format/parameter changes, production funds or PQ qualification. The storage estimate uses the measured 837-AND multiplier at 16 bytes/AND and conditional accounting. Full verifier circuit synthesis, label authentication, reciprocal obligations and post-quantum soundness remain open.

## Next decision

If V13 passes, compare alternative ways of factoring the alpha-scaled matrix contraction and the Frobenius assist stage. The remaining nonlinear products and hash cost, rather than the compact linear maps, are now the principal storage constraint.
