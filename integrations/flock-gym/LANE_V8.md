# PQGC-01B V8: cached support plans and factored authenticated lane contraction

## V7 native results and receipt failure

The native profiling process at sidecar 42d3cd5e035d81492a58c3b12e9181f603424971 completed with exit 0. Its 72-case matrix microbenchmark passed, and all twelve registered same-proof native arms emitted complete result rows. Root Rust CI and primitive replay passed. The final file-based audit failed because receipts/fast-tree-butterfly.json was absent from its working directory (run 48050445630, native job 147422506178). Preserve this historical red workflow. The exact failure is not evidence of a verifier rejection. The artifact archive itself was not independently downloaded or rehashed.

The twelve native log rows and artifact metadata are preserved in native_v7_receipt.json. Independent JS replay of the compare_matrix.py predicates on these rows passed; native_v7_log_comparison.json records the result. V8 also reruns the original Python audit on reconstructed temporary files and compares the output to the archived JS comparison. This is an archive replay, not a retroactive change to the failed run.

| Matrix check | F128 products | Slim/chain conditional table bytes at 16 B/AND |
|---|---:|---:|
| Butterfly | 49469 | 1942087904 |
| Support-pruned | 38979 | 1801605824 |
| Grouped bilinear | 54862 | 2014310960 |

The actual single-slot BLAKE3 CSC shape has 11707 active rows, 11195 active columns, 11083 A support groups, 11075 B support groups and 11194 non-pin pair groups. Support pruning saves 10490 products (21.21% of matrix stage); grouped bilinear increases that count by 5393. Retire grouped bilinear as a candidate on this shape, retain its code/receipts as negative evidence. The Slim/chain single-run verify timings were 18/192/189 ms respectively, so no native speedup claim is justified. Caching the static support plan is a hypothesis for eliminating repeated support hashing.

## V8 changes

**Receipt path.** Use a required absolute PQGC_RECEIPT_DIR for every native result and proof file. The new audit checks all twelve file rows against the original stdout rows, exact registered arm/shape coverage, absence of duplicate rows and exit status. Hash receipts after the audit, preserving failures. No silently recovering missing current files from logs.

**Static CSC support cache.** Store support-group IDs, representative ranges and the row support mask in a OnceLock owned by the immutable CscCircuit. No proof-dependent values or borrowed references are cached. Const-pin handling remains per call, and the original V7 scope guard (one Boolean CSC slot, no dropped words, no eta, no element slots, zero prefix) remains intact. Charge and report the one-time plan build time separately from warmed verify time. The support-pruned multiplication count must remain exactly 38979; the original baseline must remain 49469. The grouped-bilinear diagnostic remains available for microtests, not the production-like A/B/C.

**Factored inner Ligerito opening.** In induce_enforced_sum, let R[i,j] be an authenticated F128 opened row word, a_i be the F128 row batching weight, and w_j be the F256 lane weight. The baseline computes sum_i a_i * sum_j w_j R[i,j]. Distributivity in the quadratic extension allows computing s_j=sum_i a_i R[i,j] in F128, then sum_j w_j s_j in F256. Missing suffix lanes are zero in the old and new computation. Preserve the exact zipped row count, all authentication, query and challenge ordering, shape checks and other proof obligations.

Let N be the number of consumed row words, Q the number of consumed rows, L the maximum consumed row width. With two base multiplications per F256-by-F128 product, the old contraction body uses 2N+2Q products, the factored body N+2L. Common equality-weight construction is excluded from these formulas. There is no value-dependent pruning. Instrument actual body counts only in sequential diagnostic verification/microtests, never assert on concurrent prover counters. Proof generation uses original arithmetic and both rewrites default off.

Independent JS GF128/F256 test: 100 cases, 300 assertions (parity and both counts), including partial/ragged rows, zero-width rows, zero/one challenges. Across these fixtures old body=5996, factored=3298. This is a synthetic test, not the native workload result. Native microtest separately checks 100 cases against pinned implementation. Full native A/B/C: V4 butterfly, cached support, cached support + lane factor; identical proof bytes per profile/transcript; same claims and same hash schedule; exact matrix/inner-lane delta accounting, unchanged other stages. Require wrong domain/cap, changed lincheck vector, changed authenticated L0 opening word, trailing bytes all reject. Compare all twelve results and record lane widths and raw multiplication ledger. No malformed-proof acceptance or changed soundness parameters permitted.

## Remaining gate

Native V8 compilation/execution pending exact-head hosted CI; local Rust toolchain unavailable. Retain both negative and positive outcomes. Conditional full-verifier table numbers are ledger reweightings using the actual 837-AND primitive measured in V6; neither complete ciphertext size nor rigorous bounds. Actual full verifier synthesis, metadata/XOR work, reciprocal checks, statement binding, label security and PQ qualification are open. Next, if native parity passes, specialize query-derived novel-basis evaluation and the final residual tensor, then measure a compiled fixed matrix contraction with real XOR wiring. No upstream writes, no root crate changes or live funds.
