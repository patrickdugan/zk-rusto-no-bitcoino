# PQGC-01B V7 — Static matrix contraction

## Verified entry gate: measured V6

Exact head 80544a726af263c8a3def09300ede2e7abcab8ac, run 48044154084, native job 147400996275, both jobs and root Rust CI green. V6 compared the original locked TRACE-05B AES-CCR garbler on identical 32 operand pairs per arm, fresh 256-bit seeds, authenticated all 16384 active inputs and 8192 outputs across 64 trials, replayed the registered mutations and deterministic first-instance regeneration. Full receipts from the hosted job log are preserved in native_v6_karatsuba.json and native_v6_subfield.json. compare_garbling.py reaudits them in V7. Artifact ZIP digest in v6_ci_status.json is GitHub-reported, not independently rehashed.

| Primitive | Karatsuba | Subfield |
|---|---:|---:|
| Actual ciphertext bytes | 34992 | 13392 |
| Median garble ns | 659198 | 909494 |
| Median evaluate ns | 495386 | 741361 |
| Median traced evaluate ns | 497173 | 765092 |
| Peak process RSS bytes | 4972544 | 7323648 |

61.728% actual primitive ciphertext reduction with 1.497x ordinary evaluator time on this host. No actual full-verifier size or throughput inferred. No new security qualification.

## V7 target

The V4 butterfly Slim/chain profile discharged the matrix identity using 49469 raw F128 products. Its pinned BLAKE3 block width is 16384 with 11707 useful bits; padding rows are empty and the CSC maps contain fixed supports. Preserve exact same-proof verification, transcript and security parameters. Compare the V4 butterfly baseline with two algebraic rewrites:

- Support-pruned: compute the row tensor only on fixed support. Group identical A column supports and compute alpha-times-marginal once per group. Group columns by (low skip index, A support ID, B support ID), summing high-coordinate eq weights before multiplying. Treat the pinned column separately when beta is supplied; finish with the dot against z_partial.
- Grouped bilinear: construct both support-restricted row and column tensors. Sum column weights within each identical support group, contract each group once, batch the two full matrix bilinear forms by alpha outside the sum and add the beta pin term.

For any fixed support S, grouping columns with identical S is exact by distributivity: sum_c v_c * (sum_{r in S} u_r) = (sum_c v_c)*(sum_{r in S} u_r). All support choices depend only on static CSC shape and pin presence, not challenge values. The tensor tree projects a fixed leaf mask to its parents; if both children are live, high=w*r and low=w+high; if one is live compute its correct factor; if neither is live omit it. The resulting supported weights are exactly the original tensor entries. The two grouped contractions therefore compute the same scalar as the original matrix check for the guarded one-slot case.

Scope guard: one Boolean slot, no element slot, zero slot-prefix bits, no dropped words, no eta, exactly one beta slot, expected point dimensions, concrete CSC implementation. Other shapes execute the original unmodified path; no deferral, trusting prover-reported matrix values or skipping a pin check. The new trait default declines optimization. The experimental flag defaults off; all proof generation uses the original implementation. No claim for optimized multi-slot or dropped-row paths. The CSC support groups use the actual circuit's row index arrays and preserve repeated indices (XOR cancellation); never infer supports from dynamic zero values.

## Validation

JS independent synthetic oracle passed 72 cases / 288 assertions including zero/one coordinates, zero matrices, repeated supports, duplicate rows, alpha=0/1 and optional pin. Its matched dense reference costs 9756 products, support-pruned 3721, grouped bilinear 4277, fixture-specific only. Native microtest repeats 72 matrix cases, two modes against the original CSC fold and exact column tensor, including absent pin cases. Native A/B/C uses identical decoded proof in the three modes for each Fast/Slim x tree/chained arm; hash schedules and returned claims must agree, nonmatrix counts must agree and the optimized path must be exercised exactly once on each honest proof. Wrong domain/cap, changed lincheck vector, trailing bytes must reject. Retain each stage and static group count. Audit all 12 rows, choose lowest measured product count for reporting, retain regressions and allow baseline to win; no adaptive proof policy is introduced. Full timing includes native construction of static grouping plan, which a compiled fixed circuit can precompute; no assertion of native speedup. A subsequent circuit compiler must retain and charge XOR wiring, metadata and all non-free gates. No full verifier garbling, PQ qualification or production readiness.

## Handoff

Local JS passed; native Rust V7 is pending exact-head hosted CI (local Cargo absent and github.com DNS unresolved). No upstream writes or root crate modifications. Workflow replaces redundant V6 garbler replay with the native matrix study and reaudits committed V6 receipts. Next gate after actual result: synthesize the winning matrix contraction, measure XOR wiring and then profile the inner Ligerito opening. Preserve all proof and authentication obligations.
