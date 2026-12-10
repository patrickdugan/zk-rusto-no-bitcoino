# PQGC-01B V27: lower-path sharing boundary and repaired V26 measurement

## V26 entry results

Exact head 7162a831f7f09561af899ce19de0a1dcdce5fa5e, run 48227897277. Construction passed. Native consistency job 148044093102 passed all 12 matched proof arms, exact V23 replay, real level geometry and all representative/secondary ordered-child checks. Full native rows and the comparison are archived in native_v26_receipt.json. Across all twelve arms there were 2112 matching representatives and 1746 matching secondary pairs, zero conflicts. The successful native ZIP digest is GitHub-reported, not independently rehashed.

The actual garbling job 148045491995 failed before building or running the benchmark because its download step still requested cap-endpoint-netlists-v25. The producer uploaded top-sharing-netlists-v26. Archive the exact error and both artifact metadata records in native_v26_garble_failure.json. V27 fixes the stale name, checks the producer/consumer names agree, retains the same paired garbler and reruns construction and the actual comparison. Do not duplicate the successful native proof job.

## Exact scope of the lower-height occupancy result

The registered schedules have distinct summand depths c descending, q=sum 2^c and C=floor(log2 q). Every registered tree has d>C. The original path length is p=d-C. At a height h below the cap (0<=h<p), there are depth d-h positions in the tree. We ask whether the schedule guarantees any repeated position regardless of sampled low index bits.

Choose depth B=C+1, immediately below the cap. Process the configured summands from largest depth to smallest. A stratum of depth c contains 2^(B-c) depth-B positions. Every preceding summand of depth e>c had exactly 2^(e-c) slots inside this stratum and used at most that many positions. Their total is strictly smaller than 2^(B-c): sum over the distinct e in {c+1,...,C} is at most 2^(C+1-c)-2. Distinct strata of the current summand are disjoint. Thus at least one unused depth-B position is available to the current slot. Assign the smallest available position, then choose its leftmost leaf as the sampled query. The low (d-c) bits of that index form a permissible challenge-word pattern under the original query rule.

All q assigned depth-B positions are distinct. Their descendants are also distinct at every lower height, including leaves. The first summand covers every cap position. Therefore the maximum number of distinct positions at each height below the cap is q, with simultaneous realization at all lower heights, within the allowed index patterns. This is a statement about the configured strata and permissible challenge-bit combinations. It is not a claim that a particular fixed transcript can realize every witness assignment, nor a lower bound on arbitrary Boolean circuits or cryptographic proof systems.

For a fixed per-height node budget supporting every such permissible combination with independent node computations, there is no guaranteed count reduction below the cap. Actual repetition does not justify lowering that budget. Alternative circuits with verified adaptive routing, different relation definitions, or additional cryptographic assumptions require their own accounting and security argument.

## Reproducible tests

lower_sharing_v27.mjs creates and independently checks witness assignments for all six actual schedules, retaining all 643 slot certificates. It checks 502 canonical smaller schedules (43435 slots), spanning every nonempty q<2^d for d=1..8. An independent exhaustive search over depth-B assignments in 22 tiny shapes enumerates 91236 assignments and confirms the same maximum. There are 180869 assertions, including the archived native/hash-ledger reconciliation. Local exact receipt replay passed. All witness values are synthetic allowed low-bit assignments, not recovered native query indices.

## Observed gross reuse ceiling

Use the successful V26 native position counts, not invented hash values. For each level, subtract the already-shared top-parent repetitions from the gross repeated-parent count. Weight remaining leaf repetitions by the exact corresponding V23 specialized leaf count (41071 ANDs for 256 B, 121775 for 736 B) and remaining parent repetitions by 10177 ANDs. Cross-check the full original leaf and parent costs against V23. This calculation generously assumes identical node computations at repeated positions can be reused for free. It omits all routing, consistency, setup and statement-binding costs. No such additional discount is charged.

| Rank256 arm | Repeated leaves | Repeated parents below cap | Gross remaining table opportunity B | Optimistic after all observed reuse B |
|---|---:|---:|---:|---:|
| Fast/tree | 46 | 149 | 82898032 | 1697554944 |
| Fast/chain | 40 | 146 | 77175456 | 1516209696 |
| Slim/tree | 6 | 125 | 29461872 | 1273868000 |
| Slim/chain | 4 | 102 | 19237408 | 1112342528 |

The independent-path conditional Slim/chain estimate with explicit cap/path overhead is 1144594400 B. Native V26 consistency now supports the conditional shared-parent candidate of 1131579936 B; the actual paired fragment measurement is still pending. Even the free-reuse calculation leaves 112342528 B above one decimal GB for the observed Slim/chain proof. This rules out reaching the target solely by eliminating the observed residual repetitions within this accounting model, not all future hash optimizations.

## Decision and hosted gate

Retire further fixed per-height node-count reduction based solely on lower-path overlap as the route to sub-GB storage. Preserve the exact V26 cap-sharing construction and complete its actual matched benchmark. Target larger arithmetic or hash-construction savings next, retaining all original checks and explicitly charging any alternative architecture.

V27 runs the deterministic boundary certificate and the unchanged V26 construction with exact receipt diffs, includes all manifest files in SHA256SUMS, and fixes the garbler's download name. All earlier measurements and failure receipts remain available in their exact historical runs. Native V26 is green; V27 actual garbling and filesystem replay are pending. There is no new whole-verifier measurement, no unqualified security claim, no proof parameter changes, no upstream writes and no live funds. Full verifier composition, statement binding, label acquisition, setup/dispute costs and malicious/PQ qualification remain outstanding.
