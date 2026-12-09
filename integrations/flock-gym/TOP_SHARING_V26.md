# PQGC-01B V26: fixed final-parent sharing

## Entry status and repair

V25 at a9d493e6de167fbf156dda072dc3a681cdc11cc6, run 48219379575: construction passed, native capture failed with a Python syntax error (missing closing parenthesis in instrument_v25.py), and actual endpoint garbling was cancelled after the locked release build and during measurement. The historical job logs and GitHub-reported artifact digests are recorded in native_v25_failure.json and native_v25_garble_cancelled.json. No native overlap counts or actual V25 ciphertext measurements are available. Fix the instrumentation syntax; compile both instrumentation scripts and the audit before the expensive native build.

The pinned TRACE-05B InputCommitmentTree::prove_published_wire uses merkle_prove_from_leaves, which clones and rebuilds every level per call. Authenticating every wire thus repeats linear tree construction for each of N inputs, or quadratic work. The V25 job called this method for all 62,080 inputs. This is a source-confirmed defect in the benchmark's scaling; elapsed time has not been instrumented sufficiently to attribute every second to it.

## Candidate relation

Keep the source-defined Fast/Slim m22 query schedules and all existing path siblings. Derive each index from the configured stratum and the corresponding transcript word, as in V25. The first 2^C slots of a level cover all cap nodes in order, where C is the configured largest stratum depth. For each slot, compute its ordered pair of 256-bit child digests at the final step of its original path. The proposed fixed circuit hashes the first 2^C representative pairs and compares each resulting hash with its corresponding cap entry. For every remaining slot, select the representative pair for the slot's derived cap index, and compare all 512 pair bits directly. The representative table is dynamic and restricted by the configured stratum. There is no runtime-dependent gate skipping, no removal of queries, no change to transcript or proof bytes, and no public revelation of sampled indices beyond the original protocol.

If this candidate accepts, every original final digest equality holds, simply by substitution of identical ordered preimages. The reverse implication is not an unconditional equality of predicates: two distinct ordered pairs can hash to the same cap digest. The included toy collision control explicitly demonstrates this logical distinction. For valid openings against a consistently constructed tree, the ordered-pair equality holds regardless of the lower path positions. A real replacement needs completeness on honestly generated proofs and a stated security argument for the stricter predicate. Native diagnostic checks below do not change the original verifier's acceptance semantics. No formal collision-resistance or malicious-garbling qualification is supplied.

## Circuit construction

The two candidate plans expand the same seven-round non-root BLAKE3 parent template (10,177 ANDs, 58,017 XORs). For q slots and K=2^C cap nodes, independent final-parent hashing costs q hashes and the V25 restricted 256-bit cap selector. The sharing variant costs K hashes, the 512-bit representative-pair selector, K digest equalities, and q-K exact 512-bit pair equalities. Both reduce all q predicates to one acceptance output. Sharing the adjacent-pair difference wires is allowed only when the underlying wire identities are identical. All cost comparisons include selection, comparison and final reduction.

| Profile/level | Independent final-stage ANDs | Shared final-stage ANDs | Saved parent calls | Net ANDs saved |
|---|---:|---:|---:|---:|
| Slim L0 | 1309366 | 831551 | 55 | 477815 |
| Slim L1 | 643387 | 383007 | 28 | 260380 |
| Slim L2 | 441832 | 366623 | 9 | 75209 |
| Fast L0 | 2647027 | 1597567 | 116 | 1049460 |
| Fast L1 | 1309366 | 831551 | 55 | 477815 |
| Fast L2 | 643387 | 383007 | 28 | 260380 |

Slim net saving 813404 ANDs (13014464 B at 16 B/AND); Fast 1787655 ANDs (28602480 B). Local construction checked all 72 distinct fixtures, 144 parsed matched-plan evaluations and 363 distinct parsed parent-template evaluations. The two fixture families use distinct or intentionally repeated representative pairs/cap values; mutations include representative pair, secondary pair, cap, dynamic cap bit, and path bit alone. A path bit alone does not change the isolated final-stage predicate when its supplied ordered pairs are kept fixed; the enclosing circuit must connect the derived path bits to the earlier actual hash operations and ordered pair construction.

The fixture exporter was replayed with in-memory callbacks. Exact registered receipt matched; the Slim L0 baseline and shared macro programs (6519646 and 11627924 text bytes), the parent template (1440565 bytes), and common fixture manifest (278737 bytes) were all emitted. Macro text size is not ciphertext size. Every parent macro expands to its full Boolean circuit for actual measurement.

## Conditional whole-verifier accounting

V25's corrected accounting, conditional on all path and arithmetic construction assumptions, is 1144594400 B for Slim/chain. V26 would reduce this to 1131579936 B if the native proof consistency gate and actual fragment measurement pass, including the stronger predicate and exact routing costs. Until then retain the 1.145 GB conditional estimate. Other repeated positions have no discount. The estimate remains a component ledger, not a complete synthesized or garbled verifier. Complete transcript, proof parser, acceptance and statement binding, authenticated input acquisition, setup/dispute overhead and security qualification are outstanding.

## Registered native consistency check

Repair the V25 capture and append the V26 diagnostic in the exact pinned upstream checkout. Original verification runs unchanged. During its primary honest synthetic verification only, recompute each ordered final-child pair from the actual leaf and earlier siblings using the pinned raw BLAKE3 compression; this deliberately bypasses the historical scalar call counters to preserve comparable operation ledgers. Check the representative-to-cap digest equality and all secondary-to-representative pair equalities. Capture only aggregate counts of matching representatives, matching and conflicting secondary pairs, candidate acceptance, distinct positions and configured geometry. Do not store raw pairs, sampled query values or proof contents. Count the extra diagnostic work separately. All 12 native proof arms must replay the V23 counters and hash histograms exactly, with equal capture across arithmetic arms verifying the same proof. The audit retains and reports candidate conflicts if any; it does not falsely require a positive experimental outcome to emit a result. No discounts based on observed lower-path repetition.

## Registered actual garbling

Use the original TRACE-05B@795666a6ab0912b876aad3ef35b7f9dc187574dc, GSV@af374b4a5bb5a805ecaea749c61ff446986e8f10, and unchanged Cargo.lock. Compare baseline and shared final-stage modules on the same 12 fixtures, 24 total trials. Each arm consumes 92544 dynamic input bits and outputs one acceptance bit. Registered baseline has 8407574 gates, 1309366 ANDs, 119 full parent calls; shared has 4883976 gates, 831551 ANDs, 64 full parent calls. Expected ciphertexts are 20949856 and 13304816 B. Strict macro parser checks exact shapes, fixed parent-call order, gate topology, expanded gate counts and bounds; six malformed fixtures. No expansion discount for macro representation.

Cache the entire tagged SHA256 input commitment tree's levels once per trial, following the exact duplicate-last-odd rule. Check its root against InputCommitmentTree::build; compare four complete cached PublishedInputWireProof values with the original generator at index 0, 1, midpoint and last. Generate and verify every remaining indexed proof through the original PublishedInputWireProof::verify. This changes the path generation work from quadratic to O(N log N), with O(N) cached storage. All label commitments and verification checks remain. Negative controls (wrong bit, label, index, cross-session and output commitment) remain, as do deterministic seed regeneration and corrupted/truncated/extended ciphertext rejection. Record cache-authentication time separately from garbling/evaluation, exact file sizes and digests, timings, peak RSS and progress per trial. Retain no raw seeds, temporary ciphertext or raw labels. This isolated parent-stage benchmark still consumes externally supplied words and pairs; a future composed verifier must wire these to the authenticated transcript, original leaf hash and preceding path stages.

Local construction checks passed, native compilation and actual V26 garbling pending hosted execution. No upstream writes, modified Flock security parameters, live funds or full-verifier security qualification.
