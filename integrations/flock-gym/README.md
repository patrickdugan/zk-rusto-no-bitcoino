# PQGC-01B — Flock/Ligerito verifier-cost feasibility

Status: MATRIX_V44_LOCAL_PASS; HOSTED_V44_PASS; COMPLETE_VERIFIER_UNMEASURED.
Research only. No change to root crate, bridge acceptance, custody, or Bitcoin settlement.
Base: b1eeb8ccb397d8f50518ea4acbd85ce1badbce56 (main).
WHIR reference: 795666a6ab0912b876aad3ef35b7f9dc187574dc, integrations/bitvm3-nova/whir-bitvm/TRACE05B.md.
Flock source: https://github.com/succinctlabs/flock/tree/d5050a6baaccec3270c0609dd74c9f8d75dd5f24
Separate branch from main because TRACE-05B is closed and diverged from main. No application-specific statement implementation in the sidecar.

## Current result: V44

[MATRIX_V44.md](MATRIX_V44.md) registers the ordinary native matrix equality and connects it to the V43 transcript and zerocheck outputs. The compact program reproduces 31,575 field multiplications. It adds zero external input bits and appends combined acceptance at bit 65,994 while preserving every V43 output.

The connected expansion contains 820,816,745 gates and 26,466,199 ANDs, corresponding to 423,459,184 ciphertext bytes. A native child-circuit schedule reclaims temporary wire labels within one continuous session. The canonical 9,850,065,456-byte expanded netlist is hashed as a stream.

The 21 native matrix packets pass the independent oracle and physical gate audit. Fresh certificates match all forward rows, balanced columns and rank forms to the owning matrices. The four connected physical fixtures produce combined flags `[1,0,0,0]`; both regrinded lincheck mutations fail the matrix equality.

All eight actual local sessions passed. Connected median garbling took 49.292 seconds and ordinary evaluation took 38.517 seconds, with peak RSS of 1,214,889,984 bytes. The standalone and connected arms ran concurrently. Each session authenticated its outputs and passed the recorded lifetime and ciphertext controls.

[Hosted V44 run 48486001473](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48486001473) passed at `a45e1a3a53c62438d121b313f01e2c07474dd26a`. Connected median garbling and evaluation took 38.110 and 31.906 seconds, with peak RSS of 1,224,183,808 bytes. Rust CI passed all 21 tests, formatting, Clippy and the transaction fixture. [native_v44_receipt.json](native_v44_receipt.json) records independently verified archive bytes, all 50 internal file hashes and exact semantic parity.

The full conditional component ledger becomes 1,074,101,168 bytes after adding the equality and acceptance conjunction. Ring-switch and merged/assist endpoint checks remain open; complete-verifier garbling remains unmeasured.

## Prior result: V43

[LINCHECK_V43.md](LINCHECK_V43.md) records the fixed Phi8 lincheck computation connected to V42's proof, transcript and computed zerocheck wires. It derives the AB/C ring claims and exports all 93 scalar inputs needed by the ordinary native matrix check. The new module uses 80 field multiplications, adds 54,000 AND gates and takes zero new external input bits.

The connected circuit has 40,837,988 gates and 5,152,946 AND gates, with 82,447,136 ciphertext bytes per garbling session. Four local sessions passed; median garbling took 3.038 seconds and evaluation 2.455 seconds. Independent physical controls cover 137 standalone cases and four connected cases. Native capture checks the real matrix endpoint and all 36 outgoing ring-intake words.

[Hosted V43 run 48464660854](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48464660854) passed both jobs at `dafc47bacc87c24aacf3ee95b87cf8eb2e603341`. Its median garbling and evaluation times were 2.073 and 1.638 seconds. Rust CI passed 21 tests, formatting, Clippy and the transaction fixture. [native_v43_receipt.json](native_v43_receipt.json) records both independently rehashed artifact ZIPs, all 77 internal checksums and exact hosted/local native parity.

**Output bit zero retains V42's transcript and zerocheck acceptance.** Lincheck emits the pending matrix assertion for a later stage. Repaired round and partial-value mutations can preserve that acceptance bit while changing the outstanding claim, which the controls record explicitly. Ordinary native verification reconstructs the matrix contribution from the actual matrices.

The audited replacement saves 777,600 bytes in the full conditional component ledger, bringing it to 1,074,099,120 bytes. Its matrix charge remains included. The present matrix construction requires at least 776,463,080 gates before further sums, equality and transcript work; the next physical stage needs streaming or segmentation to bound its memory use. Ring-switch and merged/assist endpoint checks also remain open.

## Prior result: V42

[ZEROCHECK_V42.md](ZEROCHECK_V42.md) records the fixed Phi8 zerocheck physically connected to V41's full transcript. The circuit derives its interpolation challenge and round coordinates from shared observations, compares the proof's final C field with C(z), and enforces the final AB product. It has 38,871,941 gates and 5,098,946 AND gates, using 81,583,136 ciphertext bytes per actual garbling session. Four local sessions passed with median garbling 2.859 seconds and evaluation 2.292 seconds.

The captured native proof passes the connected circuit and modular V38/V37 replay. A changed final C preserves all transcript, prior arithmetic and Merkle acceptance while the new equality rejects it. All 52 intermediate scalar diagnostics and 36 returned claim words agree with native execution. Independent controls cover all 128 Phi8 nodes and every variable zero-divisor position. The zero-safe batch inverse retains native `inv(0)=0` and adds no inverse witness.

[Hosted V42 run 48437158788](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48437158788) passed both jobs at `bbf16bfbafe6e69d62369e2960160286981ccada`. Rust CI passed 21 tests, formatting and Clippy. [native_v42_receipt.json](native_v42_receipt.json) archives the results and independently verified artifact hashes.

The next arithmetic boundary is lincheck. Ring-switch, merged/assist endpoints and matrix discharge also remain open. The replacement audit reduces the full conditional component ledger to 1,074,876,720 bytes. Whole-verifier garbling remains unmeasured.

[V41's complete transcript report](FULL_TRANSCRIPT_V41.md), [hosted results](native_v41_receipt.json), [V40's report](MERGED_TRANSCRIPT_V40.md) and [V39's report](INNER_TRANSCRIPT_V39.md) retain prior measurements. V41's hosted workflow and root Rust CI passed at `9c4119fb72cb5a2c29c5ff11dce2a1c97193ef2f`. The sections below record the original primitive study and advancement criteria.

## Original primitive reference

Execute `node integrations/flock-gym/gate_probe.mjs`. The same function ran in a JS isolate before being committed and passed 772 assertions (64 F128/F256 pairs, 128 add/add3 triples, two single-block BLAKE3 KATs). This is a gate-counting semantic reference, not a synthesized netlist or serialized garbling.
- GF128: 2,187 ANDs via full recursive carryless Karatsuba; polynomial reduction is GF(2)-linear.
- GF256: 6,561 ANDs, three base products, Flock's pinned extension u²+u+x^-1=0. Mixed GF256-by-GF128 is a derived 4,374 ANDs.
- BLAKE3: 10,298 ANDs including fused adders and first-round fixed IV lanes, matching upstream encoder source. Tests evaluate empty and abc digest; full generic compression and tree/transcript parity remain open.
- 16 bytes per non-free gate is a hypothetical table-only storage convention, not a PQ security claim. At 32 bytes/gate the same storage target halves the gate budget.
- 100,000,000 bytes at 16 B/gate permits at most 6,250,000 gates: up to 2,857 F128 multiplications OR 952 F256 multiplications OR 606 BLAKE3 compressions in isolation. Real verifier combines all operations. No lower bound is claimed; these are reference circuit costs.

## Original native profiler plan

Use the exact upstream commit. The upstream `verifier_hash_count` bench accepts m:rate pairs (actual parser, despite stale introductory doc); `m=22` means 256 compression blocks. Run the default FsChallenger only. The 1/2 and 1/4 rates select Fast and Slim respectively in the audited setup. Preserve stdout/stderr and exit codes. The bench proves a BLAKE3 R1CS and checks the native verifier return; the workload is not yet a bound SHZ statement. Its hash report assumes SHA256 Merkle accounting and approximates BLAKE3 FS blocks. Audit actual hash kind and count exact transcript compressions, including PoW, before using this report as a circuit cost. `verifier_mul_count` gives useful routine attribution but its workloads differ and low-level/unreduced arithmetic may bypass counters. Do not combine its counts with hash totals as a complete estimate.

Next implement matched instrumentation around full final verification: count GF128 variable/fixed mul, GF256 and mixed mul without double counting, unreduced and batch operations, inversion checks, SHA256/BLAKE3 actual compression invocations, digest equality, authenticated queries, control and selector costs. Check that all deferred claims are discharged; bind relation, public inputs, params, transcript domain, and proof bytes. Reject malformed/capped inputs, substitutions, altered transcript and Merkle path, wrong statement, early exit and trailing bytes. Replay accept/reject fixtures against native verifier and synthesized Boolean verifier. Use fixed worst-case branch shape or charge authenticated branch routing. The cost report must separate direct circuit tables, segmented trace/setup tables, peak disputed segment, label and metadata overhead, statistical repetitions, and on-chain publication.

## Matched advancement gate

The TRACE-05B ~337 TiB single-instance full-trace figure includes per-step authenticated VM overhead. Direct Flock counts cannot establish a PCS speedup against it. Compare direct binary-field WHIR vs direct Flock with same public relation, security assumptions and garbling mode; include the existing WHIR trace as a distinct architecture baseline. Keep 100 MB as aspirational per-instance target and advance to full synthesis only if complete accounted estimate is smaller than matched direct WHIR (target >=2x). If hash budget dominates, measure cap/path sharing and exact transcript specialization first. If field budget dominates, audit FastAffine/SlimAffine and public-coefficient linearization. Do not tune soundness downward to win. Record 128-bit classical work-normalized profiles separately from QROM security; PoW and collision assumptions require quantum analysis.

All flags false: pq_security_qualified, statistical_garbling_qualified, label_acquisition_qualified, formal_implementation_refinement, compact_graph_equivalent_enforcement, production_ready.
Current test status and hosted provenance are recorded in the stage reports linked above.
