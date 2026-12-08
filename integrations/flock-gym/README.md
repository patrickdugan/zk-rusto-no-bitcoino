# PQGC-01B — Flock/Ligerito verifier-cost feasibility

Status: PRIMITIVE_REFERENCE_PASS; NATIVE_PROFILE_PENDING; COMPLETE_VERIFIER_UNMEASURED.
Research only. No change to root crate, bridge acceptance, custody, or Bitcoin settlement.
Base: b1eeb8ccb397d8f50518ea4acbd85ce1badbce56 (main).
WHIR reference: 795666a6ab0912b876aad3ef35b7f9dc187574dc, integrations/bitvm3-nova/whir-bitvm/TRACE05B.md.
Flock source: https://github.com/succinctlabs/flock/tree/d5050a6baaccec3270c0609dd74c9f8d75dd5f24
Separate branch from main because TRACE-05B is closed and diverged from main. No application-specific statement implementation in the sidecar.

## Measured local reference

Execute `node integrations/flock-gym/gate_probe.mjs`. The same function ran in a JS isolate before being committed and passed 772 assertions (64 F128/F256 pairs, 128 add/add3 triples, two single-block BLAKE3 KATs). This is a gate-counting semantic reference, not a synthesized netlist or serialized garbling.
- GF128: 2,187 ANDs via full recursive carryless Karatsuba; polynomial reduction is GF(2)-linear.
- GF256: 6,561 ANDs, three base products, Flock's pinned extension u²+u+x^-1=0. Mixed GF256-by-GF128 is a derived 4,374 ANDs.
- BLAKE3: 10,298 ANDs including fused adders and first-round fixed IV lanes, matching upstream encoder source. Tests evaluate empty and abc digest; full generic compression and tree/transcript parity remain open.
- 16 bytes per non-free gate is a hypothetical table-only storage convention, not a PQ security claim. At 32 bytes/gate the same storage target halves the gate budget.
- 100,000,000 bytes at 16 B/gate permits at most 6,250,000 gates: up to 2,857 F128 multiplications OR 952 F256 multiplications OR 606 BLAKE3 compressions in isolation. Real verifier combines all operations. No lower bound is claimed; these are reference circuit costs.

## Native profiler stage

Use the exact upstream commit. The upstream `verifier_hash_count` bench accepts m:rate pairs (actual parser, despite stale introductory doc); `m=22` means 256 compression blocks. Run the default FsChallenger only. The 1/2 and 1/4 rates select Fast and Slim respectively in the audited setup. Preserve stdout/stderr and exit codes. The bench proves a BLAKE3 R1CS and checks the native verifier return; the workload is not yet a bound SHZ statement. Its hash report assumes SHA256 Merkle accounting and approximates BLAKE3 FS blocks. Audit actual hash kind and count exact transcript compressions, including PoW, before using this report as a circuit cost. `verifier_mul_count` gives useful routine attribution but its workloads differ and low-level/unreduced arithmetic may bypass counters. Do not combine its counts with hash totals as a complete estimate.

Next implement matched instrumentation around full final verification: count GF128 variable/fixed mul, GF256 and mixed mul without double counting, unreduced and batch operations, inversion checks, SHA256/BLAKE3 actual compression invocations, digest equality, authenticated queries, control and selector costs. Check that all deferred claims are discharged; bind relation, public inputs, params, transcript domain, and proof bytes. Reject malformed/capped inputs, substitutions, altered transcript and Merkle path, wrong statement, early exit and trailing bytes. Replay accept/reject fixtures against native verifier and synthesized Boolean verifier. Use fixed worst-case branch shape or charge authenticated branch routing. The cost report must separate direct circuit tables, segmented trace/setup tables, peak disputed segment, label and metadata overhead, statistical repetitions, and on-chain publication.

## Matched advancement gate

The TRACE-05B ~337 TiB single-instance full-trace figure includes per-step authenticated VM overhead. Direct Flock counts cannot establish a PCS speedup against it. Compare direct binary-field WHIR vs direct Flock with same public relation, security assumptions and garbling mode; include the existing WHIR trace as a distinct architecture baseline. Keep 100 MB as aspirational per-instance target and advance to full synthesis only if complete accounted estimate is smaller than matched direct WHIR (target >=2x). If hash budget dominates, measure cap/path sharing and exact transcript specialization first. If field budget dominates, audit FastAffine/SlimAffine and public-coefficient linearization. Do not tune soundness downward to win. Record 128-bit classical work-normalized profiles separately from QROM security; PoW and collision assumptions require quantum analysis.

All flags false: pq_security_qualified, statistical_garbling_qualified, label_acquisition_qualified, formal_implementation_refinement, compact_graph_equivalent_enforcement, production_ready.
Local Rust not executed: container lacks cargo and GitHub DNS resolution. Native hosted CI is a requested experiment, not evidence until the exact-head receipt is green.
