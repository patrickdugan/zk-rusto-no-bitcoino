# PQGC-01B V25: actual stratified cap geometry and endpoint composition

## Verified V24 entry gate

Exact head fde3d48917a7dcc74241be109162b90acb13f0a7, run 48217221998. All three hosted jobs passed. The native Flock API reference checked 48 fixtures, 132 challenge words, 33 continuation states and 15 PoW rejections. The actual garbling job authenticated 30,768 output bits, accepted all eight honest openings and rejected all forty mutations, including eight invalid-PoW/valid-opening cases and eight valid-PoW/wrong-query cases.

| V24 fragment | Measured ciphertext B | Median evaluation ns | Peak RSS B |
|---|---:|---:|---:|
| bound256 | 1598016 | 27027975 | 153153536 |
| bound736 | 2889280 | 48381638 | 278773760 |

Full logged receipts and comparison are preserved in native_v24_native_receipt.json and native_v24_garble_receipt.json, including GitHub-reported artifact ZIP digests. ZIPs were not independently downloaded/rehashed. Prior CV and root were supplied inputs; the native fixture fixed the prior state. V24 used actual observed leaf lengths with a synthetic depth-four schedule.

## Source-defined real cap schedules

Use the pinned upstream succinctlabs/flock@d5050a6baaccec3270c0609dd74c9f8d75dd5f24. The m22_slim.toml and m22_fast.toml embedded configurations specify per-level query counts and codeword geometry. The exact LevelSchedule source in crates/flock-core/src/pcs/stratified.rs defines the descending binary decomposition into strata and cap depth equal to the top summand's depth. The private queries_from_words and verify_level_opens routines in crates/flock-core/src/pcs/ligerito.rs consume that configured schedule. The actual native opening row widths include split/merged PCS layout, so the following leaf-length assignment uses the V23 histogram and level query counts; V25 instrumentation must confirm every row.

| Profile/level | q | d | C | Summand depths | Leaf B | Siblings per slot |
|---|---:|---:|---:|---|---:|---:|
| Slim L0 | 119 | 11 | 6 | 6,5,4,2,1,0 | 736 | 5 |
| Slim L1 | 60 | 10 | 5 | 5,4,3,2 | 256 | 5 |
| Slim L2 | 41 | 9 | 5 | 5,3,0 | 256 | 4 |
| Fast L0 | 244 | 10 | 7 | 7,6,5,4,2 | 736 | 3 |
| Fast L1 | 119 | 8 | 6 | 6,5,4,2,1,0 | 256 | 2 |
| Fast L2 | 60 | 7 | 5 | 5,4,3,2 | 256 | 2 |

These predict exactly the V23 measured 220/423 leaf calls and 1059/1090 external parent compressions. Every query count, cap, stratum and path length remains unchanged. This construction neither modifies the proof format nor derives the schedule from proof contents.

## Exact endpoint circuit

For a query slot in stratum j of depth c, the index is (j << (d-c)) OR the low (d-c) bits of the sampled F128 word. A path truncates at the cap of depth C, so the cap index is q_index >> (d-C). Its c high bits are fixed, and only C-c lower bits select the cap entry. The first summand therefore has fixed cap indices for every slot. For shallower summands, perform a binary multiplexer tree restricted to its statically known contiguous range, consuming the corresponding bits in little-endian order. Use a XOR ((a XOR b) AND bit) for each selected bit. All cap bits remain dynamic; sharing means reuse of exact wires for differences of the same adjacent cap entries, never assuming any cap value. For every slot, compare the computed path endpoint bit-for-bit against the selected cap entry (255 ANDs to reduce the 256 difference bits). AND all query predicates. No value-dependent skipping, sorting or deduplication.

Each module takes one shared dynamic cap array, then a full 128-bit sampled word and a 256-bit path endpoint per slot. The exported wiring manifest specifies exactly the query bits, path-direction bits, cap-index bits and endpoint wires. The sampled words must be connected to the authentic enclosing transcript and the endpoints to the actual hash-path computations. The module output alone is only a conjunction of endpoint equalities. A path-bit-only mutation intentionally leaves this endpoint-only relation unchanged: the same derived low bits must drive the hash circuit's child ordering. Likewise high word bits outside the configured sampled index do not affect this relation. This is expected scope behavior rather than an acceptance bypass for a complete verifier.

For summand depth c, total selector cost across its 2^c strata is 256*(2^C-2^c) ANDs. Summing those terms gives the actual restricted-selector construction cost. The comparison baseline is hypothetical unrestricted cap selection independently for every slot, 256*q*(2^C-1). This is not a previously measured full verifier or a lower bound. Both shared-difference and uncached-difference restricted circuits have the same AND count; sharing reduces XOR operations. The selected cap-entry equality has exact deterministic semantics. No probabilistic fingerprint is used.

## Local measured construction results

| Profile/level | Cap select AND | Total endpoint AND | XOR | Reused difference XOR |
|---|---:|---:|---:|---:|
| Slim L0 | 67840 | 98303 | 194185 | 32768 |
| Slim L1 | 17408 | 32767 | 72644 | 8192 |
| Slim L2 | 14080 | 24575 | 55511 | 4096 |
| Fast L0 | 101376 | 163839 | 340748 | 49152 |
| Fast L1 | 67840 | 98303 | 194185 | 32768 |
| Fast L2 | 17408 | 32767 | 72644 | 8192 |

All six shapes passed 24 distinct fixtures each and 288 independently parsed evaluations across cached/uncached arms. Fixture families cover zero, all-one and arbitrary words, distinct and repeated cap values, incorrect endpoints and caps, changed dynamic cap bits, path-only and unused bits. A changed cap-index bit may still accept if the selected cap values are identical, which is the exact intended predicate. The local exported Slim L0 netlist has 62080 dynamic inputs, one output, 292488 gates and 98303 ANDs. The emitted netlist, 24 JSON fixtures and 119-slot wiring manifest were independently replayed via in-memory callbacks from committed source; all three payloads present and receipt byte-equivalent. Netlist size 6993914 bytes. The separate actual garbling job will exercise the exact emitted artifact, expected table count 1572848 B.

## Honest ledger correction

The V23 conditional hash/arithmetic proxy did not charge the complete per-opening direction/selection/equality cost. Charge 256 ANDs per dynamic child-ordering level, the exact restricted cap selector, 255 per endpoint equality, and q_total-1 to combine all opening predicates across levels. All parent/leaf hash costs already appear in V23, so do not add them again.

| Profile | Unrestricted selector AND | Restricted selector AND | Direction AND | Equality AND | Acceptance AND | Added bytes at 16 B/AND |
|---|---:|---:|---:|---:|---:|---:|
| Slim | 2720768 | 99328 | 271104 | 56100 | 219 | 6828016 |
| Fast | 10328320 | 186624 | 279040 | 107865 | 422 | 9183216 |

Slim selector count is 96.3493% below that hypothetical unrestricted reference. Shared difference work removes another 45056 word-bit XORs relative to uncached restricted selection (90112 for Fast). V23's conditional deterministic-inverse estimate for Slim/chain was 1137766384 B. Adding the constructed explicit cap/path overhead gives 1144594400 B. This is a more explicit accounting estimate; no reduction from V23 is claimed, no measured entire verifier and no rigorous complete upper bound. Other acceptance, parsing, transcript/commitment binding, protocol geometry, setup/dispute, malicious-security and PQ costs remain open.

## Registered native capture and actual fragment gate

Keep the full V23 arithmetic, hash and mutation checks. Add capture only after successful verify_level_opens during the primary honest synthetic verification. Record the configured schedule, actual query count, cap shape, leaf width and flat path length. Check all derived indices stay in their configured strata. Compute aggregate numbers of distinct leaf positions and distinct parent positions at each path height; do not output indices, cap contents, leaf bytes or siblings. Capture only three levels per proof, disable before warm timings and mutations, and compare all archived V23 non-timing fields exactly. Reconcile every level and sum with the independent registered source-derived schedules and V23 hash totals. Check that all cap nodes are covered (the largest summand does this). The strict native audit requires identical aggregate geometry across the three arithmetic arms verifying the same proof; different proof/transcript workloads may have different repetitions. Report gross repeated compression counts only as a diagnostic. A static circuit cannot omit gates based on sampled query coincidences without additional verified routing and consistency work. No such discount is charged.

Garble the entire Slim L0 endpoint module on the locked TRACE-05B/GSV backend, 24 synthetic cases including 13 accepts and 11 rejects. Independent native byte-oriented reference derives the selected cap directly from the configured schedule. Bound parser admits only the registered dimensions, counts and topology; six malformed cases. Authenticate every input and the output bit, retain cross-session, input/output commitment, deterministic replay and ciphertext mutation tests, compare exact netlist and fixture digests. Record measured ciphertext bytes and native timings, no raw labels or seeds. Separately audit all 119 exported query-wire descriptions. No full Merkle path or complete Flock verifier in this garbling arm.

Both hosted gates are pending at publication. The previous exact-head V24 success is preserved. No modified proof parameters, upstream writes, production keys or live funds. Next decision: use the actual repetition diagnostics and measured endpoint costs to compare fixed-topology authentication strategies, and compose the existing transcript, cap selector and path hash modules with explicit binding before attempting a full-verifier result.
