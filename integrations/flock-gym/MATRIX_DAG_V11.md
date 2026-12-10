# PQGC-01B V11: transpose the structured BLAKE3 expression graph

## Verified V10 measurements

Exact head 23766cac684680e4bf2577fbd512721acacf48c6, run 48060089020, native job 147455645331. All six actual-matrix XOR schedules, 22158 symbolic support groups each, two numeric scatter comparisons and independent serialized-program audit passed. Root Rust CI and prior receipt replay passed. native_v10_receipt.json archives all six job-log rows, the full audit result and GitHub-reported artifact ZIP digest; the ZIP itself was not independently rehashed.

The actual matrices have 44442498 entries. Direct separate support reductions require 44060624 word XORs. The winning width-12 neighbor-delta plan uses 10471560 word XORs (1340359680 bit XORs), 76.23% fewer than direct reductions. The native program file is 51579030 B, SHA256 2631c05c9a681ef0b691797354cbb19a21d3e1fb212f604069a11b8b4a0b5c20. Its two-case evaluation took 140851 us versus 60630 us for direct group reductions in the same run. Lower logical gate count did not improve that implementation's native evaluation time.

## Structured construction

Reconstruct the exact Option-F BLAKE3 R1CS linear expressions at pinned upstream d5050a6baaccec3270c0609dd74c9f8d75dd5f24, using the source's slot layout, four initial IV words, message permutation, lane rotation, 31 auxiliary carries, fused 31-majority/30-ripple layout, and four constant-operand carry exceptions. The auxiliary product slots are independent input coordinates of a linear map, not recalculated nonlinear gates. Every input and output row, the constant pin at 11706 and zero padding are represented. Use pairwise XOR hash-consing, zero aliases, identical-input cancellation, and dead-gate removal. Retain all 16384 input coordinates and both complete 16384-output maps; no support-dependent proof policy.

For a forward linear DAG over GF(2), a node y=a+b receives its adjoint weight u_y by reverse traversal. Add u_y into both operand adjoints. Initialize each output-node adjoint by adding the input row weight for every output alias. Then the input-node adjoints are exactly M^T u. This follows from the invariant that substituting each linear node into the weighted output sum preserves the sum. Run the traversal for both A and B; compare separate compilation and cross-map hash-consing. Prune unreachable reverse gates. Zero output coordinates use a fixed zero alias. Inputs are arbitrary 128-bit field words; each word XOR represents 128 bitwise XOR gates. All choices depend on the source-derived static graph.

## Local reference results

matrix_dag_probe.mjs produces:

| Plan | Word XORs | Bit XORs | Logic depth | Program bytes |
|---|---:|---:|---:|---:|
| Forward A and B | 58810 | 7527680 | 261 | 601592 |
| Separate transposes | 97679 | 12502912 | 1481 | 912544 |
| Shared transposes | 97679 | 12502912 | 1481 | 912544 |

The two reverse schedules tie; select shared deterministically. Compared with V10's measured support plan, the source-derived reverse graph has 99.067% fewer word XORs and 98.23% smaller serialization. The higher logical depth is a genuine limitation of the sequential reverse accumulation. No optimality or parallel throughput claim. Local JS: 27481 assertions, including 36 independent small-DAG cases with 15360 complete basis-pair checks and 24 full-layout adjoint dot identities, all passed. The numeric full-layout comparisons also check separate versus shared transposes. These local tests establish the compiler's algebraic behavior and constructed counts, but the exact mapping to upstream Option-F remains a pending native gate.

## Hosted exact support verification

The standalone benchmark checks the serialized forward and selected transpose against pristine upstream build_matrices() under the original locked dependencies. It constructs bitsets representing each input basis vector and symbolically propagates all XOR gates. Compare all 32768 forward rows against the original raw sparse rows; independently build the actual transpose supports by scattering original indices into column bitsets and compare all 32768 transposed columns. Include every zero padding row, pin and duplicate parity. These comparisons certify every linear coefficient, so agreement extends to arbitrary F128 vectors. Eight numeric cases additionally compare both directions with direct sparse evaluation, including all-zero, all-one and pin-only vectors. Report matrix build, symbolic verification, and paired native transpose time separately. The Python audit independently checks bounded binary format, topology, depth, counts, exact generated receipt and native file/log equality; records SHA256 for both programs.

Binary format: 8-byte PQGCDAG1 magic, four little-endian u64 values (input count, gate count, A outputs, B outputs), gate pairs u32 little-endian with implicit output n+i, then A and B output wire IDs u32, 0xffffffff meaning fixed zero. Programs are generated reproducibly from committed source and stored in CI artifacts; no production secrets. Native compilation and exact actual support gate pending at publication; local Rust execution unavailable.

## Next gate

Once actual support parity passes, integrate the verified transpose into the single-slot matrix contraction, requiring identical returned claims, unchanged proof/hash schedule and all prior rejection controls. Compare its XOR execution and compact program overhead with direct support reductions on identical proof bytes. Test balanced adjoint accumulation as a separate depth optimization. The matrix's nonlinear field products, reciprocal checks, full garbled verifier and PQ security qualification remain outstanding. The V9 Slim/chain conditional ciphertext proxy remains 1467328112 B; V11 only changes linear evaluation and representation costs. No upstream writes, root changes, altered proof parameters or live funds.
