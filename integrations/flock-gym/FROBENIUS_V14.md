# V14: exact Frobenius equality and boundary arithmetic

## Accepted entry gate

V13 exact head 3796889ae071166c0de315b3d4065ae45b8e56c6 passed both hosted jobs and root Rust CI (run 48067541858). All twelve same-proof arms and 144 native tensor cases passed. The complete job-log rows, file/log audit result and artifact metadata are archived in native_v13_receipt.json; the archive digest is GitHub-reported, not independently downloaded and rehashed.

Slim/chain V13: 11801 row-tensor products, 34460 matrix-discharge products, 63086 unclassified noninverse base products, 20 inversions and 35105882 hash AND proxy. Conditional table estimate at 16 B/AND using the measured 837-AND primitive: 1406809664 B. Seven warmed evaluations yielded median 2238 us on that runner. This is a native verifier time, not a garbled evaluator time.

## Exact characteristic-two identity

For arbitrary x and y in the base field,
`x*y + (1+x)*(1+y) = 1+x+y`.
The original twisted endpoint evaluates the left side as a factor in the product for each sampled coordinate, with three base products per factor including the accumulating product. The right side uses field additions and one accumulating product. The guarded verifier-only wrapper preserves all query values, all rho inverse-Frobenius powers, the batching powers, transcript challenges and sumcheck checks. The original prover remains unchanged. The untwisted endpoint uses the same identity. Count both endpoints when invoked.

## Exact boundary factorization

Let E[0..4) be the layer's existing equality weights for the row/index coordinates, G[0..4) be the suffix-state vector, and c,d be the two boundary challenges. The pinned transition table enforces addition carry and the running less-than comparison. State index is carry + 2*comparison.

First compute H[i]=c*E[i], L[i]=E[i]+H[i]. Define

    u=L[0]; v=L[3]+H[2]; w=H[1]
    x=L[2]; y=L[1]+H[0]; z=H[3]
    m0=G[0]+d*(G[0]+G[2])
    m1=G[1]+d*(G[1]+G[3])

The next vector is

    u*m0 + v*G[0] + w*m1
    x*G[0] + y*m1 + z*G[1]
    u*G[2] + v*m0 + w*G[3]
    x*m0 + y*G[3] + z*m1

This is obtained by summing over the boundary's next-bit choice first, followed by the current-bit choice. It uses 4+2+12=18 base products, versus 4+4*4*3=52 for the original layer. Every term is bilinear in E and G and multiaffine in c,d. The 4x4 unit-vector pairs for E,G with c,d in {0,1} exhaust the coefficient checks for this polynomial family. No field-value-dependent pruning in either new formula. The statement weights, final dot products, seed/readout states, statement construction, transcript, and every Merkle and PCS check remain intact.

The independent JS fixture suite passed 272 transition cases and 128 equality-factor cases, 944 assertions in total. The same source was replayed against its committed receipt during the V14 handoff. Native tests use the actual upstream transition table to verify 272 boundary cases and 128 equality-vector cases, and check the 52/18 layer counts. Neither the finite tests nor the native counter comparison is a proof of the entire PCS protocol.

## Registered native gate

All arms use the certified balanced transpose and V13 tensor DP:
- tensor-dp: V13 reference, original equality factors and boundary transitions.
- linear-eq: exact characteristic-two endpoint simplification alone.
- factored-boundary: both reductions.

Keep Fast/Slim and tree/chain fixed to the existing 256-block BLAKE3 proof shapes, reusing identical proof bytes within each shape. Instrument the exact number of endpoint factors, boundary layers and final dot products. Require the observed endpoint body count to equal 3F or F, and the boundary body count to equal 52L or 18L. Require both stage and whole-verifier product reductions to equal 2F + 34L for the combined arm; retain every other stage count, inversion count, source-defined linear-operation count, proof size and hash schedule. Compare all twelve primary rows and 84 warmed repetitions; recheck original claims on every repeat. Timings use sequential arm blocks and are diagnostic.

In addition to the five existing proof rejection controls and four plan controls per shape, mutate a Frobenius dual value and the first anchor round. Both must reject in every arm. Keep the strict exact-file/stdout parity and independently parsed DAG checks. The V14 baseline must replay the archived V13 arithmetic exactly. The audit fails if any counter attribution or rejection condition differs.

For the registered m=22 PCS shape, a planning estimate assumes 128*15=1920 endpoint factors and 2*(15+1)=32 boundary layers (two nonzero unmerged anchor statements, no scalar groups). Under that assumption, combined saving = 4928 base products, assist count 30239 -> 25311, and Slim/chain conditional table proxy 1406809664 -> 1340813888 B (65995776 B saved). This is a conditional prediction, not a native result. Actual statement counts may differ; the registered audit uses measured counts and enforces identical shapes across arms. The previous ledger still contains explicit linear Frobenius work and potential overcharging; no full verifier ciphertext, lower-bound or PQ qualification claim.

## Scope and next decision

This is research instrumentation on pinned upstream d5050a6baaccec3270c0609dd74c9f8d75dd5f24. Original locked dependencies, no upstream edits, no live funds, no changed proof encoding, query counts or security settings. Native V14 compile/run pending at publication; local Cargo remains unavailable. The measured V13 result remains the current storage proxy. After native V14 parity passes, inspect the remaining alpha-scaled matrix products and determine the extent to which common tensor factors and static support identities can be shared. Keep all real verifier obligations. Actual full garbling, label security, statement binding and PQ security analysis are outstanding.
