# PQGC-01B V31: joint coefficient synthesis across the selected prefix schedule

## Verified V30 results

Exact head 0f837b1a8541543c653f1914529cbe5e7499b829, run 48251337855, passed both hosted jobs and all 48 matched actual garbling trials. The archive native_v30_garble_receipt.json retains the complete logged trial rows, comparison and GitHub-reported artifact digest (not independently rehashed).

| Eight-slot arm | Ciphertext B | Median ordinary evaluation ns | Peak RSS B |
|---|---:|---:|---:|
| baseline | 750720 | 75951399 | 122781696 |
| anf | 483856 | 135765058 | 140939264 |
| joint | 483856 | 78899799 | 109805568 |

The joint arm reduced V29 ANF's median evaluation time by 41.89% in the matched V30 run, retaining its exact table budget. The joint arm remained 3.88% slower than the independent arm, with 35.55% fewer ciphertext bytes. These are representative interval measurements, not full proof or full verifier measurements.

## Full selected interval network

Preserve the V29 selected intervals, slots and all actual query derivations. For each interval [start,end), compute the full fixed coefficient-vector polynomial for every allowed low-bit pattern of the registered depth d minus start. Each coefficient vector represents the field-linear combination of the nonempty challenge monomials. Transform this table into its Boolean algebraic normal form by a coefficientwise Mobius transform. Verify the inverse at every global pattern.

For a slot in stratum j of depth c, let m=d-c-start and H=j<<m. The local coefficient vector for mask q is the XOR of global coefficient vectors at q|s over all submasks s of H. This is exactly the restriction of the common polynomial to the slot's high query bits. Verify every projected local pattern against the original global table. Factor the nonconstant local vectors over GF(2), reconstruct every vector and check every selector value against the same original table. Compute all required query monomials using a deterministic parent order. No data-dependent choice of schedule or reuse of coincident queries occurs.

The selected local coefficient vectors across slots can be synthesized jointly. Compare two deterministic binary-basis pools: the distinct requested local vectors alone, and their union with the nonzero global coefficients. Sort by scalar support, then original order. Use exact GF(2) elimination and verify all reconstructions. Prune unused basis entries; verify every requested vector again. For each challenge monomial, synthesize the distinct fixed F128 scalar maps jointly with width-eight block subset sharing and unordered-pair XOR memoization. Certify every local 128-bit output mask exactly. Sum the nonzero monomial contributions for each basis vector, then reconstruct each distinct requested coefficient once. Charge all local XORs, basis combination XORs and recombination XORs. Select the lower exact count, rather than selecting by rank or support alone.

| Profile/level | Slots | Requested vectors | Local-only XORs per coordinate | Global-assisted XORs per coordinate | Selected |
|---|---:|---:|---:|---:|---|
| slim-l0 | 112 | 1520 | 3095893 | 2189429 | global-assisted |
| slim-l1 | 32 | 352 | 153177 | 117447 | global-assisted |
| fast-l0 | 240 | 2048 | 7789328 | 5683664 | global-assisted |
| fast-l1 | 112 | 752 | 617276 | 479931 | global-assisted |

All four selected interval networks, 496 slots and 4,864 projected patterns were checked. 15,341,911 exact assertions passed in local JS runs. The table compares two joint synthesis constructions under the same per-monomial width-eight compiler, not actual V29 whole-schedule timings. Each linear count is for one canonical extension-field coordinate; charge twice. The global-assisted basis wins for all four groups.

Use uniform rank ANF selectors for every selected slot, including the slots where V29 used a slightly cheaper mux. Keep the same shared full-product setup count. The extra ANDs are 608 Slim and 1344 Fast; at the measured 16-byte convention, charge 9728 B and 21504 B respectively. The conditional candidate ledgers are 1084904176 B Slim/chain and 1470566000 B Fast/chain. This does not reduce the V29 nonlinear estimate. Unselected prefix factors and slots, inter-interval products, all residual weights/suffixes, and other verifier operations keep their previous accounting. No additional discount based on overlap or actual query values.

## Full selected Slim expansions

Both selected Slim interval groups were fully expanded in local JS with the pinned V20 1443-AND F256 primitive, exact per-monomial XOR networks, both coordinate basis reconstructions and explicit selectors. The resulting physical sequence was evaluated in 16 packed fixture lanes per group. Independent expected results use the subspace polynomial defined as the product over the low-dimensional binary subspace, its normalization and ordinary tower multiplication. All low query bits are retained as explicit inputs. The fixed high query bits derive only from the public registered strata. The four edge challenge families and twelve deterministic arbitrary challenge cases use the same independent arithmetic.

| Group | Inputs | Outputs | AND | XOR | Expanded gates | Table bytes at 16 B/AND |
|---|---:|---:|---:|---:|---:|---:|
| Slim L0 (112 slots) | 1648 | 28672 | 377329 | 5586704 | 5964033 | 6037264 |
| Slim L1 (32 slots) | 672 | 8192 | 83555 | 393872 | 477427 | 1336880 |

All 589824 output-bit comparisons passed. Physical composition receipts contain 541804 and 210544 assertions respectively. The local Slim L1 emitter replay also passed with 16 distinct input fixtures and exact packed byte lengths. Filesystem serialization and native fixture SHA256 comparison are hosted gates. Only the selected Slim interval factors are composed here, not their surrounding prefix factors or full residual output. The Fast results remain linear network certificates and gate counts, without full physical expansion or actual garbling.

## Hosted gate and limitations

Regenerate all four exact linear certificates, both full Slim netlists, and their fixture digest manifests. Pin every artifact with SHA256SUMS. The native Rust harness independently derives the Slim slot layout from the public strata and independently evaluates the subspace/tower field reference. Use the unchanged TRACE05B@795666a6ab0912b876aad3ef35b7f9dc187574dc, GSV@af374b4a5bb5a805ecaea749c61ff446986e8f10, locked dependencies, original indexed input proof and output label verification, ordinary and trace evaluation parity, parser and commitment negative controls, fresh seeds and deterministic regeneration. The independent audit must compare the actual native trial input/output digests to those produced by full JS bit evaluation. Require all 32 trials, 37120 authenticated input paths and 589824 authenticated output bits. Retain no seeds, labels or temporary ciphertext files.

Local synthesis and selected Slim expansion passed. Native compile, actual filesystem replay and actual complete selected Slim garbling are pending hosted execution. The initial exploratory Number/BigInt mismatch and fixture-emitter replacement-anchor mismatch were corrected before the registered tests. No new whole-verifier measurement. Full residual composition, complete verifier synthesis, statement/transcript binding, label acquisition, setup/dispute overhead, malicious security and post-quantum qualification remain outstanding. No proof parameter changes, upstream writes or live funds.
