# Neon completion boundaries after V44

The gym starts from the archived V44 matrix result. The next implementation work is the two ring-switch claim checks, the merged and assist endpoints, and the physical composition with the retained inner opening. A complete execution measurement follows those stages. All four stages in `stages.json` are pending at this handoff.

## Source and scope

| Item | Pin or scope |
| --- | --- |
| Baseline archive | [sidecar `97bab2b49563a3455ca7ad919513113b9af82653`][BASE] |
| V44 tested code | [sidecar `a45e1a3a53c62438d121b313f01e2c07474dd26a`][TESTED] |
| Native verifier | [Flock `d5050a6baaccec3270c0609dd74c9f8d75dd5f24`][FLOCK] |
| Source bundle | `sources_v44.zip`, 35 members, 133315 bytes; SHA256 `3f8845d2158ddc8334afaa68b8dea12412ba5446d38cd083efaec7938a4b22da` |
| Public configuration | [public_config_v41.json][CONFIG]: `Slim`, `chain`, one boolean type, zero element types, count 256, `m=22`, `n_log=8`, `k_skip=6`, zero dropped word columns |
| Native ordinary entry | [`verify_ligerito_union_mixed_class`][ENTRY] |
| Inner opening | `MergedInnerOpen::Split`, F256 split ladder |

`LigeritoProfile::affine_fold()` selects `FastAffine` and `SlimAffine`. The fixed `Slim` profile takes the split branch in `verify_batch_merged_core`. Its PCS verifier calls `recursive_verifier_with_basis_succinct`, which uses the F256 running claim and enforced sums carried through V37. [Profile dispatch][PROFILE], [merged inner dispatch][INNER], [split PCS call][PCS-SPLIT], [split verifier][SPLIT].

The registry digest is `fa5c1de6b16dac27f12145d2cac8ccc5d5daa685c9d9cc5afc8681ebc85b6aa6`. The counts encoding is `0001000000000000`, one little-endian u64 with value 256. Preserve the domain `pqgc01b/native-profile/v2` and the `flock-mixed-v1` statement label. `UnionInstance::bind_statement` absorbs the registry digest, counts and commitment cap before deriving challenges. Every serialized commitment PCS parameter is checked against verifier policy in `verify_union_piops`. [Binding][BIND], [parameter check][PARAMS], [entry replay][PIOPS].

This work remains in the optional Flock integration. Arbitrary registries, element classes, wiring/circuit public inputs, AG skip, affine profiles and deferred accumulation each have further source obligations and require their own registered profiles.

## What V44 supplies

V44 discharges the ordinary matrix assertion using the V43 packet and adds its result to the inherited acceptance. Its connected input is 165952 bits, or 20744 bytes. The output has 66123 bits. Bit 0 retains the V43 acceptance meaning; bit 65994 is the V44 combined acceptance that the next stage must consume. [V44 ledger][LEDGER], [native replay][REPLAY44].

The archived connected implementation has 820816745 logical gates, 26466199 ANDs and 423459184 conditional ciphertext bytes. Its canonical flat representation has 9850065456 bytes, with SHA256 `ff14b66736a474dd32c893af95383d798930bc375ceb0214d4b56fa100041007`. V44's measured run covers this connected component. The historical conditional full component ledger is 1074101168 bytes. Measurement of the complete verifier remains open. [V44 hosted receipt][HOSTED44], [ledger][LEDGER].

All offsets below use zero-based indexing. Output ranges are half-open bit ranges; source ranges use bytes. F128 words use 16-byte little-endian polynomial-basis encodings. Generate the binding manifest from `schedule43()` and its nested transcript schedule, then assert these registered positions. [V43 connector][CONNECT43], [V43 field layout][LIN43], [merged schedule][SCHEDULE40].

### Retained output wires

| Meaning | Start bit | Bit count | Consumer |
| --- | ---: | ---: | --- |
| Inherited V43 acceptance | 0 | 1 | Diagnostic; V44 acceptance is below |
| Rotated merged point `rho` | 1 | 1920 | Inner opening and assist, 15 F128 coordinates |
| Inner target `gamma * q_eval` | 17093 | 128 | Existing split inner arithmetic |
| Ring challenges `ring_r_0` | 17477 | 896 | First equality tensor, seven coordinates |
| Ring challenges `ring_r_1` | 18373 | 896 | Second equality tensor |
| `merged_gamma` | 19269 | 256 | Two ring-claim batching coefficients |
| `merged_r_0` through `merged_r_14` | 19525 | 1920 | Merged round updates, original order |
| Fork seeds | 21445 | 256 | Existing child transcript |
| `assist_gamma` | 21701 | 128 | Multipoint batching |
| `assist_r_0` through `assist_r_14` | 21829 | 1920 | Multipoint endpoint point |
| `anchor_r_0` through `anchor_r_31` | 23749 | 4096 | Frobenius anchor point |
| Child closing words | 27845 | 256 | Existing late transcript join |
| Zerocheck claim | 40521 | 4608 | Existing 36-word V42 claim |
| V43 lincheck result | 45129 | 20864 | 163 words, including claims and matrix packet |
| AB address claim | 49481 | 2304 | First ring-switch claim, 18 words |
| C address claim | 51785 | 2304 | Second ring-switch claim, 18 words |
| Matrix packet | 54089 | 11904 | Existing 93-word matrix input |
| Matrix equality | 65993 | 1 | Existing ordinary matrix predicate |
| V44 combined acceptance | 65994 | 1 | `V43 acceptance AND matrix equality` |
| Matrix RHS | 65995 | 128 | Existing diagnostic output |

Each 18-word address claim is `[skip, x_outer[0..16], value]`. The ring-switch weight uses word 0 and word 1. Word 17 supplies the value to compare. The assist splits `x_outer[1..]` into eight row coordinates and seven column coordinates. For AB, V43 constructs `[lc_skip, rr[0], xOuter[0..8], rr[1..8], w]`; `rr` is the reversed lincheck challenge vector. Preserve this order. [Claim construction][LIN43], [native caller][ENTRY], [native split][MERGED].

The matrix packet is `[alpha, beta, skip, row[8], reversed_col[8], partial[64], pin_point[8], pin_eval, target]`. Native matrix checking reads words 0 through 82 and word 92. Words 83 through 91 retain their established invariance. A new stage must preserve the V44 packet and acceptance semantics. [V44 native replay][REPLAY44].

### Existing proof sources for the new arithmetic

| Source | Byte offset | Bytes | Layout |
| --- | ---: | ---: | --- |
| `ring_values_0` | 4104 | 2048 | 128 F128 words |
| `nonce_ring_r_0` | 6152 | 8 | First ring PoW nonce |
| `ring_values_1` | 6160 | 2048 | 128 F128 words |
| `nonce_ring_r_1` | 8208 | 8 | Second ring PoW nonce |
| `nonce_merged_gamma` | 8216 | 8 | Two-coefficient batch nonce |
| Merged round 0 | 8224 | 40 | `one[16], inf[16], nonce[8]`; 15 consecutive rounds |
| `dual_0` through `dual_255` | 8824 | 4096 | Two consecutive 128-word claim batches |
| `nonce_assist_gamma` | 12920 | 8 | Multipoint batching nonce |
| Assist round 0 | 12928 | 40 | Same round layout; 15 consecutive rounds |
| `anchor_v` | 13528 | 16 | Anchor's claimed value |
| Anchor round 0 | 13544 | 40 | Same round layout; 32 consecutive rounds |
| `q_eval` | 14824 | 16 | Shared merged endpoint and inner opening value |
| `cap0` | 14840 | 2048 | 64 hashes; also the initial public commitment cap |
| `cap1` | 17360 | 1024 | 32 hashes |
| `cap2` | 18904 | 1024 | 32 hashes |

The whole transcript already checks 109 PoW events and derives these challenges from the constant IV. Ring and merged/assist arithmetic can therefore add zero external input bits. The late join keeps the child closing words in the pending scalar run. Preserve that state and the observed source order. [Full transcript][SCHEDULE41], [merged schedule][SCHEDULE40], [V44 replay][REPLAY44].

## Stage 1: `ring_switch`

Implement the two calls to `verify_succinct_with_grinding` that the merged verifier makes in AB/C order. The fixed profile has seven packing bits and a six-bit Phi8 skip. For each claim, derive the 64 skip weights and form

```text
weights[i] = skip_weights[i & 63] * (i < 64 ? 1 + x_outer[0] : x_outer[0]).
```

Enforce `sum(weights[i] * s_hat_v[i]) == claim.value`. Then transpose the 128-by-128 bit matrix of `s_hat_v`, build `eq(r_dprime)` from the seven retained ring challenges, and derive `sumcheck_claim = sum(s_hat_u[i] * eq_r_dprime[i])`. The transpose is a physical bit permutation. The native implementation iterates polynomial-basis bits explicitly. [Weight builder][WEIGHTS], [inner product and transpose][TRANSPOSE], [succinct verifier][RING].

The native verifier observes the ring values and uses three-bit grinding before sampling each seven-word vector. V40/V41 already implements that transcript work. Expose each equality separately in the stage diagnostic output, then form the `ring_switch` predicate and conjoin it with V44 bit 65994. Export the two sumcheck claims and both equality tensors as derived wires for stage 2.

Capture native honest proof values at the pinned function. Compare every derived word with an independent field implementation and the physical circuit. Include a mutated ring value with later PoW repaired; V44 acceptance and transcript acceptance must stay true while the ring equality rejects. An inherited V44 failure must remain rejected. Basis transpose cases, Phi8 nodes, generic skip points and high field bits cover the arithmetic conventions. The stage receipt registers all input aliases and reports zero added external witness bits.

## Stage 2: `merged_assist`

The outer intake has two ring-switched claims and zero packed-direct claims. `dense_log = 22 - 7 = 15`. The native source performs the following work in `verify_batch_merged_core` and its jagged helpers. [Merged core][MERGED], [multipoint core][MULTIPOINT], [anchor core][ANCHOR].

| Obligation | Native relation and fixed count |
| --- | --- |
| Batched target | Sum the two `merged_gamma[i] * ring_sumcheck_claim[i]` terms |
| Merged replay | 15 calls to `fold_round_claim` on existing messages and challenges |
| Point order | Full-height transport rotates the 15 sampled coordinates left by six |
| Ring map coefficients | Scale each 128-entry ring equality tensor by its batching coefficient, then call `build_fold_byte_table` and `linearized_coefficients` |
| Multipoint target | Sum `assist_gamma^(128*i+j) * dual[128*i+j]` over two claims and 128 words each |
| Multipoint replay | 15 native quadratic round updates |
| Twisted factor | Derive 128 inverse-Frobenius versions of `rho` and evaluate `twisted_eq_at` at the multipoint point |
| Anchor coefficients | Claim `i` has coefficient 0 equal to `assist_gamma^(128*i) * g_at`; its other coefficients are zero |
| Anchor replay | Start at `anchor_v` and apply 32 round updates |
| Anchor endpoint | Native blocked column equalities and four-state boundary DP produce `expect`; enforce `claim == expect` |
| Multipoint endpoint | Enforce multipoint running claim equals the verified anchor value |
| Recombination | `v = sum(coeff[i][j] * dual[i][j]^(2^j))` |
| Merged endpoint | Enforce `running == q_eval * v` |

For a quadratic message, the source computes `g0 = claim + g_one` and evaluates `g0 + (g_one + g0 + g_inf)*r + g_inf*r*r`. All arithmetic is in characteristic two. Use the native polynomial basis and exact Frobenius maps. `twisted_eq_at` uses the first 128 gamma powers inside its factor; the anchor's claim coefficient carries the additional `gamma^(128*i)` factor. [Quadratic rule][FOLD], [twisted factor][TWISTED], [anchor construction][MULTIPOINT].

`JaggedParams::from_heights` derives the public compaction geometry from union counts. The claim row/column split and zeroed-column mask come from the same union. In this fixed profile the C mask is empty, because no word columns are dropped. Keep the derivation and assert the registered constants. Native `frobenius_statements` drops zero coefficients and merges equal row points. The anchor has at most two nonzero coefficient specifications before merging; 256 dual values does not imply 256 anchor statements. An optimization needs to cover zero coefficients and coinciding points. [Height derivation][HEIGHTS], [mask derivation][ZEROED], [statement construction][STATEMENTS].

The assist runs in the `flock-par-assist-v1` child; the inner opening runs on the parent before the late merge. Arithmetic adds no transcript events. Share the same `q_eval` input with the merged endpoint, V39 observation and inner target. Separate native predicate traces must demonstrate rejection at the merged, multipoint and anchor equalities. Regrind later PoW when testing those endpoints, and record each predicate result so an earlier rejection cannot stand in for the intended check.

## Stage 3: `full_composition`

Bring the accepted ring and merged/assist circuit into the same execution as V44 and the older opening components. V37 covers the split/F256 residual and running/final claim arithmetic together with the enforced sums. Its opening geometry is 119 rows by 46 words, 60 by 16, and 41 by 16. V38 authenticates the same 220 sample-order slots and derives the leaf hashes from those exact row bits. It aliases 907520 row bits and 1220 low query bits; its registered representation introduces 32768 cap bits and 271104 sibling bits. [V37 relation][V37], [V38 binding][V38], [native split enforced sum][ENFORCED], [native Merkle routine][MERKLE].

V38 retains the stronger V26 shared-top predicate. Acceptance implies every original cap equality. The reverse implication requires the absence of differing colliding preimages. Carry that qualification into the completed relation, evidence reports and final claims. The fixed-profile completion claim includes this inherited predicate. [V38 scope][V38].

The physical binding manifest must account for every input and every consumer:

- The initial public commitment cap, `proof.initial_cap`, V41 prefix absorption and `cap0` use the same bits. Native initial-cap equality also appears in the source inventory.
- The derived `rho`, OOD points, F128/F256 lane challenges, alpha values, batching challenges and sampled query bits feed their arithmetic and path consumers through aliases.
- The single `q_eval` source feeds the merged relation and the inner opening. V39 derives its inner batch target `gamma * q_eval`.
- Each opening row feeds the V37 enforced sum and its V38 leaf hash. Paths use the corresponding query bits and static stratum bits, with native sibling order.
- The later caps use the same wires in transcript observations and Merkle comparisons. Preserve repeated-query consistency through those checks.

V39's `outputIds` and each source's `oldStart` supply the map into the V38 input namespace. V40 adds `rho`; V41 removes the externally supplied incoming CV by computing it from the fixed IV and public statement. Use these registered mappings when composing. Append each remaining row and sibling source once. Derive the final input count from the binding manifest and verify it against the emitted execution schedule. [Inner schedule][SCHEDULE39], [merged schedule][SCHEDULE40], [full schedule][SCHEDULE41].

The source inventory also covers admission rules. Check every commitment PCS parameter, boolean/element proof presence, split inner tag, ring and round lengths, nonce counts, cap lengths, opening row widths, path lengths and complete consumption of the inner message/nonce arrays. The native split verifier requires the F128 transcript and fold nonce vectors to be empty for this profile; it consumes the F256 transcript and checks the final residual length. Keep a bounded adapter in front of native routines whose shape preconditions use assertions. [Ordinary entry][ENTRY], [merged shape rules][MERGED], [split shape rules][SPLIT], [terminal length checks][SPLIT-END], [Merkle shape rules][MERKLE].

Expose the predicates required by `stages.json` and connect all of them to final acceptance. Retain full-proof honest fixtures and causal mutations for public binding, transcript, zerocheck, lincheck/matrix, ring switch, merged/assist, inner arithmetic and Merkle paths. A repaired opening-row control should pass inner arithmetic while its Merkle predicate rejects. All four channels use the same case identifiers and canonical bytes, with common semantic output hashes and explicit predecessor acceptance.

## Stage 4: `measurement`

Use a single native garbling session and global gate-index schedule for the complete composition. A streamed or modular physical representation can satisfy this gate when its wire aliases, session and final conjunction are verified. The measurement report joins to accepted full-composition cases and the exact physical circuit digest.

Run at least eight actual complete garblings with distinct seeds, including honest and rejection cases. Record each trial's ciphertext bytes, garble/evaluation times, peak RSS, label liveness and release counts, runtime versions and exit status. Reproduce deterministic seed execution and require rejection for flipped, truncated and extended ciphertext, wrong input labels, wrong output commitments and labels from another session. Count every equality and acceptance conjunction once. The established backend's accounting uses 16 ciphertext bytes per AND; actual emitted bytes must agree with its declared accounting scope.

Finish with hosted CI at the measured candidate commit, artifact hashes and a reproducible bundle of source, fixtures, logs and receipts. Verify its member manifest, commit and push shareable results, and verify the remote commit before handoff. A blocked runner or exhausted resource cap produces a partial result with the exact blocker and available measurements. Performance estimates and the V44 ledger cannot satisfy this stage.

The evidence assessor checks archive consistency, hashes, case joins, predicate coverage and measurements. Source review and reproduction establish what the implementation enforces. Post-quantum security, malicious-garbler security, evaluator label acquisition and production suitability remain separate open claims.

[BASE]: https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym
[TESTED]: https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/a45e1a3a53c62438d121b313f01e2c07474dd26a/integrations/flock-gym
[FLOCK]: https://github.com/succinctlabs/flock/tree/d5050a6baaccec3270c0609dd74c9f8d75dd5f24
[CONFIG]: https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym/public_config_v41.json
[LEDGER]: https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym/ledger_v44_receipt.json
[REPLAY44]: https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym/native_v44_replay_receipt.json
[HOSTED44]: https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym/native_v44_receipt.json
[CONNECT43]: https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym/connect_lincheck_v43.mjs
[LIN43]: https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym/lincheck_v43.mjs
[SCHEDULE39]: https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym/inner_transcript_v39.mjs
[SCHEDULE40]: https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym/merged_transcript_v40.mjs
[SCHEDULE41]: https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym/full_transcript_v41.mjs
[V37]: https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym/ENFORCED_SUM_V37.md
[V38]: https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym/MERKLE_BINDING_V38.md
[ENTRY]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/verifier.rs#L599
[PARAMS]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/verifier.rs#L133
[PIOPS]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/verifier.rs#L809
[BIND]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/union.rs#L768
[HEIGHTS]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/union.rs#L348
[ZEROED]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/union.rs#L435
[PROFILE]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs/ligerito.rs#L166
[INNER]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs.rs#L3105
[PCS-SPLIT]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs.rs#L1244
[MERGED]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs.rs#L2860
[WEIGHTS]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs/ring_switch.rs#L160
[TRANSPOSE]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs/ring_switch.rs#L1381
[RING]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs/ring_switch.rs#L2799
[STATEMENTS]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs/jagged.rs#L1833
[ANCHOR]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs/jagged.rs#L2191
[TWISTED]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs/jagged.rs#L2428
[MULTIPOINT]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs/jagged.rs#L4628
[FOLD]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs/jagged.rs#L4803
[SPLIT]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs/ligerito/extension.rs#L2886
[SPLIT-END]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs/ligerito/extension.rs#L3120
[ENFORCED]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs/ligerito/extension.rs#L3375
[MERKLE]: https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs/ligerito.rs#L5197
