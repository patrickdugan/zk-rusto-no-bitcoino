# PQGC-01B V9: fixed novel-basis maps and seeded residual monomials

## Repaired V8 measured result

The first V8 native run at 6fc94ddf5e1d19cffb248ccca4d7d36a7a6f8818 failed to compile because PqgcSupportPlan lacked Clone, which CscCircuit's derived Clone requires. Preserve run 48054373250, exit 101, and its failure artifact. The isolated correction derives Clone without changing any arithmetic. Exact repair head b40e65303d6a4bd637126694afb1a0ee1af12c2d passed all native and primitive jobs, including the recovered V7 audit, 100 native lane cases, all twelve proof arms and the actual file/log concordance audit (run 48057359075). Full measured rows and failure metadata are committed in native_v8_receipt.json. Artifact ZIP digests are GitHub-reported, not independently rehashed.

| Profile | Opening lane products before | After | Saved |
|---|---:|---:|---:|
| Fast | 29022 | 14244 | 14778 |
| Slim | 14620 | 7246 | 7374 |

Slim/chain conditional storage proxy at 16 B/non-free gate: 1801605824 -> 1702853216 B. Matrix count stays 38979. Same proof and hash schedule. The warmed cached/factored verifier took 39 ms; baseline 18 ms; the one-time support-plan build took 146101 microseconds. Prior cold V7 optimized run 192 ms. These are individual timings across hosted runs and not a controlled CPU speedup. No full verifier garbling result.

## V9 mathematical identity

The pinned Ligerito split verifier uses the standard polynomial GHASH basis v_k=2^k (not the phi8 interpolation basis) to compute normalized LCH novel-basis coordinates for transcript-derived queries. Let S_0(X)=X and S_{k+1}(X)=S_k(X)^2+S_k(v_k) S_k(X). Frobenius squaring and multiplication by a fixed field constant are GF(2)-linear. Since the basis is independent, S_k(v_k) is nonzero; division by it is multiplication by a constant. Thus W_k(X)=S_k(X)/S_k(v_k) is a fixed GF(2)-linear map. For the existing query representation F128::new(query as u64,0), precompute W_k(2^i) for every i in 0..64, and XOR selected column images. This uses zero non-free gates in the ideal Free-XOR Boolean representation. Query indices remain dynamic inputs to that map; no assumption that they are public or known before the transcript. The native loop over set bits is a diagnostic reference, not a fixed-topology or constant-time circuit.

The independent JS test checks all 64 input basis vectors, edge and random 64-bit queries, all dimensions 0..15, additivity, and nonzero normalization constants (1344 query cases, 1424 assertions). The worst-case 64-bit input map without common-subexpression elimination uses 4653/14648/24679 XORs for 3/6/9 coordinates respectively. Values may be shared or specialized further only after measuring the fixed circuit.

The residual contribution for query i at output index y is prefix_i * weight_i * product_{j:bit_j(y)=1} W_j(query_i), where suffix coordinates and weight are F128 and prefix is F256. Seed a vector with prefix_i * weight_i and extend it per suffix coordinate with each old entry times the base-field W_j. Sum across queries. The old formula uses, for Q consumed queries and r residual dimensions, Q*(5*2^r + 3*r*2^(r-1)) base products (second term zero for r=0); the new formula uses Q*2*2^r. This counts the tail only, excluding the common prefix and equality-table work. The independent GF256 test passed 64 cases and 192 assertions, 125370 -> 17850 products across synthetic fixtures. No soundness parameter or proof-wire change.

## Registered native comparison

Keep V8 cached matrix and lane factorization on for all three verifier arms: lane-factor (V8 baseline), novel-linear (fixed query coordinate maps), novel-seeded (fixed maps plus seeded residual tail). Original proof generation uses prior baseline implementation with all diagnostic flags off. Map construction is warmed outside all measured checks. Scope the fixed-map path to dimensions <=15 and retain original recurrence outside it. Native microtests compare 128 cases across all supported dimensions with edge query bits, zero/one challenges, empty query sets and varying residual dimensions. The honest proof comparison requires identical claim, hash and authentication schedule, all other stage counts and the exact V8 baseline replay. Tag only the normalized map's source-defined arithmetic and constant setup, as well as the residual tail. Exact counts include native inversion internals; the previous conditional proxy also charged those constant normalization inversions as if witnessed. Removing that overcharge is accounting refinement, distinct from eliminating variable products in the seeded residual tail.

Both existing Merkle verification and all proof checks remain. No deferred matrix claims, challenge changes, alternative transcript or weakened security settings. All five registered mutations reject. Full proof/log/file equality audit remains mandatory. Report raw products, inversions, tail counts and conditional 837-AND storage proxy; never infer full garbled size or PQ security from native operation counts.

Local JS tests passed; V9 hosted execution pending at publication. The isolated V8 correction is fully green. No local Cargo, no upstream writes, no live funds. Next use the actual measured residual ledger to decide whether further field arithmetic matters versus hash costs; measure full matrix XOR wiring and circuit synthesis separately. A sub-GB direct verifier remains an aspiration.
