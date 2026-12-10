# PQGC-01B V33: connected final residual arithmetic

## Verified V32 results

Exact head a98bfcea2d5179248e804adddaa2e15cfd8ac74d, run 48265690843: all three actual garbling jobs and the direct pinned Flock reference job passed. All 48 actual trials, 98,304 authenticated output bits, and 48 original induced_basis_at_residual fixture contexts agreed. Archive native_v32_l0/l1/l2/native_receipt.json retains the logged rows and comparison. The GitHub-reported artifact ZIP digests were retained without independent ZIP rehashes.

| Induced context | Measured ciphertext B | Median evaluation ns |
|---|---:|---:|
| Slim L0 | 20171200 | 2643048073 |
| Slim L1 | 9233488 | 810758136 |
| Slim L2 | 2185312 | 71529855 |

Total 31,590,000 table bytes. The supported V32 conditional Slim/chain ledger is 1,082,470,464 B. No full-verifier measurement or PQ qualification.

## Actual source geometry and arithmetic scope

The pinned original recursive_verifier_with_basis_succinct final block in crates/flock-core/src/pcs/ligerito/extension.rs computes the original basis residual, scales it by coordinate_factor_product, adds every OOD equality residual and induced consistency residual with its corresponding scale, forms split_basis, and compares split_inner_product with the running claim. Earlier checks include Merkle openings, transcript/PoW, consistency and vector length checks. This experiment implements the final arithmetic relation only. The initial B residual callback, the running claim and actual transcript values remain supplied, with future enclosing statement binding required. A correct equality on supplied values is not complete proof acceptance.

The pinned m22 Slim geometry has six initial F256 challenges, two recursive groups of four F256 challenges, residual dimension three, and OOD point lengths 15, 10, 10, 7, 7 (one initial and two at each split). The three induced contexts correspond to start levels 0, 1 and 2. Let C0 and C1 be the coordinate-fold factors, computed as 1+r*(1+u) using the exact tower map; scales are S0=C0*C1, S1=C1 and S2=1. The original basis and induced L0 use S0, induced L1 uses S1, and induced L2 uses S2. The OOD groups have indices 0,1,1,2,2. The original OOD prefix uses the initial six and the last three challenges of each recursive level. The first split prefix uses all four challenges of the first recursive level and the last three of the second; the second split uses all four of the second. Retain each sampled beta and all final proof words.

The last inner product uses adjacent final base words as a canonical F256 value. By distributivity, y0*B+y1*(u*B) equals (y0+y1*u)*B. The direct circuit therefore uses eight full extension products for that dot instead of sixteen extension scalar products, preserving the original split basis semantics. Use a characteristic-two equality butterfly for the final three OOD suffix coordinates and reuse the coordinate scales. L2 induced residual has zero high coordinate, already certified by V32, so scale only its base coordinate. The equality uses a 255-AND OR reduction of the 256 bit differences and an XOR with one. Output includes the single equality bit and all 256 computed claim bits for diagnostic parity.

## Three exact tail alternatives

The isolated tail has 159 canonical F128 words (20352 bits). These include B residual, I0/I1 full vectors, I2 base words, initial and recursive challenges, five OOD points and beta values, three consistency beta values, final yr and claim. Compare direct vector-first with grouped Horner scaling and grouped dot-first. The two grouped variants combine unscaled vectors G0,G1,G2, then form C1*(C0*G0+G1)+G2, either before or after the final inner product. All three use exact previous concrete F128/F256 multipliers and explicit binary gates. The grouped/dot-first variants were selected as costed alternatives; no assumed improvement.

| Tail | ANDs | XORs | Conditional table B |
|---|---:|---:|---:|
| direct | 156150 | 7191961 | 2498400 |
| grouped | 157734 | 6925517 | 2523744 |
| dot-first | 160620 | 7080081 | 2569920 |

Each passed 16 independent packed fixture lanes, eight correct claims and eight one-bit claim mutations, 4112 output-bit comparisons and 106779 construction/reference assertions. Three-arm local streamed sink replay verified every gate record and identical fixture payloads against exact receipts. See final_tail_stream_v33_receipt.json and tail_stream_probe_v33.mjs. The grouped mode trades 1584 additional ANDs for 266444 fewer XORs than direct. Dot-first is more expensive than grouped in both counts. Select direct for minimum table bytes in the connected arm. Actual timing remains a hosted experiment.

## Source-cost reconciliation

The original coordinate scale calls total nine generic and nine fixed extension products. Original basis scaling adds eight generic full products, five OOD prefixes add 34, and consistency vector scaling adds 24. The split basis adds eight fixed products. The source OOD terms use 125 extension scalar calls (five beta scales plus 120 suffix scalars), consistency uses three more beta scales and final dot uses 16 scalar calls. Thus total 75 generic full, 17 fixed full and 144 scalar, or 564 base multiplications under the native three/two-product operators. This count excludes computing the original B callback and induced contexts, and excludes all earlier acceptance checks.

The 17 fixed tags already have zero nonlinear cost in the archived V28 ledger. The remaining categories are disjoint from the 894 full and 2654 scalar calls identified for the induced contexts. The source count fits the archived 1102 generic and 2905 scalar counts, leaving 133 generic and 107 scalar calls for other extension operations. The previous conditional tail charge is 75*1443+144*1350=302625 ANDs. Replacing by the 156150-AND direct circuit, including its equality gates, would remove 2343600 B. The prospective ledger is 1080126864 B. Retain 1082470464 B until the direct native 564-product check and actual connected circuit gate pass. See final_tail_source_ledger_v33.json.

## Connected physical circuit

bind_residual_v33.mjs binds the original three V32 contexts and the direct V33 tail. Remove the 40 independently supplied induced input words. Use one external input list consisting of the remaining 119 words and the per-context alpha and low query inputs. Bind L0 fixed challenges to recursive level 0 last three and recursive level 1 last three, L1 to level 1 last three, L2 to none. Reuse those exact input wire IDs in the outer tail. Bind all 2048 outputs of L0 and L1, and each low-coordinate word of L2, into the tail input list. Verify occurrence counts of every external input, all module dimensions and the exact coordinate order. All 18896 binding assertions passed. The resulting plan has 18884 external input bits and 257 output bits, 68279189 gates (2130525 ANDs and 66148664 XORs), and a conditional table budget of 34088400 B. The connected gate count is the sum of original physical V32 circuits and the direct V33 tail; no additional gates for wire aliases.

connected_fixtures_v33.mjs independently computes all three induced outputs from the common challenge words and the slot indices, then the direct native-shaped arithmetic using independent subspace products, equality weights and tower multiplication. Sixteen fixture rows (eight pairs of correct and incorrect running claims) and 3890 reference/binding checks passed locally. The connected physical replay is registered in connect_residual_v33.mjs. It regenerates the exact V32 circuits and checks their SHA256 against the measured V32 archive, streams their serialized gates into one global circuit using the binding plan, and evaluates every gate in sixteen packed lanes. Check each of the three intermediate residual arrays (98304 bits) and the final output (4112 bits) against the independent fixture reference. Record global topology and exact gate counts. The physical linked file is 819351320 B; generate it on its runner and retain digests and receipts rather than uploading the large reproducible netlist.

## Hosted gates

The four-arm hosted matrix generates and measures direct, grouped, dot-first and connected. Each arm authenticates all inputs and outputs, uses original parser/commitment/negative controls, ordinary and trace evaluators, exact table size, seed regeneration and ciphertext corruption checks. The native parser is bounded to the registered shapes, at most 70 million gates and 1 GiB file size, with packed rows. All four jobs must pass 16 trials each. The aggregate native job checks the pinned config via TOML and exposes fixture-only wrappers for the original induced function and private outer residual helpers. The latter invokes residual_original_challenges, coordinate_factor_product, eq_residual, split_basis and split_inner_product from the pristine pinned source. The connected fixtures call the original induced routine on the same shared challenge inputs. Check original multiplication counters (564 native base products, no inversions for the tail) on every one of 64 fixture rows. Compare every output byte and the SHA256 input/output digests with actual garbled results, and preserve all failed receipts.

Local isolated arithmetic, streaming tail replay, connection binding and connected independent arithmetic fixtures passed. The combined physical expansion/replay, actual four-arm garbling, native compilation and direct pinned Flock parity/count gate remain pending. The new reweight is conditional. The original B basis computation, all upstream proof checks and the transcript input wiring remain open. No changed proof parameters, upstream writes, live funds, malicious garbling or PQ security qualification.
