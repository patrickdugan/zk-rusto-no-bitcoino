# PQGC-01B V19: 675-AND GF(4) mixed-degree interpolation

## Entry state and scope

V15 native verifier: exact head c1ca6f06d8de7e5fdc2c14af99edad9afbdc54e6, successful CI run 48074188162. Slim/chain rank256 native ledger: 55273 unclassified noninverse base products, 20 inversions conditionally represented by one reciprocal-check product each, 35105882 hash AND proxy. With the V6 measured 837-AND multiplier, the conditional table proxy is 1302177968 B. V16 actual BLAKE3 compression-fragment calibration passed run 48075920241. V17 and V18 locally certified 744 and 705 AND circuits, respectively. At V19 entry, V17 hosted primitives had passed, its garbling job remained queued, and V18 primitives were queued. Preserve both exact-head runs. No complete verifier garbling measurement or security qualification.

## Mathematical construction

Use the GF(4) subfield embedded in pinned GHASH GF(2^128) by the existing AES phi8 basis, with omega represented as GHASH hex 295ac0b1f4731af9676aac9fa4b20b08. Check omega^2+omega+1=0 and every GF(4) multiplication under the embedding. Write each 128-bit operand as a polynomial of degree <=63 over GF(4), evaluated at GHASH's polynomial generator x. The 128 binary basis vectors formed by the products of 1 or omega with x^j (0<=j<64) have full rank. Their coordinate conversion is a fixed linear map.

The product of two such polynomials has degree <=126. Use two finite linear places (0 and 1), infinity (leading coefficient), all six monic irreducible quadratics, all twenty monic irreducible cubics, and the first thirteen monic irreducible quartics in deterministic coefficient order. The census independently enumerates all monic polynomial divisors through half each degree, and finds 6,20,60 irreducibles of degrees 2,3,4. The number of output field coordinates is 3+12+60+52=127. A kernel polynomial has degree <=125 because the infinity coefficient is zero, and is divisible by the product of the finite coprime place polynomials of degree 126. Hence the kernel is zero. Construct and check the exact inverse 127x127 evaluation matrix over GF(4).

For each selected degree-two place, compute residue multiplication with three GF(4) products via Karatsuba and linear reduction in that place's own quadratic. For each cubic place, multiply degree-at-most-two polynomials using four finite GF(4) evaluations and infinity, then reconstruct the degree-at-most-four product and reduce modulo that cubic. For each quartic place, use four finite points, infinity, and a quadratic residue, reconstruct the degree-at-most-six product and reduce modulo that quartic. Each local output map is specialized to its actual modulus; sharing a local circuit solely by degree would be incorrect. Local bilinear input/output masks compose into the global evaluation and reconstruction map.

GF(4) products cost 3 binary ANDs. The degree-two, three and four residue multipliers cost 9,15,24 ANDs respectively. Therefore the global count is 3*3+6*9+20*15+13*24=675. This is a constructive result within this interpolation family, not a global rank lower bound or optimality claim.

## Exact reference and netlist

mixed675_probe.mjs records all selected polynomials and checks the global and local interpolation matrices. It exhaustively tests every pair of inputs for each selected residue field (935472 local products), every ordered pair of the 128 GHASH binary basis vectors (16384), and 144 edge/random full field pairs. All 953272 assertions passed locally. Bilinearity extends the exact ordered-basis equality to arbitrary operands.

mixed675_bristol.mjs sweeps fixed block-subset XOR maps, independently verifies each linear output and recomposes all 675 AND terms. Cache local maps by the full bilinear term specification, including modulus-dependent output masks. The independently parsed emitted Bristol netlist passed 400 evaluations. It has 24024 gates, 24280 wires, 23349 XORs, 675 ANDs and actual logical depth 30. Zero and output-copy gates are included. The 40 distinct local circuit maps are retained in the receipt.

| Circuit | ANDs | XORs | Expected table bytes |
|---|---:|---:|---:|
| V6 | 837 | 23842 | 13392 |
| V17 | 744 | 23842 | 11904 |
| V18 | 705 | 23375 | 11280 |
| V19 | 675 | 23349 | 10800 |

These are circuit-derived V17/V18/V19 counts; actual new multiplier garbling is pending. The V19 estimate reweights the unchanged V15 native ledger to 16*(55293*675+35105882)=1158858512 B, 26540640 B below V18 and 143319456 B below V15. The full-verifier proxy is conditional and does not include all security, binding, setup or dispute obligations.

## Hosted gate

Extend the existing exact TRACE-05B/GSV locked garbling comparison to four multiplier arms (32 trials per arm, 128 total). Keep the two V16 BLAKE3 arms. The original native proof parameters and native operation counts remain unchanged. Check the exact netlist digests, emitted bytes, all ordinary/traced active-label and commitment checks, previous-instance rejection, malformed netlists, corrupted/truncated/extended ciphertext rejection and same-input/expected-output SHA256 across arms. The strict audit requires 128 distinct ciphertext hashes, 96 matched input/output digest pairs, complete per-arm file/log concordance, all timings and RSS. The workflow independently replays all earlier reference tests and the new exact certificates. No raw garbling seeds, labels or ciphertext files in artifacts. V17/V18 historical runs remain intact.

Native Rust execution is unavailable locally, and the hosted runner queue remains the current measurement blocker. Commit all exact reference code and receipts; report the actual CI state. No changed proof encoding, weakened challenge settings, upstream writes or production funds. Next: prioritize completing the actual garbling measurement, then assess the remaining conditional inversion/statement-binding obligations and a larger verifier fragment. Further AND-count search should be compared against the measured end-to-end cost.
