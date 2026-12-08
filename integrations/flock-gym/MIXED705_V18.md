# PQGC-01B V18: mixed-degree GF(16) interpolation

## Entry state

V15 native same-proof rank256 passed all 12 arms, exact matrix certification and mutation/receipt audit at c1ca6f06d8de7e5fdc2c14af99edad9afbdc54e6. Slim/chain conditional proxy = 1,302,177,968 bytes: 55,273 unclassified noninverse base products, 20 inversions conditionally charged as reciprocal checks, 35,105,882 hash AND proxy. V16 actual one/four BLAKE3 compression garbling passed at 8f571a7c03a6c110e824d7f0af4cadb631893d8c. V17's 744-AND construction and symbolic/parsed checks passed locally; its hosted run 48085415651 remains queued at V18 publication. Keep that historical run and its code intact. V18 extends the same locked garbling experiment with one additional arm.

## Exact algebra

Represent the pinned GHASH field K=GF(2^128) over GF(16), using the polynomial generator x of GHASH and a degree-32 coordinate vector. The embedded GF(16) uses modulus T^4+T+1 and generator 92 in the AES GF(256) representation. The existing phi8 embedding maps AES byte values into GHASH. Check all 256 GF(16) embedding products, the GF(256) basis embedding products, and full rank of the 128 binary coordinate vectors g_i*x^j.

For polynomials P,Q of degree at most 31, their product has degree at most 62. Evaluate at all 16 finite GF(16) points, include the leading coefficient at infinity, and take residues at 23 distinct monic irreducible quadratics. Each quadratic contributes two GF(16) coordinates. The 63 linear functionals uniquely identify the product: a kernel polynomial of degree at most 61 (leading degree-62 coefficient zero) is divisible by the product of the distinct finite and quadratic factors of degree 16+46=62, so it is zero. The implementation enumerates a deterministic prefix of irreducible quadratics and finds each root in AES GF(256). The residue embedding is a field isomorphism: map T to the selected root and base coefficients through the GF(16) embedding. Check the coordinate bijection of each quadratic residue field (all 256 pairs of coefficients), then compute and check the inverse 63x63 evaluation matrix over GF(16). The source and receipt retain every selected quadratic, root and field representation.

A four-bit GF(16) product uses nine binary ANDs from recursive Karatsuba with fixed linear reduction modulo 0x13. Each quadratic-place multiplication uses the V17 24-AND byte circuit. All evaluation, interpolation, residue coordinate conversions and final GHASH reduction are GF(2)-linear. Thus 17*9 + 23*24 = 705 ANDs suffice. This is a constructive count, not a lower bound or rank optimality claim. No change to Flock's field or proof statement.

## Exact circuit checks

mixed705_probe.mjs passed 23,980 assertions: embedding/rank/interpolation checks, all 256 GF(16) input pairs, all 16,384 ordered GHASH basis pairs, and 144 random/edge full-field pairs. The generated symmetric bilinear map equals multiplication on every ordered basis pair, so bilinearity extends equality to arbitrary operands. The underlying CRT24 byte multiplier retains its exhaustive 65,536-pair test.

mixed705_bristol.mjs compiles fixed linear maps by block-subset synthesis (width sweep 2..12, deterministic minimum XOR count then depth). The compiler checks every linear output's parity mask and recomposes all 705 staged bilinear terms exactly. It independently parses and evaluates the actual emitted Bristol netlist on 400 operand pairs. Counts: 256 dynamic input bits, 128 output bits, 24080 total gates, 24336 wires, 705 ANDs, 23375 XORs, depth 31. All local JS checks passed. No native garbling measurement yet.

| Circuit | AND | XOR | Expected table bytes |
|---|---:|---:|---:|
| V6 | 837 | 23842 | 13392 |
| V17 | 744 | 23842 | 11904 |
| V18 | 705 | 23375 | 11280 |

All three use the same GHASH field, LSB-first input layout and output convention. XORs include the emitted zero and final output-copy gates.

## Registered hosted comparison

Retain the V16 actual BLAKE3 arms. Extend the V17 matched garbling harness to the three GF128 circuits. Use the pinned TRACE-05B checkout and original Cargo.lock, AES-CCR implementation, original 16-byte label convention and identical deterministic 32 operand pairs in each arm. Fresh OS-generated seeds, no production keys or raw label/seed/ciphertext artifacts. The exact same input and expected-output digests must match across each pair of arms. Require all 96 trials, exact emitted netlist digests, distinct ciphertext hashes across trials, per-arm file/log equality, ordinary and traced active-label parity, all prior label/parser/ciphertext mutation controls, and actual serialized byte counts. Report the original timed medians and peak RSS separately for each arm. The previous V17 exact-head workflow remains queued; this comparison covers its original experiment as well.

Conditional V15 ledger reweighting at 16 B/AND:
- 837: 1,302,177,968 B (measured native ledger and measured V6 unit cost).
- 744: 1,219,901,984 B (V17 prospective).
- 705: 1,185,399,152 B (V18 prospective).

V18 predicts a further 34,502,832 B reduction from V17, or 116,778,816 B from V15, if the new measured unit cost matches the construction. This is still a conditional proxy, not a complete verifier garbling measurement or rigorous upper/lower bound. The full hash schedule, reciprocal checks, statement binding, complete circuit, malicious-garbling/label security and PQ qualification remain open. No upstream changes, live funds or altered proof parameters. Native Rust build and hosted execution have not been completed at publication. Local JS results and all source artifacts are retained.

Next: compare the measured multiplier timings and table counts, then investigate optimized linearized coefficient evaluation and fixed-field interpolation at other small subfields. Prefer concrete larger-fragment measurements over another speculative full-verifier size claim.
