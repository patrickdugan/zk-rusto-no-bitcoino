# PQGC-01B V5 — Subfield bilinear circuit

## Measured V4 native baseline

Exact sidecar head d7aa0b7558eed53738e1d2b1c286de3388d07796. Root Rust CI and both experiment jobs passed (run 48040485482, native job 147388207396). 156 native butterfly cases and 512 Moore map row checks passed; four same-proof paired arms preserve returned claims, hash schedules and all three negative checks. native_v4_receipt.json archives the eight exact log rows; ZIP digest is GitHub-reported, not independently rehashed.

Slim/chain/butterfly: 172316 proof bytes, 166416 raw counted F128 products, 41 inversions, 32768 source-tagged fixed Moore products, 20158 explicit Frobenius squares, 103035 unclassified non-inverse base products. Matrix discharge 49469 raw products; PCS inner/tail 47139; assist 30239; coefficients 33024, of which 32768 fixed. Raw stage counts include linear work and inversion internals. Conditional V4 reweighting at 16 B/non-free gate, with one witnessed reciprocal product per inversion, yields 4.168529504 GB including the 35105882-AND hash proxy. No full circuit size or security claim.

## Construction

The pinned GHASH field is F2[X]/(X^128+X^7+X^2+X+1). The eight pinned phi8 basis vectors embed the AES field K=GF(2^8). Check all 64 subfield basis products. Let x be the GHASH polynomial generator. The 128 vectors phi8(2^b)*x^j, 0<=b<8, 0<=j<16 have full binary rank, checked by Gaussian elimination. Each GHASH operand therefore has a unique degree<=15 polynomial in x over K.

Take the 31 distinct K points 0..30. The product polynomial has degree<=30, so the evaluations determine it by Lagrange interpolation. All evaluation, basis conversion, interpolation and reduction maps are fixed GF(2)-linear. At each point use a recursive Karatsuba byte multiplication, with AES reduction linear; the bilinear decomposition uses 27 AND leaves. Total = 31*27=837 ANDs, compared with the earlier 2187-AND GF128 primitive. No proof format, field modulus or security parameters change.

The source constructs all linear maps, validates 31x31 Lagrange indicators and exhausts the 65536 byte operand pairs. The resulting 837-term bilinear XOR-AND-XOR circuit is compared against GHASH on every ordered 128x128 basis pair; bilinearity extends this equality to every possible input pair. 83219 assertions pass, including 128 deterministic random and 16 edge field products. This is a complete finite basis certificate for the constructed mathematical bilinear circuit, not a Lean proof or a statement about the whole verifier.

## XOR and exported netlist

The flattened multiplier needs 157906 XORs without CSE. Shared block-subset parities yield 55826 XORs, depth <=25 (including the AND layer). Keeping the stages separate gives 23713 XORs, depth <=32, and preserves all 837 composed bilinear terms exactly. Widths chosen by deterministic integer cost sweep over 2..12, separately for each fixed map, with symbolic parity verification. The choices minimize the measured block-synthesis counts within this sweep; they are not global optimality claims.

Bristol Fashion export: 24679 gates, 24935 wires, 837 ANDs and 23842 XORs (129 output-copy/zero XORs in addition to the staged count), 256 inputs ordered low-bit-first a then b; 128 outputs low-bit-first. Independent text parser checks every gate's sequential index and topology; 400 evaluation cases agree with independent GHASH. The export is deterministic. CI builds gf128_subfield.bristol, hashes it and uploads it alongside receipts. The actual cryptographic garbling and comparison with the repository's garbler are still unexecuted.

## Reweighted cost and decision

See subfield_projection.json. Conditional V4 Slim/chain ledger 103035 unclassified base products + 41 reciprocal-check products, at 837 ANDs per product, plus 35105882 hash AND proxy, yields 121380494 ANDs, or 1942087904 B of table data at 16 B/AND (3884175808 B at 32 B/AND). This is a counter reweighting only, not a measured total, upper bound or lower bound. It omits checks and uninstrumented ops, label transport, circuit metadata, authentication and multiple garblings; the inversion substitution needs separately justified zero handling and binding. It may overcharge further linear products. The staged arithmetic alone projects approximately 2.44 billion XOR gates across those products. Real evaluation memory/time must be measured; Free-XOR table savings do not imply free evaluation. Hash and transcript PQ qualification remain open, and the direct-circuit proxy cannot be compared as a matched PCS speedup against the WHIR authenticated full-trace setup.

Decision: prioritize this globally applicable multiplier before a specialized matrix rewrite because it reduces both major nonlinear stages. Next: run the actual Bristol primitive in the existing garbler, compare the 2187-AND baseline and new 837-AND netlist on the same label scheme, and record ciphertext bytes, XOR traffic, wall time, peak RSS, output authenticity and malicious-garbling negative tests. Then specialize matrix contraction against the same relation and inspect the inner Ligerito opening; retain all matrix, pin, eta and PCS obligations. Do not infer sub-GB total or lower soundness to hit the target.

## Reproduce

From repository root, Node >=20:
```sh
cd integrations/flock-gym
node subfield_probe.mjs
node subfield_xor_probe.mjs
node subfield_staged_probe.mjs
node subfield_bristol_probe.mjs gf128_subfield.bristol
sha256sum gf128_subfield.bristol
```
All four receipts were executed in a local JS isolate before commit; hosted replay pending at V5 publication. No root-crate or live-funds changes; no PQ or settlement qualification.
