# V34: original B residual, merged packed-direct specialization

## Verified entry
V33 exact head f9bb52cc9349375dda57db6e84dbe1dc01f71342, [run 48270168606](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48270168606): all five jobs succeeded; native log reports 64 original Flock cases, 64 actual garblings, 564 original tail base products per row and conditional candidate 1,080,126,864 B. No full-verifier measurement.

## Source geometry
Pinned Flock d5050a6baaccec3270c0609dd74c9f8d75dd5f24, [pcs.rs:1225–1430](https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/pcs.rs#L1225-L1430). The merged Split call at lines 3107–3124 supplies one PD claim (rho, q_eval) and no RS claims. Thus this is a specialization of that caller, not the generic callback. In the m22 Slim geometry, log_n=15, initial_k=6, residual_log=3, so original challenges have length 12. Lane-major rotates the dense point left by 9, otherwise no rotation. Both layout variants are synthesized; no field value is treated as constant. Retain gamma and all 15 dense rho words. The original source multiplies 12 extension prefix factors, then for each of eight suffixes three base factors, gamma and one extension scalar. Predicted 84 base operations in the pristine source (12 full, 8 scalar, 32 base-only); verify native counters and actual layout before ledger reweight.

## Exact circuit
Compute the prefix from the first factor (identity eliminated) with 11 full F256 products. Scale by gamma once; expand three binary suffix coordinates in LSB order by high=v*rho, low=v+high. Seven additional scalar products, 16 base multiplier instantiations total. Compose the actual pinned 24,024-gate/675-AND and 78,469-gate/1,443-AND Bristol primitives; reparse every gate, check topology and counters. Re-evaluate serialized triples independently in fresh packed wire storage. All 32 synthetic fixture lanes, 65536 output bits passed; zero gamma, vanishing prefix, binary suffix, and nondegenerate gamma/rho/challenge mutations included. Both layouts have 1,250,883 gates, 26,673 ANDs, 1,224,210 XORs, 426,768 conditional ciphertext bytes. File sink produces a bounded PQGCPB01 netlist and deterministic fixture digests when run with Node and the generated primitive files. No actual V34 garbling or pinned-native fixture parity yet.

## Binding and ledger
Replace V33's first 2048 external B-output bits with the 15 raw dense rho words and gamma (same width); route generated B into those old inputs. Alias the six initial and the two sets of three non-coordinate recursive challenge wires. The remaining V33 global input IDs stay unchanged. 18886 checks on layout and external use counts passed. Combined plan: 69530072 gates, 2157198 ANDs, 34515168 conditional table bytes; physical linking not run. Original ledger charge 12*1443+8*1350+32*675=49,716 ANDs, candidate reduction 23,043 ANDs or 368,688 B. Conditional prospective 1,079,758,176 B; supported ledger remains 1,080,126,864 B until source count, actual layout, accounting disjointness and garbling gates pass. The existing outer S0 scale may subsequently move ahead of the suffix butterfly, replacing eight full products with one (candidate extra 161,616 B, excluded here).

## Reproduction and next gate
From repository root:
```sh
D=integrations/flock-gym
mkdir -p /tmp/v34
node "$D/mixed675_bristol.mjs" /tmp/v34/f128.bristol
node "$D/mixed1443_bristol.mjs" /tmp/v34/f256.bristol
for mode in dense lane; do node "$D/original_basis_v34.mjs" "$mode" /tmp/v34 /tmp/v34/f128.bristol /tmp/v34/f256.bristol; done
```
Register pinned native source-site capture of actual merged callback layout, inputs, original counters and output parity; compare fixture and garbler outputs, then physically bind to V33. Enforce upstream rho, gamma, query/challenge provenance and complete verifier acceptance separately. No live funds, changed parameters, PQ or malicious-garbling qualification. This commit adds a standalone generator and receipt; existing workflow remains V33 and does not test V34.
