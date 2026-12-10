# PQGC-01B V32: complete induced residual contexts

## Verified V31 entry

Exact head d053ef064c8477a1620458d0e671e138154d0737, run 48254367540. Both jobs passed. Slim L0 selected 112-slot prefix interval measured 6037264 ciphertext bytes, median evaluation 484640356 ns; Slim L1 selected 32-slot interval measured 1336880 bytes, median evaluation 26622647 ns. All 32 actual trials and 589824 authenticated output-bit checks passed, with cross-language input/output fixture digest parity. Archive native_v31_garble_receipt.json preserves the logged trials and comparison; its GitHub-reported artifact ZIP digest was not independently rehashed. Conditional Slim/chain component ledger: 1084904176 bytes.

## Complete induced basis at residual

The pinned Flock routine induced_basis_at_residual takes the normalized query evaluation vector, arbitrary alpha coordinates defining the equality weights, a fixed-challenge prefix, and a three-coordinate residual. The native V28 source-site audit identifies three Slim contexts with q=119/60/41, log_cols=9/6/3 and fixed=6/3/0. The input relation includes every low query bit at each slot, and derives all high bits from the source-defined strata. The output is eight F256 coefficients, each serialized in canonical low/high F128 order.

The new generator constructs the complete relation independently for each context. It uses the characteristic-two LowToHigh equality butterfly, retains the full equality table dimension, and wires the actual alpha coordinates into its products. The first product by one is replaced by the coordinate itself. For the selected slots, import the exact V31 expanded shared prefix circuit and map each input to the corresponding fixed challenge or low query-bit wires. Verify the exact prefix circuit counts, topology and output indices. All other prefix factors use the V28 restricted scalar rank plans, including affine offsets; all remaining prefix products use the V20 full F256 primitive. The arbitrary row weight is computed internally and multiplies the prefix coordinates. All eight residual monomials are generated using the V9 seeded expansion, in the original binary index order, and summed over all q slots. The field basis and proof parameters remain unchanged.

L2 has no fixed prefix factors. Its initial extension value is one, so the weighted seed is a base-field value, and all suffix multipliers remain in that field. Generate only the base coordinate and wire every high-coordinate output to the constant false wire. The local independent reference checks that these high coordinates vanish. The L2 scalar-cost reduction is exact for this fixed source context, not an assumption about the values of sampled challenges. The new nonlinear ledger also eliminates one identity product from each context's equality butterfly. No additional discount for proof-value coincidences or unused weight table entries.

Use the original mixed675 and mixed1443 concrete Bristol primitives. The V28 restricted plans are replayed exactly. Cache only static fixed-multiplication linear plans and query parity maps, based on compile-time shape or wire identity. Charge all emitted XORs and ANDs, including accumulation starting from the zero constant. The gate builder tracks physical wire IDs and sixteen packed evaluation lanes together, and streams gate records in bounded chunks on the hosted runner. It does not need to retain the entire expanded circuit or all wire values during generation. The local test uses the same builder with the file sink disabled.

## Local exact results

| Context | Queries | Inputs | Outputs | ANDs | XORs | Conditional table bytes | Expanded file bytes |
|---|---:|---:|---:|---:|---:|---:|---:|
| L0 | 119 | 3123 | 2048 | 1260700 | 40954694 | 20171200 | 506592944 |
| L1 | 60 | 1880 | 2048 | 577093 | 15874608 | 9233488 | 197428628 |
| L2 | 41 | 953 | 2048 | 136582 | 2127401 | 2185312 | 27176012 |
| Total | 220 | 5956 | 6144 | 1974375 | 58956703 | 31590000 | 731197584 |

All 98304 output-bit comparisons and 6900773 construction/reference assertions passed locally. This includes parsing the fixed base/full multiplication primitives, exact V31 module replays for L0/L1, independent normalized subspace recurrence with denominator products, low query columns, direct product definition of each alpha equality weight, and direct monomial sums for all eight outputs in every fixture. The same sixteen deterministic fixture families per level include zero, one, alternating coordinate and all-one edges, and twelve arbitrary deterministic field cases. The emitted gate order is evaluated during construction; independent native parsing of serialized binary files is the hosted gate.

## Ledger

The V31 component budget for these three complete induced residual contexts was 2126482 ANDs. V32 removes 152107 ANDs: three equality-table identity products, the L2 seed multiplication by the extension identity, and the redundant L2 high-coordinate suffix products. This yields 2433712 bytes of additional conditional table savings at the existing 16-byte per nonfree gate convention. The conditional overall Slim/chain ledger is 1084904176 - 2433712 = 1082470464 bytes. No new actual full-context ciphertext measurements have been obtained yet.

## Hosted tests and resource handling

Use a separate runner for each level. Regenerate the two certified multiplier primitives, reproduce the exact V32 construction receipt, and stream a bounded PQGCPB01 binary netlist directly on that runner. L0 alone generates a 506592944-byte file; do not upload the reproducible physical netlists. Retain exact source pins, SHA256 netlist digests, fixture manifests, toolchain and CPU receipts, native logs and all actual trial receipts. Native Rust parser permits only the registered dimensions, at most 43 million gates and 512 MiB file size; validates all gate topology and output indices, and checks six malformed input cases. Packed row storage and in-place parser negative controls reduce the memory cost of the large context.

Use unchanged TRACE05B@795666a6ab0912b876aad3ef35b7f9dc187574dc and GSV@af374b4a5bb5a805ecaea749c61ff446986e8f10. Require exact actual ciphertext lengths, all sixteen garbling trials per level, original indexed input proof and output label authentication, ordinary/trace parity, seed regeneration and negative label/ciphertext controls. No raw seeds, labels or ciphertext retained. Compare independently generated Rust fixture digests with JS bit-level outputs. The final native job calls the pinned original Flock induced_basis_at_residual on the same 48 fixtures using a diagnostic visibility wrapper; no original arithmetic is modified. Compare all native output digests with the emitted manifests. The final aggregate gate requires 48 actual trials and 48 direct native cases.

Local complete context construction and packed evaluations are green. Hosted filesystem serialization, actual Rust build, actual garbling, and direct pristine Flock reference tests remain pending. These are all three induced_basis_at_residual contexts; their outputs still need outer coordinate-factor scaling, OOD residual contributions and final basis/claim checks. Complete proof parsing, statement and transcript binding, complete verifier synthesis, setup/dispute and label acquisition costs, malicious-garbling security and post-quantum qualification remain open. No live funds, modified security parameters or upstream writes.
