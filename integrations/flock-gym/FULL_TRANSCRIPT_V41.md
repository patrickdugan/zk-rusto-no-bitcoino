# PQGC-01B V41: transcript from constant initialization

V41 derives the incoming V40 chaining value from the fixed BLAKE3 IV, the registered domain, public statement metadata and proof observations. The resulting circuit covers all 518 rows in the archived Slim/chained-BLAKE3 transcript histogram and checks all 109 nonce predicates. It exports the challenges used by the earlier zerocheck and lincheck protocols alongside the existing V40 outputs.

The scope is the fixed 256-block Mixed boolean fixture at `succinctlabs/flock@d5050a6baaccec3270c0609dd74c9f8d75dd5f24`. Its public configuration appears in [public_config_v41.json](public_config_v41.json). Arithmetic acceptance outside the existing modular V38 components remains open.

## Exact circuit and accounting

| Quantity | V40 | V41 |
| --- | ---: | ---: |
| External transcript input bits | 133,248 | 165,824 |
| Output bits | 28,101 | 33,861 |
| Boolean gates | 25,731,949 | 33,653,671 |
| AND gates | 3,781,853 | 4,954,447 |
| Ciphertext at 16 bytes per AND | 60,509,648 bytes | 79,271,152 bytes |
| Serialized Boolean netlist | 308,895,816 bytes | 403,979,520 bytes |
| Transcript hash rows covered | 401 / 518 | 518 / 518 |
| Nonce predicates | 80 | 109 |
| Combined compact external inputs | 1,311,872 bits | 1,344,448 bits |

V41 netlist SHA-256: `3e5827bdeb45043bccd6f7e9fb9bddaa53d8848097e87383faa707822d519a7a`.

The builder instantiates the exact physical V40 netlist, SHA-256 `2e4fbd353e04cc83e2462cf572b4b9d0a3880a7ef281e4653018e6bae338edf7`. V40's first 256 input wires connect directly to the new prefix's computed chaining value. Its other source bytes retain their established mapping to the existing arithmetic and Merkle replay. The initial 2,048-byte statement cap and V40's cap0 observation use the same input wires.

The prefix contributes 4,104 proof bytes and replaces the previous 32-byte supplied CV. Those bytes comprise three 1,024-byte field slices, 48 round-message scalars, two final zerocheck scalars and 29 eight-byte nonces. A total of 16,580 existing V38 inputs still comes from circuit outputs. V41 also exports its 256-bit prefix handoff and 43 field challenges, adding 5,760 output bits.

The full conditional component ledger moves from 1,077,186,048 to **1,077,187,136 bytes**. The archived ledger already charged all transcript hashes. V41 adds 68 AND gates for its new nonce predicates and their conjunction with V40, which accounts for the 1,088-byte change. The 79,271,152-byte measurement applies to this transcript component. Further arithmetic gates, whole-verifier wiring and security qualification remain part of the larger research task.

## Prefix schedule

| Region | Hash rows | Events | Principal observations |
| --- | ---: | ---: | --- |
| Domain and statement binding | 34 | 5 | Domain, Mixed label, registry digest, count bytes, cap0 |
| Phi8 zerocheck | 55 | 56 | Initial challenge, outer challenge vector, two 64-word slices, 16 rounds, final a and b |
| Lincheck | 28 | 29 | Alpha and beta, eight rounds, 64-word partial vector, final skip |
| Existing V40 | 401 | 567 | Merged opening, assist child and inner opening |

The fixed domain is `pqgc01b/native-profile/v2`. Domain records use opcode 1; protocol labels use opcode 2. The count is the little-endian encoding of 256, `0001000000000000`. The registry digest is `fa5c1de6b16dac27f12145d2cac8ccc5d5daa685c9d9cc5afc8681ebc85b6aa6`, captured independently from the native verifier and pinned as public data.

The binding checkpoint has 48 pending bytes. Zerocheck begins by absorbing its label, samples six initial coordinates with five PoW bits, and samples nine outer coordinates through an ordinary vector call. Two 64-word slices precede the seven-bit skip check. Sixteen two-word rounds each use a two-bit check.

Zerocheck's final a and b form a pending scalar run of length two. The lincheck label flushes this complete run. Lincheck then samples alpha and beta separately with one bit each, processes eight two-word rounds with two-bit checks, absorbs the 64-word partial vector and samples the six-bit skip challenge. The endpoint contains an empty byte buffer and an empty scalar run when V40 begins.

The exported lincheck round challenges retain native sample order. Arithmetic that later consumes the semantic point must apply the upstream reversal. The seven friendly coordinates come from fixed Phi8 embeddings and GHASH constants. Zerocheck's recomputed final c value and the matrix evaluation pairs have separate arithmetic obligations.

## Construction and native evidence

The deterministic construction checked every gate across four fixture lanes. It compared 239,616 new compression-output bits against an independent word-level reference, 112,404 outputs from the embedded V40 circuit and 135,444 final output bits. The honest fixture passes all 109 nonce checks. Separate one-bit changes to an early nonce, shared statement cap and final zerocheck a produce rejection.

The native capture starts after proof generation and before verifier challenger construction. It records 92 prefix TSV rows: 90 protocol events and two state snapshots. The subsequent V40 capture retains its 574 rows, including 567 events and five snapshots. Source-site assertions and wrong-domain rejection passed in the local native run. The prefix endpoint equals V40's complete starting tuple, and the initial cap equals the native opening cap byte for byte.

An independent hook counts the native prefix's compression shapes. Its 117 rows match the physical builder exactly. Adding V39's 196 rows and V40's 205 new rows reproduces every counter, length, flag and count in all three archived Slim/chain arithmetic profiles. The complete comparison includes 22 distinct compression shapes.

The native replay reconstructs the shared V38 input from the serialized transcript outputs, evaluates the pinned 144,752,989-gate V37 arithmetic circuit and checks all three Merkle levels. It passed on its first execution, checking 30,448 captured bytes, all 220 queries, 32,768 cap bits, the 2,048-byte statement-cap alias and all 612 named transcript sources. The reconstructed V38 vector covers 1,241,540 bits. The native residual claim matches across all 256 bits.

| Native case | Transcript nonce conjunction | Arithmetic | Merkle | Combined acceptance |
| --- | ---: | ---: | ---: | ---: |
| Honest proof | 1 | 1 | 1 | 1 |
| First prefix nonce, bit 0 changed | 0 | 0 | 0 | 0 |
| Shared statement cap, bit 0 changed | 0 | 0 | 0 | 0 |
| Final zerocheck a, bit 0 changed | 0 | 0 | 0 | 0 |

The physical transcript replay compared 135,444 native-case output bits and another 135,444 bits from the four saved synthetic fixtures. The modular replay evaluated 193,069,463 Merkle gates alongside the V37 arithmetic circuit.

Four malformed-capture controls rejected an altered initial IV, unequal cap copies, incorrect public geometry and a changed native compression count. The reusable `negative_native_v41.py` harness requires each exact rejection guard and verifies that every original capture file remains unchanged. The hosted native job runs the same controls.

[dependency_v41_receipt.json](dependency_v41_receipt.json) records nine single-bit source controls and seven framing/source mutants. Early message changes propagate into the prefix CV and both later branches. An assist-only mutation preserves the prefix and parent sibling while changing the pending child digest. The framing controls cover domain opcode, registry and count bytes, final a/b order, a detached initial cap, a dropped final scalar run and a slice/scalar grouping error.

## Actual local garbling

All four locked garbler executions passed. The [aggregate local receipt](native_v41_local_receipt.json) retains the construction, dependency and connected native audits with source hashes.

| Measurement | Result |
| --- | ---: |
| Fresh garbling sessions | 4 |
| Ciphertext in each session | 79,271,152 bytes |
| Median garbling | 2,400,372,423 ns |
| Median ordinary evaluation | 1,936,478,260 ns |
| Median GateTrace evaluation | 2,034,340,070 ns |
| Median cached input authentication | 436,286,099 ns |
| Peak process RSS | 891,576,320 bytes |

Each session authenticated 165,824 input wires and 33,861 output wires. Six parser controls passed, along with wrong-bit, wrong-label, wrong-index and wrong-output-commitment rejection. The last three sessions rejected labels from another session. The first session reproduced its ciphertext from the recorded seed and rejected the registered ciphertext mutation, truncation and append cases. Ordinary and GateTrace evaluations matched all expected output bits.

Local builds used Rust 1.100.1 with locked dependencies. The native benchmark, physical construction, connected replay, dependency controls and both receipt audits passed. The V41 hosted workflow passed at commit `9c4119fb72cb5a2c29c5ff11dce2a1c97193ef2f`; its measurements appear below. V40's hosted garbling and native replay are archived in [native_v40_receipt.json](native_v40_receipt.json).

Raw native traces, proof rows and authentication paths remain in the disposable run directory. Committed receipts contain hashes and aggregate verdicts. The hosted workflow uploads these aggregates and reproducible synthetic fixtures while excluding raw native captures and ciphertext files.

## Hosted reproduction

[Run 48430007406](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48430007406) passed both `full-transcript` and `native-connected` at [`9c4119fb72cb5a2c29c5ff11dce2a1c97193ef2f`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/9c4119fb72cb5a2c29c5ff11dce2a1c97193ef2f). [Rust CI 48430007465](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48430007465) passed formatting, all-target tests, Clippy with warnings denied and the transaction fixture inspection.

| Hosted measurement | Result |
| --- | ---: |
| Actual transcript garblings | 4 |
| Median garbling | 2,200,053,385 ns |
| Median ordinary evaluation | 1,645,885,323 ns |
| Median GateTrace evaluation | 1,712,710,390 ns |
| Median input authentication | 513,990,336 ns |
| Peak process RSS | 892,809,216 bytes |
| Ciphertext in each garbling | 79,271,152 bytes |

The hosted native replay reproduced the local event, byte, source and gate counts, including all 518 hash rows and 109 nonce predicates. Its four acceptance cases and malformed-capture controls matched the local results. Both artifact ZIPs were downloaded and independently rehashed; their internal `SHA256SUMS` files also passed. [native_v41_receipt.json](native_v41_receipt.json) archives the measured results and artifact verification. The source bundle includes the hosted receipt alongside the local observations.

## Reproduce

Node 22 and Rust 1.100.1 match the hosted workflow. The local construction also ran on Node 24.22.3. Choose a disposable directory with space for the generated netlists, then run from the repository root:

```bash
work=/absolute/path/to/v41-work
mkdir -p "$work"
d=integrations/flock-gym
node "$d/mixed675_bristol.mjs" "$work/f128.bristol" > "$work/f128-construction.json"
node --max-old-space-size=4096 "$d/inner_transcript_v39.mjs" "$work" "$work/f128.bristol" > "$work/v39-construction.json"
node --max-old-space-size=4096 "$d/merged_transcript_v40.mjs" "$work" "$work/inner-transcript.pqgcpb" > "$work/v40-construction.json"
node --max-old-space-size=4096 "$d/full_transcript_v41.mjs" "$work" "$work/merged-transcript.pqgcpb" > "$work/construction.json"
node "$d/dependency_v41.mjs" "$work/full-transcript-fixtures.json" > "$work/dependency.json"
diff -u "$d/dependency_v41_receipt.json" "$work/dependency.json"
sha256sum "$work/full-transcript.pqgcpb"
```

The [workflow](../../.github/workflows/pqgc01b-flock.yml) contains the complete locked builds, pin checks, arithmetic regeneration, receipt comparison and artifact steps. Its `full-transcript` job builds the garbler at sidecar commit `795666a6ab0912b876aad3ef35b7f9dc187574dc` with GSV revision `af374b4a5bb5a805ecaea749c61ff446986e8f10`. It runs four fresh garbling sessions. The `native-connected` job regenerates the same transcript circuit, instruments the pinned Flock checkout and compares the physical replay with the actual verifier.

[sources_v41.zip](sources_v41.zip) packages the V41 source overlay and aggregate receipts for the pinned V40 base `12f8e07c3d3b73422963e3c4ca2f3718f680a65c`. The ZIP includes a manifest with SHA-256 for every member and the exact base dependency. [sources_v41_receipt.json](sources_v41_receipt.json) records its archive hash. `python3 integrations/flock-gym/make_bundle_v41.py` rebuilds it with sorted paths and fixed timestamps; raw native proof data, ciphertexts and generated netlists stay outside the archive.

The native replay command is:

```bash
node --max-old-space-size=4096 "$d/replay_native_v41.mjs" \
  "$work/native" "$work" "$work/netlists/v37-connected.pqgcpb" \
  3e5827bdeb45043bccd6f7e9fb9bddaa53d8848097e87383faa707822d519a7a
```

## Remaining verifier work

Transcript provenance now extends from the fixed initialization through the final pending child digest. The earlier zerocheck and lincheck equalities still need physical acceptance gates. Remaining work also includes ring-switch claim checks, the merged running claim and endpoint, multipoint and anchor endpoints, and matrix discharge. The existing target multiplier remains conservatively charged in the ledger.

V42 should begin with the fixed Phi8 zerocheck module. Its two 64-word messages, 16 round pairs and final a/b already share V41 input wires; all required random challenges are derived outputs. The module can compute C(z), reconstruct the initial AB claim, replay the weighted quadratic rounds and enforce the final product equality. C(z) should flow directly into later lincheck arithmetic or be compared with the corresponding proof field. Exact native parity requires the interpolation branch for challenges on the Phi8 nodes and the upstream zero-input inverse behavior. The semantic challenge order also needs a direct check.

The current garbler uses 16-byte labels and AES-CCR. Whole-verifier garbling, malicious-garbling qualification, label acquisition and post-quantum security qualification remain open. The complete source and aggregate receipts establish the fixed circuit's measured behavior within this scope.
