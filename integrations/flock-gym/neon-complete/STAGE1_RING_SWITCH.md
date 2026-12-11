# Stage 1 (`ring_switch`) Milestone Report

## Scope and Pinned Provenance

- **Relation**: Fixed Flock Slim/chain Boolean-256 (`m=22`, `n_log=8`, `k_skip=6`, `MergedInnerOpen::Split`, F256 split ladder, BLAKE3 Merkle).
- **V44 Baseline Archive**: `97bab2b49563a3455ca7ad919513113b9af82653` (freshly replayed locally: `V44_REPLAY_PASS`, `comparison_sha256: 9868eb44da68e6b44d3fd7bc3f97407c50abd7392c700899c105604234a94867`, `matrix-connected` `423,459,184 B` ciphertext, `combined_accept: [true, false, false, false]`).
- **Parent Netlist Digest**: `ff14b66736a474dd32c893af95383d798930bc375ceb0214d4b56fa100041007` (`820,816,745` gates, `26,466,199` ANDs, parent acceptance bit `65994` consumed).
- **Pinned External Dependencies**:
  - `succinctlabs/flock@d5050a6baaccec3270c0609dd74c9f8d75dd5f24`
  - `trace05b@795666a6ab0912b876aad3ef35b7f9dc187574dc`
  - `garbled-snark-verifier@af374b4a5bb5a805ecaea749c61ff446986e8f10`

## Verified Stage 1 (`ring_switch`) Construction and Bindings

- **Word Program**: `ring_switch_program_v45.mjs` (`ring-switch-program-v45.json`, SHA-256 `ced100f36ced35111a09d1a1872aa66509a64b77959e20f6682e44e25e684824`).
- **New External Input Bits**: `0` (all operands aliased to V44 external bytes and V43/V44 output wires).
- **Bindings**:
  - Claim 0 (AB): `z_skip` = `v44[49481..49609]`, `x_outer[0]` = `v44[49609..49737]`, `value` = `v44[51657..51785]`, `s_hat_v[128]` = `ext[4104..6152 B]`, `ring_r_0[7]` = `v44[17477..18373]`.
  - Claim 1 (C): `z_skip` = `v44[51785..51913]`, `x_outer[0]` = `v44[51913..52041]`, `value` = `v44[53961..54089]`, `s_hat_v[128]` = `ext[6160..8208 B]`, `ring_r_1[7]` = `v44[18373..19269]`.
  - Pure 0-gate bit-transpose (`opcode 4`, matching `tensor_algebra_transpose`).
  - Consumes V44 combined acceptance bit `65994` (`stage1_combined_accept = v44[65994] AND claim_eq_0 AND claim_eq_1` at bit `66126`), preserving all `66,123` V44 output bits unchanged.

## Exact Measured Counts and 4-Channel Parity

| Metric | Value |
|---|---|
| Standalone `ring_switch` F128 muls | `890` (`445` per claim) |
| Standalone `ring_switch` gates / ANDs | `21,563,689` / `601,005` (`9,616,080 B`) |
| Connected Stage 1 total gates | `842,380,435` (`815,313,230` XORs + `27,067,205` ANDs) |
| Connected Stage 1 ciphertext bytes | `433,075,280 B` (`16 B/AND`, `0` skipped ANDs) |
| Expanded PQGCPB01 SHA-256 | `7bbe697c2b62552dd5f4f7e9c788d21c71723fc4cc06ab3efc6f183eb6ebf344` |
| Input / Output bits | `165,952` / `132,175` (acceptance bit `66126`, `ring_switch` bit `66125`) |
| Output contract SHA-256 | `046f709ae4f68bdb0bd745269ee33dcefa283ad81ac60e7da7937a296c647b58` |
| Standalone native ring-switch controls | `12/12` PASS (Phi8 nodes 0/1/31/63, generic skip, zeros, ones, high-bit, transpose bases, claim mismatch, invalid grinding) |
| Connected 4-channel cases | `5/5` PASS (`native == independent == physical == garbled`, `660,875` physical output bit checks, `5` distinct-seed actual GSV garblings, peak RSS `742,408,192 B`, `live_slots_end = 0`) |

### Connected Stage 1 Case Summary

| Trial | Case ID | Category | Repaired | Prior | Transcript | `ring_switch` | Accept |
|---:|---|---|---:|---:|---:|---:|---:|
| 0 | `honest` | `honest` | false | true | true | true | **true** |
| 1 | `inherited_reject_final_c` | `inherited_reject` | false | false | true | true | **false** |
| 2 | `claim_mismatch_ab` | `claim_mismatch` | true | true | true | false | **false** |
| 3 | `claim_mismatch_c` | `claim_mismatch` | true | true | true | false | **false** |
| 4 | `invalid_grinding_ring0` | `invalid_grinding` | false | false | false | true | **false** |

## Scope & Qualifications

- Security flags remain `false`: `post_quantum: false`, `malicious_garbling: false`, `evaluator_label_acquisition: false`, `production: false`.
- Stage 2 (`merged_assist`), Stage 3 (`full_composition`), and Stage 4 (`measurement`) actual garblings and hosted CI verification follow in subsequent commits on this branch.
