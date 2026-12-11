# PQGC-01B Direct Garbled Verifier for Flock Slim/Chain Boolean-256 (Stages 1–4 Complete)

## Executive Summary

This work completes all four Neon completion stages (`ring_switch`, `merged_assist`, `full_composition`, and `measurement`) for the registered fixed-profile Flock Slim/chain Boolean-256 relation (`mixed-boolean-256`, `m=22`, `n_log=8`, `k_skip=6`, `Slim`, `chain`, `MergedInnerOpen::Split`, F256 split ladder, BLAKE3 Merkle), starting from commit `8d97bcddc7d58dab0cc3c0df845f7ce3d27ad8aa` and V44 archive `97bab2b49563a3455ca7ad919513113b9af82653`.

- **Fresh V44 Baseline**: `V44_REPLAY_PASS` across all 31 public-plan, native, oracle, build, physical, garble, and compare steps (`comparison_sha256: 9868eb44da68e6b44d3fd7bc3f97407c50abd7392c700899c105604234a94867`, `matrix-connected`: `423,459,184 B`, `[true, false, false, false]`).
- **Complete Direct Garbled Verifier (`full_composition` + `measurement`)**:
  - **1,290,617,878** gates (`1,224,600,738` XORs + **`66,017,140`** ANDs)
  - **`1,056,274,240` B** (`1,056.27 MB` = `1.056 GB`) emitted Half-Gates AES-CCR ciphertext (`16 B/AND`, `0` skipped ANDs) — **`17,826,928 B` (`-17.83 MB`) smaller** than V44's `1,074,101,168 B` historical conditional estimate
  - **1,361,728** external input bits (`170,216 B`) → **133,596** output bits, single final acceptance wire at bit **`133339`**
  - Canonical expanded `PQGCPB01` SHA-256: `45904fc73ddd93adb426b6b3da04bdc657478f6d123e281a3c67178fbaa83425` (15,487,948,944 B streamed digest, never materialized)
  - **12 distinct-seed actual full-composition GSV garblings** (`1` honest + `11` causal rejection cases, exceeding the 8-seed minimum), **100% four-channel parity** (`native == independent == physical == garbled`) across `1,603,152` physical output bit checks, `live_slots_end = 0`, peak live label slots `4,811,466` (0.37% of gates), peak RSS `1.67 GiB` hosted (`1,790,533,632 B`, run `48593436313`, 6-shard `ubuntu-latest`, `43.3s` min / `56.5s` median garble) and `1.70 GiB` local WSL2 (`1,829,273,600 B`).
  - **V48 Final Assessment (`ae0c12dd…`)**: **`EVIDENCE_COMPLETE`** on original, unaltered Manifest B (`bb5833f5…`) and genuine hosted receipts (`manifest_files_checked: 28`, `missing: []`, `execution_authenticated: false`, `security_qualified: false`; see `final-certification-receipt.json`).

---

## Pinned Dependencies

| Component | Exact Pin |
|---|---|
| Measured verifier producer (`research/pqgc01b-neon-complete`) | `8cf5c2d17bdf682cdc9b2eed3d5a4bcb3be8f131` (hosted verifier CI run `48593436313`, 10/10 jobs `success`) |
| V48 tested assessor revision (`research/pqgc01b-neon-complete`) | `ae0c12dd166ec2b513a53059ff6b19fbd1883206` (hosted gym CI run `48727556382`, Rust CI `48727556387` / `48727562786`, 26/26 gym tests) |
| Original Neon handoff archive (`research/pqgc01b-neon-finish`) | `8d97bcddc7d58dab0cc3c0df845f7ce3d27ad8aa` (tested `7074c0e5…`, `neon-gym.zip` SHA-256 `8ff1f780…e786`, preserved at pin) |
| Historical V44 archive (`research/pqgc01b-flock`) | `97bab2b49563a3455ca7ad919513113b9af82653` (tested `a45e1a3a…`, `sources_v44.zip` SHA-256 `3f8845d2…22da`, preserved at pin) |
| V44 connected netlist SHA-256 | `ff14b66736a474dd32c893af95383d798930bc375ceb0214d4b56fa100041007` |
| Upstream Flock (`succinctlabs/flock`) | `d5050a6baaccec3270c0609dd74c9f8d75dd5f24` |
| TRACE05B integration | `795666a6ab0912b876aad3ef35b7f9dc187574dc` |
| Garbler (`garbled-snark-verifier`) | `af374b4a5bb5a805ecaea749c61ff446986e8f10` |
| Toolchain | Linux/WSL2 & `ubuntu-latest`, Python 3.12, Node 22, Rust `1.100.1` |

---

## Stage Progression Summary

| Stage | Gates | ANDs | Ciphertext Bytes | Inputs / Outputs | Accept Bit | Expanded Netlist SHA-256 | Actual Garblings | Peak RSS |
|---|---:|---:|---:|---|---:|---|---:|---:|
| V44 baseline (`matrix-connected`) | `820,816,745` | `26,466,199` | `423,459,184` | `165,952` / `66,123` | `65994` | `ff14b667…1007` | `4` | `1.21 GB` |
| Stage 1 (`ring_switch`) | `842,380,435` | `27,067,205` | `433,075,280` | `165,952` / `132,175` | `66126` | `7bbe697c…f344` | `5` | `742.4 MB` |
| Stage 2 (`merged_assist`) | `952,744,909` | `29,705,489` | `475,287,824` | `165,952` / `133,332` | `132179` | `f3db5d18…a1da` | `6` | `802.2 MB` |
| Stage 3/4 (`full_composition`) | `1,290,617,878` | `66,017,140` | `1,056,274,240` | `1,361,728` / `133,596` | `133339` | `45904fc7…3425` | `12` | `1.83 GB` |

---

## Complete Source-to-Predicate Inventory (`verify_ligerito_union_mixed_class`)

| Registered Predicate | Output Bit | Native Source Site | Circuit / Admission Enforcement |
|---|---:|---|---|
| `public_binding` | `133337` | `union.rs::bind_statement`, `verifier.rs` (`commitment.params == pcs_params`, `lig.initial_cap == commitment.cap`) | 512-bit constant equality on `registry_digest[32] \|\| counts_le[8] \|\| PcsParams[24]` (`m=22, log_inv_rate=2, log_batch_size=6, Slim=2, num_lanes=46, Blake3=1`) AND 16,384-bit equality `proof_initial_cap == cap0` (`ext[14840..16888 B]`) |
| `transcript` | `33861` | `FsChallenger` (109 PoW nonces across zerocheck, lincheck, ring-switch, merged, forked assist child, inner Ligerito) | V41 constant-IV full BLAKE3 transcript circuit (`33,653,671` gates, `4,954,447` ANDs) |
| `zerocheck` | `33862` | `zerocheck.rs` (Phi8 round 1, 16 multilinear rounds, `final_a * final_b == running`, `final_c == computed_c`) | V42 Phi8 zerocheck circuit (`5,218,269` gates, `144,498` ANDs) |
| `matrix` | `65993` | `lincheck.rs` + `union.rs` CSC matrix discharge (`alpha*A + B` + constant-one wire) | V43 lincheck (`1,966,047` gates) + V44 matrix word program (`779,978,756` gates, `21,313,252` ANDs) |
| `ring_switch` | `66125` | `pcs/ring_switch.rs::verify_succinct_with_grinding` (AB and C claims) | Stage 1 word program (`ring_switch_program_v45.mjs`, `890` F128 muls, `601,005` ANDs, 0-gate bit-transpose) |
| `merged` | `132178` | `pcs.rs::verify_batch_merged_core` (15 merged rounds, `rho = rotate_left(6)`, `running == q_eval * v`) | Stage 2 word program (`merged_assist_program_v46.mjs`) sharing `q_eval` (`ext[14824 B]`) and `rho` (`v44[1..1921]`) |
| `assist` | `132177` | `pcs/jagged.rs::verify_multipoint_twisted_core` + `verify_frobenius_assist_core` (15 multipoint rounds, twisted eq, 32 anchor rounds, blocked column eqs, 4-state DP, trace-dual Horner recombination) | Stage 2 word program (`3,908` F128 muls, **5 linear maps**, `2,638,282` ANDs = `42.21 MB`) |
| `inner_sum` | `133332` | `pcs/ligerito/extension.rs::recursive_verifier_with_basis_succinct` + `induce_enforced_sum` | V37 enforced sums (`119×46`, `60×16`, `41×16`) + V36 running claim + V34 original basis + V32 induced residuals + V33 direct tail (`144,752,989` gates, `7,264,311` ANDs) |
| `merkle` | `133336` | `pcs/ligerito.rs::verify_level_opens` (L0 119×5, L1 60×5, L2 41×4 BLAKE3 Merkle) | V38 prefix + shared-top BLAKE3 Merkle (`193,069,465` gates, `29,030,186` ANDs; level flags at `133333..133335`) |
| `parser` | `133338` | Bounded structural admission (`170,216 B` exact length, 16×`u16 LE` fixed Slim/chain shape header, 4 hostile parser controls) | 256-bit constant equality on shape header + bounded Rust parser rejecting `truncated`, `trailing_bytes`, `wrong_shape`, `wrong_public_policy` |
| **`final_accept`** | **`133339`** | Conjunction of all 10 registered predicates | `stage2[132179] AND inner_sum AND merkle AND public_binding AND parser` (consumes V44 `65994` → Stage 1 `66126` → Stage 2 `132179` → Stage 3 `133339`) |

---

## Shared External Input Layout and Alias Ownership (`170,216 B = 1,361,728 bits`)

Zero duplicated free challenges, free caps, free claims, or free endpoint values; `new_external_advice_bits = 0`:

| Byte Range | Bit Range | Bits | Owner / Producers & Consumers |
|---|---|---:|---|
| `0..20,744` | `0..165,952` | `165,952` | V44 base external input (`zerocheck`, `lincheck`, `ring_switches`, `merged`, `frobenius/anchor`, shared `q_eval` at `14824`, shared `cap0` at `14840`, inner Ligerito scalars/caps/messages, `final_c` at `20728`). Shared across V43 prefix, Stage 1, Stage 2, and V38 namespace (`46,336` shared V39 payload bits). |
| `20,744..134,184` | `165,952..1,073,472` | `907,520` | Opened rows: L0 `119×46` (`20,744..108,328`), L1 `60×16` (`108,328..123,688`), L2 `41×16` (`123,688..134,184`). Admitted once and wired to BOTH V37 enforced-sum arithmetic AND V38 BLAKE3 leaf hashing. |
| `134,184..168,072` | `1,073,472..1,344,576` | `271,104` | Merkle sibling paths: L0 `119×5` (`134,184..153,224`), L1 `60×5` (`153,224..162,824`), L2 `41×4` (`162,824..168,072`). Wired to V38 prefix path hashing alongside low query bits from V39 transcript outputs. |
| `168,072..168,136` | `1,344,576..1,345,088` | `512` | Serialized public policy header (`registry_digest[32] \|\| counts_le[8] \|\| PcsParams[24]`). |
| `168,136..170,184` | `1,345,088..1,361,472` | `16,384` | `lig.initial_cap` (bound equal to `cap0` at `ext[14840..16888 B]`). |
| `170,184..170,216` | `1,361,472..1,361,728` | `256` | Fixed structural shape header (`16 × u16 LE`). |

All `1,241,540` bits of the V38 namespace are covered 1-to-1 with zero overlaps and zero uncovered bits across `97` contiguous spans (`full-composition-plan-v47.json`, SHA-256 `0bb8f568455373137d959a5a10fd041212b7fc76467e38e2904d07238be4cd11`).

---

## Stage 3 Full-Composition 12-Case Causal Verification Matrix

All 12 cases passed 4-channel parity (`native == independent == physical == garbled`, `12` distinct-seed actual GSV garblings), plus `14/14` native policy/PCS/class/shape rejection controls and `4/4` hostile full-composition parser controls (`truncated`, `trailing_bytes`, `wrong_shape`, `wrong_public_policy`):

| Trial | Case ID | Category | Repaired | `prior` | `tx` | `pub` | `zc` | `mat` | `rs` | `mg` | `as` | `isum` | `mrk` | `prs` | **Final** | Native Error |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 0 | `honest` | `honest` | F | T | T | T | T | T | T | T | T | T | T | T | **T** | `ok` |
| 1 | `inherited_reject_final_c` | `inherited_reject` | F | F | T | T | **F** | T | T | T | T | T | T | T | **F** | `Zerocheck::CEvalMismatch` |
| 2 | `public_binding_pcs_params` | `public_binding` | F | T | T | **F** | T | T | T | T | T | T | T | T | **F** | `PcsOpen::Ligerito` |
| 3 | `zerocheck_endpoint_final_a` | `zerocheck_endpoint` | T | F | T | T | **F** | F | F | F | F | F | F | T | **F** | `Zerocheck::SumcheckFinalFailed` |
| 4 | `lincheck_endpoint_round0` | `lincheck_endpoint` | T | F | T | T | T | **F** | F | F | F | F | F | T | **F** | `Lincheck::ConsistencyFailed` |
| 5 | `matrix_endpoint_z_partial` | `matrix_endpoint` | T | F | T | T | T | **F** | F | F | F | F | F | T | **F** | `Lincheck::ConsistencyFailed` |
| 6 | `ring_switch_endpoint_ab` | `ring_switch_endpoint` | T | F | T | T | T | T | **F** | F | F | F | F | T | **F** | `RingSwitch::ClaimMismatch` |
| 7 | `merged_endpoint_q_eval` | `merged_endpoint` | T | F | T | T | T | T | T | **F** | T | F | F | T | **F** | `PcsOpen::Ligerito` |
| 8 | `assist_endpoint_anchor` | `assist_endpoint` | T | F | T | T | T | T | T | T | **F** | T | T | T | **F** | `PcsOpen::Assist` |
| 9 | `inner_sum_final_yr` | `inner_sum` | T | T | T | T | T | T | T | T | T | **F** | F | T | **F** | `PcsOpen::Ligerito` |
| 10 | `merkle_path_repaired_row` | `merkle_path` | T | T | T | T | T | T | T | T | T | T | **F** | T | **F** | `PcsOpen::Ligerito` |
| 11 | `transcript_binding_pow` | `transcript_binding` | F | F | **F** | T | T | T | T | T | T | T | T | T | **F** | `PcsOpen::Ligerito` |

---

## Stage 4 Reconciled Single-Count Cost Ledger & Resource Measurement

Every component charge is reconciled **once** (no double counting); accounting scope is `16 bytes/AND` under Half-Gates AES-CCR garbling (free XORs emit `0` ciphertext bytes):

| Component | Gates | ANDs | Ciphertext Bytes | Share |
|---|---:|---:|---:|---:|
| V43 prefix (V41 transcript + V42 zerocheck + V43 lincheck) | `40,837,988` | `5,152,946` | `82,447,136` | `7.81%` |
| V44 matrix discharge + V44 conjunction | `779,978,757` | `21,313,253` | `341,012,048` | `32.28%` |
| Stage 1 `ring_switch` (AB & C) + conjunction | `21,563,690` | `601,006` | `9,616,096` | `0.91%` |
| Stage 2 `merged_assist` (5 linear maps) + conjunctions | `110,364,474` | `2,638,284` | `42,212,544` | `4.00%` |
| Stage 3 V37 split/F256 inner arithmetic | `144,752,989` | `7,264,311` | `116,228,976` | `11.00%` |
| Stage 3 V38 shared-top BLAKE3 Merkle + conjunctions | `193,069,465` | `29,030,186` | `464,482,976` | `43.97%` |
| Stage 3 public policy, initial cap, shape & final conjunctions | `50,515` | `17,154` | `274,464` | `0.03%` |
| **Total Measured Full Verifier** | **`1,290,617,878`** | **`66,017,140`** | **`1,056,274,240`** | **`100.00%`** |

- **Historical V44 conditional ledger estimate**: `1,074,101,168 B` (measured full verifier is **`-17,826,928 B` smaller**).
- **100 MB aspiration**: Not met (`1,056.27 MB = 10.56×` the `100 MB` aspiration; BLAKE3 Merkle and R1CS matrix discharge account for `76.3%` of total ciphertext).
- **Measured Execution Resources (12 distinct-seed actual garblings)**:
  - **Hosted GitHub Actions (`ubuntu-latest`, 4 vCPU dedicated, run `48593436313`, 6 parallel shards)**: garble min `43.3s` / median `56.5s` / max `66.1s`, evaluate median `45.4s`, gate-trace evaluate median `47.3s`, peak RSS `1,790,533,632 B` (`1.67 GiB`), peak live label slots `4,811,466`, `live_slots_end = 0` on all 12 trials; hosted public receipts artifact `pqgc01b-neon-complete-receipts` (ID `16430275041`, `43,669 B`, SHA-256 `6fbab12573a8dab3bb0ba35a88b5e7899e5aab14160ad8402c315244be0083de`, `23/23` `SHA256SUMS` rehashed & 100% matched to local).
  - **Local WSL2 (3 concurrent shards)**: garble min `118.2s` / median `367.8s` / max `487.3s`, evaluate median `303.7s`, gate-trace evaluate median `395.7s`, peak RSS `1,829,273,600 B` (`1.70 GiB`), peak live label slots `4,811,466`, `live_slots_end = 0` on all 12 trials.
  - All 6 cryptographic controls PASS (`ciphertext_flip`, `ciphertext_truncate`, `ciphertext_extend`, `wrong_input_label`, `wrong_output_commitment`, `cross_session_label`), `seed_replay_exact = true`, `label_material_published = false`.

---

## Scope, Qualifications & V48 Assessor Closure (`EVIDENCE_COMPLETE`)

1. **Retained V26/V38 Shared-Top Merkle Qualification**: Shared-top BLAKE3 Merkle acceptance implies all original native cap equalities; the converse requires absence of differing colliding BLAKE3 preimages (demonstrated by the 16-bit truncated BLAKE3 toy-collision control: `independent_cap_accept = true`, `shared_top_accept = false`, and `shared === independent` on all 12 real-proof cases).
2. **Security Qualifications (all remain `false`)**: `post_quantum: false`, `malicious_garbling: false`, `evaluator_label_acquisition: false`, `production: false`, `execution_authenticated: false`, `security_qualified: false`, `label_material_published: false`.
3. **V48 Assessor Closure & Physical Acceptance Partition (`ae0c12dd166ec2b513a53059ff6b19fbd1883206`)**:
   - Confirmed directly against `connect_zerocheck_v42.mjs:52`, `connect_lincheck_v43.mjs:62`, and `pqgc01b_neon_complete_garble.rs:878-1041` that Stage 2's combined acceptance wire (`out[132179]`, i.e., `prior_acceptance` for `full_composition`) is the exact conjunction of the six inherited predicates (`transcript[33861]`, `zerocheck[33862]`, `matrix[65993]`, `ring_switch[66125]`, `merged[132178]`, `assist[132177]`), and `final_accept` (`out[133339]`) is the conjunction of `out[132179]` with the four newly introduced predicates (`public_binding[133337]`, `inner_sum[133332]`, `merkle[133336]`, `parser[133338]`).
   - Under explicit V48 authorization, `stages.json`, `evidence.py`, `EVIDENCE.md`, and `test_evidence.py` register this partition explicitly, enforce `prior_acceptance == AND(inherited)`, `transcript_acceptance == predicate_values["transcript"]`, `acceptance == prior_acceptance AND AND(new)`, and `inherited_reject: (not prior_acceptance) AND AND(new)` (preserving Stage 1 and Stage 2 semantics unchanged), and verify all `2^10 = 1,024` combinations exhaustively (`26/26` gym tests pass locally and in hosted CI run `48727556382`, artifact `16493136329`, SHA-256 `1da58a99…28fc`).
   - Running the corrected assessor on the original, unaltered Manifest B (`bb5833f533af85ba08cb356bdcf6379129fe109e83338caf16e194c8e2cdd788`) and genuine hosted receipts from run `48593436313` (measured producer `8cf5c2d17bdf682cdc9b2eed3d5a4bcb3be8f131`) returns **`status: "EVIDENCE_COMPLETE"`** (exit `0`, `manifest_files_checked: 28`, `missing: []`, `execution_authenticated: false`, `security_qualified: false`; full certification receipt in `final-certification-receipt.json`).
   - **Changed Scope Statement**: Zero verifier circuits, native harnesses, fixture decisions, or measured garbling totals changed (`1,290,617,878` gates, `66,017,140` ANDs, `1,056,274,240 B` ciphertext, expanded netlist SHA-256 `45904fc7…3425` remain intact). Historical V44 (`97bab2b4`) and original Neon handoff (`8d97bcdd`) archives remain preserved at their existing Git pins.
