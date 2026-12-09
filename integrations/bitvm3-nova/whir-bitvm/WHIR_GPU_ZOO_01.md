# WHIR-GPU-ZOO-01 — Fresh Small Proof Factory Report

> **Research artifact scope:** Synthetic public fixtures only. `production_ready: false`, `funded_verdict_binding: false`. Open BitVMArena verifier-zoo cells remain explicitly open. Zero private keys, credentials, real financial records, private witnesses, garbling seeds, secret labels, or large proving keys are published.

## 1. Provenance, Branches, Binaries & Lockfiles

All work ran on isolated branches named `research/whir-gpu-zoo-01` across the three repositories, with zero changes to `Cargo.lock` files or existing `receipts/trace06b_terminal_manifest.json` / `BitVMArena/verifier_zoo/catalog.json` pins:

| Repository | Branch | Parent Commit | Feature Commit |
|---|---|---|---|
| `patrickdugan/SatsHedgeZero` (prover + CPU verifier) | `research/whir-gpu-zoo-01` | `139334fc4d3c3c3cdb1200e24ebabc79b9f915e1` | `db3711d4cc9410136116bd3f227ce93f725898bc` |
| `patrickdugan/zk-rusto-no-bitcoino` (factory + Trace-VM V2 audit) | `research/whir-gpu-zoo-01` | `c206024010dd04d505f89e2802d5b4b87a0e8574` | `ba932e6be294bc3a48b1f990b5f5a727b6a842e1` (pipeline/audit) + export commit |
| `patrickdugan/BitVMArena` (offline consumer) | `research/whir-gpu-zoo-01` | `17c52a4159b5e016ed22fcaa2b6c1c6e19aa323c` | `research/whir-gpu-zoo-01` HEAD |

### Distinct Binaries & Lockfile SHA-256 Digests

- **Pure-CPU verifier/prover binary** (`whir_shard_prover_cpu`, `--release --locked`, zero `--features gpu`):
  - SHA-256: `7f578d471588ebdace5f10ae6111ddd03f8e54d8df96330dcc4ba5d2197ad025`
  - `ldd` audit: **zero CUDA / NVIDIA linkage** (`linux-vdso`, `libc`, `ld-linux`, `libgcc_s` only). Refuses `--backend gpu`.
- **GPU prover binary** (`whir_shard_prover_gpu`, `--release --locked --features gpu`):
  - SHA-256: `9ecd01e76cdc4d6417645d350f34ec4d6daaa54755e0d078d7c4e2acbb2a89d4`
  - Links `libcudart.so.12`. Refuses `warm-worker --role verifier --backend gpu`; GPU cap overflow fails closed without CPU fallback.
- **Lockfiles (all unchanged from pinned parents)**:
  - `SatsHedgeZero/research/whir_batch_settlement/Cargo.lock`: `44d52d5ee82fca88a1b3a7e7027f5bb2925865ff270f1d559110e7552507b1f3`
  - `SatsHedgeZero/research/whir_gpu_bench/Cargo.lock`: `363e13fc9faa8758825af6df1b21add80a6b9bf378138e88db085d69d63ba17d`
  - `zk-rusto-no-bitcoino/integrations/bitvm3-nova/whir-bitvm/Cargo.lock`: `f7ca01d137ac6b46bf9e01b2dd91d66bed0828725be25e2b5c10d760f47e7ef4`
- **Frozen generation manifest**: `receipts/whir_gpu_zoo_01_generation_manifest.json` (`sha256: 26c385c21ce18d10e1b04be6b563e414aa4e5b6673c436198073e1f86f046538`).

### Pinned Relation, Profile & Verifying Key Identities

| VK ID | Relation ID | Profile / Security | Constraints | VK SHA-256 | Full `.vk.bin` Size |
|---|---|---|---:|---|---:|
| `shz_anchor_gc1` | `lnmarkets/sha256-transcript-accounting/v2#journal_anchor` | `r1_f6_4_p16-116b-johnson/v1` (116-bit `JohnsonBound`) | ~221,850 | `718d6ab098baf799f4978e296baff501283592cae2b2a9d9fba936eafa8abdce` | 24.3 MiB |
| `shz_shard_k1_gc1` | `shz-k1-clearing-spark-r1cs/v1` | `r1_f6_4_p16-116b-johnson/v1` (116-bit `JohnsonBound`) | 443,699 | `2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271` | 48.9 MiB |
| `exp_micro_conservation_v1_gc1` | `experimental/sha256-conservation-micro/v1` | `exp_micro_r1_f6_4_p16-116b-johnson/v1` (116-bit `JohnsonBound`, **non-SHZ**) | 62,888 | `1bff8ea5147ced6f808a30808f8c4dc32fe1a0cce792ac58fd5122c8db273d63` | 5.7 MiB |

Trace-VM V2 SHZ `k=1` program identity matches the pinned verifier zoo baseline:
- `program_id`: `f1a9174352fcebe64bd0cced6a47f05d075e2c8946b7f435609fc703863985d6`
- `code_root`: `2ac9369ae9defeffdb95e43a0bed9847ffd44bf4bf1740d6ebde557567c7386d`

---

## 2. Compute Envelope, Key-Cache v3 & Concurrency Calibration

- **Hardware**: Local NVIDIA GeForce RTX 5080 Laptop GPU (16,303 MiB VRAM) under WSL2 (`Ubuntu-24.04`); **zero paid cloud resources**.
- **Enforced limits**: `<= 12,288 MiB` GPU VRAM (dynamically reduced when other workloads occupy the GPU), `<= 6,144 MiB` aggregate host process-tree RSS, explicit admission (`admit_whir_budget`) and live tree enforcement (`ProcessTreeMemoryEnforcer`).
- **Hardened key-cache v3** (kept outside Git): atomic `*.vk.bin` + `*.pk.bin` + `*.meta.json` publication binding schema version, relation digest, config digest, and VK SHA-256.
  - Across all 68 GPU SHZ `k=1` shard provings: **1** initial cold key-cache setup miss, **67** disk key-cache hits (**59** warm in-memory worker key hits).
  - Across all 40 GPU SHZ anchor provings: **1** initial cold setup miss, **39** cache hits.

### Concurrency Sweep (6 `k=1` Shards per Point, Hard Cap 6,144 MiB Host RSS / 12,288 MiB VRAM)

| Workers (`p`) | CPU Threads / Worker | Wall (s) | Throughput (shards/min) | Mean Warm Prove (s) | Peak Aggregate Host RSS (MiB) | Host RSS Headroom (MiB) | Peak VRAM Delta (MiB) | Status |
|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | 4 | 27.371 | 13.15 | 3.235 | 1,719.3 | 4,424.7 | 6,119 (incl. transient host load) | Admitted |
| 2 | 2 | 26.860 | 13.40 | 5.252 | 3,333.0 | 2,811.0 | 2,098 | Admitted |
| **3 (selected)** | **2** | **20.486** | **17.57** | **5.205** | **4,976.6** | **1,167.4** | **1,461** | **Recommended** |

Calibrated concurrency `p=3, T=2` delivered **17.57 shards/min** (`+33.6%` over `p=1, T=4`) while staying `1,167.4 MiB` under the 6 GiB aggregate host RSS ceiling and well inside the 12 GiB VRAM cap.

---

## 3. Fresh Synthetic Proof Corpus (Stage A, Stage B & Experimental Micro)

Eight disjoint semantic families were frozen before proving:
- **Calibration families (`F01`–`F05`)**: `F01_balanced_par`, `F02_asymmetric_skew`, `F03_dust_boundary_min_fee`, `F04_high_value_multi_btc`, `F05_deep_outcome_tree`.
- **Complete held-out families (`F06`–`F08`)**: `F06_heldout_stress_fees`, `F07_heldout_multi_outcome_skew`, `F08_heldout_mixed_batch`.

Every synthetic batch passed `shz-nova-bitvm` native accounting checks (`encode_batch` → `decode_batch` → `verify_batch` → `verify_expected_journal` → `NovaExpectedStatement::from_verified_batch`) prior to proving.

### Corpus Inventory

| Segment | Batches | Independent Statement Roots | Anchor Proofs | `k=1` Shard Proofs | Proving Backend | Cold CPU Verified |
|---|---:|---:|---:|---:|---|---:|
| Stage A: 1-row (`zoo_1r_00`..`07`, 1/family) | 8 | 8 | 8 | 8 | GPU (`p=1, T=4`) | 16 / 16 |
| Stage A: Matched CPU parity controls (`zoo_1r_00`, `zoo_1r_05`) | 2 | *(parity control)* | 2 | 2 | Pure CPU (`4T`) | 4 / 4 |
| Stage B: Expanded 1-row (`zoo_1r_08`..`31`, 3/family) | 24 | 24 | 24 | 24 | GPU (`p=3, T=2`) | 48 / 48 |
| Stage B: 8-row `k=1` (`zoo_8r_00`..`03`, 2 cal + 2 held-out) | 4 | 4 | 4 | 32 | GPU (`p=3, T=2`) | 36 / 36 |
| Stage B: Repeated proving observations (`zoo_1r_00_rep`, `zoo_1r_05_rep`) | 2 | *(tracked separately)* | 2 | 2 | GPU | 4 / 4 |
| **SHZ Settlement Total** | **40** | **36 distinct** | **40** | **68** | **104 GPU / 4 CPU** | **108 / 108** |
| Experimental Micro (`experimental/sha256-conservation-micro/v1`) | 5 | 4 distinct (+1 CPU parity) | — | 5 *(micro)* | 4 GPU / 1 CPU | **5 / 5** |

### Stage A Backend Parity Controls (15/15 Checks Passed per Pair)

| Fixture | Split | GPU Anchor (s) | CPU Anchor (s) | GPU `k=1` Shard (s) | CPU `k=1` Shard (s) | `k=1` GPU/CPU Speedup | Parity Checks |
|---|---|---:|---:|---:|---:|---:|---|
| `zoo_1r_00` (`F01_balanced_par`) | `calibration` | 2.179 | 2.282 | 3.344 | 5.998 | **1.794×** | 15 / 15 |
| `zoo_1r_05` (`F06_heldout_stress_fees`) | `held_out` | 1.725 | 2.037 | 3.390 | 4.846 | **1.429×** | 15 / 15 |

### Proving Time, Cold Verification Time & Proof Size (Strictly Separated Fields)

| Artifact Class | Count | Proving Time mean / median / min–max (s) | Pure-CPU Cold Verify mean (ms) | Proof Size min–max (bytes) | GPU DFT / MMCS Calls | Mean GPU Kernel (ms) |
|---|---:|---|---:|---|---|---:|
| SHZ GPU Journal Anchor | 38 | 2.692 / 2.717 / 1.451–5.165 | 23.13 | 1,018,973–1,026,141 | 15 / 15 | 63.02 |
| SHZ GPU `k=1` Row Shard | 66 | 5.906 / 6.187 / 3.152–7.722 | 23.96 | 1,097,242–1,104,986 | 15 / 15 | 126.49 |
| SHZ CPU Parity `k=1` Shard | 2 | 5.422 / — / 4.846–5.998 | 21.57 | 1,098,170–1,101,370 | 0 / 0 | — |
| Experimental Micro GPU (`62,888` constraints) | 4 | 0.841 / 0.847 / 0.778–0.893 | 19.67 | 877,168–877,584 | >0 / >0 | ~24 |
| Experimental Micro CPU Parity | 1 | 0.829 | 17.81 | 880,784 | 0 / 0 | — |

**Experimental micro takeaway:** Shrinking the R1CS by `7.06×` (`443,699` → `62,888` constraints) cuts GPU proving time by `~4×–7×` (`0.84 s` vs `3.35–5.91 s`) and PK/VK disk size by `~8.6×` (`5.7 MiB` vs `48.9 MiB` VK), while serialized proof size drops by `~20.3%` (`877 KiB` vs `1,101 KiB`) and Trace-VM V2 step count drops by `~12.6%` (`6.28M` vs `7.18M` steps), because WHIR query complexity is anchored by the 116-bit classical `JohnsonBound` security parameter. Its relation ID, profile ID, VK SHA-256, and Trace-VM V2 `program_id` (`ba5ce387...`) remain completely isolated from SHZ settlement.

---

## 4. Independent Verification, Fail-Closed Negative Suite & Preserved Live Events

Every single batch passed independent pure-CPU verification (`whir_shard_prover_cpu` with `CUDA_VISIBLE_DEVICES=""`) covering:
- Journal anchor validity and shard proof verdicts (`108/108` SHZ + `5/5` micro = `113/113`).
- Exact shard range and ordering, cryptographic chain continuity (`validate_whir_shard_continuity`), collateral = payout + fee conservation, authenticated VK/relation/profile identity, and `whir-bitvm-batch-commitment/v1` final batch commitment.
- Idempotent resumability verified (`0` reproves on re-execution of verified Stage B batches).

### Live Negative Test Suite (`15 / 15` Fail-Closed Rejections — `receipts/whir_gpu_zoo_01_negative_and_failures.json`)

1. `altered_public_input_k1_shard` → rejected (`PublicInputMismatch`)
2. `altered_public_input_journal_anchor` → rejected (`PublicInputMismatch`)
3. `truncated_proof_encoding` → rejected (`deser proof: unexpected end of file`)
4. `corrupted_proof_byte` → rejected (`WhirVerifyFailed`)
5. `mismatched_vk_shard_against_anchor` → rejected (`InvalidPublicInputLength`)
6. `mismatched_relation_micro_against_shz_vk` → rejected (`InvalidPublicInputLength`)
7. `gpu_vram_cap_64mib_fail_closed` → rejected without silent CPU fallback
8. `cpu_binary_refuses_gpu_backend` → rejected (CPU binary built without `--features gpu`)
9. `verifier_role_refuses_gpu_backend` → rejected (verifier strictly CPU-only)
10. `key_cache_v3_missing_meta_fail_closed` → rejected (missing atomic `.meta.json`)
11. `swapped_shard_order_8row` → rejected (`shard 0 start_chain discontinuity`)
12. `cross_batch_shard_substitution` → rejected (`shard 0 start_chain discontinuity`)
13. `tampered_anchor_totals` → rejected (`anchor final_totals differs from prepared batch`)
14. `admission_exceeds_6gib_host_ram` → rejected (`8192 MiB > 6144 MiB`)
15. `admission_exceeds_vram_budget` → rejected (`free VRAM cannot cover workers + reserve`)

### Preserved Operational Failure Events

1. **Live dynamic VRAM admission refusal**: While an unrelated host GPU workload occupied `12,077 MiB` on the RTX 5080 (`3,839 MiB` free, `eff_vram_cap = 211 MiB`), the dynamic VRAM guard failed closed before launching GPU workers with zero CPU fallback.
2. **WSL2 `emergency_ro` partial-write detection**: When host disk headroom briefly dropped, an interrupted write in `zoo_1r_00_rep_gpu_01/shard-000` was immediately caught and rejected by pure-CPU `cold-verify` (`InvalidPublicInputLength`). After freeing host disk space and restarting WSL2, all 104 prior proofs passed bit-for-bit SHA-256 verification and the repeated observations were regenerated cleanly.

---

## 5. Authenticated Trace-VM V2, Parity, Macros & Bounded Actual Garbling

### 5.1 Full Corpus Trace-VM V2 Survey (`receipts/whir_gpu_zoo_01_trace_v2_summary.json`)

- **SHZ `k=1` corpus**: **68 / 68** shard proofs accepted, **68 / 68** distinct trace roots, `0` native self-check failures, `7,146,076`–`7,208,514` steps per proof, `487,630,330` aggregate transitions, `87,152` distinct ROM PCs executed, `76` distinct canonical opcode signatures.
  - **6 V2 transition kinds (aggregate across 68 proofs)**: `mem-and-transcript`: `470,189,678` (96.42%), `quintic-arith`: `10,649,480` (2.18%), `whir-fold`: `4,894,368` (1.00%), `merkle-opening`: `1,137,751` (0.23%), `poseidon2-w24`: `602,344` (0.12%), `poseidon2-w16`: `156,709` (0.03%).
  - **All 15 memory/transcript opcodes exercised**: `REG_ROUTE` (`121,816,359`), `BRANCH` (`120,427,418`), `R_ALU` (`102,151,875`), `MEM_LOAD` (`49,867,016`), `PROOF_READ_AT` (`27,293,912`), `MEM_STORE` (`26,116,650`), `PROOF_READ_WORD` (`20,510,092`), `TR_OBSERVE_U0` (`967,028`), `TR_SQUEEZE_U0` (`414,111`), `ASSERT_U_EQ_MEM` (`259,241`), `SET_CONST_U0` (`213,792`), `ASSERT_U0_EQ_IMM` (`145,520`), `TR_POW_CHECK` (`5,576`), `TR_SLOT_IO` (`1,020`), `HALT` (`68`).
- **Experimental micro corpus**: **5 / 5** proofs accepted (`program_id`: `ba5ce38701a1172af968c93b34aaaec6f04b3218404233be38326f4eb33c0916`, `code_root`: `12c7efcab7c43a941b2bbbc352177720d7e7e826f2d29974313777ad86826cc9`, `75,850` distinct ROM PCs, `76` canonical signatures, `6,278,097`–`6,300,940` steps).

### 5.2 Native-to-Circuit Parity, 8/32-Step Windows & Local Candidates (`receipts/whir_gpu_zoo_01_parity_macros_specializations.json`)

Audited across a 4-proof panel spanning calibration GPU (`zoo_1r_00`), calibration CPU parity (`zoo_1r_00_cpu_parity`), held-out 1-row GPU (`zoo_1r_05`), and held-out 8-row terminal shard GPU (`zoo_8r_03/shard-007`):
- **Total parity checks passed**: **683 positive + 1,382 negative = 2,065 / 2,065** (`0` mismatches).
- **Coverage + late-trace sites**: 20 earliest zoo coverage sites (all 6 kinds + all 15 mem opcodes) + 8 preselected late-trace positions `floor(total_steps * k / 9)` (`k=1..8`) per proof, tested with `honest`, `successor_step`, and `code_path` controls across both generic and ROM-pinned circuits.
- **8-step macro windows**: `[0..8)` (`10,293,259` → `3,269,563` non-free gates with `SET_CONST_U0` macro, `-68.24%`) and `[32..40)` (`8,274,971` unchanged control) verified against `honest`, `terminal_endpoint`, and `interior_boundary`.
- **32-step windows**:
  - Contiguous 4×8-step linked memory-macro span `[0..32)`: `51,112,177` → `37,064,785` non-free gates (`-27.48%`) with inter-block checkpoint continuity and endpoint tampering rejection.
  - Deep multi-kind 32-step trace window (`step 1,009,914`–`1,542,410`, 3 distinct transition kinds per window): 32/32 honest + 32/32 negative generic step checks passed per proof.
- **Specialized local candidates (retaining full authentication)**:
  - `SET_CONST_U0` (steps `1, 3, 5, 7`, all 16 named variants): `2,489,380` → `492,002` non-free gates (`-80.24%` vs ROM-pinned).
  - `PROOF_READ_WORD` (steps `34, 39`, all 37 named variants including offsets/bounds/non-canonical fields): `2,489,380` → `1,209,706` non-free gates (`-51.41%` vs ROM-pinned).

### 5.3 Bounded Actual Serialized Garbled Ciphertext Measurements (`receipts/whir_gpu_zoo_01_actual_garbling.json`)

Executed **98 fresh `OsRng` serialized garblings** (all 98 unique ciphertext SHA-256 digests, full disk readback + SHA-256/Blake3/Merkle root verification + `GateTraceEvaluateMode` active output-label commitment verification, peak RSS `584.0 MiB` in `180.91 s`):

| Panel / Target | Mode | Plain Non-Free Gates | Estimated Bytes (`16 × nf`) | **Measured Serialized Bytes** | Garble Time (s) | Eval Time (s) |
|---|---|---:|---:|---:|---:|---:|
| Panel A (`zoo_1r_05` held-out, 35 arms × 2 = **70 runs**) | Generic + ROM-pinned | *(sum 70 runs)* | 2,869,590,688 | **2,869,588,032** | *(panel total 180.9 s)* | — |
| Panel A — `poseidon2-w16` | generic | 1,582,469 | 25,319,504 | **25,319,504** | — | — |
| Panel A — `poseidon2-w24` | generic | 3,153,192 | 50,451,072 | **50,451,056** | — | — |
| Panel A — `quintic-arith` | generic | 1,467,800 | 23,484,800 | **23,484,800** | — | — |
| Panel A — `whir-fold` | generic | 1,229,907 | 19,678,512 | **19,678,512** | — | — |
| Panel A — `merkle-opening` | generic | 2,212,211 | 35,395,376 | **35,395,376** | — | — |
| Panel A — `mem-and-transcript` | generic | 3,244,813 | 51,917,008 | **51,916,960** | 0.675–1.025 | 0.597–0.666 |
| Panel A — `mem-and-transcript` | rom_pinned | 2,489,380 | 39,830,080 | **39,830,032** | 0.522–0.588 | 0.470–0.606 |
| Panel B — `SET_CONST_U0` (`zoo_1r_00` & `zoo_1r_05`, 12 runs) | `candidate_set_const_u0` | 492,002 | 7,872,032 | **7,872,032** (`-80.24%` vs pinned) | 0.111–0.122 | 0.094–0.100 |
| Panel B — `PROOF_READ_WORD` (`zoo_1r_00` & `zoo_1r_05`, 12 runs) | `candidate_proof_read_word` | 1,209,706 | 19,355,296 | **19,355,280** (`-51.41%` vs pinned) | 0.269–0.317 | 0.230–0.329 |
| Panel C — 8-step macro `[0..8)` (`zoo_1r_00`, 4 runs) | `baseline_shared_macro_8step` | 10,293,259 | 164,692,144 | **164,691,888** | 3.149 | 2.777 |
| Panel C — 8-step macro `[0..8)` (`zoo_1r_00`, 4 runs) | `candidate_set_const_macro_8step` | 3,269,563 | 52,313,008 | **52,312,944** (`-68.24%`) | 1.351 | 1.163 |

#### Separate Setup Projections (Not Measured Whole-Proof Garblings)

- **Interactive bisection single disputed leaf ceiling (generic)**: `51,916,960 B` (`49.51 MiB`)
- **Naive unspecialized whole-trace linear projection (`zoo_1r_05`, `7,198,227` steps)**: `366,586,368,675,168 B` (`333.41 TiB`)

---

## 6. Public Proof Corpus Export & BitVMArena Consumption

- **Versioned public manifest**: `receipts/whir_gpu_zoo_01_corpus_manifest.json` (`sha256: b94dd89768bfe2ac12da31966f845cff92e584e52341367f51afb2684e4a0296`), mirrored in `BitVMArena/verifier_zoo/evidence/whir_gpu_zoo_01_corpus_manifest.json`.
- **Bounded Git replay bundle (`16.40 MiB <= 100 MB`)**: `fixtures/whir_gpu_zoo_01/` — 16 representative public proofs covering all 8 semantic families (`calibration` + `held_out`), both CPU parity controls, 8-row boundary shards, and 2 experimental micro proofs + all 3 compact VKs.
- **Full public proof corpus (`192.26 MiB > 100 MB`, Hugging Face)**: `https://huggingface.co/datasets/AlephFunk/whir-gpu-zoo-01-corpus` — all **113** cold-verified public proofs (`spark_proof.bin` + `public_inputs.bin`), 3 deduplicated full `.vk.bin` + `.vk_compact.json` files, `corpus_manifest.json`, and all sanitized receipts.
- **BitVMArena offline consumer**: `BitVMArena/verifier_zoo/fresh_corpus/consumer.py` audits the archived manifest and optionally verifies SHA-256 digests of all 16 bundled Git proof artifacts directly on disk **without rebuilding the GPU prover** (`gpu_prover_rebuild_required: false`, `36/36` `verifier_zoo` tests passing including 13 fail-closed tampering mutations).
