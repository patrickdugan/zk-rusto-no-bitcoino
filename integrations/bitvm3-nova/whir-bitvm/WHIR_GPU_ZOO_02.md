# WHIR-GPU-ZOO-02 — Amortized Verifier Compiler and Settlement Economics

## Executive Summary

`WHIR-GPU-ZOO-02` turns `BitVMArena` and `zk-rusto-no-bitcoino/whir-bitvm` into an empirical compiler and economics laboratory for WHIR-backed Bitcoin settlement verification, anchored directly to the frozen `WHIR-GPU-ZOO-01` proof corpus (`AlephFunk/whir-gpu-zoo-01-corpus`, revision `1f625b0a6cf1dc548b831c59beb82bfb605e6738`).

Every cost claim below is tagged by evidence class:
- **`[MEASURED]`**: directly observed on local RTX 5080 WSL2 hardware (`<= 12 GiB` GPU VRAM, `<= 6 GiB` host RSS), disk ciphertext files, canonical gate-DAG IR, or stock Bitcoin Core `v31.1.0` regtest.
- **`[EXTRAPOLATED]`**: deterministic arithmetic projection from measured gate/leaf costs and exact full-trace Trace-VM V2 step/opening counts on stock Bitcoin consensus with no unproven cryptographic assumptions.
- **`[CONDITIONAL]`** (`conditional_unproven_or_consensus`): contingent on additional cryptographic protocols (e.g., 1-of-N committee deferred cut-and-choose garbling with withholding slashing) or Bitcoin consensus extensions (`OP_CAT`, `OP_CTV`, `OP_CSFS`).

**Headline findings:**
1. **Structural IR compression vs. one-time garbling separation (Phase A / F1):** Across the union of the full SHZ `k=1` verifier ROM (`96,602` PCs) and the experimental micro ROM (`84,109` PCs), constant/public-parameter abstraction and wire renumbering collapse **`180,711` PCs into `84` reusable circuit descriptions (`2,151.32×` `[MEASURED]`)**, proven at the gate-DAG SHA-256 level across all five tested opcode families. Across `W=64` dynamic trace windows, `330,204` memory macro blocks collapse to `847` wire-renumbered templates (`389.85×` `[MEASURED]`). However, under standard Half-Gates, **instance-specific garbled wire labels and ciphertexts have strictly `1.0×` cross-settlement reuse** (reusing `Delta` across settlements leaks label secrecy).
2. **Audited 1–64 step fused macro compiler (Phase B):** `macro_compiler_v2.rs` compiles arbitrary `1..=64`-step `MemAndTranscript` runs with boundary-only SHA-256 checkpointing, constant propagation, static-address memory aggregation with dynamic-address flush barriers, and 2-chunk sequential `PROOF_READ_WORD` batching. Across 84 window configs (4 proofs × 3 regimes × 7 widths), **336/336 positive parity checks passed and 480/480 active witness tamperings rejected `[MEASURED]`**. Across 69 fresh `OsRng` streaming garblings (`3.46 GiB` verified ciphertext on disk, `635.4 MiB` peak RSS `[MEASURED]`):
   - Head-to-head `W=8, start=0` vs. TRACE-08E: **`7,708,368 B` vs. `52,312,944 B` (`6.79×` smaller than TRACE-08E, `53.88×` smaller than naive `[MEASURED]`)**.
   - Held-out `zoo_1r_05` `W=64` streaming windows: `7.71 MB` (`W=16` startup, `107.70×`), `88.33 MB` (`W=64` late mixed loop, `37.62×`), `174.09 MB` (`W=64` proof-read heavy, `19.09×` `[MEASURED]`).
   - Full-trace held-out `zoo_1r_05` (`7,198,227` steps, `333.41 TiB` naive): `W=4` crosses `10×` purely via compilation (`33.11 TiB`, `10.07×`), and **`W=64` reaches `20.50 TiB` (`16.26×`) `[EXTRAPOLATED]`**, cutting dispute leaves from `7,198,227` to `586,674` (`12.27×`).
3. **WHIR internal cost decomposition & micro relation paradox (F3):** `experimental/sha256-conservation-micro/v1` (`62,888` constraints) is **`7.06×` smaller** in R1CS constraints than SHZ `k=1` (`443,699` constraints), yet its Trace-VM V2 trace is only **`12.6%` shorter** (`6,278,097` vs. `7,198,227` steps `[MEASURED]`). Root cause: WHIR query count is pinned by the `116`-bit classical `JohnsonBound` security parameter (`2,007` vs. `1,949` total queries, `-2.9%`), while Merkle tree depths drop logarithmically by only 3 levels (`sum(queries * depth)`: `31,294` vs. `24,809`, `-20.7%`).
4. **Security parameter sensitivity & hard digest ceiling (Phase D / F4):**
   - Live `spartan-whir` probing proves an exact **117-bit composed classical ceiling** (`MAX_SECURITY_BITS = 123` on the 8-element KoalaBear Poseidon2 digest = `247.954` raw bits, `123.977`-bit classical birthday bound minus ~7-bit SPARK commitment slack). Targets `120` and `123` fail closed with `InvalidConfig(ComposedSecurityUnavailable { attainable_bits: 117, dominant_component: PoseidonCommitments })`, and `128` fails closed with `SecurityAboveMaximum` `[MEASURED]`. Quantum collision bounds are **`82.65` bits (BHT, `~75.6` composed)** and **`99.18` bits (CNS)**; reaching 128-bit classical/quantum-BHT composed security requires widening digests to `>= 10` / `>= 13` KoalaBear elements.
   - Stacking **`r2_f6_4_p24`** (`rate=2`, `pow_bits=24` -> 12-bit Grover PoW, `664,818 B` proof, `2,059.7 MiB` RSS, `579.9 MiB` VRAM, pure-CPU cold verified `[MEASURED]`) with `Fused-64` cuts SHZ `k=1` Trace-VM steps by `2.10×` (`3,432,287` steps) and reaches **`10.50 TiB` (`31.77×` vs. `333.41 TiB` naive `[EXTRAPOLATED]`)** on stock Bitcoin Core.
   - Upgrading proximity soundness from `JohnsonBound` to provable **`UniqueDecoding`** via **`r2_f6_4_p24_unique`** (`1,074,682 B` proof, `6,021,841` steps, `2,059.6 MiB` RSS `[MEASURED]`) achieves **stronger soundness AND lower verifier garbling cost (`17.27 TiB`, `19.31×` `[EXTRAPOLATED]`)** than baseline `r1_f6_4_p16` `JohnsonBound` (`20.50 TiB`), at the cost of higher CPU PoW proving time (`533.4 s` vs. `3.39 s`).
   - **Preserved negative results on `r6_f7_4_p24` (`64×` RS blowup):** On SHZ `k=1`, `r6_f7_4_p24` **exceeded the `6 GiB` host RSS envelope (`6,187.3 MiB > 6,144 MiB`)** and was terminated by the watchdog `[MEASURED]`. On `experimental_micro`, the GPU backend failed closed with `TranscriptMismatch` (`1,608.6 MiB` RSS), while the pure-CPU control proved and cold-verified cleanly (`292,022 B` proof = `3.00×` smaller, `1,531.0 MiB` RSS, `219.4 s` `[MEASURED]`), isolating a real GPU backend edge case at `rate=6, first=7`.
5. **Stock Bitcoin Core `v31.1.0` regtest dispute & 10× / 100× / 1,000× thresholds (Phase C / D / F2 / F5):**
   - End-to-end Taproot + CSV + SHA-256 reject-label dispute executed on stock Bitcoin Core `/Satoshi:31.1.0/` (`stock_consensus_only: true`, zero hypothetical opcodes) bound to held-out `zoo_1r_05`: honest settlement **`1,440` WU (`360` vB)**, single-leaf fraud dispute + slash **`2,314` WU (`580` vB)**, per-bisection-round **`793` WU**, equivocation slash **`649` WU (`163` vB)**, with premature CSV payout and wrong reject-label preimage both rejected by consensus `[MEASURED]`.
   - **Reduction thresholds vs. `333.41 TiB`:** **`10×` (`<= 33.34 TiB`) IS achieved** on stock Bitcoin without unproven assumptions (`V3` `14.68×`, `V4`/`V5` `16.26×`, `V8b` `13.10×`, `V8` `19.31×`, `V7` `31.77×` `[EXTRAPOLATED]`). **`100×` (`<= 3.33 TiB`) and `1,000×` (`<= 341.4 GiB`) are NOT achieved** by pure compilation or static hierarchical trees (`V5` cuts on-chain weight `3.31×` to `5,486` WU but leaves offline setup at `20.50 TiB`); crossing `100×` and `1,000×` strictly requires conditional committee-backed deferred cut-and-choose (`V6`, `6.50 GiB`, `52,548×` `[CONDITIONAL]`) or Bitcoin soft-fork covenants + outer recursion (`V9`, `250 MiB` `[CONDITIONAL]`).

**Safety gates preserved:** `production_ready: false`, `funded_verdict_binding: false`, `open_zoo_cells_closed: 0`. `experimental/sha256-conservation-micro/v1` remains strictly separated from `lnmarkets/sha256-transcript-accounting/v2`.

---

## 1. Provenance & Baseline Controls

| Repository / Dataset | Starting ZOO-01 Pin | ZOO-02 Branch |
|---|---|---|
| `SatsHedgeZero` | `db3711d4cc9410136116bd3f227ce93f725898bc` | `research/whir-gpu-zoo-02` |
| `zk-rusto-no-bitcoino` | `5b5480ec369af9284cad2b7ab029567cbe53225b` | `research/whir-gpu-zoo-02` |
| `BitVMArena` | `a0b49d413fd3df33f8a7aa3c705461f8d12c7e29` | `research/whir-gpu-zoo-02` |
| Hugging Face Corpus | `AlephFunk/whir-gpu-zoo-01-corpus` @ `1f625b0a6cf1dc548b831c59beb82bfb605e6738` | Reused read-only |

Pre-modification controls reproduced cleanly `[MEASURED]`:
- Pure-CPU cold verification (`whir_shard_prover_cpu`, `CUDA_VISIBLE_DEVICES=""`, zero CUDA `ldd` linkage): 5/5 controls passed (`zoo_1r_00/shard-000`, `zoo_1r_05/shard-000`, `zoo_8r_03/shard-007`, `zoo_1r_05/anchor`, `exp_micro_00`).
- `BitVMArena` archived garbling controls and ZOO-01 manifest audit: `36/36` `verifier_zoo/tests` passed; `corpus/` `177` passed / `19` skipped (`bitvm3-core31.1.json`, 96 cases).

---

## 2. Phase A & F1 — Canonical Circuit IR and Equivalence Census

Implemented in `src/canonical_ir.rs` (`CanonicalIrMode: CircuitMode`), capturing live gate DAGs across raw wires, topological wire renumbering, Half-Gates constant/polarity abstraction (treating free `Not` and constant `Xor`/`Xnor` as polarity inversions so constant-bit Hamming weight never splits equivalent nonlinear topologies), and algebraic hash-consed CSE.

### 2.1 ROM & Cross-VK Equivalence Census `[MEASURED]`

| Verifier Program | Raw ROM PCs | After Constant Abstraction | After Wire Renumbering | Reusable Description Collapse |
|---|---:|---:|---:|---:|
| SHZ `k=1` (`r1_f6_4_p16`) | 96,602 | 203 (`475.87×`) | 82 | `1,178.07×` |
| Experimental Micro (`r1_f6_4_p16`) | 84,109 | 200 (`420.55×`) | 80 | `1,051.36×` |
| **Cross-VK Union (SHZ ∪ Micro)** | **180,711** | **208** | **84** | **`2,151.32×`** |

Gate-level PC-pair proofs (`CanonicalIrMode` SHA-256 digests on actual synthesized circuits) confirmed `wire_renumbered_distinct = true` AND `const_abstracted_identical = true` for all 5 tested opcode pairs: `SET_CONST_U0`, `PROOF_READ_WORD`, `REG_ROUTE`, `R_ALU`, and `BRANCH`.

### 2.2 Gate-Level Generic Step IR & Intra-Circuit CSE `[MEASURED]`

| Generic Step Kind | Raw Non-Free Gates | CSE Non-Free Gates | CSE Reduction | Reusable CSE IR Size | Instance Garbled Size |
|---|---:|---:|---:|---:|---:|
| `poseidon2-w16` | 1,582,469 | 1,581,273 | 0.076% | 67.21 MB | 25.32 MB |
| `poseidon2-w24` | 3,153,191 | 3,150,119 | 0.097% | 137.39 MB | 50.45 MB |
| `quintic-mul` | 1,467,800 | 1,466,590 | 0.082% | 63.37 MB | 23.48 MB |
| `quintic-inv` | 1,229,907 | 1,228,697 | 0.098% | 55.57 MB | 19.68 MB |
| `merkle-opening` | 2,212,211 | 2,210,096 | 0.096% | 96.55 MB | 35.40 MB |
| `mem-and-transcript` | 3,244,810 | 3,240,733 | 0.126% | 150.78 MB | 51.92 MB |

*Finding:* Individual generic circuits are already tightly constructed (`< 0.13%` intra-circuit non-free CSE). All large nonlinear reductions come from **inter-step boundary fusion, constant/opcode specialization, memory aggregation, and proof-tape batching**.

### 2.3 Strict Four-Layer Compression Separation (F1)

| Layer | Compression Ratio | Evidence Class | Semantics |
|---|---:|---|---|
| Reusable circuit descriptions (Cross-VK ROM IR) | **`2,151.32×`** | `[MEASURED]` | Stored once per verifier architecture |
| Compiled 64-step templates vs. dynamic trace blocks (`zoo_1r_05`) | **`389.85×`** | `[MEASURED]` | `330,204` blocks → `847` wire-renumbered templates (`1,315` across 4 SHZ proofs) |
| Instance-specific garbling material (within settlement, Fused-64 vs. naive) | **`16.26×`** | `[EXTRAPOLATED]` | `333.41 TiB` → `20.50 TiB` on `r1_f6_4_p16` (`31.77×` / `10.50 TiB` on `r2_f6_4_p24`) |
| Instance-specific garbling material (cross-settlement Half-Gates reuse) | **`1.00×`** | `[MEASURED]` | Strictly non-reusable; reusing `Delta` breaks label secrecy |
| Total protocol storage at `N = 10,000` settlements (`V4` vs. `V0`) | **`16.26×`** | `[EXTRAPOLATED]` | Dominated linearly by per-settlement garbled ciphertexts |

---

## 3. Phase B — Audited 1–64 Step Fused Macro Compiler & Streaming Garbling

Implemented in `src/macro_compiler_v2.rs` (`FusedMemPathV2`, `CompiledMacroPlan`, `MacroOptConfig`, `step_circuit_v2_fused_macro`), combining four independently toggleable soundness-preserving passes:
1. **Boundary-only SHA-256 checkpointing:** computes entry and exit `(header, regs, tr)` commitments once per `W`-step window (`482,332` raw non-free gates combined) instead of `2W` times.
2. **Opcode fusion & compile-time constant propagation:** compiles each pinned ROM step directly without runtime opcode multiplexers.
3. **Static-address authenticated memory aggregation:** eliminates read-after-read openings, forwards store-to-load values in wire state, and coalesces dead stores to the same static address, with strict pre-dynamic-op flush barriers (`(flags & 1) != 0`) preventing aliasing.
4. **Sequential 2-chunk `PROOF_READ_WORD` batching:** replaces up to 8 sequential 16-level proof-tape Merkle openings with at most 2 aligned 8-word chunk openings.

### 3.1 Full-Trace Macro Window Sweep (`zoo_1r_05/shard-000`, Held-Out, `7,198,227` Steps)

| Window `W` | Dispute Leaves `[MEASURED]` | Mem Blocks `[MEASURED]` | Distinct Templates `[MEASURED]` | Mem Cache Read/Write Hits `[MEASURED]` | Proof Openings (Opt / Raw) `[MEASURED]` | Fused-Only `[EXTRAPOLATED]` | Full-Opt `[EXTRAPOLATED]` | Reduction vs. `333.41 TiB` |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 7,198,227 | 6,941,757 | 64 | 0 / 0 | 702,923 / 702,923 | 68.80 TiB | 68.80 TiB | 4.85× |
| 2 | 3,801,029 | 3,544,559 | 215 | 5 / 0 | 702,923 / 702,923 | 44.95 TiB | 44.95 TiB | 7.42× |
| 4 | 2,114,364 | 1,857,894 | 421 | 109 / 0 | 702,923 / 702,923 | 33.11 TiB | 33.11 TiB | **10.07×** |
| 8 | 1,272,609 | 1,016,139 | 599 | 42,424 / 0 | 644,543 / 702,923 | 27.21 TiB | 26.53 TiB | 12.57× |
| 16 | 848,914 | 592,444 | 698 | 44,545 / 4 | 526,765 / 702,923 | 24.23 TiB | 22.72 TiB | 14.68× |
| 32 | 670,641 | 414,171 | 746 | 49,694 / 4 | 490,397 / 702,923 | 22.98 TiB | 21.18 TiB | 15.74× |
| 64 | **586,674** | **330,204** | **847** | **51,041 / 4** | **479,074 / 702,923** | **22.39 TiB** | **20.50 TiB** | **16.26×** |

### 3.2 Controlled 4-Way Ablation & Actual Streaming Garbling (`zoo_1r_05`, Held-Out) `[MEASURED]`

All 336 positive evaluations passed and all 480 active witness tamperings (entry/exit state hash, PC, register, transcript sponge, active Merkle witness bit) rejected. Across 69 fresh `OsRng` streaming garblings (`3,714,173,296 B` verified ciphertext, `635.4 MiB` peak RSS), every single `estimated_ciphertext_bytes == measured_ciphertext_bytes` to the exact byte:

| Regime (`zoo_1r_05`, Held-Out) | Width `W` | `fused_only` Est. | `full_opt` Measured Disk Bytes | Measured MB/step | Measured Reduction vs. Naive | Proof Batches |
|---|---:|---:|---:|---:|---:|---:|
| `startup_const_store` | 1 | 7.70 MB | **7,702,496 B** (7.70 MB) | 7.70 MB | 6.74× | 0 |
| `startup_const_store` | 8 | 7.71 MB | **7,708,368 B** (7.71 MB) | 0.96 MB | **53.88×** (`6.79×` vs. TRACE-08E `52.31 MB`) | 0 |
| `startup_const_store` | 16 | 7.71 MB | **7,712,752 B** (7.71 MB) | 0.48 MB | **107.70×** | 0 |
| `startup_const_store` | 64 | 235.39 MB | **143,629,472 B** (143.63 MB) | 2.24 MB | 23.13× | 2 |
| `proof_read_heavy` | 8 | 73.70 MB | **50,761,872 B** (50.76 MB) | 6.35 MB | 8.18× | 1 |
| `proof_read_heavy` | 64 | 311.75 MB | **174,092,272 B** (174.09 MB) | 2.72 MB | 19.09× | 2 |
| `late_mixed_loop` | 8 | 53.65 MB | **30,716,576 B** (30.72 MB) | 3.84 MB | 13.52× | 1 |
| `late_mixed_loop` | 32 | 145.52 MB | **53,762,448 B** (53.76 MB) | 1.68 MB | 30.90× | 2 |
| `late_mixed_loop` | 64 | 294.81 MB | **88,334,448 B** (88.33 MB) | 1.38 MB | **37.62×** (`43.24×` on `zoo_1r_00`) | 3 |

*Proof-tape batching impact:* On `late_mixed_loop W=64`, 2-chunk batching alone cuts ciphertext from `294.81 MB` (`fused_only`) to `88.33 MB` (`3.34×` additional reduction).

---

## 4. Phase D, F3 & F4 — WHIR Internal Cost Decomposition, Security Sensitivity, and Regtest Dispute

### 4.1 WHIR Internal Cost Decomposition & The 7.06× vs. 12.6% Paradox (F3) `[MEASURED]`

| Functional Bucket | SHZ `k=1` (`zoo_1r_05`) Steps | SHZ Share | Experimental Micro Steps | Micro Share |
|---|---:|---:|---:|---:|
| Memory & control routing | 4,708,175 | 65.41% | 4,052,994 | 64.56% |
| Field arithmetic | 1,666,332 | 23.15% | 1,472,775 | 23.46% |
| Proof reads | 702,923 | 9.77% | 658,645 | 10.49% |
| WHIR folding | 65,409 | 0.91% | 51,613 | 0.82% |
| Transcript hashing | 31,571 | 0.44% | 26,338 | 0.42% |
| Merkle authentication | 16,722 | 0.23% | 10,642 | 0.17% |
| Polynomial eval & sumcheck | 7,095 | 0.10% | 5,090 | 0.08% |
| **Total Trace-VM V2 Steps** | **7,198,227** | **100%** | **6,278,097** (`-12.6%`) | **100%** |

*Why a `7.06×` smaller R1CS (`62,888` vs. `443,699` constraints; `65,536` vs. `524,288` padded) shrinks verifier trace length by only `12.6%`:* WHIR query count across the 4 SPARK opening arguments is fixed by `116`-bit `JohnsonBound` + starting rate (`2,007` vs. `1,949` queries, `-2.9%`), while Merkle tree depth scales logarithmically ($\log_2(524{,}288) - \log_2(65{,}536) = 3$ levels out of ~19–22), cutting $\sum (\text{queries} \times \text{depth})$ by only `20.7%` (`31,294` → `24,809`). Shrinking application R1CS accelerates proving (`4–7×`) and shrinks PK/VK (`8.6×`) but yields diminishing returns on verifier circuit cost compared to WHIR code-rate/PoW tuning or macro compilation.

### 4.2 Security Ceiling Audit & Stronger Parameter Profiles (F4)

**Hard digest ceiling (`whir_shard_prover security-audit`) `[MEASURED]`:**
- Pinned `spartan-whir` fixes `MAX_SECURITY_BITS = 123` because 8 KoalaBear field elements yield $8 \times \log_2(2^{31}-2^{24}+1) = 247.954$ bits (`123.977`-bit classical birthday bound).
- Live probes on both SHZ `k=1` and experimental micro: `116b JohnsonBound` (`admitted`), `116b UniqueDecoding` (`admitted`), `117b JohnsonBound` (`admitted`), `120b`/`123b` (**fail closed** with `ComposedSecurityUnavailable { attainable_bits: 117, dominant_component: PoseidonCommitments }`), `128b JohnsonBound`/`UniqueDecoding` (**fail closed** with `SecurityAboveMaximum`).
- **Quantum vs. statistical separation:** `QuinticExtension` ($p^5 \approx 2^{154.97}$) provides `~130` bits statistical post-quantum soundness; `pow_bits=16` / `24` yield `8` / `12` Grover quantum PoW bits; 8-element Poseidon2 Merkle digests yield **`82.65` bits BHT (`~75.6` composed)** and **`99.18` bits CNS** quantum collision security. Achieving `128`-bit composed security requires widening digests to `>= 10` (classical) or `>= 13` (quantum BHT) KoalaBear elements.

**Benchmark matrix on SHZ `k=1` (`zoo_1r_05`, 443,699 constraints) — all succeeded profiles pure-CPU cold-verified & Trace-VM V2 accepted:**

| Profile | Soundness | Proof Bytes `[MEASURED]` | GPU Prove `[MEASURED]` | Native Verify `[MEASURED]` | Peak RSS / VRAM `[MEASURED]` | WHIR Queries `[MEASURED]` | Trace Steps `[MEASURED]` | Fused-64 Setup `[EXTRAPOLATED]` | vs. `333.41 TiB` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `r1_f6_4_p16` (baseline) | `JohnsonBound` | 1,100,218 B | 3.39 s | 22.8 ms | 1,725.9 / 290.9 MiB | 2,007 | 7,198,227 | 20.50 TiB | 16.26× |
| **`r2_f6_4_p24`** | `JohnsonBound` | **664,818 B** | 101.33 s | 29.1 ms | 2,059.7 / 579.9 MiB | **1,092** | **3,432,287** | **10.50 TiB** | **31.77×** |
| `r1_f6_4_p16_unique` | **`UniqueDecoding`** | 1,407,514 B | 7.61 s | 52.7 ms | 1,695.5 / 290.9 MiB | 2,688 | 9,187,611 | 25.45 TiB | 13.10× |
| **`r2_f6_4_p24_unique`** | **`UniqueDecoding`** | **1,074,682 B** | 533.39 s | 222.8 ms | 2,059.6 / 579.9 MiB | **1,928** | **6,021,841** | **17.27 TiB** | **19.31×** |
| `r6_f7_4_p24` | `JohnsonBound` | — | **NEGATIVE** | — | **> 6 GiB RSS (6,187.3 MiB killed)** | — | — | — | Exceeds 6 GiB RSS |

Fresh `OsRng` streaming `W=64` late-window garbled leaves were measured and verified (`honest=true`, `exit_tamper=false`) on all three new SHZ profiles: `209.44 MB` (`r2_f6_4_p24`), `53.80 MB` (`r1_f6_4_p16_unique`), `368.52 MB` (`r2_f6_4_p24_unique`) `[MEASURED]`.

**Strictly separate experimental micro matrix (`seed=900001`, 62,888 constraints):**
- `r1_f6_4_p16`: `877,456 B`, `0.87 s`, `324.3 MiB` RSS, `6,278,097` steps, `17.36 TiB` fused-64.
- `r2_f6_4_p24`: `526,296 B`, `170.55 s`, `368.5 MiB` RSS, `2,878,308` steps, `8.62 TiB` fused-64.
- `r1_f6_4_p16_unique`: `1,077,920 B`, `2.64 s`, `324.3 MiB` RSS, `7,762,819` steps, `20.80 TiB` fused-64.
- `r2_f6_4_p24_unique`: `817,352 B`, `284.71 s`, `368.5 MiB` RSS, `4,839,785` steps, `13.56 TiB` fused-64.
- `r6_f7_4_p24` (GPU): **NEGATIVE** (`TranscriptMismatch` fail-closed at `1,608.6 MiB` RSS). Pure-CPU control succeeded & cold-verified (`292,022 B` = `3.00×` smaller, `1,531.0 MiB` RSS, `219.35 s` `[MEASURED]`), isolating a real GPU kernel parity defect at `rate=6, first=7`.

### 4.3 End-to-End Settlement Dispute on Stock Bitcoin Core `v31.1.0` Regtest `[MEASURED]`

Executed against stock `/Satoshi:31.1.0/` (`stock_consensus_only: true`, `hypothetical_opcodes_used: []`), bound to real held-out `zoo_1r_05` (`receipts/whir_gpu_zoo_02_phase_d_regtest_dispute.json`):
- **Honest settlement** (`assert_tx` 892 WU + `payout_tx` 548 WU): **`1,440` WU (`360` vB)**.
- **Fraud dispute + reject-label slash** (`fraud_assert_tx` 892 WU + `dispute_kickoff_tx` 793 WU + `disprove_slash_tx` 629 WU): **`2,314` WU (`580` vB)**; `per_onchain_bisection_round_weight_units = 793` WU.
- **Input-wire equivocation slash**: **`649` WU (`163` vB)**.
- **Negative consensus controls rejected by Bitcoin Core:** premature CSV payout (`non-BIP68-final`) and wrong reject-label preimage (`Script failed an OP_EQUALVERIFY operation`).
- **Four explicit stock-Bitcoin gaps preventing `production_ready: true`:** (1) off-chain/presigned bisection binding without `OP_CAT`/`OP_CTV`, (2) full cut-and-choose garbled-table availability/verification, (3) 1-of-N presigning ceremony key-deletion trust, (4) external BIP-340/FROST signature & nullifier bridge binding.

---

## 5. Phase C, E, F2 & F5 — Setup Economics, Hierarchical Decomposition & Pareto Frontier

Measured streaming garbling throughput from Phase B (`3.71 GB` / `189.8 s`): `19.6 MiB/s` single-worker CPU streaming (`<= 635 MiB` RSS).

### 5.1 Comparative Architecture Matrix & 1–10,000 Settlement Storage Curves

| Variant | Evidence Class | Per-Settlement Setup | vs. `333.41 TiB` | Dispute Leaf | Dispute Weight | `N=1` TiB | `N=10` TiB | `N=100` TiB | `N=1,000` TiB | `N=10,000` TiB | Stock Pareto? |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `V0_naive_flat_1step_generic` | `[EXTRAPOLATED]` | 333.41 TiB | 1.00× | 49.5 MiB | 20,553 WU | 333.41 | 3,334.09 | 33,340.84 | 333,408.36 | 3,334,083.62 | Dominated |
| `V1_flat_1step_specialized_zoo01` | `[EXTRAPOLATED]` | 133.20 TiB | 2.50× | 48.1 MiB | 20,553 WU | 133.20 | 1,331.98 | 13,319.81 | 133,198.07 | 1,331,980.67 | **Yes** (min leaf) |
| `V2_flat_macro_8step_trace08e` | `[EXTRAPOLATED]` | 114.68 TiB | 2.91× | 49.9 MiB | 18,174 WU | 114.69 | 1,146.84 | 11,468.35 | 114,683.51 | 1,146,835.10 | **Yes** |
| `V3_fused_macro_16step_zoo02` | `[EXTRAPOLATED]` | 22.72 TiB | **14.68×** | 58.0 MiB | 18,174 WU | 22.72 | 227.17 | 2,271.70 | 22,717.00 | 227,169.99 | **Yes** |
| `V4_fused_macro_64step_zoo02` | `[EXTRAPOLATED]` | 20.50 TiB | **16.26×** | 166.0 MiB | 18,174 WU | 20.51 | 205.02 | 2,050.10 | 20,500.91 | 205,009.06 | **Yes** |
| `V5_two_level_hierarchical_stock_btc` | `[EXTRAPOLATED]` | 20.50 TiB | **16.26×** | 166.0 MiB | **5,486 WU** | 20.51 | 205.02 | 2,050.10 | 20,500.91 | 205,009.06 | **Yes** (min WU) |
| **`V7_whir_r2_f6_4_p24_plus_fused64`** | `[EXTRAPOLATED]` | **10.50 TiB** | **31.77×** | 199.7 MiB | 17,381 WU | **10.50** | **104.97** | **1,049.60** | **10,495.96** | **104,959.49** | **Yes** (min TiB) |
| **`V8_unique_decoding_r2_f6_4_p24_unique_plus_fused64`** | `[EXTRAPOLATED]` | **17.27 TiB** | **19.31×** | 351.5 MiB | 17,381 WU | **17.27** | **172.66** | **1,726.57** | **17,265.58** | **172,655.68** | **Yes** (UniqueDec) |
| `V8b_unique_decoding_r1_f6_4_p16_unique_plus_fused64` | `[EXTRAPOLATED]` | 25.45 TiB | **13.10×** | 166.0 MiB | 18,174 WU | 25.46 | 254.54 | 2,545.32 | 25,453.09 | 254,530.79 | **Yes** (Fast UniqueDec) |
| `V6_multilevel_deferred_cut_and_choose_conditional` | `[CONDITIONAL]` | 6.50 GiB | 52,548× | 6.49 GiB | 6,279 WU | 0.014 | 0.071 | 0.642 | 6.354 | 63.476 | Conditional only |
| `V9_covenant_opcat_dvsnark_amortized_conditional` | `[CONDITIONAL]` | 250 MiB | 1,398,416× | 250 MiB | 2,314 WU | 0.008 | 0.010 | 0.032 | 0.248 | 2.411 | Consensus-ext only |

### 5.2 Hierarchical Dispute & Withholding Analysis (F2) + Reduction Thresholds (F5)

- **Static two-level tree (`V5`) negative result preserved:** Organizing `586,674` fused-64 leaves into a two-level coarse/fine tree reduces on-chain Bitcoin dispute weight `3.31×` (`18,174` → `5,486` WU, 4 rounds), **but reduces offline garbling setup by `0%`** (`20.50 TiB`). Under single-operator BitVM3 without an active dispute-time committee, deferring leaf garbling until dispute allows a malicious operator to withhold or equivocate on the disputed leaf unless a separate pre-committed slashing mechanism enforces availability.
- **`10×` threshold (`<= 33.34 TiB`):** **ACHIEVED** on stock Bitcoin without unproven assumptions (`V3`, `V4`, `V5`, `V7`, `V8`, `V8b`; best `31.77×` via `V7`). Remaining bottleneck: dynamic-address 14-level RAM Merkle paths, unbatched `PROOF_READ_AT` paths, and ~256k non-memory Poseidon2/Quintic/Merkle leaves.
- **`100×` (`<= 3.33 TiB`) and `1,000×` (`<= 341.4 GiB`) thresholds:** **NEGATIVE RESULT for stock flat pre-garbling.** Even after 64-step fusion + memory aggregation + proof batching + `r2_f6_4_p24` tuning, one-time Half-Gates tables across `312k` leaves require `10.50 TiB/settlement`. Crossing `100×` and `1,000×` requires either `V6` (1-of-N online committee deferred cut-and-choose with bond slashing on operator abort/withholding, `s=40..128` copies) or `V9` (Bitcoin soft-fork covenants `OP_CAT`/`OP_CTV` + outer DV-SNARK recursion).

---

## 6. Reproducibility & Replay Commands

All machine-readable receipts are committed under `receipts/` (and mirrored to `BitVMArena/verifier_zoo/evidence/`):
- `receipts/whir_gpu_zoo_02_phase_a_f1_f3.json`
- `receipts/whir_gpu_zoo_02_phase_b_ablation.json`
- `receipts/whir_gpu_zoo_02_phase_b_garbling.json`
- `receipts/whir_gpu_zoo_02_phase_d_security_profiles.json`
- `receipts/whir_gpu_zoo_02_phase_d_regtest_dispute.json`

```bash
# 1. Unit soundness tests (fast, pure CPU)
cargo test --manifest-path integrations/bitvm3-nova/whir-bitvm/Cargo.toml --release --locked --lib \
  fused_macro_compiler_and_canonical_ir_unit_soundness

# 2. Full Phase A/F1/F3, Phase B ablation + streaming garbling, and Phase D security eval suites
WHIR_ZOO1_RUN_ROOT=<zoo01_factory_run> WHIR_ZOO2_OUT_DIR=<out> \
  cargo test --manifest-path integrations/bitvm3-nova/whir-bitvm/Cargo.toml --release --locked --lib \
  whir_gpu_zoo_02_phase_a_f1_f3_census_and_cost_decomp -- --ignored --nocapture --test-threads=1

# 3. BitVMArena compiler laboratory audit, variant registry, and Pareto frontier
python3 -m verifier_zoo.compiler_lab.cli audit
python3 -m verifier_zoo.compiler_lab.cli variants
python3 -m verifier_zoo.compiler_lab.cli pareto
```
