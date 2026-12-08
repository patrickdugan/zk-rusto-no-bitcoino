# `whir-bitvm`: Transparent Spartan-WHIR Verifier on BitVM3

Complete transparent **Spartan-WHIR** (`DirectSparse` + `SPARK`) Boolean/garbled-circuit verifier, BitVM3 enforcement layer, live Bitcoin Core regtest dispute harness, and Lean 4.19 formal verification suite integrated into `zk-rusto-no-bitcoino` (`integrations/bitvm3-nova/whir-bitvm/`).

Eliminates elliptic-curve commitments, pairings, and Groth16 wrappers from the proof-verification path over KoalaBear (`P = 2^31 - 2^24 + 1`), QuinticTrinomial (`X^5 + X^2 - 1`), and Poseidon2 (widths `16` and `24`).

- **Source provenance**: Ported from `patrickdugan/garbled-snark-verifier` (`research/whir-bitvm-prep`, commit `8798bfdf0f127ee98c3dc7c0718c4a48342e124e`), pinning `garbled-snark-verifier@af374b4a` (identical to `../m12/gates` and `../m14/circuit`).
- **Upstream pins**: `ethereum/spartan-whir@14d6da42`, `Client-Side-Proving/Plonky3@458ef546`.
- **License**: `GPL-3.0-only` (strict process boundary with MIT `SatsHedgeZero` and MIT root `zk-rusto-no-bitcoino`).

## Applied Verification: SatsHedgeZero 3-Party, 3-Trade Multilateral DLC Batch Settlement

Verified the real **SatsHedgeZero** multilateral clearing ceremony (`shz-nova-bitvm::build_three_party_clearing_ceremony` — Alice, Bob, Carol trading `$33k` notional across `$50k -> $55k -> $60k`, `+11,000,000` sats PnL routed to Alice, `90,000,000` sats = `93.75%` of Bob's collateral freed, atomic 3-input 4-output BIP-341 Taproot clearing `txid = c07337239b5d13ac7c3741d8b812173bfbc019a077043cbbc0a4ae167a39bb68`) inside the full **116-bit classical `JohnsonBound` SPARK verifier circuit** (`ExecuteMode`):

| Metric | Value |
|---|---|
| Relation | `lnmarkets/sha256-transcript-accounting/v2` (`276B` `LNMJNL01` journal + `3 × 600B` transcripts) |
| R1CS Shape | `1,548,161` constraints, `1,515,371` witness vars, `8,531,764` nonzeros, `468` public elements |
| Proof Size & Native Verify | `1,392,472 B` (`1.33 MiB`), `43.3 ms` native verify (MIT prover in `SatsHedgeZero`) |
| **In-Circuit SPARK Verification** | **`CIRCUIT ACCEPT = TRUE`** — **`23,320,365,896` non-free gates**, `60,722,914,883` free gates, `1,802.1 s`, peak RSS `~4.34 GiB` (`< 6 GiB`) |
| **Adversarial Payout Mutation** | `mutated_journal_payout_byte_260`: **`circuit_rejected = true`** (`1,418.1 s`, identical `23,320,365,896` data-oblivious non-free gates) |
| Receipt | [`receipts/shz_3party_clearing_circuit.json`](receipts/shz_3party_clearing_circuit.json) |
| External Checks Not In Circuit | 18 BIP-340 / FROST 3-of-5 signatures (`shz-nova-bitvm`), sparse nullifier non-membership, L1 Taproot UTXO custody |

## Capability Summary (Strictly Separated Flags)

| Target | Native | Circuit (`ExecuteMode`) | Garbled (`Garble+Eval`) | Bitcoin Regtest | Formal (Lean 4) | Non-Free Gates | Receipt |
|---|---:|---:|---:|---:|---:|---:|---|
| Control DirectSparse (Pinned) | `true` | `true` | `true` | `false` | `true` | **49,679,709** (`15.95×` < M14) | [`latest_control_verifier.json`](receipts/latest_control_verifier.json) |
| Control DirectSparse (Dynamic+Digest) | `true` | `true` | `true` | **`true`** | `true` | **52,006,551** (`15.24×` < M14) | [`phase5_bitvm_regtest.json`](receipts/phase5_bitvm_regtest.json) |
| Synthetic SPARK (4-WHIR + Mem Check) | `true` | `true` | `true` | `false` | `true` | 437,657,324 (`1:1` ct parity) | `tests/spark_verifier_tests.rs` |
| **SatsHedgeZero 3-Party 3-Trade Clearing** | `true` | **`true`** | `false` | `false` | `true` | **23,320,365,896** (`116`-bit JB) | [`shz_3party_clearing_circuit.json`](receipts/shz_3party_clearing_circuit.json) |
| **WHIR-BITVM-TRACE-03 (`k=1` SPARK Trace Step)** | **`true`** | **`true`** | **`true`** | **`true`** | **`true`** | **421K–2.345M** (`6.43–35.78 MiB`) | [`whir_trace03_economics_and_pq_audit.json`](receipts/whir_trace03_economics_and_pq_audit.json) |
| Lightninger PQ-05 (`rows-1-gc` / `2` / `4`) | `true` | **`true`** | `false` | `false` | `true` | 20.19B / 23.32B / 23.32B | [`phase4_pq05_spark.json`](receipts/phase4_pq05_spark.json) |

- **BitVM3 Garbled & Stock Bitcoin Core `/Satoshi:31.1.0/` Regtest**: cut-and-choose (`n=4, f=1`, 3/3 opened instances regarbled), streaming Blake3 + chunked SHA-256 Merkle ciphertext commitment, 279-wire dynamic statement publication, equivocation `Delta` recovery, 4/4 real local gate disputes, and 4 confirmed 3-leaf Taproot regtest transactions (`798 vB` total graph) + 4/4 negative mempool rejections ([`phase5_bitvm_regtest.json`](receipts/phase5_bitvm_regtest.json)).
- **Lean 4.19 Formal Verification**: [`formal/`](formal/) — 6 modules, **40/40 theorems axiom-audited**, `0 sorry`, standard axioms only ([`phase6_formal.json`](receipts/phase6_formal.json)).
- **RTX 5080 (`sm_120`) GPU WHIR Proving Benchmark**: [`receipts/rtx5080_whir_benchmark.json`](receipts/rtx5080_whir_benchmark.json) — `60×–116×` kernel / `20×–33.5×` fused VRAM commit speedup (`38.5 ms` kernel at `2^25`), `1.6×–3.4×` drop-in `p3_whir::WhirProver` speedup, `33.4×` 20-bit PoW grinding speedup.

## Calibrated, Resource-Bounded Sharded Proving (`scripts/whir_proving_shards.py`)

Adapts `integrations/bitvm2-nova/{proving_shards.py,proving_process.py}` (preflight RAM/VRAM budget admission, Windows Job Object / Linux live RSS watchdog child caps, independent cold verification, and cryptographic state continuity) and `integrations/bitvm3-nova/prover` (`run.json` pinning, content-addressed `memo/`, `progress.jsonl`, crash-safe resume) to transparent Spartan-WHIR SPARK via the MIT `whir_shard_prover` binary in `SatsHedgeZero`.

### Live Calibration Sweep (`receipts/whir_shard_calibration.json`, 4 threads/worker, 6 GiB child cap, 116-bit classical `JohnsonBound`)

| Shard Size `k` | Constraints | Nonzeros | Peak RSS (MiB) | Setup (s) | Prove (s) | Native Verify (ms) | Proof Size | Status (`6 GiB` Cap) |
|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Anchor (`276B` journal) | 220,052 | 1,210,700 | **811.3** | 2.09 | 6.09 | 25.4 | 1.02 MB | Fit (`13.2%` cap) |
| **`k = 1`** (recommended) | 443,699 | 2,443,194 | **1,617.6** | 4.30 | 11.74 | 27.5 | 1.10 MB | **Fit (`parallel=3`, `<= 6 GiB` total)** |
| **`k = 2`** | 886,406 | 4,882,676 | **3,230.5** | 8.87 | 23.97 | 30.3 | 1.19 MB | **Fit (`parallel=2–3`)** |
| `k = 3` | 1,329,113 | 7,322,158 | 6,104.2 | 16.34 | 43.07 | 34.2 | 1.39 MB | Rejected (`99.3%` > `92%` safety cap) |
| `k = 4` | — | — | **6,160.2** | — | — | — | — | **Killed (`memory_limit` watchdog)** |

- **GPU VRAM Calibration**: RTX 5080 Laptop GPU (`15,915 MiB` free VRAM) admits up to **7 concurrent GPU WHIR workers** at `nvars = 25` (`1,412 MiB` peak VRAM/worker inside `12,288 MiB` budget + `1,024 MiB` reserve); `spartan-whir@14d6da42` seals the PCS trait on CPU, so full SPARK shards run CPU-bounded while GPU WHIR kernels accelerate standalone `p3_whir` commitments/openings.

### Verified Calibrated Sharded Proving Runs (Native Multiproof Set + Authenticated Cold Verify + Continuity)

| Batch Scenario | Rows | Total Constraints | Profile (`k`, `parallel`, Total RAM Cap) | Peak Worker RSS | Wall Time | Memo Replay / Cache | Receipt |
|---|---:|---:|---|---:|---:|---|---|
| `three-party` (fresh) | 3 | 1,551,149 | `k=1`, `parallel=3`, **`<= 6 GiB` total** | **1,620.7 MiB** | **56.58 s** | `3` fresh, `2` PK cache hits | [`sharded_3party_verified.json`](receipts/sharded_3party_verified.json) |
| `three-party` (resume) | 3 | 1,551,149 | `k=1`, `parallel=3`, **`<= 6 GiB` total** | **1,620.5 MiB** | **6.79 s** | **`3/3` + anchor replayed**, fresh cold verify | [`sharded_3party_resume_verified.json`](receipts/sharded_3party_resume_verified.json) |
| `demo-8` | 8 | 3,765,676 | `k=2`, `parallel=2`, `<= 4.5 GiB`/worker | **3,235.8 MiB** | **141.98 s** | `4` fresh, `3` PK cache hits | [`sharded_demo8_verified.json`](receipts/sharded_demo8_verified.json) |
| **`demo-16`** | **16** | **7,319,236** | `k=1`, `parallel=3`, **`<= 6 GiB` total** | **1,633.4 MiB** | **151.53 s** | `16` fresh, **`16/16` PK cache hits** | [`sharded_demo16_verified.json`](receipts/sharded_demo16_verified.json) |

> [!NOTE]
> - All equal-`k` shards share the exact same authenticated SPARK verifying key (`vk_sha256 = 2c63be2e...` for `k=1`, `71be3a76...` for `k=2`; anchor `718d6ab0...`).
> - Capabilities are strictly separated: these receipts establish `native_shards_verified: true` and `continuity_verified: true` (`recursively_merged_snark: false`, `circuit_verification: false`).
> - Deserialized `spartan-whir` keys require `pk.prepare_for_proving()` and `vk.authenticate()`, adding `~5.3s` per `k=1` cold worker process; persistent warm workers (`WHIR-SHARD-02` below) eliminate this per-shard hydration tax.

## WHIR-SHARD-02: Persistent Warm Workers, Ordered Commitments, Selective BitVM3 Disputes & `k=1` Footprint

Extends the sharded architecture with persistent warm prover/verifier workers (`--worker-mode warm`), complete process-tree aggregate memory enforcement (`ProcessTreeMemoryEnforcer`, enforcing `<= 2,048 MiB`/worker tree and `<= 6,144 MiB` aggregate across all process trees), a versioned ordered batch commitment (`whir-bitvm-batch-commitment/v1`), selective BitVM3 disputes over shard proofs and continuity edges (`src/shard_dispute.rs`), and an exact 0-delta template-aware `k=1` SPARK garbled-circuit footprint analysis (`src/template_counter.rs`).

### 1. Fresh 16-, 32-, 64-, and 128-Row Benchmarks (CPU-Only, `k=1, parallel=3, threads=4`, `<= 6 GiB` Aggregate Tree Cap)

| Workload | Mode | Constraints | Fresh / Replay | Warm PK & VK Hits | Peak Worker RSS | Peak Aggregate Tree RSS | Wall Time | Throughput | Receipt |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `demo-16` | Cold subprocess | 7,319,236 | 16 / 0 | 0 / 0 | 1,633.5 MiB | 4,900.2 MiB | 219.67 s | 4.37 rows/min | [`whir_shard02_demo16_cold.json`](receipts/whir_shard02_demo16_cold.json) |
| **`demo-16`** | **Warm worker** | 7,319,236 | 16 / 0 | 13 / 13 | 1,633.5 MiB | 4,899.1 MiB | **131.27 s** (`1.67×`) | **7.31 rows/min** | [`whir_shard02_demo16_warm.json`](receipts/whir_shard02_demo16_warm.json) |
| `demo-16` | Memo resume | 7,319,236 | 0 / 16 | 13 / 13 | 1,633.3 MiB | 1,601.7 MiB | **9.24 s** (`23.8×`) | 103.95 rows/min | [`whir_shard02_demo16_resume.json`](receipts/whir_shard02_demo16_resume.json) |
| **`demo-32`** | **Warm** / Resume | 14,418,420 | 32 / 0 (0 / 32) | 29 / 29 | 1,636.7 MiB | 4,910.0 MiB | **210.09 s** / **9.84 s** | **9.14 rows/min** | [`demo32_warm`](receipts/whir_shard02_demo32_warm.json) / [`resume`](receipts/whir_shard02_demo32_resume.json) |
| **`demo-64`** | **Warm** / Resume | 28,616,788 | 64 / 0 (0 / 64) | 61 / 61 | 1,643.2 MiB | 4,927.0 MiB | **379.03 s** / **8.84 s** | **10.13 rows/min** | [`demo64_warm`](receipts/whir_shard02_demo64_warm.json) / [`resume`](receipts/whir_shard02_demo64_resume.json) |
| **`demo-128`** | **Warm** / Resume | **57,013,524** | 128 / 0 (0 / 128) | 125 / 125 | **1,642.7 MiB** | **4,927.6 MiB** (`< 6 GiB`) | **714.58 s** / **11.00 s** (`65×`) | **10.75 rows/min** | [`demo128_warm`](receipts/whir_shard02_demo128_warm.json) / [`resume`](receipts/whir_shard02_demo128_resume.json) |

- **Determinism**: `demo-16` cold, warm, and memoized resume produce the exact same `whir-bitvm-batch-commitment/v1` Merkle root (`9c6f1f2f156eb03718ed9bb6ca82e07a2f3611acbf715f7b0ab3d6c4bffaba38`). Prover and verifier warm pools are strictly process-isolated (`warm-worker --role prover` exits completely before `warm-worker --role verifier` starts).

### 2. Versioned Ordered Commitment & Selective BitVM3 Disputes (`src/shard_dispute.rs`, `tests/shard_dispute_tests.rs`)

- **Cross-Language Bit-Exact Commitment**: Rust `BatchCommitmentV1` matches all 4 live `16/32/64/128`-row Python receipts bit-for-bit, binding `batch_id`, `verifier_profile_hash`, `anchor_leaf`, ordered `shard_leaves[0..S)`, and ordered `edge_leaves[0..S+1]` (shard index, row span, `vk_sha256`, `proof_sha256`, `public_inputs_sha256`, and adjacent state commitments).
- **8/8 Adversarial Vectors Slashed** ([`whir_shard02_selective_disputes.json`](receipts/whir_shard02_selective_disputes.json)): `omission`, `duplication`, `reordering`, `cross_batch_substitution`, `invalid_proof`, `conflicting_endpoints`, `incorrect_totals`, and `unavailable_shard_data`.
- **O(1) Garbled Continuity-Edge Gadget**: `continuity_edge_dispute_circuit` (`1,728` input bits, **`991` non-free gates = `15,856 B` (`15.48 KiB`)**) verified end-to-end through real BitVM3 cut-and-choose (`n=4, f=1`), streaming garbling, honest/conflicting wire evaluations, local half-gate dispute, and anti-equivocation `Delta` recovery — slashing continuity fraud with **zero SNARK execution**.

### 3. Minimum `k=1` SPARK Garbled Footprint & Template vs Instance Separation (`src/template_counter.rs`, `tests/k1_spark_footprint_tests.rs`)

Validated `ExactTemplateCountContext` to **0-gate delta** against live `ExecuteMode` on `verify_pruned_merkle_multiproof` (`97,319,872` non-free) and a full 100-bit SPARK verifier (`293,878,201` non-free / `768,060,203` free), then measured the shared `k=1` VK (`2c63be2e...`) and swept 23 legal `116`-bit classical `JohnsonBound` schedules ([`whir_shard02_k1_footprint.json`](receipts/whir_shard02_k1_footprint.json)):

| Profile (`116`-bit Classical `JohnsonBound`) | Non-Free Gates | One-Time Garbled Instance (`16 B`/nf) | Cut-and-Choose (`n=4`) | Reduction vs Existing `k=1` | Reusable Artifacts (Committed Once) |
|---|---:|---:|---:|---:|---|
| Existing `k=1` shared VK (`2c63be2e`, `r1_f6_4_p16`) | 18,705,041,802 | 278.73 GiB | 1,114.91 GiB | 1.00× | `5.6 KiB` compact VK spec; 22 primitive Poseidon2/quintic templates = `405.12 MiB` IR (`83.75%` of gates, `1,604.9×` reuse); 12 Merkle templates = `4,970 MiB` |
| Existing anchor shared VK (`718d6ab0`) | 17,449,634,905 | 260.02 GiB | 1,040.08 GiB | 1.07× | `5.6 KiB` compact anchor VK spec; 32 reusable named templates (`85.43%` of gates) |
| Best 2×-rate low-RAM `k=1` (`r2_f6_4_p24`) | 10,768,404,580 | **160.46 GiB** | 641.85 GiB | **1.74×** | `5.6 KiB` spec; 34 named templates = `2,747 MiB` IR (`85.51%` of gates) |
| **Global min 116-bit `k=1` (`r6_f7_4_p24`)** | **6,298,987,177** | **93.86 GiB** (`7.95×` M14) | **375.45 GiB** | **2.97×** | `5.6 KiB` spec; 34 named templates = `1,457 MiB` IR (`86.50%` of gates) |
| **Continuity-edge BitVM3 gadget** | **991** | **15.48 KiB** | **61.94 KiB** | **18.9M×** | O(1) standalone Boolean gadget (no SNARK) |

### 4. Selective Shard Disputes vs Recursive Aggregation ([`whir_shard02_economics_comparison.json`](receipts/whir_shard02_economics_comparison.json))

| Metric (`N = 128` rows, `k = 1`, `57.01M` cons) | Selective Shard Disputes | Transparent Binary-Tree WHIR Recursion (Projected) | Groth16 / BN254 Wrapper (M14 Ref) |
|---|---:|---:|---:|
| Post-quantum transparent (no EC/pairings/trusted setup) | **Yes** | **Yes** | **No** (blocked) |
| Proving latency (`parallel=3`, `<= 6 GiB` cap) | **714.6 s** (measured) | ~2,530 s (`3.54×` slower; `>= 2–4×` RAM/node) | OOM (`>30 GiB` RAM) |
| Off-chain DA publication | 135.3 MiB (`~1.10 MB/row`) | **1.15 MiB** (`117.7×` smaller) | 192 B |
| Continuity-fraud garbled verifier | **15.48 KiB** (`991` nf, no SNARK) | `>= 93.9–278.7 GiB` (full WHIR proof) | 11.81 GiB |
| Single-shard garbled verifier (116-bit) | 93.86–278.73 GiB | `>= 93.9–278.7 GiB` | 11.81 GiB (M14) |
| Optimistic L1 footprint / fee (`10 / 100 sat/vB`) | **469 vB** (`4,690 / 46,900` sats) | **469 vB** (`4,690 / 46,900` sats) | 469 vB |
| Worst-case L1 dispute / fee (`10 / 100 sat/vB`) | **908 vB** (`9,080 / 90,800` sats; edge: `809 vB`) | **852 vB** (`8,520 / 85,200` sats; `-56 vB` delta) | 852 vB |

## WHIR-BITVM-TRACE-03: Interactive Verifier-Trace Bisection (`<= 35.78 MiB` One-Time Garbled)

Replaces monolithic 6.299B–18.705B-gate SPARK verification with a deterministic **116-bit classical `JohnsonBound` SPARK Verifier State Machine** (`src/trace_vm.rs`, `src/sha256_circuit.rs`), an interactive binary bisection protocol (`src/bisection.rs`), hardened 3-way challenger-sound dispute adjudication (`src/shard_dispute.rs`), **6 specialized BitVM3 local transition circuits** (`src/trace_step_circuits.rs`), Lean 4.19 bisection & soundness proofs (`formal/WhirBitvmFormal/TraceBisection.lean`), and live stock Bitcoin Core `/Satoshi:31.1.0/` regtest disputes (`scripts/regtest_trace_dispute.py`) on real SatsHedgeZero `k=1` SPARK proofs (`fixtures/shz_k1_shard/shard0_spark_proof.bin`).

- **Real Pinned SPARK Disputes & Challenger Soundness** (`tests/trace_dispute_tests.rs`): replaces synthetic proof callbacks with real independently pinned `116`-bit SPARK verification (`verify_shard_proof_dispute_pinned_spark`), verified against full upstream `spartan-whir` VK + `5/5` real proof mutations slashed; `6/6` malformed challenger attacks rejected via `DisputeVerdict::ChallengeRejected(...)` without slashing an honest operator; MAC-authenticated DA sessions with replay & deadline enforcement.
- **100% Native Step Execution Coverage**: `2,308,591 / 2,308,591` transitions of real `shard0_spark_proof.bin` pass `verify_step_native` in `13.92 s` (`0` failures), isolated in `<= 22` binary bisection rounds (`21` measured on real mutated `shard-000` step `578490`).

### 1. All 6 Specialized BitVM3 Step Circuits (Real SHZ `k=1` Witnesses, Live Cut-and-Choose `n=4, f=1` + Traced Eval + Gate Dispute + `Delta` Recovery)

| Step Circuit (`src/trace_step_circuits.rs`) | Trace Steps in `k=1` | Input Bits | Non-Free Gates (`16 B`/nf) | Free Gates | One-Time Garbled | `n=4` CnC Setup | Garble+Eval (`n=4`) | Verified |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `whir_fold_and_domain_pow` | 71,976 | 5,524 | **421,084** | 1,568,187 | **6.43 MiB** | 25.70 MiB | 1.51 s | Honest/Mal/CnC/Gate/Delta |
| `quintic_arith_and_sumcheck` | 100,506 | 5,676 | **659,021** | 2,197,304 | **10.06 MiB** | 40.22 MiB | 3.30 s | Honest/Mal/CnC/Gate/Delta |
| `poseidon2_w16_duplex` | 2,304 | 5,804 | **775,782** | 2,520,173 | **11.84 MiB** | 47.35 MiB | 3.01 s | Honest/Mal/CnC/Gate/Delta |
| `merkle_opening_compress` | 16,574 | 9,390 | **1,359,673** | 4,962,182 | **20.75 MiB** | 82.99 MiB | 4.40 s | Honest/Mal/CnC/Gate/Delta |
| `poseidon2_w24_leaf_sponge` | 8,858 | 14,294 | **2,257,347** | 8,382,176 | **34.44 MiB** | 137.78 MiB | 13.36 s | Honest/Mal/CnC/Gate/Delta |
| **`mem_access_and_transcript`** (worst-case) | 2,108,373 | 15,852 | **2,345,161** | 9,777,182 | **35.78 MiB** | **143.14 MiB** | **6.13 s** | Honest/Mal/CnC/Gate/Delta |

### 2. Monolithic vs Interactive Trace Bisection & `r6_f7_4_p24` Prover Memory Reality (`6 GiB` Hard Cap)

| Architecture (`116`-bit Classical `JohnsonBound`, `k=1` SHZ) | Prover Profile (`6 GiB` Cap, 4 CPU Threads) | Non-Free Gates | One-Time Garbled | `n=40` Setup | Bisection Rounds | L1 Dispute vBytes (`10 / 100 sat/vB`) | `< 1 GiB` Target |
|---|---|---:|---:|---:|---:|---:|---|
| Monolithic existing (`r1_f6_4_p16`) | **Fits** (`1,620.9 MiB`, `49.0 s` cold / `44.6 s` warm) | 18,705,041,802 | 278.73 GiB | 11,149 GiB | 0 | 524 vB (`5.2k / 52.4k` sats) | No |
| Monolithic minimum (`r6_f7_4_p24`, `32×` blowup) | **KILLED @ `6,156.0 MiB` (`318.2 s`)** (`5,081.5 MiB` setup alone) | 6,298,987,177 | 93.86 GiB | 3,754 GiB | 0 | 524 vB (`5.2k / 52.4k` sats) | No |
| **WHIR-BITVM-TRACE-03 (worst-case step)** | **Fits** (`r1_f6_4_p16`, `1,620.9 MiB`, `44.6 s` warm) | **2,345,161** (**2,686×–7,976×** smaller) | **35.78 MiB** (`119.29 MiB` all 6 kinds) | **1.40 GiB** | **<= 22** binary (`<= 11` 4-ary) | **718 vB** off-chain anchor (`7.2k / 71.8k` sats); `4,594 vB` full 22r on-chain (`45.9k / 459.4k` sats) | **Yes (`28.6×` below)** |

- **Prover Benchmark Receipt** ([`receipts/whir_trace03_r6_prover_benchmark.json`](receipts/whir_trace03_r6_prover_benchmark.json)): `r1_f6_4_p16` completes in `49.0 s` cold / `44.6 s` warm at `1,621–1,630 MiB`; `r2_f6_4_p24` stays at `1,984.8 MiB` HWM but exceeds `360 s` due to `pow_bits = 24` CPU grinding; `r6_f7_4_p24` consumes `5,081.5 MiB` in `292.15 s` just for `setup_keys` and is killed by `ProcessTreeMemoryEnforcer` at `6,156.0 MiB` (`318.17 s`).
- **Live Stock Bitcoin Core `/Satoshi:31.1.0/` Regtest** ([`receipts/whir_trace03_regtest.json`](receipts/whir_trace03_regtest.json)): **6 confirmed transactions** (`1,176 vB` across all paths — funding+anchor `366 vB`, bisection isolation anchor `194 vB`, real SHZ `k=1` step-`578490` disprove `158 vB`, equivocation slash `171 vB`, data-withholding timeout slash `137 vB`, honest settlement claim `150 vB`) + **7/7 negative mempool rejections** (malformed forged reject/equivocation/claim, premature honest/DA CSV timelocks, exact & fresh double-spend replays).
- **Lean 4.19 Formal Verification** ([`receipts/whir_trace03_formal.json`](receipts/whir_trace03_formal.json)): `WhirBitvmFormal.TraceBisection` adds **12 new axiom-audited theorems** (total **7 modules, 52/52 theorems, `0 sorry`**, standard axioms only) covering complete coverage, terminal acceptance, bisection invariant & `<= ceil(log2(T))` isolation (`2,308,591 <= 2^22`), checkpoint hash binding, challenger soundness (`malformed_challenger_never_slashes`), and monotonic failure latching.
- **Post-Quantum Security Audit** ([`receipts/whir_trace03_economics_and_pq_audit.json`](receipts/whir_trace03_economics_and_pq_audit.json)): separates classical vs quantum security across WHIR (`116`-bit classical -> QROM margin needs `>= 160-256`b & wider digests), SHA-256/Blake3 (`128`b Grover preimage / `85`b BHT collision), **128-bit AES-CCR wire labels (`64`b Grover -> upgrading to 256-bit SHA-256/SHAKE256 CCR doubles worst-case one-time data to `71.57 MiB`, STILL `14.3×` below `1 GiB`!)**, statistically PQ cut-and-choose (`n=40..128` production sizing), and classical secp256k1/BIP-340 Bitcoin L1 signatures (broken by Shor -> requires L1 PQ soft fork such as BIP-360/P2MR + PQ signature opcode).

## WHIR-GPU-01: Local RTX 5080 CUDA Acceleration & PCS Boundary Study ([`WHIR_GPU01.md`](WHIR_GPU01.md))

Experimental RTX 5080 (`sm_120`, WSL2) CUDA acceleration for zero-fork Spartan-WHIR SPARK proving under hard **12 GiB VRAM** and **6 GiB aggregate host RSS** caps, keeping all TRACE-04B soundness controls mandatory (`production_ready: false`; experimental GPU proofs are **not** promoted to production acceptance) and independently verifying **100%** of GPU proofs (`202/202` GPU + `184/184` CPU = `386/386`) using the separate pure-CPU verifier:

- **Kernel Qualification** ([`receipts/whir_gpu01_kernels.json`](receipts/whir_gpu01_kernels.json)): `30.82×` wall / `67.93×` kernel fused zero-copy Montgomery commit at `nvars=24` (`33.34 ms` vs `1,027.5 ms`), `77.73×` deterministic `atomicMin` 20-bit PoW grinding, `6.71×–8.29×` batched Split-Eq MLE evaluation, and verified negative results (`0.20×–0.40×` PCIe-bound Quintic fold, `0.66×` 16-bit PoW launch overhead, `rc=-10` VRAM cap rejection).
- **Matched 1 / 8 / 32 / 128-Row Settlement** ([`receipts/whir_gpu01_settlement_1_8_32_128.json`](receipts/whir_gpu01_settlement_1_8_32_128.json)): 128-row warm settlement (`57.0M` constraints, `129` proofs) improved from `410.39 s` (`18.7 rows/min`) on 4-thread parallel CPU to **`259.03 s`** (`29.6 rows/min`, **`1.58×`** wall / `1.62×` shard speedup) at `5,007.3 MiB` aggregate host RSS (`< 6 GiB`) and `290.9 MiB` CUDA pool / `1,456 MiB` `nvidia-smi` delta (`< 12 GiB`), with bit-identical canonical `vk_sha256` (`718d6ab0...` / `2c63be2e...`).
- **PCS Boundary & Failed Experiments** ([`receipts/whir_gpu01_pcs_boundary_and_failures.json`](receipts/whir_gpu01_pcs_boundary_and_failures.json), [`receipts/WHIR_GPU01_STATUS.json`](receipts/WHIR_GPU01_STATUS.json)): documents `spartan-whir@14d6da42` sealed `NoZkPcs`, zero-fork `GpuSparkProvingKey`, `rows8` cold GPU context tax (`0.985×`), and `r6_f7_4_p24` host 6 GiB OOM kill (`6,230.3 MiB` RSS despite `8,916 MiB <= 12,288 MiB` VRAM).

## Reproducible Commands

```sh
# Sharding coordinator unit tests (planner, RAM/VRAM admission, process-tree enforcer, ordered commitment, continuity tamper)
python3 integrations/bitvm3-nova/whir-bitvm/scripts/test_whir_proving_shards.py

# Empirically calibrate k, worker concurrency, RAM, and GPU VRAM on current hardware
python3 integrations/bitvm3-nova/whir-bitvm/scripts/whir_proving_shards.py calibrate \
  --prover-bin /path/to/whir_shard_prover \
  --out integrations/bitvm3-nova/whir-bitvm/receipts/whir_shard_calibration.json \
  --gpu-bench-receipt integrations/bitvm3-nova/whir-bitvm/receipts/rtx5080_whir_benchmark.json

# Run calibrated warm-worker sharded proving (16/32/64/128 rows) within a 6 GiB aggregate process-tree RAM cap
python3 integrations/bitvm3-nova/whir-bitvm/scripts/whir_proving_shards.py prove \
  --prover-bin /path/to/whir_shard_prover \
  --run-dir /tmp/whir_demo128 \
  --scenario demo-128 \
  --worker-mode warm --shard-rows 1 --parallel 3 --verify-parallel 3 \
  --memory-mib 2048 --total-memory-mib 6144

# Selective BitVM3 dispute matrix (8 adversarial vectors + garbled edge gadget) & k=1 SPARK footprint sweep
RAYON_NUM_THREADS=4 cargo test --manifest-path integrations/bitvm3-nova/whir-bitvm/Cargo.toml --release --locked --test shard_dispute_tests --test k1_spark_footprint_tests

# Rebuild WHIR-SHARD-02 economics comparison receipt
python3 integrations/bitvm3-nova/whir-bitvm/scripts/build_whir_shard02_report.py

# Full non-ignored verification suite (gadgets, control, multiround PoW, synthetic SPARK, SHZ clearing fixture, BitVM3 garbled enforcement, WHIR-SHARD-02 disputes & k=1 footprint)
RAYON_NUM_THREADS=4 cargo test --manifest-path integrations/bitvm3-nova/whir-bitvm/Cargo.toml --release --locked -j 4 -- --test-threads=2

# Full 116-bit JohnsonBound in-circuit SPARK verification of SatsHedgeZero 3-party 3-trade batch settlement + payout mutation rejection
RAYON_NUM_THREADS=4 cargo test --manifest-path integrations/bitvm3-nova/whir-bitvm/Cargo.toml --release --locked -j 4 --test spark_verifier_tests shz_three_party_three_trade_clearing_full_spark_circuit_verification -- --ignored --nocapture

# Live Bitcoin Core regtest dispute anchored to phase5_bitvm_garbled.json
python3 integrations/bitvm3-nova/whir-bitvm/scripts/regtest_whir_dispute.py --bitcoind /path/to/bitcoind --garbled-receipt integrations/bitvm3-nova/whir-bitvm/receipts/phase5_bitvm_garbled.json --out-receipt integrations/bitvm3-nova/whir-bitvm/receipts/phase5_bitvm_regtest.json

# Lean 4.19 formal proofs & axiom audit (7 modules, 52 theorems, 0 sorry)
cd integrations/bitvm3-nova/whir-bitvm/formal && lake build && lake env lean AxiomAudit.lean

# WHIR-BITVM-TRACE-03: real SHZ k=1 pinned SPARK disputes, challenger soundness, 100% native coverage (2.31M steps),
# 21-round bisection, and full BitVM3 garbled cut-and-choose across all 6 specialized step circuits
RAYON_NUM_THREADS=4 cargo test --manifest-path integrations/bitvm3-nova/whir-bitvm/Cargo.toml --release --locked --test trace_dispute_tests -- --nocapture

# WHIR-BITVM-TRACE-03: live Bitcoin Core regtest disputes anchored to real SHZ k=1 isolated step 578490
python3 integrations/bitvm3-nova/whir-bitvm/scripts/regtest_trace_dispute.py \
  --bitcoind /path/to/bitcoind \
  --garbled-receipt integrations/bitvm3-nova/whir-bitvm/receipts/whir_trace03_bitvm_garbled.json \
  --out-receipt integrations/bitvm3-nova/whir-bitvm/receipts/whir_trace03_regtest.json

# WHIR-BITVM-TRACE-03: bounded 6 GiB CPU benchmark of r1_f6_4_p16 vs r2_f6_4_p24 vs r6_f7_4_p24 proving
python3 integrations/bitvm3-nova/whir-bitvm/scripts/benchmark_r6_prover.py \
  --prover-bin /path/to/whir_shard_prover \
  --out-json integrations/bitvm3-nova/whir-bitvm/receipts/whir_trace03_r6_prover_benchmark.json \
  --memory-mib 6144 --threads 4

# WHIR-BITVM-TRACE-03: rebuild combined economics comparison & post-quantum security audit receipt
python3 integrations/bitvm3-nova/whir-bitvm/scripts/build_whir_trace03_report.py
```
