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
> - Deserialized `spartan-whir` keys require `pk.prepare_for_proving()` and `vk.authenticate()`, adding `~5.3s` per `k=1` cold worker process; keeping a persistent warm worker process across shards is the next throughput optimization (`~29%` speedup).

## Reproducible Commands

```sh
# Sharding coordinator unit tests (planner, fail-closed RAM/VRAM admission, 6 continuity tamper vectors)
python3 integrations/bitvm3-nova/whir-bitvm/scripts/test_whir_proving_shards.py

# Empirically calibrate k, worker concurrency, RAM, and GPU VRAM on current hardware
python3 integrations/bitvm3-nova/whir-bitvm/scripts/whir_proving_shards.py calibrate \
  --prover-bin /path/to/whir_shard_prover \
  --out integrations/bitvm3-nova/whir-bitvm/receipts/whir_shard_calibration.json \
  --gpu-bench-receipt integrations/bitvm3-nova/whir-bitvm/receipts/rtx5080_whir_benchmark.json

# Run calibrated, resumable, cold-verified sharded proving within a 6 GiB total RAM cap
python3 integrations/bitvm3-nova/whir-bitvm/scripts/whir_proving_shards.py prove \
  --prover-bin /path/to/whir_shard_prover \
  --run-dir /tmp/whir_demo16 \
  --scenario demo-16 \
  --calibration integrations/bitvm3-nova/whir-bitvm/receipts/whir_shard_calibration.json \
  --memory-mib 2048 --total-memory-mib 6144

# Full non-ignored verification suite (gadgets, control, multiround PoW, synthetic SPARK, SHZ clearing fixture, BitVM3 garbled enforcement)
RAYON_NUM_THREADS=4 cargo test --manifest-path integrations/bitvm3-nova/whir-bitvm/Cargo.toml --release --locked -j 4 -- --test-threads=2

# Full 116-bit JohnsonBound in-circuit SPARK verification of SatsHedgeZero 3-party 3-trade batch settlement + payout mutation rejection
RAYON_NUM_THREADS=4 cargo test --manifest-path integrations/bitvm3-nova/whir-bitvm/Cargo.toml --release --locked -j 4 --test spark_verifier_tests shz_three_party_three_trade_clearing_full_spark_circuit_verification -- --ignored --nocapture

# Live Bitcoin Core regtest dispute anchored to phase5_bitvm_garbled.json
python3 integrations/bitvm3-nova/whir-bitvm/scripts/regtest_whir_dispute.py --bitcoind /path/to/bitcoind --garbled-receipt integrations/bitvm3-nova/whir-bitvm/receipts/phase5_bitvm_garbled.json --out-receipt integrations/bitvm3-nova/whir-bitvm/receipts/phase5_bitvm_regtest.json

# Lean 4.19 formal proofs & axiom audit
cd integrations/bitvm3-nova/whir-bitvm/formal && lake build && lake env lean AxiomAudit.lean
```
