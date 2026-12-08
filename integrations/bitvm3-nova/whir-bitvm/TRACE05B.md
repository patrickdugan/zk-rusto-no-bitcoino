# WHIR-TRACE-05B: Independent Fraud Evidence, Conditional Statistical Soundness & Compact Funded Adjudication

> **Pinned Verifier Parameters**: `r1_f6_4_p16-116b-johnson/v1` (`116`-bit classical `JohnsonBound`), `program_id = f1a9174352fcebe64bd0cced6a47f05d075e2c8946b7f435609fc703863985d6`, `code_root = 2ac9369ae9defeffdb95e43a0bed9847ffd44bf4bf1740d6ebde557567c7386d`, `shard_k1_vk_sha256 = 2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271`, `anchor_vk_sha256 = 718d6ab098baf799f4978e296baff501283592cae2b2a9d9fba936eafa8abdce`.
>
> **Resource Envelope**: `4` CPU threads (`RAYON_NUM_THREADS=4`), `<= 6 GiB` aggregate host RSS (max observed across all G0–G3 runs: **`677.4 MiB`**), stock Bitcoin Core `/Satoshi:31.1.0/` regtest, RTX 5080 GPU admitted via preflight ONLY for SHZ G0 `--features gpu` verification (`<= 12 GiB` VRAM cap, fail-closed `rc=-10` verified at `64 MiB`).
>
> **Unqualified Capability Flags (Explicitly Preserved `false`)**: `label_acquisition_qualified = false`, `compact_graph_equivalent_enforcement = false`, `statistical_garbling_qualified = false`, `full_trace_routing_verified = false`, `full_bitcoin_bisection_enforced = false`, `formal_implementation_refinement = false`, `pq_security_qualified = false`, `production_ready = false`.

---

## 1. Executive Summary

WHIR-TRACE-05B closes three core evidentiary gaps identified after TRACE-05A without overstating protocol readiness:

1. **Gate G0 — Baseline Replay & Hardened SHZ Key Cache (`shz-whir-keycache/v3`)**:
   - Re-verified exact-head TRACE-04B/05A suites (`root cargo test` 19/19 with zero `unsafe`, `whir-bitvm --lib` 4/4, `trace04_soundness` 4/4, indexed Merkle & proving-shard suites, Lean 4 `lake build` + `AxiomAudit.lean`), preserving all legacy receipts and `Cargo.lock` files untouched.
   - Accurately classified TRACE-05A Gate G2 (`4/128` real garbled leaves, `124` synthetic, fixture-exported output labels) and its `8.734 GiB` scaling figure (a serialized disk/bandwidth estimate for the `2W` path-dependent binary graph — **not** an RSS lower bound and **not** a universal Bitcoin impossibility).
   - Hardened `SatsHedgeZero` (`research/whir_batch_settlement/src/shard.rs`, commit `139334fc4d3c3c3cdb1200e24ebabc79b9f915e1`) to **`shz-whir-keycache/v3`**, binding the full canonical ordered R1CS sparse relation (`A`, `B`, `C`), structured `SpartanSnarkConfig`, 64 KiB streaming `pk_sha256` & `vk_sha256`, independent expected VK pins (`anchor_gc1` and `shard_k1_gc1`), and failure-atomic publication (`meta.json` renamed last). Pure-CPU build verified zero CUDA linkage (`ldd`), `5/5` CPU tests passed, and GPU build passed `7/7` tests including real RTX 5080 proving + CPU cold verify + `64 MiB` `rc=-10` fail-closed.

2. **Gate G1 — All-Real 8-Leaf & 32-Leaf Separated-Role Independent Fraud Derivation**:
   - Implemented strictly separated OS role binary `src/bin/trace05b_roles.rs` (`operator-prepare-window`, `challenger-select`, `operator-open`, `challenger-derive`, `operator-honest-reclaim`) and preregistered threat model [TRACE05B_THREAT_MODEL.md](TRACE05B_THREAT_MODEL.md).
   - Froze a fresh GPU-proof real V2 window (`1_500_004..1_500_012`, `7 × mem_access_and_transcript (3.24M nf)` + `1 × whir_fold_and_domain_pow (1.23M nf)`) with **8/8 real garbled leaves (0 synthetic)**.
   - Proved **0 secret output labels** in `public_da/` via byte-level & hex-level scanning across every run.
   - Strictly **after** `Tx0_Bond` confirmation on live Bitcoin Core `31.1.0` regtest, the separate `challenger-derive` OS process (refusing `--private-dir`) independently discovered the corrupted step `j*` from `public_da/window_da_bundle.bin`, verified CnC regarbling, authenticated every active input label against `InputCommitmentTree`, streamed disk ciphertexts verifying Blake3 + SHA-256 Merkle root, evaluated via CPU-only `GateTraceEvaluateMode`, derived the 16-byte `reject_label`, traversed bisection with zero post-funding operator/presigner signatures, and slashed on L1 across **all 8 leaf positions (`j=0..7`)**, a **randomized withheld index**, **honest resistance / malicious challenger L1 rejection**, **dishonest garbler detection** (CnC + ciphertext tamper), **all 11/11 hostile substitution families**, DA timeout, challenger timeout, mid-dispute `bitcoind` restart, and live `invalidateblock` reorg (`548.7s` total).
   - Passed the **32-real-leaf scaling gate** (`1_500_000..1_500_032`, **32/32 real garbled leaves**, `1,522.89 MiB` finalized ciphertexts streamed to disk): peak RSS **`677.4 MiB`** (`prep`), **`31.5 MiB`** (`open`), **`36.0 MiB`** (`derive`), randomized withheld index `23` independently discovered and slashed in `152.8s`!
   - Honestly preserves **`label_acquisition_qualified = false`**: stock `garbled-snark-verifier` + stock Bitcoin Script does not yet enforce L1 Winternitz/Lamport bit-commitments or adaptor-OT releasing all `11,460–21,956` active input labels on-chain after funding.

3. **Gate G2 — Conditional Statistical Soundness (`math.comb`) & Majority-of-`k` vs Authenticated Garbling**:
   - Computed exact integer combinatorics (`math.comb`, zero Stirling shortcuts) for strict majority `b = floor(k/2) + 1`, explicitly reconciling earlier informal prose in `TRACE05A.md` (while keeping `TRACE05A.md` immutable).
   - Verified `n=8, k=4, b=3` malicious-party tests (consistent cross-instance inputs rejecting split-input attacks, `1`-bad-circuit majority survival, `2`-bad-circuit tie-policy threshold, dishonest opened-circuit regarbling rejection) and real V2 streaming benchmarks on BOTH `quintic_arith_and_sumcheck` and worst-case `mem_access_and_transcript` (`580.9 MiB` flat peak RSS!).
   - Audited authenticated garbling (WRK17-class, explicitly NOT conflated with leaky dual-execution), proof-attested garbling, and L1 `b`-of-`k` terminal witness translation, preserving **`statistical_garbling_qualified = false`**.

4. **Gate G3 — Matched 3-Arm Compact Adjudication Setup Experiment (`Arms A / B / C`)**:
   - Executed all 3 arms live on Bitcoin Core `31.1.0` regtest using the **exact same** all-real 8-leaf G1 independently derived witness, plus `W = 8..4096` scaling benchmarks and a live depth-24 (`2^24 > 7.15M` leaves, `801 B` control block) Bitcoin Core consensus spend!
   - **Arm B** (disk-backed streaming DFS `2W` binary graph) proved **exact on-chain equivalence** to Arm A (`6 txs`, `1,192 vB`), verified restartable disk replay + streaming SHA-256 root, and held peak active Python heap completely **flat at `270.3–271.2 KiB`** (`+0.9 KiB` across a `512x` scale jump `W=8..4096`!) while Arm A heap scaled linearly `460x` (`20.9 -> 9,613.1 KiB`).
   - **Arm C** (direct committed Taproot dispute-leaf tree) cut presignatures from `2W` to **`0`**, cut on-chain settlement from `6 txs / 1,192 vB` to **`2 txs / 345 vB` (`-71.06%`)**, and passed live Bitcoin Core `31.1.0` consensus validation at **depth 24 (`801 B` control block, `351 vB`)** — while honestly setting **`compact_graph_equivalent_enforcement = false`** due to output-constraint/payout deltas, pre-funding DA requirements, and the remaining `O(T)` upfront garbling barrier.

---

## 2. Gate G1 Summary — All-Real Separated-Role Fraud Matrix

Receipts: [`receipts/trace05b_g1_allreal_independent_fraud.json`](receipts/trace05b_g1_allreal_independent_fraud.json), [`receipts/trace05b_g1_32leaf_scaling.json`](receipts/trace05b_g1_32leaf_scaling.json).

| Leaf `j` | V2 Step | Real `StepKind` | Non-Free Gates | Zero Leak in `public_da/` | Challenger Discovered `j*` | Derive (s) | Slash Tx (`167 vB`, Bitcoin Core `31.1.0`) |
|---:|---:|---|---:|:---:|:---:|---:|---|
| `0` | `1500004` | `mem_access_and_transcript` | `3,244,810` | Yes | `0` | `9.678`* | `cb846c23dc4ad419...` |
| `1` | `1500005` | `mem_access_and_transcript` | `3,244,810` | Yes | `1` | `1.052` | `65459ad86b7f7a6f...` |
| `2` | `1500006` | `mem_access_and_transcript` | `3,244,810` | Yes | `2` | `1.107` | `cd94f0c11eeb51ef...` |
| `3` | `1500007` | `mem_access_and_transcript` | `3,244,810` | Yes | `3` | `1.038` | `8f1c7539feea8993...` |
| `4` | `1500008` | `mem_access_and_transcript` | `3,244,810` | Yes | `4` | `1.153` | `43734c9912508059...` |
| `5` | `1500009` | `mem_access_and_transcript` | `3,244,810` | Yes | `5` | `1.055` | `9596cbdaa609efad...` |
| `6` | `1500010` | `mem_access_and_transcript` | `3,244,810` | Yes | `6` | `1.017` | `d2a9c46e305234d3...` |
| `7` | `1500011` | `whir_fold_and_domain_pow` | `1,229,907` | Yes | `7` | `0.433` | `649903d3a1446ebf...` |
| **Rand** | `1500004` | withheld `j*=0` | `3,244,810` | Yes | `0` | `4.655`* | `6aa1765112f92613...` |
| **32-Scale** | `1500023` | withheld `j*=23` (`32/32` real) | `3,244,810` | Yes | `23` | `0.453` | `3b50f019600e6040...` |

*\*Includes exhaustive CnC regarbling across all 8 leaves (`--verify-all-cnc true`).*

- **11/11 Hostile Substitution Families Rejected**: `program_id`, `code_root`, `vk_sha256`, `profile_id`, `proof_tape`, `opcode`, `state_hash`, `cross_instance_label` (caught fail-closed in `challenger-derive`); `rel_idx`, `session_id`, `outpoint` (caught on L1 by Bitcoin Core `OP_EQUALVERIFY`).
- **Honest / Dishonest / Operational**: Honest window produced zero false slashes; malicious challenger forced evaluation derived only `accept_label` and failed L1 consensus with random guesses and stolen cross-session labels; honest operator defended via `operator-honest-reclaim` (`167 vB`) and reclaimed unilaterally (`137 vB`); dishonest garbler caught via both CnC regarbling and ciphertext Blake3/Merkle verification; DA timeout, challenger timeout, `bitcoind` restart resume, and live `invalidateblock`/`reconsiderblock` reorg all verified.

---

## 3. Gate G2 Summary — Exact Majority-of-`k` Combinatorics & Comparison

Receipts: [`receipts/trace05b_g2_statistical_soundness.json`](receipts/trace05b_g2_statistical_soundness.json), [`receipts/trace05b_g2_empirical_rust.json`](receipts/trace05b_g2_empirical_rust.json).

Formula: $\Pr[\text{cheat}] = \binom{k}{b} / \binom{n}{b}$ for strict majority $b = \lfloor k/2 \rfloor + 1$; security bits $= \log_2 \binom{n}{b} - \log_2 \binom{k}{b}$.

| `(n, k)` | `b` | Exact Security (bits) | If Garbler Wins Ties (`-1.585b`) | `Q = 2^20` Union Bound (bits) | Finalized Transfer (`k × 49.51 MiB`) | All-`n` Garbling Work |
|---|---:|---:|---:|---:|---:|---:|
| `(4, 1)` (G1 smoke) | `1` | `2.000000` | `2.000000` | `-18.000000` | `0.05 GiB` | `0.19 GiB` |
| `(8, 4)` (G2 bench) | `3` | `3.807355` | `2.222392` | `-16.192645` | `0.19 GiB` | `0.39 GiB` |
| `(40, 20)` | `11` | **`13.748612`** | `12.163650` | `-6.251388` | `0.97 GiB` | `1.93 GiB` |
| `(128, 64)` | `33` | **`41.137647`** | `39.552684` | `21.137647` | `3.09 GiB` | `6.19 GiB` |
| `(256, 128)` | `65` | **`80.980464`** | `79.395501` | `60.980464` | `6.19 GiB` | `12.38 GiB` |
| `(372, 186)` (≥116b) | `94` | `117.088482` | `115.503520` | `97.088482` | `8.99 GiB` | `17.99 GiB` |
| `(408, 204)` (≥128b) | `103` | **`128.294447`** | `126.709485` | `108.294447` | **`9.86 GiB`** | **`19.73 GiB`** |
| `(440, 220)` | `111` | **`138.255311`** | `136.670349` | `118.255311` | `10.64 GiB` | `21.27 GiB` |
| `(472, 236)` (≥128b @ `2^20`) | `119` | **`148.216181`** | `146.631218` | **`128.216181`** | **`11.41 GiB`** | **`22.82 GiB`** |

- **TRACE-05A Prose Reconciliation**: Earlier informal prose in `TRACE05A.md` (preserved immutable) MUST NOT be used for parameter sizing; `40/20` yields only `13.75` bits and `128/64` yields only `41.14` bits. Reaching `>= 128` bits single-dispute requires `n=408/k=204`, and clearing `128` bits after a `2^20` multi-dispute union bound requires `n=472/k=236`.
- **Empirical `n=8/k=4` Streaming Rust Benchmark (`4` threads)**:
  - `quintic_arith_and_sumcheck` (`1.47M` nf): setup `0.518s`, regarble `0.255s`, streaming eval `1.121s`, finalized ct `89.59 MiB`, peak RSS **`580.9 MiB`** (all 5 malicious-party variants green).
  - `mem_access_and_transcript` (`3.24M` nf, worst-case): setup `1.090s`, regarble `0.553s`, streaming eval `2.429s`, finalized ct `198.05 MiB`, peak RSS **`580.9 MiB`** (flat!). Extrapolated streaming time at `n=408/k=204`: ~`55.6s` garbler setup, `28.2s` regarble, `123.9s` sequential eval at bounded ~`581 MiB` RSS.
- **Authenticated Garbling (WRK17-class) vs Majority-of-`k` vs Proof-Attested Garbling**:
  - WRK17-class authenticated garbling cuts online ciphertext from `9.86–11.41 GiB` to **`49.51 MiB` (`204x–236x` smaller)**, but requires interactive OT + `3.24M` authenticated AND preprocessing triples and is designated-verifier unless extended to an N-party committee (and is **never** equated with leaky dual-execution).
  - Direct L1 Tapscript `b`-of-`k` hashlocks (`k=204`: ~`7.2 KiB` script, ~`9.1 KiB` witness) fit within Bitcoin Core `400 kvB` standardness, **conditional** on soldered cross-instance input consistency — hence `statistical_garbling_qualified = false`.

---

## 4. Gate G3 Summary — Matched 3-Arm Compact Adjudication (`Arms A / B / C`)

Receipt: [`receipts/trace05b_g3_3arm_adjudication.json`](receipts/trace05b_g3_3arm_adjudication.json).

### 4.1 Matched Live Bitcoin Core `31.1.0` Regtest Comparison (`W = 8`, identical all-real G1 witness)

| Metric | Arm A: In-Memory Binary (`2W`) | Arm B: Disk-Streaming Binary (`2W`) | Arm C: Direct Taproot Leaves |
|---|---:|---:|---:|
| Presignatures | `16` | `16` | **`0`** |
| Taproot script commits | `32` | `32` | `10` |
| Garbling bytes (`W=8`, all real) | `383,097,232 B` (`365.3 MiB`) | `383,097,232 B` (`365.3 MiB`) | `383,097,232 B` (`365.3 MiB`) |
| DA + active labels (`W=8`) | `2,833,244 B` | `2,833,244 B` | `2,833,244 B` |
| Serialized setup tx bytes | `6,411 B` | `6,411 B` (`7,138 B` disk+idx) | **`0 B`** |
| On-chain txs (incl. `Tx0_Bond`) | `6` | `6` | **`2`** |
| Total on-chain vBytes | `1,192 vB` | **`1,192 vB`** (exact match) | **`345 vB` (`-71.06%`)** |
| Critical-path confirmations | `6` | `6` | **`2`** |
| Restartable disk replay | No | **Yes** (`root = 0a98fcaa...`) | N/A |
| Equivalent L1 enforcement to Arm A | Baseline | **Yes (`true`)** | **No (`false` — see deltas)** |

- **Live Depth-24 Bitcoin Core `31.1.0` Consensus Spend**: `2^24 = 16,777,216` leaf capacity (`> 7.15M` trace steps), **`801 B`** BIP-341 control block, **`351 vB`** slash tx (`def31d993c71a2e4...`) accepted live!

### 4.2 Streaming Scaling Benchmark (`W = 8` to `W = 4096`, bit-exact BIP-340)

| `W` | Depth `d` | Arm A Heap (`KiB`) | Arm B Heap (`KiB`) | Arm B DFS Stack | Arm B Disk (`KiB`) | Arm C Setup (`s`) | Arm C Control Block (`B`) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| `8` | `3` | `20.9` | `270.3` | `3` | `7.0` | `0.19` | `161` |
| `32` | `5` | `74.5` | `270.5` | `5` | `27.9` | `0.19` | `225` |
| `128` | `7` | `290.9` | `270.8` | `7` | `111.7` | `0.19` | `289` |
| `512` | `9` | `1,178.5` | `270.8` | `9` | `447.0` | `0.24` | `353` |
| `2048` | `11` | `4,745.9` | `271.1` | `11` | `1,788.0` | `0.43` | `417` |
| `4096` | `12` | **`9,613.1`** (`460x`) | **`271.2`** (`+0.9 KiB`!) | `12` | `3,576.0` | `0.75` | `449` |

### 4.3 True Remaining Full-Trace Bottleneck & Optional TRACE-05C Recommendation
- Arm B proves TRACE-05A's `8.734 GiB` figure is strictly a **disk/bandwidth serialization cost**, NOT an RSS barrier (active memory stays `O(log W)` flat).
- Arm C eliminates `2W` presignatures completely, exposing the **true remaining full-trace bottleneck**: committing `output_commit_false(j)` for all `T = 7.15M` steps before funding still requires `O(T)` upfront garbling (`~337 TiB` at `n=1`), where **`mem_access_and_transcript` accounts for `96.42%` (`6,896,007 / 7,152,329`)** of all steps and `100%` of worst-case gate count (`3,244,810` nf gates).
- **Recommended next step (TRACE-05C)**: macro-instruction / batched memory-and-transcript compression shrinking `T` by `10x–100x`, paired with post-bisection / reusable garbled VM templates and L1 bit-commitment input-label release.

---

## 5. Exact Reproducibility Commands

```bash
# 1. SatsHedgeZero key-cache v3 (pure-CPU zero-CUDA + optional GPU)
cd research/whir_batch_settlement
RAYON_NUM_THREADS=4 cargo build --release --locked -j 4 --bin whir_shard_prover
RAYON_NUM_THREADS=4 cargo test --release --locked -j 4 --lib -- --nocapture
# Optional (only after nvidia-smi admission <= 12 GiB VRAM):
RAYON_NUM_THREADS=4 cargo test --release --locked -j 4 --features gpu --lib -- --test-threads=1 --nocapture

# 2. zk-rusto-no-bitcoino G0 baseline + Lean formal audit
cargo test --release --locked -j 4
cd integrations/bitvm3-nova/whir-bitvm
RAYON_NUM_THREADS=4 cargo test --release --locked -j 4 --lib
RAYON_NUM_THREADS=4 cargo test --release --locked -j 4 --test trace04_soundness -- --nocapture
python3 scripts/trace04_indexed_merkle_reference.py
python3 scripts/test_whir_proving_shards.py
(cd formal && lake build && lake env lean AxiomAudit.lean)

# 3. Gate G1 all-real 8-leaf + 32-leaf separated-role regtest suite
RAYON_NUM_THREADS=4 cargo build --release --locked -j 4 --bin trace05b_roles
python3 -u scripts/regtest_trace05b_g1_independent_fraud.py \
  --bitcoind /path/to/bitcoin-31.1/bin/bitcoind \
  --roles-bin target/release/trace05b_roles \
  --fixture-dir fixtures/trace05a_gpu_cpu_parity \
  --out-receipt receipts/trace05b_g1_allreal_independent_fraud.json \
  --out-scaling-receipt receipts/trace05b_g1_32leaf_scaling.json

# 4. Gate G2 majority-of-k empirical test & exact combinatorics audit
TRACE05B_EXPORT_G2=1 RAYON_NUM_THREADS=4 cargo test --release --locked -j 4 \
  --test trace05b_g2_majority_and_auth_garble -- --nocapture
python3 scripts/trace05b_g2_statistical_audit.py \
  --empirical-rust-json receipts/trace05b_g2_empirical_rust.json \
  --out-receipt receipts/trace05b_g2_statistical_soundness.json

# 5. Gate G3 matched 3-arm regtest comparison
python3 -u scripts/regtest_trace05b_3arm_comparison.py \
  --bitcoind /path/to/bitcoin-31.1/bin/bitcoind \
  --roles-bin target/release/trace05b_roles \
  --fixture-dir fixtures/trace05a_gpu_cpu_parity \
  --out-receipt receipts/trace05b_g3_3arm_adjudication.json

# 6. Status ledger & SHA-256 manifest verification
python3 scripts/trace05b_build_status.py --check
```
