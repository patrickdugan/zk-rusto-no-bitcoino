# WHIR-TRACE-05A (NEON): Cross-Repo CPU/GPU Parity & Pre-Funded Bounded Arbitrary-Step Bitcoin Disputes

Research artifact — no mainnet funds, deployment, private credentials, custody default changes, or production promotion.

- **Verifier / Coordinator Branch**: `patrickdugan/zk-rusto-no-bitcoino@research/whir-trace05a-neon` (based on `feat/whir-bitvm3-shz-clearing@5e2589b` + handoff `3fce60d`, porting PR #38 `33a1a64`)
- **Prover Branch**: `patrickdugan/SatsHedgeZero@research/whir-trace05a-neon` (based on `feat/whir-bitvm3-batch-settlement@223c434`)
- **Pinned Profile & Keys**: `r1_f6_4_p16` (`116`-bit classical `JohnsonBound`), `anchor_vk_sha256 = 718d6ab098baf799f4978e296baff501283592cae2b2a9d9fba936eafa8abdce`, `shard_k1_vk_sha256 = 2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271`, `program_id_v2 = f1a9174352fcebe64bd0cced6a47f05d075e2c8946b7f435609fc703863985d6`, `code_root_v2 = 2ac9369ae9defeffdb95e43a0bed9847ffd44bf4bf1740d6ebde557567c7386d`
- **Resource Envelope**: `4` CPU threads (`RAYON_NUM_THREADS=4`), `<= 6 GiB` aggregate host RSS (observed peak `5,251.7 MiB` CPU / `5,144.8 MiB` GPU), `<= 12 GiB` GPU VRAM on local RTX 5080 under explicit GPU admission preflight (observed total peak `6,199 MiB` including baseline host VRAM, CUDA pool `290.9 MiB`), zero paid cloud.

---

## Gate Summary (G0–G3)

### G0 — Paired Baseline Recovery & PR #38 Reconciliation ([`receipts/trace05a_g0_baseline.json`](receipts/trace05a_g0_baseline.json))
- Ported all 8 changed files of coordinator PR #38 (`33a1a64`) onto `research/whir-trace05a-neon` with 0 conflicts, preserving historical `WHIR-GPU-01` and `TRACE-04B` receipts byte-identical and `Cargo.lock` untouched (`--locked`). Added hosted V2 CI workflow `.github/workflows/whir-trace05a.yml` and absolute VRAM cap guarding in `scripts/whir_proving_shards.py`.
- Re-verified full locked `TRACE04B.md` suite: root `cargo test` 19/19 (zero `unsafe`), `trace04_indexed_merkle_reference.py` (`2,080/8,319`), `test_whir_proving_shards.py` 5/5, `whir-bitvm --lib` 4/4, `trace04_soundness` 4/4, `trace04b_g1_isa_and_parity` (`7,152,329` / `7,177,597` steps, `152` op sigs, `2.04M KiB` RSS), `trace04b_g2_auth_dispute`, `trace04b_g3_g5_garbled_v2_circuits` (`3,244,810` nf / `49.51 MiB`), Bitcoin Core `31.1.0` regtest (`10/10` vectors, `14` negative checks), and Lean `4.19.0` (`75/75` theorems, `0 sorry`, `0` custom axioms).
- **SHZ hardening & bugfix (`SatsHedgeZero@0bec538`)**:
  - Verified pure-CPU `whir_shard_prover` links **zero** CUDA libraries (`ldd`) and rejects `--backend gpu` on verifier/CPU builds.
  - Hardened key cache (`shz-whir-keycache/v2`) with atomic sidecar `.meta.json` binding schema version, `cache_tag`, R1CS shape dimensions, `SpartanSnarkConfig`, and `vk_sha256` (fails closed on missing/mismatched cache).
  - Fixed real CUDA pool bug in `research/whir_gpu_bench/cuda/whir_gpu.cu`: `whir_gpu_set_vram_cap` + `ScratchPool::ensure` now evict cached oversized buffers when cap is lowered, verified by new test `gpu_vram_cap_overflow_fails_closed_without_cpu_fallback` failing closed at `64 MiB` with `rc=-10` (`ERR_VRAM_CAP_EXCEEDED`) and zero silent CPU fallback.

### G1 — Cross-Repo CPU/GPU Statement & Execution Parity ([`receipts/trace05a_g1_coordinator_batches.json`](receipts/trace05a_g1_coordinator_batches.json), [`receipts/trace05a_g1_v2_execution_parity.json`](receipts/trace05a_g1_v2_execution_parity.json))
- **Two Independent Paired `k=1` Shards (`fixtures/trace05a_gpu_cpu_parity/`)**:
  - `shard0` (`public_inputs_sha256 = 1d1a4462...`, `vk = 2c63be2e...`): fresh CPU proof (`6.30s` prove, `7,137,082` V2 steps) and fresh RTX 5080 GPU proof (`4.27s` prove, `7,159,616` V2 steps, `76/76` op sigs circuit-verified) BOTH accepted by separate pure-CPU native verifier AND Trace-VM V2 under pinned `program_id = f1a91743...`.
  - `shard1` (`public_inputs_sha256 = 306d8f1b...`, `vk = 2c63be2e...`): fresh CPU proof (`6.32s`, `7,170,963` V2 steps) and fresh GPU proof (`4.47s`, `7,163,444` V2 steps, `76/76` op sigs circuit-verified) BOTH accepted cleanly.
  - **12 Adversarial Mutation Families Rejected** on fresh GPU proofs: payout/PI mutation, cross-shard PI swap, `program_id`, `vk_sha256`, `profile_id`, `batch_id`, shard range/index, `committed_root`, `funding_outpoint`, proof byte mutation, truncated proof tape, and trailing proof bytes (plus 3 native pure-CPU negative controls).
- **Matched 1 / 8 / 32-Row Coordinator Batches (`whir_proving_shards.py`, warm workers, `<= 6 GiB` RSS, `<= 12 GiB` VRAM)**:

| Batch | Rows (Constraints) | CPU Wall (`4T`) | GPU Wall (RTX 5080) | Speedup | CPU / GPU Peak Host RSS | GPU Pool / `nvidia-smi` Peak | Independent CPU Verifies |
| :--- | ---: | ---: | ---: | ---: | :---: | :---: | :---: |
| `rows1` | 1 (`0.66M`) | `19.19s` | `20.08s` | `0.956x` (negative: setup tax) | `1,687 / 1,698 MiB` | `290.9 / 5,229 MiB` | `2/2` (`100%`) |
| `rows8` | 8 (`3.77M`) | `46.31s` | `40.90s` | `1.132x` | `5,252 / 5,145 MiB` | `290.9 / 6,199 MiB` | `9/9` (`100%`) |
| `rows32` | 32 (`14.42M`) | `119.50s` | `87.39s` | `1.367x` | `5,208 / 5,095 MiB` | `290.9 / 6,199 MiB` | `33/33` (`100%`) |

*(Note: Historical 128-row matched run is preserved in `receipts/whir_gpu01_settlement_1_8_32_128.json` at `259.03s` GPU vs `410.39s` CPU, `1.584x`.)*

### G2 — Pre-Funded Complete Bounded Arbitrary-Step Regtest Graphs ([`TRACE05A_BOUNDED_GRAPH_SPEC.md`](TRACE05A_BOUNDED_GRAPH_SPEC.md), [`receipts/trace05a_g2_bounded_regtest_graph.json`](receipts/trace05a_g2_bounded_regtest_graph.json))
- Anchored to a **real 128-step contiguous Trace-VM V2 window** (`steps 1,006,760..1,006,887`) extracted from fresh GPU proof `shard0_gpu_proof.bin` (`receipts/trace05a_g2_real_window_anchor.json`), with real BitVM3 V2 garbled circuit commitments and evaluated labels on challenged leaves (`rel = 5, 11, 19, 91`).
- Presigning key is **deleted BEFORE `Tx0_Bond` is broadcast**; Challenger selects arbitrary $j^*$ strictly **AFTER `Tx0_Bond` confirms** and executes the complete bisection + disprove path with **0 post-funding Operator or Committee signatures** on live **Bitcoin Core `/Satoshi:31.1.0/` regtest**:

| Window $W$ | Depth $d$ | Enumerated Leaves / Verified Routes | Pre-Signed Txs (Setup) | Setup Bundle Bytes | On-Chain Path Txs | On-Chain Path vBytes | Live Post-Funding Test |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **8** | 3 | `8 / 8` | `16` | `8,931 B` | `6` | `1,200 vB` | Arbitrary malicious `j*=5` unilateral slash + 8 leaf consensus rejections |
| **32** | 5 | `32 / 32` | `64` | `35,763 B` | `8` | `1,618 vB` | Arbitrary malicious `j*=19` slash + honest `j*=11` defended after CSV=4 + stale/cross-outpoint rejections |
| **128** | 7 | `128 / 128` | `256` | `143,091 B` | `10` | `2,044 vB` | Arbitrary malicious `j*=91` unilateral slash **across live mid-dispute `bitcoind` shutdown & restart** (after round 3) |
| **Full `2^23`** (`7.15M` steps, extrapolated) | 23 | `8,388,608` | **`16,777,216`** | **`8.734 GiB`** (1 signer) / **`18.734 GiB`** (10 signers) | `26` | `~5,506 vB` | **SCALING BARRIER PROVEN**: linear `2W` path-dependent setup exceeds `6 GiB` host cap per shard! |

- **Additional live regtest vectors verified**: honest no-dispute unilateral claim (`370 vB`, CSV=16), challenger mid-bisection timeout (CSV=4), operator DA refusal timeout slash (CSV=4), live `invalidateblock` + competing miner + `reconsiderblock` reorg, 0-fee bisection edge exhaustion (`min relay fee not met`) recovered atomically via `submitpackage` CPFP (`14/14` negative consensus checks passed).

### G3 — Security Limits, Capability Flags & SHA-256 Manifest ([`receipts/trace05a_g3_security_limits_and_manifest.json`](receipts/trace05a_g3_security_limits_and_manifest.json), [`receipts/TRACE05A_STATUS.json`](receipts/TRACE05A_STATUS.json))
- **Garbling**: `n=4, f=1` remains a `2.0`-bit (`25%` survival) smoke test (`statistical_garbling_qualified: false`). `trace05a_g3_security_limits_and_manifest.json` specifies separate majority-of-$k$ cut-and-choose (requiring input-consistency proofs; e.g. `n=128, k=64` → `36.4`-bit, `n=256, k=128` → `73.4`-bit, `n=440, k=220` → `126.9`-bit combinatorial soundness) and authenticated-garbling/dual-execution threat models without overclaiming implementation.
- **Unqualified Flags Strictly Preserved `false`**:
  - `full_trace_routing_verified: false` & `full_bitcoin_bisection_enforced: false` (proven `16.78M` presigned txs / `8.73 GiB/shard` barrier without covenants)
  - `statistical_garbling_qualified: false` (`n=4, f=1` is smoke-test only)
  - `formal_implementation_refinement: false` (75 Lean 4.19 theorems prove the abstract V2 ISA model, not Rust/circuit/Script equivalence)
  - `pq_security_qualified: false` (classical BIP-340/Taproot ECC, 116-bit classical WHIR, AES-CCR Free-XOR; 256-bit labels alone do not prove PQ garbling)
  - `production_ready: false` (research only; zero live funds or custody default changes)

---

## Reproducible Commands

```bash
# 1. Pure-CPU independent verifier & SHZ locked tests (in SatsHedgeZero)
cd research/whir_batch_settlement
CUDA_VISIBLE_DEVICES="" cargo build --release --locked -j 4 --bin whir_shard_prover
CUDA_VISIBLE_DEVICES="" cargo test --release --locked -j 4 --lib
# Optional GPU build (admitted RTX 5080 <= 12 GiB VRAM):
cargo build --release --locked -j 4 --features gpu --bin whir_shard_prover
cargo test --release --locked -j 4 --features gpu --lib -- --test-threads=1

# 2. Verifier / Coordinator locked CPU-only suite (in zk-rusto-no-bitcoino)
cargo test
cd integrations/bitvm3-nova/whir-bitvm
CUDA_VISIBLE_DEVICES="" RAYON_NUM_THREADS=4 cargo test --release --locked -j 4 --test trace04_soundness -- --nocapture
CUDA_VISIBLE_DEVICES="" RAYON_NUM_THREADS=4 cargo test --release --locked -j 4 --test trace05a_g1_g2_v2_parity -- --nocapture
python3 scripts/test_whir_proving_shards.py
python3 scripts/regtest_trace05a_bounded_graph.py \
  --bitcoind bitcoind \
  --window-anchor receipts/trace05a_g2_real_window_anchor.json \
  --out-receipt receipts/trace05a_g2_bounded_regtest_graph.json
python3 scripts/trace05a_g3_audit.py
cd formal && lake build && lake env lean AxiomAudit.lean
```
