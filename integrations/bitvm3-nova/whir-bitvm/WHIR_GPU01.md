# WHIR-GPU-01: Local RTX 5080 CUDA Acceleration & Spartan-WHIR PCS Boundary Study

Experimental GPU acceleration for transparent **Spartan-WHIR SPARK** (`116`-bit classical `JohnsonBound`, `r1_f6_4_p16`, KoalaBear `P = 2^31 - 2^24 + 1`, QuinticTrinomial `X^5 + X^2 - 1`, Poseidon2 widths `16`/`24`) executed strictly on a local **NVIDIA GeForce RTX 5080 Laptop GPU (16 GB, `sm_120`, 60 SMs)** under **WSL2 (`Ubuntu 24.04`)**, with hard resource caps of **12 GiB VRAM (`12,288 MiB`)** and **6 GiB aggregate host proving RSS (`6,144 MiB`)**, zero paid cloud resources, and **100% independent pure-CPU verification** of every generated proof.

> [!IMPORTANT]
> **TRACE-04B Correctness Policy (`production_ready: false`):** This branch is an experimental prover-acceleration study. Experimental GPU proofs are **not** promoted to production acceptance. All TRACE-04B soundness controls, `--locked` tests, and honest capability flags ([`receipts/WHIR_GPU01_STATUS.json`](receipts/WHIR_GPU01_STATUS.json)) remain mandatory and untouched. MIT CUDA prover code lives exclusively in `SatsHedgeZero` (`research/whir_gpu_bench` + optional `--features gpu` in `research/whir_batch_settlement`), keeping `zk-rusto-no-bitcoino`'s default crate protocol-neutral with zero `unsafe` Rust and keeping the verifier strictly CPU-only.

---

## 1. Environment, Pins, and Resource Caps

| Parameter | Value |
|---|---|
| GPU Hardware | NVIDIA GeForce RTX 5080 Laptop GPU (`16,303 MiB` total, `sm_120`, 60 SMs), Driver `577.05` |
| CUDA / OS | `nvcc 12.8.93`, `Linux 6.18.58.1-microsoft-standard-WSL2` (`Ubuntu 24.04`), `Python 3.12.3` |
| Rust Toolchain | `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)` |
| Upstream Pins | `ethereum/spartan-whir@14d6da42` (unmodified), `Client-Side-Proving/Plonky3@458ef546` (unmodified) |
| Security Profile | `116`-bit classical `JohnsonBound` (`r1_f6_4_p16`), `vk_sha256` identical between CPU & GPU |
| Hard Resource Caps | `<= 12,288 MiB` VRAM (CUDA `whir_gpu_set_vram_cap` + `nvidia-smi` watchdog), `<= 6,144 MiB` aggregate host RSS (`ProcessTreeMemoryEnforcer`) |
| Verifier Isolation | Separate pure-CPU `whir_shard_prover` binary (compiled without `--features gpu`, `CUDA_VISIBLE_DEVICES=""`) |

---

## 2. CUDA WHIR Kernel Qualification & Benchmarks (`receipts/whir_gpu01_kernels.json`)

Every GPU kernel in `SatsHedgeZero/research/whir_gpu_bench` (`cuda/whir_gpu.cu`, `src/lib.rs`) is qualified bit-for-bit against pinned `Plonky3@458ef546` CPU before timing:

- **Zero-copy KoalaBear Montgomery layout**: runtime-verified `#[repr(transparent)]` `u32` Montgomery representation eliminates host-side Montgomery conversion before H2D.
- **`DeviceCodewordBridge`**: hands `CudaKoalaDft::dft_batch` outputs directly in VRAM (`d_buf_b`) to `CudaPoseidon2Mmcs::commit` with **`0` Merkle H2D bytes** on base-field commits.
- **Hard 12 GiB VRAM cap**: verified positive & negative (`1 MiB` cap rejected with `ERR_VRAM_CAP_EXCEEDED = -10`).
- **Deterministic `atomicMin` Poseidon2-16 PoW grinder**: strictly minimal witness verified by `DuplexChallenger::check_witness` (note: Plonky3's parallel CPU `grind` uses Rayon `find_any`, making GPU `atomicMin` strictly more deterministic).
- **Batched Split-Eq Base-Field MLE evaluation** (`eval_base_mle_split_eq_kernel`): bit-exact vs `p3_multilinear_util::Poly::eval_base`.
- **Single-pass QuinticTrinomial fold** (`fold_quintic_kernel`): bit-exact vs CPU, benchmarked explicitly as a PCIe-wall negative experiment.

### 2.1 Fused Zero-Copy Montgomery VRAM Commit (`NTT + Poseidon2-24/16 Merkle`, vs 4T CPU)

| `nvars` | Matrix (`H × W`) | 4T CPU | RTX 5080 Wall | RTX 5080 Kernel | H2D / D2H | Wall Speedup | Kernel Speedup |
|---:|---|---:|---:|---:|---:|---:|---:|
| `18` | `65,536 × 16` | 52.8 ms | **6.62 ms** | 1.24 ms | 2.48 / 2.53 ms | **7.98×** | **42.71×** |
| `20` | `262,144 × 16` | 202.5 ms | **22.98 ms** | 3.06 ms | 9.39 / 9.59 ms | **8.81×** | **66.17×** |
| `22` | `1,048,576 × 16` | 781.7 ms | 260.05 ms | 158.10 ms | 37.12 / 37.82 ms | 3.01× | 4.94× |
| **`24`** | **`524,288 × 64`** | **1,027.5 ms** | **33.34 ms** | **15.13 ms** | **12.79 / 4.00 ms** | **30.82×** | **67.93×** |
| `25` | `1,048,576 × 64` | 2,260.1 ms | 278.28 ms | 193.87 ms | 74.38 / 7.88 ms | 8.12× | 11.66× |

*(Cold vs warm CUDA scratch pool at `nvars=24`: `50.56 ms` cold vs `39.02 ms` warm.)*

### 2.2 End-to-End Drop-In `p3_whir::WhirProver` (116-Bit `JohnsonBound`, Unmodified CPU `WhirVerifier` Verified)

| `nvars` | Scale Role | 4T CPU Total | RTX 5080 Total | Commit Speedup | Total Speedup | H2D / D2H | Peak VRAM | CPU Verify |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| `16` | Control | 96.9 ms | **60.8 ms** | 8.21× | 1.59× | 8.5 / 6.5 MiB | 289 MiB | 1.88 ms |
| `18` | Medium table | 221.6 ms | **79.8 ms** | **11.46×** | **2.78×** | 34.0 / 26.0 MiB | 289 MiB | 2.15 ms |
| `20` | SHZ 1/2-row witness | 728.9 ms | **249.0 ms** | **8.62×** | **2.93×** | 156 / 116 MiB | 289 MiB | 2.70 ms |
| `22` | SHZ 3/4-row witness | 2,691.4 ms | **965.4 ms** | 5.96× | **2.79×** | 624 / 464 MiB | 386 MiB | 3.00 ms |
| `24` | SPARK fixed/read (`p=20`) | 5,897.7 ms | **2,542.7 ms** | 2.55× | **2.32×** | 1,248 / 832 MiB | 706 MiB | 4.90 ms |
| `25` | PQ-05 SPARK table (`p=22`) | 17,371.5 ms | **11,205.8 ms** | 4.79× | 1.55× | 2,656 / 1,760 MiB | 1,412 MiB | 6.01 ms |

### 2.3 Deterministic PoW Grinding & Batched Split-Eq MLE Evaluation

| Primitive | Workload | 4T CPU | RTX 5080 Wall | RTX 5080 Kernel | Wall Speedup | Kernel Speedup |
|---|---|---:|---:|---:|---:|---:|
| PoW Grinding (`atomicMin`) | `16`-bit | 1.07 ms | 1.62 ms | 0.22 ms | **0.66× (negative)** | 4.86× |
| PoW Grinding (`atomicMin`) | **`20`-bit** | **218.07 ms** | **2.81 ms** | 2.18 ms | **77.73×** | **100.0×** |
| PoW Grinding (`atomicMin`) | `22`-bit | 182.94 ms | **9.65 ms** | 9.05 ms | **18.95×** | 20.21× |
| PoW Grinding (`atomicMin`) | `24`-bit | 312.65 ms | **21.30 ms** | 20.71 ms | **14.68×** | 15.10× |
| Split-Eq Batched MLE | `nvars=22, 10 claims` | 58.9 ms | **7.10 ms** | 0.76 ms | **8.29×** | **77.88×** |
| Split-Eq Batched MLE | `nvars=24, 10 claims` | 253.6 ms | **37.80 ms** | 15.05 ms | **6.71×** | **16.85×** |

---

## 3. Spartan-WHIR PCS Integration Boundary (`spartan-whir@14d6da42`)

Auditing `ethereum/spartan-whir@14d6da42` exposed three structural boundaries for GPU PCS integration:

1. **Sealed `NoZkPcs` trait (`src/pcs.rs`)**: `NoZkPcs` requires private `sealed::SealedNoZkPcs`, blocking external crates from instantiating `SpartanProtocol<PoseidonEngine<EF>, CustomGpuPcs>`.
2. **Hardcoded CPU `Plonky3WhirPcs` (`src/plonky3_whir_pcs.rs`)**: instantiates CPU `Radix2DFTSmallBatch<F>`, CPU `PoseidonMmcs = RcMmcs<MerkleTreeMmcs<...>>`, and CPU `PoseidonChallenger`.
3. **Round-1+ `ExtensionMmcs` pointer bounce (`p3-whir`)**: round-0 base-field commits match `DeviceCodewordBridge` with `0` Merkle H2D bytes (`387` hits across `129` proofs = `3/3` base commits per proof), while round-1+ extension-field commits wrap reconstituted `Vec<EF>` inside `FlatMatrixView`, bouncing `~300 MiB/shard` across PCIe unless `ExtensionMmcs` carries a device handle.

### Zero-Fork Resolution (`SatsHedgeZero/research/whir_gpu_bench/src/gpu_spark.rs`)

Every R1CS, outer/inner sumcheck, SPARK table preprocessing, grand-product, and `WhirConfig` helper in `spartan-whir@14d6da42` is `pub`, and every proof/VK wire type serializes identically via `bincode` (`MerkleCap<KB, [KB; 8]>`, `PrunedMerklePaths<KB, 8>`). `GpuSparkProvingKey::from_authenticated_vk(&vk)`:

- Hydrates directly from an independently authenticated CPU `vk.bin` (skipping the `~350 MiB` CPU `pk.bin`), commits fixed SPARK tables on RTX 5080, and **cryptographically asserts bit-exact Merkle root equality** against `vk.spark_fixed_commitments()`.
- Executes **all 5 SPARK WHIR commitments & openings** (`witness`, `fixed_value`, `fixed_audit`, `read_group_0`, `read_group_1`) and batched Split-Eq MLE evaluations on RTX 5080 CUDA (`Arc`-shared fixed trees avoid cloning `~256 MiB` per warm shard).
- Emits standard `spartan_whir::PoseidonProof<QuinticExtension>` (`wire_convert` takes `0.87–1.16 ms`) with **identical `vk_sha256`** (`718d6ab0...` anchor, `2c63be2e...` `k=1` shard), verified directly by the unmodified pure-CPU `PoseidonVerifyingKey::verify()`.

---

## 4. Matched CPU vs GPU Settlement Benchmarks (`1`, `8`, `32`, `128` Rows)

Source receipt: [`receipts/whir_gpu01_settlement_1_8_32_128.json`](receipts/whir_gpu01_settlement_1_8_32_128.json). Both pure-CPU and GPU binaries compile `spartan-whir@14d6da42` with identical `features = ["parallel"]` so CPU baselines are maximally parallelized. Every single generated proof (`202` GPU proofs + `184` CPU proofs = **`386/386`**) was independently verified from disk by the separate pure-CPU verifier (`0` failures; identical `vk_sha256` and `verifier_profile_hash_hex`).

| Workload (`k=1`, `r1_f6_4_p16`, `<= 6 GiB` Host, `<= 12 GiB` VRAM) | CPU Wall | GPU Wall | Wall Speedup | CPU Mean Shard | GPU Mean Shard | Shard Speedup | CPU / GPU Peak Agg RSS | GPU VRAM Pool / `smi` Δ | GPU H2D / D2H | CPU-Verified Proofs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`1` row cold** (`p=1, 4T`) | 16.47 s | **14.63 s** | 1.13× | 4.85 s | **2.59 s** | **1.88×** | 1,688 / 1,698 MiB | 291 / 486 MiB | 578 / 403 MiB | **2 / 2** |
| **`1` row warm** (`p=1, 4T`) | 17.35 s | **13.66 s** | 1.27× | 5.03 s | **2.56 s** | **1.97×** | 1,685 / 1,696 MiB | 291 / 486 MiB | 578 / 403 MiB | **2 / 2** |
| **`8` rows cold** (`p=3, 2T`) | **56.70 s** | 57.55 s | **0.99× (cold tax)** | 7.91 s | **5.44 s** | 1.45× | 5,010 / 4,980 MiB | 291 / 1,456 MiB | 3,277 / 2,282 MiB | **9 / 9** |
| **`8` rows warm** (`p=3, 2T`) | 40.80 s | **30.77 s** | **1.33×** | 7.96 s | **4.74 s** | **1.68×** | 5,033 / 4,989 MiB | 291 / 1,456 MiB | 3,277 / 2,282 MiB | **9 / 9** |
| **`32` rows warm** (`p=3, 2T`) | 113.59 s | **75.60 s** | **1.50×** | 8.59 s | **4.98 s** | **1.73×** | 5,075 / 5,007 MiB | 291 / 1,456 MiB | 12,530 / 8,728 MiB | **33 / 33** |
| **`128` rows warm** (`p=3, 2T`, `57.0M` cons) | 410.39 s | **259.03 s** (`29.6 rows/m`) | **1.58×** | 8.59 s | **5.32 s** | **1.62×** | 5,086 / **5,007 MiB** | **291 / 1,456 MiB** (`11.8%` cap) | 49,541 / 34,510 MiB | **129 / 129** |

### 4.1 GPU Warm Concurrency Sweep (`demo-8`, `<= 6 GiB` Aggregate Host RSS)

| GPU Warm Config (`demo-8`) | Wall Time | Throughput | Mean Shard | Peak Agg Host RSS | `nvidia-smi` VRAM Δ |
|---|---:|---:|---:|---:|---:|
| `parallel=1`, `threads=4` | 33.75 s | 14.2 rows/min | **2.60 s** | **1,720 MiB** | **486 MiB** |
| `parallel=2`, `threads=2` | 35.92 s | 13.4 rows/min | 4.78 s | 3,315 MiB | 971 MiB |
| **`parallel=3`, `threads=2`** | **30.77 s** | **15.6 rows/min** | 4.74 s | **4,989 MiB** (`< 6 GiB`) | **1,456 MiB** (`< 12 GiB`) |

### 4.2 Per-Stage GPU `k=1` Shard Breakdown & Amdahl Bottleneck (`rows128_gpu_warm_p3`)

Across the 128-row warm GPU run (`5.32 s` mean shard; total GPU kernel time across all 129 proofs = `12.71 s`, H2D = `13.16 s`, D2H = `7.04 s`, `387` zero-copy bridge hits):

| Stage | Mean Time (`rows1_p1`, 4T) | Mean Time (`rows128_p3`, 2T) | Share (`rows128`) | Execution Target |
|---|---:|---:|---:|---|
| **`spark_products`** | **1,062.7 ms** | **2,308.1 ms** | **43.4%** | **CPU (dominant bottleneck)** |
| `spark_fixed_open` | 488.0 ms | 1,167.7 ms | 21.9% | Hybrid (CPU SVO sumcheck + GPU NTT/Merkle) |
| `spark_read_open` | 478.2 ms | 1,060.0 ms | 19.9% | Hybrid (CPU sumcheck + GPU NTT/Merkle) |
| `read_commit` | 283.1 ms | 385.1 ms | 7.2% | GPU NTT+Merkle + CPU transpose/pad |
| `witness_open` | 84.8 ms | 165.7 ms | 3.1% | Hybrid (CPU sumcheck + GPU NTT/Merkle) |
| `r1cs_outer_inner` | 97.8 ms | 128.8 ms | 2.4% | CPU |
| `read_tables_compute` | 49.6 ms | 64.8 ms | 1.2% | CPU |
| `fixed_ood_prep` + `witness_commit` + `wire_convert` | 14.1 ms | 40.4 ms | 0.8% | GPU (`wire_convert = 1.16 ms`) |

**Key takeaway:** Accelerating NTT, Poseidon2 Merkle, and batched MLE evaluation cuts `k=1` proving nearly in half (`1.97×` single-worker, `1.58×` 128-row wall vs parallel CPU, and `2.76×` vs `WHIR-SHARD-02`'s `714.6 s` baseline), while **`spark_products` (`43.4%`) and CPU-side WHIR sumcheck folding (`~35%`) now dominate**. Moving SPARK batched grand-product sumchecks and device-resident WHIR folding into VRAM is required for `5×–10×+` end-to-end speedup.

---

## 5. Failed & Negative Experiments Preserved (`receipts/whir_gpu01_pcs_boundary_and_failures.json`)

| ID | Experiment | Measured Outcome | Root Cause / Engineering Lesson |
|---|---|---|---|
| **F1** | Single-pass `QuinticExtension` fold across PCIe (`2^18..2^22`) | **0.20×–0.40×** (`2.5×–5×` slower than CPU) | `20 B/elem` H2D + `10 B/elem` D2H (`2.5–35 ms`) swamps `0.20–2.62 ms` CUDA kernel. Sumcheck folding must remain VRAM-resident across rounds. |
| **F2** | GPU PoW grinding at `pow_bits = 16` (`r1_f6_4_p16`) | **0.66×** (`1.62 ms` GPU vs `1.07 ms` 4T CPU) | Launch/sync latency exceeds ~65k CPU hashes. Keep `pow_bits <= 16` on CPU; GPU wins decisively at `pow_bits >= 20` (`77.7×` at 20-bit). |
| **F3** | Hard VRAM cap enforcement (`--vram-cap-mib 64`) | **Rejected cleanly** (`exit=101`, `VRAM cap exceeded (rc=-10)`) | Confirms fail-closed CUDA pool budget enforcement. |
| **F4** | Verifier GPU prohibition (`warm-worker --role verifier --backend gpu`) | **Rejected cleanly** (`exit=1`, `"strictly CPU-only"`) | Verifier path never touches CUDA or GPU memory. |
| **F5** | `k=4` GPU shard under 6 GiB host cap + 12 GiB VRAM cap | Completed at **`5,956.3 MiB`** (`97.0%` of 6 GiB cap) | `Arc`-shared GPU PK barely squeezes under 6 GiB (vs CPU `k=4` OOM kill at `6,160 MiB`), leaving `0` headroom for `parallel > 1`; `k=1` remains optimal. |
| **F5b** | **`r6_f7_4_p24`** (`32×` blowup) `k=1` on GPU under 6 GiB host / 12 GiB VRAM | **KILLED (`memory_limit`)** at **`6,230.3 MiB` host RSS** (`39.5 s`), VRAM `8,916 MiB <= 12,288 MiB` | Confirms 12 GiB VRAM alone cannot bypass the 6 GiB host RAM wall when Plonky3 Merkle leaf matrices & fixed setup tables reside in host RAM. |
| **Cold-8** | `demo-8` cold GPU subprocesses (`p=3`) vs cold CPU (`p=3`) | **0.985×** (`57.55 s` GPU vs `56.70 s` CPU) | Per-process CUDA context initialization + CPU `SparkTables` re-hydration (`~3.7 s`/shard) cancels single-shard GPU gain unless persistent warm workers are used (`30.77 s`, `1.87×` faster warm vs cold). |

---

## 6. Mandatory TRACE-04B & Regression Test Results

All mandatory TRACE-04B soundness checks, `AGENTS.md` default-crate guarantees, and SatsHedgeZero CPU/GPU tests pass:

- `cargo test --manifest-path integrations/bitvm3-nova/whir-bitvm/Cargo.toml --release --locked -j 4 --test trace04_soundness -- --nocapture`: **4/4 passed** (`1.42 s`)
- `python3 integrations/bitvm3-nova/whir-bitvm/scripts/trace04_indexed_merkle_reference.py`: **2,080 valid / 8,319 rejected**
- `python3 integrations/bitvm3-nova/whir-bitvm/scripts/test_whir_proving_shards.py`: **5/5 passed** (`0.117 s`)
- `cargo test --manifest-path integrations/bitvm3-nova/whir-bitvm/Cargo.toml --release --locked -j 4 --lib --test shard_dispute_tests -- --test-threads=2`: **3/3 lib + 2/2 shard_dispute passed** (`1.38 s`)
- `cargo test` (root `zk-rusto-no-bitcoino` default crate — zero `unsafe` Rust): **19/19 passed**
- `SatsHedgeZero` `shz-whir-gpu-bench --lib`: **1/1 passed** (`gpu_spark_prover_verified_by_unmodified_cpu_verifier`, `0.69 s`)
- `SatsHedgeZero` `shz-whir-batch-settlement` pure CPU (`--lib`): **3/3 passed** (`0.09 s`)
- `SatsHedgeZero` `shz-whir-batch-settlement --features gpu`: **1/1 passed** (`gpu_proves_real_shz_anchor_and_k1_shard_verified_by_cpu_cold_verifier`, `14.30 s`)

---

## 7. Reproducibility Instructions (WSL2 Ubuntu 24.04 + CUDA 12.8)

```bash
export PATH="/usr/local/cuda/bin:$HOME/.cargo/bin:$PATH"
export RAYON_NUM_THREADS=4

# 1. Run CUDA WHIR kernel qualification & benchmarks (12 GiB hard VRAM cap)
CARGO_TARGET_DIR=/tmp/shz-whir-gpu-target \
  cargo run --manifest-path "$SHZ_REPO/research/whir_gpu_bench/Cargo.toml" \
  --release --bin whir_gpu_bench -- --out receipts/whir_gpu01_kernels.json

# 2. Build separate pure-CPU verifier/prover binary & optional GPU prover binary
CARGO_TARGET_DIR=/tmp/shz-whir-cpu-target \
  cargo build --manifest-path "$SHZ_REPO/research/whir_batch_settlement/Cargo.toml" \
  --release --bin whir_shard_prover -j 4

CARGO_TARGET_DIR=/tmp/shz-whir-gpu-target \
  cargo build --manifest-path "$SHZ_REPO/research/whir_batch_settlement/Cargo.toml" \
  --release --features gpu --bin whir_shard_prover -j 4

# 3. Run matched 1, 8, 32, and 128-row CPU vs GPU settlement benchmarks + F1..F6
python3 integrations/bitvm3-nova/whir-bitvm/scripts/run_whir_gpu01_benchmark.py \
  --cpu-bin /tmp/shz-whir-cpu-target/release/whir_shard_prover \
  --gpu-bin /tmp/shz-whir-gpu-target/release/whir_shard_prover \
  --kernels-receipt integrations/bitvm3-nova/whir-bitvm/receipts/whir_gpu01_kernels.json \
  --out-settlement integrations/bitvm3-nova/whir-bitvm/receipts/whir_gpu01_settlement_1_8_32_128.json \
  --out-failures integrations/bitvm3-nova/whir-bitvm/receipts/whir_gpu01_pcs_boundary_and_failures.json \
  --vram-cap-mib 12288 --host-ram-cap-mib 6144

# 4. Run mandatory TRACE-04B locked soundness & root crate tests
cargo test --manifest-path integrations/bitvm3-nova/whir-bitvm/Cargo.toml --release --locked -j 4 --test trace04_soundness -- --nocapture
python3 integrations/bitvm3-nova/whir-bitvm/scripts/trace04_indexed_merkle_reference.py
python3 integrations/bitvm3-nova/whir-bitvm/scripts/test_whir_proving_shards.py
cargo test
```
