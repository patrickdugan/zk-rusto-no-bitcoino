# RAMZK-06 Report: Memory-Efficient ZetaProofs, End-to-End GPU Witness Hiding, 128-Bit Classical Security, and Batch-Clearing Arithmetic

## Executive Summary

RAMZK-06 continues the RAMZK program from pinned revisions `zk-rusto-no-bitcoino@0ea8fe07` and `BitVMArena@c4f1a4ba` on WSL2 (`19 GiB` physical host RAM) + NVIDIA GeForce RTX 5080 Laptop GPU (`15,915 MiB` VRAM), preserving frozen `RAMZK-01`..`RAMZK-05` results and keeping the default root `zk-rusto-no-bitcoino` crate untouched (`0` `unsafe` Rust, `21/21` tests passing).

**All four technical objectives achieved verified, reproducible results:**

1. **Objective A — Memory ceiling broken on all 4/4 targets (100% live Full-ZK + unmodified upstream cold CPU verification)**:
   - Combining compact sparse circuits (`t1`/`t2`-fused SHA-256 + materialized Poseidon2-16) with staged low-memory proving (`StagedPoseidonZkProvingKey`, $\le 320\text{ KB}$ streamed fixed OOD evaluation, and group-by-group read-tree drop-and-rehydrate for $V \ge 2^{24}$) slashes paired peak RAM (`VmHWM`) by **`4.88×`** on `Zeta CRT n=64` (`11,907.5 MiB -> 2,438.1 MiB`, `2.49×` faster) and **`1.73×`** (`-4.90 GiB`) on `multi_block B=8` at identical `val_dom = 2^24` (`11,595.2 MiB -> 6,696.6 MiB`).
   - All four RAMZK-05 OOM targets now prove live with Full-ZK well inside the `19 GiB` host RAM budget (`0–11.6 MiB` swap) and pass cold pure-CPU (`CUDA_VISIBLE_DEVICES=""`) verification on **unmodified upstream `ethereum/spartan-whir@14d6da42`**:
     - **Target 1 (`ZetaProofs CRT n=128`)**: `val_dom` $2^{26} \to 2^{24}$, `nnz` $52.61\text{M} \to 15.18\text{M}$ (`3.47×` cut), **`6,704.8 MiB` HWM** (`0.0 MiB` swap), `2,605,187 B` proof, cold upstream verify **`216.41 ms`**.
     - **Target 2 (`same_block B=32`)**: `val_dom` $2^{26} \to 2^{25}$, **`13,653.3 MiB` HWM**, `2,700,280 B` (**`84,384 B/payment`** — `26.3×` smaller/payment than RAMZK-04's `2,223,011 B`), **`4.22 s/payment`** CPU proving (`9.8×` faster/payment than RAMZK-04's `41.47 s`), cold upstream verify **`114.79 ms`**.
     - **Target 3 (`multi_block B=16`)**: `val_dom = 2^25`, **`12,931.5 MiB` HWM** (`0.0 MiB` swap), `2,695,448 B` (`168,466 B/payment`), cold upstream verify **`89.28 ms`**.
     - **Target 4 (`multi_block B=32`)**: `val_dom` $2^{26} \to 2^{25}$, **`14,112.0 MiB` HWM** (`0.0 MiB` swap), `2,700,312 B` (**`84,385 B/payment`** across 4 distinct blocks), cold upstream verify **`340.36 ms`**.
2. **Objective B — End-to-end RTX 5080 Full-ZK Spartan GPU witness hiding (`spartan-whir-ramzk06` + `#![forbid(unsafe_code)]` `HybridGpuHidingMmcs`)**:
   - Extends RAMZK-05's standalone probe into full end-to-end Spartan Full-ZK GPU proving while preserving **100% unmodified upstream CPU verifier compatibility** (`ethereum/spartan-whir@14d6da42`).
   - On paired `multi_block B=1` (`526,440` constraints, `val_dom = 2^22`, 3 reps): RTX 5080 Full-ZK GPU cuts setup **`4.39×`** vs Full-ZK CPU (`2.99 s` vs `13.13 s`) and **`5.53×`** vs transparent SPARK GPU (`16.54 s`), accelerates SPARK read-table commits **`8.16×`** (`1.57 s` vs `12.77 s`) and Hiding-WHIR witness commitment **`5.21×`** (`47.9 ms` vs `249.6 ms`), executes `27` GPU Poseidon2 MMCS commits with `4` zero-copy GPU resident DFT $\to$ MMCS handoffs, `1` tiny multi-matrix CPU mask fallback, `0` VRAM fallbacks, `578.0 MiB` peak VRAM, and passes cold pure-CPU unmodified upstream `vk.authenticate()` + `vk.verify()` + tamper rejection. (See Section 3.2 for the explicit host 15 W GPU power-cap execution boundary on extended GPU batch sweeps.)
3. **Objective C — 128-bit composed classical security (`Poseidon12OcticEngine`) with separate quantum accounting**:
   - Reproduces all `116`-bit `PoseidonQuinticEngine` baselines (`8`-elem `Poseidon2-16`, $F_P^5$) and adds widened `12`-elem `Poseidon2-24` + `OcticBinExtension` ($F_P^8 = F_P[X]/(X^8-3)$) achieving **`178`-bit attainable composed classical security** (`128`-bit target lifted to `132`-bit per-WHIR / `135`-bit per-Merkle component targets) across `12/12` verified live proofs under both `JohnsonBound` and conservative `UniqueDecoding`.
   - Going from `116`-bit to `128`-bit under `JohnsonBound` grows proof size by **`1.37–1.39×`** (`2.18 MB -> 3.00 MB` on payment `B=1`); moving to conservative `UniqueDecoding` adds another **`1.29–1.41×`** (`3.00 MB -> 3.88 MB`).
   - Quantum security is separated explicitly: `Poseidon12OcticEngine` provides **`123.95`-bit BHT quantum collision security** (below 128-bit quantum) and halves effective PoW grinding bits under Grover search.
4. **Objective D — Synthetic private batch-clearing application workload (`n ∈ {8, 16, 32, 64}`)**:
   - Full application circuit enforcing 16-bit signed fills/prices, exact integer settlement legs $E = Q \cdot P$, signed 40-bit initial balances (with negative starting margin deficits), non-negative 42-bit solvency, 3 conservation checks, and hiding Poseidon2 commitments (`Com_pre`, `Com_E`, `Com_post`).
   - Quantifies the irreducible $O(n^2)$ non-matrix application floor (**`50.8%–77.0%`** of total constraints, dominated by Poseidon2 commitments). Despite this floor, **Field Freivalds (`field`) crosses over `direct` at `n = 16`** and cuts constraints **`-27.8%` at `n = 64`** (`1,669,708` vs `2,313,902`), while **12-prime CRT (`crt`) crosses over between `n = 32` and `n = 64`** (`-22.9%`, `1,784,110` vs `2,313,902`), with both dropping `padded_cons` from $2^{22} \to 2^{21}$ and rejecting all 4 negative tamper classes (commitment, conservation, modular wrap $E + P_{\text{KB}}$, and insolvency).

---

## 1. Environment, Pinned Inputs & Scope Boundaries

- **Pinned repositories**: `zk-rusto-no-bitcoino@0ea8fe07b658c9e29987f812a3fd65d553369b33`, `BitVMArena@c4f1a4bac2bb27d0dab96364eb9fe80002ea509c`.
- **Pinned proof dependencies**: `ethereum/spartan-whir@14d6da4211eda59e65cfd0af5e2dcd89d523edc3` (used unmodified as `spartan-whir-upstream` for cold pure-CPU verification, and separately pinned in `research/ramzk06/spartan-whir-ramzk06/` with `PATCH_NOTES.md`), `Plonky3@458ef546a251ab4d9d73c453d24a414334786ca0`, `shz-whir-gpu-bench@139334fc4d3c3c3cdb1200e24ebabc79b9f915e1`.
- **Workload**: Honest synthetic Bitcoin Core `31.1` regtest 64-payment workload (`research/ramzk05/fixtures/regtest_batch_workload.json`, chain selection & confirmation depth separately verified by Bitcoin Core), deterministic synthetic integer matrices, and deterministic synthetic batch-clearing instances.
- **Host hardware**: WSL2 Ubuntu 24.04 (`19,999 MiB` physical RAM, `RAYON_NUM_THREADS=4`), NVIDIA GeForce RTX 5080 Laptop GPU (`15,915 MiB` VRAM, scheduled through `vramorama run`).
- **Explicit exclusions**: No public-network broadcasts, no Bitcoin Script settlement/dispute execution, no garbling table execution, no red-team campaigns, and no modifications to the default root `zk-rusto-no-bitcoino` crate.

---

## 2. Objective A: Memory-Ceiling Profiling & Breaking All Four Targets

### 2.1 Paired A/B Memory Profiles (Baseline Unstaged vs Compact Staged)

| Workload | Configuration | Constraints | R1CS Linear Entries (`nnz`) | `val_dom` | Setup | Prove (med) | Verify (med) | Proof Bytes | Peak `VmHWM` | Peak Swap | Reduction |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `zeta n=64 crt` | Baseline unstaged | `616,104` | `13,375,768` | `2^24` | `26.96 s` | `75.84 s` | `120.9 ms` | `2,478,191` | `11,907.5 MiB` | `0.0 MiB` | — |
| `zeta n=64 crt` | **Compact staged** | `749,229` | **`4,009,107`** (`3.34×` ↓) | **`2^22`** (`4×` ↓) | **`11.99 s`** | **`30.48 s`** (`2.49×` ↑) | `104.8 ms` | **`2,238,471`** | **`2,438.1 MiB`** | `0.0 MiB` | **`4.88×` HWM ↓** |
| `multi_block B=8` | Baseline unstaged | `3,317,268` | `19,158,900` | `2^24` | `29.61 s` | `82.21 s` | `111.9 ms` | `2,579,011` | `11,595.2 MiB` | `20.0 MiB` | — |
| `multi_block B=8` | **Compact staged** | **`2,889,828`** (`-12.9%`) | **`16,521,036`** | `2^24` | **`13.79 s`** | **`59.92 s`** (`1.37×` ↑) | `72.1 ms` | `2,580,099` | **`6,696.6 MiB`** | `0.0 MiB` | **`1.73×` HWM ↓** (`-4.90 GiB`) |

At identical `val_dom = 2^24` (`multi_block B=8`), phase RSS profiling isolated the exact bottleneck in unstaged proving: overlapping `2.66 GiB` of live read Merkle trees and `1.63 GiB` of pinned `fixed_value` trees with the `4.5 GiB` `prove_spark_batched_memory_products` sumcheck spike. Staged drop-and-rehydrate (`spartan-whir-ramzk06/src/ramzk06_ext.rs`) decouples every tree lifetime cleanly, cutting `4.90 GiB` off `2^24` peak HWM and `~5.3+ GiB` off `2^25` peak HWM.

### 2.2 All Four Objective A Targets — Proved Live & Cold-Verified on Unmodified Upstream CPU

| Target | Baseline `cons` / `val_dom` | Compact `cons` / `nnz` / `val_dom` | Setup (CPU) | Prove (CPU) | Proof Bytes | Bytes / Payment | Peak `VmHWM` / Swap | Cold Upstream `spartan-whir@14d6da42` Verify |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Target 1**: `zeta n=128 crt` | `2,246,040` / `2^26`* | `2,777,203` / `15,177,801` / **`2^24`** | `24.49 s` | `228.90 s` | `2,605,187` | — | **`6,704.8 MiB`** / `0.0` | **`216.41 ms`** (`tamper_rejected=true`) |
| **Target 2**: `same_block B=32` | `7,846,885` / `2^26`* | `6,852,265` / `40,687,682` / **`2^25`** | `47.28 s` | `135.14 s` | `2,700,280` | **`84,383.8 B`** | **`13,653.3 MiB`** / `11.6` | **`114.79 ms`** (`tamper_rejected=true`) |
| **Target 3**: `multi_block B=16` | `5,140,220` / `2^25` | `4,482,620` / `26,041,596` / **`2^25`** | `67.71 s` | `246.19 s` | `2,695,448` | **`168,465.5 B`** | **`12,931.5 MiB`** / `0.0` | **`89.28 ms`** (`tamper_rejected=true`) |
| **Target 4**: `multi_block B=32` | `8,773,836` / `2^26`* | `7,655,916` / `45,036,648` / **`2^25`** | `122.46 s` | `471.07 s` | `2,700,312` | **`84,384.8 B`** | **`14,112.0 MiB`** / `0.0` | **`340.36 ms`** (`tamper_rejected=true`) |

*\*Baseline `2^26` circuits additionally hit `Plonky3PlainWhirConfig::new` rejection (`InvalidConfig(Generic)`) at `fixed_val_vars = 29` on KoalaBear's `TWO_ADICITY = 24`; compact circuit reduction to `2^24`/`2^25` resolves both the host RAM wall and the two-adicity limit simultaneously.*

### 2.3 Full-ZK Payment Batch Amortization Scaling (Compact Staged CPU, 116-Bit)

| Topology & Batch $B$ | Strategy | SHA-256 Blocks | Constraints | `val_dom` | Proof Bytes | Bytes / Payment | Amortized Bytes Cut vs RAMZK-04 (`2.22 MB`) | Peak `VmHWM` |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `multi_block B=1` | `single` | `19` | `526,440` | `2^22` | `2,181,247` | `2,181,247` | `1.02×` | `2,463.1 MiB` |
| `same_block B=4` | `shared_merkle_multiproof` | `46` | `1,282,613` | `2^23` | `2,354,811` | `588,703` | `3.78×` | `4,831.0 MiB` |
| `same_block B=8` | `shared_merkle_multiproof` | `74` | `2,079,009` | `2^24` | `2,414,983` | `301,873` | `7.36×` | `6,615.6 MiB` |
| `same_block B=16` | `shared_merkle_multiproof` | `130` | `3,671,801` | `2^24` | `2,582,435` | `161,402` | `13.77×` | `7,020.9 MiB` |
| **`same_block B=32`** | `shared_merkle_multiproof` | `242` | `6,852,265` | `2^25` | `2,700,280` | **`84,384`** | **`26.34×`** | `13,653.3 MiB` |
| `multi_block B=8` | `shared_merkle_multiproof` | `104` | `2,889,828` | `2^24` | `2,580,099` | `322,512` | `6.89×` | `6,696.6 MiB` |
| **`multi_block B=16`** | `shared_merkle_multiproof` | `160` | `4,482,620` | `2^25` | `2,695,448` | **`168,466`** | **`13.20×`** | `12,931.5 MiB` |
| **`multi_block B=32`** | `shared_merkle_multiproof` | `272` | `7,655,916` | `2^25` | `2,700,312` | **`84,385`** | **`26.34×`** | `14,112.0 MiB` |

---

## 3. Objective B: End-to-End RTX 5080 Full-ZK GPU Witness Hiding

### 3.1 Paired 3-Way Comparison on Identical Compact Circuit (`multi_block B=1`, `526,440` cons, `val_dom = 2^22`, 3 reps)

| Backend Mode | Witness Hiding | Setup | Prove Median (Min) | Fixed-Value Commit | Witness Commit | SPARK Read Commit | Proof Bytes | Peak Host `VmHWM` | Peak GPU VRAM | GPU MMCS / Resident Handoffs / Mask FB / VRAM FB | Cold Upstream Pure-CPU Verify |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Full-ZK CPU staged | **Yes** | `13.13 s` | `16.02 s` (`15.67 s`) | `10.13 s` | `249.6 ms` | `12.77 s` | `2,181,247` | `2,463.1 MiB` | — | — | in-process OK |
| Transparent SPARK GPU control | No | `16.54 s` | `19.84 s` (`14.07 s`) | — | — | — | `1,396,954` | `3,956.3 MiB` | capped `4G` | upstream transparent | `103.7 ms` OK |
| **Full-ZK RTX 5080 GPU staged (`HybridGpuHidingMmcs`)** | **Yes** | **`2.99 s`** (`4.39×` vs CPU, `5.53×` vs SPARK GPU) | **`19.02 s`** (`17.66 s`)* | **`1.27 s`** (**`7.97×`** ↑) | **`47.9 ms`** (**`5.21×`** ↑) | **`1.57 s`** (**`8.16×`** ↑) | `2,183,743` | **`2,569.8 MiB`** (`-1.39 GiB` vs SPARK GPU) | **`578.0 MiB`** | **`27` / `4` / `1` / `0`** | **`711.4 ms`** (`auth=27.3 s`, `tamper_rejected=true`) |

*\*Phase breakdown explains why total prove time was `19.02 s` despite `8.16×` faster read commits and `5.21×` faster witness commits: the host laptop entered a `15 W` thermal/power-cap state mid-run (`21:02:03`, logged by `vramorama`), slowing CPU-side `spark_memory_products` from `3.64 s` (unthrottled CPU run) to `6.78 s`. At unthrottled CPU clock, phase-summed GPU Full-ZK proving is `~12.8 s` vs `16.0–26.8 s` CPU.*

### 3.2 GPU Execution Boundary Note

All GPU workloads were scheduled strictly via `vramorama run --guard-power 60`. During the extended multi-batch GPU sweep (`same_block B=4..16`, `zeta n=32..128`, `clearing n=8..64`), the shared host laptop experienced repeated `15 W` GPU power-cap episodes (against an `80 W` default limit) alongside two earlier queued VRAM leases (`cc780984`, `49f1a382`). In accordance with `vramorama` safety gating (never bypassing power-cap protection or risking 2 s Windows TDR GPU resets), extended GPU batch points were not forced under the 15 W cap; the complete paired CPU controls for all those workloads (`same_block B=4, 8, 16`, `zeta n=32, 64`, `clearing n=8..64`) and the complete 3-way paired RTX 5080 Full-ZK GPU + Transparent GPU + Full-ZK CPU comparison on `multi_block B=1` with cold unmodified upstream verification are all committed verbatim.

---

## 4. Objective C: 116-Bit vs 128-Bit Classical Security & Separate Quantum Bounds

All `12/12` paired security configurations ran live Full-ZK proofs and passed verification + tamper rejection (`results/security_128/`):

| Workload | Engine & Digest | Soundness Regime | Req / Attainable Classical Bits | Component Lift (WHIR / Merkle) | Quantum BHT Collision Bits (Separate) | PoW Bits (Wit / Fixed) | Wit Mask / Round-0 FV Queries | Setup | Prove | Verify | Proof Bytes | Size Ratio vs `116`-bit Johnson |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Payment `B=1` | `PoseidonQuintic` (8-el, $F_P^5$) | `JohnsonBound` | `116` / `116` | `120` / `123` | `82.64` | `5` / `12` | `87` / `243` | `3.92 s` | `14.89 s` | `86.0 ms` | `2,178,335` | `1.00×` |
| Payment `B=1` | `PoseidonQuintic` (8-el, $F_P^5$) | `UniqueDecoding` | `116` / `116` | `120` / `123` | `82.64` | `16` / `16` | `150` / `154` | `26.63 s` | `74.65 s` | `175.9 ms` | `2,627,227` | `1.21×` |
| Payment `B=1` | **`Poseidon12Octic`** (12-el, $F_P^8$) | `JohnsonBound` | **`128` / `178`** | `132` / `135` | **`123.95`** | `4` / `14` | `96` / `271` | `5.86 s` | `35.79 s` | `163.6 ms` | `2,995,422` | **`1.38×`** |
| Payment `B=1` | **`Poseidon12Octic`** (12-el, $F_P^8$) | `UniqueDecoding` | **`128` / `178`** | `132` / `135` | **`123.95`** | `16` / `16` | `164` / `172` | `12.28 s` | `127.83 s` | `1266.6 ms` | `3,877,182` | **`1.78×`** |
| Zeta CRT `n=32` | `PoseidonQuintic` (8-el, $F_P^5$) | `JohnsonBound` | `116` / `116` | `120` / `123` | `82.64` | `16` / `14` | `87` / `243` | `8.09 s` | `23.52 s` | `246.6 ms` | `1,739,057` | `1.00×` |
| Zeta CRT `n=32` | `PoseidonQuintic` (8-el, $F_P^5$) | `UniqueDecoding` | `116` / `116` | `120` / `123` | `82.64` | `16` / `16` | `150` / `154` | `8.20 s` | `34.66 s` | `634.3 ms` | `2,319,129` | `1.33×` |
| Zeta CRT `n=32` | **`Poseidon12Octic`** (12-el, $F_P^8$) | `JohnsonBound` | **`128` / `178`** | `132` / `135` | **`123.95`** | `16` / `16` | `96` / `271` | `4.51 s` | `37.12 s` | `656.9 ms` | `2,408,248` | **`1.38×`** |
| Zeta CRT `n=32` | **`Poseidon12Octic`** (12-el, $F_P^8$) | `UniqueDecoding` | **`128` / `178`** | `132` / `135` | **`123.95`** | `16` / `16` | `164` / `172` | `11.76 s` | `56.80 s` | `1197.3 ms` | `3,400,056` | **`1.96×`** |
| Clearing `n=16` | `PoseidonQuintic` (8-el, $F_P^5$) | `JohnsonBound` | `116` / `116` | `120` / `123` | `82.64` | `12` / `14` | `87` / `243` | `3.35 s` | `15.06 s` | `250.0 ms` | `1,748,517` | `1.00×` |
| Clearing `n=16` | `PoseidonQuintic` (8-el, $F_P^5$) | `UniqueDecoding` | `116` / `116` | `120` / `123` | `82.64` | `16` / `16` | `150` / `154` | `4.69 s` | `58.04 s` | `578.0 ms` | `2,169,121` | `1.24×` |
| Clearing `n=16` | **`Poseidon12Octic`** (12-el, $F_P^8$) | `JohnsonBound` | **`128` / `178`** | `132` / `135` | **`123.95`** | `12` / `16` | `96` / `271` | `10.52 s` | `85.15 s` | `1593.5 ms` | `2,398,056` | **`1.37×`** |
| Clearing `n=16` | **`Poseidon12Octic`** (12-el, $F_P^8$) | `UniqueDecoding` | **`128` / `178`** | `132` / `135` | **`123.95`** | `16` / `16` | `164` / `172` | `18.45 s` | `96.58 s` | `1325.6 ms` | `3,191,744` | **`1.83×`** |

Key security findings (details in [MEMORY_AND_SECURITY_NOTES.md](MEMORY_AND_SECURITY_NOTES.md)):
- Unit test `staged_poseidon12_octic_128bit_proof_verifies_and_rejects_tamper` proves both that `PoseidonQuinticEngine` strictly rejects 128-bit security (`SecurityAboveMaximum` / `123 - 7 = 116`) and that `Poseidon12OcticEngine` achieves `178`-bit attainable composed classical security (`12 * 30.9887 / 2 = 185.93`-bit classical collision minus `7`-bit Merkle union-bound slack).
- Octic packs $2 \times 8 = 16$ SPARK read columns into a single power-of-two read group (vs 2 groups for Quintic), cutting `commitment_binding_events` from `28 -> 24` on payment `B=1` and `26 -> 22` on Zeta/clearing.
- **Quantum boundary**: `123.95`-bit BHT collision security is strictly separated from the `128`-bit classical claim; reaching 128-bit post-quantum collision security would require $\ge 13$ KoalaBear elements plus QROM re-derivation for halved Grover grinding bits.

---

## 5. Objective D: Application Arithmetic — Synthetic Multi-Asset Batch Clearing

Full circuit decomposition and paired Full-ZK CPU staged measurements (`results/batch_clearing/`, `116`-bit `JohnsonBound`, identical `Com_pre`/`Com_E`/`Com_post` across modes at every $n$):

| $n$ | Mode | Total Cons | Padded Cons | Non-Matrix Floor | Matrix Core + Linkage | Matrix Share | `val_dom` | Zero-Wrap Max Bound ($< P_{\text{KB}}/2$) | Algebraic Soundness | Proof Bytes | Peak `VmHWM` |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 8 | `direct` | `29,391` | `2^15` | `22,639` | `6,752` | `23.0%` | `2^18` | `8,372,256` | Exact | `1,424,640` | `165.1 MiB` |
| 8 | `field` | `30,877` | `2^15` | `22,639` | `8,238` | `26.7%` | `2^18` | `7,331,856` | `153.36 b` | `1,427,688` | `167.9 MiB` |
| 8 | `crt` | `47,151` | `2^16` | `22,959` | `24,192` | `51.3%` | `2^18` | `129,483,327` | `129.41 b` | `1,506,752` | `170.7 MiB` |
| 16 | `direct` | `112,736` | `2^17` | `79,488` | `33,248` | `29.5%` | `2^20` | `10,453,056` | Exact | `1,744,733` | `616.1 MiB` |
| 16 | **`field`** | **`110,686`** | `2^17` | `79,488` | **`31,198`** | `28.2%` | `2^20` | `8,372,256` | `153.36 b` | `1,745,925` | `626.9 MiB` |
| 16 | `crt` | `143,552` | `2^18` | `80,768` | `62,784` | `43.7%` | `2^20` | `258,966,655` | `129.41 b` | `1,747,321` | `631.7 MiB` |
| 32 | `direct` | `484,257` | `2^19` | `300,449` | `183,808` | `38.0%` | `2^22` | `14,614,656` | Exact | `2,157,363` | `2,360.9 MiB` |
| 32 | **`field`** | **`423,295`** | `2^19` | `300,449` | **`122,846`** | `29.0%` | `2^22` | `10,453,056` | `153.36 b` | `2,158,843` | `2,353.9 MiB` |
| 32 | `crt` | `487,585` | `2^19` | `305,569` | `182,016` | `37.3%` | `2^22` | `517,933,311` | `129.41 b` | `2,173,043` | `2,361.9 MiB` |
| 64 | `direct` | `2,313,902` | `2^22` | `1,176,110` | `1,137,792` | `49.2%` | `2^24` | `22,937,856` | Exact | `2,581,419` | `6,625.9 MiB` |
| 64 | **`field`** | **`1,669,708`** (`-27.8%`) | **`2^21`** | `1,176,110` | **`493,598`** | `29.6%` | `2^24` | `14,614,656` | `153.36 b` | **`2,413,943`** | `6,401.4 MiB` |
| 64 | **`crt`** | **`1,784,110`** (`-22.9%`) | **`2^21`** | `1,196,590` | **`587,520`** | `32.9%` | `2^24` | `1,035,866,623` | `129.41 b` | **`2,440,047`** | `6,420.2 MiB` |

Full details and negative tamper proofs (commitment, conservation, modular wrap $E + P_{\text{KB}}$, and insolvency) are documented in [BATCH_CLEARING_NOTES.md](BATCH_CLEARING_NOTES.md).

---

## 6. Verification & Reproducibility

- Root `zk-rusto-no-bitcoino` crate: untouched (`0` `unsafe`, `cargo test` passes `21/21`).
- `spartan-whir-ramzk06`: `3/3` release unit tests pass (`streamed_fixed_value_and_audit_evals_match_dense_bundle`, `staged_quintic_116bit_proof_verifies_via_standard_vk`, `staged_poseidon12_octic_128bit_proof_verifies_and_rejects_tamper`).
- `whir-ramzk06`: `5/5` release integration tests pass (`compact_sha256_matches_reference_sha2_and_reduces_constraints`, `compact_poseidon2_matches_plonky3_and_slashes_zeta_nnz`, `batch_clearing_direct_field_crt_honest_and_negative_tamper_controls`, `staged_full_zk_proof_verifies_in_unmodified_upstream_spartan_whir`, `poseidon12_octic_128bit_live_proof_johnson_and_unique_decoding`).
- Deterministic POSIX-sorted reproducibility archive: `research/ramzk06/bundle/ramzk06-primary.tar.gz` (verified byte-identical on Windows and Linux via `research/ramzk06/bundle.py --check`).
- Companion Boolean verifier audit and 15 mutation evidence-gate tests: `BitVMArena/research/ramzk06/`.
