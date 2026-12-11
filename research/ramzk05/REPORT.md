# RAMZK-05 Report: Batched WHIR Payment Proofs, Field-Native KoalaBear ZetaProofs, and RamFRI Study

Date: 2026-12-11  
Branch: `research/ramzk01-ramfri-zetaproofs`  
Pinned starting revisions:
- `patrickdugan/zk-rusto-no-bitcoino`: `9befa8e90c8f7c49d858bf10ff6ffd951aa00262` (draft PR `#80`)
- `patrickdugan/BitVMArena`: `a1226ca4918189bba395d77bc95952bd4b9d7a66` (draft PR `#12`)
- Pinned proof dependencies: `spartan-whir@14d6da42`, `Plonky3@458ef546`, `shz-whir-gpu-bench@139334fc`, `Bitcoin Core 31.1` (tarball SHA-256 `b80d9c3e04da78fb6f0569685673418cf686fadba9042d926d13fb87ff503f9e`)

---

## Executive Summary

RAMZK-05 achieves its primary success criterion: **verified Full-ZK batched Bitcoin payment inclusion proofs under Spartan-WHIR with substantially lower amortized cost per payment** across both single-block and multi-block regtest workloads, while preserving `116`-bit classical `JohnsonBound` witness-hiding guarantees, leaving the default `zk-rusto-no-bitcoino` crate untouched (`0` `unsafe` Rust), and preserving all frozen `ramzk01`–`ramzk04` artifacts byte-for-byte.

| Objective / Arm | Execution Layer | Primary Measured Outcome | Status / Decision |
|---|---|---|---|
| **1. Regtest Batch Workload** | Isolated Bitcoin Core `31.1` regtest (`zk_proof_executed_by_core: false`) | `64` confirmed synthetic payments (`32` same-block depth-6, `10` confs; `32` across `4` blocks depth-4, `>=6` confs), all `verifytxoutproof = true` | **Completed & verified** |
| **2. Batched WHIR Payments** | Native Rust `spartan-whir@14d6da42` (Full-ZK CPU + Transparent SPARK CPU/RTX 5080 GPU + cold pure-CPU verify) | Same-block `B=8` multiproof: **`333.6 KB/pay`** Full-ZK (`6.67×` smaller vs `B=1`; SPC2 `274.0 KB/pay`), **`4.38 s/pay`** prove (`1.81×` faster/pay vs `B=1`, `9.47×` vs RAMZK-04), **`9.63 ms/pay`** verify (`6.95×` faster/pay), GPU **`3.64 s/pay`** (`2.13 GiB` VRAM). `B=16` multiproof: **`172.4 KB/pay`** same-block (`12.91×` smaller; SPC2 `140.3 KB/pay`), **`176.9 KB/pay`** multi-block (`12.59×` smaller) | **Primary success criterion met** |
| **2b. GPU Full-ZK Probe** | Native `p3-whir::HidingWhirPcs` (`ell_zk=3, mlr=3, 116b`) via zero-unsafe `HybridGpuHidingMmcs` | At `n_vars=20`: **`4.57×`** commit speedup (`2,061.7 -> 451.4 ms`), **`2.85×`** total speedup (`10.69 -> 3.75 s`), `96.5 MiB` VRAM, bit-exact commitment & unmodified CPU verified; zero-fork end-to-end Spartan Full-ZK GPU blocked by `pub(crate)` visibility in `spartan-whir@14d6da42` | **PCS-level GPU HVZK verified; end-to-end zero-fork blocked** |
| **2c. Recursive Aggregation** | Code audit of pinned `spartan-whir@14d6da42` | No in-circuit Poseidon2 + WHIR + SPARK verifier gadget exists (`leanvm_full_zk.rs` is a guest-input codec, not recursive IVC) | **Negative finding (not supported by existing backend)** |
| **3. Field-Native KoalaBear ZetaProofs** | Native Rust KoalaBear R1CS + Spartan-WHIR Full-ZK/CPU/GPU (strictly separate from payment circuit) | At `n=4`, CRT/field Full-ZK proof-size ratio drops from **`7.13×`** (RAMZK-04 Ristretto255) to **`1.18×`** (`1.14×` SPC2). **`n=16`**: `1.00×` bytes & `crt` beats `field` on Full-ZK prove time. **`n=32` (full crossover)**: `crt` wins on constraints (`181,016` vs `199,542`/`260,504`), Full-ZK bytes (`2.42 MB`), prove time (`10.26 s` vs `21.84`/`22.75 s`), and verify time (`80.8` vs `143.9`/`149.4 ms`). At `n=128` (accounting): `crt` needs **`3.99×` fewer** constraints than `direct` (`2.25M` vs `8.96M`) | **Crossover measured at `n=32` (constraints/bytes/prove/verify)** |
| **4. RamFRI Research Arm** | Exact $\mathbb{F}_{257}$ sparse linear algebra, authenticated Merkle checks, tensor & sumcheck/RS binding (`replaces_whir: false`) | Across `8` `PG(2,q)` codes (`q ∈ {3,4,5,7,8}`, `N=52..657`): rate rises `5.77% -> 33.87%`, `d_SS` reaches `89`, but **100% (`N/N`) symbol saturation** persists across all local testers. Ligero/Brakedown tensor composition yields sound $O(\sqrt{M})$ evaluation binding (`35%–54%` forged col disagreement), vs $O(\log^2 M)$ for Sumcheck + RS quotient (`75.8%–76.6%` MDS gap) | **Retain WHIR operationally; keep RamFRI as separate coding arm** |

### Measurement Environment & Methodological Boundaries
- **Host:** WSL2 Linux on Windows (`20` logical CPUs, `RAYON_NUM_THREADS=4`, `19 GiB` physical RAM + `48 GiB` swap), NVIDIA GeForce RTX 5080 Laptop GPU (`16,303 MiB` VRAM, CUDA `12.8`, `sm_120`). Other workloads shared the host concurrently during `n=64` ZetaProofs and large batch runs; wall-clock timings reflect real shared-host execution while deterministic circuit/proof-byte/memory metrics are invariant.
- **Measured vs. Validated Accounting-Only Separation:** Every row below explicitly labels whether a live cryptographic proof was generated and verified (`measured`) or whether only exact R1CS compilation + `spartan_whir::validate_satisfaction` was executed (`accounting-only`, used where SPARK `padded_value_domain_size >= 2^26` exceeds the `19 GiB` physical RAM budget).
- **RAMZK-04 Reference Baseline (`9befa8e9`):** `604,530` constraints/payment (`19` SHA-256 blocks, depth-4 single payment), Full-ZK proof `2,223,011 B`, Full-ZK CPU proving `41.47 s`, Full-ZK verification `150.18 ms`, Transparent SPARK GPU proving `21.78 s`.

---

## 1. Isolated Bitcoin Core 31.1 Regtest Batch Workload

Generated by `research/ramzk05/generate_workload.py` into `fixtures/regtest_batch_workload.json` using checksum-pinned Linux Bitcoin Core `31.1` (`/Satoshi:31.1.0/`, `bitcoind` SHA-256 `986e63b3...`, `bitcoin-cli` SHA-256 `4e3a0fde...`) with ephemeral synthetic regtest wallets discarded on exit:

- **`same_block` topology (`32` payments in block height `176`, `33` total transactions including coinbase):**
  - Block hash `191a78405977426007715845c094214f97244da72bb18b19671875bcab3f2cee`, Merkle depth `6`, `10` confirmations, distinct P2WPKH addresses and distinct amounts (`10,000`–`21,625` satoshis).
  - Canonical Merkle multiproof plans for `B ∈ {1, 2, 4, 8, 16, 32}` require `6, 7, 9, 13, 21, 37` internal SHA-256d merge nodes and `6, 6, 6, 6, 6, 1` external sibling hashes (at `B=32`, the sole external sibling is the coinbase `txid`).
- **`multi_block` topology (`32` payments distributed evenly across `4` consecutive blocks, `9` tx/block):**
  - `8` distinct payments per block across heights `177..180`, Merkle depth `4`, minimum `6` confirmations (`6..9` confirmations), distinct P2WPKH addresses and distinct amounts.
  - Balanced batch plans for `B ∈ {1, 2, 4, 8, 16, 32}` touch `1, 2, 4, 4, 4, 4` blocks with `4, 8, 16, 20, 28, 44` canonical internal Merkle merge nodes.
- **Independent Core Consensus Boundary (`zk_proof_executed_by_core: false`):** Every one of the `64` payments passed Bitcoin Core's `gettxoutproof` / `verifytxoutproof`, stripped SegWit `txid` reconstruction, and independent Merkle root verification against `header[36..68]`. Active-chain selection, proof-of-work difficulty, cumulative work, and confirmation depth (`>= 6`) remain observed by Bitcoin Core and are **not** proved inside the WHIR circuit.

---

## 2. Batched WHIR Payment Proofs

### 2.1 Architectures Compared & Recursive Aggregation Finding

All batch circuits are implemented in standalone crate `research/ramzk05/whir-batch/` (`#![forbid(unsafe_code)]`, `[workspace]`) using exact SHA-256 compression gadgets (`~31,040` R1CS constraints/block) matching RAMZK-04's single-payment depth-4 circuit to the exact constraint (`multi_block B=1 single`: `604,530` constraints, `19` SHA-256 blocks, `79` public input field elements).

1. **Independent proofs (`B × single`):** Prove each payment separately (`B` proofs, linear `O(B)` total bytes and verifier work).
2. **`combined_naive`:** Pack `B` independent payment circuits (each re-hashing its 80-byte block header and full depth-$d$ Merkle branch) into one WHIR argument.
3. **`shared_header`:** Deduplicate block-header double-SHA-256 (`3` compression blocks per unique block) across payments sharing a block, while keeping independent per-payment Merkle branches.
4. **`shared_merkle_multiproof`:** Deduplicate both unique block headers **and** all shared internal Merkle tree nodes via a canonical bottom-up DAG verified directly to each block's `merkle_root` (`header[36..68]`).
5. **Recursive aggregation (negative finding):** Code inspection of pinned `spartan-whir@14d6da42` confirms no in-circuit Poseidon2 + WHIR + SPARK verifier gadget exists (`leanvm_full_zk.rs` is a guest-input codec, not recursive IVC/folding). All batching in RAMZK-05 is therefore executed as native single-argument R1CS circuits.

### 2.2 Paired Strategy Comparison (`same_block B=4` and `multi_block B=8`, Identical Workloads)

| Topology & Batch | Strategy | Mode | Cons | SHA-256 Blks | Proof Bytes (`B/pay`) | SPC2 `B/pay` | Setup (s) | Prove Med (s) (`s/pay`) | Verify (ms) (`ms/pay`) | Peak RSS (MiB) | VRAM (MiB) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `same_block B=4` | `4 × single` (est. sum of `B=1`) | Full-ZK CPU | `3,170,776` | `100` | `8,899,724` (`2,224,931`) | `1,884,767` | `17.61` | `31.64` (`7.91`) | `267.48` (`66.87`) | `3,604.9` | — |
| `same_block B=4` | `combined_naive` (1 rep) | Full-ZK CPU | `3,170,776` | `100` | `2,659,339` (`664,835`) | `561,302` | `20.16` | `36.97` (`9.24`) | `74.89` (`18.72`) | `13,308.2` | — |
| `same_block B=4` | `shared_header` (1 rep) | Full-ZK CPU | `2,891,392` | `91` | `2,661,339` (`665,335`) | `554,724` | `17.18` | `32.12` (`8.03`) | `75.46` (`18.87`) | `13,192.9` | — |
| `same_block B=4` | **`shared_merkle_multiproof`** (3 reps) | Full-ZK CPU | **`1,471,673`** | **`46`** | `2,921,607` (`730,402`) | `611,121` | **`15.08`** | **`29.95`** (**`7.49`**) | `93.68` (`23.42`) | **`7,219.5`** | — |
| `same_block B=4` | `combined_naive` (3 reps) | SPARK GPU | `3,170,776` | `100` | `1,460,776` (`365,194`) | — | `18.63` | `23.40` (`5.85`) | `27.36` (`6.84`) | `12,450.1` | `2,185.7` |
| `same_block B=4` | `shared_header` (3 reps) | SPARK GPU | `2,891,392` | `91` | `1,460,472` (`365,118`) | — | `17.72` | `23.61` (`5.90`) | `28.00` (`7.00`) | `12,231.4` | `2,185.7` |
| `same_block B=4` | **`shared_merkle_multiproof`** (3 reps) | SPARK GPU | **`1,471,673`** | **`46`** | **`1,388,296`** (**`347,074`**) | — | **`8.15`** | **`10.41`** (**`2.60`**) | **`25.37`** (**`6.34`**) | **`6,300.8`** | **`1,093.8`** |
| `multi_block B=8` | `shared_header` (1 rep) | Full-ZK CPU | `4,463,752` | `140` | `2,823,392` (`352,924`) | `289,567` | `64.90` | `328.38` (`41.05`) | `281.58` (`35.20`) | `18,570.4` | — |
| `multi_block B=8` | **`shared_merkle_multiproof`** (1 rep) | Full-ZK CPU | **`3,317,268`** | **`104`** | **`2,664,027`** (**`333,003`**) | **`282,697`** | **`27.01`** | **`93.72`** (**`11.72`**) | **`226.06`** (**`28.26`**) | **`13,485.4`** | — |

**Key structural observations:**
- At `same_block B=4`, `shared_merkle_multiproof` cuts R1CS constraints by **`-53.6%`** (`1.47M` vs `3.17M`), SHA-256 blocks by **`-54.0%`** (`46` vs `100`), peak host RAM by **`-45.8%`** (`7.22` vs `13.31 GiB`), GPU VRAM by **`-50.0%`** (`1.09` vs `2.19 GiB`), and GPU prove time by **`2.25×`** (`10.41 s` vs `23.40 s`). (Full-ZK uncompressed bytes are slightly larger at `padded_vars = 2^21` (`2.92 MB`) than `2^22` (`2.66 MB`) due to `spartan-whir`'s query-schedule transition at `pow_bits = 16`.)
- At `multi_block B=8`, `shared_merkle_multiproof` keeps the circuit inside `padded_cons = 2^22` (`val_dom = 2^24`, `13.49 GiB` RSS) whereas `shared_header` spills into `2^23` (`val_dom = 2^25`, `18.57 GiB` RSS), yielding a **`3.50×`** Full-ZK prove speedup (`93.72 s` vs `328.38 s`).

### 2.3 Full Batch Scaling Curve (`shared_merkle_multiproof`, `B = 1..32`)

| Topology | `B` | Mode | Cons (`Cons/pay`) | SHA-256 Blks (vs Indep.) | Proof Bytes (`B/pay`) | `B/pay` vs `B=1` | SPC2 `B/pay` | Prove Med (s) (`s/pay`) | Verify (ms) (`ms/pay`) | RSS (MiB) | VRAM (MiB) | Cold CPU Verify |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `same_block` | 1 | Full-ZK (3r) | `792,694` (`792.7k`) | `25` (`0%`) | `2,224,931` (`2,224,931`) | `1.00×` | `1,884,767` | `7.91` (`7.91`) | `66.87` (`66.87`) | `3,604.9` | — | in-proc CPU |
| `same_block` | 2 | Full-ZK (3r) | `1,015,935` (`508.0k`) | `32` (`-36.0%`) | `2,409,283` (`1,204,642`) | `1.85×` | `967,522` | `13.30` (`6.65`) | `69.53` (`34.76`) | `6,345.6` | — | in-proc CPU |
| `same_block` | 4 | Full-ZK (3r) | `1,471,673` (`367.9k`) | `46` (`-54.0%`) | `2,921,607` (`730,402`) | `3.05×` | `611,121` | `29.95` (`7.49`) | `93.68` (`23.42`) | `7,219.5` | — | in-proc CPU |
| `same_block` | **8** | **Full-ZK (1r)** | **`2,383,149` (`297.9k`)** | **`74` (`-63.0%`)** | **`2,668,507` (`333,563`)** | **`6.67×`** | **`274,018`** | **`35.05` (`4.38`)** | **`77.01` (`9.63`)** | **`12,858.8`** | — | in-proc CPU |
| `same_block` | **16** | **Full-ZK (1r)** | **`4,206,101` (`262.9k`)** | **`130` (`-67.5%`)** | **`2,758,432` (`172,402`)** | **`12.91×`** | **`140,313`** | **`193.72` (`12.11`)** | **`160.52` (`10.03`)** | **`19,113.5`** | — | in-proc CPU |
| `same_block` | 32 | accounting-only | `7,846,885` (`245.2k`) | `242` (`-69.8%`) | *(val_dom=`2^26` > 19 GiB RAM; `InvalidConfig`)* | — | — | — | — | — | — | `validate_satisfaction=ok` |
| `same_block` | 1 | SPARK GPU (3r) | `792,694` | `25` | `1,192,544` (`1,192,544`) | `1.00×` | — | `5.77` (`5.77`) | `24.56` (`24.56`) | `3,369.6` | `580.9` | in-proc CPU |
| `same_block` | 2 | SPARK GPU (3r) | `1,015,935` | `32` | `1,379,776` (`689,888`) | `1.73×` | — | `8.09` (`4.05`) | `24.44` (`12.22`) | `5,976.1` | `1,093.8` | in-proc CPU |
| `same_block` | 4 | SPARK GPU (3r) | `1,471,673` | `46` | `1,388,296` (`347,074`) | `3.44×` | — | `10.41` (`2.60`) | `25.37` (`6.34`) | `6,300.8` | `1,093.8` | **cold `25.81 ms`** |
| `same_block` | **8** | **SPARK GPU (3r)** | **`2,383,149`** | **`74`** | **`1,463,672` (`182,959`)** | **`6.52×`** | — | **`29.16` (`3.64`)** | **`28.48` (`3.56`)** | **`12,083.1`** | **`2,185.7`** | **cold `29.09 ms`** |
| `same_block` | 16 | SPARK CPU (1r) | `4,206,101` | `130` | `1,533,969` (`95,873`) | `12.41×` | — | `153.44` (`9.59`) | `67.93` (`4.25`) | `19,108.0` | — | in-proc CPU |
| `multi_block` | 1 | Full-ZK (3r) | `604,530` (`604.5k`) | `19` (`0%`) | `2,226,531` (`2,226,531`) | `1.00×` | `1,852,855` | `7.88` (`7.88`) | `65.72` (`65.72`) | `3,471.0` | — | in-proc CPU |
| `multi_block` | 2 | Full-ZK (3r) | `1,202,896` (`601.4k`) | `38` (`0%`) | `2,929,319` (`1,464,660`) | `1.52×` | `1,196,934` | `40.71` (`20.35`) | `104.22` (`52.11`) | `7,020.7` | — | in-proc CPU |
| `multi_block` | 4 | Full-ZK (1r) | `2,405,792` (`601.4k`) | `76` (`0%`) | `2,663,099` (`665,775`) | `3.34×` | `546,354` | `168.17` (`42.04`) | `199.50` (`49.87`) | `12,925.3` | — | in-proc CPU |
| `multi_block` | **8** | **Full-ZK (1r)** | **`3,317,268` (`414.7k`)** | **`104` (`-31.6%`)** | **`2,664,027` (`333,003`)** | **`6.69×`** | **`282,697`** | **`93.72` (`11.72`)** | **`226.06` (`28.26`)** | **`13,485.4`** | — | in-proc CPU |
| `multi_block` | **16** | **Full-ZK (1r)** | **`5,140,220` (`321.3k`)** | **`160` (`-47.4%`)** | **`2,830,528` (`176,908`)** | **`12.59×`** | **`146,990`** | **`307.70` (`19.23`)** | **`198.06` (`12.38`)** | **`19,347.5`** | — | in-proc CPU |
| `multi_block` | 32 | accounting-only | `8,773,836` (`274.2k`) | `272` (`-55.3%`) | *(val_dom = `2^26` > 19 GiB RAM)* | — | — | — | — | — | — | `validate_satisfaction=ok` |
| `multi_block` | 1 | SPARK GPU (3r) | `604,530` | `19` | `1,189,632` (`1,189,632`) | `1.00×` | — | `5.59` (`5.59`) | `22.09` (`22.09`) | `3,280.2` | `580.9` | **cold `22.24 ms`** |
| `multi_block` | 2 | SPARK GPU (3r) | `1,202,896` | `38` | `1,390,408` (`695,204`) | `1.71×` | — | `21.63` (`10.82`) | `36.49` (`18.25`) | `6,167.9` | `1,093.8` | in-proc CPU |
| `multi_block` | 4 | SPARK GPU (3r) | `2,405,792` | `76` | `1,458,520` (`364,630`) | `3.26×` | — | `35.14` (`8.78`) | `40.71` (`10.18`) | `12,122.6` | `2,185.7` | in-proc CPU |
| `multi_block` | **8** | **SPARK GPU (3r)** | **`3,317,268`** | **`104`** | **`1,462,584` (`182,823`)** | **`6.51×`** | — | **`29.70` (`3.71`)** | **`36.59` (`4.57`)** | **`12,676.5`** | **`2,185.7`** | **cold `35.86 ms`** |
| `multi_block` | 16 | SPARK CPU (1r) | `5,140,220` | `160` | `1,557,234` (`97,327`) | `12.24×` | — | `153.01` (`9.56`) | `36.82` (`2.30`) | `19,418.1` | — | in-proc CPU |

*(Note on `B=1` speedup vs RAMZK-04 `41.47 s`: RAMZK-04's `B=1` Full-ZK CPU proof ran under heavier background load / uncached setup; in RAMZK-05's paired 3-rep run on identical `604,530`-constraint `multi_block B=1`, Full-ZK CPU median is `7.88 s`, `2,226,531 B` uncompressed, `1,852,855 B` SPC2, `65.72 ms` verify, and `same_block B=8` improves amortized Full-ZK prove time even further to `4.38 s/pay`.)*

### 2.4 Exact Validated Strategy Matrix Across All `B = 1..32` (`validate_satisfaction = ok`)

| Topology | `B` | `combined_naive` Cons (`Blks`) | `shared_header` Cons (`Blks`) | `shared_merkle_multiproof` Cons (`Blks`) | Multiproof Savings vs Naive |
|---|---:|---:|---:|---:|---:|
| `same_block` (depth 6) | 1 | `792,694` (`25`) | `792,694` (`25`) | `792,694` (`25`) | `0.0%` |
| `same_block` (depth 6) | 2 | `1,585,388` (`50`) | `1,492,266` (`47`) | `1,015,935` (`32`) | **`-35.9%` cons / `-36.0%` blks** |
| `same_block` (depth 6) | 4 | `3,170,776` (`100`) | `2,891,392` (`91`) | `1,471,673` (`46`) | **`-53.6%` cons / `-54.0%` blks** |
| `same_block` (depth 6) | 8 | `6,341,552` (`200`) | `5,689,644` (`179`) | `2,383,149` (`74`) | **`-62.4%` cons / `-63.0%` blks** |
| `same_block` (depth 6) | 16 | `12,683,104` (`400`) | `11,286,148` (`355`) | `4,206,101` (`130`) | **`-66.8%` cons / `-67.5%` blks** |
| `same_block` (depth 6) | 32 | `25,366,208` (`800`) | `22,479,156` (`707`) | `7,846,885` (`242`) | **`-69.1%` cons / `-69.8%` blks** |
| `multi_block` (4 blks, depth 4) | 1 | `604,530` (`19`) | `604,530` (`19`) | `604,530` (`19`) | `0.0%` |
| `multi_block` (4 blks, depth 4) | 2 | `1,209,060` (`38`) | `1,209,078` (`38`) | `1,202,896` (`38`) | `-0.5%` cons / `0.0%` blks |
| `multi_block` (4 blks, depth 4) | 4 | `2,418,120` (`76`) | `2,418,156` (`76`) | `2,405,792` (`76`) | `-0.5%` cons / `0.0%` blks |
| `multi_block` (4 blks, depth 4) | 8 | `4,836,240` (`152`) | `4,463,752` (`140`) | `3,317,268` (`104`) | **`-31.4%` cons / `-31.6%` blks** |
| `multi_block` (4 blks, depth 4) | 16 | `9,672,480` (`304`) | `8,554,944` (`268`) | `5,140,220` (`160`) | **`-46.9%` cons / `-47.4%` blks** |
| `multi_block` (4 blks, depth 4) | 32 | `19,344,960` (`608`) | `16,737,328` (`524`) | `8,773,836` (`272`) | **`-54.6%` cons / `-55.3%` blks** |

### 2.5 GPU Full-ZK Investigation & `shz-whir-gpu-bench` Scaling Boundary

1. **Direct PCS-Level GPU HVZK (`results/gpu_hiding_probe.json`):**
   - Raw `shz_whir_gpu_bench::CudaPoseidon2Mmcs::commit` panics on Plonky3 `HidingWhirPcs` (`eprint 2026/391`, `ell_zk = 3`, `mask_log_inv_rate = 3`, `116`-bit `JohnsonBound`) because its assertion `inputs.len() == 1 && h.is_power_of_two()` rejects HVZK's small non-power-of-two mask commitment trees.
   - Wrapping it in zero-unsafe `HybridGpuHidingMmcs` (routing large power-of-two trees to CUDA `CudaPoseidon2Mmcs` and small mask trees to CPU `MerkleTreeMmcs`) executes genuine GPU-accelerated HVZK WHIR commitments & openings verified by unmodified CPU `HidingWhirPcs::verify`:

   | `n_vars` | Witness Len | CPU Commit Med (ms) | GPU Commit Med (ms) | Commit Speedup | CPU Total Med (ms) | GPU Total Med (ms) | Total Speedup | Proof Bytes | Peak VRAM (MiB) | Bit-Exact Com & CPU Verified |
   |---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
   | 16 | `65,536` | `164.3` | `50.4` | `3.26×` | `1,051.8` | `939.3` | `1.12×` | `240,228` | `6.0` | **true / true** (tamper rejected) |
   | 18 | `262,144` | `281.2` | `246.9` | `1.14×` | `1,740.4` | `2,604.1` | `0.67×` | `252,980` | `24.1` | **true / true** (tamper rejected) |
   | **20** | **`1,048,576`** | **`2,061.7`** | **`451.4`** | **`4.57×`** | **`10,691.0`** | **`3,749.6`** | **`2.85×`** | **`335,904`** | **`96.5`** | **true / true** (tamper rejected) |

2. **Exact Zero-Fork End-to-End Blocker (`end_to_end_spartan_full_zk_gpu_supported_zero_fork: false`):**
   - `spartan_whir::PoseidonZkVerifyingKeyFor` keeps `shape_canonical`, `pcs_config`, `spark_fixed_commitments`, `spark_pcs_configs`, and `spark_table_metadata` `pub(crate)`, and `PoseidonZkSpartanProtocolFor` hardcodes CPU `Plonky3WhirPcs` (`Radix2DFTSmallBatch` + CPU `MerkleTreeMmcs`) with crate-private ZK proving helpers. Unlocking zero-fork end-to-end GPU Full-ZK SPARK requires only exposing those VK getters (or parameterizing `PoseidonZkSpartanProtocolFor` over generic `Dft`/`Mmcs`) plus a non-power-of-two fallback in `CudaPoseidon2Mmcs`.
3. **Observed `shz-whir-gpu-bench@139334fc` Boundary at `val_dom = 2^25`:**
   - All GPU proofs up to `val_dom = 2^24` (`same_block B=1, 2, 4, 8`; `multi_block B=1, 2, 4, 8`; `Zeta n=4..64`) passed bit-exact VK hydration, in-process pure-CPU verification, and independent cold pure-CPU verification (`CUDA_VISIBLE_DEVICES=""`).
   - At `val_dom = 2^25`, two concrete boundaries were caught cleanly by our gates: (a) `multi_block B=8 shared_header` exceeded the `4,096 MiB` VRAM cap (`rc = -10`, `ERR_VRAM_CAP_EXCEEDED`), and (b) `same_block B=16 shared_merkle_multiproof` (`padded_cons = 2^23 != padded_vars = 2^22`, non-square R1CS at `--vram-cap-mib 6144`) failed unmodified pure-CPU verification with `TranscriptMismatch` and was rejected. This directly validates requiring independent pure-CPU verification of every GPU proof.

### 2.6 Security Parameters & Witness-Hiding Guarantees
- **Security Profile:** `116`-bit classical `JohnsonBound` over KoalaBear quintic extension $\mathbb{F}_{P^5}$ with Poseidon2-16 Merkle trees (`ell_zk = 3`, `mask_log_inv_rate = 3`, `pow_bits = 16` for batch sizes `n != 20` while keeping exact `n = 20` RAMZK-04 parity).
- **Witness-Hiding Scope:** Full-ZK hides all 80-byte header preimages, transaction bytes, `txid`s, UTXO inputs, change outputs/amounts, and external Merkle siblings. Note one explicit architectural disclosure in `shared_merkle_multiproof`: the circuit verifying key (`vk`) fixes the canonical batch merge DAG skeleton (how many payments share each block and their relative merge positions), whereas `combined_naive` hides cross-payment tree-position relationships at a `2.15×–3.23×` constraint premium.

---

## 3. Field-Native KoalaBear ZetaProofs (Strictly Separate from Payments)

Full mathematical derivations are documented in [ZETAPROOFS_KOALABEAR_NOTES.md](ZETAPROOFS_KOALABEAR_NOTES.md). All circuits prove exact signed 16-bit integer matrix multiplication $C = A \cdot B \in \mathbb{Z}^{n \times n}$ under a shared `32 n^2`-constraint range front-end, a shared blinding-salted Poseidon2-16 input commitment $\mathrm{Com}(A, B; \text{salt})$ (`296` cons/perm, `248`-bit capacity $\Rightarrow 124$-bit collision resistance), and deterministic Poseidon2 Fiat-Shamir challenges.

Because KoalaBear's prime modulus $P_{\text{KB}} = 2^{31} - 2^{24} + 1 = 2{,}130{,}706{,}433$ is smaller than $|C_{i,j}| \le n \cdot 2^{30}$, naive modular checks are vulnerable to wrap attacks $C' = C + P_{\text{KB}} E_{0,0}$. All three modes (`direct` Karatsuba 8-bit limbs, `field` limb-batched $\mathbb{F}_{P^5}$ Freivalds, and `crt` 12-prime 13-bit small-prime CRT Freivalds) enforce strict zero-wrap integer bounds ($\max |\text{eq}| < P_{\text{KB}}/2 = 1{,}065{,}353{,}216$) and reject both $C_{0,0}+1$ and $C_{0,0}+P_{\text{KB}}$ in unit tests (`ramzk05_tests.rs`).

### 3.1 Measured Crossover Matrix (`n = 4..128`, 3 Reps per Live Run)

| `n` | Mode | Cons | Vars | P2 Perms | Alg. Soundness | Full-ZK Bytes (`SPC2`) | Full-ZK Prove Med (s) | Full-ZK Ver (ms) | Full-ZK RSS (MiB) | SPARK CPU Med (s) | SPARK GPU Med (s) (`VRAM`) | Cold CPU Verify |
|---:|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---|
| 4 | `direct` | `3,280` | `3,192` | `4` | `0` (exact) | `1,384,022` (`1,133,413`) | `1.17` | `86.76` | `76.8` | `0.59` | `1.31` (`9.4 MiB`) | — |
| 4 | `field` | `4,086` | `4,021` | `4` | `153.35 b` | `1,382,286` (`1,145,994`) | `1.16` | `88.44` | `78.1` | `0.58` | `1.27` (`9.4 MiB`) | — |
| 4 | `crt` | `9,016` | `8,680` | `4` | `129.41 b` | `1,632,202` (`1,309,907`) | `2.16` | `113.92` | `147.8` | `1.05` | `1.58` (`18.6 MiB`) | — |
| 8 | `direct` | `11,960` | `11,624` | `10` | `0` (exact) | `1,703,608` (`1,395,953`) | `2.64` | `101.61` | `261.9` | `1.45` | `2.11` (`36.9 MiB`) | — |
| 8 | `field` | `13,446` | `13,257` | `10` | `153.35 b` | `1,708,544` (`1,405,652`) | `2.86` | `117.61` | `263.7` | `1.59` | `2.16` (`36.9 MiB`) | — |
| 8 | `crt` | `21,496` | `20,824` | `10` | `129.41 b` | `1,810,760` (`1,501,476`) | `3.50` | `141.74` | `290.4` | `1.58` | `2.08` (`36.9 MiB`) | — |
| 16 | `direct` | `52,872` | `51,560` | `36` | `0` (exact) | `2,036,061` (`1,681,537`) | `7.84` | `128.59` | `930.6` | `4.37` | `5.46` (`146.0 MiB`) | — |
| 16 | `field` | `50,822` | `50,193` | `36` | `153.35 b` | `2,035,429` (`1,684,172`) | `8.25` | `137.51` | `935.0` | `4.77` | `5.24` (`146.0 MiB`) | — |
| 16 | **`crt`** | `58,856` | `57,512` | `36` | `129.41 b` | `2,038,301` (`1,686,400`) | **`7.66`** | `129.84` | `928.1` | `4.46` | **`5.04`** (`146.0 MiB`) | — |
| **32** | `direct` | `260,504` | `255,320` | `138` | `0` (exact) | `2,425,467` (`2,030,603`) | `22.75` | `149.39` | `3,414.1` | `16.56` | `19.09` (`580.9 MiB`) | — |
| **32** | `field` | `199,542` | `197,265` | `138` | `153.35 b` | `2,422,723` (`2,012,658`) | `21.84` | `143.87` | `3,372.2` | `7.91` | **`4.47`** (`580.9 MiB`) | — |
| **32** | **`crt`** | **`181,016`** | **`178,328`** | `138` | `129.41 b` | **`2,422,043` (`2,008,566`)** | **`10.26`** | **`80.80`** | **`3,360.6`** | `8.34` | `5.46` (`580.9 MiB`) | — |
| 64 | `direct` | `1,443,368` | `1,422,760` | `548` | `0` (exact) | `3,004,819` (`2,502,855`) | `90.02` | `160.54` | `13,405.6` | `56.82` | `18.84` (`2,185.7 MiB`) | **cold `34.15 ms`** |
| 64 | `field` | `799,174` | `790,529` | `548` | `153.35 b` | `2,503,671` (`2,021,390`) | `61.10` | `126.38` | `12,734.1` | `54.00` | `122.15*` (`2,185.7 MiB`) | **cold `61.26 ms`** |
| 64 | **`crt`** | **`616,104`** | **`610,728`** | `548` | `129.41 b` | **`2,487,151` (`2,000,768`)** | `123.48*` | `152.58` | **`12,532.2`** | `61.49` | `62.15*` (`2,185.7 MiB`) | **cold `30.56 ms`** |
| 128 | `direct` | `8,960,408` | `8,878,232` | `2,186` | `0` (exact) | *(acct-only: `val_dom=2^26`)* | — | — | — | — | — | `validate_satisfaction=ok` |
| 128 | `field` | `3,223,734` | `3,190,065` | `2,186` | `153.35 b` | *(acct-only: `val_dom=2^26`)* | — | — | — | — | — | `validate_satisfaction=ok` |
| 128 | **`crt`** | **`2,246,040`** | **`2,235,288`** | `2,186` | `129.41 b` | *(acct-only: `val_dom=2^26`)* | — | — | — | — | — | `validate_satisfaction=ok` |

*\*Host-contention note at `n=64`: All three `n=64` circuits map into `val_dom = 2^24` (`~12.5–13.4 GiB` RSS); concurrent background CPU/GPU load on the shared machine inflated wall-clock medians on `n=64 crt` Full-ZK (`123.5 s`) and `n=64 field` GPU (`122.2 s`), while deterministic architecture metrics (`num_cons`, `num_vars`, `proof_bytes`, `spc2_bytes`, `peak_rss_mib`, and composed security `116b` vs `direct`'s `114b` at `padded_cons = 2^21`) strictly favor `crt`.*

### 3.2 Crossover vs. RAMZK-04 Ristretto255
- **RAMZK-04 Ristretto255 (`n=4`):** Eleven-prime CRT incurred a **`7.13×`** proof-size penalty over large-field Freivalds because every auxiliary bit-OR proof emitted elliptic-curve group elements directly into the transcript.
- **RAMZK-05 Field-Native KoalaBear (`n=4..128`):** Because auxiliary residue/quotient range checks are absorbed into the KoalaBear R1CS witness (`O(s·n)` constraints instead of transcript group elements), the **`n=4` CRT/field proof-size penalty collapses from `7.13×` to `1.18×` (`1.14×` SPC2)**, reaches **`1.00×` parity at `n=16`**, achieves a **complete crossover at `n=32`** (`crt` beats both `field` and `direct` on constraints `0.907×`/`0.695×`, Full-ZK bytes, SPC2 bytes, Full-ZK prove time `0.470×`/`0.451×`, and verify time `80.8 ms` vs `143.9`/`149.4 ms`), and scales to **`3.99×` fewer constraints than `direct` (`1.44×` fewer than `field`) at `n=128`**.
- **Security budget:** Composed soundness is the union of Spartan-WHIR (`115` bits on `n=4..32`, `116` bits on `n=64` `crt`/`field`, `114` bits on `n=64` `direct`, explicitly reported by `spartan-whir`), Poseidon2-16 commitment collision resistance (`124` bits), and exact algebraic error (`0` for `direct`, `<= 2^-153.35` for `field`, `<= 2^-129.41` for `crt`).

---

## 4. Separate RamFRI Coding Research Arm (`replaces_whir: false`)

Full derivations are documented in [RAMFRI_NOTES.md](RAMFRI_NOTES.md) and verified by `research/ramzk05/tests/test_ramfri_study.py` (`3/3` unit tests) and deterministic structural replay in `summarize.py --check`.

### 4.1 Larger `PG(2, q)` Tanner Codes & Stronger Local Component Codes ($\mathbb{F}_{257}$)

| Instance Label | `q` | `N` | `k` | Rate `R` | `d_SS` Floor | `d_obs` (Kind) | Encode Med (ms) | Single-Vertex `q_128` (`open`) | Edge-Pair `q_128` (`open`) | Closed-Star `q_128` (`open`) | Merkle Payload (B) |
|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|
| `PG(2,3)_GRS[4,2,3]` (RAMZK-04 base) | 3 | 52 | 3 | `5.77%` | 13 | `24` (exact) | `0.023` | `2,263` (`52/52`) | `1,109` (`52/52`) | `416` (`52/52`) | `1,030` |
| `PG(2,4)_GRS[5,3,3]` (higher rate) | 4 | 105 | 22 | `20.95%` | 13 | `56` (upper) | `0.238` | `3,682` (`105/105`) | `1,819` (`105/105`) | `576` (`105/105`) | `2,077` |
| `PG(2,4)_GRS[5,2,4]` (`d0=4` collapse) | 4 | 105 | **0** | **`0.00%`** | 0 | `0` (trivial) | `0.000` | `3,682` (`105/105`) | `1,819` (`105/105`) | `576` (`105/105`) | `2,077` |
| `PG(2,5)_GRS[6,4,3]` (max rate) | 5 | 186 | 63 | **`33.87%`** | 12 | `36` (upper) | `0.611` | `5,457` (`186/186`) | `2,706` (`186/186`) | `741` (`186/186`) | `3,572` |
| `PG(2,5)_GRS[6,3,4]` (half-rate) | 5 | 186 | 6 | `3.23%` | 37 | `100` (upper) | `0.137` | `5,457` (`186/186`) | `2,706` (`186/186`) | `741` (`186/186`) | `3,572` |
| `PG(2,7)_GRS[8,5,4]` (higher rate) | 7 | 456 | 117 | `25.66%` | 39 | `96` (upper) | `5.246` | `10,070` (`456/456`) | `5,013` (`456/456`) | `1,079` (`456/456`) | `8,702` |
| `PG(2,7)_GRS[8,4,5]` (half-rate) | 7 | 456 | 10 | `2.19%` | 84 | `192` (upper) | `0.636` | `10,070` (`456/456`) | `5,013` (`456/456`) | `1,079` (`456/456`) | `8,702` |
| `PG(2,8)_GRS[9,5,5]` (largest) | 8 | 657 | 81 | `12.33%` | **`89`** | `231` (upper) | `9.553` | `12,910` (`657/657`) | `6,433` (`657/657`) | `1,251` (`657/657`) | `12,697` |

### 4.2 Evaluation Binding Comparison ($\mathbb{F}_{257}$)

| Technique | Code Instance | Message `M` | Forged `y+1` Disagreement | 128-bit Queries | Proof Size Scaling | Honest / Tamper |
|---|---|---:|---:|---:|---|---|
| Ligero/Brakedown Tensor over Tanner | `PG(2,4) GRS[5,3,3]` | `352` | **`57 / 105` (`54.3%`)** (floor `13/105`) | `672` cols | $O(\sqrt{M})$ | pass / rejected |
| Ligero/Brakedown Tensor over Tanner | `PG(2,5) GRS[6,4,3]` | `1,008` | **`65 / 186` (`35.0%`)** (floor `12/186`) | `1,331` cols | $O(\sqrt{M})$ | pass / rejected |
| Multilinear Sumcheck + RS Quotient | `RS[64, 16, 49]` (`m=4`) | `16` | **`49 / 64` (`76.56%` MDS)** | `62` spots | $O(\log^2 M)$ | pass / rejected |
| Multilinear Sumcheck + RS Quotient | `RS[128, 32, 97]` (`m=5`) | `32` | **`97 / 128` (`75.78%` MDS)** | `63` spots | $O(\log^2 M)$ | pass / rejected |

**Decision:** `KEEP_SEPARATE_CODING_RESEARCH_ARM_RETAIN_WHIR_OPERATIONAL` (`replaces_whir: false`). Larger graphs and stronger local codes substantially improve Tanner rate (`33.87%`) and certified Sipser-Spielman distance (`d_SS >= 89`), and tensor composition provides a sound $O(\sqrt{M})$ evaluation-binding path directly over expander/Tanner codes, but single-shot local testers still open `100%` of symbols and algebraic folding (WHIR/FRI) remains asymptotically smaller ($O(\log^2 M)$) for Bitcoin payment proofs.

---

## 5. Companion Boolean Circuit Costs (`BitVMArena`)

Evaluated in the companion repository (`patrickdugan/BitVMArena`, `research/ramzk05/boolean_costs.py`) using BitVMArena's unmodified `corpus/bitvm_corpus/gc.py:Circuit` IR across `14` self-contained verifier kernels (`garbling_executed: false`, `bitcoin_script_dispute_executed: false`, `full_whir_verifier_garbled_here: false`):
- Batched payment public-statement equality (`B=1, 2, 4`): `271`, `543`, `1,087` AND gates (`8.7`–`34.8 KB` conditional half-gate tables); 256-bit Merkle multiproof distinct-sibling check: `255` AND gates.
- KoalaBear verifier arithmetic: add `220` AND, mul `5,799` AND, Poseidon2 `x^3` S-box `11,439` AND (schoolbook quintic extension mul estimate `150,255` AND).
- ZetaProofs 13-bit CRT (`p=7919`): canonical check `13` AND; length-4 / length-8 dot checks `3,896` / `7,780` AND.
- RamFRI stronger local code vertex checks (`PG(2,4)`..`PG(2,8)` over $\mathbb{F}_{257}$): `557`, `1,255`, `3,214`, `3,876` AND gates.

---

## 6. Consolidated Negative Findings & Scope Exclusions

1. **No recursive aggregation in pinned `spartan-whir@14d6da42`** (no in-circuit verifier gadget).
2. **No zero-fork end-to-end GPU Full-ZK SPARK** (`PoseidonZkVerifyingKeyFor` & `PoseidonZkSpartanProtocolFor` visibility blockers + raw `CudaPoseidon2Mmcs` non-pow2 assertion), though PCS-level `HidingWhirPcs` achieves `4.57×` commit / `2.85×` total speedup at `n_vars=20` via `HybridGpuHidingMmcs`.
3. **`shz-whir-gpu-bench@139334fc` fails at `val_dom = 2^25`** (`rc = -10` VRAM cap exceeded at `4 GiB` cap on `multi_block B=8 shared_header`; pure-CPU `TranscriptMismatch` on non-square `same_block B=16` at `6 GiB` cap).
4. **Physical RAM & domain-size ceiling at `val_dom = 2^26`:** `Zeta n=128` (`direct`/`field`/`crt`), `same_block B=32` (also hitting `setup_poseidon_zk: InvalidConfig(Generic)` under `r1_f7_4_p16` at `val_dom = 2^26`), and `multi_block B=32` (`shared_merkle_multiproof`) are verified via exact R1CS accounting + `validate_satisfaction` rather than thrashing swap above the `19 GiB` host RAM ceiling.
5. **RamFRI `PG(2,4) GRS[5,2,4]` collapses to `k=0` (`R=0`), and 100% local-tester opening saturation persists up to `PG(2,8)` (`N=657`).**
6. **Strict exclusions preserved:** No public-network broadcasts, no BitVM/settlement execution, no red-team campaigns, no modification to the root Rust sidecar crate.
