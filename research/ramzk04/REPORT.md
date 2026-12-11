# RAMZK-04 Report: Native ZK Bitcoin Payment Inclusion Proof (WHIR), ZetaProofs Linkage, and RamFRI Research Arm

Date: 2026-12-11.

**Pinned base revisions**

- `BitVMArena`: `a12ac407b268fc09ef9f2f197823b1a0ae9ee379` (RAMZK-03 honest native payment harness)
- `zk-rusto-no-bitcoino`: `988e8f964984f9709a384ff2831b4d0cff499519` (RAMZK-02 private ZetaProofs & RamFRI soundness)
- Proof backend pins: `ethereum/spartan-whir@14d6da4211eda59e65cfd0af5e2dcd89d523edc3`, `Client-Side-Proving/Plonky3@458ef546a251ab4d9d73c453d24a414334786ca0`, optional CUDA prover `patrickdugan/SatsHedgeZero@139334fc4d3c3c3cdb1200e24ebabc79b9f915e1` (`shz-whir-gpu-bench`)

---

## 1. Executive Summary

RAMZK-04 reproduces the RAMZK-03 isolated Bitcoin Core `31.1` regtest `10,000`-satoshi payment receipt and proves its full payment-inclusion relation natively inside the pinned **Spartan-WHIR SPARK** backend (`116`-bit classical `JohnsonBound`, KoalaBear `P = 2^31 - 2^24 + 1`, quintic extension `X^5 + X^2 - 1`, Poseidon2).

- **Genuine Full Zero-Knowledge proof (CPU, `PoseidonZkSpartanProtocol`):** Generated and verified on the real Core `31.1` regtest payment (`604,530` R1CS constraints, `588,144` witness vars, `79` public inputs, `19` SHA-256 compression blocks, padded to `2^20 × 2^20`). Proof size **`2,223,011` bytes**, prover time **`41.47 s`** (4 threads), verifier time **`150.18 ms`**, peak RSS **`3,260.7 MiB`**, **6/6** negative tamper checks rejected.
- **Matched CPU vs RTX 5080 CUDA GPU acceleration (Transparent SPARK, `PoseidonSpartanProtocol`):** Same R1CS relation digest (`06ed3d23...`) and bit-identical `vk_sha256` (`f8964887...`). Prover time drops from **`29.36 s` (CPU)** to **`21.78 s` (RTX 5080 `sm_120`, `1.35×` speedup, `580.9 MiB` peak VRAM, `97.70 ms` GPU kernel time, `3/3` zero-copy `DeviceCodewordBridge` hits)**. Both CPU (`1,191,872` B) and GPU (`1,193,440` B) proofs pass independent cold pure-CPU verification (`CUDA_VISIBLE_DEVICES=""`) in **`27.30 ms`** and **`44.27 ms`** (`1,010.9 MiB` RSS), rejecting 5/5 public tamper mutations. Full-ZK hiding WHIR remains CPU-only because `shz-whir-gpu-bench` currently accelerates non-ZK SPARK commitments/openings (`gpu_full_zk_supported: false`).
- **Experimental ZetaProofs bounded arithmetic integration (native libsodium Ristretto255):** Anchored to the exact confirmed payment's `10,000`-satoshi amount (`C[0][0] == 10,000`) at `n = 2` and `n = 4` across `direct`, `field`, and `crt` modes with shared input commitments and `3/3` tampered-amount (`10,001` sat) rejections. Explicit linkage accounting confirms `0` bridge constraints when `amount_sat` is public, **`7.13×–12.58×`** intra-CRT byte overhead (`+1,496` / `+3,080` auxiliary bit-OR proofs), and **`~884,800` extra R1CS constraints (`1.46×` the full payment circuit)** if hiding the shared scalar across KoalaBear and Ristretto255.
- **Separate RamFRI coding research arm (`replaces_whir: false`):** Certifies exact finite global soundness on `PG(2,3)` `[52, 3, 24]` over `F_257` for three local testers — single-vertex **`2/43`** (`2,263` queries), edge-pair **`4/43`** (`1,109` queries), and closed-star **`10/43`** (`416` queries) — showing that even `5×` stronger local views still open all `52/52` symbols. Demonstrates non-dyadic `PG(2,q)` folding obstruction, concrete equivocation attack without evaluation binding, and an `RS[16, 4, 13]` quotient control achieving exact `13/16` (`81.25%`) MDS distance on forged claims.

Honest synthetic fixtures and isolated regtest were used exclusively; red teaming and BitVM settlement execution were excluded.

---

## 2. Reproduced RAMZK-03 Core 31.1 Regtest Payment Receipt

Unmodified `research/ramzk03/honest/native_payment.py` executed against checksum-pinned Bitcoin Core `v31.1.0` Linux x86_64 (`bitcoin-31.1-x86_64-linux-gnu.tar.gz`, SHA-256 `b80d9c3e04da78fb6f0569685673418cf686fadba9042d926d13fb87ff503f9e`) inside an isolated disconnected regtest node:

| Field | Value |
|---|---|
| Execution layer | `bitcoin_core_regtest_payment_inclusion` (`zk_proof_executed: false`) |
| `bitcoind` SHA-256 | `986e63b3c8770f08d0059820ad3dd085d1ab9e1bea23946c243f858a06888a08` |
| `bitcoin-cli` SHA-256 | `4e3a0fde23ec768a61cdd193602be937b29b6e8f21bcb614af87a2786bf86034` |
| `blockhash` (height `102`, `6` confs) | `6dda1d7eed7de2e45488fac045908e207082ef2faee7d79db1867020c45036e3` |
| `merkle_root` (`2` txs, index `1`) | `82059d22a8436066fda22e62fe697d66d0778b1e174ad0a1641f211acfb55fe5` |
| `txid` (`222` B SegWit, `113` B stripped) | `234b893eea8d8db40f8fe469a4068676e721a53ab51b60037b4670a17de3091b` |
| `vout` / `amount_sat` | `1` / `10,000` satoshis |
| `invoice_script_hex` (22 B P2WPKH) | `001474e3a1da42d2fe9e759967543a2bf687f8a64f06` |
| Core `gettxoutproof` bytes | `151` bytes (SHA-256 Merkle inclusion receipt, **not** a ZK proof) |

---

## 3. WHIR Payment Inclusion Statement & CPU / GPU Measurements

Environment: AMD Ryzen AI 9 365 (10C/20T, `RAYON_NUM_THREADS=4`), 48 GiB RAM, NVIDIA GeForce RTX 5080 Laptop GPU (`16,303 MiB` VRAM, `sm_120`, Driver `577.05`), WSL2 Ubuntu 24.04 (`nvcc 12.8.93`, `rustc 1.100.1`).

### 3.1 R1CS Circuit & SPARK Arithmetic Operation Accounting (`ramzk04.bitcoin_payment_inclusion.v1`)

- **Public inputs (`79` KoalaBear bytes):** `blockhash_internal[32] || output_index[4] || recipient_script_len[1] || recipient_script[34] || amount_sat[8]`.
- **R1CS shape (invariant digest `06ed3d2382780e31f5b0e5fb404244da92ba66a389483848496f56ccb5396f44`):**
  - `num_cons = 604,530`, `num_vars = 588,144`, `num_io = 79`, padded `2^20 × 2^20` (`1,048,576`)
  - Nonzeros: `nnz(A) = 1,334,529`, `nnz(B) = 993,247`, `nnz(C) = 1,109,224`, `SharedUnion` `union_nnz = 2,537,642`
  - In-circuit SHA-256 compression blocks: `19` (`3` header `80` B + `4` variable-length tx `<= 183` B + `12` depth-`4` Merkle path)
- **SPARK verifier arithmetic operation report:** `padded_value_domain_size = 2^22`, `padded_memory_domain_size = 2^21`, `proof_ops_layers = 22` (`231` sumcheck rounds), `proof_mem_layers = 21` (`210` sumcheck rounds), **`441` total product sumcheck rounds**, `1` setup commitment (`8` fixed value columns + `2` embedded audit columns), `2` per-proof read commitments (`10` read columns), `20` bytes per quintic extension element.

### 3.2 Complete WHIR Proving & Verification Results

| Proof Mode & Backend | ZK Hiding | `vk_sha256` (prefix) | Proof Size | Setup / Hydrate | Prover Time | Verifier Time (Cold CPU) | Peak Host RSS | Peak VRAM | Tamper Checks |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| **WHIR Full-ZK SPARK (CPU, 4T)** | **Yes** | `8493dbc6...` | **2,223,011 B** | 42,025.3 ms | **41,470.6 ms** | **150.18 ms** | 3,260.7 MiB | N/A | **6 / 6 rejected** |
| **WHIR Transparent SPARK (CPU, 4T)** | No | `f8964887...` | **1,191,872 B** | 11,347.1 ms | **29,357.8 ms** | 42.61 ms (**27.30 ms**) | 3,275.3 MiB (1,010.9 MiB) | N/A | **6 / 6 rejected** |
| **WHIR Transparent SPARK (RTX 5080 GPU)** | No | `f8964887...` (exact match) | **1,193,440 B** | 5,565.1 ms (hyd) | **21,782.7 ms** (**1.35×**) | 43.94 ms (**44.27 ms**) | 3,214.3 MiB (1,010.9 MiB) | **580.9 MiB** | **5 / 5 rejected** |

RTX 5080 GPU telemetry (`whir_spark_gpu.json`): `0` CPU fallback DFT calls, `17` GPU DFT calls, `17` GPU MMCS calls, `2` GPU batched MLE evals, `3/3` zero-copy `DeviceCodewordBridge` handoffs, `97.70 ms` GPU kernel time, `425.79 ms` H2D (`780.0 MiB`), `307.74 ms` D2H (`543.1 MiB`), `vk_fixed_commitments_matched: true`. Per-stage wall time confirms CPU `spark_products` (`7,906 ms`, `36.3%`) and CPU-side WHIR folding/openings (`6,363 ms`, `29.2%`) dominate remaining wall time.

---

## 4. Experimental ZetaProofs Payment Subrelation & Linkage Costs

Executed over native `libsodium 1.0.18` Ristretto255 (`zetaproofs_payment.json`), anchored to `amount_sat = 10,000` (`payment_anchor_digest = ecce27ac...`). All 6 honest runs accept and all 3 tampered-amount (`10,001` sat) runs reject.

| Dim | Mode | Shared Input Bit-OR | Aux Bit-OR | Prover Bytes | Prover Time | Verifier Time | Prover Scalar Mults | Verifier Scalar Mults | Verifier Point Validations |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 2 | `direct` | 128 | 0 | 89,621 B | 96.07 ms | 80.63 ms | 766 | 716 | 2,716 |
| 2 | `field` | 128 | 0 | 86,987 B | 73.69 ms | 76.98 ms | 744 | 686 | 2,618 |
| 2 | `crt` | 128 | **1,496** | **1,093,890 B** (`12.58×`) | 956.01 ms | 1,123.72 ms | 9,714 | 8,876 | 33,552 |
| 4 | `direct` | 512 | 0 | 374,308 B | 345.46 ms | 387.24 ms | 3,228 | 3,088 | 11,632 |
| 4 | `field` | 512 | 0 | 345,151 B | 340.69 ms | 331.45 ms | 2,944 | 2,732 | 10,428 |
| 4 | `crt` | 512 | **3,080** | **2,460,062 B** (`7.13×`) | 2,840.70 ms | 2,907.37 ms | 21,720 | 20,192 | 76,128 |

Peak Python RSS across all 6 ZetaProofs runs: **`40.09 MiB`**. See [ZETAPROOFS_LINKAGE.md](ZETAPROOFS_LINKAGE.md) for the complete intra-CRT and cross-backend (`0` constraints for public `amount_sat` anchor vs `~884,800` estimated non-native R1CS constraints for a private cross-field Pedersen bridge) cost ledger. Security scope remains explicitly classical discrete-log interactive HVZK (`post_quantum: false`, `fiat_shamir: false`).

---

## 5. Separate RamFRI Coding Research Arm

Executed in `ramfri_arm.json` (`total_elapsed_ms = 14,280.93 ms`, `peak_rss_mib = 40.09 MiB`, `replaces_whir: false`):

| `PG(2,3)` `[52, 3, 24]` Tester (`F_257`) | Exact `alpha` | 128-bit Queries `t` | Opened Symbols | `F_257` Ops (Coalesced) | Merkle Payload | SHA-256 Calls / Blocks |
|---|---:|---:|---:|---:|---:|---:|
| Single-vertex baseline | `2/43` | 2,263 | `52/52` (100%) | 208 | 832 B | 106 / 267 |
| Edge-pair (2 vertices, 7 edges) | `4/43` | 1,109 | `52/52` (100%) | 832 | 832 B | 106 / 267 |
| Closed-star (5 vertices, 16 edges) | `10/43` | 416 | `52/52` (100%) | 1,040 | 832 B | 106 / 267 |

Additional executed findings (detailed in [RAMFRI_REQUIREMENTS.md](RAMFRI_REQUIREMENTS.md)):
- `PG(2,q)` edge counts (`21, 52, 186, 456`) lack a dyadic self-similar folding tower.
- Unbound local testing on `PG(2,3)` permits concrete equivocation (`y = 26` and forged `y' = 27` under identical Merkle root `f6b736bb...`).
- Reed-Solomon quotient control `RS[16, 4, 13]` over `F_257` yields exact distance `0` for honest `y = f(100)` and exact MDS distance **`13/16` (`81.25%`)** for forged `y' = f(100) + 1`.
- **Decision:** `KEEP_SEPARATE_CODING_RESEARCH_ARM_DO_NOT_REPLACE_WHIR`.

---

## 6. Available Boolean Circuit Costs (BitVMArena Companion)

Exact Boolean circuits compiled and evaluated on `BitVMArena`'s unmodified `corpus/bitvm_corpus/gc.py:Circuit` IR (`BitVMArena/research/ramzk04/results/boolean_costs.json`, `garbling_executed: false`, `bitcoin_script_dispute_executed: false`):

| Arm | Evaluated Boolean Kernel | Inputs (bits) | Wires | AND Gates | XOR Gates | NOT Gates | Half-Gate Bytes (32 B/AND) |
|---|---|---:|---:|---:|---:|---:|---:|
| WHIR statement | `payment_output_statement_equality` (`vout`, `u64` sat, 22B P2WPKH) | 272 | 909 | **271** | 0 | 366 | 8,672 B |
| WHIR primitive | `koalabear_add_mod_check` (`P = 2^31 - 2^24 + 1`) | 93 | 1,030 | **220** | 582 | 135 | 7,040 B |
| WHIR primitive | `koalabear_mul_mod_check` (`P = 2^31 - 2^24 + 1`) | 93 | 21,754 | **5,799** | 14,227 | 1,635 | 185,568 B |
| ZetaProofs | `crt_dot_product_p65521_len2` (`10,000` sat) | 80 | 11,250 | **3,157** | 7,643 | 370 | 101,024 B |
| ZetaProofs | `crt_dot_product_p65521_len4` (`10,000` sat) | 144 | 22,450 | **6,299** | 15,289 | 718 | 201,568 B |
| RamFRI | `ramfri_pg23_single_vertex_4edges` (`F_257`) | 36 | 1,462 | **349** | 893 | 184 | 11,168 B |
| RamFRI | `ramfri_pg23_edge_pair_7edges` (`F_257`) | 63 | 2,871 | **689** | 1,761 | 358 | 22,048 B |
| RamFRI | `ramfri_pg23_closed_star_16edges` (`F_257`) | 144 | 7,098 | **1,709** | 4,365 | 880 | 54,688 B |
| RamFRI | `ramfri_pg23_dual_eval_bind_3term` (`F_257`) | 63 | 5,775 | **1,529** | 3,612 | 571 | 48,928 B |

Schoolbook KoalaBear quintic extension multiplication (`X^5 + X^2 - 1`) scales from these exact primitives to `25 × 5,799 + 24 × 220 = 150,255` AND gates. Complete monolithic Spartan-WHIR SPARK BitVM3 verifier circuits for `116`-bit `r1_f6_4_p16` (`nvars = 20`) are profiled separately in `whir-bitvm` at `~6.3B–12B` non-free gates depending on blowup profile; garbling and Bitcoin Script dispute execution remain outside RAMZK-04.
