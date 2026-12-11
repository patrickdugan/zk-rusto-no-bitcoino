# RAMZK-06 Mathematical & Engineering Notes: Memory Ceiling, Full-ZK GPU Hiding, and 128-Bit Classical Security

## 1. Objective A: Anatomy of the SPARK Full-ZK Memory Ceiling

### 1.1 Why RAMZK-05 OOM'd at `value_domain_size = 2^26`

In `ethereum/spartan-whir@14d6da42`, a SPARK Full-ZK proof commits and opens three classes of polynomials over the KoalaBear prime field $F_P$ ($P_{\text{KB}} = 2^{31} - 2^{24} + 1 = 2{,}130{,}706{,}433$):

1. **Witness polynomial** ($2^{n_w}$ elements, Hiding-WHIR over $F_P^d$, $d \in \{5, 8\}$).
2. **Fixed SPARK tables** (`fixed_value`: 8 base-field columns of length $V = \text{value\_domain\_size}$ — `val_a`, `val_b`, `val_c`, `row_idx`, `col_idx`, `row_ts`, `col_ts`, and embedded audit or separate `fixed_audit`).
3. **Proof-time read tables** (`erow`, `ecol` in $F_P^d$): for Quintic ($d=5$), $2d = 10$ base-field columns split into two power-of-two read groups of 8 columns ($8V$ base elements) and 2 columns ($2V$ base elements); for Octic ($d=8$), $2d = 16$ columns packed into a single group of 16 columns ($16V$ base elements).

Under upstream unstaged setup and proving (`setup_poseidon_zk` + `prove_poseidon_zk`):
- **Duplicate preprocessing**: `preprocess_spark_tables` retained an extra `vals: val_a.clone()` copy and allocated `Vec<F>` timestamp arrays instead of compact `Vec<u32>`.
- **Pinned fixed trees during proving**: `PoseidonZkProvingKey` held the full LDE codeword and Poseidon2 Merkle tree of `fixed_value` (~$1.6\text{ GiB}$ at $V=2^{24}$, ~$3.2\text{ GiB}$ at $V=2^{25}$, ~$6.4\text{ GiB}$ at $V=2^{26}$) simultaneously with read Merkle trees (~$2.7\text{ GiB}$ at $V=2^{24}$, ~$5.3\text{ GiB}$ at $V=2^{25}$) AND the batched memory-product sumcheck trees ($10$ extension-field trees of length $V$ = $10 \cdot 20 \cdot V$ bytes $\approx 3.2\text{ GiB}$ at $V=2^{24}$, ~$6.4\text{ GiB}$ at $V=2^{25}$).
- **Fixed OOD cloning**: `prepare_committed_opening` cloned the entire dense `fixed_value` evaluation vector to evaluate 2 out-of-domain points.
- **WHIR two-adicity wall at $V = 2^{26}$**: In addition to host RAM exhaustion (~$40\text{–}48\text{ GiB}$ unstaged), $V = 2^{26}$ yields `fixed_value.num_variables = 29`, where the standard `r1_f6_4_p16` (`first = 7, rest = 4`) WHIR schedule hits `Plonky3PlainWhirConfig::new` rejection (`InvalidConfig(Generic)`) on KoalaBear's `TWO_ADICITY = 24`.

### 1.2 Breaking the Ceiling: Two Orthogonal Levers

RAMZK-06 breaks both the circuit-density bottleneck and the prover lifetime overlap:

#### Lever 1 — Compact Sparse Circuit Formulations (`whir-ramzk06/src/builder.rs`)
1. **Compact SHA-256 (`t1`/`t2` fusion + `schedule[0..57]` half caching)**:
   - In RAMZK-04/05, each SHA-256 round materialized and bit-decomposed $T_1 = h + \Sigma_1(e) + \text{Ch}(e,f,g) + K_r + W_r$ and $T_2 = \Sigma_0(a) + \text{Maj}(a,b,c)$ into 64 Boolean variables, even though neither $T_1$ nor $T_2$ ever enters a bitwise operation.
   - Because $e_{\text{new}} = (d + T_1) \bmod 2^{32}$ and $a_{\text{new}} = (T_1 + T_2) \bmod 2^{32}$, RAMZK-06 fuses the 16-bit half-word linear sums directly with 3-bit carries:
     - Max 16-bit half sum in $e_{\text{new}}$: $6 \cdot (2^{16}-1) + 7 = 393{,}217 < 2^{19} \ll P_{\text{KB}}$.
     - Max 16-bit half sum in $a_{\text{new}}$: $7 \cdot (2^{16}-1) + 7 = 458{,}752 < 2^{19} \ll P_{\text{KB}}$.
   - Caching the 16-bit half-word wires of `schedule[0..57]` removes repeated linear fan-in across message expansion and compression.
   - **Measured effect**: Reduces SHA-256 constraints by ~12.9–13.5% and `union_nnz` by ~13.3–18%, dropping `same_block B=32` ($V: 2^{26} \to 2^{25}$) and `multi_block B=32` ($V: 2^{26} \to 2^{25}$) below $2^{26}$!
2. **Compact Poseidon2-16 Materialization**:
   - In RAMZK-05, `ZetaProofs CRT n=128` had only $2.25\text{M}$ constraints (`padded = 2^22`, leaving $1.95\text{M}$ spare slots) across $2{,}186$ Poseidon2 permutations, yet exploded to $52.61\text{M}$ R1CS linear entries (`val_dom = 2^26`) because 30-bit bit-packed expressions propagated unmaterialized through external MDS matrices and degree-3 S-boxes.
   - Materializing wide sponge inputs ($>2$ terms), external MDS cross-chunk sums, S-box inputs ($>2$ terms), and partial-round state lanes adds $531\text{k}$ constraints ($2.25\text{M} \to 2.78\text{M}$, staying strictly inside `padded_cons = 2^22`) while slashing `r1cs_linear_entries` by **$3.47\times$** ($52.61\text{M} \to 15.18\text{M}$) and dropping `value_domain_size` by **$4\times$** ($2^{26} \to 2^{24}$)!

#### Lever 2 — Staged Proving & Streamed Fixed OOD (`spartan-whir-ramzk06/src/ramzk06_ext.rs`)
`StagedPoseidonZkProvingKey<E>` and `prove_poseidon_zk_staged[_with_backend]` enforce strictly disjoint peak memory lifetimes while producing bit-exact canonical `PoseidonZkProofFor<E>` transcripts accepted by unmodified upstream `ethereum/spartan-whir@14d6da42`:
1. **Setup**: Build `fixed_value` (and `fixed_audit` if non-embedded), commit to obtain the canonical 32-byte Merkle roots, and **immediately drop** `spark_fixed_prover_data`, `direct_multiply_layout`, and `direct_bind_layout`.
2. **Streamed Fixed OOD Evaluation**: `eval_base_slice_streamed` evaluates any $2^k$ base-field multilinear polynomial at $r \in (F_P^d)^k$ using a stack of depth $\le k$ (total scratch $\le 320\text{ KB}$ even at $2^{26}$), eliminating the multi-gigabyte dense OOD clone completely.
3. **Staged Read Tree Drop-and-Rehydrate (`V >= 2^24`)**:
   - During Step 2 (read commit), before committing each read group $g$, clone the 200-byte Poseidon2 challenger snapshot `ch_before[g]`, commit group $g$ to advance the main transcript and obtain `comm[g]`, and immediately **drop** the group's LDE/Merkle tree. Thus read group 0 and read group 1 never coexist in RAM, and **zero read Merkle trees ($2.7\text{–}5.3\text{ GiB}$)** remain resident during Step 3 (`prove_spark_batched_memory_products`).
   - After Step 3 finishes and frees all $10$ extension-field `ops`/`mem` product trees, Step 4a re-hydrates each read group one-by-one using its saved 200-byte `ch_before[g]` (producing bit-identical commitments and OOD pairs, verified by `re_comm == comm[g]`), opens it on `read_challenger`, and drops it before hydrating the next group.
   - Only after `read_tables` and all read trees are dropped does Step 4b hydrate `fixed_value`, verify its root matches `vk.spark_fixed_commitments.value`, open it on `fixed_challenger`, and drop it.

### 1.3 Measured Objective A Results (`VmHWM` on 19 GiB WSL2 Host)

| Case | Baseline Cons / `val_dom` | Baseline HWM | Compact Staged Cons / `val_dom` | Compact Staged HWM | Peak RAM Cut | Cold Upstream Verify |
|---|---:|---:|---:|---:|---:|---:|
| Paired A/B: `zeta n=64 crt` | `616,104` / `2^24` | `11,907.5 MiB` | `749,229` / `2^22` | **`2,438.1 MiB`** | **`4.88×`** | in-process OK |
| Paired A/B: `multi_block B=8` | `3,317,268` / `2^24` | `11,595.2 MiB` | `2,889,828` / `2^24` | **`6,696.6 MiB`** | **`1.73×`** (`-4.90 GiB`) | in-process OK |
| **Target 1**: `zeta n=128 crt` | `2,246,040` / `2^26` | accounting-only (`2^26` cap) | `2,777,203` / `2^24` | **`6,704.8 MiB`** (`0` swap) | breaks ceiling | **`216.41 ms`** OK |
| **Target 2**: `same_block B=32` | `7,846,885` / `2^26` | accounting-only (`2^26` cap) | `6,852,265` / `2^25` | **`13,653.3 MiB`** | breaks ceiling | **`114.79 ms`** OK |
| **Target 3**: `multi_block B=16` | `5,140,220` / `2^25` | accounting-only (OOM in R05) | `4,482,620` / `2^25` | **`12,931.5 MiB`** (`0` swap) | breaks ceiling | **`89.28 ms`** OK |
| **Target 4**: `multi_block B=32` | `8,773,836` / `2^26` | accounting-only (`2^26` cap) | `7,655,916` / `2^25` | **`14,112.0 MiB`** (`0` swap) | breaks ceiling | **`340.36 ms`** OK |

---

## 2. Objective B: End-to-End RTX 5080 Full-ZK GPU Witness Hiding

### 2.1 Architecture (`HybridGpuHidingMmcs` + `CudaKoalaDft`)

In RAMZK-05, upstream `ethereum/spartan-whir@14d6da42` hardcoded `Radix2DFTSmallBatch<F>` and `PoseidonMmcs` inside private `plonky3_whir_pcs` helpers, preventing GPU execution of Full-ZK proving. In RAMZK-06, the separately pinned `spartan-whir-ramzk06` exposes generic `setup_poseidon_zk_staged_with_backend<E, Dft, M>` and `prove_poseidon_zk_staged_with_backend<E, Dft, M>` without altering proof bytes, transcript order, or verifier code.

`whir-ramzk06/src/gpu_full_zk.rs` (`#![forbid(unsafe_code)]`) connects `shz-whir-gpu-bench@139334fc`'s bridged `(CudaKoalaDft, CudaPoseidon2Mmcs)` via `HybridGpuHidingMmcs`:
- **Single-matrix commits** (main witness tree, all WHIR folding trees, SPARK `fixed_value`, `fixed_audit`, and `read` groups) with height $h \ge 1024$ and estimated working set $h \cdot w \cdot 4 + h \cdot 64 \le 0.85 \cdot \text{VRAM\_cap}$ execute on the RTX 5080 CUDA Poseidon2 Merkle kernel, leveraging zero-copy GPU resident DFT $\to$ MMCS handoff (`gpu_resident_handoff_hits`).
- **Multi-matrix hiding-mask commits** (`inputs.len() > 1`, required by Hiding-WHIR's random mask polynomial batching) and tiny terminal matrices ($h < 1024$) route cleanly to Plonky3 CPU `PoseidonMmcs`, tracked separately via `gpu_cpu_mask_fallbacks`.
- **VRAM-cap safety guard**: Unlike `CudaKoalaDft`, upstream `CudaPoseidon2Mmcs` panics (`assert_eq!(rc, 0)`) on CUDA OOM. Our pre-check routes any matrix exceeding `0.85 * vram_cap` to CPU (`gpu_cpu_vram_fallbacks`) cleanly without tripping CUDA allocation panics or Windows 2 s TDR resets.

### 2.2 Unmodified Upstream Pure-CPU Verifier Compatibility

Every GPU Full-ZK proof is serialized to `(vk.bin, proof.bin, public_inputs.bin)` and verified in a cold subprocess with `CUDA_VISIBLE_DEVICES=""` linking **unmodified** `ethereum/spartan-whir@14d6da42` (`spartan_whir_upstream`):
1. `vk.authenticate()` recomputes the canonical R1CS relation digest and rebuilds SPARK fixed Merkle roots from scratch on pure CPU.
2. `vk.verify(&public_inputs, &proof)` verifies the full zero-knowledge proof.
3. Flipping `public_inputs[0] += F::ONE` confirms tamper rejection (`tamper_rejected == true`).

---

## 3. Objective C: Composed Security Model (116-Bit Classical vs 128-Bit Classical & Separate Quantum Bounds)

### 3.1 Why 8-Element Poseidon2-16 Caps at 116-Bit Composed Classical Security

For KoalaBear $P_{\text{KB}} = 2^{31} - 2^{24} + 1$ ($\log_2 P_{\text{KB}} \approx 30.9887$ bits):
- **8-element Merkle digest** (`PoseidonQuinticEngine`, `DIGEST_ELEMS = 8`):
  - Digest output width: $8 \log_2 P_{\text{KB}} = 247.91\text{ bits}$.
  - Classical birthday collision bound: $247.91 / 2 = 123.95\text{ bits}$ (`MAX_SECURITY_BITS = 123`).
  - Under `spartan-whir`'s three-way additive composition bound across (1) extension-field sumcheck/tuple errors, (2) $m$ WHIR proximity arguments, and (3) $c$ Merkle commitment binding events:
    $$\text{merkle\_slack} = \lceil \log_2(3 c) \rceil.$$
  - Even with compact low-round schedules ($c \in [24, 42] \implies \text{merkle\_slack} = 7\text{ bits}$), the maximum attainable composed classical security is:
    $$\lambda_{\max}(\text{Poseidon8}) = 123 - 7 = 116\text{ bits}.$$
  - Requesting $128\text{ bits}$ on `PoseidonQuinticEngine` is strictly rejected (`SecurityAboveMaximum` / `ComposedSecurityUnavailable`).

### 3.2 Achieving $\ge 128$-Bit Composed Classical Security (`Poseidon12OcticEngine`)

`spartan-whir-ramzk06` adds `Poseidon12Engine<EF>` (`Poseidon12OcticEngine`):
- **Widened 12-element Poseidon2-24 Merkle & Challenger**:
  - `PaddingFreeSponge<Poseidon2KoalaBear<24>, 24, 12, 12>` (rate 12, capacity 12 = $371.86\text{ bits}$).
  - `TruncatedPermutation<Poseidon2KoalaBear<24>, 2, 12, 24>` (2-to-1 compression of 12-element digests).
  - Digest output width: $12 \log_2 P_{\text{KB}} = 371.86\text{ bits}$.
  - Classical birthday collision bound: **$185.93\text{ bits}$** (`MAX_WIDENED_POSEIDON12_SECURITY_BITS = 185`).
- **Degree-8 Binomial Extension Field (`OcticBinExtension = F_P[X]/(X^8 - 3)`)**:
  - Field size: $|F_P^8| = P_{\text{KB}}^8 \approx 2^{247.91}$ ($248\text{ bits}$), vs $155\text{ bits}$ for Quintic $F_P^5$.
  - Bonus SPARK benefit: $2 \cdot 8 = 16$ read columns pack into **one** power-of-two read group (vs two groups of $8+2$ for Quintic), reducing `commitment_binding_events` by 4 (`28 -> 24` on payment `B=1`; `26 -> 22` on Zeta `n=32` and clearing `n=16`).
- **Attainable Composed Classical Security**: $185 - 7 = \mathbf{178\text{ bits}} \ge 128\text{ bits}$.
  - At $\lambda = 128$, `derive_spark_component_security_for_max` lifts per-WHIR-argument security to $128 + 4 = 132\text{ bits}$ (`whir_slack_bits = 4`) and Merkle binding to $128 + 7 = 135\text{ bits}$ (`merkle_slack_bits = 7`).

### 3.3 Proximity Bounds & Grinding Costs (`JohnsonBound` vs `UniqueDecoding`)

- **`JohnsonBound`** (list-decoding proximity regime up to $1 - \sqrt{\rho}$): standard conjectured/provable Johnson-radius WHIR query complexity; `128`-bit proofs grow by **$1.37\text{–}1.39\times$** over `116`-bit proofs (`2.18 MB -> 3.00 MB` on payment `B=1`, `1.74 MB -> 2.41 MB` on Zeta `n=32`, `1.75 MB -> 2.40 MB` on clearing `n=16`).
- **`UniqueDecoding`** (conservative proven unique-decoding regime up to $(1-\rho)/2$, no list-decoding conjecture): requires higher starting inverse rate ($\log_2(1/\rho_0) \ge 2$), `16`-bit PoW grinding, and more terminal/mask queries (`164` mask queries vs `96` at 128-bit), increasing `128`-bit proof size by **$1.29\text{–}1.41\times$** over `128`-bit `JohnsonBound` (`3.00 MB -> 3.88 MB` on payment `B=1`).

### 3.4 Separate Quantum Security Justification (Non-Conflated)

Classical security ($\ge 128\text{ bits}$) and post-quantum security are tracked **separately**:
- **BHT Quantum Collision Bound**: For a $b$-bit hash output, the Brassard–Høyer–Tapp algorithm finds collisions in $O(2^{b/3})$ quantum queries:
  - `PoseidonQuinticEngine` ($b = 247.91$): $247.91 / 3 = \mathbf{82.64\text{ bits}}$ (below 128-bit quantum).
  - `Poseidon12OcticEngine` ($b = 371.86$): $371.86 / 3 = \mathbf{123.95\text{ bits}}$ (approaching, but still **below 128-bit quantum**, which would require $\ge 13$ KoalaBear elements / $\ge 403\text{ bits}$ plus union-bound slack).
- **Grover Grinding Reduction**: Quantum search reduces $k$-bit Fiat–Shamir PoW grinding work from $2^k$ to $O(2^{k/2})$ queries; `spartan-whir`'s classical query-plus-grinding balance (`pow_bits = 4..16`) is calibrated for classical adversaries and would require re-deriving query counts with halved effective grinding bits under QROM.
- **Conclusion**: `Poseidon12OcticEngine` establishes **$\ge 128$-bit composed classical security** under both `JohnsonBound` and conservative `UniqueDecoding`, while its hash-based PQ collision resistance is explicitly bounded at **$123.95\text{ bits}$ (BHT)** and not claimed as 128-bit post-quantum.
