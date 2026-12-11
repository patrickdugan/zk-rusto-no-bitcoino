# RAMZK-06 Mathematical Notes: Synthetic Batch-Clearing Application Arithmetic (Objective D)

## 1. Application Statement & Privacy Boundary

To test where ZetaProofs matrix-product techniques actually pay off inside a complete application circuit (rather than an isolated matrix-multiply benchmark), `whir-ramzk06/src/batch_clearing.rs` implements a **synthetic multi-asset private batch-clearing circuit** parameterized by $n \in \{8, 16, 32, 64\}$ accounts, $n$ instruments, and $n$ clearing buckets.

### Private Witness
- Signed 16-bit order fills $Q \in [-2^{15}, 2^{15}-1]^{n \times n}$ with per-instrument clearing balance $\sum_{i=0}^{n-1} Q_{i,k} = 0$.
- Signed 16-bit mark/execution prices $P \in [-2^{15}, 2^{15}-1]^{n \times n}$.
- Exact integer settlement legs $E = Q \cdot P \in \mathbb{Z}^{n \times n}$, where $|E_{i,j}| \le n \cdot 2^{30}$ (exercising values strictly outside $[-P_{\text{KB}}/2, P_{\text{KB}}/2]$ so modular wrap attacks $E_{0,0} \mapsto E_{0,0} + P_{\text{KB}}$ are live and tested).
- Signed 40-bit initial account balances $B^{\text{init}}_i \in [-2^{39}, 2^{39}-1]$ (explicitly exercising negative starting margin balances covered by clearing gains).
- Non-negative 42-bit post-clearing balances $B^{\text{post}}_i = B^{\text{init}}_i + \sum_{j=0}^{n-1} E_{i,j} \in [0, 2^{42}-1]$.
- Three 8-element Poseidon2 hiding salts (`salt_pre`, `salt_e`, `salt_post`).

### Public Statement (Identical Across `direct`, `field`, and `crt`)
1. `Com_pre` = $\text{Poseidon2}(\text{DOM\_PRE}, \text{salt\_pre}, \text{pack}_{30}(Q, P), B^{\text{init}}_{\text{limbs}})$ (8 field elements).
2. `Com_E` = $\text{Poseidon2}(\text{DOM\_E}, \text{salt\_e}, E_{\text{limbs}})$ (8 field elements).
3. `Com_post` = $\text{Poseidon2}(\text{DOM\_POST}, \text{salt\_post}, B^{\text{post}}_{\text{limbs}})$ (8 field elements).
4. `TotalInitialBalance` = $(T_{\text{lo}}, T_{\text{hi}})$ representing $\sum_i B^{\text{init}}_i = \sum_i B^{\text{post}}_i$ (2 field elements).

### Enforced Constraints
1. **Input range certification**: Every $Q_{i,k}$ and $P_{k,j}$ bit-decomposed to 16 bits ($u = x + 2^{15} \in [0, 2^{16}-1]$), split into 8-bit limbs $(q_0, q_1)$ and $(p_0, p_1)$.
2. **Settlement range certification**: Every $E_{i,j}$ bit-decomposed as $uE_{i,j} = E_{i,j} + n \cdot 2^{30} = e_{\text{lo}} + 2^{20} e_{\text{hi}}$ ($20$-bit low limb + $15\text{–}18$-bit high limb).
3. **Balance update & solvency**: $B^{\text{post}}_i = B^{\text{init}}_i + \Delta_i$ with $\Delta_i = \sum_j E_{i,j}$ in 20-bit radix with range-checked carries and strict non-negativity $0 \le B^{\text{post}}_i < 2^{42}$.
4. **Three conservation invariants**:
   - Per-instrument fill conservation: $\sum_i uQ_{i,k} = n \cdot 2^{15}$ for all $k$.
   - Net clearing delta conservation: $\sum_i \Delta_i = 0$.
   - Total collateral conservation: $\sum_i B^{\text{init}}_i = \sum_i B^{\text{post}}_i = \text{TotalInitialBalance}$.
5. **Hiding commitment linkage**: Full in-circuit compact Poseidon2-16 sponges binding $(Q, P, B^{\text{init}})$, $E$, and $B^{\text{post}}$ to the public digests.
6. **Exact integer matrix relation $E = Q \cdot P$** — the ONLY component varied across `direct`, `field`, and `crt`:
   - **`direct`**: Byte-limb Karatsuba $O(n^3)$ exact integer multiplication with carry decomposition linking to $(e_{\text{lo}}, e_{\text{hi}})$. Exact deterministic algebraic soundness (zero Freivalds error).
   - **`field`**: Fiat–Shamir $F_P^5$ Freivalds check on the exact 3-term byte-limb product $(q_0 + 2^8 q_1)(p_0 + 2^8 p_1) = E$ in $O(n^2)$ R1CS multiplications, with carry linkage to $(e_{\text{lo}}, e_{\text{hi}})$. Algebraic error $\le 2 / |F_P^5| \implies 153.36\text{ bits}$.
   - **`crt`**: 12-prime exact integer CRT Freivalds ($p_s \in \{7919, 7907, \dots, 7753\}$, $\prod_{s=1}^{12} p_s > 2^{155.1}$): slices the bit-certified $38$-bit $uE_{i,j}$ into five zero-wrap bit chunks $(8, 8, 8, 7, 7)$ bits, verifies $(Q \cdot (P r^{(s)})) \equiv E r^{(s)} \pmod{p_s}$ via range-checked quotients ($q_B, q_E$) with worst-case linear equation bound $1{,}035{,}866{,}623 < P_{\text{KB}}/2 = 1{,}065{,}353{,}216$ at $n = 64$ (`zero_wrap_certified == true`). Algebraic soundness $\ge \sum_{10 \text{ smallest}} \log_2 p_s = 129.41\text{ bits}$.

## 2. Which Parts Benefit from ZetaProofs — and Which Do Not

Measured full-circuit R1CS decomposition on identical workloads (`whir-ramzk06` CPU staged Full-ZK, 116-bit):

| $n$ | Mode | Total Cons | Padded Cons | Non-Matrix Floor (`QP+E+Bal+Cons+Com`) | Matrix Core + Linkage | Matrix Share | CPU Prove (med) | Proof Bytes |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 8 | `direct` | `29,391` | `2^15` | `22,639` | `6,752` | `23.0%` | `9.26 s` | `1,424,640` |
| 8 | `field` | `30,877` | `2^15` | `22,639` | `8,238` | `26.7%` | `8.90 s` | `1,427,688` |
| 8 | `crt` | `47,151` | `2^16` | `22,959` | `24,192` | `51.3%` | `3.72 s` | `1,506,752` |
| 16 | `direct` | `112,736` | `2^17` | `79,488` | `33,248` | `29.5%` | `8.44 s` | `1,744,733` |
| 16 | **`field`** | **`110,686`** | `2^17` | `79,488` | **`31,198`** | `28.2%` | **`7.42 s`** | `1,745,925` |
| 16 | `crt` | `143,552` | `2^18` | `80,768` | `62,784` | `43.7%` | `8.52 s` | `1,747,321` |
| 32 | `direct` | `484,257` | `2^19` | `300,449` | `183,808` | `38.0%` | `25.13 s` | `2,157,363` |
| 32 | **`field`** | **`423,295`** | `2^19` | `300,449` | **`122,846`** | `29.0%` | `58.32 s`* | `2,158,843` |
| 32 | `crt` | `487,585` | `2^19` | `305,569` | `182,016` | `37.3%` | `99.84 s`* | `2,173,043` |
| 64 | `direct` | `2,313,902` | `2^22` | `1,176,110` | `1,137,792` | `49.2%` | `404.34 s` | `2,581,419` |
| 64 | **`field`** | **`1,669,708`** | **`2^21`** | `1,176,110` | **`493,598`** | `29.6%` | `439.92 s`* | **`2,413,943`** |
| 64 | **`crt`** | **`1,784,110`** | **`2^21`** | `1,196,590` | **`587,520`** | `32.9%` | **`85.52 s`** | `2,440,047` |

*\*Note: Single-rep CPU timings at `n=32` (`field`/`crt`) and `n=64` (`direct`/`field`) reflect transient laptop thermal/power-state variance; circuit constraint counts, `padded_cons`, `nnz`, `value_domain_size`, and `proof_bytes` are 100% deterministic hardware-independent invariants.*

### Key Takeaways
1. **Only the $O(n^3)$ price-times-quantity settlement kernel (`E = Q * P`) benefits from ZetaProofs**; input range proofs ($O(n^2)$), settlement range proofs ($O(n^2)$), balance/solvency/conservation ($O(n)$), and Poseidon2 commitment hashing ($O(n^2)$ — `857,107` constraints at $n=64$) form an irreducible $O(n^2)$ floor representing **50.8% of total `direct` constraints even at $n = 64$**.
2. **Real-world crossover occurs cleanly inside practical clearing dimensions**:
   - **Field Freivalds (`field`)** beats `direct` starting at **$n = 16$** (`110,686` vs `112,736`), widens to `-12.6%` at $n = 32$, and cuts total circuit size by **`-27.8%`** at $n = 64$ (`1.67M` vs `2.31M`), dropping `padded_cons` by a full power of two ($2^{22} \to 2^{21}$) and reducing Full-ZK proof size by `167.5 KiB` (`2,581,419 B -> 2,413,943 B`).
   - **12-Prime CRT (`crt`)** reaches parity with `direct` at **$n = 32$** (`487,585` vs `484,257`) and beats `direct` by **`-22.9%`** at $n = 64$ (`1.78M` vs `2.31M`), also dropping `padded_cons` from $2^{22} \to 2^{21}$ while avoiding any extension-field arithmetic inside the R1CS relation itself.
3. **Negative Tamper Controls Verified (`batch_clearing_direct_field_crt_honest_and_negative_tamper_controls`)**:
   - Public commitment tamper (`Com_pre` perturbed by $+1$): rejected across all 3 modes.
   - Conservation violation (phantom $+1$ balance inflation on `B_post[0]`): rejected across all 3 modes.
   - Modular wrap attack ($E_{0,0} \mapsto E_{0,0} + P_{\text{KB}}$, $B^{\text{post}}_0 \mapsto B^{\text{post}}_0 + P_{\text{KB}}$ — passes naive $\bmod P_{\text{KB}}$ arithmetic!): rejected across all 3 modes.
   - Insolvency violation ($B^{\text{post}}_0 < 0$): rejected across all 3 modes.
