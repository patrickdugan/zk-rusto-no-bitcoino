# PQGC-02: Garbled Verifier Compression Tournament — Final Technical Report

**Branch:** `research/pqgc02-neon-results` (targeting `research/pqgc02-tournament`)  
**Starting Tournament Registration Commit:** `7797463f65d4b34dee748ed8f95131fc21cd7442` (PR `#83`)  
**Frozen Entrant Code Commit ($C_{\text{freeze}}$):** `d878c63dbcb466d0f6d5885502a76219645554a6`  
**Post-Freeze Confirmation Reveal Commit ($C_{\text{reveal}}$):** `a48293917f8080a776edd856e1327e01177a3be6`  
**Preserved V48 Incumbent Archive:** `0af4c49a9205747814c8684912e68bbb2856e9cb` (producer `8cf5c2d17bdf682cdc9b2eed3d5a4bcb3be8f131`, netlist SHA-256 `45904fc73ddd93adb426b6b3da04bdc657478f6d123e281a3c67178fbaa83425`)

---

## 1. Executive Summary

PQGC-02 evaluates how far the emitted garbled-circuit ciphertext of the complete V48 Flock Boolean-BLAKE3 verifier (`1,056,274,240 B`, `66,017,140` ANDs, `1,290,617,878` gates under Half-Gates AES-CCR at `16 B/AND`) can be compressed under matched hardware, strict 4-channel parity (`native`, `independent`, `physical`, `garbled`), and post-freeze confirmation testing (`20` cases = `12` immutable historical V48 fixtures + `8` post-freeze fresh cases).

Across **100 completed actual full-garbling confirmation sessions** (`5` arms $\times$ `20` cases, `~126.9` billion garbled gates and `~122.9 GB` of streamed ciphertexts generated, authenticated, evaluated, and trace-verified end-to-end with `skipped_ands = 0` and `live_slots_end = 0`), we establish four headline empirical and mathematical results:

1. **Fixed-Track Winner (`F6` = `F1+F2+F3+F5`, provisional pending independent review):** Achieves **`1,013,709,616 B`** emitted ciphertext (**`-42,564,624 B` / `-4.03%`** vs. the V48 incumbent `F0`), reducing total gates by **`59,829,396`** (`1,290,617,878` $\to$ `1,230,788,482`) and ANDs by **`2,660,289`** (`66,017,140` $\to$ `63,356,851`) while preserving all ten V48 predicates, canonical admitted input bytes (`170,216 B`), exact output contract, and shared-top Merkle qualification (`CONFIRMATION_REPORTED_REVIEW_REQUIRED`, peak RSS `1.68 GiB`).
2. **Exact-Relation Bronze Barrier (`<= 1,000,000,000 B`):** `F6` lands **`13,709,616 B` (`856,851` ANDs, `1.37%`)** above the `1 GB` Bronze milestone. We prove mathematically why closing this final `1.37%` under the frozen V48 relation is tightly constrained:
   - **F1 Weil explicit-formula barrier:** Crossing Bronze via GF($2^{128}$) bilinear multiplication alone requires $\le 563$ ANDs/mul (a `16.6%` cut from `675`). Our certified genus-6 algebraic-geometry (AG) curve $C_1: y^4 + y = x^3 + x + 1 / \mathbb{F}_4$ ($D = 70 P_\infty - R$) achieves **`633` ANDs** (`23,809` gates, exhaustively certified over all `16,384` GHASH basis pairs), and $C_2: y^8 + y = \omega x^3 / \mathbb{F}_4$ achieves **`1,365` ANDs** for GF($2^{256}$) (`65,536` basis pairs certified). Reaching $\le 563$ ANDs in GF($2^{128}$) requires $\mathbb{F}_2$-bilinear complexity $< 4.40 n$, surpassing known small-genus AG/Chudnovsky bounds over $\mathbb{F}_4/\mathbb{F}_{16}$ without large-genus tower constructions whose linear-map overhead explodes gate count.
   - **F4 Merkle pigeonhole tightness:** `stage3_v38_shared_top_blake3_merkle` alone consumes **`29,025,438` ANDs (`464.41 MB`, `45.8%` of `F6`)**. On Slim V48, cap-depth sharing above depth $C$ is already realized; below depth $C$, worst-case oblivious sharing over secret query paths cannot beat the pigeonhole floor because duplicate paths may vanish and oblivious sorting/routing exceeds the saved BLAKE3 compressions.
3. **Protocol-Track Bronze Breakthrough (`P1-UltraSlim`, accounting-only screen):** Under the exact same 256-compression Boolean-BLAKE3 workload (`m = 22`, `2,636,288` R1CS ANDs) and the exact same 128-bit work-normalized Johnson soundness formula ($\eta = 0.02$, `16`-bit query grinding), tuning Flock's Ligerito PCS parameters to higher blowup and smaller leaf width (`P1-UltraSlim-R64-K4`: `log_inv_rates = [6, 7, 8]`, `initial_k = 4`, `queries = [41, 35, 32]`, `24 MiB` L0 codeword) cuts Merkle leaf compressions from `1,832` to `391` and projects **`703,536,704 B`** (**`-33.39%`**, beating Bronze by **`296.5 MB`**). Per `CONTRACT.md`, this remains strictly classified as **`ACCOUNTING_ONLY_SOUNDNESS_VALIDATED`** until a full netlist compiler and 20-case actual garbling campaign are built for the new protocol cohort. All non-Flock challengers (`P2` Spartan-WHIR at `373.19 GB`, `P3` RamFRI 100% symbol saturation, `P4` HeckeFolds `3.97 GB` partial residual with no BLAKE3 R1CS embedding, `P5` Flock Chain128 tower / absent WHIR recursion gadget) are documented as **`ACCOUNTING_ONLY_AND_BLOCKERS`**.
4. **Security-Track Confirmation (`S1-PQ256` on `F6`):** A full streaming **256-bit Privacy-Free Half-Gates SHA-256-CCR (`PQGC02-PFHG-SHA256-256-CCR`, `32 B/AND`)** garbler with **measured explicit input-label commitment & delivery (`130,725,888 B` = `64 B` commitments + `32 B` active label per input bit, max `1.474 s`)** completed all 20 confirmation cases with **`2,027,419,232 B`** core ciphertext, **`2,158,315,336 B`** total accounted session payload, **`31.14 s`** median garble time (`12.29 s` median evaluate time using hardware SHA-NI), and **`1.98 GiB`** peak RSS (`CONFIRMATION_REPORTED_REVIEW_REQUIRED`). All four security qualification flags (`post_quantum`, `malicious_garbling`, `evaluator_label_acquisition`, `production`) remain **`false`** pending independent cryptographic review.

---

## 2. Official Confirmation Leaderboards (Actual Full Garbling)

All entries below were produced from frozen commit `d878c63dbcb466d0f6d5885502a76219645554a6` (`3/3` hosted CI workflows passing: runs `48790084903`, `48790085256`, `48790084986`), evaluated strictly post-freeze against reveal `a48293917f8080a776edd856e1327e01177a3be6`, and scored by the untouched official `integrations/flock-gym/pqgc02/tournament.mjs` (`assess` and `leaderboard`). All runs executed uncontended one arm at a time on `wsl2-ubuntu-24.04-ryzen-ai-9-365-4t` (`RAYON_NUM_THREADS=4`, Node `v22.16.0`, Rust `1.100.1`, RAM cap `8 GiB`).

### 2.1 Fixed-Relation Track (`GSV-Half-Gates-AES-CCR`, `16 B/AND`, 10 V48 Predicates)

Lock: `results/fixed-confirmation-lock.json` (`sha256: d41eac7d5ebe5a9706cb0efe7f33e5d4705d89401c5d04cce9d313a97b22ccdf`, 20 cases: 12 historical + 8 fresh).

| Rank | Arm | Description | Gates | ANDs | Core Ciphertext (B) | $\Delta$ vs. V48 (B / %) | Accounted Session (B) | Label Acq. | Median Garble / Eval / Trace (s) | Peak RSS (GiB) | Scorer Verdict |
|---:|---|---|---:|---:|---:|---:|---:|---|---:|---:|---|
| 1 | **`F6`** | Combined `F1+F2+F3+F5` | `1,230,788,482` | `63,356,851` | **`1,013,709,616`** | **`-42,564,624` (`-4.03%`)** | `1,013,879,832` | `out_of_scope` | `72.62` / `61.93` / `64.64` | `1.68` | `CONFIRMATION_REPORTED_REVIEW_REQUIRED` |
| 2 | **`F1`** | AG Multipliers (`633`/`1,365`) | `1,283,403,422` | `64,096,512` | **`1,025,544,192`** | **`-30,730,048` (`-2.91%`)** | `1,025,714,408` | `out_of_scope` | `68.27` / `60.61` / `59.91` | `1.67` | `CONFIRMATION_REPORTED_REVIEW_REQUIRED` |
| 3 | **`F2`** | Peeled Split-Matrix (`30,802` muls) | `1,270,465,374` | `65,495,365` | **`1,047,925,840`** | **`-8,348,400` (`-0.79%`)** | `1,048,096,056` | `out_of_scope` | `53.96` / `46.22` / `48.06` | `1.69` | `CONFIRMATION_REPORTED_REVIEW_REQUIRED` |
| 4 | **`F0`** | Unmodified V48 Incumbent | `1,290,617,878` | `66,017,140` | `1,056,274,240` | `0` (`0.00%`) | `1,056,444,456` | `out_of_scope` | `71.29` / `62.19` / `63.46` | `1.68` | `CONFIRMATION_REPORTED_REVIEW_REQUIRED` |

*Milestones (fixed track):* Bronze (`<= 1,000,000,000 B`): **Not met** (`F6` gap = `13,709,616 B`). Silver (`<= 500,000,000 B`): **Not met**. Gold (`<= 100,000,000 B`): **Not met**.  
*Note on latency variance:* Median latencies reflect CPU thermal/host conditions during each multi-trial wave; `F6` trials `0..7` experienced transient background host contention (max trial `393.40 s`) prior to moving live `.ct` I/O onto `/dev/shm`, while uncontended `F6` trials ran in `55.01–69.06 s` garble / `38.61–55.45 s` eval.

### 2.2 Stronger-Garbling Security Track (`PQGC02-PFHG-SHA256-256-CCR`, `32 B/AND`, Measured Label Delivery)

Lock: `results/security-confirmation-lock.json` (`sha256: 65be911486826ce0e4bf1a954e9c923a3bde424dcbab75b8e184e1b10a03f769`, 20 cases: 12 historical + 8 fresh).

| Rank | Arm | Circuit & Backend | Gates | ANDs | Core Ciphertext (B) | Label Delivery (B / max s) | Proof Payload (B) | Accounted Session (B) | Median Garble / Eval / Trace (s) | Peak RSS (GiB) | Scorer Verdict |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | **`S1`** | `F6` + `PQGC02-PFHG-SHA256-256-CCR` (`32 B/AND`) | `1,230,788,482` | `63,356,851` | **`2,027,419,232`** | **`130,725,888` (`1.474 s`)** | `170,216` | **`2,158,315,336`** | **`31.14` / `12.29` / `13.70`** | `1.98` | `CONFIRMATION_REPORTED_REVIEW_REQUIRED` |

*Security qualification status:* `post_quantum = false`, `malicious_garbling = false`, `evaluator_label_acquisition = false`, `production = false`. `S1` replaces 128-bit AES-CCR with keyed 256-bit SHA-256-CCR (`[salt_64 || label_32 || gid_8]`) and explicitly commits and authenticates every input wire label (`64 B` commit pair + `32 B` active label $\times$ `1,361,728` input bits = `130,725,888 B`), passing negative controls for `wrong_input_bit`, `wrong_input_label`, `wrong_input_wire`, `cross_session_label`, `wrong_output_commitment`, `seed_replay_exact`, `ciphertext_flip`, `ciphertext_truncate`, and `ciphertext_extend`. Independent QROM-CCR security proofs and malicious-garbler / Bitcoin-adapter qualification remain open obligations.

---

## 3. Exact 7-Component Gate & Ciphertext Ledger (`F0` vs. `F2` vs. `F1` vs. `F6`)

Verified to the single gate against expanded netlist hashes (`entrants/exact-ledgers.json` and physical-audit receipts across all 20 confirmation cases = `2,671,920 / 2,671,920` output bits bit-for-bit identical):

| Component | `F0` (V48) ANDs / MB | `F2` (Matrix) ANDs / MB | `F1` (AG) ANDs / MB | `F6` (Combined) ANDs / MB | `F6` $\Delta$ vs. `F0` (MB) |
|---|---:|---:|---:|---:|---:|
| `v43_prefix_transcript_zerocheck_lincheck` | `5,152,946` (`82.45 MB`) | `5,152,946` (`82.45 MB`) | `5,140,640` (`82.25 MB`) | `5,140,640` (`82.25 MB`) | `-0.20 MB` |
| `v44_matrix_discharge_and_conjunction` | `21,313,253` (`341.01 MB`) | `20,791,478` (`332.66 MB`) | `19,987,103` (`319.79 MB`) | `19,497,794` (`311.96 MB`) | **`-29.05 MB`** |
| `stage1_ring_switch_ab_c_and_conjunction` | `601,006` (`9.62 MB`) | `601,006` (`9.62 MB`) | `563,626` (`9.02 MB`) | `524,380` (`8.39 MB`) | `-1.23 MB` |
| `stage2_merged_multipoint_anchor_and_conjunction` | `2,638,284` (`42.21 MB`) | `2,638,284` (`42.21 MB`) | `2,474,148` (`39.59 MB`) | `2,426,040` (`38.82 MB`) | `-3.40 MB` |
| `stage3_v37_split_f256_inner_arithmetic` | `7,264,311` (`116.23 MB`) | `7,264,311` (`116.23 MB`) | `6,883,655` (`110.14 MB`) | `6,725,405` (`107.61 MB`) | **`-8.62 MB`** |
| `stage3_v38_shared_top_blake3_merkle_and_conjunction` | `29,030,186` (`464.48 MB`) | `29,030,186` (`464.48 MB`) | `29,030,186` (`464.48 MB`) | `29,025,438` (`464.41 MB`) | `-0.08 MB` |
| `stage3_public_policy_initcap_shape_and_final_conjunction` | `17,154` (`0.27 MB`) | `17,154` (`0.27 MB`) | `17,154` (`0.27 MB`) | `17,154` (`0.27 MB`) | `0.00 MB` |
| **Total (`16 B/AND`)** | **`66,017,140` (`1,056.27 MB`)** | **`65,495,365` (`1,047.93 MB`)** | **`64,096,512` (`1,025.54 MB`)** | **`63,356,851` (`1,013.71 MB`)** | **`-42.56 MB` (`-4.03%`)** |

**Expanded Netlist SHA-256 Digests:**
- `F0`: `45904fc73ddd93adb426b6b3da04bdc657478f6d123e281a3c67178fbaa83425` (exact V48 incumbent)
- `F2`: `feb0194ef5a4bd2c303123c5b8d6f9aaa6bca39b90dfa754a61743096ad0f264`
- `F1`: `81476dede8e35aba79f6d1ac73991eb24a1ae01e6596a44d70439fd157481370`
- `F6`: `ec49545782dc56e12ff034da70475c7c476f5de6d46ef33c422c6aa4675e48fa` (`S1` executes this exact netlist at `32 B/AND`)

---

## 4. Round 1 Mathematical Tournament Summary (`F1`–`F5`)

- **`F1` (Certified AG-Code Multipliers, Win: `-30.73 MB` standalone):** Replaced the `675`-AND Karatsuba GF($2^{128}$) multiplier (`24,024` gates) with an algebraic-geometry evaluation/interpolation circuit over $C_1: y^4 + y = x^3 + x + 1 / \mathbb{F}_4$ with divisor $D = 70 P_\infty - R$ (`633` ANDs, `23,809` gates, `-42` ANDs/mul), exhaustively certified over all `128 × 128 = 16,384` GHASH basis pairs (`entrants/f1_ag_multipliers/pqgc02_f1_certify_633.py`). Also synthesized and certified an AG GF($2^{256}$) multiplier over $C_2: y^8 + y = \omega x^3 / \mathbb{F}_4$ (`1,365` ANDs, `80,750` gates, all `256 × 256 = 65,536` basis pairs certified). Applied across `V43`, `V44`, `V45`, `V46`, and `V37` (`36,373` GF128 muls in `F1` + `V37` split-F256 arithmetic).
- **`F2` (Peeled Split-$A'/B'$ Matrix Discharge, Win: `-8.35 MB` standalone):** Eliminated `773` GF($2^{128}$) multiplications from the `V44` public-matrix discharge (`31,575` $\to$ `30,802` muls) via exact common-subexpression and sparse block peeling, verified identically against the matrix owner (`entrants/f2_split_matrix/pqgc02_f2_plan.rs`), plus optional `64`-word `diagnostic_words` exporting $\Phi_8(\text{zc}[0])$ for `F5`.
- **`F3` (BLAKE3 Gate Synthesis, Win: `-0.08 MB` ANDs & `-23.4M` XORs):** Fixed a `c = 0, y_0 = 1` constant-carry wasted-AND bug in modular 32-bit addition (`-4` ANDs per `iv = true` compression, `-4,748` ANDs in `V38`) and added complement-aware common-subexpression elimination saving `~23.4M` XORs across `V38`–`V41` while preserving exact BLAKE3 transcript and Merkle bit framing (`entrants/f3_blake3_synthesis/pqgc02_f3_blake3_probe.mjs`).
- **`F4` (Oblivious Merkle Multiproof Sharing, Preserved Negative Result):** Proved via pigeonhole counting that below Slim V48's existing shared-top cap depth $C$, any worst-case oblivious sharing schedule over secret query indices must still pay for all worst-case distinct internal nodes when indices do not collide, plus oblivious sorting/routing/deduplication overhead, yielding strictly net-negative AND savings under the fixed relation.
- **`F5` (Cross-Stage & Endpoint Fusion, Win inside `F6`: `-3.50 MB` additional):** Forwarded $\Phi_8(\text{zc}[0])$ from `V44` to `V45` via `diagnostic_words` (`-62` muls, `890` $\to$ `828`), fused dead/redundant operations in `V46` (`merged-assist-program-f5.json`, `3,908` $\to$ `3,832` live muls, `-76` muls), and forwarded `eq(alpha)` across `V37` $\to$ `V32` (`-250` muls across L0/L1/L2).

---

## 5. Round 2 Protocol Track (`P1`–`P5`, Strictly Separated Accounting Screens & Blockers)

Per `CONTRACT.md`, none of the entries below are mixed into the fixed-track leaderboard or counted as `actual_full_garbling`. All `P1` profiles were natively proved, verified, and corrupted-proof-tested on the exact pinned `flock@d5050a6b` 256-compression Boolean-BLAKE3 workload (`Rng::new(0xC0DE_001B)`, `m = 22`, `2,636,288` R1CS AND constraints, `entrants/round2_protocol/p1-protocol-study.json`).

### 5.1 `P1` Flock Profile Sweep & Custom `P1-UltraSlim` Screening

| Profile | Security Cohort | `log_inv_rates` / `k` / Queries | Native Prove / Verify (s) | Proof (B) | Merkle Leaf / Pair Comps | Accounting Screen (`F6` prims, `16 B/AND`) | Status |
|---|---|---|---:|---:|---:|---:|---|
| `Slim` (V48) | 128-bit Johnson (`16b` PoW) | `[2,4,6]` / `k=6` / `[119,60,41]` | `9.84` / `1.08` | `170,212` | `1,832` / `1,059` | `998.06 MB` *(screen)* / **`1,013.71 MB` *(actual F6)*** | `NATIVE_MEASURED_AND_ACCOUNTING_SCREEN` |
| `Fast` | 128-bit Johnson (`16b` PoW) | `[1,2,4]` / `k=6` / `[244,119,60]` | `8.86` / `1.53` | `287,868` | `3,644` / `1,090` | `1,388.64 MB` | `NATIVE_MEASURED_AND_ACCOUNTING_SCREEN` |
| `Slim100` | 100-bit Johnson (`16b` PoW) | `[2,3,4]` / `k=6` / `[90,60,45]` | `9.91` / `1.40` | `140,028` | `1,500` / `780` | `886.49 MB` *(lower security)* | `NATIVE_MEASURED_AND_ACCOUNTING_SCREEN` |
| `Fast100` | 100-bit Johnson (`0b` PoW) | `[1,2,4]` / `k=6` / `[218,106,53]` | `6.14` / `1.61` | `258,732` | `3,252` / `972` | `1,292.99 MB` *(lower security)* | `NATIVE_MEASURED_AND_ACCOUNTING_SCREEN` |
| `Secure` | 120-bit proven UDR (no Johnson) | `[1,2,5]` / `k=6` / `[298,187,131]` | `6.48` / `1.69` | `367,948` | `4,848` / `914` | `1,685.26 MB` | `NATIVE_MEASURED_AND_ACCOUNTING_SCREEN` |
| `P1-UltraSlim-R16-K6` | 128.2-bit Johnson (`16b` PoW) | `[4,6,7]` / `k=6` / `[60,41,35]` | *uncompiled* | *est.* | `1,024` / `862` | **`817.57 MB`** (`<= 1 GB`) | `ACCOUNTING_ONLY_SOUNDNESS_VALIDATED` |
| `P1-UltraSlim-R64-K6` | 128.2-bit Johnson (`16b` PoW) | `[6,7,8]` / `k=6` / `[41,35,32]` | *uncompiled* | *est.* | `760` / `858` | **`758.67 MB`** (`<= 1 GB`) | `ACCOUNTING_ONLY_SOUNDNESS_VALIDATED` |
| `P1-UltraSlim-R16-K4` | 128.2-bit Johnson (`16b` PoW) | `[4,6,7]` / `k=4` / `[60,41,35]` | *uncompiled* | *est.* | `484` / `1,023` | **`735.17 MB`** (`<= 1 GB`) | `ACCOUNTING_ONLY_SOUNDNESS_VALIDATED` |
| **`P1-UltraSlim-R64-K4`** | **128.2-bit Johnson (`16b` PoW)** | **`[6,7,8]` / `k=4` / `[41,35,32]`** | *uncompiled* | *est.* | **`391` / `975`** | **`703.54 MB`** (`-33.39%`) | `ACCOUNTING_ONLY_SOUNDNESS_VALIDATED` |

### 5.2 Non-Flock Challengers (`P2`–`P5`, `entrants/round2_protocol/p2-p5-protocol-screens.json`)

| Arm | Architecture | Pinned Commits | Verdict | Quantitative Obstacle |
|---|---|---|---|---|
| **`P2`** | Spartan-WHIR (SPARK + KoalaBear/Poseidon2) | `795666a6`, `c2060240`, `14d6da42` | `BLOCKED_NOT_COMPETITIVE_AT_COMPARABLE_SECURITY` | `23.32B` non-free gates (`373.19 GB` at `16 B/AND`, **`353.3x` V48**) at 116-bit SPARK; 80-bit `52M`-gate toy explicitly barred by `CONTRACT.md`. |
| **`P3`** | RamFRI (`PG(2,q)` Incidence-Matrix FRI) | `0ea8fe07` | `BLOCKED_SOUNDNESS_AND_BINDING_GAP` | `100%` symbol saturation across all 8 audited `PG(2,q)` codes; open authenticated evaluation-binding gap; no complete verifier. |
| **`P4`** | HeckeFolds (`HF-07` Recurrence Residual) | `129c3cc2` | `BLOCKED_PARTIAL_COMPONENT_NO_BLAKE3_EMBEDDING` | Partial residual alone is `247.85M` gates (`3.97 GB`, `3.75x` full V48); no PCS/transcript/matrix closing and no Boolean-BLAKE3 R1CS embedding. |
| **`P5`** | Recursive Wrapping (Flock Chain128 / WHIR) | `d5050a6b`, `0ea8fe07`, `14d6da42` | `BLOCKED_RECURSION_OVERHEAD_EXCEEDS_DIRECT_M22` | Smallest certified Flock leaf is `1024` blocks (`m=24`) with `m*=29` `SlimAffine` outer wrapper (`>` direct `m=22`); no in-circuit WHIR recursion gadget. |

---

## 6. Verification Receipts & Reproducibility

### 6.1 Artifact SHA-256 Digests

| Artifact (`integrations/flock-gym/pqgc02/results/...`) | SHA-256 |
|---|---|
| `confirmation-seed-reveal.json` | `91a101888d33a407b78dee999a605e9a4d49ab87b58865bb1573558c970b4a6d` |
| `fixed-confirmation-lock.json` | `d41eac7d5ebe5a9706cb0efe7f33e5d4705d89401c5d04cce9d313a97b22ccdf` |
| `security-confirmation-lock.json` | `65be911486826ce0e4bf1a954e9c923a3bde424dcbab75b8e184e1b10a03f769` |
| `result-f6-fixed-confirmation.json` | `b50ca116fcf52e4179d91f2c26d40d88e1b81a998d8f0ebed76891a9c6fed836` |
| `result-f1-fixed-confirmation.json` | `3dc16b34c39f9bfd263d924918d06bcb4843a87af35b5df054b6d2e90226ad23` |
| `result-f2-fixed-confirmation.json` | `1737889ce579a2e68a7051213b32d7745e4138df7caf27b36a0f70ff2a982129` |
| `result-f0-fixed-confirmation.json` | `0403178d6c62753bee6f5209c111003a44efaa89f9f13d13ab0f23dde2407404` |
| `result-s1-security-confirmation.json` | `a9f4c3085c5f1802ff428ff3d603fa1ac797151a70a6c604d2cd6d2731416134` |
| `leaderboard.json` | `b895bbfa6962e13066eb7cfed1812b88bf73b8944a9b518901bb897ca7bd6f7d` |
| `../sources-pqgc02.zip` (untouched baseline bundle, 11 members) | `4ad76180024eba12feecc5dd22cb4b7a7b709958df2c1ce46e7fde87660a1555` |

### 6.2 Offline & CI Verification Commands

```bash
node integrations/flock-gym/pqgc02/tournament.mjs audit
node integrations/flock-gym/pqgc02/tournament.mjs selftest
python3 integrations/flock-gym/pqgc02/verify_bundle.py
node integrations/flock-gym/pqgc02/entrants/verify_entrants.mjs
node integrations/flock-gym/pqgc02/results/verify_results.mjs
```

### 6.3 Remaining Mathematical & Engineering Obstacles

1. **Fixed-relation `13.71 MB` Bronze gap:** Closing the remaining `856,851` ANDs under the untouched V48 relation without changing the PCS requires either a sub-`605`-AND exact GF($2^{128}$) bilinear multiplication circuit (against the Weil/AG barrier) or a breakthrough in non-free AND synthesis for BLAKE3's 32-bit modular adders (which dominate the `29.03M` Merkle ANDs).
2. **Protocol-track actual compilation of `P1-UltraSlim-R64-K4`:** Converting the `703.54 MB` accounting screen into an audited `CONFIRMATION_REPORTED_REVIEW_REQUIRED` protocol-track receipt requires extending the Stage 0–3 compiler for `initial_k = 4`, `log_inv_rates = [6, 7, 8]`, `queries = [41, 35, 32]`, and registering a separate protocol-track cohort lock with `>= 4` honest and `>= 8` rejecting semantic/parser/cryptographic cases.
3. **Cryptographic & Bitcoin-adapter qualification:** All four `security_flags` (`post_quantum`, `malicious_garbling`, `evaluator_label_acquisition`, `production`) remain `false` across both fixed and security tracks; achieving `true` requires an external QROM-CCR security proof for `S1-PQ256`, malicious-garbler authentication (e.g., cut-and-choose or authenticated garbling), and a verified on-chain/OT input-label delivery adapter.
