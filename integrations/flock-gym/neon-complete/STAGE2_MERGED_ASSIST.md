# Stage 2 (`merged_assist`) Milestone Report

## Scope and Pinned Provenance

- **Predecessor**: Stage 1 (`ring_switch`), `expanded_netlist_sha256: 7bbe697c2b62552dd5f4f7e9c788d21c71723fc4cc06ab3efc6f183eb6ebf344`, parent acceptance bit `66126` consumed, `input_contract_sha256: 046f709ae4f68bdb0bd745269ee33dcefa283ad81ac60e7da7937a296c647b58`.
- **New External Input Bits**: `0` (all 735 input words bound to existing V44 proof bytes, V41/V43 transcript outputs, and Stage 1 `sumcheck_claim` / `eq_r_dprime` outputs; shared `q_eval` at external byte `14824` matches V39 and inner Ligerito opening).
- **Algebraic Trace-Dual Horner Optimization**: Using the exact trace-dual basis of GHASH $\mathbb{F}_2[X]/(X^{128}+X^7+X^2+X+1)$ ($d_{127}=(X^6+1)^{-1}$, $M^{-1}_{j,t}=d_t^{2^j}$), the 256-map Moore-inverse recombination compiles to **5 linear maps** (`mul-x` with 4 XORs, `mul-d127`, `frob-1`, `frob-inv-1`, plus identity) and **3,908 F128 muls** — cutting Stage 2 ciphertext to **42,212,512 B** (more than 2× below V44's ~91 MB conditional estimate) with exact bit-for-bit parity against the literal Moore-inverse oracle.

## Exact Measured Counts and 4-Channel Parity

| Metric | Value |
|---|---|
| Word Program | `merged-assist-program-v46.json` (`1,549,311 B`, SHA-256 `e421a785a99635dc994b91b6e7764fca23aaa1983df267bea7b64b8e8d558738`) |
| Standalone `merged_assist` F128 muls | `3,908` (32 merged, 127 gamma powers, 285 multipoint, 1,919 twisted eq, 64 anchor rounds, 16 `e`-layers, 282 blocked eq, 442 col weights, 588 4-state DP, 258 recombine, 1 merged endpoint) |
| Standalone `merged_assist` gates / ANDs | `110,364,472` / `2,638,282` (`42,212,512 B`) |
| Connected Stage 2 total gates | `952,744,909` (`923,039,420` XORs + `29,705,489` ANDs) |
| Connected Stage 2 ciphertext bytes | `475,287,824 B` (`16 B/AND`, `0` skipped ANDs) |
| Expanded PQGCPB01 SHA-256 | `f3db5d18a1be82647cd0ed9aa3b6c335c7711c624702517ab842d2f33e3aa1da` |
| Input / Output bits | `165,952` / `133,332` (`assist` bit `132177`, `merged` bit `132178`, combined bit `132179`) |
| Output contract SHA-256 | `22ff7ac57dbea210b8ac0687676470f694d276169f3fa0822c5bab89a94aacbf` |
| Standalone native anchor edge controls | `5/5` PASS (`zero_anchor_coeff_0`, `both_anchor_coeffs_zero`, `coinciding_z_rows`, `all_zeros_coords`, `ones_and_high_bit`) |
| Connected 4-channel cases | `6/6` PASS (`native == independent == physical == garbled`, `799,992` physical output bit checks, `6` distinct-seed actual GSV garblings, peak RSS `802,201,600 B`, `live_slots_end = 0`) |

### Connected Stage 2 Case Summary

| Trial | Case ID | Category | Repaired | Prior | Transcript | `merged` | `assist` | Accept |
|---:|---|---|---:|---:|---:|---:|---:|---:|
| 0 | `honest` | `honest` | false | true | true | true | true | **true** |
| 1 | `inherited_reject_final_c` | `inherited_reject` | false | false | true | true | true | **false** |
| 2 | `merged_endpoint_q_eval` | `merged_endpoint` | true | true | true | false | true | **false** |
| 3 | `multipoint_endpoint_reproved_anchor` | `multipoint_endpoint` | true | true | true | true | false | **false** |
| 4 | `frobenius_endpoint_anchor_round` | `frobenius_endpoint` | true | true | true | true | false | **false** |
| 5 | `invalid_grinding_merged0` | `invalid_grinding` | false | false | false | false | false | **false** |

## Scope & Qualifications

- Preserves `rho` (`rotate_left(6)`) bit-for-bit against V44 bits `1..1920`, shared `q_eval`, and the child transcript fork/merge schedule.
- Security flags remain `false`: `post_quantum: false`, `malicious_garbling: false`, `evaluator_label_acquisition: false`, `production: false`.
