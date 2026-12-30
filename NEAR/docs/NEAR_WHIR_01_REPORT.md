# NEAR-WHIR-01 Qualification Report — Native Transparent Keccak-WHIR Verifier on NEAR WASM

## 1. Executive Summary

`NEAR-WHIR-01` extracts a verifier-only Rust implementation of TradeLayer Slot 0x01 Keccak-WHIR (`whir-verifier-core` + `tl-slot01-verifier`), compiles it as an independent native NEAR WASM contract (`near_whir_verifier.wasm`), qualifies it inside real `near-sandbox@0.3.5` against real proofs produced by the pinned upstream `QproofVM SAD-04` prover (`worldfnd/whir @ 933192ec`), and integrates it cross-contract with a sandbox-only mock NEP-141 USDC vault (`near_tl_usdc_vault.wasm`) gated by an embedded Bitcoin PoW/MTP/chainwork/SPV light client.

- **Zero Groth16, zero pairing-based commitments, zero trusted setup, zero committee attestation.**
- **Zero security weakening:** Every verification benchmark holds `Keccak`, `Johnson` decoding, `128-bit` security, `pow_bits = 20`, `starting_rate = 4`, `folds = [4, 4]`, `RateSchedule::Stepping`, and Goldilocks `Field64 -> Field64_3` invariant.
- **Single-call under NEAR's 300 TGas protocol gas cap:**
  - Real SAD-04 **Standard** (`N = 4096`, `42,374 B` proof): **`52.410 TGas`** stateful (`50.975 TGas` stateless) — **`17.47%` of 300 TGas**.
  - Real SAD-04 **ZeroKnowledge** (`N = 4096`, `96,630 B` proof): **`246.189 TGas`** stateful (`243.385 TGas` stateless) — **`82.06%` of 300 TGas**.
  - Because both Standard and ZK fit cleanly inside a single NEAR transaction call (and even leave enough headroom for cross-contract vault execution in `62.624 TGas` Standard / `260.578 TGas` ZK), no multi-transaction resumable fallback was required for SAD-04. Gas scaling curves empirically locate the single-call boundaries (`N = 8,192` ZK Covector at `295.988 TGas` / `98.66%` cap; `N = 65,536` Standard Multilinear at `50.260 TGas` / `16.75%` cap; O(N) dense `linear_form_hash` policy registration crossing 300 TGas between `N = 65,536` and `N = 131,072`).
- **100% Native vs. Contract Verdict Parity:** All `28 / 28` SAD-04 Standard and ZK parity cases (valid, commitment-root reuse, replay, corrupted `narg`/`hints`/truncation/trailing-byte, wrong `claimed_eval`/extension-limb/`payout_commitment`/`nonce`/`chain_id`, rogue witness root, rogue linear form) agree identically across upstream `tl-whir-slot01`, extracted native Rust, and live NEAR WASM.
- **Independent Banking:** `near_whir_verifier.wasm` is compiled, deployed (`verifier.sandbox`), and qualified independently of `near_tl_usdc_vault.wasm` (`vault.sandbox`).

---

## 2. Pinned Provenance & Extraction Audit

| Component | Pin / Version | Role |
| --- | --- | --- |
| Slot 0x01 Prover / Spec | `patrickdugan/QproofVM @ 57277c397c2ad71971cdeac9e190f804ff9812f3` (`research/qpvm-sad-04/tl-whir-slot01`) | Reference prover & CLI oracle generating real `TLW1` Standard & ZK proofs |
| WHIR Core | `worldfnd/whir @ 933192ec2f24bff41a6fd7712e367e98137c324a` | Extracted verifier-only algebra, transcript, protocols, and WHIR kernel |
| NEAR Runtime & SDK | `near-sandbox@0.3.5`, `near-api-js@7.5.3`, `near-sdk@=5.17.2` | Real local NEAR WASM execution & gas accounting |
| Bitcoin Light Client Reference | `Near-One/btc-light-client-contract` | PoW target, 11-block MTP, cumulative U256 chainwork, reorg eviction, 64-byte stripped-tx check |

### 2.1 Dependency & `wasm32` Portability Audit (Upstream Issue #253)

1. **Eliminated non-verifier dependencies:** `cargo tree --target wasm32-unknown-unknown -p whir-verifier-core -p tl-slot01-verifier` confirms **zero** `getrandom`, `rayon`, `clap`, `blake3`, `tracing`, `parking_lot`, `os_rng`, or prover/NTT FFT machinery. `spongefish = "0.9.0"` is configured with `default-features = false, features = ["turboshake128", "zeroize"]`. All crates enforce `#![forbid(unsafe_code)]`.
2. **`wasm32` 32-bit `usize` NTT subgroup truncation fix (Issue #253):** Upstream `NttEngine::new_from_fftfield()` stored subgroup order in `usize` and shifted by `order.leading_zeros()`, which truncated Goldilocks `Field64` and `Field64_3` subgroup order (`3 << 32 = 12,884,901,888`) on 32-bit `wasm32`. `whir-verifier-core::algebra::ntt_domain::NttDomain` stores `order: u64` and `divisors: Vec<u64>`, preserving exact subgroup orders, divisors, and Reed-Solomon evaluation points identically across `wasm32` and `x86_64` (verified by unit test `ntt_domain_u64_order_invariance_issue_253`).
3. **`wasm32` Goldilocks reduction:** Preserved `#[cfg(target_arch = "wasm32")]` `reduce_direct`, `widening_mul_manual`, and `widening_square_manual` to avoid LLVM `wasm32` miscompilation of delayed reduction and `__multi3` overhead.
4. **Floating-point parameter derivation parity (`x86_64` vs `wasm32`):** Every registered policy (`22 / 22` configs across `N = 1,024..65,536`, Standard & ZK) produced a **bit-for-bit identical** `DerivedConfigAudit` snapshot (`num_rounds`, `padded_vector_size`, per-round vector/codeword/sample/sumcheck/OOD/PoW thresholds, final basecase, and ZK joint-mask dimensions) on NEAR `wasm32` compared to native `x86_64`.
5. **Host Precompile Equivalence:**
   - NEAR `env::keccak256_array` vs pure-Rust `sha3::Keccak256`: **5 / 5** boundary test vectors (`0, 3, 32, 136, 200` bytes across Keccak-1600 rate boundaries) verified bit-exact inside live `verifier.sandbox`. Used for all WHIR Merkle leaf/node hashes, WHIR PoW hashes, `vk_hash`, `linear_form_hash`, `payout_commitment`, `proof_hash`, and `WithdrawalStatement` commitments/nullifiers.
   - NEAR `env::sha256_array` vs pure-Rust `sha2::Sha256`: **3 / 3** test vectors (`0, 3, 80` bytes including a real Bitcoin header) verified bit-exact inside live `vault.sandbox`. Used for Bitcoin header `double_sha256`, txid/wtxid, and SPV Merkle branches.
   - **Explicit non-host hashes preserved verbatim in pure Rust:** `DomainSeparator::protocol` (`Sha3_512`, NIST `0x06` padding), `DomainSeparator::session` (`Sha3_256`), and `spongefish::DefaultHash` (`TurboShake128` 12-round sponge, `0x1f` padding) are **not** equivalent to `env::keccak256` and remain exact pure Rust.

---

## 3. WASM Binary Size, Linear Memory & Storage Footprint

| Artifact / Account | WASM Binary Size | Code / Data Sections | WASM Linear Memory (Initial) | Storage Before Deploy | Storage After Deploy | Final Storage Usage | SHA-256 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `near_whir_verifier.wasm` (`verifier.sandbox`) | `479,691 B` (`468.45 KiB`) | `423,667 B` / `52,343 B` | `17 pages` (`1,088 KiB`) | `182 B` | `479,873 B` | `924,772 B` (22 policies + 4 receipts) | `18c5c8bd65b186afeabd4ebf12f88ac857ad189f030ae667db76b11918f63039` |
| `near_tl_usdc_vault.wasm` (`vault.sandbox`) | `383,732 B` (`374.74 KiB`) | `336,550 B` / `43,423 B` | `17 pages` (`1,088 KiB`) | `182 B` | `383,914 B` | `394,394 B` (12 BTC headers + 3 receipts) | `25ca3481d4903d0081691fa807fa51181a866e1e065f8e89414e143d3b421f22` |

Both contracts are compiled with NEAR MVP WASM flags (`-reference-types,-bulk-memory,-multivalue,-nontrapping-fptoint,-sign-ext,-extended-const`), `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `overflow-checks = true`, and `strip = true`.

---

## 4. SAD-04 Parity Matrix (`N = 4096`, Standard & ZeroKnowledge)

Full machine-readable receipt: [near_whir_01_parity_receipt.json](../receipts/near_whir_01_parity_receipt.json).

All `5 / 5` adversarial policy registration controls (`weakened_security_80bit`, `weakened_regime_capacity`, `wrong_hash_blake3`, `tampered_vk_hash`, `mismatched_linear_form_hash`) were rejected on-chain before verification.

### 4.1 SAD-04 Standard (`N = 4096`, `Covector`, `42,374 B` base proof)

| Case ID | Category | Upstream CLI | Extracted Rust | NEAR Stateless | NEAR Stateful | Parity | Native (ms) | Stateless Receipt (TGas) | Stateful Receipt (TGas) | % of 300 TGas | Sandbox Wall (ms) |
| --- | --- | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: | ---: |
| `sad04_standard_4096_valid_nonce1` | valid | ACCEPT | ACCEPT | ACCEPT | ACCEPT | YES | 0.78 | 50.975 | **52.410** | 17.47% | 256.0 |
| `sad04_standard_4096_valid_nonce2_same_root` | valid | ACCEPT | ACCEPT | ACCEPT | ACCEPT | YES | 1.07 | 51.018 | **52.461** | 17.49% | 251.0 |
| `sad04_standard_4096_replayed_nonce1` | replayed | ACCEPT | ACCEPT | ACCEPT | **REJECT** | YES | 0.77 | 50.975 | **2.986** | 1.00% | 239.9 |
| `sad04_standard_4096_corrupt_narg_bitflip` | corrupted | REJECT | REJECT | REJECT | REJECT | YES | 0.65 | 33.808 | 34.956 | 11.65% | 245.3 |
| `sad04_standard_4096_corrupt_hints_bitflip` | corrupted | REJECT | REJECT | REJECT | REJECT | YES | 0.62 | 32.578 | 33.727 | 11.24% | 247.1 |
| `sad04_standard_4096_corrupt_truncated` | corrupted | REJECT | REJECT | REJECT | REJECT | YES | 0.33 | 7.298 | 8.446 | 2.82% | 245.6 |
| `sad04_standard_4096_corrupt_trailing_byte` | corrupted | REJECT | REJECT | REJECT | REJECT | YES | 0.34 | 7.294 | 8.443 | 2.81% | 249.3 |
| `sad04_standard_4096_wrong_statement_claimed_eval` | wrong_stmt | REJECT | REJECT | REJECT | REJECT | YES | 0.41 | 7.282 | 2.986 | 1.00% | 244.1 |
| `sad04_standard_4096_wrong_statement_nonzero_ext_limb` | wrong_stmt | REJECT | REJECT | REJECT | REJECT | YES | 0.34 | 7.295 | 2.986 | 1.00% | 244.0 |
| `sad04_standard_4096_wrong_statement_payout_commitment` | wrong_stmt | REJECT | REJECT | REJECT | REJECT | YES | 0.44 | 15.500 | 2.985 | 0.99% | 245.2 |
| `sad04_standard_4096_wrong_statement_nonce` | wrong_stmt | REJECT | REJECT | REJECT | REJECT | YES | 0.41 | 15.532 | 2.986 | 1.00% | 242.7 |
| `sad04_standard_4096_wrong_statement_chain_id` | wrong_stmt | REJECT | REJECT | REJECT | REJECT | YES | 0.44 | 15.532 | 2.986 | 1.00% | 240.1 |
| `sad04_standard_4096_wrong_commitment_root` | wrong_stmt | REJECT | REJECT | REJECT | REJECT | YES | 0.32 | 7.401 | 8.557 | 2.85% | 250.0 |
| `sad04_standard_4096_wrong_linear_form_hash` | wrong_stmt | REJECT | REJECT | REJECT | REJECT | YES | 0.37 | 13.720 | 3.207 | 1.07% | 246.4 |

### 4.2 SAD-04 ZeroKnowledge (`N = 4096`, `Covector`, `96,630 B` base proof)

| Case ID | Category | Upstream CLI | Extracted Rust | NEAR Stateless | NEAR Stateful | Parity | Native (ms) | Stateless Receipt (TGas) | Stateful Receipt (TGas) | % of 300 TGas | Sandbox Wall (ms) |
| --- | --- | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: | ---: |
| `sad04_zk_4096_valid_nonce1` | valid | ACCEPT | ACCEPT | ACCEPT | ACCEPT | YES | 2.21 | 243.385 | **246.189** | 82.06% | 246.8 |
| `sad04_zk_4096_valid_nonce2_same_root` | valid | ACCEPT | ACCEPT | ACCEPT | ACCEPT | YES | 2.13 | 244.209 | **247.043** | 82.35% | 252.0 |
| `sad04_zk_4096_replayed_nonce1` | replayed | ACCEPT | ACCEPT | ACCEPT | **REJECT** | YES | 2.24 | 243.385 | **4.721** | 1.57% | 200.8 |
| `sad04_zk_4096_corrupt_narg_bitflip` | corrupted | REJECT | REJECT | REJECT | REJECT | YES | 1.20 | 66.851 | 69.371 | 23.12% | 249.6 |
| `sad04_zk_4096_corrupt_hints_bitflip` | corrupted | REJECT | REJECT | REJECT | REJECT | YES | 0.99 | 66.488 | 69.008 | 23.00% | 247.8 |
| `sad04_zk_4096_corrupt_truncated` | corrupted | REJECT | REJECT | REJECT | REJECT | YES | 0.41 | 9.765 | 12.285 | 4.09% | 248.7 |
| `sad04_zk_4096_corrupt_trailing_byte` | corrupted | REJECT | REJECT | REJECT | REJECT | YES | 0.55 | 9.762 | 12.282 | 4.09% | 246.6 |
| `sad04_zk_4096_wrong_statement_claimed_eval` | wrong_stmt | REJECT | REJECT | REJECT | REJECT | YES | 0.41 | 9.749 | 4.720 | 1.57% | 247.1 |
| `sad04_zk_4096_wrong_statement_nonzero_ext_limb` | wrong_stmt | REJECT | REJECT | REJECT | REJECT | YES | 0.47 | 9.763 | 4.721 | 1.57% | 246.7 |
| `sad04_zk_4096_wrong_statement_payout_commitment` | wrong_stmt | REJECT | REJECT | REJECT | REJECT | YES | 0.92 | 46.190 | 4.720 | 1.57% | 239.6 |
| `sad04_zk_4096_wrong_statement_nonce` | wrong_stmt | REJECT | REJECT | REJECT | REJECT | YES | 0.92 | 46.033 | 4.721 | 1.57% | 236.8 |
| `sad04_zk_4096_wrong_statement_chain_id` | wrong_stmt | REJECT | REJECT | REJECT | REJECT | YES | 0.78 | 38.203 | 4.721 | 1.57% | 238.6 |
| `sad04_zk_4096_wrong_commitment_root` | wrong_stmt | REJECT | REJECT | REJECT | REJECT | YES | 0.58 | 9.908 | 12.432 | 4.14% | 250.6 |
| `sad04_zk_4096_wrong_linear_form_hash` | wrong_stmt | REJECT | REJECT | REJECT | REJECT | YES | 0.46 | 16.187 | 4.941 | 1.65% | 241.7 |

*(Note: on stateful calls reusing `nonce1`'s already-consumed proof bytes with mutated public inputs, `consumed_proofs` rejects early in `2.99–4.72 TGas`; the stateless column exercises the full unguarded cryptographic rejection path, rejecting Fiat-Shamir transcript mismatches in `15.5 TGas` Standard / `38.2–46.2 TGas` ZK.)*

---

## 5. Gas Scaling Curves (Zero Security Weakening)

Full machine-readable dataset: [near_whir_01_gas_scaling_curves.json](../receipts/near_whir_01_gas_scaling_curves.json).

| Mode | Linear Form | Witness `N` | Proof (B) | Compact LF (B) | Register Policy (TGas) | Verify Receipt (TGas) | % of 300 TGas Cap | Native Prove (ms) | Native Verify (ms) | Sandbox Wall (ms) | Single-Call Status |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Standard | Covector | 1,024 | 23,510 | 8,197 | 5.335 | **29.579** | 9.86% | 69.3 | 0.39 | 244.0 | PASS |
| Standard | Covector | 2,048 | 28,038 | 16,389 | 7.837 | **40.239** | 13.41% | 118.1 | 0.56 | 236.1 | PASS |
| Standard | Covector | 4,096 | 41,958 | 32,773 | 14.819 | **50.701** | 16.90% | 417.0 | 0.76 | 236.7 | PASS |
| Standard | Covector | 8,192 | 46,326 | 65,541 | 23.048 | **72.658** | 24.22% | 214.4 | 1.19 | 248.2 | PASS |
| Standard | Covector | 16,384 | 50,118 | 131,077 | 43.053 | **113.161** | 37.72% | 368.7 | 2.18 | 244.4 | PASS |
| Standard | Multilinear | 1,024 | 23,446 | 245 | 6.248 | **25.016** | 8.34% | 94.8 | 0.36 | 217.8 | PASS |
| Standard | Multilinear | 2,048 | 28,102 | 269 | 9.647 | **31.218** | 10.41% | 134.5 | 0.47 | 243.9 | PASS |
| Standard | Multilinear | 4,096 | 42,278 | 293 | 16.644 | **32.694** | 10.90% | 192.4 | 0.70 | 236.9 | PASS |
| Standard | Multilinear | 8,192 | 46,742 | 317 | 30.227 | **36.552** | 12.18% | 293.4 | 1.02 | 239.6 | PASS |
| Standard | Multilinear | 16,384 | 50,214 | 341 | 57.386 | **40.217** | 13.41% | 405.6 | 1.61 | 236.9 | PASS |
| Standard | Multilinear | 32,768 | 55,318 | 365 | 111.701 | **45.855** | 15.28% | 377.0 | 3.08 | 234.0 | PASS |
| Standard | Multilinear | 65,536 | 68,590 | 389 | 220.538 | **50.260** | 16.75% | 438.8 | 5.10 | 231.0 | PASS |
| Standard | Multilinear | 131,072 | 72,478 | 413 | >300 (300.892 burnt) | — | — | 716.9 | 10.19 | — | O(N) `linear_form_hash` reg cap |
| ZeroKnowledge | Covector | 1,024 | 74,478 | 8,197 | 5.581 | **182.019** | 60.67% | 81.4 | 1.57 | 263.6 | PASS |
| ZeroKnowledge | Covector | 2,048 | 89,990 | 16,389 | 8.554 | **215.838** | 71.95% | 112.4 | 1.84 | 238.4 | PASS |
| ZeroKnowledge | Covector | 4,096 | 97,302 | 32,773 | 13.556 | **243.866** | 81.29% | 132.7 | 2.16 | 242.0 | PASS |
| ZeroKnowledge | Covector | 8,192 | 106,374 | 65,541 | 23.558 | **295.988** | 98.66% | 165.4 | 3.13 | 247.9 | PASS (4.0 TGas headroom) |
| ZeroKnowledge | Multilinear | 1,024 | 74,318 | 245 | 6.490 | **176.095** | 58.70% | 78.5 | 1.53 | 209.7 | PASS |
| ZeroKnowledge | Multilinear | 2,048 | 88,550 | 269 | 10.362 | **199.462** | 66.49% | 102.9 | 1.73 | 244.2 | PASS |
| ZeroKnowledge | Multilinear | 4,096 | 96,342 | 293 | 17.153 | **211.814** | 70.60% | 125.7 | 1.94 | 238.9 | PASS |
| ZeroKnowledge | Multilinear | 8,192 | 106,054 | 317 | 30.732 | **232.391** | 77.46% | 172.9 | 2.47 | 240.7 | PASS |

### Key Scaling Takeaways

1. **True logarithmic (`O(log N)`) verification for succinct `Multilinear` forms:** Increasing `N` by **64x** (`1,024 -> 65,536`) increases Standard Multilinear verification gas by only **2.0x** (`25.016 -> 50.260 TGas`, ~4.2 TGas per doubling).
2. **Dense `Covector` scales linearly (`O(N)`):** Evaluating a dense `Covector` on-chain adds ~5 TGas per 1,024 weights; `Standard Covector` remains well under cap even at `N = 16,384` (`113.161 TGas`), while `ZK Covector` reaches `295.988 TGas` (`98.66%` cap) at `N = 8,192`.
3. **Observed 300 TGas boundary on `N = 131,072` Multilinear is Slot 0x01 policy registration, not WHIR verification:** `Slot01Policy` defines `linear_form_hash` over the dense `N`-element vector (`3.15 MiB` at `N = 131,072`), causing one-time `register_policy` to exceed 300 TGas while verification itself would take ~55 TGas. Switching succinct policies to hash the compact `log2(N)`-element point directly in a future v2 Slot spec removes this O(N) registration ceiling.
4. **Resumable verification path (when future larger ZK / full-consensus proofs cross 300 TGas):** Not required for any SAD-04 proof (`52.4 TGas` Standard, `246.2 TGas` ZK). When future ZK proofs exceed `N = 8,192` or wrap a full TradeLayer consensus circuit exceeding 300 TGas, a bounded resumable transcript can checkpoint the 200-byte `Keccak-p[1600]` `TurboShake128` duplex sponge state + WHIR round cursor across transactions while keeping `completed = false` / `can_authorize = false` until the final round and `check_eof()` pass.

---

## 6. Mock NEP-141 USDC Vault & Bitcoin SPV / Reorg Qualification

Full machine-readable receipt: [near_whir_01_usdc_vault_receipt.json](../receipts/near_whir_01_usdc_vault_receipt.json).

`vault.sandbox` (`near_tl_usdc_vault.wasm`) gates mock NEP-141 `mUSDC` releases on: (1) canonical Bitcoin mainchain finality (`>= 3` confirmations), (2) Bitcoin SPV Merkle inclusion of a non-64-byte raw transaction carrying `TLNEAR01 || anchor_tag32`, (3) exact `WithdrawalStatement` binding (`btc_block_hash`, `btc_height`, `btc_txid`, `tl_prev_state_root -> tl_next_state_root`, `tl_vault_id`, `tl_nonce`, `tl_vk_hash`, `recipient`, `amount`, `asset_domain`) to `Slot01PublicInputs.payout_commitment`, (4) cross-contract call to independent `verifier.sandbox::verify_proof`, and (5) unspent `global_nullifier`.

| Test | Scenario | Expected | Observed | Receipt Gas (TGas) | Outcome / State Check |
| --- | --- | --- | --- | ---: | --- |
| `V1` | Insufficient Bitcoin confirmations (`102a` has `2 < 3` confs) | REJECT | REJECT | 2.965 | `bob.sandbox` balance = `0` |
| `V2` | Valid Standard withdrawal (`101a`, 3 confs, real cross-contract WHIR) | RELEASE | RELEASE | **62.624** | `alice.sandbox` = `250,000,000` (`250 mUSDC`), NEP-141 `ft_transfer` logged |
| `V3` | Exact replay of `V2` (`global_nullifier` already spent) | REJECT | REJECT | 2.121 | `alice.sandbox` unchanged at `250,000,000` (exactly-once enforced) |
| `V4` | Exact 64-byte stripped Bitcoin tx (`Near-One` v2 Merkle defense) | REJECT | REJECT | 2.609 | Rejected before tag check (`64-byte stripped transaction forbidden`) |
| `V5` | Tampered withdrawal recipient (`carol.sandbox` instead of `bob.sandbox`) | REJECT | REJECT | 2.966 | Rejected by anchor-tag & payout-commitment binding |
| `V6` | Valid ZK withdrawal (`102a` reaches 3 confs after `104a`, real cross-contract ZK WHIR) | RELEASE | RELEASE | **260.578** | `bob.sandbox` = `125,000,000` (`125 mUSDC`) |
| `V7` | Valid BTC SPV + corrupted WHIR proof sent cross-contract to `verifier.sandbox` | REJECT_NO_RELEASE | REJECT_NO_RELEASE | 50.008 | Verifier receipt failed; callback unlocked pending nullifier, `carol.sandbox` = `0` |
| `V8` | Heavier competing BTC fork `105b..108b` orphans `105a..107a` (3 confs -> orphaned) | REJECT | REJECT | 3.189 | `is_btc_block_canonical(105a)` flipped `true -> false`; withdrawal rejected, `carol.sandbox` = `0` |
| `V9` | Post-reorg canonical withdrawal anchored in `105b` (4 confs on fork B) | RELEASE | RELEASE | **64.568** | `carol.sandbox` = `75,000,000` (`75 mUSDC`) |
| `V10` | Mock NEP-141 `ft_transfer` (`alice -> bob` `10 mUSDC`) + supply conservation | CONSERVED | CONSERVED | — | `vault=999.55B`, `alice=240M`, `bob=135M`, `carol=75M`, sum == `1,000,000 mUSDC` |
