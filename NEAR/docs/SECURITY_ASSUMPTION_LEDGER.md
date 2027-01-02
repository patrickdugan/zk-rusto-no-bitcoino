# NEAR-WHIR-01 & NEAR-WHIR-02 Security-Assumption Ledger

This ledger records every cryptographic, protocol, runtime, portability, and scope-boundary assumption across both increments:
- **`NEAR-WHIR-01` (PR #96 @ `3c6898b7`):** Banked standalone native Keccak-WHIR verifier for TradeLayer Slot 0x01 linear-form openings.
- **`NEAR-WHIR-02` (current branch `feat/near-whir-02`):** Bounded TradeLayer USDC state-transition validity proof (`TL-USDC-STF-V1`) replacing the mock linear-form gate in `near_tl_usdc_vault.wasm`.

---

## 1. Statement-Boundary Evolution (Critical)

| Property | `NEAR-WHIR-01` (Slot 0x01 Linear Form) | `NEAR-WHIR-02` (`TL-USDC-STF-V1`, Current) | Full Mainnet TradeLayer L1 Consensus Proof (Future Production Increment) |
| --- | --- | --- | --- |
| **Mathematical Relation** | Linear-form opening `<w, f> = y` on witness `w` with `WithdrawalStatement` bound in Fiat-Shamir `payout_commitment` | **Spartan-over-Keccak-WHIR proof of `4,024` R1CS constraints (`TL-USDC-STF-V1`)**: exact `Poseidon-12` `prev_state_root -> next_state_root`, exact USDC collateral conservation (`avail + margin + escrow == total_collateral`), 48-bit no-wraparound range checks, minimum margin maintenance solvency, global & per-account nonce increments, depth-2 Poseidon Merkle pubkey authentication (paired with NEAR host `env::ed25519_verify`), and in-circuit Bitcoin confirmation depth + on-chain `BtcLightClient` `TLNEAR02` SPV | Dynamic sparse Merkle tree over arbitrary account/UTXO counts, full Bitcoin L1 script & TradeLayer `OP_RETURN`/witness payload parsing inside the circuit, outer Spartan sumcheck blinding in ZK mode, and full mainnet 2016-block Bitcoin retargeting light client |
| **What a Forged Withdrawal Requires** | Witness matching `pinned_commitment_root` (no state-transition enforcement) | **Cryptographically infeasible without breaking 128-bit WHIR/Keccak/Poseidon soundness, forging Ed25519, or forging Bitcoin PoW** within the bounded 3-account `TL-USDC-STF-V1` ledger model | Cryptographically infeasible across unbounded mainnet TradeLayer & Bitcoin L1 state |
| **Explicit On-Chain Marker** | `statement_scope = "slot01_linear_form_opening_v1_not_full_tl_consensus"` | `statement_scope = "tl_usdc_state_transition_spartan_whir_v1"`, `bounded_tl_usdc_stf_verified = true`, `full_l1_bitcoin_script_consensus_verified = false` | Versioned mainnet `TL_CONSENSUS_V2` |
| **Deployment Status** | Sandbox only (`mock_only = true`, `mainnet_ready = false`) | **Sandbox only (`mock_only = true`, `mainnet_ready = false`, CPU only, no real funds)** | Independent external audit + mainnet deployment |

---

## 2. Cryptographic & Proof-System Assumptions

| ID | Assumption | Concrete Enforcement in Code | Status / Risk & Disclosure |
| --- | --- | --- | --- |
| `C-01` | **Transparent IOP + Keccak Random Oracle (No Trusted Setup, No Pairings, No Committee)** | `whir-verifier-core` verifies Reed-Solomon proximity over Goldilocks `Field64` (`p = 2^64 - 2^32 + 1`) lifted to cubic extension `Field64_3` (`~192-bit` field size) with `Keccak-256` Merkle trees and `TurboShake128` Fiat-Shamir challenges. Zero Groth16, zero KZG, zero pairings. | Unchanged from `NEAR-WHIR-01` |
| `C-02` | **Unchanged 128-Bit Johnson WHIR Parameters (Zero Weakening)** | Both `Slot01` and `TL-USDC-STF-V1` (`derive_pinned_whir_config`) hard-pin `hash = KECCAK`, `regime = DecodingRegime::Johnson`, `bits = 128`, `pow_bits = 20`, `starting_rate = 4`, `folds = [4, 4]`, `RateSchedule::Stepping`, `size = 4,096`. | Verified on-chain via `get_tl_usdc_circuit_info()` (`wasm32 == x86_64`) |
| `C-03` | **Proof-of-Work Grinding (`pow_bits = 20`)** | Every WHIR sumcheck, code-switch, and basecase query round enforces Keccak-256 PoW grinding against `ProtocolConfig::derive` thresholds. | Exact parity with `worldfnd/whir @ 933192ec` |
| `C-04` | **Spartan-over-WHIR R1CS Soundness (`TL-USDC-STF-V1`)** | Phase 1 (12-round deg-3 outer zerocheck over `Field64_3`) + Phase 2 (12-round deg-2 inner linear sumcheck over `Field64_3`) + Phase 3 (single WHIR MLE opening of `w_priv` at `r_y`), all bound into one `spongefish` `TurboShake128` transcript keyed by `(TLW2_SESSION_TAG, circuit_digest)` and canonical statement bytes. Soundness error of the two sumchecks over `|Field64_3| ≈ 2^192` is `< (3*12 + 2*12) / 2^192 < 2^-186`, negligible vs 128-bit WHIR soundness. | Verified across 24 parity cases + 6 in-circuit/replay negative controls |
| `C-05` | **Zero-Knowledge Boundary Disclosure (`NEAR-WHIR-02` ZK Mode)** | In `Mode::ZeroKnowledge`, the **WHIR polynomial commitment layer is fully ZK-blinded** (joint-mask commitment, witness masks, OOD mask consistency, blinded basecase sumcheck identical to `worldfnd/whir @ 933192ec`), verified on-chain at `160.362 TGas` standalone / `173.691 TGas` vault E2E. **Explicit limitation:** the outer Phase 1 & Phase 2 Spartan sumcheck univariate polynomials (`g_j`, `h_j`) and intermediate `(v_a, v_b, v_c, v_w)` evaluations are **not yet ZK-blinded** (transparent Spartan sumcheck). Achieving full end-to-end witness zero-knowledge requires adding low-degree random blinding polynomials to Phase 1 & Phase 2 (Libra/Hyrax-style sumcheck blinding) in a subsequent increment. | Explicitly disclosed; no security overclaim |
| `C-06` | **Poseidon-Goldilocks (`t = 12`) Algebraic Collision Resistance** | State roots and depth-2 owner-pubkey Merkle tree use Goldilocks Poseidon with `width = 12`, `rate = 8`, `capacity = 4` (`256-bit` capacity → `128-bit` collision resistance), `alpha = 7` (`gcd(7, p-1) = 1`), `R_F = 8`, `R_P = 22`, nothing-up-my-sleeve `SHA3-256` round constants, and provably-MDS `12 × 12` Cauchy matrix (`M[i][j] = 1 / ((i+1) + (j+13))`). Precomputed constants are verified bit-for-bit against `PoseidonParams::build()` in unit tests. | Standard 128-bit algebraic hash assumptions |
| `C-07` | **48-Bit Range Bounds (Zero Goldilocks Wraparound)** | All post-transition balances, locked margins, escrow, `prev_avail[from] - transfer_amount`, `withdraw_amount - 1`, and `next_margin - min_margin_req` are explicitly bit-decomposed to `48` bits (`2^48 - 1 ≪ 2^64 - 2^32 + 1`), making field underflow/wraparound impossible. Upper cap per ledger is `\$281.47M` USDC (`6` decimals); widening to `64` bits is straightforward in a larger R1CS tier. | Verified via overdraft & margin-breach negative controls |
| `C-08` | **Ed25519 Withdrawal Authorization Split** | Rather than verifying Ed25519 inside R1CS (~200k constraints), `TL-USDC-STF-V1` proves `sender_ed25519_pubkey` membership at `withdraw_sender_idx` inside `prev_state_root` via a depth-2 Poseidon Merkle tree and binds `sender_pk`, `sender_prev_acct_nonce`, `withdraw_amount`, `recipient`, and `asset_domain` as public inputs; NEAR's native protocol precompile `env::ed25519_verify` verifies the 64-byte signature directly on-chain (`~0.06 TGas`). **Limitation:** internal transfers & margin locks inside the batch rely on operator/prover sequencing; per-tx internal transfer signatures are out of scope for `TL-USDC-STF-V1`. | Verified live on NEAR (`V3` rejection + host parity test) |

---

## 3. Transcript, Serialization & Hash-Domain Boundaries

| ID | Primitive / Domain | Implementation | Bit-Exact Host Equivalence |
| --- | --- | --- | --- |
| `H-01` | WHIR Merkle leaves & internal nodes (`whir::hash::KECCAK`) | NEAR `env::keccak256_array` | Verified bit-exact vs `sha3::Keccak256` (5 vectors incl. 136B/200B rate boundaries) |
| `H-02` | WHIR PoW grinding | NEAR `env::keccak256_array` | Bit-exact (`Keccak-256`, `0x01` padding) |
| `H-03` | `TL-USDC-STF-V1` circuit digest, canonical statement bytes, `withdraw_auth_msg`, `TLNEAR02` `btc_anchor_tag`, `global_nullifier`, `proof_hash` | NEAR `env::keccak256_array` | Domain-separated (`TL_USDC_STF_V1_R1CS_DIGEST\0`, `TL_NEAR_WHIR02_STATEMENT_V1\0`, `TL_NEAR_WHIR02_WITHDRAW_AUTH_V1\0`, `TL_NEAR_WHIR02_BTC_ANCHOR_V1\0`, `TL_NEAR_WHIR02_GLOBAL_NULLIFIER_V1\0`) |
| `H-04` | `DomainSeparator::protocol` (`Sha3_512`) & `DomainSeparator::session` (`Sha3_256`) | Pure Rust `sha3` crate | **NOT** `env::keccak256` (NIST `0x06` padding) — intentionally pure Rust |
| `H-05` | Fiat-Shamir duplex sponge (`spongefish::DefaultHash`) | Pure Rust `spongefish 0.9.0` (`TurboShake128`, `0x1f` padding) | **NOT** `env::keccak256` — intentionally pure Rust |
| `H-06` | Bitcoin header `double_sha256`, txid/wtxid, SPV Merkle branch | NEAR `env::sha256_array` | Verified bit-exact vs `sha2::Sha256` |
| `H-07` | Ed25519 withdrawal authorization signature | NEAR `env::ed25519_verify` | Verified live vs `ed25519-dalek::verify_strict` on valid & forged signatures |
| `H-08` | Strict EOF & `TLW2` Envelope Framing | `decode_tlw2_proof` rejects truncated/overflowing/trailing bytes; `vs.check_eof()` rejects unconsumed `narg_string` or `hints` bytes | Verified in 24-case parity matrix (`corrupt_truncated`, `corrupt_trailing_byte`) |

---

## 4. `wasm32` Portability & Runtime Assumptions

| ID | Risk / Assumption | Mitigation & Verification |
| --- | --- | --- |
| `W-01` | **32-bit `usize` truncation in NTT subgroup order (upstream issue `#253`)** | Replaced `usize` order/divisors with `u64` in `NttDomain`; verified `order == 3 << 32` and `100%` proof parity on `wasm32`. |
| `W-02` | **LLVM `wasm32` `reduce_delayed` miscompilation & `__multi3` cost** | Preserved upstream `#[cfg(target_arch = "wasm32")]` `reduce_direct`, `widening_mul_manual`, and `widening_square_manual`. |
| `W-03` | **`f64` rounding drift in `ProtocolConfig::derive` between `x86_64` and `wasm32`** | `get_tl_usdc_circuit_info()` and `VerifiedTlUsdcTransitionReceipt` expose `DerivedConfigAudit`; verified exact match on `wasm32` vs `x86_64`. |
| `W-04` | **Zero `unsafe`, zero OS RNG (`getrandom`), zero threading (`rayon`)** | `#![forbid(unsafe_code)]` across all crates/contracts; `cargo tree --target wasm32-unknown-unknown` verified clean of `getrandom`, `rayon`, `clap`, `blake3`, `tracing`, `parking_lot`. |
| `W-05` | **Targeted `opt-level = 3` on pure math crates** | `whir-verifier/Cargo.toml` compiles `ark-ff`, `whir-verifier-core`, and `tl-usdc-circuit` at `opt-level = 3` while keeping `opt-level = "z"` for SDK/serde glue (`684.31 KiB` WASM, `16.7%` of NEAR's 4 MiB limit). Lossless optimization with zero semantic or security change. |
| `W-06` | **Cross-Contract Callback Atomicity & Serialized State Transitions** | `near_tl_usdc_vault.wasm` enforces `pending_transition` lock + `pending_nullifiers` lock before cross-contract `verify_transition_proof`, clears both unconditionally in `on_transition_verified`, pins `EXPECTED_TL_USDC_CIRCUIT_DIGEST_HEX` on verifier receipts, re-verifies `current_tl_state_root`, `tl_state_nonce`, `spent_nullifiers`, and `lc.is_canonical_confirmed` at callback execution time, and atomically advances `current_tl_state_root` + transfers `mUSDC` only if all checks pass. |

---

## 5. Bitcoin Light Client & Bridge Vault Assumptions

| ID | Assumption | Concrete Enforcement & Limitation |
| --- | --- | --- |
| `B-01` | **Trusted Genesis/Anchor Header** | `BtcLightClient` initializes from an immutable trusted Bitcoin header at `anchor_height`. Subsequent headers must satisfy PoW (`double_sha256 <= target(nBits)`), `version >= 4`, 11-block MTP, and link to an existing parent. |
| `B-02` | **Difficulty Retargeting (Sandbox Scope)** | Sandbox qualification uses regtest PoW (`0x203fffff`) with cumulative U256 chainwork comparison and heaviest-chain reorg eviction. Production Bitcoin mainnet deployment must additionally enforce full 2016-block difficulty retargeting (e.g., wiring to `Near-One/btc-light-client-contract`) and deeper confirmations (`>= 6`). |
| `B-03` | **64-Byte Stripped Transaction Merkle Inner-Node Forgery Defense** | `verify_tlnear02_btc_inclusion_with` strips SegWit witness bytes and explicitly rejects `stripped.len() == 64` (CVE-2018-17144 / `Near-One` v2 mitigation). Tested live (`V4`). |
| `B-04` | **Reorg Safety & Post-Reorg Recovery** | Heavier competing fork B (`105b..108b`) evicts branch A (`105a..107a`) from `mainchain_height_to_hash`. Orphaned transition `T3` is rejected (`V9`) without mutating `current_tl_state_root`, allowing canonical recovery `T4` on `105b` (`V10`). |
| `B-05` | **Global Nullifier + State-Root Exactly-Once Release** | `global_nullifier` is domain-separated across `chain_id`, `asset_domain`, `property_id`, `next_nonce`, `withdraw_sender_idx`, `sender_prev_acct_nonce`, `sender_pk`, `next_state_root`, `btc_txid`, `recipient`, and `withdraw_amount`, and enforced alongside strict `current_tl_state_root` / `tl_state_nonce` advancement (`V6`). |

---

## 6. Remaining Path to Production Mainnet

1. **Dynamic Account/UTXO State Tree:** Replace the bounded 3-account state vector with a depth-20/32 sparse Poseidon Merkle tree (updating touched accounts per batch) while scaling R1CS rows (`N = 16,384..65,536` fits cleanly in Standard mode well under 300 TGas).
2. **Outer Spartan Sumcheck Blinding (Full End-to-End ZK):** Add univariate random masking polynomials to Phase 1 and Phase 2 sumchecks so `Mode::ZeroKnowledge` hides witness evaluations across all three phases, not just the WHIR commitment layer.
3. **Full TradeLayer Bitcoin Payload Parsing & Signatures Inside Circuit:** Arithmetize TradeLayer transaction parsing from confirmed Bitcoin block payloads and per-transfer user signatures (e.g., Schnorr/EdDSA over Goldilocks or recursive batching).
4. **Mainnet Bitcoin Light Client Integration:** Wire `near_tl_usdc_vault` directly to a production `Near-One/btc-light-client-contract` deployment with full 2016-block difficulty retargeting and independent third-party security audit.
