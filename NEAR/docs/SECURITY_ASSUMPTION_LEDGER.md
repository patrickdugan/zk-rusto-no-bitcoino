# NEAR-WHIR-01 Security-Assumption Ledger

This ledger records every cryptographic, protocol, runtime, portability, and scope-boundary assumption underlying `NEAR-WHIR-01`. It explicitly separates what is **cryptographically verified today** from what remains out of scope until a full TradeLayer consensus validity circuit is built as a separate increment.

---

## 1. Statement-Boundary Distinction (Critical)

| Property | Currently Verified (`NEAR-WHIR-01` / Slot 0x01) | Full TradeLayer Consensus Validity Proof (Separate Future Increment) |
| --- | --- | --- |
| **Mathematical Relation** | Linear-form opening `<w, f> = y` on a committed Goldilocks witness vector `w` against pinned Keccak Merkle root `C(w)`, pinned linear form `f`, and base-field predicate `P(y)`, with `WithdrawalStatement` bound into the Fiat-Shamir transcript via `payout_commitment` | Full state-transition validity circuit proving: (a) canonical Bitcoin block inclusion of TradeLayer payload transactions, (b) TradeLayer tx decoding, signature/script authorization, and nonce ordering, (c) UTXO/account balance conservation (`prev_state_root -> next_state_root`), and (d) exact burn/lock of TradeLayer USD/USDC matching the NEAR withdrawal statement |
| **What a Forged Transition Requires** | A party holding the witness matching `pinned_commitment_root` can produce a valid Slot 0x01 proof for any `WithdrawalStatement` it signs into `payout_commitment` **unless** `pinned_commitment_root` and the relation itself constrain the TradeLayer state transition | Cryptographically impossible without breaking 128-bit WHIR/Keccak soundness or forging Bitcoin PoW |
| **Explicit On-Chain Marker** | `statement_scope = "slot01_linear_form_opening_v1_not_full_tl_consensus"`, `full_tl_consensus_verified = false` | Will introduce a new domain-separated `statement_kind` and versioned policy (`SLOT02` / `TL_CONSENSUS_V1`) |
| **Deployment Status** | CPU-only local `near-sandbox@0.3.5`, `mock_only = true`, `mainnet_ready = false`, no real funds | Separate increment; requires full TradeLayer consensus prover, circuit audit, and independent formal review |

**Summary:** `NEAR-WHIR-01` proves that **transparent, post-quantum-friendly Keccak-WHIR verification (both Standard and ZeroKnowledge, 128-bit Johnson soundness, zero trusted setup, zero Groth16, zero committee) runs natively on NEAR WASM in a single contract call under 300 TGas**, and demonstrates the exact vault/nullifier/Bitcoin-SPV gating interface that the future full TradeLayer consensus validity proof will drop into.

---

## 2. Cryptographic & Proof-System Assumptions

| ID | Assumption | Concrete Enforcement in Code | Status / Risk |
| --- | --- | --- | --- |
| `C-01` | **Transparent IOP + Keccak Random Oracle (No Trusted Setup, No Pairings)** | `whir-verifier-core` verifies Reed-Solomon proximity over Goldilocks `Field64` (`p = 2^64 - 2^32 + 1`) lifted to cubic extension `Field64_3` (`~192-bit` field size) with `Keccak-256` Merkle trees and `TurboShake128` Fiat-Shamir challenges. Zero Groth16, zero KZG, zero elliptic curves. | Audited; no trusted setup ceremony |
| `C-02` | **Johnson Decoding Soundness (128-bit, Zero Weakening)** | `decode_and_validate_whir_config` and `PolicyJson::to_policy_with_keccak` hard-reject any policy with `hash != KECCAK`, `regime != DecodingRegime::Johnson`, `bits != 128`, `folds != [4, 4]`, `schedule != RateSchedule::Stepping`, or non-canonical CBOR. | Verified on-chain via 5 adversarial policy controls |
| `C-03` | **Proof-of-Work Grinding (`pow_bits = 20`)** | Every sumcheck round, code-switch round, and basecase query enforces Keccak-256 PoW grinding against `pow.threshold` derived by `ProtocolConfig::derive`. | Exact parity with `worldfnd/whir @ 933192ec` |
| `C-04` | **Base-Field Predicate Soundness** | `Slot01Predicate::check` rejects non-zero `Field64_3` extension limbs (`c1 != 0 || c2 != 0`) and non-canonical Goldilocks integers (`>= p`) before WHIR verification. | Verified in parity matrix (`wrong_statement_nonzero_ext_limb`) |
| `C-05` | **Zero-Knowledge Blinding (ZK Mode)** | In `Mode::ZeroKnowledge`, verifier enforces joint-mask Merkle commitment, witness-mask openings, OOD mask consistency, and blinded basecase sumcheck identical to `worldfnd/whir @ 933192ec`. | Verified on real SAD-04 ZK proofs (`246.189 TGas`) |

---

## 3. Transcript, Serialization & Hash-Domain Boundaries

| ID | Primitive / Domain | Implementation | Bit-Exact Host Equivalence |
| --- | --- | --- | --- |
| `H-01` | WHIR Merkle leaves & internal nodes (`whir::hash::KECCAK`) | NEAR `env::keccak256_array` | Verified bit-exact vs `sha3::Keccak256` (5 vectors incl. 136B/200B rate boundaries) |
| `H-02` | WHIR PoW grinding | NEAR `env::keccak256_array` | Bit-exact (`Keccak-256`, `0x01` padding) |
| `H-03` | Slot 0x01 `vk_hash`, `linear_form_hash`, `payout_commitment`, `proof_hash`, `WithdrawalStatement` commitment/nullifier/anchor tag | NEAR `env::keccak256_array` | Domain-separated (`TL_SLOT01_POLICY_V1`, `TL_SLOT01_LINEAR_FORM_V1`, `TL-SLOT01-PAYOUTS-V1\0`, `TL_NEAR_WITHDRAWAL_STATEMENT_V1\0`, `TL_NEAR_GLOBAL_NULLIFIER_V1\0`, `TL_NEAR_BTC_ANCHOR_TAG_V1\0`) |
| `H-04` | `DomainSeparator::protocol` (`Sha3_512`) & `DomainSeparator::session` (`Sha3_256`) | Pure Rust `sha3` crate | **NOT** `env::keccak256` (NIST `0x06` padding) — intentionally kept in pure Rust |
| `H-05` | Fiat-Shamir duplex sponge (`spongefish::DefaultHash`) | Pure Rust `spongefish 0.9.0` (`TurboShake128`, 12-round Keccak-p[1600], `0x1f` padding) | **NOT** `env::keccak256` — intentionally kept in pure Rust |
| `H-06` | Bitcoin header `double_sha256`, txid/wtxid, SPV Merkle branch | NEAR `env::sha256_array` | Verified bit-exact vs `sha2::Sha256` (3 vectors incl. 80B Bitcoin header) |
| `H-07` | Strict EOF & Envelope Framing | `decode_proof_bytes` rejects truncated/overflowing/trailing bytes; `vs.check_eof()` rejects unconsumed `narg_string` or `hints` bytes | Verified in parity matrix (`corrupt_truncated`, `corrupt_trailing_byte`) |

---

## 4. `wasm32` Portability & Runtime Assumptions

| ID | Risk / Assumption | Mitigation & Verification |
| --- | --- | --- |
| `W-01` | **32-bit `usize` truncation in NTT subgroup order (upstream issue `#253`)** | Replaced `usize` order/divisors with `u64` in `NttDomain`; verified `order == 3 << 32` for both `Field64` and `Field64_3` and `100%` proof parity on `wasm32`. |
| `W-02` | **LLVM `wasm32` `reduce_delayed` miscompilation & `__multi3` cost** | Preserved upstream `#[cfg(target_arch = "wasm32")]` `reduce_direct`, `widening_mul_manual`, and `widening_square_manual`. |
| `W-03` | **`f64` rounding drift in `ProtocolConfig::derive` between `x86_64` and `wasm32`** | `register_policy` returns `DerivedConfigAudit`; `22 / 22` configs verified field-for-field identical between `x86_64` and live NEAR `wasm32`. Additionally, `Slot01Policy` pins canonical CBOR of `ProtocolConfig` directly inside `vk_hash`. |
| `W-04` | **Zero `unsafe`, zero OS RNG (`getrandom`), zero threading (`rayon`)** | `#![forbid(unsafe_code)]` across all crates/contracts; `cargo tree --target wasm32-unknown-unknown` verified clean of `getrandom`, `rayon`, `clap`, `blake3`, `tracing`, `parking_lot`. |
| `W-05` | **NEAR WASM MVP instruction set** | Compiled with `-reference-types,-bulk-memory,-multivalue,-nontrapping-fptoint,-sign-ext,-extended-const`; deployed cleanly to `near-sandbox@0.3.5`. |
| `W-06` | **NEAR 300 TGas Protocol Cap & Asynchronous Callback Atomicity** | Single-call verification fits well under 300 TGas (`52.4 TGas` Standard, `246.2 TGas` ZK). Vault uses `pending_nullifiers` lock before cross-contract call, unlocks in `on_whir_verified` without panicking on verifier failure (preventing stuck locks), re-checks Bitcoin finality & `spent_nullifiers` in the callback, and only transfers mUSDC after receipt validation succeeds. |

---

## 5. Bitcoin Light Client & Bridge Vault Assumptions

| ID | Assumption | Concrete Enforcement & Limitation |
| --- | --- | --- |
| `B-01` | **Trusted Genesis/Anchor Header** | `BtcLightClient` initializes from an immutable trusted Bitcoin header at `anchor_height`. Any subsequent header must satisfy PoW (`double_sha256 <= target(nBits)`), `version >= 4`, 11-block MTP (`time > median`), and link to an existing parent. |
| `B-02` | **Difficulty Retargeting (Sandbox Scope)** | Sandbox qualification uses regtest PoW (`0x203fffff`) with cumulative U256 chainwork comparison and heaviest-chain reorg eviction. Production Bitcoin mainnet deployment must additionally enforce full 2016-block difficulty retargeting (as in `Near-One/btc-light-client-contract`) and deeper confirmation thresholds (`>= 6` blocks). |
| `B-03` | **64-Byte Stripped Transaction Merkle Inner-Node Forgery Defense** | `verify_tlnear01_transaction_with` strips SegWit witness bytes and explicitly rejects `stripped.len() == 64` (matching `Near-One/btc-light-client-contract` v2 mitigation for CVE-2018-17144 / Bitcoin Merkle leaf-vs-node ambiguity). Tested live (`V4`). |
| `B-04` | **Reorg Safety** | Submitting a competing fork with strictly greater cumulative U256 chainwork replaces `mainchain_height_to_hash` / `mainchain_hash_to_height`, immediately orphaning replaced blocks. Vault checks canonical confirmation both pre-flight and inside `on_whir_verified`. Tested live (`V8` + `V9`). |
| `B-05` | **Global Nullifier Exactly-Once Release** | `global_nullifier = keccak256("TL_NEAR_GLOBAL_NULLIFIER_V1\0" || chain_id || asset_domain || vault_id || nonce || vk_hash || next_state_root || btc_txid || recipient || amount)` is domain-separated across chains and asset domains and recorded permanently in `spent_nullifiers` upon release. Tested live (`V3`). |

---

## 6. Roadmap for Separate Increment: Full TradeLayer Consensus Validity Proof

To upgrade from `slot01_linear_form_opening_v1_not_full_tl_consensus` to a production-grade trustless TradeLayer-to-NEAR bridge:

1. **Arithmetize TradeLayer Consensus Transition:** Express TradeLayer transaction parsing, Bitcoin `OP_RETURN` / witness commitment extraction, account/UTXO Merkle state transitions (`prev_state_root -> next_state_root`), conservation checks, and withdrawal burn proofs as an R1CS / AIR / Spartan-WHIR instance over Goldilocks (`Field64` / `Field64_3`).
2. **Succinct Policy Pinning (v2):** Hash succinct multilinear evaluation points directly (`O(log N)`) rather than the dense length-`N` vector, removing the `N = 131,072` one-time policy-registration gas ceiling.
3. **Optional Bounded Resumable Verifier Transcript:** If the full consensus ZK proof exceeds 300 TGas in a single call, checkpoint the 200-byte `TurboShake128` `Keccak-p[1600]` duplex sponge state + WHIR round index across bounded NEAR receipts while enforcing `can_authorize == false` until `check_eof()` completes.
4. **Full Bitcoin Difficulty Retargeting & Mainnet Light Client Integration:** Wire `vault` directly to a deployed `Near-One/btc-light-client-contract` instance on NEAR testnet/mainnet instead of the sandbox-embedded regtest client.
