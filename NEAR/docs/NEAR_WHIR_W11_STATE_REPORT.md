# NEAR-WHIR-W11 — Bounded Executable TradeLayer State-Transition Proof over Unchanged `whir-verifier-core`

## Summary

Extends `NEAR/` (pinned on PR `#96` @ `3c6898b73a398c19ef5556041b1fc6ec2badf957`) with a bounded executable TradeLayer state-transition proof system (`TLSTATE_W11_K2_A4_P2_V1`) while keeping `NEAR/crates/whir-verifier-core`, `NEAR/crates/tl-slot01-verifier`, and `NEAR/contracts/whir-verifier` **100% unchanged** (0-byte diff against `3c6898b7`).

### New Components in `NEAR/`
- **`NEAR/crates/tl-state-whir/`** (verifier-only, `#![forbid(unsafe_code)]`, zero `getrandom`/`rayon`/`clap`/`blake3`/`tracing` on `wasm32`):
  - Exact Goldilocks Poseidon2 (`t = 8, R_F = 8, R_P = 22, d = 7`) over both `Field64` and `Field64_3`.
  - Bounded `A = 4` account, `K = 2` ordered transaction (`NoOp`, `DepositMint`, `Transfer`, `ExitBurn`) state machine binding symmetric prior/next roots, conservation, 60-bit non-underflow range checks, `tx_order_root`, `nullifier_root_in -> nullifier_root_out`, and `exit_acc_in -> exit_acc_out` to 576-byte `TLSTMT02` `statement_hash` and `TLEXIT01` exit authorization.
  - `T = 256` rows x `C = 32` columns (`N = 8,192`) AIR (68 gates, max degree 8) + HyperPlonk Gate Zerocheck (`m = 8, D = 9`) + Cyclic Shift Sumcheck (`m = 8, D = 2`) + batched 2-point `MultilinearExtension` opening via **unchanged `whir-verifier-core`**.
- **`NEAR/crates/tl-state-prover/`** (native prover + adversarial forged-witness prover CLI over `worldfnd/whir @ 933192ec`, `blake3 = 1.8.3`):
  - Proves valid transitions in both `Standard` and `ZeroKnowledge` modes (`128-bit Keccak-WHIR Johnson`, `pow_bits = 20`, `starting_rate = 4`, `folds = [4, 4]`, `RateSchedule::Stepping`).
  - Generates 11 deliberately invalid forged-witness attacks (`balance_underflow`, `unbacked_mint`, `forged_prev_root`, `forged_next_root`, `reordered_tx_order_root`, `forged_exit_amount`, `forged_exit_dest`, `forged_exit_id`, `forged_nullifier_root`, `non_canonical_noop`, `lied_whir_eval`) verified to fail both natively (`22/22`) and on live NEAR WASM (`22/22`).
- **`NEAR/contracts/tl-state-verifier/`** (`near_tl_state_verifier.wasm`, `458,785 B`, SHA-256 `620e2433b0412677c5536f89ede9a37a072e45d287a9e1bd427014dc3406b259`, `#![forbid(unsafe_code)]`, NEAR host `env::keccak256_array` precompile):
  - Enforces hardened 128-bit circuit policy on `register_circuit_vk` (rejecting `pow_bits < 20`, non-Johnson, non-Keccak, non-canonical CBOR).
  - Stateful replay protection (`consumed_proofs`) on `verify_state_transition`.

### Live `neard 2.14.0` Gas & Headroom Measurements

| Mode / Step | Proof Size | Standalone / Verifier Gas | Total E2E Cross-Contract Receipt Gas | Remaining Headroom (< 300 TGas) |
| --- | ---: | ---: | ---: | ---: |
| **Standard** (Epoch 1–3) | `49.9–50.8 KiB` | `42.529–43.440 TGas` | **`54.040–54.350 TGas`** (`18.01%`) | **`245.650–245.960 TGas`** |
| **ZeroKnowledge** (Epoch 1–3) | `112.3–112.9 KiB` | `243.412–244.458 TGas` | **`258.746–259.040 TGas`** (`86.35%`) | **`40.960–41.254 TGas`** (`-0.714 TGas` vs W10 ZK on Epoch 2) |

### Honest Epistemic Boundary
`bounded_tl_state_transition_verified = true`, `full_tl_consensus_verified = false`, `economic_authorized = false`, `production_ready = false`, `mainnet_ready = false`.
See raw receipt: `NEAR/receipts/near_whir_w11_state_e2e_receipt.json`.
