# NEAR-WHIR-01 — Native Transparent Keccak-WHIR Verifier for TradeLayer on NEAR WASM

Native, transparent, post-quantum-friendly NEAR WASM verifier for the TradeLayer Slot 0x01 Keccak-WHIR proof format (`tl-whir-slot01`), built with **zero Groth16, zero pairing-based commitments, zero trusted setup, and zero committee attesting to proof validity**.

## Headline Qualification Results (`near-sandbox@0.3.5`, Zero Security Weakening)

All measurements hold full pinned parameters constant: `Keccak`, `Johnson` decoding, `128-bit` security, `pow_bits = 20`, `starting_rate = 4`, `folds = [4, 4]`, `RateSchedule::Stepping`, Goldilocks `Field64 -> Field64_3`.

| Metric | SAD-04 Standard (`N = 4096`) | SAD-04 ZeroKnowledge (`N = 4096`) |
| --- | ---: | ---: |
| Proof wire size (`TLW1` envelope) | `42,374 B` (`41.4 KiB`) | `96,630 B` (`94.4 KiB`) |
| Single-call verifier receipt gas (stateless) | `50.975 TGas` (`16.99%` of 300 TGas cap) | `243.385 TGas` (`81.13%` of 300 TGas cap) |
| Single-call verifier receipt gas (stateful + replay guard) | **`52.410 TGas` (`17.47%` cap)** | **`246.189 TGas` (`82.06%` cap)** |
| End-to-end mock NEP-141 USDC vault + BTC SPV + cross-contract WHIR release | `62.624 TGas` | `260.578 TGas` |
| Native Rust median verify latency (`x86_64`) | `0.78 ms` | `2.21 ms` |
| `near-sandbox@0.3.5` tx wall latency | `256.0 ms` | `246.8 ms` |
| Standalone `near_whir_verifier.wasm` size | `479,691 B` (`468.45 KiB`), `17` WASM pages (`1,088 KiB` initial linear mem) | same binary |
| Parity matrix verdict agreement (upstream CLI vs extracted Rust vs NEAR WASM) | `14 / 14` (`100%`) | `14 / 14` (`100%`) |

Both real SAD-04 Standard and ZeroKnowledge proofs verify in a **single NEAR contract call strictly under the actual 300 TGas protocol gas cap** without weakening proof security.

## Statement Boundary Disclosure

> **Important:** The verified WHIR relation in `NEAR-WHIR-01` is the pinned **Slot 0x01 linear-form opening** (`<w, f> = y` for a pinned Keccak commitment root `C(w)`, pinned linear form `f`, and base-field evaluation predicate `P(y)`), with the canonical `WithdrawalStatement` cryptographically bound into the WHIR Fiat-Shamir transcript via `Slot01PublicInputs.payout_commitment`.
>
> It is **NOT** yet a full TradeLayer consensus validity proof (verifying TradeLayer transaction parsing, UTXO/account state transitions, and conservation invariants inside an arithmetic circuit). Constructing the full TradeLayer consensus validity relation is explicitly scoped as a separate follow-on increment. The mock NEP-141 USDC vault (`near_tl_usdc_vault.wasm`) is strictly **sandbox / mock only** (`mock_only = true`, `mainnet_ready = false`, CPU only, no mainnet, no real funds).

## Layout & Independent Banking

The standalone verifier is banked independently of the mock bridge vault:

```text
NEAR/
├── Cargo.toml                            # Verifier-only Rust workspace (forbids unsafe_code)
├── .cargo/config.toml                    # NEAR MVP WASM rustflags
├── crates/
│   ├── whir-verifier-core/               # Extracted verifier-only WHIR @ 933192ec (zero prover/CLI/threading/getrandom)
│   ├── tl-slot01-verifier/               # Slot 0x01 ABI, WithdrawalStatement, Bitcoin PoW/SPV light client core
│   └── near-fixture-gen/                 # Deterministic fixture generator & native parity harness
├── contracts/
│   ├── whir-verifier/                    # Standalone near_whir_verifier.wasm (independent of vault/BTC)
│   └── usdc-vault/                       # Mock NEP-141 mUSDC vault + embedded BTC light client (calls whir-verifier)
├── fixtures/                             # Deterministic SAD-04, scaling-curve, and vault/reorg test vectors (3.3 MiB)
├── sandbox/                              # Real near-sandbox@0.3.5 + near-api-js@7.5.3 qualification harness
├── receipts/                             # Deterministic sandbox receipts (parity, gas scaling, vault/reorg)
└── docs/
    ├── NEAR_WHIR_01_REPORT.md            # Full qualification report, parity table, gas curves, memory/latency
    └── SECURITY_ASSUMPTION_LEDGER.md     # Cryptographic, transcript, wasm32, NEAR, Bitcoin & scope-boundary ledger
```

## Pinned Provenance

- **Slot 0x01 Spec & Prover:** `QproofVM SAD-04 @ 57277c397c2ad71971cdeac9e190f804ff9812f3` (`research/qpvm-sad-04/tl-whir-slot01`)
- **WHIR Core:** `worldfnd/whir @ 933192ec2f24bff41a6fd7712e367e98137c324a` (with `wasm32` portability fixes addressing upstream issue `#253`)
- **NEAR Sandbox Stack:** `near-sandbox@0.3.5`, `near-api-js@7.5.3`, `near-sdk@=5.17.2`
- **Bitcoin Light Client Model:** `Near-One/btc-light-client-contract` (PoW target, 11-block MTP, cumulative U256 chainwork, heaviest-chain reorg eviction, 64-byte stripped-tx Merkle inner-node forgery defense)

## Reproducing Locally (CPU Only)

```bash
# 1. Test & lint extracted verifier-only libraries (zero unsafe, zero getrandom/rayon/clap/blake3)
cd NEAR
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo tree --target wasm32-unknown-unknown -p whir-verifier-core -p tl-slot01-verifier

# 2. Build standalone NEAR WASM verifier contract (independent of bridge vault)
cd contracts/whir-verifier
cargo build --target wasm32-unknown-unknown --release

# 3. Build mock NEP-141 USDC vault + Bitcoin SPV light client contract
cd ../usdc-vault
cargo build --target wasm32-unknown-unknown --release

# 4. Run full live near-sandbox@0.3.5 qualification suite
cd ../../sandbox
npm install
node run_qualification.mjs
```

## Reports & Receipts

- Qualification Report: [NEAR_WHIR_01_REPORT.md](docs/NEAR_WHIR_01_REPORT.md)
- Security-Assumption Ledger: [SECURITY_ASSUMPTION_LEDGER.md](docs/SECURITY_ASSUMPTION_LEDGER.md)
- Parity Receipt: [near_whir_01_parity_receipt.json](receipts/near_whir_01_parity_receipt.json)
- Gas Scaling Curves: [near_whir_01_gas_scaling_curves.json](receipts/near_whir_01_gas_scaling_curves.json)
- Mock USDC Vault & Reorg Receipt: [near_whir_01_usdc_vault_receipt.json](receipts/near_whir_01_usdc_vault_receipt.json)
