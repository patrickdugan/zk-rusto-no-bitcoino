# NEAR-WHIR — Native Transparent Keccak-WHIR Verifier & Bounded TradeLayer USDC State-Transition Proof on NEAR WASM

Native, transparent, post-quantum-friendly NEAR WASM verifier and mock NEP-141 USDC vault built with **zero Groth16, zero pairing-based commitments, zero trusted setup, and zero committee attesting to proof validity**.

- **`NEAR-WHIR-01` (Banked Standalone Verifier, PR #96 @ `3c6898b7`):** Extracted verifier-only Keccak-WHIR library (`worldfnd/whir @ 933192ec`, upstream issue `#253` fixed) + standalone `near_whir_verifier.wasm` qualified on real SAD-04 Standard and ZK Slot 0x01 proofs.
- **`NEAR-WHIR-02` (Current — `TL-USDC-STF-V1` State-Transition Proof):** Replaces the mock Slot 0x01 linear-form gate in `near_tl_usdc_vault.wasm` with a **transparent Spartan-over-Keccak-WHIR proof of an actual bounded TradeLayer USDC state transition** (`4,024 / 4,096` R1CS constraints): collateral conservation across available balances, locked margin, and bridge escrow; 48-bit no-wraparound range checks; minimum margin solvency; 256-bit Poseidon-Goldilocks state-root transitions; Ed25519 withdrawal authorization (`env::ed25519_verify` + in-circuit depth-2 Poseidon Merkle pubkey auth); canonical Bitcoin confirmation & `TLNEAR02` SPV inclusion; and independent pure-Rust transition replay verification.

---

## Headline Qualification Results (`near-sandbox@0.3.5`, Zero Security Weakening)

All measurements hold full transparent WHIR security parameters **unchanged** from `NEAR-WHIR-01`: `Keccak`, `Johnson` decoding, `128-bit` security, `pow_bits = 20`, `starting_rate = 4`, `folds = [4, 4]`, `RateSchedule::Stepping`, Goldilocks `Field64 -> Field64_3`, `N = 4,096`.

| Metric | NEAR-WHIR-01 Standard (Mock Slot 0x01) | **NEAR-WHIR-02 Standard (`TL-USDC-STF-V1`)** | NEAR-WHIR-01 ZK (Mock Slot 0x01) | **NEAR-WHIR-02 ZK (`TL-USDC-STF-V1`)** |
| --- | ---: | ---: | ---: | ---: |
| Proof wire size | `42,374 B` (`TLW1`) | **`43,134 B`** (`TLW2`) | `96,630 B` (`TLW1`) | **`99,406 B` / `98,478 B`** (`TLW2`) |
| Standalone verifier receipt gas (stateless) | `50.975 TGas` | **`59.451 TGas` (`19.82%` cap)** | `243.385 TGas` | **`157.468 TGas` (`52.49%` cap)** |
| Standalone verifier receipt gas (stateful + replay) | `52.410 TGas` | **`60.912 TGas` (`20.30%` cap)** | `246.189 TGas` | **`160.362 TGas` (`53.45%` cap)** |
| **End-to-end mock USDC vault + BTC SPV + Ed25519 + cross-contract verifier + state-root advance + NEP-141 transfer** | `62.624 TGas` | **`71.366 TGas` (`23.79%` cap)** | `260.578 TGas` | **`173.691 TGas` (`57.90%` cap)** |
| Native Rust median verify latency (`x86_64`) | `0.78 ms` | **`0.856–0.944 ms`** | `2.21 ms` | **`2.046–2.272 ms`** |
| Independent pure-Rust transition replay latency | n/a | **`0.164–0.209 ms`** | n/a | **`0.184 ms`** |
| Parity matrix verdict agreement (`native == NEAR WASM`) | `14 / 14` (`100%`) | **`12 / 12` (`100%`)** | `14 / 14` (`100%`) | **`12 / 12` (`100%`)** |
| Standalone `near_whir_verifier.wasm` size | `479,691 B` (`468.5 KiB`) | **`700,733 B` (`684.31 KiB`, `17` pages)** | same binary | same binary |
| `near_tl_usdc_vault.wasm` size | `383,732 B` (`374.7 KiB`) | **`369,711 B` (`361.05 KiB`, `17` pages)** | same binary | same binary |

Both Standard and ZeroKnowledge `TL-USDC-STF-V1` state-transition proofs verify **both standalone and end-to-end across the chained USDC vault + Bitcoin SPV light client strictly under NEAR's 300 TGas protocol gas cap**.

---

## Scope Boundary Disclosure

> **Important:** `NEAR-WHIR-02` proves a **bounded 3-account TradeLayer USDC state transition** (`statement_scope = "tl_usdc_state_transition_spartan_whir_v1"`, `bounded_tl_usdc_stf_verified = true`, `full_l1_bitcoin_script_consensus_verified = false`). The mock NEP-141 USDC vault is strictly **sandbox / mock only** (`mock_only = true`, `mainnet_ready = false`, CPU only, no mainnet, no real funds). In `ZeroKnowledge` mode, the WHIR polynomial commitment layer is ZK-blinded while outer Spartan sumcheck polynomials remain unblinded; see [`docs/SECURITY_ASSUMPTION_LEDGER.md`](docs/SECURITY_ASSUMPTION_LEDGER.md) for the complete assumption and mainnet-gap ledger.

---

## Layout & Independent Banking

```text
NEAR/
├── Cargo.toml                            # Verifier-only Rust workspace (forbids unsafe_code, zero prover/getrandom)
├── .cargo/config.toml                    # NEAR MVP WASM rustflags
├── crates/
│   ├── whir-verifier-core/               # Extracted verifier-only WHIR @ 933192ec (zero prover/CLI/threading/getrandom)
│   ├── tl-slot01-verifier/               # Slot 0x01 ABI, WithdrawalStatement, Bitcoin PoW/SPV light client core
│   ├── tl-usdc-circuit/                  # NEAR-WHIR-02 bounded TL-USDC-STF-V1 R1CS, Poseidon-12, independent replay, Spartan-WHIR verifier
│   ├── tl-usdc-prover/                   # Isolated off-chain Spartan-over-Keccak-WHIR prover & fixture generator (uses worldfnd/whir @ 933192ec)
│   └── near-fixture-gen/                 # NEAR-WHIR-01 deterministic fixture generator & native parity harness
├── contracts/
│   ├── whir-verifier/                    # Standalone near_whir_verifier.wasm (TL-USDC-STF-V1 + backwards-compatible Slot 0x01)
│   └── usdc-vault/                       # Mock NEP-141 mUSDC vault + BTC light client + Ed25519 auth (gated by TL-USDC-STF-V1 proofs)
├── fixtures/                             # NEAR-WHIR-01 SAD-04 & scaling-curve test vectors (3.3 MiB)
├── fixtures_v2/                          # NEAR-WHIR-02 chained TL-USDC-STF-V1 proofs, BTC fork/reorg headers & 24 parity cases (1.2 MiB)
├── sandbox/
│   ├── run_qualification.mjs             # NEAR-WHIR-01 live near-sandbox@0.3.5 qualification suite
│   └── run_near_whir_02.mjs              # NEAR-WHIR-02 live near-sandbox@0.3.5 chained STF vault, parity & reorg suite
├── receipts/                             # Deterministic sandbox receipts (NEAR-WHIR-01 & NEAR-WHIR-02)
└── docs/
    ├── NEAR_WHIR_01_REPORT.md            # NEAR-WHIR-01 qualification report
    ├── NEAR_WHIR_02_REPORT.md            # NEAR-WHIR-02 bounded STF qualification report & gas comparison
    └── SECURITY_ASSUMPTION_LEDGER.md     # Unified NEAR-WHIR-01 + NEAR-WHIR-02 security & scope-boundary ledger
```

---

## Reproducing Locally (CPU Only)

```bash
# 1. Test & lint verifier-only Rust workspace (zero unsafe, zero getrandom/rayon/clap/blake3)
cd NEAR
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo tree --target wasm32-unknown-unknown -p whir-verifier-core -p tl-slot01-verifier -p tl-usdc-circuit

# 2. (Optional) Regenerate NEAR-WHIR-02 proofs & run independent replay + 6 negative controls
cd crates/tl-usdc-prover
cargo run --release -- --out-dir ../../fixtures_v2

# 3. Build standalone NEAR WASM verifier & upgraded STF-gated USDC vault
cd ../../contracts/whir-verifier && cargo build --target wasm32-unknown-unknown --release
cd ../usdc-vault && cargo build --target wasm32-unknown-unknown --release

# 4. Run full live near-sandbox@0.3.5 NEAR-WHIR-02 qualification suite
cd ../../sandbox
npm install
node run_near_whir_02.mjs
```

---

## Reports & Receipts

- **NEAR-WHIR-02 Report:** [NEAR_WHIR_02_REPORT.md](docs/NEAR_WHIR_02_REPORT.md)
- **NEAR-WHIR-02 Transition Parity Receipt:** [near_whir_02_transition_parity_receipt.json](receipts/near_whir_02_transition_parity_receipt.json)
- **NEAR-WHIR-02 Chained USDC Vault & Reorg E2E Receipt:** [near_whir_02_usdc_vault_e2e_receipt.json](receipts/near_whir_02_usdc_vault_e2e_receipt.json)
- **Security-Assumption Ledger:** [SECURITY_ASSUMPTION_LEDGER.md](docs/SECURITY_ASSUMPTION_LEDGER.md)
- **NEAR-WHIR-01 Report & Receipts:** [NEAR_WHIR_01_REPORT.md](docs/NEAR_WHIR_01_REPORT.md), [near_whir_01_parity_receipt.json](receipts/near_whir_01_parity_receipt.json), [near_whir_01_gas_scaling_curves.json](receipts/near_whir_01_gas_scaling_curves.json), [near_whir_01_usdc_vault_receipt.json](receipts/near_whir_01_usdc_vault_receipt.json)
