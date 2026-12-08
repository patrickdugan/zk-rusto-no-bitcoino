# WHIR-BITVM-TRACE-04B: Instruction-Authenticated BitVM3 Spartan-WHIR Verifier

Target: instruction-authenticated, dispute-authenticated Spartan-WHIR execution verification for Lightninger (`116`-bit classical `JohnsonBound`, `r1_f6_4_p16`, real SatsHedgeZero `k=1` proofs, pinned VK `2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271`).

- **Repository**: `patrickdugan/zk-rusto-no-bitcoino` (`research/whir-trace04-soundness`, Draft PR #37)
- **Pinned SHZ prover/fixtures**: [`SatsHedgeZero@7d86c01`](https://github.com/patrickdugan/SatsHedgeZero/tree/7d86c01b19476ebc270119ee6139a1630f2d9048/research/whir_batch_settlement)
- **Execution envelope**: CPU-only (`CUDA_VISIBLE_DEVICES=""`), 4 threads (`RAYON_NUM_THREADS=4`, `-j 4`), hard `6 GiB` aggregate runtime RSS cap, `--locked` Cargo builds, zero `unsafe` in root crate, legacy receipts preserved immutable.

---

## Gate Summary (G0–G5)

| Gate | Status | Key Verified Evidence | Peak RSS | Receipt |
| :--- | :--- | :--- | :---: | :--- |
| **G0** | **Passed** | `trace04_soundness` 4/4 (`--locked`), `trace04_indexed_merkle_reference.py` (2,080 valid / 8,319 rejected), root `cargo test` 19/19 (zero `unsafe`) | `< 0.5 GiB` | `receipts/trace04_hosted_regression.json` |
| **G1** | **Passed** | Trace-VM V2 deterministic ISA (`CODE_DEPTH_V2=17`, `code_len=96,602`, `program_id=f1a91743...`, `code_root=2ac9369a...`); **2 independent real SHZ `k=1` proofs** (`shard0` `7,152,329` steps / `25.97s`, `shard1` `7,177,597` steps / `24.16s`, `0` native failures); **152 real steps** (76+76 distinct verifier op signatures) native == BitVM3 circuit parity; **19 adversarial regression families** rejected by BOTH native and circuits | `1.95 GiB` | `receipts/trace04b_g1_isa_and_parity.json` |
| **G2** | **Passed** | Pure safe-Rust BIP-340 Schnorr over secp256k1 (zero extra crates, `--locked` preserved); signed envelopes binding role, session, outpoint, network, batch/shard, `program_id`, VK, profile, root, interval, step, round, nonce, anchor block; honest 22-round & malicious 23-round bisection (isolated step `500000`); dual-root & midpoint equivocation; signed DA (honest/forged/timeout/bogus); chain-derived deadlines & reorg rollback | `1.70 GiB` | `receipts/trace04b_g2_auth_dispute.json` |
| **G3** | **Passed (covenant boundary documented)** | Pre-funded Taproot bond (`Tx0`) created BEFORE challenge selection, chained via real UTXO spends (`Tx0 -> Tx1 -> Tx2 -> Tx3 -> Tx4`) anchored to real V2 garbled labels on live **Bitcoin Core `/Satoshi:31.1.0/` regtest**; **10/10 vectors** & **14 negative consensus checks** passed (`370 vB` unilateral, `959 vB` 5-tx dispute, live `invalidateblock` reorg, `submitpackage` CPFP recovery). Stock Bitcoin lacks covenants (`OP_CAT`/`OP_CTV`/`OP_CSFS`); arbitrary-step routing over 7.15M steps still requires a BitVM 1-of-N presigning committee (`full_bitcoin_bisection_enforced: false`). | `1.17 GiB` (garble) / `0.06 GiB` (regtest) | `receipts/trace04b_g3_v2_garbled_anchor.json`, `receipts/trace04b_g3_regtest_graph.json` |
| **G4** | **Passed (model verified; impl refinement unclaimed)** | Lean 4.19 `WhirBitvmFormal.TraceV2Refinement`: **75 total audited theorems** (52 preserved + 23 new V2 theorems), **0 `sorry`**, **0 custom axioms** (`propext`, `Classical.choice`, `Quot.sound` only). Proves indexed Merkle uniqueness/non-aliasing, `validStepV2_unique`, impossibility of unprescribed early halt & unprescribed opcodes, sticky reject, exact terminal consumption, `<=23`-round bisection composition, dual-root equivocation & reorg fail-closed preconditions. Rust/circuit extraction explicitly unmarked (`formal_implementation_refinement: false`). | `0.46 GiB` | `receipts/trace04b_g4_formal.json` |
| **G5** | **Passed** | All 6 hardened V2 specialized circuits garbled, CnC `n=4` verified, gate-disputed, and `Delta`-recovered: worst case **`3,244,810` non-free gates = `49.51 MiB` @ 16 B/nf (`99.02 MiB` @ 32 B/nf)** — `20.7x` under `< 1 GiB` and `1,941.3x` smaller than monolithic 6.299B gates. Complete cut-and-choose (`f=1` -> `1/n`) & separate PQ audit (`pq_security_qualified: false`, `production_ready: false`). | `1.17 GiB` | `receipts/trace04b_g5_all6_v2_circuits.json`, `receipts/trace04b_g5_footprint_and_pq_audit.json` |

---

## Hardened V2 BitVM3 Specialized Circuits (`receipts/trace04b_g5_all6_v2_circuits.json`)

| V2 Circuit Kind | Input Bits | Non-Free Gates | Total Gates | One-Time CT @ 16 B/nf (128b) | One-Time CT @ 32 B/nf (256b) | `shard0` Steps | CnC `n=4` + Eval |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `poseidon2_w16_duplex` | 11,460 | 1,582,469 | 7,475,633 | 24.15 MiB | 48.29 MiB | 2,304 | 1.81 s |
| `poseidon2_w24_leaf_sponge` | 20,900 | 3,153,191 | 15,283,073 | 48.11 MiB | 96.23 MiB | 8,858 | 3.54 s |
| `quintic_arith_and_sumcheck` | 11,684 | 1,467,800 | 7,048,857 | 22.40 MiB | 44.79 MiB | 156,610 | 1.58 s |
| `whir_fold_and_domain_pow` | 11,684 | 1,229,907 | 6,181,970 | 18.77 MiB | 37.53 MiB | 71,976 | 1.55 s |
| `merkle_opening_compress` | 15,524 | 2,212,211 | 10,740,468 | 33.76 MiB | 67.51 MiB | 16,574 | 2.75 s |
| `mem_access_and_transcript` | 21,956 | **3,244,810** | 16,776,287 | **49.51 MiB** | **99.02 MiB** | 6,896,007 | 3.55 s |

- **Hardening delta vs legacy TRACE-03** (`2,345,161` nf / `35.78 MiB`): `+899,649` non-free gates (`+13.73 MiB`, `1.384x`) to enforce depth-17 code ROM authentication, depth-14 memory / depth-16 proof-tape strict index checks, canonical KoalaBear `< P`, checked ALU overflow, canonical transcript lengths `<= 8`, and sticky rejection latch.
- **Reduction vs monolithic verifiers**: `1,941.3x` smaller than monolithic `r6_f7_4_p24` (`6,298,987,177` nf / `93.86 GiB`, which OOM-killed at `6,156 MiB > 6,144 MiB` in `whir_trace03_r6_prover_benchmark.json`) and `5,764.6x` smaller than matched `r1_f6_4_p16` monolithic (`18,705,041,802` nf / `278.73 GiB`).

---

## Security & Consensus Honesty Audits

### 1. Cut-and-Choose (`f = 1` vs Statistical Soundness)
The `garbled_snark_verifier::cut_and_choose::vanilla` construction evaluates `f = 1` uniformly chosen circuit out of `n`. A cheating garbler planting 1 corrupted instance evades opening and is evaluated with exact probability **`1 / n`**:
- `n = 4`: `25.0%` (`2.0 bits`) — smoke test only (`0.193 GiB` worst-case setup)
- `n = 40`: `2.5%` (`5.32 bits`) — NOT 40-bit security (`1.934 GiB` setup); over `Q = 20` repeated disputes, survival rises to `39.7%`
- `n = 128`: `0.781%` (`7.0 bits`) — NOT 128-bit security (`6.189 GiB` setup); over `Q = 100` disputes, survival rises to `54.4%`

High-value deployments require majority-of-`k` evaluation with input-consistency proofs (e.g., `n = 128, k = 64` -> `~36.7`-bit statistical bound; `n = 256, k = 128` -> `~73.4`-bit), authenticated garbling / dual-execution, or SNARK-attested garbling + bond `>> n * value`.

### 2. Post-Quantum Audit (`pq_security_qualified: false`)
- **WHIR + Poseidon2 (`r1_f6_4_p16`)**: `116`-bit classical `JohnsonBound` (not calibrated for `>=128`-bit QROM Fiat-Shamir).
- **Garbled Circuits (AES-128 CCR + Free-XOR + Half-Gates)**: 128-bit labels drop to `~64`-bit against Grover; 256-bit labels (`99.02 MiB` worst case, still `< 1 GiB`) raise Grover search to `~128` queries, **but 256-bit labels alone do NOT prove PQ garbling** without a QROM reduction for circular/tweakable correlation robustness under related-label Free-XOR offsets.
- **SHA-256 Commitments**: `~128`-bit quantum preimage (Grover), `~85`-bit BHT / `~102–128`-bit CNS collision.
- **Bitcoin L1 Taproot / BIP-340 Schnorr & Presigning**: Strictly classical (`secp256k1` ECDLP broken by Shor's algorithm).

### 3. Stock Bitcoin Covenant Boundary (`full_bitcoin_bisection_enforced: false`)
Bitcoin Core 31.1 consensus directly enforces the pre-funded Taproot bond UTXO chain (`Tx0 -> Tx4`), `OP_SHA256` step-binding & V2 garbled label hashlocks, BIP-340 Schnorr signatures, BIP-68 CSV timeouts, replay resistance, reorgs, and `submitpackage` CPFP fee bumping (`370 vB` unilateral, `959 vB` 5-tx dispute; `~4,875 vB` if 23 rounds are forced sequentially on-chain). Because stock Bitcoin lacks covenants (`OP_CAT`/`OP_CTV`/`OP_CSFS`), dynamically routing arbitrary challenged steps out of `7.15M` possible steps still requires a BitVM 1-of-N presigning committee.

---

## Capability Flag Ledger (`receipts/TRACE04B_STATUS.json`)

| Capability Flag | Value | Basis |
| :--- | :---: | :--- |
| `native_proof_verified` | `true` | `trace04b_g1_isa_and_parity.json` (`shard0` & `shard1` verified against pinned VK) |
| `deterministic_program_bound` | `true` | `program_id = f1a91743...`, `code_root = 2ac9369a...` (proof- and PI-independent ROM) |
| `native_instruction_refinement` | `true` | Pure native V2 step semantics verified on `14.33M` real steps + 19 adversarial families |
| `circuit_instruction_refinement` | `true` | All 6 hardened V2 circuits match native on 152 real op-sig steps + reject all 19 adversarial families |
| `authenticated_dispute` | `true` | `trace04b_g2_auth_dispute.json` (BIP-340 envelopes, dual-root equivocation, DA, reorg-aware deadlines) |
| `full_bitcoin_bisection_enforced` | `false` | Stock Bitcoin lacks covenants; pre-funded chained UTXO graph verified (`G3`), arbitrary-step routing requires 1-of-N presigning |
| `garbled_transition_verified` | `true` | `trace04b_g5_all6_v2_circuits.json` (all 6 hardened V2 circuits garbled, CnC `n=4`, gate-disputed, `Delta` recovered) |
| `formal_model_verified` | `true` | `trace04b_g4_formal.json` (75 Lean 4.19 theorems, 0 `sorry`, 0 custom axioms) |
| `formal_implementation_refinement` | `false` | Rust/circuit/Script translation validation is empirical, not formally extracted from Lean |
| `pq_security_qualified` | `false` | Classical Bitcoin ECC, classical 116-bit WHIR, and AES-128 CCR Free-XOR are not PQ-qualified |
| `production_ready` | `false` | Research artifact; no mainnet broadcasts or live funds |

---

## Reproducible Verification Commands (CPU-Only, 4 Threads, `--locked`)

```bash
# Root crate (zero unsafe)
cargo test

# WHIR-BitVM locked suite
cd integrations/bitvm3-nova/whir-bitvm
export CUDA_VISIBLE_DEVICES="" RAYON_NUM_THREADS=4
cargo test --release --locked -j 4 --test trace04_soundness -- --nocapture
python3 scripts/trace04_indexed_merkle_reference.py
cargo test --release --locked -j 4 --lib bip340 -- --nocapture
cargo test --release --locked -j 4 --test trace04b_g1_isa_and_parity -- --nocapture
cargo test --release --locked -j 4 --test trace04b_g2_auth_dispute -- --nocapture
cargo test --release --locked -j 4 --test trace04b_g3_g5_garbled_v2_circuits -- --nocapture
python3 scripts/regtest_trace04b_dispute.py \
  --bitcoind bitcoind \
  --anchor-receipt receipts/trace04b_g3_v2_garbled_anchor.json \
  --out-receipt receipts/trace04b_g3_regtest_graph.json
python3 scripts/trace04b_g5_audit.py

# Lean 4.19 formal verification & axiom audit
cd formal && lake build && lake env lean AxiomAudit.lean
```
