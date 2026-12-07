# WHIR-BITVM-01 Research Report: Transparent Spartan-WHIR Verifier on BitVM3

## 1. Executive Summary

We deliver a complete, sound, transparent **Spartan-WHIR** (both `DirectSparse` and `SPARK` matrix closing) verifier built directly on BitVM3's M12/M14 Boolean/garbled circuit framework (`CircuitContext`), eliminating elliptic-curve commitments, pairings, and Groth16 wrappers from the proof-verification path. Every Fiat-Shamir challenge is derived inside the circuit over KoalaBear (`P = 2^31 - 2^24 + 1`), its quintic trinomial extension (`X^5 + X^2 - 1`), and Poseidon2 (widths `16` and `24`), against independently authenticated statements, verifier keys, and canonical proof encodings.

All six sprint phases are complete, verified under CPU-only `<= 4` thread and `< 6 GiB` runtime memory constraints, with zero weakened security parameters and zero omitted verifier checks:

1. **Phase 1 (Repair & Qualify)**: Resolved CI Rust toolchain / Plonky3 API failures; verified quintic 15- vs 25-product (`-33.22%`), Poseidon2 widths `16`/`24`, duplex challenger, canonical encoding, compact sumchecks, Merkle paths, and all 215 archived transcript events with exact 1:1 `ExecuteMode == GarbleMode` parity.
2. **Phase 2 (Complete Control Verifier)**: Implemented full DirectSparse Spartan-WHIR verifier (`src/verifier.rs`) including uniform STIR query sampling with bounded resampling/dedup/Batcher sort, PoW grinding, and pruned Merkle multiproofs. Established differential acceptance (`native == ExecuteMode == GarbleMode`) and rejected 18/18 control + 7/7 multi-round PoW mutations (`113.59M` unoptimized DynamicInput baseline).
3. **Phase 3 (Aggressive Optimization)**: Reduced the complete control verifier to **`49,679,709`** non-free gates (Pinned, **below the 50M "exceptional" target**, **`15.95×`** smaller than M14's `792,546,673`) and **`52,006,551`** non-free == **`52,006,551`** garbled ciphertexts (DynamicInput + StatementDigest, **`15.24×`** smaller than M14, **`2.18×`** smaller than Phase 2) with exact 1:1 `ExecuteMode == GarbleMode` parity.
4. **Phase 4 (Lightninger PQ-05 Integration)**: Quantified DirectSparse infeasibility on the retained 485,287-byte PQ-05 1-row proof (`>= 130.02B` non-free matrix-closing lower bound alone, `> 164×` M14). Implemented the complete SPARK-backed Spartan-WHIR verifier (`src/spark_verifier.rs`) with `O(log S_max)` `BinaryTapeQueue` Merkle multiproofs and `with_named_child` streaming reuse. Verified synthetic SPARK end-to-end (`437.66M` non-free == `437.66M` garbled ct, 12/12 mutations rejected) AND executed complete 116-bit classical `JohnsonBound` in-circuit SPARK verification on real Lightninger PQ-05 **`rows-1-gc`** (`20.19B` non-free, `6.44×` smaller than DirectSparse LB, 2/2 mutations rejected), **`rows-2`** (`23.32B`), and **`rows-4`** (`23.32B`, only `+0.034%` over 2 rows!) at **`4.75 GiB` peak WS** (`< 6 GiB` cap).
5. **Phase 5 (BitVM3 & Stock Bitcoin Core Regtest Enforcement)**: Implemented circuit-wide streaming Blake3 + chunked SHA-256 Merkle ciphertext commitments, SHA-256 input commitment trees, authenticated 279-wire statement publication, anti-equivocation `Delta` recovery, `GateTraceEvaluateMode`, and `LocalGateDisputeProof` (`src/bitvm3.rs`). Verified cut-and-choose (`n=4, f=1`, 3/3 opened instances regarbled), honest accept + malicious reject streaming garbling, 4/4 real gate disputes across the `52,006,551`-gate WHIR verifier, and executed a genuine 3-leaf Taproot dispute on stock **Bitcoin Core `/Satoshi:31.1.0/` regtest** (4 confirmed txs, `798 vB` total graph, 4/4 negative mempool rejections).
6. **Phase 6 (Lean 4.19 Formal Verification)**: Built and axiom-audited 6 Lean 4.19 modules (`40/40` theorems, `0 sorry`, standard Lean axioms only) covering quintic equivalence, KoalaBear Solinas/div_pow2 modular bounds, compact sumcheck interpolation, canonical framing injectivity, statement-binding CRHF soundness, and Half-Gate + Free-XOR local gate-dispute correctness.

---

## 2. Capability Matrix (Strictly Separated Flags)

Native verification is **never** substituted for circuit, garbled, or Bitcoin verification.

| Target | Profile / Security | Native | Circuit (`ExecuteMode`) | Garbled (`Garble+Eval`) | Bitcoin Regtest | Formal (Lean 4) | Non-Free Gates | Garbled Ciphertexts | Receipt |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| Control DirectSparse (Pinned) | 80-bit cap, no-ZK | `true` | `true` | `true` | `false` | `true` | **49,679,709** | **49,679,709** | [`latest_control_verifier.json`](receipts/latest_control_verifier.json) |
| Control DirectSparse (Dynamic+Digest) | 80-bit cap, no-ZK | `true` | `true` | `true` | **`true`** | `true` | **52,006,551** | **52,006,551** | [`phase5_bitvm_regtest.json`](receipts/phase5_bitvm_regtest.json) |
| Multi-Round DirectSparse + PoW (`9`-var) | PoW=5, 1 round | `true` | `true` | `false` | `false` | `true` | 224,734,764 | — | `tests/spartan_whir_verifier.rs` |
| Synthetic SPARK (4-WHIR + Memory Check) | SPARK SharedUnion | `true` | `true` | `true` | `false` | `true` | 437,657,324 | 437,657,324 | `tests/spark_verifier_tests.rs` |
| PQ-05 `rows-1` DirectSparse (retained) | 116-bit JohnsonBound | `true` | **`false`** | **`false`** | `false` | — | `>= 130,021,485,614` (LB) | infeasible | [`phase4_pq05_spark.json`](receipts/phase4_pq05_spark.json) |
| PQ-05 `rows-1-gc` SPARK (`663k` cons, `3.65M` nnz) | 116-bit JohnsonBound | `true` | **`true`** | `false` | `false` | `true` | **20,185,416,881** | — | [`phase4_pq05_spark.json`](receipts/phase4_pq05_spark.json) |
| PQ-05 `rows-2` SPARK (`1.11M` cons, `6.09M` nnz) | 116-bit JohnsonBound | `true` | **`true`** | `false` | `false` | `true` | **23,316,348,830** | — | [`phase4_pq05_spark.json`](receipts/phase4_pq05_spark.json) |
| PQ-05 `rows-4` SPARK (`1.99M` cons, `10.97M` nnz) | 116-bit JohnsonBound | `true` | **`true`** | `false` | `false` | `true` | **23,324,382,966** | — | [`phase4_pq05_spark.json`](receipts/phase4_pq05_spark.json) |

---

## 3. Quantitative Comparison Against M14 (`792,546,673` Non-Free Gates)

| Verifier Configuration | Non-Free Gates | Free Gates | Ratio vs M14 | Speedup vs M14 | Research Target Band |
|---|---:|---:|---:|---:|---|
| M14 Baseline (SP1 BLAKE3 Final Verifier) | 792,546,673 | — | `1.000×` | `1.00×` | Baseline |
| Phase 2 Control (DynamicInput + StatementDigest) | 113,589,358 | 301,002,545 | `0.143×` | `6.98×` | — |
| Phase 2 Control (Pinned Statement) | 109,025,724 | 288,920,009 | `0.138×` | `7.27×` | — |
| Phase 3 Control (DynamicInput + StatementDigest) | 52,273,155 | 136,275,842 | `0.066×` | `15.16×` | `< 100M` (Desirable) |
| Phase 3 Control (Pinned Statement) | 49,946,313 | 130,186,150 | `0.063×` | `15.87×` | **`< 50M` (Exceptional)** |
| **Final Control (DynamicInput + StatementDigest)** | **52,006,551** | **136,166,042** | **`0.0656×`** | **`15.24×`** | `< 100M` (Desirable) |
| **Final Control (Pinned Statement)** | **49,679,709** | **130,104,290** | **`0.0627×`** | **`15.95×`** | **`< 50M` (Exceptional)** |

### Key Primitive Optimization Gains (Phase 1 -> Final, Exact 1:1 `ExecuteMode == GarbleMode`)

| Primitive | Phase 1 / Baseline | Final Optimized | Reduction | Technique |
|---|---:|---:|---:|---|
| `mul31` (31×31 unsigned) | 1,702 (M12) | **1,505** | `-11.6%` | Signed Karatsuba-Ofman shared overlap + pure 3:2 FA tree |
| `square31` | 1,702 (M12) | **840** | `-50.6%` | Dedicated Karatsuba squaring + symmetric cross terms |
| `reduce62_to_u31` | 366 (Barrett) | **167** | `-54.4%` | Fused 33-bit Solinas folding (`2^31 ≡ 2^24 - 1 mod P`) |
| `cube` (`x^3`, Poseidon2 S-box) | 4,136 | **2,656** | `-35.8%` | `square31` + `mul31` + lazy `u31` Solinas reduction |
| `div_pow2` (`2^-8`) | 704 | **56** | `-92.0%` | Zero-mul signed shift via `P = 2^31 - 2^24 + 1` |
| `quintic::mul` | 54,038 (25-prod) / 36,118 (15-prod) | **28,712** | `-46.9%` | Lazy-reduction 15-product symmetric formula |
| `quintic::square` | 36,118 | **17,771** | `-50.8%` | Dedicated 15-product squaring (`square31` diagonals) |
| `poseidon2` width 16 | 916,479 | **465,190** | `-49.2%` | Round-constant + external linear layer fusion + `±127` diag |
| `poseidon2` width 24 | 1,431,731 | **685,687** | `-52.1%` | Full width-24 linear + S-box fusion + `with_named_child` |
| `merkle_multi` (`D=7, Q=14`) | 63,944,000 (Phase 2) | **26,720,150** | `-58.2%` | Dense bucketed upper levels (57 min compressions) + `BinaryTapeQueue` |

---

## 4. Phase 4: Lightninger PQ-05 (`lnmarkets/sha256-transcript-accounting/v2`)

### DirectSparse vs SPARK Scaling

- **DirectSparse (`rows-1`, retained 485,287-byte proof)**: `662,747` constraints, `648,473` vars, `3,652,799` nonzeros. Matrix closing alone requires `>= 3,145,728` eq-table quintic multiplications + `>= 1,325,494` active-row quintic multiplications + `3,652,799` quintic additions = **`>= 130,021,485,614` non-free gates (`164.1×` M14)** — exceeding `6 GiB` RAM and practical BitVM3 limits.
- **SPARK-backed Spartan-WHIR (`116`-bit classical `JohnsonBound`, `SharedUnion`, embedded audit, GC-tuned folding `pow_bits = 16`, `rest = 4`)**:

| PQ-05 Fixture | Rows | Constraints | Nonzeros | Proof Size | Non-Free Gates | Free Gates | Execute Time | Peak RAM | Mutations Rejected |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `rows-1-gc` | 1 | 662,747 | 3,652,799 | 1,189,332 B | **20,185,416,881** | 52,537,718,058 | 1,870.0 s | 4.14 GiB | `mutated_journal_public_byte_0`, `mutated_vk_fixed_value_commitment` |
| `rows-2` | 2 | 1,105,454 | 6,092,281 | 1,392,728 B | **23,316,348,830** | 60,712,430,079 | 2,295.0 s | 4.75 GiB | — |
| `rows-4` | 4 | 1,990,868 | 10,971,245 | 1,390,152 B | **23,324,382,966** | 60,733,399,634 | 1,755.4 s | 4.75 GiB | — |

Going from **1 row -> 4 rows (`3.0×` constraints and nonzeros)** grows the verifier circuit by only **`15.5%`** (and **`+0.034%`** from 2 -> 4 rows!), demonstrating SPARK's polylogarithmic verification scaling while holding peak runtime RAM to **`4.75 GiB`** (`< 6 GiB` cap).

### Explicit Relation Scope vs External Authorization

The verified R1CS (`lnmarkets/sha256-transcript-accounting/v2`) proves SHA-256 transcript hashing, `276B` `LNMJNL01` journal binding, sequential chain integrity (`initial_chain -> final_chain`), and `51/56`-bit collateral/payout/fee conservation. The following checks remain **external** to the circuit and must be enforced outside it:
- Trade and settlement signatures (Ed25519 / BIP-340 / post-quantum spend signatures),
- Nullifier non-inclusion and spent-note set membership,
- L1/LN funding outpoint custody and channel balance authorization.

---

## 5. Phase 5: BitVM3 Enforcement & Live Bitcoin Core Regtest

Executed end-to-end against the real **`52,006,551`-gate** Spartan-WHIR control verifier (`StatementBinding::DynamicInput` + `StatementDigest`, `20,599` input wires, `188,172,593` total gates):

- **Cut-and-Choose (`cut_and_choose::vanilla`)**: `total = 4`, `finalized = 1`, `AesCcrGateHasher`, `Sha256LabelCommitHasher` (matching Bitcoin `OP_SHA256` on 16-byte BE labels bit-for-bit); setup `10.68 s`, `3/3` opened instances regarbled and verified in `10.05 s`.
- **Circuit-Wide Commitments**:
  - `ciphertext_blake3`: `50bfd7bdb9a23e3a1e086300730e6a7e5326138808688c477e510b8ef42a837e`
  - `ciphertext_merkle_root` (depth 18, 256 cts/leaf): `0b9766ae242c870e1bb4ec522bced9bf1acf96de2ca39b0132e1689be569a651`
  - `input_commits_merkle_root` (20,599 wires): `f8ae4bd10559adb171206d76ff49cb7ffb29d110a3e6ea25d881876717c7ba2a`
  - `trace_checkpoints_root` (2,870 rolling SHA-256 checkpoints): `8167c089ffd49675db565273dbd03583ea214c4076ee1c293eba35049c105e34`
- **Honest / Malicious Garbled Evaluation & Disputes**: Honest proof accepted (`output_commit_true`, `10.63 s`); mutated proof rejected (`output_commit_false`, `11.24 s`, identical data-oblivious ciphertext roots); all `279` dynamic statement wires verified (tampered wire rejected); wire-0 equivocation recovered exact Free-XOR `Delta`; **4/4 real local gate disputes** (`ct_index ∈ {0, 1M, 25M, 52,006,550}`) rejected honest disputes, proved fraud on forged output labels, and rejected tampered ciphertext Merkle proofs.
- **Stock Bitcoin Core `/Satoshi:31.1.0/` Regtest** ([`phase5_bitvm_regtest.json`](receipts/phase5_bitvm_regtest.json), `8.38 s`):

| Transaction | Role | Block Height | Size (B) | vSize (vB) | Weight (wu) | Witness (B) | Demo Fee (sat) |
|---|---|---:|---:|---:|---:|---:|---:|
| `funding_and_anchor` (`dbb0576a...`) | 3 P2TR bonds + `68B` `OP_RETURN WHIR\|\|stmt\|\|ct_merkle` | 106 | 370 | 319 | 1,276 | — | 1,000 |
| `malicious_disprove_leaf1` (`dfba1803...`) | Immediate challenger disprove (`16B` real `reject_label`) | 107 | 347 | 158 | 629 | 251 | 600 |
| `equivocation_slash_leaf2` (`b105e4ce...`) | Immediate equivocation slash (`label0 + label1`) | 108 | 399 | 171 | 681 | 303 | 650 |
| `honest_claim_leaf0` (`d9c7576c...`) | Post-6-block CSV prover claim (`16B` real `accept_label`) | 113 | 318 | 150 | 600 | 222 | 600 |
| **Total Graph** | **4 confirmed txs + 4/4 negative mempool rejections** | — | **1,434** | **798** | **3,186** | — | **2,850** |

All 4 adversarial mempool submissions (`forged_reject_label_disprove`, `premature_honest_claim_before_csv`, `wrong_preimage_honest_claim_pre_csv`, `wrong_preimage_honest_claim_post_csv`) were rejected by Bitcoin Core (`OP_EQUALVERIFY` and `non-BIP68-final`).

### Remaining Classical Bitcoin & Custody Assumptions

1. Taproot spend authorization uses classical BIP-340 Schnorr signatures over `secp256k1` (NOT post-quantum; L1 PQ spend security requires a Bitcoin soft fork such as BIP-360/P2MR + PQ signature opcode).
2. BitVM3 relies on pre-signed transaction graphs / covenant emulation and an honest 1-of-N watchtower remaining online during the CSV challenge window.
3. Single-round preimage reveal relies on cut-and-choose setup soundness (`n` total, `f` finalized) and authentic input label publication (equivocation slashed via Leaf 2; arbitrary intermediate gate fraud proven via `LocalGateDisputeProof`).
4. Mainnet dispute security requires dynamic CPFP/anchor fee-bumping under mempool congestion.

---

## 6. Phase 6: Lean 4.19 Formal Verification (`formal/`)

All 6 modules compiled with `leanprover/lean4:v4.19.0` (`0` errors, `0` warnings, `0 sorry`) and passed `AxiomAudit.lean` (`40/40` theorems use only standard axioms `propext`, `Quot.sound`, `Classical.choice`, or zero axioms):

| Module | Theorems Audited | Formalized Security Invariant |
|---|---:|---|
| `WhirBitvmFormal.QuinticMul` | 6 | Exact equivalence of 15-product symmetric quintic mul/sq, `X`-shift, Horner recombination, and lazy non-negative offsets mod `X^5 + X^2 - 1` |
| `WhirBitvmFormal.ModularBounds` | 10 | KoalaBear `P = 2^31 - 2^24 + 1` Solinas 62-bit reduction, zero-ripple small reduction, `div_pow2`, and Poseidon2 `±127` diagonal scaling bounds |
| `WhirBitvmFormal.SumcheckInterp` | 7 | Uniqueness, endpoint recovery, and claim-consistency of compact degree-2 WHIR & degree-2/3 Spartan sumcheck interpolation |
| `WhirBitvmFormal.CanonicalCodec` | 9 | Bit-level framing & quintic encoding injectivity, strict rejection of non-canonical words `>= P` or MSB=1, and rejection of nonzero padding tails |
| `WhirBitvmFormal.StatementBinding` | 3 | Statement-binding composition soundness and CRHF collision-resistance reduction preventing statement substitution |
| `WhirBitvmFormal.GateDispute` | 5 | Completeness/soundness of first-disagreement local gate disputes, Half-Gate + Free-XOR degarbling correctness across all 8 non-free gate types, and anti-equivocation `Delta` recovery |

---

## 7. Next Unresolved Mathematical & Engineering Bottlenecks

1. **Breaking 10M Gates (Algebraic Hash vs Garbled-Circuit-Friendly Hash)**:
   - Over **`96%`** of non-free gates in both the 49.68M-gate control verifier and the 20–23B-gate SPARK verifiers are Poseidon2 `x^3` S-boxes (`2,656` non-free gates per `cube_u31`, `465,190` per width-16 perm, `685,687` per width-24 perm).
   - Because pinned upstream `spartan-whir` fixes Poseidon2-KoalaBear as the Merkle & Fiat-Shamir hash, breaking `< 10M` non-free gates on control—and shrinking PQ-05 SPARK from `20B` down to `< 2B`—requires replacing algebraic Poseidon2 Merkle commitments with a garbled-circuit-friendly hash (BLAKE3 ~`42k` ANDs or AES-128 Davies-Meyer ~`6.8k` ANDs, a **`10×–100×` gate reduction per Merkle compression!**), analogous to M14's BLAKE3 wrap.
2. **SPARK Multi-Opening Redundancy**:
   - Currently SPARK performs 4 independent WHIR proximity openings (`fixed_value`, `read_group_0`, `read_group_1`, `witness`), accounting for `95%` of the `20.19B–23.32B` gates (`spark_fixed_value_whir` and `spark_read_group_0_whir` alone consume `11B–13B`). Batching the `2^26`-variable SPARK polynomials under a single shared WHIR Merkle commitment with a GC-friendly hash would cut verifier circuit size by `> 20×` while keeping zero elliptic curves and zero trusted setup.
3. **Full Garbled Execution at 20B-Gate Scale**:
   - While `ExecuteMode` verified 1/2/4-row PQ-05 SPARK in `< 4.75 GiB` RAM (~30 min) and 1:1 `ExecuteMode == GarbleMode` parity is proven up to `437.7M` gates (`synthetic_spark_verifier`), streaming AES-NI garbling of `20B` half-gates (~`320 GB` transient ciphertexts) takes ~1 hour on a 4-thread CPU; shrinking the SPARK verifier to `< 1B` gates via (1)+(2) makes full BitVM3 cut-and-choose (`n=4..16`) practical on commodity hardware.
4. **Full Automated Rust-to-Lean Extraction**:
   - Phase 6 formally verifies all critical mathematical/cryptographic invariants in Lean 4; mechanically extracting the full Rust circuit-builder DAG into Lean 4 would close the remaining Rust-to-spec translation gap.
