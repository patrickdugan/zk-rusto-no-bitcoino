# RegVM-04 Native Proof-Verifier Frontier Adapter for `zk-rusto-no-bitcoino`

Protocol-neutral research profile propagating **REGVM-04**'s measured RegScript (`JeremyRubin/regscript@ed47cbc3`) post-quantum proof verification frontier into `zk-rusto-no-bitcoino`.

- **Claim Labeling Discipline (per `AGENTS.md`):**
  - Strictly distinguishes Merkle inclusion (`PATH`), Sumcheck round consistency, FRI/WHIR/Ligerito polynomial commitment opening, and full STARK/SPV chain validity.
  - A SHA-256 `PATH` Merkle receipt is an authenticated hash commitment, NOT a zero-knowledge proof.
  - Zero unsafe Rust; pure stdlib Python profile verification (`test_regvm_frontier.py`), keeping existing Rust crates and Raito/WHIR integrations completely untouched.
- **Shared RegVM Suite:** `patrickdugan/jurassic-bitcoin` (`research/regvm-suite-20261209`, `research/regvm-04`, `research/regvm-report`)

## Key Finding for Prover Backends: The 3,925× SHA-256 vs. Poseidon2 Cliff

Inside RegScript (`0xe8`), native `PATH` SHA-256 Merkle verification costs **`3.12` work units/level** (`54` work for depth 12), while software KoalaBear Poseidon2-16 costs **`57.06` work/S-box** (`>= 8,445` S-box-only / `~12,245` total work per single permutation — **`3,924.7×` higher**).

| Kernel / Profile (Measured C11 + Python) | Field | Hash | Program B | Witness B | Annex B | Tx vB | Charged Work |
|---|---|---|---:|---:|---:|---:|---:|
| M31 / KoalaBear / BabyBear `MUL` (1×) | 31-bit | — | 80 | 133 | 0 | 128 | 42 (`40.35` marginal) |
| Goldilocks `MUL` (3×22-bit limbs) | 64-bit | — | 374 | 465 | 0 | 211 | 151 |
| Native `PATH` Merkle ($d=12$) | — | SHA-256 | 58 | 515 | 0 | 224 | 54 |
| Sumcheck ($v=20$, degree 2) | M31 | SHA-256 | 306 | 1,638 | 708 | 504 | 2,209 |
| FRI Folding + Queries ($d=10, Q=32$) | M31 | SHA-256 | 303 | 11,672 | 0 | 3,013 | 4,581 |
| WHIR PCS Kernel (12-rd SC + 16 STIR Q) | M31 | SHA-256 | 610 | 6,663 | 0 | 1,761 | 3,654 |
| Ligerito PCS Kernel (16-rd SC + 24 col Q) | M31 | SHA-256 | 610 | 9,611 | 0 | 2,498 | 5,222 |
| Spartan-WHIR Poseidon2 (`1,201` perms) | KoalaBear | Poseidon2 | — | `~3.5 MB` | `~14.7 MB` | **INFEASIBLE** | `~14,706,245` (`>4M WU`!) |

**Recommendation for `zk-rusto-no-bitcoino`:** Maintain Poseidon2 profiles for BitVM3/recursive SNARK folding, and add **SHA-256 Merkle/Fiat-Shamir WHIR & Ligerito prover profiles** targeting direct single-transaction RegScript verification.

## Run Adapter Tests

```sh
python3 -m unittest discover -s research/regvm_adapter -v
```
