# RAMZK-04 Experimental ZetaProofs Integration & Linkage Cost Ledger

Date: 2026-12-11.

## 1. Bounded Arithmetic Payment Subrelation

The experimental ZetaProofs arm reuses RAMZK-02's frozen native libsodium Ristretto255 commitment and Sigma-protocol backend (`research/ramzk02/ramzk02/sigma.py`, `private_matrix.py`, `cost_plan.py`) on an honest bounded-arithmetic invoice allocation subrelation anchored directly to the confirmed Bitcoin Core `31.1` regtest payment (`amount_sat = 10,000`):

- **`n = 2` (`16`-bit signed inputs):** Private unit-rate matrix `A = [[250, 100], [50, 75]]` and quantity matrix `B = [[32, 8], [20, 4]]`, proving `A * B = C` with `C[0][0] = 250*32 + 100*20 = 10,000 == amount_sat`.
- **`n = 4` (`16`-bit signed inputs):** Private `4 × 4` invoice/allocation matrices whose first dot product equals `100*30 + 200*20 + 150*16 + 50*12 = 10,000 == amount_sat`.

All three modes (`direct`, `field` large-field Freivalds, and `crt` eleven-prime CRT) share identical Pedersen input commitments (`input_commitment_digest`) for each dimension and are verified against negative tampered-amount controls (`10,000 -> 10,001` satoshis rejected across all three modes).

## 2. Intra-ZetaProofs Commitment & Residue Linkage Cost

- **Shared input commitments & signed range proofs:** Every mode commits to `2 n^2` private entries in Ristretto255 and proves `16`-bit signed bounds via `32 n^2` bit-OR proofs (`128` at `n = 2`, `512` at `n = 4`).
- **Large-field Freivalds (`field`):** Derives `Com(B r)` homomorphically in Ristretto255 (`0` extra auxiliary bit-OR proofs, conditional error `1/L`).
- **Eleven-prime CRT (`crt`):** Must commit to hidden canonical residues `v_j ∈ [0, p_s)` and bounded quotients `q^B_j, q^A_i` for each of the `11` primes (`65,521` down to `65,407`) so arithmetic cannot wrap modulo `L`. This adds **`+1,496` auxiliary bit-OR proofs at `n = 2`** and **`+3,080` auxiliary bit-OR proofs at `n = 4`**, multiplying prover message bytes by **`~12.6×` (`n = 2`)** and **`~7.13×` (`n = 4`)** over large-field Freivalds.

## 3. Cross-Backend Linkage Cost (`WHIR <-> ZetaProofs`)

Bridging the WHIR payment inclusion proof (KoalaBear `P = 2^31 - 2^24 + 1` + Poseidon2) to ZetaProofs (Ristretto255 Pedersen commitments, order `L ≈ 2^252`) has two sharply distinct cost regimes:

1. **Executed in RAMZK-04 — Public Boundary Scalar Anchor (`amount_sat = 10,000`):**
   - `amount_sat` is public in BOTH verifiers (`u64_le(whir_public_inputs[71..79]) == C[0][0] == 10,000`), and the ZetaProofs session metadata binds `whir_vk_sha256` and `whir_public_inputs_sha256`.
   - **Additional bridge cost:** `0` R1CS constraints and `0` extra Ristretto255 group operations.
   - **Privacy & security scope:** `amount_sat` is public while private invoice factors `A, B` remain honest-verifier zero-knowledge hidden; overall combined security of the hybrid pair drops to classical discrete-log + interactive HVZK (no Fiat-Shamir or post-quantum claim on the ZetaProofs arm).

2. **Analyzed (Not Executed) — Hidden Cross-Field Commitment Bridge:**
   - Hiding `amount_sat` across BOTH backends requires proving that the `64` Boolean amount wires in KoalaBear R1CS open the exact same integer as `Com(amount_sat; r) = amount_sat * G + r * H` in Ristretto255.
   - Emulating `64 + 252 = 316` twisted-Edwards scalar-multiplication steps over `F_{2^255-19}` in 16-bit limbs inside KoalaBear R1CS costs roughly **`~884,800` R1CS constraints** (`~1.46×` the entire `604,530`-constraint Bitcoin payment inclusion circuit!).
   - Decomposing `amount_sat` into `11` CRT residues does not bypass this bridge because linking hidden R1CS residues to hidden Ristretto255 Pedersen commitments still requires cross-field commitment proofs.
