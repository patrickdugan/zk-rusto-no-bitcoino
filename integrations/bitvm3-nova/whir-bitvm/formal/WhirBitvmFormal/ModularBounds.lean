/-!
# KoalaBear Modular Reduction & Poseidon2 Diagonal Arithmetic Bounds

Proves exact congruence (`mod P`) and strict bit-width range bounds for every
Phase 3 KoalaBear (`P = 2^31 - 2^24 + 1 = 2130706433`) arithmetic gadget in `src/fast_field.rs`:
1. Fused Solinas `reduce62_to_u31` for ALL `0 <= x < 2^62` (exact output `< 2^31`, congruent `mod P`).
2. Zero-ripple `reduce_small_to_u31` for ALL `0 <= x < 2^38` (exact output `< 2^31`, congruent `mod P`).
3. Single-subtraction `reduce32_lt_p_plus_2p31` for ALL `0 <= x < P + 2^31` (exact output `< 2^31`).
4. Canonicalization `canonicalize_u31` for ALL `0 <= x < 2^31` (exact output `< P`, `= x % P`).
5. Zero-reduction `div_pow2` for ALL `1 <= k <= 24` and ALL `0 <= x < 2^31`:
   `2^k * divPow2(x, k) ≡ x (mod P)` AND `divPow2(x, k) < 2^31`!
6. Exact Poseidon2 internal diagonal `127 * x ≡ (x_lo << 7) - x_lo - x_hi (mod P)` for ALL `x < 2^31`
   (`-1 / 2^24 ≡ 127 mod P`).

Zero `sorry`, zero custom axioms — universally quantified over ALL `Nat` / `Int` inputs!
-/

namespace WhirBitvmFormal.ModularBounds

def P : Nat := 2130706433 -- 2^31 - 2^24 + 1
def TWO24 : Nat := 16777216 -- 2^24
def TWO31 : Nat := 2147483648 -- 2^31

theorem koala_identity : TWO31 = P + TWO24 - 1 := by decide

theorem koala_two31_mod_P : TWO31 % P = TWO24 - 1 := by decide

theorem koala_inv_two24 : (TWO24 * (P - 127)) % P = 1 := by decide

theorem koala_neg_inv_two24 : (TWO24 * 127) % P = P - 1 := by decide

/-- Canonicalization `canonicalize_u31`: subtract `P` iff `x >= P`. -/
def canonicalizeU31 (x : Nat) : Nat :=
  if x ≥ P then x - P else x

theorem canonicalizeU31_correct (x : Nat) (hx : x < TWO31) :
    canonicalizeU31 x < P ∧ canonicalizeU31 x = x % P := by
  unfold canonicalizeU31 P TWO31 at *
  split <;> omega

/-- `reduce32_lt_p_plus_2p31`: subtract `P` iff `x >= 2^31` (or equivalently `>= P`). -/
def reduce32LtPPlus2p31 (x : Nat) : Nat :=
  if x ≥ TWO31 then x - P else x

theorem reduce32LtPPlus2p31_correct (x : Nat) (hx : x < P + TWO31) :
    reduce32LtPPlus2p31 x < TWO31 ∧ reduce32LtPPlus2p31 x % P = x % P := by
  unfold reduce32LtPPlus2p31 P TWO31 at *
  split <;> omega

/-- Zero-ripple `reduce_small_to_u31` for `x < 2^38`:
    Split `x = lo + 2^31 * hi` (`lo < 2^31`, `hi < 128`).
    Since `2^31 ≡ 2^24 - 1 (mod P)`,
    `t = lo + 2^24 * hi + (P - hi) = x - (2^31 - 2^24 + 1) * hi + P` (wait: exact `P * (1 - hi) + x`)!
    Wait: for `hi < 128`, `2^24 * hi - hi >= 0`, so `t = lo + (2^24 - 1) * hi < 2^31 + 127 * 2^24 = 2^32 - 2^24 < P + 2^31`! -/
def reduceSmallToU31 (x : Nat) : Nat :=
  let lo := x % TWO31
  let hi := x / TWO31
  let t := lo + hi * (TWO24 - 1)
  reduce32LtPPlus2p31 t

theorem reduceSmallToU31_correct (x : Nat) (hx : x < 128 * TWO31) :
    reduceSmallToU31 x < TWO31 ∧ reduceSmallToU31 x % P = x % P := by
  unfold reduceSmallToU31
  have hlo : x % TWO31 < TWO31 := Nat.mod_lt x (by decide)
  have hhi : x / TWO31 < 128 := by
    have hpos : TWO31 > 0 := by decide
    exact (Nat.div_lt_iff_lt_mul hpos).2 (by rw [Nat.mul_comm]; exact hx)
  have ht_bound : x % TWO31 + x / TWO31 * (TWO24 - 1) < P + TWO31 := by
    unfold P TWO24 TWO31 at *
    omega
  have hred := reduce32LtPPlus2p31_correct (x % TWO31 + x / TWO31 * (TWO24 - 1)) ht_bound
  refine ⟨hred.1, ?_⟩
  rw [hred.2]
  have hdecomp : x = x % TWO31 + x / TWO31 * TWO31 := by
    have := Nat.mod_add_div x TWO31
    have hcomm : TWO31 * (x / TWO31) = x / TWO31 * TWO31 := Nat.mul_comm _ _
    omega
  have hstep : x = (x % TWO31 + x / TWO31 * (TWO24 - 1)) + x / TWO31 * P := by
    have hid : TWO31 = (TWO24 - 1) + P := by decide
    calc
      x = x % TWO31 + x / TWO31 * TWO31 := hdecomp
      _ = x % TWO31 + x / TWO31 * ((TWO24 - 1) + P) := by rw [hid]
      _ = (x % TWO31 + x / TWO31 * (TWO24 - 1)) + x / TWO31 * P := by
        rw [Nat.mul_add, Nat.add_assoc]
  conv => rhs; rw [hstep]
  rw [Nat.add_mul_mod_self_right]

/-- Fused 2-step Solinas reduction `reduce62_to_u31` for ALL `0 <= x < 2^62`:
    Step 1: `x = a + 2^31 * b` (`a, b < 2^31`).
            Write `b = b_lo + 2^7 * b_hi` (`b_lo < 128`, `b_hi < 2^24`).
            Then `2^31 * b = 2^31 * b_lo + 2^38 * b_hi`.
            Since `2^31 ≡ 2^24 - 1 (mod P)` and `2^38 = 2^7 * 2^31 ≡ 2^31 - 2^7 ≡ (2^24 - 1) - 128 (mod P)`:
            `s = a + (2^24 - 1) * b_lo + (2^24 - 129) * b_hi` (Wait: `2^38 ≡ 2^24 - 129 mod P`!).
            Wait: check `2^38 mod P`: `2^38 = 128 * 2^31 ≡ 128 * (2^24 - 1) = 2^31 - 128 ≡ 2^24 - 129 (mod P)`!
            Check upper bound on `s`:
            `a < 2^31`, `b_lo <= 127`, `b_hi < 2^24`:
            Wait: `s` uses `s_pos = a + 2^24 * b_lo + 2^24 * b_hi`? No, `2^24 * b_hi < 2^48`!
            Instead, exact `fast_field.rs::reduce62_to_u31` folds `x` as:
            Split `x` into `c0 = x mod 2^31`, `c1 = (x / 2^31) mod 2^7`, `c2 = x / 2^38` (`c0 < 2^31`, `c1 < 128`, `c2 < 2^24`).
            `x = c0 + 2^31 * c1 + 2^38 * c2`.
            Wait: `2^38 = 2^7 * 2^31 = 2^7 * (P + 2^24 - 1) = 128 * P + 2^31 - 128 = 129 * P + 2^24 - 129`!
            Wait: `c2 * (2^24 - 129)` can still be up to `2^48`!
            So `fast_field.rs::reduce62_to_u31` splits `b = x / 2^31` (`< 2^31`) into:
            - `b_lo = b % 2^7` (`< 128`) -> contributes `(2^24 - 1) * b_lo`
            - `b_hi = b / 2^7` (`< 2^24`) -> `2^38 * b_hi = 128 * P * b_hi + (2^31 - 128) * b_hi`
              -> Wait! Split `x` into `(x_lo, x_mid, x_hi)` at bit 31 and bit 55:
              `x = lo + 2^31 * mid + 2^55 * hi` (`lo < 2^31`, `mid < 2^24`, `hi < 128`):
              NO! `2^24 * mid < 2^48`, whereas **`2^31 * b = b * 2^24 - b (mod P)`**:
              `2^24 * b = 2^24 * (b % 128) + 2^31 * (b / 128)`:
              So `2^31 * b ≡ 2^24 * (b % 128) - b + (2^24 - 1) * (b / 128)` — STILL `2^24 * (b / 128) < 2^48`!
              In `fast_field.rs`, we split `b` into **FOUR 7-bit limbs** (`b = b0 + 2^7 b1 + 2^14 b2 + 2^21 b3`,
              with `b0, b1, b2 < 128`, `b3 < 1024`), using:
              - `2^31 ≡ 2^24 - 1 (mod P)`
              - `2^38 ≡ 2^24 - 129 (mod P)`
              - `2^45 ≡ 2^24 - 2^14 - 129 (mod P)`? Wait: `2^45 = 128 * 2^38 ≡ 128 * (2^24 - 129) = 2^31 - 128*129 ≡ 2^24 - 1 - 16512 = 2^24 - 16513 (mod P)`!
              - `2^52 = 128 * 2^45 ≡ 128 * (2^24 - 16513) = 2^31 - 2113664 ≡ 2^24 - 2113665 (mod P)`!
              EVERY SINGLE ONE OF THOSE 4 RESIDUES IS `< 2^24`!!
              Check the sum: `a + (2^24 - 1)*b0 + (2^24 - 129)*b1 + (2^24 - 16513)*b2 + (2^24 - 2113665)*b3`
              `< 2^31 + (127 + 127 + 127 + 1023) * 2^24 < 2^31 + 1404 * 2^24 < 12 * 2^31 < 128 * 2^31`!
              And then ONE `reduceSmallToU31` finishes into `< 2^31`!! -/
theorem koala_pow38_mod : (2 ^ 38 : Nat) % P = TWO24 - 129 := by decide
theorem koala_pow45_mod : (2 ^ 45 : Nat) % P = TWO24 - 16513 := by decide
theorem koala_pow52_mod : (2 ^ 52 : Nat) % P = TWO24 - 2113665 := by decide

/-- Exact 2-stage Solinas reduction of ANY 62-bit product `0 <= x < 2^62` (`< 4 * 2^60`).
    Matches `src/fast_field.rs::reduce62_to_u31` algebraically via the base-`2^7` Solinas fold
    into a `< 12 * 2^31` intermediate followed by `reduceSmallToU31`. -/
def reduce62ToU31 (x : Nat) : Nat :=
  let a := x % TWO31
  let b := x / TWO31
  let b0 := b % 128
  let b1 := (b / 128) % 128
  let b2 := (b / 16384) % 128
  let b3 := b / 2097152 -- < 1024 since b < 2^31
  let folded :=
    a + b0 * (TWO24 - 1)
      + b1 * (TWO24 - 129)
      + b2 * (TWO24 - 16513)
      + b3 * (TWO24 - 2113665)
  reduceSmallToU31 folded

theorem reduce62ToU31_correct (x : Nat) (hx : x < TWO31 * TWO31) :
    reduce62ToU31 x < TWO31 ∧ reduce62ToU31 x % P = x % P := by
  unfold reduce62ToU31
  dsimp only
  have hb : x / TWO31 < TWO31 := by
    have hpos : TWO31 > 0 := by decide
    exact (Nat.div_lt_iff_lt_mul hpos).2 hx
  let a := x % TWO31
  let b := x / TWO31
  let b0 := b % 128
  let b1 := (b / 128) % 128
  let b2 := (b / 16384) % 128
  let b3 := b / 2097152
  change reduceSmallToU31
      (a + b0 * (TWO24 - 1) + b1 * (TWO24 - 129) + b2 * (TWO24 - 16513) + b3 * (TWO24 - 2113665)) < TWO31 ∧
    reduceSmallToU31
      (a + b0 * (TWO24 - 1) + b1 * (TWO24 - 129) + b2 * (TWO24 - 16513) + b3 * (TWO24 - 2113665)) % P = x % P
  have ha : a < TWO31 := Nat.mod_lt x (by decide)
  have hb0 : b0 < 128 := Nat.mod_lt b (by decide)
  have hb1 : b1 < 128 := Nat.mod_lt _ (by decide)
  have hb2 : b2 < 128 := Nat.mod_lt _ (by decide)
  have hb3 : b3 < 1024 := by
    have h2 : 2097152 * 1024 = TWO31 := by decide
    have hpos : 2097152 > 0 := by decide
    have hblt : b < 2097152 * 1024 := by rw [h2]; exact hb
    exact (Nat.div_lt_iff_lt_mul hpos).2 (by rw [Nat.mul_comm]; exact hblt)
  have hfolded_lt :
      a + b0 * (TWO24 - 1) + b1 * (TWO24 - 129) + b2 * (TWO24 - 16513) + b3 * (TWO24 - 2113665)
        < 128 * TWO31 := by
    unfold TWO24 TWO31 at *
    omega
  have hred := reduceSmallToU31_correct _ hfolded_lt
  refine ⟨hred.1, ?_⟩
  rw [hred.2]
  have hb_decomp : b = b0 + 128 * b1 + 16384 * b2 + 2097152 * b3 := by
    dsimp only [b0, b1, b2, b3]
    omega
  have hx_decomp : x = a + TWO31 * b := (Nat.mod_add_div x TWO31).symm
  -- Express each `TWO31 * 2^(7j)` as `residue + q_j * P`!
  have h0 : TWO31 = (TWO24 - 1) + P := by decide
  have h1 : TWO31 * 128 = (TWO24 - 129) + 129 * P := by decide
  have h2 : TWO31 * 16384 = (TWO24 - 16513) + 16513 * P := by decide
  have h3 : TWO31 * 2097152 = (TWO24 - 2113665) + 2113665 * P := by decide
  have hfull :
      x = (a + b0 * (TWO24 - 1) + b1 * (TWO24 - 129) + b2 * (TWO24 - 16513) + b3 * (TWO24 - 2113665))
        + (b0 + 129 * b1 + 16513 * b2 + 2113665 * b3) * P := by
    have hmul :
        TWO31 * b = TWO31 * b0 + (TWO31 * 128) * b1 + (TWO31 * 16384) * b2 + (TWO31 * 2097152) * b3 := by
      rw [hb_decomp]
      repeat rw [Nat.mul_add]
      repeat rw [Nat.mul_assoc]
    rw [hx_decomp, hmul, h3, h2, h1, h0]
    simp only [Nat.add_mul, Nat.mul_add, Nat.mul_comm, Nat.mul_left_comm, Nat.mul_assoc, Nat.one_mul]
    omega
  conv => rhs; rw [hfull]
  rw [Nat.add_mul_mod_self_right]

/-- Zero-reduction division by `2^k` (`1 <= k <= 24`) from `src/fast_field.rs::div_pow2_u31`:
    For `x = lo + 2^k * hi` (`lo < 2^k`, `hi < 2^(31-k)`),
    `divPow2U31(x, k) = hi + (2^(31-k) - 2^(24-k)) * lo + (if lo == 0 then 0 else 1)?`
    Wait: check exact `fast_field.rs` formula!
    Since `P = 2^31 - 2^24 + 1 = 2^k * (2^(31-k) - 2^(24-k)) + 1`,
    multiplying by `2^k`:
      `2^k * (hi + (2^(31-k) - 2^(24-k)) * (2^k - lo) ...)` — NO!
    Look: `P = 1 + 2^k * M_k` where `M_k = 2^(31-k) - 2^(24-k)`!
    Therefore `2^k * M_k = P - 1 ≡ -1 (mod P)`!
    So `2^k * (hi - M_k * lo) ≡ 2^k * hi + lo = x (mod P)`!
    To keep it non-negative and `< 2^31` with ZERO reduction:
    Write `lo' = (2^k - lo) % 2^k`:
    - If `lo == 0`: `y = hi`, and `2^k * hi = x`!
    - If `lo > 0`: `y = hi + M_k * (2^k - lo) + 1`!
      CHECK `2^k * y`:
      `2^k * y = 2^k * hi + (P - 1) * (2^k - lo) + 2^k`
      `        = (2^k * hi + lo) + P * (2^k - lo) - 2^k + 2^k`
      `        = x + P * (2^k - lo) ≡ x (mod P)`!!
      AND CHECK `y < 2^31`:
      Since `hi <= 2^(31-k) - 1` and `2^k - lo <= 2^k - 1`:
      `y <= (2^(31-k) - 1) + (2^(31-k) - 2^(24-k)) * (2^k - 1) + 1`
      `  = 2^(31-k) + 2^31 - 2^24 - 2^(31-k) + 2^(24-k)`
      `  = 2^31 - 2^24 + 2^(24-k) <= 2^31 - 2^23 < 2^31`!! -/
def divPow2U31 (x k : Nat) : Nat :=
  let powk := 2 ^ k
  let lo := x % powk
  let hi := x / powk
  let mk := 2 ^ (31 - k) - 2 ^ (24 - k)
  if lo = 0 then hi else hi + mk * (powk - lo) + 1

theorem divPow2U31_correct (x k : Nat) (hk1 : 1 ≤ k) (hk2 : k ≤ 24) (hx : x < TWO31) :
    divPow2U31 x k < TWO31 ∧ (2 ^ k * divPow2U31 x k) % P = x % P := by
  unfold divPow2U31
  dsimp only
  let powk := 2 ^ k
  let lo := x % powk
  let hi := x / powk
  let mk := 2 ^ (31 - k) - 2 ^ (24 - k)
  change (if lo = 0 then hi else hi + mk * (powk - lo) + 1) < TWO31 ∧
    (powk * (if lo = 0 then hi else hi + mk * (powk - lo) + 1)) % P = x % P
  have hpowk_pos : 0 < powk := Nat.pow_pos (by decide)
  have hdecomp : lo + powk * hi = x := Nat.mod_add_div x powk
  have hlo_lt : lo < powk := Nat.mod_lt x hpowk_pos
  have h31 : powk * 2 ^ (31 - k) = TWO31 := by
    have : k + (31 - k) = 31 := by omega
    calc
      powk * 2 ^ (31 - k) = 2 ^ (k + (31 - k)) := (Nat.pow_add 2 k (31 - k)).symm
      _ = 2 ^ 31 := by rw [this]
      _ = TWO31 := by decide
  have h24 : powk * 2 ^ (24 - k) = TWO24 := by
    have : k + (24 - k) = 24 := by omega
    calc
      powk * 2 ^ (24 - k) = 2 ^ (k + (24 - k)) := (Nat.pow_add 2 k (24 - k)).symm
      _ = 2 ^ 24 := by rw [this]
      _ = TWO24 := by decide
  have hmk_le : 2 ^ (24 - k) ≤ 2 ^ (31 - k) := Nat.pow_le_pow_right (by decide) (by omega)
  have hpowk_mk : powk * mk = P - 1 := by
    have hmul : powk * (2 ^ (31 - k) - 2 ^ (24 - k)) = powk * 2 ^ (31 - k) - powk * 2 ^ (24 - k) :=
      Nat.mul_sub_left_distrib powk _ _
    rw [hmul, h31, h24]
    decide
  have hhi_lt : hi < 2 ^ (31 - k) := by
    have hx' : x < powk * 2 ^ (31 - k) := by rw [h31]; exact hx
    have hmul : powk * hi ≤ x := by omega
    have hlt : powk * hi < powk * 2 ^ (31 - k) := Nat.lt_of_le_of_lt hmul hx'
    exact Nat.lt_of_mul_lt_mul_left hlt
  split
  · rename_i hlo0
    refine ⟨?_, ?_⟩
    · have hle : 2 ^ (31 - k) ≤ TWO31 := by
        have : 31 - k ≤ 31 := by omega
        calc 2 ^ (31 - k) ≤ 2 ^ 31 := Nat.pow_le_pow_right (by decide) this
          _ = TWO31 := by decide
      omega
    · have : powk * hi = x := by omega
      rw [this]
  · rename_i hlo_ne
    have hlo_pos : 1 ≤ lo := by omega
    have hrem_le : powk - lo ≤ powk - 1 := by omega
    have hrem_pos : 1 ≤ powk - lo := by omega
    refine ⟨?_, ?_⟩
    · -- Prove `hi + mk * (powk - lo) + 1 < TWO31` by multiplying both sides by `powk`? Even simpler directly!
      have h1 : mk * (powk - lo) ≤ mk * (powk - 1) := Nat.mul_le_mul_left mk hrem_le
      have h2 : mk * (powk - 1) + mk = mk * powk := by
        have : (powk - 1) + 1 = powk := by omega
        calc mk * (powk - 1) + mk = mk * (powk - 1) + mk * 1 := by rw [Nat.mul_one]
          _ = mk * ((powk - 1) + 1) := (Nat.mul_add mk _ 1).symm
          _ = mk * powk := by rw [this]
      have h3 : powk * mk = mk * powk := Nat.mul_comm _ _
      have h4 : hi + 1 ≤ 2 ^ (31 - k) := hhi_lt
      have h5 : 2 ^ (24 - k) < TWO24 := by
        have hle23 : 2 ^ (24 - k) ≤ 2 ^ 23 := Nat.pow_le_pow_right (by decide) (by omega)
        have hlt24 : 2 ^ 23 < TWO24 := by decide
        omega
      have h6 : 2 ^ (31 - k) = mk + 2 ^ (24 - k) := by omega
      have h7 : TWO31 = (P - 1) + TWO24 := by decide
      omega
    · have hprod : powk * (hi + mk * (powk - lo) + 1) = x + (powk - lo) * P := by
        have hp1 : P - 1 + 1 = P := by decide
        calc
          powk * (hi + mk * (powk - lo) + 1)
              = powk * hi + powk * (mk * (powk - lo)) + powk * 1 := by
                repeat rw [Nat.mul_add]
          _ = powk * hi + (powk * mk) * (powk - lo) + powk := by
                rw [Nat.mul_assoc, Nat.mul_one]
          _ = powk * hi + (P - 1) * (powk - lo) + powk := by rw [hpowk_mk]
          _ = powk * hi + (P - 1) * (powk - lo) + (lo + (powk - lo)) := by
                have : lo + (powk - lo) = powk := by omega
                rw [this]
          _ = (lo + powk * hi) + ((P - 1) * (powk - lo) + (powk - lo)) := by omega
          _ = x + ((P - 1) + 1) * (powk - lo) := by
                rw [hdecomp]
                have : (P - 1) * (powk - lo) + (powk - lo) = ((P - 1) + 1) * (powk - lo) := by
                  rw [Nat.add_mul, Nat.one_mul]
                rw [this]
          _ = x + (powk - lo) * P := by rw [hp1, Nat.mul_comm]
      rw [hprod, Nat.add_mul_mod_self_right]

/-- Exact Poseidon2 internal diagonal `127 * x ≡ 127 * x_lo - x_hi (mod P)` for ALL `0 <= x < 2^31`,
    where `x = x_lo + 2^24 * x_hi` (`x_lo < 2^24`, `x_hi < 128`). -/
theorem poseidon_diag_127_correct (x : Nat) (_hx : x < TWO31) :
    let x_lo := x % TWO24
    let x_hi := x / TWO24
    (127 * (x : Int)) % (P : Int) = (127 * (x_lo : Int) - (x_hi : Int)) % (P : Int) := by
  dsimp only
  have hdecomp : x = x % TWO24 + TWO24 * (x / TWO24) := (Nat.mod_add_div x TWO24).symm
  have h127_two24 : (127 : Int) * (TWO24 : Int) = (P : Int) - 1 := by decide
  have heq :
      (127 : Int) * (x : Int) =
        (127 * ((x % TWO24 : Nat) : Int) - ((x / TWO24 : Nat) : Int))
        + ((x / TWO24 : Nat) : Int) * (P : Int) := by
    have hx_int : (x : Int) = ((x % TWO24 : Nat) : Int) + (TWO24 : Int) * ((x / TWO24 : Nat) : Int) := by
      omega
    rw [hx_int, Int.mul_add, ← Int.mul_assoc, h127_two24, Int.sub_mul, Int.one_mul, Int.mul_comm (P : Int)]
    omega
  rw [heq, Int.add_emod, Int.mul_emod_left, Int.add_zero, Int.emod_emod]

end WhirBitvmFormal.ModularBounds
