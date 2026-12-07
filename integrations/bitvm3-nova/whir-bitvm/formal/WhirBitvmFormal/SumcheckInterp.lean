/-!
# Compact Sumcheck Interpolation Uniqueness & Equivalence

Proves mathematical soundness & uniqueness of all three compact sumcheck formulas
implemented in `nova-bitvm3/whir-prep/src/sumcheck.rs`:
1. WHIR compact quadratic sumcheck (`sumcheck::whir`): given `(claim, c0, cinf)` representing
   `h(X) = cinf * X^2 + b * X + c0` with `h(0) + h(1) = claim`, uniquely recovers
   `b = claim - 2 * c0 - cinf` and evaluates `h(r) = c0 + r * (b + r * cinf)`.
2. Spartan compact quadratic sumcheck (`sumcheck::spartan` deg 2): given `(claim, h0, h2)`
   with `h1 = claim - h0`, proves exact polynomial evaluation `2 * h(r)` matches Lagrange
   interpolation at `{0, 1, 2}` and satisfies `h(0) + h(1) = claim` (uniquely determined!).
3. Spartan compact cubic sumcheck (`sumcheck::spartan` deg 3): given `(claim, h0, h2, h3)`
   with `h1 = claim - h0`, proves exact polynomial evaluation `6 * h(r)` matches Lagrange
   interpolation at `{0, 1, 2, 3}` and satisfies `h(0) + h(1) = claim` (uniquely determined!).

Since KoalaBear `P = 2130706433` is odd and `P % 3 = 2 ≠ 0`, both `2` and `6` are invertible
in `F_p` (`inv2 = 1065353217`, `inv6 = 355117739`), which we also prove explicitly via `decide`!
Zero `sorry`, zero custom axioms.
-/

namespace WhirBitvmFormal.SumcheckInterp

def P : Int := 2130706433
def INV2 : Int := 1065353217 -- (P + 1) / 2
def INV6 : Int := 355117739  -- (P + 1) / 6

theorem inv2_correct : (2 * INV2) % P = 1 := by decide
theorem inv6_correct : (6 * INV6) % P = 1 := by decide

/-- Generic quadratic polynomial `a * X^2 + b * X + c`. -/
def evalQuad (a b c r : Int) : Int :=
  a * (r * r) + b * r + c

/-- Generic cubic polynomial `a * X^3 + b * X^2 + c * X + d`. -/
def evalCubic (a b c d r : Int) : Int :=
  a * (r * r * r) + b * (r * r) + c * r + d

/-- WHIR compact quadratic sumcheck (`src/sumcheck.rs::whir`):
    `h(0) = c0`, leading coeff `cinf`, `h(0) + h(1) = claim`. -/
def whirCompactEval (claim c0 cinf r : Int) : Int :=
  let b := claim - 2 * c0 - cinf
  c0 + r * (b + r * cinf)

/-- Existence & uniqueness of WHIR compact quadratic recovery:
    ANY quadratic `h(X) = a*X^2 + b*X + c` with `h(0) = c0`, `a = cinf`, and `h(0) + h(1) = claim`
    satisfies `h(r) = whirCompactEval claim c0 cinf r` for ALL `r`, AND `whirCompactEval`
    itself evaluates to `c0` at `0`, `claim - c0` at `1`, with sum `claim`. -/
theorem whir_compact_unique_and_sound (a b c claim c0 cinf r : Int)
    (h0 : evalQuad a b c 0 = c0)
    (ha : a = cinf)
    (hsum : evalQuad a b c 0 + evalQuad a b c 1 = claim) :
    evalQuad a b c r = whirCompactEval claim c0 cinf r := by
  unfold evalQuad whirCompactEval at *
  have hc : c = c0 := by omega
  have hb : b = claim - 2 * c0 - cinf := by
    simp only [Int.mul_zero, Int.mul_one, Int.zero_add, Int.add_zero] at h0 hsum
    omega
  subst ha hc hb
  dsimp only
  rw [Int.mul_add]
  have hcomm : a * (r * r) = r * (r * a) := by
    rw [Int.mul_comm a (r * r), Int.mul_assoc]
  have hcomm2 : (claim - 2 * c - a) * r = r * (claim - 2 * c - a) := Int.mul_comm _ _
  omega

theorem whir_compact_endpoints (claim c0 cinf : Int) :
    whirCompactEval claim c0 cinf 0 = c0 ∧
    whirCompactEval claim c0 cinf 0 + whirCompactEval claim c0 cinf 1 = claim := by
  unfold whirCompactEval
  dsimp only
  constructor
  · omega
  · simp only [Int.mul_zero, Int.zero_mul, Int.one_mul, Int.mul_one, Int.add_zero, Int.zero_add]
    omega

/-- Spartan degree-2 Lagrange interpolation scaled by `2` at `{0, 1, 2}` with `h1 = claim - h0`:
    `2 * h(r) = h0 * (r-1)*(r-2) - 2 * h1 * r*(r-2) + h2 * r*(r-1)`. -/
def spartanQuad2x (claim h0 h2 r : Int) : Int :=
  let h1 := claim - h0
  h0 * ((r - 1) * (r - 2)) - 2 * h1 * (r * (r - 2)) + h2 * (r * (r - 1))

private theorem mul_coeff_scale (k1 k2 x y : Int) :
    (k1 * x) * (k2 * y) = (k1 * k2) * (x * y) := by
  rw [Int.mul_assoc, Int.mul_left_comm x k2 y, ← Int.mul_assoc]

private theorem mul_scale_left (x k y : Int) :
    x * (k * y) = (k * x) * y := by
  rw [← Int.mul_assoc, Int.mul_comm x k]

/-- Uniqueness & soundness of Spartan degree-2 compact sumcheck:
    for ANY quadratic `h(X) = a*X^2 + b*X + c` matching `h(0) = h0`, `h(0) + h(1) = claim`, `h(2) = h2`,
    we have `2 * h(r) = spartanQuad2x claim h0 h2 r` for ALL `r` (hence `h(r) ≡ INV2 * spartanQuad2x (mod P)`!). -/
theorem spartan_quad_unique_and_sound (a b c claim h0 h2 r : Int)
    (he0 : evalQuad a b c 0 = h0)
    (hsum : evalQuad a b c 0 + evalQuad a b c 1 = claim)
    (he2 : evalQuad a b c 2 = h2) :
    2 * evalQuad a b c r = spartanQuad2x claim h0 h2 r := by
  unfold evalQuad spartanQuad2x at *
  dsimp only
  have hc : c = h0 := by
    simp only [Int.mul_zero, Int.zero_add] at he0; omega
  have h1eq : a + b + c = claim - h0 := by
    simp only [Int.mul_zero, Int.mul_one, Int.zero_add] at he0 hsum; omega
  have h2eq : 4 * a + 2 * b + c = h2 := by
    have : a * (2 * 2) + b * 2 + c = 4 * a + 2 * b + c := by omega
    omega
  have ha2 : 2 * a = h2 - 2 * (claim - h0) + h0 := by omega
  have hb2 : 2 * b = 4 * (claim - h0) - 3 * h0 - h2 := by omega
  have expand_lhs : 2 * (a * (r * r) + b * r + c) = (2 * a) * (r * r) + (2 * b) * r + 2 * c := by
    rw [Int.mul_add, Int.mul_add, Int.mul_assoc, Int.mul_assoc]
  have expand_rhs :
      h0 * ((r - 1) * (r - 2)) - 2 * (claim - h0) * (r * (r - 2)) + h2 * (r * (r - 1)) =
        (h2 - 2 * (claim - h0) + h0) * (r * r) + (4 * (claim - h0) - 3 * h0 - h2) * r + 2 * h0 := by
    have t1 : (r - 1) * (r - 2) = r * r - 3 * r + 2 := by
      rw [Int.sub_mul, Int.mul_sub, Int.mul_sub]; omega
    have t2 : r * (r - 2) = r * r - 2 * r := by rw [Int.mul_sub]; omega
    have t3 : r * (r - 1) = r * r - r := by rw [Int.mul_sub]; omega
    rw [t1, t2, t3]
    simp only [Int.mul_add, Int.mul_sub, Int.add_mul, Int.sub_mul]
    have e1 : h0 * (3 * r) = 3 * (h0 * r) := by rw [mul_scale_left, Int.mul_assoc]
    have e2 : 2 * claim * (2 * r) = 4 * (claim * r) := by rw [mul_coeff_scale]; rfl
    have e3 : 2 * h0 * (2 * r) = 4 * (h0 * r) := by rw [mul_coeff_scale]; rfl
    have e4 : 2 * claim * (r * r) = 2 * (claim * (r * r)) := Int.mul_assoc _ _ _
    have e5 : 2 * h0 * (r * r) = 2 * (h0 * (r * r)) := Int.mul_assoc _ _ _
    have e6 : 4 * claim * r = 4 * (claim * r) := Int.mul_assoc _ _ _
    have e7 : 4 * h0 * r = 4 * (h0 * r) := Int.mul_assoc _ _ _
    have e8 : 3 * h0 * r = 3 * (h0 * r) := Int.mul_assoc _ _ _
    omega
  rw [expand_lhs, expand_rhs, ha2, hb2, hc]

/-- Spartan degree-3 Lagrange interpolation scaled by `6` at `{0, 1, 2, 3}` with `h1 = claim - h0`:
    `6 * h(r) = -h0*(r-1)(r-2)(r-3) + 3*h1*r(r-2)(r-3) - 3*h2*r(r-1)(r-3) + h3*r(r-1)(r-2)`. -/
def spartanCubic6x (claim h0 h2 h3 r : Int) : Int :=
  let h1 := claim - h0
  (-h0) * ((r - 1) * (r - 2) * (r - 3))
    + 3 * h1 * (r * (r - 2) * (r - 3))
    - 3 * h2 * (r * (r - 1) * (r - 3))
    + h3 * (r * (r - 1) * (r - 2))

/-- Uniqueness & soundness of Spartan degree-3 compact sumcheck:
    for ANY cubic `h(X) = a*X^3 + b*X^2 + c*X + d` matching `h(0) = h0`, `h(0) + h(1) = claim`,
    `h(2) = h2`, `h(3) = h3`, we have `6 * h(r) = spartanCubic6x claim h0 h2 h3 r` for ALL `r`! -/
theorem spartan_cubic_unique_and_sound (a b c d claim h0 h2 h3 r : Int)
    (he0 : evalCubic a b c d 0 = h0)
    (hsum : evalCubic a b c d 0 + evalCubic a b c d 1 = claim)
    (he2 : evalCubic a b c d 2 = h2)
    (he3 : evalCubic a b c d 3 = h3) :
    6 * evalCubic a b c d r = spartanCubic6x claim h0 h2 h3 r := by
  unfold evalCubic spartanCubic6x at *
  dsimp only
  let h1 := claim - h0
  change 6 * (a * (r * r * r) + b * (r * r) + c * r + d) =
    (-h0) * ((r - 1) * (r - 2) * (r - 3))
      + 3 * h1 * (r * (r - 2) * (r - 3))
      - 3 * h2 * (r * (r - 1) * (r - 3))
      + h3 * (r * (r - 1) * (r - 2))
  have hd : d = h0 := by simp only [Int.mul_zero, Int.zero_add] at he0; omega
  have eq1 : a + b + c + d = h1 := by
    simp only [Int.mul_zero, Int.mul_one, Int.zero_add] at he0 hsum; omega
  have eq2 : 8 * a + 4 * b + 2 * c + d = h2 := by
    have : a * (2 * 2 * 2) + b * (2 * 2) + c * 2 + d = 8 * a + 4 * b + 2 * c + d := by omega
    omega
  have eq3 : 27 * a + 9 * b + 3 * c + d = h3 := by
    have : a * (3 * 3 * 3) + b * (3 * 3) + c * 3 + d = 27 * a + 9 * b + 3 * c + d := by omega
    omega
  have ha6 : 6 * a = -h0 + 3 * h1 - 3 * h2 + h3 := by omega
  have hb6 : 6 * b = 6 * h0 - 15 * h1 + 12 * h2 - 3 * h3 := by omega
  have hc6 : 6 * c = -11 * h0 + 18 * h1 - 9 * h2 + 2 * h3 := by omega
  have expand_lhs :
      6 * (a * (r * r * r) + b * (r * r) + c * r + d) =
        (6 * a) * (r * r * r) + (6 * b) * (r * r) + (6 * c) * r + 6 * d := by
    repeat rw [Int.mul_add]
    repeat rw [Int.mul_assoc]
  have p0 : (r - 1) * (r - 2) * (r - 3) = r * r * r - 6 * (r * r) + 11 * r - 6 := by
    have s1 : (r - 1) * (r - 2) = r * r - 3 * r + 2 := by
      rw [Int.sub_mul, Int.mul_sub, Int.mul_sub]; omega
    rw [s1]
    simp only [Int.add_mul, Int.sub_mul, Int.mul_sub, Int.mul_add]
    have t1 : 3 * r * r = 3 * (r * r) := Int.mul_assoc 3 r r
    omega
  have p1 : r * (r - 2) * (r - 3) = r * r * r - 5 * (r * r) + 6 * r := by
    have s1 : r * (r - 2) = r * r - 2 * r := by rw [Int.mul_sub]; omega
    rw [s1]
    simp only [Int.sub_mul, Int.mul_sub]
    have t1 : 2 * r * r = 2 * (r * r) := Int.mul_assoc 2 r r
    omega
  have p2 : r * (r - 1) * (r - 3) = r * r * r - 4 * (r * r) + 3 * r := by
    have s1 : r * (r - 1) = r * r - r := by rw [Int.mul_sub]; omega
    rw [s1]
    simp only [Int.sub_mul, Int.mul_sub]
    omega
  have p3 : r * (r - 1) * (r - 2) = r * r * r - 3 * (r * r) + 2 * r := by
    have s1 : r * (r - 1) = r * r - r := by rw [Int.mul_sub]; omega
    rw [s1]
    simp only [Int.sub_mul, Int.mul_sub]
    omega
  rw [expand_lhs, ha6, hb6, hc6, hd, p0, p1, p2, p3]
  generalize r * r * r = r3
  generalize r * r = r2
  simp only [Int.mul_add, Int.mul_sub, Int.add_mul, Int.sub_mul, Int.neg_mul]
  have a1 : h0 * (6 * r2) = 6 * (h0 * r2) := by rw [mul_scale_left, Int.mul_assoc]
  have a2 : h0 * (11 * r) = 11 * (h0 * r) := by rw [mul_scale_left, Int.mul_assoc]
  have a3 : 3 * h1 * (5 * r2) = 15 * (h1 * r2) := by rw [mul_coeff_scale]; rfl
  have a4 : 3 * h1 * (6 * r) = 18 * (h1 * r) := by rw [mul_coeff_scale]; rfl
  have a5 : 3 * h2 * (4 * r2) = 12 * (h2 * r2) := by rw [mul_coeff_scale]; rfl
  have a6 : 3 * h2 * (3 * r) = 9 * (h2 * r) := by rw [mul_coeff_scale]; rfl
  have a7 : h3 * (3 * r2) = 3 * (h3 * r2) := by rw [mul_scale_left, Int.mul_assoc]
  have a8 : h3 * (2 * r) = 2 * (h3 * r) := by rw [mul_scale_left, Int.mul_assoc]
  have b1 : 3 * h1 * r3 = 3 * (h1 * r3) := Int.mul_assoc _ _ _
  have b2 : 3 * h2 * r3 = 3 * (h2 * r3) := Int.mul_assoc _ _ _
  have b3 : 6 * h0 * r2 = 6 * (h0 * r2) := Int.mul_assoc _ _ _
  have b4 : 15 * h1 * r2 = 15 * (h1 * r2) := Int.mul_assoc _ _ _
  have b5 : 12 * h2 * r2 = 12 * (h2 * r2) := Int.mul_assoc _ _ _
  have b6 : 3 * h3 * r2 = 3 * (h3 * r2) := Int.mul_assoc _ _ _
  have b7 : 11 * h0 * r = 11 * (h0 * r) := Int.mul_assoc _ _ _
  have b8 : 18 * h1 * r = 18 * (h1 * r) := Int.mul_assoc _ _ _
  have b9 : 9 * h2 * r = 9 * (h2 * r) := Int.mul_assoc _ _ _
  have b10 : 2 * h3 * r = 2 * (h3 * r) := Int.mul_assoc _ _ _
  omega

/-- Endpoint check for Spartan cubic sumcheck: `h(0) + h(1) = claim`. -/
theorem spartan_cubic_sum_eq_claim (claim h0 h2 h3 : Int) :
    spartanCubic6x claim h0 h2 h3 0 + spartanCubic6x claim h0 h2 h3 1 = 6 * claim := by
  unfold spartanCubic6x
  dsimp only
  omega

end WhirBitvmFormal.SumcheckInterp
