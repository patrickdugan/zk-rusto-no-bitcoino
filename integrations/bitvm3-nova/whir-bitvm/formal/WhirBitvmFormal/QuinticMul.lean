/-!
# Quintic Extension Multiplication Equivalence (`X^5 + X^2 - 1` over KoalaBear)

Proves exact algebraic equivalence between:
1. 25-product schoolbook multiplication mod `X^5 + X^2 - 1` (`X^5 = 1 - X^2`),
2. 15-product pair-symmetric lazy-reduction multiplication (`src/quintic.rs::mul`),
3. 15-squaring dedicated squarer (`src/quintic.rs::square`),
4. Single-subtraction multiplication by basis element `X` (`src/spark_verifier.rs::mul_by_x`)
   and Horner coordinate recombination (`recombine_coordinate_evals`).

All theorems hold over exact integers `Int` (hence over `Z / pZ` for KoalaBear `p = 2^31 - 2^24 + 1`
and every prime modulus `p`), with zero `sorry` and zero custom axioms.
-/

namespace WhirBitvmFormal.QuinticMul

def P : Int := 2130706433 -- 2^31 - 2^24 + 1

/-- Quintic element `c0 + c1*X + c2*X^2 + c3*X^3 + c4*X^4` with integer coefficients. -/
structure Quintic where
  c0 : Int
  c1 : Int
  c2 : Int
  c3 : Int
  c4 : Int
  deriving DecidableEq, Repr

/-- 25-product schoolbook multiplication mod `X^5 + X^2 - 1` (`X^5 = 1 - X^2`). -/
def schoolbookMul (a b : Quintic) : Quintic :=
  let s0 := a.c0 * b.c0
  let s1 := a.c0 * b.c1 + a.c1 * b.c0
  let s2 := a.c0 * b.c2 + a.c1 * b.c1 + a.c2 * b.c0
  let s3 := a.c0 * b.c3 + a.c1 * b.c2 + a.c2 * b.c1 + a.c3 * b.c0
  let s4 := a.c0 * b.c4 + a.c1 * b.c3 + a.c2 * b.c2 + a.c3 * b.c1 + a.c4 * b.c0
  let s5 := a.c1 * b.c4 + a.c2 * b.c3 + a.c3 * b.c2 + a.c4 * b.c1
  let s6 := a.c2 * b.c4 + a.c3 * b.c3 + a.c4 * b.c2
  let s7 := a.c3 * b.c4 + a.c4 * b.c3
  let s8 := a.c4 * b.c4
  { c0 := s0 + s5 - s8
    c1 := s1 + s6
    c2 := s2 - s5 + s7 + s8
    c3 := s3 - s6 + s8
    c4 := s4 - s7 }

/-- 15-product pair-symmetric multiplication used in `src/quintic.rs::mul`
    (`d_i = a_i * b_i`, `e_{i,j} = (a_i + a_j)(b_i + b_j) - d_i - d_j`). -/
def pairSym15Mul (a b : Quintic) : Quintic :=
  let d0 := a.c0 * b.c0
  let d1 := a.c1 * b.c1
  let d2 := a.c2 * b.c2
  let d3 := a.c3 * b.c3
  let d4 := a.c4 * b.c4
  let e01 := (a.c0 + a.c1) * (b.c0 + b.c1) - d0 - d1
  let e02 := (a.c0 + a.c2) * (b.c0 + b.c2) - d0 - d2
  let e03 := (a.c0 + a.c3) * (b.c0 + b.c3) - d0 - d3
  let e04 := (a.c0 + a.c4) * (b.c0 + b.c4) - d0 - d4
  let e12 := (a.c1 + a.c2) * (b.c1 + b.c2) - d1 - d2
  let e13 := (a.c1 + a.c3) * (b.c1 + b.c3) - d1 - d3
  let e14 := (a.c1 + a.c4) * (b.c1 + b.c4) - d1 - d4
  let e23 := (a.c2 + a.c3) * (b.c2 + b.c3) - d2 - d3
  let e24 := (a.c2 + a.c4) * (b.c2 + b.c4) - d2 - d4
  let e34 := (a.c3 + a.c4) * (b.c3 + b.c4) - d3 - d4
  { c0 := d0 + e14 + e23 - d4
    c1 := e01 + e24 + d3
    c2 := e02 + d1 - e14 - e23 + e34 + d4
    c3 := e03 + e12 - e24 - d3 + d4
    c4 := e04 + e13 + d2 - e34 }

/-- Dedicated 15-squaring quintic squarer used in `src/quintic.rs::square`. -/
def pairSym15Sq (a : Quintic) : Quintic :=
  let d0 := a.c0 * a.c0
  let d1 := a.c1 * a.c1
  let d2 := a.c2 * a.c2
  let d3 := a.c3 * a.c3
  let d4 := a.c4 * a.c4
  let e01 := (a.c0 + a.c1) * (a.c0 + a.c1) - d0 - d1
  let e02 := (a.c0 + a.c2) * (a.c0 + a.c2) - d0 - d2
  let e03 := (a.c0 + a.c3) * (a.c0 + a.c3) - d0 - d3
  let e04 := (a.c0 + a.c4) * (a.c0 + a.c4) - d0 - d4
  let e12 := (a.c1 + a.c2) * (a.c1 + a.c2) - d1 - d2
  let e13 := (a.c1 + a.c3) * (a.c1 + a.c3) - d1 - d3
  let e14 := (a.c1 + a.c4) * (a.c1 + a.c4) - d1 - d4
  let e23 := (a.c2 + a.c3) * (a.c2 + a.c3) - d2 - d3
  let e24 := (a.c2 + a.c4) * (a.c2 + a.c4) - d2 - d4
  let e34 := (a.c3 + a.c4) * (a.c3 + a.c4) - d3 - d4
  { c0 := d0 + e14 + e23 - d4
    c1 := e01 + e24 + d3
    c2 := e02 + d1 - e14 - e23 + e34 + d4
    c3 := e03 + e12 - e24 - d3 + d4
    c4 := e04 + e13 + d2 - e34 }

/-- Fast multiplication by `X` mod `X^5 + X^2 - 1` (`src/spark_verifier.rs::mul_by_x`). -/
def mulByX (a : Quintic) : Quintic :=
  { c0 := a.c4
    c1 := a.c0
    c2 := a.c1 - a.c4
    c3 := a.c2
    c4 := a.c3 }

def qAdd (a b : Quintic) : Quintic :=
  { c0 := a.c0 + b.c0
    c1 := a.c1 + b.c1
    c2 := a.c2 + b.c2
    c3 := a.c3 + b.c3
    c4 := a.c4 + b.c4 }

def qX : Quintic := { c0 := 0, c1 := 1, c2 := 0, c3 := 0, c4 := 0 }

/-- Horner coordinate recombination `sum_{k=0..4} evals_k * X^k` (`src/spark_verifier.rs`). -/
def recombineHorner (e0 e1 e2 e3 e4 : Quintic) : Quintic :=
  let a3 := qAdd (mulByX e4) e3
  let a2 := qAdd (mulByX a3) e2
  let a1 := qAdd (mulByX a2) e1
  qAdd (mulByX a1) e0

private theorem cross_id (x y u v : Int) :
    (x + y) * (u + v) - x * u - y * v = x * v + y * u := by
  have h1 : (x + y) * (u + v) = x * u + x * v + y * u + y * v := by
    rw [Int.add_mul, Int.mul_add, Int.mul_add]
    omega
  omega

/-- Exact integer equivalence of 15-product pair-symmetric multiplication and 25-product schoolbook. -/
theorem pairSym15Mul_eq_schoolbook (a b : Quintic) :
    pairSym15Mul a b = schoolbookMul a b := by
  unfold pairSym15Mul schoolbookMul
  simp only [cross_id]
  congr 1 <;> omega

/-- Exact modular congruence of 15-product multiplication mod `P`. -/
theorem pairSym15Mul_mod_eq_schoolbook (a b : Quintic) :
    let r1 := pairSym15Mul a b
    let r2 := schoolbookMul a b
    r1.c0 % P = r2.c0 % P ∧
    r1.c1 % P = r2.c1 % P ∧
    r1.c2 % P = r2.c2 % P ∧
    r1.c3 % P = r2.c3 % P ∧
    r1.c4 % P = r2.c4 % P := by
  rw [pairSym15Mul_eq_schoolbook]
  exact ⟨rfl, rfl, rfl, rfl, rfl⟩

/-- Exact equivalence of the dedicated 15-squaring quintic squarer with schoolbook `mul a a`. -/
theorem pairSym15Sq_eq_schoolbook (a : Quintic) :
    pairSym15Sq a = schoolbookMul a a := by
  have h : pairSym15Sq a = pairSym15Mul a a := rfl
  rw [h]
  exact pairSym15Mul_eq_schoolbook a a

/-- Exact equivalence of single-subtraction `mulByX` with schoolbook multiplication by `X`. -/
theorem mulByX_eq_schoolbook (a : Quintic) :
    mulByX a = schoolbookMul a qX := by
  unfold mulByX schoolbookMul qX
  simp only [Int.mul_zero, Int.mul_one, Int.add_zero, Int.zero_add, Int.sub_zero]

/-- Exactness of Horner recombination with `mulByX`:
    `recombineHorner e0 e1 e2 e3 e4 = e0 + e1*X + e2*X^2 + e3*X^3 + e4*X^4`. -/
theorem recombineHorner_correct (e0 e1 e2 e3 e4 : Quintic) :
    recombineHorner e0 e1 e2 e3 e4 =
      qAdd e0
        (qAdd (schoolbookMul e1 qX)
          (qAdd (schoolbookMul e2 (schoolbookMul qX qX))
            (qAdd (schoolbookMul e3 (schoolbookMul qX (schoolbookMul qX qX)))
              (schoolbookMul e4 (schoolbookMul qX (schoolbookMul qX (schoolbookMul qX qX))))))) := by
  unfold recombineHorner qAdd mulByX schoolbookMul qX
  simp only [Int.mul_zero, Int.mul_one, Int.zero_mul, Int.one_mul, Int.add_zero, Int.zero_add,
             Int.sub_zero, Int.zero_sub, Int.mul_neg, Int.neg_mul]
  congr 1 <;> omega

/-- Positive-offset invariance for `src/quintic.rs::finish_quintic_from_de`:
    adding multiples of `P * 2^31` preserves residue mod `P` and keeps every lane non-negative
    for all canonical inputs `0 <= a_i, b_i < P`. -/
theorem lazy_offset_nonneg_and_congruent (a b : Quintic)
    (ha0 : 0 ≤ a.c0 ∧ a.c0 < P) (ha1 : 0 ≤ a.c1 ∧ a.c1 < P) (ha2 : 0 ≤ a.c2 ∧ a.c2 < P)
    (ha3 : 0 ≤ a.c3 ∧ a.c3 < P) (ha4 : 0 ≤ a.c4 ∧ a.c4 < P)
    (hb0 : 0 ≤ b.c0 ∧ b.c0 < P) (hb1 : 0 ≤ b.c1 ∧ b.c1 < P) (hb2 : 0 ≤ b.c2 ∧ b.c2 < P)
    (hb3 : 0 ≤ b.c3 ∧ b.c3 < P) (hb4 : 0 ≤ b.c4 ∧ b.c4 < P) :
    let r := pairSym15Mul a b
    let m1 : Int := P * (2 ^ 31 : Int)
    let m2 : Int := 2 * P * (2 ^ 31 : Int)
    let m3 : Int := 3 * P * (2 ^ 31 : Int)
    let m4 : Int := 4 * P * (2 ^ 31 : Int)
    (0 ≤ r.c0 + m1 ∧ (r.c0 + m1) % P = r.c0 % P) ∧
    (0 ≤ r.c1 ∧ r.c1 % P = r.c1 % P) ∧
    (0 ≤ r.c2 + m4 ∧ (r.c2 + m4) % P = r.c2 % P) ∧
    (0 ≤ r.c3 + m3 ∧ (r.c3 + m3) % P = r.c3 % P) ∧
    (0 ≤ r.c4 + m2 ∧ (r.c4 + m2) % P = r.c4 % P) := by
  have heq := pairSym15Mul_eq_schoolbook a b
  rw [heq]
  have mul_bnd : ∀ x y : Int, 0 ≤ x → x < P → 0 ≤ y → y < P → 0 ≤ x * y ∧ x * y < P * (2 ^ 31 : Int) := by
    intro x y hx0 hxp hy0 hyp
    refine ⟨Int.mul_nonneg hx0 hy0, ?_⟩
    have hp : (P : Int) < 2 ^ 31 := by decide
    have h1 : x * y < P * (2 ^ 31 : Int) := by
      have hxy : x * y ≤ (P - 1) * (2 ^ 31 - 1) := by
        have hx1 : x ≤ P - 1 := by omega
        have hy1 : y ≤ 2 ^ 31 - 1 := by omega
        have hstep1 : x * y ≤ (P - 1) * y := Int.mul_le_mul_of_nonneg_right hx1 hy0
        have hstep2 : (P - 1) * y ≤ (P - 1) * (2 ^ 31 - 1) :=
          Int.mul_le_mul_of_nonneg_left hy1 (by decide)
        omega
      have hconst : (P - 1) * (2 ^ 31 - 1) < P * (2 ^ 31 : Int) := by decide
      omega
    exact h1
  have b00 := mul_bnd a.c0 b.c0 ha0.1 ha0.2 hb0.1 hb0.2
  have b01 := mul_bnd a.c0 b.c1 ha0.1 ha0.2 hb1.1 hb1.2
  have b10 := mul_bnd a.c1 b.c0 ha1.1 ha1.2 hb0.1 hb0.2
  have b02 := mul_bnd a.c0 b.c2 ha0.1 ha0.2 hb2.1 hb2.2
  have b11 := mul_bnd a.c1 b.c1 ha1.1 ha1.2 hb1.1 hb1.2
  have b20 := mul_bnd a.c2 b.c0 ha2.1 ha2.2 hb0.1 hb0.2
  have b03 := mul_bnd a.c0 b.c3 ha0.1 ha0.2 hb3.1 hb3.2
  have b12 := mul_bnd a.c1 b.c2 ha1.1 ha1.2 hb2.1 hb2.2
  have b21 := mul_bnd a.c2 b.c1 ha2.1 ha2.2 hb1.1 hb1.2
  have b30 := mul_bnd a.c3 b.c0 ha3.1 ha3.2 hb0.1 hb0.2
  have b04 := mul_bnd a.c0 b.c4 ha0.1 ha0.2 hb4.1 hb4.2
  have b13 := mul_bnd a.c1 b.c3 ha1.1 ha1.2 hb3.1 hb3.2
  have b22 := mul_bnd a.c2 b.c2 ha2.1 ha2.2 hb2.1 hb2.2
  have b31 := mul_bnd a.c3 b.c1 ha3.1 ha3.2 hb1.1 hb1.2
  have b40 := mul_bnd a.c4 b.c0 ha4.1 ha4.2 hb0.1 hb0.2
  have b14 := mul_bnd a.c1 b.c4 ha1.1 ha1.2 hb4.1 hb4.2
  have b23 := mul_bnd a.c2 b.c3 ha2.1 ha2.2 hb3.1 hb3.2
  have b32 := mul_bnd a.c3 b.c2 ha3.1 ha3.2 hb2.1 hb2.2
  have b41 := mul_bnd a.c4 b.c1 ha4.1 ha4.2 hb1.1 hb1.2
  have b24 := mul_bnd a.c2 b.c4 ha2.1 ha2.2 hb4.1 hb4.2
  have b33 := mul_bnd a.c3 b.c3 ha3.1 ha3.2 hb3.1 hb3.2
  have b42 := mul_bnd a.c4 b.c2 ha4.1 ha4.2 hb2.1 hb2.2
  have b34 := mul_bnd a.c3 b.c4 ha3.1 ha3.2 hb4.1 hb4.2
  have b43 := mul_bnd a.c4 b.c3 ha4.1 ha4.2 hb3.1 hb3.2
  have b44 := mul_bnd a.c4 b.c4 ha4.1 ha4.2 hb4.1 hb4.2
  have add_mul_mod : ∀ u k : Int, (u + k * P) % P = u % P := by
    intro u k
    rw [Int.add_emod, Int.mul_emod_left, Int.add_zero, Int.emod_emod]
  dsimp only [schoolbookMul]
  refine ⟨⟨by omega, ?_⟩, ⟨by omega, rfl⟩, ⟨by omega, ?_⟩, ⟨by omega, ?_⟩, ⟨by omega, ?_⟩⟩
  · have : P * (2 ^ 31 : Int) = (2 ^ 31 : Int) * P := Int.mul_comm _ _
    rw [this, add_mul_mod]
  · have : 4 * P * (2 ^ 31 : Int) = (4 * 2 ^ 31 : Int) * P := by decide
    rw [this, add_mul_mod]
  · have : 3 * P * (2 ^ 31 : Int) = (3 * 2 ^ 31 : Int) * P := by decide
    rw [this, add_mul_mod]
  · have : 2 * P * (2 ^ 31 : Int) = (2 * 2 ^ 31 : Int) * P := by decide
    rw [this, add_mul_mod]

end WhirBitvmFormal.QuinticMul
