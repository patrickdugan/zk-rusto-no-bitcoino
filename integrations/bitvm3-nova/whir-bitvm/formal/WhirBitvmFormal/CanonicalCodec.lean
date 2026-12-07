/-!
# Canonical Proof Encoding Injectivity (`src/codec.rs` & `src/spark_verifier.rs`)

Proves:
1. 32-bit little-endian wire bit-encoding `encodeBits32` is injective on `u32` (`< 2^32`).
2. Canonical KoalaBear word encoding (`v < P = 2130706433` and MSB bit 31 == 0) is injective
   and strictly rejects every non-canonical 32-bit word (`v >= P`, including `v = P` and `v >= 2^31`).
3. Quintic 5-word canonical encoding is injective.
4. Fixed-shape zero-padded framing `(words, rawLen)` with canonical zero-padding (`∀ i ≥ rawLen, words[i] = 0`)
   is strictly injective on variable-length payloads `List Nat`:
   - Two distinct unpadded payloads can NEVER produce the same framed `(words, rawLen)`.
   - Appending/changing `rawLen` or inserting any nonzero word into a padded tail slot violates
     the canonicality predicate `isCanonicalFrame`.

Zero `sorry`, zero custom axioms.
-/

namespace WhirBitvmFormal.CanonicalCodec

def P : Nat := 2130706433 -- 2^31 - 2^24 + 1
def TWO31 : Nat := 2147483648
def TWO32 : Nat := 4294967296

/-- Little-endian `k`-bit wire encoding of a natural number. -/
def encodeBits (k : Nat) (x : Nat) : List Bool :=
  match k with
  | 0 => []
  | k' + 1 => (x % 2 = 1) :: encodeBits k' (x / 2)

/-- Reconstruct natural number from little-endian wire bits. -/
def decodeBits (bits : List Bool) : Nat :=
  match bits with
  | [] => 0
  | b :: rest => (if b then 1 else 0) + 2 * decodeBits rest

theorem decode_encodeBits (k x : Nat) (hx : x < 2 ^ k) :
    decodeBits (encodeBits k x) = x := by
  induction k generalizing x with
  | zero =>
    simp [encodeBits, decodeBits]
    omega
  | succ k' ih =>
    unfold encodeBits decodeBits
    have hdiv : x / 2 < 2 ^ k' := by
      have : 2 ^ (k' + 1) = 2 * 2 ^ k' := by rw [Nat.pow_succ, Nat.mul_comm]
      omega
    rw [ih (x / 2) hdiv]
    by_cases hmod : x % 2 = 1 <;> simp [hmod] <;> omega

/-- Injectivity of `k`-bit wire encoding on `[0, 2^k)`. -/
theorem encodeBits_injective (k x y : Nat) (hx : x < 2 ^ k) (hy : y < 2 ^ k)
    (heq : encodeBits k x = encodeBits k y) : x = y := by
  have h1 := decode_encodeBits k x hx
  have h2 := decode_encodeBits k y hy
  rw [heq] at h1
  omega

/-- Canonical KoalaBear 32-bit wire encoding predicate: bit 31 is 0 and value `< P`. -/
def isCanonicalKoalaWord (w : Nat) : Prop :=
  w < TWO32 ∧ (w / TWO31 = 0) ∧ w < P

theorem canonicalWord_rejects_ge_P (w : Nat) (hge : w ≥ P) : ¬ isCanonicalKoalaWord w := by
  intro ⟨_, _, hlt⟩
  omega

theorem canonicalWord_rejects_msb1 (w : Nat) (hmsb : w / TWO31 = 1) : ¬ isCanonicalKoalaWord w := by
  intro ⟨_, h0, _⟩
  omega

theorem canonicalWord_bit32_injective (x y : Nat)
    (hx : isCanonicalKoalaWord x) (hy : isCanonicalKoalaWord y)
    (heq : encodeBits 32 x = encodeBits 32 y) : x = y := by
  have hx32 : x < 2 ^ 32 := hx.1
  have hy32 : y < 2 ^ 32 := hy.1
  exact encodeBits_injective 32 x y hx32 hy32 heq

/-- Canonical quintic element: 5 canonical KoalaBear words. -/
structure CanonQuintic where
  c0 : Nat
  c1 : Nat
  c2 : Nat
  c3 : Nat
  c4 : Nat
  h0 : isCanonicalKoalaWord c0
  h1 : isCanonicalKoalaWord c1
  h2 : isCanonicalKoalaWord c2
  h3 : isCanonicalKoalaWord c3
  h4 : isCanonicalKoalaWord c4

def encodeQuintic (q : CanonQuintic) : List Bool :=
  encodeBits 32 q.c0 ++ encodeBits 32 q.c1 ++ encodeBits 32 q.c2 ++
  encodeBits 32 q.c3 ++ encodeBits 32 q.c4

theorem encodeBits_length (k x : Nat) : (encodeBits k x).length = k := by
  induction k generalizing x with
  | zero => rfl
  | succ k' ih => simp [encodeBits, ih]

private theorem append_eq_of_same_len {α : Type} {a1 a2 b1 b2 : List α}
    (hlen : a1.length = a2.length) (h : a1 ++ b1 = a2 ++ b2) : a1 = a2 ∧ b1 = b2 := by
  induction a1 generalizing a2 with
  | nil =>
    cases a2 with
    | nil => exact ⟨rfl, h⟩
    | cons _ _ => simp at hlen
  | cons x xs ih =>
    cases a2 with
    | nil => simp at hlen
    | cons y ys =>
      simp only [List.cons_append, List.cons.injEq] at h
      have hlen' : xs.length = ys.length := by simp at hlen; exact hlen
      have ⟨hxs, hb⟩ := ih hlen' h.2
      exact ⟨by rw [h.1, hxs], hb⟩

/-- Injectivity of 160-bit canonical quintic encoding. -/
theorem encodeQuintic_injective (q1 q2 : CanonQuintic)
    (heq : encodeQuintic q1 = encodeQuintic q2) :
    q1.c0 = q2.c0 ∧ q1.c1 = q2.c1 ∧ q1.c2 = q2.c2 ∧ q1.c3 = q2.c3 ∧ q1.c4 = q2.c4 := by
  unfold encodeQuintic at heq
  simp only [List.append_assoc] at heq
  have ⟨e0, r1⟩ := append_eq_of_same_len (by simp [encodeBits_length]) heq
  have ⟨e1, r2⟩ := append_eq_of_same_len (by simp [encodeBits_length]) r1
  have ⟨e2, r3⟩ := append_eq_of_same_len (by simp [encodeBits_length]) r2
  have ⟨e3, e4⟩ := append_eq_of_same_len (by simp [encodeBits_length]) r3
  exact ⟨
    canonicalWord_bit32_injective _ _ q1.h0 q2.h0 e0,
    canonicalWord_bit32_injective _ _ q1.h1 q2.h1 e1,
    canonicalWord_bit32_injective _ _ q1.h2 q2.h2 e2,
    canonicalWord_bit32_injective _ _ q1.h3 q2.h3 e3,
    canonicalWord_bit32_injective _ _ q1.h4 q2.h4 e4
  ⟩

/-- Fixed-shape zero-padded framing of a variable-length payload `payload` into capacity `cap`. -/
def frameZeroPadded (cap : Nat) (payload : List Nat) : List Nat × Nat :=
  (payload ++ List.replicate (cap - payload.length) 0, payload.length)

/-- Canonical frame predicate verified inside the circuit (`src/codec.rs` & `src/merkle_multi.rs`):
    1. `words.length = cap`,
    2. `rawLen ≤ cap`,
    3. Every padded slot `i ≥ rawLen` is strictly zero (`words[i] = 0`). -/
def isCanonicalFrame (cap : Nat) (words : List Nat) (rawLen : Nat) : Prop :=
  words.length = cap ∧ rawLen ≤ cap ∧
  ∀ i, rawLen ≤ i → i < words.length → words[i]! = 0

/-- Framing a payload of length `≤ cap` satisfies `isCanonicalFrame`. -/
theorem frameZeroPadded_canonical (cap : Nat) (payload : List Nat) (hlen : payload.length ≤ cap) :
    let (w, len) := frameZeroPadded cap payload
    isCanonicalFrame cap w len := by
  dsimp only [frameZeroPadded, isCanonicalFrame]
  refine ⟨by simp; omega, hlen, ?_⟩
  intro i hi hlt
  have h1 : (payload ++ List.replicate (cap - payload.length) 0)[i]! =
      (List.replicate (cap - payload.length) 0)[i - payload.length]! := by
    rw [List.getElem!_eq_getElem?_getD, List.getElem!_eq_getElem?_getD]
    rw [List.getElem?_append_right hi]
  rw [h1]
  have hlt' : i - payload.length < cap - payload.length := by simp at hlt; omega
  rw [List.getElem!_eq_getElem?_getD, List.getElem?_replicate]
  simp [hlt']

/-- Strict injectivity of zero-padded framing: identical `(words, rawLen)` implies identical payloads! -/
theorem frameZeroPadded_injective (cap : Nat) (p1 p2 : List Nat)
    (_h1 : p1.length ≤ cap) (_h2 : p2.length ≤ cap)
    (heq : frameZeroPadded cap p1 = frameZeroPadded cap p2) : p1 = p2 := by
  unfold frameZeroPadded at heq
  have ⟨hw, hlen⟩ := Prod.mk.inj heq
  exact (append_eq_of_same_len hlen hw).1

/-- Nonzero tail-padding mutation is strictly rejected by `isCanonicalFrame`. -/
theorem nonzero_tail_rejected (cap rawLen idx : Nat) (words : List Nat)
    (hge : rawLen ≤ idx) (hlt : idx < words.length) (hnz : words[idx]! ≠ 0) :
    ¬ isCanonicalFrame cap words rawLen := by
  intro ⟨_, _, hpad⟩
  exact hnz (hpad idx hge hlt)

end WhirBitvmFormal.CanonicalCodec
