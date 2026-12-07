/-!
# Statement-Binding & Authenticated Verifier-Key Composition

Formalizes the exact composition theorem for `StatementBinding::DynamicInput` +
`compute_statement_digest` + authenticated SPARK VK fixed-root binding in
`src/verifier.rs` and `src/spark_verifier.rs`:
1. Length-prefixed domain-separated statement encoding `encodeStatement(domain, pis)` is injective
   (eliminates variable-length / suffix ambiguity).
2. If the composite verifier circuit accepts `(vk, extStmt, extDigest, proof)` and the external
   statement digest matches a target statement `targetStmt`, then EITHER:
   - `proof.carriedStmt = targetStmt` AND `coreVerify(vk, targetStmt, proof)` holds AND
     `proof.fixedRoots = vk.fixedRoots`, OR
   - an explicit collision `(m1, m2)` with `m1 ≠ m2` and `H(m1) = H(m2)` is exhibited!

Zero `sorry`, zero custom axioms.
-/

namespace WhirBitvmFormal.StatementBinding

/-- Length-prefixed encoding `[domain.length] ++ domain ++ [pis.length] ++ pis`
    matching `compute_statement_digest` in `src/verifier.rs`. -/
def encodeStatement (domain : List Nat) (pis : List Nat) : List Nat :=
  domain.length :: domain ++ (pis.length :: pis)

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

/-- Exact injectivity of length-prefixed statement encoding across arbitrary domains and public inputs. -/
theorem encodeStatement_injective (d1 d2 p1 p2 : List Nat)
    (heq : encodeStatement d1 p1 = encodeStatement d2 p2) :
    d1 = d2 ∧ p1 = p2 := by
  unfold encodeStatement at heq
  simp only [List.cons_append, List.cons.injEq] at heq
  have ⟨hdlen, hrest⟩ := heq
  have ⟨hd, htail⟩ := append_eq_of_same_len hdlen hrest
  simp only [List.cons.injEq] at htail
  exact ⟨hd, htail.2⟩

/-- Abstract statement-binding + SPARK VK-binding verifier circuit specification. -/
structure VerifierSystem (VK Proof Digest : Type) where
  domain : List Nat
  hash : List Nat → Digest
  vkRoots : VK → List Nat
  proofCarriedStmt : Proof → List Nat
  proofCarriedRoots : Proof → List Nat
  coreVerify : VK → List Nat → Proof → Prop

/-- Composite in-circuit acceptance predicate (`verify_spartan_whir` / `verify_spark_spartan_whir`). -/
def compositeAccept {VK Proof Digest : Type}
    (S : VerifierSystem VK Proof Digest)
    (vk : VK) (extStmt : List Nat) (extDigest : Digest) (proof : Proof) : Prop :=
  S.proofCarriedStmt proof = extStmt ∧
  S.hash (encodeStatement S.domain extStmt) = extDigest ∧
  S.proofCarriedRoots proof = S.vkRoots vk ∧
  S.coreVerify vk extStmt proof

/-- Collision witness for `S.hash`. -/
def HashCollision {VK Proof Digest : Type} (S : VerifierSystem VK Proof Digest) : Prop :=
  ∃ m1 m2 : List Nat, m1 ≠ m2 ∧ S.hash m1 = S.hash m2

/-- **Main Statement-Binding Composition Theorem**:
    Suppose an external protocol commits to `targetStmt` via `targetDigest = H(encodeStatement(domain, targetStmt))`,
    and the verifier circuit accepts `(vk, extStmt, targetDigest, proof)`.
    Then EITHER:
    - `extStmt = targetStmt`, `proofCarriedStmt proof = targetStmt`, `proofCarriedRoots proof = vkRoots vk`,
      and `coreVerify vk targetStmt proof` all hold simultaneously (zero statement or VK substitution!), OR
    - an explicit hash collision in `S.hash` exists. -/
theorem statement_binding_soundness {VK Proof Digest : Type}
    (S : VerifierSystem VK Proof Digest)
    (vk : VK) (targetStmt extStmt : List Nat) (proof : Proof)
    (hacc : compositeAccept S vk extStmt (S.hash (encodeStatement S.domain targetStmt)) proof) :
    (extStmt = targetStmt ∧
     S.proofCarriedStmt proof = targetStmt ∧
     S.proofCarriedRoots proof = S.vkRoots vk ∧
     S.coreVerify vk targetStmt proof) ∨
    HashCollision S := by
  rcases hacc with ⟨hcarried, hdig, hroots, hcore⟩
  by_cases hst : extStmt = targetStmt
  · left
    subst hst
    exact ⟨rfl, hcarried, hroots, hcore⟩
  · right
    refine ⟨encodeStatement S.domain extStmt, encodeStatement S.domain targetStmt, ?_, hdig⟩
    intro hmsg
    exact hst (encodeStatement_injective _ _ _ _ hmsg).2

/-- Corollary: Under injective (collision-free) `S.hash`, statement substitution is impossible. -/
theorem no_statement_substitution_under_crhf {VK Proof Digest : Type}
    (S : VerifierSystem VK Proof Digest)
    (hcrhf : ¬ HashCollision S)
    (vk : VK) (targetStmt extStmt : List Nat) (proof : Proof)
    (hacc : compositeAccept S vk extStmt (S.hash (encodeStatement S.domain targetStmt)) proof) :
    extStmt = targetStmt ∧
    S.proofCarriedStmt proof = targetStmt ∧
    S.proofCarriedRoots proof = S.vkRoots vk ∧
    S.coreVerify vk targetStmt proof := by
  cases statement_binding_soundness S vk targetStmt extStmt proof hacc with
  | inl h => exact h
  | inr hcol => exact False.elim (hcrhf hcol)

end WhirBitvmFormal.StatementBinding
