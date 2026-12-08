import WhirBitvmFormal.TraceBisection

/-!
# WHIR-BITVM-TRACE-04B Gate G4: Trace-VM V2 Instruction Authentication, Local Step Uniqueness, and Authenticated Dispute Preconditions

Formalizes the security and determinism invariants introduced in `WHIR-BITVM-TRACE-04B`
(`src/trace_vm_v2.rs`, `src/spark_program_v2.rs`, `src/trace_step_circuits_v2.rs`, `src/dispute_v2.rs`):

1. **Indexed Merkle Authentication & Non-Aliasing (`merkleFold_injective`, `verifyIndexedMerkle_unique`,
   `verifyIndexedMerkle_rejects_alias`, `code_rom_fetch_unique`)**:
   Under a collision-resistant compression function `compress`, fixed-depth bit-indexed Merkle
   verification (`idx < 2^depth`) uniquely pins both the leaf digest and authentication path, and
   rejects any out-of-range high-bit index alias (`idx ≥ 2^depth`). Applied to the depth-17
   instruction ROM (`CODE_DEPTH_V2 = 17`), each `pc < 2^17` authenticates at most ONE instruction.
2. **Domain-Separated Program Binding (`program_descriptor_encoding_injective`,
   `program_id_prevents_substitution`)**:
   Length-prefixed framing over `(relationId, profileId, vkDigest, codeRoot, codeLen, terminalPc, proofLen)`
   is injective, so under CRHF no relation, profile, VK, ROM, or proof-length substitution can
   preserve `programId`.
3. **Canonical Field Words, Checked Arithmetic & Bounds (`checkedAdd32_no_wraparound`,
   `checkedAdd32_rejects_overflow`, `noncanonical_koala_rejected`, `transcript_len_gt8_rejected`,
   `mem_addr_alias_rejected`)**:
   Models KoalaBear canonicality (`w < 2130706433`), overflow-checked 32-bit ALU addition,
   canonical transcript buffer lengths (`≤ 8`), and depth-14 memory address bounds (`< 2^14`).
4. **Trace-VM V2 Local Step Uniqueness (`validStepV2_unique`, `unprescribed_early_halt_impossible`,
   `unprescribed_opcode_impossible`, `sticky_reject_v2`, `terminal_accept_v2_exact`)**:
   Because the instruction is fetched solely from authenticated `codeRoot` at `prev.pc`, dynamic
   memory/tape addresses depend solely on committed `(prev, instr)`, and openings are authenticated
   against `memRoot` / `proofTapeRoot`, ANY committed `prev` admits at most ONE valid successor
   `next` (`validStepV2_unique`). Consequently, the legacy witness-selected early-halt attack
   (`tests/trace04_soundness.rs`) and unprescribed-opcode attacks are provably impossible!
5. **Bisection Composition with V2 Instruction-Authenticated Steps (`v2_bisection_isolates_unwitnessable_step`,
   `shz_k1_v2_shard0_bisection_le_23`, `shz_k1_v2_shard1_bisection_le_23`)**:
   Composing `TraceBisection.checkpoint_hash_bisection_soundness` with `validStepV2_unique` proves
   that any cheating operator claiming false terminal acceptance on a trace of length `T ≤ 2^23`
   (covering real SHZ `k=1` `shard0 = 7,152,329` and `shard1 = 7,177,597` steps) is isolated in
   `≤ 23` rounds to a step `t*` admitting NO valid V2 witness `w`.
6. **Authenticated Dispute Preconditions & Reorg-Aware Deadlines (`equivocation_requires_both_signed_roots`,
   `unauthenticated_challenger_never_slashes`, `reorg_invalidated_anchor_never_slashes`)**:
   Dual-root equivocation slashing requires valid signatures on BOTH conflicting roots, and any
   unauthenticated, replayed, premature, or reorg-orphaned challenge evaluates strictly to
   `challengeRejected`, NEVER `operatorSlashed`.

## Honest Refinement Boundary
These theorems prove security and uniqueness properties of the **modeled Trace-VM V2 ISA,
indexed Merkle rules, bisection composition, and authenticated dispute preconditions**
(`formal_model_verified = true`, zero `sorry`, zero custom axioms). Mechanized formal extraction
or translation validation proving equivalence between this Lean specification and the Rust
implementation (`src/trace_vm_v2.rs`), Boolean step circuits (`src/trace_step_circuits_v2.rs`),
and Bitcoin Script transactions (`scripts/regtest_trace04b_dispute.py`) is **NOT** claimed here
(`formal_implementation_refinement = false`); correspondence is verified empirically across two
independent real SHZ `k=1` proofs (`152` real op-signature steps) and `19` adversarial families.
-/

namespace WhirBitvmFormal.TraceV2Refinement

open WhirBitvmFormal.TraceBisection

-- ============================================================================
-- 1. Indexed Merkle Authentication & Non-Aliasing
-- ============================================================================

/-- Bit-addressed Merkle root fold matching `merkle_verify_indexed` in `src/trace_vm_v2.rs`
    and `scripts/trace04_indexed_merkle_reference.py`. -/
def merkleFold {Node : Type} (compress : Node → Node → Node) :
    Nat → Node → List Node → Node
  | _, acc, [] => acc
  | idx, acc, s :: rest =>
    let next := if idx % 2 = 0 then compress acc s else compress s acc
    merkleFold compress (idx / 2) next rest

/-- Injectivity (collision resistance) of the 2-to-1 Merkle compression function. -/
def CompressInjective {Node : Type} (compress : Node → Node → Node) : Prop :=
  ∀ a b c d : Node, compress a b = compress c d → a = c ∧ b = d

/-- **1a. Indexed Merkle Fold Injectivity**:
    For equal-length sibling paths at the same index `idx`, under an injective compression
    function `compress`, equal roots imply identical leaf digests AND identical sibling paths. -/
theorem merkleFold_injective {Node : Type}
    (compress : Node → Node → Node)
    (h_inj : CompressInjective compress) :
    ∀ (sibs1 sibs2 : List Node) (idx : Nat) (acc1 acc2 : Node),
      sibs1.length = sibs2.length →
      merkleFold compress idx acc1 sibs1 = merkleFold compress idx acc2 sibs2 →
      acc1 = acc2 ∧ sibs1 = sibs2 := by
  intro sibs1
  induction sibs1 with
  | nil =>
    intro sibs2 idx acc1 acc2 hlen heq
    cases sibs2 with
    | nil => exact ⟨heq, rfl⟩
    | cons _ _ => simp at hlen
  | cons s1 r1 ih =>
    intro sibs2 idx acc1 acc2 hlen heq
    cases sibs2 with
    | nil => simp at hlen
    | cons s2 r2 =>
      have hlen' : r1.length = r2.length := by simp at hlen; exact hlen
      dsimp [merkleFold] at heq
      have hstep := ih r2 (idx / 2)
        (if idx % 2 = 0 then compress acc1 s1 else compress s1 acc1)
        (if idx % 2 = 0 then compress acc2 s2 else compress s2 acc2)
        hlen' heq
      have hcomp := hstep.1
      have hr := hstep.2
      by_cases hp : idx % 2 = 0
      · simp only [if_pos hp] at hcomp
        have ⟨ha, hs⟩ := h_inj _ _ _ _ hcomp
        exact ⟨ha, by rw [hs, hr]⟩
      · simp only [if_neg hp] at hcomp
        have ⟨hs, ha⟩ := h_inj _ _ _ _ hcomp
        exact ⟨ha, by rw [hs, hr]⟩

/-- Fixed-depth bounded indexed Merkle verification (`idx < 2^depth` eliminates high-bit aliases). -/
def verifyIndexedMerkle {Node : Type}
    (compress : Node → Node → Node)
    (depth : Nat) (root : Node) (idx : Nat) (leaf : Node) (sibs : List Node) : Prop :=
  idx < 2 ^ depth ∧ sibs.length = depth ∧ merkleFold compress idx leaf sibs = root

/-- **1b. Indexed Merkle Lookup Uniqueness**:
    At a fixed `root`, `depth`, and `idx`, under injective `compress`, at most ONE `(leaf, sibs)`
    can satisfy `verifyIndexedMerkle`. -/
theorem verifyIndexedMerkle_unique {Node : Type}
    (compress : Node → Node → Node)
    (h_inj : CompressInjective compress)
    (depth : Nat) (root : Node) (idx : Nat)
    (leaf1 leaf2 : Node) (sibs1 sibs2 : List Node)
    (h1 : verifyIndexedMerkle compress depth root idx leaf1 sibs1)
    (h2 : verifyIndexedMerkle compress depth root idx leaf2 sibs2) :
    leaf1 = leaf2 ∧ sibs1 = sibs2 := by
  have hlen : sibs1.length = sibs2.length := by rw [h1.2.1, h2.2.1]
  have hroot : merkleFold compress idx leaf1 sibs1 = merkleFold compress idx leaf2 sibs2 := by
    rw [h1.2.2, h2.2.2]
  exact merkleFold_injective compress h_inj sibs1 sibs2 idx leaf1 leaf2 hlen hroot

/-- **1c. Out-of-Range Index Alias Rejection**:
    Any index `idx ≥ 2^depth` (e.g., high-bit alias `idx' = idx + 2^depth`) is unconditionally rejected. -/
theorem verifyIndexedMerkle_rejects_alias {Node : Type}
    (compress : Node → Node → Node)
    (depth : Nat) (root : Node) (idx : Nat) (leaf : Node) (sibs : List Node)
    (hge : 2 ^ depth ≤ idx) :
    ¬ verifyIndexedMerkle compress depth root idx leaf sibs := by
  intro hv
  exact Nat.not_lt_of_ge hge hv.1

/-- Depth constants matching `src/trace_vm_v2.rs`. -/
def CODE_DEPTH_V2 : Nat := 17
def MEM_DEPTH_V2 : Nat := 14
def PROOF_TAPE_DEPTH_V2 : Nat := 16

/-- **1d. Authenticated Code ROM Fetch Uniqueness (`CODE_DEPTH_V2 = 17`)**:
    Under injective `compress` and `instrHash`, a pinned `codeRoot` uniquely determines the
    authenticated instruction at any program counter `pc < 2^17`. -/
theorem code_rom_fetch_unique {Node Instr : Type}
    (compress : Node → Node → Node)
    (instrHash : Instr → Node)
    (h_comp : CompressInjective compress)
    (h_leaf : ∀ i1 i2 : Instr, instrHash i1 = instrHash i2 → i1 = i2)
    (codeRoot : Node) (pc : Nat)
    (i1 i2 : Instr) (s1 s2 : List Node)
    (h1 : verifyIndexedMerkle compress CODE_DEPTH_V2 codeRoot pc (instrHash i1) s1)
    (h2 : verifyIndexedMerkle compress CODE_DEPTH_V2 codeRoot pc (instrHash i2) s2) :
    i1 = i2 := by
  have huniq := verifyIndexedMerkle_unique compress h_comp CODE_DEPTH_V2 codeRoot pc
    (instrHash i1) (instrHash i2) s1 s2 h1 h2
  exact h_leaf i1 i2 huniq.1

-- ============================================================================
-- 2. Domain-Separated Program Binding (`ProgramDescriptorV2`)
-- ============================================================================

/-- Canonical descriptor fields bound into `program_id` (`ProgramDescriptorV2` in `trace_vm_v2.rs`). -/
structure ProgramDescriptorV2 where
  relationId : List Nat
  profileId  : List Nat
  vkDigest   : List Nat
  codeRoot   : List Nat
  codeLen    : Nat
  terminalPc : Nat
  proofLen   : Nat
  deriving DecidableEq, Repr

private def frameList (xs : List Nat) : List Nat := xs.length :: xs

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

private theorem frameList_append_inj (x1 x2 t1 t2 : List Nat)
    (h : frameList x1 ++ t1 = frameList x2 ++ t2) : x1 = x2 ∧ t1 = t2 := by
  unfold frameList at h
  simp only [List.cons_append, List.cons.injEq] at h
  exact append_eq_of_same_len h.1 h.2

/-- Canonical length-prefixed framing of `ProgramDescriptorV2`. -/
def encodeProgramDescriptor (d : ProgramDescriptorV2) : List Nat :=
  frameList d.relationId ++
  frameList d.profileId ++
  frameList d.vkDigest ++
  frameList d.codeRoot ++
  [d.codeLen, d.terminalPc, d.proofLen]

/-- **2a. Program Descriptor Encoding Injectivity**:
    No two distinct `ProgramDescriptorV2` records share the same canonical encoding. -/
theorem program_descriptor_encoding_injective (d1 d2 : ProgramDescriptorV2)
    (h : encodeProgramDescriptor d1 = encodeProgramDescriptor d2) :
    d1 = d2 := by
  unfold encodeProgramDescriptor at h
  simp only [List.append_assoc] at h
  have ⟨hrel, h1⟩ := frameList_append_inj _ _ _ _ h
  have ⟨hprof, h2⟩ := frameList_append_inj _ _ _ _ h1
  have ⟨hvk, h3⟩ := frameList_append_inj _ _ _ _ h2
  have ⟨hcr, h4⟩ := frameList_append_inj _ _ _ _ h3
  simp only [List.cons.injEq] at h4
  cases d1; cases d2
  simp only at hrel hprof hvk hcr h4
  subst hrel; subst hprof; subst hvk; subst hcr
  rcases h4 with ⟨hcl, htpc, hpl, _⟩
  subst hcl; subst htpc; subst hpl
  rfl

/-- **2b. Program Binding Prevents Relation / Profile / VK / ROM Substitution Under CRHF**. -/
theorem program_id_prevents_substitution {Digest : Type}
    (hash : List Nat → Digest)
    (h_crhf : ∀ m1 m2 : List Nat, hash m1 = hash m2 → m1 = m2)
    (d1 d2 : ProgramDescriptorV2)
    (h_eq : hash (encodeProgramDescriptor d1) = hash (encodeProgramDescriptor d2)) :
    d1 = d2 :=
  program_descriptor_encoding_injective d1 d2 (h_crhf _ _ h_eq)

-- ============================================================================
-- 3. Canonical KoalaBear Field Words, Checked Arithmetic, and Bounds
-- ============================================================================

/-- KoalaBear prime modulus `P = 2^31 - 2^24 + 1 = 2,130,706,433`. -/
def KOALA_P : Nat := 2130706433

/-- Canonical KoalaBear field-word predicate (`w < P`, matching `is_canonical_koala`). -/
def isCanonicalKoala (w : Nat) : Bool := decide (w < KOALA_P)

/-- Checked 32-bit unsigned addition matching `ALU_ADD` in `src/trace_vm_v2.rs`. -/
def checkedAdd32 (a b : Nat) : Option Nat :=
  if a + b < 2 ^ 32 then some (a + b) else none

/-- Canonical transcript duplex buffer length bound (`len ≤ 8`, matching `TR_SLOT_IO`). -/
def isValidTranscriptLen (len : Nat) : Bool := decide (len ≤ 8)

/-- Authenticated memory address bound (`addr < 2^14`, matching `MEM_DEPTH_V2 = 14`). -/
def isValidMemAddr (addr : Nat) : Bool := decide (addr < 2 ^ MEM_DEPTH_V2)

theorem noncanonical_koala_rejected (w : Nat) (hge : KOALA_P ≤ w) :
    isCanonicalKoala w = false := by
  unfold isCanonicalKoala
  simp [Nat.not_lt_of_ge hge]

theorem checkedAdd32_no_wraparound (a b r : Nat) (h : checkedAdd32 a b = some r) :
    r = a + b ∧ r < 2 ^ 32 := by
  unfold checkedAdd32 at h
  by_cases hlt : a + b < 2 ^ 32
  · simp only [if_pos hlt, Option.some.injEq] at h
    exact ⟨h.symm, h ▸ hlt⟩
  · simp only [if_neg hlt] at h
    cases h

theorem checkedAdd32_rejects_overflow (a b : Nat) (hovf : 2 ^ 32 ≤ a + b) :
    checkedAdd32 a b = none := by
  unfold checkedAdd32
  simp [Nat.not_lt_of_ge hovf]

theorem transcript_len_gt8_rejected (len : Nat) (hgt : 8 < len) :
    isValidTranscriptLen len = false := by
  unfold isValidTranscriptLen
  have : ¬ (len ≤ 8) := by omega
  simp [this]

theorem mem_addr_alias_rejected (addr : Nat) (hge : 2 ^ MEM_DEPTH_V2 ≤ addr) :
    isValidMemAddr addr = false := by
  unfold isValidMemAddr
  simp [Nat.not_lt_of_ge hge]

-- ============================================================================
-- 4. Trace-VM V2 State, Instruction-Authenticated Transition & Local Uniqueness
-- ============================================================================

/-- Committed Trace-VM V2 machine state (`VmHeaderV2` + `VmRegsV2` digest). -/
structure StateV2 (Node : Type) where
  programId     : Node
  codeRoot      : Node
  proofTapeRoot : Node
  proofLen      : Nat
  codeLen       : Nat
  terminalPc    : Nat
  stepIndex     : Nat
  pc            : Nat
  halted        : Bool
  accOk         : Bool
  memRoot       : Node
  cursor        : Nat
  regState      : Node

/-- Pinned ROM instruction fetched exclusively at `prev.pc`. -/
structure InstrV2 where
  opcode    : Nat
  stepKind  : StepKind
  imm       : Nat
  isHalt    : Bool
  readsMem  : Bool
  readsTape : Bool
  deriving DecidableEq, Repr

/-- Witness supplied to a V2 local transition verifier: Merkle openings ONLY (zero free opcodes!). -/
structure StepWitnessV2 (Node : Type) where
  instr    : InstrV2
  codeSibs : List Node
  memWord  : Option Nat
  memSibs  : List Node
  tapeWord : Option Nat
  tapeSibs : List Node

/-- Pure deterministic ISA semantics for Trace-VM V2 with explicit safety invariants. -/
structure V2IsaSemantics (Node : Type) where
  memAddr       : StateV2 Node → InstrV2 → Nat
  tapeIdx       : StateV2 Node → InstrV2 → Nat
  evalInstr     : StateV2 Node → InstrV2 → Option Nat → Option Nat → StateV2 Node
  h_step_inc    : ∀ s i m t, (evalInstr s i m t).stepIndex = s.stepIndex + 1
  h_sticky_rej  : ∀ s i m t, s.accOk = false → (evalInstr s i m t).accOk = false
  h_halt_gated  : ∀ s i m t, i.isHalt = false → (evalInstr s i m t).halted = false

/-- Instruction-authenticated local transition predicate (`verify_step_v2_native` / V2 circuits). -/
def ValidStepV2 {Node : Type}
    (compress : Node → Node → Node)
    (instrHash : InstrV2 → Node)
    (wordHash : Nat → Node)
    (sem : V2IsaSemantics Node)
    (prev next : StateV2 Node)
    (w : StepWitnessV2 Node) : Prop :=
  prev.halted = false ∧
  prev.pc < prev.codeLen ∧
  prev.codeLen ≤ 2 ^ CODE_DEPTH_V2 ∧
  verifyIndexedMerkle compress CODE_DEPTH_V2 prev.codeRoot prev.pc (instrHash w.instr) w.codeSibs ∧
  (if w.instr.readsMem then
     ∃ v : Nat, w.memWord = some v ∧ isCanonicalKoala v = true ∧
       verifyIndexedMerkle compress MEM_DEPTH_V2 prev.memRoot
         (sem.memAddr prev w.instr) (wordHash v) w.memSibs
   else w.memWord = none) ∧
  (if w.instr.readsTape then
     ∃ v : Nat, w.tapeWord = some v ∧ isCanonicalKoala v = true ∧
       prev.cursor < prev.proofLen ∧
       verifyIndexedMerkle compress PROOF_TAPE_DEPTH_V2 prev.proofTapeRoot
         (sem.tapeIdx prev w.instr) (wordHash v) w.tapeSibs
   else w.tapeWord = none) ∧
  next = sem.evalInstr prev w.instr w.memWord w.tapeWord

/-- **4a. Trace-VM V2 Local Step Uniqueness (Main G4 Soundness Theorem)**:
    Under injective Merkle `compress`, `instrHash`, and `wordHash`, ANY committed state `prev`
    admits AT MOST ONE valid successor state `next` across ALL possible witnesses! -/
theorem validStepV2_unique {Node : Type}
    (compress : Node → Node → Node)
    (instrHash : InstrV2 → Node)
    (wordHash : Nat → Node)
    (sem : V2IsaSemantics Node)
    (h_comp : CompressInjective compress)
    (h_ih : ∀ i1 i2 : InstrV2, instrHash i1 = instrHash i2 → i1 = i2)
    (h_wh : ∀ v1 v2 : Nat, wordHash v1 = wordHash v2 → v1 = v2)
    (prev next1 next2 : StateV2 Node)
    (w1 w2 : StepWitnessV2 Node)
    (hv1 : ValidStepV2 compress instrHash wordHash sem prev next1 w1)
    (hv2 : ValidStepV2 compress instrHash wordHash sem prev next2 w2) :
    w1.instr = w2.instr ∧ w1.memWord = w2.memWord ∧ w1.tapeWord = w2.tapeWord ∧ next1 = next2 := by
  rcases hv1 with ⟨_, _, _, hcode1, hmem1, htape1, hnext1⟩
  rcases hv2 with ⟨_, _, _, hcode2, hmem2, htape2, hnext2⟩
  have hi : w1.instr = w2.instr :=
    code_rom_fetch_unique compress instrHash h_comp h_ih prev.codeRoot prev.pc
      w1.instr w2.instr w1.codeSibs w2.codeSibs hcode1 hcode2
  have hm : w1.memWord = w2.memWord := by
    rw [← hi] at hmem2
    cases hrm : w1.instr.readsMem
    · simp only [hrm, Bool.false_eq_true, ↓reduceIte] at hmem1 hmem2
      rw [hmem1, hmem2]
    · simp only [hrm, ↓reduceIte] at hmem1 hmem2
      rcases hmem1 with ⟨v1, hw1, _, hmp1⟩
      rcases hmem2 with ⟨v2, hw2, _, hmp2⟩
      have huniq := verifyIndexedMerkle_unique compress h_comp MEM_DEPTH_V2 prev.memRoot
        (sem.memAddr prev w1.instr) (wordHash v1) (wordHash v2) w1.memSibs w2.memSibs hmp1 hmp2
      have hv : v1 = v2 := h_wh v1 v2 huniq.1
      rw [hw1, hw2, hv]
  have ht : w1.tapeWord = w2.tapeWord := by
    rw [← hi] at htape2
    cases hrt : w1.instr.readsTape
    · simp only [hrt, Bool.false_eq_true, ↓reduceIte] at htape1 htape2
      rw [htape1, htape2]
    · simp only [hrt, ↓reduceIte] at htape1 htape2
      rcases htape1 with ⟨v1, hw1, _, _, htp1⟩
      rcases htape2 with ⟨v2, hw2, _, _, htp2⟩
      have huniq := verifyIndexedMerkle_unique compress h_comp PROOF_TAPE_DEPTH_V2 prev.proofTapeRoot
        (sem.tapeIdx prev w1.instr) (wordHash v1) (wordHash v2) w1.tapeSibs w2.tapeSibs htp1 htp2
      have hv : v1 = v2 := h_wh v1 v2 huniq.1
      rw [hw1, hw2, hv]
  refine ⟨hi, hm, ht, ?_⟩
  rw [hnext1, hnext2, hi, hm, ht]

/-- **4b. Unprescribed Early Halt Is Impossible**:
    Directly closes the historical `tests/trace04_soundness.rs` vulnerability: if the pinned
    instruction at `prev.pc` has `isHalt = false`, NO witness can validly transition to `halted = true`. -/
theorem unprescribed_early_halt_impossible {Node : Type}
    (compress : Node → Node → Node)
    (instrHash : InstrV2 → Node)
    (wordHash : Nat → Node)
    (sem : V2IsaSemantics Node)
    (h_comp : CompressInjective compress)
    (h_ih : ∀ i1 i2 : InstrV2, instrHash i1 = instrHash i2 → i1 = i2)
    (prev next : StateV2 Node)
    (pinnedInstr : InstrV2) (pinnedSibs : List Node)
    (h_pinned : verifyIndexedMerkle compress CODE_DEPTH_V2 prev.codeRoot prev.pc
                  (instrHash pinnedInstr) pinnedSibs)
    (h_not_halt : pinnedInstr.isHalt = false)
    (w : StepWitnessV2 Node)
    (hv : ValidStepV2 compress instrHash wordHash sem prev next w) :
    next.halted = false := by
  rcases hv with ⟨_, _, _, hcode, _, _, hnext⟩
  have hi : w.instr = pinnedInstr :=
    code_rom_fetch_unique compress instrHash h_comp h_ih prev.codeRoot prev.pc
      w.instr pinnedInstr w.codeSibs pinnedSibs hcode h_pinned
  rw [hnext, hi]
  exact sem.h_halt_gated prev pinnedInstr w.memWord w.tapeWord h_not_halt

/-- **4c. Unprescribed Opcode Substitution Is Impossible**:
    A witness claiming any opcode distinct from the ROM-authenticated instruction at `prev.pc`
    is unconditionally rejected. -/
theorem unprescribed_opcode_impossible {Node : Type}
    (compress : Node → Node → Node)
    (instrHash : InstrV2 → Node)
    (wordHash : Nat → Node)
    (sem : V2IsaSemantics Node)
    (h_comp : CompressInjective compress)
    (h_ih : ∀ i1 i2 : InstrV2, instrHash i1 = instrHash i2 → i1 = i2)
    (prev next : StateV2 Node)
    (pinnedInstr : InstrV2) (pinnedSibs : List Node)
    (h_pinned : verifyIndexedMerkle compress CODE_DEPTH_V2 prev.codeRoot prev.pc
                  (instrHash pinnedInstr) pinnedSibs)
    (w : StepWitnessV2 Node)
    (hv : ValidStepV2 compress instrHash wordHash sem prev next w) :
    w.instr.opcode = pinnedInstr.opcode := by
  rcases hv with ⟨_, _, _, hcode, _, _, _⟩
  have hi : w.instr = pinnedInstr :=
    code_rom_fetch_unique compress instrHash h_comp h_ih prev.codeRoot prev.pc
      w.instr pinnedInstr w.codeSibs pinnedSibs hcode h_pinned
  rw [hi]

/-- **4d. Sticky Rejection Latch Preservation**:
    Once `prev.accOk = false`, EVERY valid subsequent V2 transition preserves `next.accOk = false`. -/
theorem sticky_reject_v2 {Node : Type}
    (compress : Node → Node → Node)
    (instrHash : InstrV2 → Node)
    (wordHash : Nat → Node)
    (sem : V2IsaSemantics Node)
    (prev next : StateV2 Node) (w : StepWitnessV2 Node)
    (hv : ValidStepV2 compress instrHash wordHash sem prev next w)
    (hrej : prev.accOk = false) :
    next.accOk = false := by
  rcases hv with ⟨_, _, _, _, _, _, hnext⟩
  rw [hnext]
  exact sem.h_sticky_rej prev w.instr w.memWord w.tapeWord hrej

/-- **4e. Exact Terminal Acceptance Condition (`TerminalAcceptV2`)**:
    Requires halted state, sticky `accOk = true`, exact `terminalPc`, AND exact proof-tape
    consumption (`cursor = proofLen`, zero trailing proof bytes). -/
def TerminalAcceptV2 {Node : Type} (s : StateV2 Node) : Prop :=
  s.halted = true ∧ s.accOk = true ∧ s.pc = s.terminalPc ∧ s.cursor = s.proofLen

theorem trailing_proof_bytes_reject_terminal {Node : Type} (s : StateV2 Node)
    (htrail : s.cursor < s.proofLen) :
    ¬ TerminalAcceptV2 s := by
  intro hacc
  exact Nat.ne_of_lt htrail hacc.2.2.2

theorem rejected_latch_rejects_terminal {Node : Type} (s : StateV2 Node)
    (hrej : s.accOk = false) :
    ¬ TerminalAcceptV2 s := by
  intro hacc
  have : false = true := by rw [← hrej, hacc.2.1]
  cases this

-- ============================================================================
-- 5. Bisection Composition with Instruction-Authenticated V2 Local Transitions
-- ============================================================================

/-- Concrete round-bound instantiations for BOTH real SHZ `k = 1` V2 traces (`≤ 23` rounds). -/
theorem shz_k1_v2_shard0_bisection_le_23 : 7152329 ≤ 2 ^ 23 := by decide
theorem shz_k1_v2_shard1_bisection_le_23 : 7177597 ≤ 2 ^ 23 := by decide

/-- **5a. End-to-End V2 Bisection Soundness Composition**:
    Suppose `honestStep` is witnessed by `ValidStepV2` at every honest checkpoint `t < T`.
    If a cheating operator commits to trace `A` agreeing on `hash (A 0) = hash init` but
    diverging at `T` (`hash (A T) ≠ hash (honestTrace init honestStep T)`), then binary bisection
    over checkpoint hashes isolates `t* < T` in `≤ k` rounds such that **NO witness `w`** can
    satisfy `ValidStepV2 ... (A t*) (A (t* + 1)) w`! -/
theorem v2_bisection_isolates_unwitnessable_step {Node Digest : Type} [DecidableEq Digest]
    (compress : Node → Node → Node)
    (instrHash : InstrV2 → Node)
    (wordHash : Nat → Node)
    (sem : V2IsaSemantics Node)
    (h_comp : CompressInjective compress)
    (h_ih : ∀ i1 i2 : InstrV2, instrHash i1 = instrHash i2 → i1 = i2)
    (h_wh : ∀ v1 v2 : Nat, wordHash v1 = wordHash v2 → v1 = v2)
    (ckptHash : StateV2 Node → Digest)
    (h_ckpt_inj : ∀ s1 s2 : StateV2 Node, ckptHash s1 = ckptHash s2 → s1 = s2)
    (init : StateV2 Node)
    (honestStep : Nat → StateV2 Node → StateV2 Node)
    (h_honest_witnessed : ∀ t : Nat,
      ∃ w : StepWitnessV2 Node,
        ValidStepV2 compress instrHash wordHash sem
          (honestTrace init honestStep t)
          (honestTrace init honestStep (t + 1)) w)
    (A : Nat → StateV2 Node) (T k : Nat)
    (hTpos : 0 < T)
    (hTbound : T ≤ 2 ^ k)
    (h0 : ckptHash (A 0) = ckptHash init)
    (hfalse : ckptHash (A T) ≠ ckptHash (honestTrace init honestStep T)) :
    let res := runBisection (fun t => ckptHash (A t))
                            (fun t => ckptHash (honestTrace init honestStep t)) 0 T
    res.1 < T ∧
    A res.1 = honestTrace init honestStep res.1 ∧
    (∀ w : StepWitnessV2 Node, ¬ ValidStepV2 compress instrHash wordHash sem (A res.1) (A (res.1 + 1)) w) ∧
    res.2 ≤ k := by
  have hbis := checkpoint_hash_bisection_soundness ckptHash h_ckpt_inj init honestStep A T k
    hTpos hTbound h0 hfalse
  refine ⟨hbis.1, hbis.2.1, ?_, hbis.2.2.2⟩
  intro w hbad_w
  let tstar := (runBisection (fun t => ckptHash (A t))
                             (fun t => ckptHash (honestTrace init honestStep t)) 0 T).1
  have ⟨wh, hhon_w⟩ := h_honest_witnessed tstar
  have hprev_eq : A tstar = honestTrace init honestStep tstar := hbis.2.1
  rw [hprev_eq] at hbad_w
  have huniq := validStepV2_unique compress instrHash wordHash sem h_comp h_ih h_wh
    (honestTrace init honestStep tstar) (A (tstar + 1)) (honestTrace init honestStep (tstar + 1))
    w wh hbad_w hhon_w
  have hvalid : ValidLocalStep honestStep A tstar := by
    unfold ValidLocalStep
    rw [huniq.2.2.2, hprev_eq]
    rfl
  exact hbis.2.2.1 hvalid

-- ============================================================================
-- 6. Authenticated Dispute Preconditions & Reorg-Aware Deadlines (`dispute_v2.rs`)
-- ============================================================================

/-- Authenticated G2 dispute preconditions (`src/dispute_v2.rs`). -/
structure AuthPreconditionsV2 where
  challengerSigValid   : Bool
  operatorSigValid     : Bool
  programAndSessionOk  : Bool
  exactSizeMerkleValid : Bool
  notReplayed          : Bool
  chainConfirmed       : Bool
  notReorged           : Bool
  chainDeadlineOk      : Bool
  deriving DecidableEq, Repr

def authPreconditionsValidV2 (p : AuthPreconditionsV2) : Bool :=
  p.challengerSigValid && p.operatorSigValid && p.programAndSessionOk &&
  p.exactSizeMerkleValid && p.notReplayed && p.chainConfirmed &&
  p.notReorged && p.chainDeadlineOk

def adjudicateV2 (p : AuthPreconditionsV2) (operatorViolated : Bool) : Verdict :=
  if !authPreconditionsValidV2 p then
    Verdict.challengeRejected
  else if operatorViolated then
    Verdict.operatorSlashed
  else
    Verdict.operatorHonest

/-- **6a. Unauthenticated, Forged, Replayed, or Premature Challenger Never Slashes**. -/
theorem unauthenticated_challenger_never_slashes (p : AuthPreconditionsV2) (opViolated : Bool)
    (hbad : authPreconditionsValidV2 p = false) :
    adjudicateV2 p opViolated = Verdict.challengeRejected ∧
    adjudicateV2 p opViolated ≠ Verdict.operatorSlashed := by
  simp [adjudicateV2, hbad]

/-- **6b. Reorg-Orphaned Chain Anchor Fails Closed (Never Slashes Honest Operator)**:
    Matches `ChainStateTracker::apply_reorg` in `src/dispute_v2.rs`. -/
theorem reorg_invalidated_anchor_never_slashes (p : AuthPreconditionsV2) (opViolated : Bool)
    (hreorg : p.notReorged = false) :
    adjudicateV2 p opViolated = Verdict.challengeRejected ∧
    adjudicateV2 p opViolated ≠ Verdict.operatorSlashed := by
  have hbad : authPreconditionsValidV2 p = false := by
    unfold authPreconditionsValidV2
    simp [hreorg]
  exact unauthenticated_challenger_never_slashes p opViolated hbad

/-- Dual-root equivocation adjudicator (`evaluate_assertion_equivocation_v2` in `src/dispute_v2.rs`). -/
def adjudicateEquivocationV2 (sig1Valid sig2Valid rootsDistinct sameSession : Bool) : Verdict :=
  if sig1Valid && sig2Valid && rootsDistinct && sameSession then
    Verdict.operatorSlashed
  else
    Verdict.challengeRejected

/-- **6c. Dual-Root Equivocation Requires Valid Signatures on BOTH Conflicting Roots**:
    An unauthenticated or forged second root can NEVER slash an operator for equivocation. -/
theorem equivocation_requires_both_signed_roots
    (sig1Valid sig2Valid rootsDistinct sameSession : Bool)
    (hmissing : sig1Valid = false ∨ sig2Valid = false ∨ rootsDistinct = false ∨ sameSession = false) :
    adjudicateEquivocationV2 sig1Valid sig2Valid rootsDistinct sameSession = Verdict.challengeRejected ∧
    adjudicateEquivocationV2 sig1Valid sig2Valid rootsDistinct sameSession ≠ Verdict.operatorSlashed := by
  rcases hmissing with h | h | h | h <;> simp [adjudicateEquivocationV2, h]

end WhirBitvmFormal.TraceV2Refinement
