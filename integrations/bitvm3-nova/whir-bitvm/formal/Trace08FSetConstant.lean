import Lean

/-!
An independent model of decoded SET_CONST_U0 successor fields.
Authentication and ROM selection are abstract and shared. No claim of
refinement of the Rust gate builder, hash function, or Bitcoin settlement.
-/
namespace Trace08F

structure State where
  step : Nat
  pc : Nat
  halted : Bool
  accOk : Bool
  proofCursor : Nat
  proofLen : Nat
  programId : Nat
  codeRoot : Nat
  tapeRoot : Nat
  statementRoot : Nat
  memRoot : Nat
  leaf24Hash : Nat
  transcript : Nat
  u0 : Nat
  uTail : Nat
  q : Nat
  r : Nat
  deriving DecidableEq, Repr

structure Inst where
  opcode : Nat
  flags : Nat
  aux : Nat
  imm0 : Nat
  nextPc : Nat
  deriving DecidableEq, Repr

def Guard (p : Nat) (i : Inst) : Prop :=
  i.opcode = 10 ∧ i.flags = 0 ∧ i.aux = 0 ∧ i.imm0 < p

def successor (s : State) (i : Inst) : State :=
  { s with step := s.step + 1, pc := i.nextPc, halted := false, u0 := i.imm0 }

def Fields (s n : State) (i : Inst) : Prop :=
  n.step = s.step + 1 ∧ n.pc = i.nextPc ∧ n.halted = false ∧
  n.accOk = s.accOk ∧ n.proofCursor = s.proofCursor ∧ n.proofLen = s.proofLen ∧
  n.programId = s.programId ∧ n.codeRoot = s.codeRoot ∧
  n.tapeRoot = s.tapeRoot ∧ n.statementRoot = s.statementRoot ∧
  n.memRoot = s.memRoot ∧ n.leaf24Hash = s.leaf24Hash ∧
  n.transcript = s.transcript ∧ n.u0 = i.imm0 ∧
  n.uTail = s.uTail ∧ n.q = s.q ∧ n.r = s.r

abbrev Common := State → State → Inst → Prop

def Native (auth : Common) (p : Nat) (s n : State) (i : Inst) : Prop :=
  auth s n i ∧ Guard p i ∧ n = successor s i

def Specialized (auth : Common) (p : Nat) (s n : State) (i : Inst) : Prop :=
  auth s n i ∧ Guard p i ∧ Fields s n i

-- The non-selected operation families are opaque in this model.
def Generic (auth other : Common) (p : Nat) (s n : State) (i : Inst) : Prop :=
  if i.opcode = 10 then Native auth p s n i else other s n i

theorem fields_iff_update (s n : State) (i : Inst) :
    Fields s n i ↔ n = successor s i := by
  cases s
  cases n
  simp [Fields, successor, State.mk.injEq]

theorem local_equivalence (auth : Common) (p : Nat) (s n : State) (i : Inst) :
    Native auth p s n i ↔ Specialized auth p s n i := by
  simp only [Native, Specialized, fields_iff_update]

theorem pinned_dispatch_equivalence (auth other : Common) (p : Nat)
    (s n : State) (i : Inst) (pin : i.opcode = 10) :
    Generic auth other p s n i ↔ Specialized auth p s n i := by
  rw [Generic, if_pos pin, local_equivalence]

theorem sticky_preserved (auth : Common) (p : Nat) (s n : State) (i : Inst)
    (ok : Specialized auth p s n i) :
    n.accOk = s.accOk := by
  have h := (fields_iff_update s n i).mp ok.2.2
  simpa [successor] using congrArg State.accOk h

theorem other_state_preserved (auth : Common) (p : Nat) (s n : State) (i : Inst)
    (ok : Specialized auth p s n i) :
    n.memRoot = s.memRoot ∧ n.transcript = s.transcript ∧
    n.leaf24Hash = s.leaf24Hash ∧ n.uTail = s.uTail ∧ n.q = s.q ∧ n.r = s.r := by
  have h := (fields_iff_update s n i).mp ok.2.2
  rw [h]
  simp [successor]

theorem mismatched_successor_rejected (auth : Common) (p : Nat)
    (s n : State) (i : Inst) (bad : n ≠ successor s i) :
    ¬ Specialized auth p s n i := by
  intro ok
  exact bad ((fields_iff_update s n i).mp ok.2.2)

theorem wrong_immediate_rejected (auth : Common) (p : Nat)
    (s n : State) (i : Inst) (bad : n.u0 ≠ i.imm0) :
    ¬ Specialized auth p s n i := by
  intro ok
  have h := (fields_iff_update s n i).mp ok.2.2
  apply bad
  simpa [successor] using congrArg State.u0 h

theorem noncanonical_rejected (auth : Common) (p : Nat)
    (s n : State) (i : Inst) (bad : ¬ i.imm0 < p) :
    ¬ Specialized auth p s n i := by
  intro ok
  exact bad ok.2.1.2.2.2

def sample : State :=
  ⟨1, 2, false, false, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15⟩

def sampleInst : Inst := ⟨10, 0, 0, 17, 3⟩

example : Specialized (fun _ _ _ => True) 31 sample (successor sample sampleInst) sampleInst := by
  simp [Specialized, Guard, fields_iff_update, sampleInst]

example : ¬ Specialized (fun _ _ _ => True) 31 sample
    { successor sample sampleInst with accOk := true } sampleInst := by
  apply mismatched_successor_rejected
  decide

#print axioms fields_iff_update
#print axioms local_equivalence
#print axioms pinned_dispatch_equivalence
#print axioms sticky_preserved
#print axioms other_state_preserved
#print axioms mismatched_successor_rejected
#print axioms wrong_immediate_rejected
#print axioms noncanonical_rejected

end Trace08F
