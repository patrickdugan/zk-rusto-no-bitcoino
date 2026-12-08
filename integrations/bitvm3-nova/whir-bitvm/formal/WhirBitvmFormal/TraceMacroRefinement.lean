import WhirBitvmFormal.TraceV2Refinement

/-!
# TRACE-05C: bounded macro paths and chronological RAM

This tranche gives a reference relation for an exact expansion into V2 microsteps.
It proves properties of that relation and of an executable abstract RAM log.
It does not establish that a fused Rust circuit or Bitcoin Script implements the
relation. That direction is a separate refinement obligation.
-/

namespace WhirBitvmFormal.TraceMacroRefinement

open WhirBitvmFormal.TraceV2Refinement

variable {S W : Type}

/-- Each witness must authorize the actual transition from the previous state.
The intermediate state is shared by both adjoining transitions. -/
def ValidPath (step : S → S → W → Prop) : S → List W → S → Prop
  | start, [], finish => finish = start
  | start, w :: ws, finish =>
    ∃ mid, step start mid w ∧ ValidPath step mid ws finish

theorem path_append (step : S → S → W → Prop) (xs : List W) :
    ∀ (start mid finish : S) (ys : List W),
      ValidPath step start xs mid →
      ValidPath step mid ys finish →
      ValidPath step start (xs ++ ys) finish := by
  induction xs with
  | nil =>
    intro start mid finish ys hx hy
    change mid = start at hx
    subst mid
    simpa using hy
  | cons x xs ih =>
    intro start mid finish ys hx hy
    change (∃ a, step start a x ∧ ValidPath step a xs mid) at hx
    rcases hx with ⟨a, ha, ht⟩
    change ∃ a, step start a x ∧ ValidPath step a (xs ++ ys) finish
    exact ⟨a, ha, ih a mid finish ys ht hy⟩

theorem path_split (step : S → S → W → Prop) (xs : List W) :
    ∀ (start finish : S) (ys : List W),
      ValidPath step start (xs ++ ys) finish →
      ∃ mid, ValidPath step start xs mid ∧ ValidPath step mid ys finish := by
  induction xs with
  | nil =>
    intro start finish ys h
    exact ⟨start, rfl, by simpa using h⟩
  | cons x xs ih =>
    intro start finish ys h
    change (∃ a, step start a x ∧ ValidPath step a (xs ++ ys) finish) at h
    rcases h with ⟨a, ha, ht⟩
    rcases ih a finish ys ht with ⟨mid, hp, hs⟩
    refine ⟨mid, ?_, hs⟩
    exact ⟨a, ha, hp⟩

/-- An arbitrary interior microstep of an accepted macro has a valid local
transition, with a prefix and suffix that share its actual endpoints. -/
theorem path_exposes_interior (step : S → S → W → Prop)
    (xs ys : List W) (w : W) (start finish : S)
    (h : ValidPath step start (xs ++ (w :: ys)) finish) :
    ∃ a b, ValidPath step start xs a ∧ step a b w ∧
      ValidPath step b ys finish := by
  rcases path_split step xs start finish (w :: ys) h with ⟨a, ha, ht⟩
  change (∃ b, step a b w ∧ ValidPath step b ys finish) at ht
  rcases ht with ⟨b, hb, hs⟩
  exact ⟨a, b, ha, hb, hs⟩

theorem path_rejects_invalid_interior (step : S → S → W → Prop)
    (xs ys : List W) (w : W) (start finish : S)
    (hbad : ∀ a b, ValidPath step start xs a → ¬ step a b w) :
    ¬ ValidPath step start (xs ++ (w :: ys)) finish := by
  intro h
  rcases path_exposes_interior step xs ys w start finish h with ⟨a, b, ha, hb, _⟩
  exact hbad a b ha hb

/-- Witnesses may differ, but locally deterministic transitions give a unique
endpoint for paths of the same exact microstep count. -/
theorem path_endpoint_unique (step : S → S → W → Prop)
    (hdet : ∀ (s a b : S) (x y : W), step s a x → step s b y → a = b)
    (xs : List W) :
    ∀ (ys : List W) (start a b : S), xs.length = ys.length →
      ValidPath step start xs a → ValidPath step start ys b → a = b := by
  induction xs with
  | nil =>
    intro ys start a b hlen ha hb
    cases ys with
    | nil =>
      change a = start at ha
      change b = start at hb
      exact ha.trans hb.symm
    | cons _ _ => simp at hlen
  | cons x xs ih =>
    intro ys start a b hlen ha hb
    cases ys with
    | nil => simp at hlen
    | cons y ys =>
      have hlen' : xs.length = ys.length := by
        simpa using hlen
      change (∃ u, step start u x ∧ ValidPath step u xs a) at ha
      change (∃ v, step start v y ∧ ValidPath step v ys b) at hb
      rcases ha with ⟨u, hu, ht₁⟩
      rcases hb with ⟨v, hv, ht₂⟩
      have heq : u = v := hdet start u v x y hu hv
      subst v
      exact ih ys u a b hlen' ht₁ ht₂

theorem path_preserves (step : S → S → W → Prop) (P : S → Prop)
    (hstep : ∀ (a b : S) (w : W), step a b w → P a → P b)
    (xs : List W) :
    ∀ (start finish : S), ValidPath step start xs finish → P start → P finish := by
  induction xs with
  | nil =>
    intro start finish h hp
    change finish = start at h
    rw [h]
    exact hp
  | cons x xs ih =>
    intro start finish h hp
    change (∃ mid, step start mid x ∧ ValidPath step mid xs finish) at h
    rcases h with ⟨mid, hs, ht⟩
    exact ih mid finish ht (hstep start mid x hs hp)

theorem path_index_delta (step : S → S → W → Prop) (idx : S → Nat)
    (hinc : ∀ (a b : S) (w : W), step a b w → idx b = idx a + 1)
    (xs : List W) :
    ∀ (start finish : S), ValidPath step start xs finish →
      idx finish = idx start + xs.length := by
  induction xs with
  | nil =>
    intro start finish h
    change finish = start at h
    simp [h]
  | cons x xs ih =>
    intro start finish h
    change (∃ mid, step start mid x ∧ ValidPath step mid xs finish) at h
    rcases h with ⟨mid, hs, ht⟩
    have hi := hinc start mid x hs
    have hj := ih mid finish ht
    simp only [List.length_cons]
    omega

/-- The declared count is positive, bounded and exactly the length of the
authenticated micro-witness path. The caller must independently pin the bound
and count as part of the prescribed macro descriptor. -/
def BoundedMacro (step : S → S → W → Prop) (bound count : Nat)
    (start finish : S) (ws : List W) : Prop :=
  0 < count ∧ count ≤ bound ∧ ws.length = count ∧ ValidPath step start ws finish

theorem macro_rejects_bad_count (step : S → S → W → Prop) (bound count : Nat)
    (start finish : S) (ws : List W) (hbad : ws.length ≠ count) :
    ¬ BoundedMacro step bound count start finish ws := by
  intro h
  exact hbad h.2.2.1

theorem macro_rejects_zero_count (step : S → S → W → Prop) (bound : Nat)
    (start finish : S) (ws : List W) :
    ¬ BoundedMacro step bound 0 start finish ws := by
  intro h
  exact Nat.not_lt_zero 0 h.1

theorem macro_rejects_overbound (step : S → S → W → Prop) (bound count : Nat)
    (start finish : S) (ws : List W) (hbad : bound < count) :
    ¬ BoundedMacro step bound count start finish ws := by
  intro h
  exact Nat.not_le_of_gt hbad h.2.1

def flattenChunks : List (List W) → List W
  | [] => []
  | ws :: rest => ws ++ flattenChunks rest

def chunkLength : List (List W) → Nat
  | [] => 0
  | ws :: rest => ws.length + chunkLength rest

theorem flatten_chunks_length (chunks : List (List W)) :
    (flattenChunks chunks).length = chunkLength chunks := by
  induction chunks with
  | nil => rfl
  | cons ws rest ih => simp [flattenChunks, chunkLength, ih]

/-- A schedule is a chain of positive bounded chunks. An implementation still
has to prove that its boundary planner chooses the canonical pinned schedule. -/
def ValidChunked (step : S → S → W → Prop) (bound : Nat) :
    S → List (List W) → S → Prop
  | start, [], finish => finish = start
  | start, ws :: rest, finish =>
    ∃ mid, 0 < ws.length ∧ ws.length ≤ bound ∧
      ValidPath step start ws mid ∧ ValidChunked step bound mid rest finish

theorem chunked_path_flattens (step : S → S → W → Prop) (bound : Nat)
    (chunks : List (List W)) :
    ∀ (start finish : S), ValidChunked step bound start chunks finish →
      ValidPath step start (flattenChunks chunks) finish := by
  induction chunks with
  | nil =>
    intro start finish h
    exact h
  | cons ws rest ih =>
    intro start finish h
    change (∃ mid, 0 < ws.length ∧ ws.length ≤ bound ∧
      ValidPath step start ws mid ∧ ValidChunked step bound mid rest finish) at h
    rcases h with ⟨mid, _, _, hp, ht⟩
    exact path_append step ws start mid finish (flattenChunks rest) hp (ih mid finish ht)

/-- Exact expanded witness coverage against an independently pinned sequence. -/
theorem chunked_path_covers_expected (step : S → S → W → Prop) (bound : Nat)
    (chunks : List (List W)) (expected : List W) (start finish : S)
    (h : ValidChunked step bound start chunks finish)
    (hcoverage : flattenChunks chunks = expected) :
    ValidPath step start expected finish := by
  rw [← hcoverage]
  exact chunked_path_flattens step bound chunks start finish h

section V2

variable {Node : Type}

/-- Reuse the existing authenticated instruction predicate directly. -/
abbrev V2StepRel
    (compress : Node → Node → Node) (instrHash : InstrV2 → Node)
    (wordHash : Nat → Node) (sem : V2IsaSemantics Node) :
    StateV2 Node → StateV2 Node → StepWitnessV2 Node → Prop :=
  ValidStepV2 compress instrHash wordHash sem

theorem v2_macro_endpoint_unique
    (compress : Node → Node → Node) (instrHash : InstrV2 → Node)
    (wordHash : Nat → Node) (sem : V2IsaSemantics Node)
    (hcomp : CompressInjective compress)
    (hi : ∀ x y : InstrV2, instrHash x = instrHash y → x = y)
    (hw : ∀ x y : Nat, wordHash x = wordHash y → x = y)
    (bound count : Nat) (prev next₁ next₂ : StateV2 Node)
    (ws₁ ws₂ : List (StepWitnessV2 Node))
    (h₁ : BoundedMacro (V2StepRel compress instrHash wordHash sem) bound count prev next₁ ws₁)
    (h₂ : BoundedMacro (V2StepRel compress instrHash wordHash sem) bound count prev next₂ ws₂) :
    next₁ = next₂ := by
  have hd : ∀ (s a b : StateV2 Node) (x y : StepWitnessV2 Node),
      V2StepRel compress instrHash wordHash sem s a x →
      V2StepRel compress instrHash wordHash sem s b y → a = b := by
    intro s a b x y hx hy
    exact (validStepV2_unique compress instrHash wordHash sem hcomp hi hw s a b x y hx hy).2.2.2
  have hlen : ws₁.length = ws₂.length := h₁.2.2.1.trans h₂.2.2.1.symm
  exact path_endpoint_unique (V2StepRel compress instrHash wordHash sem)
    hd ws₁ ws₂ prev next₁ next₂ hlen h₁.2.2.2 h₂.2.2.2

theorem v2_macro_exact_step_count
    (compress : Node → Node → Node) (instrHash : InstrV2 → Node)
    (wordHash : Nat → Node) (sem : V2IsaSemantics Node)
    (bound count : Nat) (prev next : StateV2 Node)
    (ws : List (StepWitnessV2 Node))
    (h : BoundedMacro (V2StepRel compress instrHash wordHash sem) bound count prev next ws) :
    next.stepIndex = prev.stepIndex + count := by
  have hinc : ∀ (a b : StateV2 Node) (w : StepWitnessV2 Node),
      V2StepRel compress instrHash wordHash sem a b w → b.stepIndex = a.stepIndex + 1 := by
    intro a b w hs
    rcases hs with ⟨_, _, _, _, _, _, he⟩
    rw [he]
    exact sem.h_step_inc a w.instr w.memWord w.tapeWord
  have hdelta := path_index_delta (V2StepRel compress instrHash wordHash sem)
    (fun s => s.stepIndex) hinc ws prev next h.2.2.2
  rw [h.2.2.1] at hdelta
  exact hdelta

theorem v2_path_sticky_reject
    (compress : Node → Node → Node) (instrHash : InstrV2 → Node)
    (wordHash : Nat → Node) (sem : V2IsaSemantics Node)
    (prev next : StateV2 Node) (ws : List (StepWitnessV2 Node))
    (h : ValidPath (V2StepRel compress instrHash wordHash sem) prev ws next)
    (hrej : prev.accOk = false) :
    next.accOk = false := by
  exact path_preserves (V2StepRel compress instrHash wordHash sem)
    (fun s => s.accOk = false)
    (fun a b w hs hp => sticky_reject_v2 compress instrHash wordHash sem a b w hs hp)
    ws prev next h hrej

theorem v2_path_rejects_terminal_after_failure
    (compress : Node → Node → Node) (instrHash : InstrV2 → Node)
    (wordHash : Nat → Node) (sem : V2IsaSemantics Node)
    (prev next : StateV2 Node) (ws : List (StepWitnessV2 Node))
    (h : ValidPath (V2StepRel compress instrHash wordHash sem) prev ws next)
    (hrej : prev.accOk = false) :
    ¬ TerminalAcceptV2 next :=
  rejected_latch_rejects_terminal next
    (v2_path_sticky_reject compress instrHash wordHash sem prev next ws h hrej)

theorem v2_nonempty_path_requires_unhalted
    (compress : Node → Node → Node) (instrHash : InstrV2 → Node)
    (wordHash : Nat → Node) (sem : V2IsaSemantics Node)
    (prev next : StateV2 Node) (w : StepWitnessV2 Node) (ws : List (StepWitnessV2 Node))
    (h : ValidPath (V2StepRel compress instrHash wordHash sem) prev (w :: ws) next) :
    prev.halted = false := by
  rcases h with ⟨mid, hs, _⟩
  exact hs.1

end V2

section RAM

variable {Value : Type}

/-- Extensional reference memory. Authentication of this memory by actual
Merkle roots is an additional implementation obligation. -/
abbrev Ram (Value : Type) := Nat → Value

inductive RamOp (Value : Type) where
  | read (addr : Nat) (expected : Value)
  | write (addr : Nat) (value : Value)

def writeCell (mem : Ram Value) (addr : Nat) (v : Value) : Ram Value :=
  fun a => if a = addr then v else mem a

def applyRamOp [DecidableEq Value] (limit : Nat) (mem : Ram Value) :
    RamOp Value → Option (Ram Value)
  | .read addr expected =>
    if addr < limit then
      if mem addr = expected then some mem else none
    else none
  | .write addr value =>
    if addr < limit then some (writeCell mem addr value) else none

def runRam [DecidableEq Value] (limit : Nat) :
    Ram Value → List (RamOp Value) → Option (Ram Value)
  | mem, [] => some mem
  | mem, op :: ops =>
    (applyRamOp limit mem op).bind (fun next => runRam limit next ops)

theorem write_cell_same (mem : Ram Value) (addr : Nat) (v : Value) :
    writeCell mem addr v addr = v := by simp [writeCell]

theorem write_cell_other (mem : Ram Value) (addr other : Nat) (v : Value)
    (hne : other ≠ addr) :
    writeCell mem addr v other = mem other := by simp [writeCell, hne]

theorem write_cell_last_wins (mem : Ram Value) (addr : Nat) (a b : Value) :
    writeCell (writeCell mem addr a) addr b = writeCell mem addr b := by
  funext i
  by_cases h : i = addr <;> simp [writeCell, h]

theorem writes_disjoint_commute (mem : Ram Value) (x y : Nat) (a b : Value)
    (hne : x ≠ y) :
    writeCell (writeCell mem x a) y b = writeCell (writeCell mem y b) x a := by
  funext i
  by_cases hx : i = x
  · have hy : i ≠ y := by
      intro h
      exact hne (hx.symm.trans h)
    simp [writeCell, hx, hy, hne]
  · by_cases hy : i = y
    · simp [writeCell, hx, hy, Ne.symm hne]
    · simp [writeCell, hx, hy]

theorem ram_run_append [DecidableEq Value] (limit : Nat) (xs : List (RamOp Value)) :
    ∀ (mem : Ram Value) (ys : List (RamOp Value)),
      runRam limit mem (xs ++ ys) =
        (runRam limit mem xs).bind (fun next => runRam limit next ys) := by
  induction xs with
  | nil =>
    intro mem ys
    rfl
  | cons op xs ih =>
    intro mem ys
    simp only [List.cons_append, runRam]
    cases h : applyRamOp limit mem op with
    | none => rfl
    | some next => exact ih next ys

theorem ram_failed_prefix_rejects [DecidableEq Value] (limit : Nat)
    (mem : Ram Value) (xs ys : List (RamOp Value))
    (hbad : runRam limit mem xs = none) :
    runRam limit mem (xs ++ ys) = none := by
  simpa [hbad] using ram_run_append limit xs mem ys

theorem ram_read_after_write [DecidableEq Value] (limit addr : Nat)
    (mem : Ram Value) (v : Value) (haddr : addr < limit) :
    runRam limit mem [.write addr v, .read addr v] = some (writeCell mem addr v) := by
  simp [runRam, applyRamOp, haddr, writeCell]

theorem ram_read_before_write_can_fail [DecidableEq Value] (limit addr : Nat)
    (mem : Ram Value) (v : Value) (haddr : addr < limit) (hneq : mem addr ≠ v) :
    runRam limit mem [.read addr v, .write addr v] = none := by
  simp [runRam, applyRamOp, haddr, hneq]

theorem ram_two_writes_last_wins [DecidableEq Value] (limit addr : Nat)
    (mem : Ram Value) (a b : Value) (haddr : addr < limit) :
    runRam limit mem [.write addr a, .write addr b] = some (writeCell mem addr b) := by
  simp [runRam, applyRamOp, haddr, write_cell_last_wins]

theorem ram_bad_intermediate_cannot_be_masked [DecidableEq Value] (limit addr : Nat)
    (mem : Ram Value) (written claimed final : Value)
    (haddr : addr < limit) (hneq : written ≠ claimed) :
    runRam limit mem [.write addr written, .read addr claimed, .write addr final] = none := by
  simp [runRam, applyRamOp, haddr, writeCell, hneq]

theorem ram_out_of_range_rejected [DecidableEq Value] (limit addr : Nat)
    (mem : Ram Value) (v : Value) (haddr : limit ≤ addr) :
    applyRamOp limit mem (.read addr v) = none ∧
      applyRamOp limit mem (.write addr v) = none := by
  have h : ¬ addr < limit := Nat.not_lt_of_ge haddr
  simp [applyRamOp, h]

-- Small executable regressions, with concrete addresses and values.
example : (runRam 8 (fun _ : Nat => (0 : Nat))
    [.write 3 7, .read 3 7]).map (fun m => m 3) = some 7 := by rfl

example : runRam 8 (fun _ : Nat => (0 : Nat)) [.read 3 7, .write 3 7] = none := by rfl

example : runRam 8 (fun _ : Nat => (0 : Nat))
    [.write 3 7, .read 3 0, .write 3 7] = none := by rfl

example : runRam 8 (fun _ : Nat => (0 : Nat)) [.write 8 7] = none := by rfl

end RAM


section SharedAuthentication

/-- The full boundary state contains the checkpoint digest, committed header,
register preimage and transcript preimage. Equality here means equality of
the complete record, not only equality of a claimed digest. -/
structure BoundaryRecord (S W : Type) where
  prev : S
  next : S
  witness : W

/-- Control: authenticate both endpoints of every adjacent local transition. -/
def FullyAuthenticatedRecords (auth : S → Prop) (step : S → S → W → Prop) :
    S → List (BoundaryRecord S W) → S → Prop
  | start, [], finish => finish = start
  | start, r :: rs, finish =>
    r.prev = start ∧ auth r.prev ∧ step r.prev r.next r.witness ∧
      auth r.next ∧ FullyAuthenticatedRecords auth step r.next rs finish

/-- Candidate: authenticate the initial boundary outside this recursion,
check every successor, and require exact equality at each linkage. -/
def SharedAuthenticatedRecords (auth : S → Prop) (step : S → S → W → Prop) :
    S → List (BoundaryRecord S W) → S → Prop
  | start, [], finish => finish = start
  | start, r :: rs, finish =>
    r.prev = start ∧ step r.prev r.next r.witness ∧ auth r.next ∧
      SharedAuthenticatedRecords auth step r.next rs finish

theorem full_records_imply_shared (auth : S → Prop) (step : S → S → W → Prop)
    (rs : List (BoundaryRecord S W)) :
    ∀ start finish, FullyAuthenticatedRecords auth step start rs finish →
      SharedAuthenticatedRecords auth step start rs finish := by
  induction rs with
  | nil =>
    intro start finish h
    exact h
  | cons r rs ih =>
    intro start finish h
    rcases h with ⟨hl, _, hs, ha, ht⟩
    exact ⟨hl, hs, ha, ih r.next finish ht⟩

theorem shared_records_imply_full (auth : S → Prop) (step : S → S → W → Prop)
    (rs : List (BoundaryRecord S W)) :
    ∀ start finish, auth start → SharedAuthenticatedRecords auth step start rs finish →
      FullyAuthenticatedRecords auth step start rs finish := by
  induction rs with
  | nil =>
    intro start finish _ h
    exact h
  | cons r rs ih =>
    intro start finish hstart h
    rcases h with ⟨hl, hs, ha, ht⟩
    have hp : auth r.prev := by rw [hl]; exact hstart
    exact ⟨hl, hp, hs, ha, ih r.next finish ha ht⟩

/-- Main model-level refinement: with the same initial authenticated
boundary, checking each successor once is equivalent to checking every
previous/successor pair. This assumes complete field-wise linkage and the
same local semantic checks; it is not a Rust or gate-level proof. -/
theorem shared_authentication_equivalent (auth : S → Prop) (step : S → S → W → Prop)
    (rs : List (BoundaryRecord S W)) (start finish : S) (ha : auth start) :
    SharedAuthenticatedRecords auth step start rs finish ↔
      FullyAuthenticatedRecords auth step start rs finish :=
  ⟨shared_records_imply_full auth step rs start finish ha,
    full_records_imply_shared auth step rs start finish⟩

theorem shared_records_authenticate_final (auth : S → Prop) (step : S → S → W → Prop)
    (rs : List (BoundaryRecord S W)) :
    ∀ start finish, auth start → SharedAuthenticatedRecords auth step start rs finish →
      auth finish := by
  induction rs with
  | nil =>
    intro start finish ha h
    change finish = start at h
    rw [h]
    exact ha
  | cons r rs ih =>
    intro start finish _ h
    rcases h with ⟨_, _, ha, ht⟩
    exact ih r.next finish ha ht

theorem shared_records_reject_mismatched_link (auth : S → Prop)
    (step : S → S → W → Prop) (r : BoundaryRecord S W)
    (rs : List (BoundaryRecord S W)) (start finish : S) (hbad : r.prev ≠ start) :
    ¬ SharedAuthenticatedRecords auth step start (r :: rs) finish := by
  intro h
  exact hbad h.1

theorem shared_records_expand (auth : S → Prop) (step : S → S → W → Prop)
    (rs : List (BoundaryRecord S W)) :
    ∀ start finish, SharedAuthenticatedRecords auth step start rs finish →
      ValidPath step start (rs.map BoundaryRecord.witness) finish := by
  induction rs with
  | nil =>
    intro start finish h
    exact h
  | cons r rs ih =>
    intro start finish h
    rcases h with ⟨hl, hs, _, ht⟩
    have hs' : step start r.next r.witness := by rw [← hl]; exact hs
    exact ⟨r.next, hs', ih r.next finish ht⟩

/-- A nonempty length-n linked path needs n+1 boundary authentications,
versus 2n when repeated. The count concerns the model, not circuit cost. -/
theorem boundary_authentication_count (n : Nat) (hn : 0 < n) :
    2 * n - (n + 1) = n - 1 := by omega

theorem short_path_requires_boundary (n width : Nat) (exitKind terminal : Prop)
    (hvalid : n ≤ width ∧ (n = width ∨ exitKind ∨ terminal))
    (hshort : n < width) : exitKind ∨ terminal := by
  rcases hvalid.2 with h | h | h
  · exact False.elim (Nat.ne_of_lt hshort h)
  · exact Or.inl h
  · exact Or.inr h

end SharedAuthentication


section PinnedRomAndSchedule

/-- Within a fixed authenticated ROM root and index, replacing the Merkle
calculation by equality to an independently checked construction-time
opening preserves the modeled predicate. Injectivity assumptions are explicit
and idealized; this is not an unconditional theorem about SHA-256. -/
theorem pinned_rom_opening_equivalent {Node Instr : Type}
    (compress : Node → Node → Node) (instrHash : Instr → Node)
    (hc : CompressInjective compress)
    (hi : ∀ x y : Instr, instrHash x = instrHash y → x = y)
    (depth : Nat) (root : Node) (pc : Nat)
    (fixed candidate : Instr) (fixedPath candidatePath : List Node)
    (hfixed : verifyIndexedMerkle compress depth root pc (instrHash fixed) fixedPath) :
    verifyIndexedMerkle compress depth root pc (instrHash candidate) candidatePath ↔
      candidate = fixed ∧ candidatePath = fixedPath := by
  constructor
  · intro h
    have hu := verifyIndexedMerkle_unique compress hc depth root pc
      (instrHash candidate) (instrHash fixed) candidatePath fixedPath h hfixed
    exact ⟨hi _ _ hu.1, hu.2⟩
  · intro h
    rcases h with ⟨rfl, rfl⟩
    exact hfixed

/-- Include the fixed program identity, root, and index in the checked
descriptor relation. Program identity is independently pinned, not inferred
from the claimant's selected circuit. -/
def RomDescriptorAuth {Node Instr Program : Type}
    (compress : Node → Node → Node) (instrHash : Instr → Node)
    (depth : Nat) (expectedProgram actualProgram : Program)
    (expectedRoot actualRoot : Node) (expectedPc actualPc : Nat)
    (instruction : Instr) (siblings : List Node) : Prop :=
  actualProgram = expectedProgram ∧ actualRoot = expectedRoot ∧
    actualPc = expectedPc ∧
    verifyIndexedMerkle compress depth actualRoot actualPc (instrHash instruction) siblings

theorem pinned_descriptor_equivalent {Node Instr Program : Type}
    (compress : Node → Node → Node) (instrHash : Instr → Node)
    (hc : CompressInjective compress)
    (hi : ∀ x y : Instr, instrHash x = instrHash y → x = y)
    (depth : Nat) (expectedProgram actualProgram : Program)
    (expectedRoot actualRoot : Node) (expectedPc actualPc : Nat)
    (fixed candidate : Instr) (fixedPath candidatePath : List Node)
    (hfixed : verifyIndexedMerkle compress depth expectedRoot expectedPc (instrHash fixed) fixedPath) :
    RomDescriptorAuth compress instrHash depth expectedProgram actualProgram
      expectedRoot actualRoot expectedPc actualPc candidate candidatePath ↔
    actualProgram = expectedProgram ∧ actualRoot = expectedRoot ∧
      actualPc = expectedPc ∧ candidate = fixed ∧ candidatePath = fixedPath := by
  constructor
  · intro h
    rcases h with ⟨hp, hr, hiPc, hm⟩
    rw [hr, hiPc] at hm
    have heq := (pinned_rom_opening_equivalent compress instrHash hc hi depth
      expectedRoot expectedPc fixed candidate fixedPath candidatePath hfixed).1 hm
    exact ⟨hp, hr, hiPc, heq.1, heq.2⟩
  · intro h
    rcases h with ⟨hp, hr, hiPc, hinst, hpath⟩
    refine ⟨hp, hr, hiPc, ?_⟩
    rw [hr, hiPc, hinst, hpath]
    exact hfixed

theorem descriptor_rejects_wrong_program {Node Instr Program : Type}
    (compress : Node → Node → Node) (instrHash : Instr → Node)
    (depth : Nat) (expected actual : Program) (r1 r2 : Node)
    (pc1 pc2 : Nat) (inst : Instr) (siblings : List Node)
    (hbad : actual ≠ expected) :
    ¬ RomDescriptorAuth compress instrHash depth expected actual r1 r2 pc1 pc2 inst siblings := by
  intro h
  exact hbad h.1

theorem descriptor_rejects_wrong_pc {Node Instr Program : Type}
    (compress : Node → Node → Node) (instrHash : Instr → Node)
    (depth : Nat) (expected actual : Program) (r1 r2 : Node)
    (pc1 pc2 : Nat) (inst : Instr) (siblings : List Node)
    (hbad : pc2 ≠ pc1) :
    ¬ RomDescriptorAuth compress instrHash depth expected actual r1 r2 pc1 pc2 inst siblings := by
  intro h
  exact hbad h.2.2.1

/-- A canonical bounded run stops at width or the first independently
authenticated kind/terminal boundary. Offset zero is the given entry.
The stop predicate is determined by a reference execution, not supplied
as arbitrary Boolean flags by the witness. -/
def CanonicalStop (width : Nat) (stop : Nat → Prop) (n : Nat) : Prop :=
  0 < n ∧ n ≤ width ∧ (n = width ∨ stop n) ∧
    ∀ i : Nat, 0 < i → i < n → ¬ stop i

theorem canonical_stop_unique (width : Nat) (stop : Nat → Prop) (a b : Nat)
    (ha : CanonicalStop width stop a) (hb : CanonicalStop width stop b) :
    a = b := by
  rcases ha with ⟨hapos, halim, haend, haprefix⟩
  rcases hb with ⟨hbpos, hblim, hbend, hbprefix⟩
  by_cases hab : a < b
  · have hstop : stop a := by
      rcases haend with h | h
      · omega
      · exact h
    exact False.elim (hbprefix a hapos hab hstop)
  · by_cases hba : b < a
    · have hstop : stop b := by
        rcases hbend with h | h
        · omega
        · exact h
      exact False.elim (haprefix b hbpos hba hstop)
    · omega

theorem canonical_stop_rejects_early (width : Nat) (stop : Nat → Prop) (n : Nat)
    (hn : n < width) (hbad : ¬ stop n) :
    ¬ CanonicalStop width stop n := by
  intro h
  rcases h.2.2.1 with heq | hs
  · omega
  · exact hbad hs

theorem canonical_stop_rejects_skipped_boundary (width : Nat) (stop : Nat → Prop)
    (n i : Nat) (hi : 0 < i) (hin : i < n) (hs : stop i) :
    ¬ CanonicalStop width stop n := by
  intro h
  exact h.2.2.2 i hi hin hs

/-- Given an independently fixed entry and stop predicate, any two canonical
paths have the same length; deterministic local semantics then imply the same
exit state. The whole macro schedule must additionally bind adjacent entries. -/
theorem canonical_path_exit_unique (step : S → S → W → Prop)
    (hdet : ∀ (s a b : S) (x y : W), step s a x → step s b y → a = b)
    (width : Nat) (stop : Nat → Prop) (xs ys : List W) (start a b : S)
    (hx : CanonicalStop width stop xs.length) (hy : CanonicalStop width stop ys.length)
    (hp : ValidPath step start xs a) (hq : ValidPath step start ys b) :
    a = b :=
  path_endpoint_unique step hdet xs ys start a b
    (canonical_stop_unique width stop xs.length ys.length hx hy) hp hq

end PinnedRomAndSchedule


section LazySettlement

/-- The adjudicator's output separates invalid-transition evidence from a
contractual nonresponse penalty. An unavailable transcript is not an
authenticated statement about the truth of a transition. -/
inductive LazyAward where
  | reclaim
  | slashInvalid
  | slashWithholding
  | pending
  | rejectChallenge
  deriving DecidableEq, Repr

/-- All flags here are abstract externally verified observations. In
particular a true nonresponse flag assumes a verified delivery obligation,
attribution and deadline; this structure does not supply a Bitcoin verifier
for those facts. The transition flag matters only with authenticated verdict. -/
structure LazyObservation where
  scopeOK : Bool
  verdictAuthenticated : Bool
  transitionValid : Bool
  dutyEstablished : Bool
  deadlineConfirmed : Bool
  nonresponseAuthenticated : Bool
  deriving DecidableEq, Repr

/-- Explicit research policy: a verified verdict takes priority; a separate
nonresponse award requires its own verified obligation and deadline. -/
def lazyAdjudicate (o : LazyObservation) : LazyAward :=
  if o.scopeOK then
    if o.verdictAuthenticated then
      if o.transitionValid then .reclaim else .slashInvalid
    else if o.dutyEstablished && o.deadlineConfirmed && o.nonresponseAuthenticated then
      .slashWithholding
    else .pending
  else .rejectChallenge

theorem lazy_invalid_requires_verdict (o : LazyObservation) :
    lazyAdjudicate o = .slashInvalid ↔
      o.scopeOK = true ∧ o.verdictAuthenticated = true ∧ o.transitionValid = false := by
  cases o with
  | mk s a v d t r =>
    cases s <;> cases a <;> cases v <;> cases d <;> cases t <;> cases r <;> decide

theorem lazy_withholding_requires_duty (o : LazyObservation) :
    lazyAdjudicate o = .slashWithholding ↔
      o.scopeOK = true ∧ o.verdictAuthenticated = false ∧
      o.dutyEstablished = true ∧ o.deadlineConfirmed = true ∧
      o.nonresponseAuthenticated = true := by
  cases o with
  | mk s a v d t r =>
    cases s <;> cases a <;> cases v <;> cases d <;> cases t <;> cases r <;> decide

theorem lazy_reclaim_requires_verdict (o : LazyObservation) :
    lazyAdjudicate o = .reclaim ↔
      o.scopeOK = true ∧ o.verdictAuthenticated = true ∧ o.transitionValid = true := by
  cases o with
  | mk s a v d t r =>
    cases s <;> cases a <;> cases v <;> cases d <;> cases t <;> cases r <;> decide

theorem lazy_unauthorized_scope_rejected (o : LazyObservation)
    (h : o.scopeOK = false) :
    lazyAdjudicate o = .rejectChallenge := by
  simp [lazyAdjudicate, h]

/-- An identical public observation of two worlds cannot drive distinct
mandatory outcomes. This is conditional on observational equivalence, not
an impossibility result for every interactive Bitcoin dispute protocol. -/
theorem lazy_indistinguishable_impossible {Obs : Type}
    (adjudicate : Obs → LazyAward) (validWorld invalidWorld : Obs)
    (hsame : validWorld = invalidWorld) :
    ¬ (adjudicate validWorld = .reclaim ∧ adjudicate invalidWorld = .slashInvalid) := by
  intro h
  rcases h with ⟨hv, hi⟩
  rw [← hsame, hv] at hi
  contradiction

def lazyValidErrors : List LazyAward → Nat
  | [] => 0
  | v :: vs => (if v = .reclaim then 0 else 1) + lazyValidErrors vs

def lazyInvalidErrors : List LazyAward → Nat
  | [] => 0
  | v :: vs => (if v = .slashInvalid then 0 else 1) + lazyInvalidErrors vs

/-- Each shared outcome misses at least one of the two required awards.
A withholding award is deliberately not a fraud certificate. -/
theorem lazy_common_outcome_error_bound (vs : List LazyAward) :
    vs.length ≤ lazyValidErrors vs + lazyInvalidErrors vs := by
  induction vs with
  | nil => decide
  | cons v vs ih =>
    cases v <;> simp [lazyValidErrors, lazyInvalidErrors] <;> omega

/-- Finite uniform seed space: if both worlds yield the same public
observation, the sum of error counts is at least the number of seeds.
For nonempty seeds, division by their count gives an error-sum bound of
one. No probabilistic cryptographic assumption is asserted here. -/
theorem lazy_same_observation_randomized_bound {Obs Seed : Type}
    (adjudicate : Seed → Obs → LazyAward) (validWorld invalidWorld : Obs)
    (hsame : validWorld = invalidWorld) (seeds : List Seed) :
    seeds.length ≤
      lazyValidErrors (seeds.map (fun s => adjudicate s validWorld)) +
      lazyInvalidErrors (seeds.map (fun s => adjudicate s invalidWorld)) := by
  subst invalidWorld
  simpa using lazy_common_outcome_error_bound
    (seeds.map (fun s => adjudicate s validWorld))

end LazySettlement


section ThresholdDuty

/-- Abstract signer slots. Each true signature flag assumes verification
against the intended public key, exact transaction, outpoint and leaf. -/
structure ThreeSigners where
  a : Bool
  b : Bool
  c : Bool
  deriving DecidableEq, Repr

def signerCount (s : ThreeSigners) : Nat :=
  (if s.a then 1 else 0) + (if s.b then 1 else 0) + (if s.c then 1 else 0)

def exactTwo (s : ThreeSigners) : Prop := signerCount s = 2

def coveredBy (s t : ThreeSigners) : Prop :=
  (s.a = true → t.a = true) ∧ (s.b = true → t.b = true) ∧
    (s.c = true → t.c = true)

theorem signer_count_monotone (s t : ThreeSigners) (h : coveredBy s t) :
    signerCount s ≤ signerCount t := by
  revert h
  unfold coveredBy signerCount
  cases s with
  | mk a b c =>
    cases t with
    | mk d e f =>
      cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> cases f <;> decide

/-- Honest attesters are assumed to agree with an independently verified
truth and to sign no incorrect verdict. Under that assumption every
signature on an incorrect verdict belongs to a corrupt attester. -/
theorem incorrect_verdict_requires_two_corrupt (signed corrupt : ThreeSigners)
    (hquorum : exactTwo signed) (hwrong : coveredBy signed corrupt) :
    2 ≤ signerCount corrupt := by
  have h := signer_count_monotone signed corrupt hwrong
  unfold exactTwo at hquorum
  omega

theorem one_corrupt_cannot_authorize_wrong_verdict (signed corrupt : ThreeSigners)
    (hc : signerCount corrupt ≤ 1) (hwrong : coveredBy signed corrupt) :
    ¬ exactTwo signed := by
  intro h
  have htwo := incorrect_verdict_requires_two_corrupt signed corrupt h hwrong
  omega

/-- This models the exact two-signature script (unused slot is empty).
The gate and party flags assume valid transaction-bound signatures. -/
def AttestedAward (gate party : Bool) (signed : ThreeSigners) : Prop :=
  gate = true ∧ party = true ∧ exactTwo signed

theorem attested_award_requires_fixed_edge (gate party : Bool)
    (signed : ThreeSigners) (h : AttestedAward gate party signed) :
    gate = true := h.1

theorem attested_award_rejects_unavailable_quorum (gate party : Bool)
    (signed : ThreeSigners) (hsmall : signerCount signed < 2) :
    ¬ AttestedAward gate party signed := by
  intro h
  have hq := h.2.2
  unfold exactTwo at hq
  omega

/-- The response branch lacks an upper time bound. The timeout branch
requires a lower relative-age bound. Both share an unspent parent. -/
def DeliveryEnabled (unspent exactOpening fixedEdge operatorSig : Bool) : Prop :=
  unspent = true ∧ exactOpening = true ∧ fixedEdge = true ∧ operatorSig = true

def DutyTimeoutEnabled (unspent fixedEdge challengerSig : Bool) (age delay : Nat) : Prop :=
  unspent = true ∧ fixedEdge = true ∧ challengerSig = true ∧ delay ≤ age

theorem duty_timeout_requires_maturity (u g c : Bool) (age delay : Nat)
    (h : DutyTimeoutEnabled u g c age delay) :
    delay ≤ age := h.2.2.2

theorem duty_late_response_race (age delay : Nat) (hm : delay ≤ age) :
    DeliveryEnabled true true true true ∧
      DutyTimeoutEnabled true true true age delay := by
  exact ⟨⟨rfl, rfl, rfl, rfl⟩, ⟨rfl, rfl, rfl, hm⟩⟩

theorem spent_duty_disables_both (opening gate op ch : Bool) (age delay : Nat) :
    ¬ DeliveryEnabled false opening gate op ∧
      ¬ DutyTimeoutEnabled false gate ch age delay := by
  constructor
  · intro h
    cases h.1
  · intro h
    cases h.1

end ThresholdDuty


section BearerLabelTerminal

/-- Local hashlock authorization assumes the fixed edge and recipient
signature have already been verified. Knowledge of a preimage is a
bearer capability; the relation has no transition-truth premise. -/
def KnownOpening {Label Digest : Type} (hash : Label → Digest)
    (known : Label → Prop) (target : Digest) : Prop :=
  ∃ l : Label, known l ∧ hash l = target

def TerminalBranchEnabled {Label Digest : Type} (hash : Label → Digest)
    (known : Label → Prop) (target : Digest)
    (unspent fixedEdge recipientSig : Bool) (age delay : Nat) : Prop :=
  unspent = true ∧ fixedEdge = true ∧ recipientSig = true ∧
    delay ≤ age ∧ KnownOpening hash known target

theorem known_output_authorizes_branch {Label Digest : Type}
    (hash : Label → Digest) (known : Label → Prop)
    (label : Label) (hk : known label) (age delay : Nat) (hm : delay ≤ age) :
    TerminalBranchEnabled hash known (hash label) true true true age delay :=
  ⟨rfl, rfl, rfl, hm, label, hk, rfl⟩

/-- Even a perfectly binding hash does not force the holder of the accept
label to have evaluated a valid transition. The counterexample uses the
garbler's actual known label, not a hash collision or signature forgery. -/
theorem bearer_hashlock_counterexample {Label Digest : Type}
    (hash : Label → Digest) (known : Label → Prop)
    (accept : Label) (hk : known accept) (truth : Bool) (hf : truth = false)
    (age delay : Nat) (hm : delay ≤ age) :
    TerminalBranchEnabled hash known (hash accept) true true true age delay ∧
      truth = false :=
  ⟨known_output_authorizes_branch hash known accept hk age delay hm, hf⟩

theorem delayed_reclaim_blocks_early_known_label {Label Digest : Type}
    (hash : Label → Digest) (known : Label → Prop) (target : Digest)
    (u g s : Bool) (age delay : Nat) (he : age < delay) :
    ¬ TerminalBranchEnabled hash known target u g s age delay := by
  intro h
  exact (Nat.not_le_of_gt he) h.2.2.2.1

theorem mature_terminal_race {Label Digest : Type}
    (hash : Label → Digest) (opKnown chKnown : Label → Prop)
    (accept reject : Label) (ha : opKnown accept) (hr : chKnown reject)
    (age delay : Nat) (hm : delay ≤ age) :
    TerminalBranchEnabled hash opKnown (hash accept) true true true age delay ∧
      TerminalBranchEnabled hash chKnown (hash reject) true true true age 0 :=
  ⟨known_output_authorizes_branch hash opKnown accept ha age delay hm,
    known_output_authorizes_branch hash chKnown reject hr age 0 (Nat.zero_le _)⟩

theorem confirmed_terminal_spend_disables_other {Label Digest : Type}
    (hash : Label → Digest) (known : Label → Prop) (target : Digest)
    (gate sig : Bool) (age delay : Nat) :
    ¬ TerminalBranchEnabled hash known target false gate sig age delay := by
  intro h
  cases h.1

/-- Conditional optimistic challenge window. If the reject capability is
available while reclaim is immature, a reject spend is enabled and reclaim
is disabled. Confirmation before maturity is a separate liveness assumption. -/
theorem exclusive_early_reject_window {Label Digest : Type}
    (hash : Label → Digest) (opKnown chKnown : Label → Prop)
    (accept reject : Label) (hr : chKnown reject)
    (age delay : Nat) (he : age < delay) :
    TerminalBranchEnabled hash chKnown (hash reject) true true true age 0 ∧
      ¬ TerminalBranchEnabled hash opKnown (hash accept) true true true age delay :=
  ⟨known_output_authorizes_branch hash chKnown reject hr age 0 (Nat.zero_le _),
    delayed_reclaim_blocks_early_known_label hash opKnown (hash accept) true true true age delay he⟩

end BearerLabelTerminal

end WhirBitvmFormal.TraceMacroRefinement
