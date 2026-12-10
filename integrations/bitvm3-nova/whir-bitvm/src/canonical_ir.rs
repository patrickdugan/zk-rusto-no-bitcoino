//! WHIR-GPU-ZOO-02: Canonical Circuit Intermediate Representation (IR), Gate-Level
//! Equivalence Canonicalizer (Phase A & F1), and WHIR Internal Cost Decomposition (F3).
//!
//! Implements `CanonicalIrMode: CircuitMode` to capture ANY Boolean circuit emitted
//! by `whir-bitvm` in a single bounded-memory streaming pass and compute:
//! - Exact raw emitted gate counts (`total`, `nonfree`, `free`) and raw topology SHA-256.
//! - Canonical wire-renumbered topology SHA-256 (invariant to wire allocation order).
//! - Constant-abstracted topology SHA-256 (collapsing circuits that differ only in
//!   pinned 0/1 constant literals such as `imm0`, `pc`, `next_pc`, `code_root`, `program_id`).
//! - Algebraically simplified & hash-consed CSE canonical DAG (`cse_total_gates`,
//!   `cse_nonfree_gates`, `cse_canonical_sha256`, compact binary IR description bytes).
//! - Full ROM & multi-proof equivalence census distinguishing reusable circuit
//!   descriptions from per-execution cryptographic garbling material.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    num::NonZero,
};

use garbled_snark_verifier::{
    Gate, GateType, WireId,
    circuit::{
        CircuitBuilder, CircuitInput, CircuitMode, CircuitOutput, EncodeInput, FALSE_WIRE,
        StreamingResult, TRUE_WIRE,
    },
    storage::{Credits, Storage},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    spark_verifier::SparkVerifierSpec,
    trace_vm::{
        QA_ADD, QA_EQ_ASSERT, QA_MUL, QA_MUL_BASE, QA_MUL_X, QA_SPARTAN_CUBIC, QA_SPARTAN_QUAD,
        QA_SQUARE, QA_SUB, QA_WHIR_QUAD, StepKind, WF_FOLD_BASE, WF_FOLD_QUINTIC, WF_HORNER_BASE,
        WF_POW_BASE,
    },
    trace_vm_v2::{
        InstructionV2, MTV2_ASSERT_U_EQ_MEM, MTV2_ASSERT_U0_EQ_IMM, MTV2_BRANCH, MTV2_HALT,
        MTV2_MEM_LOAD, MTV2_MEM_STORE, MTV2_PROOF_READ_AT, MTV2_PROOF_READ_WORD, MTV2_R_ALU,
        MTV2_REG_ROUTE, MTV2_SET_CONST_U0, MTV2_TR_OBSERVE_U0, MTV2_TR_POW_CHECK,
        MTV2_TR_SLOT_IO, MTV2_TR_SQUEEZE_U0, ProgramImageV2,
    },
};

const NODE_FALSE: u32 = 0;
const NODE_TRUE: u32 = 1;
const NODE_SYM_CONST: u32 = 2;
const NODE_INPUT_BASE: u32 = 3;

#[inline]
fn is_nonfree_gate(gt: GateType) -> bool {
    !matches!(gt, GateType::Xor | GateType::Xnor | GateType::Not)
}

#[derive(Clone, Copy, Debug)]
pub struct IrWire {
    /// Raw wire-renumbered node ID (strictly sequential per emitted gate, no CSE).
    pub raw_id: u32,
    /// Constant-abstracted structural node ID (maps both FALSE_WIRE and TRUE_WIRE to NODE_SYM_CONST).
    pub abs_id: u32,
    /// Algebraically simplified + hash-consed CSE node ID.
    pub cse_id: u32,
}

#[derive(Clone, Debug, Default)]
pub struct CanonicalIrSummary {
    pub num_inputs: usize,
    pub raw_total_gates: u64,
    pub raw_nonfree_gates: u64,
    pub raw_free_gates: u64,
    pub cse_total_gates: u64,
    pub cse_nonfree_gates: u64,
    pub cse_free_gates: u64,
    pub cse_folded_const_gates: u64,
    pub cse_dedup_hits: u64,
    pub raw_topology_sha256: [u8; 32],
    pub wire_renumbered_sha256: [u8; 32],
    pub const_abstracted_sha256: [u8; 32],
    pub cse_canonical_sha256: [u8; 32],
    /// Compact packed canonical IR byte size (`9` bytes/gate: 1B op + 4B fanin_a + 4B fanin_b + header).
    pub raw_ir_description_bytes: u64,
    pub cse_ir_description_bytes: u64,
    /// Instance-specific garbled table byte lower bound (`16 * nonfree_gates`).
    pub instance_garbled_bytes_raw: u64,
    pub instance_garbled_bytes_cse: u64,
}

impl CanonicalIrSummary {
    pub fn to_json(&self) -> Value {
        let hex = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let cse_gate_reduction_pct = if self.raw_nonfree_gates > 0 {
            100.0 * (1.0 - (self.cse_nonfree_gates as f64) / (self.raw_nonfree_gates as f64))
        } else {
            0.0
        };
        json!({
            "num_inputs": self.num_inputs,
            "raw_total_gates": self.raw_total_gates,
            "raw_nonfree_gates": self.raw_nonfree_gates,
            "raw_free_gates": self.raw_free_gates,
            "cse_total_gates": self.cse_total_gates,
            "cse_nonfree_gates": self.cse_nonfree_gates,
            "cse_free_gates": self.cse_free_gates,
            "cse_folded_const_gates": self.cse_folded_const_gates,
            "cse_dedup_hits": self.cse_dedup_hits,
            "cse_nonfree_reduction_pct": (cse_gate_reduction_pct * 1000.0).round() / 1000.0,
            "raw_topology_sha256": hex(&self.raw_topology_sha256),
            "wire_renumbered_sha256": hex(&self.wire_renumbered_sha256),
            "const_abstracted_sha256": hex(&self.const_abstracted_sha256),
            "cse_canonical_sha256": hex(&self.cse_canonical_sha256),
            "raw_ir_description_bytes": self.raw_ir_description_bytes,
            "cse_ir_description_bytes": self.cse_ir_description_bytes,
            "instance_garbled_bytes_raw": self.instance_garbled_bytes_raw,
            "instance_garbled_bytes_cse": self.instance_garbled_bytes_cse,
        })
    }
}

/// Streaming `CircuitMode` capturing exact raw, wire-renumbered, constant-abstracted,
/// and algebraically CSE-canonicalized circuit IR in one pass.
pub struct CanonicalIrMode {
    storage: Storage<WireId, Option<IrWire>>,
    num_inputs: usize,
    next_raw_id: u32,
    next_abs_id: u32,
    next_cse_id: u32,
    raw_total_gates: u64,
    raw_nonfree_gates: u64,
    cse_total_gates: u64,
    cse_nonfree_gates: u64,
    cse_folded_const_gates: u64,
    cse_dedup_hits: u64,
    raw_hasher: Sha256,
    renum_hasher: Sha256,
    abs_hasher: Sha256,
    cse_hasher: Sha256,
    /// Bounded CSE hash-consing table `(op_tag, canon_a, canon_b) -> cse_node_id`.
    /// Capped at `cse_table_cap` entries so memory stays strictly bounded (`<= 128 MiB`).
    cse_table: HashMap<(u8, u32, u32), u32>,
    cse_table_cap: usize,
}

impl std::fmt::Debug for CanonicalIrMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CanonicalIrMode")
            .field("num_inputs", &self.num_inputs)
            .field("raw_total_gates", &self.raw_total_gates)
            .field("cse_total_gates", &self.cse_total_gates)
            .finish()
    }
}

impl CanonicalIrMode {
    pub fn new(wire_capacity: usize, num_inputs: usize, cse_table_cap: usize) -> Self {
        let base = NODE_INPUT_BASE + (num_inputs as u32);
        let mut raw_hasher = Sha256::new();
        raw_hasher.update(b"WHIR-ZOO-02/ir-raw/v1");
        raw_hasher.update((num_inputs as u64).to_le_bytes());

        let mut renum_hasher = Sha256::new();
        renum_hasher.update(b"WHIR-ZOO-02/ir-renum/v1");
        renum_hasher.update((num_inputs as u64).to_le_bytes());

        let mut abs_hasher = Sha256::new();
        abs_hasher.update(b"WHIR-ZOO-02/ir-const-abs/v1");
        abs_hasher.update((num_inputs as u64).to_le_bytes());

        let mut cse_hasher = Sha256::new();
        cse_hasher.update(b"WHIR-ZOO-02/ir-cse/v1");
        cse_hasher.update((num_inputs as u64).to_le_bytes());

        Self {
            storage: Storage::new(wire_capacity),
            num_inputs,
            next_raw_id: base,
            next_abs_id: base,
            next_cse_id: base,
            raw_total_gates: 0,
            raw_nonfree_gates: 0,
            cse_total_gates: 0,
            cse_nonfree_gates: 0,
            cse_folded_const_gates: 0,
            cse_dedup_hits: 0,
            raw_hasher,
            renum_hasher,
            abs_hasher,
            cse_hasher,
            cse_table: HashMap::with_capacity(cse_table_cap.min(1 << 18)),
            cse_table_cap,
        }
    }

    #[inline]
    fn canonicalize_op_inputs(gt: GateType, a: u32, b: u32) -> (u8, u32, u32) {
        use GateType::*;
        match gt {
            Not => (Not as u8, a, 0),
            And | Nand | Nor | Or | Xor | Xnor => {
                if a <= b {
                    (gt as u8, a, b)
                } else {
                    (gt as u8, b, a)
                }
            }
            // Canonicalize `Ncimp(a, b) = !a & b` to `Nimp(b, a) = b & !a`
            Ncimp => (Nimp as u8, b, a),
            // Canonicalize `Cimp(a, b) = !b | a` to `Imp(b, a) = !b | a`
            Cimp => (Imp as u8, b, a),
            Nimp | Imp => (gt as u8, a, b),
        }
    }

    /// Algebraically simplify `(gt, a, b)` over `{NODE_FALSE, NODE_TRUE}` and `a == b`.
    /// Returns `Some(simplified_node_id)` if the gate folds away with 0 gates, or `None`
    /// if a gate must be emitted (possibly with rewritten `(op, ca, cb)`).
    #[inline]
    fn simplify_cse(
        &mut self,
        gt: GateType,
        a: u32,
        b: u32,
    ) -> Result<u32, (u8, u32, u32, bool)> {
        use GateType::*;
        let eval_const = |gt: GateType, x: bool, y: bool| -> u32 {
            let r = match gt {
                And => x & y,
                Nand => !(x & y),
                Nimp => x & !y,
                Imp => !x | y,
                Ncimp => !x & y,
                Cimp => !y | x,
                Nor => !(x | y),
                Or => x | y,
                Xor => x ^ y,
                Xnor => !(x ^ y),
                Not => !x,
            };
            if r { NODE_TRUE } else { NODE_FALSE }
        };

        if gt == Not {
            if a == NODE_FALSE {
                return Ok(NODE_TRUE);
            }
            if a == NODE_TRUE {
                return Ok(NODE_FALSE);
            }
            return Err((Not as u8, a, 0, false));
        }

        // Both constant
        if (a == NODE_FALSE || a == NODE_TRUE) && (b == NODE_FALSE || b == NODE_TRUE) {
            return Ok(eval_const(gt, a == NODE_TRUE, b == NODE_TRUE));
        }

        // One constant
        if a == NODE_FALSE || a == NODE_TRUE {
            let av = a == NODE_TRUE;
            return match (gt, av) {
                (And, false) | (Nimp, false) | (Nor, true) => Ok(NODE_FALSE),
                (Nand, false) | (Imp, false) | (Or, true) => Ok(NODE_TRUE),
                (And, true) | (Or, false) | (Xor, false) | (Ncimp, false) | (Imp, true) => Ok(b),
                (Nand, true) | (Nor, false) | (Xor, true) | (Xnor, false) | (Nimp, true)
                | (Cimp, false) => Err((Not as u8, b, 0, false)),
                (Xnor, true) => Ok(b),
                (Ncimp, true) => Ok(NODE_FALSE),
                (Cimp, true) => Ok(NODE_TRUE),
                (Not, _) => unreachable!(),
            };
        }
        if b == NODE_FALSE || b == NODE_TRUE {
            let bv = b == NODE_TRUE;
            return match (gt, bv) {
                (And, false) | (Ncimp, false) | (Nor, true) => Ok(NODE_FALSE),
                (Nand, false) | (Cimp, false) | (Or, true) => Ok(NODE_TRUE),
                (And, true) | (Or, false) | (Xor, false) | (Nimp, false) | (Cimp, true) => Ok(a),
                (Nand, true) | (Nor, false) | (Xor, true) | (Xnor, false) | (Ncimp, true)
                | (Imp, false) => Err((Not as u8, a, 0, false)),
                (Xnor, true) => Ok(a),
                (Nimp, true) => Ok(NODE_FALSE),
                (Imp, true) => Ok(NODE_TRUE),
                (Not, _) => unreachable!(),
            };
        }

        // Identical operands `a == b`
        if a == b {
            return match gt {
                And | Or => Ok(a),
                Nand | Nor => Err((Not as u8, a, 0, false)),
                Xor | Nimp | Ncimp => Ok(NODE_FALSE),
                Xnor | Imp | Cimp => Ok(NODE_TRUE),
                Not => unreachable!(),
            };
        }

        let (op, ca, cb) = Self::canonicalize_op_inputs(gt, a, b);
        Err((op, ca, cb, is_nonfree_gate(gt)))
    }
}

impl CircuitMode for CanonicalIrMode {
    type WireValue = IrWire;
    type CiphertextAcc = CanonicalIrSummary;

    #[inline]
    fn false_value(&self) -> IrWire {
        IrWire {
            raw_id: NODE_FALSE,
            abs_id: NODE_SYM_CONST,
            cse_id: NODE_FALSE,
        }
    }

    #[inline]
    fn true_value(&self) -> IrWire {
        IrWire {
            raw_id: NODE_TRUE,
            abs_id: NODE_SYM_CONST,
            cse_id: NODE_TRUE,
        }
    }

    #[inline]
    fn allocate_wire(&mut self, credits: Credits) -> WireId {
        self.storage.allocate(None, credits)
    }

    #[inline]
    fn evaluate_gate(&mut self, gate: &Gate) {
        let a = self.lookup_wire(gate.wire_a).unwrap();
        let b = self.lookup_wire(gate.wire_b).unwrap();
        if gate.wire_c == WireId::UNREACHABLE {
            return;
        }

        let nonfree = is_nonfree_gate(gate.gate_type);
        self.raw_total_gates += 1;
        if nonfree {
            self.raw_nonfree_gates += 1;
        }

        // 1) Raw emitted stream hash (depends on concrete WireIds & concrete constants)
        let mut raw_buf = [0u8; 17];
        raw_buf[0] = gate.gate_type as u8;
        raw_buf[1..9].copy_from_slice(&(gate.wire_a.0 as u64).to_le_bytes());
        raw_buf[9..17].copy_from_slice(&(gate.wire_b.0 as u64).to_le_bytes());
        self.raw_hasher.update(raw_buf);

        // 2) Wire-renumbered structural hash (invariant to allocator wire IDs, keeps concrete constants)
        let (rop, ra, rb) = Self::canonicalize_op_inputs(gate.gate_type, a.raw_id, b.raw_id);
        let raw_id = self.next_raw_id;
        self.next_raw_id = self.next_raw_id.wrapping_add(1);
        let mut rec = [0u8; 9];
        rec[0] = rop;
        rec[1..5].copy_from_slice(&ra.to_le_bytes());
        rec[5..9].copy_from_slice(&rb.to_le_bytes());
        self.renum_hasher.update(rec);

        // 3) Constant- & polarity-abstracted structural hash:
        //    In Half-Gates (free-XOR / free-NOT), flipping a constant 0<->1 only adds/removes
        //    linear `Not(x)` / `Xor(x, const)` polarity flips while leaving the non-free gate
        //    topology identical. Collapsing unary `Not` and constant `Xor/Xnor` yields the exact
        //    polarity-free constant-abstracted structural topology hash!
        let abs_id = if gate.gate_type == GateType::Not {
            a.abs_id
        } else if matches!(gate.gate_type, GateType::Xor | GateType::Xnor)
            && (a.abs_id == NODE_SYM_CONST || b.abs_id == NODE_SYM_CONST)
        {
            if a.abs_id == NODE_SYM_CONST {
                b.abs_id
            } else {
                a.abs_id
            }
        } else {
            // Canonicalize non-free gate family up to input/output polarity inversions
            // (all 8 odd-parity 2-input gates {And, Nand, Nimp, Imp, Ncimp, Cimp, Nor, Or}
            // share one symmetric Half-Gates non-free topology node when constants/polarities abstract!)
            let (aop, aa, ab) = if is_nonfree_gate(gate.gate_type) {
                if a.abs_id <= b.abs_id {
                    (0u8, a.abs_id, b.abs_id)
                } else {
                    (0u8, b.abs_id, a.abs_id)
                }
            } else {
                // Free 2-input linear XOR/XNOR
                if a.abs_id <= b.abs_id {
                    (1u8, a.abs_id, b.abs_id)
                } else {
                    (1u8, b.abs_id, a.abs_id)
                }
            };
            let nid = self.next_abs_id;
            self.next_abs_id = self.next_abs_id.wrapping_add(1);
            let mut arec = [0u8; 9];
            arec[0] = aop;
            arec[1..5].copy_from_slice(&aa.to_le_bytes());
            arec[5..9].copy_from_slice(&ab.to_le_bytes());
            self.abs_hasher.update(arec);
            nid
        };

        // 4) Algebraically simplified + hash-consed CSE canonical DAG
        let cse_id = match self.simplify_cse(gate.gate_type, a.cse_id, b.cse_id) {
            Ok(folded) => {
                self.cse_folded_const_gates += 1;
                folded
            }
            Err((op, ca, cb, is_nf)) => {
                if let Some(&existing) = self.cse_table.get(&(op, ca, cb)) {
                    self.cse_dedup_hits += 1;
                    existing
                } else {
                    let nid = self.next_cse_id;
                    self.next_cse_id = self.next_cse_id.wrapping_add(1);
                    self.cse_total_gates += 1;
                    if is_nf {
                        self.cse_nonfree_gates += 1;
                    }
                    let mut crec = [0u8; 9];
                    crec[0] = op;
                    crec[1..5].copy_from_slice(&ca.to_le_bytes());
                    crec[5..9].copy_from_slice(&cb.to_le_bytes());
                    self.cse_hasher.update(crec);
                    if self.cse_table.len() < self.cse_table_cap {
                        self.cse_table.insert((op, ca, cb), nid);
                    }
                    nid
                }
            }
        };

        self.feed_wire(
            gate.wire_c,
            IrWire {
                raw_id,
                abs_id,
                cse_id,
            },
        );
    }

    #[inline]
    fn lookup_wire(&mut self, wire_id: WireId) -> Option<IrWire> {
        match wire_id {
            TRUE_WIRE => return Some(self.true_value()),
            FALSE_WIRE => return Some(self.false_value()),
            WireId::UNREACHABLE => return None,
            _ => (),
        }
        match self.storage.get(wire_id).as_deref() {
            Ok(Some(v)) => Some(*v),
            Ok(None) => panic!("CanonicalIrMode: uninitialized wire {wire_id}"),
            Err(_) => None,
        }
    }

    #[inline]
    fn feed_wire(&mut self, wire_id: WireId, value: IrWire) {
        if matches!(wire_id, TRUE_WIRE | FALSE_WIRE | WireId::UNREACHABLE) {
            return;
        }
        self.storage
            .set(wire_id, |entry| *entry = Some(value))
            .unwrap();
    }

    #[inline]
    fn add_credits(&mut self, wires: &[WireId], credits: NonZero<Credits>) {
        for &w in wires {
            if !matches!(w, TRUE_WIRE | FALSE_WIRE | WireId::UNREACHABLE) {
                self.storage.add_credits(w, credits.get()).unwrap();
            }
        }
    }

    fn finalize_ciphertext_accumulator(self) -> CanonicalIrSummary {
        let header_bytes = 64u64;
        CanonicalIrSummary {
            num_inputs: self.num_inputs,
            raw_total_gates: self.raw_total_gates,
            raw_nonfree_gates: self.raw_nonfree_gates,
            raw_free_gates: self.raw_total_gates - self.raw_nonfree_gates,
            cse_total_gates: self.cse_total_gates,
            cse_nonfree_gates: self.cse_nonfree_gates,
            cse_free_gates: self.cse_total_gates - self.cse_nonfree_gates,
            cse_folded_const_gates: self.cse_folded_const_gates,
            cse_dedup_hits: self.cse_dedup_hits,
            raw_topology_sha256: self.raw_hasher.finalize().into(),
            wire_renumbered_sha256: self.renum_hasher.finalize().into(),
            const_abstracted_sha256: self.abs_hasher.finalize().into(),
            cse_canonical_sha256: self.cse_hasher.finalize().into(),
            raw_ir_description_bytes: header_bytes + 9 * self.raw_total_gates,
            cse_ir_description_bytes: header_bytes + 9 * self.cse_total_gates,
            instance_garbled_bytes_raw: 16 * self.raw_nonfree_gates,
            instance_garbled_bytes_cse: 16 * self.cse_nonfree_gates,
        }
    }
}

pub struct IrBitsInput {
    pub num_bits: usize,
}

impl CircuitInput for IrBitsInput {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
        (0..self.num_bits).map(|_| issue()).collect()
    }
    fn collect_wire_ids(r: &Vec<WireId>) -> Vec<WireId> {
        r.clone()
    }
}

impl EncodeInput<CanonicalIrMode> for IrBitsInput {
    fn encode(&self, w: &Vec<WireId>, mode: &mut CanonicalIrMode) {
        for (i, &id) in w.iter().enumerate() {
            let nid = NODE_INPUT_BASE + (i as u32);
            mode.feed_wire(
                id,
                IrWire {
                    raw_id: nid,
                    abs_id: nid,
                    cse_id: nid,
                },
            );
        }
    }
}

pub struct IrOutput(pub IrWire);

impl CircuitOutput<CanonicalIrMode> for IrOutput {
    type WireRepr = WireId;
    fn decode(wire: Self::WireRepr, cache: &mut CanonicalIrMode) -> Self {
        let w = cache
            .lookup_wire(wire)
            .unwrap_or_else(|| panic!("CanonicalIrMode: missing output wire {wire:?}"));
        IrOutput(w)
    }
}

/// Capture the exact canonical IR summary of any circuit closure `f`.
pub fn capture_canonical_ir<F>(num_bits: usize, cse_table_cap: usize, f: F) -> CanonicalIrSummary
where
    F: Fn(&mut garbled_snark_verifier::circuit::StreamingMode<CanonicalIrMode>, &Vec<WireId>) -> WireId,
{
    let res: StreamingResult<_, _, IrOutput> = CircuitBuilder::run_streaming(
        IrBitsInput { num_bits },
        CanonicalIrMode::new(1 << 20, num_bits, cse_table_cap),
        f,
    );
    res.ciphertext_handler_result
}

// ---------------------------------------------------------------------------
// ROM-Level Structural Equivalence Census (Phase A & F1)
// ---------------------------------------------------------------------------

/// Structural key of a ROM instruction AFTER abstracting concrete constants (`pc`, `next_pc`,
/// `branch_pc`, `imm0`, `imm1`, `code_path`) while preserving exact circuit topology shape
/// (opcode family, sub-op, addressing mode, ALU/branch/route variant, register indices,
/// and compile-time-constant-count fields that alter gate topology!).
pub fn const_abstracted_inst_key(inst: &InstructionV2) -> String {
    match inst.kind {
        k if k != StepKind::MemAndTranscript as u8 => {
            format!("k{k}:sub{}:fl{}:aux{}", inst.sub_op, inst.flags, inst.aux)
        }
        _ => match inst.sub_op {
            MTV2_SET_CONST_U0 => "mem:SET_CONST_U0".to_owned(),
            MTV2_PROOF_READ_WORD => "mem:PROOF_READ_WORD".to_owned(),
            MTV2_PROOF_READ_AT => format!("mem:PROOF_READ_AT:dyn={}", inst.flags & 1),
            MTV2_MEM_LOAD => format!("mem:MEM_LOAD:dyn={}", inst.flags & 1),
            MTV2_MEM_STORE => format!("mem:MEM_STORE:dyn={}", inst.flags & 1),
            MTV2_TR_OBSERVE_U0 => "mem:TR_OBSERVE_U0".to_owned(),
            MTV2_TR_SQUEEZE_U0 => "mem:TR_SQUEEZE_U0".to_owned(),
            MTV2_TR_POW_CHECK => format!("mem:TR_POW_CHECK:bits={}", inst.imm0),
            MTV2_ASSERT_U0_EQ_IMM => "mem:ASSERT_U0_EQ_IMM".to_owned(),
            MTV2_ASSERT_U_EQ_MEM => format!(
                "mem:ASSERT_U_EQ_MEM:dyn={}:cnt={}",
                inst.flags & 1,
                inst.imm1
            ),
            MTV2_HALT => "mem:HALT".to_owned(),
            MTV2_REG_ROUTE => {
                let mode = inst.imm0 & 0xFF;
                let a = (inst.imm0 >> 8) & 0xF;
                let b = (inst.imm0 >> 16) & 0xF;
                format!("mem:REG_ROUTE:m{mode}:a{a}:b{b}")
            }
            MTV2_R_ALU => format!(
                "mem:R_ALU:op{}:src={}:dst{}:sreg{}",
                inst.flags & 0x0F,
                (inst.flags >> 7) & 1,
                inst.aux & 7,
                (inst.aux >> 4) & 7
            ),
            MTV2_BRANCH => format!(
                "mem:BRANCH:op{}:rb={}:ra{}:srb{}",
                inst.flags & 0x0F,
                (inst.flags >> 4) & 1,
                inst.aux & 7,
                (inst.aux >> 4) & 7
            ),
            MTV2_TR_SLOT_IO => format!(
                "mem:TR_SLOT_IO:part={}:load={}",
                inst.imm0 & 0x0F,
                (inst.imm0 >> 4) & 1
            ),
            other => format!("mem:UNKNOWN_{other}"),
        },
    }
}

/// Pure wire-renumbered structural key (abstracting register slot numbers where wire-renaming
/// yields isomorphic gate topologies, e.g. `R_ALU(ADD, r_i, imm)` for any `i` has identical DAG!).
pub fn wire_renumbered_inst_key(inst: &InstructionV2) -> String {
    match inst.kind {
        k if k != StepKind::MemAndTranscript as u8 => {
            format!("k{k}:sub{}", inst.sub_op)
        }
        _ => match inst.sub_op {
            MTV2_REG_ROUTE => format!("mem:REG_ROUTE:m{}", inst.imm0 & 0xFF),
            MTV2_R_ALU => format!("mem:R_ALU:op{}:src={}", inst.flags & 0x0F, (inst.flags >> 7) & 1),
            MTV2_BRANCH => {
                format!("mem:BRANCH:op{}:rb={}", inst.flags & 0x0F, (inst.flags >> 4) & 1)
            }
            _ => const_abstracted_inst_key(inst),
        },
    }
}

/// Analyze ROM equivalence classes for one `ProgramImageV2`.
pub fn rom_equivalence_census(prog: &ProgramImageV2) -> Value {
    let code_len = prog.rom.code_len;
    let mut concrete_insts: BTreeSet<[u32; 5]> = BTreeSet::new();
    let mut const_abs: BTreeSet<String> = BTreeSet::new();
    let mut wire_renum: BTreeSet<String> = BTreeSet::new();
    let mut kind_only: BTreeSet<u8> = BTreeSet::new();
    let mut mem_subop_only: BTreeSet<u8> = BTreeSet::new();

    for pc in 0..code_len {
        let inst = prog.rom.fetch(pc);
        concrete_insts.insert(inst.to_words());
        const_abs.insert(const_abstracted_inst_key(&inst));
        wire_renum.insert(wire_renumbered_inst_key(&inst));
        kind_only.insert(inst.kind);
        if inst.kind == StepKind::MemAndTranscript as u8 {
            mem_subop_only.insert(inst.sub_op);
        }
    }

    json!({
        "code_len_distinct_pcs": code_len,
        "distinct_concrete_instruction_words": concrete_insts.len(),
        "distinct_after_const_abstraction": const_abs.len(),
        "distinct_after_wire_renumbering": wire_renum.len(),
        "distinct_generic_step_kinds": kind_only.len(),
        "distinct_mem_subop_families": mem_subop_only.len(),
        "const_abstracted_compression_vs_pcs": ((code_len as f64 / const_abs.len() as f64) * 100.0).round() / 100.0,
        "wire_renumbered_compression_vs_pcs": ((code_len as f64 / wire_renum.len() as f64) * 100.0).round() / 100.0,
    })
}

// ---------------------------------------------------------------------------
// WHIR Internal Cost Decomposition (F3)
// ---------------------------------------------------------------------------

/// Classify any Trace-VM V2 instruction into one of the 7 WHIR internal cost categories (F3).
pub fn classify_whir_cost_bucket(inst: &InstructionV2) -> &'static str {
    match inst.kind {
        0 | 1 => "transcript_hashing", // Poseidon2W16, Poseidon2W24
        2 => match inst.sub_op {
            QA_SPARTAN_CUBIC | QA_SPARTAN_QUAD | QA_WHIR_QUAD => "polynomial_eval_and_sumcheck",
            QA_ADD | QA_SUB | QA_MUL | QA_SQUARE | QA_MUL_X | QA_MUL_BASE | QA_EQ_ASSERT => {
                "field_arithmetic"
            }
            _ => "field_arithmetic",
        },
        3 => match inst.sub_op {
            WF_FOLD_BASE | WF_FOLD_QUINTIC => "whir_folding",
            WF_HORNER_BASE | WF_POW_BASE => "polynomial_eval_and_sumcheck",
            _ => "whir_folding",
        },
        4 => "merkle_authentication", // MerkleOpening
        5 => match inst.sub_op {
            MTV2_PROOF_READ_WORD | MTV2_PROOF_READ_AT => "proof_reads",
            MTV2_TR_OBSERVE_U0 | MTV2_TR_SQUEEZE_U0 | MTV2_TR_POW_CHECK | MTV2_TR_SLOT_IO => {
                "transcript_hashing"
            }
            MTV2_R_ALU => "field_arithmetic",
            MTV2_MEM_LOAD | MTV2_MEM_STORE | MTV2_REG_ROUTE | MTV2_BRANCH | MTV2_SET_CONST_U0
            | MTV2_ASSERT_U0_EQ_IMM | MTV2_ASSERT_U_EQ_MEM | MTV2_HALT => {
                "memory_and_control_routing"
            }
            _ => "memory_and_control_routing",
        },
        _ => "other",
    }
}

/// Extract structural WHIR proof-system parameters from `SparkVerifierSpec` so F3 can
/// quantitatively explain SHZ `k=1` vs `experimental/sha256-conservation-micro/v1`.
pub fn summarize_spark_spec_parameters(spec: &SparkVerifierSpec) -> Value {
    let summarize_whir = |name: &str, w: &crate::verifier::WhirOpeningSpec| {
        let total_queries: usize = w.rounds.iter().map(|r| r.target_queries()).sum::<usize>()
            + w.final_round.target_queries();
        let max_merkle_depth: usize = w
            .rounds
            .iter()
            .map(|r| r.tree_depth())
            .chain(std::iter::once(w.final_round.tree_depth()))
            .max()
            .unwrap_or(0);
        let sum_query_x_depth: usize = w
            .rounds
            .iter()
            .map(|r| r.target_queries() * r.tree_depth())
            .sum::<usize>()
            + w.final_round.target_queries() * w.final_round.tree_depth();
        let sum_query_x_row_width: usize = w
            .rounds
            .iter()
            .map(|r| r.target_queries() * r.row_width())
            .sum::<usize>()
            + w.final_round.target_queries() * w.final_round.row_width();
        json!({
            "name": name,
            "num_variables": w.num_variables,
            "num_rounds": w.rounds.len(),
            "commitment_ood_samples": w.commitment_ood_samples,
            "initial_folding_factor": w.initial_folding_factor,
            "starting_folding_pow_bits": w.starting_folding_pow_bits,
            "total_queries_all_rounds": total_queries,
            "round_queries": w.rounds.iter().map(|r| r.target_queries()).collect::<Vec<_>>(),
            "final_queries": w.final_round.target_queries(),
            "round_merkle_depths": w.rounds.iter().map(|r| r.tree_depth()).collect::<Vec<_>>(),
            "final_merkle_depth": w.final_round.tree_depth(),
            "max_merkle_depth": max_merkle_depth,
            "sum_queries_times_merkle_depth": sum_query_x_depth,
            "sum_queries_times_row_width": sum_query_x_row_width,
            "round_folding_factors": w.rounds.iter().map(|r| r.folding_factor).collect::<Vec<_>>(),
            "round_pow_bits": w.rounds.iter().map(|r| r.pow_bits).collect::<Vec<_>>(),
            "final_pow_bits": w.final_round.pow_bits,
            "final_poly_len": w.final_round.final_poly_len(),
        })
    };

    let mut openings = Vec::new();
    openings.push(summarize_whir("witness", &spec.witness_whir));
    openings.push(summarize_whir("fixed_value", &spec.fixed_value_whir));
    if let Some(fa) = &spec.fixed_audit_whir {
        openings.push(summarize_whir("fixed_audit", fa));
    }
    for (idx, g) in spec.read_groups.iter().enumerate() {
        openings.push(summarize_whir(&format!("read_{idx}"), &g.whir));
    }

    let total_whir_queries: usize = openings
        .iter()
        .map(|o| o["total_queries_all_rounds"].as_u64().unwrap() as usize)
        .sum();
    let total_query_x_depth: usize = openings
        .iter()
        .map(|o| o["sum_queries_times_merkle_depth"].as_u64().unwrap() as usize)
        .sum();
    let total_query_x_row_width: usize = openings
        .iter()
        .map(|o| o["sum_queries_times_row_width"].as_u64().unwrap() as usize)
        .sum();

    json!({
        "num_cons": spec.num_cons,
        "num_vars": spec.num_vars,
        "num_io": spec.num_io,
        "num_rounds_x": spec.num_rounds_x(),
        "num_rounds_y": spec.num_rounds_y(),
        "ops_layer_count": spec.ops_layer_count(),
        "mem_layer_count": spec.mem_layer_count(),
        "audit_embedded": spec.audit_embedded,
        "whir_argument_count": openings.len(),
        "total_whir_queries_across_all_arguments": total_whir_queries,
        "total_queries_times_merkle_depth": total_query_x_depth,
        "total_queries_times_row_width": total_query_x_row_width,
        "openings": openings,
    })
}

/// Compute aggregate F3 bucket breakdown from an instruction-signature histogram.
pub fn summarize_bucket_steps(
    bucket_steps: &BTreeMap<&'static str, u64>,
    generic_bytes_by_kind: &[u64; 6],
    bucket_kind_steps: &BTreeMap<(&'static str, usize), u64>,
) -> Value {
    let total: u64 = bucket_steps.values().sum();
    let mut rows = BTreeMap::new();
    for (&bucket, &steps) in bucket_steps {
        let mut est_generic_bytes = 0u64;
        for k in 0..6usize {
            let ks = *bucket_kind_steps.get(&(bucket, k)).unwrap_or(&0);
            est_generic_bytes = est_generic_bytes.saturating_add(ks.saturating_mul(generic_bytes_by_kind[k]));
        }
        rows.insert(
            bucket,
            json!({
                "steps": steps,
                "step_share_pct": if total > 0 { ((100.0 * steps as f64 / total as f64) * 1000.0).round() / 1000.0 } else { 0.0 },
                "naive_generic_projected_bytes": est_generic_bytes,
            }),
        );
    }
    json!({
        "total_steps": total,
        "buckets": rows,
    })
}
