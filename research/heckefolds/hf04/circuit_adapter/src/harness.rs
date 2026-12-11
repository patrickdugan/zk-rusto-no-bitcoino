//! Exact emitted-gate counter and the upstream streaming Boolean evaluator.

use std::collections::BTreeMap;
use garbled_snark_verifier::{CircuitContext, Gate, GateType, WireId};
use garbled_snark_verifier::circuit::{
    CircuitBuilder, CircuitInput, CircuitMode, EncodeInput, ExecuteMode,
    FromWires, StreamingMode, StreamingResult, WiresObject, FALSE_WIRE, TRUE_WIRE,
};
use serde::{Deserialize, Serialize};
use crate::gates::W;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateCounts { pub nonfree: u64, pub free: u64 }

pub trait Profiled: CircuitContext { fn gate_counts(&self) -> GateCounts; }
impl Profiled for Counter { fn gate_counts(&self) -> GateCounts { self.counts } }
impl Profiled for StreamingMode<ExecuteMode> {
    fn gate_counts(&self) -> GateCounts {
        match self {
            Self::MetadataPass(_) => GateCounts::default(),
            Self::ExecutionPass(ctx) => {
                let nonfree=ctx.gate_count.nonfree_gate_count();
                GateCounts {nonfree,free:ctx.gate_count.total_gate_count()-nonfree}
            }
        }
    }
}

impl GateCounts {
    pub fn minus(self, before: Self) -> Self {
        Self { nonfree: self.nonfree - before.nonfree, free: self.free - before.free }
    }
    fn plus(&mut self, rhs: Self) { self.nonfree += rhs.nonfree; self.free += rhs.free; }
}

#[derive(Clone)]
enum Output { Constant(W), Input(usize), Internal(usize) }
#[derive(Clone)]
struct Template { counts: GateCounts, output: Vec<Output>, internal: usize }

pub struct Counter {
    next_wire: usize,
    counts: GateCounts,
    templates: BTreeMap<([u8; 8], usize, usize), Template>,
    pub calls: u64,
}

impl Counter {
    pub fn new() -> Self { Self { next_wire: 2, counts: GateCounts::default(), templates: BTreeMap::new(), calls: 0 } }
    pub fn inputs(&mut self, len: usize) -> Vec<W> { (0..len).map(|_| self.issue_wire()).collect() }
    pub fn counts(&self) -> GateCounts { self.counts }
    pub fn template_count(&self) -> usize { self.templates.len() }
}

impl CircuitContext for Counter {
    type Mode = ExecuteMode;
    fn issue_wire(&mut self) -> WireId { let w = WireId(self.next_wire); self.next_wire += 1; w }
    fn add_gate(&mut self, gate: Gate) {
        if matches!(gate.gate_type, GateType::Xor | GateType::Xnor | GateType::Not) { self.counts.free += 1; }
        else { self.counts.nonfree += 1; }
    }
    fn with_named_child<I: WiresObject, O: FromWires>(
        &mut self, key: [u8; 8], inputs: I, body: impl Fn(&mut Self, &I) -> O, arity: usize,
    ) -> O {
        let wires = inputs.to_wires_vec();
        // Every HF04 component enters through gates::component, which replaces
        // constants and aliases by a key-bound reconstruction over unique inputs.
        debug_assert!(wires.iter().all(|w| *w != FALSE_WIRE && *w != TRUE_WIRE));
        let cache_key = (key, wires.len(), arity);
        self.calls += 1;
        if let Some(t) = self.templates.get(&cache_key).cloned() {
            self.counts.plus(t.counts);
            let internals: Vec<W> = (0..t.internal).map(|_| self.issue_wire()).collect();
            let output: Vec<W> = t.output.iter().map(|o| match *o {
                Output::Constant(w) => w,
                Output::Input(i) => wires[i],
                Output::Internal(i) => internals[i],
            }).collect();
            return O::from_wires(&output).expect("cached component output arity");
        }
        let before = self.counts;
        let result = body(self, &inputs);
        let outputs = result.to_wires_vec();
        assert_eq!(outputs.len(), arity);
        let input_positions: BTreeMap<usize, usize> = wires.iter().enumerate().map(|(i,w)| (w.0,i)).collect();
        let mut internals = BTreeMap::<usize, usize>::new();
        let output = outputs.iter().map(|&w| {
            if w == FALSE_WIRE || w == TRUE_WIRE { Output::Constant(w) }
            else if let Some(&i) = input_positions.get(&w.0) { Output::Input(i) }
            else {
                let next = internals.len();
                Output::Internal(*internals.entry(w.0).or_insert(next))
            }
        }).collect();
        self.templates.insert(cache_key, Template { counts: self.counts.minus(before), output, internal: internals.len() });
        result
    }
}

pub struct Plain(pub Vec<bool>);
impl CircuitInput for Plain {
    type WireRepr = Vec<W>;
    fn allocate(&self, mut issue: impl FnMut() -> W) -> Vec<W> { (0..self.0.len()).map(|_| issue()).collect() }
    fn collect_wire_ids(wires: &Vec<W>) -> Vec<W> { wires.clone() }
}
impl EncodeInput<ExecuteMode> for Plain {
    fn encode(&self, wires: &Vec<W>, mode: &mut ExecuteMode) {
        for (&wire, &value) in wires.iter().zip(&self.0) { mode.feed_wire(wire, value); }
    }
}

pub fn execute(
    bits: Vec<bool>,
    build: impl Fn(&mut StreamingMode<ExecuteMode>, &[W]) -> Vec<W>,
) -> (Vec<bool>, GateCounts) {
    let result: StreamingResult<ExecuteMode, _, Vec<bool>> =
        CircuitBuilder::streaming_execute(Plain(bits), 1 << 22, |ctx, w| build(ctx, w));
    let nonfree = result.gate_count.nonfree_gate_count();
    let free = result.gate_count.total_gate_count() - nonfree;
    (result.output_value, GateCounts { nonfree, free })
}

pub fn bits_le(bytes: &[u8]) -> Vec<bool> {
    bytes.iter().flat_map(|&b| (0..8).map(move |i| b >> i & 1 != 0)).collect()
}
pub fn bytes_le(bits: &[bool]) -> Vec<u8> {
    assert_eq!(bits.len() % 8, 0);
    bits.chunks_exact(8).map(|b| b.iter().enumerate().fold(0, |v,(i,&x)| v | (u8::from(x) << i))).collect()
}
