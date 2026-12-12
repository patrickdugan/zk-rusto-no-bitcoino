//! Local-only, one-gate GSV harness. Binary stdin/stdout are private pipes.
//! No label or randomness is ever passed as a command-line argument.
use garbled_snark_verifier::{
    AesCcrGateHasher, CircuitContext, EvaluatedWire, GarbleMode, GarbledWire, Gate, S, WireId,
    circuit::{CiphertextHandler, CiphertextSource, CircuitBuilder, CircuitInput, CircuitMode,
              EncodeInput, EvaluateMode, StreamingResult},
};
use sha2::{Digest, Sha256};
use std::io::{Read, Write, stdin, stdout};

const CAP: usize = 16;
type G = GarbleMode<AesCcrGateHasher, Table>;
type E = EvaluateMode<AesCcrGateHasher, Table>;
#[derive(Default)]
struct Table(Option<S>);
impl CiphertextHandler for Table {
    type Result = Option<S>;
    fn handle(&mut self, value: S) { assert!(self.0.replace(value).is_none()); }
    fn finalize(self) -> Option<S> { self.0 }
}
impl CiphertextSource for Table {
    type Result = ();
    fn recv(&mut self) -> Option<S> { self.0.take() }
    fn finalize(self) { assert!(self.0.is_none()); }
}

struct Inputs(Option<[EvaluatedWire;2]>);
impl CircuitInput for Inputs {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
        vec![issue(),issue()]
    }
    fn collect_wire_ids(w:&Vec<WireId>) -> Vec<WireId> { w.clone() }
}
impl EncodeInput<G> for Inputs {
    fn encode(&self, w:&Vec<WireId>, mode:&mut G) {
        for &id in w {
            let v = mode.issue_garbled_wire();
            mode.feed_wire(id, v);
        }
    }
}
impl EncodeInput<E> for Inputs {
    fn encode(&self, w:&Vec<WireId>, mode:&mut E) {
        for (&id, value) in w.iter().zip(self.0.as_ref().unwrap()) {
            mode.feed_wire(id, value.clone());
        }
    }
}

fn gate(c:&mut impl CircuitContext,w:&[WireId],wrong:bool)->Vec<WireId>{
    let out = c.issue_wire();
    c.add_gate(if wrong { Gate::or(w[0], w[1], out) } else { Gate::and(w[0], w[1], out) });
    vec![out]
}
fn take<const N:usize>() -> [u8;N] {
    let mut buf=[0;N];
    stdin().read_exact(&mut buf).unwrap();
    buf
}
fn send(data:&[u8]) { stdout().write_all(data).unwrap(); }
fn hash(salt:S,i:usize,bit:bool,label:S)->[u8;32]{
    Sha256::new().chain_update(b"pqgc05/whir/label/v1").chain_update(salt.to_le_bytes())
        .chain_update((i as u64).to_le_bytes()).chain_update([bit as u8])
        .chain_update(label.to_le_bytes()).finalize().into()
}
fn choices()->[bool;2]{
    take::<2>().map(|v| match v {0=>false,1=>true,_=>panic!("input bit")})
}
fn produce(wrong:bool,swap:bool){
    let mode=G::new_with_seed(CAP,take(),Table::default());
    let salt=*mode.gate_hasher_seed();
    let g:StreamingResult<G,_,Vec<GarbledWire>>=CircuitBuilder::run_streaming(
        Inputs(None),mode,|c,w|gate(c,w,wrong));
    assert_eq!(g.gate_count.nonfree_gate_count(),1);
    for v in [salt,g.true_wire_constant.select(true),g.false_wire_constant.select(false)] {
        send(&v.to_le_bytes());
    }
    for (i,w) in g.input_wire_values.iter().chain(&g.output_value).enumerate(){
        for b in [false,true] {
            send(&hash(salt,i,b,w.select(b ^ (swap && i==2))));
        }
    }
    send(&g.ciphertext_handler_result.unwrap().to_le_bytes());
    for bit in [false,true] {
        // A distinct raw SHA256 commitment for the synthetic Script branch.
        send(&Sha256::digest(g.output_value[0].select(bit ^ swap).to_le_bytes()));
    }
    stdout().flush().unwrap();
    // Only the private setup auditor may receive the raw pair. This role
    // already knows the seed. The evaluator path takes exactly two bits.
    match take::<1>()[0] {
        0 => (),
        1 => for (b,w) in choices().into_iter().zip(&g.input_wire_values) {
            send(&w.select(b).to_le_bytes());
        },
        2 => for b in [false,true] {send(&g.output_value[0].select(b).to_le_bytes());},
        _ => panic!("unknown mode"),
    }
}
fn evaluate(wrong:bool){
    let salt=S::from_le_bytes(take());
    let t=u128::from_le_bytes(take());
    let f=u128::from_le_bytes(take());
    let pairs:[[[u8;32];2];3]=std::array::from_fn(|_| [take(),take()]);
    let ct=Table(Some(S::from_le_bytes(take())));
    let bits=choices();
    let active=std::array::from_fn(|i|{
        let value=bits[i];
        let label=S::from_le_bytes(take());
        assert!(hash(salt,i,value,label)==pairs[i][value as usize],"input commitment");
        EvaluatedWire::new(label,value)
    });
    // Consume the complete private request before emitting a decision.
    assert_eq!(stdin().read(&mut [0]).unwrap(),0);
    let e:StreamingResult<E,_,Vec<EvaluatedWire>>=CircuitBuilder::streaming_evaluation(
        Inputs(Some(active)),CAP,t,f,AesCcrGateHasher::new(salt),ct,|c,w|gate(c,w,wrong));
    let out=e.output_value[0].active_label;
    let [r,a]=[false,true].map(|b|hash(salt,2,b,out)==pairs[2][b as usize]);
    if r ^ a { send(&[a as u8]);send(&out.to_le_bytes()); }
    else {send(&[2]);}
}
fn main(){
    // Never emit binary records to a terminal.
    use std::io::IsTerminal;
    assert!(!stdout().is_terminal() && !stdin().is_terminal());
    match std::env::args().nth(1).as_deref(){
        Some("and")=>produce(false,false),
        Some("swap")=>produce(false,true),
        Some("or")=>produce(true,false),
        Some("eval")=>evaluate(false),
        Some("eval-or")=>evaluate(true),
        _=>panic!("operation"),
    }
    assert_eq!(stdin().read(&mut [0]).unwrap(),0);
}
