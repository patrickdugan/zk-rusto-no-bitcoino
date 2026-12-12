//! Local-only, binary-field GSV harness. Binary stdin/stdout are private pipes.
//! No label or randomness is ever passed as a command-line argument.
use garbled_snark_verifier::{
    AesCcrGateHasher, CircuitContext, EvaluatedWire, GarbleMode, GarbledWire, Gate, S, WireId,
    circuit::{CiphertextHandler, CiphertextSource, CircuitBuilder, CircuitInput, CircuitMode,
              EncodeInput, EvaluateMode, StreamingResult},
};
use sha2::{Digest, Sha256};
use std::io::{Read, Write, stdin, stdout};

const CAP: usize = 65536;
type G = GarbleMode<AesCcrGateHasher, Table>;
type E = EvaluateMode<AesCcrGateHasher, Table>;
#[derive(Default)]
struct Table(Vec<S>);
impl CiphertextHandler for Table {
    type Result = Vec<S>;
    fn handle(&mut self, value: S) { self.0.push(value); }
    fn finalize(self) -> Vec<S> { self.0 }
}
impl CiphertextSource for Table {
    type Result = ();
    fn recv(&mut self) -> Option<S> { self.0.pop() }
    fn finalize(self) { assert!(self.0.is_empty()); }
}

struct Inputs(usize, Vec<EvaluatedWire>);
impl CircuitInput for Inputs {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
        (0..self.0).map(|_|issue()).collect()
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
        for (&id, value) in w.iter().zip(&self.1) {
            mode.feed_wire(id, value.clone());
        }
    }
}


// Polynomial Karatsuba with n^log2(3) ANDs. No input-dependent gates.
fn xor(c:&mut impl CircuitContext, a:WireId,b:WireId)->WireId{
    let w=c.issue_wire();
    c.add_gate(Gate::xor(a,b,w));
    w
}
fn product(c:&mut impl CircuitContext, a:&[WireId], b:&[WireId])->Vec<WireId>{
    if a.len()==1 {
        let w=c.issue_wire();
        c.add_gate(Gate::and(a[0],b[0],w));
        return vec![w];
    }
    let h=a.len()/2;
    let lo=product(c,&a[..h],&b[..h]);
    let hi=product(c,&a[h..],&b[h..]);
    let mut halves=|x:&[WireId]| (0..h).map(|i|xor(c,x[i],x[i+h])).collect::<Vec<_>>();
    let (x,y)=(halves(a),halves(b));
    let mid=product(c,&x,&y);
    let mut out=vec![None;2*a.len()-1];
    for (offset,part) in [(0,&lo),(2*h,&hi),(h,&mid),(h,&lo),(h,&hi)] {
        for (slot,&bit) in out[offset..].iter_mut().zip(part){
            *slot=Some(slot.map_or(bit,|v|xor(c,v,bit)));
        }
    }
    out.into_iter().map(Option::unwrap).collect()
}
fn field(c:&mut impl CircuitContext,w:&[WireId])->Vec<WireId>{
    let n=w.len()/2;
    let mut p=product(c,&w[..n],&w[n..]);
    let taps:&[usize]=match n {2=>&[0,1],128=>&[0,1,2,7],_=>unreachable!()};
    for k in (n..p.len()).rev(){
        for &j in taps{
            let i=k-n+j;
            p[i]=xor(c,p[i],p[k]);
        }
    }
    p.truncate(n);
    p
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

mod wiring;
fn main(){
    use std::io::IsTerminal;
    assert!(!stdout().is_terminal() && !stdin().is_terminal());
    if let Some(mode @ ("garble"|"evaluate"|"path-produce"|"path-eval"))=std::env::args().nth(1).as_deref(){
        wiring::run(mode);
        assert_eq!(stdin().read(&mut [0]).unwrap(),0);
        return;
    }
    let n:usize=std::env::args().nth(2).unwrap().parse().unwrap();
    assert!(matches!(n,2|128));
    let count=3usize.pow(n.ilog2());
    match std::env::args().nth(1).as_deref(){
        Some("produce")=>{
            let mode=G::new_with_seed(CAP,take(),Table::default());
            let salt=*mode.gate_hasher_seed();
            let g:StreamingResult<G,_,Vec<GarbledWire>>=CircuitBuilder::run_streaming(
                Inputs(2*n,vec![]),mode,|c,w|field(c,w));
            let blocks=g.ciphertext_handler_result;
            assert_eq!(blocks.len(),count);
            eprintln!("n={n} logical={} nonfree={} physical={} bytes={}",g.gate_count.total_gate_count(),
                g.gate_count.nonfree_gate_count(),blocks.len(),16*blocks.len());
            for v in [salt,g.true_wire_constant.select(true),g.false_wire_constant.select(false)] {
                send(&v.to_le_bytes());
            }
            for (i,w) in g.output_value.iter().enumerate(){
                for b in [false,true]{send(&hash(salt,i,b,w.select(b)));}
            }
            for block in blocks {send(&block.to_le_bytes());}
            for w in &g.input_wire_values {
                let bit=take::<1>()[0];
                assert!(bit<2);
                send(&w.select(bit==1).to_le_bytes());
            }
        }
        Some("eval")=>{
            let salt=S::from_le_bytes(take());
            let t=u128::from_le_bytes(take());
            let f=u128::from_le_bytes(take());
            let pairs:Vec<[[u8;32];2]>=(0..n).map(|_|[take(),take()]).collect();
            let mut blocks:Vec<_>=(0..count).map(|_|S::from_le_bytes(take())).collect();
            blocks.reverse();
            let labels:Vec<_>=(0..2*n).map(|_|S::from_le_bytes(take())).collect();
            let active=labels.into_iter().map(|v|{
                let bit=take::<1>()[0];
                assert!(bit<2);
                EvaluatedWire::new(v,bit==1)
            }).collect();
            assert_eq!(stdin().read(&mut [0]).unwrap(),0);
            let e:StreamingResult<E,_,Vec<EvaluatedWire>>=CircuitBuilder::streaming_evaluation(
                Inputs(2*n,active),CAP,t,f,AesCcrGateHasher::new(salt),Table(blocks),|c,w|field(c,w));
            let mut answer=0u128;
            for (i,w) in e.output_value.iter().enumerate(){
                let [a,b]=[false,true].map(|v|hash(salt,i,v,w.active_label)==pairs[i][v as usize]);
                assert!(a^b);
                answer|=(b as u128)<<i;
            }
            send(&answer.to_le_bytes());
        }
        _=>panic!("operation")
    }
    assert_eq!(stdin().read(&mut [0]).unwrap(),0);
}
