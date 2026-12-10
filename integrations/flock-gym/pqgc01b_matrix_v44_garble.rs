//! V44: hierarchical physical matrix circuit using the pinned GSV implementation.
//! All child calls share one garbling session, label store and global gate index.
#![recursion_limit = "256"]
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    num::NonZero,
    path::{Path, PathBuf},
    time::Instant,
};
use garbled_snark_verifier::{
    AesCcrGateHasher, EvaluatedWire, GarbleMode, GarbledWire, Gate, GateType, S,
    Sha256LabelCommitHasher, WireId,
    circuit::{CircuitBuilder, CircuitContext, CircuitInput, CircuitMode, EncodeInput,
        EvaluateMode, FileSource, MultiCiphertextHandler, StreamingResult, FALSE_WIRE, TRUE_WIRE},
    cut_and_choose::LabelCommit,
    hashers::GateHasher,
    storage::Credits,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use whir_bitvm::bitvm3::{
    CiphertextCommitResult, GateTraceEvaluateMode, InputCommitmentTree,
    PublishedInputWireProof, StreamingCiphertextCommitter, label_preimage_be, sha256_commit_label,
};

const CAP: usize = 1 << 16;
const PREFIX_INPUTS: usize = 165_952;
const PREFIX_OUTPUTS: usize = 65_993;
const PREFIX_GATES: usize = 40_837_988;
const PREFIX_ANDS: usize = 5_152_946;
const PREFIX_SHA: &str = "16f92736cc2e24b38e5f8eb77d1fe90f0d1821dc08d27b4c88bd03355efa0fcc";
const MUL_SHA: &str = "50d3d96ac630ad9b3aaf227c871db3ee83ae017de43232a2e0df79c0788868b0";
const PROGRAM_SHA: &str = "0f2206c6b6a86360848d158052c1ff1d53a9cd3d8d9bfa9c5599b972bc51ea01";
const MATRIX_WORDS: usize = 93;
const MATRIX_START: usize = 54_089;
const MAX_PROGRAM_BYTES: u64 = 64 << 20;
const MAX_OPS: usize = 500_000;
const MAX_GATES: u64 = 1_100_000_000;
type Word = [WireId; 128];

#[derive(Clone, Copy, Debug)]
struct Row { a: u32, b: u32, and: bool }
#[derive(Clone, Debug)]
struct Net { inputs: usize, outputs: Vec<usize>, rows: Vec<Row>, ands: usize }

fn hex(b: &[u8]) -> String { b.iter().map(|b| format!("{b:02x}")).collect() }
fn file_sha(p: &Path) -> String {
    let mut r = BufReader::new(File::open(p).unwrap());
    let mut h = Sha256::new(); let mut b = [0u8; 1 << 16];
    loop { let n = r.read(&mut b).unwrap(); if n == 0 { break; } h.update(&b[..n]); }
    hex(&h.finalize())
}
fn decode(s: &str, n: usize) -> Vec<u8> {
    assert_eq!(s.len(), n * 2, "hex length");
    assert!(s.bytes().all(|x| x.is_ascii_hexdigit()), "hex encoding");
    (0..n).map(|i| u8::from_str_radix(&s[2*i..2*i+2], 16).unwrap()).collect()
}
fn pack(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0; bits.len().div_ceil(8)];
    for (i, &b) in bits.iter().enumerate() { out[i/8] |= u8::from(b) << (i%8); } out
}
fn unpack(b: &[u8], n: usize) -> Vec<bool> {
    assert_eq!(b.len(), n.div_ceil(8));
    if n % 8 != 0 { assert_eq!(b[b.len()-1] >> (n%8), 0, "bit padding"); }
    (0..n).map(|i| b[i/8] >> (i%8) & 1 != 0).collect()
}
fn parse_prefix(raw: &[u8]) -> Result<Net, String> {
    let (ni, no, ng, na) = (PREFIX_INPUTS, PREFIX_OUTPUTS, PREFIX_GATES, PREFIX_ANDS);
    if raw.len() != 24 + 4*no + 12*ng || raw.get(..8) != Some(b"PQGCPB01") { return Err("prefix size/header".into()); }
    let u = |p: usize| u32::from_le_bytes(raw[p..p+4].try_into().unwrap()) as usize;
    if [u(8),u(12),u(16),u(20)] != [ni,no,ng,na] { return Err("prefix geometry".into()); }
    let outputs: Vec<_> = (0..no).map(|i| u(24+4*i)).collect();
    if outputs.iter().any(|&x| x >= ni+2+ng) { return Err("prefix output range".into()); }
    let mut rows = Vec::with_capacity(ng); let mut count = 0;
    for i in 0..ng {
        let p = 24+4*no+12*i; let (a,b,t) = (u(p),u(p+4),u(p+8));
        if a >= ni+2+i || b >= ni+2+i || t > 1 { return Err("prefix topology/opcode".into()); }
        count += t; rows.push(Row {a:a as u32,b:b as u32,and:t==1});
    }
    if count != na { return Err("prefix AND count".into()); }
    Ok(Net {inputs:ni,outputs,rows,ands:count})
}
fn parse_mul(raw: &str) -> Result<Net, String> {
    let l: Vec<_> = raw.lines().collect();
    if l.len() != 24_028 || l[0] != "24024 24280" || l[1] != "2 128 128" || l[2] != "1 128" || l[3] != "" { return Err("multiplier geometry".into()); }
    let mut rows = Vec::with_capacity(24_024); let mut ands = 0;
    for (i, line) in l[4..].iter().enumerate() {
        let f: Vec<_> = line.split_whitespace().collect();
        if f.len()!=6 || f[0]!="2" || f[1]!="1" { return Err("multiplier row".into()); }
        let a: usize = f[2].parse().map_err(|_| "multiplier index")?;
        let b: usize = f[3].parse().map_err(|_| "multiplier index")?;
        let c: usize = f[4].parse().map_err(|_| "multiplier index")?;
        if a>=256+i || b>=256+i || c!=256+i || !["XOR","AND"].contains(&f[5]) { return Err("multiplier topology/opcode".into()); }
        let and = f[5] == "AND"; ands += usize::from(and);
        rows.push(Row {a:(a+2) as u32,b:(b+2) as u32,and});
    }
    if ands != 675 { return Err("multiplier AND count".into()); }
    Ok(Net {inputs:256,outputs:(24_154..24_282).collect(),rows,ands})
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinearMap { name: String, rows: Vec<[usize;2]>, outputs: Vec<usize> }
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Program {
    schema: String, input_words: usize, constants: Vec<String>, linear_maps: Vec<LinearMap>,
    ops: Vec<[usize;3]>, rhs_word: usize, target_word: usize, diagnostic_words: Vec<usize>,
}
fn parse_program(raw: &[u8]) -> Result<Program, String> {
    if raw.len() > MAX_PROGRAM_BYTES as usize { return Err("program byte bound".into()); }
    let p: Program = serde_json::from_slice(raw).map_err(|_| "program encoding")?;
    if p.schema != "pqgc01b-matrix-word-program/v44" || p.input_words != MATRIX_WORDS || p.target_word != 92 || !p.diagnostic_words.is_empty() { return Err("program schema/geometry".into()); }
    if p.ops.len()>MAX_OPS || p.constants.len()>128 || p.linear_maps.len()>32 || p.rhs_word>=MATRIX_WORDS+p.ops.len() { return Err("program bounds".into()); }
    for c in &p.constants { if c.len()!=32 || !c.bytes().all(|x|x.is_ascii_hexdigit()) { return Err("program constant encoding".into()); } }
    let mut names=BTreeSet::new();
    for m in &p.linear_maps {
        if m.name.len()>64 || !names.insert(&m.name) || m.rows.len()>32_768 || m.outputs.len()!=128 { return Err("linear map bounds".into()); }
        for (i,&[a,b]) in m.rows.iter().enumerate() { if a>=130+i || b>=130+i { return Err("linear map topology".into()); } }
        if m.outputs.iter().any(|&x|x>=130+m.rows.len()) { return Err("linear map output".into()); }
    }
    let mut reads=vec![0u64;MATRIX_WORDS+p.ops.len()];
    for (i,&[op,a,b]) in p.ops.iter().enumerate() {
        let end=MATRIX_WORDS+i;
        match op {
            0|1 if a<end && b<end => {reads[a]+=1;reads[b]+=1;},
            2 if a<p.linear_maps.len() && b<end => reads[b]+=1,
            3 if a<p.constants.len() && b==0 => (),
            _ => return Err("program opcode/topology".into()),
        }
    }
    reads[p.rhs_word]+=1;reads[p.target_word]+=1;
    if reads.iter().any(|&n|n>32_000) { return Err("program fanout bound".into()); }
    for i in MATRIX_WORDS..reads.len() { if reads[i]==0 { return Err("program dead word".into()); } }
    let gates: u64=p.ops.iter().map(|&[op,a,_]|match op{0=>128,1=>24_024,2=>p.linear_maps[a].rows.len() as u64,_=>0}).sum::<u64>()+383;
    if gates+PREFIX_GATES as u64+1 > MAX_GATES { return Err("expanded gate bound".into()); }
    Ok(p)
}
fn inline<C: CircuitContext>(ctx: &mut C, input: &[WireId], net: &Net) -> Vec<WireId> {
    assert_eq!(input.len(),net.inputs); let mut w=Vec::with_capacity(2+net.inputs+net.rows.len());
    w.extend([FALSE_WIRE,TRUE_WIRE]); w.extend_from_slice(input);
    for r in &net.rows {
        let c=ctx.issue_wire(); let (a,b)=(w[r.a as usize],w[r.b as usize]);
        ctx.add_gate(if r.and { Gate::and(a,b,c) } else { Gate::xor(a,b,c) }); w.push(c);
    }
    net.outputs.iter().map(|&i|w[i]).collect()
}
fn gate<C: CircuitContext>(ctx:&mut C,a:WireId,b:WireId,and:bool)->WireId {
    let c=ctx.issue_wire();ctx.add_gate(if and{Gate::and(a,b,c)}else{Gate::xor(a,b,c)});c
}
fn matrix<C: CircuitContext>(ctx:&mut C, packet:&[WireId], p:&Program, mul:&Net)->Vec<WireId>{
    assert_eq!(packet.len(),93*128);
    let mut w:Vec<Word>=packet.chunks_exact(128).map(|x|x.try_into().unwrap()).collect();
    w.reserve(p.ops.len());
    for &[op,a,b] in &p.ops {
        let out: Word=match op {
            0=>std::array::from_fn(|i|gate(ctx,w[a][i],w[b][i],false)),
            1=>{
                let inp:Vec<_>=w[a].iter().chain(w[b].iter()).copied().collect();
                ctx.with_named_child(*b"V44MUL01",inp,|c,x|inline(c,x,mul),128).try_into().unwrap()
            },
            2=>{
                let m=&p.linear_maps[a];let mut key=*b"V44LIN00";key[6]=(a&255)as u8;key[7]=(a>>8)as u8;
                let net=Net{inputs:128,outputs:m.outputs.clone(),rows:m.rows.iter().map(|&[a,b]|Row{a:a as u32,b:b as u32,and:false}).collect(),ands:0};
                ctx.with_named_child(key,w[b].to_vec(),|c,x|inline(c,x,&net),128).try_into().unwrap()
            },
            3=>{let bytes=decode(&p.constants[a],16);std::array::from_fn(|i|if bytes[i/8]>>(i%8)&1==1{TRUE_WIRE}else{FALSE_WIRE})},
            _=>unreachable!(),
        };w.push(out);
    }
    let rhs=w[p.rhs_word];let target=w[p.target_word];
    let mut equal:Vec<_>=(0..128).map(|i|{let d=gate(ctx,rhs[i],target[i],false);gate(ctx,d,TRUE_WIRE,false)}).collect();
    while equal.len()>1 { equal=equal.chunks_exact(2).map(|x|gate(ctx,x[0],x[1],true)).collect(); }
    let mut out=vec![equal[0]];out.extend(rhs);out
}
fn build<C:CircuitContext>(ctx:&mut C,inputs:&[WireId],p:&Program,mul:&Net,prefix:Option<&Net>)->Vec<WireId>{
    if let Some(prefix)=prefix {
        let old=ctx.with_named_child(*b"V44PRE43",inputs.to_vec(),|c,x|inline(c,x,prefix),PREFIX_OUTPUTS);
        let m=matrix(ctx,&old[MATRIX_START..MATRIX_START+93*128],p,mul);
        let combined=gate(ctx,old[0],m[0],true);let mut out=old;out.push(m[0]);out.push(combined);out.extend_from_slice(&m[1..]);out
    }else{matrix(ctx,inputs,p,mul)}
}

#[derive(Clone,Debug,Default,Serialize)]
struct MemoryStats { peak_live:usize, max_slot:usize, live:usize, allocations:u64, reads:u64, scheduled_gates:u64, scheduled_ands:u64, skipped_ands:u64, max_credit:u32 }
#[derive(Debug,Default)]
struct TrackedAcc<A:Default>{ inner:A, stats:MemoryStats }
#[derive(Debug)]
struct Tracked<M:CircuitMode>{ inner:M, remaining:Vec<u32>, stats:MemoryStats }
impl<M:CircuitMode> Tracked<M>{
    fn new(inner:M)->Self{Self{inner,remaining:vec![0;2],stats:MemoryStats::default()}}
    fn read(&mut self,id:WireId){
        if id==FALSE_WIRE||id==TRUE_WIRE{return;}
        assert_ne!(id,WireId::UNREACHABLE,"tracked read of unreachable");
        let x=self.remaining.get_mut(id.0).expect("tracked unknown slot");assert!(*x>0,"tracked use after release");
        *x-=1;self.stats.reads+=1;if *x==0{self.stats.live-=1;}
    }
}
impl<M:CircuitMode> CircuitMode for Tracked<M>{
    type WireValue=M::WireValue;type CiphertextAcc=TrackedAcc<M::CiphertextAcc>;
    fn false_value(&self)->Self::WireValue{self.inner.false_value()}
    fn true_value(&self)->Self::WireValue{self.inner.true_value()}
    fn allocate_wire(&mut self,c:Credits)->WireId{
        let id=self.inner.allocate_wire(c);if id==WireId::UNREACHABLE{assert_eq!(c,0);return id;}
        if id.0>=self.remaining.len(){self.remaining.resize(id.0+1,0);}
        assert_eq!(self.remaining[id.0],0,"live slot overwrite");self.remaining[id.0]=c as u32;
        self.stats.live+=1;self.stats.allocations+=1;self.stats.peak_live=self.stats.peak_live.max(self.stats.live);self.stats.max_slot=self.stats.max_slot.max(id.0);self.stats.max_credit=self.stats.max_credit.max(c as u32);id
    }
    fn lookup_wire(&mut self,id:WireId)->Option<Self::WireValue>{self.read(id);self.inner.lookup_wire(id)}
    fn feed_wire(&mut self,id:WireId,v:Self::WireValue){self.inner.feed_wire(id,v)}
    fn add_credits(&mut self,ids:&[WireId],c:NonZero<Credits>){
        for &id in ids{if id==TRUE_WIRE||id==FALSE_WIRE{continue;}let r=&mut self.remaining[id.0];assert!(*r>0);*r+=c.get()as u32;assert!(*r<=u16::MAX as u32,"tracked credit overflow");self.stats.max_credit=self.stats.max_credit.max(*r);}
        self.inner.add_credits(ids,c)
    }
    fn evaluate_gate(&mut self,g:&Gate){
        self.read(g.wire_a);self.read(g.wire_b);self.stats.scheduled_gates+=1;
        if g.gate_type==GateType::And{self.stats.scheduled_ands+=1;if g.wire_c==WireId::UNREACHABLE{self.stats.skipped_ands+=1;}}
        self.inner.evaluate_gate(g)
    }
    fn finalize_ciphertext_accumulator(self)->Self::CiphertextAcc{
        assert_eq!(self.stats.live,0,"all label slots released after output decode");
        TrackedAcc{inner:self.inner.finalize_ciphertext_accumulator(),stats:self.stats}
    }
}
#[derive(Clone,Debug)]struct GInput(usize);
impl CircuitInput for GInput{
    type WireRepr=Vec<WireId>;
    fn allocate(&self,mut f:impl FnMut()->WireId)->Self::WireRepr{(0..self.0).map(|_|f()).collect()}
    fn collect_wire_ids(r:&Self::WireRepr)->Vec<WireId>{r.clone()}
}
impl<H:GateHasher,T:garbled_snark_verifier::circuit::CiphertextHandler> EncodeInput<Tracked<GarbleMode<H,T>>> for GInput{
    fn encode(&self,ids:&Vec<WireId>,m:&mut Tracked<GarbleMode<H,T>>){for &id in ids{let v=m.inner.issue_garbled_wire();m.feed_wire(id,v);}}
}
#[derive(Clone,Debug)]struct EInput(Vec<EvaluatedWire>);
impl CircuitInput for EInput{
    type WireRepr=Vec<WireId>;
    fn allocate(&self,mut f:impl FnMut()->WireId)->Self::WireRepr{(0..self.0.len()).map(|_|f()).collect()}
    fn collect_wire_ids(r:&Self::WireRepr)->Vec<WireId>{r.clone()}
}
impl<M:CircuitMode<WireValue=EvaluatedWire>> EncodeInput<Tracked<M>> for EInput{
    fn encode(&self,ids:&Vec<WireId>,m:&mut Tracked<M>){for (&id,v)in ids.iter().zip(&self.0){m.feed_wire(id,v.clone());}}
}

#[derive(Clone,Debug)]struct Fixture{trial:usize,kind:String,input:Vec<bool>,output:Vec<bool>}
fn fixtures(path:&Path,mode:&str,ni:usize,no:usize)->Vec<Fixture>{
    assert!(fs::metadata(path).unwrap().len()<=4<<20);
    let x:Value=serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(x["schema"],"pqgc01b-matrix-fixtures/v44");assert_eq!(x["mode"],mode);
    let rows=x["rows"].as_array().unwrap();assert!(!rows.is_empty()&&rows.len()<=32);
    rows.iter().enumerate().map(|(i,r)|{
        assert_eq!(r["trial"].as_u64().unwrap()as usize,i);
        let kind=r["kind"].as_str().unwrap().to_owned();assert!(!kind.is_empty()&&kind.len()<=80);
        let input=decode(r["input_hex"].as_str().unwrap(),ni.div_ceil(8));
        let output=decode(r["output_hex"].as_str().unwrap(),no.div_ceil(8));
        assert_eq!(hex(&Sha256::digest(&input)),r["input_sha256"].as_str().unwrap());
        assert_eq!(hex(&Sha256::digest(&output)),r["expected_output_sha256"].as_str().unwrap());
        Fixture{trial:i,kind,input:unpack(&input,ni),output:unpack(&output,no)}
    }).collect()
}
#[derive(Clone,Debug)]struct Shape{inputs:usize,outputs:Vec<u32>,gates:u64,ands:u64,mul_calls:usize,xor_words:usize,linear_calls:usize,const_words:usize}
fn shape(p:&Program,prefix:Option<&Net>)->Shape{
    let ni=if prefix.is_some(){PREFIX_INPUTS}else{93*128};let mut next=(ni+2)as u32;
    let old=if let Some(n)=prefix{next+=n.rows.len()as u32;n.outputs.iter().map(|&x|x as u32).collect::<Vec<_>>()}else{Vec::new()};
    let initial:Vec<_>=if prefix.is_some(){old[MATRIX_START..MATRIX_START+93*128].to_vec()}else{(2..2+93*128).map(|x|x as u32).collect()};
    let mut words:Vec<[u32;128]>=initial.chunks_exact(128).map(|x|x.try_into().unwrap()).collect();words.reserve(p.ops.len());
    let(mut mul_calls,mut xor_words,mut linear_calls,mut const_words)=(0,0,0,0);
    for &[op,a,b] in &p.ops{
        let w=match op{
            0=>{xor_words+=1;let first=next;next+=128;std::array::from_fn(|i|first+i as u32)},
            1=>{mul_calls+=1;let first=next;next+=24_024;std::array::from_fn(|i|first+24_024-128+i as u32)},
            2=>{linear_calls+=1;let m=&p.linear_maps[a];let first=next;next+=m.rows.len()as u32;std::array::from_fn(|i|{let o=m.outputs[i];match o{0=>0,1=>1,2..=129=>words[b][o-2],_=>first+(o-130)as u32}})},
            3=>{const_words+=1;let c=decode(&p.constants[a],16);std::array::from_fn(|i|u32::from(c[i/8]>>(i%8)&1))},
            _=>unreachable!(),
        };words.push(w);
    }
    let rhs=words[p.rhs_word];next+=383;let eq=next-1;
    let outputs=if prefix.is_some(){let combined=next;next+=1;let mut out=old;out.push(eq);out.push(combined);out.extend(rhs);out}else{let mut out=vec![eq];out.extend(rhs);out};
    let gates=next as u64-ni as u64-2;let ands=mul_calls as u64*675+127+if prefix.is_some(){PREFIX_ANDS as u64+1}else{0};
    assert!(gates<=MAX_GATES);assert_eq!(outputs.len(),if prefix.is_some(){66_123}else{129});
    Shape{inputs:ni,outputs,gates,ands,mul_calls,xor_words,linear_calls,const_words}
}
#[derive(Clone,Copy,Debug)]struct Sym{id:u32,mask:u32}
struct Audit{next:u32,gates:u64,ands:u64,lanes:u32,hash:Sha256,buffer:Vec<u8>}
impl Audit{
    fn new(s:&Shape,lanes:usize)->Self{
        let mut hash=Sha256::new();hash.update(b"PQGCPB01");
        for v in [s.inputs as u32,s.outputs.len()as u32,s.gates as u32,s.ands as u32]{hash.update(v.to_le_bytes());}
        for &v in &s.outputs{hash.update(v.to_le_bytes());}
        Self{next:s.inputs as u32+2,gates:0,ands:0,lanes:if lanes==32{u32::MAX}else{(1u32<<lanes)-1},hash,buffer:Vec::with_capacity(12*65536)}
    }
    fn constant(&self,bit:bool)->Sym{Sym{id:u32::from(bit),mask:if bit{self.lanes}else{0}}}
    fn gate(&mut self,a:Sym,b:Sym,and:bool)->Sym{
        assert!(a.id<self.next&&b.id<self.next);let id=self.next;self.next+=1;self.gates+=1;self.ands+=u64::from(and);
        self.buffer.extend_from_slice(&a.id.to_le_bytes());self.buffer.extend_from_slice(&b.id.to_le_bytes());self.buffer.extend_from_slice(&u32::from(and).to_le_bytes());
        if self.buffer.len()>=12*65536{self.hash.update(&self.buffer);self.buffer.clear();}
        Sym{id,mask:if and{a.mask&b.mask}else{a.mask^b.mask}}
    }
    fn inline(&mut self,input:&[Sym],net:&Net)->Vec<Sym>{
        assert_eq!(input.len(),net.inputs);let mut w=Vec::with_capacity(net.inputs+2+net.rows.len());w.extend([self.constant(false),self.constant(true)]);w.extend_from_slice(input);
        for r in &net.rows{let v=self.gate(w[r.a as usize],w[r.b as usize],r.and);w.push(v);}
        net.outputs.iter().map(|&i|w[i]).collect()
    }
    fn finish(mut self)->String{self.hash.update(&self.buffer);hex(&self.hash.finalize())}
}
fn physical_audit(p:&Program,mul:&Net,prefix:Option<&Net>,fixtures:&[Fixture],s:&Shape)->Value{
    let start=Instant::now();let mut audit=Audit::new(s,fixtures.len());
    let input:Vec<_>=(0..s.inputs).map(|i|Sym{id:i as u32+2,mask:fixtures.iter().enumerate().fold(0u32,|a,(j,f)|a|(u32::from(f.input[i])<<j))}).collect();
    let old=prefix.map(|n|audit.inline(&input,n));
    let packet=old.as_ref().map(|o|&o[MATRIX_START..MATRIX_START+93*128]).unwrap_or(&input);
    let mut words:Vec<[Sym;128]>=packet.chunks_exact(128).map(|x|x.try_into().unwrap()).collect();words.reserve(p.ops.len());
    for &[op,a,b] in &p.ops{
        let word=match op{
            0=>std::array::from_fn(|i|audit.gate(words[a][i],words[b][i],false)),
            1=>{let inp:Vec<_>=words[a].iter().chain(words[b].iter()).copied().collect();audit.inline(&inp,mul).try_into().unwrap()},
            2=>{let m=&p.linear_maps[a];let net=Net{inputs:128,outputs:m.outputs.clone(),rows:m.rows.iter().map(|&[a,b]|Row{a:a as u32,b:b as u32,and:false}).collect(),ands:0};audit.inline(&words[b],&net).try_into().unwrap()},
            3=>{let c=decode(&p.constants[a],16);std::array::from_fn(|i|audit.constant(c[i/8]>>(i%8)&1==1))},
            _=>unreachable!(),
        };words.push(word);
    }
    let rhs=words[p.rhs_word];let target=words[p.target_word];
    let mut eq:Vec<_>=(0..128).map(|i|{let d=audit.gate(rhs[i],target[i],false);audit.gate(d,audit.constant(true),false)}).collect();
    while eq.len()>1{eq=eq.chunks_exact(2).map(|x|audit.gate(x[0],x[1],true)).collect();}
    let output=if let Some(mut old)=old{let combined=audit.gate(old[0],eq[0],true);old.push(eq[0]);old.push(combined);old.extend(rhs);old}else{let mut out=vec![eq[0]];out.extend(rhs);out};
    assert_eq!(output.iter().map(|x|x.id).collect::<Vec<_>>(),s.outputs);
    assert_eq!(audit.gates,s.gates);assert_eq!(audit.ands,s.ands);
    let mut rows=Vec::new();
    for(i,f)in fixtures.iter().enumerate(){let actual:Vec<_>=output.iter().map(|w|w.mask>>i&1==1).collect();assert_eq!(actual,f.output,"physical output mismatch on {}",f.kind);rows.push(json!({"trial":f.trial,"kind":f.kind,"input_sha256":hex(&Sha256::digest(pack(&f.input))),"expected_output_sha256":hex(&Sha256::digest(pack(&actual))),"matrix_equal":actual[if prefix.is_some(){65993}else{0}],"combined_accept":if prefix.is_some(){Some(actual[65994])}else{None}}));}
    let expanded_sha=audit.finish();
    json!({"schema":"pqgc01b-matrix-physical-audit/v44","inputs":s.inputs,"outputs":s.outputs.len(),"gates":s.gates,"ands":s.ands,"xors":s.gates-s.ands,"expanded_pqgcpb_bytes":24+4*s.outputs.len()as u64+12*s.gates,"expanded_pqgcpb_sha256":expanded_sha,"expanded_netlist_materialized":false,"word_ops":p.ops.len(),"mul_calls":s.mul_calls,"xor_words":s.xor_words,"linear_calls":s.linear_calls,"constant_words":s.const_words,"physical_cases":fixtures.len(),"physical_gate_checks":s.gates,"physical_output_bit_checks":fixtures.len()*s.outputs.len(),"elapsed_ns":start.elapsed().as_nanos()as u64,"rows":rows})
}

struct CachedInputPaths{levels:Vec<Vec<[u8;32]>>}
impl CachedInputPaths{
    fn new(tree:&InputCommitmentTree)->Self{
        assert!(!tree.leaves.is_empty());let mut levels=vec![tree.leaves.clone()];
        while levels.last().unwrap().len()>1{
            let prev=levels.last().unwrap();let mut next=Vec::with_capacity(prev.len().div_ceil(2));
            for pair in prev.chunks(2){let mut h=Sha256::new();h.update([1u8]);h.update(pair[0]);h.update(*pair.get(1).unwrap_or(&pair[0]));next.push(h.finalize().into());}
            levels.push(next);
        }
        assert_eq!(levels.last().unwrap()[0],tree.root);Self{levels}
    }
    fn proof(&self,tree:&InputCommitmentTree,i:usize,wire:&EvaluatedWire)->PublishedInputWireProof{
        assert!(i<tree.commits.len());let mut index=i;let mut path=Vec::with_capacity(self.levels.len()-1);
        for level in &self.levels[..self.levels.len()-1]{path.push(level[(index^1).min(level.len()-1)]);index>>=1;}
        let c=&tree.commits[i];PublishedInputWireProof{wire_idx:i,bit:wire.value,active_label_be:label_preimage_be(wire.active_label),commit_false:c.commit_false,commit_true:c.commit_true,merkle_siblings:path}
    }
}
fn commit(w:&GarbledWire)->LabelCommit<[u8;32]>{LabelCommit::new::<Sha256LabelCommitHasher>(w.label0,w.label1,&None)}
fn rss()->u64{fs::read_to_string("/proc/self/status").ok().and_then(|s|s.lines().find(|l|l.starts_with("VmHWM:")).and_then(|l|l.split_whitespace().nth(1)?.parse::<u64>().ok())).unwrap_or(0)*1024}
struct FileCommitter{writer:BufWriter<File>,inner:StreamingCiphertextCommitter}
impl FileCommitter{fn new(path:&Path)->Self{Self{writer:BufWriter::with_capacity(1<<16,File::create(path).unwrap()),inner:StreamingCiphertextCommitter::new(&[],None)}}}
impl MultiCiphertextHandler<1> for FileCommitter{
    type Result=CiphertextCommitResult;
    fn handle(&mut self,cts:[S;1]){self.writer.write_all(&cts[0].to_bytes()).unwrap();self.inner.handle(cts);}
    fn finalize(mut self)->Self::Result{self.writer.flush().unwrap();self.inner.finalize()}
}
type GResult=StreamingResult<Tracked<GarbleMode<AesCcrGateHasher,FileCommitter>>,GInput,Vec<GarbledWire>>;
fn check_stats(stats:&MemoryStats,s:&Shape){
    assert_eq!(stats.scheduled_gates,s.gates);assert_eq!(stats.scheduled_ands,s.ands);
    assert_eq!(stats.skipped_ands,0,"every physical AND must emit a ciphertext");assert_eq!(stats.live,0);
}
fn garble(p:&Program,mul:&Net,prefix:Option<&Net>,s:&Shape,path:&Path,seed:[u8;32])->(GResult,S,u64){
    let mode=GarbleMode::<AesCcrGateHasher,_>::new_with_seed(CAP,seed,FileCommitter::new(path));let salt=*mode.gate_hasher_seed();
    let t=Instant::now();let result:GResult=CircuitBuilder::run_streaming(GInput(s.inputs),Tracked::new(mode),|ctx,inputs|build(ctx,inputs,p,mul,prefix));
    let elapsed=t.elapsed().as_nanos()as u64;
    assert_eq!(result.gate_count.total_gate_count(),s.gates);assert_eq!(result.gate_count.nonfree_gate_count(),s.ands);
    check_stats(&result.ciphertext_handler_result.stats,s);assert_eq!(result.ciphertext_handler_result.inner.count,s.ands);
    assert_eq!(fs::metadata(path).unwrap().len(),s.ands*16);(result,salt,elapsed)
}
fn same_ct(a:&CiphertextCommitResult,b:&CiphertextCommitResult)->bool{a.count==b.count&&a.blake3_hash==b.blake3_hash&&a.sha256_merkle_root==b.sha256_merkle_root}
fn read_ct_commit(path:&Path,count:u64)->Option<CiphertextCommitResult>{
    if count>MAX_GATES||fs::metadata(path).ok()?.len()!=count*16{return None;}
    let mut reader=BufReader::with_capacity(1<<16,File::open(path).ok()?);let mut c=StreamingCiphertextCommitter::new(&[],None);let mut bytes=[0u8;16];
    for _ in 0..count{reader.read_exact(&mut bytes).ok()?;c.handle([S::from_bytes(bytes)]);}
    let mut extra=[0u8;1];if reader.read(&mut extra).ok()?!=0{return None;}Some(c.finalize())
}
fn verify_ct(path:&Path,expected:&CiphertextCommitResult)->bool{read_ct_commit(path,expected.count).is_some_and(|c|same_ct(&c,expected))}
fn verify_outputs(output:&[EvaluatedWire],bits:&[bool],commits:&[LabelCommit<[u8;32]>])->bool{
    output.len()==bits.len()&&commits.len()==bits.len()&&output.iter().zip(commits).zip(bits).all(|((w,c),&bit)|w.value==bit&&sha256_commit_label(w.active_label)==c.commit_for_value(bit))
}
fn trial(p:&Program,mul:&Net,prefix:Option<&Net>,s:&Shape,dir:&Path,f:&Fixture,previous:&mut Option<S>)->Value{
    let path=dir.join("temporary.ct");let mut seed=[0u8;32];OsRng.fill_bytes(&mut seed);
    println!("PQGC_V44_PHASE trial={} garble",f.trial);
    let(g,salt,garble_ns)=garble(p,mul,prefix,s,&path,seed);let ct=&g.ciphertext_handler_result.inner;assert!(verify_ct(&path,ct));
    let active=EInput(g.input_wire_values.iter().zip(&f.input).map(|(w,&bit)|EvaluatedWire::new_from_garbled(w,bit)).collect());
    let tree=InputCommitmentTree::build(g.input_wire_values.iter().map(commit).collect());let start=Instant::now();let cache=CachedInputPaths::new(&tree);
    for i in [0,1,s.inputs/2,s.inputs-1]{assert_eq!(cache.proof(&tree,i,&active.0[i]),tree.prove_published_wire(i,&active.0[i]));}
    for(i,w)in active.0.iter().enumerate(){assert!(cache.proof(&tree,i,w).verify(tree.root));}
    let auth_ns=start.elapsed().as_nanos()as u64;
    let mut wrong=cache.proof(&tree,0,&active.0[0]);wrong.bit=!wrong.bit;assert!(!wrong.verify(tree.root));
    let mut wrong=cache.proof(&tree,0,&active.0[0]);wrong.active_label_be[0]^=1;assert!(!wrong.verify(tree.root));
    let mut wrong=cache.proof(&tree,0,&active.0[0]);wrong.wire_idx=1;assert!(!wrong.verify(tree.root));
    let cross=previous.map(|label|{let mut wrong=cache.proof(&tree,0,&active.0[0]);wrong.active_label_be=label_preimage_be(label);assert!(!wrong.verify(tree.root));true}).unwrap_or(false);*previous=Some(active.0[0].active_label);
    let output_commits:Vec<_>=g.output_value.iter().map(commit).collect();
    println!("PQGC_V44_PHASE trial={} evaluate",f.trial);
    let start=Instant::now();let mode=EvaluateMode::new(AesCcrGateHasher::from_seed(salt),CAP,g.true_wire_constant.label1,g.false_wire_constant.label0,FileSource::from_path(&path).unwrap());
    let eval:StreamingResult<_,_,Vec<EvaluatedWire>>=CircuitBuilder::run_streaming(active.clone(),Tracked::new(mode),|ctx,inputs|build(ctx,inputs,p,mul,prefix));
    let evaluate_ns=start.elapsed().as_nanos()as u64;check_stats(&eval.ciphertext_handler_result.stats,s);
    assert_eq!(eval.ciphertext_handler_result.inner,ct.blake3_hash);assert!(verify_outputs(&eval.output_value,&f.output,&output_commits),"all ordinary output labels authenticate");
    println!("PQGC_V44_PHASE trial={} trace",f.trial);
    let start=Instant::now();let mode=GateTraceEvaluateMode::new(AesCcrGateHasher::from_seed(salt),CAP,g.true_wire_constant.label1,g.false_wire_constant.label0,FileSource::from_path(&path).unwrap(),&[]);
    let trace:StreamingResult<_,_,Vec<EvaluatedWire>>=CircuitBuilder::run_streaming(active,Tracked::new(mode),|ctx,inputs|build(ctx,inputs,p,mul,prefix));
    let trace_ns=start.elapsed().as_nanos()as u64;check_stats(&trace.ciphertext_handler_result.stats,s);
    assert_eq!(trace.ciphertext_handler_result.inner.total_nonfree_gates,s.ands);assert_eq!(trace.ciphertext_handler_result.inner.total_gates,s.gates as usize);
    assert_eq!(trace.output_value,eval.output_value,"trace evaluator active-label parity");assert!(verify_outputs(&trace.output_value,&f.output,&output_commits));
    let mut bad_outputs=output_commits.clone();if f.output[0]{bad_outputs[0].commit_true[0]^=1;}else{bad_outputs[0].commit_false[0]^=1;}assert!(!verify_outputs(&trace.output_value,&f.output,&bad_outputs));
    let ciphertext_sha=file_sha(&path);let mut replay_checked=false;
    if f.trial==0{
        println!("PQGC_V44_PHASE trial=0 seed-replay");let replay=dir.join("temporary-replay.ct");let(g2,salt2,_)=garble(p,mul,prefix,s,&replay,seed);
        assert_eq!(salt2,salt);assert!(same_ct(ct,&g2.ciphertext_handler_result.inner));assert_eq!(g2.output_value,g.output_value);assert_eq!(g2.input_wire_values,g.input_wire_values);assert_eq!(file_sha(&replay),ciphertext_sha);
        let mut file=File::options().read(true).write(true).open(&replay).unwrap();let mut first=[0u8;1];file.read_exact(&mut first).unwrap();first[0]^=1;file.seek(SeekFrom::Start(0)).unwrap();file.write_all(&first).unwrap();file.flush().unwrap();assert!(!verify_ct(&replay,ct));
        file.set_len(ct.count*16-1).unwrap();assert!(!verify_ct(&replay,ct));file.set_len(ct.count*16+1).unwrap();assert!(!verify_ct(&replay,ct));drop(file);fs::remove_file(replay).unwrap();replay_checked=true;
    }
    fs::remove_file(path).unwrap();
    json!({"trial":f.trial,"kind":f.kind,"garble_ns":garble_ns,"evaluate_ns":evaluate_ns,"trace_evaluate_ns":trace_ns,"cached_path_auth_ns":auth_ns,
        "ciphertext_records":ct.count,"ciphertext_bytes":ct.count*16,"ciphertext_sha256":ciphertext_sha,"ciphertext_blake3":hex(&ct.blake3_hash),"ciphertext_merkle_root":hex(&ct.sha256_merkle_root),
        "authenticated_input_wires":s.inputs,"authenticated_output_wires":s.outputs.len(),"original_path_parity_checks":4,"input_sha256":hex(&Sha256::digest(pack(&f.input))),"expected_output_sha256":hex(&Sha256::digest(pack(&f.output))),
        "matrix_equal":f.output[if prefix.is_some(){65993}else{0}],"upstream_accept":if prefix.is_some(){Some(f.output[0])}else{None},"combined_accept":if prefix.is_some(){Some(f.output[65994])}else{None},
        "cross_session_input_rejected":cross,"wrong_bit_rejected":true,"wrong_label_rejected":true,"wrong_index_rejected":true,"wrong_output_commitment_rejected":true,"seed_replay_and_three_ct_mutations_checked":replay_checked,
        "trace_checkpoint_count":trace.ciphertext_handler_result.inner.num_checkpoints,"trace_checkpoints_root":hex(&trace.ciphertext_handler_result.inner.trace_checkpoints_root),
        "garble_liveness":g.ciphertext_handler_result.stats,"evaluate_liveness":eval.ciphertext_handler_result.stats,"trace_liveness":trace.ciphertext_handler_result.stats,"peak_process_rss_bytes":rss()})
}

fn parser_controls(raw:&[u8],mul_raw:&str)->usize{
    let mut count=0;
    let mut value:Value=serde_json::from_slice(raw).unwrap();
    for(key,bad)in [("schema",json!("bad")),("input_words",json!(92)),("target_word",json!(91)),("diagnostic_words",json!([0]))]{let before=value[key].take();value[key]=bad;assert!(parse_program(&serde_json::to_vec(&value).unwrap()).is_err());value[key]=before;count+=1;}
    let before=value["ops"][0].take();for bad in [json!([4,0,0]),json!([0,93,0]),json!([2,1000,0]),json!([3,1000,0])]{value["ops"][0]=bad;assert!(parse_program(&serde_json::to_vec(&value).unwrap()).is_err());count+=1;}value["ops"][0]=before;
    assert!(parse_program(&raw[..raw.len()/2]).is_err());count+=1;
    value["extra"]=json!(true);assert!(parse_program(&serde_json::to_vec(&value).unwrap()).is_err());count+=1;
    let mut bad=mul_raw.to_owned();bad.replace_range(..1,"0");assert!(parse_mul(&bad).is_err());count+=1;
    assert!(parse_mul(&mul_raw[..mul_raw.len()/2]).is_err());count+=1;count
}
fn main(){
    let args:Vec<_>=std::env::args().collect();assert_eq!(args.len(),8,"usage: pqgc01b_matrix_v44_garble audit|garble matrix|matrix-connected PROGRAM F128 PREFIX_OR_DASH FIXTURES OUT_DIR");
    let action=&args[1];assert!(["audit","garble"].contains(&action.as_str()));let mode=&args[2];assert!(["matrix","matrix-connected"].contains(&mode.as_str()));
    let program_path=PathBuf::from(&args[3]);let mul_path=PathBuf::from(&args[4]);let prefix_path=PathBuf::from(&args[5]);let fixture_path=PathBuf::from(&args[6]);let dir=PathBuf::from(&args[7]);fs::create_dir_all(&dir).unwrap();
    assert!(fs::metadata(&program_path).unwrap().len()<=MAX_PROGRAM_BYTES);let raw=fs::read(&program_path).unwrap();let p=parse_program(&raw).unwrap();let program_sha=hex(&Sha256::digest(&raw));assert_eq!(program_sha,PROGRAM_SHA,"registered matrix program digest");
    assert!(fs::metadata(&mul_path).unwrap().len()<2<<20);let mul_raw=fs::read_to_string(&mul_path).unwrap();assert_eq!(hex(&Sha256::digest(mul_raw.as_bytes())),MUL_SHA);let mul=parse_mul(&mul_raw).unwrap();
    let prefix=if mode=="matrix-connected"{assert_eq!(fs::metadata(&prefix_path).unwrap().len(),490_319_852);let raw=fs::read(&prefix_path).unwrap();assert_eq!(hex(&Sha256::digest(&raw)),PREFIX_SHA);Some(parse_prefix(&raw).unwrap())}else{assert_eq!(args[5],"-");None};
    let negatives=parser_controls(&raw,&mul_raw);let s=shape(&p,prefix.as_ref());assert_eq!(mul.ands,675);assert_eq!((s.gates,s.ands),if prefix.is_some(){(820_816_745,26_466_199)}else{(779_978_756,21_313_252)});let fixtures=fixtures(&fixture_path,mode,s.inputs,s.outputs.len());let fixture_sha=file_sha(&fixture_path);
    println!("PQGC_V44_PHASE {} physical-audit {} cases",mode,fixtures.len());let mut audit=physical_audit(&p,&mul,prefix.as_ref(),&fixtures,&s);
    audit["mode"]=json!(mode);audit["program_sha256"]=json!(program_sha);audit["f128_bristol_sha256"]=json!(MUL_SHA);audit["prefix_pqgcpb_sha256"]=json!(if prefix.is_some(){Some(PREFIX_SHA)}else{None});audit["fixture_sha256"]=json!(fixture_sha);audit["parser_negative_cases"]=json!(negatives);audit["peak_process_rss_bytes"]=json!(rss());
    fs::write(dir.join("physical-audit.json"),serde_json::to_string_pretty(&audit).unwrap()).unwrap();println!("PQGC_V44_AUDIT_SUMMARY {}",serde_json::to_string(&audit).unwrap());if action=="audit"{return;}
    let mut rows=Vec::new();let mut previous=None;
    for f in &fixtures{rows.push(trial(&p,&mul,prefix.as_ref(),&s,&dir,f,&mut previous));fs::write(dir.join("partial-rows.json"),serde_json::to_string_pretty(&rows).unwrap()).unwrap();println!("PQGC_V44_PROGRESS {} {}/{}",mode,f.trial+1,fixtures.len());}
    let median=|key:&str|{let mut x:Vec<_>=rows.iter().map(|v|v[key].as_u64().unwrap()).collect();x.sort_unstable();if x.len()%2==0{(x[x.len()/2-1]+x[x.len()/2])/2}else{x[x.len()/2]}};
    let report=json!({"schema":"pqgc01b-matrix-garbling/v44","mode":mode,"input_bits":s.inputs,"output_bits":s.outputs.len(),"gsv_rev":"af374b4a5bb5a805ecaea749c61ff446986e8f10","trace05b_rev":"795666a6ab0912b876aad3ef35b7f9dc187574dc","gate_hasher":"AES-CCR","label_bytes":16,
        "program_sha256":program_sha,"f128_bristol_sha256":MUL_SHA,"prefix_pqgcpb_sha256":if prefix.is_some(){Some(PREFIX_SHA)}else{None},"fixture_sha256":fixture_sha,"expanded_pqgcpb_sha256":audit["expanded_pqgcpb_sha256"],"expanded_pqgcpb_bytes":audit["expanded_pqgcpb_bytes"],"expanded_netlist_materialized":false,
        "gates":s.gates,"nonfree_gates":s.ands,"ciphertext_bytes":16*s.ands,"word_ops":p.ops.len(),"mul_calls":s.mul_calls,"xor_words":s.xor_words,"linear_calls":s.linear_calls,"constant_words":s.const_words,"trials":rows.len(),"parser_negative_cases":negatives,
        "median_garble_ns":median("garble_ns"),"median_evaluate_ns":median("evaluate_ns"),"median_trace_evaluate_ns":median("trace_evaluate_ns"),"median_cached_path_auth_ns":median("cached_path_auth_ns"),"peak_process_rss_bytes":rss(),"rows":rows,
        "single_gsv_session_per_trial":true,"shared_global_gate_index_across_children":true,"all_declared_ands_emitted":true,"all_label_slots_released":true,"public_matrix_plan_fixed":true,"matrix_equality_bit":if prefix.is_some(){65993}else{0},"combined_accept_bit":if prefix.is_some(){Some(65994)}else{None},"external_input_bits_added":if prefix.is_some(){0}else{93*128},
        "acceptance_semantics":if prefix.is_some(){"Original V43 outputs are preserved; bit65993 is ordinary public MatrixAssertion equality and bit65994 combines V43 acceptance with matrix equality."}else{"Bit0 is ordinary public MatrixAssertion equality; bits1..128 are the computed RHS."},"real_matrix_discharge_pending":false,"ring_assertion_discharge_pending":true,"merged_verifier_pending":true,"complete_verifier_garbled":false,"malicious_garbling_qualified":false,"label_acquisition_qualified":false,"pq_security_qualified":false,"production_ready":false});
    fs::write(dir.join(format!("{mode}.json")),serde_json::to_string_pretty(&report).unwrap()).unwrap();println!("PQGC_V44_GARBLE_SUMMARY {}",serde_json::to_string(&report).unwrap());
}
