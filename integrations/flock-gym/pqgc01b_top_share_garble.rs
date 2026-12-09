//! PQGC-01B V26: fixed top-stage sharing comparison and cached input paths.
//! No production keys, Bitcoin transactions, or security qualification.
use std::{
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};
use garbled_snark_verifier::{
    AesCcrGateHasher, EvaluatedWire, GarbledWire, GarbleMode, Gate, S,
    Sha256LabelCommitHasher, WireId,
    circuit::{CircuitBuilder, CircuitContext, CircuitMode, EvaluateMode, FileSource,
        MultiCiphertextHandler, StreamingResult, FALSE_WIRE, TRUE_WIRE},
    cut_and_choose::LabelCommit,
    hashers::GateHasher,
};
use rand::{rngs::OsRng, RngCore};
use serde_json::json;
use sha2::{Digest, Sha256};
use whir_bitvm::bitvm3::{
    ActiveWireInput, BitLenInput, CiphertextCommitResult, GateTraceEvaluateMode,
    InputCommitmentTree, PublishedInputWireProof, label_preimage_be, StreamingCiphertextCommitter, sha256_commit_label,
};

const CAP: usize = 1 << 16;
const MAX_GATES: usize = 9_000_000;
const MAX_NETLIST_BYTES: u64 = 16 * 1024 * 1024;
#[derive(Clone,Copy,Debug)]
struct Row{a:usize,b:usize,and:bool}
#[derive(Debug)]
struct Parent{rows:Vec<Row>,outputs:Vec<usize>}
#[derive(Clone,Copy,Debug)]
enum Op{Gate(Row),Parent(usize)}
#[derive(Debug)]
struct Net{ops:Vec<Op>,parent:Parent,ands:u64,gates:u64,inputs:usize,outputs:Vec<usize>,virtual_wires:usize,shared:bool,hashes:usize}
fn numbers(fields:&[&str])->Result<Vec<usize>,String>{
    fields.iter().map(|v|v.parse::<usize>().map_err(|_|"bad number".to_string())).collect()
}
fn parent_parse(raw:&str)->Result<Parent,String>{
    if raw.len()>2*1024*1024{return Err("parent file cap".into());}
    let mut l=raw.lines();
    let h:Vec<_>=l.next().ok_or("header")?.split_whitespace().collect();
    if h.len()!=5||h[0]!="PQGCSH1"||numbers(&h[1..])?!=[512,256,68194,10177]{return Err("parent shape".into());}
    let mut rows=Vec::with_capacity(68194);let mut count=0usize;
    for i in 0..68194{
        let f:Vec<_>=l.next().ok_or("gate")?.split_whitespace().collect();
        if f.len()!=4{return Err("parent arity".into());}
        let n=numbers(&f[..3])?;let [a,b,w]=[n[0],n[1],n[2]];
        if w!=514+i||a>=w||b>=w{return Err("parent topology".into());}
        let and=match f[3]{"AND"=>true,"XOR"=>false,_=>return Err("parent opcode".into())};
        count+=usize::from(and);rows.push(Row{a,b,and});
    }
    let o:Vec<_>=l.next().ok_or("outputs")?.split_whitespace().collect();let outputs=numbers(&o)?;
    if count!=10177||outputs.len()!=256||outputs.iter().any(|&w|w>=514+rows.len())||l.next().is_some(){return Err("parent ledger".into());}
    Ok(Parent{rows,outputs})
}
fn parse(s:&str,parent:&str,shared:bool)->Result<Net,String>{
    if s.len() as u64>MAX_NETLIST_BYTES{return Err("netlist cap".into());}
    let parent=parent_parse(parent)?;let mut l=s.lines();let h:Vec<_>=l.next().ok_or("header")?.split_whitespace().collect();
    if h.len()!=10||h[0]!="PQGCTS1"{return Err("header magic".into());}
    let v=numbers(&h[1..])?;
    let want=if shared{[11,6,119,1,92544,519624,628490,831551,4052425]}else{[11,6,119,0,92544,292607,415498,1309366,7098208]};
    if v!=want{return Err("registered dimensions".into());}
    let ni=v[4];let nops=v[5];let nw=v[6];let nf=v[7] as u64;let nx=v[8] as u64;
    if nf+nx>MAX_GATES as u64{return Err("expanded gate cap".into());}
    let mut w=ni+2;let mut rows=Vec::with_capacity(nops);let mut ac=0u64;let mut xc=0u64;let mut pc=0usize;
    for _ in 0..nops{
        let f:Vec<_>=l.next().ok_or("operation")?.split_whitespace().collect();
        if f.len()==3&&f[0]=="P"{
            let n=numbers(&f[1..])?;
            let expected=2+64*256+640*pc+128;
            if n[0]!=expected||n[0]+512>w||n[1]!=w{return Err("parent macro input/topology".into());}
            rows.push(Op::Parent(n[0]));w+=256;pc+=1;
        }else if f.len()==4{
            let n=numbers(&f[1..])?;let [a,b,z]=[n[0],n[1],n[2]];
            if z!=w||a>=w||b>=w{return Err("outer topology".into());}
            let and=match f[0]{"A"=>true,"X"=>false,_=>return Err("outer opcode".into())};
            if and{ac+=1;}else{xc+=1;}
            rows.push(Op::Gate(Row{a,b,and}));w+=1;
        }else{return Err("operation arity".into());}
    }
    let o:Vec<_>=l.next().ok_or("output")?.split_whitespace().collect();let outputs=numbers(&o)?;
    if outputs.len()!=1||outputs[0]<2||outputs[0]>=w||w!=nw||l.next().is_some()||pc!=(if shared{64}else{119})||ac+10177*pc as u64!=nf||xc+58017*pc as u64!=nx{return Err("expanded ledger".into());}
    Ok(Net{ops:rows,parent,ands:nf,gates:nf+nx,inputs:ni,outputs,virtual_wires:nw,shared,hashes:pc})
}
fn build<C:CircuitContext>(ctx:&mut C,inputs:&[WireId],net:&Net)->Vec<WireId>{
    assert_eq!(inputs.len(),net.inputs);
    let mut w=Vec::with_capacity(net.virtual_wires);w.extend([FALSE_WIRE,TRUE_WIRE]);w.extend_from_slice(inputs);
    let mut local=Vec::with_capacity(514+net.parent.rows.len());
    for op in &net.ops{
        match *op{
            Op::Gate(r)=>{let c=ctx.issue_wire();ctx.add_gate(if r.and{Gate::and(w[r.a],w[r.b],c)}else{Gate::xor(w[r.a],w[r.b],c)});w.push(c);}
            Op::Parent(at)=>{
                local.clear();local.extend([FALSE_WIRE,TRUE_WIRE]);local.extend_from_slice(&w[at..at+512]);
                for r in &net.parent.rows{
                    let c=ctx.issue_wire();ctx.add_gate(if r.and{Gate::and(local[r.a],local[r.b],c)}else{Gate::xor(local[r.a],local[r.b],c)});local.push(c);
                }
                w.extend(net.parent.outputs.iter().map(|&i|local[i]));
            }
        }
    }
    assert_eq!(w.len(),net.virtual_wires);net.outputs.iter().map(|&i|w[i]).collect()
}
// Same tagged SHA256 tree and duplicate-odd convention as TRACE05B.
// Cache levels once; verify every proof with the original backend.
struct CachedInputPaths{levels:Vec<Vec<[u8;32]>>}
impl CachedInputPaths{
    fn new(tree:&InputCommitmentTree)->Self{
        assert!(!tree.leaves.is_empty());let mut levels=vec![tree.leaves.clone()];
        while levels.last().unwrap().len()>1{
            let prev=levels.last().unwrap();let mut next=Vec::with_capacity(prev.len().div_ceil(2));
            for p in prev.chunks(2){
                let mut h=Sha256::new();h.update([1u8]);h.update(p[0]);h.update(*p.get(1).unwrap_or(&p[0]));next.push(h.finalize().into());
            }
            levels.push(next);
        }
        assert_eq!(levels.last().unwrap()[0],tree.root);Self{levels}
    }
    fn proof(&self,tree:&InputCommitmentTree,i:usize,ew:&EvaluatedWire)->PublishedInputWireProof{
        assert!(i<tree.commits.len());let mut idx=i;let mut path=Vec::with_capacity(self.levels.len()-1);
        for level in &self.levels[..self.levels.len()-1]{path.push(level[(idx^1).min(level.len()-1)]);idx>>=1;}
        let c=&tree.commits[i];PublishedInputWireProof{wire_idx:i,bit:ew.value,active_label_be:label_preimage_be(ew.active_label),commit_false:c.commit_false,commit_true:c.commit_true,merkle_siblings:path}
    }
}
const NAMES:[&str;6]=["honest","representative_pair","secondary_pair","cap","dynamic_cap_bit","path_bit_only"];
fn decode(s:&str,n:usize)->Vec<u8>{
    assert_eq!(s.len(),2*n);assert!(s.bytes().all(|b|b.is_ascii_hexdigit()));
    (0..n).map(|i|u8::from_str_radix(&s[2*i..2*i+2],16).unwrap()).collect()
}
fn unpack(b:&[u8],n:usize)->Vec<bool>{
    assert_eq!(b.len(),n.div_ceil(8));
    if n%8!=0{assert_eq!(b[b.len()-1]>>(n%8),0);}
    (0..n).map(|i|b[i/8]>>(i%8)&1!=0).collect()
}
fn digest_bits(b:&[bool])->String{
    let mut packed=vec![0u8;b.len().div_ceil(8)];
    for (i,&v) in b.iter().enumerate(){packed[i/8]|=u8::from(v)<<(i%8);}
    hex(&Sha256::digest(packed))
}
fn commit(w:&GarbledWire)->LabelCommit<[u8;32]> {
    LabelCommit::new::<Sha256LabelCommitHasher>(w.label0,w.label1,&None)
}
fn hex(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect()}
fn rss()->u64{fs::read_to_string("/proc/self/status").ok().and_then(|s|s.lines().find(|l|l.starts_with("VmHWM:")).and_then(|l|l.split_whitespace().nth(1)?.parse::<u64>().ok())).unwrap_or(0)*1024}

struct FileCommitter { writer:BufWriter<File>, inner:StreamingCiphertextCommitter }
impl FileCommitter {
    fn new(path:&Path)->Self{Self{writer:BufWriter::with_capacity(64*1024,File::create(path).unwrap()),inner:StreamingCiphertextCommitter::new(&[],None)}}
}
impl MultiCiphertextHandler<1> for FileCommitter {
    type Result=CiphertextCommitResult;
    fn handle(&mut self,cts:[S;1]){
        self.writer.write_all(&cts[0].to_bytes()).unwrap();
        self.inner.handle(cts);
    }
    fn finalize(mut self)->Self::Result{self.writer.flush().unwrap();self.inner.finalize()}
}
type GResult=StreamingResult<GarbleMode<AesCcrGateHasher,FileCommitter>,BitLenInput,Vec<GarbledWire>>;
fn garble(net:&Net,path:&Path,seed:[u8;32])->(GResult,S,u128){
    let mode=GarbleMode::<AesCcrGateHasher,_>::new_with_seed(CAP,seed,FileCommitter::new(path));
    let salt=*mode.gate_hasher_seed();
    let t=Instant::now();
    let r= CircuitBuilder::run_streaming(BitLenInput{num_bits:net.inputs},mode,|ctx,inp|build(ctx,inp,net));
    let ns=t.elapsed().as_nanos();
    assert_eq!(r.gate_count.total_gate_count(),net.gates);
    assert_eq!(r.gate_count.nonfree_gate_count(),net.ands);
    assert_eq!(r.ciphertext_handler_result.count,net.ands,"all nonfree gates must emit exactly one record");
    assert_eq!(fs::metadata(path).unwrap().len(),net.ands*16);
    (r,salt,ns)
}
fn same_ct(a:&CiphertextCommitResult,b:&CiphertextCommitResult)->bool{
    a.count==b.count&&a.blake3_hash==b.blake3_hash&&a.sha256_merkle_root==b.sha256_merkle_root
}
fn read_ct_commit(path:&Path,count:u64)->Option<CiphertextCommitResult>{
    if count>MAX_GATES as u64 || fs::metadata(path).ok()?.len()!=count*16{return None;}
    let mut r=BufReader::new(File::open(path).ok()?);
    let mut c=StreamingCiphertextCommitter::new(&[],None);
    let mut b=[0u8;16];
    for _ in 0..count{r.read_exact(&mut b).ok()?;c.handle([S::from_bytes(b)]);}
    let mut extra=[0u8;1];if r.read(&mut extra).ok()?!=0{return None;}Some(c.finalize())
}
fn verify_ct(path:&Path,expected:&CiphertextCommitResult)->bool{
    read_ct_commit(path,expected.count).is_some_and(|x|same_ct(&x,expected))
}
fn verify_outputs(out:&[EvaluatedWire],expected:&[bool],commits:&[LabelCommit<[u8;32]>])->bool{
    out.len()==expected.len()&&commits.len()==expected.len()&&out.iter().zip(commits).zip(expected).all(|((w,c),&bit)|{
        w.value==bit&&sha256_commit_label(w.active_label)==c.commit_for_value(bit)
    })
}
fn trial(net:&Net,dir:&Path,trial:usize,clear_bits:Vec<bool>,expected:Vec<bool>,mutation:&str,previous:&mut Option<S>)->serde_json::Value{
    let path=dir.join("temporary.ct");
    let mut seed=[0u8;32];OsRng.fill_bytes(&mut seed);
    let (g,salt,garble_ns)=garble(net,&path,seed);
    let ct=&g.ciphertext_handler_result;
    assert!(verify_ct(&path,ct));
    let accept=expected[0];
    assert_eq!(clear_bits.len(),net.inputs);assert_eq!(expected.len(),net.outputs.len());
    let input_sha=digest_bits(&clear_bits);let output_sha=digest_bits(&expected);
    let active=ActiveWireInput::from_garbled_and_bits(&g.input_wire_values,&clear_bits);
    let tree=InputCommitmentTree::build(g.input_wire_values.iter().map(commit).collect());
    let auth_start=Instant::now();
    let cache=CachedInputPaths::new(&tree);
    for i in [0,1,net.inputs/2,net.inputs-1]{assert_eq!(cache.proof(&tree,i,&active.wires[i]),tree.prove_published_wire(i,&active.wires[i]));}
    for (i,w) in active.wires.iter().enumerate(){assert!(cache.proof(&tree,i,w).verify(tree.root));}
    let auth_ns=auth_start.elapsed().as_nanos() as u64;
    let mut wrong=cache.proof(&tree,0,&active.wires[0]);
    wrong.bit=!wrong.bit;assert!(!wrong.verify(tree.root));
    let mut wrong=cache.proof(&tree,0,&active.wires[0]);
    wrong.active_label_be[0]^=1;assert!(!wrong.verify(tree.root));
    let mut wrong=cache.proof(&tree,0,&active.wires[0]);
    wrong.wire_idx=1;assert!(!wrong.verify(tree.root));
    let cross=previous.map(|p|{let mut w=cache.proof(&tree,0,&active.wires[0]);w.active_label_be=label_preimage_be(p);assert!(!w.verify(tree.root));true}).unwrap_or(false);
    *previous=Some(active.wires[0].active_label);
    let output_commits:Vec<_>=g.output_value.iter().map(commit).collect();
    let t=Instant::now();
    let eval:StreamingResult<EvaluateMode<AesCcrGateHasher,FileSource>,_,Vec<EvaluatedWire>>=
        CircuitBuilder::streaming_evaluation(active.clone(),CAP,g.true_wire_constant.label1.to_u128(),g.false_wire_constant.label0.to_u128(),AesCcrGateHasher::from_seed(salt),FileSource::from_path(&path).unwrap(),|ctx,inp|build(ctx,inp,net));
    let eval_ns=t.elapsed().as_nanos();
    assert_eq!(eval.gate_count.nonfree_gate_count(),net.ands);
    assert_eq!(eval.ciphertext_handler_result,ct.blake3_hash);
    assert!(verify_outputs(&eval.output_value,&expected,&output_commits),"ordinary output label authentication");
    let t=Instant::now();
    let mode=GateTraceEvaluateMode::new(AesCcrGateHasher::from_seed(salt),CAP,g.true_wire_constant.label1,g.false_wire_constant.label0,FileSource::from_path(&path).unwrap(),&[]);
    let trace:StreamingResult<_,_,Vec<EvaluatedWire>>=CircuitBuilder::run_streaming(active,mode,|ctx,inp|build(ctx,inp,net));
    let trace_ns=t.elapsed().as_nanos();
    assert_eq!(trace.ciphertext_handler_result.total_nonfree_gates,net.ands);
    assert_eq!(trace.output_value,eval.output_value,"trace evaluator active-label parity");
    assert!(verify_outputs(&trace.output_value,&expected,&output_commits));
    let mut bad_output=output_commits.clone();
    if expected[0] {bad_output[0].commit_true[0]^=1;}else{bad_output[0].commit_false[0]^=1;}
    assert!(!verify_outputs(&trace.output_value,&expected,&bad_output));
    let mut regarble=false;
    if trial==0 {
        let replay=dir.join("temporary-replay.ct");
        let (g2,salt2,_)=garble(net,&replay,seed);
        assert_eq!(salt2,salt);assert!(same_ct(ct,&g2.ciphertext_handler_result));
        assert_eq!(g2.output_value,g.output_value);assert_eq!(g2.input_wire_values,g.input_wire_values);
        let raw=fs::read(&path).unwrap();assert_eq!(raw,fs::read(&replay).unwrap());
        let mut bad=raw.clone();bad[0]^=1;
        fs::write(&replay,&bad).unwrap();assert!(!verify_ct(&replay,ct));
        fs::write(&replay,&raw[..raw.len()-1]).unwrap();assert!(!verify_ct(&replay,ct));
        bad=raw.clone();bad.push(0);fs::write(&replay,&bad).unwrap();assert!(!verify_ct(&replay,ct));
        fs::remove_file(replay).unwrap();regarble=true;
    }
    let file_sha=hex(&Sha256::digest(fs::read(&path).unwrap()));
    fs::remove_file(path).unwrap();
    json!({"trial":trial,"garble_ns":garble_ns as u64,"evaluate_ns":eval_ns as u64,"trace_evaluate_ns":trace_ns as u64,
        "ciphertext_records":ct.count,"ciphertext_bytes":ct.count*16,"ciphertext_sha256":file_sha,
        "ciphertext_blake3":hex(&ct.blake3_hash),"ciphertext_merkle_root":hex(&ct.sha256_merkle_root),
        "authenticated_input_wires":net.inputs,"authenticated_output_wires":net.outputs.len(),"cached_path_auth_ns":auth_ns,"original_path_parity_checks":4,
        "accept":accept,"mutation":mutation,"input_sha256":input_sha,"expected_output_sha256":output_sha,"cross_session_input_rejected":cross,
        "wrong_bit_rejected":true,"wrong_label_rejected":true,"wrong_index_rejected":true,"wrong_output_commitment_rejected":true,
        "seed_replay_and_three_ct_mutations_checked":regarble,"trace_checkpoint_count":trace.ciphertext_handler_result.num_checkpoints})
}
fn main(){
    let args:Vec<_>=std::env::args().collect();assert_eq!(args.len(),6,"usage: top_share ARM PROGRAM PARENT FIXTURES OUT_DIR");
    let arm=&args[1];let shared=match arm.as_str(){"baseline"=>false,"shared"=>true,_=>panic!("arm")};
    let path=PathBuf::from(&args[2]);let parent_path=PathBuf::from(&args[3]);let fixtures_path=PathBuf::from(&args[4]);let dir=PathBuf::from(&args[5]);fs::create_dir_all(&dir).unwrap();
    assert!(fs::metadata(&path).unwrap().len()<=MAX_NETLIST_BYTES);assert!(fs::metadata(&parent_path).unwrap().len()<=2*1024*1024);assert!(fs::metadata(&fixtures_path).unwrap().len()<=1024*1024);
    let raw=fs::read_to_string(path).unwrap();let parent=fs::read_to_string(parent_path).unwrap();let fixtures=fs::read_to_string(fixtures_path).unwrap();
    let net=parse(&raw,&parent,shared).unwrap();
    let l:Vec<_>=raw.lines().collect();
    let mut bad=l.clone();bad[0]="PQGCTS1 11 6 119 0 999999999 1 1 1 1";assert!(parse(&bad.join("\n"),&parent,shared).is_err());
    let mut bad=l.clone();bad[1]="P 99999999 92546";assert!(parse(&bad.join("\n"),&parent,shared).is_err());
    let mut bad=l.clone();bad[1]="Q 0 1 92546";assert!(parse(&bad.join("\n"),&parent,shared).is_err());
    let mut bad=l.clone();bad.pop();assert!(parse(&bad.join("\n"),&parent,shared).is_err());
    let mut bad=l.clone();let last=bad.len()-1;let o=net.virtual_wires.to_string();bad[last]=&o;assert!(parse(&bad.join("\n"),&parent,shared).is_err());
    assert!(parse(&raw,&format!("{parent}trailing\n"),shared).is_err());
    drop(l);
    let data:serde_json::Value=serde_json::from_str(&fixtures).unwrap();assert_eq!(data["schema"],"pqgc01b-top-share-fixtures/v26");assert_eq!(data["profile"],"slim");assert_eq!(data["level"],0);
    let cases=data["cases"].as_array().unwrap();assert_eq!(cases.len(),12);
    let mut previous=None;let mut rows=Vec::new();
    for (i,c) in cases.iter().enumerate(){
        let name=c["name"].as_str().unwrap();assert_eq!(name,NAMES[i%6]);
        let accept=match c["accept"].as_u64().unwrap(){0=>false,1=>true,_=>panic!("accept bit")};
        assert_eq!(accept,matches!(i%6,0|5)||(i%6==4&&i/6==1));
        let b=decode(c["input_hex"].as_str().unwrap(),net.inputs/8);
        rows.push(trial(&net,&dir,i,unpack(&b,net.inputs),vec![accept],name,&mut previous));
        println!("PQGC_TOP_PROGRESS {arm} {}/12",i+1);
    }
    let median=|key:&str|{let mut x:Vec<u64>=rows.iter().map(|v|v[key].as_u64().unwrap()).collect();x.sort_unstable();(x[5]+x[6])/2};
    let report=json!({"schema":"pqgc01b-top-sharing-garbling/v26","arm":arm,"shared":net.shared,"q":119,"cap_depth":6,"parent_hashes":net.hashes,
        "input_bits":net.inputs,"output_bits":1,"accepts":5,"rejects":7,"gsv_rev":"af374b4a5bb5a805ecaea749c61ff446986e8f10","trace05b_rev":"795666a6ab0912b876aad3ef35b7f9dc187574dc","gate_hasher":"AES-CCR","label_bytes":16,
        "netlist_sha256":hex(&Sha256::digest(raw.as_bytes())),"parent_sha256":hex(&Sha256::digest(parent.as_bytes())),"fixture_sha256":hex(&Sha256::digest(fixtures.as_bytes())),
        "gates":net.gates,"nonfree_gates":net.ands,"ciphertext_bytes":16*net.ands,"trials":rows.len(),"parser_negative_cases":6,
        "median_garble_ns":median("garble_ns"),"median_evaluate_ns":median("evaluate_ns"),"median_trace_evaluate_ns":median("trace_evaluate_ns"),"median_cached_path_auth_ns":median("cached_path_auth_ns"),"peak_process_rss_bytes":rss(),"rows":rows,
        "complete_verifier_garbled":false,"malicious_garbling_qualified":false,"label_acquisition_qualified":false,"pq_security_qualified":false,"production_ready":false});
    println!("PQGC_TOP_GARBLE_SUMMARY {}",serde_json::to_string(&report).unwrap());
    fs::write(dir.join(format!("{arm}.json")),serde_json::to_string_pretty(&report).unwrap()).unwrap();
}
