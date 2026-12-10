//! PQGC-01B V32: complete Slim induced residual contexts.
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
const MAX_GATES: usize = 43_000_000;
const MAX_NETLIST_BYTES: u64 = 512 * 1024 * 1024;
#[derive(Clone,Copy,Debug)]
struct Row{a:u32,b:u32,and:bool}
struct Net{rows:Vec<Row>,ands:u64,gates:u64,inputs:usize,outputs:Vec<usize>}
fn shape(arm:&str)->Option<(usize,usize,usize,usize)>{
    Some(match arm{"slim-residual-l0"=>(3123,2048,42215394,1260700),"slim-residual-l1"=>(1880,2048,16451701,577093),"slim-residual-l2"=>(953,2048,2263983,136582),_=>return None})
}
fn parse(raw:&[u8],arm:&str)->Result<Net,String>{
    let (ni,no,ng,nf)=shape(arm).ok_or("arm")?;
    let off=24+4*no;
    if raw.len()>MAX_NETLIST_BYTES as usize||raw.len()!=off+12*ng||raw.get(..8)!=Some(b"PQGCPB01".as_slice()){return Err("binary size/header".into());}
    let read=|i:usize|u32::from_le_bytes(raw[i..i+4].try_into().unwrap())as usize;
    if [read(8),read(12),read(16),read(20)]!=[ni,no,ng,nf]||ng>MAX_GATES{return Err("registered shape".into());}
    let outputs:Vec<_>=(0..no).map(|i|read(24+4*i)).collect();
    if outputs.iter().any(|&v|v>=ni+2+ng){return Err("output range".into());}
    let mut rows=Vec::with_capacity(ng);let mut count=0;
    for i in 0..ng{
        let at=off+12*i;let a=read(at);let b=read(at+4);let t=read(at+8);
        if a>=ni+2+i||b>=ni+2+i||t>1{return Err("gate topology/opcode".into());}
        count+=t;rows.push(Row{a:a as u32,b:b as u32,and:t==1});
    }
    if count!=nf{return Err("AND count".into());}
    Ok(Net{rows,ands:nf as u64,gates:ng as u64,inputs:ni,outputs})
}
fn build<C:CircuitContext>(ctx:&mut C,inputs:&[WireId],net:&Net)->Vec<WireId>{
    assert_eq!(inputs.len(),net.inputs);let mut w=Vec::with_capacity(net.inputs+2+net.rows.len());w.extend([FALSE_WIRE,TRUE_WIRE]);w.extend_from_slice(inputs);
    for r in &net.rows{let c=ctx.issue_wire();ctx.add_gate(if r.and{Gate::and(w[r.a as usize],w[r.b as usize],c)}else{Gate::xor(w[r.a as usize],w[r.b as usize],c)});w.push(c);}
    net.outputs.iter().map(|&i|w[i]).collect()
}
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
fn mul(mut a:u128,mut b:u128)->u128{
    let mut r=0;for _ in 0..128{if b&1!=0{r^=a;}let hi=a>>127;a<<=1;if hi!=0{a^=0x87;}b>>=1;}r
}
fn inv(a:u128)->u128{
    assert_ne!(a,0);let mut p=a;let mut r=1;let mut e=u128::MAX-1;while e!=0{if e&1!=0{r=mul(r,p);}p=mul(p,p);e>>=1;}r
}
fn subspace(x:u128,k:usize)->u128{(0..1u128<<k).fold(1,|v,i|mul(v,x^i))}
fn ext(a:[u128;2],b:[u128;2])->[u128;2]{
    let p=mul(a[0],b[0]);let q=mul(a[1],b[1]);let ix=(q>>1)^if q&1!=0{(1u128<<127)|0x43}else{0};
    [p^ix,mul(a[0],b[1])^mul(a[1],b[0])^q]
}
fn bits(v:u128)->impl Iterator<Item=bool>{(0..128).map(move|i|v>>i&1!=0)}
// Independently derive the slot layout from the registered public
// Slim strata. Inputs include every low query bit, even unused ones.
fn fixtures(arm:&str)->Vec<(Vec<bool>,Vec<bool>)>{
    let (d,f,depths):(usize,usize,&[usize])=match arm{
        "slim-residual-l0"=>(11,6,&[6,5,4,2,1,0]),
        "slim-residual-l1"=>(10,3,&[5,4,3,2]),
        "slim-residual-l2"=>(9,0,&[5,3,0]),
        _=>panic!("arm"),
    };
    let slots:Vec<_>=depths.iter().flat_map(|&c|(0..1usize<<c).map(move|j|(d-c,j))).collect();
    let q=slots.len();let a=q.next_power_of_two().trailing_zeros()as usize;
    let (ni,no,_,_)=shape(arm).unwrap();
    assert_eq!(ni,128*a+256*f+slots.iter().map(|(lo,_)|lo).sum::<usize>());
    let mut state=0xc0de032bu128;
    let mut rand=||{state=state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);state};
    let den:Vec<_>=(0..f+3).map(|k|subspace(1u128<<k,k)).collect();
    let norms:Vec<_>=den.iter().map(|&x|{let y=inv(x);assert_eq!(mul(x,y),1);y}).collect();
    let mut cases=Vec::new();
    for lane in 0..16usize{
        let alpha:Vec<_>=(0..a).map(|k|match lane{0=>0,1=>1,2=>(k&1)as u128,3=>u128::MAX,_=>rand()}).collect();
        let ps:Vec<_>=(0..f).map(|_|match lane{0=>[0,0],1=>[1,0],2=>[0,1],3=>[u128::MAX,u128::MAX],_=>[rand(),rand()]}).collect();
        let qs:Vec<_>=slots.iter().enumerate().map(|(j,(lo,_))|match lane{0=>0,1=>(1usize<<lo)-1,_=>(lane*37+j*73+lane*j*17)%(1usize<<lo)}).collect();
        let mut input=Vec::new();for &x in &alpha{input.extend(bits(x));}
        for p in &ps{input.extend(bits(p[0]));input.extend(bits(p[1]));}
        for (&v,&(lo,_)) in qs.iter().zip(&slots){input.extend((0..lo).map(|b|v>>b&1!=0));}
        let mut out=[[0u128;2];8];
        for (i,(&v,&(lo,j))) in qs.iter().zip(&slots).enumerate(){
            let mut x=((j<<lo)|v)as u128;let mut w=Vec::with_capacity(f+3);
            for k in 0..f+3{w.push(mul(x,norms[k]));x=mul(x,x)^mul(x,den[k]);}
            let mut weight=1;for (b,&p) in alpha.iter().enumerate(){weight=mul(weight,if i>>b&1==1{p}else{1^p});}
            let mut pref=[1,0];for k in 0..f{let c=1^w[k];pref=ext(pref,[1^mul(ps[k][0],c),mul(ps[k][1],c)]);}
            for (y,o) in out.iter_mut().enumerate(){
                let mut c=weight;for k in 0..3{if y>>k&1!=0{c=mul(c,w[f+k]);}}
                o[0]^=mul(pref[0],c);o[1]^=mul(pref[1],c);
            }
        }
        let output:Vec<_>=out.iter().flat_map(|p|bits(p[0]).chain(bits(p[1]))).collect();
        assert_eq!(input.len(),ni);assert_eq!(output.len(),no);
        if f==0{assert!(out.iter().all(|v|v[1]==0));}
        cases.push((input,output));
    }
    cases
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
fn trial(net:&Net,dir:&Path,trial:usize,clear_bits:Vec<bool>,expected:Vec<bool>,previous:&mut Option<S>)->serde_json::Value{
    let path=dir.join("temporary.ct");
    let mut seed=[0u8;32];OsRng.fill_bytes(&mut seed);
    let (g,salt,garble_ns)=garble(net,&path,seed);
    let ct=&g.ciphertext_handler_result;
    assert!(verify_ct(&path,ct));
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
        "input_sha256":input_sha,"expected_output_sha256":output_sha,"cross_session_input_rejected":cross,
        "wrong_bit_rejected":true,"wrong_label_rejected":true,"wrong_index_rejected":true,"wrong_output_commitment_rejected":true,
        "seed_replay_and_three_ct_mutations_checked":regarble,"trace_checkpoint_count":trace.ciphertext_handler_result.num_checkpoints})
}
fn main(){
    let args:Vec<_>=std::env::args().collect();assert_eq!(args.len(),4,"usage: complete_residual ARM EXPANDED_NETLIST OUT_DIR");
    let arm=&args[1];let path=PathBuf::from(&args[2]);let dir=PathBuf::from(&args[3]);fs::create_dir_all(&dir).unwrap();
    assert!(fs::metadata(&path).unwrap().len()<=MAX_NETLIST_BYTES);let raw=fs::read(path).unwrap();let net=parse(&raw,arm).unwrap();
    let hash=hex(&Sha256::digest(&raw));
    // Modify and restore the existing byte buffer for parser controls.
    let mut raw=raw;
    raw[0]^=1;assert!(parse(&raw,arm).is_err());raw[0]^=1;
    raw[8]^=1;assert!(parse(&raw,arm).is_err());raw[8]^=1;
    assert!(parse(&raw[..raw.len()-1],arm).is_err());
    raw.push(0);assert!(parse(&raw,arm).is_err());raw.pop();
    let at=24+4*net.outputs.len();
    let before:[u8;4]=raw[at..at+4].try_into().unwrap();
    raw[at..at+4].copy_from_slice(&u32::MAX.to_le_bytes());assert!(parse(&raw,arm).is_err());raw[at..at+4].copy_from_slice(&before);
    let before:[u8;4]=raw[at+8..at+12].try_into().unwrap();
    raw[at+8..at+12].copy_from_slice(&2u32.to_le_bytes());assert!(parse(&raw,arm).is_err());raw[at+8..at+12].copy_from_slice(&before);
    drop(raw);
    let mut rows=Vec::new();let mut previous=None;
    for (i,(input,expected)) in fixtures(arm).into_iter().enumerate(){
        rows.push(trial(&net,&dir,i,input,expected,&mut previous));println!("PQGC_RESIDUAL_PROGRESS {arm} {}/16",i+1);
    }
    let median=|key:&str|{let mut x:Vec<u64>=rows.iter().map(|v|v[key].as_u64().unwrap()).collect();x.sort_unstable();(x[7]+x[8])/2};
    let report=json!({"schema":"pqgc01b-complete-residual-garbling/v32","arm":arm,"input_bits":net.inputs,"output_bits":net.outputs.len(),
        "gsv_rev":"af374b4a5bb5a805ecaea749c61ff446986e8f10","trace05b_rev":"795666a6ab0912b876aad3ef35b7f9dc187574dc","gate_hasher":"AES-CCR","label_bytes":16,
        "netlist_sha256":hash,"gates":net.gates,"nonfree_gates":net.ands,"ciphertext_bytes":16*net.ands,"trials":rows.len(),"parser_negative_cases":6,
        "median_garble_ns":median("garble_ns"),"median_evaluate_ns":median("evaluate_ns"),"median_trace_evaluate_ns":median("trace_evaluate_ns"),"median_cached_path_auth_ns":median("cached_path_auth_ns"),"peak_process_rss_bytes":rss(),"rows":rows,
        "complete_verifier_garbled":false,"malicious_garbling_qualified":false,"label_acquisition_qualified":false,"pq_security_qualified":false,"production_ready":false});
    println!("PQGC_RESIDUAL_GARBLE_SUMMARY {}",serde_json::to_string(&report).unwrap());
    fs::write(dir.join(format!("{arm}.json")),serde_json::to_string_pretty(&report).unwrap()).unwrap();
}
