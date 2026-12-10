//! PQGC-01B V43: fixed-shape transcript, Phi8 zerocheck and lincheck arithmetic.
//! Output bit 0 carries upstream V42 acceptance; MatrixAssertion discharge is pending.
//! Research-only composed component with aggregate synthetic fixture receipts.
use std::{
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};
use garbled_snark_verifier::{
    AesCcrGateHasher, EvaluatedWire, GarbledWire, GarbleMode, Gate, S,
    Sha256LabelCommitHasher, WireId,
    circuit::{CircuitBuilder, CircuitContext, EvaluateMode, FileSource,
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
const MAX_GATES: usize = 70_000_000;
const MAX_NETLIST_BYTES: u64 = 1024 * 1024 * 1024;
const REGISTERED_INPUT_BITS: usize = 165_952;
const REGISTERED_OUTPUT_BITS: usize = 65_993;
// Exact physical V42 composition plus V43 lincheck construction.
const REGISTERED_GATES: usize = 40_837_988;
const REGISTERED_ANDS: usize = 5_152_946;
#[derive(Clone,Copy,Debug)]
struct Row{a:u32,b:u32,and:bool}
struct Net{rows:Vec<Row>,ands:u64,gates:u64,inputs:usize,outputs:Vec<usize>}
fn shape(arm:&str)->Option<(usize,usize,usize,usize)>{
    Some(match arm{
        "lincheck-transcript" => (REGISTERED_INPUT_BITS, REGISTERED_OUTPUT_BITS, REGISTERED_GATES, REGISTERED_ANDS),
        _ => return None,
    })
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
fn decode(s:&str,n:usize)->Vec<u8>{
    assert_eq!(s.len(),2*n);
    assert!(s.bytes().all(|b|b.is_ascii_hexdigit()));
    (0..n).map(|i|u8::from_str_radix(&s[2*i..2*i+2],16).unwrap()).collect()
}
fn unpack(b:&[u8],n:usize)->Vec<bool>{
    assert_eq!(b.len(),n.div_ceil(8));if n%8!=0{assert_eq!(b[b.len()-1]>>(n%8),0);}
    (0..n).map(|i|b[i/8]>>(i%8)&1!=0).collect()
}
fn fixtures(arm:&str,path:&Path)->Vec<(Vec<bool>,Vec<bool>)>{
    assert!(fs::metadata(path).unwrap().len()<=4*1024*1024);
    let raw=fs::read_to_string(path).unwrap();let x:serde_json::Value=serde_json::from_str(&raw).unwrap();
    assert_eq!(x["schema"],"pqgc01b-lincheck-transcript-fixtures/v43");assert_eq!(x["mode"],arm);
    let rows=x["rows"].as_array().unwrap();assert_eq!(rows.len(),4);
    let (ni,no,_,_)=shape(arm).unwrap();
    let kinds = ["honest", "final_c", "lincheck_round_regrind", "lincheck_partial_regrind"];
    let expected_accept = [true, false, true, true];
    let honest = decode(rows[0]["input_hex"].as_str().unwrap(), ni.div_ceil(8));
    rows.iter().enumerate().map(|(i,r)|{
        assert_eq!(r["trial"].as_u64().unwrap(),i as u64);
        assert_eq!(r["kind"].as_str().unwrap(), kinds[i]);
        let raw_input = decode(r["input_hex"].as_str().unwrap(), ni.div_ceil(8));
        let changed: u32 = raw_input.iter().zip(&honest).map(|(a,b)| (a ^ b).count_ones()).sum();
        match i {
            0 => assert_eq!(changed, 0, "honest fixture identity"),
            1 => assert_eq!(changed, 1, "single-bit final-C mutation"),
            _ => assert!(changed > 1, "lincheck source bit plus nonce repairs"),
        }
        let input=unpack(&raw_input,ni);
        let expected=unpack(&decode(r["output_hex"].as_str().unwrap(),no.div_ceil(8)),no);
        assert_eq!(expected[0],expected_accept[i]);assert_eq!(r["accept"].as_u64().unwrap(),u64::from(expected_accept[i]));
        assert_eq!(digest_bits(&input),r["input_sha256"].as_str().unwrap());
        assert_eq!(digest_bits(&expected),r["expected_output_sha256"].as_str().unwrap());
        (input,expected)
    }).collect()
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
        "input_sha256":input_sha,"expected_output_sha256":output_sha,"upstream_accept":expected[0],"cross_session_input_rejected":cross,
        "wrong_bit_rejected":true,"wrong_label_rejected":true,"wrong_index_rejected":true,"wrong_output_commitment_rejected":true,
        "seed_replay_and_three_ct_mutations_checked":regarble,"trace_checkpoint_count":trace.ciphertext_handler_result.num_checkpoints})
}
fn main(){
    let args:Vec<_>=std::env::args().collect();assert_eq!(args.len(),5,"usage: pqgc01b_lincheck_v43_garble lincheck-transcript NETLIST FIXTURES OUT_DIR");
    let arm=&args[1];let path=PathBuf::from(&args[2]);let fixture=PathBuf::from(&args[3]);let dir=PathBuf::from(&args[4]);fs::create_dir_all(&dir).unwrap();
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
    for (i,(input,expected)) in fixtures(arm,&fixture).into_iter().enumerate(){
        rows.push(trial(&net,&dir,i,input,expected,&mut previous));println!("PQGC_V43_PROGRESS {arm} {}/4",i+1);
    }
    let median=|key:&str|{let mut x:Vec<u64>=rows.iter().map(|v|v[key].as_u64().unwrap()).collect();x.sort_unstable();(x[1]+x[2])/2};
    let report=json!({"schema":"pqgc01b-lincheck-transcript-garbling/v43","arm":arm,"input_bits":net.inputs,"output_bits":net.outputs.len(),
        "gsv_rev":"af374b4a5bb5a805ecaea749c61ff446986e8f10","trace05b_rev":"795666a6ab0912b876aad3ef35b7f9dc187574dc","gate_hasher":"AES-CCR","label_bytes":16,
        "netlist_sha256":hash,"gates":net.gates,"nonfree_gates":net.ands,"ciphertext_bytes":16*net.ands,"trials":rows.len(),"parser_negative_cases":6,
        "median_garble_ns":median("garble_ns"),"median_evaluate_ns":median("evaluate_ns"),"median_trace_evaluate_ns":median("trace_evaluate_ns"),"median_cached_path_auth_ns":median("cached_path_auth_ns"),"peak_process_rss_bytes":rss(),"rows":rows,
        "fixture_kinds":["honest","final_c","lincheck_round_regrind","lincheck_partial_regrind"],"expected_upstream_accept_flags":[1,0,1,1],
        "acceptance_semantics":"Output bit 0 is V42 transcript and zerocheck acceptance; V43 exports derived claims and MatrixAssertion fields for a separate matrix discharge.","matrix_discharge_pending":true,
        "complete_verifier_garbled":false,"malicious_garbling_qualified":false,"label_acquisition_qualified":false,"pq_security_qualified":false,"production_ready":false});
    println!("PQGC_V43_GARBLE_SUMMARY {}",serde_json::to_string(&report).unwrap());
    fs::write(dir.join(format!("{arm}.json")),serde_json::to_string_pretty(&report).unwrap()).unwrap();
}
