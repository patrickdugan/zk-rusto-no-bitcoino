//! PQGC-01B V24: transcript-derived query with a composed Merkle opening.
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
    InputCommitmentTree, StreamingCiphertextCommitter, sha256_commit_label,
};

const CAP: usize = 1 << 16;
const MAX_GATES: usize = 1_500_000;
const MAX_NETLIST_BYTES: u64 = 64 * 1024 * 1024;
#[derive(Clone, Copy, Debug)]
struct Row { a: usize, b: usize, and: bool }
#[derive(Debug)]
struct Net { rows: Vec<Row>, ands: u64, leaf_bytes: usize, inputs: usize, outputs: Vec<usize> }

fn parse(s: &str) -> Result<Net, String> {
    if s.len() as u64 > MAX_NETLIST_BYTES { return Err("netlist cap".into()); }
    let mut lines=s.lines();
    let header:Vec<_>=lines.next().ok_or("header")?.split_whitespace().collect();
    if header.len()!=7||header[0]!="PQGCTB1"{return Err("header magic/arity".into());}
    let n:usize=header[1].parse().map_err(|_|"leaf length")?;
    let depth:usize=header[2].parse().map_err(|_|"depth")?;
    let ni:usize=header[3].parse().map_err(|_|"input count")?;
    let no:usize=header[4].parse().map_err(|_|"output count")?;
    let ng:usize=header[5].parse().map_err(|_|"gate count")?;
    let nf:u64=header[6].parse().map_err(|_|"AND count")?;
    let (want_gates,want_ands)=match n{256=>(669301,99876),736=>(1212093,180580),_=>return Err("leaf length".into())};
    if depth!=4||ni!=8*(72+n+128)||no!=641||ng!=want_gates||ng>MAX_GATES||nf!=want_ands{return Err("registered shape".into());}
    let base=ni+2;
    let mut rows=Vec::with_capacity(ng);let mut ands=0;
    for i in 0..ng{
        let p:Vec<_>=lines.next().ok_or("truncated gates")?.split_whitespace().collect();
        if p.len()!=4{return Err("gate arity".into());}
        let a:usize=p[0].parse().map_err(|_|"a")?;
        let b:usize=p[1].parse().map_err(|_|"b")?;
        let w:usize=p[2].parse().map_err(|_|"wire")?;
        if w!=base+i||a>=w||b>=w{return Err("topology".into());}
        let and=match p[3]{"AND"=>true,"XOR"=>false,_=>return Err("opcode".into())};
        ands+=u64::from(and);rows.push(Row{a,b,and});
    }
    let outputs:Vec<usize>=lines.next().ok_or("output list")?.split_whitespace().map(|v|v.parse::<usize>().map_err(|_|"output index".to_string())).collect::<Result<_,_>>()?;
    if outputs.len()!=no||outputs.iter().any(|&w|w>=base+ng)||lines.next().is_some()||ands!=nf{
        return Err("output/trailing/nonfree count".into());
    }
    Ok(Net{rows,ands,leaf_bytes:n,inputs:ni,outputs})
}
fn read_net(path:&Path)->Net{
    assert!(fs::metadata(path).unwrap().len()<=MAX_NETLIST_BYTES);
    parse(&fs::read_to_string(path).unwrap()).expect("bounded BLAKE3 netlist")
}
fn build<C:CircuitContext>(ctx:&mut C,inputs:&[WireId],net:&Net)->Vec<WireId>{
    assert_eq!(inputs.len(),net.inputs);
    // Logical indices 0 and 1 are the backend's fixed constants, never
    // caller-controlled inputs. All other inputs use dynamic active labels.
    let mut w=vec![FALSE_WIRE,TRUE_WIRE];w.extend_from_slice(inputs);w.reserve(net.rows.len());
    for row in &net.rows{
        let c=ctx.issue_wire();let a=w[row.a];let b=w[row.b];
        ctx.add_gate(if row.and{Gate::and(a,b,c)}else{Gate::xor(a,b,c)});
        w.push(c);
    }
    net.outputs.iter().map(|&i|w[i]).collect()
}
const NAMES:[&str;6]=["honest","leaf","sibling","root","invalid_pow_valid_opening","valid_pow_wrong_query"];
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
    assert_eq!(r.gate_count.total_gate_count(),net.rows.len() as u64);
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
fn trial(net:&Net,dir:&Path,trial:usize,clear_bits:Vec<bool>,expected:Vec<bool>,mutation:&str,pow:bool,member:bool,query:usize,previous:&mut Option<S>)->serde_json::Value{
    let path=dir.join("temporary.ct");
    let mut seed=[0u8;32];OsRng.fill_bytes(&mut seed);
    let (g,salt,garble_ns)=garble(net,&path,seed);
    let ct=&g.ciphertext_handler_result;
    assert!(verify_ct(&path,ct));
    let accept=expected[0];assert_eq!(accept,pow&&member);
    assert_eq!(clear_bits.len(),net.inputs);assert_eq!(expected.len(),net.outputs.len());
    let input_sha=digest_bits(&clear_bits);let output_sha=digest_bits(&expected);
    let active=ActiveWireInput::from_garbled_and_bits(&g.input_wire_values,&clear_bits);
    let tree=InputCommitmentTree::build(g.input_wire_values.iter().map(commit).collect());
    for (i,w) in active.wires.iter().enumerate(){assert!(tree.prove_published_wire(i,w).verify(tree.root));}
    let mut wrong=tree.prove_published_wire(0,&active.wires[0]);
    wrong.bit=!wrong.bit;assert!(!wrong.verify(tree.root));
    let mut wrong=tree.prove_published_wire(0,&active.wires[0]);
    wrong.active_label_be[0]^=1;assert!(!wrong.verify(tree.root));
    let mut wrong=tree.prove_published_wire(0,&active.wires[0]);
    wrong.wire_idx=1;assert!(!wrong.verify(tree.root));
    let cross=previous.map(|p|{let mut w=tree.prove_published_wire(0,&active.wires[0]);w.active_label_be=p.to_bytes();assert!(!w.verify(tree.root));true}).unwrap_or(false);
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
        "authenticated_input_wires":net.inputs,"authenticated_output_wires":net.outputs.len(),
        "accept":accept,"mutation":mutation,"pow_ok":pow,"membership_ok":member,"query":query,"input_sha256":input_sha,"expected_output_sha256":output_sha,"cross_session_input_rejected":cross,
        "wrong_bit_rejected":true,"wrong_label_rejected":true,"wrong_index_rejected":true,"wrong_output_commitment_rejected":true,
        "seed_replay_and_three_ct_mutations_checked":regarble,"trace_checkpoint_count":trace.ciphertext_handler_result.num_checkpoints})
}
fn main(){
    let args:Vec<_>=std::env::args().collect();assert_eq!(args.len(),5,"usage: pqgc01b_bound_garble ARM NETLIST FIXTURES OUT_DIR");
    let arm=&args[1];let netpath=PathBuf::from(&args[2]);let fixture=PathBuf::from(&args[3]);let dir=PathBuf::from(&args[4]);fs::create_dir_all(&dir).unwrap();
    let net=read_net(&netpath);
    match arm.as_str(){"bound256"=>assert_eq!(net.leaf_bytes,256),"bound736"=>assert_eq!(net.leaf_bytes,736),_=>panic!("arm")}
    let raw=fs::read_to_string(&netpath).unwrap();
    let lines:Vec<&str>=raw.lines().collect();
    let mut bad=lines.clone();bad[0]="PQGCTB1 999 4 99999999 641 99999999 99999999";assert!(parse(&bad.join("\n")).is_err());
    let mut bad=lines.clone();bad[1]="999999999 1 2 XOR";assert!(parse(&bad.join("\n")).is_err());
    let mut bad=lines.clone();let bad_gate=format!("0 1 {} OR",net.inputs+2);bad[1]=&bad_gate;assert!(parse(&bad.join("\n")).is_err());
    let mut bad=lines.clone();bad.pop();assert!(parse(&bad.join("\n")).is_err());
    let mut bad=lines.clone();let last=bad.len()-1;let mut ids=net.outputs.clone();ids[0]=net.inputs+2+net.rows.len();let bad_outputs=ids.iter().map(usize::to_string).collect::<Vec<_>>().join(" ");bad[last]=&bad_outputs;assert!(parse(&bad.join("\n")).is_err());
    assert!(parse(&format!("{raw}trailing\n")).is_err());
    drop(lines);
    assert!(fs::metadata(&fixture).unwrap().len()<=256*1024);
    let fixtures=fs::read_to_string(&fixture).unwrap();
    let mut previous=None;let mut rows=Vec::new();
    for (i,line) in fixtures.lines().enumerate(){
        assert!(i<24);let f:Vec<_>=line.split('\t').collect();assert_eq!(f.len(),7);assert_eq!(f[0],NAMES[i%6]);
        assert!(f[1..4].iter().all(|v|matches!(*v,"0"|"1")));
        let accept=f[1]=="1";let pow=f[2]=="1";let member=f[3]=="1";let query:usize=f[4].parse().unwrap();
        assert_eq!(accept,i%6==0);assert_eq!(accept,pow&&member);assert!((8..16).contains(&query));
        if f[0]=="invalid_pow_valid_opening"{assert!(!pow&&member);}
        if f[0]=="valid_pow_wrong_query"{assert!(pow&&!member);}
        let input=unpack(&decode(f[5],net.inputs/8),net.inputs);
        let expected=unpack(&decode(f[6],net.outputs.len().div_ceil(8)),net.outputs.len());
        assert_eq!(expected[0],accept);
        rows.push(trial(&net,&dir,i,input,expected,f[0],pow,member,query,&mut previous));
    }
    assert_eq!(rows.len(),24);
    let median=|key:&str|{let mut x:Vec<u64>=rows.iter().map(|v|v[key].as_u64().unwrap()).collect();x.sort_unstable();(x[11]+x[12])/2};
    let report=json!({"schema":"pqgc01b-bound-garbling/v24","arm":arm,"leaf_bytes":net.leaf_bytes,"path_depth":4,
      "input_bits":net.inputs,"output_bits":net.outputs.len(),"honest_accepts":4,"mutated_rejects":20,
      "gsv_rev":"af374b4a5bb5a805ecaea749c61ff446986e8f10",
      "trace05b_rev":"795666a6ab0912b876aad3ef35b7f9dc187574dc","gate_hasher":"AES-CCR","label_bytes":16,
      "netlist_sha256":hex(&Sha256::digest(raw.as_bytes())),"fixture_sha256":hex(&Sha256::digest(fixtures.as_bytes())),"gates":net.rows.len(),"nonfree_gates":net.ands,
      "ciphertext_bytes":net.ands*16,"trials":rows.len(),"median_garble_ns":median("garble_ns"),
      "median_evaluate_ns":median("evaluate_ns"),"median_trace_evaluate_ns":median("trace_evaluate_ns"),
      "peak_process_rss_bytes":rss(),"parser_negative_cases":6,"rows":rows,
      "complete_verifier_garbled":false,"malicious_garbling_qualified":false,"label_acquisition_qualified":false,"pq_security_qualified":false,"production_ready":false});
    println!("PQGC_BOUND_GARBLE_SUMMARY {}",serde_json::to_string(&report).unwrap());
    fs::write(dir.join(format!("{arm}.json")),serde_json::to_string_pretty(&report).unwrap()).unwrap();
}
