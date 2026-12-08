//! PQGC-01B V16: BLAKE3 compression fragments on the pinned TRACE-05B stack.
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
use rand::{rngs::OsRng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde_json::json;
use sha2::{Digest, Sha256};
use whir_bitvm::bitvm3::{
    ActiveWireInput, BitLenInput, CiphertextCommitResult, GateTraceEvaluateMode,
    InputCommitmentTree, StreamingCiphertextCommitter, sha256_commit_label,
};

const CAP: usize = 1 << 16;
const MAX_GATES: usize = 300_000;
const MAX_NETLIST_BYTES: u64 = 16 * 1024 * 1024;
#[derive(Clone, Copy, Debug)]
struct Row { a: usize, b: usize, and: bool }
#[derive(Debug)]
struct Net { rows: Vec<Row>, ands: u64, compressions: usize, inputs: usize, outputs: Vec<usize> }

fn parse(s: &str) -> Result<Net, String> {
    if s.len() as u64 > MAX_NETLIST_BYTES { return Err("netlist cap".into()); }
    let mut lines=s.lines();
    let header:Vec<_>=lines.next().ok_or("header")?.split_whitespace().collect();
    if header.len()!=5||header[0]!="PQGCB3V1"{return Err("header magic/arity".into());}
    let n:usize=header[1].parse().map_err(|_|"compression count")?;
    let ni:usize=header[2].parse().map_err(|_|"input count")?;
    let no:usize=header[3].parse().map_err(|_|"output count")?;
    let ng:usize=header[4].parse().map_err(|_|"gate count")?;
    if !matches!(n,1|4)||ni!=256+640*n||no!=512*n||ng!=69506*n||ng>MAX_GATES{return Err("shape".into());}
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
    if outputs.len()!=no||outputs.iter().any(|&w|w>=base+ng)||lines.next().is_some()||ands!=10298*n as u64{
        return Err("output/trailing/nonfree count".into());
    }
    Ok(Net{rows,ands,compressions:n,inputs:ni,outputs})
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
const IV:[u32;8]=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
const PERM:[usize;16]=[2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8];
const LANES:[[usize;4];8]=[[0,4,8,12],[1,5,9,13],[2,6,10,14],[3,7,11,15],[0,5,10,15],[1,6,11,12],[2,7,8,13],[3,4,9,14]];
fn reference(words:&[u32],n:usize)->Vec<u32>{
    assert_eq!(words.len(),8+20*n);
    let mut cv:[u32;8]=words[..8].try_into().unwrap();
    let mut out=Vec::with_capacity(n*16);
    for h in 0..n{
        let p=8+20*h;let old=cv;let mut m:[u32;16]=words[p..p+16].try_into().unwrap();
        let mut v=[0u32;16];v[..8].copy_from_slice(&cv);v[8..12].copy_from_slice(&IV[..4]);v[12..].copy_from_slice(&words[p+16..p+20]);
        for _ in 0..7{
            for (j,&[a,b,c,d]) in LANES.iter().enumerate(){
                v[a]=v[a].wrapping_add(v[b]).wrapping_add(m[2*j]);
                v[d]=(v[d]^v[a]).rotate_right(16);
                v[c]=v[c].wrapping_add(v[d]);v[b]=(v[b]^v[c]).rotate_right(12);
                v[a]=v[a].wrapping_add(v[b]).wrapping_add(m[2*j+1]);
                v[d]=(v[d]^v[a]).rotate_right(8);
                v[c]=v[c].wrapping_add(v[d]);v[b]=(v[b]^v[c]).rotate_right(7);
            }
            m=std::array::from_fn(|i|m[PERM[i]]);
        }
        cv=std::array::from_fn(|i|v[i]^v[i+8]);
        out.extend(cv);out.extend((0..8).map(|i|v[8+i]^old[i]));
    }
    out
}
fn bits(words:&[u32])->Vec<bool>{words.iter().flat_map(|&x|(0..32).map(move|i|x>>i&1!=0)).collect()}
fn word_bytes(words:&[u32])->Vec<u8>{words.iter().flat_map(|x|x.to_le_bytes()).collect()}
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
fn trial(net:&Net,dir:&Path,trial:usize,words:&[u32],previous:&mut Option<S>)->serde_json::Value{
    let path=dir.join("temporary.ct");
    let mut seed=[0u8;32];OsRng.fill_bytes(&mut seed);
    let (g,salt,garble_ns)=garble(net,&path,seed);
    let ct=&g.ciphertext_handler_result;
    assert!(verify_ct(&path,ct));
    let expected_words=reference(words,net.compressions);
    let expected=bits(&expected_words);
    let clear_bits=bits(words);
    let first_output_sha=hex(&Sha256::digest(word_bytes(&expected_words[..16])));
    if trial<=1{
        let want=if trial==0{"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"}else{"6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"};
        assert_eq!(hex(&word_bytes(&expected_words[..8])),want);
    }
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
        "input_prefix_sha256":hex(&Sha256::digest(word_bytes(&words[..28]))),"first_output_sha256":first_output_sha,"cross_session_input_rejected":cross,
        "wrong_bit_rejected":true,"wrong_label_rejected":true,"wrong_index_rejected":true,"wrong_output_commitment_rejected":true,
        "seed_replay_and_three_ct_mutations_checked":regarble,"trace_checkpoint_count":trace.ciphertext_handler_result.num_checkpoints})
}
fn main(){
    let args:Vec<_>=std::env::args().collect();assert_eq!(args.len(),4,"usage: pqgc01b_b3_garble ARM NETLIST OUT_DIR");
    let arm=&args[1];let netpath=PathBuf::from(&args[2]);let dir=PathBuf::from(&args[3]);fs::create_dir_all(&dir).unwrap();
    let net=read_net(&netpath);
    match arm.as_str(){"b3-1"=>assert_eq!(net.compressions,1),"b3-4"=>assert_eq!(net.compressions,4),_=>panic!("arm")}
    let raw=fs::read_to_string(&netpath).unwrap();
    let lines:Vec<&str>=raw.lines().collect();
    // Exact-shape parser negatives, including a forward index and an output
    // outside the logical wire range. No allocation follows untrusted counts.
    let mut bad=lines.clone();bad[0]="PQGCB3V1 999 896 512 69506";assert!(parse(&bad.join("\n")).is_err());
    let mut bad=lines.clone();bad[1]="999999999 1 2 XOR";assert!(parse(&bad.join("\n")).is_err());
    let mut bad=lines.clone();let bad_gate=format!("0 1 {} OR",net.inputs+2);bad[1]=&bad_gate;assert!(parse(&bad.join("\n")).is_err());
    let mut bad=lines.clone();bad.pop();assert!(parse(&bad.join("\n")).is_err());
    let mut bad=lines.clone();let last=bad.len()-1;let mut ids=net.outputs.clone();ids[0]=net.inputs+2+net.rows.len();let bad_outputs=ids.iter().map(usize::to_string).collect::<Vec<_>>().join(" ");bad[last]=&bad_outputs;assert!(parse(&bad.join("\n")).is_err());
    assert!(parse(&format!("{raw}trailing\n")).is_err());
    let mut rng=ChaCha20Rng::seed_from_u64(0xc0de_016b);
    let mut previous=None;let mut rows=Vec::new();
    for i in 0..16usize{
        // Generate 4-row shape even for the 1-row arm, ensuring exact common
        // prefix for all 16 cases. KATs use IV, actual block length, flags=11.
        let mut full:Vec<u32>=(0..88).map(|_|rng.next_u32()).collect();
        if i<=1{
            full[..28].fill(0);full[..8].copy_from_slice(&IV);
            full[27]=11;
            if i==1{full[8]=0x00636261;full[26]=3;}
        }else if i<=5{
            let x=match i{2=>0,3=>u32::MAX,4=>0xaaaaaaaa,_=>0x55555555};full.fill(x);
        }
        rows.push(trial(&net,&dir,i,&full[..8+20*net.compressions],&mut previous));
    }
    let median=|key:&str|{let mut x:Vec<u64>=rows.iter().map(|v|v[key].as_u64().unwrap()).collect();x.sort_unstable();(x[7]+x[8])/2};
    let report=json!({"schema":"pqgc01b-bitvm3-b3-chain/v1","arm":arm,"compressions":net.compressions,
      "input_bits":net.inputs,"output_bits":net.outputs.len(),"known_answer_cases":2,
      "gsv_rev":"af374b4a5bb5a805ecaea749c61ff446986e8f10",
      "trace05b_rev":"795666a6ab0912b876aad3ef35b7f9dc187574dc","gate_hasher":"AES-CCR","label_bytes":16,
      "netlist_sha256":hex(&Sha256::digest(raw.as_bytes())),"gates":net.rows.len(),"nonfree_gates":net.ands,
      "ciphertext_bytes":net.ands*16,"trials":rows.len(),"median_garble_ns":median("garble_ns"),
      "median_evaluate_ns":median("evaluate_ns"),"median_trace_evaluate_ns":median("trace_evaluate_ns"),
      "peak_process_rss_bytes":rss(),"parser_negative_cases":6,"rows":rows,
      "complete_verifier_garbled":false,"malicious_garbling_qualified":false,"label_acquisition_qualified":false,"pq_security_qualified":false,"production_ready":false});
    println!("PQGC_B3_GARBLE_SUMMARY {}",serde_json::to_string(&report).unwrap());
    fs::write(dir.join(format!("{arm}.json")),serde_json::to_string_pretty(&report).unwrap()).unwrap();
}
