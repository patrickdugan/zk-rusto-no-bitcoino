//! TRACE07B: matched full-buffer and streaming evaluation roles.
//! Off-chain research fixtures only. Output is withheld until complete identity checks.
use std::{collections::{BTreeMap,BTreeSet},fs,path::PathBuf};
use garbled_snark_verifier::{WireId,circuit::{CircuitBuilder,CircuitInput,CircuitMode,EncodeInput,ExecuteMode,StreamingResult}};
use serde_json::{Value,json};
use crossbeam::channel;
use rand::{rngs::OsRng,RngCore};
use garbled_snark_verifier::{AesCcrGateHasher,GarbleMode,GarbledWire,EvaluatedWire,S,
    circuit::CiphertextHandler};
use whir_bitvm::bitvm3::{ActiveWireInput,GateTraceEvaluateMode,StreamingCiphertextCommitter,TracedEvaluatedOutput};
use std::{time::Instant,io::{BufWriter,Write,Read},fs::File,path::Path};
use whir_bitvm::bitvm3::CiphertextCommitResult;
use sha2::{Digest,Sha256};
use whir_bitvm::{
    bitvm3::merkle_root_from_leaves,
    spark_program_v2::{compile_spark_verifier_program_v2,verify_pinned_spark_proof_v2,verify_pinned_spark_proof_v2_window,SHZ_K1_PROFILE_ID_V2,SHZ_K1_RELATION_ID_V2},
    trace_vm::{CompactSparkVkJson,StepKind},
    trace_vm_v2::{CapturePolicyV2,verify_step_v2_native},
    trace_step_circuits_v2::{CheckedV2MemPath,encode_v2_mem_path_bits,step_circuit_v2_mem_path,step_circuit_v2_input_bits},
};
fn hex(b:&[u8])->String{b.iter().map(|v|format!("{v:02x}")).collect()}
fn pack(bits:&[bool])->Vec<u8>{
    bits.chunks(8).map(|part|part.iter().enumerate().fold(0u8,|v,(i,&b)|v|((b as u8)<<i))).collect()
}
struct Bits(Vec<bool>);
impl CircuitInput for Bits{
    type WireRepr=Vec<WireId>;
    fn allocate(&self,mut issue:impl FnMut()->WireId)->Vec<WireId>{(0..self.0.len()).map(|_|issue()).collect()}
    fn collect_wire_ids(r:&Vec<WireId>)->Vec<WireId>{r.clone()}
}
impl EncodeInput<ExecuteMode> for Bits{
    fn encode(&self,w:&Vec<WireId>,m:&mut ExecuteMode){for (id,&b) in w.iter().zip(&self.0){m.feed_wire(*id,b);}}
}
fn eval(path:&CheckedV2MemPath,bits:Vec<bool>)->(bool,u64){
    let r:StreamingResult<_,_,bool>=CircuitBuilder::run_streaming(Bits(bits),ExecuteMode::with_capacity(1<<20),
        |c,w|step_circuit_v2_mem_path(path,true,c,w));
    (r.output_value,r.gate_count.nonfree_gate_count())
}

const CAP:usize=1<<20;
type Hash=[u8;32];

fn hash(parts:&[&[u8]])->Hash{
    let mut h=Sha256::new();
    for p in parts {h.update(p);}
    h.finalize().into()
}

fn active_label(seed:&Hash,context:&Hash,index:usize)->S{
    let d=hash(&[b"WHIR-TRACE06D/active-label/v1",context,seed,&(index as u64).to_le_bytes()]);
    S::from_bytes(d[..16].try_into().unwrap())
}

fn input_context(descriptor:&Hash,input_hash:&Hash,nonce:&Hash,len:usize)->Hash{
    hash(&[b"WHIR-TRACE06D/input-context/v1",descriptor,input_hash,nonce,&(len as u64).to_le_bytes()])
}

fn seed_commit(context:&Hash,seed:&Hash)->Hash{
    hash(&[b"WHIR-TRACE06D/active-seed-commit/v1",context,seed])
}

fn active_digest(seed:&Hash,context:&Hash,len:usize)->Hash{
    let mut h=Sha256::new();
    h.update(b"WHIR-TRACE06D/active-label-list/v1");h.update(context);
    h.update((len as u64).to_le_bytes());
    for i in 0..len{h.update(active_label(seed,context,i).to_bytes());}
    h.finalize().into()
}

#[derive(Clone)]
struct SeededInput{
    bits:Vec<bool>,
    active_seed:Hash,
    context:Hash,
}
impl CircuitInput for SeededInput{
    type WireRepr=Vec<WireId>;
    fn allocate(&self,mut issue:impl FnMut()->WireId)->Vec<WireId>{(0..self.bits.len()).map(|_|issue()).collect()}
    fn collect_wire_ids(r:&Vec<WireId>)->Vec<WireId>{r.clone()}
}
impl<H:garbled_snark_verifier::GateHasher,CT:CiphertextHandler> EncodeInput<GarbleMode<H,CT>> for SeededInput{
    fn encode(&self,w:&Vec<WireId>,mode:&mut GarbleMode<H,CT>){
        // The private-mode delta is independent of the public active seed.
        // Obtain it inside the garbler from one ephemeral private wire pair.
        let anchor=mode.issue_garbled_wire();
        let delta=S::xor(anchor.label0,anchor.label1);
        assert!(delta!=S::ZERO);
        for (i,(&wire,&bit)) in w.iter().zip(self.bits.iter()).enumerate(){
            let a=active_label(&self.active_seed,&self.context,i);
            let other=S::xor(a,delta);
            let pair=if bit{GarbledWire{label0:other,label1:a}}else{GarbledWire{label0:a,label1:other}};
            mode.feed_wire(wire,pair);
        }
    }
}

#[derive(Clone)]
struct PublicOffer{
    context:Hash,
    input_hash:Hash,
    bit_len:usize,
    seed_commitment:Hash,
    active_list_digest:Hash,
}

// The evaluator does not receive a garbling seed, Delta, inactive labels,
// or garbler input pairs. All context and exact input bytes are independent pins.
fn release(offer:&PublicOffer,expected_context:&Hash,bits:&[bool],seed:&Hash)->Result<ActiveWireInput,&'static str>{
    if &offer.context!=expected_context||bits.len()!=offer.bit_len{return Err("scope or length");}
    if hash(&[&pack(bits)])!=offer.input_hash{return Err("input digest");}
    if seed_commit(&offer.context,seed)!=offer.seed_commitment{return Err("seed commitment");}
    if active_digest(seed,&offer.context,bits.len())!=offer.active_list_digest{return Err("active list digest");}
    Ok(ActiveWireInput{wires:bits.iter().enumerate().map(|(i,&b)|EvaluatedWire{
        active_label:active_label(seed,&offer.context,i),value:b}).collect()})
}


const MAX_CT_BYTES:usize=300*1024*1024;

#[derive(Default)]
struct FileResult{
    commitment:CiphertextCommitResult,
    sha256:Hash,
}
struct FileHandler{
    writer:BufWriter<File>,
    hash:Sha256,
    inner:StreamingCiphertextCommitter,
}
impl CiphertextHandler for FileHandler{
    type Result=FileResult;
    fn handle(&mut self,ct:S){
        let raw=ct.to_bytes();
        self.writer.write_all(&raw).expect("ciphertext write");
        self.hash.update(raw);
        self.inner.handle(ct);
    }
    fn finalize(mut self)->FileResult{
        self.writer.flush().expect("ciphertext flush");
        FileResult{commitment:self.inner.finalize(),sha256:self.hash.finalize().into()}
    }
}
fn fixed<const N:usize>(v:&Value)->[u8;N]{
    let s=v.as_str().expect("fixed-width hex");
    assert_eq!(s.len(),2*N);
    let mut out=[0u8;N];
    for (i,b) in out.iter_mut().enumerate(){*b=u8::from_str_radix(&s[2*i..2*i+2],16).expect("hex");}
    out
}
fn bounded(p:&Path,max:usize)->Vec<u8>{
    let mut data=Vec::new();
    File::open(p).unwrap().take((max+1) as u64).read_to_end(&mut data).unwrap();
    assert!(data.len()<=max,"bounded file exceeded");
    data
}
fn write_json(path:&Path,value:&Value){
    fs::write(path,serde_json::to_string_pretty(value).unwrap()+"\n").unwrap();
}

fn prepare(path:&CheckedV2MemPath,bits:&[bool],case:&Value,public:&Path,private:&Path){
    let t=Instant::now();
    fs::create_dir(public).unwrap();fs::create_dir(private).unwrap();
    let mut private_seed=[0u8;32];let mut seed=[0u8;32];let mut nonce=[0u8;32];
    OsRng.fill_bytes(&mut private_seed);OsRng.fill_bytes(&mut seed);OsRng.fill_bytes(&mut nonce);
    assert!(private_seed!=seed);
    let packed=pack(bits);let ih=hash(&[&packed]);
    let descriptor=path.descriptor_id();
    let ctx=input_context(&descriptor,&ih,&nonce,bits.len());
    let input=SeededInput{bits:bits.to_vec(),active_seed:seed,context:ctx};
    let ctfile=public.join("ciphertext.bin");
    let mode=GarbleMode::<AesCcrGateHasher,FileHandler>::new_with_seed(CAP,private_seed,
        FileHandler{writer:BufWriter::with_capacity(1<<20,File::create(&ctfile).unwrap()),
            hash:Sha256::new(),inner:StreamingCiphertextCommitter::new(&[],None)});
    let salt=*mode.gate_hasher_seed();
    let tc=mode.true_value().label1;let fc=mode.false_value().label0;
    let result:StreamingResult<_,_,GarbledWire>=CircuitBuilder::run_streaming(input,mode,
        |c,w|step_circuit_v2_mem_path(path,true,c,w));
    for (i,(pair,&bit)) in result.input_wire_values.iter().zip(bits).enumerate(){
        assert!(pair.select(bit)==active_label(&seed,&ctx,i),"derived active input mismatch");
    }
    let ct=&result.ciphertext_handler_result;
    let nbytes=ct.commitment.count*16;
    assert_eq!(fs::metadata(&ctfile).unwrap().len(),nbytes);
    assert!(nbytes<=MAX_CT_BYTES as u64);
    let accept=result.output_value.label1.to_bytes();
    let reject=result.output_value.label0.to_bytes();
    let a=hash(&[&accept]);let b=hash(&[&reject]);
    assert!(a!=b);
    let offer=json!({"schema":"whir-trace06e/prefunded-instance/v1","case_id":case["case_id"],
        "program_id":case["program_id"],"code_root":case["code_root"],"descriptor_id":hex(&descriptor),
        "operator_prev_hash":case["operator_prev_hash"],"operator_next_hash":case["operator_next_hash"],
        "operator_window_root":case["operator_window_root"],"input_sha256":hex(&ih),
        "bit_len":bits.len(),"nonce":hex(&nonce),"context":hex(&ctx),
        "seed_sha256":hex(&hash(&[&seed])),"seed_commitment":hex(&seed_commit(&ctx,&seed)),
        "active_list_digest":hex(&active_digest(&seed,&ctx,bits.len())),
        "ciphertext_count":ct.commitment.count,"ciphertext_bytes":nbytes,
        "ciphertext_sha256":hex(&ct.sha256),"ciphertext_blake3":hex(&ct.commitment.blake3_hash),
        "ciphertext_merkle_root":hex(&ct.commitment.sha256_merkle_root),
        "output_commit_true":hex(&a),"output_commit_false":hex(&b),
        "gate_hasher_salt":hex(&salt.to_bytes()),
        "true_constant":hex(&tc.to_bytes()),"false_constant":hex(&fc.to_bytes())});
    fs::write(public.join("input.bin"),&packed).unwrap();
    write_json(&public.join("offer.json"),&offer);
    // These three private fixture files are never archived. The two output
    // labels exist ONLY to audit the garbler-known-label counterexample.
    // The full private garbling seed never leaves this process.
    fs::write(private.join("release.bin"),seed).unwrap();
    fs::write(private.join("accept-canary.bin"),accept).unwrap();
    fs::write(private.join("reject-canary.bin"),reject).unwrap();
    println!("TRACE06E_PREPARE {}",serde_json::to_string(&json!({"case_id":case["case_id"],
        "offer_sha256":hex(&hash(&[&bounded(&public.join("offer.json"),16384)])),
        "ciphertext_bytes":nbytes,"seconds":t.elapsed().as_secs_f64()})).unwrap());
}

fn verify_scope(offer:&Value,case:&Value,descriptor:&Hash,input_hash:&Hash,bits:usize)->Result<PublicOffer,&'static str>{
    if offer["schema"]!="whir-trace06e/prefunded-instance/v1" {return Err("schema");}
    for k in ["case_id","program_id","code_root","operator_prev_hash","operator_next_hash","operator_window_root"]{
        if offer[k]!=case[k]{return Err("case scope");}
    }
    if offer["descriptor_id"]!=hex(descriptor)||offer["input_sha256"]!=hex(input_hash)
        ||offer["bit_len"]!=bits{return Err("reference pin");}
    let nonce=fixed::<32>(&offer["nonce"]);
    let ctx=input_context(descriptor,input_hash,&nonce,bits);
    if offer["context"]!=hex(&ctx){return Err("context");}
    Ok(PublicOffer{context:ctx,input_hash:*input_hash,bit_len:bits,
        seed_commitment:fixed(&offer["seed_commitment"]),active_list_digest:fixed(&offer["active_list_digest"])})
}

fn verify_ct(data:&[u8],offer:&Value)->bool{
    if offer["ciphertext_bytes"].as_u64()!=Some(data.len() as u64)||
        data.len()%16!=0||data.len()>MAX_CT_BYTES||offer["ciphertext_count"].as_u64()!=Some((data.len()/16) as u64)||
        hash(&[data])!=fixed::<32>(&offer["ciphertext_sha256"]){return false;}
    let mut inner=StreamingCiphertextCommitter::new(&[],None);
    for raw in data.chunks_exact(16){inner.handle(S::from_bytes(raw.try_into().unwrap()));}
    let got=inner.finalize();
    got.count==offer["ciphertext_count"].as_u64().unwrap()
        && got.blake3_hash==fixed::<32>(&offer["ciphertext_blake3"])
        && got.sha256_merkle_root==fixed::<32>(&offer["ciphertext_merkle_root"])
}

fn rss_stage(stage:&str){
    let status=fs::read_to_string("/proc/self/status").expect("Linux process status");
    let read_kib=|key:&str| -> u64 {
        status.lines().find_map(|line|line.strip_prefix(key))
            .expect("memory field").split_whitespace().next().unwrap().parse().unwrap()
    };
    println!("TRACE07E_STAGE {}",json!({"stage":stage,"rss_kib":read_kib("VmRSS:"),"hwm_kib":read_kib("VmHWM:")}));
}
fn evaluate_public(path:&CheckedV2MemPath,bits:&[bool],case:&Value,public:&Path,streaming:bool){
    let t=Instant::now();
    rss_stage("before_input_preparation");
    assert!(std::env::var_os("TRACE06E_PRIVATE_DIR").is_none(),"private role path forbidden");
    let expected=std::env::var("TRACE06E_EXPECTED_OFFER_SHA").unwrap();
    let raw=bounded(&public.join("offer.json"),16384);
    assert_eq!(hex(&hash(&[&raw])),expected,"independently expected funded offer digest");
    let offer:Value=serde_json::from_slice(&raw).unwrap();
    let packed=bounded(&public.join("input.bin"),21956);
    assert_eq!(packed,pack(bits),"independently derived exact input");
    let ih=hash(&[&packed]);let descriptor=path.descriptor_id();
    let pin=verify_scope(&offer,case,&descriptor,&ih,bits.len()).unwrap();
    let seed_path=PathBuf::from(std::env::var_os("TRACE06E_CONFIRMED_SEED").unwrap());
    let seed:Hash=bounded(&seed_path,32).try_into().unwrap();
    assert_eq!(hash(&[&seed]),fixed::<32>(&offer["seed_sha256"]));
    let expected_count=offer["ciphertext_count"].as_u64().expect("ciphertext count");
    let expected_bytes=offer["ciphertext_bytes"].as_u64().expect("ciphertext bytes");
    assert!(expected_bytes>0 && expected_bytes<=MAX_CT_BYTES as u64);
    assert_eq!(expected_count.checked_mul(16),Some(expected_bytes));
    // Native gate accounting and garbled ciphertext accounting differ for
    // unreachable output wires. Pin the measured actual macro ciphertext size.
    let pinned_bytes=match case["case_id"].as_str().unwrap(){
        "shard0_cpu-0"=>164691888u64,
        "shard0_cpu-32"=>132399392u64,
        _=>panic!("unregistered streaming case"),
    };
    assert_eq!(expected_bytes,pinned_bytes);
    let active=release(&pin,&pin.context,bits,&seed).unwrap();
    let salt=S::from_bytes(fixed(&offer["gate_hasher_salt"]));
    let tc=S::from_bytes(fixed(&offer["true_constant"]));
    let fc=S::from_bytes(fixed(&offer["false_constant"]));
    rss_stage("after_input_preparation");
    let path_ct=public.join("ciphertext.bin");
    let (tx,rx)=channel::bounded::<S>(16384);
    // Both modes supply identical bytes, with matched channel size. The
    // buffered mode verifies before evaluation. Streaming checks all three
    // commitments over consumed bytes before exporting any result.
    rss_stage("before_ciphertext_preparation");
    let (buffered,stream_file)=if streaming {
        let file=File::open(&path_ct).expect("stream open");
        assert_eq!(file.metadata().unwrap().len(),expected_bytes,"stream length");
        (None,Some(file))
    }else{
        let ct=bounded(&path_ct,MAX_CT_BYTES);
        assert!(verify_ct(&ct,&offer),"buffered commitment");
        (Some(ct),None)
    };
    rss_stage("after_ciphertext_preparation");
    let expected_hash=fixed::<32>(&offer["ciphertext_sha256"]);
    let expected_blake3=fixed::<32>(&offer["ciphertext_blake3"]);
    let expected_merkle=fixed::<32>(&offer["ciphertext_merkle_root"]);
    let producer=std::thread::spawn(move || -> Result<(), &'static str> {
        if let Some(ct)=buffered {
            for raw in ct.chunks_exact(16){
                tx.send(S::from_bytes(raw.try_into().unwrap())).map_err(|_|"receiver closed")?;
            }
        }else{
            let mut reader=std::io::BufReader::with_capacity(1<<20,stream_file.unwrap());
            let mut hash=Sha256::new();
            let mut inner=StreamingCiphertextCommitter::new(&[],None);
            let mut block=vec![0u8;1<<20];
            let mut remaining=expected_bytes as usize;
            while remaining>0{
                let n=remaining.min(block.len());
                reader.read_exact(&mut block[..n]).map_err(|_|"stream truncated")?;
                hash.update(&block[..n]);
                for raw in block[..n].chunks_exact(16){
                    let ct=S::from_bytes(raw.try_into().unwrap());
                    inner.handle(ct);
                    tx.send(ct).map_err(|_|"receiver closed")?;
                }
                remaining-=n;
            }
            let mut extra=[0u8;1];
            if reader.read(&mut extra).map_err(|_|"stream EOF check")?!=0{return Err("stream trailing data");}
            let digest:Hash=hash.finalize().into();
            let got=inner.finalize();
            if digest!=expected_hash || got.count!=expected_count ||
                got.blake3_hash!=expected_blake3 || got.sha256_merkle_root!=expected_merkle {
                return Err("stream commitment mismatch");
            }
        }
        Ok(())
    });
    rss_stage("before_garbled_evaluation");
    let out:StreamingResult<_,_,TracedEvaluatedOutput>=CircuitBuilder::run_streaming(active,
        GateTraceEvaluateMode::new(AesCcrGateHasher::new(salt),CAP,tc,fc,rx,&[]),
        |c,w|step_circuit_v2_mem_path(path,true,c,w));
    rss_stage("after_garbled_evaluation");
    producer.join().expect("ciphertext producer").expect("ciphertext verification");
    rss_stage("after_producer_join");
    assert_eq!(out.ciphertext_handler_result.total_nonfree_gates,expected_count);
    let value=out.output_value.0.value;
    let label=out.output_value.0.active_label.to_bytes();
    let committed=if value{&offer["output_commit_true"]}else{&offer["output_commit_false"]};
    assert!(hash(&[&label])==fixed::<32>(committed),"output commitment");
    assert_eq!(value,case["reference_verdict_valid"].as_bool().unwrap());
    // Only publish fixture result after EOF, full byte identity and output
    // commitment checks. Intermediate labels never leave this process.
    fs::write(PathBuf::from(std::env::var_os("TRACE06E_EVAL_LABEL").unwrap()),label).unwrap();
    let receipt=json!({"case_id":case["case_id"],"offer_sha256":expected,
        "streaming":streaming,"verdict_valid":value,"actual_output_commitment_match":true,
        "output_label_sha256":hex(&hash(&[&label])),"ciphertext_bytes":expected_bytes,
        "full_ciphertext_commitments_match":true,"private_path_supplied":false,
        "same_uid_isolation_only":true,"separate_process":true,
        "seconds":t.elapsed().as_secs_f64()});
    write_json(&PathBuf::from(std::env::var_os("TRACE06E_EVAL_RECEIPT").unwrap()),&receipt);
    println!("TRACE07E_EVAL {}",serde_json::to_string(&receipt).unwrap());
    rss_stage("after_receipt");
}

#[test]
fn trace07e_composed_roles(){
    rss_stage("entry");
    let role=std::env::var("TRACE06E_ROLE").unwrap();
    let reference_mode=std::env::var("TRACE07E_REFERENCE").unwrap();
    assert!(reference_mode=="full"||reference_mode=="window");
    let start:u32=std::env::var("TRACE06E_START").unwrap().parse().unwrap();
    assert!(start==0||start==32);
    let public=PathBuf::from(std::env::var_os("TRACE06E_PUBLIC_DIR").unwrap());
    let root=PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fix=root.join("fixtures/trace05a_gpu_cpu_parity");
    let doc:Value=serde_json::from_slice(&fs::read(root.join("receipts/trace06b_terminal_manifest.json")).unwrap()).unwrap();
    let case=doc["windows"].as_array().unwrap().iter().find(|r|r["case_id"]==format!("shard0_cpu-{start}")).unwrap();
    let vk:CompactSparkVkJson=serde_json::from_slice(&fs::read(fix.join("spark_vk_compact.json")).unwrap()).unwrap();
    let vk_id=vk.vk_sha256_bytes().unwrap();
    assert_eq!(hex(&vk_id),case["vk_sha256"].as_str().unwrap());
    let spec=vk.to_verifier_spec(false);
    let prog=compile_spark_verifier_program_v2(&spec,vk_id,SHZ_K1_RELATION_ID_V2,SHZ_K1_PROFILE_ID_V2);
    assert_eq!(hex(&prog.program_id),case["program_id"].as_str().unwrap());
    assert_eq!(hex(&prog.descriptor.code_root),case["code_root"].as_str().unwrap());
    let proof=fs::read(fix.join("shard0_cpu_proof.bin")).unwrap();
    let pi=fs::read(fix.join("shard0_public_inputs.bin")).unwrap();
    assert_eq!(hex(&hash(&[&proof])),case["proof_sha256"].as_str().unwrap());
    assert_eq!(hex(&hash(&[&pi])),case["public_inputs_sha256"].as_str().unwrap());
    rss_stage("before_reference_trace");
    let reference_timer=Instant::now();
    let (summary,checkpoint_hashes,witnesses,retained,kinds)=if reference_mode=="full"{
        let r=verify_pinned_spark_proof_v2(&prog,&spec,&proof,&pi,CapturePolicyV2::CaptureSteps((start..start+8).collect::<BTreeSet<_>>())).unwrap();
        let n=r.checkpoint_hashes.len();
        let k=r.step_kinds.len();
        (r.summary,r.checkpoint_hashes,r.captured_witnesses,n,k)
    }else{
        let r=verify_pinned_spark_proof_v2_window(&prog,&spec,&proof,&pi,start,start+8).unwrap();
        assert_eq!(r.window_start,start);
        let n=r.window_checkpoints.len();
        (r.summary,r.window_checkpoints,r.captured_witnesses,n,0)
    };
    let reference_seconds=reference_timer.elapsed().as_secs_f64();
    rss_stage("after_reference_trace");
    assert!(summary.accepted);
    assert_eq!(hex(&summary.checkpoint_merkle_root),case["reference_trace_root"].as_str().unwrap());
    assert_eq!(summary.total_steps as u64,case["reference_total_steps"].as_u64().unwrap());
    if reference_mode=="full"{assert_eq!(retained,summary.total_steps+1);assert_eq!(kinds,summary.total_steps);}
    else{assert_eq!(retained,9);assert_eq!(kinds,0);}
    assert_eq!(witnesses.len(),8);
    let by=witnesses.into_iter().map(|w|(w.prev.step_index,w)).collect::<BTreeMap<_,_>>();
    let ws=(start..start+8).map(|i|by[&i].clone()).collect::<Vec<_>>();
    assert!(ws.iter().all(|w|w.kind==StepKind::MemAndTranscript&&verify_step_v2_native(&w.prev.state_hash(),&w.next.state_hash(),w)));
    let pcs=ws.iter().map(|w|w.prev.pc).collect::<Vec<_>>();
    let path=CheckedV2MemPath::checked(&prog,prog.program_id,start,&pcs,ws[7].next.pc).unwrap();
    assert_eq!(hex(&path.descriptor_id()),case["descriptor_id"].as_str().unwrap());
    let mut bits=encode_v2_mem_path_bits(&ws).unwrap();
    let mut window=if reference_mode=="full"{checkpoint_hashes[start as usize..=start as usize+8].to_vec()}else{checkpoint_hashes.clone()};
    assert_eq!(window.len(),9);
    for (i,w) in ws.iter().enumerate(){
        assert_eq!(w.prev.state_hash(),window[i]);
        assert_eq!(w.next.state_hash(),window[i+1]);
    }
    let selected_checkpoint_hashes_sha256=hex(&hash(&[&window.concat()]));
    let witness_serialized_sha256=hex(&hash(&[&bincode::serialize(&ws).unwrap()]));
    if start==32{window[8][0]^=1;bits[7*step_circuit_v2_input_bits(StepKind::MemAndTranscript)+256]^=true;}
    assert_eq!(hex(&merkle_root_from_leaves(&window)),case["operator_window_root"].as_str().unwrap());
    assert_eq!(hex(&hash(&[&pack(&bits)])),case["operator_witness_sha256"].as_str().unwrap());
    assert_eq!(bits.len(),175648);
    rss_stage("after_witness_path");
    rss_stage("before_direct_execution");
    let measured=eval(&path,bits.clone());
    rss_stage("after_direct_execution");
    assert_eq!(measured.0,case["reference_verdict_valid"].as_bool().unwrap());
    assert_eq!(measured.1,case["execute_nonfree"].as_u64().unwrap());
    drop(checkpoint_hashes);
    println!("TRACE07E_REFERENCE {}",json!({"reference_mode":reference_mode,"summary":summary,"retained_checkpoints":retained,"retained_step_kinds":kinds,"selected_checkpoint_hashes_sha256":selected_checkpoint_hashes_sha256,"witness_serialized_sha256":witness_serialized_sha256,"packed_witness_sha256":hex(&hash(&[&pack(&bits)])),"descriptor_id":hex(&path.descriptor_id()),"operator_window_root":hex(&merkle_root_from_leaves(&window)),"reference_seconds":reference_seconds,"native_verdict":measured.0,"native_nonfree":measured.1}));
    rss_stage("after_reference_preparation");
    match role.as_str(){
        "prepare"=>prepare(&path,&bits,case,&public,&PathBuf::from(std::env::var_os("TRACE06E_PRIVATE_DIR").unwrap())),
        "evaluate"=>evaluate_public(&path,&bits,case,&public,false),
        "stream"=>evaluate_public(&path,&bits,case,&public,true),
        _=>panic!("unknown role"),
    }
}
