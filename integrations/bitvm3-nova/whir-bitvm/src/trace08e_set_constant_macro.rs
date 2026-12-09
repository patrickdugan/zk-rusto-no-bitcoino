//! Test-only macro composition and actual serialized ciphertext measurements.
use super::*;
use super::trace08d_set_constant_local::{set_const_local,variant,NEGATIVES};
use crate::{
    bitvm3::{ActiveWireInput,BitLenInput,CiphertextCommitResult,GateTraceEvaluateMode,StreamingCiphertextCommitter,TracedEvaluatedOutput,merkle_root_from_leaves},
    spark_program_v2::{compile_spark_verifier_program_v2,verify_pinned_spark_proof_v2_window,SHZ_K1_PROFILE_ID_V2,SHZ_K1_RELATION_ID_V2},
    trace_vm::CompactSparkVkJson,
    trace_vm_v2::verify_step_v2_native,
};
use crossbeam::channel;
use garbled_snark_verifier::{AesCcrGateHasher,GarbleMode,GarbledWire,S,circuit::{CiphertextHandler,StreamingResult}};
use rand::{rngs::OsRng,RngCore};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::BTreeMap,fs::{self,File,OpenOptions},io::{BufWriter,Read,Write},path::{Path,PathBuf},time::Instant};

const CAP:usize=1<<20;
const MAX_BYTES:usize=200*1024*1024;
fn hex(x:&[u8])->String{x.iter().map(|b|format!("{b:02x}")).collect()}
fn pack(bits:&[bool])->Vec<u8>{
    bits.chunks(8).map(|part|part.iter().enumerate().fold(0u8,|v,(i,&b)|v|((b as u8)<<i))).collect()
}

pub(super) fn composed<C:CircuitContext>(path:&CheckedV2MemPath,candidate:bool,c:&mut C,wires:&Vec<WireId>)->WireId{
    if !candidate{return step_circuit_v2_mem_path(path,true,c,wires);}
    let stride=step_circuit_v2_input_bits(StepKind::MemAndTranscript);
    assert_eq!(wires.len(),stride*path.len());
    let mut checks=Vec::new();
    for (i,pin) in path.pins.iter().enumerate(){
        let part=&wires[i*stride..(i+1)*stride];
        if i>0{checks.push(linked_mem_boundary(c,&wires[(i-1)*stride..i*stride],part));}
        let local=part.to_vec();
        let op=pin.opcode();
        let result=if op==MTV2_SET_CONST_U0{
            // Reuse the tested full-authentication local circuit unchanged.
            set_const_local(pin,c,&local)
        }else if matches!(op,MTV2_REG_ROUTE|MTV2_R_ALU|MTV2_BRANCH){
            step_circuit_v2_mem_specialized_impl(op,Some(pin),c,&local,i==0)
        }else{
            step_circuit_v2_mem_and_transcript_linked(c,&local,Some(pin),i==0)
        };
        checks.push(result);
    }
    let initial_step:Word32=std::array::from_fn(|i|wires[2*PATH_DIGEST_BITS+i]);
    let final_base=(path.len()-1)*stride+2*PATH_DIGEST_BITS+PATH_HEADER_BITS;
    let exit_pc:Word32=std::array::from_fn(|i|wires[final_base+32+i]);
    checks.push(word32_eq(c,&initial_step,&const_word32(path.start_step)));
    checks.push(word32_eq(c,&exit_pc,&const_word32(path.exit.pc)));
    ff::and_all_safe(c,&checks)
}

fn plain(path:&CheckedV2MemPath,bits:&[bool],candidate:bool)->(bool,u64){
    let r:StreamingResult<_,_,bool>=CircuitBuilder::run_streaming(PlainBitsInV2(bits.to_vec()),
        ExecuteMode::with_capacity(CAP),|c,w|composed(path,candidate,c,w));
    (r.output_value,r.gate_count.nonfree_gate_count())
}

#[derive(Default)]
struct SerializedResult{
    commitments:CiphertextCommitResult,
    sha256:[u8;32],
    bytes:u64,
}
struct SerializedHandler{
    writer:BufWriter<File>,hash:Sha256,inner:StreamingCiphertextCommitter,bytes:u64,
}
impl CiphertextHandler for SerializedHandler{
    type Result=SerializedResult;
    fn handle(&mut self,ct:S){
        let raw=ct.to_bytes();
        self.writer.write_all(&raw).expect("write serialized ciphertext");
        self.hash.update(raw);
        self.inner.handle(ct);
        self.bytes+=raw.len() as u64;
        assert!(self.bytes<=MAX_BYTES as u64);
    }
    fn finalize(mut self)->SerializedResult{
        self.writer.flush().expect("flush serialized ciphertext");
        SerializedResult{commitments:self.inner.finalize(),sha256:self.hash.finalize().into(),bytes:self.bytes}
    }
}

fn garble_replay(path:&CheckedV2MemPath,bits:&[bool],candidate:bool,expected:bool,scratch:&Path)->Value{
    let t=Instant::now();
    let mut seed=[0u8;32];OsRng.fill_bytes(&mut seed);
    let file=scratch.join("ciphertext.bin");
    let mode=GarbleMode::<AesCcrGateHasher,SerializedHandler>::new_with_seed(CAP,seed,
        SerializedHandler{writer:BufWriter::with_capacity(1<<20,OpenOptions::new().write(true).create_new(true).open(&file).unwrap()),
            hash:Sha256::new(),inner:StreamingCiphertextCommitter::new(&[],None),bytes:0});
    let salt=*mode.gate_hasher_seed();
    let tc=mode.true_value().label1;let fc=mode.false_value().label0;
    let result:StreamingResult<_,_,GarbledWire>=CircuitBuilder::run_streaming(
        BitLenInput{num_bits:bits.len()},mode,|c,w|composed(path,candidate,c,w));
    let garble_seconds=t.elapsed().as_secs_f64();
    let serialized=&result.ciphertext_handler_result;
    assert_eq!(serialized.bytes,serialized.commitments.count*16);
    assert_eq!(fs::metadata(&file).unwrap().len(),serialized.bytes);
    let nbytes=serialized.bytes;
    let count=serialized.commitments.count;
    let digest=serialized.sha256;
    let b3=serialized.commitments.blake3_hash;
    let root=serialized.commitments.sha256_merkle_root;
    let accepted:[u8;32]=Sha256::digest(result.output_value.label1.to_bytes()).into();
    let rejected:[u8;32]=Sha256::digest(result.output_value.label0.to_bytes()).into();
    assert_ne!(accepted,rejected);
    let active=ActiveWireInput::from_garbled_and_bits(&result.input_wire_values,bits);
    drop(result);

    let mut data=Vec::new();
    File::open(&file).unwrap().take((MAX_BYTES+1) as u64).read_to_end(&mut data).unwrap();
    assert_eq!(data.len() as u64,nbytes);
    assert!(data.len()<=MAX_BYTES);
    let actual:[u8;32]=Sha256::digest(&data).into();
    assert_eq!(actual,digest);
    let mut inner=StreamingCiphertextCommitter::new(&[],None);
    for raw in data.chunks_exact(16){inner.handle(S::from_bytes(raw.try_into().unwrap()));}
    let committed=inner.finalize();
    assert_eq!(committed.count,count);
    assert_eq!(committed.blake3_hash,b3);
    assert_eq!(committed.sha256_merkle_root,root);
    drop(committed);
    fs::remove_file(&file).unwrap();

    let eval_timer=Instant::now();
    let (tx,rx)=channel::bounded::<S>(16384);
    let producer=std::thread::spawn(move||{
        for raw in data.chunks_exact(16){tx.send(S::from_bytes(raw.try_into().unwrap())).unwrap();}
    });
    let out:StreamingResult<_,_,TracedEvaluatedOutput>=CircuitBuilder::run_streaming(
        active,GateTraceEvaluateMode::new(AesCcrGateHasher::new(salt),CAP,tc,fc,rx,&[]),
        |c,w|composed(path,candidate,c,w));
    producer.join().unwrap();
    assert_eq!(out.ciphertext_handler_result.total_nonfree_gates,count);
    let value=out.output_value.0.value;
    let actual_label_digest:[u8;32]=Sha256::digest(out.output_value.0.active_label.to_bytes()).into();
    assert!(actual_label_digest==if value{accepted}else{rejected},"output commitment mismatch");
    assert_eq!(value,expected);
    json!({"candidate":candidate,"expected":expected,"verdict":value,"ciphertext_count":count,
        "ciphertext_bytes":nbytes,"ciphertext_sha256":hex(&digest),"ciphertext_merkle_root":hex(&root),
        "verified_full_ciphertext":true,"actual_output_commitment_match":true,
        "same_process_fixture":true,"garble_seconds":garble_seconds,
        "evaluate_seconds":eval_timer.elapsed().as_secs_f64(),"seconds":t.elapsed().as_secs_f64()})
}

#[test]
#[ignore = "explicit CPU public-fixture ciphertext benchmark"]
fn trace08e_set_constant_macro(){
    let timer=Instant::now();
    let scratch=PathBuf::from(std::env::var_os("TRACE08E_SCRATCH").expect("transient scratch directory"));
    assert!(scratch.is_dir());
    let start:u32=std::env::var("TRACE08E_START").unwrap().parse().unwrap();
    assert!(start==0||start==32);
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
    assert_eq!(hex(&Sha256::digest(&proof)),case["proof_sha256"].as_str().unwrap());
    assert_eq!(hex(&Sha256::digest(&pi)),case["public_inputs_sha256"].as_str().unwrap());
    let run=verify_pinned_spark_proof_v2_window(&prog,&spec,&proof,&pi,start,start+8).unwrap();
    assert!(run.summary.accepted);
    assert_eq!(hex(&run.summary.checkpoint_merkle_root),case["reference_trace_root"].as_str().unwrap());
    assert_eq!(run.summary.total_steps,7137082);
    assert_eq!(run.window_checkpoints.len(),9);
    assert_eq!(run.captured_witnesses.len(),8);
    let by=run.captured_witnesses.into_iter().map(|w|(w.prev.step_index,w)).collect::<BTreeMap<_,_>>();
    let ws=(start..start+8).map(|i|by[&i].clone()).collect::<Vec<_>>();
    for (i,w) in ws.iter().enumerate(){
        assert_eq!(w.kind,StepKind::MemAndTranscript);
        assert!(verify_step_v2_native(&run.window_checkpoints[i],&run.window_checkpoints[i+1],w));
    }
    let pcs=ws.iter().map(|w|w.prev.pc).collect::<Vec<_>>();
    let path=CheckedV2MemPath::checked(&prog,prog.program_id,start,&pcs,ws[7].next.pc).unwrap();
    assert_eq!(hex(&path.descriptor_id()),case["descriptor_id"].as_str().unwrap());
    let count_set=path.pins.iter().filter(|p|p.opcode()==MTV2_SET_CONST_U0).count();
    assert_eq!(count_set,if start==0{4}else{0});
    let stride=step_circuit_v2_input_bits(StepKind::MemAndTranscript);
    let honest=encode_v2_mem_path_bits(&ws).unwrap();
    let mut endpoint=honest.clone();endpoint[7*stride+256]^=true;
    let mut interior=honest.clone();interior[stride]^=true;
    let mut operator=honest.clone();
    let mut window=run.window_checkpoints;
    if start==32{operator=endpoint.clone();window[8][0]^=1;}
    assert_eq!(hex(&merkle_root_from_leaves(&window)),case["operator_window_root"].as_str().unwrap());
    assert_eq!(hex(&Sha256::digest(pack(&operator))),case["operator_witness_sha256"].as_str().unwrap());
    let mut tests=vec![("honest",honest.clone(),true),
        ("operator",operator,case["reference_verdict_valid"].as_bool().unwrap()),
        ("terminal_endpoint",endpoint.clone(),false),("interior_boundary",interior,false)];
    if start==0{
        for name in NEGATIVES{
            let mut changed=ws.clone();
            changed[7]=variant(&changed[7],name);
            assert!(!verify_step_v2_native(&changed[7].prev.state_hash(),&changed[7].next.state_hash(),&changed[7]));
            tests.push((name,encode_v2_mem_path_bits(&changed).unwrap(),false));
        }
    }
    let mut arms=Vec::new();let mut garblings=Vec::new();
    for candidate in [false,true]{
        let mut count=None;let mut rows=Vec::new();
        for (name,bits,expected) in &tests{
            let (got,n)=plain(&path,bits,candidate);
            assert_eq!(got,*expected,"plain parity {name}");
            if let Some(old)=count{assert_eq!(old,n,"gate invariance {name}");}else{count=Some(n);}
            rows.push(json!({"case":name,"expected":expected,"verdict":got}));
        }
        let n=count.unwrap();
        if !candidate{assert_eq!(n,case["execute_nonfree"].as_u64().unwrap());}
        arms.push(json!({"candidate":candidate,"nonfree":n,"controls":rows}));
        if start==0{
            garblings.push(garble_replay(&path,&honest,candidate,true,&scratch));
            garblings.push(garble_replay(&path,&endpoint,candidate,false,&scratch));
        }
    }
    let a=arms[0]["nonfree"].as_u64().unwrap();
    let b=arms[1]["nonfree"].as_u64().unwrap();
    if start==32{assert_eq!(a,b);}
    let bytes_gate=if start==0{
        let values=garblings.iter().map(|r|r["ciphertext_bytes"].as_u64().unwrap()).collect::<Vec<_>>();
        assert_eq!(values[0],164691888);
        assert_eq!(values[0],values[1]);
        assert_eq!(values[2],values[3]);
        values[2]*2<=values[0]
    }else{false};
    println!("TRACE08E_RECEIPT {}",json!({"schema":"whir-trace08e/set-constant-macro/v1",
        "case_id":case["case_id"],"reference_steps":7137082,"replaced_steps":count_set,
        "arms":arms,"garblings":garblings,"saved_nonfree":a as i64-b as i64,
        "advancement_gate_passed":start==0&&b*2<=a&&bytes_gate,
        "unchanged_control":start==32&&a==b,"production_relation_changed":false,
        "security_promoted":false,"seconds":timer.elapsed().as_secs_f64()}));
}
