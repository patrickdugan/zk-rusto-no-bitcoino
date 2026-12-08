//! Public fixture cost inventory for unchanged authenticated memory operations.
use std::{collections::BTreeMap,fs,path::PathBuf,time::Instant};
use garbled_snark_verifier::{WireId,circuit::{CircuitBuilder,CircuitInput,CircuitMode,EncodeInput,ExecuteMode,StreamingResult}};
use serde_json::{Value,json};
use sha2::{Digest,Sha256};
use whir_bitvm::{
    bitvm3::merkle_root_from_leaves,
    spark_program_v2::{compile_spark_verifier_program_v2,verify_pinned_spark_proof_v2_window,SHZ_K1_PROFILE_ID_V2,SHZ_K1_RELATION_ID_V2},
    trace_vm::{CompactSparkVkJson,StepKind},
    trace_vm_v2::{verify_step_v2_native,MTV2_REG_ROUTE,MTV2_R_ALU,MTV2_BRANCH},
    trace_step_circuits_v2::{CheckedV2MemPath,PinnedV2RomInstruction,encode_v2_mem_path_bits,step_circuit_v2_mem_path,step_circuit_v2_mem_pinned_local,step_circuit_v2_input_bits},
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

fn hash(data:&[u8])->[u8;32]{Sha256::digest(data).into()}
fn eval(path:&CheckedV2MemPath,bits:Vec<bool>,shared:bool)->(bool,u64){
    let r:StreamingResult<_,_,bool>=CircuitBuilder::run_streaming(Bits(bits),ExecuteMode::with_capacity(1<<20),
        |c,w|step_circuit_v2_mem_path(path,shared,c,w));
    (r.output_value,r.gate_count.nonfree_gate_count())
}

#[test]
fn trace08b_operation_ledger(){
    let start:u32=std::env::var("TRACE08B_START").unwrap().parse().unwrap();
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
    assert_eq!(hex(&hash(&proof)),case["proof_sha256"].as_str().unwrap());
    assert_eq!(hex(&hash(&pi)),case["public_inputs_sha256"].as_str().unwrap());


    let time=Instant::now();
    let r=verify_pinned_spark_proof_v2_window(&prog,&spec,&proof,&pi,start,start+8).unwrap();
    assert_eq!(r.window_start,start);
    assert!(r.summary.accepted);
    assert_eq!(hex(&r.summary.checkpoint_merkle_root),case["reference_trace_root"].as_str().unwrap());
    assert_eq!(r.summary.total_steps as u64,case["reference_total_steps"].as_u64().unwrap());
    assert_eq!(r.window_checkpoints.len(),9);
    assert_eq!(r.captured_witnesses.len(),8);
    let by=r.captured_witnesses.into_iter().map(|w|(w.prev.step_index,w)).collect::<BTreeMap<_,_>>();
    let ws=(start..start+8).map(|i|by[&i].clone()).collect::<Vec<_>>();
    let window=r.window_checkpoints;
    for (i,w) in ws.iter().enumerate(){
        assert_eq!(w.kind,StepKind::MemAndTranscript);
        assert_eq!(w.prev.state_hash(),window[i]);
        assert_eq!(w.next.state_hash(),window[i+1]);
        assert!(verify_step_v2_native(&window[i],&window[i+1],w));
    }
    let pcs=ws.iter().map(|w|w.prev.pc).collect::<Vec<_>>();
    let path=CheckedV2MemPath::checked(&prog,prog.program_id,start,&pcs,ws[7].next.pc).unwrap();
    assert_eq!(hex(&path.descriptor_id()),case["descriptor_id"].as_str().unwrap());
    let honest=encode_v2_mem_path_bits(&ws).unwrap();
    let stride=step_circuit_v2_input_bits(StepKind::MemAndTranscript);
    assert_eq!(honest.len(),8*stride);
    let mut local=Vec::new();
    for (i,w) in ws.iter().enumerate(){
        let pin=PinnedV2RomInstruction::checked_memory(&prog,prog.program_id,w.prev.pc).unwrap();
        let bits=honest[i*stride..(i+1)*stride].to_vec();
        let measured:StreamingResult<_,_,bool>=CircuitBuilder::run_streaming(Bits(bits),ExecuteMode::with_capacity(1<<20),
            |c,wires|step_circuit_v2_mem_pinned_local(&pin,c,wires));
        assert!(measured.output_value,"honest local parity");
        let n=measured.gate_count.nonfree_gate_count();
        assert!(n>0);
        let op=pin.opcode();
        let family=if matches!(op,MTV2_REG_ROUTE|MTV2_R_ALU|MTV2_BRANCH){"specialized"}else{"generic_fallback"};
        local.push(json!({"step":start+i as u32,"pc":w.prev.pc,"opcode":op,"family":family,"nonfree":n,"estimated_bytes":16*n,"verdict":measured.output_value}));
    }
    let mut endpoint_negative=honest.clone();
    endpoint_negative[7*stride+256]^=true;
    let mut operator=honest.clone();
    let mut operator_window=window;
    if start==32{operator_window[8][0]^=1;operator[7*stride+256]^=true;}
    assert_eq!(hex(&merkle_root_from_leaves(&operator_window)),case["operator_window_root"].as_str().unwrap());
    assert_eq!(hex(&hash(&pack(&operator))),case["operator_witness_sha256"].as_str().unwrap());
    let mut arms=Vec::new();
    for shared in [false,true]{
        let h=eval(&path,honest.clone(),shared);
        let neg=eval(&path,endpoint_negative.clone(),shared);
        let op=eval(&path,operator.clone(),shared);
        assert!(h.0);
        assert!(!neg.0);
        assert_eq!(op.0,case["reference_verdict_valid"].as_bool().unwrap());
        assert_eq!(h.1,neg.1);
        assert_eq!(h.1,op.1);
        if shared {assert_eq!(h.1,case["execute_nonfree"].as_u64().unwrap());}
        arms.push(json!({"shared":shared,"nonfree":h.1,"estimated_bytes":16*h.1,"honest_verdict":h.0,"negative_verdict":neg.0,"registered_verdict":op.0,"gate_invariance":true}));
    }
    let sum:u64=local.iter().map(|v|v["nonfree"].as_u64().unwrap()).sum();
    let repeated=arms[0]["nonfree"].as_u64().unwrap();
    let shared=arms[1]["nonfree"].as_u64().unwrap();
    let savings=repeated as i64-shared as i64;
    println!("TRACE08B_RECEIPT {}",json!({"schema":"whir-trace08b/operation-ledger/v1",
        "case_id":case["case_id"],"reference_steps":r.summary.total_steps,
        "local":local,"arms":arms,"local_sum":sum,"repeated_minus_local_sum":repeated as i64-sum as i64,
        "shared_savings":savings,"prior_shared_savings_projection":7*241454i64,
        "deviation_from_prior_projection":savings-7*241454i64,
        "descriptor_id":hex(&path.descriptor_id()),"operator_witness_sha256":hex(&hash(&pack(&operator))),
        "actual_ciphertext_measured":false,"verifier_changed":false,"security_promoted":false,
        "seconds":time.elapsed().as_secs_f64()}));
}
