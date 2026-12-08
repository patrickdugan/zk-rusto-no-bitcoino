//! Compare the public reference full-retention and explicit window APIs.
use std::{collections::{BTreeMap,BTreeSet},fs,path::PathBuf,time::Instant};
use garbled_snark_verifier::{WireId,circuit::{CircuitBuilder,CircuitInput,CircuitMode,EncodeInput,ExecuteMode,StreamingResult}};
use serde_json::{Value,json};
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


fn hash(data:&[u8])->[u8;32]{Sha256::digest(data).into()}

#[test]
fn trace07d_reference_window(){
    let mode=std::env::var("TRACE07D_MODE").unwrap();
    assert!(mode=="full"||mode=="window");
    let start:u32=std::env::var("TRACE07D_START").unwrap().parse().unwrap();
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
    let (summary, initial, final_header, window, witnesses, retained, kinds)=if mode=="full" {
        let r=verify_pinned_spark_proof_v2(&prog,&spec,&proof,&pi,
            CapturePolicyV2::CaptureSteps((start..start+8).collect::<BTreeSet<_>>())).unwrap();
        let window=r.checkpoint_hashes[start as usize..=start as usize+8].to_vec();
        let retained=r.checkpoint_hashes.len();
        let kinds=r.step_kinds.len();
        (r.summary,r.initial_header,r.final_header,window,r.captured_witnesses,retained,kinds)
    } else {
        let r=verify_pinned_spark_proof_v2_window(&prog,&spec,&proof,&pi,start,start+8).unwrap();
        assert_eq!(r.window_start,start);
        let retained=r.window_checkpoints.len();
        (r.summary,r.initial_header,r.final_header,r.window_checkpoints,r.captured_witnesses,retained,0)
    };
    let reference_seconds=time.elapsed().as_secs_f64();
    assert!(summary.accepted);
    assert_eq!(hex(&summary.checkpoint_merkle_root),case["reference_trace_root"].as_str().unwrap());
    assert_eq!(summary.total_steps as u64,case["reference_total_steps"].as_u64().unwrap());
    assert_eq!(initial.state_hash(),summary.initial_state_hash);
    assert_eq!(final_header.state_hash(),summary.final_state_hash);
    assert_eq!(witnesses.len(),8);
    assert_eq!(window.len(),9);
    if mode=="full" {assert_eq!(retained,summary.total_steps+1);assert_eq!(kinds,summary.total_steps);}
    else {assert_eq!(retained,9);assert_eq!(kinds,0);}
    let by=witnesses.into_iter().map(|w|(w.prev.step_index,w)).collect::<BTreeMap<_,_>>();
    let ws=(start..start+8).map(|i|by[&i].clone()).collect::<Vec<_>>();
    for (i,w) in ws.iter().enumerate() {
        assert_eq!(w.kind,StepKind::MemAndTranscript);
        assert_eq!(w.prev.state_hash(),window[i]);
        assert_eq!(w.next.state_hash(),window[i+1]);
        assert!(verify_step_v2_native(&window[i],&window[i+1],w));
    }
    let pcs=ws.iter().map(|w|w.prev.pc).collect::<Vec<_>>();
    let path=CheckedV2MemPath::checked(&prog,prog.program_id,start,&pcs,ws[7].next.pc).unwrap();
    assert_eq!(hex(&path.descriptor_id()),case["descriptor_id"].as_str().unwrap());
    let mut bits=encode_v2_mem_path_bits(&ws).unwrap();
    let selected_checkpoint_hashes_sha256=hex(&hash(&window.concat()));
    let witness_serialized_sha256=hex(&hash(&bincode::serialize(&ws).unwrap()));
    let mut operator_window=window;
    if start==32{operator_window[8][0]^=1;bits[7*step_circuit_v2_input_bits(StepKind::MemAndTranscript)+256]^=true;}
    assert_eq!(hex(&merkle_root_from_leaves(&operator_window)),case["operator_window_root"].as_str().unwrap());
    assert_eq!(hex(&hash(&pack(&bits))),case["operator_witness_sha256"].as_str().unwrap());
    assert_eq!(bits.len(),175648);
    let measured=eval(&path,bits.clone());
    assert_eq!(measured.0,case["reference_verdict_valid"].as_bool().unwrap());
    assert_eq!(measured.1,case["execute_nonfree"].as_u64().unwrap());
    let receipt=json!({"case_id":case["case_id"],"mode":mode,"summary":summary,
        "selected_checkpoint_hashes_sha256":selected_checkpoint_hashes_sha256,
        "witness_serialized_sha256":witness_serialized_sha256,"packed_witness_sha256":hex(&hash(&pack(&bits))),
        "descriptor_id":hex(&path.descriptor_id()),"operator_window_root":hex(&merkle_root_from_leaves(&operator_window)),
        "verdict_valid":measured.0,"native_nonfree":measured.1,"retained_checkpoints":retained,
        "retained_step_kinds":kinds,"reference_seconds":reference_seconds,"seconds":time.elapsed().as_secs_f64()});
    println!("TRACE07D_REFERENCE {}",receipt);
}
