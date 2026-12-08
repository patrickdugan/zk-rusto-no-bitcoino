//! Test-only diagnostic on the unchanged authenticated relation.
use std::{collections::BTreeMap,fs,path::PathBuf,time::Instant};
use garbled_snark_verifier::{WireId,circuit::{CircuitBuilder,CircuitInput,CircuitMode,EncodeInput,ExecuteMode,StreamingResult}};
use serde_json::{Value,json};
use sha2::{Digest,Sha256};
use crate::{
    bitvm3::merkle_root_from_leaves,
    spark_program_v2::{compile_spark_verifier_program_v2,verify_pinned_spark_proof_v2_window,SHZ_K1_PROFILE_ID_V2,SHZ_K1_RELATION_ID_V2},
    trace_vm::{CompactSparkVkJson,StepKind},
    trace_vm_v2::{verify_step_v2_native,MTV2_REG_ROUTE,MTV2_R_ALU,MTV2_BRANCH},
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

fn hash(data:&[u8])->[u8;32]{Sha256::digest(data).into()}
use super::{bits_eq,push_inst_v2,PATH_DIGEST_BITS,PATH_HEADER_BITS,ff,TRUE_WIRE,FALSE_WIRE,CircuitContext};

fn eval(path:&CheckedV2MemPath,bits:Vec<bool>,candidate:bool)->(bool,u64){
    let r:StreamingResult<_,_,bool>=CircuitBuilder::run_streaming(Bits(bits),ExecuteMode::with_capacity(1<<20),
        |c,w|if candidate {constant_diagnostic(path,c,w)}else{step_circuit_v2_mem_path(path,true,c,w)});
    (r.output_value,r.gate_count.nonfree_gate_count())
}

fn constant_diagnostic<C:CircuitContext>(path:&CheckedV2MemPath,c:&mut C,wires:&Vec<WireId>)->WireId{
    let stride=step_circuit_v2_input_bits(StepKind::MemAndTranscript);
    let offset=2*PATH_DIGEST_BITS+2*PATH_HEADER_BITS;
    let mut substituted=wires.clone();
    let mut checks=Vec::new();
    for (i,pin) in path.pins.iter().enumerate(){
        if matches!(pin.opcode(),MTV2_REG_ROUTE|MTV2_R_ALU|MTV2_BRANCH){continue;}
        let mut bits=Vec::new();
        push_inst_v2(&mut bits,&pin.inst);
        assert_eq!(bits.len(),160);
        let constants:Vec<WireId>=bits.into_iter().map(|v|if v{TRUE_WIRE}else{FALSE_WIRE}).collect();
        let k=i*stride+offset;
        checks.push(bits_eq(c,&wires[k..k+160],&constants));
        substituted[k..k+160].copy_from_slice(&constants);
    }
    checks.push(step_circuit_v2_mem_path(path,true,c,&substituted));
    ff::and_all_safe(c,&checks)
}

#[test]
#[ignore = "explicit public-fixture diagnostic; set TRACE08C_START"]
fn trace08c_rom_constant_diagnostic(){
    let start:u32=std::env::var("TRACE08C_START").unwrap().parse().unwrap();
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
    let generic:Vec<usize>=path.pins.iter().enumerate().filter_map(|(i,pin)|
        (!matches!(pin.opcode(),MTV2_REG_ROUTE|MTV2_R_ALU|MTV2_BRANCH)).then_some(i)).collect();
    assert!(!generic.is_empty());
    let offset=generic[0]*stride+2*PATH_DIGEST_BITS+2*PATH_HEADER_BITS;
    let mut operator=honest.clone();
    let mut operator_window=window;
    if start==32{operator_window[8][0]^=1;operator[7*stride+256]^=true;}
    assert_eq!(hex(&merkle_root_from_leaves(&operator_window)),case["operator_window_root"].as_str().unwrap());
    assert_eq!(hex(&hash(&pack(&operator))),case["operator_witness_sha256"].as_str().unwrap());
    let mutations=[("instruction_kind",offset),("instruction_opcode",offset+8),
        ("instruction_flags",offset+16),("instruction_aux",offset+24),
        ("instruction_imm0",offset+32),("instruction_imm1",offset+64),
        ("instruction_next_pc",offset+96),("instruction_branch_pc",offset+128),
        ("code_path",offset+160),("interior_boundary",stride),
        ("terminal_endpoint",7*stride+256)];
    let mut arms=Vec::new();
    for candidate in [false,true]{
        let h=eval(&path,honest.clone(),candidate);
        let op=eval(&path,operator.clone(),candidate);
        assert!(h.0);
        assert_eq!(op.0,case["reference_verdict_valid"].as_bool().unwrap());
        assert_eq!(h.1,op.1);
        if !candidate{assert_eq!(h.1,case["execute_nonfree"].as_u64().unwrap());}
        let mut negative_rows=Vec::new();
        for (name,bit) in mutations{
            let mut changed=honest.clone();
            changed[bit]^=true;
            let r=eval(&path,changed,candidate);
            assert!(!r.0,"mutation {name}");
            assert_eq!(r.1,h.1,"gate count {name}");
            negative_rows.push(json!({"mutation":name,"rejected":true,"gate_invariance":true}));
        }
        arms.push(json!({"candidate":candidate,"nonfree":h.1,"estimated_bytes":16*h.1,
            "honest_verdict":h.0,"registered_verdict":op.0,"negative_controls":negative_rows}));
    }
    let base=arms[0]["nonfree"].as_u64().unwrap();
    let candidate=arms[1]["nonfree"].as_u64().unwrap();
    let saved=base as i64-candidate as i64;
    println!("TRACE08C_RECEIPT {}",json!({"schema":"whir-trace08c/rom-constant-diagnostic/v1",
        "case_id":case["case_id"],"reference_steps":r.summary.total_steps,"generic_steps":generic,
        "arms":arms,"saved_nonfree":saved,"saving_fraction":saved as f64/base as f64,
        "case_gate_passed":candidate*10<=base*9,"actual_ciphertext_measured":false,
        "production_relation_changed":false,"security_promoted":false,
        "descriptor_id":hex(&path.descriptor_id()),"seconds":time.elapsed().as_secs_f64()}));
}
