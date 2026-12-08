//! Local public-fixture comparison; compiled only for tests.
use super::*;
use crate::{
    spark_program_v2::{compile_spark_verifier_program_v2,verify_pinned_spark_proof_v2_window,SHZ_K1_PROFILE_ID_V2,SHZ_K1_RELATION_ID_V2},
    trace_vm::CompactSparkVkJson,
    trace_vm_v2::{verify_step_v2_native,hash_tr_v2},
};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{fs,path::PathBuf,time::Instant};
use garbled_snark_verifier::circuit::StreamingResult;

fn hex(x:&[u8])->String{x.iter().map(|b|format!("{b:02x}")).collect()}

pub(super) fn set_const_local<C:CircuitContext>(pin:&PinnedV2RomInstruction,c:&mut C,wires:&Vec<WireId>)->WireId{
    assert_eq!(pin.opcode(),MTV2_SET_CONST_U0);
    let mut rd=WireReader::new(wires);
    let prev_sh=rd.digest256();let next_sh=rd.digest256();
    let prev=rd.header();let next=rd.header();let inst=rd.inst();
    let code_path:[Digest256;CODE_DEPTH_V2]=std::array::from_fn(|_|rd.digest256());
    let prev_regs=rd.regs();let next_regs=rd.regs();
    let prev_tr=rd.tr();let next_tr=rd.tr();
    let _mem_old=rd.word32_arr::<8>();
    let _mem_path:[Digest256;MEM_DEPTH_V2]=std::array::from_fn(|_|rd.digest256());
    let _proof_chunk=rd.word32_arr::<8>();
    let _proof_path:[Digest256;PROOF_TAPE_DEPTH_V2]=std::array::from_fn(|_|rd.digest256());
    rd.assert_exhausted();
    let mut checks=Vec::new();
    check_common_v2_pinned_rom(c,&prev_sh,&next_sh,&prev,&next,&inst,&code_path,pin,&mut checks,true);
    checks.push(digest256_eq(c,&next.leaf24_hash,&prev.leaf24_hash));
    let pr=hash_regs_v2_circuit(c,&prev_regs);
    let nr=hash_regs_v2_circuit(c,&next_regs);
    let pt=hash_tr_v2_circuit(c,&prev_tr);
    let nt=hash_tr_v2_circuit(c,&next_tr);
    checks.push(digest256_eq(c,&pr,&prev.regs_hash));
    checks.push(digest256_eq(c,&nr,&next.regs_hash));
    checks.push(digest256_eq(c,&pt,&prev.tr_hash));
    checks.push(digest256_eq(c,&nt,&next.tr_hash));
    checks.push(byte_eq_const(c,&inst.sub_op,MTV2_SET_CONST_U0));
    checks.push(bits_all_zero(c,&inst.flags));
    checks.push(bits_all_zero(c,&inst.aux));
    checks.push(word32_is_canonical_koala(c,&inst.imm0));
    checks.push(g::not(c,next.halted));
    checks.push(word32_eq(c,&next.proof_cursor,&prev.proof_cursor));
    checks.push(digest256_eq(c,&next.mem_root,&prev.mem_root));
    checks.push(tr_eq(c,&next_tr,&prev_tr));
    let mut expected=prev_regs.clone();
    expected.u[0]=inst.imm0;
    checks.push(regs_v2_eq(c,&next_regs,&expected));
    checks.push(word32_eq(c,&next.pc,&inst.next_pc));
    checks.push(bit_eq(c,next.acc_ok,prev.acc_ok));
    ff::and_all_safe(c,&checks)
}

fn eval(pin:&PinnedV2RomInstruction,w:&StepWitnessV2,candidate:bool)->(bool,u64){
    let bits=encode_step_witness_v2_bits(&w.prev.state_hash(),&w.next.state_hash(),w);
    assert_eq!(bits.len(),step_circuit_v2_input_bits(StepKind::MemAndTranscript));
    let r:StreamingResult<_,_,bool>=CircuitBuilder::run_streaming(
        PlainBitsInV2(bits),ExecuteMode::with_capacity(1<<20),
        |c,v|if candidate{set_const_local(pin,c,v)}else{step_circuit_v2_mem_pinned_local(pin,c,v)});
    (r.output_value,r.gate_count.nonfree_gate_count())
}

pub(super) const NEGATIVES:[&str;14]=["u0","u1","q","r","transcript","memory_root","leaf24",
    "proof_cursor","pc","step_index","latch","halted","flags","code_path"];

pub(super) fn variant(w:&StepWitnessV2,name:&str)->StepWitnessV2{
    let mut v=w.clone();
    match name{
        "honest"=>{},
        "sticky_false"=>{v.prev.acc_ok=false;v.next.acc_ok=false;},
        "u0"|"u1"|"q"|"r"|"transcript"=>{
            let StepPayloadV2::MemAndTranscript{next_regs,next_tr,..}=&mut v.payload else{panic!("kind")};
            match name{
                "u0"=>next_regs.u[0]^=1,
                "u1"=>next_regs.u[1]^=1,
                "q"=>next_regs.q[0][0]^=1,
                "r"=>next_regs.r[0]^=1,
                "transcript"=>next_tr.sponge[0]^=1,
                _=>unreachable!(),
            }
            v.next.regs_hash=next_regs.hash();
            v.next.tr_hash=hash_tr_v2(next_tr);
        },
        "memory_root"=>v.next.mem_root[0]^=1,
        "leaf24"=>v.next.leaf24_hash[0]^=1,
        "proof_cursor"=>v.next.proof_cursor^=1,
        "pc"=>v.next.pc^=1,
        "step_index"=>v.next.step_index^=1,
        "latch"=>v.next.acc_ok=!v.next.acc_ok,
        "halted"=>v.next.halted=true,
        "flags"=>v.inst.flags^=1,
        "code_path"=>v.code_path[0][0]^=1,
        _=>panic!("unregistered variant"),
    }
    v
}

#[test]
#[ignore = "explicit CPU public-fixture research diagnostic"]
fn trace08d_set_constant_local(){
    let timer=Instant::now();
    let root=PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fix=root.join("fixtures/trace05a_gpu_cpu_parity");
    let doc:Value=serde_json::from_slice(&fs::read(root.join("receipts/trace06b_terminal_manifest.json")).unwrap()).unwrap();
    let case=doc["windows"].as_array().unwrap().iter().find(|r|r["case_id"]=="shard0_cpu-0").unwrap();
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
    let run=verify_pinned_spark_proof_v2_window(&prog,&spec,&proof,&pi,0,8).unwrap();
    assert!(run.summary.accepted);
    assert_eq!(hex(&run.summary.checkpoint_merkle_root),case["reference_trace_root"].as_str().unwrap());
    assert_eq!(run.summary.total_steps,7137082);
    let mut rows=Vec::new();
    for w in run.captured_witnesses.iter().filter(|w|w.inst.sub_op==MTV2_SET_CONST_U0){
        let i=w.prev.step_index as usize;
        assert_eq!(w.prev.state_hash(),run.window_checkpoints[i]);
        assert_eq!(w.next.state_hash(),run.window_checkpoints[i+1]);
        let pin=PinnedV2RomInstruction::checked_memory(&prog,prog.program_id,w.prev.pc).unwrap();
        let mut counts=None;
        let mut controls=Vec::new();
        for name in ["honest","sticky_false"].into_iter().chain(NEGATIVES){
            let x=variant(w,name);
            let expected=matches!(name,"honest"|"sticky_false");
            let native=verify_step_v2_native(&x.prev.state_hash(),&x.next.state_hash(),&x);
            let baseline=eval(&pin,&x,false);
            let candidate=eval(&pin,&x,true);
            assert_eq!(native,expected,"native {i} {name}");
            assert_eq!(baseline.0,native,"baseline {i} {name}");
            assert_eq!(candidate.0,native,"candidate {i} {name}");
            let pair=(baseline.1,candidate.1);
            if let Some(old)=counts{assert_eq!(old,pair,"count invariant");}else{counts=Some(pair);}
            controls.push(json!({"variant":name,"expected":expected,"native":native,"baseline":baseline.0,"candidate":candidate.0}));
        }
        let (baseline,candidate)=counts.unwrap();
        assert_eq!(baseline,2489380);
        rows.push(json!({"step":i,"pc":w.prev.pc,"opcode":pin.opcode(),
            "baseline_nonfree":baseline,"candidate_nonfree":candidate,
            "estimated_baseline_bytes":16*baseline,"estimated_candidate_bytes":16*candidate,
            "gate_passed":candidate*2<=baseline,"controls":controls}));
    }
    assert_eq!(rows.len(),4);
    assert_eq!(rows.iter().map(|r|r["step"].as_u64().unwrap()).collect::<Vec<_>>(),vec![1,3,5,7]);
    println!("TRACE08D_RECEIPT {}",json!({"schema":"whir-trace08d/set-constant-local/v1",
        "rows":rows,"advancement_gate_passed":rows.iter().all(|r|r["gate_passed"]==true),
        "reference_steps":run.summary.total_steps,"actual_ciphertext_measured":false,
        "production_relation_changed":false,"security_promoted":false,"seconds":timer.elapsed().as_secs_f64()}));
}
