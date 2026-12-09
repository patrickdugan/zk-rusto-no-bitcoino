//! Local public-fixture comparison. Compiled only for tests.
use super::*;
use super::trace08d_set_constant_local::{variant as prior_variant, NEGATIVES as PRIOR_NEGATIVES};
use crate::{
    spark_program_v2::{compile_spark_verifier_program_v2,verify_pinned_spark_proof_v2_window,SHZ_K1_PROFILE_ID_V2,SHZ_K1_RELATION_ID_V2},
    trace_vm::{CompactSparkVkJson,hash_proof_chunk,sha256_merkle_node_native},
    trace_vm_v2::verify_step_v2_native,
};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{fs,path::PathBuf,time::Instant};
use garbled_snark_verifier::circuit::StreamingResult;

fn hex(x:&[u8])->String{x.iter().map(|b|format!("{b:02x}")).collect()}

pub(super) fn proof_read_local<C:CircuitContext>(pin:&PinnedV2RomInstruction,c:&mut C,wires:&Vec<WireId>)->WireId{
    assert_eq!(pin.opcode(),MTV2_PROOF_READ_WORD);
    let mut rd=WireReader::new(wires);
    let prev_sh=rd.digest256();let next_sh=rd.digest256();
    let prev=rd.header();let next=rd.header();let inst=rd.inst();
    let code_path:[Digest256;CODE_DEPTH_V2]=std::array::from_fn(|_|rd.digest256());
    let prev_regs=rd.regs();let next_regs=rd.regs();
    let prev_tr=rd.tr();let next_tr=rd.tr();
    let _mem_old=rd.word32_arr::<8>();
    let _mem_path:[Digest256;MEM_DEPTH_V2]=std::array::from_fn(|_|rd.digest256());
    let proof_chunk=rd.word32_arr::<8>();
    let proof_path:[Digest256;PROOF_TAPE_DEPTH_V2]=std::array::from_fn(|_|rd.digest256());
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
    checks.push(byte_eq_const(c,&inst.sub_op,MTV2_PROOF_READ_WORD));
    checks.push(bits_all_zero(c,&inst.flags));
    checks.push(bits_all_zero(c,&inst.aux));
    checks.push(g::not(c,next.halted));
    checks.push(digest256_eq(c,&next.mem_root,&prev.mem_root));
    checks.push(tr_eq(c,&next_tr,&prev_tr));
    checks.push(word32_eq(c,&next.pc,&inst.next_pc));

    // Read exactly the committed word at the previous cursor. Preserve the
    // existing in-bounds opening condition and native out-of-range behavior.
    let in_bounds=word32_lt(c,&prev.proof_cursor,&prev.proof_len);
    let mut chunk_idx=[FALSE_WIRE;32];
    chunk_idx[..29].copy_from_slice(&prev.proof_cursor[3..32]);
    let leaf=hash_tagged_slot_circuit(c,0x02,&chunk_idx,&proof_chunk);
    let root=sha256_merkle_root_from_path(c,&leaf,&chunk_idx[..PROOF_TAPE_DEPTH_V2],&proof_path);
    let root_ok=digest256_eq(c,&root,&prev.proof_tape_root);
    checks.push(g::mux(c,in_bounds,TRUE_WIRE,root_ok));
    let mut word=proof_chunk[0];
    for off in 1..8usize {
        let mut cond=TRUE_WIRE;
        for bit in 0..3{
            let v=prev.proof_cursor[bit];
            let m=if (off>>bit)&1==1{v}else{g::not(c,v)};
            cond=g::and(c,cond,m);
        }
        word=select_word32(c,cond,&word,&proof_chunk[off]);
    }
    let canonical=word32_is_canonical_koala(c,&word);
    let read_ok=g::and(c,in_bounds,canonical);
    let mut expected=prev_regs.clone();
    expected.u[0]=select_word32(c,read_ok,&[FALSE_WIRE;32],&word);
    checks.push(regs_v2_eq(c,&next_regs,&expected));
    let (plus_one,_overflow)=word32_plus_one(c,&prev.proof_cursor);
    let expected_cursor=select_word32(c,in_bounds,&prev.proof_cursor,&plus_one);
    checks.push(word32_eq(c,&next.proof_cursor,&expected_cursor));
    let expected_latch=g::and(c,prev.acc_ok,read_ok);
    checks.push(bit_eq(c,next.acc_ok,expected_latch));
    ff::and_all_safe(c,&checks)
}

fn eval(pin:&PinnedV2RomInstruction,w:&StepWitnessV2,candidate:bool)->(bool,u64){
    let bits=encode_step_witness_v2_bits(&w.prev.state_hash(),&w.next.state_hash(),w);
    let r:StreamingResult<_,_,bool>=CircuitBuilder::run_streaming(
        PlainBitsInV2(bits),ExecuteMode::with_capacity(1<<20),
        |c,v|if candidate{proof_read_local(pin,c,v)}else{step_circuit_v2_mem_pinned_local(pin,c,v)});
    (r.output_value,r.gate_count.nonfree_gate_count())
}

// These are explicitly synthetic local transitions. They are not a claim
// about the proof's full trace or its acceptance.
fn local_read_state(w:&StepWitnessV2,cursor:u32,noncanonical:bool)->StepWitnessV2{
    let mut x=w.clone();
    x.prev.proof_cursor=cursor;
    let StepPayloadV2::MemAndTranscript{prev_regs,next_regs,proof_chunk,proof_path,..}=&mut x.payload
        else{panic!("payload")};
    let in_bounds=cursor<x.prev.proof_len;
    if in_bounds{
        assert_eq!(cursor>>3,w.prev.proof_cursor>>3);
        if noncanonical{
            proof_chunk[(cursor&7) as usize]=f::P;
            let mut root=hash_proof_chunk(cursor>>3,proof_chunk);
            let mut index=cursor>>3;
            for sib in proof_path.iter(){
                root=if index&1==0{sha256_merkle_node_native(&root,sib)}
                    else{sha256_merkle_node_native(sib,&root)};
                index>>=1;
            }
            x.prev.proof_tape_root=root;
            x.next.proof_tape_root=root;
        }
    }else{assert!(!noncanonical);}
    let word=if in_bounds{proof_chunk[(cursor&7) as usize]}else{0};
    let ok=in_bounds&&word<f::P;
    *next_regs=prev_regs.clone();
    next_regs.u[0]=if ok{word}else{0};
    x.next.regs_hash=next_regs.hash();
    x.next.proof_cursor=if in_bounds{cursor+1}else{cursor};
    x.next.acc_ok=x.prev.acc_ok&&ok;
    x
}

pub(super) fn variants(w:&StepWitnessV2)->Vec<(String,StepWitnessV2,bool)>{
    let mut out=vec![("honest".into(),w.clone(),true),
        ("sticky_false".into(),prior_variant(w,"sticky_false"),true)];
    let chunk_start=(w.prev.proof_cursor>>3)<<3;
    assert!(chunk_start+7<w.prev.proof_len);
    for off in 0..8{
        out.push((format!("offset_{off}"),local_read_state(w,chunk_start+off,false),true));
    }
    let end=local_read_state(w,w.prev.proof_len,false);
    let beyond=local_read_state(w,w.prev.proof_len+1,false);
    let maximum=local_read_state(w,u32::MAX,false);
    let mut unused=end.clone();
    if let StepPayloadV2::MemAndTranscript{proof_path,proof_chunk,..}=&mut unused.payload{
        proof_path[0][0]^=1;proof_chunk[0]^=1;
    }else{panic!("payload");}
    let noncanonical=local_read_state(w,w.prev.proof_cursor,true);
    assert!(!noncanonical.next.acc_ok);
    out.extend([("at_end".into(),end.clone(),true),("beyond_end".into(),beyond,true),
        ("maximum_cursor".into(),maximum,true),("unused_opening_at_end".into(),unused,true),
        ("committed_noncanonical".into(),noncanonical.clone(),true)]);
    for name in PRIOR_NEGATIVES{
        out.push((name.into(),prior_variant(w,name),false));
    }
    for name in ["proof_chunk","proof_path","proof_root"]{
        let mut x=w.clone();
        if name=="proof_root"{
            x.prev.proof_tape_root[0]^=1;x.next.proof_tape_root=x.prev.proof_tape_root;
        }else if let StepPayloadV2::MemAndTranscript{proof_chunk,proof_path,..}=&mut x.payload{
            if name=="proof_chunk"{proof_chunk[(w.prev.proof_cursor&7) as usize]^=1;}
            else{proof_path[0][0]^=1;}
        }else{panic!("payload");}
        out.push((name.into(),x,false));
    }
    for name in ["proof_cursor","latch","u0"]{
        out.push((format!("end_{name}"),prior_variant(&end,name),false));
    }
    for name in ["latch","u0"]{
        out.push((format!("noncanonical_{name}"),prior_variant(&noncanonical,name),false));
    }
    out
}

#[test]
#[ignore = "explicit CPU public-fixture diagnostic"]
fn trace08g_proof_read_local(){
    let timer=Instant::now();
    let root=PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fix=root.join("fixtures/trace05a_gpu_cpu_parity");
    let doc:Value=serde_json::from_slice(&fs::read(root.join("receipts/trace06b_terminal_manifest.json")).unwrap()).unwrap();
    let case=doc["windows"].as_array().unwrap().iter().find(|r|r["case_id"]=="shard0_cpu-32").unwrap();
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
    let run=verify_pinned_spark_proof_v2_window(&prog,&spec,&proof,&pi,32,40).unwrap();
    assert!(run.summary.accepted);
    assert_eq!(hex(&run.summary.checkpoint_merkle_root),case["reference_trace_root"].as_str().unwrap());
    assert_eq!(run.summary.total_steps,7137082);
    let mut rows=Vec::new();
    for w in run.captured_witnesses.iter().filter(|w|w.inst.sub_op==MTV2_PROOF_READ_WORD){
        let i=w.prev.step_index as usize;
        assert_eq!(w.prev.state_hash(),run.window_checkpoints[i-32]);
        assert_eq!(w.next.state_hash(),run.window_checkpoints[i-31]);
        assert!(w.prev.proof_cursor<w.prev.proof_len);
        let pin=PinnedV2RomInstruction::checked_memory(&prog,prog.program_id,w.prev.pc).unwrap();
        let mut counts=None;
        let mut controls=Vec::new();
        for (name,x,expected) in variants(w){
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
            "gate_passed":candidate*5<=baseline*3,"controls":controls}));
    }
    assert_eq!(rows.iter().map(|r|r["step"].as_u64().unwrap()).collect::<Vec<_>>(),vec![34,39]);
    println!("TRACE08G_RECEIPT {}",json!({"schema":"whir-trace08g/proof-read-local/v1",
        "rows":rows,"advancement_gate_passed":rows.iter().all(|r|r["gate_passed"]==true),
        "reference_steps":run.summary.total_steps,"actual_ciphertext_measured":false,
        "production_relation_changed":false,"security_promoted":false,
        "synthetic_states_prove_reachability":false,"seconds":timer.elapsed().as_secs_f64()}));
}
