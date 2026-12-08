//! Fixed-program, fixed-PC local circuit experiment. The descriptor is chosen
//! by the verifier from the pinned ROM, never from claimant-provided metadata.
//! Counts and parity are local-circuit evidence, not a funded dispute protocol.
use std::{collections::{BTreeMap,BTreeSet},fs,path::PathBuf,time::Instant};
use garbled_snark_verifier::{WireId,circuit::{CircuitBuilder,CircuitInput,CircuitMode,EncodeInput,ExecuteMode}};
use serde_json::{Value,json};
use sha2::{Digest,Sha256};
use whir_bitvm::{
    spark_program_v2::{SHZ_K1_PROFILE_ID_V2,SHZ_K1_RELATION_ID_V2,compile_spark_verifier_program_v2,verify_pinned_spark_proof_v2},
    trace_step_circuits_v2::{PinnedV2RomInstruction,encode_step_witness_v2_bits,step_circuit_v2_mem_specialized,step_circuit_v2_mem_pinned_rom},
    trace_vm::{CompactSparkVkJson,StepKind},
    trace_vm_v2::{CapturePolicyV2,StepWitnessV2,StepPayloadV2,MTV2_REG_ROUTE,MTV2_R_ALU,MTV2_BRANCH,
        instruction_op_signature_v2,verify_step_v2_native},
};
const OPS:[u8;3]=[MTV2_REG_ROUTE,MTV2_R_ALU,MTV2_BRANCH];
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
struct Bits(Vec<bool>);
impl CircuitInput for Bits{
    type WireRepr=Vec<WireId>;
    fn allocate(&self,mut issue:impl FnMut()->WireId)->Vec<WireId>{(0..self.0.len()).map(|_|issue()).collect()}
    fn collect_wire_ids(r:&Vec<WireId>)->Vec<WireId>{r.clone()}
}
impl EncodeInput<ExecuteMode> for Bits{
    fn encode(&self,w:&Vec<WireId>,mode:&mut ExecuteMode){
        for (id,&b) in w.iter().zip(&self.0){mode.feed_wire(*id,b);}
    }
}
fn evaluate(w:&StepWitnessV2,op:u8,pin:Option<&PinnedV2RomInstruction>,prev:[u8;32],next:[u8;32])->(bool,u64,u64){
    let bits=encode_step_witness_v2_bits(&prev,&next,w);
    let pin=pin.cloned();
    let r=CircuitBuilder::run_streaming(Bits(bits),ExecuteMode::with_capacity(1<<20),
        move |ctx,wires| match pin.as_ref(){
            Some(p)=>step_circuit_v2_mem_pinned_rom(p,ctx,wires),
            None=>step_circuit_v2_mem_specialized(op,ctx,wires),
        });
    (r.output_value,r.gate_count.nonfree_gate_count(),r.gate_count.total_gate_count())
}
fn check(w:&StepWitnessV2,pin:&PinnedV2RomInstruction,expected:bool){
    let prev=w.prev.state_hash();let next=w.next.state_hash();
    assert_eq!(verify_step_v2_native(&prev,&next,w),expected,"native");
    assert_eq!(evaluate(w,pin.opcode(),None,prev,next).0,expected,"family");
    assert_eq!(evaluate(w,pin.opcode(),Some(pin),prev,next).0,expected,"pinned ROM");
}

#[test]
fn trace05c_pinned_rom(){
    let start=Instant::now();
    let root=PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixtures=root.join("fixtures/trace05a_gpu_cpu_parity");
    let prior:Value=serde_json::from_slice(&fs::read(root.join("receipts/trace05c_real_locality.json")).unwrap()).unwrap();
    let b_receipt:Value=serde_json::from_slice(&fs::read(root.join("receipts/trace05cb_opcode_specialization.json")).unwrap()).unwrap();
    let vk:CompactSparkVkJson=serde_json::from_slice(&fs::read(fixtures.join("spark_vk_compact.json")).unwrap()).unwrap();
    let vk_sha=vk.vk_sha256_bytes().unwrap();
    assert_eq!(hex(&vk_sha),"2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271");
    let spec=vk.to_verifier_spec(false);
    let prog=compile_spark_verifier_program_v2(&spec,vk_sha,SHZ_K1_RELATION_ID_V2,SHZ_K1_PROFILE_ID_V2);
    assert_eq!(hex(&prog.program_id),"f1a9174352fcebe64bd0cced6a47f05d075e2c8946b7f435609fc703863985d6");
    assert_eq!(hex(&prog.descriptor.code_root),"2ac9369ae9defeffdb95e43a0bed9847ffd44bf4bf1740d6ebde557567c7386d");
    let pinned_id=prog.program_id;
    let mut wrong_id=pinned_id;wrong_id[0]^=1;
    assert!(PinnedV2RomInstruction::checked(&prog,wrong_id,0).is_err());
    assert!(PinnedV2RomInstruction::checked(&prog,pinned_id,prog.descriptor.code_len).is_err());
    // Factory authentication covers every eligible static ROM location.
    let mut static_counts=BTreeMap::<u8,u64>::new();
    let mut descriptor_ids=BTreeSet::new();
    let mut first_pc=None;
    for pc in 0..prog.rom.code_len{
        let inst=prog.rom.fetch(pc);
        if inst.kind!=StepKind::MemAndTranscript as u8||!OPS.contains(&inst.sub_op){continue;}
        let pin=PinnedV2RomInstruction::checked(&prog,pinned_id,pc as u32).unwrap();
        assert!(descriptor_ids.insert(pin.descriptor_id()));
        *static_counts.entry(inst.sub_op).or_default()+=1;
        first_pc.get_or_insert(pc);
    }
    let mut bad_prog=prog.clone();let pc=first_pc.unwrap();
    bad_prog.rom.instructions[pc].imm0^=1;
    assert!(PinnedV2RomInstruction::checked(&bad_prog,pinned_id,pc as u32).is_err());
    let mut bad_prog=prog.clone();bad_prog.descriptor.vk_sha256[0]^=1;
    assert!(PinnedV2RomInstruction::checked(&bad_prog,pinned_id,pc as u32).is_err());
    let mut positives=0u64;let mut negatives=4u64;
    let mut families_seen=BTreeSet::new();let mut signatures=BTreeSet::new();
    let mut pcs=BTreeSet::new();let mut sample_counts=BTreeMap::<u8,BTreeSet<(u64,u64)>>::new();
    let mut sampled_rows=Vec::new();
    for rec in prior["fixture_runs"].as_array().unwrap(){
        let label=rec["label"].as_str().unwrap();let shard=label.split('_').next().unwrap();
        let proof=fs::read(fixtures.join(format!("{label}_proof.bin"))).unwrap();
        let pi=fs::read(fixtures.join(format!("{shard}_public_inputs.bin"))).unwrap();
        assert_eq!(hex(&Sha256::digest(&proof)),rec["proof_sha256"].as_str().unwrap());
        assert_eq!(hex(&Sha256::digest(&pi)),rec["public_inputs_sha256"].as_str().unwrap());
        let run=verify_pinned_spark_proof_v2(&prog,&spec,&proof,&pi,CapturePolicyV2::FirstOfEachOpcodeSignature).unwrap();
        assert!(run.summary.accepted);
        assert_eq!(run.summary.native_self_check_failures,0);
        assert_eq!(run.summary.total_steps as u64,rec["steps"].as_u64().unwrap());
        assert_eq!(hex(&run.summary.checkpoint_merkle_root),rec["checkpoint_merkle_root"].as_str().unwrap());
        let mut fixture_pins=Vec::new();
        for w in &run.captured_witnesses{
            if w.kind!=StepKind::MemAndTranscript||!OPS.contains(&w.inst.sub_op){continue;}
            let op=w.inst.sub_op;let pc=w.prev.pc;
            let pin=PinnedV2RomInstruction::checked(&prog,pinned_id,pc).unwrap();
            let prev=w.prev.state_hash();let next=w.next.state_hash();
            assert!(verify_step_v2_native(&prev,&next,w));
            let old=evaluate(w,op,None,prev,next);let new=evaluate(w,op,Some(&pin),prev,next);
            assert!(old.0&&new.0);assert!(new.1<old.1);
            let baseline=b_receipt["families"].as_array().unwrap().iter().find(|x|x["opcode"].as_u64()==Some(u64::from(op))).unwrap();
            assert_eq!(old.1,baseline["specialized_nonfree"].as_u64().unwrap());
            sample_counts.entry(op).or_default().insert((new.1,new.2));
            let sig=instruction_op_signature_v2(&w.inst);signatures.insert(sig);pcs.insert(pc);
            fixture_pins.push((w,pin.clone()));
            sampled_rows.push(json!({"fixture":label,"pc":pc,"opcode":op,"signature":sig,
                "descriptor_id":hex(&pin.descriptor_id()),"family_nonfree":old.1,
                "pinned_nonfree":new.1,"pinned_total":new.2}));
            positives+=1;
            // Every sampled PC must reject an incorrect recomputed successor.
            let mut bad=w.clone();bad.next.pc^=1;check(&bad,&pin,false);negatives+=1;
            if families_seen.insert(op){
                let mut bad=w.clone();bad.code_path[0][0]^=1;check(&bad,&pin,false);negatives+=1;
                let mut bad=w.clone();bad.inst.imm0^=1;check(&bad,&pin,false);negatives+=1;
                let mut bad=w.clone();bad.next.mem_root[0]^=1;check(&bad,&pin,false);negatives+=1;
                let mut bad=w.clone();bad.next.proof_cursor^=1;check(&bad,&pin,false);negatives+=1;
                let mut bad=w.clone();bad.next.halted=true;check(&bad,&pin,false);negatives+=1;
                let mut bad=w.clone();bad.next.step_index+=1;check(&bad,&pin,false);negatives+=1;
                let mut bad=w.clone();
                if let StepPayloadV2::MemAndTranscript{next_regs,..}=&mut bad.payload{
                    next_regs.r[0]^=1;bad.next.regs_hash=next_regs.hash();
                }else{panic!("bad payload")}
                check(&bad,&pin,false);negatives+=1;
                let mut sticky=w.clone();sticky.prev.acc_ok=false;sticky.next.acc_ok=false;
                check(&sticky,&pin,true);positives+=1;
                sticky.next.acc_ok=true;check(&sticky,&pin,false);negatives+=1;
                // Same locally consistent transition with a different program
                // ID: generic local relation accepts; fixed-program pin rejects.
                let mut bad=w.clone();bad.prev.program_id[0]^=1;bad.next.program_id[0]^=1;
                let p=bad.prev.state_hash();let n=bad.next.state_hash();
                assert!(verify_step_v2_native(&p,&n,&bad));
                assert!(evaluate(&bad,op,None,p,n).0);
                assert!(!evaluate(&bad,op,Some(&pin),p,n).0);negatives+=1;
                let mut wrong=next;wrong[0]^=1;
                assert!(!evaluate(w,op,Some(&pin),prev,wrong).0);negatives+=1;
            }
        }
        // Honest witness under a different valid pinned PC is rejected, even
        // if the opcode family agrees. No witness-selected descriptor.
        for op in OPS{
            let same:Vec<_>=fixture_pins.iter().filter(|(w,_)|w.inst.sub_op==op).collect();
            assert!(same.len()>=2);
            let (w,p)=same[0];let (other,_)=same[1];
            assert_ne!(w.prev.pc,other.prev.pc);
            assert!(!evaluate(other,op,Some(p),other.prev.state_hash(),other.next.state_hash()).0);
            negatives+=1;
        }
    }
    assert_eq!(families_seen.len(),3);
    assert_eq!(signatures.len(),32);
    let mut family=Vec::new();let mut new_weighted=Vec::new();
    let mut worst_by_op=BTreeMap::<u8,u64>::new();
    for op in OPS{
        let counts=&sample_counts[&op];
        let min=counts.iter().map(|p|p.0).min().unwrap();let max=counts.iter().map(|p|p.0).max().unwrap();
        worst_by_op.insert(op,max);
        family.push(json!({"opcode":op,"static_rom_pcs":static_counts[&op],"sampled_min_nonfree":min,
            "sampled_max_nonfree":max,"distinct_gate_count_pairs":counts.len()}));
    }
    let mut baseline_all=0u64;let mut projected_all=0u64;
    for rec in prior["fixture_runs"].as_array().unwrap(){
        let prev=b_receipt["weighted_fixtures"].as_array().unwrap().iter().find(|x|x["label"]==rec["label"]).unwrap();
        let baseline=prev["baseline_nonfree"].as_u64().unwrap();
        let mut reduction=0;
        for row in rec["opcode_histogram"].as_array().unwrap(){
            if row["kind"].as_u64()!=Some(5){continue;}
            let op=row["sub_op"].as_u64().unwrap() as u8;
            if let Some(&cost)=worst_by_op.get(&op){
                reduction+=row["count"].as_u64().unwrap()*(b_receipt["matched_generic_mem_execute_nonfree"].as_u64().unwrap()-cost);
            }
        }
        let projected=baseline-reduction;
        baseline_all+=baseline;projected_all+=projected;
        new_weighted.push(json!({"label":rec["label"],"matched_baseline_nonfree":baseline,
            "sampled_max_pinned_projection_nonfree":projected,"ratio":baseline as f64/projected as f64}));
    }
    let receipt=json!({"schema":"whir-trace05c/pinned-rom-local/v1","families":family,
        "samples":sampled_rows,"distinct_real_pcs":pcs.len(),"distinct_real_signatures":signatures.len(),
        "static_descriptors_checked":descriptor_ids.len(),"positive_checks":positives,"negative_checks":negatives,
        "weighted_fixtures":new_weighted,"matched_aggregate_baseline_nonfree":baseline_all,
        "sampled_max_aggregate_projection_nonfree":projected_all,
        "sampled_max_aggregate_ratio":baseline_all as f64/projected_all as f64,
        "scope":"exact ExecuteMode sampled gate counts, fixed-program/PC witness parity; projection uses sample maxima, not an exhaustive all-PC gate bound; no funded circuit-selection enforcement",
        "formal_implementation_refinement":false,"macro_circuit_parity":false,"production_ready":false,
        "wall_seconds":start.elapsed().as_secs_f64()});
    println!("TRACE05CC_ROM_RESULT {}",serde_json::to_string(&receipt).unwrap());
    if let Some(out)=std::env::var_os("TRACE05CC_ROM_OUT"){
        fs::write(out,serde_json::to_string_pretty(&receipt).unwrap()+"\n").unwrap();
    }
}
