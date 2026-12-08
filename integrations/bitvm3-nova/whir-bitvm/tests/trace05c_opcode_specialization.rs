//! Fixed-family local circuit experiment. All three candidates enforce the
//! authenticated instruction family; generic dispatch and input ABI are retained.
use std::{collections::{BTreeMap, BTreeSet}, fs, path::PathBuf, time::Instant};
use garbled_snark_verifier::{WireId, circuit::{CircuitBuilder, CircuitInput, CircuitMode, EncodeInput, ExecuteMode}};
use serde_json::{Value, json};
use sha2::{Digest,Sha256};
use whir_bitvm::{
    spark_program_v2::{SHZ_K1_PROFILE_ID_V2,SHZ_K1_RELATION_ID_V2,compile_spark_verifier_program_v2,verify_pinned_spark_proof_v2},
    trace_step_circuits_v2::{encode_step_witness_v2_bits,run_step_circuit_v2_by_kind,step_circuit_v2_mem_specialized},
    trace_vm::{CompactSparkVkJson,StepKind,sha256_merkle_node_native},
    trace_vm_v2::{CapturePolicyV2,StepWitnessV2,StepPayloadV2,MTV2_REG_ROUTE,MTV2_R_ALU,MTV2_BRANCH,
        instruction_op_signature_v2,hash_code_inst_v2,verify_step_v2_native},
};

const OPS:[u8;3]=[MTV2_REG_ROUTE,MTV2_R_ALU,MTV2_BRANCH];
const HISTORICAL_MEM_GARBLE_NONFREE:u64=3_244_810;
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
fn evaluate(w:&StepWitnessV2, family:Option<u8>, prev:[u8;32],next:[u8;32])->(bool,u64,u64){
    let bits=encode_step_witness_v2_bits(&prev,&next,w);
    let kind=w.kind;
    let res=CircuitBuilder::run_streaming(Bits(bits),ExecuteMode::with_capacity(1<<20),
        move |ctx,wires|match family {
            Some(op)=>step_circuit_v2_mem_specialized(op,ctx,wires),
            None=>run_step_circuit_v2_by_kind(kind,ctx,wires),
        });
    (res.output_value,res.gate_count.nonfree_gate_count(),res.gate_count.total_gate_count())
}
fn check(w:&StepWitnessV2,op:u8,expect:bool,counts:&mut BTreeMap<u8,(u64,u64,u64,u64)>){
    let p=w.prev.state_hash(); let n=w.next.state_hash();
    assert_eq!(verify_step_v2_native(&p,&n,w),expect,"native");
    let g=evaluate(w,None,p,n);let s=evaluate(w,Some(op),p,n);
    assert_eq!(g.0,expect,"generic opcode {op}");
    assert_eq!(s.0,expect,"specialization opcode {op}");
    assert!(s.1<g.1);
    let v=(g.1,g.2,s.1,s.2);
    if let Some(prior)=counts.insert(op,v){assert_eq!(prior,v,"gate shape must not depend on witness");}
}
/// Synthetic local-relation check: authenticate a modified instruction at the
/// same index using its existing sibling path. This is deliberately outside the
/// pinned full-program statement, and tests opcode checks beyond a bad Merkle path.
fn rebind_code(w:&mut StepWitnessV2){
    let mut node=hash_code_inst_v2(w.prev.pc,&w.inst);
    let mut idx=w.prev.pc;
    for sib in &w.code_path{
        node=if idx&1==0{sha256_merkle_node_native(&node,sib)}else{sha256_merkle_node_native(sib,&node)};
        idx>>=1;
    }
    w.prev.code_root=node;w.next.code_root=node;
}
#[test]
fn trace05c_opcode_specialization(){
    let started=Instant::now();
    let root=PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixtures=root.join("fixtures/trace05a_gpu_cpu_parity");
    let vk:CompactSparkVkJson=serde_json::from_slice(&fs::read(fixtures.join("spark_vk_compact.json")).unwrap()).unwrap();
    let vk_sha=vk.vk_sha256_bytes().unwrap();
    assert_eq!(hex(&vk_sha),"2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271");
    let spec=vk.to_verifier_spec(false);
    let prog=compile_spark_verifier_program_v2(&spec,vk_sha,SHZ_K1_RELATION_ID_V2,SHZ_K1_PROFILE_ID_V2);
    let prior:Value=serde_json::from_slice(&fs::read(root.join("receipts/trace05c_real_locality.json")).unwrap()).unwrap();
    assert_eq!(hex(&prog.program_id),prior["program_id"].as_str().unwrap());
    assert_eq!(hex(&prog.descriptor.code_root),prior["code_root"].as_str().unwrap());
    let mut counts=BTreeMap::new();let mut signatures=BTreeSet::new();
    let mut positives=0u64;let mut negatives=0u64;let mut fixture_reports=Vec::new();
    let mut families_tested=BTreeSet::new();
    for rec in prior["fixture_runs"].as_array().unwrap(){
        let label=rec["label"].as_str().unwrap();
        let shard=label.split('_').next().unwrap();
        let proof=fs::read(fixtures.join(format!("{label}_proof.bin"))).unwrap();
        let pi=fs::read(fixtures.join(format!("{shard}_public_inputs.bin"))).unwrap();
        assert_eq!(hex(&Sha256::digest(&proof)),rec["proof_sha256"].as_str().unwrap());
        assert_eq!(hex(&Sha256::digest(&pi)),rec["public_inputs_sha256"].as_str().unwrap());
        let run=verify_pinned_spark_proof_v2(&prog,&spec,&proof,&pi,CapturePolicyV2::FirstOfEachOpcodeSignature).unwrap();
        assert!(run.summary.accepted);
        assert_eq!(run.summary.native_self_check_failures,0);
        assert_eq!(run.summary.total_steps as u64,rec["steps"].as_u64().unwrap());
        assert_eq!(hex(&run.summary.checkpoint_merkle_root),rec["checkpoint_merkle_root"].as_str().unwrap());
        let mut checked=0;
        for w in &run.captured_witnesses{
            if w.kind!=StepKind::MemAndTranscript||!OPS.contains(&w.inst.sub_op){continue;}
            let op=w.inst.sub_op;
            signatures.insert(instruction_op_signature_v2(&w.inst));
            check(w,op,true,&mut counts);positives+=1;checked+=1;
            // Rehash the claimed next header so rejection must follow from the
            // relation, rather than merely a mismatch of its supplied hash.
            let mut bad=w.clone();bad.next.pc^=1;check(&bad,op,false,&mut counts);negatives+=1;
            let mut bad=w.clone();bad.next.mem_root[0]^=1;check(&bad,op,false,&mut counts);negatives+=1;
            // Cover the strongest shared and opcode-specific attacks once per family.
            if families_tested.insert(op){
                for other in OPS.into_iter().filter(|x|*x!=op){
                    assert!(!evaluate(w,Some(other),w.prev.state_hash(),w.next.state_hash()).0);
                    negatives+=1;
                }
                let mut bad=w.clone();bad.next.proof_cursor^=1;check(&bad,op,false,&mut counts);negatives+=1;
                let mut bad=w.clone();bad.next.halted=true;check(&bad,op,false,&mut counts);negatives+=1;
                let mut bad=w.clone();bad.next.step_index+=1;check(&bad,op,false,&mut counts);negatives+=1;
                let mut bad=w.clone();bad.code_path[0][0]^=1;check(&bad,op,false,&mut counts);negatives+=1;
                let mut bad=w.clone();
                if let StepPayloadV2::MemAndTranscript{next_regs,..}=&mut bad.payload{
                    next_regs.r[0]^=1;bad.next.regs_hash=next_regs.hash();
                }else{panic!("wrong payload")}
                check(&bad,op,false,&mut counts);negatives+=1;
                let mut bad=w.clone();bad.inst.flags|=0x40;rebind_code(&mut bad);
                check(&bad,op,false,&mut counts);negatives+=1;
                let mut sticky=w.clone();sticky.prev.acc_ok=false;sticky.next.acc_ok=false;
                check(&sticky,op,true,&mut counts);positives+=1;
                sticky.next.acc_ok=true;check(&sticky,op,false,&mut counts);negatives+=1;
                let mut wrong=w.next.state_hash();wrong[0]^=1;
                assert!(!evaluate(w,Some(op),w.prev.state_hash(),wrong).0);negatives+=1;
            }
        }
        fixture_reports.push(json!({"label":label,"family_signatures_checked":checked,"checkpoint_root_match":true}));
    }
    assert_eq!(families_tested.len(),3);
    let measured_generic=counts[&MTV2_REG_ROUTE].0;
    assert!(counts.values().all(|v|v.0==measured_generic),"generic circuit shape must match across families");
    let mut weighted=Vec::new();let mut all_base=0u64;let mut all_candidate=0u64;let mut totals=BTreeMap::<u8,u64>::new();
    for rec in prior["fixture_runs"].as_array().unwrap(){
        let prior_baseline=rec["baseline_generic_nonfree_gates"].as_u64().unwrap();
        let mem_count=rec["step_counts"][5].as_u64().unwrap();
        // Other classes retain their historical measured counts. Replace the
        // historical garble count for generic memory with the matched ExecuteMode
        // count so the new fixed-family comparison uses a consistent baseline.
        let baseline=prior_baseline-mem_count*HISTORICAL_MEM_GARBLE_NONFREE+mem_count*measured_generic;
        let mut reduction=0u64;
        for op in rec["opcode_histogram"].as_array().unwrap(){
            if op["kind"].as_u64()!=Some(5){continue;}
            let sub=op["sub_op"].as_u64().unwrap() as u8;
            let n=op["count"].as_u64().unwrap();
            if let Some(&(generic,_,special,_))=counts.get(&sub){
                reduction+=n*(generic-special);*totals.entry(sub).or_default()+=n;
            }
        }
        let candidate=baseline-reduction;all_base+=baseline;all_candidate+=candidate;
        weighted.push(json!({"label":rec["label"],"baseline_nonfree":baseline,"specialized_nonfree":candidate,
            "one_instance_ciphertext_bytes":16*candidate,"ratio":baseline as f64/candidate as f64}));
    }
    let family:Vec<_>=counts.iter().map(|(op,(gn,gt,sn,st))|json!({"opcode":op,"generic_nonfree":gn,"generic_total":gt,
        "specialized_nonfree":sn,"specialized_total":st,"dynamic_count":totals[op],
        "ratio":*gn as f64/ *sn as f64,"specialized_ciphertext_bytes":16*sn})).collect();
    let result=json!({"schema":"whir-trace05c/opcode-specialization/v1","families":family,
        "fixture_reports":fixture_reports,"distinct_family_signatures":signatures.len(),"positive_checks":positives,
        "negative_checks":negatives,"historical_generic_mem_garble_nonfree":HISTORICAL_MEM_GARBLE_NONFREE,
        "matched_generic_mem_execute_nonfree":measured_generic,"weighted_fixtures":weighted,"aggregate_baseline_nonfree":all_base,
        "aggregate_specialized_nonfree":all_candidate,"aggregate_ratio":all_base as f64/all_candidate as f64,
        "wall_seconds":started.elapsed().as_secs_f64(),"scope":"ExecuteMode exact gate measurements plus histogram-weighted one-instance projection; no fresh garbling or funded dispute",
        "macro_circuit_parity":false,"formal_implementation_refinement":false,"production_ready":false});
    println!("TRACE05CB_OPCODE_RESULT {}",serde_json::to_string(&result).unwrap());
    if let Some(out)=std::env::var_os("TRACE05CB_OPCODE_OUT"){
        fs::write(out,serde_json::to_string_pretty(&result).unwrap()+"\n").unwrap();
    }
}
