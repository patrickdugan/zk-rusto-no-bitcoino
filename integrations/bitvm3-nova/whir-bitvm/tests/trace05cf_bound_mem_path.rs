//! Checked host statement and endpoint-bound circuit on an actual V2 interval.
//! The caller supplies trusted context; this test deliberately does not claim
//! consensus, DA, signature, or funded selection enforcement.
use std::{collections::BTreeSet,fs,path::PathBuf};
use garbled_snark_verifier::{WireId,circuit::{CircuitBuilder,CircuitInput,CircuitMode,EncodeInput,ExecuteMode,StreamingResult}};
use serde_json::{Value,json};
use sha2::{Digest,Sha256};
use whir_bitvm::{
    bitvm3::{merkle_prove_from_leaves,merkle_root_from_leaves},
    dispute_v2::OutPointV2,
    spark_program_v2::{compile_spark_verifier_program_v2,verify_pinned_spark_proof_v2,SHZ_K1_PROFILE_ID_V2,SHZ_K1_RELATION_ID_V2},
    trace_vm::{CompactSparkVkJson,StepKind},
    trace_vm_v2::{CapturePolicyV2,StepPayloadV2,verify_step_v2_native},
    trace_step_circuits_v2::{CheckedV2MemPath,BoundV2MemPath,ExpectedV2MemPathContext,
        encode_v2_mem_path_bits,step_circuit_v2_mem_path,step_circuit_v2_bound_mem_path},
};
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
fn h(n:u8)->[u8;32]{Sha256::digest([n]).into()}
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
fn eval(s:&BoundV2MemPath,bits:Vec<bool>)->(bool,u64){
    let r=CircuitBuilder::run_streaming(Bits(bits),ExecuteMode::with_capacity(1<<20),
        move |c,w|step_circuit_v2_bound_mem_path(s,c,w));
    (r.output_value,r.gate_count.nonfree_gate_count())
}
#[test]
fn trace05cf_bound_mem_path(){
    let root=PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fix=root.join("fixtures/trace05a_gpu_cpu_parity");
    let prior:Value=serde_json::from_slice(&fs::read(root.join("receipts/trace05c_real_locality.json")).unwrap()).unwrap();
    let rec=&prior["fixture_runs"].as_array().unwrap()[0];
    assert_eq!(rec["label"],"shard0_cpu");
    let vk:CompactSparkVkJson=serde_json::from_slice(&fs::read(fix.join("spark_vk_compact.json")).unwrap()).unwrap();
    let vk_id=vk.vk_sha256_bytes().unwrap();
    assert_eq!(hex(&vk_id),"2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271");
    let spec=vk.to_verifier_spec(false);
    let program=compile_spark_verifier_program_v2(&spec,vk_id,SHZ_K1_RELATION_ID_V2,SHZ_K1_PROFILE_ID_V2);
    assert_eq!(hex(&program.program_id),prior["program_id"].as_str().unwrap());
    assert_eq!(hex(&program.descriptor.code_root),prior["code_root"].as_str().unwrap());
    let raw=fs::read(fix.join("shard0_cpu_proof.bin")).unwrap();
    let pi=fs::read(fix.join("shard0_public_inputs.bin")).unwrap();
    assert_eq!(hex(&Sha256::digest(&raw)),rec["proof_sha256"].as_str().unwrap());
    assert_eq!(hex(&Sha256::digest(&pi)),rec["public_inputs_sha256"].as_str().unwrap());
    // Same real loop-reentry window already tested by the E tranche.
    let start=32u32;let end=40u32;
    let capture=(start..end).collect::<BTreeSet<_>>();
    let run=verify_pinned_spark_proof_v2(&program,&spec,&raw,&pi,CapturePolicyV2::CaptureSteps(capture)).unwrap();
    assert!(run.summary.accepted);
    assert_eq!(hex(&run.summary.checkpoint_merkle_root),rec["checkpoint_merkle_root"].as_str().unwrap());
    assert_eq!(run.summary.total_steps as u64,rec["steps"].as_u64().unwrap());
    let ws=&run.captured_witnesses;
    assert_eq!(ws.len(),8);
    assert!(ws.iter().all(|w|w.kind==StepKind::MemAndTranscript&&verify_step_v2_native(&w.prev.state_hash(),&w.next.state_hash(),w)));
    let pcs=ws.iter().map(|w|w.prev.pc).collect::<Vec<_>>();
    let path=CheckedV2MemPath::checked(&program,program.program_id,start,&pcs,ws[7].next.pc).unwrap();
    let ctx=ExpectedV2MemPathContext{
        session_id:h(1),funding_outpoint:OutPointV2{txid:h(2),vout:0},
        program_id:program.program_id,code_root:program.descriptor.code_root,
        checkpoint_root:run.summary.checkpoint_merkle_root,total_microsteps:run.summary.total_steps as u32,
        start_step:start,end_step:end,descriptor_id:path.descriptor_id(),shared_authentication:true,
    };
    let mut checkpoints=run.checkpoint_hashes;
    assert_eq!(checkpoints.len(),ctx.total_microsteps as usize+1);
    let p=checkpoints[start as usize];let n=checkpoints[end as usize];
    let pp=merkle_prove_from_leaves(&checkpoints,start as usize);
    let np=merkle_prove_from_leaves(&checkpoints,end as usize);
    let s=BoundV2MemPath::checked(&path,&ctx,p,n,&pp,&np).unwrap();
    let sid=s.statement_id();
    let mut negative=0u64;
    let mut host_reject=|bad:&ExpectedV2MemPathContext,a,b,ap:&[[u8;32]],bp:&[[u8;32]]|{
        assert!(BoundV2MemPath::checked(&path,bad,a,b,ap,bp).is_err());negative+=1;
    };
    let mut bad=ctx.clone();bad.program_id[0]^=1;host_reject(&bad,p,n,&pp,&np);
    let mut bad=ctx.clone();bad.code_root[0]^=1;host_reject(&bad,p,n,&pp,&np);
    let mut bad=ctx.clone();bad.descriptor_id[0]^=1;host_reject(&bad,p,n,&pp,&np);
    let mut bad=ctx.clone();bad.start_step+=1;host_reject(&bad,p,n,&pp,&np);
    let mut bad=ctx.clone();bad.end_step-=1;host_reject(&bad,p,n,&pp,&np);
    let mut bad=ctx.clone();bad.total_microsteps=end-1;host_reject(&bad,p,n,&pp,&np);
    let mut bad=ctx.clone();bad.checkpoint_root[0]^=1;host_reject(&bad,p,n,&pp,&np);
    host_reject(&ctx,n,p,&np,&pp);
    host_reject(&ctx,p,n,&np,&pp);
    host_reject(&ctx,p,n,&pp[..pp.len()-1],&np);
    let mut extra=np.clone();extra.push(h(3));host_reject(&ctx,p,n,&pp,&extra);
    let mut bad_path=pp.clone();bad_path[0][0]^=1;host_reject(&ctx,p,n,&bad_path,&np);
    drop(host_reject);
    // Context substitution is detected by the independently expected digest,
    // even where the same two checkpoint openings remain valid. A Merkle
    // root alone does not establish which session/outpoint/count is authorized.
    for i in 0..3{
        let mut changed=ctx.clone();
        match i{0=>changed.session_id[0]^=1,1=>changed.funding_outpoint.vout+=1,_=>changed.shared_authentication=false}
        let t=BoundV2MemPath::checked(&path,&changed,p,n,&pp,&np).unwrap();
        assert!(!t.matches_statement_id(&sid));negative+=1;
    }
    let honest=encode_v2_mem_path_bits(ws).unwrap();
    let base:StreamingResult<_,_,bool>=CircuitBuilder::run_streaming(Bits(honest.clone()),ExecuteMode::with_capacity(1<<20),
        |c,w|step_circuit_v2_mem_path(&path,true,c,w));
    assert!(base.output_value);
    let good=eval(&s,honest.clone());assert!(good.0);
    assert!(s.matches_statement_id(&sid));
    // Construct an alternative locally valid path by modifying an immutable
    // statement-root field in every adjacent header. The unbound local
    // circuit can accept it, but the authenticated endpoint-bound one cannot.
    let mut alternative=ws.clone();
    for w in &mut alternative{
        w.prev.statement_vk_root[0]^=1;w.next.statement_vk_root[0]^=1;
        assert!(verify_step_v2_native(&w.prev.state_hash(),&w.next.state_hash(),w));
    }
    let alt_bits=encode_v2_mem_path_bits(&alternative).unwrap();
    let local:StreamingResult<_,_,bool>=CircuitBuilder::run_streaming(Bits(alt_bits.clone()),ExecuteMode::with_capacity(1<<20),
        |c,w|step_circuit_v2_mem_path(&path,true,c,w));
    assert!(local.output_value,"control must accept alternate local statement");
    assert!(!eval(&s,alt_bits).0);negative+=1;
    // A corrupted operator claim may itself have a valid trace inclusion
    // opening. Prove the difference between a malformed challenge and a
    // genuine committed endpoint mismatch without authorizing settlement.
    let mut forged_end=n;forged_end[0]^=1;
    checkpoints[end as usize]=forged_end;
    let mut altered=ctx.clone();
    altered.checkpoint_root=merkle_root_from_leaves(&checkpoints);
    let altered_pp=merkle_prove_from_leaves(&checkpoints,start as usize);
    let altered_np=merkle_prove_from_leaves(&checkpoints,end as usize);
    let claim=BoundV2MemPath::checked(&path,&altered,p,forged_end,&altered_pp,&altered_np).unwrap();
    assert!(!eval(&claim,honest.clone()).0);negative+=1;
    let mut forged=ws.clone();
    if let StepPayloadV2::MemAndTranscript{next_regs,..}=&mut forged[0].payload{
        next_regs.r[0]^=1;forged[0].next.regs_hash=next_regs.hash();
    }
    assert!(!eval(&s,encode_v2_mem_path_bits(&forged).unwrap()).0);negative+=1;
    let result=json!({"schema":"whir-trace05cf/bound-memory-path/v1",
        "fixture":"shard0_cpu","start_step":start,"end_step":end,"descriptor_id":hex(&path.descriptor_id()),
        "statement_id":hex(&sid),"authenticated_trace_root":hex(&ctx.checkpoint_root),
        "total_microsteps":ctx.total_microsteps,"positive_checks":1,"negative_checks":negative,
        "unbound_nonfree":base.gate_count.nonfree_gate_count(),"bound_nonfree":good.1,
        "scope":"host-checked exact interval and fixed circuit endpoints, independent context digest required; no signed or funded dispute selection",
        "full_macro_schedule_enforcement":false,"formal_implementation_refinement":false,"production_ready":false});
    println!("TRACE05CF_RESULT {}",serde_json::to_string(&result).unwrap());
    if let Some(out)=std::env::var_os("TRACE05CF_OUT"){
        fs::write(out,serde_json::to_string_pretty(&result).unwrap()+"\n").unwrap();
    }
}
