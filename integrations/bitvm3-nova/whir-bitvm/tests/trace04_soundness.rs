use std::{collections::BTreeSet,path::PathBuf};
use sha2::{Digest,Sha256};
use whir_bitvm::{
    bitvm3::{merkle_root_from_leaves,merkle_prove_from_leaves},
    bisection::{TraceAssertion,IsolatedStepDispute,BisectionSession,adjudicate_isolated_step_native},
    shard_dispute::{DisputeVerdict as V,ChallengerRejectionReason as R,SlashReason},
    trace04::{verify_indexed_path,adjudicate_reference_step,Openings},
    trace_vm::{CapturePolicy,CompactSparkVkJson,verify_pinned_spark_proof_trace,verify_step_native,StepKind,StepPayload,MT_HALT_ACCEPT},
};
type H=[u8;32];
fn h(x:u32)->H{Sha256::digest(x.to_le_bytes()).into()}
fn assertion(xs:&[H])->TraceAssertion{
 TraceAssertion{dispute_id:h(42),binding_digest:h(43),total_steps:(xs.len()-1) as u32,
  initial_state_hash:xs[0],final_state_hash:*xs.last().unwrap(),checkpoint_merkle_root:merkle_root_from_leaves(xs),asserted_accepted:true}
}
fn iso(a:&TraceAssertion,xs:&[H],i:usize)->IsolatedStepDispute{
 IsolatedStepDispute{dispute_id:a.dispute_id,step_index:i as u32,prev_state_hash:xs[i],
 claimed_next_state_hash:xs[i+1],rounds_taken:0,total_steps:a.total_steps}
}
fn decide(a:&TraceAssertion,xs:&[H],reference:&[H],i:usize,s:&IsolatedStepDispute)->V{
 let paths=[merkle_prove_from_leaves(xs,0),merkle_prove_from_leaves(xs,xs.len()-1),
 merkle_prove_from_leaves(xs,i),merkle_prove_from_leaves(xs,i+1)];
 adjudicate_reference_step(a,h(43),h(42),s,reference,Openings{initial:&paths[0],terminal:&paths[1],prev:&paths[2],next:&paths[3]})
}
#[test]
fn indexed_paths_reject_wrong_shape(){
 for n in 1..=64{
  let xs:Vec<H>=(0..n).map(|i|h(i as u32)).collect();let root=merkle_root_from_leaves(&xs);
  for i in 0..n{
   let p=merkle_prove_from_leaves(&xs,i);assert!(verify_indexed_path(xs[i],i,n,&p,root));
   let mut extra=p.clone();extra.push(h(100));assert!(!verify_indexed_path(xs[i],i,n,&extra,root));
   assert!(!verify_indexed_path(xs[i],n,n,&p,root));
   if !p.is_empty(){assert!(!verify_indexed_path(xs[i],i,n,&p[..p.len()-1],root));}
  }
 }
}
#[test]
fn honest_operator_and_forged_challenge(){
 let r=[h(0),h(1),h(2),h(3),h(4)];let a=assertion(&r);let mut s=iso(&a,&r,1);
 assert_eq!(decide(&a,&r,&r,1,&s),V::OperatorHonest);
 s.claimed_next_state_hash=h(91);
 assert_eq!(decide(&a,&r,&r,1,&s),V::ChallengeRejected(R::InvalidChallengerMerkleProof));
 let mut bad=r;bad[2]=h(99);let b=assertion(&bad);let s=iso(&b,&bad,1);
 assert_eq!(decide(&b,&bad,&r,1,&s),V::OperatorSlashed(SlashReason::InvalidStepTransition));
 let mut s=iso(&b,&bad,2);
 assert_eq!(decide(&b,&bad,&r,2,&s),V::ChallengeRejected(R::InvalidDisputeScope));
 s.dispute_id=h(123);assert_eq!(decide(&b,&bad,&r,2,&s),V::ChallengeRejected(R::InvalidDisputeScope));
}
#[test]
fn second_root_is_not_operator_equivocation(){
 let r=[h(0),h(1),h(2)];let a=assertion(&r);let mut settled=BTreeSet::new();
 let mut session=BisectionSession::start(a,r[0],100,6,&mut settled).unwrap();
 let mut forged=r;forged[1]=h(33);
 let verdict=session.submit_equivocation_proof(1,r[1],&merkle_prove_from_leaves(&r,1),
 forged[1],&merkle_prove_from_leaves(&forged,1),merkle_root_from_leaves(&forged));
 assert_eq!(verdict,V::ChallengeRejected(R::InvalidDisputeScope));
}
#[test]
fn actual_shz_local_predicate_accepts_unprescribed_halt_but_reference_rejects(){
 let fix=PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/shz_k1_shard");
 let vk:CompactSparkVkJson=serde_json::from_str(&std::fs::read_to_string(fix.join("spark_vk_compact.json")).unwrap()).unwrap();
 let vk_hash=vk.vk_sha256_bytes().unwrap();
 let proof=std::fs::read(fix.join("shard0_spark_proof.bin")).unwrap();
 let public=std::fs::read(fix.join("shard0_public_inputs.bin")).unwrap();
 let run=verify_pinned_spark_proof_trace(&vk.to_verifier_spec(false),&vk_hash,&proof,&public,CapturePolicy::FirstOfEachKind).unwrap();
 assert!(run.summary.accepted);
 let mut w=run.captured_witnesses.iter().find(|w|w.kind==StepKind::MemAndTranscript).unwrap().clone();
 assert!(!w.prev.halted && w.prev.acc_ok);
 let StepPayload::MemAndTranscript{prev_regs,next_regs,prev_tr,next_tr,imm_u32,..}=&mut w.payload else{panic!("wrong kind")};
 *next_regs=prev_regs.clone();*next_tr=prev_tr.clone();*imm_u32=w.prev.proof_cursor;
 w.sub_op=MT_HALT_ACCEPT;w.next=w.prev.clone();w.next.pc+=1;w.next.halted=true;
 assert!(verify_step_native(&w),"TRACE-03 local transition permits witness-selected halt");
 let i=w.step_index as usize;
 assert_ne!(w.next.state_hash(),run.checkpoint_hashes[i+1]);
 // Native reference oracle is tested on a small authenticated interval here;
 // full trace root construction on millions of leaves belongs to a separate integration run.
 let reference=[w.prev.state_hash(),run.checkpoint_hashes[i+1]];
 let forged=[w.prev.state_hash(),w.next.state_hash()];
 let a=assertion(&forged);let s=iso(&a,&forged,0);
 assert_eq!(decide(&a,&forged,&reference,0,&s),V::OperatorSlashed(SlashReason::InvalidStepTransition));
 assert_eq!(adjudicate_isolated_step_native(&s,&w).0,V::ChallengeRejected(R::InvalidDisputeScope));
}
