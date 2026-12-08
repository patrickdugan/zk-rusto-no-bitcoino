//! Native, independently replayed reference adjudication. Research-only.
//! A caller MUST authenticate the operator's TraceAssertion in a separate protocol and
//! obtain reference checkpoints by independently replaying the pinned verifier on the
//! committed proof/statement/key. Neither object may come from challenger evidence.
//! This is a regression oracle, not a succinct local verifier or a Bitcoin spend rule.
use sha2::{Digest,Sha256};
use crate::{bisection::{TraceAssertion,IsolatedStepDispute},shard_dispute::{DisputeVerdict,ChallengerRejectionReason as Reject,SlashReason}};
type Hash=[u8;32];

fn node(a:&Hash,b:&Hash)->Hash {
    let mut h=Sha256::new();h.update([1u8]);h.update(a);h.update(b);h.finalize().into()
}

/// Authenticate index AND tree size, including exact duplicate-last padding.
/// Compatible with bitvm3::merkle_root_from_leaves.
pub fn verify_indexed_path(mut leaf:Hash,mut index:usize,mut count:usize,path:&[Hash],root:Hash)->bool{
    if count==0 || index>=count {return false;}
    let mut siblings=path.iter();
    while count>1 {
        let Some(sibling)=siblings.next() else {return false;};
        if index%2==0 {
            if index==count-1 && sibling!=&leaf {return false;}
            leaf=node(&leaf,sibling);
        } else {leaf=node(sibling,&leaf);}
        index/=2;
        count=count/2+count%2;
    }
    siblings.next().is_none() && leaf==root
}

/// Checkpoint openings from the authenticated operator commitment. All are required,
/// including the first and last leaves. A failed opening is malformed evidence.
pub struct Openings<'a>{
    pub initial:&'a [Hash],
    pub terminal:&'a [Hash],
    pub prev:&'a [Hash],
    pub next:&'a [Hash],
}

fn rejected(reason:Reject)->DisputeVerdict{DisputeVerdict::ChallengeRejected(reason)}

/// Compare an authenticated adjacent transition with an independent full reference trace.
/// Deliberately avoids taking a challenger-controlled opcode, immediate or witness.
/// The expected reference trace must include its deterministic terminal halt. A valid
/// transition in this function is local only; callers separately check final acceptance.
/// An assertion with the wrong length requires a separate authenticated terminal dispute.
pub fn adjudicate_reference_step(
    assertion:&TraceAssertion, expected_binding:Hash, expected_dispute_id:Hash,
    isolated:&IsolatedStepDispute, reference:&[Hash], paths:Openings<'_>,
)->DisputeVerdict {
    let Some(count)=(assertion.total_steps as usize).checked_add(1) else{return rejected(Reject::InvalidDisputeScope);};
    if count<2 || reference.len()!=count || assertion.binding_digest!=expected_binding ||
        assertion.dispute_id!=expected_dispute_id || isolated.dispute_id!=expected_dispute_id ||
        isolated.total_steps!=assertion.total_steps || !assertion.asserted_accepted {
        return rejected(Reject::InvalidDisputeScope);
    }
    let index=isolated.step_index as usize;
    if index>=count-1{return rejected(Reject::OutOfRangeChallengeIndex);}
    if assertion.initial_state_hash!=reference[0] {
        return rejected(Reject::InvalidDisputeScope);
    }
    let root=assertion.checkpoint_merkle_root;
    for (leaf,idx,path) in [
        (assertion.initial_state_hash,0,paths.initial),
        (assertion.final_state_hash,count-1,paths.terminal),
        (isolated.prev_state_hash,index,paths.prev),
        (isolated.claimed_next_state_hash,index+1,paths.next),
    ] {
        if !verify_indexed_path(leaf,idx,count,path,root){
            return rejected(Reject::InvalidChallengerMerkleProof);
        }
    }
    // The bisection invariant requires agreement at the left endpoint.
    if isolated.prev_state_hash!=reference[index]{
        return rejected(Reject::InvalidDisputeScope);
    }
    if isolated.claimed_next_state_hash==reference[index+1]{
        DisputeVerdict::OperatorHonest
    }else{
        DisputeVerdict::OperatorSlashed(SlashReason::InvalidStepTransition)
    }
}
