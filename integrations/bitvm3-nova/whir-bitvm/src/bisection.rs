//! Interactive Trace Bisection Protocol (`WHIR-BITVM-TRACE-03`).
//!
//! Isolates a single invalid local transition `(t*, state[t*], claimed_state[t*+1])` between
//! two committed canonical checkpoints of `SparkTraceVm` in `ceil(log2(T))` rounds (`22` rounds
//! for a full 116-bit SatsHedgeZero `k=1` SPARK proof of `T = 2,308,591` steps), while strictly
//! preserving challenger soundness (malformed/replayed/premature challenger moves are rejected
//! without slashing an honest operator, and operator equivocation / timeout is immediately slashed).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    bitvm3::{merkle_prove_from_leaves, merkle_verify},
    shard_dispute::{ChallengerRejectionReason, DisputeVerdict, ShardDisputeBinding, SlashReason},
    trace_vm::{StepKind, StepWitness, verify_step_native},
};

/// Operator's initial trace commitment asserting that `state[0] ->* state[T]` halts with `accepted=true`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceAssertion {
    pub dispute_id: [u8; 32],
    pub binding_digest: [u8; 32],
    pub total_steps: u32,
    pub initial_state_hash: [u8; 32],
    pub final_state_hash: [u8; 32],
    pub checkpoint_merkle_root: [u8; 32],
    pub asserted_accepted: bool,
}

impl TraceAssertion {
    pub fn compute_dispute_id(binding: &ShardDisputeBinding, nonce: u64) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"WHIR-TRACE-03/dispute-id/v1");
        h.update(binding.binding_digest);
        h.update(nonce.to_le_bytes());
        h.finalize().into()
    }
}

/// Operator's single-round midpoint response authenticated against `checkpoint_merkle_root`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorMidpointMsg {
    pub dispute_id: [u8; 32],
    pub round: u32,
    pub lo: u32,
    pub hi: u32,
    pub mid: u32,
    pub mid_state_hash: [u8; 32],
    pub merkle_path: Vec<[u8; 32]>,
    pub response_height: u32,
}

/// Challenger's single-round branch selection (`go_left = true` => `[lo, mid]`, else `[mid, hi]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengerBranchMsg {
    pub dispute_id: [u8; 32],
    pub round: u32,
    pub mid: u32,
    pub go_left: bool,
    pub challenge_height: u32,
}

/// Terminal result of interactive bisection isolating one adjacent step `(t*, t*+1)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolatedStepDispute {
    pub dispute_id: [u8; 32],
    pub step_index: u32,
    pub prev_state_hash: [u8; 32],
    pub claimed_next_state_hash: [u8; 32],
    pub rounds_taken: u32,
    pub total_steps: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoundStepOutcome {
    Continue {
        round: u32,
        lo: u32,
        hi: u32,
        lo_hash: [u8; 32],
        hi_hash: [u8; 32],
    },
    Isolated(IsolatedStepDispute),
    Terminated(DisputeVerdict),
}

/// Stateful, deadline-enforced, replay-protected interactive bisection protocol machine.
#[derive(Clone, Debug)]
pub struct BisectionSession {
    pub assertion: TraceAssertion,
    pub lo: u32,
    pub hi: u32,
    pub lo_hash: [u8; 32],
    pub hi_hash: [u8; 32],
    pub round: u32,
    pub max_rounds: u32,
    pub round_timeout_blocks: u32,
    pub last_turn_height: u32,
    pub awaiting_operator: bool,
    pub pending_mid: Option<(u32, [u8; 32])>,
    pub recorded_midpoints: BTreeMap<u32, [u8; 32]>,
    pub isolated: Option<IsolatedStepDispute>,
    pub settled_verdict: Option<DisputeVerdict>,
}

impl BisectionSession {
    /// Start a new interactive bisection session.
    /// Rejects replayed `dispute_id` or malformed scope without slashing an honest operator;
    /// immediately slashes an operator who forged `initial_state_hash` or asserted `accepted=false`.
    pub fn start(
        assertion: TraceAssertion,
        expected_initial_state_hash: [u8; 32],
        start_height: u32,
        round_timeout_blocks: u32,
        settled_disputes: &mut BTreeSet<[u8; 32]>,
    ) -> Result<Self, DisputeVerdict> {
        if settled_disputes.contains(&assertion.dispute_id) {
            return Err(DisputeVerdict::ChallengeRejected(
                ChallengerRejectionReason::ReplayedRequestOrDispute,
            ));
        }
        if assertion.total_steps == 0 || round_timeout_blocks == 0 {
            return Err(DisputeVerdict::ChallengeRejected(
                ChallengerRejectionReason::InvalidDisputeScope,
            ));
        }
        // Operator MUST start from the deterministically pinned initial state `H[0]`
        if assertion.initial_state_hash != expected_initial_state_hash {
            settled_disputes.insert(assertion.dispute_id);
            return Err(DisputeVerdict::OperatorSlashed(
                SlashReason::ForgedInitialTraceState,
            ));
        }
        if !assertion.asserted_accepted {
            settled_disputes.insert(assertion.dispute_id);
            return Err(DisputeVerdict::OperatorSlashed(
                SlashReason::InvalidShardProof,
            ));
        }
        let max_rounds = (assertion.total_steps as u64).next_power_of_two().ilog2();
        Ok(Self {
            lo: 0,
            hi: assertion.total_steps,
            lo_hash: assertion.initial_state_hash,
            hi_hash: assertion.final_state_hash,
            round: 0,
            max_rounds,
            round_timeout_blocks,
            last_turn_height: start_height,
            awaiting_operator: true,
            pending_mid: None,
            recorded_midpoints: BTreeMap::new(),
            isolated: None,
            settled_verdict: None,
            assertion,
        })
    }

    pub fn current_mid(&self) -> u32 {
        self.lo + (self.hi - self.lo) / 2
    }

    /// Operator submits the midpoint checkpoint commitment for the current round.
    pub fn submit_operator_midpoint(&mut self, msg: &OperatorMidpointMsg) -> RoundStepOutcome {
        if let Some(ref v) = self.settled_verdict {
            return RoundStepOutcome::Terminated(v.clone());
        }
        if !self.awaiting_operator {
            return RoundStepOutcome::Terminated(DisputeVerdict::ChallengeRejected(
                ChallengerRejectionReason::InvalidDisputeScope,
            ));
        }
        if msg.dispute_id != self.assertion.dispute_id {
            return RoundStepOutcome::Terminated(DisputeVerdict::ChallengeRejected(
                ChallengerRejectionReason::InvalidDisputeScope,
            ));
        }
        if msg.response_height > self.last_turn_height.saturating_add(self.round_timeout_blocks) {
            let v = DisputeVerdict::OperatorSlashed(SlashReason::BisectionTimeout);
            self.settled_verdict = Some(v.clone());
            return RoundStepOutcome::Terminated(v);
        }
        let expected_mid = self.current_mid();
        if msg.round != self.round || msg.lo != self.lo || msg.hi != self.hi || msg.mid != expected_mid {
            let v = DisputeVerdict::OperatorSlashed(SlashReason::InvalidBisectionResponse);
            self.settled_verdict = Some(v.clone());
            return RoundStepOutcome::Terminated(v);
        }
        // Equivocation detection: if operator previously committed a DIFFERENT hash at `mid`!
        if let Some(&prev_h) = self.recorded_midpoints.get(&msg.mid) {
            if prev_h != msg.mid_state_hash {
                let v = DisputeVerdict::OperatorSlashed(SlashReason::TraceEquivocation);
                self.settled_verdict = Some(v.clone());
                return RoundStepOutcome::Terminated(v);
            }
        }
        // Authenticate midpoint against operator's committed `checkpoint_merkle_root`!
        if !merkle_verify(
            msg.mid_state_hash,
            msg.mid as usize,
            &msg.merkle_path,
            self.assertion.checkpoint_merkle_root,
        ) {
            let v = DisputeVerdict::OperatorSlashed(SlashReason::InvalidBisectionResponse);
            self.settled_verdict = Some(v.clone());
            return RoundStepOutcome::Terminated(v);
        }
        self.recorded_midpoints.insert(msg.mid, msg.mid_state_hash);
        self.pending_mid = Some((msg.mid, msg.mid_state_hash));
        self.last_turn_height = msg.response_height;
        self.awaiting_operator = false;
        RoundStepOutcome::Continue {
            round: self.round,
            lo: self.lo,
            hi: self.hi,
            lo_hash: self.lo_hash,
            hi_hash: self.hi_hash,
        }
    }

    /// Challenger checks whether operator timed out; rejects premature claims without slashing!
    pub fn claim_operator_timeout(&mut self, current_height: u32) -> DisputeVerdict {
        if !self.awaiting_operator {
            return DisputeVerdict::ChallengeRejected(
                ChallengerRejectionReason::InvalidDisputeScope,
            );
        }
        let deadline = self.last_turn_height.saturating_add(self.round_timeout_blocks);
        if current_height < deadline {
            return DisputeVerdict::ChallengeRejected(
                ChallengerRejectionReason::DeadlineNotExpired,
            );
        }
        let v = DisputeVerdict::OperatorSlashed(SlashReason::BisectionTimeout);
        self.settled_verdict = Some(v.clone());
        v
    }

    /// Challenger submits branch choice (`go_left = true` => left half `[lo, mid]`, else `[mid, hi]`).
    /// Malformed challenger moves are rejected WITHOUT slashing the operator!
    pub fn submit_challenger_branch(&mut self, msg: &ChallengerBranchMsg) -> RoundStepOutcome {
        if let Some(ref v) = self.settled_verdict {
            return RoundStepOutcome::Terminated(v.clone());
        }
        if self.awaiting_operator {
            return RoundStepOutcome::Terminated(DisputeVerdict::ChallengeRejected(
                ChallengerRejectionReason::InvalidDisputeScope,
            ));
        }
        let Some((mid, mid_hash)) = self.pending_mid else {
            return RoundStepOutcome::Terminated(DisputeVerdict::ChallengeRejected(
                ChallengerRejectionReason::InvalidDisputeScope,
            ));
        };
        if msg.dispute_id != self.assertion.dispute_id || msg.round != self.round || msg.mid != mid {
            return RoundStepOutcome::Terminated(DisputeVerdict::ChallengeRejected(
                ChallengerRejectionReason::InvalidDisputeScope,
            ));
        }
        if msg.challenge_height > self.last_turn_height.saturating_add(self.round_timeout_blocks) {
            // Challenger timed out -> honest operator wins!
            let v = DisputeVerdict::OperatorHonest;
            self.settled_verdict = Some(v.clone());
            return RoundStepOutcome::Terminated(v);
        }
        if msg.go_left {
            self.hi = mid;
            self.hi_hash = mid_hash;
        } else {
            self.lo = mid;
            self.lo_hash = mid_hash;
        }
        self.pending_mid = None;
        self.round += 1;
        self.last_turn_height = msg.challenge_height;
        self.awaiting_operator = true;

        if self.hi == self.lo + 1 {
            let iso = IsolatedStepDispute {
                dispute_id: self.assertion.dispute_id,
                step_index: self.lo,
                prev_state_hash: self.lo_hash,
                claimed_next_state_hash: self.hi_hash,
                rounds_taken: self.round,
                total_steps: self.assertion.total_steps,
            };
            self.isolated = Some(iso.clone());
            RoundStepOutcome::Isolated(iso)
        } else {
            RoundStepOutcome::Continue {
                round: self.round,
                lo: self.lo,
                hi: self.hi,
                lo_hash: self.lo_hash,
                hi_hash: self.hi_hash,
            }
        }
    }

    /// Equivocation proof against an operator who signed/published two conflicting hashes for the
    /// same checkpoint index `step_idx` within this dispute!
    pub fn submit_equivocation_proof(
        &mut self,
        step_idx: u32,
        hash_a: [u8; 32],
        path_a: &[[u8; 32]],
        hash_b: [u8; 32],
        path_b: &[[u8; 32]],
        second_root: [u8; 32],
    ) -> DisputeVerdict {
        if step_idx > self.assertion.total_steps {
            return DisputeVerdict::ChallengeRejected(
                ChallengerRejectionReason::OutOfRangeChallengeIndex,
            );
        }
        if hash_a == hash_b {
            return DisputeVerdict::ChallengeRejected(
                ChallengerRejectionReason::InvalidDisputeScope,
            );
        }
        let ok_a = merkle_verify(
            hash_a,
            step_idx as usize,
            path_a,
            self.assertion.checkpoint_merkle_root,
        );
        let ok_b = merkle_verify(hash_b, step_idx as usize, path_b, second_root);
        if !ok_a || !ok_b {
            return DisputeVerdict::ChallengeRejected(
                ChallengerRejectionReason::InvalidChallengerMerkleProof,
            );
        }
        let v = DisputeVerdict::OperatorSlashed(SlashReason::TraceEquivocation);
        self.settled_verdict = Some(v.clone());
        v
    }
}

/// Drive a complete interactive bisection between an operator's checkpoint trace `op_checkpoints`
/// and a challenger's honest reference trace `challenger_checkpoints` (both length `T + 1`).
pub fn run_full_bisection(
    assertion: TraceAssertion,
    op_checkpoints: &[[u8; 32]],
    challenger_checkpoints: &[[u8; 32]],
    start_height: u32,
    round_timeout_blocks: u32,
    settled_disputes: &mut BTreeSet<[u8; 32]>,
) -> Result<IsolatedStepDispute, DisputeVerdict> {
    assert_eq!(op_checkpoints.len(), assertion.total_steps as usize + 1);
    assert_eq!(challenger_checkpoints.len(), assertion.total_steps as usize + 1);
    let mut sess = BisectionSession::start(
        assertion,
        challenger_checkpoints[0],
        start_height,
        round_timeout_blocks,
        settled_disputes,
    )?;
    let mut height = start_height;
    loop {
        let mid = sess.current_mid();
        let path = merkle_prove_from_leaves(op_checkpoints, mid as usize);
        height += 1;
        let op_msg = OperatorMidpointMsg {
            dispute_id: sess.assertion.dispute_id,
            round: sess.round,
            lo: sess.lo,
            hi: sess.hi,
            mid,
            mid_state_hash: op_checkpoints[mid as usize],
            merkle_path: path,
            response_height: height,
        };
        if let RoundStepOutcome::Terminated(v) = sess.submit_operator_midpoint(&op_msg) {
            settled_disputes.insert(sess.assertion.dispute_id);
            return Err(v);
        }
        let go_left = op_checkpoints[mid as usize] != challenger_checkpoints[mid as usize];
        height += 1;
        let ch_msg = ChallengerBranchMsg {
            dispute_id: sess.assertion.dispute_id,
            round: sess.round,
            mid,
            go_left,
            challenge_height: height,
        };
        match sess.submit_challenger_branch(&ch_msg) {
            RoundStepOutcome::Continue { .. } => continue,
            RoundStepOutcome::Isolated(iso) => {
                settled_disputes.insert(sess.assertion.dispute_id);
                return Ok(iso);
            }
            RoundStepOutcome::Terminated(v) => {
                settled_disputes.insert(sess.assertion.dispute_id);
                return Err(v);
            }
        }
    }
}

/// Evaluate the isolated single-step dispute natively (matching the specialized BitVM3 step circuit).
pub fn adjudicate_isolated_step_native(
    iso: &IsolatedStepDispute,
    witness: &StepWitness,
) -> (DisputeVerdict, StepKind) {
    if witness.step_index != iso.step_index {
        return (
            DisputeVerdict::ChallengeRejected(ChallengerRejectionReason::InvalidDisputeScope),
            witness.kind,
        );
    }
    if witness.prev.state_hash() != iso.prev_state_hash {
        return (
            DisputeVerdict::ChallengeRejected(ChallengerRejectionReason::InvalidChallengerMerkleProof),
            witness.kind,
        );
    }
    let valid_transition =
        witness.next.state_hash() == iso.claimed_next_state_hash && verify_step_native(witness);
    if valid_transition {
        (DisputeVerdict::OperatorHonest, witness.kind)
    } else {
        (
            DisputeVerdict::OperatorSlashed(SlashReason::InvalidStepTransition),
            witness.kind,
        )
    }
}
