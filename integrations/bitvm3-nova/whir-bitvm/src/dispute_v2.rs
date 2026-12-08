//! Authenticated Dispute Protocol V2 (`WHIR-BITVM-TRACE-04B`, Gate G2).
//!
//! Replaces unauthenticated bisection turns and public SHA-256 `auth_mac` placeholders with:
//! - Genuine BIP-340 Schnorr signed envelopes binding role (`Operator` / `Challenger`),
//!   `session_id`, `funding_outpoint` (`txid:vout`), Bitcoin `network`, `batch_id`, `shard_index`,
//!   `program_id`, `vk_sha256`, `profile_id`, `committed_root`, exact `total_steps`, `interval`,
//!   `step_index`, `round`, `nonce`, and active chain block anchor;
//! - Strictly chain-derived deadlines computed from a reorg-aware `ChainStateTracker` (never
//!   user-supplied deadline fields);
//! - Dual-root BIP-340 authentication before any equivocation slash;
//! - Exact leaf-count & indexed Merkle opening checks binding BOTH endpoints (`0` and
//!   `total_steps`) and immediate 1-step interval (`hi == lo + 1`) resolution;
//! - Reorg-aware replay registry rolling back orphaned settlements on chain reorgs;
//! - Fail-closed handling of unavailable evidence and strict separation between no-response
//!   timeouts, forged operator responses, and bogus challenger openings (which NEVER slash an
//!   honest operator).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    bip340::{bip340_sign, bip340_verify, tagged_hash},
    bitvm3::merkle_verify,
    shard_dispute::{
        BatchCommitmentHeader, ShardCommitmentLeaf, verify_merkle_inclusion,
    },
    spark_program_v2::verify_pinned_spark_proof_v2,
    spark_verifier::SparkVerifierSpec,
    trace_step_circuits_v2::eval_step_circuit_v2_plain,
    trace_vm_v2::{
        CapturePolicyV2, ProgramImageV2, StepWitnessV2, VmHeaderV2, verify_initial_header_v2,
        verify_step_v2_native, verify_terminal_acceptance_v2,
    },
};

// ---------------------------------------------------------------------------
// Network, Outpoint, Role, Session Contract & Canonical Session ID
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum BitcoinNetworkV2 {
    Regtest = 0,
    Signet = 1,
    Testnet4 = 2,
    Mainnet = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OutPointV2 {
    pub txid: [u8; 32],
    pub vout: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DisputeRole {
    Operator = 0,
    Challenger = 1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisputeContractV2 {
    pub network: BitcoinNetworkV2,
    pub funding_outpoint: OutPointV2,
    pub batch_id: [u8; 32],
    pub shard_index: u32,
    pub program_id: [u8; 32],
    pub code_root: [u8; 32],
    pub vk_sha256: [u8; 32],
    pub profile_id: String,
    pub operator_pubkey: [u8; 32],
    pub challenger_pubkey: [u8; 32],
    pub da_window_blocks: u32,
    pub operator_turn_window_blocks: u32,
    pub challenger_turn_window_blocks: u32,
    pub session_id: [u8; 32],
}

impl DisputeContractV2 {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        network: BitcoinNetworkV2,
        funding_outpoint: OutPointV2,
        batch_id: [u8; 32],
        shard_index: u32,
        program_id: [u8; 32],
        code_root: [u8; 32],
        vk_sha256: [u8; 32],
        profile_id: impl Into<String>,
        operator_pubkey: [u8; 32],
        challenger_pubkey: [u8; 32],
        da_window_blocks: u32,
        operator_turn_window_blocks: u32,
        challenger_turn_window_blocks: u32,
    ) -> Self {
        let profile_id = profile_id.into();
        let mut h = Sha256::new();
        h.update(b"WHIR-TRACE-04B/session-id/v2");
        h.update([network as u8]);
        h.update(funding_outpoint.txid);
        h.update(funding_outpoint.vout.to_le_bytes());
        h.update(batch_id);
        h.update(shard_index.to_le_bytes());
        h.update(program_id);
        h.update(code_root);
        h.update(vk_sha256);
        h.update((profile_id.len() as u32).to_le_bytes());
        h.update(profile_id.as_bytes());
        h.update(operator_pubkey);
        h.update(challenger_pubkey);
        h.update(da_window_blocks.to_le_bytes());
        h.update(operator_turn_window_blocks.to_le_bytes());
        h.update(challenger_turn_window_blocks.to_le_bytes());
        let session_id: [u8; 32] = h.finalize().into();
        Self {
            network,
            funding_outpoint,
            batch_id,
            shard_index,
            program_id,
            code_root,
            vk_sha256,
            profile_id,
            operator_pubkey,
            challenger_pubkey,
            da_window_blocks,
            operator_turn_window_blocks,
            challenger_turn_window_blocks,
            session_id,
        }
    }

    pub fn pubkey_for(&self, role: DisputeRole) -> [u8; 32] {
        match role {
            DisputeRole::Operator => self.operator_pubkey,
            DisputeRole::Challenger => self.challenger_pubkey,
        }
    }
}

// ---------------------------------------------------------------------------
// Reorg-Aware Chain State Tracker & Chain-Derived Deadlines + Replay Registry
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockAnchor {
    pub height: u32,
    pub block_hash: [u8; 32],
}

#[derive(Clone, Debug, Default)]
pub struct ChainStateTracker {
    /// Active canonical chain: `height -> block_hash`.
    pub canonical_blocks: BTreeMap<u32, [u8; 32]>,
    /// Confirmed dispute/tx events anchored to a specific `(height, block_hash)`.
    pub confirmed_events: BTreeMap<[u8; 32], BlockAnchor>,
    /// Reorg-aware settled replay entries: `(session_id, dispute_key) -> confirming BlockAnchor`.
    pub settled_disputes: BTreeMap<([u8; 32], [u8; 32]), BlockAnchor>,
    pub reorg_count: u64,
}

impl ChainStateTracker {
    pub fn new_genesis(genesis_hash: [u8; 32]) -> Self {
        let mut canonical_blocks = BTreeMap::new();
        canonical_blocks.insert(0, genesis_hash);
        Self {
            canonical_blocks,
            confirmed_events: BTreeMap::new(),
            settled_disputes: BTreeMap::new(),
            reorg_count: 0,
        }
    }

    pub fn tip(&self) -> BlockAnchor {
        let (&height, &block_hash) = self
            .canonical_blocks
            .iter()
            .next_back()
            .expect("chain has at least genesis");
        BlockAnchor { height, block_hash }
    }

    pub fn tip_height(&self) -> u32 {
        self.tip().height
    }

    pub fn mine_block(&mut self, block_hash: [u8; 32]) -> BlockAnchor {
        let next_h = self.tip_height() + 1;
        self.canonical_blocks.insert(next_h, block_hash);
        BlockAnchor {
            height: next_h,
            block_hash,
        }
    }

    pub fn is_anchor_on_active_chain(&self, anchor: BlockAnchor) -> bool {
        self.canonical_blocks.get(&anchor.height) == Some(&anchor.block_hash)
    }

    pub fn confirm_event_at_tip(&mut self, event_id: [u8; 32]) -> BlockAnchor {
        let tip = self.tip();
        self.confirmed_events.insert(event_id, tip);
        tip
    }

    pub fn active_confirmation(&self, event_id: &[u8; 32]) -> Option<BlockAnchor> {
        let anchor = *self.confirmed_events.get(event_id)?;
        if self.is_anchor_on_active_chain(anchor) {
            Some(anchor)
        } else {
            None
        }
    }

    /// Compute strictly chain-derived deadline `confirmed_height + window_blocks`.
    /// Fails closed if `event_id` is absent or orphaned by a reorg!
    pub fn chain_derived_deadline(
        &self,
        event_id: &[u8; 32],
        window_blocks: u32,
    ) -> Result<u32, ChallengerRejectionReasonV2> {
        let anchor = self
            .active_confirmation(event_id)
            .ok_or(ChallengerRejectionReasonV2::EvidenceUnavailableOnActiveChain)?;
        Ok(anchor.height.saturating_add(window_blocks))
    }

    pub fn is_settled_on_active_chain(&self, session_id: &[u8; 32], dispute_key: &[u8; 32]) -> bool {
        if let Some(&anchor) = self.settled_disputes.get(&(*session_id, *dispute_key)) {
            self.is_anchor_on_active_chain(anchor)
        } else {
            false
        }
    }

    pub fn mark_settled_at_tip(&mut self, session_id: [u8; 32], dispute_key: [u8; 32]) {
        let tip = self.tip();
        self.settled_disputes.insert((session_id, dispute_key), tip);
    }

    /// Apply a canonical chain reorganization starting after `common_ancestor_height`.
    /// Automatically invalidates any event confirmations or replay settlements anchored on
    /// orphaned blocks while preserving everything confirmed at or below `common_ancestor_height`!
    pub fn apply_reorg(&mut self, common_ancestor_height: u32, replacement_blocks: &[[u8; 32]]) {
        assert!(
            self.canonical_blocks.contains_key(&common_ancestor_height),
            "unknown common ancestor height {common_ancestor_height}"
        );
        self.canonical_blocks
            .retain(|&h, _| h <= common_ancestor_height);
        for &bh in replacement_blocks {
            self.mine_block(bh);
        }
        // Prune orphaned confirmations and orphaned settled replay entries!
        let active = &self.canonical_blocks;
        self.confirmed_events
            .retain(|_, a| active.get(&a.height) == Some(&a.block_hash));
        self.settled_disputes
            .retain(|_, a| active.get(&a.height) == Some(&a.block_hash));
        self.reorg_count += 1;
    }
}

// ---------------------------------------------------------------------------
// Signed Envelopes (BIP-340 Schnorr) & Full Scope Binding
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeMetaV2 {
    pub role: DisputeRole,
    pub session_id: [u8; 32],
    pub network: BitcoinNetworkV2,
    pub funding_outpoint: OutPointV2,
    pub batch_id: [u8; 32],
    pub shard_index: u32,
    pub program_id: [u8; 32],
    pub vk_sha256: [u8; 32],
    pub profile_id: String,
    pub committed_root: [u8; 32],
    pub total_steps: u32,
    pub interval_lo: u32,
    pub interval_hi: u32,
    pub step_index: u32,
    pub round: u32,
    pub nonce: u64,
    pub anchor_block_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnvelopeV2<P> {
    pub meta: EnvelopeMetaV2,
    pub payload: P,
    pub payload_sha256: [u8; 32],
    pub signature: Vec<u8>, // exact 64-byte BIP-340 Schnorr signature
}

pub trait CanonicalPayloadDigest {
    const DOMAIN_TAG: &'static [u8];
    fn canonical_digest(&self) -> [u8; 32];
}

impl EnvelopeMetaV2 {
    pub fn signing_hash(&self, payload_domain: &[u8], payload_sha256: &[u8; 32]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(payload_domain);
        buf.push(self.role as u8);
        buf.extend_from_slice(&self.session_id);
        buf.push(self.network as u8);
        buf.extend_from_slice(&self.funding_outpoint.txid);
        buf.extend_from_slice(&self.funding_outpoint.vout.to_le_bytes());
        buf.extend_from_slice(&self.batch_id);
        buf.extend_from_slice(&self.shard_index.to_le_bytes());
        buf.extend_from_slice(&self.program_id);
        buf.extend_from_slice(&self.vk_sha256);
        buf.extend_from_slice(&(self.profile_id.len() as u32).to_le_bytes());
        buf.extend_from_slice(self.profile_id.as_bytes());
        buf.extend_from_slice(&self.committed_root);
        buf.extend_from_slice(&self.total_steps.to_le_bytes());
        buf.extend_from_slice(&self.interval_lo.to_le_bytes());
        buf.extend_from_slice(&self.interval_hi.to_le_bytes());
        buf.extend_from_slice(&self.step_index.to_le_bytes());
        buf.extend_from_slice(&self.round.to_le_bytes());
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        buf.extend_from_slice(&self.anchor_block_hash);
        buf.extend_from_slice(payload_sha256);
        tagged_hash("WHIR-TRACE-04B/envelope/v2", &buf)
    }

    pub fn matches_contract(&self, contract: &DisputeContractV2, expected_role: DisputeRole) -> bool {
        self.role == expected_role
            && self.session_id == contract.session_id
            && self.network == contract.network
            && self.funding_outpoint == contract.funding_outpoint
            && self.batch_id == contract.batch_id
            && self.shard_index == contract.shard_index
            && self.program_id == contract.program_id
            && self.vk_sha256 == contract.vk_sha256
            && self.profile_id == contract.profile_id
    }
}

impl<P: CanonicalPayloadDigest> SignedEnvelopeV2<P> {
    pub fn sign(
        meta: EnvelopeMetaV2,
        payload: P,
        seckey: &[u8; 32],
        aux_rand: &[u8; 32],
    ) -> Result<Self, String> {
        let payload_sha256 = payload.canonical_digest();
        let msg = meta.signing_hash(P::DOMAIN_TAG, &payload_sha256);
        let sig = bip340_sign(&msg, seckey, aux_rand).ok_or("BIP-340 sign failed")?;
        Ok(Self {
            meta,
            payload,
            payload_sha256,
            signature: sig.to_vec(),
        })
    }

    pub fn envelope_id(&self) -> [u8; 32] {
        self.meta.signing_hash(P::DOMAIN_TAG, &self.payload_sha256)
    }

    pub fn verify_authenticated(
        &self,
        contract: &DisputeContractV2,
        expected_role: DisputeRole,
    ) -> Result<(), ChallengerRejectionReasonV2> {
        if !self.meta.matches_contract(contract, expected_role) {
            return Err(ChallengerRejectionReasonV2::UnauthenticatedEvidence);
        }
        if self.payload.canonical_digest() != self.payload_sha256 {
            return Err(ChallengerRejectionReasonV2::UnauthenticatedEvidence);
        }
        let Ok(sig64): Result<[u8; 64], _> = self.signature.as_slice().try_into() else {
            return Err(ChallengerRejectionReasonV2::UnauthenticatedEvidence);
        };
        let msg = self.meta.signing_hash(P::DOMAIN_TAG, &self.payload_sha256);
        let pk = contract.pubkey_for(expected_role);
        if !bip340_verify(&msg, &pk, &sig64) {
            return Err(ChallengerRejectionReasonV2::UnauthenticatedEvidence);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Strict Indexed Merkle Proof Verification (Exact Tree Size `total_steps + 1`)
// ---------------------------------------------------------------------------

pub fn expected_merkle_depth(leaf_count: usize) -> usize {
    if leaf_count <= 1 {
        return 0;
    }
    let mut n = leaf_count;
    let mut depth = 0usize;
    while n > 1 {
        n = n.div_ceil(2);
        depth += 1;
    }
    depth
}

/// Strictly verify a leaf at `leaf_idx` in a Merkle tree of EXACT size `leaf_count`:
/// enforces `leaf_idx < leaf_count`, exact path depth `expected_merkle_depth(leaf_count)`,
/// and exact SHA-256 binary path reconstruction against `expected_root`!
pub fn verify_exact_size_indexed_merkle_opening(
    leaf: [u8; 32],
    leaf_idx: u32,
    leaf_count: u32,
    siblings: &[[u8; 32]],
    expected_root: [u8; 32],
) -> bool {
    if leaf_count == 0 || leaf_idx >= leaf_count {
        return false;
    }
    let exp_depth = expected_merkle_depth(leaf_count as usize);
    if siblings.len() != exp_depth {
        return false;
    }
    merkle_verify(leaf, leaf_idx as usize, siblings, expected_root)
}

// ---------------------------------------------------------------------------
// Verdicts (Distinguishing Timeout vs Forged Response vs Bogus Challenger)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlashReasonV2 {
    DataAvailabilityNoResponseTimeout,
    DataAvailabilityForgedResponse,
    ForgedInitialOrTerminalEndpoint,
    ForgedBisectionResponse,
    OperatorTurnTimeout,
    AuthenticatedEquivocation,
    InvalidV2StepTransition,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChallengerRejectionReasonV2 {
    UnauthenticatedEvidence,
    MalformedBatchHeader,
    OutOfRangeChallengeIndex,
    BogusChallengerOpening,
    DeadlineNotExpired,
    EvidenceUnavailableOnActiveChain,
    ReplayedDispute,
    NoEquivocationFound,
    InvalidProtocolState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisputeVerdictV2 {
    OperatorHonest,
    OperatorSlashed(SlashReasonV2),
    ChallengeRejected(ChallengerRejectionReasonV2),
    ChallengerTimedOutOperatorHonest,
}

// ---------------------------------------------------------------------------
// Authenticated Payload Types
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaRequestPayloadV2 {
    pub batch_commitment_root: [u8; 32],
    pub shard_index: u32,
}

impl CanonicalPayloadDigest for DaRequestPayloadV2 {
    const DOMAIN_TAG: &'static [u8] = b"WHIR-TRACE-04B/da-req/v2";
    fn canonical_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::DOMAIN_TAG);
        h.update(self.batch_commitment_root);
        h.update(self.shard_index.to_le_bytes());
        h.finalize().into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaResponsePayloadV2 {
    pub request_envelope_id: [u8; 32],
    pub leaf: ShardCommitmentLeaf,
    pub shard_merkle_path: Vec<[u8; 32]>,
    pub proof_bytes: Option<Vec<u8>>,
    pub public_inputs_bytes: Option<Vec<u8>>,
}

impl CanonicalPayloadDigest for DaResponsePayloadV2 {
    const DOMAIN_TAG: &'static [u8] = b"WHIR-TRACE-04B/da-resp/v2";
    fn canonical_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::DOMAIN_TAG);
        h.update(self.request_envelope_id);
        h.update(self.leaf.leaf_hash());
        h.update((self.shard_merkle_path.len() as u32).to_le_bytes());
        for s in &self.shard_merkle_path {
            h.update(s);
        }
        match &self.proof_bytes {
            Some(pb) => {
                h.update([1u8]);
                h.update((pb.len() as u32).to_le_bytes());
                h.update(Sha256::digest(pb));
            }
            None => h.update([0u8]),
        }
        match &self.public_inputs_bytes {
            Some(pib) => {
                h.update([1u8]);
                h.update((pib.len() as u32).to_le_bytes());
                h.update(Sha256::digest(pib));
            }
            None => h.update([0u8]),
        }
        h.finalize().into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorTraceAssertionPayloadV2 {
    pub checkpoint_merkle_root: [u8; 32],
    pub total_steps: u32,
    pub initial_header: VmHeaderV2,
    pub initial_merkle_path: Vec<[u8; 32]>,
    pub final_header: VmHeaderV2,
    pub final_merkle_path: Vec<[u8; 32]>,
}

impl CanonicalPayloadDigest for OperatorTraceAssertionPayloadV2 {
    const DOMAIN_TAG: &'static [u8] = b"WHIR-TRACE-04B/trace-assert/v2";
    fn canonical_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::DOMAIN_TAG);
        h.update(self.checkpoint_merkle_root);
        h.update(self.total_steps.to_le_bytes());
        h.update(self.initial_header.state_hash());
        h.update((self.initial_merkle_path.len() as u32).to_le_bytes());
        for s in &self.initial_merkle_path {
            h.update(s);
        }
        h.update(self.final_header.state_hash());
        h.update((self.final_merkle_path.len() as u32).to_le_bytes());
        for s in &self.final_merkle_path {
            h.update(s);
        }
        h.finalize().into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorMidpointPayloadV2 {
    pub mid_index: u32,
    pub mid_state_hash: [u8; 32],
    pub merkle_path: Vec<[u8; 32]>,
}

impl CanonicalPayloadDigest for OperatorMidpointPayloadV2 {
    const DOMAIN_TAG: &'static [u8] = b"WHIR-TRACE-04B/midpoint/v2";
    fn canonical_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::DOMAIN_TAG);
        h.update(self.mid_index.to_le_bytes());
        h.update(self.mid_state_hash);
        h.update((self.merkle_path.len() as u32).to_le_bytes());
        for s in &self.merkle_path {
            h.update(s);
        }
        h.finalize().into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengerChoicePayloadV2 {
    pub mid_index: u32,
    pub take_left: bool,
}

impl CanonicalPayloadDigest for ChallengerChoicePayloadV2 {
    const DOMAIN_TAG: &'static [u8] = b"WHIR-TRACE-04B/choice/v2";
    fn canonical_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::DOMAIN_TAG);
        h.update(self.mid_index.to_le_bytes());
        h.update([u8::from(self.take_left)]);
        h.finalize().into()
    }
}

pub type SignedDaRequestV2 = SignedEnvelopeV2<DaRequestPayloadV2>;
pub type SignedDaResponseV2 = SignedEnvelopeV2<DaResponsePayloadV2>;
pub type SignedOperatorAssertionV2 = SignedEnvelopeV2<OperatorTraceAssertionPayloadV2>;
pub type SignedOperatorMidpointV2 = SignedEnvelopeV2<OperatorMidpointPayloadV2>;
pub type SignedChallengerChoiceV2 = SignedEnvelopeV2<ChallengerChoicePayloadV2>;

// ---------------------------------------------------------------------------
// Dual-Root Authenticated Equivocation Adjudicators
// ---------------------------------------------------------------------------

/// Authenticate BOTH conflicting operator assertions before slashing equivocation!
/// Rejects forged/unauthenticated evidence without slashing an honest operator.
pub fn evaluate_assertion_equivocation_v2(
    contract: &DisputeContractV2,
    chain: &mut ChainStateTracker,
    assertion_a: &SignedOperatorAssertionV2,
    assertion_b: &SignedOperatorAssertionV2,
) -> DisputeVerdictV2 {
    let dispute_key = tagged_hash("WHIR-TRACE-04B/equiv-key/v2", &contract.session_id);
    if chain.is_settled_on_active_chain(&contract.session_id, &dispute_key) {
        return DisputeVerdictV2::ChallengeRejected(ChallengerRejectionReasonV2::ReplayedDispute);
    }
    if let Err(rej) = assertion_a.verify_authenticated(contract, DisputeRole::Operator) {
        return DisputeVerdictV2::ChallengeRejected(rej);
    }
    if let Err(rej) = assertion_b.verify_authenticated(contract, DisputeRole::Operator) {
        return DisputeVerdictV2::ChallengeRejected(rej);
    }
    let conflicts = assertion_a.payload.checkpoint_merkle_root
        != assertion_b.payload.checkpoint_merkle_root
        || assertion_a.payload.total_steps != assertion_b.payload.total_steps
        || assertion_a.payload.initial_header.state_hash()
            != assertion_b.payload.initial_header.state_hash()
        || assertion_a.payload.final_header.state_hash()
            != assertion_b.payload.final_header.state_hash();
    if !conflicts {
        return DisputeVerdictV2::ChallengeRejected(
            ChallengerRejectionReasonV2::NoEquivocationFound,
        );
    }
    chain.mark_settled_at_tip(contract.session_id, dispute_key);
    DisputeVerdictV2::OperatorSlashed(SlashReasonV2::AuthenticatedEquivocation)
}

/// Authenticate BOTH conflicting operator midpoint commitments for the same `(round, lo, hi, mid)`.
pub fn evaluate_midpoint_equivocation_v2(
    contract: &DisputeContractV2,
    chain: &mut ChainStateTracker,
    mid_a: &SignedOperatorMidpointV2,
    mid_b: &SignedOperatorMidpointV2,
) -> DisputeVerdictV2 {
    let mut k_in = Vec::with_capacity(48);
    k_in.extend_from_slice(&contract.session_id);
    k_in.extend_from_slice(&mid_a.meta.round.to_le_bytes());
    k_in.extend_from_slice(&mid_a.payload.mid_index.to_le_bytes());
    let dispute_key = tagged_hash("WHIR-TRACE-04B/mid-equiv-key/v2", &k_in);
    if chain.is_settled_on_active_chain(&contract.session_id, &dispute_key) {
        return DisputeVerdictV2::ChallengeRejected(ChallengerRejectionReasonV2::ReplayedDispute);
    }
    if let Err(rej) = mid_a.verify_authenticated(contract, DisputeRole::Operator) {
        return DisputeVerdictV2::ChallengeRejected(rej);
    }
    if let Err(rej) = mid_b.verify_authenticated(contract, DisputeRole::Operator) {
        return DisputeVerdictV2::ChallengeRejected(rej);
    }
    let same_slot = mid_a.meta.committed_root == mid_b.meta.committed_root
        && mid_a.meta.round == mid_b.meta.round
        && mid_a.meta.interval_lo == mid_b.meta.interval_lo
        && mid_a.meta.interval_hi == mid_b.meta.interval_hi
        && mid_a.payload.mid_index == mid_b.payload.mid_index;
    if !same_slot || mid_a.payload.mid_state_hash == mid_b.payload.mid_state_hash {
        return DisputeVerdictV2::ChallengeRejected(
            ChallengerRejectionReasonV2::NoEquivocationFound,
        );
    }
    chain.mark_settled_at_tip(contract.session_id, dispute_key);
    DisputeVerdictV2::OperatorSlashed(SlashReasonV2::AuthenticatedEquivocation)
}

// ---------------------------------------------------------------------------
// Authenticated Data-Availability Dispute Evaluator (Chain-Derived Deadlines)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn evaluate_da_dispute_v2(
    contract: &DisputeContractV2,
    chain: &mut ChainStateTracker,
    header: &BatchCommitmentHeader,
    committed_batch_root: &[u8; 32],
    req: &SignedDaRequestV2,
    resp: Option<&SignedDaResponseV2>,
    program: &ProgramImageV2,
    spec: &SparkVerifierSpec,
) -> DisputeVerdictV2 {
    if header.recompute_root() != header.batch_commitment_root
        || &header.batch_commitment_root != committed_batch_root
    {
        return DisputeVerdictV2::ChallengeRejected(
            ChallengerRejectionReasonV2::MalformedBatchHeader,
        );
    }
    let req_id = req.envelope_id();
    if chain.is_settled_on_active_chain(&contract.session_id, &req_id) {
        return DisputeVerdictV2::ChallengeRejected(ChallengerRejectionReasonV2::ReplayedDispute);
    }
    if let Err(rej) = req.verify_authenticated(contract, DisputeRole::Challenger) {
        return DisputeVerdictV2::ChallengeRejected(rej);
    }
    if req.payload.batch_commitment_root != *committed_batch_root
        || req.payload.shard_index != contract.shard_index
        || req.payload.shard_index >= header.shard_count
    {
        return DisputeVerdictV2::ChallengeRejected(
            ChallengerRejectionReasonV2::OutOfRangeChallengeIndex,
        );
    }

    // Deadline strictly derived from active canonical chain confirmation of `req_id`!
    let deadline_height = match chain.chain_derived_deadline(&req_id, contract.da_window_blocks) {
        Ok(h) => h,
        Err(rej) => return DisputeVerdictV2::ChallengeRejected(rej),
    };

    let Some(r) = resp else {
        if chain.tip_height() < deadline_height {
            return DisputeVerdictV2::ChallengeRejected(
                ChallengerRejectionReasonV2::DeadlineNotExpired,
            );
        }
        chain.mark_settled_at_tip(contract.session_id, req_id);
        return DisputeVerdictV2::OperatorSlashed(SlashReasonV2::DataAvailabilityNoResponseTimeout);
    };

    // Authenticate operator signature on response FIRST!
    // If invalid, challenger forged an unauthenticated response -> reject challenge, DO NOT SLASH!
    if r.verify_authenticated(contract, DisputeRole::Operator).is_err()
        || r.payload.request_envelope_id != req_id
    {
        return DisputeVerdictV2::ChallengeRejected(
            ChallengerRejectionReasonV2::BogusChallengerOpening,
        );
    }
    let resp_id = r.envelope_id();
    let Some(resp_anchor) = chain.active_confirmation(&resp_id) else {
        return DisputeVerdictV2::ChallengeRejected(
            ChallengerRejectionReasonV2::EvidenceUnavailableOnActiveChain,
        );
    };
    if resp_anchor.height > deadline_height {
        chain.mark_settled_at_tip(contract.session_id, req_id);
        return DisputeVerdictV2::OperatorSlashed(SlashReasonV2::DataAvailabilityNoResponseTimeout);
    }

    // Operator signed a timely response; now verify its Merkle inclusion & proof integrity.
    // Any forged data or missing bytes inside the operator's signed response slashes as ForgedResponse!
    let leaf = &r.payload.leaf;
    if leaf.batch_id != header.batch_id
        || leaf.shard_index != contract.shard_index
        || leaf.vk_sha256 != contract.vk_sha256
        || !verify_merkle_inclusion(
            leaf.leaf_hash(),
            leaf.shard_index as usize,
            &r.payload.shard_merkle_path,
            header.shard_merkle_root,
        )
    {
        chain.mark_settled_at_tip(contract.session_id, req_id);
        return DisputeVerdictV2::OperatorSlashed(SlashReasonV2::DataAvailabilityForgedResponse);
    }
    let (Some(proof_bytes), Some(pub_bytes)) =
        (&r.payload.proof_bytes, &r.payload.public_inputs_bytes)
    else {
        chain.mark_settled_at_tip(contract.session_id, req_id);
        return DisputeVerdictV2::OperatorSlashed(SlashReasonV2::DataAvailabilityForgedResponse);
    };
    let got_proof_sha: [u8; 32] = Sha256::digest(proof_bytes).into();
    let got_pub_sha: [u8; 32] = Sha256::digest(pub_bytes).into();
    if got_proof_sha != leaf.proof_sha256 || got_pub_sha != leaf.public_inputs_sha256 {
        chain.mark_settled_at_tip(contract.session_id, req_id);
        return DisputeVerdictV2::OperatorSlashed(SlashReasonV2::DataAvailabilityForgedResponse);
    }
    match verify_pinned_spark_proof_v2(program, spec, proof_bytes, pub_bytes, CapturePolicyV2::None)
    {
        Ok(run) if run.summary.accepted => {
            chain.mark_settled_at_tip(contract.session_id, req_id);
            DisputeVerdictV2::OperatorHonest
        }
        _ => {
            chain.mark_settled_at_tip(contract.session_id, req_id);
            DisputeVerdictV2::OperatorSlashed(SlashReasonV2::DataAvailabilityForgedResponse)
        }
    }
}

// ---------------------------------------------------------------------------
// Authenticated Interactive Bisection Session V2 (Endpoint-Bound, 1-Step Ready)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BisectionPhaseV2 {
    AwaitingOperatorMidpoint,
    AwaitingChallengerChoice { mid_index: u32, mid_hash: [u8; 32] },
    IsolatedSingleStep {
        step_index: u32,
        prev_state_hash: [u8; 32],
        claimed_next_state_hash: [u8; 32],
    },
    Settled,
}

#[derive(Clone, Debug)]
pub struct AuthenticatedBisectionSessionV2 {
    pub contract: DisputeContractV2,
    pub committed_root: [u8; 32],
    pub total_steps: u32,
    pub lo: u32,
    pub hi: u32,
    pub lo_hash: [u8; 32],
    pub hi_hash: [u8; 32],
    pub round: u32,
    pub phase: BisectionPhaseV2,
    pub last_turn_event_id: [u8; 32],
    pub used_nonces: BTreeSet<(u8, u64)>,
}

impl AuthenticatedBisectionSessionV2 {
    /// Open an authenticated bisection session from a signed operator assertion confirmed on
    /// the active canonical chain! Verifies BOTH endpoints (`0` and `total_steps`), exact tree
    /// size (`total_steps + 1`), initial binding, terminal acceptance, and immediately resolves
    /// 1-step intervals (`total_steps == 1`)!
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        contract: DisputeContractV2,
        chain: &mut ChainStateTracker,
        program: &ProgramImageV2,
        public_inputs: &[u32],
        proof_tape_root: [u8; 32],
        proof_len: u32,
        raw_word_len: u32,
        assertion: &SignedOperatorAssertionV2,
    ) -> Result<Self, DisputeVerdictV2> {
        let dispute_key = tagged_hash("WHIR-TRACE-04B/bisect-session/v2", &contract.session_id);
        if chain.is_settled_on_active_chain(&contract.session_id, &dispute_key) {
            return Err(DisputeVerdictV2::ChallengeRejected(
                ChallengerRejectionReasonV2::ReplayedDispute,
            ));
        }
        if let Err(rej) = assertion.verify_authenticated(&contract, DisputeRole::Operator) {
            return Err(DisputeVerdictV2::ChallengeRejected(rej));
        }
        let assert_id = assertion.envelope_id();
        if chain.active_confirmation(&assert_id).is_none() {
            return Err(DisputeVerdictV2::ChallengeRejected(
                ChallengerRejectionReasonV2::EvidenceUnavailableOnActiveChain,
            ));
        }
        let p = &assertion.payload;
        if p.total_steps == 0
            || p.total_steps > program.descriptor.max_steps
            || assertion.meta.committed_root != p.checkpoint_merkle_root
            || assertion.meta.total_steps != p.total_steps
        {
            chain.mark_settled_at_tip(contract.session_id, dispute_key);
            return Err(DisputeVerdictV2::OperatorSlashed(
                SlashReasonV2::ForgedInitialOrTerminalEndpoint,
            ));
        }
        let leaf_count = p.total_steps + 1;
        let init_hash = p.initial_header.state_hash();
        let final_hash = p.final_header.state_hash();

        let init_binding_ok = verify_initial_header_v2(
            program,
            public_inputs,
            proof_tape_root,
            proof_len,
            raw_word_len,
            &p.initial_header,
        );
        let init_merkle_ok = verify_exact_size_indexed_merkle_opening(
            init_hash,
            0,
            leaf_count,
            &p.initial_merkle_path,
            p.checkpoint_merkle_root,
        );
        let final_accept_ok = verify_terminal_acceptance_v2(
            program,
            &proof_tape_root,
            &p.initial_header.statement_vk_root,
            &p.final_header,
        );
        let final_merkle_ok = verify_exact_size_indexed_merkle_opening(
            final_hash,
            p.total_steps,
            leaf_count,
            &p.final_merkle_path,
            p.checkpoint_merkle_root,
        );
        if !(init_binding_ok && init_merkle_ok && final_accept_ok && final_merkle_ok) {
            chain.mark_settled_at_tip(contract.session_id, dispute_key);
            return Err(DisputeVerdictV2::OperatorSlashed(
                SlashReasonV2::ForgedInitialOrTerminalEndpoint,
            ));
        }

        let phase = if p.total_steps == 1 {
            BisectionPhaseV2::IsolatedSingleStep {
                step_index: 0,
                prev_state_hash: init_hash,
                claimed_next_state_hash: final_hash,
            }
        } else {
            BisectionPhaseV2::AwaitingOperatorMidpoint
        };
        let mut used_nonces = BTreeSet::new();
        used_nonces.insert((DisputeRole::Operator as u8, assertion.meta.nonce));

        Ok(Self {
            contract,
            committed_root: p.checkpoint_merkle_root,
            total_steps: p.total_steps,
            lo: 0,
            hi: p.total_steps,
            lo_hash: init_hash,
            hi_hash: final_hash,
            round: 0,
            phase,
            last_turn_event_id: assert_id,
            used_nonces,
        })
    }

    pub fn expected_mid(&self) -> u32 {
        self.lo + (self.hi - self.lo) / 2
    }

    /// Process a signed operator midpoint turn with chain-derived deadline & exact indexed Merkle proof.
    pub fn apply_operator_midpoint(
        &mut self,
        chain: &mut ChainStateTracker,
        msg: &SignedOperatorMidpointV2,
    ) -> Result<(), DisputeVerdictV2> {
        if self.phase != BisectionPhaseV2::AwaitingOperatorMidpoint {
            return Err(DisputeVerdictV2::ChallengeRejected(
                ChallengerRejectionReasonV2::InvalidProtocolState,
            ));
        }
        if let Err(rej) = msg.verify_authenticated(&self.contract, DisputeRole::Operator) {
            return Err(DisputeVerdictV2::ChallengeRejected(rej));
        }
        if self
            .used_nonces
            .contains(&(DisputeRole::Operator as u8, msg.meta.nonce))
        {
            return Err(DisputeVerdictV2::ChallengeRejected(
                ChallengerRejectionReasonV2::ReplayedDispute,
            ));
        }
        let deadline = match chain.chain_derived_deadline(
            &self.last_turn_event_id,
            self.contract.operator_turn_window_blocks,
        ) {
            Ok(d) => d,
            Err(rej) => return Err(DisputeVerdictV2::ChallengeRejected(rej)),
        };
        let ev_id = msg.envelope_id();
        let Some(anchor) = chain.active_confirmation(&ev_id) else {
            return Err(DisputeVerdictV2::ChallengeRejected(
                ChallengerRejectionReasonV2::EvidenceUnavailableOnActiveChain,
            ));
        };
        let dispute_key =
            tagged_hash("WHIR-TRACE-04B/bisect-session/v2", &self.contract.session_id);
        if anchor.height > deadline {
            self.phase = BisectionPhaseV2::Settled;
            chain.mark_settled_at_tip(self.contract.session_id, dispute_key);
            return Err(DisputeVerdictV2::OperatorSlashed(
                SlashReasonV2::OperatorTurnTimeout,
            ));
        }

        let exp_mid = self.expected_mid();
        let meta_ok = msg.meta.committed_root == self.committed_root
            && msg.meta.total_steps == self.total_steps
            && msg.meta.interval_lo == self.lo
            && msg.meta.interval_hi == self.hi
            && msg.meta.round == self.round
            && msg.payload.mid_index == exp_mid;
        let merkle_ok = verify_exact_size_indexed_merkle_opening(
            msg.payload.mid_state_hash,
            exp_mid,
            self.total_steps + 1,
            &msg.payload.merkle_path,
            self.committed_root,
        );
        if !(meta_ok && merkle_ok) {
            self.phase = BisectionPhaseV2::Settled;
            chain.mark_settled_at_tip(self.contract.session_id, dispute_key);
            return Err(DisputeVerdictV2::OperatorSlashed(
                SlashReasonV2::ForgedBisectionResponse,
            ));
        }
        self.used_nonces
            .insert((DisputeRole::Operator as u8, msg.meta.nonce));
        self.last_turn_event_id = ev_id;
        self.phase = BisectionPhaseV2::AwaitingChallengerChoice {
            mid_index: exp_mid,
            mid_hash: msg.payload.mid_state_hash,
        };
        Ok(())
    }

    /// Process a signed challenger branch selection. Bogus challenger messages are rejected
    /// WITHOUT slashing an honest operator!
    pub fn apply_challenger_choice(
        &mut self,
        chain: &mut ChainStateTracker,
        msg: &SignedChallengerChoiceV2,
    ) -> Result<(), DisputeVerdictV2> {
        let BisectionPhaseV2::AwaitingChallengerChoice {
            mid_index,
            mid_hash,
        } = self.phase
        else {
            return Err(DisputeVerdictV2::ChallengeRejected(
                ChallengerRejectionReasonV2::InvalidProtocolState,
            ));
        };
        if let Err(rej) = msg.verify_authenticated(&self.contract, DisputeRole::Challenger) {
            return Err(DisputeVerdictV2::ChallengeRejected(rej));
        }
        if self
            .used_nonces
            .contains(&(DisputeRole::Challenger as u8, msg.meta.nonce))
        {
            return Err(DisputeVerdictV2::ChallengeRejected(
                ChallengerRejectionReasonV2::ReplayedDispute,
            ));
        }
        let deadline = match chain.chain_derived_deadline(
            &self.last_turn_event_id,
            self.contract.challenger_turn_window_blocks,
        ) {
            Ok(d) => d,
            Err(rej) => return Err(DisputeVerdictV2::ChallengeRejected(rej)),
        };
        let ev_id = msg.envelope_id();
        let Some(anchor) = chain.active_confirmation(&ev_id) else {
            return Err(DisputeVerdictV2::ChallengeRejected(
                ChallengerRejectionReasonV2::EvidenceUnavailableOnActiveChain,
            ));
        };
        if anchor.height > deadline {
            self.phase = BisectionPhaseV2::Settled;
            let dispute_key =
                tagged_hash("WHIR-TRACE-04B/bisect-session/v2", &self.contract.session_id);
            chain.mark_settled_at_tip(self.contract.session_id, dispute_key);
            return Err(DisputeVerdictV2::ChallengerTimedOutOperatorHonest);
        }
        if msg.meta.committed_root != self.committed_root
            || msg.meta.total_steps != self.total_steps
            || msg.meta.interval_lo != self.lo
            || msg.meta.interval_hi != self.hi
            || msg.meta.round != self.round
            || msg.payload.mid_index != mid_index
        {
            return Err(DisputeVerdictV2::ChallengeRejected(
                ChallengerRejectionReasonV2::BogusChallengerOpening,
            ));
        }

        if msg.payload.take_left {
            self.hi = mid_index;
            self.hi_hash = mid_hash;
        } else {
            self.lo = mid_index;
            self.lo_hash = mid_hash;
        }
        self.round += 1;
        self.used_nonces
            .insert((DisputeRole::Challenger as u8, msg.meta.nonce));
        self.last_turn_event_id = ev_id;
        if self.hi == self.lo + 1 {
            self.phase = BisectionPhaseV2::IsolatedSingleStep {
                step_index: self.lo,
                prev_state_hash: self.lo_hash,
                claimed_next_state_hash: self.hi_hash,
            };
        } else {
            self.phase = BisectionPhaseV2::AwaitingOperatorMidpoint;
        }
        Ok(())
    }

    /// Evaluate a timeout claim strictly against the chain-derived deadline!
    pub fn claim_turn_timeout(&mut self, chain: &mut ChainStateTracker) -> DisputeVerdictV2 {
        let dispute_key =
            tagged_hash("WHIR-TRACE-04B/bisect-session/v2", &self.contract.session_id);
        match self.phase {
            BisectionPhaseV2::AwaitingOperatorMidpoint => {
                let deadline = match chain.chain_derived_deadline(
                    &self.last_turn_event_id,
                    self.contract.operator_turn_window_blocks,
                ) {
                    Ok(d) => d,
                    Err(rej) => return DisputeVerdictV2::ChallengeRejected(rej),
                };
                if chain.tip_height() < deadline {
                    return DisputeVerdictV2::ChallengeRejected(
                        ChallengerRejectionReasonV2::DeadlineNotExpired,
                    );
                }
                self.phase = BisectionPhaseV2::Settled;
                chain.mark_settled_at_tip(self.contract.session_id, dispute_key);
                DisputeVerdictV2::OperatorSlashed(SlashReasonV2::OperatorTurnTimeout)
            }
            BisectionPhaseV2::AwaitingChallengerChoice { .. } => {
                let deadline = match chain.chain_derived_deadline(
                    &self.last_turn_event_id,
                    self.contract.challenger_turn_window_blocks,
                ) {
                    Ok(d) => d,
                    Err(rej) => return DisputeVerdictV2::ChallengeRejected(rej),
                };
                if chain.tip_height() < deadline {
                    return DisputeVerdictV2::ChallengeRejected(
                        ChallengerRejectionReasonV2::DeadlineNotExpired,
                    );
                }
                self.phase = BisectionPhaseV2::Settled;
                chain.mark_settled_at_tip(self.contract.session_id, dispute_key);
                DisputeVerdictV2::ChallengerTimedOutOperatorHonest
            }
            _ => DisputeVerdictV2::ChallengeRejected(
                ChallengerRejectionReasonV2::InvalidProtocolState,
            ),
        }
    }

    /// Adjudicate the isolated 1-step transition `(lo, lo + 1)` using Trace-VM V2 instruction-
    /// authenticated native + (optional) BitVM3 circuit verification!
    pub fn adjudicate_isolated_step_v2(
        &mut self,
        chain: &mut ChainStateTracker,
        program: &ProgramImageV2,
        witness: Option<&StepWitnessV2>,
        verify_with_circuit: bool,
    ) -> DisputeVerdictV2 {
        let BisectionPhaseV2::IsolatedSingleStep {
            step_index,
            prev_state_hash,
            claimed_next_state_hash,
        } = self.phase
        else {
            return DisputeVerdictV2::ChallengeRejected(
                ChallengerRejectionReasonV2::InvalidProtocolState,
            );
        };
        let dispute_key =
            tagged_hash("WHIR-TRACE-04B/bisect-session/v2", &self.contract.session_id);
        let Some(w) = witness else {
            self.phase = BisectionPhaseV2::Settled;
            chain.mark_settled_at_tip(self.contract.session_id, dispute_key);
            return DisputeVerdictV2::OperatorSlashed(SlashReasonV2::InvalidV2StepTransition);
        };
        let prog_bound = w.prev.step_index == step_index
            && w.prev.program_id == self.contract.program_id
            && w.prev.program_id == program.program_id
            && w.prev.code_root == self.contract.code_root
            && w.prev.code_root == program.descriptor.code_root;
        let native_ok = prog_bound
            && verify_step_v2_native(&prev_state_hash, &claimed_next_state_hash, w);
        let ok = if verify_with_circuit {
            let circuit_ok =
                prog_bound && eval_step_circuit_v2_plain(&prev_state_hash, &claimed_next_state_hash, w);
            assert_eq!(native_ok, circuit_ok, "V2 adjudicator native/circuit parity mismatch");
            native_ok && circuit_ok
        } else {
            native_ok
        };

        self.phase = BisectionPhaseV2::Settled;
        chain.mark_settled_at_tip(self.contract.session_id, dispute_key);
        if ok {
            DisputeVerdictV2::OperatorHonest
        } else {
            DisputeVerdictV2::OperatorSlashed(SlashReasonV2::InvalidV2StepTransition)
        }
    }
}
