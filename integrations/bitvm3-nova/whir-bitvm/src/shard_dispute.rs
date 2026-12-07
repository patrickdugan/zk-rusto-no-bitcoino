//! Versioned ordered batch commitments (`whir-bitvm-batch-commitment/v1`) and selective BitVM3
//! dispute protocols against individual shard proofs, data availability, and continuity edges.
//!
//! Bit-for-bit identical hashing to `scripts/whir_proving_shards.py::compute_batch_commitment_v1`.
//! Every leaf and dispute statement binds:
//! - shard index & row span (`shard_index`, `start_row`, `end_row`, `k`),
//! - canonical batch identity (`batch_id`),
//! - verifier profile & shared verifying key (`verifier_profile_hash`, `vk_sha256`),
//! - public inputs commitment (`public_inputs_sha256`) & decoded boundary state,
//! - proof commitment (`proof_sha256`), and
//! - adjacent state commitments (`prev_state_commitment`, `next_state_commitment`).

use std::collections::BTreeMap;

use garbled_snark_verifier::{CircuitContext, WireId};
use m12_gates::{self as g, W};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    bitvm3::{merkle_prove_from_leaves, merkle_root_from_leaves},
    fast_field as ff,
};

pub const BATCH_COMMITMENT_VERSION: u32 = 1;

// ---------------------------------------------------------------------------
// Exact binary SHA-256 commitment primitives (cross-verified with Python)
// ---------------------------------------------------------------------------

pub fn compute_batch_id_v1(
    journal_sha256: &[u8; 32],
    initial_chain: &[u8; 32],
    final_chain: &[u8; 32],
    total_rows: u32,
    final_totals: [u64; 3],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"WHIR-SHARD-02/batch-id/v1");
    h.update(journal_sha256);
    h.update(initial_chain);
    h.update(final_chain);
    h.update(total_rows.to_le_bytes());
    for t in final_totals {
        h.update(t.to_le_bytes());
    }
    h.finalize().into()
}

pub fn compute_verifier_profile_hash_v1(
    gc_tuned: bool,
    security_bits: u32,
    anchor_vk_sha256: &[u8; 32],
    shard_vk_by_k: &BTreeMap<u32, [u8; 32]>,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"WHIR-SHARD-02/verifier-profile/v1");
    h.update([u8::from(gc_tuned)]);
    h.update(security_bits.to_le_bytes());
    h.update(anchor_vk_sha256);
    h.update((shard_vk_by_k.len() as u32).to_le_bytes());
    for (&k, vk_sha) in shard_vk_by_k {
        h.update(k.to_le_bytes());
        h.update(vk_sha);
    }
    h.finalize().into()
}

pub fn compute_state_commitment(chain: &[u8; 32], totals: [u64; 3]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"WHIR-SHARD-02/state-commit/v1");
    h.update(chain);
    for t in totals {
        h.update(t.to_le_bytes());
    }
    h.finalize().into()
}

pub fn compute_transcript_shas_root(transcript_shas: &[[u8; 32]]) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = transcript_shas
        .iter()
        .enumerate()
        .map(|(off, sha)| {
            let mut h = Sha256::new();
            h.update([0x03u8]);
            h.update((off as u32).to_le_bytes());
            h.update(sha);
            h.finalize().into()
        })
        .collect();
    merkle_root_from_leaves(&leaves)
}

pub fn verify_merkle_inclusion(
    leaf: [u8; 32],
    leaf_idx: usize,
    path: &[[u8; 32]],
    expected_root: [u8; 32],
) -> bool {
    let mut cur = leaf;
    let mut idx = leaf_idx;
    for sib in path {
        let mut h = Sha256::new();
        h.update([0x01u8]);
        if idx % 2 == 0 {
            h.update(cur);
            h.update(sib);
        } else {
            h.update(sib);
            h.update(cur);
        }
        cur = h.finalize().into();
        idx /= 2;
    }
    cur == expected_root
}

// ---------------------------------------------------------------------------
// Committed Leaf Types & Ordered Batch Commitment Root
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorCommitmentLeaf {
    pub batch_id: [u8; 32],
    pub verifier_profile_hash: [u8; 32],
    pub vk_sha256: [u8; 32],
    pub proof_sha256: [u8; 32],
    pub public_inputs_sha256: [u8; 32],
    pub journal_sha256: [u8; 32],
    pub initial_chain: [u8; 32],
    pub total_rows: u32,
    pub final_totals: [u64; 3],
}

impl AnchorCommitmentLeaf {
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"WHIR-SHARD-02/anchor-leaf/v1");
        h.update(self.batch_id);
        h.update(self.verifier_profile_hash);
        h.update(self.vk_sha256);
        h.update(self.proof_sha256);
        h.update(self.public_inputs_sha256);
        h.update(self.journal_sha256);
        h.update(self.initial_chain);
        h.update(self.total_rows.to_le_bytes());
        for t in self.final_totals {
            h.update(t.to_le_bytes());
        }
        h.finalize().into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardCommitmentLeaf {
    pub batch_id: [u8; 32],
    pub shard_index: u32,
    pub start_row: u32,
    pub end_row: u32,
    pub k: u32,
    pub verifier_profile_hash: [u8; 32],
    pub vk_sha256: [u8; 32],
    pub proof_sha256: [u8; 32],
    pub public_inputs_sha256: [u8; 32],
    pub start_chain: [u8; 32],
    pub end_chain: [u8; 32],
    pub start_totals: [u64; 3],
    pub end_totals: [u64; 3],
    pub transcript_shas_root: [u8; 32],
}

impl ShardCommitmentLeaf {
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"WHIR-SHARD-02/shard-leaf/v1");
        h.update(self.batch_id);
        h.update(self.shard_index.to_le_bytes());
        h.update(self.start_row.to_le_bytes());
        h.update(self.end_row.to_le_bytes());
        h.update(self.k.to_le_bytes());
        h.update(self.verifier_profile_hash);
        h.update(self.vk_sha256);
        h.update(self.proof_sha256);
        h.update(self.public_inputs_sha256);
        h.update(self.start_chain);
        h.update(self.end_chain);
        for t in self.start_totals {
            h.update(t.to_le_bytes());
        }
        for t in self.end_totals {
            h.update(t.to_le_bytes());
        }
        h.update(self.transcript_shas_root);
        h.finalize().into()
    }
}

/// Edge kind: `0` = Entry (anchor -> shard 0), `1` = Internal (shard e-1 -> shard e),
/// `2` = Exit (shard S-1 -> final batch/anchor state).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ContinuityEdgeKind {
    Entry = 0,
    Internal = 1,
    Exit = 2,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinuityEdgeLeaf {
    pub batch_id: [u8; 32],
    pub edge_index: u32,
    pub kind: ContinuityEdgeKind,
    pub left_chain: [u8; 32],
    pub right_chain: [u8; 32],
    pub left_totals: [u64; 3],
    pub right_totals: [u64; 3],
}

impl ContinuityEdgeLeaf {
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"WHIR-SHARD-02/edge-leaf/v1");
        h.update(self.batch_id);
        h.update(self.edge_index.to_le_bytes());
        h.update([self.kind as u8]);
        h.update(self.left_chain);
        h.update(self.right_chain);
        for t in self.left_totals {
            h.update(t.to_le_bytes());
        }
        for t in self.right_totals {
            h.update(t.to_le_bytes());
        }
        h.finalize().into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchCommitmentHeader {
    pub version: u32,
    pub batch_id: [u8; 32],
    pub verifier_profile_hash: [u8; 32],
    pub total_rows: u32,
    pub k: u32,
    pub shard_count: u32,
    pub final_chain: [u8; 32],
    pub anchor_leaf_hash: [u8; 32],
    pub shard_merkle_root: [u8; 32],
    pub edge_merkle_root: [u8; 32],
    pub batch_commitment_root: [u8; 32],
}

impl BatchCommitmentHeader {
    pub fn recompute_root(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"WHIR-SHARD-02/batch-root/v1");
        h.update(self.version.to_le_bytes());
        h.update(self.batch_id);
        h.update(self.verifier_profile_hash);
        h.update(self.total_rows.to_le_bytes());
        h.update(self.k.to_le_bytes());
        h.update(self.shard_count.to_le_bytes());
        h.update(self.anchor_leaf_hash);
        h.update(self.shard_merkle_root);
        h.update(self.edge_merkle_root);
        h.finalize().into()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchCommitmentV1 {
    pub header: BatchCommitmentHeader,
    pub anchor: AnchorCommitmentLeaf,
    pub shards: Vec<ShardCommitmentLeaf>,
    pub edges: Vec<ContinuityEdgeLeaf>,
    pub shard_leaf_hashes: Vec<[u8; 32]>,
    pub edge_leaf_hashes: Vec<[u8; 32]>,
}

impl BatchCommitmentV1 {
    /// Build a versioned ordered commitment from anchor + ordered shards.
    /// Does NOT silently repair broken continuity; records the exact asserted edges so
    /// malicious operators committing inconsistent shards can be deterministically challenged!
    pub fn commit(
        anchor: AnchorCommitmentLeaf,
        shards: Vec<ShardCommitmentLeaf>,
        k: u32,
        final_chain: [u8; 32],
    ) -> Self {
        let batch_id = anchor.batch_id;
        let verifier_profile_hash = anchor.verifier_profile_hash;
        let total_rows = anchor.total_rows;
        let s_count = shards.len();
        let shard_leaf_hashes: Vec<[u8; 32]> = shards.iter().map(|s| s.leaf_hash()).collect();

        let mut edges = Vec::with_capacity(s_count + 1);
        for e_idx in 0..=s_count {
            let edge = if s_count == 0 {
                ContinuityEdgeLeaf {
                    batch_id,
                    edge_index: 0,
                    kind: ContinuityEdgeKind::Exit,
                    left_chain: anchor.initial_chain,
                    right_chain: final_chain,
                    left_totals: [0, 0, 0],
                    right_totals: anchor.final_totals,
                }
            } else if e_idx == 0 {
                ContinuityEdgeLeaf {
                    batch_id,
                    edge_index: 0,
                    kind: ContinuityEdgeKind::Entry,
                    left_chain: anchor.initial_chain,
                    right_chain: shards[0].start_chain,
                    left_totals: [0, 0, 0],
                    right_totals: shards[0].start_totals,
                }
            } else if e_idx < s_count {
                ContinuityEdgeLeaf {
                    batch_id,
                    edge_index: e_idx as u32,
                    kind: ContinuityEdgeKind::Internal,
                    left_chain: shards[e_idx - 1].end_chain,
                    right_chain: shards[e_idx].start_chain,
                    left_totals: shards[e_idx - 1].end_totals,
                    right_totals: shards[e_idx].start_totals,
                }
            } else {
                ContinuityEdgeLeaf {
                    batch_id,
                    edge_index: e_idx as u32,
                    kind: ContinuityEdgeKind::Exit,
                    left_chain: shards[s_count - 1].end_chain,
                    right_chain: final_chain,
                    left_totals: shards[s_count - 1].end_totals,
                    right_totals: anchor.final_totals,
                }
            };
            edges.push(edge);
        }

        let edge_leaf_hashes: Vec<[u8; 32]> = edges.iter().map(|e| e.leaf_hash()).collect();
        let anchor_leaf_hash = anchor.leaf_hash();
        let shard_merkle_root = merkle_root_from_leaves(&shard_leaf_hashes);
        let edge_merkle_root = merkle_root_from_leaves(&edge_leaf_hashes);

        let mut header = BatchCommitmentHeader {
            version: BATCH_COMMITMENT_VERSION,
            batch_id,
            verifier_profile_hash,
            total_rows,
            k,
            shard_count: s_count as u32,
            final_chain,
            anchor_leaf_hash,
            shard_merkle_root,
            edge_merkle_root,
            batch_commitment_root: [0u8; 32],
        };
        header.batch_commitment_root = header.recompute_root();

        Self {
            header,
            anchor,
            shards,
            edges,
            shard_leaf_hashes,
            edge_leaf_hashes,
        }
    }

    pub fn prove_shard(&self, shard_index: usize) -> Vec<[u8; 32]> {
        merkle_prove_from_leaves(&self.shard_leaf_hashes, shard_index)
    }

    pub fn prove_edge(&self, edge_index: usize) -> Vec<[u8; 32]> {
        merkle_prove_from_leaves(&self.edge_leaf_hashes, edge_index)
    }
}

// ---------------------------------------------------------------------------
// Selective BitVM3 Disputes: DA, Continuity Edges, and Single-Shard Proofs
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlashReason {
    InvalidHeaderRoot,
    InvalidMerkleInclusion,
    UnavailableShardData,
    OmissionOrRowSpanMismatch,
    DuplicationOrReordering,
    CrossBatchSubstitution,
    VerifierProfileMismatch,
    ConflictingEndpoints,
    IncorrectTotals,
    PublicInputsMismatch,
    InvalidShardProof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisputeVerdict {
    OperatorHonest,
    OperatorSlashed(SlashReason),
}

/// 1. Data-availability challenge against a single committed shard slot `shard_index`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DataAvailabilityResponse {
    pub shard_index: usize,
    pub leaf: ShardCommitmentLeaf,
    pub shard_merkle_path: Vec<[u8; 32]>,
    pub proof_bytes: Option<Vec<u8>>,
    pub public_inputs_bytes: Option<Vec<u8>>,
    /// Decoded canonical bytes from `public_inputs_bytes` (or `None` if unavailable/malformed).
    pub decoded_public_u8: Option<Vec<u8>>,
}

pub fn verify_data_availability_challenge(
    header: &BatchCommitmentHeader,
    resp: &DataAvailabilityResponse,
) -> DisputeVerdict {
    if header.recompute_root() != header.batch_commitment_root {
        return DisputeVerdict::OperatorSlashed(SlashReason::InvalidHeaderRoot);
    }
    if resp.shard_index >= header.shard_count as usize {
        return DisputeVerdict::OperatorSlashed(SlashReason::OmissionOrRowSpanMismatch);
    }
    if !verify_merkle_inclusion(
        resp.leaf.leaf_hash(),
        resp.shard_index,
        &resp.shard_merkle_path,
        header.shard_merkle_root,
    ) {
        return DisputeVerdict::OperatorSlashed(SlashReason::InvalidMerkleInclusion);
    }
    if resp.leaf.batch_id != header.batch_id {
        return DisputeVerdict::OperatorSlashed(SlashReason::CrossBatchSubstitution);
    }
    if resp.leaf.shard_index != resp.shard_index as u32 {
        return DisputeVerdict::OperatorSlashed(SlashReason::DuplicationOrReordering);
    }
    if resp.leaf.verifier_profile_hash != header.verifier_profile_hash {
        return DisputeVerdict::OperatorSlashed(SlashReason::VerifierProfileMismatch);
    }
    let (Some(proof_bytes), Some(pub_bytes)) = (&resp.proof_bytes, &resp.public_inputs_bytes) else {
        return DisputeVerdict::OperatorSlashed(SlashReason::UnavailableShardData);
    };
    let got_proof_sha: [u8; 32] = Sha256::digest(proof_bytes).into();
    let got_pub_sha: [u8; 32] = Sha256::digest(pub_bytes).into();
    if got_proof_sha != resp.leaf.proof_sha256 || got_pub_sha != resp.leaf.public_inputs_sha256 {
        return DisputeVerdict::OperatorSlashed(SlashReason::UnavailableShardData);
    }
    if let Some(ref pub_u8) = resp.decoded_public_u8 {
        if !verify_decoded_shard_public_bytes(&resp.leaf, pub_u8) {
            return DisputeVerdict::OperatorSlashed(SlashReason::PublicInputsMismatch);
        }
    }
    DisputeVerdict::OperatorHonest
}

pub fn verify_decoded_shard_public_bytes(leaf: &ShardCommitmentLeaf, pub_u8: &[u8]) -> bool {
    let expected_len = 112 + 32 * (leaf.k as usize);
    if pub_u8.len() != expected_len {
        return false;
    }
    if pub_u8[0..32] != leaf.start_chain || pub_u8[32..64] != leaf.end_chain {
        return false;
    }
    let st = [
        u64::from_le_bytes(pub_u8[64..72].try_into().unwrap()),
        u64::from_le_bytes(pub_u8[72..80].try_into().unwrap()),
        u64::from_le_bytes(pub_u8[80..88].try_into().unwrap()),
    ];
    let et = [
        u64::from_le_bytes(pub_u8[88..96].try_into().unwrap()),
        u64::from_le_bytes(pub_u8[96..104].try_into().unwrap()),
        u64::from_le_bytes(pub_u8[104..112].try_into().unwrap()),
    ];
    if st != leaf.start_totals || et != leaf.end_totals {
        return false;
    }
    let shas: Vec<[u8; 32]> = (0..leaf.k as usize)
        .map(|i| pub_u8[112 + i * 32..112 + (i + 1) * 32].try_into().unwrap())
        .collect();
    compute_transcript_shas_root(&shas) == leaf.transcript_shas_root
}

/// 2. Selective O(1) continuity-edge dispute (no SNARK needed!).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ContinuityEdgeEvidence {
    Entry {
        anchor: AnchorCommitmentLeaf,
        first_shard: ShardCommitmentLeaf,
        first_shard_path: Vec<[u8; 32]>,
    },
    Internal {
        edge_index: usize,
        left_shard: ShardCommitmentLeaf,
        left_path: Vec<[u8; 32]>,
        right_shard: ShardCommitmentLeaf,
        right_path: Vec<[u8; 32]>,
    },
    Exit {
        last_shard: ShardCommitmentLeaf,
        last_shard_path: Vec<[u8; 32]>,
        anchor: AnchorCommitmentLeaf,
    },
}

pub fn verify_continuity_edge_dispute(
    header: &BatchCommitmentHeader,
    expected_vk_by_k: &BTreeMap<u32, [u8; 32]>,
    evidence: &ContinuityEdgeEvidence,
) -> DisputeVerdict {
    if header.recompute_root() != header.batch_commitment_root {
        return DisputeVerdict::OperatorSlashed(SlashReason::InvalidHeaderRoot);
    }
    if header.shard_count == 0 || header.total_rows == 0 {
        return DisputeVerdict::OperatorSlashed(SlashReason::OmissionOrRowSpanMismatch);
    }

    match evidence {
        ContinuityEdgeEvidence::Entry {
            anchor,
            first_shard,
            first_shard_path,
        } => {
            if anchor.leaf_hash() != header.anchor_leaf_hash {
                return DisputeVerdict::OperatorSlashed(SlashReason::InvalidMerkleInclusion);
            }
            if !verify_merkle_inclusion(
                first_shard.leaf_hash(),
                0,
                first_shard_path,
                header.shard_merkle_root,
            ) {
                return DisputeVerdict::OperatorSlashed(SlashReason::InvalidMerkleInclusion);
            }
            if anchor.batch_id != header.batch_id || first_shard.batch_id != header.batch_id {
                return DisputeVerdict::OperatorSlashed(SlashReason::CrossBatchSubstitution);
            }
            if first_shard.shard_index != 0 {
                return DisputeVerdict::OperatorSlashed(SlashReason::DuplicationOrReordering);
            }
            if first_shard.start_row != 0 || first_shard.end_row != first_shard.k {
                return DisputeVerdict::OperatorSlashed(SlashReason::OmissionOrRowSpanMismatch);
            }
            if first_shard.verifier_profile_hash != header.verifier_profile_hash
                || expected_vk_by_k.get(&first_shard.k) != Some(&first_shard.vk_sha256)
            {
                return DisputeVerdict::OperatorSlashed(SlashReason::VerifierProfileMismatch);
            }
            if first_shard.start_chain != anchor.initial_chain {
                return DisputeVerdict::OperatorSlashed(SlashReason::ConflictingEndpoints);
            }
            if first_shard.start_totals != [0, 0, 0] {
                return DisputeVerdict::OperatorSlashed(SlashReason::IncorrectTotals);
            }
            DisputeVerdict::OperatorHonest
        }
        ContinuityEdgeEvidence::Internal {
            edge_index,
            left_shard,
            left_path,
            right_shard,
            right_path,
        } => {
            let e = *edge_index;
            if e == 0 || e >= header.shard_count as usize {
                return DisputeVerdict::OperatorSlashed(SlashReason::OmissionOrRowSpanMismatch);
            }
            if !verify_merkle_inclusion(
                left_shard.leaf_hash(),
                e - 1,
                left_path,
                header.shard_merkle_root,
            ) || !verify_merkle_inclusion(
                right_shard.leaf_hash(),
                e,
                right_path,
                header.shard_merkle_root,
            ) {
                return DisputeVerdict::OperatorSlashed(SlashReason::InvalidMerkleInclusion);
            }
            if left_shard.batch_id != header.batch_id || right_shard.batch_id != header.batch_id {
                return DisputeVerdict::OperatorSlashed(SlashReason::CrossBatchSubstitution);
            }
            if left_shard.shard_index != (e - 1) as u32 || right_shard.shard_index != e as u32 {
                return DisputeVerdict::OperatorSlashed(SlashReason::DuplicationOrReordering);
            }
            // Identical proof/transcript root across adjacent slots with non-advancing span = duplication
            if left_shard.start_row == right_shard.start_row
                || left_shard.transcript_shas_root == right_shard.transcript_shas_root
            {
                return DisputeVerdict::OperatorSlashed(SlashReason::DuplicationOrReordering);
            }
            if left_shard.end_row != right_shard.start_row
                || left_shard.end_row - left_shard.start_row != left_shard.k
                || right_shard.end_row - right_shard.start_row != right_shard.k
            {
                return DisputeVerdict::OperatorSlashed(SlashReason::OmissionOrRowSpanMismatch);
            }
            if left_shard.verifier_profile_hash != header.verifier_profile_hash
                || right_shard.verifier_profile_hash != header.verifier_profile_hash
                || expected_vk_by_k.get(&left_shard.k) != Some(&left_shard.vk_sha256)
                || expected_vk_by_k.get(&right_shard.k) != Some(&right_shard.vk_sha256)
            {
                return DisputeVerdict::OperatorSlashed(SlashReason::VerifierProfileMismatch);
            }
            if left_shard.end_chain != right_shard.start_chain {
                return DisputeVerdict::OperatorSlashed(SlashReason::ConflictingEndpoints);
            }
            if left_shard.end_totals != right_shard.start_totals {
                return DisputeVerdict::OperatorSlashed(SlashReason::IncorrectTotals);
            }
            DisputeVerdict::OperatorHonest
        }
        ContinuityEdgeEvidence::Exit {
            last_shard,
            last_shard_path,
            anchor,
        } => {
            let last_idx = (header.shard_count - 1) as usize;
            if anchor.leaf_hash() != header.anchor_leaf_hash {
                return DisputeVerdict::OperatorSlashed(SlashReason::InvalidMerkleInclusion);
            }
            if !verify_merkle_inclusion(
                last_shard.leaf_hash(),
                last_idx,
                last_shard_path,
                header.shard_merkle_root,
            ) {
                return DisputeVerdict::OperatorSlashed(SlashReason::InvalidMerkleInclusion);
            }
            if anchor.batch_id != header.batch_id || last_shard.batch_id != header.batch_id {
                return DisputeVerdict::OperatorSlashed(SlashReason::CrossBatchSubstitution);
            }
            if last_shard.shard_index != last_idx as u32 {
                return DisputeVerdict::OperatorSlashed(SlashReason::DuplicationOrReordering);
            }
            if last_shard.end_row != header.total_rows || anchor.total_rows != header.total_rows {
                return DisputeVerdict::OperatorSlashed(SlashReason::OmissionOrRowSpanMismatch);
            }
            if last_shard.verifier_profile_hash != header.verifier_profile_hash
                || expected_vk_by_k.get(&last_shard.k) != Some(&last_shard.vk_sha256)
            {
                return DisputeVerdict::OperatorSlashed(SlashReason::VerifierProfileMismatch);
            }
            if last_shard.end_chain != header.final_chain {
                return DisputeVerdict::OperatorSlashed(SlashReason::ConflictingEndpoints);
            }
            if last_shard.end_totals != anchor.final_totals {
                return DisputeVerdict::OperatorSlashed(SlashReason::IncorrectTotals);
            }
            DisputeVerdict::OperatorHonest
        }
    }
}

/// 3. Selective BitVM3 single-shard proof dispute binding ALL 6 required statement dimensions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardDisputeBinding {
    pub batch_commitment_root: [u8; 32],
    pub batch_id: [u8; 32],
    pub shard_index: u32,
    pub start_row: u32,
    pub end_row: u32,
    pub verifier_profile_hash: [u8; 32],
    pub vk_sha256: [u8; 32],
    pub proof_sha256: [u8; 32],
    pub public_inputs_sha256: [u8; 32],
    pub prev_state_commitment: [u8; 32],
    pub next_state_commitment: [u8; 32],
    pub binding_digest: [u8; 32],
}

impl ShardDisputeBinding {
    pub fn from_committed_shard(
        header: &BatchCommitmentHeader,
        leaf: &ShardCommitmentLeaf,
    ) -> Self {
        let prev_state_commitment = compute_state_commitment(&leaf.start_chain, leaf.start_totals);
        let next_state_commitment = compute_state_commitment(&leaf.end_chain, leaf.end_totals);
        let mut h = Sha256::new();
        h.update(b"WHIR-SHARD-02/shard-dispute-binding/v1");
        h.update(header.batch_commitment_root);
        h.update(leaf.batch_id);
        h.update(leaf.shard_index.to_le_bytes());
        h.update(leaf.start_row.to_le_bytes());
        h.update(leaf.end_row.to_le_bytes());
        h.update(leaf.verifier_profile_hash);
        h.update(leaf.vk_sha256);
        h.update(leaf.proof_sha256);
        h.update(leaf.public_inputs_sha256);
        h.update(prev_state_commitment);
        h.update(next_state_commitment);
        let binding_digest: [u8; 32] = h.finalize().into();
        Self {
            batch_commitment_root: header.batch_commitment_root,
            batch_id: leaf.batch_id,
            shard_index: leaf.shard_index,
            start_row: leaf.start_row,
            end_row: leaf.end_row,
            verifier_profile_hash: leaf.verifier_profile_hash,
            vk_sha256: leaf.vk_sha256,
            proof_sha256: leaf.proof_sha256,
            public_inputs_sha256: leaf.public_inputs_sha256,
            prev_state_commitment,
            next_state_commitment,
            binding_digest,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ShardProofDisputeRequest {
    pub shard_index: usize,
    pub leaf: ShardCommitmentLeaf,
    pub shard_merkle_path: Vec<[u8; 32]>,
    pub left_edge: ContinuityEdgeLeaf,
    pub left_edge_path: Vec<[u8; 32]>,
    pub right_edge: ContinuityEdgeLeaf,
    pub right_edge_path: Vec<[u8; 32]>,
    pub proof_bytes: Option<Vec<u8>>,
    pub public_inputs_bytes: Option<Vec<u8>>,
    pub decoded_public_u8: Option<Vec<u8>>,
}

/// Run a complete selective single-shard BitVM3 dispute:
/// 1) Authenticates the shard leaf AND both adjacent continuity edges against `batch_commitment_root`.
/// 2) Checks data availability, batch identity, shard index, verifier profile, and decoded public bytes.
/// 3) Computes `ShardDisputeBinding` binding all 6 dimensions.
/// 4) Calls the cryptographic proof verifier callback (native SPARK or BitVM3 garbled circuit).
pub fn verify_shard_proof_dispute<FVerify>(
    header: &BatchCommitmentHeader,
    expected_vk_by_k: &BTreeMap<u32, [u8; 32]>,
    req: &ShardProofDisputeRequest,
    verify_proof_fn: FVerify,
) -> (DisputeVerdict, Option<ShardDisputeBinding>)
where
    FVerify: FnOnce(&ShardDisputeBinding, &[u8], &[u8]) -> bool,
{
    let da_resp = DataAvailabilityResponse {
        shard_index: req.shard_index,
        leaf: req.leaf.clone(),
        shard_merkle_path: req.shard_merkle_path.clone(),
        proof_bytes: req.proof_bytes.clone(),
        public_inputs_bytes: req.public_inputs_bytes.clone(),
        decoded_public_u8: req.decoded_public_u8.clone(),
    };
    let da_verdict = verify_data_availability_challenge(header, &da_resp);
    if da_verdict != DisputeVerdict::OperatorHonest {
        return (da_verdict, None);
    }
    if expected_vk_by_k.get(&req.leaf.k) != Some(&req.leaf.vk_sha256) {
        return (
            DisputeVerdict::OperatorSlashed(SlashReason::VerifierProfileMismatch),
            None,
        );
    }
    // Authenticate adjacent continuity edges against edge_merkle_root
    if !verify_merkle_inclusion(
        req.left_edge.leaf_hash(),
        req.shard_index,
        &req.left_edge_path,
        header.edge_merkle_root,
    ) || !verify_merkle_inclusion(
        req.right_edge.leaf_hash(),
        req.shard_index + 1,
        &req.right_edge_path,
        header.edge_merkle_root,
    ) {
        return (
            DisputeVerdict::OperatorSlashed(SlashReason::InvalidMerkleInclusion),
            None,
        );
    }
    if req.left_edge.right_chain != req.leaf.start_chain
        || req.right_edge.left_chain != req.leaf.end_chain
    {
        return (
            DisputeVerdict::OperatorSlashed(SlashReason::ConflictingEndpoints),
            None,
        );
    }
    if req.left_edge.right_totals != req.leaf.start_totals
        || req.right_edge.left_totals != req.leaf.end_totals
    {
        return (
            DisputeVerdict::OperatorSlashed(SlashReason::IncorrectTotals),
            None,
        );
    }

    let binding = ShardDisputeBinding::from_committed_shard(header, &req.leaf);
    let proof_bytes = req.proof_bytes.as_ref().unwrap();
    let pub_bytes = req.public_inputs_bytes.as_ref().unwrap();
    if !verify_proof_fn(&binding, proof_bytes, pub_bytes) {
        return (
            DisputeVerdict::OperatorSlashed(SlashReason::InvalidShardProof),
            Some(binding),
        );
    }
    (DisputeVerdict::OperatorHonest, Some(binding))
}

// ---------------------------------------------------------------------------
// Ultra-Compact BitVM3 Garbled Boolean Circuit for Continuity-Edge Disputes!
// ---------------------------------------------------------------------------

/// Input bit layout for `continuity_edge_dispute_circuit` (`1,504` bits total):
/// - `0..256`:     `expected_batch_id` (32B)
/// - `256..512`:   `left_batch_id` (32B)
/// - `512..768`:   `right_batch_id` (32B)
/// - `768..1024`:  `left_end_chain` (32B)
/// - `1024..1280`: `right_start_chain` (32B)
/// - `1280..1472`: `left_end_totals` (3 x 64-bit LE = 192 bits)
/// - `1472..1664`: `right_start_totals` (3 x 64-bit LE = 192 bits)
/// - `1664..1696`: `left_end_row` (32-bit LE)
/// - `1696..1728`: `right_start_row` (32-bit LE)
/// Total = `1,728` input bits!
pub const CONTINUITY_EDGE_CIRCUIT_BITS: usize = 1728;

pub fn encode_continuity_edge_circuit_bits(
    expected_batch_id: &[u8; 32],
    left_batch_id: &[u8; 32],
    right_batch_id: &[u8; 32],
    left_end_chain: &[u8; 32],
    right_start_chain: &[u8; 32],
    left_end_totals: [u64; 3],
    right_start_totals: [u64; 3],
    left_end_row: u32,
    right_start_row: u32,
) -> Vec<bool> {
    let mut bits = Vec::with_capacity(CONTINUITY_EDGE_CIRCUIT_BITS);
    let push_bytes = |out: &mut Vec<bool>, bs: &[u8]| {
        for &b in bs {
            for i in 0..8 {
                out.push(((b >> i) & 1) == 1);
            }
        }
    };
    push_bytes(&mut bits, expected_batch_id);
    push_bytes(&mut bits, left_batch_id);
    push_bytes(&mut bits, right_batch_id);
    push_bytes(&mut bits, left_end_chain);
    push_bytes(&mut bits, right_start_chain);
    for t in left_end_totals {
        push_bytes(&mut bits, &t.to_le_bytes());
    }
    for t in right_start_totals {
        push_bytes(&mut bits, &t.to_le_bytes());
    }
    push_bytes(&mut bits, &left_end_row.to_le_bytes());
    push_bytes(&mut bits, &right_start_row.to_le_bytes());
    debug_assert_eq!(bits.len(), CONTINUITY_EDGE_CIRCUIT_BITS);
    bits
}

/// Pure Boolean BitVM3 verifier circuit checking a continuity edge (`1` iff consistent, `0` iff slashable).
/// Costs only `~1,000` non-free gates (`~32 KiB` garbled table) — proving continuity fraud with ZERO SNARK!
pub fn continuity_edge_dispute_circuit<C: CircuitContext>(c: &mut C, w: &Vec<WireId>) -> WireId {
    assert_eq!(w.len(), CONTINUITY_EDGE_CIRCUIT_BITS);
    let eq_slice = |c: &mut C, a: &[W], b: &[W]| -> W {
        let eq_bits: Vec<W> = a
            .iter()
            .zip(b.iter())
            .map(|(&x, &y)| {
                let d = g::xor(c, x, y);
                g::not(c, d)
            })
            .collect();
        ff::and_all_safe(c, &eq_bits)
    };

    let exp_bid = &w[0..256];
    let l_bid = &w[256..512];
    let r_bid = &w[512..768];
    let l_chain = &w[768..1024];
    let r_chain = &w[1024..1280];
    let l_tot = &w[1280..1472];
    let r_tot = &w[1472..1664];
    let l_row = &w[1664..1696];
    let r_row = &w[1696..1728];

    let ok_lbid = eq_slice(c, exp_bid, l_bid);
    let ok_rbid = eq_slice(c, exp_bid, r_bid);
    let ok_chain = eq_slice(c, l_chain, r_chain);
    let ok_tot = eq_slice(c, l_tot, r_tot);
    let ok_row = eq_slice(c, l_row, r_row);

    ff::and_all_safe(c, &[ok_lbid, ok_rbid, ok_chain, ok_tot, ok_row])
}
