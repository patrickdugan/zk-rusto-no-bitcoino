//! Phase 5 BitVM3 enforcement layer for the Spartan-WHIR garbled verifier.
//!
//! Integrates directly with `garbled_snark_verifier::cut_and_choose::vanilla` and
//! `CircuitBuilder::run_streaming`, adding:
//! - Circuit-wide streaming ciphertext commitments (`Blake3AccumulatingHash` +
//!   chunked SHA-256 Merkle tree with O(log N) inclusion proofs for any gate ciphertext);
//! - Circuit-wide SHA-256 Merkle commitments over all input wire `(commit_false, commit_true)`
//!   pairs (`Sha256LabelCommitHasher`, matching Bitcoin Script `OP_SHA256` bit-for-bit);
//! - Statement-binding & authenticated input publication verification;
//! - Anti-equivocation slash proofs recovering the Free-XOR secret `Delta`;
//! - Streaming `GateTraceEvaluateMode` + authenticated local gate-dispute verifier
//!   matching `halfgates_garbling::degarble_gate` and `WhirBitvmFormal.GateDispute`.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZero,
};

use crossbeam::channel;
use garbled_snark_verifier::{
    Blake3AccumulatingHash, EvaluatedWire, GarbleMode, GarbledWire, Gate, GateHasher, GateType, S,
    Sha256LabelCommitHasher, WireId,
    circuit::{
        CiphertextHandler, CiphertextSource, CircuitInput, CircuitMode, CircuitOutput, EncodeInput,
        FALSE_WIRE, MultiCiphertextHandler, TRUE_WIRE,
    },
    cut_and_choose::{CiphertextCommit, LabelCommit, commit_label_with},
    storage::{Credits, Storage},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Number of 16-byte ciphertexts grouped per SHA-256 Merkle leaf (`256 * 16 = 4 KiB`).
/// For a 52.27M-gate circuit this produces ~204k leaves (~6.5 MiB RAM) and < 4.7 KiB proofs.
pub const CT_MERKLE_CHUNK_SIZE: usize = 256;

/// Interval (in total gates) between rolling SHA-256 trace checkpoints during evaluation.
pub const TRACE_CHECKPOINT_STRIDE: usize = 65_536;

// ---------------------------------------------------------------------------
// Bit-vector streaming inputs compatible with `cut_and_choose::vanilla`
// ---------------------------------------------------------------------------

/// Length-only input descriptor for cut-and-choose garbling (contains zero witness secrets).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitLenInput {
    pub num_bits: usize,
}

impl CircuitInput for BitLenInput {
    type WireRepr = Vec<WireId>;

    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
        (0..self.num_bits).map(|_| issue()).collect()
    }

    fn collect_wire_ids(repr: &Vec<WireId>) -> Vec<WireId> {
        repr.clone()
    }
}

impl<H: GateHasher, CTH: CiphertextHandler> EncodeInput<GarbleMode<H, CTH>> for BitLenInput {
    fn encode(&self, wires: &Vec<WireId>, mode: &mut GarbleMode<H, CTH>) {
        for id in wires {
            let gw = mode.issue_garbled_wire();
            mode.feed_wire(*id, gw);
        }
    }
}

/// Active-label-only evaluator input (evaluator NEVER sees inactive wire labels).
#[derive(Clone, Debug)]
pub struct ActiveWireInput {
    pub wires: Vec<EvaluatedWire>,
}

impl ActiveWireInput {
    /// Construct active wires from garbled wire pairs + concrete bits (simulating OT / publication).
    pub fn from_garbled_and_bits(garbled: &[GarbledWire], bits: &[bool]) -> Self {
        assert_eq!(garbled.len(), bits.len());
        let wires = garbled
            .iter()
            .zip(bits.iter())
            .map(|(gw, &b)| EvaluatedWire::new_from_garbled(gw, b))
            .collect();
        Self { wires }
    }
}

impl CircuitInput for ActiveWireInput {
    type WireRepr = Vec<WireId>;

    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
        (0..self.wires.len()).map(|_| issue()).collect()
    }

    fn collect_wire_ids(repr: &Vec<WireId>) -> Vec<WireId> {
        repr.clone()
    }
}

impl<H: GateHasher, SRC: CiphertextSource>
    EncodeInput<garbled_snark_verifier::circuit::EvaluateMode<H, SRC>> for ActiveWireInput
{
    fn encode(
        &self,
        wires: &Vec<WireId>,
        mode: &mut garbled_snark_verifier::circuit::EvaluateMode<H, SRC>,
    ) {
        for (id, ew) in wires.iter().zip(self.wires.iter()) {
            mode.feed_wire(*id, ew.clone());
        }
    }
}

// ---------------------------------------------------------------------------
// Binary SHA-256 Merkle helpers (domain-separated leaves & internal nodes)
// ---------------------------------------------------------------------------

fn hash_merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn hash_ct_chunk(chunk_idx: usize, cts: &[[u8; 16]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00u8]);
    h.update((chunk_idx as u64).to_le_bytes());
    h.update((cts.len() as u32).to_le_bytes());
    for ct in cts {
        h.update(ct);
    }
    h.finalize().into()
}

fn hash_input_commit_leaf(wire_idx: usize, commit: &LabelCommit<[u8; 32]>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x02u8]);
    h.update((wire_idx as u64).to_le_bytes());
    h.update(commit.commit_false);
    h.update(commit.commit_true);
    h.finalize().into()
}

/// Compute padded binary SHA-256 Merkle root from leaf hashes (duplicates last odd node per level).
pub fn merkle_root_from_leaves(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return Sha256::digest(b"WHIR-BITVM3-EMPTY-TREE").into();
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let l = &pair[0];
            let r = if pair.len() == 2 { &pair[1] } else { &pair[0] };
            next.push(hash_merkle_node(l, r));
        }
        level = next;
    }
    level[0]
}

/// Incremental root for the same duplicate-odd-node tree as
/// merkle_root_from_leaves. One pending complete subtree per binary level.
#[derive(Default)]
pub(crate) struct CheckpointMerkleFrontier {
    levels: Vec<Option<[u8; 32]>>,
}

impl CheckpointMerkleFrontier {
    pub(crate) fn push(&mut self, mut root: [u8; 32]) {
        let mut level = 0;
        loop {
            if level == self.levels.len() {
                self.levels.push(Some(root));
                return;
            }
            match self.levels[level].take() {
                None => {
                    self.levels[level] = Some(root);
                    return;
                }
                Some(left) => {
                    root = hash_merkle_node(&left, &root);
                    level += 1;
                }
            }
        }
    }

    pub(crate) fn finish(self) -> [u8; 32] {
        let mut suffix: Option<([u8; 32], usize)> = None;
        for (level, peak) in self.levels.into_iter().enumerate() {
            if let Some(left) = peak {
                suffix = Some(match suffix {
                    None => (left, level),
                    Some((mut right, mut height)) => {
                        // Lift the rightmost incomplete subtree exactly as
                        // the batch algorithm duplicates an odd node.
                        while height < level {
                            right = hash_merkle_node(&right, &right);
                            height += 1;
                        }
                        debug_assert_eq!(height, level);
                        (hash_merkle_node(&left, &right), level + 1)
                    }
                });
            }
        }
        suffix.map(|(root, _)| root)
            .unwrap_or_else(|| merkle_root_from_leaves(&[]))
    }
}

#[cfg(test)]
#[test]
fn checkpoint_merkle_frontier_differential() {
    let leaves: Vec<[u8; 32]> = (0u64..4097)
        .map(|i| Sha256::digest(i.to_le_bytes()).into())
        .collect();
    let mut lengths: Vec<usize> = (0..=256).collect();
    for power in [512usize, 1024, 2048, 4096] {
        lengths.extend([power - 1, power, power + 1]);
    }
    for n in lengths {
        let mut f = CheckpointMerkleFrontier::default();
        for &leaf in &leaves[..n] {
            f.push(leaf);
        }
        assert_eq!(f.finish(), merkle_root_from_leaves(&leaves[..n]), "length {n}");
    }
    let root = |xs: &[[u8; 32]]| {
        let mut f = CheckpointMerkleFrontier::default();
        for &x in xs { f.push(x); }
        f.finish()
    };
    assert_ne!(root(&leaves[..2]), root(&[leaves[1], leaves[0]]));
    assert_ne!(root(&leaves[..2]), root(&leaves[..3]));
    // Duplicate-last ambiguity is inherited from the existing tree; leaf
    // count must be bound separately by the execution summary.
    assert_eq!(root(&leaves[..3]), root(&[leaves[0], leaves[1], leaves[2], leaves[2]]));
}

/// Generate a binary SHA-256 Merkle inclusion path for `leaf_idx` from `leaves`.
pub fn merkle_prove_from_leaves(leaves: &[[u8; 32]], leaf_idx: usize) -> Vec<[u8; 32]> {
    assert!(leaf_idx < leaves.len());
    let mut path = Vec::new();
    let mut level = leaves.to_vec();
    let mut idx = leaf_idx;
    while level.len() > 1 {
        let sib = if idx % 2 == 0 {
            if idx + 1 < level.len() { idx + 1 } else { idx }
        } else {
            idx - 1
        };
        path.push(level[sib]);
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let l = &pair[0];
            let r = if pair.len() == 2 { &pair[1] } else { &pair[0] };
            next.push(hash_merkle_node(l, r));
        }
        level = next;
        idx /= 2;
    }
    path
}

/// Verify a binary SHA-256 Merkle inclusion proof against `root`.
pub fn merkle_verify(leaf: [u8; 32], leaf_idx: usize, path: &[[u8; 32]], root: [u8; 32]) -> bool {
    let mut cur = leaf;
    let mut idx = leaf_idx;
    for sib in path {
        cur = if idx % 2 == 0 {
            hash_merkle_node(&cur, sib)
        } else {
            hash_merkle_node(sib, &cur)
        };
        idx /= 2;
    }
    cur == root
}

// ---------------------------------------------------------------------------
// Streaming Ciphertext Commitment Handler (Blake3 + SHA-256 Merkle + Forward)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct CiphertextCommitResult {
    pub count: u64,
    pub blake3_hash: CiphertextCommit,
    pub sha256_merkle_root: [u8; 32],
    pub leaf_hashes: Vec<[u8; 32]>,
    pub captured_chunks: BTreeMap<usize, Vec<[u8; 16]>>,
}

impl CiphertextCommitResult {
    /// Produce an authenticated inclusion proof for ciphertext `ct_index` (must be in a captured chunk).
    pub fn prove_ciphertext(&self, ct_index: u64) -> Option<CiphertextInclusionProof> {
        if ct_index >= self.count {
            return None;
        }
        let chunk_index = (ct_index as usize) / CT_MERKLE_CHUNK_SIZE;
        let offset_in_chunk = (ct_index as usize) % CT_MERKLE_CHUNK_SIZE;
        let chunk_cts = self.captured_chunks.get(&chunk_index)?.clone();
        let ct_bytes = *chunk_cts.get(offset_in_chunk)?;
        let merkle_siblings = merkle_prove_from_leaves(&self.leaf_hashes, chunk_index);
        Some(CiphertextInclusionProof {
            ct_index,
            ct_bytes,
            chunk_index,
            offset_in_chunk,
            chunk_cts,
            merkle_siblings,
        })
    }
}

/// Streaming `CiphertextHandler` computing Blake3 + chunked SHA-256 Merkle root simultaneously,
/// optionally capturing selected chunks for dispute proofs and forwarding ciphertexts over a channel.
pub struct StreamingCiphertextCommitter {
    blake3: Blake3AccumulatingHash,
    count: u64,
    buf: Vec<[u8; 16]>,
    leaf_hashes: Vec<[u8; 32]>,
    capture_chunks: BTreeSet<usize>,
    captured_chunks: BTreeMap<usize, Vec<[u8; 16]>>,
    forward: Option<channel::Sender<S>>,
}

impl StreamingCiphertextCommitter {
    pub fn new(
        target_ct_indices: &[u64],
        forward: Option<channel::Sender<S>>,
    ) -> Self {
        let capture_chunks = target_ct_indices
            .iter()
            .map(|&idx| (idx as usize) / CT_MERKLE_CHUNK_SIZE)
            .collect();
        Self {
            blake3: Blake3AccumulatingHash::default(),
            count: 0,
            buf: Vec::with_capacity(CT_MERKLE_CHUNK_SIZE),
            leaf_hashes: Vec::new(),
            capture_chunks,
            captured_chunks: BTreeMap::new(),
            forward,
        }
    }

    fn flush_chunk(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let chunk_idx = self.leaf_hashes.len();
        let leaf = hash_ct_chunk(chunk_idx, &self.buf);
        self.leaf_hashes.push(leaf);
        if self.capture_chunks.contains(&chunk_idx) {
            self.captured_chunks.insert(chunk_idx, self.buf.clone());
        }
        self.buf.clear();
    }
}

impl MultiCiphertextHandler<1> for StreamingCiphertextCommitter {
    type Result = CiphertextCommitResult;

    fn handle(&mut self, cts: [S; 1]) {
        let ct = cts[0];
        self.blake3.update(ct);
        self.buf.push(ct.to_bytes());
        self.count += 1;
        if self.buf.len() == CT_MERKLE_CHUNK_SIZE {
            self.flush_chunk();
        }
        if let Some(tx) = &self.forward {
            tx.send(ct).expect("ciphertext channel receiver dropped");
        }
    }

    fn finalize(mut self) -> Self::Result {
        self.flush_chunk();
        drop(self.forward.take());
        let blake3_hash = self.blake3.finalize();
        let sha256_merkle_root = merkle_root_from_leaves(&self.leaf_hashes);
        CiphertextCommitResult {
            count: self.count,
            blake3_hash,
            sha256_merkle_root,
            leaf_hashes: self.leaf_hashes,
            captured_chunks: self.captured_chunks,
        }
    }
}

/// Authenticated inclusion proof for a single 16-byte garbled gate ciphertext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiphertextInclusionProof {
    pub ct_index: u64,
    pub ct_bytes: [u8; 16],
    pub chunk_index: usize,
    pub offset_in_chunk: usize,
    pub chunk_cts: Vec<[u8; 16]>,
    pub merkle_siblings: Vec<[u8; 32]>,
}

impl CiphertextInclusionProof {
    pub fn verify(&self, expected_merkle_root: [u8; 32]) -> bool {
        let expected_chunk = (self.ct_index as usize) / CT_MERKLE_CHUNK_SIZE;
        let expected_off = (self.ct_index as usize) % CT_MERKLE_CHUNK_SIZE;
        if self.chunk_index != expected_chunk || self.offset_in_chunk != expected_off {
            return false;
        }
        if self.chunk_cts.is_empty() || self.chunk_cts.len() > CT_MERKLE_CHUNK_SIZE {
            return false;
        }
        if self.chunk_cts.get(self.offset_in_chunk) != Some(&self.ct_bytes) {
            return false;
        }
        let leaf = hash_ct_chunk(self.chunk_index, &self.chunk_cts);
        merkle_verify(leaf, self.chunk_index, &self.merkle_siblings, expected_merkle_root)
    }
}

// ---------------------------------------------------------------------------
// Circuit-Wide BitVM3 Commitment, Input Publication, Statement Binding & Slash
// ---------------------------------------------------------------------------

/// Canonical SHA-256 commitment to a garbled label matching `Sha256LabelCommitHasher`
/// and Bitcoin Script `OP_SHA256` on the 16-byte big-endian label representation.
pub fn sha256_commit_label(label: S) -> [u8; 32] {
    commit_label_with::<Sha256LabelCommitHasher>(label)
}

/// Canonical 16-byte big-endian preimage bytes passed to Bitcoin Script `OP_SHA256`.
pub fn label_preimage_be(label: S) -> [u8; 16] {
    label.to_u128().to_be_bytes()
}

/// Full circuit-wide BitVM3 assertion commitment for a finalized garbled instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bitvm3CircuitCommitment {
    pub statement_digest: [u32; 8],
    pub statement_digest_sha256: [u8; 32],
    pub vk_id_sha256: [u8; 32],
    pub total_nonfree_gates: u64,
    pub num_input_wires: usize,
    pub ciphertext_blake3: [u8; 32],
    pub ciphertext_merkle_root: [u8; 32],
    pub input_commits_merkle_root: [u8; 32],
    pub output_commit_true: [u8; 32],
    pub output_commit_false: [u8; 32],
    pub true_constant: u128,
    pub false_constant: u128,
    pub gate_hasher_salt_u128: u128,
}

impl Bitvm3CircuitCommitment {
    /// Compute canonical SHA-256 digest binding `(vk_id_sha256, statement_digest)`.
    pub fn hash_statement_and_vk(vk_id_sha256: [u8; 32], statement_digest: [u32; 8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"WHIR-BITVM3-STMT-VK-V1");
        h.update(vk_id_sha256);
        for w in statement_digest {
            h.update(w.to_le_bytes());
        }
        h.finalize().into()
    }
}

/// Merkle tree over all `input_commitments` for O(log N) input publication & equivocation proofs.
pub struct InputCommitmentTree {
    pub commits: Vec<LabelCommit<[u8; 32]>>,
    pub leaves: Vec<[u8; 32]>,
    pub root: [u8; 32],
}

impl InputCommitmentTree {
    pub fn build(commits: Vec<LabelCommit<[u8; 32]>>) -> Self {
        let leaves: Vec<[u8; 32]> = commits
            .iter()
            .enumerate()
            .map(|(i, c)| hash_input_commit_leaf(i, c))
            .collect();
        let root = merkle_root_from_leaves(&leaves);
        Self {
            commits,
            leaves,
            root,
        }
    }

    pub fn prove_published_wire(
        &self,
        wire_idx: usize,
        ew: &EvaluatedWire,
    ) -> PublishedInputWireProof {
        let c = &self.commits[wire_idx];
        PublishedInputWireProof {
            wire_idx,
            bit: ew.value,
            active_label_be: label_preimage_be(ew.active_label),
            commit_false: c.commit_false,
            commit_true: c.commit_true,
            merkle_siblings: merkle_prove_from_leaves(&self.leaves, wire_idx),
        }
    }

    pub fn prove_equivocation(
        &self,
        wire_idx: usize,
        label0: S,
        label1: S,
    ) -> EquivocationSlashProof {
        let c = &self.commits[wire_idx];
        EquivocationSlashProof {
            wire_idx,
            label0_be: label_preimage_be(label0),
            label1_be: label_preimage_be(label1),
            commit_false: c.commit_false,
            commit_true: c.commit_true,
            merkle_siblings: merkle_prove_from_leaves(&self.leaves, wire_idx),
        }
    }
}

/// Proof that a single published input wire label matches the circuit's committed input tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedInputWireProof {
    pub wire_idx: usize,
    pub bit: bool,
    pub active_label_be: [u8; 16],
    pub commit_false: [u8; 32],
    pub commit_true: [u8; 32],
    pub merkle_siblings: Vec<[u8; 32]>,
}

impl PublishedInputWireProof {
    pub fn verify(&self, input_commits_merkle_root: [u8; 32]) -> bool {
        let lc = LabelCommit {
            commit_false: self.commit_false,
            commit_true: self.commit_true,
        };
        let leaf = hash_input_commit_leaf(self.wire_idx, &lc);
        if !merkle_verify(leaf, self.wire_idx, &self.merkle_siblings, input_commits_merkle_root) {
            return false;
        }
        let h: [u8; 32] = Sha256::digest(self.active_label_be).into();
        h == lc.commit_for_value(self.bit)
    }
}

/// Anti-equivocation slash proof: reveals BOTH preimages for one committed input wire and recovers `Delta`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationSlashProof {
    pub wire_idx: usize,
    pub label0_be: [u8; 16],
    pub label1_be: [u8; 16],
    pub commit_false: [u8; 32],
    pub commit_true: [u8; 32],
    pub merkle_siblings: Vec<[u8; 32]>,
}

impl EquivocationSlashProof {
    /// Verifies equivocation against `input_commits_merkle_root` and returns recovered `Delta` (BE bytes).
    pub fn verify_and_recover_delta(&self, input_commits_merkle_root: [u8; 32]) -> Option<[u8; 16]> {
        if self.label0_be == self.label1_be {
            return None;
        }
        let lc = LabelCommit {
            commit_false: self.commit_false,
            commit_true: self.commit_true,
        };
        let leaf = hash_input_commit_leaf(self.wire_idx, &lc);
        if !merkle_verify(leaf, self.wire_idx, &self.merkle_siblings, input_commits_merkle_root) {
            return None;
        }
        let h0: [u8; 32] = Sha256::digest(self.label0_be).into();
        let h1: [u8; 32] = Sha256::digest(self.label1_be).into();
        if h0 != self.commit_false || h1 != self.commit_true {
            return None;
        }
        let mut delta = [0u8; 16];
        for i in 0..16 {
            delta[i] = self.label0_be[i] ^ self.label1_be[i];
        }
        Some(delta)
    }
}

/// Authenticated statement-wire publication check for `StatementBinding::DynamicInput`.
///
/// Matches `verify_spartan_whir`'s exact 31-bit KoalaBear dynamic input wire layout
/// starting at `stmt_bit_offset = (spec.total_framed_proof_words() + 1) * 32`:
/// 1. `statement_digest == commitment.statement_digest`,
/// 2. `Bitvm3CircuitCommitment::hash_statement_and_vk == commitment.statement_digest_sha256`,
/// 3. Every published public-input and statement-digest wire (31 bits per KoalaBear element)
///    has a valid Merkle + SHA-256 label proof against `commitment.input_commits_merkle_root`.
pub fn verify_statement_publication(
    commitment: &Bitvm3CircuitCommitment,
    public_inputs: &[u32],
    statement_digest: [u32; 8],
    stmt_bit_offset: usize,
    published_stmt_wire_proofs: &[PublishedInputWireProof],
) -> bool {
    if statement_digest != commitment.statement_digest {
        return false;
    }
    if Bitvm3CircuitCommitment::hash_statement_and_vk(commitment.vk_id_sha256, statement_digest)
        != commitment.statement_digest_sha256
    {
        return false;
    }
    let expected_words: Vec<u32> = public_inputs
        .iter()
        .copied()
        .chain(statement_digest.iter().copied())
        .collect();
    if published_stmt_wire_proofs.len() != expected_words.len() * 31 {
        return false;
    }
    for (i, proof) in published_stmt_wire_proofs.iter().enumerate() {
        let word = expected_words[i / 31];
        let expected_bit = ((word >> (i % 31)) & 1) != 0;
        if proof.wire_idx != stmt_bit_offset + i || proof.bit != expected_bit {
            return false;
        }
        if !proof.verify(commitment.input_commits_merkle_root) {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Authenticated Local Gate-Dispute Protocol & Streaming Gate-Trace Evaluator
// ---------------------------------------------------------------------------

/// Exact Half-Gate + Free-XOR degarble function matching `halfgates_garbling::degarble_gate`
/// and Lean theorem `WhirBitvmFormal.GateDispute.halfgate_degarble_correct`.
#[inline(always)]
pub fn degarble_gate_authenticated<H: GateHasher>(
    gate_hasher: &H,
    gate_type: GateType,
    ct: Option<S>,
    a_active_label: S,
    a_value: bool,
    b_active_label: S,
    gate_id: usize,
) -> Option<S> {
    match gate_type {
        GateType::Xor | GateType::Xnor => Some(a_active_label ^ &b_active_label),
        GateType::Not => Some(a_active_label),
        _ => {
            let ct = ct?;
            let [h_a] = gate_hasher.hash_with_gate(&[a_active_label], gate_id);
            let (alpha_a, _, _) = gate_type.alphas_const();
            if a_value != alpha_a {
                Some(ct ^ &h_a ^ &b_active_label)
            } else {
                Some(h_a)
            }
        }
    }
}

/// Captured authentic gate witness during streaming evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedGateWitness {
    pub gate_id: usize,
    pub nonfree_ct_index: Option<u64>,
    pub gate_type_code: u8,
    pub a_active_label_u128: u128,
    pub a_value: bool,
    pub b_active_label_u128: u128,
    pub b_value: bool,
    pub c_active_label_u128: u128,
    pub c_value: bool,
    pub ct_bytes: Option<[u8; 16]>,
}

/// Encode `GateType` stably into a u8 code for dispute transcripts.
pub fn gate_type_to_u8(gt: GateType) -> u8 {
    match gt {
        GateType::And => 0,
        GateType::Nand => 1,
        GateType::Nimp => 2,
        GateType::Imp => 3,
        GateType::Ncimp => 4,
        GateType::Cimp => 5,
        GateType::Nor => 6,
        GateType::Or => 7,
        GateType::Xor => 8,
        GateType::Xnor => 9,
        GateType::Not => 10,
    }
}

pub fn gate_type_from_u8(code: u8) -> Option<GateType> {
    match code {
        0 => Some(GateType::And),
        1 => Some(GateType::Nand),
        2 => Some(GateType::Nimp),
        3 => Some(GateType::Imp),
        4 => Some(GateType::Ncimp),
        5 => Some(GateType::Cimp),
        6 => Some(GateType::Nor),
        7 => Some(GateType::Or),
        8 => Some(GateType::Xor),
        9 => Some(GateType::Xnor),
        10 => Some(GateType::Not),
        _ => None,
    }
}

/// Result returned by `GateTraceEvaluateMode` after streaming evaluation completes.
#[derive(Clone, Debug, Default)]
pub struct GateTraceSummary {
    pub total_gates: usize,
    pub total_nonfree_gates: u64,
    pub trace_checkpoints_root: [u8; 32],
    pub num_checkpoints: usize,
    pub captured_gates: Vec<CapturedGateWitness>,
    pub ciphertext_blake3: Option<CiphertextCommit>,
}

/// Output wrapper to satisfy Rust orphan rules for `CircuitOutput<GateTraceEvaluateMode<...>>`.
#[derive(Clone, Debug)]
pub struct TracedEvaluatedOutput(pub EvaluatedWire);

/// Streaming evaluator mode identical to `EvaluateMode`, augmented with:
/// - O(1)-memory rolling SHA-256 trace checkpoints (for interactive bisection),
/// - Targeted capture of full authenticated gate witnesses at chosen non-free ciphertext indices.
pub struct GateTraceEvaluateMode<H: GateHasher, SRC: CiphertextSource> {
    gate_index: usize,
    nonfree_index: u64,
    source: SRC,
    storage: Storage<WireId, Option<EvaluatedWire>>,
    false_wire: S,
    true_wire: S,
    gate_hasher: H,
    target_ct_indices: BTreeSet<u64>,
    captured_gates: Vec<CapturedGateWitness>,
    rolling_hasher: Sha256,
    checkpoint_digests: Vec<[u8; 32]>,
}

impl<H: GateHasher, SRC: CiphertextSource> GateTraceEvaluateMode<H, SRC> {
    pub fn new(
        gate_hasher: H,
        capacity: usize,
        true_wire: S,
        false_wire: S,
        source: SRC,
        target_ct_indices: &[u64],
    ) -> Self {
        Self {
            gate_index: 0,
            nonfree_index: 0,
            source,
            storage: Storage::new(capacity),
            false_wire,
            true_wire,
            gate_hasher,
            target_ct_indices: target_ct_indices.iter().copied().collect(),
            captured_gates: Vec::new(),
            rolling_hasher: Sha256::new(),
            checkpoint_digests: Vec::new(),
        }
    }
}

impl<H: GateHasher, SRC: CiphertextSource> std::fmt::Debug for GateTraceEvaluateMode<H, SRC> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GateTraceEvaluateMode")
            .field("gate_index", &self.gate_index)
            .field("nonfree_index", &self.nonfree_index)
            .finish()
    }
}

impl<H: GateHasher, SRC: CiphertextSource> EncodeInput<GateTraceEvaluateMode<H, SRC>>
    for ActiveWireInput
{
    fn encode(&self, wires: &Vec<WireId>, mode: &mut GateTraceEvaluateMode<H, SRC>) {
        for (id, ew) in wires.iter().zip(self.wires.iter()) {
            mode.feed_wire(*id, ew.clone());
        }
    }
}

impl<H: GateHasher, SRC: CiphertextSource> CircuitOutput<GateTraceEvaluateMode<H, SRC>>
    for TracedEvaluatedOutput
{
    type WireRepr = WireId;

    fn decode(wire: Self::WireRepr, cache: &mut GateTraceEvaluateMode<H, SRC>) -> Self {
        let ew = cache
            .lookup_wire(wire)
            .unwrap_or_else(|| panic!("Can't find output wire {wire:?}"));
        TracedEvaluatedOutput(ew)
    }
}

impl<H: GateHasher, SRC: CiphertextSource> CircuitMode for GateTraceEvaluateMode<H, SRC> {
    type WireValue = EvaluatedWire;
    type CiphertextAcc = GateTraceSummary;

    fn false_value(&self) -> EvaluatedWire {
        EvaluatedWire {
            active_label: self.false_wire,
            value: false,
        }
    }

    fn true_value(&self) -> EvaluatedWire {
        EvaluatedWire {
            active_label: self.true_wire,
            value: true,
        }
    }

    fn allocate_wire(&mut self, credits: Credits) -> WireId {
        self.storage.allocate(None, credits)
    }

    fn evaluate_gate(&mut self, gate: &Gate) {
        let a = self.lookup_wire(gate.wire_a).unwrap();
        let b = self.lookup_wire(gate.wire_b).unwrap();

        let gate_id = self.gate_index;
        self.gate_index += 1;

        if gate.wire_c == WireId::UNREACHABLE {
            return;
        }

        let is_free = matches!(gate.gate_type, GateType::Xor | GateType::Xnor | GateType::Not);
        let (ct_opt, ct_idx_opt) = if is_free {
            (None, None)
        } else {
            let ct = self
                .source
                .recv()
                .unwrap_or_else(|| panic!("Ciphertext source exhausted at gate {gate_id}"));
            let idx = self.nonfree_index;
            self.nonfree_index += 1;
            (Some(ct), Some(idx))
        };

        let expected_label = degarble_gate_authenticated(
            &self.gate_hasher,
            gate.gate_type,
            ct_opt,
            a.active_label,
            a.value,
            b.active_label,
            gate_id,
        )
        .expect("non-free gate missing ciphertext");

        let expected_value = (gate.gate_type.f())(a.value, b.value);

        // Update rolling checkpoint digest every TRACE_CHECKPOINT_STRIDE gates
        if gate_id % TRACE_CHECKPOINT_STRIDE == 0 {
            self.rolling_hasher.update((gate_id as u64).to_le_bytes());
            self.rolling_hasher.update(expected_label.to_bytes());
            self.rolling_hasher.update([expected_value as u8]);
            let cp: [u8; 32] = self.rolling_hasher.clone().finalize().into();
            self.checkpoint_digests.push(cp);
        }

        if let Some(ct_idx) = ct_idx_opt
            && self.target_ct_indices.contains(&ct_idx)
        {
            self.captured_gates.push(CapturedGateWitness {
                gate_id,
                nonfree_ct_index: Some(ct_idx),
                gate_type_code: gate_type_to_u8(gate.gate_type),
                a_active_label_u128: a.active_label.to_u128(),
                a_value: a.value,
                b_active_label_u128: b.active_label.to_u128(),
                b_value: b.value,
                c_active_label_u128: expected_label.to_u128(),
                c_value: expected_value,
                ct_bytes: ct_opt.map(|s| s.to_bytes()),
            });
        }

        self.feed_wire(
            gate.wire_c,
            EvaluatedWire {
                active_label: expected_label,
                value: expected_value,
            },
        );
    }

    fn feed_wire(&mut self, wire_id: WireId, value: EvaluatedWire) {
        if matches!(wire_id, TRUE_WIRE | FALSE_WIRE | WireId::UNREACHABLE) {
            return;
        }
        self.storage
            .set(wire_id, |slot| {
                *slot = Some(value);
            })
            .unwrap();
    }

    fn lookup_wire(&mut self, wire_id: WireId) -> Option<EvaluatedWire> {
        match wire_id {
            TRUE_WIRE => Some(self.true_value()),
            FALSE_WIRE => Some(self.false_value()),
            wire_id => match self.storage.get(wire_id).map(|ew| ew.to_owned()) {
                Ok(Some(ew)) => Some(ew),
                Ok(None) => panic!(
                    "Called lookup_wire for WireId {wire_id} that was created but not initialized"
                ),
                Err(_) => None,
            },
        }
    }

    fn add_credits(&mut self, wires: &[WireId], credits: NonZero<Credits>) {
        for wire_id in wires {
            self.storage.add_credits(*wire_id, credits.get()).unwrap();
        }
    }

    fn finalize_ciphertext_accumulator(self) -> GateTraceSummary {
        let _ = self.source.finalize();
        let root = merkle_root_from_leaves(&self.checkpoint_digests);
        GateTraceSummary {
            total_gates: self.gate_index,
            total_nonfree_gates: self.nonfree_index,
            trace_checkpoints_root: root,
            num_checkpoints: self.checkpoint_digests.len(),
            captured_gates: self.captured_gates,
            ciphertext_blake3: None,
        }
    }
}

/// Authenticated single-gate fraud proof anchored to `Bitvm3CircuitCommitment`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalGateDisputeProof {
    pub gate_id: usize,
    pub gate_type_code: u8,
    pub a_active_label_u128: u128,
    pub a_value: bool,
    pub b_active_label_u128: u128,
    pub b_value: bool,
    pub asserted_c_label_u128: u128,
    pub asserted_c_value: bool,
    pub ct_proof: Option<CiphertextInclusionProof>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateDisputeVerdict {
    /// Dispute ACCEPTED: evaluator's asserted output contradicts authentic half-gate evaluation!
    FraudProven {
        expected_c_label: S,
        expected_c_value: bool,
    },
    /// Dispute REJECTED: evaluator's output matches authentic half-gate evaluation (honest!).
    HonestEvaluationNoFraud,
    /// Dispute REJECTED: invalid gate code or ciphertext Merkle proof against circuit commitment.
    InvalidProof(&'static str),
}

impl LocalGateDisputeProof {
    /// Verify a local gate dispute proof against a `Bitvm3CircuitCommitment` using `AesCcrGateHasher`.
    pub fn verify_aes_ccr(&self, commitment: &Bitvm3CircuitCommitment) -> GateDisputeVerdict {
        let Some(gt) = gate_type_from_u8(self.gate_type_code) else {
            return GateDisputeVerdict::InvalidProof("unknown gate_type_code");
        };
        let is_free = matches!(gt, GateType::Xor | GateType::Xnor | GateType::Not);
        let ct_s = if is_free {
            if self.ct_proof.is_some() {
                return GateDisputeVerdict::InvalidProof("free gate must not carry ciphertext proof");
            }
            None
        } else {
            let Some(cp) = &self.ct_proof else {
                return GateDisputeVerdict::InvalidProof("non-free gate missing ciphertext proof");
            };
            if !cp.verify(commitment.ciphertext_merkle_root) {
                return GateDisputeVerdict::InvalidProof("ciphertext Merkle proof invalid");
            }
            Some(S::from_bytes(cp.ct_bytes))
        };

        let gate_hasher =
            garbled_snark_verifier::AesCcrGateHasher::new(S::from_u128(commitment.gate_hasher_salt_u128));
        let Some(expected_c_label) = degarble_gate_authenticated(
            &gate_hasher,
            gt,
            ct_s,
            S::from_u128(self.a_active_label_u128),
            self.a_value,
            S::from_u128(self.b_active_label_u128),
            self.gate_id,
        ) else {
            return GateDisputeVerdict::InvalidProof("degarble failed");
        };
        let expected_c_value = (gt.f())(self.a_value, self.b_value);

        if S::from_u128(self.asserted_c_label_u128) != expected_c_label
            || self.asserted_c_value != expected_c_value
        {
            GateDisputeVerdict::FraudProven {
                expected_c_label,
                expected_c_value,
            }
        } else {
            GateDisputeVerdict::HonestEvaluationNoFraud
        }
    }
}
