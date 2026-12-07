//! WHIR-SHARD-02: Versioned ordered batch commitments, selective BitVM3 shard & continuity-edge
//! disputes, all 8 adversarial vectors, and real BitVM3 garbled cut-and-choose enforcement of
//! the O(1) continuity-edge dispute circuit.

use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    thread,
    time::Instant,
};

use crossbeam::channel;
use garbled_snark_verifier::{
    AesCcrGateHasher, Blake3AccumulatingHash, GarbleMode, GarbledWire, S,
    Sha256LabelCommitHasher, WireId,
    circuit::{CircuitBuilder, StreamingMode, StreamingResult},
    cut_and_choose::{
        Config,
        vanilla::{Evaluator, Garbler},
    },
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use whir_bitvm::{
    bitvm3::{
        ActiveWireInput, BitLenInput, Bitvm3CircuitCommitment, GateDisputeVerdict,
        GateTraceEvaluateMode, InputCommitmentTree, LocalGateDisputeProof,
        StreamingCiphertextCommitter, TracedEvaluatedOutput, sha256_commit_label,
    },
    shard_dispute::{
        AnchorCommitmentLeaf, BatchCommitmentV1, CONTINUITY_EDGE_CIRCUIT_BITS,
        ContinuityEdgeEvidence, DataAvailabilityResponse, DisputeVerdict, ShardCommitmentLeaf,
        ShardDisputeBinding, ShardProofDisputeRequest, SlashReason, compute_batch_id_v1,
        compute_transcript_shas_root, compute_verifier_profile_hash_v1,
        continuity_edge_dispute_circuit, encode_continuity_edge_circuit_bits,
        verify_continuity_edge_dispute, verify_data_availability_challenge,
        verify_merkle_inclusion, verify_shard_proof_dispute,
    },
};

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex_decode_32(s: &str) -> [u8; 32] {
    assert_eq!(s.len(), 64, "expected 64-char hex, got {s}");
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn sha256_tag(tag: &str) -> [u8; 32] {
    Sha256::digest(tag.as_bytes()).into()
}

fn encode_shard_public_u8(
    start_chain: &[u8; 32],
    end_chain: &[u8; 32],
    start_totals: [u64; 3],
    end_totals: [u64; 3],
    transcript_shas: &[[u8; 32]],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(112 + 32 * transcript_shas.len());
    out.extend_from_slice(start_chain);
    out.extend_from_slice(end_chain);
    for t in start_totals {
        out.extend_from_slice(&t.to_le_bytes());
    }
    for t in end_totals {
        out.extend_from_slice(&t.to_le_bytes());
    }
    for s in transcript_shas {
        out.extend_from_slice(s);
    }
    out
}

struct SyntheticBatchFixture {
    commitment: BatchCommitmentV1,
    vk_by_k: BTreeMap<u32, [u8; 32]>,
    proof_payloads: Vec<Vec<u8>>,
    pub_payloads: Vec<Vec<u8>>,
    decoded_pub_u8: Vec<Vec<u8>>,
}

fn build_synthetic_batch(tag: &str, rows: u32, k: u32) -> SyntheticBatchFixture {
    assert_eq!(rows % k, 0);
    let s_count = (rows / k) as usize;
    let journal_sha = sha256_tag(&format!("{tag}:journal"));
    let initial_chain = sha256_tag(&format!("{tag}:chain:0"));
    let anchor_vk = sha256_tag("shared-vk:anchor");
    let shard_vk = sha256_tag(&format!("shared-vk:k{k}"));
    let mut vk_by_k = BTreeMap::new();
    vk_by_k.insert(k, shard_vk);
    let vp_hash = compute_verifier_profile_hash_v1(true, 116, &anchor_vk, &vk_by_k);

    let mut row_shas = Vec::with_capacity(rows as usize);
    let mut chains = vec![initial_chain];
    let mut totals = vec![[0u64, 0u64, 0u64]];
    for r in 0..rows {
        let rs = sha256_tag(&format!("{tag}:row:{r}"));
        let nc = sha256_tag(&format!("{tag}:chain:{}", r + 1));
        let prev = *totals.last().unwrap();
        let nt = [prev[0] + 401_330, prev[1] + 400_330, prev[2] + 1_000];
        row_shas.push(rs);
        chains.push(nc);
        totals.push(nt);
    }
    let final_chain = *chains.last().unwrap();
    let final_totals = *totals.last().unwrap();
    let batch_id = compute_batch_id_v1(&journal_sha, &initial_chain, &final_chain, rows, final_totals);

    let anchor = AnchorCommitmentLeaf {
        batch_id,
        verifier_profile_hash: vp_hash,
        vk_sha256: anchor_vk,
        proof_sha256: sha256_tag(&format!("{tag}:anchor-proof")),
        public_inputs_sha256: sha256_tag(&format!("{tag}:anchor-pub")),
        journal_sha256: journal_sha,
        initial_chain,
        total_rows: rows,
        final_totals,
    };

    let mut shards = Vec::with_capacity(s_count);
    let mut proof_payloads = Vec::with_capacity(s_count);
    let mut pub_payloads = Vec::with_capacity(s_count);
    let mut decoded_pub_u8 = Vec::with_capacity(s_count);

    for i in 0..s_count {
        let s_row = (i as u32) * k;
        let e_row = s_row + k;
        let shas = &row_shas[s_row as usize..e_row as usize];
        let pub_u8 = encode_shard_public_u8(
            &chains[s_row as usize],
            &chains[e_row as usize],
            totals[s_row as usize],
            totals[e_row as usize],
            shas,
        );
        // Valid mock proof binds tag + shard index + pub_u8
        let mut proof_bytes = format!("VALID-SPARK-PROOF:{tag}:{i}:").into_bytes();
        proof_bytes.extend_from_slice(&Sha256::digest(&pub_u8));
        let proof_sha: [u8; 32] = Sha256::digest(&proof_bytes).into();
        let pub_sha: [u8; 32] = Sha256::digest(&pub_u8).into();

        shards.push(ShardCommitmentLeaf {
            batch_id,
            shard_index: i as u32,
            start_row: s_row,
            end_row: e_row,
            k,
            verifier_profile_hash: vp_hash,
            vk_sha256: shard_vk,
            proof_sha256: proof_sha,
            public_inputs_sha256: pub_sha,
            start_chain: chains[s_row as usize],
            end_chain: chains[e_row as usize],
            start_totals: totals[s_row as usize],
            end_totals: totals[e_row as usize],
            transcript_shas_root: compute_transcript_shas_root(shas),
        });
        proof_payloads.push(proof_bytes);
        pub_payloads.push(pub_u8.clone());
        decoded_pub_u8.push(pub_u8);
    }

    let commitment = BatchCommitmentV1::commit(anchor, shards, k, final_chain);
    SyntheticBatchFixture {
        commitment,
        vk_by_k,
        proof_payloads,
        pub_payloads,
        decoded_pub_u8,
    }
}

fn reconstruct_commitment_from_python_receipt(v: &Value) -> (BatchCommitmentV1, BTreeMap<u32, [u8; 32]>) {
    let cont = &v["continuity"];
    let plan = &v["plan"];
    let a_cold = &v["anchor_cold_verify"];
    let a_st = &a_cold["decoded_public_state"];
    let shard_colds = v["shard_cold_verifies"].as_array().unwrap();
    let plan_shards = plan["shards"].as_array().unwrap();

    let journal_sha = hex_decode_32(cont["journal_sha256_hex"].as_str().unwrap());
    let initial_chain = hex_decode_32(cont["initial_chain_hex"].as_str().unwrap());
    let final_chain = hex_decode_32(cont["final_chain_hex"].as_str().unwrap());
    let total_rows = cont["total_rows"].as_u64().unwrap() as u32;
    let ft_arr = cont["final_totals"].as_array().unwrap();
    let final_totals = [
        ft_arr[0].as_u64().unwrap(),
        ft_arr[1].as_u64().unwrap(),
        ft_arr[2].as_u64().unwrap(),
    ];
    let k = plan["k"].as_u64().unwrap() as u32;
    let gc_tuned = plan["gc_tuned"].as_bool().unwrap();
    let anchor_vk = hex_decode_32(a_cold["vk_sha256"].as_str().unwrap());

    let mut vk_by_k = BTreeMap::new();
    for (ks, vhex) in cont["shard_vk_sha256_by_k"].as_object().unwrap() {
        vk_by_k.insert(ks.parse::<u32>().unwrap(), hex_decode_32(vhex.as_str().unwrap()));
    }
    let batch_id = compute_batch_id_v1(&journal_sha, &initial_chain, &final_chain, total_rows, final_totals);
    let vp_hash = compute_verifier_profile_hash_v1(gc_tuned, 116, &anchor_vk, &vk_by_k);

    let anchor = AnchorCommitmentLeaf {
        batch_id,
        verifier_profile_hash: vp_hash,
        vk_sha256: anchor_vk,
        proof_sha256: hex_decode_32(a_cold["proof_sha256"].as_str().unwrap()),
        public_inputs_sha256: hex_decode_32(a_cold["public_inputs_sha256"].as_str().unwrap()),
        journal_sha256: hex_decode_32(a_st["journal_sha256_hex"].as_str().unwrap()),
        initial_chain: hex_decode_32(a_st["initial_chain_hex"].as_str().unwrap()),
        total_rows: a_st["total_rows"].as_u64().unwrap() as u32,
        final_totals,
    };

    let mut shards = Vec::with_capacity(shard_colds.len());
    for (sp, sc) in plan_shards.iter().zip(shard_colds.iter()) {
        let st = &sc["decoded_public_state"];
        let st_arr = st["start_totals"].as_array().unwrap();
        let et_arr = st["end_totals"].as_array().unwrap();
        let shas: Vec<[u8; 32]> = st["transcript_shas_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| hex_decode_32(x.as_str().unwrap()))
            .collect();
        shards.push(ShardCommitmentLeaf {
            batch_id,
            shard_index: sp["index"].as_u64().unwrap() as u32,
            start_row: sp["start_row"].as_u64().unwrap() as u32,
            end_row: sp["end_row"].as_u64().unwrap() as u32,
            k: sp["k"].as_u64().unwrap() as u32,
            verifier_profile_hash: vp_hash,
            vk_sha256: hex_decode_32(sc["vk_sha256"].as_str().unwrap()),
            proof_sha256: hex_decode_32(sc["proof_sha256"].as_str().unwrap()),
            public_inputs_sha256: hex_decode_32(sc["public_inputs_sha256"].as_str().unwrap()),
            start_chain: hex_decode_32(st["start_chain_hex"].as_str().unwrap()),
            end_chain: hex_decode_32(st["end_chain_hex"].as_str().unwrap()),
            start_totals: [
                st_arr[0].as_u64().unwrap(),
                st_arr[1].as_u64().unwrap(),
                st_arr[2].as_u64().unwrap(),
            ],
            end_totals: [
                et_arr[0].as_u64().unwrap(),
                et_arr[1].as_u64().unwrap(),
                et_arr[2].as_u64().unwrap(),
            ],
            transcript_shas_root: compute_transcript_shas_root(&shas),
        });
    }

    (BatchCommitmentV1::commit(anchor, shards, k, final_chain), vk_by_k)
}

#[test]
fn versioned_ordered_commitment_cross_verifies_python_receipts() {
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let receipt_files = [
        "whir_shard02_demo16_warm.json",
        "whir_shard02_demo32_warm.json",
        "whir_shard02_demo64_warm.json",
        "whir_shard02_demo128_warm.json",
    ];
    let mut checked = 0usize;
    for name in receipt_files {
        let p = crate_dir.join("receipts").join(name);
        if !p.is_file() {
            continue;
        }
        let v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        let py_bc = &v["batch_commitment"];
        let (rust_bc, vk_by_k) = reconstruct_commitment_from_python_receipt(&v);

        // Bit-for-bit Python == Rust verification on EVERY root!
        assert_eq!(
            hex_encode(&rust_bc.header.batch_id),
            py_bc["batch_id_hex"].as_str().unwrap(),
            "{name}: batch_id mismatch"
        );
        assert_eq!(
            hex_encode(&rust_bc.header.verifier_profile_hash),
            py_bc["verifier_profile_hash_hex"].as_str().unwrap(),
            "{name}: verifier_profile_hash mismatch"
        );
        assert_eq!(
            hex_encode(&rust_bc.header.anchor_leaf_hash),
            py_bc["anchor_leaf_hex"].as_str().unwrap(),
            "{name}: anchor_leaf mismatch"
        );
        assert_eq!(
            hex_encode(&rust_bc.header.shard_merkle_root),
            py_bc["shard_merkle_root_hex"].as_str().unwrap(),
            "{name}: shard_merkle_root mismatch"
        );
        assert_eq!(
            hex_encode(&rust_bc.header.edge_merkle_root),
            py_bc["edge_merkle_root_hex"].as_str().unwrap(),
            "{name}: edge_merkle_root mismatch"
        );
        assert_eq!(
            hex_encode(&rust_bc.header.batch_commitment_root),
            py_bc["batch_commitment_root_hex"].as_str().unwrap(),
            "{name}: batch_commitment_root mismatch"
        );

        // Verify ALL continuity edges pass honestly under committed root
        assert_eq!(
            verify_continuity_edge_dispute(
                &rust_bc.header,
                &vk_by_k,
                &ContinuityEdgeEvidence::Entry {
                    anchor: rust_bc.anchor.clone(),
                    first_shard: rust_bc.shards[0].clone(),
                    first_shard_path: rust_bc.prove_shard(0),
                },
            ),
            DisputeVerdict::OperatorHonest
        );
        for e in 1..rust_bc.shards.len() {
            assert_eq!(
                verify_continuity_edge_dispute(
                    &rust_bc.header,
                    &vk_by_k,
                    &ContinuityEdgeEvidence::Internal {
                        edge_index: e,
                        left_shard: rust_bc.shards[e - 1].clone(),
                        left_path: rust_bc.prove_shard(e - 1),
                        right_shard: rust_bc.shards[e].clone(),
                        right_path: rust_bc.prove_shard(e),
                    },
                ),
                DisputeVerdict::OperatorHonest
            );
        }
        let last = rust_bc.shards.len() - 1;
        assert_eq!(
            verify_continuity_edge_dispute(
                &rust_bc.header,
                &vk_by_k,
                &ContinuityEdgeEvidence::Exit {
                    last_shard: rust_bc.shards[last].clone(),
                    last_shard_path: rust_bc.prove_shard(last),
                    anchor: rust_bc.anchor.clone(),
                },
            ),
            DisputeVerdict::OperatorHonest
        );
        checked += 1;
    }
    println!("Cross-verified {checked} live Python/Rust WHIR-SHARD-02 ordered batch commitments bit-for-bit!");
}

#[test]
fn selective_bitvm3_disputes_all_eight_adversarial_vectors_and_garbled_edge_gadget() {
    let t0 = Instant::now();
    let fx_a = build_synthetic_batch("batch-A-16rows", 16, 1);
    let fx_b = build_synthetic_batch("batch-B-16rows", 16, 1);
    let bc = &fx_a.commitment;

    let honest_verify_fn = |binding: &ShardDisputeBinding, proof: &[u8], pub_bytes: &[u8]| -> bool {
        let expected_tag = format!("VALID-SPARK-PROOF:batch-A-16rows:{}:", binding.shard_index);
        let mut expected = expected_tag.into_bytes();
        expected.extend_from_slice(&Sha256::digest(pub_bytes));
        proof == expected.as_slice()
    };

    // Baseline: honest batch passes DA, every continuity edge, AND selective shard dispute!
    for i in 0..bc.shards.len() {
        let req = ShardProofDisputeRequest {
            shard_index: i,
            leaf: bc.shards[i].clone(),
            shard_merkle_path: bc.prove_shard(i),
            left_edge: bc.edges[i].clone(),
            left_edge_path: bc.prove_edge(i),
            right_edge: bc.edges[i + 1].clone(),
            right_edge_path: bc.prove_edge(i + 1),
            proof_bytes: Some(fx_a.proof_payloads[i].clone()),
            public_inputs_bytes: Some(fx_a.pub_payloads[i].clone()),
            decoded_public_u8: Some(fx_a.decoded_pub_u8[i].clone()),
        };
        let (verdict, binding) = verify_shard_proof_dispute(&bc.header, &fx_a.vk_by_k, &req, honest_verify_fn);
        assert_eq!(verdict, DisputeVerdict::OperatorHonest);
        assert!(binding.is_some());
    }

    let mut vector_receipts: Vec<Value> = Vec::new();

    // 1. OMISSION: omit last shard (15 shards committed for a 16-row journal!)
    {
        let omitted_shards = bc.shards[..15].to_vec();
        let bad_bc = BatchCommitmentV1::commit(
            bc.anchor.clone(),
            omitted_shards,
            1,
            bc.header.final_chain,
        );
        let v = verify_continuity_edge_dispute(
            &bad_bc.header,
            &fx_a.vk_by_k,
            &ContinuityEdgeEvidence::Exit {
                last_shard: bad_bc.shards[14].clone(),
                last_shard_path: bad_bc.prove_shard(14),
                anchor: bad_bc.anchor.clone(),
            },
        );
        assert_eq!(v, DisputeVerdict::OperatorSlashed(SlashReason::OmissionOrRowSpanMismatch));
        vector_receipts.push(json!({
            "vector": "omission",
            "dispute_type": "ContinuityEdgeDispute(Exit)",
            "verdict": format!("{v:?}"),
            "slashed": true,
        }));
    }

    // 2. DUPLICATION: repeat shard 3 in slot 4 (both raw duplicate AND re-indexed duplicate)
    {
        let mut dup_raw = bc.shards.clone();
        dup_raw[4] = bc.shards[3].clone();
        let bad_bc_raw = BatchCommitmentV1::commit(bc.anchor.clone(), dup_raw, 1, bc.header.final_chain);
        let v_raw = verify_continuity_edge_dispute(
            &bad_bc_raw.header,
            &fx_a.vk_by_k,
            &ContinuityEdgeEvidence::Internal {
                edge_index: 4,
                left_shard: bad_bc_raw.shards[3].clone(),
                left_path: bad_bc_raw.prove_shard(3),
                right_shard: bad_bc_raw.shards[4].clone(),
                right_path: bad_bc_raw.prove_shard(4),
            },
        );
        assert_eq!(v_raw, DisputeVerdict::OperatorSlashed(SlashReason::DuplicationOrReordering));

        let mut dup_reindexed = bc.shards.clone();
        dup_reindexed[4] = bc.shards[3].clone();
        dup_reindexed[4].shard_index = 4;
        let bad_bc_re = BatchCommitmentV1::commit(bc.anchor.clone(), dup_reindexed, 1, bc.header.final_chain);
        let v_re = verify_continuity_edge_dispute(
            &bad_bc_re.header,
            &fx_a.vk_by_k,
            &ContinuityEdgeEvidence::Internal {
                edge_index: 4,
                left_shard: bad_bc_re.shards[3].clone(),
                left_path: bad_bc_re.prove_shard(3),
                right_shard: bad_bc_re.shards[4].clone(),
                right_path: bad_bc_re.prove_shard(4),
            },
        );
        assert_eq!(v_re, DisputeVerdict::OperatorSlashed(SlashReason::DuplicationOrReordering));
        vector_receipts.push(json!({
            "vector": "duplication",
            "dispute_type": "ContinuityEdgeDispute(Internal)",
            "raw_verdict": format!("{v_raw:?}"),
            "reindexed_verdict": format!("{v_re:?}"),
            "slashed": true,
        }));
    }

    // 3. REORDERING: swap shard 2 and shard 3
    {
        let mut reord = bc.shards.clone();
        reord.swap(2, 3);
        let bad_bc = BatchCommitmentV1::commit(bc.anchor.clone(), reord, 1, bc.header.final_chain);
        let v = verify_continuity_edge_dispute(
            &bad_bc.header,
            &fx_a.vk_by_k,
            &ContinuityEdgeEvidence::Internal {
                edge_index: 2,
                left_shard: bad_bc.shards[1].clone(),
                left_path: bad_bc.prove_shard(1),
                right_shard: bad_bc.shards[2].clone(),
                right_path: bad_bc.prove_shard(2),
            },
        );
        assert_eq!(v, DisputeVerdict::OperatorSlashed(SlashReason::DuplicationOrReordering));
        // Also check inclusion proof of shard 2 fails at slot 3 under honest root!
        assert!(!verify_merkle_inclusion(
            bc.shards[2].leaf_hash(),
            3,
            &bc.prove_shard(2),
            bc.header.shard_merkle_root
        ));
        vector_receipts.push(json!({
            "vector": "reordering",
            "dispute_type": "ContinuityEdgeDispute(Internal) + OrderedMerkleIndex",
            "verdict": format!("{v:?}"),
            "slashed": true,
        }));
    }

    // 4. CROSS-BATCH SUBSTITUTION: splice valid shard 5 from batch B into batch A
    {
        let mut spliced = bc.shards.clone();
        spliced[5] = fx_b.commitment.shards[5].clone();
        let bad_bc = BatchCommitmentV1::commit(bc.anchor.clone(), spliced, 1, bc.header.final_chain);
        let v_edge = verify_continuity_edge_dispute(
            &bad_bc.header,
            &fx_a.vk_by_k,
            &ContinuityEdgeEvidence::Internal {
                edge_index: 5,
                left_shard: bad_bc.shards[4].clone(),
                left_path: bad_bc.prove_shard(4),
                right_shard: bad_bc.shards[5].clone(),
                right_path: bad_bc.prove_shard(5),
            },
        );
        assert_eq!(v_edge, DisputeVerdict::OperatorSlashed(SlashReason::CrossBatchSubstitution));

        let v_da = verify_data_availability_challenge(
            &bad_bc.header,
            &DataAvailabilityResponse {
                shard_index: 5,
                leaf: bad_bc.shards[5].clone(),
                shard_merkle_path: bad_bc.prove_shard(5),
                proof_bytes: Some(fx_b.proof_payloads[5].clone()),
                public_inputs_bytes: Some(fx_b.pub_payloads[5].clone()),
                decoded_public_u8: Some(fx_b.decoded_pub_u8[5].clone()),
            },
        );
        assert_eq!(v_da, DisputeVerdict::OperatorSlashed(SlashReason::CrossBatchSubstitution));
        vector_receipts.push(json!({
            "vector": "cross_batch_substitution",
            "dispute_type": "ContinuityEdgeDispute + DataAvailabilityChallenge",
            "edge_verdict": format!("{v_edge:?}"),
            "da_verdict": format!("{v_da:?}"),
            "slashed": true,
        }));
    }

    // 5. INVALID PROOF: corrupt proof bytes on shard 7 while keeping ALL public inputs & continuity valid!
    {
        let mut bad_proof_bytes = fx_a.proof_payloads[7].clone();
        bad_proof_bytes[0] ^= 0xFF;
        let mut bad_shards = bc.shards.clone();
        bad_shards[7].proof_sha256 = Sha256::digest(&bad_proof_bytes).into();
        let bad_bc = BatchCommitmentV1::commit(bc.anchor.clone(), bad_shards, 1, bc.header.final_chain);

        // Continuity edges around shard 7 STILL pass — forcing a selective ShardProofDispute!
        assert_eq!(
            verify_continuity_edge_dispute(
                &bad_bc.header,
                &fx_a.vk_by_k,
                &ContinuityEdgeEvidence::Internal {
                    edge_index: 7,
                    left_shard: bad_bc.shards[6].clone(),
                    left_path: bad_bc.prove_shard(6),
                    right_shard: bad_bc.shards[7].clone(),
                    right_path: bad_bc.prove_shard(7),
                },
            ),
            DisputeVerdict::OperatorHonest
        );
        let req = ShardProofDisputeRequest {
            shard_index: 7,
            leaf: bad_bc.shards[7].clone(),
            shard_merkle_path: bad_bc.prove_shard(7),
            left_edge: bad_bc.edges[7].clone(),
            left_edge_path: bad_bc.prove_edge(7),
            right_edge: bad_bc.edges[8].clone(),
            right_edge_path: bad_bc.prove_edge(8),
            proof_bytes: Some(bad_proof_bytes),
            public_inputs_bytes: Some(fx_a.pub_payloads[7].clone()),
            decoded_public_u8: Some(fx_a.decoded_pub_u8[7].clone()),
        };
        let (v, binding) = verify_shard_proof_dispute(&bad_bc.header, &fx_a.vk_by_k, &req, honest_verify_fn);
        assert_eq!(v, DisputeVerdict::OperatorSlashed(SlashReason::InvalidShardProof));
        let b = binding.expect("binding must be formed for BitVM3 proof dispute");
        vector_receipts.push(json!({
            "vector": "invalid_proof",
            "dispute_type": "ShardProofDispute(shard_index=7)",
            "verdict": format!("{v:?}"),
            "binding_digest_hex": hex_encode(&b.binding_digest),
            "slashed": true,
        }));
    }

    // 6. CONFLICTING ENDPOINTS: shard 5 end_chain != shard 6 start_chain
    {
        let mut bad_shards = bc.shards.clone();
        bad_shards[5].end_chain[0] ^= 0x01;
        let bad_bc = BatchCommitmentV1::commit(bc.anchor.clone(), bad_shards, 1, bc.header.final_chain);
        let v = verify_continuity_edge_dispute(
            &bad_bc.header,
            &fx_a.vk_by_k,
            &ContinuityEdgeEvidence::Internal {
                edge_index: 6,
                left_shard: bad_bc.shards[5].clone(),
                left_path: bad_bc.prove_shard(5),
                right_shard: bad_bc.shards[6].clone(),
                right_path: bad_bc.prove_shard(6),
            },
        );
        assert_eq!(v, DisputeVerdict::OperatorSlashed(SlashReason::ConflictingEndpoints));
        vector_receipts.push(json!({
            "vector": "conflicting_endpoints",
            "dispute_type": "ContinuityEdgeDispute(Internal edge=6)",
            "verdict": format!("{v:?}"),
            "slashed": true,
        }));
    }

    // 7. INCORRECT TOTALS: entry non-zero, internal mismatch, AND exit mismatch against journal anchor
    {
        let mut s_entry = bc.shards.clone();
        s_entry[0].start_totals = [100, 0, 0];
        let bc_entry = BatchCommitmentV1::commit(bc.anchor.clone(), s_entry, 1, bc.header.final_chain);
        let v_entry = verify_continuity_edge_dispute(
            &bc_entry.header,
            &fx_a.vk_by_k,
            &ContinuityEdgeEvidence::Entry {
                anchor: bc_entry.anchor.clone(),
                first_shard: bc_entry.shards[0].clone(),
                first_shard_path: bc_entry.prove_shard(0),
            },
        );
        assert_eq!(v_entry, DisputeVerdict::OperatorSlashed(SlashReason::IncorrectTotals));

        let mut s_mid = bc.shards.clone();
        s_mid[4].end_totals[1] += 1;
        let bc_mid = BatchCommitmentV1::commit(bc.anchor.clone(), s_mid, 1, bc.header.final_chain);
        let v_mid = verify_continuity_edge_dispute(
            &bc_mid.header,
            &fx_a.vk_by_k,
            &ContinuityEdgeEvidence::Internal {
                edge_index: 5,
                left_shard: bc_mid.shards[4].clone(),
                left_path: bc_mid.prove_shard(4),
                right_shard: bc_mid.shards[5].clone(),
                right_path: bc_mid.prove_shard(5),
            },
        );
        assert_eq!(v_mid, DisputeVerdict::OperatorSlashed(SlashReason::IncorrectTotals));

        let mut s_exit = bc.shards.clone();
        s_exit[15].end_totals[2] += 500;
        let bc_exit = BatchCommitmentV1::commit(bc.anchor.clone(), s_exit, 1, bc.header.final_chain);
        let v_exit = verify_continuity_edge_dispute(
            &bc_exit.header,
            &fx_a.vk_by_k,
            &ContinuityEdgeEvidence::Exit {
                last_shard: bc_exit.shards[15].clone(),
                last_shard_path: bc_exit.prove_shard(15),
                anchor: bc_exit.anchor.clone(),
            },
        );
        assert_eq!(v_exit, DisputeVerdict::OperatorSlashed(SlashReason::IncorrectTotals));
        vector_receipts.push(json!({
            "vector": "incorrect_totals",
            "dispute_type": "ContinuityEdgeDispute(Entry/Internal/Exit)",
            "entry_verdict": format!("{v_entry:?}"),
            "internal_verdict": format!("{v_mid:?}"),
            "exit_verdict": format!("{v_exit:?}"),
            "slashed": true,
        }));
    }

    // 8. UNAVAILABLE SHARD DATA: missing proof, missing public inputs, AND wrong preimage bytes
    {
        let v_missing_proof = verify_data_availability_challenge(
            &bc.header,
            &DataAvailabilityResponse {
                shard_index: 9,
                leaf: bc.shards[9].clone(),
                shard_merkle_path: bc.prove_shard(9),
                proof_bytes: None,
                public_inputs_bytes: Some(fx_a.pub_payloads[9].clone()),
                decoded_public_u8: Some(fx_a.decoded_pub_u8[9].clone()),
            },
        );
        assert_eq!(v_missing_proof, DisputeVerdict::OperatorSlashed(SlashReason::UnavailableShardData));

        let v_missing_pub = verify_data_availability_challenge(
            &bc.header,
            &DataAvailabilityResponse {
                shard_index: 9,
                leaf: bc.shards[9].clone(),
                shard_merkle_path: bc.prove_shard(9),
                proof_bytes: Some(fx_a.proof_payloads[9].clone()),
                public_inputs_bytes: None,
                decoded_public_u8: None,
            },
        );
        assert_eq!(v_missing_pub, DisputeVerdict::OperatorSlashed(SlashReason::UnavailableShardData));

        let v_wrong_preimage = verify_data_availability_challenge(
            &bc.header,
            &DataAvailabilityResponse {
                shard_index: 9,
                leaf: bc.shards[9].clone(),
                shard_merkle_path: bc.prove_shard(9),
                proof_bytes: Some(b"WRONG-DATA".to_vec()),
                public_inputs_bytes: Some(fx_a.pub_payloads[9].clone()),
                decoded_public_u8: Some(fx_a.decoded_pub_u8[9].clone()),
            },
        );
        assert_eq!(v_wrong_preimage, DisputeVerdict::OperatorSlashed(SlashReason::UnavailableShardData));
        vector_receipts.push(json!({
            "vector": "unavailable_shard_data",
            "dispute_type": "DataAvailabilityChallenge(shard_index=9)",
            "missing_proof": format!("{v_missing_proof:?}"),
            "missing_public_inputs": format!("{v_missing_pub:?}"),
            "wrong_preimage": format!("{v_wrong_preimage:?}"),
            "slashed": true,
        }));
    }

    // 9. REAL BitVM3 Garbled Cut-and-Choose + Local Gate Dispute on the O(1) Continuity-Edge Gadget!
    let honest_bits = encode_continuity_edge_circuit_bits(
        &bc.header.batch_id,
        &bc.shards[5].batch_id,
        &bc.shards[6].batch_id,
        &bc.shards[5].end_chain,
        &bc.shards[6].start_chain,
        bc.shards[5].end_totals,
        bc.shards[6].start_totals,
        bc.shards[5].end_row,
        bc.shards[6].start_row,
    );
    let mut bad_end_chain = bc.shards[5].end_chain;
    bad_end_chain[0] ^= 1;
    let bad_endpoint_bits = encode_continuity_edge_circuit_bits(
        &bc.header.batch_id,
        &bc.shards[5].batch_id,
        &bc.shards[6].batch_id,
        &bad_end_chain,
        &bc.shards[6].start_chain,
        bc.shards[5].end_totals,
        bc.shards[6].start_totals,
        bc.shards[5].end_row,
        bc.shards[6].start_row,
    );

    let builder_garble =
        |ctx: &mut StreamingMode<GarbleMode<AesCcrGateHasher, Blake3AccumulatingHash>>,
         wires: &Vec<WireId>|
         -> WireId { continuity_edge_dispute_circuit(ctx, wires) };

    let cfg = Config::<BitLenInput>::new(
        4,
        1,
        BitLenInput {
            num_bits: CONTINUITY_EDGE_CIRCUIT_BITS,
        },
    );
    let mut g_rng = ChaCha20Rng::seed_from_u64(0x5A1A_D002);
    let mut garbler = Garbler::<BitLenInput, AesCcrGateHasher>::create(
        &mut g_rng,
        cfg.clone(),
        4096,
        builder_garble,
    );
    let commit1 = garbler.commit_phase_one::<Sha256LabelCommitHasher>();
    let mut e_rng = ChaCha20Rng::seed_from_u64(0xE0A1_D002);
    let mut evaluator = Evaluator::<BitLenInput, AesCcrGateHasher, Sha256LabelCommitHasher>::create(
        &mut e_rng,
        cfg,
        commit1.clone(),
    );
    let nonce = evaluator.get_nonce();
    let commit2 = garbler.commit_phase_two::<Sha256LabelCommitHasher>(nonce);
    evaluator.fill_second_commit(commit2);
    let finalized_idxs = evaluator.finalized_indexes().to_vec();
    let chosen = garbler.open_commit_without_ciphertexts(finalized_idxs);
    assert_eq!(chosen.revealed.len(), 3);
    evaluator
        .run_regarbling(chosen.revealed.clone(), 4096, builder_garble)
        .expect("cut-and-choose continuity edge circuit verification must pass");

    let (fin_idx, fin_seed) = chosen.finalized[0];
    let fin_commit1 = &commit1[fin_idx];
    let fin_input_garbled = garbler.input_labels_for(fin_idx);
    let fin_output_garbled = garbler.output_wire(fin_idx).unwrap().clone();
    let fin_salt = *fin_commit1.gate_hasher_seed();
    let fin_true_const = fin_commit1.true_constant();
    let fin_false_const = fin_commit1.false_constant();
    let in_tree = InputCommitmentTree::build(fin_commit1.input_commitments().to_vec());

    // Measure exact non-free count first
    let pre: StreamingResult<GarbleMode<AesCcrGateHasher, ()>, BitLenInput, GarbledWire> =
        CircuitBuilder::streaming_garbling(
            BitLenInput {
                num_bits: CONTINUITY_EDGE_CIRCUIT_BITS,
            },
            4096,
            fin_seed,
            (),
            continuity_edge_dispute_circuit,
        );
    let nf_edge = pre.gate_count.nonfree_gate_count();
    let total_edge = pre.gate_count.total_gate_count();
    let target_cts = vec![0u64, nf_edge / 2, nf_edge - 1];

    let run_garbled_edge = |bits: &[bool]| -> (bool, [u8; 32], Bitvm3CircuitCommitment, LocalGateDisputeProof) {
        let (tx, rx) = channel::bounded::<S>(4096);
        let t_clone = target_cts.clone();
        let gh = thread::spawn(move || {
            let comm = StreamingCiphertextCommitter::new(&t_clone, Some(tx));
            CircuitBuilder::<GarbleMode<AesCcrGateHasher, StreamingCiphertextCommitter>>::streaming_garbling::<
                _,
                _,
                GarbledWire,
            >(
                BitLenInput {
                    num_bits: CONTINUITY_EDGE_CIRCUIT_BITS,
                },
                4096,
                fin_seed,
                comm,
                continuity_edge_dispute_circuit,
            )
        });
        let active = ActiveWireInput::from_garbled_and_bits(&fin_input_garbled, bits);
        let eval_mode = GateTraceEvaluateMode::new(
            AesCcrGateHasher::new(fin_salt),
            4096,
            S::from_u128(fin_true_const),
            S::from_u128(fin_false_const),
            rx,
            &target_cts,
        );
        let eval_res: StreamingResult<_, _, TracedEvaluatedOutput> =
            CircuitBuilder::run_streaming(active.clone(), eval_mode, continuity_edge_dispute_circuit);
        let g_res = gh.join().unwrap();
        let ct_res = &g_res.ciphertext_handler_result;
        assert_eq!(ct_res.count, nf_edge);
        assert_eq!(ct_res.blake3_hash, fin_commit1.ciphertext_hash());

        let stmt_digest = [0u32; 8];
        let commitment = Bitvm3CircuitCommitment {
            statement_digest: stmt_digest,
            statement_digest_sha256: bc.header.batch_commitment_root,
            vk_id_sha256: bc.header.verifier_profile_hash,
            total_nonfree_gates: ct_res.count,
            num_input_wires: CONTINUITY_EDGE_CIRCUIT_BITS,
            ciphertext_blake3: ct_res.blake3_hash,
            ciphertext_merkle_root: ct_res.sha256_merkle_root,
            input_commits_merkle_root: in_tree.root,
            output_commit_true: fin_commit1.output_commit_true(),
            output_commit_false: fin_commit1.output_commit_false(),
            true_constant: fin_true_const,
            false_constant: fin_false_const,
            gate_hasher_salt_u128: fin_salt.to_u128(),
        };
        // Authenticate published input wire proofs against input_commits_merkle_root
        for idx in 0..32 {
            let p = in_tree.prove_published_wire(idx, &active.wires[idx]);
            assert!(p.verify(commitment.input_commits_merkle_root));
        }
        // Anti-equivocation Delta recovery check on wire 0
        let eq = in_tree.prove_equivocation(0, fin_input_garbled[0].label0, fin_input_garbled[0].label1);
        let delta_be = eq.verify_and_recover_delta(commitment.input_commits_merkle_root).unwrap();
        assert_eq!(
            delta_be,
            (fin_input_garbled[0].label0 ^ &fin_input_garbled[0].label1)
                .to_u128()
                .to_be_bytes()
        );

        let gw = &eval_res.ciphertext_handler_result.captured_gates[1];
        let ct_idx = gw.nonfree_ct_index.unwrap();
        let ct_proof = ct_res.prove_ciphertext(ct_idx).unwrap();
        let dispute = LocalGateDisputeProof {
            gate_id: gw.gate_id,
            gate_type_code: gw.gate_type_code,
            a_active_label_u128: gw.a_active_label_u128,
            a_value: gw.a_value,
            b_active_label_u128: gw.b_active_label_u128,
            b_value: gw.b_value,
            asserted_c_label_u128: gw.c_active_label_u128,
            asserted_c_value: gw.c_value,
            ct_proof: Some(ct_proof),
        };
        let active_commit = sha256_commit_label(eval_res.output_value.0.active_label);
        (eval_res.output_value.0.value, active_commit, commitment, dispute)
    };

    let (h_val, h_commit, h_comm, h_dispute) = run_garbled_edge(&honest_bits);
    assert!(h_val);
    assert_eq!(h_commit, fin_commit1.output_commit_true());
    assert_eq!(h_commit, sha256_commit_label(fin_output_garbled.label1));
    assert_eq!(
        h_dispute.verify_aes_ccr(&h_comm),
        GateDisputeVerdict::HonestEvaluationNoFraud
    );
    let mut forged = h_dispute.clone();
    forged.asserted_c_label_u128 ^= 0xDEAD_BEEF;
    assert!(matches!(
        forged.verify_aes_ccr(&h_comm),
        GateDisputeVerdict::FraudProven { .. }
    ));

    let (b_val, b_commit, _, _) = run_garbled_edge(&bad_endpoint_bits);
    assert!(!b_val);
    assert_eq!(b_commit, fin_commit1.output_commit_false());

    let receipt = json!({
        "schema": "whir-shard02/selective-disputes/v1",
        "passed": true,
        "all_eight_adversarial_vectors_slashed": true,
        "adversarial_vectors": vector_receipts,
        "continuity_edge_bitvm3_garbled_gadget": {
            "input_bits": CONTINUITY_EDGE_CIRCUIT_BITS,
            "total_gates": total_edge,
            "nonfree_gates": nf_edge,
            "free_gates": total_edge - nf_edge,
            "one_time_ciphertext_bytes": nf_edge * 16,
            "cut_and_choose_n4_verified": true,
            "honest_edge_output_commit_true": true,
            "conflicting_endpoint_output_commit_false": true,
            "local_gate_dispute_honest_accepted": true,
            "local_gate_dispute_forged_garbler_slashed": true,
            "ciphertext_merkle_root_hex": hex_encode(&h_comm.ciphertext_merkle_root),
            "input_commits_merkle_root_hex": hex_encode(&h_comm.input_commits_merkle_root),
        },
        "wall_seconds": (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
    });
    let out_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("receipts")
        .join("whir_shard02_selective_disputes.json");
    fs::write(&out_path, serde_json::to_string_pretty(&receipt).unwrap()).unwrap();
    println!(
        "WHIR-SHARD-02 selective disputes passed (8/8 adversarial vectors slashed; garbled continuity-edge gadget = {nf_edge} non-free gates = {} B)!",
        nf_edge * 16
    );
}
