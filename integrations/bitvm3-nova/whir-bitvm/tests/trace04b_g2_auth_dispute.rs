//! WHIR-BITVM-TRACE-04B Gate G2: Authenticated Dispute Protocol Test Suite.
//!
//! Verifies BIP-340 Schnorr envelope authentication, chain-derived deadlines, dual-root
//! authenticated equivocation, exact tree-size/endpoint binding, immediate 1-step isolation,
//! reorg-aware replay protection, fail-closed unavailable evidence, separation of no-response
//! timeouts vs forged operator responses, and zero-slashing rejection of bogus challenger evidence
//! on real SHZ `k=1` Trace-VM V2 executions (`shard0`).

use std::{fs, path::PathBuf, time::Instant};

use serde_json::json;
use sha2::{Digest, Sha256};
use spartan_whir::{PoseidonProof, PoseidonProofKind, QuinticExtension as EF};
use p3_field::PrimeCharacteristicRing;
use whir_bitvm::{
    bip340::{derive_secret_key, xonly_pubkey_from_seckey},
    bitvm3::{merkle_prove_from_leaves, merkle_root_from_leaves},
    dispute_v2::{
        AuthenticatedBisectionSessionV2, BisectionPhaseV2, BitcoinNetworkV2, ChainStateTracker,
        ChallengerChoicePayloadV2, ChallengerRejectionReasonV2, DaRequestPayloadV2,
        DaResponsePayloadV2, DisputeContractV2, DisputeRole, DisputeVerdictV2, EnvelopeMetaV2,
        OperatorMidpointPayloadV2, OperatorTraceAssertionPayloadV2, OutPointV2,
        SignedChallengerChoiceV2, SignedDaRequestV2, SignedDaResponseV2, SignedOperatorAssertionV2,
        SignedOperatorMidpointV2, SlashReasonV2, evaluate_assertion_equivocation_v2,
        evaluate_da_dispute_v2, evaluate_midpoint_equivocation_v2,
        verify_exact_size_indexed_merkle_opening,
    },
    shard_dispute::{
        AnchorCommitmentLeaf, BatchCommitmentV1, ShardCommitmentLeaf, compute_batch_id_v1,
        compute_transcript_shas_root, compute_verifier_profile_hash_v1,
    },
    spark_program_v2::{
        SHZ_K1_PROFILE_ID_V2, SHZ_K1_RELATION_ID_V2, compile_spark_verifier_program_v2,
        verify_pinned_spark_proof_v2,
    },
    spark_verifier::FramedSparkProofWords,
    trace_vm::{
        CompactSparkVkJson, ProofTapeTree, decode_bincode_public_inputs_u32,
        frame_poseidon_spark_proof,
    },
    trace_vm_v2::{
        CapturePolicyV2, build_minimal_test_program_v2, execute_program_v2,
    },
};

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn blk(seed: &str) -> [u8; 32] {
    Sha256::digest(seed.as_bytes()).into()
}

fn make_meta(
    contract: &DisputeContractV2,
    role: DisputeRole,
    committed_root: [u8; 32],
    total_steps: u32,
    lo: u32,
    hi: u32,
    step_index: u32,
    round: u32,
    nonce: u64,
    anchor_block_hash: [u8; 32],
) -> EnvelopeMetaV2 {
    EnvelopeMetaV2 {
        role,
        session_id: contract.session_id,
        network: contract.network,
        funding_outpoint: contract.funding_outpoint,
        batch_id: contract.batch_id,
        shard_index: contract.shard_index,
        program_id: contract.program_id,
        vk_sha256: contract.vk_sha256,
        profile_id: contract.profile_id.clone(),
        committed_root,
        total_steps,
        interval_lo: lo,
        interval_hi: hi,
        step_index,
        round,
        nonce,
        anchor_block_hash,
    }
}

#[test]
fn g2_authenticated_dispute_protocol_end_to_end_and_adversarial_suite() {
    let t0 = Instant::now();
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fix = manifest_dir.join("fixtures/shz_k1_shard");

    let vk_json: CompactSparkVkJson =
        serde_json::from_str(&fs::read_to_string(fix.join("spark_vk_compact.json")).unwrap())
            .unwrap();
    let vk_sha = vk_json.vk_sha256_bytes().unwrap();
    let spec = vk_json.to_verifier_spec(false);
    let program = compile_spark_verifier_program_v2(
        &spec,
        vk_sha,
        SHZ_K1_RELATION_ID_V2,
        SHZ_K1_PROFILE_ID_V2,
    );

    let shard0_proof = fs::read(fix.join("shard0_spark_proof.bin")).unwrap();
    let shard0_pi = fs::read(fix.join("shard0_public_inputs.bin")).unwrap();
    let shard0_pi_u32 = decode_bincode_public_inputs_u32(&shard0_pi).unwrap();
    let s0_pp: PoseidonProof<EF> = bincode::deserialize(&shard0_proof).unwrap();
    let s0_framed = frame_poseidon_spark_proof(&spec, &shard0_pi_u32, &s0_pp).unwrap();

    // Deterministic regtest keys (BIP-340 x-only secp256k1)
    let op_sk = derive_secret_key(b"WHIR-TRACE-04B-G2-operator-seckey");
    let ch_sk = derive_secret_key(b"WHIR-TRACE-04B-G2-challenger-seckey");
    let op_pk = xonly_pubkey_from_seckey(&op_sk).unwrap();
    let ch_pk = xonly_pubkey_from_seckey(&ch_sk).unwrap();
    let aux = blk("aux-rand-g2");

    // Build a valid single-shard BatchCommitmentV1 for DA tests
    let batch_id = compute_batch_id_v1(&blk("journal"), &blk("init"), &blk("final"), 1, [10, 20, 30]);
    let mut vk_map = std::collections::BTreeMap::new();
    vk_map.insert(1u32, vk_sha);
    let prof_hash = compute_verifier_profile_hash_v1(true, 116, &vk_sha, &vk_map);
    let anchor = AnchorCommitmentLeaf {
        batch_id,
        verifier_profile_hash: prof_hash,
        vk_sha256: vk_sha,
        proof_sha256: Sha256::digest(&shard0_proof).into(),
        public_inputs_sha256: Sha256::digest(&shard0_pi).into(),
        journal_sha256: blk("journal"),
        initial_chain: blk("init"),
        total_rows: 1,
        final_totals: [10, 20, 30],
    };
    let shard_leaf = ShardCommitmentLeaf {
        batch_id,
        shard_index: 0,
        start_row: 0,
        end_row: 1,
        k: 1,
        verifier_profile_hash: prof_hash,
        vk_sha256: vk_sha,
        proof_sha256: Sha256::digest(&shard0_proof).into(),
        public_inputs_sha256: Sha256::digest(&shard0_pi).into(),
        start_chain: blk("init"),
        end_chain: blk("final"),
        start_totals: [0, 0, 0],
        end_totals: [10, 20, 30],
        transcript_shas_root: compute_transcript_shas_root(&[blk("tr0")]),
    };
    let batch = BatchCommitmentV1::commit(anchor, vec![shard_leaf.clone()], 1, blk("final"));
    let shard_path = batch.prove_shard(0);

    let contract = DisputeContractV2::new(
        BitcoinNetworkV2::Regtest,
        OutPointV2 {
            txid: blk("prefunded-bond-txid-0"),
            vout: 0,
        },
        batch_id,
        0,
        program.program_id,
        program.descriptor.code_root,
        vk_sha,
        SHZ_K1_PROFILE_ID_V2,
        op_pk,
        ch_pk,
        6, // DA window
        6, // operator turn window
        6, // challenger turn window
    );

    // -----------------------------------------------------------------------
    // 1. Real SHZ k=1 Honest Execution & 23-Round Authenticated Bisection
    // -----------------------------------------------------------------------
    let honest_run = verify_pinned_spark_proof_v2(
        &program,
        &spec,
        &shard0_proof,
        &shard0_pi,
        CapturePolicyV2::None,
    )
    .unwrap();
    assert!(honest_run.summary.accepted);
    let total_steps = honest_run.summary.total_steps as u32;
    let ckpts = &honest_run.checkpoint_hashes;
    let root = honest_run.summary.checkpoint_merkle_root;

    let mut chain = ChainStateTracker::new_genesis(blk("regtest-genesis"));
    let b1 = chain.mine_block(blk("blk-1"));

    let assert_payload = OperatorTraceAssertionPayloadV2 {
        checkpoint_merkle_root: root,
        total_steps,
        initial_header: honest_run.initial_header.clone(),
        initial_merkle_path: merkle_prove_from_leaves(ckpts, 0),
        final_header: honest_run.final_header.clone(),
        final_merkle_path: merkle_prove_from_leaves(ckpts, total_steps as usize),
    };
    let signed_assert = SignedOperatorAssertionV2::sign(
        make_meta(
            &contract,
            DisputeRole::Operator,
            root,
            total_steps,
            0,
            total_steps,
            0,
            0,
            1,
            b1.block_hash,
        ),
        assert_payload.clone(),
        &op_sk,
        &aux,
    )
    .unwrap();

    // Unavailable on active chain BEFORE confirmation -> fail closed!
    let unconf = AuthenticatedBisectionSessionV2::open(
        contract.clone(),
        &mut chain,
        &program,
        &shard0_pi_u32,
        honest_run.summary.proof_tape_root,
        s0_framed.words.len() as u32,
        s0_framed.raw_word_len,
        &signed_assert,
    );
    assert_eq!(
        unconf.unwrap_err(),
        DisputeVerdictV2::ChallengeRejected(
            ChallengerRejectionReasonV2::EvidenceUnavailableOnActiveChain
        )
    );

    // Confirm on chain & open session!
    chain.confirm_event_at_tip(signed_assert.envelope_id());
    let mut sess = AuthenticatedBisectionSessionV2::open(
        contract.clone(),
        &mut chain,
        &program,
        &shard0_pi_u32,
        honest_run.summary.proof_tape_root,
        s0_framed.words.len() as u32,
        s0_framed.raw_word_len,
        &signed_assert,
    )
    .expect("honest assertion opens authenticated bisection");

    // Drive full 23-round signed bisection (challenger always probes left to step 0)
    let mut nonce_op = 10u64;
    let mut nonce_ch = 10u64;
    let mut honest_rounds = 0u32;
    while !matches!(sess.phase, BisectionPhaseV2::IsolatedSingleStep { .. }) {
        let mid = sess.expected_mid();
        let tip = chain.mine_block(blk(&format!("honest-op-r{honest_rounds}")));
        let op_msg = SignedOperatorMidpointV2::sign(
            make_meta(
                &contract,
                DisputeRole::Operator,
                root,
                total_steps,
                sess.lo,
                sess.hi,
                mid,
                sess.round,
                nonce_op,
                tip.block_hash,
            ),
            OperatorMidpointPayloadV2 {
                mid_index: mid,
                mid_state_hash: ckpts[mid as usize],
                merkle_path: merkle_prove_from_leaves(ckpts, mid as usize),
            },
            &op_sk,
            &aux,
        )
        .unwrap();
        nonce_op += 1;
        chain.confirm_event_at_tip(op_msg.envelope_id());
        sess.apply_operator_midpoint(&mut chain, &op_msg).unwrap();

        // Test bogus challenger turn with WRONG signature -> rejected WITHOUT slashing honest operator!
        let mut bogus_ch = SignedChallengerChoiceV2::sign(
            make_meta(
                &contract,
                DisputeRole::Challenger,
                root,
                total_steps,
                sess.lo,
                sess.hi,
                mid,
                sess.round,
                nonce_ch,
                tip.block_hash,
            ),
            ChallengerChoicePayloadV2 {
                mid_index: mid,
                take_left: true,
            },
            &ch_sk,
            &aux,
        )
        .unwrap();
        if honest_rounds == 0 {
            bogus_ch.signature[0] ^= 0xFF;
            assert_eq!(
                sess.apply_challenger_choice(&mut chain, &bogus_ch),
                Err(DisputeVerdictV2::ChallengeRejected(
                    ChallengerRejectionReasonV2::UnauthenticatedEvidence
                ))
            );
            // Wrong round/mid_index signed by challenger -> BogusChallengerOpening, no slash!
            let bad_scope = SignedChallengerChoiceV2::sign(
                make_meta(
                    &contract,
                    DisputeRole::Challenger,
                    root,
                    total_steps,
                    sess.lo,
                    sess.hi,
                    mid,
                    sess.round + 99,
                    nonce_ch,
                    tip.block_hash,
                ),
                ChallengerChoicePayloadV2 {
                    mid_index: mid,
                    take_left: true,
                },
                &ch_sk,
                &aux,
            )
            .unwrap();
            chain.confirm_event_at_tip(bad_scope.envelope_id());
            assert_eq!(
                sess.apply_challenger_choice(&mut chain, &bad_scope),
                Err(DisputeVerdictV2::ChallengeRejected(
                    ChallengerRejectionReasonV2::BogusChallengerOpening
                ))
            );
        }

        let tip2 = chain.mine_block(blk(&format!("honest-ch-r{honest_rounds}")));
        let ch_msg = SignedChallengerChoiceV2::sign(
            make_meta(
                &contract,
                DisputeRole::Challenger,
                root,
                total_steps,
                sess.lo,
                sess.hi,
                mid,
                sess.round,
                nonce_ch,
                tip2.block_hash,
            ),
            ChallengerChoicePayloadV2 {
                mid_index: mid,
                take_left: true,
            },
            &ch_sk,
            &aux,
        )
        .unwrap();
        nonce_ch += 1;
        chain.confirm_event_at_tip(ch_msg.envelope_id());
        sess.apply_challenger_choice(&mut chain, &ch_msg).unwrap();
        honest_rounds += 1;
    }

    let BisectionPhaseV2::IsolatedSingleStep { step_index, .. } = sess.phase else {
        panic!("expected IsolatedSingleStep");
    };
    assert_eq!(step_index, 0);
    // Capture real V2 witness for isolated step 0 and adjudicate with BOTH native + BitVM3 circuit!
    let step0_run = verify_pinned_spark_proof_v2(
        &program,
        &spec,
        &shard0_proof,
        &shard0_pi,
        CapturePolicyV2::SingleStep(0),
    )
    .unwrap();
    let verdict_honest = sess.adjudicate_isolated_step_v2(
        &mut chain,
        &program,
        Some(&step0_run.captured_witnesses[0]),
        true,
    );
    assert_eq!(verdict_honest, DisputeVerdictV2::OperatorHonest);
    println!("G2 honest 23-round signed bisection + V2 circuit adjudication PASS ({honest_rounds} rounds)");

    // Replay of settled session on active chain MUST be rejected!
    let replay_open = AuthenticatedBisectionSessionV2::open(
        contract.clone(),
        &mut chain,
        &program,
        &shard0_pi_u32,
        honest_run.summary.proof_tape_root,
        s0_framed.words.len() as u32,
        s0_framed.raw_word_len,
        &signed_assert,
    );
    assert_eq!(
        replay_open.unwrap_err(),
        DisputeVerdictV2::ChallengeRejected(ChallengerRejectionReasonV2::ReplayedDispute)
    );

    // -----------------------------------------------------------------------
    // 2. Malicious Operator Forging Real SHZ k=1 Trace -> Slashed at Isolated Step!
    // -----------------------------------------------------------------------
    let mut bad_pp: PoseidonProof<EF> = bincode::deserialize(&shard0_proof).unwrap();
    if let PoseidonProofKind::Spark(ref mut sp) = bad_pp.proof {
        sp.outer_sumcheck.rounds[0].0[0] += EF::ONE;
    }
    let bad_framed = frame_poseidon_spark_proof(&spec, &shard0_pi_u32, &bad_pp).unwrap();
    let bad_tape = ProofTapeTree::from_framed(&bad_framed);
    let ch_bad_run = execute_program_v2(&program, &shard0_pi_u32, &bad_tape, CapturePolicyV2::None).unwrap();
    assert!(ch_bad_run.summary.halted && !ch_bad_run.summary.acc_ok && !ch_bad_run.summary.accepted);

    // Malicious operator copies honest checkpoints up to step `fraud_step`, then forges final acceptance!
    let fraud_step = 500_000usize;
    let mut op_forged_ckpts = ch_bad_run.checkpoint_hashes.clone();
    let mut forged_final_hdr = ch_bad_run.final_header.clone();
    forged_final_hdr.acc_ok = true; // falsely claims accept!
    let end_idx = op_forged_ckpts.len() - 1;
    for h in &mut op_forged_ckpts[(fraud_step + 1)..end_idx] {
        *h = Sha256::digest([b"FORGED-CKPT".as_slice(), h.as_slice()].concat()).into();
    }
    *op_forged_ckpts.last_mut().unwrap() = forged_final_hdr.state_hash();
    let forged_root = merkle_root_from_leaves(&op_forged_ckpts);
    let bad_total = ch_bad_run.summary.total_steps as u32;

    let contract_mal = DisputeContractV2::new(
        BitcoinNetworkV2::Regtest,
        OutPointV2 {
            txid: blk("prefunded-bond-txid-mal"),
            vout: 0,
        },
        batch_id,
        0,
        program.program_id,
        program.descriptor.code_root,
        vk_sha,
        SHZ_K1_PROFILE_ID_V2,
        op_pk,
        ch_pk,
        6,
        6,
        6,
    );
    let bm = chain.mine_block(blk("mal-open"));
    let mal_assert = SignedOperatorAssertionV2::sign(
        make_meta(
            &contract_mal,
            DisputeRole::Operator,
            forged_root,
            bad_total,
            0,
            bad_total,
            0,
            0,
            1,
            bm.block_hash,
        ),
        OperatorTraceAssertionPayloadV2 {
            checkpoint_merkle_root: forged_root,
            total_steps: bad_total,
            initial_header: ch_bad_run.initial_header.clone(),
            initial_merkle_path: merkle_prove_from_leaves(&op_forged_ckpts, 0),
            final_header: forged_final_hdr,
            final_merkle_path: merkle_prove_from_leaves(&op_forged_ckpts, bad_total as usize),
        },
        &op_sk,
        &aux,
    )
    .unwrap();
    chain.confirm_event_at_tip(mal_assert.envelope_id());
    let mut mal_sess = AuthenticatedBisectionSessionV2::open(
        contract_mal.clone(),
        &mut chain,
        &program,
        &shard0_pi_u32,
        ch_bad_run.summary.proof_tape_root,
        bad_framed.words.len() as u32,
        bad_framed.raw_word_len,
        &mal_assert,
    )
    .expect("forged assertion opens bisection");

    let mut mal_rounds = 0u32;
    let mut n_op = 100u64;
    let mut n_ch = 100u64;
    while !matches!(mal_sess.phase, BisectionPhaseV2::IsolatedSingleStep { .. }) {
        let mid = mal_sess.expected_mid();
        let b_op = chain.mine_block(blk(&format!("mal-op-{mal_rounds}")));
        let op_m = SignedOperatorMidpointV2::sign(
            make_meta(
                &contract_mal,
                DisputeRole::Operator,
                forged_root,
                bad_total,
                mal_sess.lo,
                mal_sess.hi,
                mid,
                mal_sess.round,
                n_op,
                b_op.block_hash,
            ),
            OperatorMidpointPayloadV2 {
                mid_index: mid,
                mid_state_hash: op_forged_ckpts[mid as usize],
                merkle_path: merkle_prove_from_leaves(&op_forged_ckpts, mid as usize),
            },
            &op_sk,
            &aux,
        )
        .unwrap();
        n_op += 1;
        chain.confirm_event_at_tip(op_m.envelope_id());
        mal_sess.apply_operator_midpoint(&mut chain, &op_m).unwrap();

        let take_left = op_forged_ckpts[mid as usize] != ch_bad_run.checkpoint_hashes[mid as usize];
        let b_ch = chain.mine_block(blk(&format!("mal-ch-{mal_rounds}")));
        let ch_m = SignedChallengerChoiceV2::sign(
            make_meta(
                &contract_mal,
                DisputeRole::Challenger,
                forged_root,
                bad_total,
                mal_sess.lo,
                mal_sess.hi,
                mid,
                mal_sess.round,
                n_ch,
                b_ch.block_hash,
            ),
            ChallengerChoicePayloadV2 {
                mid_index: mid,
                take_left,
            },
            &ch_sk,
            &aux,
        )
        .unwrap();
        n_ch += 1;
        chain.confirm_event_at_tip(ch_m.envelope_id());
        mal_sess.apply_challenger_choice(&mut chain, &ch_m).unwrap();
        mal_rounds += 1;
    }
    let BisectionPhaseV2::IsolatedSingleStep {
        step_index: isolated_fraud_step,
        ..
    } = mal_sess.phase
    else {
        panic!("expected isolated fraud step");
    };
    assert_eq!(isolated_fraud_step as usize, fraud_step);
    let fraud_w_run = execute_program_v2(
        &program,
        &shard0_pi_u32,
        &bad_tape,
        CapturePolicyV2::SingleStep(isolated_fraud_step),
    )
    .unwrap();
    let mal_verdict = mal_sess.adjudicate_isolated_step_v2(
        &mut chain,
        &program,
        Some(&fraud_w_run.captured_witnesses[0]),
        true,
    );
    assert_eq!(
        mal_verdict,
        DisputeVerdictV2::OperatorSlashed(SlashReasonV2::InvalidV2StepTransition)
    );
    println!(
        "G2 malicious 23-round signed bisection isolated exact fraud step {isolated_fraud_step} and slashed via V2 circuit ({mal_rounds} rounds)"
    );

    // -----------------------------------------------------------------------
    // 3. Immediate 1-Step Interval + Exact Tree Size / Indexed Path Checks
    // -----------------------------------------------------------------------
    let leaves_2 = vec![blk("s0"), blk("s1")];
    let root_2 = merkle_root_from_leaves(&leaves_2);
    assert!(verify_exact_size_indexed_merkle_opening(
        leaves_2[0],
        0,
        2,
        &merkle_prove_from_leaves(&leaves_2, 0),
        root_2
    ));
    // Reject out-of-range leaf_idx >= leaf_count AND wrong depth!
    assert!(!verify_exact_size_indexed_merkle_opening(
        leaves_2[0],
        2,
        2,
        &merkle_prove_from_leaves(&leaves_2, 0),
        root_2
    ));
    assert!(!verify_exact_size_indexed_merkle_opening(
        leaves_2[0],
        0,
        2,
        &[],
        root_2
    ));
    // Verify 1-step minimal program (total_steps == 1 -> immediate IsolatedSingleStep with 0 rounds!)
    let mut b1step = whir_bitvm::trace_vm_v2::ProgramBuilderV2::new();
    b1step.emit_halt();
    let prog_1step = b1step.build("one-step/v2", "one-step/v2", vk_sha, 0, 0, 16);
    let empty_tape = ProofTapeTree::from_framed(&FramedSparkProofWords {
        words: vec![],
        raw_word_len: 0,
    });
    let run_1step = execute_program_v2(&prog_1step, &[], &empty_tape, CapturePolicyV2::SingleStep(0)).unwrap();
    assert_eq!(run_1step.summary.total_steps, 1);
    let c_1step = DisputeContractV2::new(
        BitcoinNetworkV2::Regtest,
        OutPointV2 {
            txid: blk("bond-1step"),
            vout: 0,
        },
        batch_id,
        0,
        prog_1step.program_id,
        prog_1step.descriptor.code_root,
        vk_sha,
        "one-step/v2",
        op_pk,
        ch_pk,
        6,
        6,
        6,
    );
    let b_1s = chain.mine_block(blk("blk-1step"));
    let a_1step = SignedOperatorAssertionV2::sign(
        make_meta(
            &c_1step,
            DisputeRole::Operator,
            run_1step.summary.checkpoint_merkle_root,
            1,
            0,
            1,
            0,
            0,
            1,
            b_1s.block_hash,
        ),
        OperatorTraceAssertionPayloadV2 {
            checkpoint_merkle_root: run_1step.summary.checkpoint_merkle_root,
            total_steps: 1,
            initial_header: run_1step.initial_header.clone(),
            initial_merkle_path: merkle_prove_from_leaves(&run_1step.checkpoint_hashes, 0),
            final_header: run_1step.final_header.clone(),
            final_merkle_path: merkle_prove_from_leaves(&run_1step.checkpoint_hashes, 1),
        },
        &op_sk,
        &aux,
    )
    .unwrap();
    chain.confirm_event_at_tip(a_1step.envelope_id());
    let mut sess_1step = AuthenticatedBisectionSessionV2::open(
        c_1step,
        &mut chain,
        &prog_1step,
        &[],
        empty_tape.root(),
        0,
        0,
        &a_1step,
    )
    .expect("1-step assertion opens directly to IsolatedSingleStep");
    assert!(matches!(
        sess_1step.phase,
        BisectionPhaseV2::IsolatedSingleStep { step_index: 0, .. }
    ));
    assert_eq!(
        sess_1step.adjudicate_isolated_step_v2(
            &mut chain,
            &prog_1step,
            Some(&run_1step.captured_witnesses[0]),
            true
        ),
        DisputeVerdictV2::OperatorHonest
    );

    // -----------------------------------------------------------------------
    // 4. Dual-Root Authenticated Equivocation (Valid vs Forged Second Signature!)
    // -----------------------------------------------------------------------
    let c_eq = DisputeContractV2::new(
        BitcoinNetworkV2::Regtest,
        OutPointV2 {
            txid: blk("bond-equiv"),
            vout: 0,
        },
        batch_id,
        0,
        program.program_id,
        program.descriptor.code_root,
        vk_sha,
        SHZ_K1_PROFILE_ID_V2,
        op_pk,
        ch_pk,
        6,
        6,
        6,
    );
    let eq_a = SignedOperatorAssertionV2::sign(
        make_meta(
            &c_eq,
            DisputeRole::Operator,
            root,
            total_steps,
            0,
            total_steps,
            0,
            0,
            1,
            b1.block_hash,
        ),
        assert_payload.clone(),
        &op_sk,
        &aux,
    )
    .unwrap();
    let mut alt_payload = assert_payload.clone();
    alt_payload.checkpoint_merkle_root[0] ^= 0x55;
    // Forged second assertion signed with CHALLENGER key -> MUST reject WITHOUT slashing operator!
    let eq_forged_key = SignedOperatorAssertionV2::sign(
        make_meta(
            &c_eq,
            DisputeRole::Operator,
            alt_payload.checkpoint_merkle_root,
            total_steps,
            0,
            total_steps,
            0,
            0,
            2,
            b1.block_hash,
        ),
        alt_payload.clone(),
        &ch_sk,
        &aux,
    )
    .unwrap();
    assert_eq!(
        evaluate_assertion_equivocation_v2(&c_eq, &mut chain, &eq_a, &eq_forged_key),
        DisputeVerdictV2::ChallengeRejected(ChallengerRejectionReasonV2::UnauthenticatedEvidence)
    );
    // Identical assertions -> NoEquivocationFound!
    assert_eq!(
        evaluate_assertion_equivocation_v2(&c_eq, &mut chain, &eq_a, &eq_a),
        DisputeVerdictV2::ChallengeRejected(ChallengerRejectionReasonV2::NoEquivocationFound)
    );
    // Genuine dual-root equivocation BOTH signed by operator -> SLASHED!
    let eq_b_valid = SignedOperatorAssertionV2::sign(
        make_meta(
            &c_eq,
            DisputeRole::Operator,
            alt_payload.checkpoint_merkle_root,
            total_steps,
            0,
            total_steps,
            0,
            0,
            2,
            b1.block_hash,
        ),
        alt_payload,
        &op_sk,
        &aux,
    )
    .unwrap();
    assert_eq!(
        evaluate_assertion_equivocation_v2(&c_eq, &mut chain, &eq_a, &eq_b_valid),
        DisputeVerdictV2::OperatorSlashed(SlashReasonV2::AuthenticatedEquivocation)
    );
    // Midpoint equivocation with dual BIP-340 authentication!
    let mid_a = SignedOperatorMidpointV2::sign(
        make_meta(&c_eq, DisputeRole::Operator, root, total_steps, 0, total_steps, 100, 0, 3, b1.block_hash),
        OperatorMidpointPayloadV2 { mid_index: 100, mid_state_hash: blk("m1"), merkle_path: vec![] },
        &op_sk,
        &aux,
    )
    .unwrap();
    let mid_b = SignedOperatorMidpointV2::sign(
        make_meta(&c_eq, DisputeRole::Operator, root, total_steps, 0, total_steps, 100, 0, 4, b1.block_hash),
        OperatorMidpointPayloadV2 { mid_index: 100, mid_state_hash: blk("m2"), merkle_path: vec![] },
        &op_sk,
        &aux,
    )
    .unwrap();
    assert_eq!(
        evaluate_midpoint_equivocation_v2(&c_eq, &mut chain, &mid_a, &mid_b),
        DisputeVerdictV2::OperatorSlashed(SlashReasonV2::AuthenticatedEquivocation)
    );

    // -----------------------------------------------------------------------
    // 5. Authenticated DA Protocol (Signed Envelopes, Chain-Derived Deadlines,
    //    Timeout vs Forged Response, Bogus Challenger, Reorg Rollback!)
    // -----------------------------------------------------------------------
    let c_da = DisputeContractV2::new(
        BitcoinNetworkV2::Regtest,
        OutPointV2 {
            txid: blk("bond-da"),
            vout: 0,
        },
        batch_id,
        0,
        program.program_id,
        program.descriptor.code_root,
        vk_sha,
        SHZ_K1_PROFILE_ID_V2,
        op_pk,
        ch_pk,
        6,
        6,
        6,
    );
    let b_da_req = chain.mine_block(blk("da-req-blk"));
    let da_req = SignedDaRequestV2::sign(
        make_meta(
            &c_da,
            DisputeRole::Challenger,
            batch.header.batch_commitment_root,
            0,
            0,
            0,
            0,
            0,
            1,
            b_da_req.block_hash,
        ),
        DaRequestPayloadV2 {
            batch_commitment_root: batch.header.batch_commitment_root,
            shard_index: 0,
        },
        &ch_sk,
        &aux,
    )
    .unwrap();
    // Unconfirmed DA request -> EvidenceUnavailableOnActiveChain!
    assert_eq!(
        evaluate_da_dispute_v2(
            &c_da,
            &mut chain,
            &batch.header,
            &batch.header.batch_commitment_root,
            &da_req,
            None,
            &program,
            &spec
        ),
        DisputeVerdictV2::ChallengeRejected(
            ChallengerRejectionReasonV2::EvidenceUnavailableOnActiveChain
        )
    );
    chain.confirm_event_at_tip(da_req.envelope_id());

    // Premature timeout before chain-derived deadline (height < req_height + 6) -> DeadlineNotExpired!
    assert_eq!(
        evaluate_da_dispute_v2(
            &c_da,
            &mut chain,
            &batch.header,
            &batch.header.batch_commitment_root,
            &da_req,
            None,
            &program,
            &spec
        ),
        DisputeVerdictV2::ChallengeRejected(ChallengerRejectionReasonV2::DeadlineNotExpired)
    );

    // Bogus challenger submits a fake operator DA response (signed with challenger key!) -> MUST NOT slash operator!
    let fake_op_resp = SignedDaResponseV2::sign(
        make_meta(
            &c_da,
            DisputeRole::Operator,
            batch.header.batch_commitment_root,
            0,
            0,
            0,
            0,
            0,
            2,
            b_da_req.block_hash,
        ),
        DaResponsePayloadV2 {
            request_envelope_id: da_req.envelope_id(),
            leaf: shard_leaf.clone(),
            shard_merkle_path: shard_path.clone(),
            proof_bytes: None,
            public_inputs_bytes: None,
        },
        &ch_sk, // WRONG key!
        &aux,
    )
    .unwrap();
    assert_eq!(
        evaluate_da_dispute_v2(
            &c_da,
            &mut chain,
            &batch.header,
            &batch.header.batch_commitment_root,
            &da_req,
            Some(&fake_op_resp),
            &program,
            &spec
        ),
        DisputeVerdictV2::ChallengeRejected(ChallengerRejectionReasonV2::BogusChallengerOpening)
    );

    // Operator signs a FORGED DA response (missing proof bytes) within deadline -> DataAvailabilityForgedResponse!
    let b_da_resp = chain.mine_block(blk("da-resp-forged"));
    let forged_op_resp = SignedDaResponseV2::sign(
        make_meta(
            &c_da,
            DisputeRole::Operator,
            batch.header.batch_commitment_root,
            0,
            0,
            0,
            0,
            0,
            3,
            b_da_resp.block_hash,
        ),
        DaResponsePayloadV2 {
            request_envelope_id: da_req.envelope_id(),
            leaf: shard_leaf.clone(),
            shard_merkle_path: shard_path.clone(),
            proof_bytes: None,
            public_inputs_bytes: None,
        },
        &op_sk,
        &aux,
    )
    .unwrap();
    chain.confirm_event_at_tip(forged_op_resp.envelope_id());
    assert_eq!(
        evaluate_da_dispute_v2(
            &c_da,
            &mut chain,
            &batch.header,
            &batch.header.batch_commitment_root,
            &da_req,
            Some(&forged_op_resp),
            &program,
            &spec
        ),
        DisputeVerdictV2::OperatorSlashed(SlashReasonV2::DataAvailabilityForgedResponse)
    );

    // Now test REORG rollback: orphan `b_da_resp` (and `b_da_req`!) via chain reorg!
    let fork_ancestor = b_da_req.height - 1;
    chain.apply_reorg(
        fork_ancestor,
        &[blk("reorg-blk-1"), blk("reorg-blk-2")],
    );
    // After reorg, `da_req` was on an orphaned block -> settlement rolled back AND request fails closed!
    assert_eq!(
        evaluate_da_dispute_v2(
            &c_da,
            &mut chain,
            &batch.header,
            &batch.header.batch_commitment_root,
            &da_req,
            None,
            &program,
            &spec
        ),
        DisputeVerdictV2::ChallengeRejected(
            ChallengerRejectionReasonV2::EvidenceUnavailableOnActiveChain
        )
    );
    // Re-confirm `da_req` on the new canonical branch, mine 6 blocks -> NoResponseTimeout!
    chain.confirm_event_at_tip(da_req.envelope_id());
    for i in 0..6 {
        chain.mine_block(blk(&format!("da-timeout-blk-{i}")));
    }
    assert_eq!(
        evaluate_da_dispute_v2(
            &c_da,
            &mut chain,
            &batch.header,
            &batch.header.batch_commitment_root,
            &da_req,
            None,
            &program,
            &spec
        ),
        DisputeVerdictV2::OperatorSlashed(SlashReasonV2::DataAvailabilityNoResponseTimeout)
    );

    // Honest DA response on a fresh nonce -> OperatorHonest!
    let b_da_ok = chain.mine_block(blk("da-honest-req"));
    let da_req2 = SignedDaRequestV2::sign(
        make_meta(
            &c_da,
            DisputeRole::Challenger,
            batch.header.batch_commitment_root,
            0,
            0,
            0,
            0,
            0,
            99,
            b_da_ok.block_hash,
        ),
        DaRequestPayloadV2 {
            batch_commitment_root: batch.header.batch_commitment_root,
            shard_index: 0,
        },
        &ch_sk,
        &aux,
    )
    .unwrap();
    chain.confirm_event_at_tip(da_req2.envelope_id());
    let da_resp2 = SignedDaResponseV2::sign(
        make_meta(
            &c_da,
            DisputeRole::Operator,
            batch.header.batch_commitment_root,
            0,
            0,
            0,
            0,
            0,
            100,
            b_da_ok.block_hash,
        ),
        DaResponsePayloadV2 {
            request_envelope_id: da_req2.envelope_id(),
            leaf: shard_leaf,
            shard_merkle_path: shard_path,
            proof_bytes: Some(shard0_proof),
            public_inputs_bytes: Some(shard0_pi),
        },
        &op_sk,
        &aux,
    )
    .unwrap();
    chain.confirm_event_at_tip(da_resp2.envelope_id());
    assert_eq!(
        evaluate_da_dispute_v2(
            &c_da,
            &mut chain,
            &batch.header,
            &batch.header.batch_commitment_root,
            &da_req2,
            Some(&da_resp2),
            &program,
            &spec
        ),
        DisputeVerdictV2::OperatorHonest
    );

    // -----------------------------------------------------------------------
    // 6. Both Parties' Turn Timeouts (Operator Timeout vs Challenger Timeout)
    // -----------------------------------------------------------------------
    let min_prog = build_minimal_test_program_v2(vk_sha);
    let min_tape = ProofTapeTree::from_framed(&FramedSparkProofWords {
        words: vec![42, 10, 20, 30],
        raw_word_len: 4,
    });
    let min_run = execute_program_v2(&min_prog, &[42], &min_tape, CapturePolicyV2::None).unwrap();
    let c_to = DisputeContractV2::new(
        BitcoinNetworkV2::Regtest,
        OutPointV2 {
            txid: blk("bond-timeout"),
            vout: 0,
        },
        batch_id,
        0,
        min_prog.program_id,
        min_prog.descriptor.code_root,
        vk_sha,
        "minimal-unit-profile/v2",
        op_pk,
        ch_pk,
        6,
        6,
        6,
    );
    let bt = chain.mine_block(blk("to-open"));
    let to_assert = SignedOperatorAssertionV2::sign(
        make_meta(
            &c_to,
            DisputeRole::Operator,
            min_run.summary.checkpoint_merkle_root,
            min_run.summary.total_steps as u32,
            0,
            min_run.summary.total_steps as u32,
            0,
            0,
            1,
            bt.block_hash,
        ),
        OperatorTraceAssertionPayloadV2 {
            checkpoint_merkle_root: min_run.summary.checkpoint_merkle_root,
            total_steps: min_run.summary.total_steps as u32,
            initial_header: min_run.initial_header.clone(),
            initial_merkle_path: merkle_prove_from_leaves(&min_run.checkpoint_hashes, 0),
            final_header: min_run.final_header.clone(),
            final_merkle_path: merkle_prove_from_leaves(
                &min_run.checkpoint_hashes,
                min_run.summary.total_steps,
            ),
        },
        &op_sk,
        &aux,
    )
    .unwrap();
    chain.confirm_event_at_tip(to_assert.envelope_id());
    let mut sess_op_to = AuthenticatedBisectionSessionV2::open(
        c_to.clone(),
        &mut chain,
        &min_prog,
        &[42],
        min_tape.root(),
        4,
        4,
        &to_assert,
    )
    .unwrap();
    // Premature timeout claim -> rejected!
    assert_eq!(
        sess_op_to.claim_turn_timeout(&mut chain),
        DisputeVerdictV2::ChallengeRejected(ChallengerRejectionReasonV2::DeadlineNotExpired)
    );
    for i in 0..6 {
        chain.mine_block(blk(&format!("op-to-{i}")));
    }
    assert_eq!(
        sess_op_to.claim_turn_timeout(&mut chain),
        DisputeVerdictV2::OperatorSlashed(SlashReasonV2::OperatorTurnTimeout)
    );

    // Challenger timeout test (fresh contract!) -> ChallengerTimedOutOperatorHonest (NO operator slash!)
    let c_ch_to = DisputeContractV2::new(
        BitcoinNetworkV2::Regtest,
        OutPointV2 {
            txid: blk("bond-ch-timeout"),
            vout: 0,
        },
        batch_id,
        0,
        min_prog.program_id,
        min_prog.descriptor.code_root,
        vk_sha,
        "minimal-unit-profile/v2",
        op_pk,
        ch_pk,
        6,
        6,
        6,
    );
    let bct = chain.mine_block(blk("ch-to-open"));
    let ch_to_assert = SignedOperatorAssertionV2::sign(
        make_meta(
            &c_ch_to,
            DisputeRole::Operator,
            min_run.summary.checkpoint_merkle_root,
            min_run.summary.total_steps as u32,
            0,
            min_run.summary.total_steps as u32,
            0,
            0,
            1,
            bct.block_hash,
        ),
        OperatorTraceAssertionPayloadV2 {
            checkpoint_merkle_root: min_run.summary.checkpoint_merkle_root,
            total_steps: min_run.summary.total_steps as u32,
            initial_header: min_run.initial_header.clone(),
            initial_merkle_path: merkle_prove_from_leaves(&min_run.checkpoint_hashes, 0),
            final_header: min_run.final_header.clone(),
            final_merkle_path: merkle_prove_from_leaves(
                &min_run.checkpoint_hashes,
                min_run.summary.total_steps,
            ),
        },
        &op_sk,
        &aux,
    )
    .unwrap();
    chain.confirm_event_at_tip(ch_to_assert.envelope_id());
    let mut sess_ch_to = AuthenticatedBisectionSessionV2::open(
        c_ch_to.clone(),
        &mut chain,
        &min_prog,
        &[42],
        min_tape.root(),
        4,
        4,
        &ch_to_assert,
    )
    .unwrap();
    let mid = sess_ch_to.expected_mid();
    let op_mid = SignedOperatorMidpointV2::sign(
        make_meta(
            &c_ch_to,
            DisputeRole::Operator,
            min_run.summary.checkpoint_merkle_root,
            min_run.summary.total_steps as u32,
            sess_ch_to.lo,
            sess_ch_to.hi,
            mid,
            0,
            2,
            bct.block_hash,
        ),
        OperatorMidpointPayloadV2 {
            mid_index: mid,
            mid_state_hash: min_run.checkpoint_hashes[mid as usize],
            merkle_path: merkle_prove_from_leaves(&min_run.checkpoint_hashes, mid as usize),
        },
        &op_sk,
        &aux,
    )
    .unwrap();
    chain.confirm_event_at_tip(op_mid.envelope_id());
    sess_ch_to.apply_operator_midpoint(&mut chain, &op_mid).unwrap();
    for i in 0..6 {
        chain.mine_block(blk(&format!("ch-to-{i}")));
    }
    assert_eq!(
        sess_ch_to.claim_turn_timeout(&mut chain),
        DisputeVerdictV2::ChallengerTimedOutOperatorHonest
    );

    let wall_s = t0.elapsed().as_secs_f64();
    let receipt = json!({
        "schema": "whir-trace04b/g2-authenticated-dispute/v1",
        "signature_scheme": "BIP-340 Schnorr over secp256k1 (pure safe Rust, zero external crypto crates)",
        "program_id_hex": hex32(&program.program_id),
        "code_root_hex": hex32(&program.descriptor.code_root),
        "vk_sha256": hex32(&vk_sha),
        "honest_bisection": {
            "total_steps": total_steps,
            "signed_rounds": honest_rounds,
            "isolated_step_index": 0,
            "native_and_circuit_verdict": "OperatorHonest",
            "replay_after_settlement_rejected": true,
        },
        "malicious_bisection": {
            "total_steps": bad_total,
            "signed_rounds": mal_rounds,
            "isolated_fraud_step": isolated_fraud_step,
            "native_and_circuit_verdict": "OperatorSlashed(InvalidV2StepTransition)",
        },
        "protocol_security_checks": {
            "one_step_interval_immediate_isolation": true,
            "exact_tree_size_and_endpoint_binding": true,
            "dual_root_equivocation_authenticated": true,
            "forged_second_root_rejected_without_slashing": true,
            "midpoint_equivocation_authenticated": true,
            "signed_da_honest_response_accepted": true,
            "signed_da_forged_response_slashed_distinctly": true,
            "signed_da_no_response_timeout_slashed_distinctly": true,
            "bogus_challenger_opening_rejected_without_slashing": true,
            "chain_derived_deadlines_premature_rejected": true,
            "unavailable_unconfirmed_evidence_fails_closed": true,
            "reorg_rolls_back_orphaned_settlement_and_confirmation": true,
            "operator_turn_timeout_slashed": true,
            "challenger_turn_timeout_operator_honest": true,
        },
        "wall_seconds": (wall_s * 1000.0).round() / 1000.0,
    });
    fs::write(
        manifest_dir.join("receipts/trace04b_g2_auth_dispute.json"),
        serde_json::to_string_pretty(&receipt).unwrap() + "\n",
    )
    .unwrap();
    println!("G2 COMPLETE in {wall_s:.2}s!");
}
