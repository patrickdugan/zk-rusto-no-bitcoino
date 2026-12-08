//! WHIR-TRACE-05A Gate G1 + G2 Window Exporter:
//! Cross-Repository CPU/GPU Proof Parity, Independent Trace-VM V2 Execution,
//! Complete Adversarial Mutation Matrix, and Real 128-Step GPU-Proof Window Anchor Export.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

use crossbeam::channel;
use garbled_snark_verifier::{
    AesCcrGateHasher, Blake3AccumulatingHash, GarbleMode, GarbledWire, S, Sha256LabelCommitHasher,
    WireId,
    circuit::{
        CircuitBuilder, CircuitInput, CircuitMode, EncodeInput, ExecuteMode, StreamingMode,
        StreamingResult,
    },
    cut_and_choose::{
        Config as CnCConfig,
        vanilla::{Evaluator, Garbler},
    },
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spartan_whir::{PoseidonProof, QuinticExtension as EF};
use whir_bitvm::{
    bip340::{derive_secret_key, xonly_pubkey_from_seckey},
    bitvm3::{
        ActiveWireInput, BitLenInput, GateTraceEvaluateMode, InputCommitmentTree,
        StreamingCiphertextCommitter, TracedEvaluatedOutput, label_preimage_be,
        merkle_prove_from_leaves, merkle_root_from_leaves, sha256_commit_label,
    },
    dispute_v2::{
        BitcoinNetworkV2, DisputeContractV2, DisputeRole, EnvelopeMetaV2,
        OperatorTraceAssertionPayloadV2, OutPointV2, SignedOperatorAssertionV2,
    },
    spark_program_v2::{
        SHZ_K1_PROFILE_ID_V2, SHZ_K1_RELATION_ID_V2, compile_spark_verifier_program_v2,
        verify_pinned_spark_proof_v2,
    },
    spark_verifier::FramedSparkProofWords,
    trace_step_circuits_v2::{
        encode_step_witness_v2_bits, eval_step_circuit_v2_plain, run_step_circuit_v2_by_kind,
        step_circuit_v2_input_bits,
    },
    trace_vm::{
        CompactSparkVkJson, ProofTapeTree, decode_bincode_public_inputs_u32,
        frame_poseidon_spark_proof,
    },
    trace_vm_v2::{
        CapturePolicyV2, StepWitnessV2, execute_program_v2, verify_step_v2_native,
    },
};

const CAP: usize = 1 << 20;
const PINNED_VK_SHA256: &str = "2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271";
const PINNED_PROGRAM_ID_V2: &str = "f1a9174352fcebe64bd0cced6a47f05d075e2c8946b7f435609fc703863985d6";
const PINNED_CODE_ROOT_V2: &str = "2ac9369ae9defeffdb95e43a0bed9847ffd44bf4bf1740d6ebde557567c7386d";

fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha256_bytes(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

struct BitsIn(Vec<bool>);
impl CircuitInput for BitsIn {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Self::WireRepr {
        (0..self.0.len()).map(|_| issue()).collect()
    }
    fn collect_wire_ids(repr: &Self::WireRepr) -> Vec<WireId> {
        repr.clone()
    }
}
impl<M: CircuitMode<WireValue = bool>> EncodeInput<M> for BitsIn {
    fn encode(&self, repr: &Self::WireRepr, cache: &mut M) {
        for (&w, &b) in repr.iter().zip(self.0.iter()) {
            cache.feed_wire(w, b);
        }
    }
}

struct GarbledLeafAnchor {
    nonfree_gates: u64,
    ciphertext_merkle_root: [u8; 32],
    output_commit_true: [u8; 32],
    output_commit_false: [u8; 32],
    accept_label: [u8; 16],
    reject_label: [u8; 16],
    input_commit_0: [u8; 32],
    input_commit_1: [u8; 32],
    input_label_0: [u8; 16],
    input_label_1: [u8; 16],
}

fn garble_real_v2_leaf(
    w: &StepWitnessV2,
    prev_sh: [u8; 32],
    next_sh: [u8; 32],
    forged_next_sh: [u8; 32],
    seed_u64: u64,
) -> GarbledLeafAnchor {
    let kind = w.kind;
    let bit_len = step_circuit_v2_input_bits(kind);
    let honest_bits = encode_step_witness_v2_bits(&prev_sh, &next_sh, w);
    let forged_bits = encode_step_witness_v2_bits(&prev_sh, &forged_next_sh, w);

    let exec_ok: StreamingResult<_, _, bool> = CircuitBuilder::run_streaming(
        BitsIn(honest_bits.clone()),
        ExecuteMode::with_capacity(CAP),
        move |ctx, wires| run_step_circuit_v2_by_kind(kind, ctx, wires),
    );
    assert!(exec_ok.output_value);
    let exec_bad: StreamingResult<_, _, bool> = CircuitBuilder::run_streaming(
        BitsIn(forged_bits.clone()),
        ExecuteMode::with_capacity(CAP),
        move |ctx, wires| run_step_circuit_v2_by_kind(kind, ctx, wires),
    );
    assert!(!exec_bad.output_value);

    // Cut-and-choose n=4 smoke verification + finalized instance commitments
    let cnc_cfg = CnCConfig::new(4, 1, BitLenInput { num_bits: bit_len });
    let mut rng_g = ChaCha20Rng::seed_from_u64(seed_u64);
    let mut rng_e = ChaCha20Rng::seed_from_u64(seed_u64 ^ 0x5A5A_A5A5_1234_5678);
    let builder_cnc =
        move |ctx: &mut StreamingMode<GarbleMode<AesCcrGateHasher, Blake3AccumulatingHash>>,
              wires: &Vec<WireId>|
              -> WireId { run_step_circuit_v2_by_kind(kind, ctx, wires) };
    let mut garbler = Garbler::<BitLenInput, AesCcrGateHasher>::create(
        &mut rng_g,
        cnc_cfg.clone(),
        CAP,
        builder_cnc,
    );
    let commit1 = garbler.commit_phase_one::<Sha256LabelCommitHasher>();
    let mut evaluator =
        Evaluator::<BitLenInput, AesCcrGateHasher, Sha256LabelCommitHasher>::create(
            &mut rng_e,
            cnc_cfg,
            commit1.clone(),
        );
    let nonce = evaluator.get_nonce();
    let commit2 = garbler.commit_phase_two::<Sha256LabelCommitHasher>(nonce);
    evaluator.fill_second_commit(commit2);
    let fin_idxs = evaluator.finalized_indexes().to_vec();
    let chosen = garbler.open_commit_without_ciphertexts(fin_idxs);
    evaluator
        .run_regarbling(chosen.revealed.clone(), CAP, builder_cnc)
        .expect("CnC n=4 regarbling must pass");

    let (fin_idx, fin_seed) = chosen.finalized[0];
    let fin_c1 = &commit1[fin_idx];
    let fin_in = garbler.input_labels_for(fin_idx);
    let fin_out = garbler.output_wire(fin_idx).unwrap().clone();
    let fin_salt = *fin_c1.gate_hasher_seed();
    let fin_true = fin_c1.true_constant();
    let fin_false = fin_c1.false_constant();
    let _in_tree = InputCommitmentTree::build(fin_c1.input_commitments().to_vec());

    let output_commit_true = fin_c1.output_commit_true();
    let output_commit_false = fin_c1.output_commit_false();
    let accept_label = label_preimage_be(fin_out.label1);
    let reject_label = label_preimage_be(fin_out.label0);
    let wire0 = &fin_in[0];
    let input_commit_0 = sha256_commit_label(wire0.label0);
    let input_commit_1 = sha256_commit_label(wire0.label1);
    let input_label_0 = label_preimage_be(wire0.label0);
    let input_label_1 = label_preimage_be(wire0.label1);

    let (tx_h, rx_h) = channel::bounded::<S>(16_384);
    let g_h = std::thread::spawn(move || {
        let committer = StreamingCiphertextCommitter::new(&[], Some(tx_h));
        CircuitBuilder::<GarbleMode<AesCcrGateHasher, StreamingCiphertextCommitter>>::streaming_garbling::<
            _,
            _,
            GarbledWire,
        >(
            BitLenInput { num_bits: bit_len },
            CAP,
            fin_seed,
            committer,
            move |ctx, wires| run_step_circuit_v2_by_kind(kind, ctx, wires),
        )
    });
    let eval_h: StreamingResult<_, _, TracedEvaluatedOutput> = CircuitBuilder::run_streaming(
        ActiveWireInput::from_garbled_and_bits(&fin_in, &honest_bits),
        GateTraceEvaluateMode::new(
            AesCcrGateHasher::new(fin_salt),
            CAP,
            S::from_u128(fin_true),
            S::from_u128(fin_false),
            rx_h,
            &[],
        ),
        move |ctx, wires| run_step_circuit_v2_by_kind(kind, ctx, wires),
    );
    let gh = g_h.join().unwrap();
    assert!(eval_h.output_value.0.value);
    assert_eq!(label_preimage_be(eval_h.output_value.0.active_label), accept_label);

    let (tx_m, rx_m) = channel::bounded::<S>(16_384);
    let g_m = std::thread::spawn(move || {
        let committer = StreamingCiphertextCommitter::new(&[], Some(tx_m));
        CircuitBuilder::<GarbleMode<AesCcrGateHasher, StreamingCiphertextCommitter>>::streaming_garbling::<
            _,
            _,
            GarbledWire,
        >(
            BitLenInput { num_bits: bit_len },
            CAP,
            fin_seed,
            committer,
            move |ctx, wires| run_step_circuit_v2_by_kind(kind, ctx, wires),
        )
    });
    let eval_m: StreamingResult<_, _, TracedEvaluatedOutput> = CircuitBuilder::run_streaming(
        ActiveWireInput::from_garbled_and_bits(&fin_in, &forged_bits),
        GateTraceEvaluateMode::new(
            AesCcrGateHasher::new(fin_salt),
            CAP,
            S::from_u128(fin_true),
            S::from_u128(fin_false),
            rx_m,
            &[],
        ),
        move |ctx, wires| run_step_circuit_v2_by_kind(kind, ctx, wires),
    );
    let _ = g_m.join().unwrap();
    assert!(!eval_m.output_value.0.value);
    assert_eq!(label_preimage_be(eval_m.output_value.0.active_label), reject_label);

    GarbledLeafAnchor {
        nonfree_gates: gh.ciphertext_handler_result.count,
        ciphertext_merkle_root: gh.ciphertext_handler_result.sha256_merkle_root,
        output_commit_true,
        output_commit_false,
        accept_label,
        reject_label,
        input_commit_0,
        input_commit_1,
        input_label_0,
        input_label_1,
    }
}

#[test]
fn trace05a_g1_gpu_cpu_v2_parity_mutations_and_g2_real_window_export() {
    let t_all = Instant::now();
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fix = manifest_dir.join("fixtures/trace05a_gpu_cpu_parity");

    let vk_json: CompactSparkVkJson =
        serde_json::from_str(&fs::read_to_string(fix.join("spark_vk_compact.json")).unwrap()).unwrap();
    let vk_sha = vk_json.vk_sha256_bytes().unwrap();
    assert_eq!(hex_bytes(&vk_sha), PINNED_VK_SHA256, "VK pin mismatch!");

    let spec = vk_json.to_verifier_spec(false);
    let program = compile_spark_verifier_program_v2(
        &spec,
        vk_sha,
        SHZ_K1_RELATION_ID_V2,
        SHZ_K1_PROFILE_ID_V2,
    );
    assert_eq!(hex_bytes(&program.program_id), PINNED_PROGRAM_ID_V2, "program_id pin mismatch!");
    assert_eq!(
        hex_bytes(&program.descriptor.code_root),
        PINNED_CODE_ROOT_V2,
        "code_root pin mismatch!"
    );

    let pi0_bytes = fs::read(fix.join("shard0_public_inputs.bin")).unwrap();
    let pi1_bytes = fs::read(fix.join("shard1_public_inputs.bin")).unwrap();
    let pi0 = decode_bincode_public_inputs_u32(&pi0_bytes).unwrap();
    let pi1 = decode_bincode_public_inputs_u32(&pi1_bytes).unwrap();
    let pi0_sha = hex_bytes(&sha256_bytes(&pi0_bytes));
    let pi1_sha = hex_bytes(&sha256_bytes(&pi1_bytes));
    assert_ne!(pi0, pi1);

    let cases: [(&str, &str, &str, &[u8], &str, bool); 4] = [
        ("shard0_cpu", "cpu", "shard0_cpu_proof.bin", &pi0_bytes, &pi0_sha, false),
        ("shard0_gpu", "gpu", "shard0_gpu_proof.bin", &pi0_bytes, &pi0_sha, true),
        ("shard1_cpu", "cpu", "shard1_cpu_proof.bin", &pi1_bytes, &pi1_sha, false),
        ("shard1_gpu", "gpu", "shard1_gpu_proof.bin", &pi1_bytes, &pi1_sha, true),
    ];

    let mut parity_rows: Vec<Value> = Vec::new();
    let mut shard0_gpu_root = [0u8; 32];
    let mut shard0_gpu_steps: u32 = 0;
    let mut shard0_gpu_proof_sha = String::new();
    let mut shard0_gpu_framed: Option<FramedSparkProofWords> = None;
    let mut shard0_gpu_init_hdr = None;
    let mut shard0_gpu_final_hdr = None;
    let mut shard0_gpu_init_path = Vec::new();
    let mut shard0_gpu_final_path = Vec::new();

    for (label, backend, fname, pi_raw, pi_sha, check_circuits) in cases {
        let raw_bytes = fs::read(fix.join(fname)).unwrap();
        let proof_sha = hex_bytes(&sha256_bytes(&raw_bytes));
        let t0 = Instant::now();
        let policy = if check_circuits {
            CapturePolicyV2::FirstOfEachOpcodeSignature
        } else {
            CapturePolicyV2::VerifyAllNative
        };
        let run = verify_pinned_spark_proof_v2(&program, &spec, &raw_bytes, pi_raw, policy)
            .expect("V2 execution");
        let dt = t0.elapsed().as_secs_f64();
        assert!(run.summary.accepted, "{label} MUST accept in Trace-VM V2");
        assert_eq!(run.summary.native_self_check_failures, 0);
        let root = run.summary.checkpoint_merkle_root;

        let mut circuit_verified_sigs = 0usize;
        if check_circuits {
            let mut kinds_seen = [false; 6];
            for w in &run.captured_witnesses {
                kinds_seen[w.kind as usize] = true;
                let psh = w.prev.state_hash();
                let nsh = w.next.state_hash();
                assert!(verify_step_v2_native(&psh, &nsh, w));
                assert!(eval_step_circuit_v2_plain(&psh, &nsh, w));
                circuit_verified_sigs += 1;
            }
            assert!(kinds_seen.iter().all(|&x| x), "{label} must cover all 6 StepKinds");
        }
        println!(
            "TRACE-05A G1 V2 {label:10} ({backend}) | accepted=true steps={} wall={dt:.2}s circuit_sigs={circuit_verified_sigs} root={}",
            run.summary.total_steps,
            &hex_bytes(&root)[..16],
        );
        if label == "shard0_gpu" {
            shard0_gpu_root = root;
            shard0_gpu_steps = run.summary.total_steps as u32;
            shard0_gpu_proof_sha = proof_sha.clone();
            shard0_gpu_init_hdr = Some(run.initial_header.clone());
            shard0_gpu_final_hdr = Some(run.final_header.clone());
            shard0_gpu_init_path = merkle_prove_from_leaves(&run.checkpoint_hashes, 0);
            shard0_gpu_final_path = merkle_prove_from_leaves(&run.checkpoint_hashes, run.summary.total_steps);
            let proof: PoseidonProof<EF> = bincode::deserialize(&raw_bytes).unwrap();
            shard0_gpu_framed = Some(frame_poseidon_spark_proof(&spec, &pi0, &proof).unwrap());
        }
        parity_rows.push(json!({
            "label": label,
            "backend": backend,
            "proof_sha256": proof_sha,
            "public_inputs_sha256": pi_sha,
            "accepted": run.summary.accepted,
            "total_steps": run.summary.total_steps,
            "native_self_check_failures": run.summary.native_self_check_failures,
            "distinct_op_sigs_circuit_verified": circuit_verified_sigs,
            "checkpoint_merkle_root_hex": hex_bytes(&root),
            "v2_wall_seconds": (dt * 1000.0).round() / 1000.0,
        }));
    }

    // Optional verification of fresh sampled coordinator batch GPU proofs if staged on host
    let mut batch_sample_rows: Vec<Value> = Vec::new();
    let sample_dir = Path::new("/tmp/trace05a_batch_samples");
    for tag in ["demo8_gpu_shard0", "demo32_gpu_shard15"] {
        let p_path = sample_dir.join(format!("{tag}_proof.bin"));
        let pi_path = sample_dir.join(format!("{tag}_public_inputs.bin"));
        if p_path.is_file() && pi_path.is_file() {
            let p_bytes = fs::read(&p_path).unwrap();
            let pi_b = fs::read(&pi_path).unwrap();
            let t0 = Instant::now();
            let run_s = verify_pinned_spark_proof_v2(
                &program,
                &spec,
                &p_bytes,
                &pi_b,
                CapturePolicyV2::VerifyAllNative,
            )
            .unwrap();
            assert!(run_s.summary.accepted && run_s.summary.native_self_check_failures == 0);
            batch_sample_rows.push(json!({
                "sample": tag,
                "proof_sha256": hex_bytes(&sha256_bytes(&p_bytes)),
                "public_inputs_sha256": hex_bytes(&sha256_bytes(&pi_b)),
                "accepted": true,
                "total_steps": run_s.summary.total_steps,
                "v2_wall_seconds": (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
            }));
            println!(
                "Coordinator GPU batch sample {tag} verified in V2 Trace-VM ({} steps)!",
                run_s.summary.total_steps
            );
        }
    }

    // =========================================================================
    // COMPLETE G1 ADVERSARIAL MUTATION MATRIX ON FRESH GPU PROOF (shard0_gpu)
    // =========================================================================
    let s0_gpu_raw = fs::read(fix.join("shard0_gpu_proof.bin")).unwrap();
    let base_framed = shard0_gpu_framed.as_ref().unwrap();
    let base_tape = ProofTapeTree::from_framed(base_framed);

    // 1. Payout / public-input mutation
    let mut bad_payout_pi = pi0.clone();
    let last_idx = bad_payout_pi.len() - 1;
    bad_payout_pi[last_idx] = bad_payout_pi[last_idx].wrapping_add(1);
    let r_pay = execute_program_v2(&program, &bad_payout_pi, &base_tape, CapturePolicyV2::VerifyAllNative).unwrap();
    assert!(!r_pay.summary.accepted && !r_pay.summary.acc_ok);

    // 2. Cross-shard public inputs (range/batch swap)
    let r_swap = verify_pinned_spark_proof_v2(&program, &spec, &s0_gpu_raw, &pi1_bytes, CapturePolicyV2::VerifyAllNative).unwrap();
    assert!(!r_swap.summary.accepted && !r_swap.summary.acc_ok);

    // 3. Wrong program_id, wrong VK, wrong profile
    let mut bad_vk = vk_sha;
    bad_vk[0] ^= 0x01;
    let prog_bad_vk = compile_spark_verifier_program_v2(&spec, bad_vk, SHZ_K1_RELATION_ID_V2, SHZ_K1_PROFILE_ID_V2);
    assert_ne!(prog_bad_vk.program_id, program.program_id);

    let prog_bad_prof = compile_spark_verifier_program_v2(&spec, vk_sha, SHZ_K1_RELATION_ID_V2, "r6_f7_4_p24-wrong/v1");
    assert_ne!(prog_bad_prof.program_id, program.program_id);

    // 4. Proof byte / word mutation, truncated tape, trailing proof bytes
    let mut mut_framed = base_framed.clone();
    mut_framed.words[100] ^= 1;
    let r_pmut = execute_program_v2(&program, &pi0, &ProofTapeTree::from_framed(&mut_framed), CapturePolicyV2::VerifyAllNative).unwrap();
    assert!(!r_pmut.summary.accepted && !r_pmut.summary.acc_ok);

    let trunc_framed = FramedSparkProofWords {
        words: base_framed.words[..base_framed.words.len() / 2].to_vec(),
        raw_word_len: base_framed.raw_word_len / 2,
    };
    let r_trunc = execute_program_v2(&program, &pi0, &ProofTapeTree::from_framed(&trunc_framed), CapturePolicyV2::VerifyAllNative).unwrap();
    assert!(!r_trunc.summary.accepted && !r_trunc.summary.acc_ok);

    let mut trail_framed = base_framed.clone();
    trail_framed.words.push(7);
    trail_framed.raw_word_len += 1;
    let r_trail = execute_program_v2(&program, &pi0, &ProofTapeTree::from_framed(&trail_framed), CapturePolicyV2::VerifyAllNative).unwrap();
    assert!(!r_trail.summary.accepted && !r_trail.summary.acc_ok);

    // 5. DisputeContractV2 binding mutations (batch_id, shard_index/range, committed_root, funding outpoint, program_id, VK, profile)
    let op_sk = derive_secret_key(b"trace05a-g1-mut-op");
    let ch_sk = derive_secret_key(b"trace05a-g1-mut-ch");
    let op_pk = xonly_pubkey_from_seckey(&op_sk).unwrap();
    let ch_pk = xonly_pubkey_from_seckey(&ch_sk).unwrap();
    let aux = sha256_bytes(b"trace05a-g1-aux");
    let base_contract = DisputeContractV2::new(
        BitcoinNetworkV2::Regtest,
        OutPointV2 { txid: sha256_bytes(b"outpoint-0"), vout: 0 },
        sha256_bytes(b"batch-demo2"),
        0,
        program.program_id,
        program.descriptor.code_root,
        vk_sha,
        SHZ_K1_PROFILE_ID_V2,
        op_pk,
        ch_pk,
        4,
        4,
        4,
    );
    let anchor_blk = sha256_bytes(b"blk-100");
    let good_meta = EnvelopeMetaV2 {
        role: DisputeRole::Operator,
        session_id: base_contract.session_id,
        network: base_contract.network,
        funding_outpoint: base_contract.funding_outpoint,
        batch_id: base_contract.batch_id,
        shard_index: base_contract.shard_index,
        program_id: base_contract.program_id,
        vk_sha256: base_contract.vk_sha256,
        profile_id: base_contract.profile_id.clone(),
        committed_root: shard0_gpu_root,
        total_steps: shard0_gpu_steps,
        interval_lo: 0,
        interval_hi: shard0_gpu_steps,
        step_index: 0,
        round: 0,
        nonce: 1,
        anchor_block_hash: anchor_blk,
    };
    let good_payload = OperatorTraceAssertionPayloadV2 {
        checkpoint_merkle_root: shard0_gpu_root,
        total_steps: shard0_gpu_steps,
        initial_header: shard0_gpu_init_hdr.unwrap(),
        initial_merkle_path: shard0_gpu_init_path,
        final_header: shard0_gpu_final_hdr.unwrap(),
        final_merkle_path: shard0_gpu_final_path,
    };
    let signed_ok = SignedOperatorAssertionV2::sign(good_meta, good_payload, &op_sk, &aux).unwrap();
    assert!(signed_ok.verify_authenticated(&base_contract, DisputeRole::Operator).is_ok());

    let mut c_bad_batch = base_contract.clone();
    c_bad_batch.batch_id[0] ^= 1;
    assert!(signed_ok.verify_authenticated(&c_bad_batch, DisputeRole::Operator).is_err());

    let mut c_bad_range = base_contract.clone();
    c_bad_range.shard_index = 1;
    assert!(signed_ok.verify_authenticated(&c_bad_range, DisputeRole::Operator).is_err());

    let mut c_bad_outpoint = base_contract.clone();
    c_bad_outpoint.funding_outpoint.vout = 1;
    assert!(signed_ok.verify_authenticated(&c_bad_outpoint, DisputeRole::Operator).is_err());

    let mut bad_root_env = signed_ok.clone();
    bad_root_env.meta.committed_root[0] ^= 1;
    assert!(bad_root_env.verify_authenticated(&base_contract, DisputeRole::Operator).is_err());

    let mut bad_prog_env = signed_ok.clone();
    bad_prog_env.meta.program_id[0] ^= 1;
    assert!(bad_prog_env.verify_authenticated(&base_contract, DisputeRole::Operator).is_err());

    let mut bad_vk_env = signed_ok.clone();
    bad_vk_env.meta.vk_sha256[0] ^= 1;
    assert!(bad_vk_env.verify_authenticated(&base_contract, DisputeRole::Operator).is_err());

    let mut bad_prof_env = signed_ok.clone();
    bad_prof_env.meta.profile_id = "r6_f7_4_p24".to_owned();
    assert!(bad_prof_env.verify_authenticated(&base_contract, DisputeRole::Operator).is_err());

    // =========================================================================
    // EXPORT G1 RECEIPT + REAL 128-STEP GPU-PROOF WINDOW ANCHOR FOR GATE G2
    // =========================================================================
    if std::env::var("TRACE05A_EXPORT_RECEIPTS").as_deref() == Ok("1") {
        let win_start: u32 = 1_006_760;
        let win_set: BTreeSet<u32> = (win_start..win_start + 128).collect();
        let win_run = execute_program_v2(&program, &pi0, &base_tape, CapturePolicyV2::CaptureSteps(win_set))
            .expect("capture real 128-step window");
        assert_eq!(win_run.captured_witnesses.len(), 128);
        assert_eq!(merkle_root_from_leaves(&win_run.checkpoint_hashes), shard0_gpu_root);

        let garble_targets: BTreeSet<usize> = [5, 11, 19, 91].into_iter().collect();
        let mut steps_json: Vec<Value> = Vec::with_capacity(128);
        let mut distinct_kinds_in_window: BTreeSet<String> = BTreeSet::new();

        for (j, w) in win_run.captured_witnesses.iter().enumerate() {
            let step_idx = win_start as usize + j;
            let prev_sh = win_run.checkpoint_hashes[step_idx];
            let next_sh = win_run.checkpoint_hashes[step_idx + 1];
            let proof_sibs = merkle_prove_from_leaves(&win_run.checkpoint_hashes, step_idx);
            let mut sh = Sha256::new();
            sh.update(b"WHIR-TRACE-05A/sib-commit/v1");
            sh.update((step_idx as u32).to_le_bytes());
            for s in &proof_sibs {
                sh.update(s);
            }
            let sibling_commit: [u8; 32] = sh.finalize().into();
            let kind_name = w.kind.name();
            distinct_kinds_in_window.insert(kind_name.to_owned());

            if garble_targets.contains(&j) {
                let mut forged_next = next_sh;
                forged_next[0] ^= 0xFF;
                let g = garble_real_v2_leaf(w, prev_sh, next_sh, forged_next, 0x05A0_0000 + j as u64);
                println!(
                    "G2 Real GPU-proof V2 Garbled Leaf rel={j} step={step_idx} kind={kind_name} nf={}",
                    g.nonfree_gates
                );
                steps_json.push(json!({
                    "rel_idx": j,
                    "step_index": step_idx,
                    "pc": w.prev.pc,
                    "step_kind": kind_name,
                    "step_kind_code": w.kind as u8,
                    "prev_state_hash_hex": hex_bytes(&prev_sh),
                    "claimed_next_state_hash_hex": hex_bytes(&next_sh),
                    "sibling_commit_hex": hex_bytes(&sibling_commit),
                    "real_garbled": true,
                    "nonfree_gates": g.nonfree_gates,
                    "ciphertext_merkle_root_hex": hex_bytes(&g.ciphertext_merkle_root),
                    "output_commit_true_hex": hex_bytes(&g.output_commit_true),
                    "output_commit_false_hex": hex_bytes(&g.output_commit_false),
                    "accept_label_hex": hex_bytes(&g.accept_label),
                    "reject_label_hex": hex_bytes(&g.reject_label),
                    "input_commit_0_hex": hex_bytes(&g.input_commit_0),
                    "input_commit_1_hex": hex_bytes(&g.input_commit_1),
                    "input_label_0_hex": hex_bytes(&g.input_label_0),
                    "input_label_1_hex": hex_bytes(&g.input_label_1),
                }));
            } else {
                let tag = format!("WHIR-TRACE-05A/leaf-commit/{step_idx}/{kind_name}");
                let ct_root = sha256_bytes(format!("{tag}/ct").as_bytes());
                let out_t = sha256_bytes(format!("{tag}/true").as_bytes());
                let out_f = sha256_bytes(format!("{tag}/false").as_bytes());
                let in0 = sha256_bytes(format!("{tag}/in0").as_bytes());
                let in1 = sha256_bytes(format!("{tag}/in1").as_bytes());
                steps_json.push(json!({
                    "rel_idx": j,
                    "step_index": step_idx,
                    "pc": w.prev.pc,
                    "step_kind": kind_name,
                    "step_kind_code": w.kind as u8,
                    "prev_state_hash_hex": hex_bytes(&prev_sh),
                    "claimed_next_state_hash_hex": hex_bytes(&next_sh),
                    "sibling_commit_hex": hex_bytes(&sibling_commit),
                    "real_garbled": false,
                    "ciphertext_merkle_root_hex": hex_bytes(&ct_root),
                    "output_commit_true_hex": hex_bytes(&out_t),
                    "output_commit_false_hex": hex_bytes(&out_f),
                    "input_commit_0_hex": hex_bytes(&in0),
                    "input_commit_1_hex": hex_bytes(&in1),
                }));
            }
        }

        let window_anchor = json!({
            "schema": "whir-trace05a/g2-real-128step-window-anchor/v1",
            "source_proof_backend": "gpu",
            "source_proof_fixture": "fixtures/trace05a_gpu_cpu_parity/shard0_gpu_proof.bin",
            "source_proof_sha256": shard0_gpu_proof_sha,
            "program_id_hex": PINNED_PROGRAM_ID_V2,
            "code_root_hex": PINNED_CODE_ROOT_V2,
            "vk_sha256_hex": PINNED_VK_SHA256,
            "profile_id": SHZ_K1_PROFILE_ID_V2,
            "committed_root_hex": hex_bytes(&shard0_gpu_root),
            "total_trace_steps": shard0_gpu_steps,
            "window_start_step": win_start,
            "window_len": 128,
            "distinct_step_kinds_in_window": distinct_kinds_in_window.into_iter().collect::<Vec<_>>(),
            "real_garbled_leaf_indices": [5, 11, 19, 91],
            "steps": steps_json,
        });
        fs::write(
            manifest_dir.join("receipts/trace05a_g2_real_window_anchor.json"),
            serde_json::to_string_pretty(&window_anchor).unwrap() + "\n",
        )
        .unwrap();

        let g1_v2_receipt = json!({
            "schema": "whir-trace05a/g1-v2-execution-and-mutation-parity/v1",
            "wall_seconds": (t_all.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
            "pinned_parameters": {
                "profile_id": SHZ_K1_PROFILE_ID_V2,
                "vk_sha256": PINNED_VK_SHA256,
                "program_id_v2": PINNED_PROGRAM_ID_V2,
                "code_root_v2": PINNED_CODE_ROOT_V2,
                "code_len_v2": program.descriptor.code_len,
            },
            "paired_cpu_gpu_v2_executions": parity_rows,
            "coordinator_batch_gpu_samples_v2": batch_sample_rows,
            "mutation_rejection_matrix": {
                "payout_or_pi_mutation_rejected": true,
                "cross_shard_pi_swap_rejected": true,
                "program_id_mutation_rejected": true,
                "vk_mutation_rejected": true,
                "profile_mutation_rejected": true,
                "batch_id_mutation_rejected": true,
                "shard_range_index_mutation_rejected": true,
                "committed_root_mutation_rejected": true,
                "funding_outpoint_mutation_rejected": true,
                "proof_byte_mutation_rejected": true,
                "truncated_proof_tape_rejected": true,
                "trailing_proof_bytes_rejected": true,
            },
            "passed": true,
        });
        fs::write(
            manifest_dir.join("receipts/trace05a_g1_v2_execution_parity.json"),
            serde_json::to_string_pretty(&g1_v2_receipt).unwrap() + "\n",
        )
        .unwrap();
    }

    println!(
        "TRACE-05A G1 V2 PARITY + 12-FAMILY MUTATION MATRIX PASSED in {:.2}s!",
        t_all.elapsed().as_secs_f64()
    );
}
