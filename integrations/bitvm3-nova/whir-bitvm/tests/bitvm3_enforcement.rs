//! Phase 5 BitVM3 enforcement integration suite for the Spartan-WHIR garbled verifier.
//!
//! Covers:
//! 1. Unit/component verification of circuit-wide ciphertext & input-wire SHA-256 Merkle
//!    commitments, input publication proofs, equivocation Delta recovery, and local half-gate
//!    dispute verification across all 11 `GateType` variants.
//! 2. End-to-end cut-and-choose (`total = 4, finalized = 1`, `AesCcrGateHasher`,
//!    `Sha256LabelCommitHasher`) + concurrent streaming garbling & traced evaluation on the
//!    ACTUAL 52,273,155-gate Spartan-WHIR control verifier (`StatementBinding::DynamicInput`
//!    + `StatementDigest`), verifying honest acceptance (`output_commit_true`), malicious
//!    rejection (`output_commit_false`), authenticated statement publication, equivocation
//!    slashing, and local gate disputes at real gates across the 52.27M-gate circuit.
//!    Exports `receipts/phase5_bitvm_garbled.json` for live Bitcoin Core regtest enforcement.

use std::{fs, path::PathBuf, thread, time::Instant};

use crossbeam::channel;
use garbled_snark_verifier::{
    AesCcrGateHasher, Blake3AccumulatingHash, CircuitContext, EvaluatedWire, GarbleMode,
    GarbledWire, GateHasher, GateType, S, Sha256LabelCommitHasher, WireId,
    circuit::{
        CircuitBuilder, EvaluateMode, StreamingMode, StreamingResult,
        ciphertext_source::ChannelSource,
    },
    cut_and_choose::{
        Config, LabelCommit,
        vanilla::{Evaluator, Garbler},
    },
};
use rand::SeedableRng;
use rand_chacha::{ChaCha20Rng, ChaChaRng};
use serde_json::{Value, json};
use whir_bitvm::{
    bitvm3::{
        ActiveWireInput, BitLenInput, Bitvm3CircuitCommitment, GateDisputeVerdict,
        GateTraceEvaluateMode, InputCommitmentTree, LocalGateDisputeProof,
        StreamingCiphertextCommitter, TracedEvaluatedOutput, label_preimage_be,
        sha256_commit_label, verify_statement_publication,
    },
    codec::{FramedProofWords, SpartanWhirVerifierSpec},
    verifier::{StatementBinding, verify_spartan_whir},
};

const CAP: usize = 1 << 20;

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode_32(s: &str) -> [u8; 32] {
    assert_eq!(s.len(), 64);
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// Small circuit exercising all non-free and free gate types for fast primitive verification.
fn toy_all_gates_circuit<C: CircuitContext>(c: &mut C, w: &Vec<WireId>) -> WireId {
    use garbled_snark_verifier::Gate;
    let a = w[0];
    let b = w[1];
    let c0 = c.issue_wire();
    c.add_gate(Gate::and(a, b, c0));
    let c1 = c.issue_wire();
    c.add_gate(Gate::nand(a, b, c1));
    let c2 = c.issue_wire();
    c.add_gate(Gate::or(c0, c1, c2));
    let c3 = c.issue_wire();
    c.add_gate(Gate::nor(a, c2, c3));
    let c4 = c.issue_wire();
    c.add_gate(Gate::xor(c2, c3, c4));
    let c5 = c.issue_wire();
    c.add_gate(Gate::xnor(c4, b, c5));
    let c6 = c.issue_wire();
    c.add_gate(Gate::new(GateType::Not, c5, c5, c6));
    let c7 = c.issue_wire();
    c.add_gate(Gate::nimp(c6, a, c7));
    let c8 = c.issue_wire();
    c.add_gate(Gate::imp(c7, b, c8));
    let c9 = c.issue_wire();
    c.add_gate(Gate::ncimp(c8, c0, c9));
    let c10 = c.issue_wire();
    c.add_gate(Gate::cimp(c9, c1, c10));
    let out = c.issue_wire();
    c.add_gate(Gate::and(c10, w[2], out));
    out
}

#[test]
fn bitvm3_primitives_merkle_publication_equivocation_and_gate_dispute() {
    let seed = 0xB17B_3001_u64;
    let salt = {
        let mut rng = ChaChaRng::seed_from_u64(seed);
        *AesCcrGateHasher::from_rng(&mut rng).seed()
    };
    let all_targets: Vec<u64> = (0..9).collect();

    for mask in 0u8..8 {
        let bits = [(mask & 1) != 0, (mask & 2) != 0, (mask & 4) != 0];
        let (tx, rx) = channel::bounded::<S>(64);
        let targets_clone = all_targets.clone();

        let garble_handle = thread::spawn(move || {
            let committer = StreamingCiphertextCommitter::new(&targets_clone, Some(tx));
            CircuitBuilder::<GarbleMode<AesCcrGateHasher, StreamingCiphertextCommitter>>::streaming_garbling::<
                _,
                _,
                GarbledWire,
            >(BitLenInput { num_bits: 3 }, 1024, seed, committer, toy_all_gates_circuit)
        });

        // Pre-fetch garbled input wires via a quick metadata-free seed replay to obtain active labels
        let pre: StreamingResult<GarbleMode<AesCcrGateHasher, ()>, BitLenInput, GarbledWire> =
            CircuitBuilder::streaming_garbling(
                BitLenInput { num_bits: 3 },
                1024,
                seed,
                (),
                toy_all_gates_circuit,
            );
        let active_in = ActiveWireInput::from_garbled_and_bits(&pre.input_wire_values, &bits);
        let traced_mode = GateTraceEvaluateMode::new(
            AesCcrGateHasher::new(salt),
            1024,
            pre.true_wire_constant.select(true),
            pre.false_wire_constant.select(false),
            rx,
            &all_targets,
        );
        let eval_res: StreamingResult<_, _, TracedEvaluatedOutput> =
            CircuitBuilder::run_streaming(active_in.clone(), traced_mode, toy_all_gates_circuit);
        let garble_res = garble_handle.join().expect("garbler thread");

        let ct_res = &garble_res.ciphertext_handler_result;
        assert_eq!(ct_res.count, 9, "toy circuit has 9 non-free gates");
        assert_eq!(eval_res.ciphertext_handler_result.captured_gates.len(), 9);
        assert_eq!(
            eval_res.output_value.0.active_label,
            garble_res
                .output_value
                .select(eval_res.output_value.0.value),
            "GateTraceEvaluateMode output label must match GarbleMode"
        );

        let input_commits: Vec<LabelCommit<[u8; 32]>> = garble_res
            .input_wire_values
            .iter()
            .map(|gw| LabelCommit::new::<Sha256LabelCommitHasher>(gw.label0, gw.label1, &None))
            .collect();
        let input_tree = InputCommitmentTree::build(input_commits);

        let commitment = Bitvm3CircuitCommitment {
            statement_digest: [0; 8],
            statement_digest_sha256: [0; 32],
            vk_id_sha256: [0; 32],
            total_nonfree_gates: ct_res.count,
            num_input_wires: 3,
            ciphertext_blake3: ct_res.blake3_hash,
            ciphertext_merkle_root: ct_res.sha256_merkle_root,
            input_commits_merkle_root: input_tree.root,
            output_commit_true: sha256_commit_label(garble_res.output_value.label1),
            output_commit_false: sha256_commit_label(garble_res.output_value.label0),
            true_constant: garble_res.true_wire_constant.select(true).to_u128(),
            false_constant: garble_res.false_wire_constant.select(false).to_u128(),
            gate_hasher_salt_u128: salt.to_u128(),
        };

        // Verify published inputs & equivocation recovery on wire 0
        for i in 0..3 {
            let p = input_tree.prove_published_wire(i, &active_in.wires[i]);
            assert!(p.verify(commitment.input_commits_merkle_root));
            let mut bad = p.clone();
            bad.bit = !bad.bit;
            assert!(!bad.verify(commitment.input_commits_merkle_root));
        }
        let eq = input_tree.prove_equivocation(
            0,
            garble_res.input_wire_values[0].label0,
            garble_res.input_wire_values[0].label1,
        );
        let recovered_delta = eq
            .verify_and_recover_delta(commitment.input_commits_merkle_root)
            .expect("equivocation must recover Delta");
        let expected_delta =
            (garble_res.input_wire_values[0].label0 ^ &garble_res.input_wire_values[0].label1)
                .to_u128()
                .to_be_bytes();
        assert_eq!(recovered_delta, expected_delta);

        // Verify every single captured non-free gate dispute (honest reject + fraud accept + bad Merkle reject)
        for gw in &eval_res.ciphertext_handler_result.captured_gates {
            let ct_idx = gw.nonfree_ct_index.unwrap();
            let ct_proof = ct_res.prove_ciphertext(ct_idx).unwrap();
            assert!(ct_proof.verify(commitment.ciphertext_merkle_root));

            let honest_dispute = LocalGateDisputeProof {
                gate_id: gw.gate_id,
                gate_type_code: gw.gate_type_code,
                a_active_label_u128: gw.a_active_label_u128,
                a_value: gw.a_value,
                b_active_label_u128: gw.b_active_label_u128,
                b_value: gw.b_value,
                asserted_c_label_u128: gw.c_active_label_u128,
                asserted_c_value: gw.c_value,
                ct_proof: Some(ct_proof.clone()),
            };
            assert_eq!(
                honest_dispute.verify_aes_ccr(&commitment),
                GateDisputeVerdict::HonestEvaluationNoFraud
            );

            let mut forged_label = honest_dispute.clone();
            forged_label.asserted_c_label_u128 ^= 1;
            assert!(matches!(
                forged_label.verify_aes_ccr(&commitment),
                GateDisputeVerdict::FraudProven { .. }
            ));

            let mut bad_ct = honest_dispute.clone();
            bad_ct.ct_proof.as_mut().unwrap().ct_bytes[0] ^= 1;
            assert!(matches!(
                bad_ct.verify_aes_ccr(&commitment),
                GateDisputeVerdict::InvalidProof(_)
            ));
        }
    }
    let _ = GateType::Xor; // ensure GateType imported cleanly
}

#[test]
fn bitvm3_spartan_whir_full_cut_and_choose_garbled_and_gate_dispute() {
    let t0 = Instant::now();
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ctrl_dir = crate_dir.join("fixtures").join("control");

    let spec: SpartanWhirVerifierSpec =
        serde_json::from_str(&fs::read_to_string(ctrl_dir.join("control_spec.json")).unwrap())
            .unwrap();
    let raw_bytes = fs::read(ctrl_dir.join("control_proof.lvsw.bin")).unwrap();
    assert_eq!(raw_bytes.len() % 4, 0);
    let guest_words: Vec<u32> = raw_bytes
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let stmt_json: Value =
        serde_json::from_str(&fs::read_to_string(ctrl_dir.join("control_statement.json")).unwrap())
            .unwrap();
    let vk_id_hex = stmt_json["vk_id_sha256"].as_str().unwrap();
    let vk_id_sha256 = hex_decode_32(vk_id_hex);
    let pis: Vec<u32> = stmt_json["public_inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u32)
        .collect();
    let stmt_digest_vec: Vec<u32> = stmt_json["statement_digest"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u32)
        .collect();
    let stmt_digest: [u32; 8] = stmt_digest_vec.try_into().unwrap();

    // Build honest and malicious mutated dynamic-input bit vectors
    let framed_honest = FramedProofWords::from_lvsw_words(&spec, &guest_words);
    let honest_bits = framed_honest.to_input_bits(Some(&pis), Some(&stmt_digest));

    let mut mutated_words = guest_words.clone();
    // Flip a Spartan/WHIR payload word well inside the proof body (index 40)
    mutated_words[40] = (mutated_words[40] + 1) % m14_circuit::field::P;
    let framed_malicious = FramedProofWords::from_lvsw_words(&spec, &mutated_words);
    let malicious_bits = framed_malicious.to_input_bits(Some(&pis), Some(&stmt_digest));
    assert_eq!(honest_bits.len(), malicious_bits.len());

    let num_input_wires = honest_bits.len();
    let stmt_bit_offset = (spec.total_framed_proof_words() + 1) * 32;
    assert_eq!(num_input_wires, stmt_bit_offset + (pis.len() + 8) * 31);

    // Leak spec into 'static for Copy closure required by cut_and_choose::vanilla::Garbler
    let spec_static: &'static SpartanWhirVerifierSpec = Box::leak(Box::new(spec));
    let builder_garble =
        move |ctx: &mut StreamingMode<GarbleMode<AesCcrGateHasher, Blake3AccumulatingHash>>,
              wires: &Vec<WireId>|
              -> WireId { verify_spartan_whir(ctx, spec_static, &StatementBinding::DynamicInput, wires) };

    // -----------------------------------------------------------------------
    // Step 1: Cut-and-choose Setup (total = 4, finalized = 1) with SHA-256 label commits
    // -----------------------------------------------------------------------
    let t_setup = Instant::now();
    let mut rng_g = ChaCha20Rng::seed_from_u64(0x5748_4952_B17B_0001);
    let mut rng_e = ChaCha20Rng::seed_from_u64(0x5748_4952_B17B_0002);
    let cc_config = Config::new(4, 1, BitLenInput { num_bits: num_input_wires });

    println!(
        "\n=== PHASE 5: BITVM3 CUT-AND-CHOOSE SETUP (n=4, f=1, inputs={num_input_wires}) ==="
    );
    let mut garbler = Garbler::<BitLenInput, AesCcrGateHasher>::create(
        &mut rng_g,
        cc_config.clone(),
        CAP,
        builder_garble,
    );
    let commit1 = garbler.commit_phase_one::<Sha256LabelCommitHasher>();
    let mut evaluator = Evaluator::<BitLenInput, AesCcrGateHasher, Sha256LabelCommitHasher>::create(
        &mut rng_e,
        cc_config,
        commit1.clone(),
    );
    let nonce = evaluator.get_nonce();
    let commit2 = garbler.commit_phase_two::<Sha256LabelCommitHasher>(nonce);
    evaluator.fill_second_commit(commit2);

    let finalized_idxs = evaluator.finalized_indexes().to_vec();
    assert_eq!(finalized_idxs.len(), 1);
    let chosen = garbler.open_commit_without_ciphertexts(finalized_idxs.clone());
    assert_eq!(chosen.revealed.len(), 3);
    assert_eq!(chosen.finalized.len(), 1);
    let setup_secs = t_setup.elapsed().as_secs_f64();

    // Verify all 3 opened instances via Evaluator::run_regarbling!
    let t_regarble = Instant::now();
    evaluator
        .run_regarbling(chosen.revealed.clone(), CAP, builder_garble)
        .expect("all 3 opened cut-and-choose instances must verify identically");
    let regarble_secs = t_regarble.elapsed().as_secs_f64();
    println!(
        "Cut-and-choose setup: {setup_secs:.2}s | 3/3 opened instances regarbled & verified: {regarble_secs:.2}s"
    );

    let (fin_idx, fin_seed) = chosen.finalized[0];
    let fin_commit1 = &commit1[fin_idx];
    let fin_input_garbled = garbler.input_labels_for(fin_idx);
    let fin_output_garbled = garbler.output_wire(fin_idx).unwrap().clone();
    let fin_salt = *fin_commit1.gate_hasher_seed();
    let fin_true_const = fin_commit1.true_constant();
    let fin_false_const = fin_commit1.false_constant();

    // Build circuit-wide SHA-256 Merkle tree over all 10,606 input wire commitments
    let input_tree = InputCommitmentTree::build(fin_commit1.input_commitments().to_vec());

    // -----------------------------------------------------------------------
    // Step 2: Honest Proof Streaming Garbling + Traced Evaluation + Gate Dispute Capture
    // -----------------------------------------------------------------------
    let t_honest = Instant::now();
    let target_ct_indices: Vec<u64> = vec![0, 1_000_000, 25_000_000, 52_006_550];
    let (tx_h, rx_h) = channel::bounded::<S>(65_536);
    let targets_g = target_ct_indices.clone();

    let g_honest_thread = thread::spawn(move || {
        let committer = StreamingCiphertextCommitter::new(&targets_g, Some(tx_h));
        CircuitBuilder::<GarbleMode<AesCcrGateHasher, StreamingCiphertextCommitter>>::streaming_garbling::<
            _,
            _,
            GarbledWire,
        >(
            BitLenInput { num_bits: num_input_wires },
            CAP,
            fin_seed,
            committer,
            move |ctx, w| verify_spartan_whir(ctx, spec_static, &StatementBinding::DynamicInput, w),
        )
    });

    let honest_active_in = ActiveWireInput::from_garbled_and_bits(&fin_input_garbled, &honest_bits);
    let traced_mode = GateTraceEvaluateMode::new(
        AesCcrGateHasher::new(fin_salt),
        CAP,
        S::from_u128(fin_true_const),
        S::from_u128(fin_false_const),
        rx_h,
        &target_ct_indices,
    );
    let eval_honest: StreamingResult<_, _, TracedEvaluatedOutput> = CircuitBuilder::run_streaming(
        honest_active_in.clone(),
        traced_mode,
        move |ctx, w| verify_spartan_whir(ctx, spec_static, &StatementBinding::DynamicInput, w),
    );
    let garble_honest = g_honest_thread.join().expect("honest garble thread");
    let honest_secs = t_honest.elapsed().as_secs_f64();

    let ct_res = &garble_honest.ciphertext_handler_result;
    let trace_summary = &eval_honest.ciphertext_handler_result;
    assert_eq!(ct_res.count, 52_006_551);
    assert_eq!(trace_summary.total_nonfree_gates, ct_res.count);
    assert_eq!(
        ct_res.blake3_hash,
        fin_commit1.ciphertext_hash(),
        "finalized Blake3 ciphertext hash must match CommitPhaseOne"
    );

    let honest_out = &eval_honest.output_value.0;
    assert!(honest_out.value, "honest WHIR proof MUST evaluate to TRUE");
    assert_eq!(honest_out.active_label, fin_output_garbled.label1);
    assert_eq!(
        sha256_commit_label(honest_out.active_label),
        fin_commit1.output_commit_true(),
        "honest accept label SHA-256 must match output_commit_true"
    );

    // Construct complete Bitvm3CircuitCommitment
    let stmt_vk_sha256 =
        Bitvm3CircuitCommitment::hash_statement_and_vk(vk_id_sha256, stmt_digest);
    let commitment = Bitvm3CircuitCommitment {
        statement_digest: stmt_digest,
        statement_digest_sha256: stmt_vk_sha256,
        vk_id_sha256,
        total_nonfree_gates: ct_res.count,
        num_input_wires,
        ciphertext_blake3: ct_res.blake3_hash,
        ciphertext_merkle_root: ct_res.sha256_merkle_root,
        input_commits_merkle_root: input_tree.root,
        output_commit_true: fin_commit1.output_commit_true(),
        output_commit_false: fin_commit1.output_commit_false(),
        true_constant: fin_true_const,
        false_constant: fin_false_const,
        gate_hasher_salt_u128: fin_salt.to_u128(),
    };

    // -----------------------------------------------------------------------
    // Step 3: Statement Binding & Authenticated Input Publication + Equivocation Check
    // -----------------------------------------------------------------------
    let stmt_wire_proofs: Vec<_> = (stmt_bit_offset..num_input_wires)
        .map(|idx| input_tree.prove_published_wire(idx, &honest_active_in.wires[idx]))
        .collect();
    assert!(
        verify_statement_publication(&commitment, &pis, stmt_digest, stmt_bit_offset, &stmt_wire_proofs),
        "authenticated statement wire publication MUST pass"
    );
    // Negative test: flip 1 bit of a published statement wire -> MUST reject
    let mut bad_stmt_proofs = stmt_wire_proofs.clone();
    bad_stmt_proofs[0].bit = !bad_stmt_proofs[0].bit;
    assert!(
        !verify_statement_publication(&commitment, &pis, stmt_digest, stmt_bit_offset, &bad_stmt_proofs),
        "tampered published statement wire MUST fail"
    );

    // Anti-equivocation slash proof on input wire 0
    let wire0 = &fin_input_garbled[0];
    let equiv_proof = input_tree.prove_equivocation(0, wire0.label0, wire0.label1);
    let delta_be = equiv_proof
        .verify_and_recover_delta(commitment.input_commits_merkle_root)
        .expect("equivocation proof must recover Free-XOR Delta");
    assert_eq!(delta_be, (wire0.label0 ^ &wire0.label1).to_u128().to_be_bytes());

    // -----------------------------------------------------------------------
    // Step 4: Authenticated Local Gate Disputes on 4 REAL 52.27M-Gate WHIR Gates
    // -----------------------------------------------------------------------
    assert_eq!(trace_summary.captured_gates.len(), target_ct_indices.len());
    let mut dispute_records = Vec::new();
    for gw in &trace_summary.captured_gates {
        let ct_idx = gw.nonfree_ct_index.unwrap();
        let ct_proof = ct_res
            .prove_ciphertext(ct_idx)
            .expect("target chunk must be captured");
        assert!(ct_proof.verify(commitment.ciphertext_merkle_root));

        let honest_dispute = LocalGateDisputeProof {
            gate_id: gw.gate_id,
            gate_type_code: gw.gate_type_code,
            a_active_label_u128: gw.a_active_label_u128,
            a_value: gw.a_value,
            b_active_label_u128: gw.b_active_label_u128,
            b_value: gw.b_value,
            asserted_c_label_u128: gw.c_active_label_u128,
            asserted_c_value: gw.c_value,
            ct_proof: Some(ct_proof.clone()),
        };
        assert_eq!(
            honest_dispute.verify_aes_ccr(&commitment),
            GateDisputeVerdict::HonestEvaluationNoFraud
        );

        let mut forged = honest_dispute.clone();
        forged.asserted_c_label_u128 ^= 0xDEAD_BEEF;
        assert!(matches!(
            forged.verify_aes_ccr(&commitment),
            GateDisputeVerdict::FraudProven { .. }
        ));

        let mut bad_merkle = forged.clone();
        bad_merkle.ct_proof.as_mut().unwrap().merkle_siblings[0][0] ^= 1;
        assert!(matches!(
            bad_merkle.verify_aes_ccr(&commitment),
            GateDisputeVerdict::InvalidProof(_)
        ));

        dispute_records.push(json!({
            "gate_id": gw.gate_id,
            "nonfree_ct_index": ct_idx,
            "gate_type_code": gw.gate_type_code,
            "ct_merkle_depth": ct_proof.merkle_siblings.len(),
            "honest_dispute_rejected": true,
            "forged_label_fraud_proven": true,
            "tampered_ct_merkle_rejected": true,
        }));
    }

    // -----------------------------------------------------------------------
    // Step 5: Malicious Mutated WHIR Proof Rejection through Streaming Garbling
    // -----------------------------------------------------------------------
    let t_mal = Instant::now();
    let (tx_m, rx_m) = channel::bounded::<S>(65_536);
    let g_mal_thread = thread::spawn(move || {
        let committer = StreamingCiphertextCommitter::new(&[], Some(tx_m));
        CircuitBuilder::<GarbleMode<AesCcrGateHasher, StreamingCiphertextCommitter>>::streaming_garbling::<
            _,
            _,
            GarbledWire,
        >(
            BitLenInput { num_bits: num_input_wires },
            CAP,
            fin_seed,
            committer,
            move |ctx, w| verify_spartan_whir(ctx, spec_static, &StatementBinding::DynamicInput, w),
        )
    });

    let malicious_active_in =
        ActiveWireInput::from_garbled_and_bits(&fin_input_garbled, &malicious_bits);
    let eval_mal: StreamingResult<_, _, EvaluatedWire> =
        CircuitBuilder::<EvaluateMode<AesCcrGateHasher, ChannelSource>>::streaming_evaluation(
            malicious_active_in,
            CAP,
            fin_true_const,
            fin_false_const,
            AesCcrGateHasher::new(fin_salt),
            rx_m,
            move |ctx, w| verify_spartan_whir(ctx, spec_static, &StatementBinding::DynamicInput, w),
        );
    let garble_mal = g_mal_thread.join().expect("malicious garble thread");
    let mal_secs = t_mal.elapsed().as_secs_f64();

    assert_eq!(
        garble_mal.ciphertext_handler_result.blake3_hash,
        commitment.ciphertext_blake3,
        "garbled circuit must be strictly data-oblivious"
    );
    assert_eq!(
        garble_mal.ciphertext_handler_result.sha256_merkle_root,
        commitment.ciphertext_merkle_root
    );

    let mal_out = &eval_mal.output_value;
    assert!(!mal_out.value, "mutated WHIR proof MUST evaluate to FALSE");
    assert_eq!(mal_out.active_label, fin_output_garbled.label0);
    assert_eq!(
        sha256_commit_label(mal_out.active_label),
        fin_commit1.output_commit_false(),
        "malicious reject label SHA-256 must match output_commit_false"
    );

    let total_secs = t0.elapsed().as_secs_f64();
    println!(
        "=== PHASE 5 GARBLED ENFORCEMENT COMPLETE ({total_secs:.2}s) ===\n  \
         nonfree={} | honest=ACCEPT ({honest_secs:.2}s) | malicious=REJECT ({mal_secs:.2}s) | \
         4/4 real gate disputes verified | trace checkpoints={}",
        ct_res.count, trace_summary.num_checkpoints
    );

    // Export machine-readable receipt for Bitcoin Core regtest script (`scripts/regtest_whir_dispute.py`)
    let receipt = json!({
        "phase": "phase5_bitvm3_garbled_enforcement",
        "mode": "real_spartan_whir_garbled",
        "circuit_name": "spartan-whir-control-dynamic-digest",
        "nonfree_gates": ct_res.count,
        "total_gates_executed": trace_summary.total_gates,
        "num_input_wires": num_input_wires,
        "statement_wire_count": stmt_wire_proofs.len(),
        "cut_and_choose": {
            "total_instances": 4,
            "finalized_instances": 1,
            "opened_instances_verified": 3,
            "finalized_index": fin_idx,
            "label_commit_hasher": "Sha256LabelCommitHasher",
            "gate_hasher": "AesCcrGateHasher",
            "setup_seconds": (setup_secs * 100.0).round() / 100.0,
            "regarble_seconds": (regarble_secs * 100.0).round() / 100.0,
        },
        "timing_seconds": {
            "honest_streaming_eval_and_trace": (honest_secs * 100.0).round() / 100.0,
            "malicious_streaming_eval": (mal_secs * 100.0).round() / 100.0,
            "total_wall_seconds": (total_secs * 100.0).round() / 100.0,
        },
        "capabilities": {
            "circuit_verification": true,
            "garbled_verification": true,
            "cut_and_choose_verified": true,
            "statement_publication_verified": true,
            "equivocation_delta_recovery_verified": true,
            "local_gate_disputes_verified": true,
        },
        "statement_digest_sha256_hex": hex_encode(&commitment.statement_digest_sha256),
        "vk_id_sha256_hex": vk_id_hex,
        "ciphertext_blake3_hex": hex_encode(&commitment.ciphertext_blake3),
        "ciphertext_merkle_root_hex": hex_encode(&commitment.ciphertext_merkle_root),
        "input_commits_merkle_root_hex": hex_encode(&commitment.input_commits_merkle_root),
        "trace_checkpoints_root_hex": hex_encode(&trace_summary.trace_checkpoints_root),
        "trace_num_checkpoints": trace_summary.num_checkpoints,
        "output_commit_true_hex": hex_encode(&commitment.output_commit_true),
        "output_commit_false_hex": hex_encode(&commitment.output_commit_false),
        "honest_accept_label_hex": hex_encode(&label_preimage_be(honest_out.active_label)),
        "malicious_reject_label_hex": hex_encode(&label_preimage_be(mal_out.active_label)),
        "equivocation_input_wire_idx": 0,
        "equivocation_input_commit_0_hex": hex_encode(&equiv_proof.commit_false),
        "equivocation_input_commit_1_hex": hex_encode(&equiv_proof.commit_true),
        "equivocation_label0_hex": hex_encode(&equiv_proof.label0_be),
        "equivocation_label1_hex": hex_encode(&equiv_proof.label1_be),
        "equivocation_recovered_delta_hex": hex_encode(&delta_be),
        "local_gate_disputes": dispute_records,
    });

    let receipt_path = crate_dir.join("receipts").join("phase5_bitvm_garbled.json");
    fs::create_dir_all(receipt_path.parent().unwrap()).unwrap();
    fs::write(&receipt_path, serde_json::to_string_pretty(&receipt).unwrap()).unwrap();
}
