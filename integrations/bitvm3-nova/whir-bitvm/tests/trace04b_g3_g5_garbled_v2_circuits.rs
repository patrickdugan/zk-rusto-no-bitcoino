//! WHIR-BITVM-TRACE-04B Hardened V2 BitVM3 Garbling Benchmark & G3 Anchor Generator.
//!
//! Measures ALL 6 hardened, instruction-authenticated Trace-VM V2 specialized local transition
//! circuits (`CODE_DEPTH_V2 = 17`, `MEM_DEPTH_V2 = 14`, `PROOF_TAPE_DEPTH_V2 = 16`) on real
//! SatsHedgeZero `k=1` `shard0` steps:
//! - Exact non-free gates, free gates, total gates, input bits, one-time ciphertext bytes/MiB
//!   at 16 B/nf (128-bit labels) and 32 B/nf (256-bit label candidate);
//! - Real streaming `GarbleMode` + `GateTraceEvaluateMode` + `cut_and_choose::vanilla` (`n=4, f=1`)
//!   + `InputCommitmentTree` + `LocalGateDisputeProof` (honest + forged) + `Delta` recovery;
//! - Exports `receipts/trace04b_g3_v2_garbled_anchor.json` (real V2 garbled labels & commitments
//!   for BOTH honest isolated V2 step and corrupted-proof malicious fraud step `500000`, consumed
//!   by live Bitcoin Core 31.1 regtest harness `scripts/regtest_trace04b_dispute.py`) and
//!   `receipts/trace04b_g5_all6_v2_circuits.json`.

use std::{fs, path::PathBuf, time::Instant};

use crossbeam::channel;
use garbled_snark_verifier::{
    AesCcrGateHasher, Blake3AccumulatingHash, GarbleMode, GarbledWire, S, Sha256LabelCommitHasher,
    WireId,
    circuit::{CircuitBuilder, CircuitInput, CircuitMode, EncodeInput, ExecuteMode, StreamingMode, StreamingResult},
    cut_and_choose::{
        Config as CnCConfig,
        vanilla::{Evaluator, Garbler},
    },
};
use p3_field::PrimeCharacteristicRing;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::json;
use sha2::{Digest, Sha256};
use spartan_whir::{PoseidonProof, PoseidonProofKind, QuinticExtension as EF};
use whir_bitvm::{
    bitvm3::{
        ActiveWireInput, BitLenInput, Bitvm3CircuitCommitment, GateDisputeVerdict,
        GateTraceEvaluateMode, InputCommitmentTree, LocalGateDisputeProof,
        StreamingCiphertextCommitter, TracedEvaluatedOutput, label_preimage_be,
        merkle_root_from_leaves, sha256_commit_label,
    },
    spark_program_v2::{
        SHZ_K1_PROFILE_ID_V2, SHZ_K1_RELATION_ID_V2, compile_spark_verifier_program_v2,
        verify_pinned_spark_proof_v2,
    },
    trace_step_circuits_v2::{
        encode_step_witness_v2_bits, run_step_circuit_v2_by_kind, step_circuit_v2_input_bits,
    },
    trace_vm::{
        CompactSparkVkJson, ProofTapeTree, StepKind, decode_bincode_public_inputs_u32,
        frame_poseidon_spark_proof,
    },
    trace_vm_v2::{CapturePolicyV2, StepWitnessV2, execute_program_v2},
};

const CAP: usize = 1 << 20;

fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct BitsIn(Vec<bool>);
impl CircuitInput for BitsIn {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
        (0..self.0.len()).map(|_| issue()).collect()
    }
    fn collect_wire_ids(r: &Vec<WireId>) -> Vec<WireId> {
        r.clone()
    }
}
impl EncodeInput<ExecuteMode> for BitsIn {
    fn encode(&self, w: &Vec<WireId>, mode: &mut ExecuteMode) {
        for (id, &b) in w.iter().zip(self.0.iter()) {
            mode.feed_wire(*id, b);
        }
    }
}

struct GarbledV2Result {
    kind: StepKind,
    input_bits: usize,
    nonfree_gates: u64,
    free_gates: u64,
    total_gates: u64,
    one_time_ct_bytes: u64,
    garble_eval_seconds: f64,
    ciphertext_merkle_root: [u8; 32],
    input_commits_merkle_root: [u8; 32],
    output_commit_true: [u8; 32],
    output_commit_false: [u8; 32],
    accept_label: [u8; 16],
    reject_label: [u8; 16],
    input_commit_0: [u8; 32],
    input_commit_1: [u8; 32],
    input_label_0: [u8; 16],
    input_label_1: [u8; 16],
}

fn benchmark_and_garble_v2_step(
    w: &StepWitnessV2,
    prev_sh: [u8; 32],
    next_sh: [u8; 32],
    forged_next_sh: [u8; 32],
    seed_u64: u64,
) -> GarbledV2Result {
    let t0 = Instant::now();
    let kind = w.kind;
    let bit_len = step_circuit_v2_input_bits(kind);
    let honest_bits = encode_step_witness_v2_bits(&prev_sh, &next_sh, w);
    let forged_bits = encode_step_witness_v2_bits(&prev_sh, &forged_next_sh, w);
    assert_eq!(honest_bits.len(), bit_len);

    // 1. Exact ExecuteMode gate counts + parity check
    let exec_ok: StreamingResult<_, _, bool> = CircuitBuilder::run_streaming(
        BitsIn(honest_bits.clone()),
        ExecuteMode::with_capacity(CAP),
        move |ctx, wires| run_step_circuit_v2_by_kind(kind, ctx, wires),
    );
    assert!(exec_ok.output_value, "honest V2 step {:?} must accept", kind);
    let nonfree_exec = exec_ok.gate_count.nonfree_gate_count();
    let total_gates = exec_ok.gate_count.total_gate_count();
    let free_gates = total_gates.saturating_sub(nonfree_exec);

    let exec_bad: StreamingResult<_, _, bool> = CircuitBuilder::run_streaming(
        BitsIn(forged_bits.clone()),
        ExecuteMode::with_capacity(CAP),
        move |ctx, wires| run_step_circuit_v2_by_kind(kind, ctx, wires),
    );
    assert!(!exec_bad.output_value, "forged V2 step {:?} must reject", kind);

    // 2. Real cut-and-choose (n=4, f=1) regarbling verification
    let cnc_cfg = CnCConfig::new(4, 1, BitLenInput { num_bits: bit_len });
    let mut rng_g = ChaCha20Rng::seed_from_u64(seed_u64);
    let mut rng_e = ChaCha20Rng::seed_from_u64(seed_u64 ^ 0xA5A5_5A5A_1234_5678);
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
    let finalized_idxs = evaluator.finalized_indexes().to_vec();
    let chosen = garbler.open_commit_without_ciphertexts(finalized_idxs);
    evaluator
        .run_regarbling(chosen.revealed.clone(), CAP, builder_cnc)
        .expect("cut-and-choose n=4 regarbling must pass");

    let (fin_idx, fin_seed) = chosen.finalized[0];
    let fin_commit1 = &commit1[fin_idx];
    let fin_input_garbled = garbler.input_labels_for(fin_idx);
    let fin_output_garbled = garbler.output_wire(fin_idx).unwrap().clone();
    let fin_salt = *fin_commit1.gate_hasher_seed();
    let fin_true_const = fin_commit1.true_constant();
    let fin_false_const = fin_commit1.false_constant();

    let input_tree = InputCommitmentTree::build(fin_commit1.input_commitments().to_vec());
    let output_commit_true = fin_commit1.output_commit_true();
    let output_commit_false = fin_commit1.output_commit_false();
    let accept_label = label_preimage_be(fin_output_garbled.label1);
    let reject_label = label_preimage_be(fin_output_garbled.label0);
    assert_eq!(sha256_commit_label(fin_output_garbled.label1), output_commit_true);
    assert_eq!(sha256_commit_label(fin_output_garbled.label0), output_commit_false);

    let wire0 = &fin_input_garbled[0];
    let input_commit_0 = sha256_commit_label(wire0.label0);
    let input_commit_1 = sha256_commit_label(wire0.label1);
    let input_label_0 = label_preimage_be(wire0.label0);
    let input_label_1 = label_preimage_be(wire0.label1);

    // 3. Pass A: Honest streaming garble + GateTraceEvaluateMode + LocalGateDisputeProof + Delta recovery
    let target_cts: Vec<u64> = vec![0, nonfree_exec / 4, nonfree_exec / 2];
    let (tx_h, rx_h) = channel::bounded::<S>(16_384);
    let tg = target_cts.clone();
    let g_h = std::thread::spawn(move || {
        let committer = StreamingCiphertextCommitter::new(&tg, Some(tx_h));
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
        ActiveWireInput::from_garbled_and_bits(&fin_input_garbled, &honest_bits),
        GateTraceEvaluateMode::new(
            AesCcrGateHasher::new(fin_salt),
            CAP,
            S::from_u128(fin_true_const),
            S::from_u128(fin_false_const),
            rx_h,
            &target_cts,
        ),
        move |ctx, wires| run_step_circuit_v2_by_kind(kind, ctx, wires),
    );
    let garble_h = g_h.join().unwrap();
    let ct_res = &garble_h.ciphertext_handler_result;
    assert_eq!(ct_res.blake3_hash, fin_commit1.ciphertext_hash());
    assert!(eval_h.output_value.0.value);
    assert_eq!(label_preimage_be(eval_h.output_value.0.active_label), accept_label);

    let commitment = Bitvm3CircuitCommitment {
        statement_digest: [0; 8],
        statement_digest_sha256: prev_sh,
        vk_id_sha256: next_sh,
        total_nonfree_gates: ct_res.count,
        num_input_wires: bit_len,
        ciphertext_blake3: ct_res.blake3_hash,
        ciphertext_merkle_root: ct_res.sha256_merkle_root,
        input_commits_merkle_root: input_tree.root,
        output_commit_true,
        output_commit_false,
        true_constant: fin_true_const,
        false_constant: fin_false_const,
        gate_hasher_salt_u128: fin_salt.to_u128(),
    };

    let eq_slash = input_tree.prove_equivocation(0, wire0.label0, wire0.label1);
    let rec_delta = eq_slash
        .verify_and_recover_delta(commitment.input_commits_merkle_root)
        .expect("equivocation must recover Delta");
    assert_eq!(rec_delta, (wire0.label0 ^ &wire0.label1).to_u128().to_be_bytes());

    for gw in &eval_h.ciphertext_handler_result.captured_gates {
        let ct_idx = gw.nonfree_ct_index.unwrap();
        let ct_proof = ct_res.prove_ciphertext(ct_idx).unwrap();
        let hd = LocalGateDisputeProof {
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
        assert_eq!(hd.verify_aes_ccr(&commitment), GateDisputeVerdict::HonestEvaluationNoFraud);
        let mut forged = hd.clone();
        forged.asserted_c_label_u128 ^= 1;
        assert!(matches!(forged.verify_aes_ccr(&commitment), GateDisputeVerdict::FraudProven { .. }));
    }

    // 4. Pass B: Forged evaluation -> exact reject_label!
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
        ActiveWireInput::from_garbled_and_bits(&fin_input_garbled, &forged_bits),
        GateTraceEvaluateMode::new(
            AesCcrGateHasher::new(fin_salt),
            CAP,
            S::from_u128(fin_true_const),
            S::from_u128(fin_false_const),
            rx_m,
            &[],
        ),
        move |ctx, wires| run_step_circuit_v2_by_kind(kind, ctx, wires),
    );
    let _ = g_m.join().unwrap();
    assert!(!eval_m.output_value.0.value);
    assert_eq!(label_preimage_be(eval_m.output_value.0.active_label), reject_label);

    let dt = t0.elapsed().as_secs_f64();
    GarbledV2Result {
        kind,
        input_bits: bit_len,
        nonfree_gates: ct_res.count,
        free_gates,
        total_gates,
        one_time_ct_bytes: ct_res.count * 16,
        garble_eval_seconds: (dt * 1000.0).round() / 1000.0,
        ciphertext_merkle_root: ct_res.sha256_merkle_root,
        input_commits_merkle_root: input_tree.root,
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
fn g3_and_g5_all_six_hardened_v2_bitvm3_garbled_circuits() {
    let t_all = Instant::now();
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

    // Capture first witness of each of the 6 StepKinds on real SHZ k=1 shard0!
    let cap = verify_pinned_spark_proof_v2(
        &program,
        &spec,
        &shard0_proof,
        &shard0_pi,
        CapturePolicyV2::FirstOfEachKind,
    )
    .unwrap();
    assert!(cap.summary.accepted);
    assert_eq!(cap.captured_witnesses.len(), 6);

    let mut circuit_rows = Vec::new();
    let mut worst_nf = 0u64;
    let mut worst_bytes = 0u64;
    let mut anchor_qa: Option<(&StepWitnessV2, GarbledV2Result)> = None;

    for (idx, kind) in StepKind::ALL.iter().enumerate() {
        let w = cap
            .captured_witnesses
            .iter()
            .find(|w| w.kind == *kind)
            .unwrap();
        let psh = w.prev.state_hash();
        let nsh = w.next.state_hash();
        let mut bad_nsh = nsh;
        bad_nsh[0] ^= 0x01;
        let res = benchmark_and_garble_v2_step(w, psh, nsh, bad_nsh, 0x04B5_0000 + idx as u64);
        let mib_16 = (res.one_time_ct_bytes as f64) / ((1u64 << 20) as f64);
        let mib_32 = ((res.nonfree_gates * 32) as f64) / ((1u64 << 20) as f64);
        println!(
            "V2 Hardened {:28} | bits={:5} | nf={:9} | 16B={:6.2} MiB | 32B={:6.2} MiB | cnc4+eval={:.2}s",
            kind.name(),
            res.input_bits,
            res.nonfree_gates,
            mib_16,
            mib_32,
            res.garble_eval_seconds
        );
        worst_nf = worst_nf.max(res.nonfree_gates);
        worst_bytes = worst_bytes.max(res.one_time_ct_bytes);

        circuit_rows.push(json!({
            "kind": kind.name(),
            "trace_occurrences_in_shz_k1_shard0": cap.summary.step_counts[*kind as usize],
            "input_bits": res.input_bits,
            "nonfree_gates": res.nonfree_gates,
            "free_gates": res.free_gates,
            "total_gates": res.total_gates,
            "one_time_ciphertext_bytes_128b_label": res.one_time_ct_bytes,
            "one_time_ciphertext_mib_128b_label": (mib_16 * 100.0).round() / 100.0,
            "one_time_ciphertext_mib_256b_candidate": (mib_32 * 100.0).round() / 100.0,
            "cnc_n4_setup_mib_128b": (mib_16 * 4.0 * 100.0).round() / 100.0,
            "cnc_n40_setup_mib_128b": (mib_16 * 40.0 * 100.0).round() / 100.0,
            "cnc_n128_setup_mib_128b": (mib_16 * 128.0 * 100.0).round() / 100.0,
            "garble_cnc4_and_eval_seconds": res.garble_eval_seconds,
            "ciphertext_merkle_root_hex": hex_bytes(&res.ciphertext_merkle_root),
            "input_commits_merkle_root_hex": hex_bytes(&res.input_commits_merkle_root),
            "honest_accept_verified": true,
            "malicious_reject_verified": true,
            "cnc_n4_verified": true,
            "local_gate_dispute_verified": true,
            "equivocation_delta_recovered": true,
        }));
        if *kind == StepKind::QuinticArith {
            anchor_qa = Some((w, res));
        }
    }

    // Also capture real corrupted-proof malicious fraud step (step 500000) so G3 regtest
    // anchors BOTH honest shard0 V2 execution AND malicious corrupted-proof V2 dispute!
    let mut bad_pp: PoseidonProof<EF> = bincode::deserialize(&shard0_proof).unwrap();
    if let PoseidonProofKind::Spark(ref mut sp) = bad_pp.proof {
        sp.outer_sumcheck.rounds[0].0[0] += EF::ONE;
    }
    let bad_framed = frame_poseidon_spark_proof(&spec, &shard0_pi_u32, &bad_pp).unwrap();
    let bad_tape = ProofTapeTree::from_framed(&bad_framed);
    let fraud_step = 500_000u32;
    let bad_run = execute_program_v2(
        &program,
        &shard0_pi_u32,
        &bad_tape,
        CapturePolicyV2::SingleStep(fraud_step),
    )
    .unwrap();
    let fraud_w = &bad_run.captured_witnesses[0];
    let mut op_forged_ckpts = bad_run.checkpoint_hashes.clone();
    let end_i = op_forged_ckpts.len();
    for h in &mut op_forged_ckpts[(fraud_step as usize + 1)..end_i] {
        *h = Sha256::digest([b"FORGED-G3-CKPT".as_slice(), h.as_slice()].concat()).into();
    }
    let mal_committed_root = merkle_root_from_leaves(&op_forged_ckpts);
    let mal_prev_sh = fraud_w.prev.state_hash();
    let mal_honest_next_sh = fraud_w.next.state_hash();
    let mal_claimed_next_sh = op_forged_ckpts[fraud_step as usize + 1];
    let mal_garb = benchmark_and_garble_v2_step(
        fraud_w,
        mal_prev_sh,
        mal_honest_next_sh,
        mal_claimed_next_sh,
        0x04B3_F2A0,
    );

    let (honest_w, honest_garb) = anchor_qa.unwrap();

    // Write G3 real V2 garbled anchor receipt!
    let g3_anchor = json!({
        "schema": "whir-trace04b/g3-v2-garbled-anchor/v1",
        "program_id_hex": hex_bytes(&program.program_id),
        "code_root_hex": hex_bytes(&program.descriptor.code_root),
        "vk_sha256_hex": hex_bytes(&vk_sha),
        "profile_id": SHZ_K1_PROFILE_ID_V2,
        "honest_shard0_v2": {
            "total_steps": cap.summary.total_steps,
            "committed_root_hex": hex_bytes(&cap.summary.checkpoint_merkle_root),
            "isolated_step_index": honest_w.prev.step_index,
            "isolated_pc": honest_w.prev.pc,
            "circuit_kind": honest_garb.kind.name(),
            "nonfree_gates": honest_garb.nonfree_gates,
            "one_time_ciphertext_bytes": honest_garb.one_time_ct_bytes,
            "prev_state_hash_hex": hex_bytes(&honest_w.prev.state_hash()),
            "claimed_next_state_hash_hex": hex_bytes(&honest_w.next.state_hash()),
            "ciphertext_merkle_root_hex": hex_bytes(&honest_garb.ciphertext_merkle_root),
            "input_commits_merkle_root_hex": hex_bytes(&honest_garb.input_commits_merkle_root),
            "output_commit_true_hex": hex_bytes(&honest_garb.output_commit_true),
            "output_commit_false_hex": hex_bytes(&honest_garb.output_commit_false),
            "accept_label_hex": hex_bytes(&honest_garb.accept_label),
            "reject_label_hex": hex_bytes(&honest_garb.reject_label),
            "input_commit_0_hex": hex_bytes(&honest_garb.input_commit_0),
            "input_commit_1_hex": hex_bytes(&honest_garb.input_commit_1),
            "input_label_0_hex": hex_bytes(&honest_garb.input_label_0),
            "input_label_1_hex": hex_bytes(&honest_garb.input_label_1),
        },
        "malicious_shard0_v2": {
            "total_steps": bad_run.summary.total_steps,
            "committed_root_hex": hex_bytes(&mal_committed_root),
            "isolated_step_index": fraud_step,
            "isolated_pc": fraud_w.prev.pc,
            "circuit_kind": mal_garb.kind.name(),
            "nonfree_gates": mal_garb.nonfree_gates,
            "one_time_ciphertext_bytes": mal_garb.one_time_ct_bytes,
            "prev_state_hash_hex": hex_bytes(&mal_prev_sh),
            "claimed_next_state_hash_hex": hex_bytes(&mal_claimed_next_sh),
            "ciphertext_merkle_root_hex": hex_bytes(&mal_garb.ciphertext_merkle_root),
            "input_commits_merkle_root_hex": hex_bytes(&mal_garb.input_commits_merkle_root),
            "output_commit_true_hex": hex_bytes(&mal_garb.output_commit_true),
            "output_commit_false_hex": hex_bytes(&mal_garb.output_commit_false),
            "accept_label_hex": hex_bytes(&mal_garb.accept_label),
            "reject_label_hex": hex_bytes(&mal_garb.reject_label),
            "input_commit_0_hex": hex_bytes(&mal_garb.input_commit_0),
            "input_commit_1_hex": hex_bytes(&mal_garb.input_commit_1),
            "input_label_0_hex": hex_bytes(&mal_garb.input_label_0),
            "input_label_1_hex": hex_bytes(&mal_garb.input_label_1),
        }
    });
    fs::write(
        manifest_dir.join("receipts/trace04b_g3_v2_garbled_anchor.json"),
        serde_json::to_string_pretty(&g3_anchor).unwrap() + "\n",
    )
    .unwrap();

    // Write G5 complete 6-circuit hardened V2 footprint receipt!
    let worst_mib_128 = (worst_bytes as f64) / ((1u64 << 20) as f64);
    let worst_mib_256 = ((worst_nf * 32) as f64) / ((1u64 << 20) as f64);
    let g5_circuits = json!({
        "schema": "whir-trace04b/g5-hardened-v2-circuits/v1",
        "profile_id": SHZ_K1_PROFILE_ID_V2,
        "vk_sha256": hex_bytes(&vk_sha),
        "program_id_hex": hex_bytes(&program.program_id),
        "code_root_hex": hex_bytes(&program.descriptor.code_root),
        "code_depth": program.descriptor.code_depth,
        "code_len": program.descriptor.code_len,
        "shz_k1_shard0_total_steps": cap.summary.total_steps,
        "binary_bisection_rounds": 23,
        "under_1_gib_target_128b_label": worst_bytes < (1u64 << 30),
        "under_1_gib_target_256b_candidate": (worst_nf * 32) < (1u64 << 30),
        "worst_case_nonfree_gates": worst_nf,
        "worst_case_one_time_ciphertext_bytes_128b": worst_bytes,
        "worst_case_one_time_ciphertext_mib_128b": (worst_mib_128 * 100.0).round() / 100.0,
        "worst_case_one_time_ciphertext_mib_256b_candidate": (worst_mib_256 * 100.0).round() / 100.0,
        "delta_vs_legacy_trace03_worst_2345161_nf": (worst_nf as i64) - 2_345_161i64,
        "reduction_vs_monolithic_min_6299m": ((6_299_000_000.0 / worst_nf as f64) * 10.0).round() / 10.0,
        "specialized_v2_circuits": circuit_rows,
        "total_wall_seconds": (t_all.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
    });
    fs::write(
        manifest_dir.join("receipts/trace04b_g5_all6_v2_circuits.json"),
        serde_json::to_string_pretty(&g5_circuits).unwrap() + "\n",
    )
    .unwrap();
    println!(
        "ALL 6 HARDENED V2 CIRCUITS VERIFIED in {:.2}s! Worst case = {} nf gates ({:.2} MiB @ 16B/nf, {:.2} MiB @ 32B/nf)",
        t_all.elapsed().as_secs_f64(),
        worst_nf,
        worst_mib_128,
        worst_mib_256
    );
}
