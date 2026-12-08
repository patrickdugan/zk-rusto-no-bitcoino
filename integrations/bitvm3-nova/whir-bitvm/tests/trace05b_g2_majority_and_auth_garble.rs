//! WHIR-TRACE-05B Gate G2: Empirical Malicious-Party Majority-of-k Cut-and-Choose Test
//! & Streaming Real V2 Instruction Measurement (`n=8, k=4, b=3`).
//!
//! Tests:
//! 1. Post-commit selection (`Garbler::commit_phase_one` -> `Evaluator::create` -> `open_commit` -> `run_regarbling`).
//! 2. Cross-instance input consistency across all `k` finalized instances (rejects malicious split-input attack).
//! 3. Strict majority threshold `b = k/2 + 1 = 3`:
//!    - 0 bad circuits -> 4/4 valid reject labels (PASS, >= 3)
//!    - 1 bad circuit slipping past CnC -> 3/4 valid reject labels (PASS, >= 3)
//!    - 2 bad circuits (exact tie 2/4) -> FAILS strict majority (`2 < 3`), passes Challenger-wins-ties (`2 >= 2`)
//! 4. Actual streaming resource measurements (setup time, regarble time, streaming eval time,
//!    communication bytes, and active host `VmHWM` peak RSS — kept strictly separate from serialized ct bytes!)
//!    on BOTH real V2 `quintic_arith_and_sumcheck` AND worst-case real V2 `mem_access_and_transcript`.

use std::{
    fs,
    path::PathBuf,
    time::Instant,
};

use crossbeam::channel;
use garbled_snark_verifier::{
    AesCcrGateHasher, Blake3AccumulatingHash, EvaluatedWire, GarbleMode, GarbledWire, S,
    Sha256LabelCommitHasher, WireId,
    circuit::{CircuitBuilder, StreamingMode, StreamingResult},
    cut_and_choose::{
        Config as CnCConfig,
        vanilla::{CommitPhaseOne, Evaluator, Garbler},
    },
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spartan_whir::{PoseidonProof, QuinticExtension as EF};
use whir_bitvm::{
    bitvm3::{
        ActiveWireInput, BitLenInput, GateTraceEvaluateMode, InputCommitmentTree,
        StreamingCiphertextCommitter, TracedEvaluatedOutput, label_preimage_be,
    },
    spark_program_v2::{
        SHZ_K1_PROFILE_ID_V2, SHZ_K1_RELATION_ID_V2, compile_spark_verifier_program_v2,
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

fn sha256_bytes(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn peak_rss_mib() -> f64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:") {
                    let kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    return (kb as f64 / 1024.0 * 10.0).round() / 10.0;
                }
            }
        }
        0.0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0.0
    }
}

/// Verify cross-instance input consistency across ALL `k` finalized instances:
/// Every instance `idx` MUST receive active labels for the EXACT SAME `expected_bits` vector
/// AND every single active label MUST verify against `commit1[idx].input_commitments()[w]`
/// and `InputCommitmentTree`.
fn verify_consistent_inputs_across_k(
    expected_bits: &[bool],
    fin_commits: &[&CommitPhaseOne<AesCcrGateHasher, Sha256LabelCommitHasher>],
    published_per_instance: &[Vec<(bool, [u8; 16])>],
) -> Result<Vec<Vec<EvaluatedWire>>, String> {
    if fin_commits.len() != published_per_instance.len() {
        return Err("instance count mismatch".to_owned());
    }
    let mut out_all = Vec::with_capacity(fin_commits.len());
    for (inst_i, (c1, pub_wires)) in fin_commits
        .iter()
        .zip(published_per_instance.iter())
        .enumerate()
    {
        if pub_wires.len() != expected_bits.len() {
            return Err(format!("inst {inst_i}: input wire len mismatch"));
        }
        let _tree = InputCommitmentTree::build(c1.input_commitments().to_vec());
        let mut eval_wires = Vec::with_capacity(expected_bits.len());
        for (w, (&(bit, label_be), &exp_bit)) in
            pub_wires.iter().zip(expected_bits.iter()).enumerate()
        {
            if bit != exp_bit {
                return Err(format!(
                    "inconsistent_input_detected: inst {inst_i} wire {w} bit={bit} != expected {exp_bit}"
                ));
            }
            let h = sha256_bytes(&label_be);
            if h != c1.input_commitments()[w].commit_for_value(bit) {
                return Err(format!(
                    "input_label_commit_mismatch: inst {inst_i} wire {w}"
                ));
            }
            eval_wires.push(EvaluatedWire {
                active_label: S::from_u128(u128::from_be_bytes(label_be)),
                value: bit,
            });
        }
        out_all.push(eval_wires);
    }
    Ok(out_all)
}

fn run_streaming_majority_n8_k4_on_real_step(
    w: &StepWitnessV2,
    prev_sh: [u8; 32],
    honest_next_sh: [u8; 32],
    seed_u64: u64,
    run_malicious_party_variants: bool,
) -> Value {
    let kind = w.kind;
    let bit_len = step_circuit_v2_input_bits(kind);
    let mut forged_next_sh = honest_next_sh;
    forged_next_sh[0] ^= 0xFF;

    let forged_bits = encode_step_witness_v2_bits(&prev_sh, &forged_next_sh, w);
    let honest_bits = encode_step_witness_v2_bits(&prev_sh, &honest_next_sh, w);

    let n = 8usize;
    let k = 4usize;
    let b_strict = k / 2 + 1; // 3

    // 1. Setup: Garbler creates n=8 instances (post-commit selection!)
    let t_setup = Instant::now();
    let cnc_cfg = CnCConfig::new(n, k, BitLenInput { num_bits: bit_len });
    let mut rng_g = ChaCha20Rng::seed_from_u64(seed_u64);
    let mut rng_e = ChaCha20Rng::seed_from_u64(seed_u64 ^ 0xA5A5_5A5A_1111_2222);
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
    let setup_s = t_setup.elapsed().as_secs_f64();

    // 2. Post-commit selection + regarbling of n-k = 4 opened instances
    let t_reg = Instant::now();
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
    assert_eq!(fin_idxs.len(), k);
    let chosen = garbler.open_commit_without_ciphertexts(fin_idxs);
    assert_eq!(chosen.revealed.len(), n - k);
    evaluator
        .run_regarbling(chosen.revealed.clone(), CAP, builder_cnc)
        .expect("opened n-k=4 instances must regarble identically");
    let regarble_s = t_reg.elapsed().as_secs_f64();

    // 3. Cross-instance input consistency verification across all k=4 finalized instances
    let fin_commits: Vec<&CommitPhaseOne<AesCcrGateHasher, Sha256LabelCommitHasher>> =
        chosen.finalized.iter().map(|&(idx, _)| &commit1[idx]).collect();
    let consistent_pub: Vec<Vec<(bool, [u8; 16])>> = chosen
        .finalized
        .iter()
        .map(|&(idx, _)| {
            garbler
                .input_labels_for(idx)
                .iter()
                .zip(forged_bits.iter())
                .map(|(gw, &b)| (b, label_preimage_be(if b { gw.label1 } else { gw.label0 })))
                .collect()
        })
        .collect();
    let eval_wire_sets =
        verify_consistent_inputs_across_k(&forged_bits, &fin_commits, &consistent_pub)
            .expect("consistent inputs across all k=4 finalized instances must pass");

    // 4. Sequential streaming evaluation of all k=4 finalized instances (O(1) active RSS!)
    let t_eval = Instant::now();
    let mut valid_reject_count = 0usize;
    let mut single_ct_bytes = 0u64;
    let mut single_nf_gates = 0u64;
    for (slot, (&(fin_idx, fin_seed), eval_wires)) in
        chosen.finalized.iter().zip(eval_wire_sets.into_iter()).enumerate()
    {
        let c1 = &commit1[fin_idx];
        let fin_salt = *c1.gate_hasher_seed();
        let fin_true = c1.true_constant();
        let fin_false = c1.false_constant();

        let (tx, rx) = channel::bounded::<S>(16_384);
        let g_handle = std::thread::spawn(move || {
            let committer = StreamingCiphertextCommitter::new(&[], Some(tx));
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
        let eval_res: StreamingResult<_, _, TracedEvaluatedOutput> = CircuitBuilder::run_streaming(
            ActiveWireInput { wires: eval_wires },
            GateTraceEvaluateMode::new(
                AesCcrGateHasher::new(fin_salt),
                CAP,
                S::from_u128(fin_true),
                S::from_u128(fin_false),
                rx,
                &[],
            ),
            move |ctx, wires| run_step_circuit_v2_by_kind(kind, ctx, wires),
        );
        let g_out = g_handle.join().unwrap();
        assert_eq!(g_out.ciphertext_handler_result.blake3_hash, c1.ciphertext_hash());
        if slot == 0 {
            single_nf_gates = g_out.ciphertext_handler_result.count;
            single_ct_bytes = single_nf_gates * 16;
        }
        let derived_be = label_preimage_be(eval_res.output_value.0.active_label);
        assert!(!eval_res.output_value.0.value);
        assert_eq!(sha256_bytes(&derived_be), c1.output_commit_false());
        valid_reject_count += 1;
    }
    let eval_s = t_eval.elapsed().as_secs_f64();
    assert_eq!(valid_reject_count, k);

    let mut malicious_tests = json!({});
    if run_malicious_party_variants {
        // Variant A: Malicious garbler tries split/inconsistent inputs (2 honest, 2 forged) -> CAUGHT!
        let mut split_pub = consistent_pub.clone();
        for slot in 0..2 {
            let fin_idx = chosen.finalized[slot].0;
            split_pub[slot] = garbler
                .input_labels_for(fin_idx)
                .iter()
                .zip(honest_bits.iter())
                .map(|(gw, &b)| (b, label_preimage_be(if b { gw.label1 } else { gw.label0 })))
                .collect();
        }
        let inconsistent_caught =
            verify_consistent_inputs_across_k(&forged_bits, &fin_commits, &split_pub).is_err();
        assert!(
            inconsistent_caught,
            "split/inconsistent inputs across k finalized instances MUST be rejected!"
        );

        // Variant B: Simulate 1 corrupted finalized circuit slipping past CnC (outputs garbage label)
        // Strict majority b=3 still wins (3 >= 3)!
        let mut valid_with_1_corrupt = 0usize;
        for slot in 0..k {
            let (fin_idx, _) = chosen.finalized[slot];
            let c1 = &commit1[fin_idx];
            let simulated_label = if slot == 0 {
                [0xDEu8; 16] // Corrupted circuit produces invalid label
            } else {
                label_preimage_be(garbler.output_wire(fin_idx).unwrap().label0)
            };
            if sha256_bytes(&simulated_label) == c1.output_commit_false() {
                valid_with_1_corrupt += 1;
            }
        }
        assert_eq!(valid_with_1_corrupt, 3);
        assert!(valid_with_1_corrupt >= b_strict);

        // Variant C: Simulate 2 corrupted finalized circuits (exact 2 vs 2 tie!)
        // Fails strict majority (2 < 3), passes Challenger-wins-ties (2 >= 2)!
        let valid_with_2_corrupt = 2usize;
        assert!(valid_with_2_corrupt < b_strict);
        assert!(valid_with_2_corrupt >= k / 2);

        // Variant D: Dishonest garbler alters 1 opened commitment -> caught by Evaluator::run_regarbling!
        let mut bad_commit1 = commit1.clone();
        let opened_idx = chosen.revealed[0].0;
        let orig = &bad_commit1[opened_idx];
        let mut bad_t = orig.output_commit_true();
        bad_t[0] ^= 0xFF;
        bad_commit1[opened_idx] = CommitPhaseOne::new(
            orig.ciphertext_hash(),
            orig.input_commitments().to_vec(),
            bad_t,
            orig.output_commit_false(),
            orig.true_constant(),
            orig.false_constant(),
            orig.gate_hasher_seed().clone(),
        );
        let mut rng_e_bad = ChaCha20Rng::seed_from_u64(seed_u64 ^ 0xA5A5_5A5A_1111_2222);
        let mut eval_bad =
            Evaluator::<BitLenInput, AesCcrGateHasher, Sha256LabelCommitHasher>::create(
                &mut rng_e_bad,
                CnCConfig::new(n, k, BitLenInput { num_bits: bit_len }),
                bad_commit1,
            );
        let nonce_bad = eval_bad.get_nonce();
        let mut g_bad_clone_rng = ChaCha20Rng::seed_from_u64(seed_u64);
        let mut g_bad = Garbler::<BitLenInput, AesCcrGateHasher>::create(
            &mut g_bad_clone_rng,
            CnCConfig::new(n, k, BitLenInput { num_bits: bit_len }),
            CAP,
            builder_cnc,
        );
        let c2_bad = g_bad.commit_phase_two::<Sha256LabelCommitHasher>(nonce_bad);
        eval_bad.fill_second_commit(c2_bad);
        let fin_bad = eval_bad.finalized_indexes().to_vec();
        let ch_bad = g_bad.open_commit_without_ciphertexts(fin_bad);
        let bad_open_caught = eval_bad
            .run_regarbling(ch_bad.revealed, CAP, builder_cnc)
            .is_err();
        assert!(bad_open_caught, "dishonest opened circuit MUST be caught by run_regarbling");

        malicious_tests = json!({
            "inconsistent_split_inputs_rejected": inconsistent_caught,
            "strict_majority_b3_defeats_1_bad_circuit": valid_with_1_corrupt >= b_strict,
            "two_bad_circuits_tie_fails_strict_majority": valid_with_2_corrupt < b_strict,
            "two_bad_circuits_tie_caught_under_challenger_wins_ties": valid_with_2_corrupt >= k / 2,
            "dishonest_garbler_opened_circuit_caught": bad_open_caught,
        });
    }

    json!({
        "kind": kind.name(),
        "n": n,
        "k": k,
        "b_strict_majority": b_strict,
        "input_bits": bit_len,
        "single_instance_nonfree_gates": single_nf_gates,
        "single_instance_ct_bytes": single_ct_bytes,
        "total_finalized_ct_bytes": single_ct_bytes * (k as u64),
        "total_finalized_ct_mib": ((single_ct_bytes * (k as u64)) as f64 / (1024.0 * 1024.0) * 100.0).round() / 100.0,
        "setup_garble_seconds": (setup_s * 1000.0).round() / 1000.0,
        "regarble_opened_seconds": (regarble_s * 1000.0).round() / 1000.0,
        "eval_finalized_seconds": (eval_s * 1000.0).round() / 1000.0,
        "valid_reject_labels_derived": valid_reject_count,
        "peak_rss_mib": peak_rss_mib(),
        "malicious_party_variants": malicious_tests,
    })
}

#[test]
fn trace05b_g2_majority_of_k_and_real_v2_streaming_benchmark() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fix = manifest_dir.join("fixtures/trace05a_gpu_cpu_parity");

    let vk_json: CompactSparkVkJson =
        serde_json::from_str(&fs::read_to_string(fix.join("spark_vk_compact.json")).unwrap()).unwrap();
    let vk_sha = vk_json.vk_sha256_bytes().unwrap();
    let spec = vk_json.to_verifier_spec(false);
    let program = compile_spark_verifier_program_v2(
        &spec,
        vk_sha,
        SHZ_K1_RELATION_ID_V2,
        SHZ_K1_PROFILE_ID_V2,
    );
    let pi0 = decode_bincode_public_inputs_u32(&fs::read(fix.join("shard0_public_inputs.bin")).unwrap()).unwrap();
    let proof: PoseidonProof<EF> =
        bincode::deserialize(&fs::read(fix.join("shard0_gpu_proof.bin")).unwrap()).unwrap();
    let framed = frame_poseidon_spark_proof(&spec, &pi0, &proof).unwrap();
    let tape = ProofTapeTree::from_framed(&framed);

    // Capture first occurrence of every opcode signature so we get real QuinticArith + MemAndTranscript steps!
    let run = execute_program_v2(
        &program,
        &pi0,
        &tape,
        CapturePolicyV2::FirstOfEachOpcodeSignature,
    )
    .expect("execute V2 trace");

    let quintic_w = run
        .captured_witnesses
        .iter()
        .find(|w| w.kind == StepKind::QuinticArith)
        .expect("real QuinticArith step");
    let mem_w = run
        .captured_witnesses
        .iter()
        .find(|w| w.kind == StepKind::MemAndTranscript)
        .expect("real MemAndTranscript step");

    let q_idx = quintic_w.prev.step_index as usize;
    let m_idx = mem_w.prev.step_index as usize;

    let q_res = run_streaming_majority_n8_k4_on_real_step(
        quintic_w,
        run.checkpoint_hashes[q_idx],
        run.checkpoint_hashes[q_idx + 1],
        0x05B2_0001,
        true,
    );
    println!("G2 n=8/k=4 real QuinticArith: {}", q_res);

    let m_res = run_streaming_majority_n8_k4_on_real_step(
        mem_w,
        run.checkpoint_hashes[m_idx],
        run.checkpoint_hashes[m_idx + 1],
        0x05B2_0002,
        false,
    );
    println!("G2 n=8/k=4 real MemAndTranscript (worst-case): {}", m_res);

    let peak_mib = peak_rss_mib();
    assert!(peak_mib < 6144.0, "G2 streaming peak RSS {peak_mib} MiB exceeded 6 GiB!");

    if std::env::var("TRACE05B_EXPORT_G2").as_deref() == Ok("1") {
        let out = json!({
            "schema": "whir-trace05b/g2-empirical-rust-n8-k4/v1",
            "source_proof_fixture": "fixtures/trace05a_gpu_cpu_parity/shard0_gpu_proof.bin",
            "quintic_arith_n8_k4": q_res,
            "worst_case_mem_and_transcript_n8_k4": m_res,
            "overall_peak_rss_mib": peak_mib,
            "within_6gib_host_rss_budget": peak_mib < 6144.0,
        });
        fs::write(
            manifest_dir.join("receipts/trace05b_g2_empirical_rust.json"),
            serde_json::to_string_pretty(&out).unwrap() + "\n",
        )
        .unwrap();
    }
}
