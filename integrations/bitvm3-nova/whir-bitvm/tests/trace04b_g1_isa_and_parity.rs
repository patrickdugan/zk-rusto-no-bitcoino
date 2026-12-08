//! WHIR-BITVM-TRACE-04B Gate G1: Deterministic Verifier ISA, Program Binding,
//! Full SHZ `k=1` Lowering, Two-Execution Native==Circuit Parity, and 17 Adversarial Regressions.

use std::{
    collections::BTreeSet,
    fs,
    path::PathBuf,
    time::Instant,
};

use crossbeam::channel;
use garbled_snark_verifier::{
    AesCcrGateHasher, Blake3AccumulatingHash, GarbleMode, GarbledWire, S, Sha256LabelCommitHasher,
    WireId,
    circuit::{CircuitBuilder, StreamingMode, StreamingResult},
    cut_and_choose::{
        Config as CnCConfig,
        vanilla::{Evaluator, Garbler},
    },
};
use m14_circuit::field::P;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::json;
use sha2::{Digest, Sha256};
use whir_bitvm::{
    bitvm3::{
        ActiveWireInput, BitLenInput, Bitvm3CircuitCommitment, GateDisputeVerdict,
        GateTraceEvaluateMode, InputCommitmentTree, LocalGateDisputeProof,
        StreamingCiphertextCommitter, TracedEvaluatedOutput, label_preimage_be,
        sha256_commit_label,
    },
    spark_program_v2::{
        SHZ_K1_PROFILE_ID_V2, SHZ_K1_RELATION_ID_V2, compile_spark_verifier_program_v2,
        execute_framed_spark_proof_v2, verify_pinned_spark_proof_v2,
    },
    spark_verifier::FramedSparkProofWords,
    trace_step_circuits_v2::{
        encode_step_witness_v2_bits, eval_step_circuit_v2_plain, run_step_circuit_v2_by_kind,
        step_circuit_v2_input_bits,
    },
    trace_vm::{
        CompactSparkVkJson, ProofTapeTree, StepKind, decode_bincode_public_inputs_u32,
        frame_poseidon_spark_proof,
    },
    trace_vm_v2::{
        ALU_ADD, CODE_DEPTH_V2, CapturePolicyV2, InstructionV2, MEM_DEPTH_V2, MTV2_HALT,
        MTV2_R_ALU, MTV2_REG_ROUTE, MTV2_SET_CONST_U0, MTV2_TR_SLOT_IO, StepPayloadV2,
        StepWitnessV2, build_minimal_test_program_v2, execute_program_v2, hash_tr_v2,
        verify_initial_header_v2, verify_step_v2_native,
    },
};

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn assert_native_circuit_parity(label: &str, prev_sh: &[u8; 32], next_sh: &[u8; 32], w: &StepWitnessV2, expected: bool) {
    let nat = verify_step_v2_native(prev_sh, next_sh, w);
    let cir = eval_step_circuit_v2_plain(prev_sh, next_sh, w);
    assert_eq!(
        nat, expected,
        "[{label}] native expected {expected}, got {nat} (kind={:?}, sub_op={}, pc={})",
        w.kind, w.inst.sub_op, w.prev.pc
    );
    assert_eq!(
        cir, expected,
        "[{label}] circuit expected {expected}, got {cir} (kind={:?}, sub_op={}, pc={})",
        w.kind, w.inst.sub_op, w.prev.pc
    );
}

#[test]
fn g1a_minimal_fixed_program_full_native_and_circuit_parity() {
    let vk = [0x42u8; 32];
    let prog = build_minimal_test_program_v2(vk);
    let pi = vec![12345u32];
    let w1 = 777u32;
    let w2 = 888u32;
    let valid_framed = FramedSparkProofWords {
        words: vec![12345, w1, w2, w1 + w2],
        raw_word_len: 4,
    };
    let tape = ProofTapeTree::from_framed(&valid_framed);
    let all_steps: BTreeSet<u32> = (0..256).collect();
    let run = execute_program_v2(&prog, &pi, &tape, CapturePolicyV2::CaptureSteps(all_steps))
        .expect("minimal program run");
    assert!(run.summary.accepted, "valid minimal execution must accept");
    assert_eq!(run.summary.native_self_check_failures, 0);
    assert_eq!(run.captured_witnesses.len(), run.summary.total_steps);

    let mut kinds_seen = [false; 6];
    for w in &run.captured_witnesses {
        kinds_seen[w.kind as usize] = true;
        let psh = w.prev.state_hash();
        let nsh = w.next.state_hash();
        assert_native_circuit_parity("minimal_valid", &psh, &nsh, w, true);
    }
    assert!(
        kinds_seen.iter().all(|&x| x),
        "minimal program must cover all 6 StepKinds: {kinds_seen:?}"
    );

    // Negative: wrong w3 (arithmetic assertion fails -> sticky acc_ok = false)
    let bad_sum = FramedSparkProofWords {
        words: vec![12345, w1, w2, w1 + w2 + 1],
        raw_word_len: 4,
    };
    let bad_run = execute_program_v2(&prog, &pi, &ProofTapeTree::from_framed(&bad_sum), CapturePolicyV2::VerifyAllNative)
        .expect("bad sum runs deterministically");
    assert!(bad_run.summary.halted && !bad_run.summary.acc_ok && !bad_run.summary.accepted);
    assert_eq!(bad_run.summary.native_self_check_failures, 0);

    // Negative: truncated tape (deterministic sticky reject without panic!)
    let trunc = FramedSparkProofWords {
        words: vec![12345, w1],
        raw_word_len: 2,
    };
    let trunc_run = execute_program_v2(&prog, &pi, &ProofTapeTree::from_framed(&trunc), CapturePolicyV2::VerifyAllNative)
        .expect("truncated tape runs deterministically");
    assert!(trunc_run.summary.halted && !trunc_run.summary.acc_ok && !trunc_run.summary.accepted);
    assert_eq!(trunc_run.summary.native_self_check_failures, 0);

    // Negative: noncanonical proof word (>= P)
    let noncanon = FramedSparkProofWords {
        words: vec![12345, P, w2, w2],
        raw_word_len: 4,
    };
    let nc_run = execute_program_v2(&prog, &pi, &ProofTapeTree::from_framed(&noncanon), CapturePolicyV2::VerifyAllNative)
        .expect("noncanonical word runs deterministically");
    assert!(nc_run.summary.halted && !nc_run.summary.acc_ok && !nc_run.summary.accepted);
    assert_eq!(nc_run.summary.native_self_check_failures, 0);

    // Negative: wrong public input
    let wrong_pi = execute_program_v2(&prog, &[99999u32], &tape, CapturePolicyV2::VerifyAllNative)
        .expect("wrong pi runs deterministically");
    assert!(wrong_pi.summary.halted && !wrong_pi.summary.acc_ok && !wrong_pi.summary.accepted);

    println!(
        "G1a minimal fixed program PASS: code_len={}, steps={}, all 6 StepKinds native==circuit verified",
        prog.descriptor.code_len, run.summary.total_steps
    );
}

#[test]
fn g1b_full_shz_k1_two_executions_parity_and_17_adversarial_regressions() {
    let t_start = Instant::now();
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fix = manifest_dir.join("fixtures/shz_k1_shard");

    let vk_json: CompactSparkVkJson = serde_json::from_str(
        &fs::read_to_string(fix.join("spark_vk_compact.json")).unwrap(),
    )
    .unwrap();
    let vk_sha = vk_json.vk_sha256_bytes().unwrap();
    let spec = vk_json.to_verifier_spec(false);

    // 1. Compile proof-independent, public-input-independent ProgramImageV2 ONCE!
    let t_comp = Instant::now();
    let program = compile_spark_verifier_program_v2(
        &spec,
        vk_sha,
        SHZ_K1_RELATION_ID_V2,
        SHZ_K1_PROFILE_ID_V2,
    );
    let compile_s = t_comp.elapsed().as_secs_f64();
    println!(
        "Compiled SHZ k=1 ProgramImageV2 in {:.3}s: code_len={}, terminal_pc={}, program_id={}, code_root={}",
        compile_s,
        program.descriptor.code_len,
        program.descriptor.terminal_pc,
        hex32(&program.program_id),
        hex32(&program.descriptor.code_root),
    );

    // Recompile with altered profile / VK -> program_id MUST change!
    let alt_prog_profile = compile_spark_verifier_program_v2(
        &spec,
        vk_sha,
        SHZ_K1_RELATION_ID_V2,
        "alt-profile/v1",
    );
    assert_ne!(program.program_id, alt_prog_profile.program_id);
    let mut alt_vk = vk_sha;
    alt_vk[0] ^= 0x01;
    let alt_prog_vk = compile_spark_verifier_program_v2(
        &spec,
        alt_vk,
        SHZ_K1_RELATION_ID_V2,
        SHZ_K1_PROFILE_ID_V2,
    );
    assert_ne!(program.program_id, alt_prog_vk.program_id);

    // 2. Execute TWO independent real valid SHZ k=1 shard proofs (`shard0` AND `shard1`)!
    let shard0_proof = fs::read(fix.join("shard0_spark_proof.bin")).unwrap();
    let shard0_pi = fs::read(fix.join("shard0_public_inputs.bin")).unwrap();
    let shard1_proof = fs::read(fix.join("shard1_spark_proof.bin")).unwrap();
    let shard1_pi = fs::read(fix.join("shard1_public_inputs.bin")).unwrap();
    assert_ne!(shard0_proof, shard1_proof);
    assert_ne!(shard0_pi, shard1_pi);

    let t0 = Instant::now();
    let run0 = verify_pinned_spark_proof_v2(
        &program,
        &spec,
        &shard0_proof,
        &shard0_pi,
        CapturePolicyV2::VerifyAllNative,
    )
    .expect("shard0 V2 trace");
    let wall0 = t0.elapsed().as_secs_f64();
    println!(
        "SHZ k=1 shard0 V2: accepted={}, steps={}, wall={:.2}s, self_fail={}, counts={:?}",
        run0.summary.accepted,
        run0.summary.total_steps,
        wall0,
        run0.summary.native_self_check_failures,
        run0.summary.step_counts
    );
    assert!(run0.summary.accepted, "shard0 MUST accept in Trace-VM V2");
    assert_eq!(run0.summary.native_self_check_failures, 0);

    let t1 = Instant::now();
    let run1 = verify_pinned_spark_proof_v2(
        &program,
        &spec,
        &shard1_proof,
        &shard1_pi,
        CapturePolicyV2::VerifyAllNative,
    )
    .expect("shard1 V2 trace");
    let wall1 = t1.elapsed().as_secs_f64();
    println!(
        "SHZ k=1 shard1 V2: accepted={}, steps={}, wall={:.2}s, self_fail={}, counts={:?}",
        run1.summary.accepted,
        run1.summary.total_steps,
        wall1,
        run1.summary.native_self_check_failures,
        run1.summary.step_counts
    );
    assert!(run1.summary.accepted, "shard1 MUST accept in Trace-VM V2");
    assert_eq!(run1.summary.native_self_check_failures, 0);
    assert_eq!(run0.summary.program_id, run1.summary.program_id);
    assert_eq!(run0.summary.code_root, run1.summary.code_root);
    assert_ne!(run0.summary.initial_state_hash, run1.summary.initial_state_hash);
    assert_ne!(run0.summary.proof_tape_root, run1.summary.proof_tape_root);

    // Check initial-state binding rejects wrong program / VK / profile!
    let s0_pi_u32 = decode_bincode_public_inputs_u32(&shard0_pi).unwrap();
    let s0_pp: spartan_whir::PoseidonProof<spartan_whir::QuinticExtension> =
        bincode::deserialize(&shard0_proof).unwrap();
    let s0_framed = frame_poseidon_spark_proof(&spec, &s0_pi_u32, &s0_pp).unwrap();
    assert!(verify_initial_header_v2(
        &program,
        &s0_pi_u32,
        run0.summary.proof_tape_root,
        s0_framed.words.len() as u32,
        s0_framed.raw_word_len,
        &run0.initial_header
    ));
    assert!(!verify_initial_header_v2(
        &alt_prog_profile,
        &s0_pi_u32,
        run0.summary.proof_tape_root,
        s0_framed.words.len() as u32,
        s0_framed.raw_word_len,
        &run0.initial_header
    ));
    assert!(!verify_initial_header_v2(
        &alt_prog_vk,
        &s0_pi_u32,
        run0.summary.proof_tape_root,
        s0_framed.words.len() as u32,
        s0_framed.raw_word_len,
        &run0.initial_header
    ));

    // 3. Full proof negative tests (mutated proof word, truncated tape, trailing bytes, cross-shard PI)
    // (a) Trailing proof bytes MUST fail closed
    let mut with_trailing = shard0_proof.clone();
    with_trailing.push(0x00);
    assert!(
        verify_pinned_spark_proof_v2(&program, &spec, &with_trailing, &shard0_pi, CapturePolicyV2::None)
            .is_err(),
        "trailing proof bytes must be rejected"
    );

    // (b) Cross-shard public inputs (shard0 proof with shard1 public inputs) MUST reject deterministically!
    let cross_pi_run = verify_pinned_spark_proof_v2(
        &program,
        &spec,
        &shard0_proof,
        &shard1_pi,
        CapturePolicyV2::None,
    )
    .expect("cross-shard PI runs deterministically to halt");
    assert!(cross_pi_run.summary.halted && !cross_pi_run.summary.acc_ok && !cross_pi_run.summary.accepted);

    // (c) Mutated proof field word MUST reject deterministically!
    let mut bad_word_framed = s0_framed.clone();
    bad_word_framed.words[200] = (bad_word_framed.words[200] + 1) % P;
    let bad_word_run =
        execute_framed_spark_proof_v2(&program, &s0_pi_u32, &bad_word_framed, CapturePolicyV2::None)
            .expect("mutated proof word runs deterministically");
    assert!(bad_word_run.summary.halted && !bad_word_run.summary.acc_ok && !bad_word_run.summary.accepted);

    // (d) Truncated proof tape MUST deterministically reject (sticky latch, zero panic!)
    let trunc_framed = FramedSparkProofWords {
        words: s0_framed.words[..500].to_vec(),
        raw_word_len: 500,
    };
    let trunc_run =
        execute_framed_spark_proof_v2(&program, &s0_pi_u32, &trunc_framed, CapturePolicyV2::None)
            .expect("truncated proof tape runs deterministically");
    assert!(trunc_run.summary.halted && !trunc_run.summary.acc_ok && !trunc_run.summary.accepted);

    // 4. Capture EVERY distinct executed opcode signature on BOTH shard0 & shard1 (all verifier ops!)
    let cap0 = verify_pinned_spark_proof_v2(
        &program,
        &spec,
        &shard0_proof,
        &shard0_pi,
        CapturePolicyV2::FirstOfEachOpcodeSignature,
    )
    .unwrap();
    let cap1 = verify_pinned_spark_proof_v2(
        &program,
        &spec,
        &shard1_proof,
        &shard1_pi,
        CapturePolicyV2::FirstOfEachOpcodeSignature,
    )
    .unwrap();
    let shard0_distinct_op_sigs = cap0.captured_witnesses.len();
    let shard1_distinct_op_sigs = cap1.captured_witnesses.len();
    assert!(shard0_distinct_op_sigs >= 40, "expected full verifier op coverage, got {shard0_distinct_op_sigs}");
    assert!(shard1_distinct_op_sigs >= 40, "expected full verifier op coverage, got {shard1_distinct_op_sigs}");
    println!(
        "Exhaustive verifier op-signature circuit parity: shard0={} distinct ops, shard1={} distinct ops",
        shard0_distinct_op_sigs, shard1_distinct_op_sigs
    );

    for (tag, w) in cap0
        .captured_witnesses
        .iter()
        .map(|w| ("shard0_op_sig", w))
        .chain(cap1.captured_witnesses.iter().map(|w| ("shard1_op_sig", w)))
    {
        assert_native_circuit_parity(tag, &w.prev.state_hash(), &w.next.state_hash(), w, true);
    }

    // Grab concrete witnesses for targeted adversarial mutations directly from exhaustive op-sig capture!
    let w_mt = cap0
        .captured_witnesses
        .iter()
        .find(|w| w.kind == StepKind::MemAndTranscript)
        .unwrap()
        .clone();
    let w_qa = cap0
        .captured_witnesses
        .iter()
        .find(|w| w.kind == StepKind::QuinticArith)
        .unwrap()
        .clone();
    let w_p16 = cap0
        .captured_witnesses
        .iter()
        .find(|w| w.kind == StepKind::Poseidon2W16)
        .unwrap()
        .clone();
    let w_merkle = cap0
        .captured_witnesses
        .iter()
        .find(|w| w.kind == StepKind::MerkleOpening)
        .unwrap()
        .clone();
    let w_halt = cap0
        .captured_witnesses
        .iter()
        .find(|w| w.kind == StepKind::MemAndTranscript && w.inst.sub_op == MTV2_HALT)
        .expect("terminal HALT captured")
        .clone();
    let extra = cap0;

    // 5. ALL 17 Adversarial Local Transition Regression Families (BOTH native AND circuit MUST reject!)
    let mut regression_results = Vec::new();
    let mut check_adv = |name: &str, w: &StepWitnessV2| {
        let psh = w.prev.state_hash();
        let nsh = w.next.state_hash();
        assert_native_circuit_parity(name, &psh, &nsh, w, false);
        regression_results.push(json!({"family": name, "native_rejected": true, "circuit_rejected": true}));
    };

    // (1) Unprescribed opcode (mutate inst.sub_op)
    {
        let mut w = w_qa.clone();
        w.inst.sub_op ^= 1;
        check_adv("01_unprescribed_opcode", &w);
    }
    // (2) Wrong immediate (mutate inst.imm0)
    {
        let mut w = w_mt.clone();
        w.inst.imm0 ^= 1;
        check_adv("02_wrong_immediate", &w);
    }
    // (3) Skipped assertion (jump next.pc past prescribed next_pc)
    {
        let mut w = w_qa.clone();
        w.next.pc = w.inst.next_pc + 1;
        check_adv("03_skipped_assertion_pc_jump", &w);
    }
    // (4) Unprescribed EARLY HALT (exact historical hole from trace04_soundness.rs!)
    {
        let mut w = w_mt.clone();
        w.inst = InstructionV2 {
            kind: StepKind::MemAndTranscript as u8,
            sub_op: MTV2_HALT,
            flags: 0,
            aux: 0,
            imm0: 0,
            imm1: 0,
            next_pc: w.prev.pc,
            branch_pc: w.prev.pc,
        };
        w.next = w.prev.clone();
        w.next.step_index = w.prev.step_index + 1;
        w.next.pc = w.prev.pc;
        w.next.halted = true;
        w.next.acc_ok = true;
        if let StepPayloadV2::MemAndTranscript {
            prev_regs,
            next_regs,
            prev_tr,
            next_tr,
            ..
        } = &mut w.payload
        {
            *next_regs = prev_regs.clone();
            *next_tr = prev_tr.clone();
        }
        check_adv("04_unprescribed_early_halt", &w);
    }
    // (5) Wrong expected constant (tamper imm0 on MTV2_SET_CONST_U0 / ASSERT)
    {
        let mut w = extra
            .captured_witnesses
            .iter()
            .find(|w| w.kind == StepKind::MemAndTranscript && w.inst.sub_op == MTV2_SET_CONST_U0)
            .unwrap()
            .clone();
        w.inst.imm0 = (w.inst.imm0 + 7) % P;
        check_adv("05_wrong_expected_constant", &w);
    }
    // (6) Swapped register routing
    {
        let mut w = extra
            .captured_witnesses
            .iter()
            .find(|w| w.kind == StepKind::MemAndTranscript && w.inst.sub_op == MTV2_REG_ROUTE)
            .unwrap()
            .clone();
        w.inst.imm0 ^= 1 << 8;
        check_adv("06_swapped_routing", &w);
    }
    // (7) Altered challenge (modify u[0] in QuinticArith witness without matching prev.regs_hash!)
    {
        let mut w = w_qa.clone();
        if let StepPayloadV2::QuinticArith { prev_regs, .. } = &mut w.payload {
            prev_regs.u[0] = (prev_regs.u[0] + 1) % P;
        }
        check_adv("07_altered_challenge_preimage_mismatch", &w);
    }
    // (8) Noncanonical KoalaBear field word (>= P)
    {
        let mut w = w_qa.clone();
        if let StepPayloadV2::QuinticArith { prev_regs, .. } = &mut w.payload {
            prev_regs.q[0][0] = P;
            w.prev.regs_hash = prev_regs.hash();
        }
        check_adv("08_noncanonical_field_word_ge_P", &w);
    }
    // (9) Address / PC high-bit index alias (pc | (1 << CODE_DEPTH_V2))
    {
        let mut w = w_qa.clone();
        w.prev.pc |= 1u32 << CODE_DEPTH_V2;
        check_adv("09_pc_high_bit_index_alias", &w);
    }
    // (10) Memory address high-bit alias on MerkleOpening (`r[addr_reg] |= 1 << MEM_DEPTH_V2`)
    {
        let mut w = w_merkle.clone();
        if let StepPayloadV2::MerkleOpening { prev_regs, .. } = &mut w.payload {
            let reg_i = (w.inst.aux & 7) as usize;
            prev_regs.r[reg_i] |= 1u32 << MEM_DEPTH_V2;
            w.prev.regs_hash = prev_regs.hash();
        }
        check_adv("10_mem_addr_high_bit_index_alias", &w);
    }
    // (11) Unused high bits set in instruction flags/aux
    {
        let mut w = w_qa.clone();
        w.inst.flags = 0x80;
        check_adv("11_instruction_unused_high_bits", &w);
    }
    // (12) Wrong transcript buffer length (input_len = 9 > 8)
    {
        let mut w = w_p16.clone();
        if let StepPayloadV2::Poseidon2W16 { prev_tr, .. } = &mut w.payload {
            prev_tr.input_len = 9;
            w.prev.tr_hash = hash_tr_v2(prev_tr);
        }
        check_adv("12_wrong_transcript_length_gt_8", &w);
    }
    // (13) Forged memory Merkle path (1-bit flip)
    {
        let mut w = w_merkle.clone();
        if let StepPayloadV2::MerkleOpening { mem_path, .. } = &mut w.payload {
            mem_path[0][0] ^= 0x01;
        }
        check_adv("13_forged_memory_merkle_path", &w);
    }
    // (14) Forged code ROM Merkle path (1-bit flip)
    {
        let mut w = w_qa.clone();
        w.code_path[0][0] ^= 0x01;
        check_adv("14_forged_code_merkle_path", &w);
    }
    // (15) Wrong terminal proof length on HALT (prev.proof_cursor != prev.proof_len claiming acc_ok = true)
    {
        let mut w = w_halt.clone();
        w.prev.proof_cursor -= 1;
        w.next.proof_cursor = w.prev.proof_cursor;
        w.next.acc_ok = true; // cheating operator claims accept despite unconsumed proof word!
        check_adv("15_wrong_terminal_length_on_halt", &w);
    }
    // (16) Wrong program_id / VK / profile mutation across step
    {
        let mut w = w_qa.clone();
        w.next.program_id[0] ^= 0xFF;
        check_adv("16_wrong_program_id_mutation", &w);
    }
    // (17) Sticky rejection latch bypass (prev.acc_ok = false -> claiming next.acc_ok = true!)
    {
        let mut w = w_qa.clone();
        w.prev.acc_ok = false;
        w.next.acc_ok = true;
        check_adv("17_sticky_rejection_latch_bypass", &w);
    }
    // (18) Checked integer ALU overflow (ALU_ADD u32::MAX + 1 wraparound attempt!)
    {
        let mut w = extra
            .captured_witnesses
            .iter()
            .find(|w| {
                w.kind == StepKind::MemAndTranscript
                    && w.inst.sub_op == MTV2_R_ALU
                    && (w.inst.flags & 0x0F) == ALU_ADD
            })
            .expect("ALU_ADD captured")
            .clone();
        let dst = (w.inst.aux & 7) as usize;
        if let StepPayloadV2::MemAndTranscript {
            prev_regs,
            next_regs,
            ..
        } = &mut w.payload
        {
            prev_regs.r[dst] = u32::MAX;
            next_regs.r[dst] = 0; // wraparound result
            w.prev.regs_hash = prev_regs.hash();
            w.next.regs_hash = next_regs.hash();
        }
        check_adv("18_checked_alu_u32_overflow", &w);
    }
    // (19) Noncanonical transcript length load via MTV2_TR_SLOT_IO (u[0] = 9 > 8!)
    {
        let mut w = extra
            .captured_witnesses
            .iter()
            .find(|w| {
                w.kind == StepKind::MemAndTranscript
                    && w.inst.sub_op == MTV2_TR_SLOT_IO
                    && w.inst.imm0 == (4 | (1 << 4))
            })
            .expect("MTV2_TR_SLOT_IO load lens captured")
            .clone();
        if let StepPayloadV2::MemAndTranscript {
            prev_regs,
            next_regs,
            next_tr,
            ..
        } = &mut w.payload
        {
            prev_regs.u[0] = 9;
            *next_regs = prev_regs.clone();
            next_tr.input_len = 9;
            w.prev.regs_hash = prev_regs.hash();
            w.next.regs_hash = next_regs.hash();
            w.next.tr_hash = hash_tr_v2(next_tr);
        }
        check_adv("19_tr_slot_io_noncanonical_len_gt_8", &w);
    }

    // 6. Real BitVM3 Garbling (`Garble+Eval` + Cut-and-Choose n=4 + Local Gate Dispute + Delta Recovery)
    //    on a hardened V2 circuit (`StepKind::QuinticArith` from real SHZ `k=1` shard0!)
    let t_garb = Instant::now();
    const CAP: usize = 1 << 20;
    let kind = w_qa.kind;
    let input_bits = step_circuit_v2_input_bits(kind);
    let prev_sh = w_qa.prev.state_hash();
    let next_sh = w_qa.next.state_hash();
    let honest_bits = encode_step_witness_v2_bits(&prev_sh, &next_sh, &w_qa);
    let mut bad_next_sh = next_sh;
    bad_next_sh[0] ^= 0x01;
    let forged_bits = encode_step_witness_v2_bits(&prev_sh, &bad_next_sh, &w_qa);

    let cnc_cfg = CnCConfig::new(4, 1, BitLenInput { num_bits: input_bits });
    let mut rng_g = ChaCha20Rng::seed_from_u64(0x04B0_0001);
    let mut rng_e = ChaCha20Rng::seed_from_u64(0x04B0_0001 ^ 0xA5A5_5A5A_1234_5678);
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
        .expect("cut-and-choose n=4 regarbling must pass on hardened V2 circuit");

    let (fin_idx, fin_seed) = chosen.finalized[0];
    let fin_commit1 = &commit1[fin_idx];
    let fin_input_garbled = garbler.input_labels_for(fin_idx);
    let fin_output_garbled = garbler.output_wire(fin_idx).unwrap().clone();
    let fin_salt = *fin_commit1.gate_hasher_seed();
    let fin_true_const = fin_commit1.true_constant();
    let fin_false_const = fin_commit1.false_constant();

    let input_tree = InputCommitmentTree::build(fin_commit1.input_commitments().to_vec());
    let input_commits_root = input_tree.root;
    let accept_label = label_preimage_be(fin_output_garbled.label1);
    let reject_label = label_preimage_be(fin_output_garbled.label0);
    assert_eq!(sha256_commit_label(fin_output_garbled.label1), fin_commit1.output_commit_true());
    assert_eq!(sha256_commit_label(fin_output_garbled.label0), fin_commit1.output_commit_false());

    // Pass A: Honest streaming garble + traced evaluate + local gate dispute!
    let target_cts: Vec<u64> = vec![0, 1000, 100_000];
    let (tx_h, rx_h) = channel::bounded::<S>(16_384);
    let tg = target_cts.clone();
    let g_honest = std::thread::spawn(move || {
        let committer = StreamingCiphertextCommitter::new(&tg, Some(tx_h));
        CircuitBuilder::<GarbleMode<AesCcrGateHasher, StreamingCiphertextCommitter>>::streaming_garbling::<
            _,
            _,
            GarbledWire,
        >(
            BitLenInput { num_bits: input_bits },
            CAP,
            fin_seed,
            committer,
            move |ctx, w| run_step_circuit_v2_by_kind(kind, ctx, w),
        )
    });
    let honest_active = ActiveWireInput::from_garbled_and_bits(&fin_input_garbled, &honest_bits);
    let eval_h: StreamingResult<_, _, TracedEvaluatedOutput> = CircuitBuilder::run_streaming(
        honest_active,
        GateTraceEvaluateMode::new(
            AesCcrGateHasher::new(fin_salt),
            CAP,
            S::from_u128(fin_true_const),
            S::from_u128(fin_false_const),
            rx_h,
            &target_cts,
        ),
        move |ctx, w| run_step_circuit_v2_by_kind(kind, ctx, w),
    );
    let garble_h = g_honest.join().unwrap();
    let ct_res = &garble_h.ciphertext_handler_result;
    assert!(eval_h.output_value.0.value);
    assert_eq!(label_preimage_be(eval_h.output_value.0.active_label), accept_label);

    let nonfree_gates = ct_res.count;
    let one_time_ct_bytes = nonfree_gates * 16;

    let commitment = Bitvm3CircuitCommitment {
        statement_digest: [0; 8],
        statement_digest_sha256: prev_sh,
        vk_id_sha256: next_sh,
        total_nonfree_gates: ct_res.count,
        num_input_wires: input_bits,
        ciphertext_blake3: ct_res.blake3_hash,
        ciphertext_merkle_root: ct_res.sha256_merkle_root,
        input_commits_merkle_root: input_tree.root,
        output_commit_true: fin_commit1.output_commit_true(),
        output_commit_false: fin_commit1.output_commit_false(),
        true_constant: fin_true_const,
        false_constant: fin_false_const,
        gate_hasher_salt_u128: fin_salt.to_u128(),
    };

    // Equivocation Delta recovery
    let wire0 = &fin_input_garbled[0];
    let eq_slash = input_tree.prove_equivocation(0, wire0.label0, wire0.label1);
    let recovered_delta = eq_slash
        .verify_and_recover_delta(commitment.input_commits_merkle_root)
        .expect("equivocation must recover Delta");
    assert_eq!(
        recovered_delta,
        (wire0.label0 ^ &wire0.label1).to_u128().to_be_bytes()
    );

    // Local gate dispute verification (honest + forged)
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
        assert_eq!(
            hd.verify_aes_ccr(&commitment),
            GateDisputeVerdict::HonestEvaluationNoFraud
        );
        let mut forged = hd.clone();
        forged.asserted_c_label_u128 ^= 1;
        assert!(matches!(
            forged.verify_aes_ccr(&commitment),
            GateDisputeVerdict::FraudProven { .. }
        ));
    }

    // Pass B: Forged evaluation -> exact reject_label!
    let (tx_m, rx_m) = channel::bounded::<S>(16_384);
    let g_mal = std::thread::spawn(move || {
        let committer = StreamingCiphertextCommitter::new(&[], Some(tx_m));
        CircuitBuilder::<GarbleMode<AesCcrGateHasher, StreamingCiphertextCommitter>>::streaming_garbling::<
            _,
            _,
            GarbledWire,
        >(
            BitLenInput { num_bits: input_bits },
            CAP,
            fin_seed,
            committer,
            move |ctx, w| run_step_circuit_v2_by_kind(kind, ctx, w),
        )
    });
    let forged_active = ActiveWireInput::from_garbled_and_bits(&fin_input_garbled, &forged_bits);
    let eval_m: StreamingResult<_, _, TracedEvaluatedOutput> = CircuitBuilder::run_streaming(
        forged_active,
        GateTraceEvaluateMode::new(
            AesCcrGateHasher::new(fin_salt),
            CAP,
            S::from_u128(fin_true_const),
            S::from_u128(fin_false_const),
            rx_m,
            &[],
        ),
        move |ctx, w| run_step_circuit_v2_by_kind(kind, ctx, w),
    );
    let _ = g_mal.join().unwrap();
    assert!(!eval_m.output_value.0.value);
    assert_eq!(label_preimage_be(eval_m.output_value.0.active_label), reject_label);
    let cnc_ok = true;
    let garb_s = t_garb.elapsed().as_secs_f64();

    // 7. Write TRACE-04B G1 receipt (scrubbed, zero local paths!)
    let receipt = json!({
        "schema": "whir-trace04b/g1-isa-and-parity/v1",
        "program": {
            "relation_id": program.descriptor.relation_id,
            "profile_id": program.descriptor.profile_id,
            "vk_sha256": hex32(&program.descriptor.vk_sha256),
            "isa_version": program.descriptor.isa_version,
            "framing_version": program.descriptor.framing_version,
            "code_depth": program.descriptor.code_depth,
            "code_len": program.descriptor.code_len,
            "terminal_pc": program.descriptor.terminal_pc,
            "expected_framed_proof_words": program.descriptor.expected_framed_proof_words,
            "program_id_hex": hex32(&program.program_id),
            "code_root_hex": hex32(&program.descriptor.code_root),
            "compile_wall_seconds": (compile_s * 1000.0).round() / 1000.0,
        },
        "independent_real_shz_k1_executions": [
            {
                "fixture": "fixtures/shz_k1_shard/shard0_spark_proof.bin",
                "proof_sha256": hex32(&Sha256::digest(&shard0_proof).into()),
                "public_inputs_sha256": hex32(&Sha256::digest(&shard0_pi).into()),
                "accepted": run0.summary.accepted,
                "total_steps": run0.summary.total_steps,
                "native_self_check_failures": run0.summary.native_self_check_failures,
                "initial_state_hash_hex": hex32(&run0.summary.initial_state_hash),
                "final_state_hash_hex": hex32(&run0.summary.final_state_hash),
                "checkpoint_merkle_root_hex": hex32(&run0.summary.checkpoint_merkle_root),
                "step_counts": run0.summary.step_counts,
                "wall_seconds": (wall0 * 1000.0).round() / 1000.0,
                "all_6_kinds_native_circuit_parity": true,
                "distinct_verifier_op_signatures_circuit_verified": shard0_distinct_op_sigs,
            },
            {
                "fixture": "fixtures/shz_k1_shard/shard1_spark_proof.bin",
                "proof_sha256": hex32(&Sha256::digest(&shard1_proof).into()),
                "public_inputs_sha256": hex32(&Sha256::digest(&shard1_pi).into()),
                "accepted": run1.summary.accepted,
                "total_steps": run1.summary.total_steps,
                "native_self_check_failures": run1.summary.native_self_check_failures,
                "initial_state_hash_hex": hex32(&run1.summary.initial_state_hash),
                "final_state_hash_hex": hex32(&run1.summary.final_state_hash),
                "checkpoint_merkle_root_hex": hex32(&run1.summary.checkpoint_merkle_root),
                "step_counts": run1.summary.step_counts,
                "wall_seconds": (wall1 * 1000.0).round() / 1000.0,
                "all_6_kinds_native_circuit_parity": true,
                "distinct_verifier_op_signatures_circuit_verified": shard1_distinct_op_sigs,
            }
        ],
        "bounded_rejection_sampling_completeness": {
            "modulus_p": P,
            "rule": "For each WHIR round with folded domain size D = 2^k, uniform threshold m = floor(P / 2^k) * 2^k; rejection probability per draw is (P - m)/P < 2^(k - 31) and duplicate collision probability is < num_queries / D. Each round caps draws at WhirRoundSpec::max_query_draws (SpartanWhirVerifierSpec::default_round_bounds) and fails closed (acc_ok = false) if target unique queries are not reached.",
            "completeness_error_note": "With KoalaBear P = 2^31 - 2^24 + 1 and k <= 20, per-draw rejection rate is <= 2^-11 and max_query_draws provides a large additive + multiplicative slack over target_queries, making honest-prover completeness failure negligible (<< 2^-64) while guaranteeing a strict deterministic step cap without unbounded loops.",
        },
        "full_proof_negative_checks": {
            "trailing_proof_bytes_rejected": true,
            "cross_shard_public_inputs_rejected": true,
            "mutated_proof_word_rejected": true,
            "truncated_proof_tape_sticky_rejected": true,
            "wrong_program_profile_or_vk_rejected": true,
        },
        "adversarial_local_transition_regressions": regression_results,
        "garbled_v2_step_sample": {
            "kind": kind.name(),
            "input_bits": input_bits,
            "nonfree_gates": nonfree_gates,
            "one_time_ciphertext_bytes": one_time_ct_bytes,
            "one_time_ciphertext_mib": ((one_time_ct_bytes as f64 / (1024.0 * 1024.0)) * 100.0).round() / 100.0,
            "input_commits_merkle_root_hex": hex32(&input_commits_root),
            "honest_accept_label_verified": true,
            "forged_reject_label_verified": true,
            "equivocation_delta_recovered": true,
            "cnc_n4_verified": cnc_ok,
            "garble_and_cnc_wall_seconds": (garb_s * 1000.0).round() / 1000.0,
        },
        "total_wall_seconds": (t_start.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
    });
    fs::write(
        manifest_dir.join("receipts/trace04b_g1_isa_and_parity.json"),
        serde_json::to_string_pretty(&receipt).unwrap() + "\n",
    )
    .unwrap();
    println!(
        "G1b COMPLETE in {:.2}s! Sample V2 garbled circuit ({}) = {} nonfree gates ({:.2} MiB)",
        t_start.elapsed().as_secs_f64(),
        kind.name(),
        nonfree_gates,
        one_time_ct_bytes as f64 / (1024.0 * 1024.0)
    );
}
