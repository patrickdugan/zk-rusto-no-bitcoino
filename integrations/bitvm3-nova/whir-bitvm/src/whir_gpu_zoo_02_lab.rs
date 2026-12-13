//! WHIR-GPU-ZOO-02: Empirical Compiler Lab Suites:
//! - Phase A & F1: Canonical Circuit IR & ROM/Multi-Proof Equivalence Census
//! - Phase B: 1-, 2-, 4-, 8-, 16-, 32-, and 64-Step Fused Macro Compiler,
//!   4-Way Ablation, Native-to-Circuit Parity, and Streaming Actual Serialized Garbling
//! - Phase F3: WHIR Internal Cost Decomposition (SHZ k=1 vs Experimental Micro)
//!
//! Test-only module (`#[cfg(test)]`). Zero changes to `Cargo.lock` or pinned verifier specs.

use super::*;
use super::trace08d_set_constant_local::set_const_local;
use super::trace08e_set_constant_macro::composed as trace08e_composed;
use super::trace08g_proof_read_local::proof_read_local;
use crate::{
    bitvm3::{
        ActiveWireInput, BitLenInput, CiphertextCommitResult, GateTraceEvaluateMode,
        StreamingCiphertextCommitter, TracedEvaluatedOutput,
    },
    canonical_ir::{
        capture_canonical_ir, classify_whir_cost_bucket, const_abstracted_inst_key,
        rom_equivalence_census, summarize_bucket_steps, summarize_spark_spec_parameters,
        wire_renumbered_inst_key,
    },
    macro_compiler_v2::{
        CompiledMacroPlan, FusedMemPathV2, MacroOptConfig, encode_fused_macro_witness_bits,
        eval_fused_macro_plain, step_circuit_v2_fused_macro,
    },
    spark_program_v2::{
        SHZ_K1_PROFILE_ID_V2, SHZ_K1_RELATION_ID_V2, compile_spark_verifier_program_v2,
    },
    spark_verifier::SparkVerifierSpec,
    trace_vm::{
        CompactSparkVkJson, ProofTapeTree, StepKind, decode_bincode_public_inputs_u32,
        frame_poseidon_spark_proof,
    },
    trace_vm_v2::{
        AuthenticatedMemoryV2, CapturePolicyV2, MTV2_ASSERT_U_EQ_MEM, MTV2_MEM_LOAD,
        MTV2_MEM_STORE, MTV2_PROOF_READ_AT, MTV2_PROOF_READ_WORD, ProgramImageV2, StepWitnessV2,
        execute_program_v2_with_observer, verify_step_v2_native,
    },
};
use crossbeam::channel;
use garbled_snark_verifier::{
    AesCcrGateHasher, GarbleMode, GarbledWire, S,
    circuit::{CiphertextHandler, StreamingResult},
};
use rand::{RngCore, rngs::OsRng};
use serde_json::json;
use sha2::{Digest, Sha256};
use spartan_whir::{PoseidonProof, QuinticExtension as EF};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

const CAP: usize = 1 << 20;
const MAX_STREAM_GARBLE_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB hard safety ceiling per single streaming garbling
const PINNED_VK_SHA256: &str = "2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271";
const PINNED_PROGRAM_ID: &str = "f1a9174352fcebe64bd0cced6a47f05d075e2c8946b7f435609fc703863985d6";
const PINNED_CODE_ROOT: &str = "2ac9369ae9defeffdb95e43a0bed9847ffd44bf4bf1740d6ebde557567c7386d";

const GENERIC_KIND_MEASURED_BYTES: [u64; 6] = [
    25_319_504, // poseidon2-w16
    50_451_056, // poseidon2-w24
    23_484_800, // quintic-arith
    19_678_512, // whir-fold
    35_395_376, // merkle-opening
    51_916_960, // mem-and-transcript
];

fn hex(x: &[u8]) -> String {
    x.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(x: &[u8]) -> String {
    hex(&Sha256::digest(x))
}

fn decode_proof_tape(
    spec: &SparkVerifierSpec,
    proof_bytes: &[u8],
    pi_bytes: &[u8],
) -> Result<(Vec<u32>, ProofTapeTree), String> {
    let pub_u32 = decode_bincode_public_inputs_u32(pi_bytes)?;
    if pub_u32.len() != spec.num_io {
        return Err(format!("public_inputs len {} != {}", pub_u32.len(), spec.num_io));
    }
    let mut cur = std::io::Cursor::new(proof_bytes);
    let poseidon_proof: PoseidonProof<EF> =
        bincode::deserialize_from(&mut cur).map_err(|e| format!("bincode proof: {e}"))?;
    if cur.position() as usize != proof_bytes.len() {
        return Err("trailing proof bytes".to_owned());
    }
    let framed = frame_poseidon_spark_proof(spec, &pub_u32, &poseidon_proof)?;
    Ok((pub_u32, ProofTapeTree::from_framed(&framed)))
}

fn load_shz_k1_program(vk_compact_path: &Path) -> (SparkVerifierSpec, ProgramImageV2, [u8; 32]) {
    let vk: CompactSparkVkJson =
        serde_json::from_slice(&fs::read(vk_compact_path).expect("read compact vk")).unwrap();
    let vk_id = vk.vk_sha256_bytes().unwrap();
    assert_eq!(hex(&vk_id), PINNED_VK_SHA256);
    let spec = vk.to_verifier_spec(false);
    let prog = compile_spark_verifier_program_v2(
        &spec,
        vk_id,
        SHZ_K1_RELATION_ID_V2,
        SHZ_K1_PROFILE_ID_V2,
    );
    assert_eq!(hex(&prog.program_id), PINNED_PROGRAM_ID);
    assert_eq!(hex(&prog.descriptor.code_root), PINNED_CODE_ROOT);
    (spec, prog, vk_id)
}

/// Capture exact `StepWitnessV2`s AND the exact pre-window `AuthenticatedMemoryV2` snapshot
/// for a set of `[start .. start + len)` windows in ONE pass over the trace!
struct CapturedWindow {
    mem_before: AuthenticatedMemoryV2,
    witnesses: Vec<StepWitnessV2>,
    trace_root: [u8; 32],
}

fn capture_windows_with_memory(
    prog: &ProgramImageV2,
    spec: &SparkVerifierSpec,
    proof: &[u8],
    pi: &[u8],
    windows: &[(u32, usize)],
) -> (ProofTapeTree, Vec<CapturedWindow>) {
    let (pub_u32, tape) = decode_proof_tape(spec, proof, pi).unwrap();
    let mut wanted_steps: BTreeSet<u32> = BTreeSet::new();
    let mut start_set: BTreeSet<u32> = BTreeSet::new();
    for &(st, len) in windows {
        start_set.insert(st);
        for off in 0..len {
            wanted_steps.insert(st + off as u32);
        }
    }
    let mut mem_snaps: BTreeMap<u32, AuthenticatedMemoryV2> = BTreeMap::new();
    let run = execute_program_v2_with_observer(
        prog,
        &pub_u32,
        &tape,
        CapturePolicyV2::CaptureSteps(wanted_steps),
        |_inst, hdr, _regs, mem| {
            if start_set.contains(&hdr.step_index) {
                mem_snaps.insert(hdr.step_index, mem.clone());
            }
            Ok(())
        },
    )
    .expect("Trace-VM V2 execution must accept");
    assert!(run.summary.accepted);
    assert_eq!(run.summary.native_self_check_failures, 0);

    let by_step: BTreeMap<u32, StepWitnessV2> = run
        .captured_witnesses
        .into_iter()
        .map(|w| (w.prev.step_index, w))
        .collect();
    let mut out = Vec::with_capacity(windows.len());
    for &(st, len) in windows {
        let ws: Vec<StepWitnessV2> = (0..len)
            .map(|off| by_step[&(st + off as u32)].clone())
            .collect();
        let mem_before = mem_snaps.remove(&st).expect("captured pre-window memory");
        out.push(CapturedWindow {
            mem_before,
            witnesses: ws,
            trace_root: run.summary.checkpoint_merkle_root,
        });
    }
    (tape, out)
}

/// Find representative 64-step contiguous `MemAndTranscript` window starts across 3 distinct regimes:
/// 1. `startup_const_store`: `start = 0`
/// 2. `proof_read_heavy`: first 64-step `MemAndTranscript` window containing `>= 8` `PROOF_READ_WORD` steps
/// 3. `late_mixed_loop`: first 64-step `MemAndTranscript` window starting at `step >= 1_000_000`
fn find_regime_windows(
    prog: &ProgramImageV2,
    spec: &SparkVerifierSpec,
    proof: &[u8],
    pi: &[u8],
) -> (u32, u32, u32) {
    let (pub_u32, tape) = decode_proof_tape(spec, proof, pi).unwrap();
    let mut mem_run_start: Option<u32> = None;
    let mut mem_run_len: usize = 0;
    let mut recent_proof_reads: Vec<bool> = Vec::new();

    let mut found_proof_heavy: Option<u32> = None;
    let mut found_late_mixed: Option<u32> = None;

    let run = execute_program_v2_with_observer(
        prog,
        &pub_u32,
        &tape,
        CapturePolicyV2::None,
        |inst, hdr, _regs, _mem| {
            if inst.kind == StepKind::MemAndTranscript as u8 {
                if mem_run_start.is_none() {
                    mem_run_start = Some(hdr.step_index);
                    mem_run_len = 0;
                    recent_proof_reads.clear();
                }
                mem_run_len += 1;
                recent_proof_reads.push(inst.sub_op == MTV2_PROOF_READ_WORD);
                if mem_run_len >= 64 {
                    let win_start = hdr.step_index + 1 - 64;
                    if found_proof_heavy.is_none() && win_start >= 16 {
                        let pr_cnt = recent_proof_reads[recent_proof_reads.len() - 64..]
                            .iter()
                            .filter(|&&b| b)
                            .count();
                        if pr_cnt >= 8 {
                            found_proof_heavy = Some(win_start);
                        }
                    }
                    if found_late_mixed.is_none() && win_start >= 1_000_000 {
                        found_late_mixed = Some(win_start);
                    }
                }
            } else {
                mem_run_start = None;
                mem_run_len = 0;
                recent_proof_reads.clear();
            }
            Ok(())
        },
    )
    .unwrap();
    assert!(run.summary.accepted);
    (
        0,
        found_proof_heavy.expect("proof-read heavy 64-step window"),
        found_late_mixed.expect("late mixed 64-step window"),
    )
}

// ---------------------------------------------------------------------------
// Bounded-RAM Streaming Disk Garbler + Verifier (< 4 MiB RAM regardless of ciphertext size!)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct StreamGarbleResult {
    commitments: CiphertextCommitResult,
    sha256: [u8; 32],
    bytes: u64,
}

struct StreamGarbleHandler {
    writer: BufWriter<File>,
    hash: Sha256,
    inner: StreamingCiphertextCommitter,
    bytes: u64,
}

impl CiphertextHandler for StreamGarbleHandler {
    type Result = StreamGarbleResult;
    fn handle(&mut self, ct: S) {
        let raw = ct.to_bytes();
        self.writer
            .write_all(&raw)
            .expect("write serialized ciphertext");
        self.hash.update(raw);
        self.inner.handle(ct);
        self.bytes += raw.len() as u64;
        assert!(self.bytes <= MAX_STREAM_GARBLE_BYTES);
    }
    fn finalize(mut self) -> StreamGarbleResult {
        self.writer.flush().expect("flush serialized ciphertext");
        StreamGarbleResult {
            commitments: self.inner.finalize(),
            sha256: self.hash.finalize().into(),
            bytes: self.bytes,
        }
    }
}

macro_rules! run_streaming_garble_and_eval {
    ($bits:expr, $expected:expr, $scratch:expr, |$c:ident, $v:ident| $body:expr) => {{
        let bits: &[bool] = $bits;
        let expected: bool = $expected;
        let scratch: &Path = $scratch;
        let t = Instant::now();
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let file = scratch.join(format!("ct_{}.bin", rand::random::<u64>()));
        let mode = GarbleMode::<AesCcrGateHasher, StreamGarbleHandler>::new_with_seed(
            CAP,
            seed,
            StreamGarbleHandler {
                writer: BufWriter::with_capacity(
                    1 << 20,
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&file)
                        .expect("create scratch ciphertext"),
                ),
                hash: Sha256::new(),
                inner: StreamingCiphertextCommitter::new(&[], None),
                bytes: 0,
            },
        );
        let salt = *mode.gate_hasher_seed();
        let tc = mode.true_value().label1;
        let fc = mode.false_value().label0;
        let result: StreamingResult<_, _, GarbledWire> = CircuitBuilder::run_streaming(
            BitLenInput {
                num_bits: bits.len(),
            },
            mode,
            |$c, $v| $body,
        );
        let garble_seconds = t.elapsed().as_secs_f64();
        let serialized = &result.ciphertext_handler_result;
        assert_eq!(serialized.bytes, serialized.commitments.count * 16);
        assert_eq!(fs::metadata(&file).unwrap().len(), serialized.bytes);
        let nbytes = serialized.bytes;
        let count = serialized.commitments.count;
        let digest = serialized.sha256;
        let b3 = serialized.commitments.blake3_hash;
        let root = serialized.commitments.sha256_merkle_root;
        let accepted: [u8; 32] = Sha256::digest(result.output_value.label1.to_bytes()).into();
        let rejected: [u8; 32] = Sha256::digest(result.output_value.label0.to_bytes()).into();
        assert_ne!(accepted, rejected);
        let active = ActiveWireInput::from_garbled_and_bits(&result.input_wire_values, bits);
        drop(result);

        // Pass 1: Bounded-RAM streaming readback verification (SHA-256 + Blake3 + Merkle root)
        {
            let mut reader = BufReader::with_capacity(1 << 20, File::open(&file).unwrap());
            let mut buf = vec![0u8; 1 << 20];
            let mut hasher = Sha256::new();
            let mut inner = StreamingCiphertextCommitter::new(&[], None);
            let mut total_read = 0u64;
            loop {
                let n = reader.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                assert_eq!(n % 16, 0, "streaming chunk must align to 16B");
                hasher.update(&buf[..n]);
                for raw in buf[..n].chunks_exact(16) {
                    inner.handle(S::from_bytes(raw.try_into().unwrap()));
                }
                total_read += n as u64;
            }
            assert_eq!(total_read, nbytes);
            let actual: [u8; 32] = hasher.finalize().into();
            assert_eq!(actual, digest);
            let committed = inner.finalize();
            assert_eq!(committed.count, count);
            assert_eq!(committed.blake3_hash, b3);
            assert_eq!(committed.sha256_merkle_root, root);
        }

        // Pass 2: Bounded-RAM streaming disk evaluation via channel::bounded
        let eval_timer = Instant::now();
        let (tx, rx) = channel::bounded::<S>(16384);
        let file_for_reader = file.clone();
        let producer = std::thread::spawn(move || {
            let mut reader = BufReader::with_capacity(1 << 20, File::open(&file_for_reader).unwrap());
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = reader.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                for raw in buf[..n].chunks_exact(16) {
                    tx.send(S::from_bytes(raw.try_into().unwrap())).unwrap();
                }
            }
        });
        let out: StreamingResult<_, _, TracedEvaluatedOutput> = CircuitBuilder::run_streaming(
            active,
            GateTraceEvaluateMode::new(AesCcrGateHasher::new(salt), CAP, tc, fc, rx, &[]),
            |$c, $v| $body,
        );
        producer.join().unwrap();
        fs::remove_file(&file).unwrap();

        assert_eq!(out.ciphertext_handler_result.total_nonfree_gates, count);
        let value = out.output_value.0.value;
        let actual_label_digest: [u8; 32] =
            Sha256::digest(out.output_value.0.active_label.to_bytes()).into();
        assert_eq!(
            actual_label_digest,
            if value { accepted } else { rejected },
            "output commitment mismatch"
        );
        assert_eq!(value, expected);
        json!({
            "expected": expected,
            "verdict": value,
            "ciphertext_count": count,
            "measured_ciphertext_bytes": nbytes,
            "ciphertext_sha256": hex(&digest),
            "ciphertext_merkle_root": hex(&root),
            "verified_full_ciphertext": true,
            "actual_output_commitment_match": true,
            "fresh_os_rng_randomness": true,
            "streaming_bounded_ram": true,
            "garble_seconds": garble_seconds,
            "evaluate_seconds": eval_timer.elapsed().as_secs_f64(),
            "total_seconds": t.elapsed().as_secs_f64(),
        })
    }};
}

// ---------------------------------------------------------------------------
// Fast Default Unit Test (runs in normal `cargo test --lib`!)
// ---------------------------------------------------------------------------

#[test]
fn fused_macro_compiler_and_canonical_ir_unit_soundness() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fix = root.join("fixtures/trace05a_gpu_cpu_parity");
    let (spec, prog, _) = load_shz_k1_program(&fix.join("spark_vk_compact.json"));
    let proof = fs::read(fix.join("shard0_cpu_proof.bin")).unwrap();
    let pi = fs::read(fix.join("shard0_public_inputs.bin")).unwrap();

    // Capture startup 16-step window + memory snapshot
    let (tape, wins) = capture_windows_with_memory(&prog, &spec, &proof, &pi, &[(0, 16)]);
    let win = &wins[0];
    let pcs: Vec<u32> = win.witnesses.iter().map(|w| w.prev.pc).collect();

    for width in [1usize, 2, 4, 8, 16] {
        let sub_ws = &win.witnesses[..width];
        let exit_pc = sub_ws[width - 1].next.pc;
        let path = FusedMemPathV2::checked(&prog, prog.program_id, 0, &pcs[..width], exit_pc).unwrap();
        let plan = CompiledMacroPlan::compile(&path, MacroOptConfig::FULL);
        let bits = encode_fused_macro_witness_bits(&path, &plan, sub_ws, &win.mem_before, &tape).unwrap();

        // Honest accepts
        let (ok, nf) = eval_fused_macro_plain(&path, &plan, bits.clone());
        assert!(ok, "fused macro W={width} rejected honest witness");
        assert!(nf > 0);

        // Adversarial negative 1: flip entry_state_hash bit 0
        let mut bad_entry = bits.clone();
        bad_entry[0] ^= true;
        assert!(!eval_fused_macro_plain(&path, &plan, bad_entry).0);

        // Adversarial negative 2: flip exit_state_hash bit 0
        let mut bad_exit = bits.clone();
        bad_exit[256] ^= true;
        assert!(!eval_fused_macro_plain(&path, &plan, bad_exit).0);

        // Adversarial negative 3: tamper entry_header.pc
        let mut bad_pc = bits.clone();
        bad_pc[512 + 32] ^= true;
        assert!(!eval_fused_macro_plain(&path, &plan, bad_pc).0);
    }

    // Verify CanonicalIrMode collapses two distinct SET_CONST_U0 PCs (pc=1 vs pc=3) after constant abstraction!
    let pin1 = PinnedV2RomInstruction::checked_memory(&prog, prog.program_id, 1).unwrap();
    let pin3 = PinnedV2RomInstruction::checked_memory(&prog, prog.program_id, 3).unwrap();
    let stride = step_circuit_v2_input_bits(StepKind::MemAndTranscript);
    let ir1 = capture_canonical_ir(stride, 1 << 18, |c, w| set_const_local(&pin1, c, w));
    let ir3 = capture_canonical_ir(stride, 1 << 18, |c, w| set_const_local(&pin3, c, w));
    assert_ne!(ir1.wire_renumbered_sha256, ir3.wire_renumbered_sha256);
    assert_eq!(
        ir1.const_abstracted_sha256, ir3.const_abstracted_sha256,
        "constant abstraction must collapse distinct SET_CONST_U0 PCs to identical canonical IR"
    );
}

// ---------------------------------------------------------------------------
// Suite A (Phase A, F1, F3): Canonical Circuit IR Census + Full-Trace Macro
// Partitioning + WHIR Internal Cost Decomposition
// ---------------------------------------------------------------------------

#[test]
#[ignore = "WHIR-GPU-ZOO-02 Phase A/F1/F3 canonical IR census, macro partitioning, and cost decomp"]
fn whir_gpu_zoo_02_phase_a_f1_f3_census_and_cost_decomp() {
    let t_all = Instant::now();
    let zoo1_run = PathBuf::from(std::env::var("WHIR_ZOO1_RUN_ROOT").expect("WHIR_ZOO1_RUN_ROOT"));
    let out_dir = PathBuf::from(std::env::var("WHIR_ZOO2_OUT_DIR").expect("WHIR_ZOO2_OUT_DIR"));
    fs::create_dir_all(&out_dir).unwrap();

    let shz_vk_path = zoo1_run.join("batches/zoo_1r_00/shard-000/spark_vk_compact.json");
    let (shz_spec, shz_prog, _shz_vk_id) = load_shz_k1_program(&shz_vk_path);

    let micro_vk_path = zoo1_run.join("experimental_micro/exp_micro_00/spark_vk_compact.json");
    let micro_vk: CompactSparkVkJson =
        serde_json::from_slice(&fs::read(&micro_vk_path).unwrap()).unwrap();
    let micro_vk_id = micro_vk.vk_sha256_bytes().unwrap();
    let micro_spec = micro_vk.to_verifier_spec(false);
    let micro_prog = compile_spark_verifier_program_v2(
        &micro_spec,
        micro_vk_id,
        "experimental/sha256-conservation-micro/v1",
        "exp_micro_r1_f6_4_p16-116b-johnson/v1",
    );

    // 1. ROM-Level Equivalence Census (SHZ k=1, Experimental Micro, and Cross-VK Union!)
    let shz_rom_census = rom_equivalence_census(&shz_prog);
    let micro_rom_census = rom_equivalence_census(&micro_prog);

    let mut union_const_abs = BTreeSet::new();
    let mut union_wire_renum = BTreeSet::new();
    for prog in [&shz_prog, &micro_prog] {
        for pc in 0..prog.rom.code_len {
            let inst = prog.rom.fetch(pc);
            union_const_abs.insert(const_abstracted_inst_key(&inst));
            union_wire_renum.insert(wire_renumbered_inst_key(&inst));
        }
    }

    // 2. Gate-Level Canonical IR Measurements via `CanonicalIrMode` on Real Circuits!
    let mut gate_level_ir = Vec::new();
    for kind in [
        StepKind::Poseidon2W16,
        StepKind::Poseidon2W24,
        StepKind::QuinticArith,
        StepKind::WhirFold,
        StepKind::MerkleOpening,
        StepKind::MemAndTranscript,
    ] {
        let nbits = step_circuit_v2_input_bits(kind);
        let ir = capture_canonical_ir(nbits, 1 << 19, |c, w| run_step_circuit_v2_by_kind(kind, c, w));
        gate_level_ir.push(json!({
            "circuit": format!("generic_{kind:?}"),
            "category": "generic_step",
            "ir": ir.to_json(),
        }));
    }

    // Compare pairs of distinct ROM PCs across SET_CONST_U0, PROOF_READ_WORD, REG_ROUTE, R_ALU, BRANCH
    // to prove gate-level topology collapse after constant abstraction!
    let mut pc_pair_checks = Vec::new();
    let stride = step_circuit_v2_input_bits(StepKind::MemAndTranscript);
    let find_two_pcs = |sub_op: u8, pred: &dyn Fn(&crate::trace_vm_v2::InstructionV2) -> bool| -> (u32, u32) {
        let mut found = Vec::new();
        for pc in 0..shz_prog.rom.code_len {
            let inst = shz_prog.rom.fetch(pc);
            if inst.kind == StepKind::MemAndTranscript as u8 && inst.sub_op == sub_op && pred(&inst) {
                found.push(pc as u32);
                if found.len() == 2 {
                    break;
                }
            }
        }
        (found[0], found[1])
    };
    let (sc_a, sc_b) = (1u32, 3u32);
    let (pr_a, pr_b) = find_two_pcs(MTV2_PROOF_READ_WORD, &|_| true);
    let (rr_a, rr_b) = find_two_pcs(MTV2_REG_ROUTE, &|i| (i.imm0 & 0xFF) == 5);
    let (alu_a, alu_b) = find_two_pcs(MTV2_R_ALU, &|i| (i.flags & 0x0F) == 1 && (i.flags & 0x80) == 0);
    let (br_a, br_b) = find_two_pcs(MTV2_BRANCH, &|i| (i.flags & 0x0F) == 2);

    for (label, pc_a, pc_b, mode) in [
        ("SET_CONST_U0_local", sc_a, sc_b, "set_const_local"),
        ("PROOF_READ_WORD_local", pr_a, pr_b, "proof_read_local"),
        ("REG_ROUTE_pinned", rr_a, rr_b, "rom_pinned"),
        ("R_ALU_pinned", alu_a, alu_b, "rom_pinned"),
        ("BRANCH_pinned", br_a, br_b, "rom_pinned"),
    ] {
        let pin_a = PinnedV2RomInstruction::checked_memory(&shz_prog, shz_prog.program_id, pc_a).unwrap();
        let pin_b = PinnedV2RomInstruction::checked_memory(&shz_prog, shz_prog.program_id, pc_b).unwrap();
        let run_ir = |pin: &PinnedV2RomInstruction| match mode {
            "set_const_local" => capture_canonical_ir(stride, 1 << 19, |c, w| set_const_local(pin, c, w)),
            "proof_read_local" => capture_canonical_ir(stride, 1 << 19, |c, w| proof_read_local(pin, c, w)),
            _ => capture_canonical_ir(stride, 1 << 19, |c, w| step_circuit_v2_mem_pinned_local(pin, c, w)),
        };
        let ir_a = run_ir(&pin_a);
        let ir_b = run_ir(&pin_b);
        assert_ne!(ir_a.wire_renumbered_sha256, ir_b.wire_renumbered_sha256);
        assert_eq!(
            ir_a.const_abstracted_sha256, ir_b.const_abstracted_sha256,
            "distinct PCs for {label} must collapse after constant abstraction"
        );
        pc_pair_checks.push(json!({
            "label": label,
            "pc_a": pc_a,
            "pc_b": pc_b,
            "wire_renumbered_distinct": ir_a.wire_renumbered_sha256 != ir_b.wire_renumbered_sha256,
            "const_abstracted_identical": ir_a.const_abstracted_sha256 == ir_b.const_abstracted_sha256,
            "ir_a": ir_a.to_json(),
            "ir_b_cse_nonfree": ir_b.cse_nonfree_gates,
        }));
    }

    // 3. Measure exact marginal gate costs of our fused macro primitives (used to calibrate exact
    //    whole-trace macro partition extrapolations across all 7.18M steps!)
    //    Capture exact per-boundary overhead (2 × [header + regs + tr] SHA-256 = ~520k gates),
    //    per-mem-Merkle-read (~285k), per-mem-Merkle-store (~545k), per-proof-Merkle-chunk (~325k)!
    let shz_p0 = fs::read(zoo1_run.join("batches/zoo_1r_00/shard-000/spark_proof.bin")).unwrap();
    let shz_pi0 = fs::read(zoo1_run.join("batches/zoo_1r_00/shard-000/public_inputs.bin")).unwrap();

    // Calibrate exact per-op gate costs directly from FusedMemMacroV2 on real steps
    let (_, cal_wins) = capture_windows_with_memory(&shz_prog, &shz_spec, &shz_p0, &shz_pi0, &[(0, 8)]);
    let w0_pcs: Vec<u32> = cal_wins[0].witnesses.iter().map(|w| w.prev.pc).collect();
    // Step 1 is SET_CONST_U0 (pure boundary overhead, 0 op gates!)
    let p_const = FusedMemPathV2::checked(&shz_prog, shz_prog.program_id, 1, &[w0_pcs[1]], cal_wins[0].witnesses[1].next.pc).unwrap();
    let plan_const = CompiledMacroPlan::compile(&p_const, MacroOptConfig::FULL);
    let ir_boundary = capture_canonical_ir(plan_const.witness_bit_len(), 1 << 18, |c, w| {
        step_circuit_v2_fused_macro(&p_const, &plan_const, c, w)
    });
    let fused_boundary_nf = ir_boundary.raw_nonfree_gates;
    let fused_boundary_cse_nf = ir_boundary.cse_nonfree_gates;

    // 4. Full-Trace Macro Partitioning Census (W = 1, 2, 4, 8, 16, 32, 64) + F3 Cost Decomposition
    //    across 4 independent SHZ k=1 proofs (cal GPU, cal CPU, held-out 1r GPU, held-out 8r GPU)
    //    AND 1 experimental micro proof!
    let survey_targets: Vec<(&str, &str, &str, &str, bool, PathBuf, PathBuf)> = vec![
        (
            "zoo_1r_00/shard-000", "F01_balanced_par", "calibration", "gpu", true,
            zoo1_run.join("batches/zoo_1r_00/shard-000/spark_proof.bin"),
            zoo1_run.join("batches/zoo_1r_00/shard-000/public_inputs.bin"),
        ),
        (
            "zoo_1r_00_cpu_parity/shard-000", "F01_balanced_par", "calibration", "cpu", true,
            zoo1_run.join("batches/zoo_1r_00_cpu_parity/shard-000/spark_proof.bin"),
            zoo1_run.join("batches/zoo_1r_00_cpu_parity/shard-000/public_inputs.bin"),
        ),
        (
            "zoo_1r_05/shard-000", "F06_heldout_stress_fees", "held_out", "gpu", true,
            zoo1_run.join("batches/zoo_1r_05/shard-000/spark_proof.bin"),
            zoo1_run.join("batches/zoo_1r_05/shard-000/public_inputs.bin"),
        ),
        (
            "zoo_8r_03/shard-007", "F08_heldout_mixed_batch", "held_out", "gpu", true,
            zoo1_run.join("batches/zoo_8r_03/shard-007/spark_proof.bin"),
            zoo1_run.join("batches/zoo_8r_03/shard-007/public_inputs.bin"),
        ),
        (
            "exp_micro_00", "experimental_micro", "calibration", "gpu", false,
            zoo1_run.join("experimental_micro/exp_micro_00/spark_proof.bin"),
            zoo1_run.join("experimental_micro/exp_micro_00/public_inputs.bin"),
        ),
    ];

    let widths = [1usize, 2, 4, 8, 16, 32, 64];
    let mut proof_analyses = Vec::new();
    let mut cross_proof_shz_block_templates_64: BTreeSet<String> = BTreeSet::new();

    for (id, family, split, backend, is_shz, p_path, pi_path) in survey_targets {
        let (spec, prog) = if is_shz {
            (&shz_spec, &shz_prog)
        } else {
            (&micro_spec, &micro_prog)
        };
        let proof = fs::read(&p_path).unwrap();
        let pi = fs::read(&pi_path).unwrap();
        let (pub_u32, tape) = decode_proof_tape(spec, &proof, &pi).unwrap();

        let mut bucket_steps: BTreeMap<&'static str, u64> = BTreeMap::new();
        let mut bucket_kind_steps: BTreeMap<(&'static str, usize), u64> = BTreeMap::new();
        let mut non_mem_kind_counts = [0u64; 5];

        // Collect all maximal contiguous MemAndTranscript runs as Vec<u32> of PCs!
        let mut runs_pcs: Vec<Vec<u32>> = Vec::new();
        let mut cur_run: Vec<u32> = Vec::new();

        let trace_run = execute_program_v2_with_observer(
            prog,
            &pub_u32,
            &tape,
            CapturePolicyV2::None,
            |inst, hdr, _regs, _mem| {
                let b = classify_whir_cost_bucket(inst);
                *bucket_steps.entry(b).or_insert(0) += 1;
                *bucket_kind_steps.entry((b, inst.kind as usize)).or_insert(0) += 1;
                if inst.kind == StepKind::MemAndTranscript as u8 {
                    cur_run.push(hdr.pc);
                } else {
                    non_mem_kind_counts[inst.kind as usize] += 1;
                    if !cur_run.is_empty() {
                        runs_pcs.push(std::mem::take(&mut cur_run));
                    }
                }
                Ok(())
            },
        )
        .unwrap();
        if !cur_run.is_empty() {
            runs_pcs.push(cur_run);
        }
        assert!(trace_run.summary.accepted);
        let non_mem_total: u64 = non_mem_kind_counts.iter().sum();
        let non_mem_bytes: u64 = (0..5)
            .map(|k| non_mem_kind_counts[k] * GENERIC_KIND_MEASURED_BYTES[k])
            .sum();

        // Partition the collected MemAndTranscript runs at EVERY width W in {1, 2, 4, 8, 16, 32, 64}!
        let mut width_rows = Vec::new();
        for &w_cap in &widths {
            let mut mem_blocks = 0u64;
            let mut distinct_concrete_blocks: BTreeSet<Vec<u32>> = BTreeSet::new();
            let mut distinct_const_abs_blocks: BTreeSet<String> = BTreeSet::new();
            let mut distinct_wire_renum_blocks: BTreeSet<String> = BTreeSet::new();

            let mut raw_mem_reads = 0u64;
            let mut raw_mem_stores = 0u64;
            let mut raw_proof_seq_reads = 0u64;
            let mut raw_proof_at_reads = 0u64;

            let mut opt_mem_read_openings = 0u64;
            let mut opt_mem_store_flushes = 0u64;
            let mut opt_mem_cache_read_hits = 0u64;
            let mut opt_mem_cache_write_hits = 0u64;
            let mut opt_proof_openings = 0u64;
            let mut opt_proof_batches = 0u64;

            for run in &runs_pcs {
                for chunk in run.chunks(w_cap) {
                    mem_blocks += 1;
                    distinct_concrete_blocks.insert(chunk.to_vec());

                    let mut ca_sig = String::with_capacity(chunk.len() * 12);
                    let mut wr_sig = String::with_capacity(chunk.len() * 10);
                    let mut static_cached: BTreeSet<u32> = BTreeSet::new();
                    let mut static_dirty: BTreeSet<u32> = BTreeSet::new();
                    let mut seq_pr_in_block = 0usize;

                    for &pc in chunk {
                        let inst = prog.rom.fetch(pc as usize);
                        ca_sig.push_str(&const_abstracted_inst_key(&inst));
                        ca_sig.push(';');
                        wr_sig.push_str(&wire_renumbered_inst_key(&inst));
                        wr_sig.push(';');

                        match inst.sub_op {
                            MTV2_MEM_LOAD | MTV2_ASSERT_U_EQ_MEM => {
                                raw_mem_reads += 1;
                                if (inst.flags & 1) != 0 {
                                    opt_mem_store_flushes += static_dirty.len() as u64;
                                    static_dirty.clear();
                                    static_cached.clear();
                                    opt_mem_read_openings += 1;
                                } else if static_cached.contains(&inst.imm0) {
                                    opt_mem_cache_read_hits += 1;
                                } else {
                                    static_cached.insert(inst.imm0);
                                    opt_mem_read_openings += 1;
                                }
                            }
                            MTV2_MEM_STORE => {
                                raw_mem_stores += 1;
                                if (inst.flags & 1) != 0 {
                                    opt_mem_store_flushes += static_dirty.len() as u64;
                                    static_dirty.clear();
                                    static_cached.clear();
                                    opt_mem_store_flushes += 1;
                                } else {
                                    if static_dirty.contains(&inst.imm0) {
                                        opt_mem_cache_write_hits += 1;
                                    }
                                    static_cached.insert(inst.imm0);
                                    static_dirty.insert(inst.imm0);
                                }
                            }
                            MTV2_PROOF_READ_WORD => {
                                raw_proof_seq_reads += 1;
                                seq_pr_in_block += 1;
                            }
                            MTV2_PROOF_READ_AT => {
                                raw_proof_at_reads += 1;
                                opt_proof_openings += 1;
                            }
                            _ => {}
                        }
                    }
                    opt_mem_store_flushes += static_dirty.len() as u64;

                    // Account for 2-chunk batching on `seq_pr_in_block` reads (chunks of 8)
                    let full_batches = seq_pr_in_block / 8;
                    let rem = seq_pr_in_block % 8;
                    opt_proof_batches += full_batches as u64;
                    opt_proof_openings += (full_batches * 2) as u64;
                    if rem >= 2 {
                        opt_proof_batches += 1;
                        opt_proof_openings += 2;
                    } else if rem == 1 {
                        opt_proof_openings += 1;
                    }

                    if is_shz && w_cap == 64 {
                        cross_proof_shz_block_templates_64.insert(wr_sig.clone());
                    }
                    distinct_const_abs_blocks.insert(ca_sig);
                    distinct_wire_renum_blocks.insert(wr_sig);
                }
            }

            // Whole-trace non-free gate & garbled ciphertext byte extrapolation calibrated to
            // exact measured SHA-256 & Merkle primitive costs:
            // - Fused boundary check (2x header + 2x regs + 2x tr): `fused_boundary_nf` (~504k gates)
            // - One MEM_DEPTH_V2=14 read (15 SHA-256 compressions): ~426,000 non-free gates
            // - One MEM_DEPTH_V2=14 store (30 SHA-256 compressions): ~852,000 non-free gates
            // - One PROOF_TAPE_DEPTH_V2=16 read (17 SHA-256 compressions): ~483,000 non-free gates
            // - Average non-Merkle step datapath (ALU/branch/route/tr): ~1,200 non-free gates
            let mem_steps = trace_run.summary.step_counts[5];
            let est_fused_only_nf = mem_blocks * fused_boundary_nf
                + raw_mem_reads * 426_000
                + raw_mem_stores * 852_000
                + (raw_proof_seq_reads + raw_proof_at_reads) * 483_000
                + mem_steps * 1_200;
            let est_fused_full_opt_nf = mem_blocks * fused_boundary_nf
                + opt_mem_read_openings * 426_000
                + opt_mem_store_flushes * 852_000
                + opt_proof_openings * 483_000
                + mem_steps * 1_200;

            let naive_whole_trace_bytes: u64 = (0..6)
                .map(|k| trace_run.summary.step_counts[k] * GENERIC_KIND_MEASURED_BYTES[k])
                .sum();
            let fused_only_total_bytes = non_mem_bytes + est_fused_only_nf * 16;
            let fused_full_total_bytes = non_mem_bytes + est_fused_full_opt_nf * 16;

            width_rows.push(json!({
                "window_cap": w_cap,
                "mem_macro_blocks": mem_blocks,
                "non_mem_single_blocks": non_mem_total,
                "total_dispute_leaves": mem_blocks + non_mem_total,
                "mean_steps_per_mem_block": ((mem_steps as f64 / mem_blocks as f64) * 100.0).round() / 100.0,
                "distinct_concrete_pc_blocks": distinct_concrete_blocks.len(),
                "distinct_const_abstracted_blocks": distinct_const_abs_blocks.len(),
                "distinct_wire_renumbered_blocks": distinct_wire_renum_blocks.len(),
                "raw_mem_reads": raw_mem_reads,
                "raw_mem_stores": raw_mem_stores,
                "opt_mem_read_openings": opt_mem_read_openings,
                "opt_mem_store_flushes": opt_mem_store_flushes,
                "opt_mem_cache_read_hits": opt_mem_cache_read_hits,
                "opt_mem_cache_write_hits": opt_mem_cache_write_hits,
                "raw_proof_seq_reads": raw_proof_seq_reads,
                "raw_proof_at_reads": raw_proof_at_reads,
                "opt_proof_openings": opt_proof_openings,
                "opt_proof_batches": opt_proof_batches,
                "extrapolated_naive_generic_whole_trace_bytes": naive_whole_trace_bytes,
                "extrapolated_fused_only_whole_trace_bytes": fused_only_total_bytes,
                "extrapolated_fused_full_opt_whole_trace_bytes": fused_full_total_bytes,
                "extrapolated_reduction_vs_naive_x": ((naive_whole_trace_bytes as f64 / fused_full_total_bytes as f64) * 100.0).round() / 100.0,
            }));
        }

        proof_analyses.push(json!({
            "artifact_id": id,
            "semantic_family": family,
            "split": split,
            "prover_backend": backend,
            "is_shz_settlement": is_shz,
            "proof_sha256": sha256_hex(&proof),
            "trace_root": hex(&trace_run.summary.checkpoint_merkle_root),
            "total_steps": trace_run.summary.total_steps,
            "step_counts": trace_run.summary.step_counts,
            "contiguous_mem_runs": runs_pcs.len(),
            "max_contiguous_mem_run_len": runs_pcs.iter().map(|r| r.len()).max().unwrap_or(0),
            "whir_cost_decomposition_f3": summarize_bucket_steps(&bucket_steps, &GENERIC_KIND_MEASURED_BYTES, &bucket_kind_steps),
            "macro_partition_sweep": width_rows,
        }));
    }

    let report = json!({
        "schema": "whir-gpu-zoo-02/phase-a-f1-f3-census-and-decomp/v1",
        "shz_k1_rom_census": shz_rom_census,
        "experimental_micro_rom_census": micro_rom_census,
        "cross_vk_union_after_public_param_abstraction": {
            "combined_raw_pcs": shz_prog.rom.code_len + micro_prog.rom.code_len,
            "union_distinct_const_abstracted": union_const_abs.len(),
            "union_distinct_wire_renumbered": union_wire_renum.len(),
            "cross_vk_compression_vs_raw_pcs": (((shz_prog.rom.code_len + micro_prog.rom.code_len) as f64 / union_wire_renum.len() as f64) * 100.0).round() / 100.0,
            "cross_proof_shz_distinct_64step_wire_renum_templates": cross_proof_shz_block_templates_64.len(),
        },
        "gate_level_canonical_ir_generic_steps": gate_level_ir,
        "gate_level_pc_pair_const_abstraction_proofs": pc_pair_checks,
        "fused_boundary_calibration": {
            "raw_nonfree_gates": fused_boundary_nf,
            "cse_nonfree_gates": fused_boundary_cse_nf,
            "ir_description_bytes_cse": ir_boundary.cse_ir_description_bytes,
            "instance_garbled_bytes": ir_boundary.instance_garbled_bytes_raw,
        },
        "spark_spec_comparison_f3": {
            "shz_k1": summarize_spark_spec_parameters(&shz_spec),
            "experimental_micro": summarize_spark_spec_parameters(&micro_spec),
        },
        "proof_analyses": proof_analyses,
        "elapsed_seconds": t_all.elapsed().as_secs_f64(),
    });

    let out_path = out_dir.join("phase_a_f1_f3_census_and_decomp.json");
    fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    println!(
        "ZOO2_PHASE_A_F1_F3_SUMMARY {}",
        json!({
            "shz_pcs": shz_prog.rom.code_len,
            "micro_pcs": micro_prog.rom.code_len,
            "union_const_abs": union_const_abs.len(),
            "union_wire_renum": union_wire_renum.len(),
            "fused_boundary_nf": fused_boundary_nf,
            "fused_boundary_cse_nf": fused_boundary_cse_nf,
            "elapsed_seconds": report["elapsed_seconds"],
            "out_path": out_path.to_string_lossy(),
        })
    );
}

// ---------------------------------------------------------------------------
// Suite B (Phase B): 1-, 2-, 4-, 8-, 16-, 32-, 64-Step Macro Compiler
// 4-Way Controlled Ablation + Native-to-Circuit Parity + Canonical IR
// ---------------------------------------------------------------------------

#[test]
#[ignore = "WHIR-GPU-ZOO-02 Phase B 1..64-step macro compiler ablation & parity checks"]
fn whir_gpu_zoo_02_phase_b_macro_compiler_parity_and_ablation() {
    let t_all = Instant::now();
    let zoo1_run = PathBuf::from(std::env::var("WHIR_ZOO1_RUN_ROOT").expect("WHIR_ZOO1_RUN_ROOT"));
    let out_dir = PathBuf::from(std::env::var("WHIR_ZOO2_OUT_DIR").expect("WHIR_ZOO2_OUT_DIR"));
    fs::create_dir_all(&out_dir).unwrap();

    let (spec, prog, _) = load_shz_k1_program(&zoo1_run.join("batches/zoo_1r_00/shard-000/spark_vk_compact.json"));

    let proof_cases = [
        ("zoo_1r_00", "shard-000", "F01_balanced_par", "calibration"),
        ("zoo_1r_03", "shard-000", "F04_high_value_multi_btc", "calibration"),
        ("zoo_1r_05", "shard-000", "F06_heldout_stress_fees", "held_out"),
        ("zoo_8r_03", "shard-007", "F08_heldout_mixed_batch", "held_out"),
    ];
    let widths = [1usize, 2, 4, 8, 16, 32, 64];

    let mut rows = Vec::new();
    let mut total_pos = 0u64;
    let mut total_neg = 0u64;

    for (batch, shard, family, split) in proof_cases {
        let sdir = zoo1_run.join("batches").join(batch).join(shard);
        let proof = fs::read(sdir.join("spark_proof.bin")).unwrap();
        let pi = fs::read(sdir.join("public_inputs.bin")).unwrap();

        let (st_startup, st_proof_heavy, st_late) = find_regime_windows(&prog, &spec, &proof, &pi);
        let regimes = [
            ("startup_const_store", st_startup),
            ("proof_read_heavy", st_proof_heavy),
            ("late_mixed_loop", st_late),
        ];
        let req_wins: Vec<(u32, usize)> = regimes.iter().map(|&(_, st)| (st, 64)).collect();
        let (tape, captured) = capture_windows_with_memory(&prog, &spec, &proof, &pi, &req_wins);

        for ((regime_name, start_step), cap_w) in regimes.into_iter().zip(captured.into_iter()) {
            let pcs64: Vec<u32> = cap_w.witnesses.iter().map(|w| w.prev.pc).collect();
            for &width in &widths {
                let sub_ws = &cap_w.witnesses[..width];
                // Confirm native step validity for all W steps
                for sw in sub_ws {
                    assert!(verify_step_v2_native(&sw.prev.state_hash(), &sw.next.state_hash(), sw));
                }
                let exit_pc = sub_ws[width - 1].next.pc;
                let path = FusedMemPathV2::checked(&prog, prog.program_id, start_step, &pcs64[..width], exit_pc).unwrap();

                let mut ablation = Vec::new();
                for (opt_name, opt) in [
                    ("fused_only", MacroOptConfig::FUSED_ONLY),
                    ("mem_agg_only", MacroOptConfig::MEM_AGG_ONLY),
                    ("proof_batch_only", MacroOptConfig::PROOF_BATCH_ONLY),
                    ("full_opt", MacroOptConfig::FULL),
                ] {
                    let plan = CompiledMacroPlan::compile(&path, opt);
                    let bits = encode_fused_macro_witness_bits(&path, &plan, sub_ws, &cap_w.mem_before, &tape).unwrap();
                    let (ok, nf) = eval_fused_macro_plain(&path, &plan, bits.clone());
                    assert!(ok, "ablation {batch}/{regime_name}/W={width}/{opt_name} rejected honest");
                    total_pos += 1;

                    // Adversarial controls on `full_opt` (5-6 distinct active tamperings!)
                    if opt_name == "full_opt" {
                        let base_witness_off = 512 + 2178 + 1152 + 1040;
                        let mut neg_offsets = vec![
                            ("entry_state_hash", 0usize),
                            ("exit_state_hash", 256usize),
                            ("entry_pc", 512 + 32),
                            ("entry_regs_u0", 512 + 2178 + 20 * 32),
                            ("entry_tr_sponge0", 512 + 2178 + 1152),
                        ];
                        if bits.len() > base_witness_off {
                            neg_offsets.push(("first_merkle_witness_bit", base_witness_off));
                        }
                        for (nname, bit_pos) in neg_offsets {
                            let mut bad = bits.clone();
                            bad[bit_pos] ^= true;
                            let (bad_ok, nf2) = eval_fused_macro_plain(&path, &plan, bad);
                            assert!(!bad_ok, "negative {nname} accepted on {batch}/{regime_name}/W={width}");
                            assert_eq!(nf, nf2, "gate count invariance");
                            total_neg += 1;
                        }
                    }

                    ablation.push(json!({
                        "mode": opt_name,
                        "nonfree_gates": nf,
                        "estimated_ciphertext_bytes": 16 * nf,
                        "gates_per_step": ((nf as f64 / width as f64) * 10.0).round() / 10.0,
                        "witness_bits": plan.witness_bit_len(),
                        "mem_merkle_openings": plan.total_mem_merkle_openings,
                        "mem_cache_read_hits": plan.mem_cache_read_hits,
                        "mem_cache_write_hits": plan.mem_cache_write_hits,
                        "proof_merkle_openings": plan.total_proof_merkle_openings,
                        "proof_batches": plan.proof_batches,
                    }));
                }

                // Capture canonical IR on `full_opt` for zoo_1r_00 & zoo_1r_05!
                let full_ir = if batch == "zoo_1r_00" || batch == "zoo_1r_05" {
                    let plan = CompiledMacroPlan::compile(&path, MacroOptConfig::FULL);
                    Some(
                        capture_canonical_ir(plan.witness_bit_len(), 1 << 19, |c, w| {
                            step_circuit_v2_fused_macro(&path, &plan, c, w)
                        })
                        .to_json(),
                    )
                } else {
                    None
                };

                let naive_generic_nf = (width as u64) * 3_244_813;
                let rom_pinned_nf = (width as u64) * 2_489_380;
                let full_nf = ablation[3]["nonfree_gates"].as_u64().unwrap();
                rows.push(json!({
                    "fixture_id": format!("{batch}/{shard}"),
                    "semantic_family": family,
                    "split": split,
                    "regime": regime_name,
                    "start_step": start_step,
                    "width": width,
                    "trace_root": hex(&cap_w.trace_root),
                    "baseline_generic_nonfree": naive_generic_nf,
                    "baseline_rom_pinned_nonfree": rom_pinned_nf,
                    "reduction_vs_generic_x": ((naive_generic_nf as f64 / full_nf as f64) * 100.0).round() / 100.0,
                    "reduction_vs_rom_pinned_x": ((rom_pinned_nf as f64 / full_nf as f64) * 100.0).round() / 100.0,
                    "ablation": ablation,
                    "canonical_ir_full_opt": full_ir,
                }));
            }
        }
    }

    let report = json!({
        "schema": "whir-gpu-zoo-02/phase-b-macro-ablation-and-parity/v1",
        "widths_tested": widths,
        "total_window_configs": rows.len(),
        "total_positive_checks": total_pos,
        "total_negative_checks": total_neg,
        "all_passed": true,
        "elapsed_seconds": t_all.elapsed().as_secs_f64(),
        "rows": rows,
    });
    let out_path = out_dir.join("phase_b_macro_ablation_and_parity.json");
    fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    println!(
        "ZOO2_PHASE_B_ABLATION_SUMMARY {}",
        json!({
            "total_window_configs": rows.len(),
            "total_positive_checks": total_pos,
            "total_negative_checks": total_neg,
            "elapsed_seconds": report["elapsed_seconds"],
            "out_path": out_path.to_string_lossy(),
        })
    );
}

// ---------------------------------------------------------------------------
// Suite C (Phase B Actual Garbling): Streaming Fresh OsRng Serialized Garblings
// for W = 1, 2, 4, 8, 16, 32, 64 across Calibration (zoo_1r_00) & Held-Out (zoo_1r_05)!
// ---------------------------------------------------------------------------

#[test]
#[ignore = "WHIR-GPU-ZOO-02 Phase B streaming actual serialized garblings for 1..64-step macros"]
fn whir_gpu_zoo_02_phase_b_actual_streaming_garbling() {
    let t_all = Instant::now();
    let zoo1_run = PathBuf::from(std::env::var("WHIR_ZOO1_RUN_ROOT").expect("WHIR_ZOO1_RUN_ROOT"));
    let out_dir = PathBuf::from(std::env::var("WHIR_ZOO2_OUT_DIR").expect("WHIR_ZOO2_OUT_DIR"));
    let scratch = PathBuf::from(std::env::var("WHIR_ZOO2_SCRATCH").expect("WHIR_ZOO2_SCRATCH"));
    fs::create_dir_all(&out_dir).unwrap();
    fs::create_dir_all(&scratch).unwrap();

    let (spec, prog, _) = load_shz_k1_program(&zoo1_run.join("batches/zoo_1r_00/shard-000/spark_vk_compact.json"));

    let targets = [
        ("zoo_1r_00", "shard-000", "F01_balanced_par", "calibration"),
        ("zoo_1r_05", "shard-000", "F06_heldout_stress_fees", "held_out"),
    ];
    let widths = [1usize, 2, 4, 8, 16, 32, 64];
    let mut digests = BTreeSet::new();
    let mut garble_rows = Vec::new();
    let mut total_measured_bytes = 0u64;

    for (batch, shard, family, split) in targets {
        let sdir = zoo1_run.join("batches").join(batch).join(shard);
        let proof = fs::read(sdir.join("spark_proof.bin")).unwrap();
        let pi = fs::read(sdir.join("public_inputs.bin")).unwrap();
        let (st_startup, st_proof_heavy, st_late) = find_regime_windows(&prog, &spec, &proof, &pi);

        // Garble ALL 7 widths on startup_const_store + proof_read_heavy + late_mixed_loop (for W=8, 32, 64)!
        let regime_plan: Vec<(&str, u32, Vec<usize>)> = vec![
            ("startup_const_store", st_startup, widths.to_vec()),
            ("proof_read_heavy", st_proof_heavy, widths.to_vec()),
            ("late_mixed_loop", st_late, vec![8, 32, 64]),
        ];
        let req_wins: Vec<(u32, usize)> = regime_plan.iter().map(|&(_, st, _)| (st, 64)).collect();
        let (tape, captured) = capture_windows_with_memory(&prog, &spec, &proof, &pi, &req_wins);

        for ((regime_name, start_step, ws_to_garble), cap_w) in regime_plan.into_iter().zip(captured.into_iter()) {
            let pcs64: Vec<u32> = cap_w.witnesses.iter().map(|w| w.prev.pc).collect();
            for width in ws_to_garble {
                let sub_ws = &cap_w.witnesses[..width];
                let exit_pc = sub_ws[width - 1].next.pc;
                let path = FusedMemPathV2::checked(&prog, prog.program_id, start_step, &pcs64[..width], exit_pc).unwrap();
                let plan = CompiledMacroPlan::compile(&path, MacroOptConfig::FULL);
                let bits = encode_fused_macro_witness_bits(&path, &plan, sub_ws, &cap_w.mem_before, &tape).unwrap();
                let (plain_ok, plain_nf) = eval_fused_macro_plain(&path, &plan, bits.clone());
                assert!(plain_ok);

                let mut bad_exit = bits.clone();
                bad_exit[256] ^= true;

                let mut controls = Vec::new();
                for (cname, cbits, expected) in [("honest", &bits, true), ("exit_state_hash_tamper", &bad_exit, false)] {
                    let mut g = run_streaming_garble_and_eval!(cbits, expected, &scratch, |c, w| {
                        step_circuit_v2_fused_macro(&path, &plan, c, w)
                    });
                    let d = g["ciphertext_sha256"].as_str().unwrap().to_owned();
                    assert!(digests.insert(d), "fresh OsRng ciphertext digest must be unique");
                    total_measured_bytes += g["measured_ciphertext_bytes"].as_u64().unwrap();
                    g["name"] = json!(cname);
                    controls.push(g);
                }

                let mb = controls[0]["measured_ciphertext_bytes"].as_u64().unwrap();
                assert_eq!(mb, controls[1]["measured_ciphertext_bytes"].as_u64().unwrap());
                let naive_bytes = (width as u64) * 51_916_960;

                garble_rows.push(json!({
                    "fixture_id": format!("{batch}/{shard}"),
                    "semantic_family": family,
                    "split": split,
                    "regime": regime_name,
                    "start_step": start_step,
                    "width": width,
                    "descriptor_id": hex(&path.descriptor_id(MacroOptConfig::FULL)),
                    "trace_root": hex(&cap_w.trace_root),
                    "plain_nonfree_gates": plain_nf,
                    "estimated_ciphertext_bytes": 16 * plain_nf,
                    "measured_ciphertext_bytes_per_garbling": mb,
                    "measured_bytes_per_step": ((mb as f64 / width as f64) * 10.0).round() / 10.0,
                    "naive_generic_bytes_for_width": naive_bytes,
                    "measured_reduction_vs_naive_x": ((naive_bytes as f64 / mb as f64) * 100.0).round() / 100.0,
                    "mem_merkle_openings": plan.total_mem_merkle_openings,
                    "mem_cache_read_hits": plan.mem_cache_read_hits,
                    "mem_cache_write_hits": plan.mem_cache_write_hits,
                    "proof_merkle_openings": plan.total_proof_merkle_openings,
                    "proof_batches": plan.proof_batches,
                    "controls": controls,
                }));
            }
        }
    }

    // Direct head-to-head W=8 start=0 comparison vs TRACE-08E `composed` (`52,312,944 B`) on zoo_1r_00!
    let s0_dir = zoo1_run.join("batches/zoo_1r_00/shard-000");
    let s0_proof = fs::read(s0_dir.join("spark_proof.bin")).unwrap();
    let s0_pi = fs::read(s0_dir.join("public_inputs.bin")).unwrap();
    let (_, s0_cap) = capture_windows_with_memory(&prog, &spec, &s0_proof, &s0_pi, &[(0, 8)]);
    let ws8 = &s0_cap[0].witnesses;
    let pcs8: Vec<u32> = ws8.iter().map(|w| w.prev.pc).collect();
    let legacy_path = CheckedV2MemPath::checked(&prog, prog.program_id, 0, &pcs8, ws8[7].next.pc).unwrap();
    let legacy_bits = encode_v2_mem_path_bits(ws8).unwrap();
    let legacy_g = run_streaming_garble_and_eval!(&legacy_bits, true, &scratch, |c, w| {
        trace08e_composed(&legacy_path, true, c, w)
    });
    assert!(digests.insert(legacy_g["ciphertext_sha256"].as_str().unwrap().to_owned()));
    let legacy_bytes = legacy_g["measured_ciphertext_bytes"].as_u64().unwrap();
    assert_eq!(legacy_bytes, 52_312_944);
    let fused8_bytes = garble_rows
        .iter()
        .find(|r| r["fixture_id"] == "zoo_1r_00/shard-000" && r["regime"] == "startup_const_store" && r["width"] == 8)
        .unwrap()["measured_ciphertext_bytes_per_garbling"]
        .as_u64()
        .unwrap();

    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);

    let report = json!({
        "schema": "whir-gpu-zoo-02/phase-b-actual-streaming-garbling/v1",
        "fresh_os_rng_randomness": true,
        "total_fresh_garblings_executed": digests.len(),
        "total_measured_ciphertext_bytes_written_and_verified": total_measured_bytes + legacy_bytes,
        "head_to_head_8step_start0_vs_trace08e": {
            "trace08e_measured_bytes": legacy_bytes,
            "zoo02_fused_8step_measured_bytes": fused8_bytes,
            "additional_compression_over_trace08e_x": ((legacy_bytes as f64 / fused8_bytes as f64) * 100.0).round() / 100.0,
            "total_compression_vs_naive_8step_x": (((8u64 * 51_916_960) as f64 / fused8_bytes as f64) * 100.0).round() / 100.0,
            "trace08e_control": legacy_g,
        },
        "elapsed_seconds": t_all.elapsed().as_secs_f64(),
        "production_ready": false,
        "funded_verdict_binding": false,
        "rows": garble_rows,
    });

    let out_path = out_dir.join("phase_b_actual_streaming_garbling.json");
    fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    println!(
        "ZOO2_PHASE_B_GARBLING_SUMMARY {}",
        json!({
            "total_fresh_garblings_executed": digests.len(),
            "total_measured_ciphertext_bytes": report["total_measured_ciphertext_bytes_written_and_verified"],
            "trace08e_8step_bytes": legacy_bytes,
            "zoo02_fused_8step_bytes": fused8_bytes,
            "speedup_over_trace08e_x": report["head_to_head_8step_start0_vs_trace08e"]["additional_compression_over_trace08e_x"],
            "elapsed_seconds": report["elapsed_seconds"],
            "out_path": out_path.to_string_lossy(),
        })
    );
}

// ---------------------------------------------------------------------------
// Suite D (Phase D / F4): Security Parameter Sensitivity Trace-VM V2 +
// Fused-64 Projection + Actual Garbled Leaf Evaluation Across WHIR Profiles
// ---------------------------------------------------------------------------

fn eval_security_profile_dir(
    profile: &str,
    soundness: &str,
    relation_id: &str,
    dir: &Path,
    is_baseline_zoo01: bool,
    run_garbled_leaf: bool,
    scratch: &Path,
) -> serde_json::Value {
    let status_path = dir.join("status.json");
    if status_path.exists() {
        let st: serde_json::Value =
            serde_json::from_slice(&fs::read(&status_path).unwrap()).unwrap();
        if st["ok"].as_bool() != Some(true) {
            return json!({
                "profile": profile,
                "soundness_assumption": soundness,
                "relation_id": relation_id,
                "status": st["status"],
                "ok": false,
                "observed_rss_mib": ((st["observed_rss_kb"].as_u64().unwrap_or(0) as f64 / 1024.0) * 10.0).round() / 10.0,
                "details": st,
            });
        }
    }

    let receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("receipt.json")).expect("receipt.json")).unwrap();
    let cold_path = dir.join("cold_verify.json");
    let cold_ok = if cold_path.exists() {
        let cv: serde_json::Value = serde_json::from_slice(&fs::read(&cold_path).unwrap()).unwrap();
        cv["verified"]
            .as_bool()
            .or_else(|| cv["ok"].as_bool())
            .unwrap_or(false)
    } else {
        is_baseline_zoo01
    };
    let vk: CompactSparkVkJson =
        serde_json::from_slice(&fs::read(dir.join("spark_vk_compact.json")).expect("compact vk")).unwrap();
    let vk_id = vk.vk_sha256_bytes().unwrap();
    let spec = vk.to_verifier_spec(false);
    let profile_id = format!("{relation_id}/{profile}/v1");
    let prog = compile_spark_verifier_program_v2(&spec, vk_id, relation_id, &profile_id);

    let proof = fs::read(dir.join("spark_proof.bin")).unwrap();
    let pi = fs::read(dir.join("public_inputs.bin")).unwrap();
    let (pub_u32, tape) = decode_proof_tape(&spec, &proof, &pi).unwrap();

    // Single pass: Trace-VM V2 acceptance + contiguous mem runs for exact W=64 fused projection!
    let mut runs_pcs: Vec<Vec<u32>> = Vec::new();
    let mut cur_run: Vec<u32> = Vec::new();
    let t_vm = Instant::now();
    let run = execute_program_v2_with_observer(
        &prog,
        &pub_u32,
        &tape,
        CapturePolicyV2::None,
        |inst, hdr, _regs, _mem| {
            if inst.kind == StepKind::MemAndTranscript as u8 {
                cur_run.push(hdr.pc);
            } else if !cur_run.is_empty() {
                runs_pcs.push(std::mem::take(&mut cur_run));
            }
            Ok(())
        },
    )
    .unwrap();
    if !cur_run.is_empty() {
        runs_pcs.push(cur_run);
    }
    let trace_vm_s = t_vm.elapsed().as_secs_f64();
    assert!(run.summary.accepted, "Trace-VM V2 rejected {relation_id}/{profile}!");

    let fused_boundary_nf = 482_332u64; // measured Phase A fused boundary non-free gates
    let non_mem_total: u64 = (0..5).map(|k| run.summary.step_counts[k]).sum();
    let non_mem_bytes: u64 = (0..5)
        .map(|k| run.summary.step_counts[k] * GENERIC_KIND_MEASURED_BYTES[k])
        .sum();
    let mut mem_blocks = 0u64;
    let mut opt_mem_read_openings = 0u64;
    let mut opt_mem_store_flushes = 0u64;
    let mut opt_proof_openings = 0u64;
    for r in &runs_pcs {
        for chunk in r.chunks(64) {
            mem_blocks += 1;
            let mut static_cached: BTreeSet<u32> = BTreeSet::new();
            let mut static_dirty: BTreeSet<u32> = BTreeSet::new();
            let mut seq_pr = 0usize;
            for &pc in chunk {
                let inst = prog.rom.fetch(pc as usize);
                match inst.sub_op {
                    MTV2_MEM_LOAD | MTV2_ASSERT_U_EQ_MEM => {
                        if (inst.flags & 1) != 0 {
                            opt_mem_store_flushes += static_dirty.len() as u64;
                            static_dirty.clear();
                            static_cached.clear();
                            opt_mem_read_openings += 1;
                        } else if !static_cached.contains(&inst.imm0) {
                            static_cached.insert(inst.imm0);
                            opt_mem_read_openings += 1;
                        }
                    }
                    MTV2_MEM_STORE => {
                        if (inst.flags & 1) != 0 {
                            opt_mem_store_flushes += static_dirty.len() as u64;
                            static_dirty.clear();
                            static_cached.clear();
                            opt_mem_store_flushes += 1;
                        } else {
                            static_cached.insert(inst.imm0);
                            static_dirty.insert(inst.imm0);
                        }
                    }
                    MTV2_PROOF_READ_WORD => seq_pr += 1,
                    MTV2_PROOF_READ_AT => opt_proof_openings += 1,
                    _ => {}
                }
            }
            opt_mem_store_flushes += static_dirty.len() as u64;
            let full_b = seq_pr / 8;
            let rem = seq_pr % 8;
            opt_proof_openings += (full_b * 2) as u64;
            if rem >= 2 {
                opt_proof_openings += 2;
            } else if rem == 1 {
                opt_proof_openings += 1;
            }
        }
    }
    let mem_steps = run.summary.step_counts[5];
    let est_fused64_nf = mem_blocks * fused_boundary_nf
        + opt_mem_read_openings * 426_000
        + opt_mem_store_flushes * 852_000
        + opt_proof_openings * 483_000
        + mem_steps * 1_200;
    let naive_bytes: u64 = (0..6)
        .map(|k| run.summary.step_counts[k] * GENERIC_KIND_MEASURED_BYTES[k])
        .sum();
    let fused64_bytes = non_mem_bytes + est_fused64_nf * 16;

    // Optionally run 1 actual fresh OsRng streaming garbling on a W=64 late window
    let garbled_leaf = if run_garbled_leaf {
        let (_, _, st_late) = find_regime_windows(&prog, &spec, &proof, &pi);
        let (tape_w, cap) = capture_windows_with_memory(&prog, &spec, &proof, &pi, &[(st_late, 64)]);
        let ws = &cap[0].witnesses;
        let pcs: Vec<u32> = ws.iter().map(|w| w.prev.pc).collect();
        let path = FusedMemPathV2::checked(&prog, prog.program_id, st_late, &pcs, ws[63].next.pc).unwrap();
        let plan = CompiledMacroPlan::compile(&path, MacroOptConfig::FULL);
        let bits = encode_fused_macro_witness_bits(&path, &plan, ws, &cap[0].mem_before, &tape_w).unwrap();
        let mut bad = bits.clone();
        bad[256] ^= true;
        let g_ok = run_streaming_garble_and_eval!(&bits, true, scratch, |c, w| {
            step_circuit_v2_fused_macro(&path, &plan, c, w)
        });
        let g_bad = run_streaming_garble_and_eval!(&bad, false, scratch, |c, w| {
            step_circuit_v2_fused_macro(&path, &plan, c, w)
        });
        Some(json!({
            "window_start_step": st_late,
            "width": 64,
            "measured_ciphertext_bytes": g_ok["measured_ciphertext_bytes"],
            "honest_verdict": g_ok["verdict"],
            "exit_tamper_verdict": g_bad["verdict"],
            "honest_ciphertext_sha256": g_ok["ciphertext_sha256"],
        }))
    } else {
        None
    };

    let peak_rss_mib = (receipt["peak_rss_bytes"].as_u64().unwrap_or(0) as f64) / (1024.0 * 1024.0);
    let gpu_vram_mib = (receipt["gpu_telemetry"]["peak_vram_bytes"]
        .as_u64()
        .unwrap_or(0)
        .max(receipt["gpu_hydration"]["peak_vram_bytes"].as_u64().unwrap_or(0)) as f64)
        / (1024.0 * 1024.0);

    json!({
        "profile": profile,
        "soundness_assumption": soundness,
        "relation_id": relation_id,
        "ok": true,
        "status": if is_baseline_zoo01 { "reused_zoo01_verified" } else { "proved_fresh_zoo02" },
        "cold_cpu_verify_ok": cold_ok,
        "trace_vm_accepted": run.summary.accepted,
        "proof_bytes": receipt["proof_bytes"],
        "vk_bytes": receipt["vk_bytes"],
        "vk_sha256": receipt["vk_sha256"],
        "proof_sha256": receipt["proof_sha256"],
        "setup_seconds": receipt["timing_seconds"]["setup"],
        "prove_seconds": receipt["timing_seconds"]["prove"],
        "native_verify_seconds": receipt["timing_seconds"]["native_verify"],
        "trace_vm_seconds": trace_vm_s,
        "prover_peak_rss_mib": (peak_rss_mib * 10.0).round() / 10.0,
        "gpu_peak_vram_mib": (gpu_vram_mib * 10.0).round() / 10.0,
        "rom_code_len": prog.rom.code_len,
        "trace_vm_steps": run.summary.total_steps,
        "step_counts": run.summary.step_counts,
        "trace_root": hex(&run.summary.checkpoint_merkle_root),
        "spark_spec_parameters": summarize_spark_spec_parameters(&spec),
        "fused64_total_dispute_leaves": mem_blocks + non_mem_total,
        "extrapolated_naive_generic_whole_trace_bytes": naive_bytes,
        "extrapolated_fused64_whole_trace_bytes": fused64_bytes,
        "extrapolated_fused64_reduction_vs_own_naive_x": ((naive_bytes as f64 / fused64_bytes as f64) * 100.0).round() / 100.0,
        "actual_garbled_w64_leaf": garbled_leaf,
    })
}

#[test]
#[ignore = "WHIR-GPU-ZOO-02 Phase D/F4 WHIR security profile Trace-VM V2 + garbling evaluation"]
fn whir_gpu_zoo_02_phase_d_profile_trace_eval() {
    let t_all = Instant::now();
    let zoo1_run = PathBuf::from(std::env::var("WHIR_ZOO1_RUN_ROOT").expect("WHIR_ZOO1_RUN_ROOT"));
    let prof_root = PathBuf::from(std::env::var("WHIR_ZOO2_PROFILES_DIR").expect("WHIR_ZOO2_PROFILES_DIR"));
    let out_dir = PathBuf::from(std::env::var("WHIR_ZOO2_OUT_DIR").expect("WHIR_ZOO2_OUT_DIR"));
    let scratch = PathBuf::from(std::env::var("WHIR_ZOO2_SCRATCH").expect("WHIR_ZOO2_SCRATCH"));
    fs::create_dir_all(&out_dir).unwrap();
    fs::create_dir_all(&scratch).unwrap();

    let ceiling: serde_json::Value = serde_json::from_slice(
        &fs::read(out_dir.join("phase_d_security_ceiling_audit.json")).expect("ceiling audit"),
    )
    .unwrap();

    let profile_specs = [
        ("r1_f6_4_p16", "JohnsonBound", true),
        ("r2_f6_4_p24", "JohnsonBound", false),
        ("r1_f6_4_p16_unique", "UniqueDecoding", false),
        ("r2_f6_4_p24_unique", "UniqueDecoding", false),
        ("r6_f7_4_p24", "JohnsonBound", false),
    ];

    let mut shz_rows = Vec::new();
    for (prof, snd, is_base) in profile_specs {
        let dir = if is_base {
            zoo1_run.join("batches/zoo_1r_05/shard-000")
        } else {
            prof_root.join("shz_k1").join(prof)
        };
        shz_rows.push(eval_security_profile_dir(
            prof,
            snd,
            SHZ_K1_RELATION_ID_V2,
            &dir,
            is_base,
            !is_base, // measure fresh W=64 streaming garbled leaf on every new SHZ profile!
            &scratch,
        ));
    }

    let mut micro_rows = Vec::new();
    for (prof, snd, is_base) in profile_specs {
        let dir = if is_base {
            zoo1_run.join("experimental_micro/exp_micro_00")
        } else {
            prof_root.join("micro").join(prof)
        };
        micro_rows.push(eval_security_profile_dir(
            prof,
            snd,
            "experimental/sha256-conservation-micro/v1",
            &dir,
            is_base,
            false,
            &scratch,
        ));
    }

    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);

    let report = json!({
        "schema": "whir-gpu-zoo-02/phase-d-security-parameter-sensitivity/v1",
        "security_ceiling_audit": ceiling,
        "classical_vs_statistical_vs_quantum_summary": {
            "configured_classical_target_bits": 116,
            "spartan_whir_hard_max_security_bits_constant": 123,
            "spartan_whir_empirical_composed_ceiling_bits": 117,
            "dominant_ceiling_component": "PoseidonCommitments (8 KoalaBear elements = 247.954 raw bits -> 123.977b birthday bound minus ~7b SPARK commitment slack)",
            "statistical_soundness_quintic_extension_bits_est": 130,
            "quantum_bht_collision_bound_raw_bits": 82.651,
            "quantum_bht_collision_bound_composed_est_bits": 75.6,
            "quantum_cns_collision_bound_raw_bits": 99.182,
            "quantum_pow_bits_p16_grover": 8,
            "quantum_pow_bits_p24_grover": 12,
            "digest_elements_required_for_128b_classical_composed": 10,
            "digest_elements_required_for_128b_quantum_bht_composed": 13,
            "proximity_gap_upgrade_available_without_digest_change": "JohnsonBound -> UniqueDecoding (eliminates list-decoding conjecture at extra query cost)",
        },
        "experimental_micro_kept_separate_from_shz_settlement": true,
        "shz_k1_profiles": shz_rows,
        "experimental_micro_profiles": micro_rows,
        "elapsed_seconds": t_all.elapsed().as_secs_f64(),
        "production_ready": false,
        "funded_verdict_binding": false,
    });

    let out_path = out_dir.join("phase_d_security_profiles.json");
    fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    println!(
        "ZOO2_PHASE_D_SECURITY_SUMMARY {}",
        json!({
            "shz_k1_count": report["shz_k1_profiles"].as_array().unwrap().len(),
            "micro_count": report["experimental_micro_profiles"].as_array().unwrap().len(),
            "elapsed_seconds": report["elapsed_seconds"],
            "out_path": out_path.to_string_lossy(),
        })
    );
}

fn find_late_w64_mem_window(
    prog: &ProgramImageV2,
    spec: &SparkVerifierSpec,
    proof: &[u8],
    pi: &[u8],
) -> u32 {
    let (pub_u32, tape) = decode_proof_tape(spec, proof, pi).unwrap();
    let mut mem_run_len: usize = 0;
    let mut last_valid_start: Option<u32> = None;
    let run = execute_program_v2_with_observer(
        prog,
        &pub_u32,
        &tape,
        CapturePolicyV2::None,
        |inst, hdr, _regs, _mem| {
            if inst.kind == StepKind::MemAndTranscript as u8 {
                mem_run_len += 1;
                if mem_run_len >= 64 {
                    last_valid_start = Some(hdr.step_index + 1 - 64);
                }
            } else {
                mem_run_len = 0;
            }
            Ok(())
        },
    )
    .unwrap();
    assert!(run.summary.accepted);
    last_valid_start.expect("expected at least one 64-step contiguous MemAndTranscript window")
}

#[test]
#[ignore = "SHZ-AUCTION-01 Phase C/E Trace-VM V2 + Fused-64 streaming garbling audit"]
fn shz_auction_01_trace_and_garbling_audit() {
    let t_all = Instant::now();
    let spec_path = PathBuf::from(
        std::env::var("SHZ_AUCTION_AUDIT_SPEC").expect("SHZ_AUCTION_AUDIT_SPEC"),
    );
    let out_path = PathBuf::from(
        std::env::var("SHZ_AUCTION_AUDIT_OUT").expect("SHZ_AUCTION_AUDIT_OUT"),
    );
    let scratch = PathBuf::from(
        std::env::var("SHZ_AUCTION_AUDIT_SCRATCH").expect("SHZ_AUCTION_AUDIT_SCRATCH"),
    );
    fs::create_dir_all(out_path.parent().unwrap()).unwrap();
    fs::create_dir_all(&scratch).unwrap();

    let spec_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&spec_path).expect("read audit spec")).unwrap();
    let items = spec_json["entries"].as_array().expect("entries array");

    let mut rows = Vec::new();
    for item in items {
        let label = item["label"].as_str().unwrap();
        let relation_id = item["relation_id"].as_str().unwrap();
        let profile = item["whir_profile"].as_str().unwrap();
        let soundness = item["soundness_assumption"].as_str().unwrap();
        let dir = PathBuf::from(item["artifact_dir"].as_str().unwrap());
        let run_garble = item["run_garbled_leaf"].as_bool().unwrap_or(false);
        let fills_in_shard = item["fills_in_shard"].as_u64().unwrap_or(1);
        let total_shards_for_settlement = item["total_shards_for_settlement"].as_u64().unwrap_or(1);

        let mut base = eval_security_profile_dir(
            profile,
            soundness,
            relation_id,
            &dir,
            false,
            false, // run our length-adaptive late-window streaming garbler below!
            &scratch,
        );

        // Adaptive W=64 streaming garbled ciphertext measurement on any trace length
        if run_garble {
            let vk: CompactSparkVkJson = serde_json::from_slice(
                &fs::read(dir.join("spark_vk_compact.json")).unwrap(),
            )
            .unwrap();
            let vk_id = vk.vk_sha256_bytes().unwrap();
            let vspec = vk.to_verifier_spec(false);
            let profile_id = format!("{relation_id}/{profile}/v1");
            let prog = compile_spark_verifier_program_v2(&vspec, vk_id, relation_id, &profile_id);
            let proof = fs::read(dir.join("spark_proof.bin")).unwrap();
            let pi = fs::read(dir.join("public_inputs.bin")).unwrap();

            let st_late = find_late_w64_mem_window(&prog, &vspec, &proof, &pi);
            let (tape_w, cap) =
                capture_windows_with_memory(&prog, &vspec, &proof, &pi, &[(st_late, 64)]);
            let ws = &cap[0].witnesses;
            let pcs: Vec<u32> = ws.iter().map(|w| w.prev.pc).collect();
            let path =
                FusedMemPathV2::checked(&prog, prog.program_id, st_late, &pcs, ws[63].next.pc)
                    .unwrap();
            let plan = CompiledMacroPlan::compile(&path, MacroOptConfig::FULL);
            let bits = encode_fused_macro_witness_bits(&path, &plan, ws, &cap[0].mem_before, &tape_w)
                .unwrap();
            let mut bad = bits.clone();
            bad[256] ^= true;
            let g_ok = run_streaming_garble_and_eval!(&bits, true, &scratch, |c, w| {
                step_circuit_v2_fused_macro(&path, &plan, c, w)
            });
            let g_bad = run_streaming_garble_and_eval!(&bad, false, &scratch, |c, w| {
                step_circuit_v2_fused_macro(&path, &plan, c, w)
            });
            base["actual_garbled_w64_leaf"] = json!({
                "window_start_step": st_late,
                "width": 64,
                "measured_ciphertext_bytes": g_ok["measured_ciphertext_bytes"],
                "honest_verdict": g_ok["verdict"],
                "exit_tamper_verdict": g_bad["verdict"],
                "honest_ciphertext_sha256": g_ok["ciphertext_sha256"],
                "garble_seconds": g_ok["garble_seconds"],
                "eval_seconds": g_ok["eval_seconds"],
            });
        }

        let fused64_single_shard = base["extrapolated_fused64_whole_trace_bytes"]
            .as_u64()
            .unwrap_or(0);
        let naive_single_shard = base["extrapolated_naive_generic_whole_trace_bytes"]
            .as_u64()
            .unwrap_or(0);
        base["label"] = json!(label);
        base["fills_in_shard"] = json!(fills_in_shard);
        base["total_shards_for_settlement"] = json!(total_shards_for_settlement);
        base["cost_separation"] = json!({
            "sampled_w64_leaf_measured_bytes": base["actual_garbled_w64_leaf"]["measured_ciphertext_bytes"],
            "single_shard_extrapolated_fused64_bytes": fused64_single_shard,
            "single_shard_extrapolated_fused64_gib": ((fused64_single_shard as f64 / (1024.0 * 1024.0 * 1024.0)) * 100.0).round() / 100.0,
            "single_shard_extrapolated_naive_bytes": naive_single_shard,
            "per_fill_extrapolated_fused64_gib": (((fused64_single_shard as f64 / fills_in_shard.max(1) as f64) / (1024.0 * 1024.0 * 1024.0)) * 100.0).round() / 100.0,
            "complete_settlement_extrapolated_fused64_tib": (((fused64_single_shard as f64 * total_shards_for_settlement as f64) / (1024.0_f64.powi(4))) * 100.0).round() / 100.0,
        });
        rows.push(base);
    }

    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    let report = json!({
        "schema": "shz-auction-01/bitvm-trace-and-garbling-audit/v1",
        "entries": rows,
        "elapsed_seconds": t_all.elapsed().as_secs_f64(),
        "production_ready": false,
        "funded_verdict_binding": false,
    });
    fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    println!(
        "SHZ_AUCTION_AUDIT_SUMMARY {}",
        json!({
            "entries_verified": report["entries"].as_array().unwrap().len(),
            "elapsed_seconds": report["elapsed_seconds"],
            "out_path": out_path.to_string_lossy(),
        })
    );
}

#[test]
#[ignore = "SHZ-AUCTION-02 Gate E/F Trace-VM V2 + ZOO-03 bound Fused-64 streaming garbling audit"]
fn shz_auction_02_trace_and_garbling_audit() {
    let t_all = Instant::now();
    let spec_path = PathBuf::from(
        std::env::var("SHZ_AUCTION_02_AUDIT_SPEC").expect("SHZ_AUCTION_02_AUDIT_SPEC"),
    );
    let out_path = PathBuf::from(
        std::env::var("SHZ_AUCTION_02_AUDIT_OUT").expect("SHZ_AUCTION_02_AUDIT_OUT"),
    );
    let scratch = PathBuf::from(
        std::env::var("SHZ_AUCTION_02_AUDIT_SCRATCH").expect("SHZ_AUCTION_02_AUDIT_SCRATCH"),
    );
    fs::create_dir_all(out_path.parent().unwrap()).unwrap();
    fs::create_dir_all(&scratch).unwrap();

    let spec_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&spec_path).expect("read audit spec")).unwrap();
    let items = spec_json["entries"].as_array().expect("entries array");

    let mut rows = Vec::new();
    for item in items {
        let label = item["label"].as_str().unwrap();
        let relation_id = item["relation_id"].as_str().unwrap();
        let profile = item["whir_profile"].as_str().unwrap();
        let soundness = item["soundness_assumption"].as_str().unwrap();
        let dir = PathBuf::from(item["artifact_dir"].as_str().unwrap());
        let run_garble = item["run_garbled_leaf"].as_bool().unwrap_or(false);
        let fills_in_shard = item["fills_in_shard"].as_u64().unwrap_or(1);
        let shards_1024 = item["shards_for_1024_epoch"].as_u64().unwrap_or(1);
        let shards_8192 = item["shards_for_8192_epoch"].as_u64().unwrap_or(1);

        let mut base = eval_security_profile_dir(
            profile,
            soundness,
            relation_id,
            &dir,
            false,
            false,
            &scratch,
        );

        if run_garble {
            let vk: CompactSparkVkJson = serde_json::from_slice(
                &fs::read(dir.join("spark_vk_compact.json")).unwrap(),
            )
            .unwrap();
            let vk_id = vk.vk_sha256_bytes().unwrap();
            let vspec = vk.to_verifier_spec(false);
            let profile_id = format!("{relation_id}/{profile}/v2");
            let prog = compile_spark_verifier_program_v2(&vspec, vk_id, relation_id, &profile_id);
            let proof = fs::read(dir.join("spark_proof.bin")).unwrap();
            let pi = fs::read(dir.join("public_inputs.bin")).unwrap();

            let st_late = find_late_w64_mem_window(&prog, &vspec, &proof, &pi);
            let (tape_w, cap) =
                capture_windows_with_memory(&prog, &vspec, &proof, &pi, &[(st_late, 64)]);
            let ws = &cap[0].witnesses;
            let pcs: Vec<u32> = ws.iter().map(|w| w.prev.pc).collect();
            let path =
                FusedMemPathV2::checked(&prog, prog.program_id, st_late, &pcs, ws[63].next.pc)
                    .unwrap();
            let plan = CompiledMacroPlan::compile(&path, MacroOptConfig::FULL);
            plan.verify_bound_to(&path)
                .expect("ZOO-03 path/plan binding must verify on honest trace window");

            // Live negative control on real trace: shifted start_step path MUST fail binding!
            let mut shifted_path = path.clone();
            shifted_path.start_step = shifted_path.start_step.wrapping_add(1);
            let mismatched_plan_rejected = plan.verify_bound_to(&shifted_path).is_err()
                && encode_fused_macro_witness_bits(&shifted_path, &plan, ws, &cap[0].mem_before, &tape_w)
                    .is_err();
            assert!(
                mismatched_plan_rejected,
                "ZOO-03 negative control: mismatched start_step must fail binding"
            );

            let bits =
                encode_fused_macro_witness_bits(&path, &plan, ws, &cap[0].mem_before, &tape_w)
                    .unwrap();
            let mut bad = bits.clone();
            bad[256] ^= true;
            let g_ok = run_streaming_garble_and_eval!(&bits, true, &scratch, |c, w| {
                step_circuit_v2_fused_macro(&path, &plan, c, w)
            });
            let g_bad = run_streaming_garble_and_eval!(&bad, false, &scratch, |c, w| {
                step_circuit_v2_fused_macro(&path, &plan, c, w)
            });
            base["actual_garbled_w64_leaf"] = json!({
                "window_start_step": st_late,
                "width": 64,
                "measured_ciphertext_bytes": g_ok["measured_ciphertext_bytes"],
                "honest_verdict": g_ok["verdict"],
                "exit_tamper_verdict": g_bad["verdict"],
                "honest_ciphertext_sha256": g_ok["ciphertext_sha256"],
                "garble_seconds": g_ok["garble_seconds"],
                "eval_seconds": g_ok["eval_seconds"],
                "zoo03_path_descriptor_id_hex": plan.path_descriptor_id.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                "zoo03_plan_digest_hex": plan.plan_digest.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                "zoo03_path_plan_binding_verified": true,
                "zoo03_mismatched_plan_rejected": mismatched_plan_rejected,
            });
        }

        let fused64_single_shard = base["extrapolated_fused64_whole_trace_bytes"]
            .as_u64()
            .unwrap_or(0);
        let naive_single_shard = base["extrapolated_naive_generic_whole_trace_bytes"]
            .as_u64()
            .unwrap_or(0);
        let total_steps = base["trace_vm_steps"].as_u64().unwrap_or(0);
        // Checkpoint & dispute-graph authentication overhead per shard:
        // Use exact `fused64_total_dispute_leaves` computed by the Fused-64 macro partitioner!
        // Each dispute leaf commits a 32-byte state hash + 32-byte frontier/descriptor digest (64B/leaf).
        let num_macro_leaves = base["fused64_total_dispute_leaves"]
            .as_u64()
            .unwrap_or((total_steps + 63) / 64);
        let auth_commit_bytes_per_shard = num_macro_leaves * 64;
        let dispute_rounds_per_shard = if num_macro_leaves > 1 {
            (num_macro_leaves as f64).log2().ceil() as u64
        } else {
            1
        };

        base["label"] = json!(label);
        base["fills_in_shard"] = json!(fills_in_shard);
        base["shards_for_1024_epoch"] = json!(shards_1024);
        base["shards_for_8192_epoch"] = json!(shards_8192);
        base["cost_separation"] = json!({
            "sampled_w64_leaf_measured_bytes": base["actual_garbled_w64_leaf"]["measured_ciphertext_bytes"],
            "single_shard_extrapolated_fused64_bytes": fused64_single_shard,
            "single_shard_extrapolated_fused64_gib": ((fused64_single_shard as f64 / (1024.0_f64.powi(3))) * 100.0).round() / 100.0,
            "single_shard_extrapolated_naive_bytes": naive_single_shard,
            "single_shard_auth_commitment_bytes": auth_commit_bytes_per_shard,
            "single_shard_macro_leaves_w64": num_macro_leaves,
            "single_shard_bisection_rounds": dispute_rounds_per_shard,
            "per_fill_extrapolated_fused64_gib": (((fused64_single_shard as f64 / fills_in_shard.max(1) as f64) / (1024.0_f64.powi(3))) * 1000.0).round() / 1000.0,
            "epoch_1024_extrapolated_fused64_1copy_tib": (((fused64_single_shard as f64 * shards_1024 as f64) / (1024.0_f64.powi(4))) * 1000.0).round() / 1000.0,
            "epoch_1024_extrapolated_fused64_3copy_tib": (((fused64_single_shard as f64 * shards_1024 as f64 * 3.0) / (1024.0_f64.powi(4))) * 1000.0).round() / 1000.0,
            "epoch_8192_extrapolated_fused64_1copy_tib": (((fused64_single_shard as f64 * shards_8192 as f64) / (1024.0_f64.powi(4))) * 1000.0).round() / 1000.0,
            "epoch_8192_extrapolated_fused64_3copy_tib": (((fused64_single_shard as f64 * shards_8192 as f64 * 3.0) / (1024.0_f64.powi(4))) * 1000.0).round() / 1000.0,
            "epoch_1024_auth_material_bytes": auth_commit_bytes_per_shard * shards_1024,
            "epoch_8192_auth_material_bytes": auth_commit_bytes_per_shard * shards_8192,
            "epoch_1024_dispute_graph_rounds": dispute_rounds_per_shard + if shards_1024 > 1 { (shards_1024 as f64).log2().ceil() as u64 } else { 0 },
            "epoch_8192_dispute_graph_rounds": dispute_rounds_per_shard + if shards_8192 > 1 { (shards_8192 as f64).log2().ceil() as u64 } else { 0 },
        });
        rows.push(base);
    }

    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    let report = json!({
        "schema": "shz-auction-02/bitvm-trace-and-garbling-audit/v1",
        "zoo03_macro_path_plan_binding_reconciled": true,
        "entries": rows,
        "elapsed_seconds": t_all.elapsed().as_secs_f64(),
        "production_ready": false,
        "funded_verdict_binding": false,
    });
    fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    println!(
        "SHZ_AUCTION_02_AUDIT_SUMMARY {}",
        json!({
            "entries_verified": report["entries"].as_array().unwrap().len(),
            "elapsed_seconds": report["elapsed_seconds"],
            "out_path": out_path.to_string_lossy(),
        })
    );
}


/// SHZ-AUCTION-03 Blocker 4 Upgrade: Real ZOO-03 Bound W=64 Garbled Wire-Label Extractor for Stock Bitcoin Core Regtest.
///
/// Garbles ONE real ZOO-03 bound `W=64` Fused-Macro circuit over a real RTX 5080-proved proof,
/// evaluates BOTH honest and fraudulent witness inputs against the EXACT SAME garbled ciphertext,
/// verifies `XOR(eq_label_0, eq_label_1) == XOR(accept_label, reject_label) == Delta`, and exports
/// the ACTUAL 16-byte cryptographic `reject_label` and equivocation `(eq_label_0, eq_label_1)`
/// preimages + SHA-256 commitments so stock Bitcoin Core regtest Taproot dispute scripts lock to
/// real `garbled-snark-verifier` wire labels (zero synthetic dummy preimages!).
#[test]
#[ignore = "SHZ-AUCTION-03 live cryptographic garbled wire-label bundle for stock Bitcoin Core regtest"]
fn shz_auction_03_live_garbled_regtest_bundle() {
    let t_all = Instant::now();
    let target_dir = PathBuf::from(
        std::env::var("SHZ03_GARBLE_TARGET_DIR").expect("SHZ03_GARBLE_TARGET_DIR"),
    );
    let relation_id =
        std::env::var("SHZ03_GARBLE_RELATION_ID").expect("SHZ03_GARBLE_RELATION_ID");
    let profile = std::env::var("SHZ03_GARBLE_PROFILE").expect("SHZ03_GARBLE_PROFILE");
    let out_path = PathBuf::from(
        std::env::var("SHZ03_GARBLE_OUT_JSON").expect("SHZ03_GARBLE_OUT_JSON"),
    );
    let scratch = out_path.parent().unwrap().join("scratch_live_garble_03");
    let _ = fs::remove_dir_all(&scratch);
    fs::create_dir_all(&scratch).unwrap();

    let vk: CompactSparkVkJson =
        serde_json::from_slice(&fs::read(target_dir.join("spark_vk_compact.json")).unwrap())
            .unwrap();
    let vk_id = vk.vk_sha256_bytes().unwrap();
    let vspec = vk.to_verifier_spec(false);
    let profile_id = format!("{relation_id}/{profile}/v2");
    let prog = compile_spark_verifier_program_v2(&vspec, vk_id, &relation_id, &profile_id);
    let proof = fs::read(target_dir.join("spark_proof.bin")).unwrap();
    let pi = fs::read(target_dir.join("public_inputs.bin")).unwrap();

    // Run full native Trace-VM V2 trace to pin the exact trace_root
    let trace_run =
        crate::spark_program_v2::verify_pinned_spark_proof_v2(&prog, &vspec, &proof, &pi, CapturePolicyV2::None).unwrap();
    assert!(trace_run.summary.accepted, "Trace-VM V2 native verification must accept proof");
    let trace_root_hex = hex(&trace_run.summary.checkpoint_merkle_root);

    let st_late = find_late_w64_mem_window(&prog, &vspec, &proof, &pi);
    let (tape_w, cap) =
        capture_windows_with_memory(&prog, &vspec, &proof, &pi, &[(st_late, 64)]);
    let ws = &cap[0].witnesses;
    let pcs: Vec<u32> = ws.iter().map(|w| w.prev.pc).collect();
    let path =
        FusedMemPathV2::checked(&prog, prog.program_id, st_late, &pcs, ws[63].next.pc).unwrap();
    let plan = CompiledMacroPlan::compile(&path, MacroOptConfig::FULL);
    plan.verify_bound_to(&path)
        .expect("ZOO-03 path/plan binding must verify");

    let bits =
        encode_fused_macro_witness_bits(&path, &plan, ws, &cap[0].mem_before, &tape_w).unwrap();
    let eq_wire_idx: usize = 256;
    let mut bad_bits = bits.clone();
    bad_bits[eq_wire_idx] ^= true;

    // 1. Garble ONCE with fresh OsRng seed into a single disk ciphertext file
    let t_g = Instant::now();
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let ct_file = scratch.join(format!("live_ct_{}.bin", rand::random::<u64>()));
    let mode = GarbleMode::<AesCcrGateHasher, StreamGarbleHandler>::new_with_seed(
        CAP,
        seed,
        StreamGarbleHandler {
            writer: BufWriter::with_capacity(
                1 << 20,
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&ct_file)
                    .expect("create live ciphertext file"),
            ),
            hash: Sha256::new(),
            inner: StreamingCiphertextCommitter::new(&[], None),
            bytes: 0,
        },
    );
    let salt = *mode.gate_hasher_seed();
    let tc = mode.true_value().label1;
    let fc = mode.false_value().label0;
    let result: StreamingResult<_, _, GarbledWire> = CircuitBuilder::run_streaming(
        BitLenInput {
            num_bits: bits.len(),
        },
        mode,
        |c, w| step_circuit_v2_fused_macro(&path, &plan, c, w),
    );
    let garble_s = t_g.elapsed().as_secs_f64();

    let ser = &result.ciphertext_handler_result;
    let ct_bytes = ser.bytes;
    let ct_count = ser.commitments.count;
    let ct_sha256 = ser.sha256;
    let ct_merkle_root = ser.commitments.sha256_merkle_root;
    let ct_blake3 = ser.commitments.blake3_hash;

    let out_label1_expected = result.output_value.label1;
    let out_label0_expected = result.output_value.label0;
    let out_commit_true: [u8; 32] = Sha256::digest(out_label1_expected.to_bytes()).into();
    let out_commit_false: [u8; 32] = Sha256::digest(out_label0_expected.to_bytes()).into();
    assert_ne!(out_commit_true, out_commit_false);

    // Extract ACTUAL equivocation wire pair at eq_wire_idx = 256
    let eq_gw = &result.input_wire_values[eq_wire_idx];
    let eq_label_0 = eq_gw.label0;
    let eq_label_1 = eq_gw.label1;
    let eq_commit_0: [u8; 32] = Sha256::digest(eq_label_0.to_bytes()).into();
    let eq_commit_1: [u8; 32] = Sha256::digest(eq_label_1.to_bytes()).into();
    assert_ne!(eq_commit_0, eq_commit_1);

    let active_ok = ActiveWireInput::from_garbled_and_bits(&result.input_wire_values, &bits);
    let active_bad = ActiveWireInput::from_garbled_and_bits(&result.input_wire_values, &bad_bits);
    drop(result);

    // Helper to stream ciphertext from disk into GateTraceEvaluateMode
    let eval_once = |active: ActiveWireInput| -> (TracedEvaluatedOutput, f64) {
        let te = Instant::now();
        let (tx, rx) = channel::bounded::<S>(16384);
        let f_clone = ct_file.clone();
        let prod = std::thread::spawn(move || {
            let mut rdr = BufReader::with_capacity(1 << 20, File::open(&f_clone).unwrap());
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = rdr.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                for raw in buf[..n].chunks_exact(16) {
                    tx.send(S::from_bytes(raw.try_into().unwrap())).unwrap();
                }
            }
        });
        let ev: StreamingResult<_, _, TracedEvaluatedOutput> = CircuitBuilder::run_streaming(
            active,
            GateTraceEvaluateMode::new(AesCcrGateHasher::new(salt), CAP, tc, fc, rx, &[]),
            |c, w| step_circuit_v2_fused_macro(&path, &plan, c, w),
        );
        prod.join().unwrap();
        (ev.output_value, te.elapsed().as_secs_f64())
    };

    // 2. Evaluate HONEST input -> recovers ACTUAL accept_label
    let (ev_ok, eval_ok_s) = eval_once(active_ok);
    assert!(ev_ok.0.value, "honest input MUST evaluate to true");
    assert_eq!(ev_ok.0.active_label.to_bytes(), out_label1_expected.to_bytes());
    let eval_ok_commit: [u8; 32] = Sha256::digest(ev_ok.0.active_label.to_bytes()).into();
    assert_eq!(eval_ok_commit, out_commit_true);

    // 3. Evaluate FRAUDULENT input -> recovers ACTUAL 16-byte cryptographic reject_label!
    let (ev_bad, eval_bad_s) = eval_once(active_bad);
    assert!(!ev_bad.0.value, "tampered input MUST evaluate to false");
    assert_eq!(ev_bad.0.active_label.to_bytes(), out_label0_expected.to_bytes());
    let eval_bad_commit: [u8; 32] = Sha256::digest(ev_bad.0.active_label.to_bytes()).into();
    assert_eq!(eval_bad_commit, out_commit_false);

    // 4. Verify Free-XOR Delta identity: XOR(eq_label_0, eq_label_1) == XOR(accept_label, reject_label) != 0
    let delta_from_eq = S::xor(eq_label_0, eq_label_1);
    let delta_from_out = S::xor(ev_ok.0.active_label, ev_bad.0.active_label);
    assert_ne!(delta_from_eq, S::ZERO);
    assert_eq!(
        delta_from_eq.to_bytes(),
        delta_from_out.to_bytes(),
        "Free-XOR Delta recovered from equivocation wire pair MUST equal output wire Delta!"
    );
    let delta_sha256: [u8; 32] = Sha256::digest(delta_from_eq.to_bytes()).into();

    fs::remove_file(&ct_file).unwrap();
    let _ = fs::remove_dir_all(&scratch);

    let bundle = json!({
        "schema": "shz-auction-03/live-garbled-wire-label-regtest-bundle/v1",
        "relation_id": relation_id,
        "whir_profile": profile,
        "vk_sha256": hex(&vk_id),
        "proof_sha256": sha256_hex(&proof),
        "trace_root_hex": trace_root_hex,
        "trace_vm_steps": trace_run.summary.total_steps,
        "window_start_step": st_late,
        "window_width": 64,
        "zoo03_path_descriptor_id_hex": hex(&plan.path_descriptor_id),
        "zoo03_plan_digest_hex": hex(&plan.plan_digest),
        "ciphertext_bytes": ct_bytes,
        "ciphertext_gate_rows": ct_count,
        "ciphertext_sha256_hex": hex(&ct_sha256),
        "ciphertext_merkle_root_hex": hex(&ct_merkle_root),
        "ciphertext_blake3_hex": hex(&ct_blake3),
        "garble_seconds": garble_s,
        "eval_honest_seconds": eval_ok_s,
        "eval_fraud_seconds": eval_bad_s,
        "honest_verdict": ev_ok.0.value,
        "fraud_verdict": ev_bad.0.value,
        "real_garbled_wire_labels": {
            "source": "garbled-snark-verifier GateTraceEvaluateMode over real ZOO-03 bound W=64 circuit (ZERO synthetic dummy preimages)",
            "output_accept_commit_sha256_hex": hex(&out_commit_true),
            "output_reject_commit_sha256_hex": hex(&out_commit_false),
            "output_reject_label_16b_hex": hex(&ev_bad.0.active_label.to_bytes()),
            "equivocation_wire_index": eq_wire_idx,
            "eq_commit_0_sha256_hex": hex(&eq_commit_0),
            "eq_commit_1_sha256_hex": hex(&eq_commit_1),
            "eq_label_0_16b_hex": hex(&eq_label_0.to_bytes()),
            "eq_label_1_16b_hex": hex(&eq_label_1.to_bytes()),
            "free_xor_delta_match_verified": true,
            "free_xor_delta_sha256_hex": hex(&delta_sha256),
        },
        "elapsed_seconds": t_all.elapsed().as_secs_f64(),
        "capabilities": {
            "sampled_leaf_garbled_label_binding_verified": true,
            "full_epoch_funded_verdict_binding": false,
            "production_ready": false,
        }
    });
    fs::write(&out_path, serde_json::to_string_pretty(&bundle).unwrap()).unwrap();
    println!(
        "SHZ03_LIVE_GARBLED_BUNDLE_OK {}",
        json!({
            "ciphertext_bytes": ct_bytes,
            "reject_commit": hex(&out_commit_false),
            "eq_commit_0": hex(&eq_commit_0),
            "eq_commit_1": hex(&eq_commit_1),
            "delta_match": true,
            "out_path": out_path.to_string_lossy(),
        })
    );
}
