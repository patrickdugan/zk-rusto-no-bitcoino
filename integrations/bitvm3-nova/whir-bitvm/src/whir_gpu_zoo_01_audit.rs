//! WHIR-GPU-ZOO-01: Authenticated Trace-VM V2 corpus survey, verifier-zoo parity,
//! 8-step & 32-step macro windows, local specialization checks (`SET_CONST_U0` &
//! `PROOF_READ_WORD`), and bounded actual serialized garbled ciphertext measurements.
//!
//! Test-only module (`#[cfg(test)]`). Reuses existing audited circuit APIs and
//! serialization helpers unchanged. Production verifier code & Cargo.lock untouched.

use super::*;
use super::trace08d_set_constant_local::{set_const_local, variant as set_const_variant, NEGATIVES as SET_NEGATIVES};
use super::trace08e_set_constant_macro::composed as composed_set_const_macro;
use super::trace08g_proof_read_local::{proof_read_local, variants as proof_read_variants};
use crate::{
    bitvm3::{
        ActiveWireInput, BitLenInput, CiphertextCommitResult, GateTraceEvaluateMode,
        StreamingCiphertextCommitter, TracedEvaluatedOutput,
    },
    spark_program_v2::{
        SHZ_K1_PROFILE_ID_V2, SHZ_K1_RELATION_ID_V2, compile_spark_verifier_program_v2,
        verify_pinned_spark_proof_v2, verify_pinned_spark_proof_v2_window,
    },
    trace_vm::{
        CompactSparkVkJson, ProofTapeTree, StepKind, decode_bincode_public_inputs_u32,
        frame_poseidon_spark_proof,
    },
    trace_vm_v2::{
        CapturePolicyV2, ProgramImageV2, StepWitnessV2, execute_program_v2_with_observer,
        instruction_op_signature_v2, verify_step_v2_native,
    },
};
use crossbeam::channel;
use garbled_snark_verifier::{
    AesCcrGateHasher, GarbleMode, GarbledWire, S,
    circuit::{CiphertextHandler, StreamingResult},
};
use rand::{RngCore, rngs::OsRng};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spartan_whir::{PoseidonProof, QuinticExtension as EF};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{BufWriter, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

const CAP: usize = 1 << 20;
const MAX_GARBLE_BYTES: usize = 200 * 1024 * 1024;
const PINNED_VK_SHA256: &str = "2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271";
const PINNED_PROGRAM_ID: &str = "f1a9174352fcebe64bd0cced6a47f05d075e2c8946b7f435609fc703863985d6";
const PINNED_CODE_ROOT: &str = "2ac9369ae9defeffdb95e43a0bed9847ffd44bf4bf1740d6ebde557567c7386d";

const KIND_NAMES: [&str; 6] = [
    "poseidon2-w16",
    "poseidon2-w24",
    "quintic-arith",
    "whir-fold",
    "merkle-opening",
    "mem-and-transcript",
];

const MEM_OP_NAMES: [&str; 15] = [
    "PROOF_READ_WORD",
    "PROOF_READ_AT",
    "MEM_LOAD",
    "MEM_STORE",
    "TR_OBSERVE_U0",
    "TR_SQUEEZE_U0",
    "TR_POW_CHECK",
    "ASSERT_U0_EQ_IMM",
    "ASSERT_U_EQ_MEM",
    "HALT",
    "SET_CONST_U0",
    "REG_ROUTE",
    "TR_SLOT_IO",
    "R_ALU",
    "BRANCH",
];

fn hex(x: &[u8]) -> String {
    x.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(x: &[u8]) -> String {
    hex(&Sha256::digest(x))
}

fn decode_proof_tape(
    spec: &crate::spark_verifier::SparkVerifierSpec,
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

fn eval_local_circuit(
    w: &StepWitnessV2,
    mode: &str,
    pin: Option<&PinnedV2RomInstruction>,
) -> (bool, u64) {
    let bits = encode_step_witness_v2_bits(&w.prev.state_hash(), &w.next.state_hash(), w);
    let r: StreamingResult<_, _, bool> = CircuitBuilder::run_streaming(
        PlainBitsInV2(bits),
        ExecuteMode::with_capacity(CAP),
        |c, v| match mode {
            "generic" => run_step_circuit_v2_by_kind(w.kind, c, v),
            "rom_pinned" => step_circuit_v2_mem_pinned_local(pin.expect("pin"), c, v),
            "candidate_set_const_u0" => set_const_local(pin.expect("pin"), c, v),
            "candidate_proof_read_word" => proof_read_local(pin.expect("pin"), c, v),
            other => panic!("unknown local mode {other}"),
        },
    );
    (r.output_value, r.gate_count.nonfree_gate_count())
}

#[derive(Default)]
struct ZooSerializedResult {
    commitments: CiphertextCommitResult,
    sha256: [u8; 32],
    bytes: u64,
}

struct ZooSerializedHandler {
    writer: BufWriter<File>,
    hash: Sha256,
    inner: StreamingCiphertextCommitter,
    bytes: u64,
}

impl CiphertextHandler for ZooSerializedHandler {
    type Result = ZooSerializedResult;
    fn handle(&mut self, ct: S) {
        let raw = ct.to_bytes();
        self.writer
            .write_all(&raw)
            .expect("write serialized ciphertext");
        self.hash.update(raw);
        self.inner.handle(ct);
        self.bytes += raw.len() as u64;
        assert!(self.bytes <= MAX_GARBLE_BYTES as u64);
    }
    fn finalize(mut self) -> ZooSerializedResult {
        self.writer.flush().expect("flush serialized ciphertext");
        ZooSerializedResult {
            commitments: self.inner.finalize(),
            sha256: self.hash.finalize().into(),
            bytes: self.bytes,
        }
    }
}

macro_rules! run_actual_garble_replay {
    ($bits:expr, $expected:expr, $scratch:expr, |$c:ident, $v:ident| $body:expr) => {{
        let bits: &[bool] = $bits;
        let expected: bool = $expected;
        let scratch: &Path = $scratch;
        let t = Instant::now();
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let file = scratch.join(format!("ct_{}.bin", rand::random::<u64>()));
        let mode = GarbleMode::<AesCcrGateHasher, ZooSerializedHandler>::new_with_seed(
            CAP,
            seed,
            ZooSerializedHandler {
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
            BitLenInput { num_bits: bits.len() },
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

        // Full serialized disk readback + SHA-256 / Blake3 / Merkle root verification!
        let mut data = Vec::with_capacity(nbytes as usize);
        File::open(&file)
            .unwrap()
            .take((MAX_GARBLE_BYTES + 1) as u64)
            .read_to_end(&mut data)
            .unwrap();
        assert_eq!(data.len() as u64, nbytes);
        assert!(data.len() <= MAX_GARBLE_BYTES);
        let actual: [u8; 32] = Sha256::digest(&data).into();
        assert_eq!(actual, digest);
        let mut inner = StreamingCiphertextCommitter::new(&[], None);
        for raw in data.chunks_exact(16) {
            inner.handle(S::from_bytes(raw.try_into().unwrap()));
        }
        let committed = inner.finalize();
        assert_eq!(committed.count, count);
        assert_eq!(committed.blake3_hash, b3);
        assert_eq!(committed.sha256_merkle_root, root);
        drop(committed);
        fs::remove_file(&file).unwrap();

        let eval_timer = Instant::now();
        let (tx, rx) = channel::bounded::<S>(16384);
        let producer = std::thread::spawn(move || {
            for raw in data.chunks_exact(16) {
                tx.send(S::from_bytes(raw.try_into().unwrap())).unwrap();
            }
        });
        let out: StreamingResult<_, _, TracedEvaluatedOutput> = CircuitBuilder::run_streaming(
            active,
            GateTraceEvaluateMode::new(AesCcrGateHasher::new(salt), CAP, tc, fc, rx, &[]),
            |$c, $v| $body,
        );
        producer.join().unwrap();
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
            "same_process_fixture": true,
            "garble_seconds": garble_seconds,
            "evaluate_seconds": eval_timer.elapsed().as_secs_f64(),
            "total_seconds": t.elapsed().as_secs_f64(),
        })
    }};
}

fn load_shz_k1_program(vk_compact_path: &Path) -> (crate::spark_verifier::SparkVerifierSpec, ProgramImageV2, [u8; 32]) {
    let vk: CompactSparkVkJson =
        serde_json::from_slice(&fs::read(vk_compact_path).expect("read compact vk")).unwrap();
    let vk_id = vk.vk_sha256_bytes().unwrap();
    assert_eq!(hex(&vk_id), PINNED_VK_SHA256, "VK SHA-256 pin mismatch");
    let spec = vk.to_verifier_spec(false);
    let prog = compile_spark_verifier_program_v2(
        &spec,
        vk_id,
        SHZ_K1_RELATION_ID_V2,
        SHZ_K1_PROFILE_ID_V2,
    );
    assert_eq!(hex(&prog.program_id), PINNED_PROGRAM_ID, "program_id pin mismatch");
    assert_eq!(hex(&prog.descriptor.code_root), PINNED_CODE_ROOT, "code_root pin mismatch");
    (spec, prog, vk_id)
}

#[test]
#[ignore = "WHIR-GPU-ZOO-01 full corpus Trace-VM V2 reference survey"]
fn whir_gpu_zoo_01_corpus_trace_v2_survey() {
    let t_all = Instant::now();
    let run_root = PathBuf::from(std::env::var("WHIR_ZOO_RUN_ROOT").expect("WHIR_ZOO_RUN_ROOT"));
    let out_dir = PathBuf::from(std::env::var("WHIR_ZOO_OUT_DIR").expect("WHIR_ZOO_OUT_DIR"));
    fs::create_dir_all(&out_dir).unwrap();

    let batches_dir = run_root.join("batches");
    let first_vk = batches_dir.join("zoo_1r_00/shard-000/spark_vk_compact.json");
    let (spec, prog, _vk_id) = load_shz_k1_program(&first_vk);

    let mut batch_dirs: Vec<PathBuf> = fs::read_dir(&batches_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_dir() && p.join("verified.json").is_file())
        .collect();
    batch_dirs.sort();

    let mut rows: Vec<Value> = Vec::new();
    let mut distinct_trace_roots = BTreeSet::new();
    let mut agg_kind_hist = [0u64; 6];
    let mut agg_mem_op_hist = [0u64; 15];
    let mut agg_op_sigs: BTreeMap<String, u64> = BTreeMap::new();
    let mut union_rom_pcs: BTreeSet<u32> = BTreeSet::new();

    for bdir in &batch_dirs {
        let ver: Value = serde_json::from_slice(&fs::read(bdir.join("verified.json")).unwrap()).unwrap();
        let run_name = ver["run_name"].as_str().unwrap().to_owned();
        let fixture_id = ver["fixture_id"].as_str().unwrap().to_owned();
        let family = ver["semantic_family"].as_str().unwrap().to_owned();
        let split = ver["split"].as_str().unwrap().to_owned();
        let backend = ver["prover_backend"].as_str().unwrap().to_owned();
        let obs_kind = ver["observation_kind"].as_str().unwrap().to_owned();
        let shard_count = ver["shard_cold_verifies"].as_array().unwrap().len();

        for s_idx in 0..shard_count {
            let sdir = bdir.join(format!("shard-{s_idx:03}"));
            let proof = fs::read(sdir.join("spark_proof.bin")).unwrap();
            let pi = fs::read(sdir.join("public_inputs.bin")).unwrap();
            let proof_sha = sha256_hex(&proof);
            let pi_sha = sha256_hex(&pi);

            let t0 = Instant::now();
            let (pub_u32, tape) = decode_proof_tape(&spec, &proof, &pi).unwrap();
            let mut mem_ops = [0u64; 15];
            let mut op_sigs: BTreeMap<(u8, u8, u8), u64> = BTreeMap::new();
            let mut rom_pcs: BTreeSet<u32> = BTreeSet::new();

            let run = execute_program_v2_with_observer(
                &prog,
                &pub_u32,
                &tape,
                CapturePolicyV2::None,
                |inst, hdr, _regs, _mem| {
                    rom_pcs.insert(hdr.pc);
                    if inst.kind == 5 && (inst.sub_op as usize) < 15 {
                        mem_ops[inst.sub_op as usize] += 1;
                    }
                    let sig = instruction_op_signature_v2(inst);
                    *op_sigs.entry(sig).or_insert(0) += 1;
                    Ok(())
                },
            )
            .expect("Trace-VM V2 execution must succeed");
            let elapsed = t0.elapsed().as_secs_f64();

            assert!(run.summary.accepted, "Trace-VM V2 rejected {run_name}/shard-{s_idx:03}");
            assert!(run.summary.halted);
            assert!(run.summary.acc_ok);
            assert_eq!(run.summary.native_self_check_failures, 0);
            assert_eq!(run.summary.final_proof_cursor, run.summary.expected_proof_len);
            assert_eq!(hex(&run.summary.program_id), PINNED_PROGRAM_ID);
            assert_eq!(hex(&run.summary.code_root), PINNED_CODE_ROOT);

            let trace_root = hex(&run.summary.checkpoint_merkle_root);
            distinct_trace_roots.insert(trace_root.clone());
            for k in 0..6 {
                agg_kind_hist[k] += run.summary.step_counts[k];
            }
            for op in 0..15 {
                agg_mem_op_hist[op] += mem_ops[op];
            }
            for &pc in &rom_pcs {
                union_rom_pcs.insert(pc);
            }
            let sig_map: BTreeMap<String, u64> = op_sigs
                .iter()
                .map(|(&(k, sub, var), &cnt)| {
                    let key = format!("{k}:{sub}:{var}");
                    *agg_op_sigs.entry(key.clone()).or_insert(0) += cnt;
                    (key, cnt)
                })
                .collect();

            let kind_hist_map: BTreeMap<&str, u64> = KIND_NAMES
                .iter()
                .enumerate()
                .map(|(i, &name)| (name, run.summary.step_counts[i]))
                .collect();
            let mem_op_map: BTreeMap<&str, u64> = MEM_OP_NAMES
                .iter()
                .enumerate()
                .map(|(i, &name)| (name, mem_ops[i]))
                .collect();

            rows.push(json!({
                "run_name": run_name,
                "fixture_id": fixture_id,
                "shard_index": s_idx,
                "semantic_family": family,
                "split": split,
                "prover_backend": backend,
                "observation_kind": obs_kind,
                "proof_sha256": proof_sha,
                "public_inputs_sha256": pi_sha,
                "proof_bytes": proof.len(),
                "vk_sha256": PINNED_VK_SHA256,
                "program_id": PINNED_PROGRAM_ID,
                "code_root": PINNED_CODE_ROOT,
                "statement_vk_root": hex(&run.summary.statement_vk_root),
                "proof_tape_root": hex(&run.summary.proof_tape_root),
                "trace_root": trace_root,
                "total_steps": run.summary.total_steps,
                "accepted": run.summary.accepted,
                "halted": run.summary.halted,
                "acc_ok": run.summary.acc_ok,
                "native_self_check_failures": run.summary.native_self_check_failures,
                "distinct_rom_pcs_executed": rom_pcs.len(),
                "distinct_canonical_opcode_signatures": op_sigs.len(),
                "kind_histogram": kind_hist_map,
                "mem_opcode_histogram": mem_op_map,
                "canonical_opcode_signature_histogram": sig_map,
                "trace_vm_seconds": elapsed,
            }));
        }
    }

    // Also survey the separate experimental/sha256-conservation-micro/v1 profile!
    let mut micro_rows: Vec<Value> = Vec::new();
    let mut micro_program_info = json!(null);
    let micro_root = run_root.join("experimental_micro");
    if micro_root.is_dir() {
        let m_vk_path = micro_root.join("exp_micro_00/spark_vk_compact.json");
        if m_vk_path.is_file() {
            let m_vk: CompactSparkVkJson =
                serde_json::from_slice(&fs::read(&m_vk_path).unwrap()).unwrap();
            let m_vk_id = m_vk.vk_sha256_bytes().unwrap();
            let m_spec = m_vk.to_verifier_spec(false);
            let m_prog = compile_spark_verifier_program_v2(
                &m_spec,
                m_vk_id,
                "experimental/sha256-conservation-micro/v1",
                "exp_micro_r1_f6_4_p16-116b-johnson/v1",
            );
            micro_program_info = json!({
                "relation_id": "experimental/sha256-conservation-micro/v1",
                "profile_id": "exp_micro_r1_f6_4_p16-116b-johnson/v1",
                "vk_sha256": hex(&m_vk_id),
                "program_id": hex(&m_prog.program_id),
                "code_root": hex(&m_prog.descriptor.code_root),
                "code_len": m_prog.descriptor.code_len,
                "expected_framed_proof_words": m_prog.descriptor.expected_framed_proof_words,
                "num_io": m_prog.descriptor.num_io,
            });
            for name in ["exp_micro_00", "exp_micro_01", "exp_micro_02", "exp_micro_03", "exp_micro_00_cpu"] {
                let md = micro_root.join(name);
                if !md.join("spark_proof.bin").is_file() {
                    continue;
                }
                let proof = fs::read(md.join("spark_proof.bin")).unwrap();
                let pi = fs::read(md.join("public_inputs.bin")).unwrap();
                let t0 = Instant::now();
                let (pub_u32, tape) = decode_proof_tape(&m_spec, &proof, &pi).unwrap();
                let mut rom_pcs = BTreeSet::new();
                let mut sigs = BTreeSet::new();
                let run = execute_program_v2_with_observer(
                    &m_prog,
                    &pub_u32,
                    &tape,
                    CapturePolicyV2::None,
                    |inst, hdr, _, _| {
                        rom_pcs.insert(hdr.pc);
                        sigs.insert(instruction_op_signature_v2(inst));
                        Ok(())
                    },
                )
                .expect("Trace-VM V2 on experimental micro must succeed");
                assert!(run.summary.accepted);
                assert_eq!(run.summary.native_self_check_failures, 0);
                micro_rows.push(json!({
                    "fixture_id": name,
                    "vk_sha256": hex(&m_vk_id),
                    "program_id": hex(&m_prog.program_id),
                    "code_root": hex(&m_prog.descriptor.code_root),
                    "proof_sha256": sha256_hex(&proof),
                    "public_inputs_sha256": sha256_hex(&pi),
                    "proof_bytes": proof.len(),
                    "trace_root": hex(&run.summary.checkpoint_merkle_root),
                    "total_steps": run.summary.total_steps,
                    "accepted": run.summary.accepted,
                    "distinct_rom_pcs_executed": rom_pcs.len(),
                    "distinct_canonical_opcode_signatures": sigs.len(),
                    "step_counts": run.summary.step_counts,
                    "trace_vm_seconds": t0.elapsed().as_secs_f64(),
                }));
            }
        }
    }

    let report = json!({
        "schema": "whir-gpu-zoo-01/trace-v2-corpus-survey/v1",
        "shz_k1_program": {
            "relation_id": SHZ_K1_RELATION_ID_V2,
            "profile_id": SHZ_K1_PROFILE_ID_V2,
            "vk_sha256": PINNED_VK_SHA256,
            "program_id": PINNED_PROGRAM_ID,
            "code_root": PINNED_CODE_ROOT,
            "code_len": prog.descriptor.code_len,
            "expected_framed_proof_words": prog.descriptor.expected_framed_proof_words,
            "num_io": prog.descriptor.num_io,
        },
        "total_shz_k1_proofs_verified": rows.len(),
        "all_shz_k1_accepted": rows.iter().all(|r| r["accepted"] == true),
        "distinct_trace_roots": distinct_trace_roots.len(),
        "union_distinct_rom_pcs_executed": union_rom_pcs.len(),
        "union_distinct_canonical_opcode_signatures": agg_op_sigs.len(),
        "aggregate_kind_histogram": KIND_NAMES.iter().enumerate().map(|(i,&n)|(n, agg_kind_hist[i])).collect::<BTreeMap<_,_>>(),
        "aggregate_mem_opcode_histogram": MEM_OP_NAMES.iter().enumerate().map(|(i,&n)|(n, agg_mem_op_hist[i])).collect::<BTreeMap<_,_>>(),
        "aggregate_canonical_opcode_signatures": agg_op_sigs,
        "min_total_steps": rows.iter().map(|r| r["total_steps"].as_u64().unwrap()).min(),
        "max_total_steps": rows.iter().map(|r| r["total_steps"].as_u64().unwrap()).max(),
        "total_seconds": t_all.elapsed().as_secs_f64(),
        "shz_k1_proofs": rows,
        "experimental_micro_program": micro_program_info,
        "experimental_micro_proofs": micro_rows,
    });

    let out_path = out_dir.join("trace_v2_corpus_survey.json");
    fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    println!(
        "ZOO_TRACE_SURVEY_SUMMARY {}",
        json!({
            "total_shz_k1_proofs_verified": report["total_shz_k1_proofs_verified"],
            "distinct_trace_roots": report["distinct_trace_roots"],
            "union_distinct_rom_pcs_executed": report["union_distinct_rom_pcs_executed"],
            "union_distinct_canonical_opcode_signatures": report["union_distinct_canonical_opcode_signatures"],
            "min_total_steps": report["min_total_steps"],
            "max_total_steps": report["max_total_steps"],
            "experimental_micro_proofs_verified": micro_rows.len(),
            "experimental_micro_steps": micro_rows.first().and_then(|r| r["total_steps"].as_u64()),
            "total_seconds": report["total_seconds"],
            "out_path": out_path.to_string_lossy(),
        })
    );
}

#[test]
#[ignore = "WHIR-GPU-ZOO-01 native-to-circuit parity, 8/32-step macros, and SET_CONST_U0 / PROOF_READ_WORD local candidates"]
fn whir_gpu_zoo_01_parity_macros_and_local_candidates() {
    let t_all = Instant::now();
    let run_root = PathBuf::from(std::env::var("WHIR_ZOO_RUN_ROOT").expect("WHIR_ZOO_RUN_ROOT"));
    let out_dir = PathBuf::from(std::env::var("WHIR_ZOO_OUT_DIR").expect("WHIR_ZOO_OUT_DIR"));
    fs::create_dir_all(&out_dir).unwrap();

    let batches_dir = run_root.join("batches");
    let (spec, prog, _vk_id) =
        load_shz_k1_program(&batches_dir.join("zoo_1r_00/shard-000/spark_vk_compact.json"));

    let panel_cases = [
        ("zoo_1r_00", "shard-000", "F01_balanced_par", "calibration", "gpu"),
        ("zoo_1r_00_cpu_parity", "shard-000", "F01_balanced_par", "calibration", "cpu"),
        ("zoo_1r_05", "shard-000", "F06_heldout_stress_fees", "held_out", "gpu"),
        ("zoo_8r_03", "shard-007", "F08_heldout_mixed_batch", "held_out", "gpu"),
    ];

    let mut panel_results: Vec<Value> = Vec::new();
    let mut total_positive_checks: u64 = 0;
    let mut total_negative_checks: u64 = 0;

    for (batch_name, shard_name, family, split, backend) in panel_cases {
        let t_case = Instant::now();
        let sdir = batches_dir.join(batch_name).join(shard_name);
        let proof = fs::read(sdir.join("spark_proof.bin")).unwrap();
        let pi = fs::read(sdir.join("public_inputs.bin")).unwrap();
        let proof_sha = sha256_hex(&proof);
        let pi_sha = sha256_hex(&pi);

        // Pass 1: FirstOfEachOpcodeSignature (captures all 6 kinds, all 15 memory opcodes, and all distinct ROM opcode-signature sites)
        let run = verify_pinned_spark_proof_v2(
            &prog,
            &spec,
            &proof,
            &pi,
            CapturePolicyV2::FirstOfEachOpcodeSignature,
        )
        .unwrap();
        assert!(run.summary.accepted);
        assert_eq!(run.summary.native_self_check_failures, 0);
        let total_steps = run.summary.total_steps;
        let trace_root = hex(&run.summary.checkpoint_merkle_root);

        let captured_sig_sites: BTreeSet<u32> =
            run.captured_witnesses.iter().map(|w| w.prev.step_index).collect();
        let distinct_sig_pcs: BTreeSet<u32> =
            run.captured_witnesses.iter().map(|w| w.prev.pc).collect();

        // Find maximal-diversity 32-step trace window using run.step_kinds (searching across full trace!)
        let mut best32_kinds = 0usize;
        let mut best32_start = 0u32;
        let step_kinds = &run.step_kinds;
        let probe_stride = (total_steps / 2000).max(1);
        for base in (0..total_steps.saturating_sub(32)).step_by(probe_stride) {
            let mut mask = 0u8;
            for off in 0..32 {
                mask |= 1u8 << (step_kinds[base + off] as u8);
            }
            let cnt = mask.count_ones() as usize;
            if cnt > best32_kinds {
                best32_kinds = cnt;
                best32_start = base as u32;
                if cnt == 6 {
                    break;
                }
            }
        }

        // Earliest witness for each of the 20 core zoo coverage keys (5 non-mem kinds + 15 mem opcodes)
        let mut selected: BTreeMap<(u8, u8), StepWitnessV2> = BTreeMap::new();
        for w in run.captured_witnesses {
            let kind = w.kind as u8;
            let key = (kind, if kind == 5 { w.inst.sub_op } else { 0 });
            assert_eq!(w.prev.state_hash(), run.checkpoint_hashes[w.prev.step_index as usize]);
            assert_eq!(w.next.state_hash(), run.checkpoint_hashes[w.prev.step_index as usize + 1]);
            match selected.get(&key) {
                Some(old) if old.prev.step_index <= w.prev.step_index => {}
                _ => {
                    selected.insert(key, w);
                }
            }
        }
        drop(run.checkpoint_hashes);
        drop(run.step_kinds);
        let expected_keys: BTreeSet<_> = (0u8..5).map(|k| (k, 0)).chain((0u8..15).map(|op| (5, op))).collect();
        assert_eq!(selected.keys().copied().collect::<BTreeSet<_>>(), expected_keys);

        let mut sites: Vec<(&str, StepWitnessV2)> = selected.into_values().map(|w| ("coverage", w)).collect();

        // Pass 2: Preselected late-trace positions floor(total_steps * k / 9) for k=1..8
        let late: BTreeSet<u32> = (1usize..=8).map(|k| (total_steps * k / 9) as u32).collect();
        assert_eq!(late.len(), 8);
        for idx in &late {
            assert!(!captured_sig_sites.contains(idx));
            assert!(*idx >= 40);
        }
        let tail = verify_pinned_spark_proof_v2(
            &prog,
            &spec,
            &proof,
            &pi,
            CapturePolicyV2::CaptureSteps(late.clone()),
        )
        .unwrap();
        assert!(tail.summary.accepted);
        assert_eq!(hex(&tail.summary.checkpoint_merkle_root), trace_root);
        for w in tail.captured_witnesses {
            assert_eq!(w.prev.state_hash(), tail.checkpoint_hashes[w.prev.step_index as usize]);
            assert_eq!(w.next.state_hash(), tail.checkpoint_hashes[w.prev.step_index as usize + 1]);
            sites.push(("late", w));
        }
        drop(tail.checkpoint_hashes);
        drop(tail.step_kinds);
        assert_eq!(sites.len(), 28);

        // Run ZOO-FIXTURES-01 parity (generic + ROM-pinned) on all 28 sites!
        let mut zoo_rows: Vec<Value> = Vec::new();
        for (selection, w) in &sites {
            let pin = if w.kind == StepKind::MemAndTranscript {
                Some(PinnedV2RomInstruction::checked_memory(&prog, prog.program_id, w.prev.pc).unwrap())
            } else {
                None
            };
            let mut bad_step = w.clone();
            bad_step.next.step_index ^= 1;
            let mut bad_path = w.clone();
            bad_path.code_path[0][0] ^= 1;
            let variants = [("honest", w, true), ("successor_step", &bad_step, false), ("code_path", &bad_path, false)];
            let mut arms = Vec::new();
            for mode in ["generic", "rom_pinned"] {
                if mode == "rom_pinned" && pin.is_none() {
                    continue;
                }
                let mut gate_count = None;
                let mut controls = Vec::new();
                for (name, v, valid) in variants {
                    let native = verify_step_v2_native(&v.prev.state_hash(), &v.next.state_hash(), v);
                    assert_eq!(native, valid, "native parity {batch_name} {} {name}", w.prev.step_index);
                    let (verdict, count) = eval_local_circuit(v, mode, pin.as_ref());
                    assert_eq!(verdict, valid, "circuit parity {batch_name} {mode} {} {name}", w.prev.step_index);
                    if let Some(old) = gate_count {
                        assert_eq!(old, count, "gate invariance");
                    } else {
                        gate_count = Some(count);
                    }
                    if valid { total_positive_checks += 1; } else { total_negative_checks += 1; }
                    controls.push(json!({"name": name, "expected": valid, "native": native, "verdict": verdict}));
                }
                let count = gate_count.unwrap();
                arms.push(json!({"mode": mode, "nonfree": count, "estimated_ciphertext_bytes": 16 * count, "controls": controls}));
            }
            zoo_rows.push(json!({
                "selection": selection,
                "step": w.prev.step_index,
                "pc": w.prev.pc,
                "kind": w.kind as u8,
                "opcode": w.inst.sub_op,
                "arms": arms,
            }));
        }

        // Pass 3: 8-step macro windows [0..8) & [32..40), 32-step memory-macro span [0..32),
        // AND specialized local candidates SET_CONST_U0 (steps 1,3,5,7) + PROOF_READ_WORD (steps 34,39)!
        let win0_40 = verify_pinned_spark_proof_v2_window(&prog, &spec, &proof, &pi, 0, 40).unwrap();
        assert!(win0_40.summary.accepted);
        assert_eq!(hex(&win0_40.summary.checkpoint_merkle_root), trace_root);
        let by_step: BTreeMap<u32, StepWitnessV2> = win0_40
            .captured_witnesses
            .into_iter()
            .map(|w| (w.prev.step_index, w))
            .collect();

        // 3a. SET_CONST_U0 local candidate on steps [1, 3, 5, 7] (all 16 named variants)
        let mut set_const_rows = Vec::new();
        for step_idx in [1u32, 3, 5, 7] {
            let w = &by_step[&step_idx];
            assert_eq!(w.inst.sub_op, MTV2_SET_CONST_U0);
            let pin = PinnedV2RomInstruction::checked_memory(&prog, prog.program_id, w.prev.pc).unwrap();
            let mut counts = None;
            let mut pos = 0u64;
            let mut neg = 0u64;
            for name in ["honest", "sticky_false"].into_iter().chain(SET_NEGATIVES) {
                let x = set_const_variant(w, name);
                let expected = matches!(name, "honest" | "sticky_false");
                let native = verify_step_v2_native(&x.prev.state_hash(), &x.next.state_hash(), &x);
                let base = eval_local_circuit(&x, "rom_pinned", Some(&pin));
                let cand = eval_local_circuit(&x, "candidate_set_const_u0", Some(&pin));
                assert_eq!(native, expected);
                assert_eq!(base.0, expected);
                assert_eq!(cand.0, expected);
                let pair = (base.1, cand.1);
                if let Some(old) = counts { assert_eq!(old, pair); } else { counts = Some(pair); }
                if expected { pos += 1; total_positive_checks += 2; } else { neg += 1; total_negative_checks += 2; }
            }
            let (base_nf, cand_nf) = counts.unwrap();
            assert_eq!(base_nf, 2_489_380);
            assert_eq!(cand_nf, 492_002);
            set_const_rows.push(json!({
                "step": step_idx, "pc": w.prev.pc, "opcode": MTV2_SET_CONST_U0,
                "baseline_rom_pinned_nonfree": base_nf, "candidate_nonfree": cand_nf,
                "estimated_baseline_bytes": 16 * base_nf, "estimated_candidate_bytes": 16 * cand_nf,
                "positive_variants_passed": pos, "negative_variants_rejected": neg,
            }));
        }

        // 3b. PROOF_READ_WORD local candidate on steps [34, 39] (all 37 named variants including offsets/bounds/noncanonical)
        let mut proof_read_rows = Vec::new();
        for step_idx in [34u32, 39] {
            let w = &by_step[&step_idx];
            assert_eq!(w.inst.sub_op, MTV2_PROOF_READ_WORD);
            let pin = PinnedV2RomInstruction::checked_memory(&prog, prog.program_id, w.prev.pc).unwrap();
            let mut counts = None;
            let mut pos = 0u64;
            let mut neg = 0u64;
            for (name, x, expected) in proof_read_variants(w) {
                let native = verify_step_v2_native(&x.prev.state_hash(), &x.next.state_hash(), &x);
                let base = eval_local_circuit(&x, "rom_pinned", Some(&pin));
                let cand = eval_local_circuit(&x, "candidate_proof_read_word", Some(&pin));
                assert_eq!(native, expected, "proof_read native {step_idx} {name}");
                assert_eq!(base.0, expected, "proof_read base {step_idx} {name}");
                assert_eq!(cand.0, expected, "proof_read cand {step_idx} {name}");
                let pair = (base.1, cand.1);
                if let Some(old) = counts { assert_eq!(old, pair); } else { counts = Some(pair); }
                if expected { pos += 1; total_positive_checks += 2; } else { neg += 1; total_negative_checks += 2; }
            }
            let (base_nf, cand_nf) = counts.unwrap();
            assert_eq!(base_nf, 2_489_380);
            assert_eq!(cand_nf, 1_209_706);
            proof_read_rows.push(json!({
                "step": step_idx, "pc": w.prev.pc, "opcode": MTV2_PROOF_READ_WORD,
                "baseline_rom_pinned_nonfree": base_nf, "candidate_nonfree": cand_nf,
                "estimated_baseline_bytes": 16 * base_nf, "estimated_candidate_bytes": 16 * cand_nf,
                "positive_variants_passed": pos, "negative_variants_rejected": neg,
            }));
        }

        // 3c. Representative 8-step macro windows [0..8) and [32..40) (baseline vs SET_CONST_U0 macro)
        let mut macro_8step = Vec::new();
        let stride = step_circuit_v2_input_bits(StepKind::MemAndTranscript);
        for start in [0u32, 32] {
            let ws: Vec<StepWitnessV2> = (start..start + 8).map(|i| by_step[&i].clone()).collect();
            let pcs: Vec<u32> = ws.iter().map(|w| w.prev.pc).collect();
            let path = CheckedV2MemPath::checked(&prog, prog.program_id, start, &pcs, ws[7].next.pc).unwrap();
            let honest = encode_v2_mem_path_bits(&ws).unwrap();
            let mut endpoint = honest.clone();
            endpoint[7 * stride + 256] ^= true;
            let mut interior = honest.clone();
            interior[stride] ^= true;

            let mut arm_counts = [0u64; 2];
            for (ci, cand) in [false, true].into_iter().enumerate() {
                for (cname, bits, exp) in [("honest", &honest, true), ("terminal_endpoint", &endpoint, false), ("interior_boundary", &interior, false)] {
                    let r: StreamingResult<_, _, bool> = CircuitBuilder::run_streaming(
                        PlainBitsInV2(bits.clone()),
                        ExecuteMode::with_capacity(CAP),
                        |c, w| composed_set_const_macro(&path, cand, c, w),
                    );
                    assert_eq!(r.output_value, exp, "macro8 start={start} cand={cand} {cname}");
                    let nf = r.gate_count.nonfree_gate_count();
                    if arm_counts[ci] == 0 { arm_counts[ci] = nf; } else { assert_eq!(arm_counts[ci], nf); }
                    if exp { total_positive_checks += 1; } else { total_negative_checks += 1; }
                }
            }
            if start == 0 {
                assert_eq!(arm_counts[0], 10_293_259);
                assert_eq!(arm_counts[1], 3_269_563);
            } else {
                assert_eq!(arm_counts[0], 8_274_971);
                assert_eq!(arm_counts[1], 8_274_971);
            }
            macro_8step.push(json!({
                "window_start": start,
                "window_len": 8,
                "descriptor_id": hex(&path.descriptor_id()),
                "baseline_shared_nonfree": arm_counts[0],
                "candidate_set_const_macro_nonfree": arm_counts[1],
                "estimated_baseline_bytes": 16 * arm_counts[0],
                "estimated_candidate_bytes": 16 * arm_counts[1],
                "controls_passed": ["honest", "terminal_endpoint", "interior_boundary"],
            }));
        }

        // 3d. Representative 32-step windows:
        // (i) 32-step contiguous memory-macro span [0..32) = 4 consecutive 8-step linked CheckedV2MemPath blocks!
        let mut blocks_32_mem = Vec::new();
        let mut total_32_base = 0u64;
        let mut total_32_cand = 0u64;
        for blk in 0..4u32 {
            let st = blk * 8;
            let ws: Vec<StepWitnessV2> = (st..st + 8).map(|i| by_step[&i].clone()).collect();
            if blk > 0 {
                assert_eq!(
                    by_step[&(st - 1)].next.state_hash(),
                    ws[0].prev.state_hash(),
                    "32-step inter-block checkpoint continuity"
                );
            }
            let pcs: Vec<u32> = ws.iter().map(|w| w.prev.pc).collect();
            let path = CheckedV2MemPath::checked(&prog, prog.program_id, st, &pcs, ws[7].next.pc).unwrap();
            let honest = encode_v2_mem_path_bits(&ws).unwrap();
            let mut bad_end = honest.clone();
            bad_end[7 * stride + 256] ^= true;
            let rb: StreamingResult<_, _, bool> = CircuitBuilder::run_streaming(
                PlainBitsInV2(honest.clone()),
                ExecuteMode::with_capacity(CAP),
                |c, w| composed_set_const_macro(&path, false, c, w),
            );
            let rc: StreamingResult<_, _, bool> = CircuitBuilder::run_streaming(
                PlainBitsInV2(honest),
                ExecuteMode::with_capacity(CAP),
                |c, w| composed_set_const_macro(&path, true, c, w),
            );
            let rc_bad: StreamingResult<_, _, bool> = CircuitBuilder::run_streaming(
                PlainBitsInV2(bad_end),
                ExecuteMode::with_capacity(CAP),
                |c, w| composed_set_const_macro(&path, true, c, w),
            );
            assert!(rb.output_value && rc.output_value && !rc_bad.output_value);
            total_positive_checks += 2;
            total_negative_checks += 1;
            let b_nf = rb.gate_count.nonfree_gate_count();
            let c_nf = rc.gate_count.nonfree_gate_count();
            total_32_base += b_nf;
            total_32_cand += c_nf;
            blocks_32_mem.push(json!({
                "block_index": blk, "start": st, "len": 8,
                "descriptor_id": hex(&path.descriptor_id()),
                "baseline_nonfree": b_nf, "candidate_nonfree": c_nf,
            }));
        }

        // (ii) 32-step diverse multi-kind window starting at best32_start!
        let div32 = verify_pinned_spark_proof_v2_window(
            &prog,
            &spec,
            &proof,
            &pi,
            best32_start,
            best32_start + 32,
        )
        .unwrap();
        assert!(div32.summary.accepted);
        assert_eq!(hex(&div32.summary.checkpoint_merkle_root), trace_root);
        let mut div32_kind_counts = [0u32; 6];
        let mut div32_nonfree_sum = 0u64;
        for w in &div32.captured_witnesses {
            div32_kind_counts[w.kind as usize] += 1;
            assert!(verify_step_v2_native(&w.prev.state_hash(), &w.next.state_hash(), w));
            let (ok, nf) = eval_local_circuit(w, "generic", None);
            assert!(ok);
            let mut bad = w.clone();
            bad.next.step_index ^= 1;
            let (bad_ok, nf2) = eval_local_circuit(&bad, "generic", None);
            assert!(!bad_ok && nf == nf2);
            div32_nonfree_sum += nf;
            total_positive_checks += 1;
            total_negative_checks += 1;
        }

        panel_results.push(json!({
            "batch_name": batch_name,
            "shard_name": shard_name,
            "semantic_family": family,
            "split": split,
            "prover_backend": backend,
            "proof_sha256": proof_sha,
            "public_inputs_sha256": pi_sha,
            "trace_root": trace_root,
            "reference_steps": total_steps,
            "first_signature_site_count": captured_sig_sites.len(),
            "first_signature_distinct_rom_pcs": distinct_sig_pcs.len(),
            "late_indices": late,
            "zoo_28_sites": zoo_rows,
            "local_candidate_set_const_u0": set_const_rows,
            "local_candidate_proof_read_word": proof_read_rows,
            "macro_8step_windows": macro_8step,
            "macro_32step_mem_span": {
                "window_start": 0,
                "window_len": 32,
                "blocks": blocks_32_mem,
                "sum_baseline_nonfree": total_32_base,
                "sum_candidate_nonfree": total_32_cand,
                "estimated_baseline_bytes": 16 * total_32_base,
                "estimated_candidate_bytes": 16 * total_32_cand,
            },
            "window_32step_diverse_kinds": {
                "window_start": best32_start,
                "window_len": 32,
                "distinct_kinds": best32_kinds,
                "kind_counts": KIND_NAMES.iter().enumerate().map(|(i,&n)|(n, div32_kind_counts[i])).collect::<BTreeMap<_,_>>(),
                "sum_generic_nonfree": div32_nonfree_sum,
                "estimated_generic_bytes": 16 * div32_nonfree_sum,
                "all_32_honest_and_negative_passed": true,
            },
            "seconds": t_case.elapsed().as_secs_f64(),
        }));
    }

    let report = json!({
        "schema": "whir-gpu-zoo-01/parity-macros-specializations/v1",
        "program_id": PINNED_PROGRAM_ID,
        "code_root": PINNED_CODE_ROOT,
        "vk_sha256": PINNED_VK_SHA256,
        "panel_count": panel_results.len(),
        "total_positive_checks": total_positive_checks,
        "total_negative_checks": total_negative_checks,
        "all_passed": true,
        "actual_ciphertext_measured": false,
        "production_relation_changed": false,
        "seconds": t_all.elapsed().as_secs_f64(),
        "panel": panel_results,
    });
    let out_path = out_dir.join("trace_v2_parity_macros_specializations.json");
    fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    println!(
        "ZOO_PARITY_SUMMARY {}",
        json!({
            "panel_count": panel_results.len(),
            "total_positive_checks": total_positive_checks,
            "total_negative_checks": total_negative_checks,
            "seconds": report["seconds"],
            "out_path": out_path.to_string_lossy(),
        })
    );
}

#[test]
#[ignore = "WHIR-GPU-ZOO-01 bounded actual serialized garbled ciphertext measurements (fresh OsRng)"]
fn whir_gpu_zoo_01_bounded_actual_garbling() {
    let t_all = Instant::now();
    let run_root = PathBuf::from(std::env::var("WHIR_ZOO_RUN_ROOT").expect("WHIR_ZOO_RUN_ROOT"));
    let out_dir = PathBuf::from(std::env::var("WHIR_ZOO_OUT_DIR").expect("WHIR_ZOO_OUT_DIR"));
    let scratch = PathBuf::from(std::env::var("WHIR_ZOO_SCRATCH").expect("WHIR_ZOO_SCRATCH"));
    fs::create_dir_all(&out_dir).unwrap();
    fs::create_dir_all(&scratch).unwrap();

    let batches_dir = run_root.join("batches");
    let (spec, prog, _vk_id) =
        load_shz_k1_program(&batches_dir.join("zoo_1r_00/shard-000/spark_vk_compact.json"));

    let mut all_digests: BTreeSet<String> = BTreeSet::new();

    // -----------------------------------------------------------------------
    // Panel A: Full 35-arm zoo panel (5 non-mem kinds + 15 generic mem + 15 ROM-pinned mem)
    //          x 2 controls (honest + successor_step) = 70 fresh garblings on held-out zoo_1r_05 GPU!
    // -----------------------------------------------------------------------
    let f5_dir = batches_dir.join("zoo_1r_05/shard-000");
    let f5_proof = fs::read(f5_dir.join("spark_proof.bin")).unwrap();
    let f5_pi = fs::read(f5_dir.join("public_inputs.bin")).unwrap();
    let f5_run = verify_pinned_spark_proof_v2(
        &prog,
        &spec,
        &f5_proof,
        &f5_pi,
        CapturePolicyV2::FirstOfEachOpcodeSignature,
    )
    .unwrap();
    assert!(f5_run.summary.accepted);
    let f5_trace_root = hex(&f5_run.summary.checkpoint_merkle_root);
    let f5_total_steps = f5_run.summary.total_steps;
    let f5_step_counts = f5_run.summary.step_counts;

    let mut selected: BTreeMap<(u8, u8), StepWitnessV2> = BTreeMap::new();
    for w in f5_run.captured_witnesses {
        let kind = w.kind as u8;
        let key = (kind, if kind == 5 { w.inst.sub_op } else { 0 });
        match selected.get(&key) {
            Some(old) if old.prev.step_index <= w.prev.step_index => {}
            _ => {
                selected.insert(key, w);
            }
        }
    }
    drop(f5_run.checkpoint_hashes);
    drop(f5_run.step_kinds);
    assert_eq!(selected.len(), 20);

    let mut panel_a_rows = Vec::new();
    let mut panel_a_measured_bytes: u64 = 0;
    let mut panel_a_estimated_bytes: u64 = 0;
    let mut generic_kind_measured: BTreeMap<u8, u64> = BTreeMap::new();

    for w in selected.into_values() {
        let pin = if w.kind == StepKind::MemAndTranscript {
            Some(PinnedV2RomInstruction::checked_memory(&prog, prog.program_id, w.prev.pc).unwrap())
        } else {
            None
        };
        let mut bad_step = w.clone();
        bad_step.next.step_index ^= 1;
        let variants = [("honest", &w, true), ("successor_step", &bad_step, false)];
        let mut arms = Vec::new();
        for mode in ["generic", "rom_pinned"] {
            if mode == "rom_pinned" && pin.is_none() {
                continue;
            }
            let mut controls = Vec::new();
            let mut plain_nf = None;
            for (cname, v, valid) in variants {
                let native = verify_step_v2_native(&v.prev.state_hash(), &v.next.state_hash(), v);
                let (pv, nf) = eval_local_circuit(v, mode, pin.as_ref());
                assert_eq!(native, valid);
                assert_eq!(pv, valid);
                if let Some(old) = plain_nf { assert_eq!(old, nf); } else { plain_nf = Some(nf); }
                let bits = encode_step_witness_v2_bits(&v.prev.state_hash(), &v.next.state_hash(), v);
                let mut g = if mode == "rom_pinned" {
                    let p = pin.as_ref().unwrap();
                    run_actual_garble_replay!(&bits, valid, &scratch, |c, wires| step_circuit_v2_mem_pinned_local(p, c, wires))
                } else {
                    let k = v.kind;
                    run_actual_garble_replay!(&bits, valid, &scratch, |c, wires| run_step_circuit_v2_by_kind(k, c, wires))
                };
                let d = g["ciphertext_sha256"].as_str().unwrap().to_owned();
                assert!(all_digests.insert(d), "fresh OsRng ciphertext digest must be unique");
                let mbytes = g["measured_ciphertext_bytes"].as_u64().unwrap();
                panel_a_measured_bytes += mbytes;
                panel_a_estimated_bytes += 16 * nf;
                g["name"] = json!(cname);
                g["native"] = json!(native);
                g["plain_verdict"] = json!(pv);
                controls.push(g);
            }
            let nf = plain_nf.unwrap();
            let mb0 = controls[0]["measured_ciphertext_bytes"].as_u64().unwrap();
            let mb1 = controls[1]["measured_ciphertext_bytes"].as_u64().unwrap();
            assert_eq!(mb0, mb1, "ciphertext byte invariance");
            if mode == "generic" {
                generic_kind_measured.entry(w.kind as u8).or_insert(mb0);
            }
            arms.push(json!({
                "mode": mode,
                "plain_nonfree_gates": nf,
                "estimated_ciphertext_bytes": 16 * nf,
                "measured_ciphertext_bytes_per_garbling": mb0,
                "controls": controls,
            }));
        }
        panel_a_rows.push(json!({
            "step": w.prev.step_index,
            "pc": w.prev.pc,
            "kind": w.kind as u8,
            "kind_name": KIND_NAMES[w.kind as usize],
            "opcode": w.inst.sub_op,
            "opcode_name": if w.kind == StepKind::MemAndTranscript { MEM_OP_NAMES[w.inst.sub_op as usize] } else { "N/A" },
            "arms": arms,
        }));
    }

    // -----------------------------------------------------------------------
    // Panel B: Standalone actual garbling of specialized local candidates
    //          SET_CONST_U0 (step 1) and PROOF_READ_WORD (step 34) on BOTH
    //          zoo_1r_00 (calibration) and zoo_1r_05 (held_out) vs generic & ROM-pinned baselines!
    // -----------------------------------------------------------------------
    let mut panel_b_rows = Vec::new();
    for (bname, family, split) in [
        ("zoo_1r_00", "F01_balanced_par", "calibration"),
        ("zoo_1r_05", "F06_heldout_stress_fees", "held_out"),
    ] {
        let sdir = batches_dir.join(bname).join("shard-000");
        let proof = fs::read(sdir.join("spark_proof.bin")).unwrap();
        let pi = fs::read(sdir.join("public_inputs.bin")).unwrap();
        let win = verify_pinned_spark_proof_v2_window(&prog, &spec, &proof, &pi, 0, 40).unwrap();
        assert!(win.summary.accepted);
        let by: BTreeMap<u32, StepWitnessV2> = win
            .captured_witnesses
            .into_iter()
            .map(|w| (w.prev.step_index, w))
            .collect();

        for (op_label, step_idx, cand_mode) in [
            ("SET_CONST_U0", 1u32, "candidate_set_const_u0"),
            ("PROOF_READ_WORD", 34u32, "candidate_proof_read_word"),
        ] {
            let w = &by[&step_idx];
            let pin = PinnedV2RomInstruction::checked_memory(&prog, prog.program_id, w.prev.pc).unwrap();
            let mut bad_step = w.clone();
            bad_step.next.step_index ^= 1;
            let mut arms = Vec::new();
            for mode in ["generic", "rom_pinned", cand_mode] {
                let mut controls = Vec::new();
                let mut plain_nf = None;
                for (cname, v, valid) in [("honest", w, true), ("successor_step", &bad_step, false)] {
                    let native = verify_step_v2_native(&v.prev.state_hash(), &v.next.state_hash(), v);
                    let (pv, nf) = eval_local_circuit(v, mode, Some(&pin));
                    assert_eq!(native, valid);
                    assert_eq!(pv, valid);
                    if let Some(old) = plain_nf { assert_eq!(old, nf); } else { plain_nf = Some(nf); }
                    let bits = encode_step_witness_v2_bits(&v.prev.state_hash(), &v.next.state_hash(), v);
                    let mut g = match mode {
                        "generic" => run_actual_garble_replay!(&bits, valid, &scratch, |c, wires| run_step_circuit_v2_by_kind(StepKind::MemAndTranscript, c, wires)),
                        "rom_pinned" => run_actual_garble_replay!(&bits, valid, &scratch, |c, wires| step_circuit_v2_mem_pinned_local(&pin, c, wires)),
                        "candidate_set_const_u0" => run_actual_garble_replay!(&bits, valid, &scratch, |c, wires| set_const_local(&pin, c, wires)),
                        "candidate_proof_read_word" => run_actual_garble_replay!(&bits, valid, &scratch, |c, wires| proof_read_local(&pin, c, wires)),
                        _ => unreachable!(),
                    };
                    let d = g["ciphertext_sha256"].as_str().unwrap().to_owned();
                    assert!(all_digests.insert(d), "unique ciphertext digest");
                    g["name"] = json!(cname);
                    g["native"] = json!(native);
                    g["plain_verdict"] = json!(pv);
                    controls.push(g);
                }
                let nf = plain_nf.unwrap();
                let mb = controls[0]["measured_ciphertext_bytes"].as_u64().unwrap();
                assert_eq!(mb, controls[1]["measured_ciphertext_bytes"].as_u64().unwrap());
                arms.push(json!({
                    "mode": mode,
                    "plain_nonfree_gates": nf,
                    "estimated_ciphertext_bytes": 16 * nf,
                    "measured_ciphertext_bytes_per_garbling": mb,
                    "controls": controls,
                }));
            }
            panel_b_rows.push(json!({
                "fixture_id": bname,
                "semantic_family": family,
                "split": split,
                "proof_sha256": sha256_hex(&proof),
                "trace_root": hex(&win.summary.checkpoint_merkle_root),
                "opcode_name": op_label,
                "step": step_idx,
                "pc": w.prev.pc,
                "arms": arms,
            }));
        }
    }

    // -----------------------------------------------------------------------
    // Panel C: 8-step macro actual garbling on fresh calibration proof zoo_1r_00 GPU (window [0..8))
    // -----------------------------------------------------------------------
    let f0_dir = batches_dir.join("zoo_1r_00/shard-000");
    let f0_proof = fs::read(f0_dir.join("spark_proof.bin")).unwrap();
    let f0_pi = fs::read(f0_dir.join("public_inputs.bin")).unwrap();
    let f0_win = verify_pinned_spark_proof_v2_window(&prog, &spec, &f0_proof, &f0_pi, 0, 8).unwrap();
    let f0_by: BTreeMap<u32, StepWitnessV2> = f0_win
        .captured_witnesses
        .into_iter()
        .map(|w| (w.prev.step_index, w))
        .collect();
    let ws0: Vec<StepWitnessV2> = (0..8u32).map(|i| f0_by[&i].clone()).collect();
    let pcs0: Vec<u32> = ws0.iter().map(|w| w.prev.pc).collect();
    let path0 = CheckedV2MemPath::checked(&prog, prog.program_id, 0, &pcs0, ws0[7].next.pc).unwrap();
    let stride = step_circuit_v2_input_bits(StepKind::MemAndTranscript);
    let honest_m = encode_v2_mem_path_bits(&ws0).unwrap();
    let mut bad_end_m = honest_m.clone();
    bad_end_m[7 * stride + 256] ^= true;

    let mut panel_c_arms = Vec::new();
    for (label, cand) in [("baseline_shared_macro_8step", false), ("candidate_set_const_macro_8step", true)] {
        let mut controls = Vec::new();
        let plain_r: StreamingResult<_, _, bool> = CircuitBuilder::run_streaming(
            PlainBitsInV2(honest_m.clone()),
            ExecuteMode::with_capacity(CAP),
            |c, w| composed_set_const_macro(&path0, cand, c, w),
        );
        let nf = plain_r.gate_count.nonfree_gate_count();
        for (cname, bits, exp) in [("honest", &honest_m, true), ("terminal_endpoint", &bad_end_m, false)] {
            let mut g = run_actual_garble_replay!(bits, exp, &scratch, |c, w| composed_set_const_macro(&path0, cand, c, w));
            let d = g["ciphertext_sha256"].as_str().unwrap().to_owned();
            assert!(all_digests.insert(d), "unique macro digest");
            g["name"] = json!(cname);
            controls.push(g);
        }
        let mb = controls[0]["measured_ciphertext_bytes"].as_u64().unwrap();
        assert_eq!(mb, controls[1]["measured_ciphertext_bytes"].as_u64().unwrap());
        panel_c_arms.push(json!({
            "mode": label,
            "plain_nonfree_gates": nf,
            "estimated_ciphertext_bytes": 16 * nf,
            "measured_ciphertext_bytes_per_garbling": mb,
            "controls": controls,
        }));
    }

    // Separate linear projection field (explicitly marked as projection, NEVER mixed with measured bytes!)
    let linear_generic_whole_trace_projection_bytes: u64 = (0..6u8)
        .map(|k| f5_step_counts[k as usize].saturating_mul(*generic_kind_measured.get(&k).unwrap_or(&0)))
        .sum();
    let max_single_generic_kind_bytes = generic_kind_measured.values().copied().max().unwrap_or(0);

    // Ensure scratch dir has zero residual ciphertext files
    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0, "scratch must be clean after garbling");

    let report = json!({
        "schema": "whir-gpu-zoo-01/bounded-actual-garbling/v1",
        "program_id": PINNED_PROGRAM_ID,
        "code_root": PINNED_CODE_ROOT,
        "vk_sha256": PINNED_VK_SHA256,
        "fresh_os_rng_randomness": true,
        "total_fresh_garblings_executed": all_digests.len(),
        "all_verified_full_ciphertext_and_output_commitment": true,
        "panel_a_35arm_heldout_zoo_1r_05": {
            "fixture_id": "zoo_1r_05",
            "semantic_family": "F06_heldout_stress_fees",
            "split": "held_out",
            "proof_sha256": sha256_hex(&f5_proof),
            "public_inputs_sha256": sha256_hex(&f5_pi),
            "trace_root": f5_trace_root,
            "reference_steps": f5_total_steps,
            "sites": 20,
            "arms": 35,
            "fresh_garblings": 70,
            "sum_measured_ciphertext_bytes_70_runs": panel_a_measured_bytes,
            "sum_estimated_ciphertext_bytes_70_runs": panel_a_estimated_bytes,
            "rows": panel_a_rows,
        },
        "panel_b_local_candidates_set_const_and_proof_read": {
            "fresh_garblings": 24,
            "rows": panel_b_rows,
        },
        "panel_c_macro_8step_zoo_1r_00": {
            "fixture_id": "zoo_1r_00",
            "semantic_family": "F01_balanced_par",
            "split": "calibration",
            "proof_sha256": sha256_hex(&f0_proof),
            "trace_root": hex(&f0_win.summary.checkpoint_merkle_root),
            "descriptor_id": hex(&path0.descriptor_id()),
            "fresh_garblings": 4,
            "arms": panel_c_arms,
        },
        "total_setup_projections_separate": {
            "scope": "Separate linear projections from measured single-step costs; NOT whole-proof garbled execution or funded setup measurement",
            "max_single_generic_step_measured_bytes": max_single_generic_kind_bytes,
            "linear_whole_trace_unspecialized_generic_bytes_projection": linear_generic_whole_trace_projection_bytes,
            "interactive_bisection_single_disputed_leaf_max_bytes": max_single_generic_kind_bytes,
        },
        "total_garbling_and_eval_seconds": t_all.elapsed().as_secs_f64(),
        "production_ready": false,
        "funded_verdict_binding": false,
    });

    let out_path = out_dir.join("trace_v2_actual_garbling.json");
    fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    println!(
        "ZOO_GARBLING_SUMMARY {}",
        json!({
            "total_fresh_garblings_executed": all_digests.len(),
            "panel_a_measured_bytes_70_runs": panel_a_measured_bytes,
            "panel_a_estimated_bytes_70_runs": panel_a_estimated_bytes,
            "panel_b_rows": panel_b_rows.len(),
            "panel_c_baseline_bytes": panel_c_arms[0]["measured_ciphertext_bytes_per_garbling"],
            "panel_c_candidate_bytes": panel_c_arms[1]["measured_ciphertext_bytes_per_garbling"],
            "total_seconds": report["total_garbling_and_eval_seconds"],
            "out_path": out_path.to_string_lossy(),
        })
    );
}
