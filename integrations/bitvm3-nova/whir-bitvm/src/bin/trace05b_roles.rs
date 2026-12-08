//! WHIR-TRACE-05B Gate G1: Separated-Role All-Real V2 Garbling & Independent Challenger Derivation.
//!
//! Enforces strict OS-process & directory isolation across roles:
//! - `scan-windows`: scans the independently CPU-verified GPU proof trace for fresh multi-kind
//!   8-step and 32-step windows (distinct from TRACE-05A's `1_006_760`).
//! - `operator-prepare-window`: Operator-private process; captures `W` real V2 steps (`W=8` or `32`),
//!   garbles ALL `W` actual steps (zero synthetic leaves), keeps secrets in `--private-dir`, and
//!   publishes ONLY public phase-1 commitments + real V2 DA bundle into `--public-dir`.
//! - `challenger-select`: Challenger-only process; reads ONLY `--public-dir`, emits unpredictable
//!   cut-and-choose selection nonces, saves Evaluator state in `--challenger-dir`.
//! - `operator-open`: Operator-private process; opens `n - k` revealed seeds, streams finalized
//!   ciphertexts to disk (`256 KiB` RAM buffer), and publishes ONLY the single active input label
//!   per wire matching Operator's asserted bits (NEVER output labels, NEVER finalized seeds, NEVER `Delta`).
//! - `challenger-derive`: Challenger-only process (post-funding, NEVER accepts `--private-dir`);
//!   verifies pinned `program_id`/`code_root`/`vk`/`profile`, independently replays V2 ISA on
//!   `public_da/window_da_bundle.bin` to discover corrupted step `j*`, verifies CnC regarbling,
//!   authenticates every active input label against `InputCommitmentTree`, verifies streamed
//!   ciphertext Blake3 + SHA-256 Merkle root, evaluates via CPU-only `GateTraceEvaluateMode`, and
//!   independently derives the 16-byte `reject_label` fraud witness.
//! - `operator-honest-reclaim`: Evaluates an honest leaf to derive the 16-byte `accept_label`
//!   matching `output_commit_true` for post-`CSV_CLAIM` honest defense.

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

use crossbeam::channel;
use garbled_snark_verifier::{
    AesCcrGateHasher, Blake3AccumulatingHash, EvaluatedWire, GarbleMode, GarbledWire, S,
    Sha256LabelCommitHasher, WireId,
    circuit::{CircuitBuilder, StreamingMode, StreamingResult},
    cut_and_choose::{
        Config as CnCConfig, Seed,
        vanilla::{CommitPhaseOne, CommitPhaseTwo, Evaluator, Garbler},
    },
};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use whir_bitvm::{
    bitvm3::{
        ActiveWireInput, BitLenInput, CT_MERKLE_CHUNK_SIZE, GateTraceEvaluateMode,
        InputCommitmentTree, StreamingCiphertextCommitter, TracedEvaluatedOutput,
        label_preimage_be, merkle_prove_from_leaves, merkle_root_from_leaves,
    },
    spark_program_v2::{
        SHZ_K1_PROFILE_ID_V2, SHZ_K1_RELATION_ID_V2, compile_spark_verifier_program_v2,
        verify_pinned_spark_proof_v2,
    },
    trace_step_circuits_v2::{
        encode_step_witness_v2_bits, run_step_circuit_v2_by_kind, step_circuit_v2_input_bits,
    },
    trace_vm::{CompactSparkVkJson, StepKind},
    trace_vm_v2::{CapturePolicyV2, StepWitnessV2, verify_step_v2_native},
};

const CAP: usize = 1 << 20;
const PINNED_VK_SHA256: &str = "2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271";
const PINNED_PROGRAM_ID_V2: &str = "f1a9174352fcebe64bd0cced6a47f05d075e2c8946b7f435609fc703863985d6";
const PINNED_CODE_ROOT_V2: &str = "2ac9369ae9defeffdb95e43a0bed9847ffd44bf4bf1740d6ebde557567c7386d";

type GsvCommit1 = CommitPhaseOne<AesCcrGateHasher, Sha256LabelCommitHasher>;
type GsvCommit2 = CommitPhaseTwo<Sha256LabelCommitHasher>;
type GsvGarbler = Garbler<BitLenInput, AesCcrGateHasher>;
type GsvEvaluator = Evaluator<BitLenInput, AesCcrGateHasher, Sha256LabelCommitHasher>;

fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex_vec(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err(format!("odd hex len {}", s.len()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| format!("hex: {e}")))
        .collect()
}

fn unhex_exact<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let v = unhex_vec(s)?;
    v.try_into()
        .map_err(|v: Vec<u8>| format!("expected {N} bytes, got {}", v.len()))
}

fn sha256_bytes(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn peak_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:") {
                    return rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0)
                        .saturating_mul(1024);
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn current_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    return rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0)
                        .saturating_mul(1024);
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

#[derive(Default)]
struct FileAudit {
    reads: Vec<String>,
    writes: Vec<String>,
}

impl FileAudit {
    fn record_read(&mut self, p: &Path) {
        self.reads.push(p.file_name().and_then(|x| x.to_str()).unwrap_or("?").to_owned());
    }
    fn record_write(&mut self, p: &Path) {
        self.writes.push(p.file_name().and_then(|x| x.to_str()).unwrap_or("?").to_owned());
    }
    fn to_json(&self, role: &str, allowed_roots: &[&str]) -> Value {
        json!({
            "role": role,
            "pid": std::process::id(),
            "allowed_roots": allowed_roots,
            "files_read_count": self.reads.len(),
            "files_written_count": self.writes.len(),
            "files_read": self.reads,
            "files_written": self.writes,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StepDaRecord {
    rel_idx: usize,
    step_index: u32,
    pc: u32,
    step_kind: String,
    step_kind_code: u8,
    sibling_commit: [u8; 32],
    witness: StepWitnessV2,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WindowDaBundleV1 {
    schema: String,
    source_proof_fixture: String,
    source_proof_sha256: [u8; 32],
    program_id: [u8; 32],
    code_root: [u8; 32],
    vk_sha256: [u8; 32],
    profile_id: String,
    proof_tape_root: [u8; 32],
    statement_vk_root: [u8; 32],
    committed_root: [u8; 32],
    total_trace_steps: u32,
    window_start: u32,
    window_len: usize,
    /// Chained window checkpoint hashes `C[0..=W]` asserted by Operator.
    /// `C[j]` is prev_state_hash for step `j`, `C[j+1]` is claimed_next_state_hash for step `j`.
    window_checkpoints: Vec<[u8; 32]>,
    steps: Vec<StepDaRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OpenedLeafBundle {
    commit2: Vec<GsvCommit2>,
    revealed: Vec<(usize, Seed)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ActiveInputLabelsFile {
    rel_idx: usize,
    step_kind_code: u8,
    fin_idx: usize,
    num_bits: usize,
    /// ONLY the single active `(bit, active_label_be_16B)` per wire matching Operator's assertion.
    /// Inactive labels and `Delta` are NEVER stored here.
    active_wires: Vec<(bool, [u8; 16])>,
}

fn step_kind_from_code(code: u8) -> Result<StepKind, String> {
    match code {
        0 => Ok(StepKind::Poseidon2W16),
        1 => Ok(StepKind::Poseidon2W24),
        2 => Ok(StepKind::QuinticArith),
        3 => Ok(StepKind::WhirFold),
        4 => Ok(StepKind::MerkleOpening),
        5 => Ok(StepKind::MemAndTranscript),
        other => Err(format!("invalid step_kind_code {other}")),
    }
}

fn hash_ct_chunk_local(chunk_idx: usize, cts: &[[u8; 16]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00u8]);
    h.update((chunk_idx as u64).to_le_bytes());
    h.update((cts.len() as u32).to_le_bytes());
    for ct in cts {
        h.update(ct);
    }
    h.finalize().into()
}

#[allow(clippy::too_many_arguments)]
fn compute_step_bind_preimage_v5b(
    session_id: &[u8; 32],
    funding_txid_le: &[u8; 32],
    funding_vout: u32,
    program_id: &[u8; 32],
    code_root: &[u8; 32],
    vk_sha256: &[u8; 32],
    profile_id: &str,
    proof_tape_root: &[u8; 32],
    statement_vk_root: &[u8; 32],
    committed_root: &[u8; 32],
    window_start: u32,
    window_len: u32,
    rel_idx: u32,
    step_kind_code: u8,
    prev_sh: &[u8; 32],
    claimed_next_sh: &[u8; 32],
    ct_merkle_root: &[u8; 32],
    input_commits_merkle_root: &[u8; 32],
    sibling_commit: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"WHIR-TRACE-05B/step-bind/v1");
    h.update(session_id);
    h.update(funding_txid_le);
    h.update(funding_vout.to_le_bytes());
    h.update(program_id);
    h.update(code_root);
    h.update(vk_sha256);
    h.update(profile_id.as_bytes());
    h.update(proof_tape_root);
    h.update(statement_vk_root);
    h.update(committed_root);
    h.update(window_start.to_le_bytes());
    h.update(window_len.to_le_bytes());
    h.update(rel_idx.to_le_bytes());
    h.update([step_kind_code]);
    h.update(prev_sh);
    h.update(claimed_next_sh);
    h.update(ct_merkle_root);
    h.update(input_commits_merkle_root);
    h.update(sibling_commit);
    h.finalize().into()
}

/// Load & independently CPU-verify the pinned GPU-generated SHZ k=1 proof fixture,
/// executing the V2 Trace-VM ONCE with the caller's `CapturePolicyV2`.
fn load_and_run_verified_gpu_proof_fixture(
    fixture_dir: &Path,
    policy: CapturePolicyV2,
) -> Result<
    (
        whir_bitvm::trace_vm_v2::ProgramImageV2,
        whir_bitvm::trace_vm_v2::TraceRunV2,
        [u8; 32],
        [u8; 32],
    ),
    String,
> {
    let compact_vk_path = fixture_dir.join("spark_vk_compact.json");
    let pi_bin_path = fixture_dir.join("shard0_public_inputs.bin");
    let proof_bin_path = fixture_dir.join("shard0_gpu_proof.bin");

    let compact_vk: CompactSparkVkJson = serde_json::from_slice(
        &fs::read(&compact_vk_path).map_err(|e| format!("read spark_vk_compact.json: {e}"))?,
    )
    .map_err(|e| format!("parse compact_vk: {e}"))?;
    let vk_sha = compact_vk.vk_sha256_bytes()?;
    if hex_bytes(&vk_sha) != PINNED_VK_SHA256 {
        return Err(format!(
            "VK SHA-256 mismatch: expected {PINNED_VK_SHA256}, got {}",
            hex_bytes(&vk_sha)
        ));
    }
    let spec = compact_vk.to_verifier_spec(false);
    let program = compile_spark_verifier_program_v2(
        &spec,
        vk_sha,
        SHZ_K1_RELATION_ID_V2,
        SHZ_K1_PROFILE_ID_V2,
    );
    if hex_bytes(&program.program_id) != PINNED_PROGRAM_ID_V2 {
        return Err(format!(
            "program_id mismatch: expected {PINNED_PROGRAM_ID_V2}, got {}",
            hex_bytes(&program.program_id)
        ));
    }
    if hex_bytes(&program.descriptor.code_root) != PINNED_CODE_ROOT_V2 {
        return Err(format!(
            "code_root mismatch: expected {PINNED_CODE_ROOT_V2}, got {}",
            hex_bytes(&program.descriptor.code_root)
        ));
    }
    let pi_bytes = fs::read(&pi_bin_path).map_err(|e| format!("read pi_bin: {e}"))?;
    let proof_bytes = fs::read(&proof_bin_path).map_err(|e| format!("read proof_bin: {e}"))?;
    let proof_sha = sha256_bytes(&proof_bytes);

    // Single-pass independent CPU V2 verifier check + requested witness capture on the pinned GPU proof
    let v_run = verify_pinned_spark_proof_v2(&program, &spec, &proof_bytes, &pi_bytes, policy)?;
    if !v_run.summary.accepted || v_run.summary.native_self_check_failures != 0 {
        return Err("pinned GPU proof failed independent CPU V2 verification".to_owned());
    }
    Ok((program, v_run, vk_sha, proof_sha))
}

fn parse_args(args: &[String]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        if let Some(k) = args[i].strip_prefix("--") {
            if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                map.insert(k.to_owned(), args[i + 1].clone());
                i += 2;
            } else {
                map.insert(k.to_owned(), "true".to_owned());
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    map
}

fn req_arg<'a>(m: &'a BTreeMap<String, String>, k: &str) -> Result<&'a str, String> {
    m.get(k)
        .map(String::as_str)
        .ok_or_else(|| format!("missing required --{k}"))
}

fn cmd_scan_windows(args: &BTreeMap<String, String>) -> Result<(), String> {
    let fixture_dir = PathBuf::from(req_arg(args, "fixture-dir")?);
    let probe_starts: [u32; 8] = [
        200,
        25_000,
        250_000,
        1_500_000,
        3_000_000,
        5_000_000,
        6_500_000,
        7_050_000,
    ];
    let mut cap = BTreeSet::new();
    for &st in &probe_starts {
        for off in 0..256u32 {
            cap.insert(st + off);
        }
    }
    let (_program, run, _vk_sha, proof_sha) =
        load_and_run_verified_gpu_proof_fixture(&fixture_dir, CapturePolicyV2::CaptureSteps(cap))?;
    let mut by_step: BTreeMap<u32, StepKind> = BTreeMap::new();
    for w in &run.captured_witnesses {
        by_step.insert(w.prev.step_index, w.kind);
    }

    let mut best8: (usize, u32, Vec<String>) = (0, 0, vec![]);
    let mut best32: (usize, u32, Vec<String>) = (0, 0, vec![]);
    for &st in &probe_starts {
        for off in 0..=(256 - 8) {
            let s = st + off as u32;
            let mut kinds = BTreeSet::new();
            let mut seq = Vec::new();
            let mut ok = true;
            for k in 0..8u32 {
                if let Some(sk) = by_step.get(&(s + k)) {
                    kinds.insert(sk.name().to_owned());
                    seq.push(sk.name().to_owned());
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && kinds.len() > best8.0 {
                best8 = (kinds.len(), s, seq);
            }
        }
        for off in 0..=(256 - 32) {
            let s = st + off as u32;
            let mut kinds = BTreeSet::new();
            let mut counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut ok = true;
            for k in 0..32u32 {
                if let Some(sk) = by_step.get(&(s + k)) {
                    kinds.insert(sk.name().to_owned());
                    *counts.entry(sk.name().to_owned()).or_default() += 1;
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && kinds.len() > best32.0 {
                let summary: Vec<String> = counts.into_iter().map(|(k, v)| format!("{k}:{v}")).collect();
                best32 = (kinds.len(), s, summary);
            }
        }
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "source_proof_sha256": hex_bytes(&proof_sha),
            "total_steps": run.summary.total_steps,
            "best_8step_window": {
                "distinct_kinds": best8.0,
                "window_start": best8.1,
                "kind_sequence": best8.2,
            },
            "best_32step_window": {
                "distinct_kinds": best32.0,
                "window_start": best32.1,
                "kind_counts": best32.2,
            },
        }))
        .unwrap()
    );
    Ok(())
}

fn cmd_operator_prepare_window(args: &BTreeMap<String, String>) -> Result<(), String> {
    let t0 = Instant::now();
    let fixture_dir = PathBuf::from(req_arg(args, "fixture-dir")?);
    let private_dir = PathBuf::from(req_arg(args, "private-dir")?);
    let public_dir = PathBuf::from(req_arg(args, "public-dir")?);
    let window_start: u32 = req_arg(args, "window-start")?.parse().map_err(|e| format!("{e}"))?;
    let window_len: usize = req_arg(args, "window-len")?.parse().map_err(|e| format!("{e}"))?;
    let session_seed: u64 = args
        .get("session-seed")
        .map(|s| s.parse::<u64>())
        .transpose()
        .map_err(|e| format!("{e}"))?
        .unwrap_or(0x05B0_2026_0001);
    let corrupt_mode = args.get("corrupt-mode").map(String::as_str).unwrap_or("none");
    let corrupt_rel_idx_opt: Option<usize> = args
        .get("corrupt-rel-idx")
        .map(|s| s.parse::<usize>())
        .transpose()
        .map_err(|e| format!("{e}"))?;
    let corrupt_rng_seed: u64 = args
        .get("corrupt-rng-seed")
        .map(|s| s.parse::<u64>())
        .transpose()
        .map_err(|e| format!("{e}"))?
        .unwrap_or(0x05B0_FACE_1337);
    let cnc_n: usize = args
        .get("cnc-n")
        .map(|s| s.parse::<usize>())
        .transpose()
        .map_err(|e| format!("{e}"))?
        .unwrap_or(4);
    let cnc_k: usize = args
        .get("cnc-k")
        .map(|s| s.parse::<usize>())
        .transpose()
        .map_err(|e| format!("{e}"))?
        .unwrap_or(1);
    let dishonest_garbler = args
        .get("dishonest-garbler")
        .map(String::as_str)
        .unwrap_or("none");

    if !window_len.is_power_of_two() || window_len < 2 {
        return Err(format!("window_len {window_len} must be a power of two >= 2"));
    }

    fs::create_dir_all(&private_dir).map_err(|e| format!("mkdir private: {e}"))?;
    fs::create_dir_all(&public_dir).map_err(|e| format!("mkdir public: {e}"))?;
    let mut audit = FileAudit::default();

    let win_set: BTreeSet<u32> = (window_start..window_start + window_len as u32).collect();
    let (program, run, vk_sha, proof_sha) =
        load_and_run_verified_gpu_proof_fixture(&fixture_dir, CapturePolicyV2::CaptureSteps(win_set))?;
    audit.record_read(&fixture_dir.join("shard0_gpu_proof.bin"));
    audit.record_read(&fixture_dir.join("spark_vk_compact.json"));
    audit.record_read(&fixture_dir.join("shard0_public_inputs.bin"));
    if run.captured_witnesses.len() != window_len {
        return Err(format!(
            "expected {} captured steps, got {}",
            window_len,
            run.captured_witnesses.len()
        ));
    }
    let committed_root = merkle_root_from_leaves(&run.checkpoint_hashes);

    // Choose optional fault index strictly inside Operator-private process!
    let secret_corrupt_rel_idx: Option<usize> = match corrupt_mode {
        "none" => None,
        "step-state" => {
            let idx = corrupt_rel_idx_opt.ok_or("corrupt-mode=step-state requires --corrupt-rel-idx")?;
            if idx >= window_len {
                return Err(format!("corrupt-rel-idx {idx} >= window_len {window_len}"));
            }
            Some(idx)
        }
        "random-step-state" => {
            let mut rng = ChaCha20Rng::seed_from_u64(corrupt_rng_seed);
            Some(rng.gen_range(0..window_len))
        }
        other => return Err(format!("unknown --corrupt-mode '{other}'")),
    };

    // Build chained window checkpoints C[0..=W]:
    // If fault at j*, C[0..=j*] are honest and C[j*+1..=W] are deterministically corrupted
    // so binary bisection from (C[0] honest, C[W] forged) uniquely isolates [j*, j*+1]!
    let mut window_checkpoints: Vec<[u8; 32]> = Vec::with_capacity(window_len + 1);
    for k in 0..=window_len {
        let mut sh = run.checkpoint_hashes[window_start as usize + k];
        if let Some(j_star) = secret_corrupt_rel_idx {
            if k > j_star {
                sh[0] ^= 0xFF;
            }
        }
        window_checkpoints.push(sh);
    }

    let mut step_records: Vec<StepDaRecord> = Vec::with_capacity(window_len);
    let mut leaf_public_summaries: Vec<Value> = Vec::with_capacity(window_len);
    let mut secret_canary_leaves: Vec<Value> = Vec::with_capacity(window_len);
    let mut distinct_kinds = BTreeSet::new();

    for (j, w) in run.captured_witnesses.iter().enumerate() {
        let step_idx = window_start + j as u32;
        let kind = w.kind;
        let kind_name = kind.name().to_owned();
        distinct_kinds.insert(kind_name.clone());
        let bit_len = step_circuit_v2_input_bits(kind);

        let proof_sibs = merkle_prove_from_leaves(&run.checkpoint_hashes, step_idx as usize);
        let mut sh = Sha256::new();
        sh.update(b"WHIR-TRACE-05B/sib-commit/v1");
        sh.update(step_idx.to_le_bytes());
        for s in &proof_sibs {
            sh.update(s);
        }
        let sibling_commit: [u8; 32] = sh.finalize().into();

        // Garble ALL W real leaves (n=cnc_n, k=cnc_k) — zero synthetic leaves!
        let cnc_cfg = CnCConfig::new(cnc_n, cnc_k, BitLenInput { num_bits: bit_len });
        let leaf_rng_seed = session_seed
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(j as u64 + 1);
        let mut rng_g = ChaCha20Rng::seed_from_u64(leaf_rng_seed);
        let builder_cnc =
            move |ctx: &mut StreamingMode<GarbleMode<AesCcrGateHasher, Blake3AccumulatingHash>>,
                  wires: &Vec<WireId>|
                  -> WireId { run_step_circuit_v2_by_kind(kind, ctx, wires) };
        let garbler = GsvGarbler::create(&mut rng_g, cnc_cfg, CAP, builder_cnc);
        let mut commit1 = garbler.commit_phase_one::<Sha256LabelCommitHasher>();

        // Optional dishonest garbler mode: corrupt CommitPhaseOne on ALL instances so any opened
        // regarbling check catches the dishonest garbler deterministically!
        if dishonest_garbler == "bad-open-commit" {
            for c in &mut commit1 {
                let mut bad_t = c.output_commit_true();
                bad_t[0] ^= 0xAA;
                *c = CommitPhaseOne::new(
                    c.ciphertext_hash(),
                    c.input_commitments().to_vec(),
                    bad_t,
                    c.output_commit_false(),
                    c.true_constant(),
                    c.false_constant(),
                    c.gate_hasher_seed().clone(),
                );
            }
        }

        // Write Garbler (PRIVATE) into operator_private/
        let g_path = private_dir.join(format!("leaf_{j}_garbler.bin"));
        {
            let mut bw = BufWriter::new(File::create(&g_path).map_err(|e| format!("create garbler: {e}"))?);
            bincode::serialize_into(&mut bw, &garbler).map_err(|e| format!("ser garbler: {e}"))?;
            bw.flush().map_err(|e| format!("flush garbler: {e}"))?;
        }
        audit.record_write(&g_path);

        // Write ONLY public CommitPhaseOne (hashes & public constants, zero labels/seeds) into public_da/
        let c1_path = public_dir.join(format!("leaf_{j}_commit1.bin"));
        {
            let mut bw = BufWriter::new(File::create(&c1_path).map_err(|e| format!("create commit1: {e}"))?);
            bincode::serialize_into(&mut bw, &commit1).map_err(|e| format!("ser commit1: {e}"))?;
            bw.flush().map_err(|e| format!("flush commit1: {e}"))?;
        }
        audit.record_write(&c1_path);

        // Record canary secret output labels ONLY inside operator_private/ for external zero-leakage audit
        let mut per_inst_secrets = Vec::with_capacity(cnc_n);
        for inst_idx in 0..cnc_n {
            let out_w = garbler.output_wire(inst_idx).unwrap();
            per_inst_secrets.push(json!({
                "inst_idx": inst_idx,
                "accept_label_hex": hex_bytes(&label_preimage_be(out_w.label1)),
                "reject_label_hex": hex_bytes(&label_preimage_be(out_w.label0)),
            }));
        }
        secret_canary_leaves.push(json!({
            "rel_idx": j,
            "leaf_rng_seed": leaf_rng_seed,
            "instances": per_inst_secrets,
        }));

        let input_roots_per_inst: Vec<String> = commit1
            .iter()
            .map(|c| hex_bytes(&InputCommitmentTree::build(c.input_commitments().to_vec()).root))
            .collect();

        leaf_public_summaries.push(json!({
            "rel_idx": j,
            "step_index": step_idx,
            "pc": w.prev.pc,
            "step_kind": kind_name,
            "step_kind_code": kind as u8,
            "input_bits": bit_len,
            "real_garbled": true,
            "cnc_n": cnc_n,
            "cnc_k": cnc_k,
            "input_commits_merkle_roots_by_inst": input_roots_per_inst,
            "commit1_file": format!("leaf_{j}_commit1.bin"),
        }));

        step_records.push(StepDaRecord {
            rel_idx: j,
            step_index: step_idx,
            pc: w.prev.pc,
            step_kind: kind_name,
            step_kind_code: kind as u8,
            sibling_commit,
            witness: w.clone(),
        });
    }

    let first_w = &run.captured_witnesses[0];
    let da_bundle = WindowDaBundleV1 {
        schema: "whir-trace05b/window-da-bundle/v1".to_owned(),
        source_proof_fixture: "fixtures/trace05a_gpu_cpu_parity/shard0_gpu_proof.bin".to_owned(),
        source_proof_sha256: proof_sha,
        program_id: program.program_id,
        code_root: program.descriptor.code_root,
        vk_sha256: vk_sha,
        profile_id: SHZ_K1_PROFILE_ID_V2.to_owned(),
        proof_tape_root: first_w.prev.proof_tape_root,
        statement_vk_root: first_w.prev.statement_vk_root,
        committed_root,
        total_trace_steps: run.summary.total_steps as u32,
        window_start,
        window_len,
        window_checkpoints: window_checkpoints.clone(),
        steps: step_records,
    };

    let da_path = public_dir.join("window_da_bundle.bin");
    {
        let mut bw = BufWriter::new(File::create(&da_path).map_err(|e| format!("create da: {e}"))?);
        bincode::serialize_into(&mut bw, &da_bundle).map_err(|e| format!("ser da: {e}"))?;
        bw.flush().map_err(|e| format!("flush da: {e}"))?;
    }
    audit.record_write(&da_path);
    let da_bytes = fs::metadata(&da_path).map(|m| m.len()).unwrap_or(0);

    // Save PRIVATE fault canary ONLY in operator_private/ (NEVER in public_da/!)
    let canary_path = private_dir.join("secret_audit_canary.json");
    let canary_json = json!({
        "schema": "whir-trace05b/operator-private-canary/v1",
        "corrupt_mode": corrupt_mode,
        "secret_corrupt_rel_idx": secret_corrupt_rel_idx,
        "leaves": secret_canary_leaves,
    });
    fs::write(&canary_path, serde_json::to_string_pretty(&canary_json).unwrap() + "\n")
        .map_err(|e| format!("write canary: {e}"))?;
    audit.record_write(&canary_path);

    let setup_public_path = public_dir.join("setup_public.json");
    let setup_public = json!({
        "schema": "whir-trace05b/setup-public/v1",
        "source_proof_fixture": "fixtures/trace05a_gpu_cpu_parity/shard0_gpu_proof.bin",
        "source_proof_sha256_hex": hex_bytes(&proof_sha),
        "program_id_hex": hex_bytes(&program.program_id),
        "code_root_hex": hex_bytes(&program.descriptor.code_root),
        "vk_sha256_hex": hex_bytes(&vk_sha),
        "profile_id": SHZ_K1_PROFILE_ID_V2,
        "proof_tape_root_hex": hex_bytes(&first_w.prev.proof_tape_root),
        "statement_vk_root_hex": hex_bytes(&first_w.prev.statement_vk_root),
        "committed_root_hex": hex_bytes(&committed_root),
        "total_trace_steps": run.summary.total_steps,
        "window_start": window_start,
        "window_len": window_len,
        "cnc_n": cnc_n,
        "cnc_k": cnc_k,
        "all_real_leaves": true,
        "synthetic_leaf_count": 0,
        "distinct_step_kinds": distinct_kinds.into_iter().collect::<Vec<_>>(),
        "window_da_bundle_bytes": da_bytes,
        "window_checkpoints_hex": window_checkpoints.iter().map(|c| hex_bytes(c)).collect::<Vec<_>>(),
        "leaves": leaf_public_summaries,
        "wall_seconds": (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
        "peak_rss_bytes": peak_rss_bytes(),
        "current_rss_bytes": current_rss_bytes(),
        "file_access_audit": audit.to_json("operator-prepare-window", &["fixture_dir", "operator_private", "public_da"]),
    });
    fs::write(&setup_public_path, serde_json::to_string_pretty(&setup_public).unwrap() + "\n")
        .map_err(|e| format!("write setup_public: {e}"))?;

    println!(
        "{}",
        json!({
            "ok": true,
            "role": "operator-prepare-window",
            "window_start": window_start,
            "window_len": window_len,
            "all_real_leaves": true,
            "da_bundle_bytes": da_bytes,
            "wall_seconds": (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
            "peak_rss_mib": (peak_rss_bytes() as f64 / (1024.0 * 1024.0) * 10.0).round() / 10.0,
        })
    );
    Ok(())
}

fn cmd_challenger_select(args: &BTreeMap<String, String>) -> Result<(), String> {
    let t0 = Instant::now();
    let public_dir = PathBuf::from(req_arg(args, "public-dir")?);
    let challenger_dir = PathBuf::from(req_arg(args, "challenger-dir")?);
    let nonce_seed: u64 = args
        .get("nonce-seed")
        .map(|s| s.parse::<u64>())
        .transpose()
        .map_err(|e| format!("{e}"))?
        .unwrap_or(0xC4A1_1E09_5EED);

    fs::create_dir_all(&challenger_dir).map_err(|e| format!("mkdir challenger: {e}"))?;
    let mut audit = FileAudit::default();

    let setup_path = public_dir.join("setup_public.json");
    audit.record_read(&setup_path);
    let setup: Value = serde_json::from_slice(
        &fs::read(&setup_path).map_err(|e| format!("read setup_public: {e}"))?,
    )
    .map_err(|e| format!("parse setup_public: {e}"))?;

    let window_len = setup["window_len"].as_u64().ok_or("missing window_len")? as usize;
    let cnc_n = setup["cnc_n"].as_u64().ok_or("missing cnc_n")? as usize;
    let cnc_k = setup["cnc_k"].as_u64().ok_or("missing cnc_k")? as usize;
    let leaves = setup["leaves"].as_array().ok_or("missing leaves")?;
    if leaves.len() != window_len {
        return Err("leaves len mismatch".to_owned());
    }

    let mut selections = Vec::with_capacity(window_len);
    for (j, leaf) in leaves.iter().enumerate() {
        let bit_len = leaf["input_bits"].as_u64().ok_or("missing input_bits")? as usize;
        let c1_path = public_dir.join(format!("leaf_{j}_commit1.bin"));
        audit.record_read(&c1_path);
        let commit1: Vec<GsvCommit1> = bincode::deserialize_from(BufReader::new(
            File::open(&c1_path).map_err(|e| format!("open commit1: {e}"))?,
        ))
        .map_err(|e| format!("deser commit1: {e}"))?;

        let cnc_cfg = CnCConfig::new(cnc_n, cnc_k, BitLenInput { num_bits: bit_len });
        let mut rng_e = ChaCha20Rng::seed_from_u64(
            nonce_seed
                .wrapping_mul(0xD1B5_4A32_D192_ED03)
                .wrapping_add(j as u64 + 1),
        );
        let evaluator = GsvEvaluator::create(&mut rng_e, cnc_cfg, commit1);
        let nonce_be = evaluator.get_nonce().to_u128().to_be_bytes();
        let fin_idxs = evaluator.finalized_indexes().to_vec();

        let ev_path = challenger_dir.join(format!("leaf_{j}_evaluator.bin"));
        {
            let mut bw = BufWriter::new(File::create(&ev_path).map_err(|e| format!("create eval: {e}"))?);
            bincode::serialize_into(&mut bw, &evaluator).map_err(|e| format!("ser eval: {e}"))?;
            bw.flush().map_err(|e| format!("flush eval: {e}"))?;
        }
        audit.record_write(&ev_path);

        selections.push(json!({
            "rel_idx": j,
            "nonce_u128_be_hex": hex_bytes(&nonce_be),
            "finalized_indexes": fin_idxs,
        }));
    }

    let sel_path = public_dir.join("cnc_selection.json");
    audit.record_write(&sel_path);
    let sel_json = json!({
        "schema": "whir-trace05b/cnc-selection/v1",
        "window_len": window_len,
        "selections": selections,
        "wall_seconds": (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
        "peak_rss_bytes": peak_rss_bytes(),
        "file_access_audit": audit.to_json("challenger-select", &["public_da", "challenger_work"]),
    });
    fs::write(&sel_path, serde_json::to_string_pretty(&sel_json).unwrap() + "\n")
        .map_err(|e| format!("write cnc_selection: {e}"))?;

    println!(
        "{}",
        json!({
            "ok": true,
            "role": "challenger-select",
            "window_len": window_len,
            "wall_seconds": (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
            "peak_rss_mib": (peak_rss_bytes() as f64 / (1024.0 * 1024.0) * 10.0).round() / 10.0,
        })
    );
    Ok(())
}

fn cmd_operator_open(args: &BTreeMap<String, String>) -> Result<(), String> {
    let t0 = Instant::now();
    let private_dir = PathBuf::from(req_arg(args, "private-dir")?);
    let public_dir = PathBuf::from(req_arg(args, "public-dir")?);
    let dishonest_garbler = args
        .get("dishonest-garbler")
        .map(String::as_str)
        .unwrap_or("none");
    let tamper_leaf_idx: usize = args
        .get("tamper-leaf-idx")
        .map(|s| s.parse::<usize>())
        .transpose()
        .map_err(|e| format!("{e}"))?
        .unwrap_or(0);

    let mut audit = FileAudit::default();

    let sel_path = public_dir.join("cnc_selection.json");
    audit.record_read(&sel_path);
    let sel: Value = serde_json::from_slice(
        &fs::read(&sel_path).map_err(|e| format!("read cnc_selection: {e}"))?,
    )
    .map_err(|e| format!("parse cnc_selection: {e}"))?;

    let da_path = public_dir.join("window_da_bundle.bin");
    audit.record_read(&da_path);
    let da: WindowDaBundleV1 = bincode::deserialize_from(BufReader::new(
        File::open(&da_path).map_err(|e| format!("open da: {e}"))?,
    ))
    .map_err(|e| format!("deser da: {e}"))?;

    let selections = sel["selections"].as_array().ok_or("missing selections")?;
    if selections.len() != da.window_len {
        return Err("selections len != window_len".to_owned());
    }

    let mut manifest_leaves = Vec::with_capacity(da.window_len);
    let mut total_ct_bytes: u64 = 0;
    let mut total_active_label_bytes: u64 = 0;

    for j in 0..da.window_len {
        let step_rec = &da.steps[j];
        let kind = step_kind_from_code(step_rec.step_kind_code)?;
        let bit_len = step_circuit_v2_input_bits(kind);

        let g_path = private_dir.join(format!("leaf_{j}_garbler.bin"));
        audit.record_read(&g_path);
        let mut garbler: GsvGarbler = bincode::deserialize_from(BufReader::new(
            File::open(&g_path).map_err(|e| format!("open garbler: {e}"))?,
        ))
        .map_err(|e| format!("deser garbler: {e}"))?;

        let c1_path = public_dir.join(format!("leaf_{j}_commit1.bin"));
        audit.record_read(&c1_path);
        let commit1: Vec<GsvCommit1> = bincode::deserialize_from(BufReader::new(
            File::open(&c1_path).map_err(|e| format!("open commit1: {e}"))?,
        ))
        .map_err(|e| format!("deser commit1: {e}"))?;

        let nonce_bytes = unhex_exact::<16>(
            selections[j]["nonce_u128_be_hex"]
                .as_str()
                .ok_or("missing nonce")?,
        )?;
        let nonce = S::from_u128(u128::from_be_bytes(nonce_bytes));
        let fin_idxs: Vec<usize> = selections[j]["finalized_indexes"]
            .as_array()
            .ok_or("missing finalized_indexes")?
            .iter()
            .map(|v| v.as_u64().unwrap() as usize)
            .collect();

        let commit2 = garbler.commit_phase_two::<Sha256LabelCommitHasher>(nonce);
        let chosen = garbler.open_commit_without_ciphertexts(fin_idxs);

        // Publish ONLY opened seeds (`chosen.revealed`), NEVER `chosen.finalized`!
        let opened_path = public_dir.join(format!("leaf_{j}_opened.bin"));
        {
            let bundle = OpenedLeafBundle {
                commit2,
                revealed: chosen.revealed.clone(),
            };
            let mut bw = BufWriter::new(File::create(&opened_path).map_err(|e| format!("create opened: {e}"))?);
            bincode::serialize_into(&mut bw, &bundle).map_err(|e| format!("ser opened: {e}"))?;
            bw.flush().map_err(|e| format!("flush opened: {e}"))?;
        }
        audit.record_write(&opened_path);

        let (fin_idx, fin_seed) = chosen.finalized[0];
        let fin_c1 = &commit1[fin_idx];
        let fin_in = garbler.input_labels_for(fin_idx);
        let in_tree = InputCommitmentTree::build(fin_c1.input_commitments().to_vec());

        // Stream finalized ciphertexts DIRECTLY to disk (`256 KiB` bounded channel) — zero Vec<S> in RAM!
        let ct_path = public_dir.join(format!("step_{j}_ciphertexts.bin"));
        let ct_path_writer = ct_path.clone();
        let (tx, rx) = channel::bounded::<S>(16_384);
        let writer_handle = std::thread::spawn(move || -> Result<u64, String> {
            let f = File::create(&ct_path_writer).map_err(|e| format!("create ct file: {e}"))?;
            let mut bw = BufWriter::with_capacity(256 * 1024, f);
            let mut bytes = 0u64;
            while let Ok(ct) = rx.recv() {
                bw.write_all(&ct.to_bytes())
                    .map_err(|e| format!("write ct: {e}"))?;
                bytes += 16;
            }
            bw.flush().map_err(|e| format!("flush ct: {e}"))?;
            Ok(bytes)
        });

        let committer = StreamingCiphertextCommitter::new(&[], Some(tx));
        let garble_res: StreamingResult<
            GarbleMode<AesCcrGateHasher, StreamingCiphertextCommitter>,
            BitLenInput,
            GarbledWire,
        > = CircuitBuilder::streaming_garbling(
            BitLenInput { num_bits: bit_len },
            CAP,
            fin_seed,
            committer,
            move |ctx, wires| run_step_circuit_v2_by_kind(kind, ctx, wires),
        );
        let written_ct_bytes = writer_handle
            .join()
            .map_err(|_| "ct writer thread panicked".to_owned())??;
        audit.record_write(&ct_path);
        total_ct_bytes += written_ct_bytes;

        // Optional dishonest garbler tampering: flip 1 byte in finalized ciphertext file on disk!
        if dishonest_garbler == "corrupt-finalized-ct" && j == tamper_leaf_idx {
            let mut raw = fs::read(&ct_path).map_err(|e| format!("read ct for tamper: {e}"))?;
            if let Some(b) = raw.get_mut(64) {
                *b ^= 0x01;
            }
            fs::write(&ct_path, raw).map_err(|e| format!("write tampered ct: {e}"))?;
        }

        // Publish ONLY the single active input label per wire matching Operator's asserted bits!
        // Inactive labels, `Delta`, `accept_label`, `reject_label`, and `fin_seed` are NEVER written!
        let prev_sh = da.window_checkpoints[j];
        let claimed_next_sh = da.window_checkpoints[j + 1];
        let asserted_bits = encode_step_witness_v2_bits(&prev_sh, &claimed_next_sh, &step_rec.witness);
        if asserted_bits.len() != fin_in.len() {
            return Err(format!(
                "leaf {j}: asserted bits len {} != fin_in len {}",
                asserted_bits.len(),
                fin_in.len()
            ));
        }
        let active_wires: Vec<(bool, [u8; 16])> = fin_in
            .iter()
            .zip(asserted_bits.iter())
            .map(|(gw, &b)| {
                let active_s = if b { gw.label1 } else { gw.label0 };
                (b, label_preimage_be(active_s))
            })
            .collect();
        let active_file = ActiveInputLabelsFile {
            rel_idx: j,
            step_kind_code: step_rec.step_kind_code,
            fin_idx,
            num_bits: bit_len,
            active_wires,
        };
        let al_path = public_dir.join(format!("step_{j}_active_input_labels.bin"));
        {
            let mut bw = BufWriter::new(File::create(&al_path).map_err(|e| format!("create active_labels: {e}"))?);
            bincode::serialize_into(&mut bw, &active_file)
                .map_err(|e| format!("ser active_labels: {e}"))?;
            bw.flush().map_err(|e| format!("flush active_labels: {e}"))?;
        }
        audit.record_write(&al_path);
        total_active_label_bytes += fs::metadata(&al_path).map(|m| m.len()).unwrap_or(0);

        let ct_res = &garble_res.ciphertext_handler_result;
        manifest_leaves.push(json!({
            "rel_idx": j,
            "step_index": step_rec.step_index,
            "pc": step_rec.pc,
            "step_kind": step_rec.step_kind,
            "step_kind_code": step_rec.step_kind_code,
            "fin_idx": fin_idx,
            "real_garbled": true,
            "prev_state_hash_hex": hex_bytes(&prev_sh),
            "claimed_next_state_hash_hex": hex_bytes(&claimed_next_sh),
            "sibling_commit_hex": hex_bytes(&step_rec.sibling_commit),
            "nonfree_gates": ct_res.count,
            "ciphertext_bytes": written_ct_bytes,
            "ciphertext_blake3_hex": hex_bytes(&ct_res.blake3_hash),
            "ciphertext_merkle_root_hex": hex_bytes(&ct_res.sha256_merkle_root),
            "input_commits_merkle_root_hex": hex_bytes(&in_tree.root),
            "output_commit_true_hex": hex_bytes(&fin_c1.output_commit_true()),
            "output_commit_false_hex": hex_bytes(&fin_c1.output_commit_false()),
            "ciphertext_file": format!("step_{j}_ciphertexts.bin"),
            "active_input_labels_file": format!("step_{j}_active_input_labels.bin"),
        }));
    }

    let manifest_path = public_dir.join("opening_manifest.json");
    audit.record_write(&manifest_path);
    let manifest_json = json!({
        "schema": "whir-trace05b/opening-manifest/v1",
        "window_start": da.window_start,
        "window_len": da.window_len,
        "all_real_leaves": true,
        "synthetic_leaf_count": 0,
        "total_ciphertext_bytes": total_ct_bytes,
        "total_active_label_bytes": total_active_label_bytes,
        "leaves": manifest_leaves,
        "wall_seconds": (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
        "peak_rss_bytes": peak_rss_bytes(),
        "current_rss_bytes": current_rss_bytes(),
        "file_access_audit": audit.to_json("operator-open", &["operator_private", "public_da"]),
    });
    fs::write(&manifest_path, serde_json::to_string_pretty(&manifest_json).unwrap() + "\n")
        .map_err(|e| format!("write opening_manifest: {e}"))?;

    println!(
        "{}",
        json!({
            "ok": true,
            "role": "operator-open",
            "window_len": da.window_len,
            "total_ciphertext_mib": (total_ct_bytes as f64 / (1024.0 * 1024.0) * 100.0).round() / 100.0,
            "wall_seconds": (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
            "peak_rss_mib": (peak_rss_bytes() as f64 / (1024.0 * 1024.0) * 10.0).round() / 10.0,
        })
    );
    Ok(())
}

/// Stream `step_{j}_ciphertexts.bin` from disk through a `256 KiB` bounded channel,
/// independently verifying BOTH Blake3 and chunked SHA-256 `ciphertext_merkle_root`,
/// and evaluate via CPU-only `GateTraceEvaluateMode`!
fn evaluate_leaf_from_disk_public_da(
    ct_path: &Path,
    kind: StepKind,
    fin_c1: &GsvCommit1,
    expected_ct_merkle_root: [u8; 32],
    active_wires_in: Vec<EvaluatedWire>,
) -> Result<(bool, [u8; 16], u64), String> {
    let ct_path_owned = ct_path.to_path_buf();
    let expected_blake3 = fin_c1.ciphertext_hash();
    let (tx, rx) = channel::bounded::<S>(16_384);

    let reader_handle = std::thread::spawn(move || -> Result<(u64, [u8; 32], [u8; 32]), String> {
        let f = File::open(&ct_path_owned).map_err(|e| format!("open ct: {e}"))?;
        let mut br = BufReader::with_capacity(256 * 1024, f);
        let mut blake3 = Blake3AccumulatingHash::default();
        let mut chunk_buf: Vec<[u8; 16]> = Vec::with_capacity(CT_MERKLE_CHUNK_SIZE);
        let mut leaf_hashes: Vec<[u8; 32]> = Vec::new();
        let mut buf = [0u8; 16];
        let mut count = 0u64;
        loop {
            match br.read_exact(&mut buf) {
                Ok(()) => {
                    let s = S::from_bytes(buf);
                    blake3.update(s);
                    chunk_buf.push(buf);
                    if chunk_buf.len() == CT_MERKLE_CHUNK_SIZE {
                        let cidx = leaf_hashes.len();
                        leaf_hashes.push(hash_ct_chunk_local(cidx, &chunk_buf));
                        chunk_buf.clear();
                    }
                    count += 1;
                    if tx.send(s).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(format!("read ct: {e}")),
            }
        }
        if !chunk_buf.is_empty() {
            let cidx = leaf_hashes.len();
            leaf_hashes.push(hash_ct_chunk_local(cidx, &chunk_buf));
        }
        drop(tx);
        let b3 = blake3.finalize();
        let merkle = merkle_root_from_leaves(&leaf_hashes);
        Ok((count, b3, merkle))
    });

    let fin_salt = *fin_c1.gate_hasher_seed();
    let fin_true = fin_c1.true_constant();
    let fin_false = fin_c1.false_constant();

    let eval_res: StreamingResult<_, _, TracedEvaluatedOutput> = CircuitBuilder::run_streaming(
        ActiveWireInput {
            wires: active_wires_in,
        },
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
    let (ct_count, actual_b3, actual_merkle) = reader_handle
        .join()
        .map_err(|_| "ct reader thread panicked".to_owned())??;

    if actual_b3 != expected_blake3 {
        return Err(format!(
            "dishonest_garbler_ct_commit_mismatch: blake3 expected {}, got {}",
            hex_bytes(&expected_blake3),
            hex_bytes(&actual_b3)
        ));
    }
    if actual_merkle != expected_ct_merkle_root {
        return Err(format!(
            "dishonest_garbler_ct_commit_mismatch: ct_merkle_root expected {}, got {}",
            hex_bytes(&expected_ct_merkle_root),
            hex_bytes(&actual_merkle)
        ));
    }
    let out_ew = eval_res.output_value.0;
    Ok((out_ew.value, label_preimage_be(out_ew.active_label), ct_count))
}

fn cmd_challenger_derive(args: &BTreeMap<String, String>) -> Result<(), String> {
    let t0 = Instant::now();
    // STRICT ISOLATION: challenger-derive NEVER accepts `--private-dir`!
    if args.contains_key("private-dir") {
        return Err("SECURITY VIOLATION: challenger-derive refuses --private-dir".to_owned());
    }
    let public_dir = PathBuf::from(req_arg(args, "public-dir")?);
    let challenger_dir = PathBuf::from(req_arg(args, "challenger-dir")?);
    let out_json_path = PathBuf::from(req_arg(args, "out-json")?);
    let session_id = unhex_exact::<32>(req_arg(args, "session-id-hex")?)?;
    let funding_txid_le = unhex_exact::<32>(req_arg(args, "funding-txid-hex")?)?;
    let funding_vout: u32 = req_arg(args, "funding-vout")?.parse().map_err(|e| format!("{e}"))?;
    let verify_all_cnc = args.get("verify-all-cnc").map(String::as_str) == Some("true");
    let force_eval_idx: Option<usize> = args
        .get("force-eval-idx")
        .map(|s| s.parse::<usize>())
        .transpose()
        .map_err(|e| format!("{e}"))?;
    let hostile_mutation = args
        .get("hostile-mutation")
        .map(String::as_str)
        .unwrap_or("none");

    let mut audit = FileAudit::default();

    let setup_path = public_dir.join("setup_public.json");
    let manifest_path = public_dir.join("opening_manifest.json");
    let da_path = public_dir.join("window_da_bundle.bin");
    audit.record_read(&setup_path);
    audit.record_read(&manifest_path);
    audit.record_read(&da_path);

    let _setup: Value =
        serde_json::from_slice(&fs::read(&setup_path).map_err(|e| format!("read setup: {e}"))?)
            .map_err(|e| format!("parse setup: {e}"))?;
    let manifest: Value = serde_json::from_slice(
        &fs::read(&manifest_path).map_err(|e| format!("read manifest: {e}"))?,
    )
    .map_err(|e| format!("parse manifest: {e}"))?;
    let mut da: WindowDaBundleV1 = bincode::deserialize_from(BufReader::new(
        File::open(&da_path).map_err(|e| format!("open da: {e}"))?,
    ))
    .map_err(|e| format!("deser da: {e}"))?;

    // Apply optional hostile substitution BEFORE validation/derivation to test fail-closed behavior!
    let mut bind_session_id = session_id;
    let mut bind_funding_vout = funding_vout;
    let mut cross_instance_label_leaf: Option<usize> = None;
    let mut mut_rel_idx_override: Option<usize> = None;

    match hostile_mutation {
        "none" => {}
        "program_id" => da.program_id[0] ^= 0x01,
        "code_root" => da.code_root[0] ^= 0x01,
        "vk_sha256" => da.vk_sha256[0] ^= 0x01,
        "profile_id" => da.profile_id = "r6_f7_4_p24-tampered".to_owned(),
        "proof_tape" => da.proof_tape_root[0] ^= 0x01,
        "opcode" => {
            for s in &mut da.steps {
                s.witness.inst.sub_op ^= 0x01;
            }
        }
        "state_hash" => {
            if let Some(c) = da.window_checkpoints.get_mut(0) {
                c[0] ^= 0x55;
            }
        }
        "rel_idx" => mut_rel_idx_override = Some(1),
        "session_id" => bind_session_id[0] ^= 0x01,
        "outpoint" => bind_funding_vout ^= 1,
        "cross_instance_label" => cross_instance_label_leaf = Some(1),
        other => return Err(format!("unknown --hostile-mutation '{other}'")),
    }

    // Helper to write structured fail-closed report
    let write_report = |report: Value| -> Result<(), String> {
        if let Some(parent) = out_json_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(&out_json_path, serde_json::to_string_pretty(&report).unwrap() + "\n")
            .map_err(|e| format!("write out_json: {e}"))?;
        println!("{}", serde_json::to_string(&report).unwrap());
        Ok(())
    };

    // 1. Verify pinned cryptographic bindings (program_id, code_root, vk_sha256, profile_id)
    if hex_bytes(&da.program_id) != PINNED_PROGRAM_ID_V2 {
        return write_report(json!({
            "ok": false,
            "reason": "pinned_program_id_mismatch",
            "hostile_mutation": hostile_mutation,
            "fraud_witness_derived": false,
            "file_access_audit": audit.to_json("challenger-derive", &["public_da", "challenger_work"]),
        }));
    }
    if hex_bytes(&da.code_root) != PINNED_CODE_ROOT_V2 {
        return write_report(json!({
            "ok": false,
            "reason": "pinned_code_root_mismatch",
            "hostile_mutation": hostile_mutation,
            "fraud_witness_derived": false,
            "file_access_audit": audit.to_json("challenger-derive", &["public_da", "challenger_work"]),
        }));
    }
    if hex_bytes(&da.vk_sha256) != PINNED_VK_SHA256 {
        return write_report(json!({
            "ok": false,
            "reason": "pinned_vk_sha256_mismatch",
            "hostile_mutation": hostile_mutation,
            "fraud_witness_derived": false,
            "file_access_audit": audit.to_json("challenger-derive", &["public_da", "challenger_work"]),
        }));
    }
    if da.profile_id != SHZ_K1_PROFILE_ID_V2 {
        return write_report(json!({
            "ok": false,
            "reason": "pinned_profile_id_mismatch",
            "hostile_mutation": hostile_mutation,
            "fraud_witness_derived": false,
            "file_access_audit": audit.to_json("challenger-derive", &["public_da", "challenger_work"]),
        }));
    }

    // 2. Independently replay V2 ISA across ALL W steps from public_da/window_da_bundle.bin
    //    WITHOUT ever knowing any hidden corruption index!
    let mut invalid_indices = Vec::new();
    for j in 0..da.window_len {
        let s = &da.steps[j];
        let prev_sh = da.window_checkpoints[j];
        let claimed_next_sh = da.window_checkpoints[j + 1];
        let header_bound = s.witness.prev.program_id == da.program_id
            && s.witness.prev.code_root == da.code_root
            && s.witness.prev.proof_tape_root == da.proof_tape_root
            && s.witness.prev.statement_vk_root == da.statement_vk_root;
        let step_ok = header_bound && verify_step_v2_native(&prev_sh, &claimed_next_sh, &s.witness);
        if !step_ok {
            invalid_indices.push(j);
        }
    }

    let first_invalid = invalid_indices.first().copied();
    let target_idx = match (force_eval_idx, first_invalid) {
        (Some(idx), _) => idx,
        (None, Some(idx)) => idx,
        (None, None) => {
            return write_report(json!({
                "ok": true,
                "window_honest": true,
                "first_invalid_rel_idx": null,
                "fraud_witness_derived": false,
                "hostile_mutation": hostile_mutation,
                "wall_seconds": (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
                "peak_rss_bytes": peak_rss_bytes(),
                "file_access_audit": audit.to_json("challenger-derive", &["public_da", "challenger_work"]),
            }));
        }
    };

    // 3. Verify CnC regarbling on target leaf (or all W leaves if --verify-all-cnc)
    let cnc_check_list: Vec<usize> = if verify_all_cnc {
        (0..da.window_len).collect()
    } else {
        vec![target_idx]
    };

    for &j in &cnc_check_list {
        let kind = step_kind_from_code(da.steps[j].step_kind_code)?;
        let ev_path = challenger_dir.join(format!("leaf_{j}_evaluator.bin"));
        let opened_path = public_dir.join(format!("leaf_{j}_opened.bin"));
        audit.record_read(&ev_path);
        audit.record_read(&opened_path);

        let mut evaluator: GsvEvaluator = bincode::deserialize_from(BufReader::new(
            File::open(&ev_path).map_err(|e| format!("open eval: {e}"))?,
        ))
        .map_err(|e| format!("deser eval: {e}"))?;
        let opened: OpenedLeafBundle = bincode::deserialize_from(BufReader::new(
            File::open(&opened_path).map_err(|e| format!("open opened: {e}"))?,
        ))
        .map_err(|e| format!("deser opened: {e}"))?;

        evaluator.fill_second_commit(opened.commit2);
        let builder_cnc =
            move |ctx: &mut StreamingMode<GarbleMode<AesCcrGateHasher, Blake3AccumulatingHash>>,
                  wires: &Vec<WireId>|
                  -> WireId { run_step_circuit_v2_by_kind(kind, ctx, wires) };
        if evaluator
            .run_regarbling(opened.revealed, CAP, builder_cnc)
            .is_err()
        {
            return write_report(json!({
                "ok": false,
                "reason": "dishonest_garbler_cnc_regarbling_failed",
                "failed_rel_idx": j,
                "hostile_mutation": hostile_mutation,
                "fraud_witness_derived": false,
                "wall_seconds": (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
                "peak_rss_bytes": peak_rss_bytes(),
                "file_access_audit": audit.to_json("challenger-derive", &["public_da", "challenger_work"]),
            }));
        }
    }

    // 4. Load target leaf public commitments & active input labels (ONLY from public_da/)
    let m_leaf = &manifest["leaves"][target_idx];
    let fin_idx = m_leaf["fin_idx"].as_u64().ok_or("missing fin_idx")? as usize;
    let c1_path = public_dir.join(format!("leaf_{target_idx}_commit1.bin"));
    audit.record_read(&c1_path);
    let commit1: Vec<GsvCommit1> = bincode::deserialize_from(BufReader::new(
        File::open(&c1_path).map_err(|e| format!("open commit1: {e}"))?,
    ))
    .map_err(|e| format!("deser commit1: {e}"))?;
    let fin_c1 = &commit1[fin_idx];

    let label_source_idx = if let Some(offset) = cross_instance_label_leaf {
        (target_idx + offset) % da.window_len
    } else {
        target_idx
    };
    let al_path = public_dir.join(format!("step_{label_source_idx}_active_input_labels.bin"));
    audit.record_read(&al_path);
    let active_file: ActiveInputLabelsFile = bincode::deserialize_from(BufReader::new(
        File::open(&al_path).map_err(|e| format!("open active_labels: {e}"))?,
    ))
    .map_err(|e| format!("deser active_labels: {e}"))?;

    let step_rec = &da.steps[target_idx];
    if step_rec.witness.prev.proof_tape_root != da.proof_tape_root
        || step_rec.witness.prev.statement_vk_root != da.statement_vk_root
    {
        return write_report(json!({
            "ok": false,
            "reason": "witness_proof_tape_or_statement_root_mismatch",
            "hostile_mutation": hostile_mutation,
            "fraud_witness_derived": false,
            "file_access_audit": audit.to_json("challenger-derive", &["public_da", "challenger_work"]),
        }));
    }
    let kind = step_kind_from_code(step_rec.step_kind_code)?;
    let prev_sh = da.window_checkpoints[target_idx];
    let claimed_next_sh = da.window_checkpoints[target_idx + 1];
    let expected_bits = encode_step_witness_v2_bits(&prev_sh, &claimed_next_sh, &step_rec.witness);

    // Authenticate InputCommitmentTree root + EVERY active input label against expected_bits!
    let expected_in_root = unhex_exact::<32>(
        m_leaf["input_commits_merkle_root_hex"]
            .as_str()
            .ok_or("missing input_commits_merkle_root_hex")?,
    )?;
    let in_tree = InputCommitmentTree::build(fin_c1.input_commitments().to_vec());
    if in_tree.root != expected_in_root {
        return write_report(json!({
            "ok": false,
            "reason": "input_commits_merkle_root_mismatch",
            "hostile_mutation": hostile_mutation,
            "fraud_witness_derived": false,
            "file_access_audit": audit.to_json("challenger-derive", &["public_da", "challenger_work"]),
        }));
    }

    if active_file.active_wires.len() != expected_bits.len() {
        return write_report(json!({
            "ok": false,
            "reason": "active_input_labels_length_mismatch",
            "hostile_mutation": hostile_mutation,
            "fraud_witness_derived": false,
            "file_access_audit": audit.to_json("challenger-derive", &["public_da", "challenger_work"]),
        }));
    }

    let mut eval_wires = Vec::with_capacity(expected_bits.len());
    for (w_idx, (&(pub_bit, label_be), &exp_bit)) in active_file
        .active_wires
        .iter()
        .zip(expected_bits.iter())
        .enumerate()
    {
        if pub_bit != exp_bit {
            return write_report(json!({
                "ok": false,
                "reason": "active_input_bit_mismatch_vs_da_witness",
                "mismatch_wire": w_idx,
                "hostile_mutation": hostile_mutation,
                "fraud_witness_derived": false,
                "file_access_audit": audit.to_json("challenger-derive", &["public_da", "challenger_work"]),
            }));
        }
        let h_label: [u8; 32] = Sha256::digest(label_be).into();
        let expected_commit = fin_c1.input_commitments()[w_idx].commit_for_value(pub_bit);
        if h_label != expected_commit {
            return write_report(json!({
                "ok": false,
                "reason": "active_input_label_commitment_mismatch",
                "mismatch_wire": w_idx,
                "hostile_mutation": hostile_mutation,
                "fraud_witness_derived": false,
                "file_access_audit": audit.to_json("challenger-derive", &["public_da", "challenger_work"]),
            }));
        }
        eval_wires.push(EvaluatedWire {
            active_label: S::from_u128(u128::from_be_bytes(label_be)),
            value: pub_bit,
        });
    }

    // 5. Stream ciphertexts from public_da/step_{j}_ciphertexts.bin, verify commitments, evaluate!
    let ct_path = public_dir.join(format!("step_{target_idx}_ciphertexts.bin"));
    audit.record_read(&ct_path);
    let expected_ct_merkle_root = unhex_exact::<32>(
        m_leaf["ciphertext_merkle_root_hex"]
            .as_str()
            .ok_or("missing ciphertext_merkle_root_hex")?,
    )?;

    let eval_out = evaluate_leaf_from_disk_public_da(
        &ct_path,
        kind,
        fin_c1,
        expected_ct_merkle_root,
        eval_wires,
    );
    let (derived_bool, derived_label_be, ct_count) = match eval_out {
        Ok(v) => v,
        Err(reason) => {
            return write_report(json!({
                "ok": false,
                "reason": reason,
                "target_rel_idx": target_idx,
                "hostile_mutation": hostile_mutation,
                "fraud_witness_derived": false,
                "wall_seconds": (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
                "peak_rss_bytes": peak_rss_bytes(),
                "file_access_audit": audit.to_json("challenger-derive", &["public_da", "challenger_work"]),
            }));
        }
    };

    let derived_label_sha = sha256_bytes(&derived_label_be);
    let matches_reject = derived_label_sha == fin_c1.output_commit_false();
    let matches_accept = derived_label_sha == fin_c1.output_commit_true();

    let bind_rel_idx = if let Some(off) = mut_rel_idx_override {
        (target_idx + off) % da.window_len
    } else {
        target_idx
    };
    let step_bind_preimage = compute_step_bind_preimage_v5b(
        &bind_session_id,
        &funding_txid_le,
        bind_funding_vout,
        &da.program_id,
        &da.code_root,
        &da.vk_sha256,
        &da.profile_id,
        &da.proof_tape_root,
        &da.statement_vk_root,
        &da.committed_root,
        da.window_start,
        da.window_len as u32,
        bind_rel_idx as u32,
        step_rec.step_kind_code,
        &prev_sh,
        &claimed_next_sh,
        &expected_ct_merkle_root,
        &expected_in_root,
        &step_rec.sibling_commit,
    );

    let depth = da.window_len.trailing_zeros() as usize;
    let bisection_bits: Vec<u8> = (0..depth)
        .rev()
        .map(|bit| ((target_idx >> bit) & 1) as u8)
        .collect();

    write_report(json!({
        "ok": true,
        "role": "challenger-derive",
        "hostile_mutation": hostile_mutation,
        "independently_discovered_rel_idx": first_invalid,
        "evaluated_rel_idx": target_idx,
        "step_index": step_rec.step_index,
        "step_kind": step_rec.step_kind,
        "cnc_regarbling_checked_leaves": cnc_check_list.len(),
        "cnc_regarbling_passed": true,
        "input_labels_authenticated": true,
        "ciphertext_commitments_verified": true,
        "nonfree_gates_evaluated": ct_count,
        "derived_output_bool": derived_bool,
        "derived_label_matches_reject_commit": matches_reject,
        "derived_label_matches_accept_commit": matches_accept,
        "fraud_witness_derived": matches_reject && !derived_bool,
        "derived_reject_label_hex": if matches_reject { Value::String(hex_bytes(&derived_label_be)) } else { Value::Null },
        "step_bind_preimage_hex": hex_bytes(&step_bind_preimage),
        "step_bind_hash_hex": hex_bytes(&sha256_bytes(&step_bind_preimage)),
        "bisection_bits": bisection_bits,
        "wall_seconds": (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
        "peak_rss_bytes": peak_rss_bytes(),
        "current_rss_bytes": current_rss_bytes(),
        "file_access_audit": audit.to_json("challenger-derive", &["public_da", "challenger_work"]),
    }))
}

fn cmd_operator_honest_reclaim(args: &BTreeMap<String, String>) -> Result<(), String> {
    let t0 = Instant::now();
    let public_dir = PathBuf::from(req_arg(args, "public-dir")?);
    let rel_idx: usize = req_arg(args, "rel-idx")?.parse().map_err(|e| format!("{e}"))?;
    let session_id = unhex_exact::<32>(req_arg(args, "session-id-hex")?)?;
    let funding_txid_le = unhex_exact::<32>(req_arg(args, "funding-txid-hex")?)?;
    let funding_vout: u32 = req_arg(args, "funding-vout")?.parse().map_err(|e| format!("{e}"))?;
    let out_json_path = PathBuf::from(req_arg(args, "out-json")?);

    let manifest: Value = serde_json::from_slice(
        &fs::read(public_dir.join("opening_manifest.json")).map_err(|e| format!("{e}"))?,
    )
    .map_err(|e| format!("{e}"))?;
    let da: WindowDaBundleV1 = bincode::deserialize_from(BufReader::new(
        File::open(public_dir.join("window_da_bundle.bin")).map_err(|e| format!("{e}"))?,
    ))
    .map_err(|e| format!("{e}"))?;

    let m_leaf = &manifest["leaves"][rel_idx];
    let fin_idx = m_leaf["fin_idx"].as_u64().ok_or("missing fin_idx")? as usize;
    let commit1: Vec<GsvCommit1> = bincode::deserialize_from(BufReader::new(
        File::open(public_dir.join(format!("leaf_{rel_idx}_commit1.bin")))
            .map_err(|e| format!("{e}"))?,
    ))
    .map_err(|e| format!("{e}"))?;
    let fin_c1 = &commit1[fin_idx];
    let active_file: ActiveInputLabelsFile = bincode::deserialize_from(BufReader::new(
        File::open(public_dir.join(format!("step_{rel_idx}_active_input_labels.bin")))
            .map_err(|e| format!("{e}"))?,
    ))
    .map_err(|e| format!("{e}"))?;

    let eval_wires: Vec<EvaluatedWire> = active_file
        .active_wires
        .iter()
        .map(|&(bit, label_be)| EvaluatedWire {
            active_label: S::from_u128(u128::from_be_bytes(label_be)),
            value: bit,
        })
        .collect();

    let step_rec = &da.steps[rel_idx];
    let kind = step_kind_from_code(step_rec.step_kind_code)?;
    let expected_ct_merkle_root =
        unhex_exact::<32>(m_leaf["ciphertext_merkle_root_hex"].as_str().unwrap())?;
    let expected_in_root =
        unhex_exact::<32>(m_leaf["input_commits_merkle_root_hex"].as_str().unwrap())?;

    let (derived_bool, derived_label_be, ct_count) = evaluate_leaf_from_disk_public_da(
        &public_dir.join(format!("step_{rel_idx}_ciphertexts.bin")),
        kind,
        fin_c1,
        expected_ct_merkle_root,
        eval_wires,
    )?;
    let matches_accept = sha256_bytes(&derived_label_be) == fin_c1.output_commit_true();
    let step_bind_preimage = compute_step_bind_preimage_v5b(
        &session_id,
        &funding_txid_le,
        funding_vout,
        &da.program_id,
        &da.code_root,
        &da.vk_sha256,
        &da.profile_id,
        &da.proof_tape_root,
        &da.statement_vk_root,
        &da.committed_root,
        da.window_start,
        da.window_len as u32,
        rel_idx as u32,
        step_rec.step_kind_code,
        &da.window_checkpoints[rel_idx],
        &da.window_checkpoints[rel_idx + 1],
        &expected_ct_merkle_root,
        &expected_in_root,
        &step_rec.sibling_commit,
    );

    let report = json!({
        "ok": derived_bool && matches_accept,
        "role": "operator-honest-reclaim",
        "rel_idx": rel_idx,
        "nonfree_gates_evaluated": ct_count,
        "derived_output_bool": derived_bool,
        "derived_label_matches_accept_commit": matches_accept,
        "derived_accept_label_hex": if matches_accept { Value::String(hex_bytes(&derived_label_be)) } else { Value::Null },
        "step_bind_preimage_hex": hex_bytes(&step_bind_preimage),
        "wall_seconds": (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
        "peak_rss_bytes": peak_rss_bytes(),
    });
    fs::write(&out_json_path, serde_json::to_string_pretty(&report).unwrap() + "\n")
        .map_err(|e| format!("{e}"))?;
    println!("{}", serde_json::to_string(&report).unwrap());
    Ok(())
}

fn main() {
    let argv: Vec<String> = env::args().collect();
    if argv.len() < 2 {
        eprintln!(
            "Usage: trace05b_roles <scan-windows|operator-prepare-window|challenger-select|operator-open|challenger-derive|operator-honest-reclaim> [--args...]"
        );
        std::process::exit(2);
    }
    let cmd = argv[1].as_str();
    let parsed = parse_args(&argv[2..]);
    let res = match cmd {
        "scan-windows" => cmd_scan_windows(&parsed),
        "operator-prepare-window" => cmd_operator_prepare_window(&parsed),
        "challenger-select" => cmd_challenger_select(&parsed),
        "operator-open" => cmd_operator_open(&parsed),
        "challenger-derive" => cmd_challenger_derive(&parsed),
        "operator-honest-reclaim" => cmd_operator_honest_reclaim(&parsed),
        other => Err(format!("unknown subcommand '{other}'")),
    };
    if let Err(e) = res {
        eprintln!("ERROR ({cmd}): {e}");
        std::process::exit(1);
    }
}
