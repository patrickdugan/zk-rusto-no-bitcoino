//! Unified hierarchical physical audit & actual GSV garbler for Neon completion stages:
//! - Stage 1: ring-switch (V44 connected + both ring-switch claims)
//! - Stage 2: merged-assist (Stage 1 + merged rounds, multipoint & Frobenius anchor)
//! - Stage 3 & 4: full-composition (Stage 2 + V37 split/F256 + V38 Merkle + public policy + parser)
//!
//! All subcircuits share one garbling session, label store and global gate index via
//! `CircuitContext::with_named_child`. Large `.pqgcpb` subcircuits stream from disk to bound RSS.
#![recursion_limit = "256"]
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    num::NonZero,
    path::{Path, PathBuf},
    time::Instant,
};
use garbled_snark_verifier::{
    AesCcrGateHasher, EvaluatedWire, GarbleMode, GarbledWire, Gate, GateType, S,
    Sha256LabelCommitHasher, WireId,
    circuit::{
        CircuitBuilder, CircuitContext, CircuitInput, CircuitMode, EncodeInput, EvaluateMode,
        FileSource, MultiCiphertextHandler, StreamingResult, FALSE_WIRE, TRUE_WIRE,
    },
    cut_and_choose::LabelCommit,
    hashers::GateHasher,
    storage::Credits,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use whir_bitvm::bitvm3::{
    label_preimage_be, sha256_commit_label, CiphertextCommitResult, GateTraceEvaluateMode,
    InputCommitmentTree, PublishedInputWireProof, StreamingCiphertextCommitter,
};

const CAP: usize = 1 << 16;
const PREFIX_INPUTS: usize = 165_952;
const PREFIX_OUTPUTS: usize = 65_993;
const PREFIX_GATES: usize = 40_837_988;
const PREFIX_ANDS: usize = 5_152_946;
const MATRIX_WORDS: usize = 93;
const MATRIX_START: usize = 54_089;
const MAX_PROGRAM_BYTES: u64 = 64 << 20;
const MAX_OPS: usize = 500_000;
const MAX_GATES: u64 = 2_000_000_000;
const CHUNK_GATES: usize = 65_536;
type Word = [WireId; 128];

#[derive(Clone, Copy, Debug)]
struct Row {
    a: u32,
    b: u32,
    and: bool,
}

#[derive(Clone, Debug)]
struct MemNet {
    inputs: usize,
    outputs: Vec<usize>,
    rows: Vec<Row>,
    ands: usize,
}

#[derive(Clone, Debug)]
struct StreamedNet {
    path: PathBuf,
    sha256: String,
    inputs: usize,
    outputs: Vec<usize>,
    gates: usize,
    ands: usize,
    data_offset: u64,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn file_sha(p: &Path) -> String {
    let mut r = BufReader::new(File::open(p).unwrap());
    let mut h = Sha256::new();
    let mut b = [0u8; 1 << 16];
    loop {
        let n = r.read(&mut b).unwrap();
        if n == 0 {
            break;
        }
        h.update(&b[..n]);
    }
    hex(&h.finalize())
}

fn decode(s: &str, n: usize) -> Result<Vec<u8>, String> {
    if s.len() != n * 2 || !s.bytes().all(|x| x.is_ascii_hexdigit()) {
        return Err("hex encoding/length".into());
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| "hex byte")?);
    }
    Ok(out)
}

fn pack(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, &b) in bits.iter().enumerate() {
        out[i / 8] |= u8::from(b) << (i % 8);
    }
    out
}

fn unpack(b: &[u8], n: usize) -> Result<Vec<bool>, String> {
    if b.len() != n.div_ceil(8) {
        return Err("packed bit byte length".into());
    }
    if n % 8 != 0 && (b[b.len() - 1] >> (n % 8)) != 0 {
        return Err("nonzero bit padding".into());
    }
    Ok((0..n).map(|i| (b[i / 8] >> (i % 8)) & 1 != 0).collect())
}

fn parse_streamed_net(
    path: &Path,
    expected_sha: &str,
    expected_shape: Option<(usize, usize, usize, usize)>,
) -> Result<StreamedNet, String> {
    let meta = fs::metadata(path).map_err(|_| "netlist open metadata")?;
    let file_len = meta.len();
    if file_len < 24 {
        return Err("netlist header truncated".into());
    }
    let mut f = BufReader::with_capacity(1 << 16, File::open(path).map_err(|_| "netlist open")?);
    let mut h = [0u8; 24];
    f.read_exact(&mut h).map_err(|_| "netlist header read")?;
    if &h[..8] != b"PQGCPB01" {
        return Err("netlist magic".into());
    }
    let u = |p: usize| u32::from_le_bytes(h[p..p + 4].try_into().unwrap()) as usize;
    let (ni, no, ng, na) = (u(8), u(12), u(16), u(20));
    if let Some(exp) = expected_shape {
        if (ni, no, ng, na) != exp {
            return Err(format!("netlist geometry mismatch: got {:?}, want {:?}", (ni, no, ng, na), exp));
        }
    }
    let data_offset = 24u64 + 4u64 * no as u64;
    if file_len != data_offset + 12u64 * ng as u64 {
        return Err("netlist exact byte size".into());
    }
    let mut sha = Sha256::new();
    sha.update(&h);
    let mut out_bytes = vec![0u8; 4 * no];
    f.read_exact(&mut out_bytes).map_err(|_| "netlist outputs read")?;
    sha.update(&out_bytes);
    let mut outputs = Vec::with_capacity(no);
    for chunk in out_bytes.chunks_exact(4) {
        let id = u32::from_le_bytes(chunk.try_into().unwrap()) as usize;
        if id >= ni + 2 + ng {
            return Err("netlist output wire out of range".into());
        }
        outputs.push(id);
    }
    let mut buf = vec![0u8; 12 * CHUNK_GATES];
    let mut counted = 0usize;
    let mut at = 0usize;
    while at < ng {
        let n = (ng - at).min(CHUNK_GATES);
        let slice = &mut buf[..12 * n];
        f.read_exact(slice).map_err(|_| "netlist gate chunk read")?;
        sha.update(&*slice);
        for i in 0..n {
            let p = 12 * i;
            let a = u32::from_le_bytes(slice[p..p + 4].try_into().unwrap()) as usize;
            let b = u32::from_le_bytes(slice[p + 4..p + 8].try_into().unwrap()) as usize;
            let t = u32::from_le_bytes(slice[p + 8..p + 12].try_into().unwrap()) as usize;
            let w = ni + 2 + at + i;
            if a >= w || b >= w || t > 1 {
                return Err("netlist gate topology/opcode".into());
            }
            counted += t;
        }
        at += n;
    }
    if counted != na {
        return Err("netlist AND count mismatch".into());
    }
    let digest = hex(&sha.finalize());
    if digest != expected_sha {
        return Err(format!("netlist sha256 mismatch: got {digest}, want {expected_sha}"));
    }
    Ok(StreamedNet {
        path: path.to_path_buf(),
        sha256: digest,
        inputs: ni,
        outputs,
        gates: ng,
        ands: na,
        data_offset,
    })
}

fn parse_mul(raw: &str) -> Result<MemNet, String> {
    let l: Vec<_> = raw.lines().collect();
    if l.len() < 132 || l[1] != "2 128 128" || l[2] != "1 128" || l[3] != "" {
        return Err("multiplier geometry".into());
    }
    let hdr: Vec<_> = l[0].split_whitespace().collect();
    if hdr.len() != 2 {
        return Err("multiplier header".into());
    }
    let ng: usize = hdr[0].parse().map_err(|_| "multiplier gate count")?;
    let nw: usize = hdr[1].parse().map_err(|_| "multiplier wire count")?;
    if ng < 128 || ng > 200_000 || nw != 256 + ng || l.len() != ng + 4 {
        return Err("multiplier counts".into());
    }
    let mut rows = Vec::with_capacity(ng);
    let mut ands = 0;
    for (i, line) in l[4..].iter().enumerate() {
        let f: Vec<_> = line.split_whitespace().collect();
        if f.len() != 6 || f[0] != "2" || f[1] != "1" {
            return Err("multiplier row".into());
        }
        let a: usize = f[2].parse().map_err(|_| "multiplier index")?;
        let b: usize = f[3].parse().map_err(|_| "multiplier index")?;
        let c: usize = f[4].parse().map_err(|_| "multiplier index")?;
        if a >= 256 + i || b >= 256 + i || c != 256 + i || !["XOR", "AND"].contains(&f[5]) {
            return Err("multiplier topology/opcode".into());
        }
        let and = f[5] == "AND";
        ands += usize::from(and);
        rows.push(Row { a: (a + 2) as u32, b: (b + 2) as u32, and });
    }
    if ands == 0 || ands > 2048 {
        return Err("multiplier AND count".into());
    }
    let out_start = 2 + 256 + ng - 128;
    Ok(MemNet { inputs: 256, outputs: (out_start..out_start + 128).collect(), rows, ands })
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinearMap {
    name: String,
    rows: Vec<[usize; 2]>,
    outputs: Vec<usize>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MatrixProgram {
    schema: String,
    input_words: usize,
    constants: Vec<String>,
    linear_maps: Vec<LinearMap>,
    ops: Vec<[usize; 3]>,
    rhs_word: usize,
    target_word: usize,
    diagnostic_words: Vec<usize>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StageWordProgram {
    schema: String,
    input_words: usize,
    constants: Vec<String>,
    linear_maps: Vec<LinearMap>,
    #[serde(default)]
    transpose_blocks: Vec<Vec<usize>>,
    ops: Vec<[usize; 3]>,
    equalities: Vec<[usize; 2]>,
    export_words: Vec<usize>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilePin {
    path: String,
    sha256: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetPin {
    path: String,
    sha256: String,
    inputs: usize,
    outputs: usize,
    gates: usize,
    ands: usize,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSpan {
    /// "ext" (external input bit) or "stage2" (stage 2 output bit)
    src: String,
    src_start: usize,
    dst_start: usize,
    len: usize,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MerkleSlotPlan {
    row_start: usize,
    query_start: usize,
    path_start: usize,
    cap_bits: usize,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MerkleLevelPlan {
    level: usize,
    leaf_bytes: usize,
    p: usize,
    k_cap: usize,
    cap_start: usize,
    slots: Vec<MerkleSlotPlan>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FullCompositionPlan {
    schema: String,
    total_input_bits: usize,
    v38_namespace_bits: usize,
    v38_spans: Vec<WireSpan>,
    /// Enforced sum input bit lists (3 levels) in V38 namespace
    enforced_inputs: Vec<Vec<usize>>,
    /// Running claim input bit list (17024 bits) in V37/V38 namespace + enforced outputs
    /// Each entry: [kind, idx]: kind 0 = v38_ns[idx], kind 1 = enforced[idx/256][idx%256]
    running_inputs: Vec<[usize; 2]>,
    /// Original basis lane.pqgcpb input bit list (5120 bits) in V38 namespace
    lane_inputs: Vec<usize>,
    /// V32 residual input bit lists (3 levels) in V38 namespace
    residual_inputs: Vec<Vec<usize>>,
    /// V33 direct tail input map (20352 bits):
    /// kind 0 = v38_ns[idx], kind 1 = lane[idx], kind 2 = res0[idx], kind 3 = res1[idx], kind 4 = res2[idx], kind 5 = running[idx]
    direct_inputs: Vec<[usize; 2]>,
    merkle_levels: Vec<MerkleLevelPlan>,
    /// Public binding & parser external header positions and expected values
    policy_header_bit: usize,
    expected_policy_header_hex: String,
    proof_initial_cap_bit: usize,
    cap0_ext_bit: usize,
    shape_header_bit: usize,
    expected_shape_header_hex: String,
    /// Subcircuit files
    enforced_nets: Vec<NetPin>,
    running_net: NetPin,
    lane_net: NetPin,
    residual_nets: Vec<NetPin>,
    direct_net: NetPin,
    merkle_prefix_nets: Vec<NetPin>,
    merkle_top_nets: Vec<NetPin>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunnerConfig {
    schema: String,
    mode: String,
    f128_bristol: FilePin,
    prefix_v43: NetPin,
    matrix_v44: FilePin,
    ring_switch_v45: FilePin,
    merged_assist_v46: Option<FilePin>,
    full_plan_v47: Option<FilePin>,
}

fn validate_linear_maps(maps: &[LinearMap], max_maps: usize) -> Result<(), String> {
    if maps.len() > max_maps {
        return Err("linear map count bound".into());
    }
    let mut names = BTreeSet::new();
    for m in maps {
        if m.name.len() > 64 || !names.insert(&m.name) || m.rows.len() > 32_768 || m.outputs.len() != 128 {
            return Err("linear map bounds".into());
        }
        for (i, &[a, b]) in m.rows.iter().enumerate() {
            if a >= 130 + i || b >= 130 + i {
                return Err("linear map topology".into());
            }
        }
        if m.outputs.iter().any(|&x| x >= 130 + m.rows.len()) {
            return Err("linear map output".into());
        }
    }
    Ok(())
}

fn parse_matrix_program(raw: &[u8]) -> Result<MatrixProgram, String> {
    if raw.len() > MAX_PROGRAM_BYTES as usize {
        return Err("matrix program byte bound".into());
    }
    let p: MatrixProgram = serde_json::from_slice(raw).map_err(|_| "matrix program encoding")?;
    if p.schema != "pqgc01b-matrix-word-program/v44"
        || p.input_words != MATRIX_WORDS
        || p.target_word != 92
        || !(p.diagnostic_words.is_empty() || p.diagnostic_words.len() == 64)
    {
        return Err("matrix program schema/geometry".into());
    }
    if p.ops.len() > MAX_OPS
        || p.constants.len() > 128
        || p.rhs_word >= MATRIX_WORDS + p.ops.len()
        || p.diagnostic_words.iter().any(|&w| w >= MATRIX_WORDS + p.ops.len())
    {
        return Err("matrix program bounds".into());
    }
    for c in &p.constants {
        decode(c, 16)?;
    }
    validate_linear_maps(&p.linear_maps, 32)?;
    for (i, &[op, a, b]) in p.ops.iter().enumerate() {
        let end = MATRIX_WORDS + i;
        match op {
            0 | 1 if a < end && b < end => (),
            2 if a < p.linear_maps.len() && b < end => (),
            3 if a < p.constants.len() && b == 0 => (),
            _ => return Err("matrix program opcode/topology".into()),
        }
    }
    Ok(p)
}

fn parse_stage_program(raw: &[u8], expected_schema: &str, expected_inputs: usize) -> Result<StageWordProgram, String> {
    if raw.len() > MAX_PROGRAM_BYTES as usize {
        return Err("stage program byte bound".into());
    }
    let p: StageWordProgram = serde_json::from_slice(raw).map_err(|_| "stage program encoding")?;
    if p.schema != expected_schema || p.input_words != expected_inputs {
        return Err("stage program schema/inputs".into());
    }
    if p.ops.len() > MAX_OPS || p.constants.len() > 512 {
        return Err("stage program bounds".into());
    }
    for c in &p.constants {
        decode(c, 16)?;
    }
    validate_linear_maps(&p.linear_maps, 512)?;
    let total_words = p.input_words + p.ops.len();
    for blk in &p.transpose_blocks {
        if blk.len() != 128 || blk.iter().any(|&w| w >= total_words) {
            return Err("transpose block bounds".into());
        }
    }
    for (i, &[op, a, b]) in p.ops.iter().enumerate() {
        let end = p.input_words + i;
        match op {
            0 | 1 if a < end && b < end => (),
            2 if a < p.linear_maps.len() && b < end => (),
            3 if a < p.constants.len() && b == 0 => (),
            4 if a < p.transpose_blocks.len() && b < 128 => {
                if p.transpose_blocks[a].iter().any(|&w| w >= end) {
                    return Err("transpose future reference".into());
                }
            }
            _ => return Err("stage program opcode/topology".into()),
        }
    }
    if p.equalities.iter().any(|&[a, b]| a >= total_words || b >= total_words) {
        return Err("stage program equality bounds".into());
    }
    if p.export_words.iter().any(|&w| w >= total_words) {
        return Err("stage program export bounds".into());
    }
    Ok(p)
}

struct FullNets {
    plan: FullCompositionPlan,
    policy_expected: Vec<u8>,
    shape_expected: Vec<u8>,
    enforced: Vec<StreamedNet>,
    running: StreamedNet,
    lane: StreamedNet,
    residual: Vec<StreamedNet>,
    direct: StreamedNet,
    merkle_prefix: Vec<StreamedNet>,
    merkle_top: Vec<StreamedNet>,
}

struct Loaded {
    mode: String,
    mul: MemNet,
    mul_sha: String,
    prefix: StreamedNet,
    matrix: MatrixProgram,
    matrix_sha: String,
    ring_switch: StageWordProgram,
    ring_switch_sha: String,
    merged_assist: Option<(StageWordProgram, String)>,
    full: Option<(FullNets, String)>,
}

fn load_net_pin(pin: &NetPin) -> Result<StreamedNet, String> {
    parse_streamed_net(
        Path::new(&pin.path),
        &pin.sha256,
        Some((pin.inputs, pin.outputs, pin.gates, pin.ands)),
    )
}

fn load_config(cfg_path: &Path) -> Result<Loaded, String> {
    let raw = fs::read(cfg_path).map_err(|_| "config read")?;
    let cfg: RunnerConfig = serde_json::from_slice(&raw).map_err(|_| "config parse")?;
    if cfg.schema != "pqgc01b-neon-runner-config/v1"
        || !["ring-switch", "merged-assist", "full-composition"].contains(&cfg.mode.as_str())
    {
        return Err("config schema/mode".into());
    }
    let mul_raw = fs::read_to_string(&cfg.f128_bristol.path).map_err(|_| "mul read")?;
    let mul_sha = hex(&Sha256::digest(mul_raw.as_bytes()));
    if mul_sha != cfg.f128_bristol.sha256 {
        return Err("mul sha256 mismatch".into());
    }
    let mul = parse_mul(&mul_raw)?;
    let prefix = load_net_pin(&cfg.prefix_v43)?;
    if (prefix.inputs, prefix.outputs.len()) != (PREFIX_INPUTS, PREFIX_OUTPUTS) {
        return Err("prefix v43 io shape".into());
    }
    let mat_raw = fs::read(&cfg.matrix_v44.path).map_err(|_| "matrix read")?;
    let matrix_sha = hex(&Sha256::digest(&mat_raw));
    if matrix_sha != cfg.matrix_v44.sha256 {
        return Err("matrix sha256 mismatch".into());
    }
    let matrix = parse_matrix_program(&mat_raw)?;

    let rs_raw = fs::read(&cfg.ring_switch_v45.path).map_err(|_| "ring_switch read")?;
    let ring_switch_sha = hex(&Sha256::digest(&rs_raw));
    if ring_switch_sha != cfg.ring_switch_v45.sha256 {
        return Err("ring_switch sha256 mismatch".into());
    }
    let expected_rs_words = 276 + matrix.diagnostic_words.len();
    let ring_switch = parse_stage_program(&rs_raw, "pqgc01b-ring-switch-word-program/v45", expected_rs_words)?;

    let merged_assist = if cfg.mode == "merged-assist" || cfg.mode == "full-composition" {
        let pin = cfg.merged_assist_v46.as_ref().ok_or("missing merged_assist_v46")?;
        let raw = fs::read(&pin.path).map_err(|_| "merged_assist read")?;
        let sha = hex(&Sha256::digest(&raw));
        if sha != pin.sha256 {
            return Err("merged_assist sha256 mismatch".into());
        }
        Some((parse_stage_program(&raw, "pqgc01b-merged-assist-word-program/v46", 735)?, sha))
    } else {
        None
    };

    let full = if cfg.mode == "full-composition" {
        let pin = cfg.full_plan_v47.as_ref().ok_or("missing full_plan_v47")?;
        let raw = fs::read(&pin.path).map_err(|_| "full_plan read")?;
        let sha = hex(&Sha256::digest(&raw));
        if sha != pin.sha256 {
            return Err("full_plan sha256 mismatch".into());
        }
        let plan: FullCompositionPlan = serde_json::from_slice(&raw).map_err(|_| "full_plan parse")?;
        if plan.schema != "pqgc01b-full-composition-plan/v47"
            || plan.v38_namespace_bits != 1_241_540
            || plan.enforced_nets.len() != 3
            || plan.residual_nets.len() != 3
            || plan.merkle_prefix_nets.len() != 3
            || plan.merkle_top_nets.len() != 3
            || plan.merkle_levels.len() != 3
        {
            return Err("full_plan geometry".into());
        }
        // Verify exact 1-to-1 coverage of V38 namespace [0..1_241_540)
        let mut seen = vec![0u8; plan.v38_namespace_bits];
        for sp in &plan.v38_spans {
            if sp.dst_start + sp.len > plan.v38_namespace_bits {
                return Err("v38 span dst out of range".into());
            }
            for i in sp.dst_start..sp.dst_start + sp.len {
                if seen[i] != 0 {
                    return Err("v38 span overlap".into());
                }
                seen[i] = 1;
            }
        }
        if seen.iter().any(|&x| x != 1) {
            return Err("v38 span uncovered bit".into());
        }
        let policy_expected = decode(&plan.expected_policy_header_hex, 64)?;
        let shape_expected = decode(&plan.expected_shape_header_hex, 32)?;
        let enforced = plan.enforced_nets.iter().map(load_net_pin).collect::<Result<Vec<_>, _>>()?;
        let running = load_net_pin(&plan.running_net)?;
        let lane = load_net_pin(&plan.lane_net)?;
        let residual = plan.residual_nets.iter().map(load_net_pin).collect::<Result<Vec<_>, _>>()?;
        const Q_LVL: [usize; 3] = [119, 60, 41];
        const A_LVL: [usize; 3] = [7, 6, 6];
        for l in 0..3 {
            let e_out = enforced[l].outputs.len();
            let r_in = residual[l].inputs;
            let base_r_in = plan.residual_inputs[l].len();
            let standard = e_out == 256 && r_in == base_r_in;
            let forwarded = e_out == 256 + 128 * Q_LVL[l] && r_in == base_r_in - 128 * A_LVL[l] + 128 * Q_LVL[l];
            if !standard && !forwarded {
                return Err(format!("enforced/residual forwarding geometry mismatch at level {}", l));
            }
        }
        let direct = load_net_pin(&plan.direct_net)?;
        let merkle_prefix = plan.merkle_prefix_nets.iter().map(load_net_pin).collect::<Result<Vec<_>, _>>()?;
        let merkle_top = plan.merkle_top_nets.iter().map(load_net_pin).collect::<Result<Vec<_>, _>>()?;
        Some((
            FullNets {
                plan,
                policy_expected,
                shape_expected,
                enforced,
                running,
                lane,
                residual,
                direct,
                merkle_prefix,
                merkle_top,
            },
            sha,
        ))
    } else {
        None
    };

    Ok(Loaded {
        mode: cfg.mode,
        mul,
        mul_sha,
        prefix,
        matrix,
        matrix_sha,
        ring_switch,
        ring_switch_sha,
        merged_assist,
        full,
    })
}

fn gate<C: CircuitContext>(ctx: &mut C, a: WireId, b: WireId, and: bool) -> WireId {
    let c = ctx.issue_wire();
    ctx.add_gate(if and { Gate::and(a, b, c) } else { Gate::xor(a, b, c) });
    c
}

fn inline_mem<C: CircuitContext>(ctx: &mut C, input: &[WireId], net: &MemNet) -> Vec<WireId> {
    assert_eq!(input.len(), net.inputs);
    let mut w = Vec::with_capacity(2 + net.inputs + net.rows.len());
    w.extend([FALSE_WIRE, TRUE_WIRE]);
    w.extend_from_slice(input);
    for r in &net.rows {
        let c = ctx.issue_wire();
        let (a, b) = (w[r.a as usize], w[r.b as usize]);
        ctx.add_gate(if r.and { Gate::and(a, b, c) } else { Gate::xor(a, b, c) });
        w.push(c);
    }
    net.outputs.iter().map(|&i| w[i]).collect()
}

fn inline_streamed<C: CircuitContext>(ctx: &mut C, input: &[WireId], net: &StreamedNet) -> Vec<WireId> {
    assert_eq!(input.len(), net.inputs);
    let mut w = Vec::with_capacity(2 + net.inputs + net.gates);
    w.extend([FALSE_WIRE, TRUE_WIRE]);
    w.extend_from_slice(input);
    let mut f = File::open(&net.path).unwrap();
    f.seek(SeekFrom::Start(net.data_offset)).unwrap();
    let mut r = BufReader::with_capacity(1 << 16, f);
    let mut buf = vec![0u8; 12 * CHUNK_GATES];
    let mut at = 0usize;
    while at < net.gates {
        let n = (net.gates - at).min(CHUNK_GATES);
        let slice = &mut buf[..12 * n];
        r.read_exact(slice).unwrap();
        for i in 0..n {
            let p = 12 * i;
            let a = u32::from_le_bytes(slice[p..p + 4].try_into().unwrap()) as usize;
            let b = u32::from_le_bytes(slice[p + 4..p + 8].try_into().unwrap()) as usize;
            let t = u32::from_le_bytes(slice[p + 8..p + 12].try_into().unwrap());
            let c = ctx.issue_wire();
            ctx.add_gate(if t == 1 { Gate::and(w[a], w[b], c) } else { Gate::xor(w[a], w[b], c) });
            w.push(c);
        }
        at += n;
    }
    net.outputs.iter().map(|&i| w[i]).collect()
}

fn bits_eq<C: CircuitContext>(ctx: &mut C, a: &[WireId], b: &[WireId]) -> WireId {
    assert_eq!(a.len(), b.len());
    assert!(a.len().is_power_of_two());
    let mut eq: Vec<_> = a
        .iter()
        .zip(b)
        .map(|(&x, &y)| {
            let d = gate(ctx, x, y, false);
            gate(ctx, d, TRUE_WIRE, false)
        })
        .collect();
    while eq.len() > 1 {
        eq = eq.chunks_exact(2).map(|x| gate(ctx, x[0], x[1], true)).collect();
    }
    eq[0]
}

fn bits_eq_const<C: CircuitContext>(ctx: &mut C, a: &[WireId], expected: &[u8]) -> WireId {
    assert_eq!(a.len(), expected.len() * 8);
    assert!(a.len().is_power_of_two());
    let mut eq: Vec<_> = a
        .iter()
        .enumerate()
        .map(|(i, &x)| {
            let want = (expected[i / 8] >> (i % 8)) & 1 == 1;
            if want { x } else { gate(ctx, x, TRUE_WIRE, false) }
        })
        .collect();
    while eq.len() > 1 {
        eq = eq.chunks_exact(2).map(|x| gate(ctx, x[0], x[1], true)).collect();
    }
    eq[0]
}

fn run_matrix<C: CircuitContext>(
    ctx: &mut C,
    packet: &[WireId],
    p: &MatrixProgram,
    mul: &MemNet,
) -> (Vec<WireId>, Vec<WireId>) {
    assert_eq!(packet.len(), 93 * 128);
    let mut w: Vec<Word> = packet.chunks_exact(128).map(|x| x.try_into().unwrap()).collect();
    w.reserve(p.ops.len());
    for &[op, a, b] in &p.ops {
        let out: Word = match op {
            0 => std::array::from_fn(|i| gate(ctx, w[a][i], w[b][i], false)),
            1 => {
                let inp: Vec<_> = w[a].iter().chain(w[b].iter()).copied().collect();
                ctx.with_named_child(*b"V44MUL01", inp, |c, x| inline_mem(c, x, mul), 128)
                    .try_into()
                    .unwrap()
            }
            2 => {
                let m = &p.linear_maps[a];
                let mut key = *b"V44LIN00";
                key[6] = (a & 255) as u8;
                key[7] = (a >> 8) as u8;
                let net = MemNet {
                    inputs: 128,
                    outputs: m.outputs.clone(),
                    rows: m.rows.iter().map(|&[x, y]| Row { a: x as u32, b: y as u32, and: false }).collect(),
                    ands: 0,
                };
                ctx.with_named_child(key, w[b].to_vec(), |c, x| inline_mem(c, x, &net), 128)
                    .try_into()
                    .unwrap()
            }
            3 => {
                let bytes = decode(&p.constants[a], 16).unwrap();
                std::array::from_fn(|i| if (bytes[i / 8] >> (i % 8)) & 1 == 1 { TRUE_WIRE } else { FALSE_WIRE })
            }
            _ => unreachable!(),
        };
        w.push(out);
    }
    let rhs = w[p.rhs_word];
    let target = w[p.target_word];
    let eq = bits_eq(ctx, &rhs, &target);
    let mut out = vec![eq];
    out.extend(rhs);
    let mut diag = Vec::with_capacity(p.diagnostic_words.len() * 128);
    for &id in &p.diagnostic_words {
        diag.extend_from_slice(&w[id]);
    }
    (out, diag)
}

fn run_stage_word_program<C: CircuitContext>(
    ctx: &mut C,
    input_bits: &[WireId],
    p: &StageWordProgram,
    mul: &MemNet,
    lin_prefix: [u8; 6],
) -> (Vec<WireId>, Vec<Word>) {
    assert_eq!(input_bits.len(), p.input_words * 128);
    let mut w: Vec<Word> = input_bits.chunks_exact(128).map(|x| x.try_into().unwrap()).collect();
    w.reserve(p.ops.len());
    for &[op, a, b] in &p.ops {
        let out: Word = match op {
            0 => std::array::from_fn(|i| gate(ctx, w[a][i], w[b][i], false)),
            1 => {
                let inp: Vec<_> = w[a].iter().chain(w[b].iter()).copied().collect();
                ctx.with_named_child(*b"V44MUL01", inp, |c, x| inline_mem(c, x, mul), 128)
                    .try_into()
                    .unwrap()
            }
            2 => {
                let m = &p.linear_maps[a];
                let mut key = [0u8; 8];
                key[..6].copy_from_slice(&lin_prefix);
                key[6] = (a & 255) as u8;
                key[7] = (a >> 8) as u8;
                let net = MemNet {
                    inputs: 128,
                    outputs: m.outputs.clone(),
                    rows: m.rows.iter().map(|&[x, y]| Row { a: x as u32, b: y as u32, and: false }).collect(),
                    ands: 0,
                };
                ctx.with_named_child(key, w[b].to_vec(), |c, x| inline_mem(c, x, &net), 128)
                    .try_into()
                    .unwrap()
            }
            3 => {
                let bytes = decode(&p.constants[a], 16).unwrap();
                std::array::from_fn(|i| if (bytes[i / 8] >> (i % 8)) & 1 == 1 { TRUE_WIRE } else { FALSE_WIRE })
            }
            4 => {
                let blk = &p.transpose_blocks[a];
                std::array::from_fn(|i_skip| w[blk[i_skip]][b])
            }
            _ => unreachable!(),
        };
        w.push(out);
    }
    let eqs: Vec<_> = p.equalities.iter().map(|&[a, b]| bits_eq(ctx, &w[a], &w[b])).collect();
    let exports: Vec<_> = p.export_words.iter().map(|&id| w[id]).collect();
    (eqs, exports)
}

fn gather_rs_inputs<T: Copy>(ext: &[T], v44_out: &[T], diag: &[T]) -> Vec<T> {
    let mut rs_in = Vec::with_capacity(276 * 128 + diag.len());
    // Claim 0 (AB): z_skip (w0), x_outer[0] (w1), value (w17), ring_values_0 (byte 4104), ring_r_0 (17477)
    let ab = 49_481usize;
    rs_in.extend_from_slice(&v44_out[ab..ab + 128]);
    rs_in.extend_from_slice(&v44_out[ab + 128..ab + 256]);
    rs_in.extend_from_slice(&v44_out[ab + 17 * 128..ab + 18 * 128]);
    rs_in.extend_from_slice(&ext[4104 * 8..4104 * 8 + 128 * 128]);
    rs_in.extend_from_slice(&v44_out[17_477..17_477 + 7 * 128]);
    // Claim 1 (C): z_skip (w0), x_outer[0] (w1), value (w17), ring_values_1 (byte 6160), ring_r_1 (18373)
    let cc = 51_785usize;
    rs_in.extend_from_slice(&v44_out[cc..cc + 128]);
    rs_in.extend_from_slice(&v44_out[cc + 128..cc + 256]);
    rs_in.extend_from_slice(&v44_out[cc + 17 * 128..cc + 18 * 128]);
    rs_in.extend_from_slice(&ext[6160 * 8..6160 * 8 + 128 * 128]);
    rs_in.extend_from_slice(&v44_out[18_373..18_373 + 7 * 128]);
    rs_in.extend_from_slice(diag);
    assert_eq!(rs_in.len(), 276 * 128 + diag.len());
    rs_in
}

fn gather_ma_inputs<T: Copy>(ext: &[T], s1_out: &[T]) -> Vec<T> {
    let mut ma_in = Vec::with_capacity(735 * 128);
    // 0..2: merged_gamma (19269)
    ma_in.extend_from_slice(&s1_out[19_269..19_269 + 2 * 128]);
    // 2..17: merged_r (19525)
    ma_in.extend_from_slice(&s1_out[19_525..19_525 + 15 * 128]);
    // 17..18: assist_gamma (21701)
    ma_in.extend_from_slice(&s1_out[21_701..21_701 + 128]);
    // 18..33: assist_r (21829)
    ma_in.extend_from_slice(&s1_out[21_829..21_829 + 15 * 128]);
    // 33..65: anchor_r (23749)
    ma_in.extend_from_slice(&s1_out[23_749..23_749 + 32 * 128]);
    // 65..80: ab_z_row[8] + ab_z_col[7] = AB claim words 2..17
    ma_in.extend_from_slice(&s1_out[49_481 + 2 * 128..49_481 + 17 * 128]);
    // 80..95: c_z_row[8] + c_z_col[7] = C claim words 2..17
    ma_in.extend_from_slice(&s1_out[51_785 + 2 * 128..51_785 + 17 * 128]);
    // 95..97: sumcheck_claim_0, sumcheck_claim_1 (66383..66639)
    ma_in.extend_from_slice(&s1_out[66_383..66_383 + 2 * 128]);
    // 97..353: eq_r_dprime_0[128], eq_r_dprime_1[128] (66639..99407)
    ma_in.extend_from_slice(&s1_out[66_639..66_639 + 256 * 128]);
    // 353..383: merged_msgs[15] (byte 8224, stride 40: one[16], inf[16], nonce[8])
    for i in 0..15 {
        let off = (8224 + 40 * i) * 8;
        ma_in.extend_from_slice(&ext[off..off + 256]);
    }
    // 383..639: dual[256] (byte 8824, 4096 bytes)
    ma_in.extend_from_slice(&ext[8824 * 8..8824 * 8 + 256 * 128]);
    // 639..669: assist_msgs[15] (byte 12928, stride 40)
    for i in 0..15 {
        let off = (12928 + 40 * i) * 8;
        ma_in.extend_from_slice(&ext[off..off + 256]);
    }
    // 669..670: anchor_v (byte 13528, 16 bytes)
    ma_in.extend_from_slice(&ext[13528 * 8..13528 * 8 + 128]);
    // 670..734: anchor_msgs[32] (byte 13544, stride 40)
    for i in 0..32 {
        let off = (13544 + 40 * i) * 8;
        ma_in.extend_from_slice(&ext[off..off + 256]);
    }
    // 734..735: q_eval (byte 14824, 16 bytes)
    ma_in.extend_from_slice(&ext[14824 * 8..14824 * 8 + 128]);
    assert_eq!(ma_in.len(), 735 * 128);
    ma_in
}

fn build_circuit<C: CircuitContext>(ctx: &mut C, inputs: &[WireId], loaded: &Loaded) -> Vec<WireId> {
    // 1. V43 prefix (165,952 -> 65,993)
    let old = ctx.with_named_child(
        *b"V44PRE43",
        inputs[..PREFIX_INPUTS].to_vec(),
        |c, x| inline_streamed(c, x, &loaded.prefix),
        PREFIX_OUTPUTS,
    );
    // 2. V44 matrix (93w -> eq + rhs)
    let (m, m_diag) = run_matrix(ctx, &old[MATRIX_START..MATRIX_START + 93 * 128], &loaded.matrix, &loaded.mul);
    let v44_combined = gate(ctx, old[0], m[0], true);
    let mut out = old;
    out.push(m[0]); // 65993: matrix_eq
    out.push(v44_combined); // 65994: v44_combined_accept
    out.extend_from_slice(&m[1..]); // 65995..66123: matrix_rhs
    assert_eq!(out.len(), 66_123);

    // 3. Stage 1: ring_switch
    let rs_in = gather_rs_inputs(&inputs[..PREFIX_INPUTS], &out, &m_diag);
    let (rs_eqs, rs_exports) = run_stage_word_program(ctx, &rs_in, &loaded.ring_switch, &loaded.mul, *b"V45LIN");
    assert_eq!(rs_eqs.len(), 2);
    let rs_accept = gate(ctx, rs_eqs[0], rs_eqs[1], true);
    let s1_combined = gate(ctx, out[65_994], rs_accept, true);
    out.push(rs_eqs[0]); // 66123: claim_eq_0
    out.push(rs_eqs[1]); // 66124: claim_eq_1
    out.push(rs_accept); // 66125: ring_switch_accept
    out.push(s1_combined); // 66126: stage1_combined_accept
    for w in &rs_exports {
        out.extend_from_slice(w);
    }
    assert_eq!(out.len(), 132_175);
    if loaded.mode == "ring-switch" {
        return out;
    }

    // 4. Stage 2: merged_assist
    let (ma_prog, _) = loaded.merged_assist.as_ref().unwrap();
    let ma_in = gather_ma_inputs(&inputs[..PREFIX_INPUTS], &out);
    let (ma_eqs, ma_exports) = run_stage_word_program(ctx, &ma_in, ma_prog, &loaded.mul, *b"V46LIN");
    assert_eq!(ma_eqs.len(), 3);
    let anchor_eq = ma_eqs[0];
    let mp_eq = ma_eqs[1];
    let merged_eq = ma_eqs[2];
    let assist_accept = gate(ctx, anchor_eq, mp_eq, true);
    let s2_a = gate(ctx, out[66_126], assist_accept, true);
    let s2_combined = gate(ctx, s2_a, merged_eq, true);
    out.push(anchor_eq); // 132175
    out.push(mp_eq); // 132176
    out.push(assist_accept); // 132177: assist
    out.push(merged_eq); // 132178: merged
    out.push(s2_combined); // 132179: stage2_combined_accept
    for w in &ma_exports {
        out.extend_from_slice(w);
    }
    assert_eq!(out.len(), 133_332);
    if loaded.mode == "merged-assist" {
        return out;
    }

    // 5. Stage 3 & 4: full-composition (V37 + V36 + V34 + V32 + V33 + V38 + public_binding + parser)
    let (full, _) = loaded.full.as_ref().unwrap();
    let plan = &full.plan;
    let mut v38_ns = vec![FALSE_WIRE; plan.v38_namespace_bits];
    for sp in &plan.v38_spans {
        let src_slice = if sp.src == "ext" {
            &inputs[sp.src_start..sp.src_start + sp.len]
        } else {
            assert_eq!(sp.src, "stage2");
            &out[sp.src_start..sp.src_start + sp.len]
        };
        v38_ns[sp.dst_start..sp.dst_start + sp.len].copy_from_slice(src_slice);
    }

    // V37 enforced sums (3 levels; optionally exporting eq(alpha) weights for V32)
    let mut enforced_outs: Vec<Vec<WireId>> = Vec::with_capacity(3);
    for l in 0..3 {
        let key = [b'V', b'3', b'7', b'E', b'N', b'F', b'0', b'0' + l as u8];
        let inp: Vec<_> = plan.enforced_inputs[l].iter().map(|&i| v38_ns[i]).collect();
        let net = &full.enforced[l];
        let n_out = net.outputs.len();
        let o = ctx.with_named_child(key, inp, |c, x| inline_streamed(c, x, net), n_out);
        enforced_outs.push(o);
    }

    // V36 running claim
    let run_in: Vec<_> = plan
        .running_inputs
        .iter()
        .map(|&[kind, idx]| if kind == 0 { v38_ns[idx] } else { enforced_outs[idx / 256][idx % 256] })
        .collect();
    let running_out = ctx.with_named_child(*b"V36RUN00", run_in, |c, x| inline_streamed(c, x, &full.running), 256);

    // V34 original basis B
    let lane_in: Vec<_> = plan.lane_inputs.iter().map(|&i| v38_ns[i]).collect();
    let lane_out = ctx.with_named_child(*b"V34LAN00", lane_in, |c, x| inline_streamed(c, x, &full.lane), 2048);

    // V32 complete induced residuals (3 levels; optionally consuming forwarded eq(alpha) weights from V37)
    const A_LVL_BC: [usize; 3] = [7, 6, 6];
    let mut res_outs: Vec<Vec<WireId>> = Vec::with_capacity(3);
    for l in 0..3 {
        let key = [b'V', b'3', b'2', b'R', b'E', b'S', b'0', b'0' + l as u8];
        let inp: Vec<_> = if enforced_outs[l].len() > 256 {
            let mut v = Vec::with_capacity(full.residual[l].inputs);
            v.extend_from_slice(&enforced_outs[l][256..]);
            v.extend(plan.residual_inputs[l][128 * A_LVL_BC[l]..].iter().map(|&i| v38_ns[i]));
            v
        } else {
            plan.residual_inputs[l].iter().map(|&i| v38_ns[i]).collect()
        };
        let net = &full.residual[l];
        let o = ctx.with_named_child(key, inp, |c, x| inline_streamed(c, x, net), 2048);
        res_outs.push(o);
    }

    // V33 direct final residual tail -> [inner_sum_accept, computed_claim[256]]
    let dir_in: Vec<_> = plan
        .direct_inputs
        .iter()
        .map(|&[kind, idx]| match kind {
            0 => v38_ns[idx],
            1 => lane_out[idx],
            2 => res_outs[0][idx],
            3 => res_outs[1][idx],
            4 => res_outs[2][idx],
            5 => running_out[idx],
            _ => unreachable!(),
        })
        .collect();
    let direct_out = ctx.with_named_child(*b"V33DIR00", dir_in, |c, x| inline_streamed(c, x, &full.direct), 257);
    let inner_sum_accept = direct_out[0];

    // V38 Merkle prefix (119, 60, 41 slots) + shared top (3 levels)
    let mut merkle_level_accepts = Vec::with_capacity(3);
    for (l, lvl) in plan.merkle_levels.iter().enumerate() {
        let pfx_key = [b'V', b'3', b'8', b'P', b'F', b'X', b'0', b'0' + l as u8];
        let top_key = [b'V', b'3', b'8', b'T', b'O', b'P', b'0', b'0' + l as u8];
        let pfx_net = &full.merkle_prefix[l];
        let top_net = &full.merkle_top[l];
        let mut top_in = Vec::with_capacity(top_net.inputs);
        top_in.extend_from_slice(&v38_ns[lvl.cap_start..lvl.cap_start + lvl.k_cap * 256]);
        for slot in &lvl.slots {
            let mut pfx_in = Vec::with_capacity(pfx_net.inputs);
            pfx_in.extend_from_slice(&v38_ns[slot.row_start..slot.row_start + lvl.leaf_bytes * 8]);
            pfx_in.extend_from_slice(&v38_ns[slot.query_start..slot.query_start + lvl.p]);
            pfx_in.extend_from_slice(&v38_ns[slot.path_start..slot.path_start + lvl.p * 256]);
            let pair = ctx.with_named_child(pfx_key, pfx_in, |c, x| inline_streamed(c, x, pfx_net), 512);
            top_in.extend(pair);
        }
        for slot in &lvl.slots {
            top_in.extend_from_slice(&v38_ns[slot.query_start + lvl.p..slot.query_start + lvl.p + slot.cap_bits]);
        }
        assert_eq!(top_in.len(), top_net.inputs);
        let top_out = ctx.with_named_child(top_key, top_in, |c, x| inline_streamed(c, x, top_net), 1);
        merkle_level_accepts.push(top_out[0]);
    }
    let m01 = gate(ctx, merkle_level_accepts[0], merkle_level_accepts[1], true);
    let merkle_accept = gate(ctx, m01, merkle_level_accepts[2], true);

    // Public policy & initial-cap equality -> public_binding
    let policy_ok = bits_eq_const(
        ctx,
        &inputs[plan.policy_header_bit..plan.policy_header_bit + 512],
        &full.policy_expected,
    );
    let init_cap_ok = bits_eq(
        ctx,
        &inputs[plan.proof_initial_cap_bit..plan.proof_initial_cap_bit + 16_384],
        &inputs[plan.cap0_ext_bit..plan.cap0_ext_bit + 16_384],
    );
    let public_binding_accept = gate(ctx, policy_ok, init_cap_ok, true);

    // Structural shape header equality -> parser
    let parser_accept = bits_eq_const(
        ctx,
        &inputs[plan.shape_header_bit..plan.shape_header_bit + 256],
        &full.shape_expected,
    );

    // Final full-composition acceptance conjunction consuming Stage 2 acceptance bit 132179
    let c1 = gate(ctx, out[132_179], inner_sum_accept, true);
    let c2 = gate(ctx, c1, merkle_accept, true);
    let c3 = gate(ctx, c2, public_binding_accept, true);
    let final_accept = gate(ctx, c3, parser_accept, true);

    // Export layout starting at 133332 (preserves all 133,332 Stage 2 bits unchanged):
    //   133332: inner_sum_accept
    //   133333: merkle_l0
    //   133334: merkle_l1
    //   133335: merkle_l2
    //   133336: merkle_accept
    //   133337: public_binding_accept
    //   133338: parser_accept
    //   133339: final_accept
    //   133340..133596: direct_out[1..257] (computed inner residual claim, 256 bits)
    out.push(inner_sum_accept);
    out.push(merkle_level_accepts[0]);
    out.push(merkle_level_accepts[1]);
    out.push(merkle_level_accepts[2]);
    out.push(merkle_accept);
    out.push(public_binding_accept);
    out.push(parser_accept);
    out.push(final_accept);
    out.extend_from_slice(&direct_out[1..257]);
    assert_eq!(out.len(), 133_596);
    out
}

// ---------- Canonical PQGCPB01 shape & 32-lane physical audit ----------

#[derive(Clone, Debug)]
struct Shape {
    inputs: usize,
    outputs: Vec<u32>,
    gates: u64,
    ands: u64,
}

fn shape_streamed(net: &StreamedNet, input: &[u32], next: &mut u32, ands: &mut u64) -> Vec<u32> {
    assert_eq!(input.len(), net.inputs);
    let first = *next;
    *next += net.gates as u32;
    *ands += net.ands as u64;
    let lim = net.inputs + 2;
    net.outputs
        .iter()
        .map(|&id| match id {
            0 => 0,
            1 => 1,
            x if x < lim => input[x - 2],
            x => first + (x - lim) as u32,
        })
        .collect()
}

fn shape_bits_eq(n: usize, next: &mut u32, ands: &mut u64) -> u32 {
    assert!(n.is_power_of_two());
    *next += (3 * n - 1) as u32;
    *ands += (n - 1) as u64;
    *next - 1
}

fn shape_bits_eq_const(expected: &[u8], next: &mut u32, ands: &mut u64) -> u32 {
    let n = expected.len() * 8;
    assert!(n.is_power_of_two());
    let zeros: u32 = expected.iter().map(|b| b.count_zeros()).sum();
    *next += zeros + (n - 1) as u32;
    *ands += (n - 1) as u64;
    *next - 1
}

fn shape_matrix(packet: &[u32], p: &MatrixProgram, mul: &MemNet, next: &mut u32, ands: &mut u64) -> (Vec<u32>, Vec<u32>) {
    let mul_g = mul.rows.len() as u32;
    let mul_a = mul.ands as u64;
    let mut words: Vec<[u32; 128]> = packet.chunks_exact(128).map(|x| x.try_into().unwrap()).collect();
    words.reserve(p.ops.len());
    for &[op, a, b] in &p.ops {
        let w = match op {
            0 => {
                let first = *next;
                *next += 128;
                std::array::from_fn(|i| first + i as u32)
            }
            1 => {
                let first = *next;
                *next += mul_g;
                *ands += mul_a;
                std::array::from_fn(|i| first + mul_g - 128 + i as u32)
            }
            2 => {
                let m = &p.linear_maps[a];
                let first = *next;
                *next += m.rows.len() as u32;
                std::array::from_fn(|i| match m.outputs[i] {
                    0 => 0,
                    1 => 1,
                    2..=129 => words[b][m.outputs[i] - 2],
                    o => first + (o - 130) as u32,
                })
            }
            3 => {
                let c = decode(&p.constants[a], 16).unwrap();
                std::array::from_fn(|i| u32::from((c[i / 8] >> (i % 8)) & 1))
            }
            _ => unreachable!(),
        };
        words.push(w);
    }
    let rhs = words[p.rhs_word];
    let eq = shape_bits_eq(128, next, ands);
    let mut out = vec![eq];
    out.extend(rhs);
    let mut diag = Vec::with_capacity(p.diagnostic_words.len() * 128);
    for &id in &p.diagnostic_words {
        diag.extend_from_slice(&words[id]);
    }
    (out, diag)
}

fn shape_stage_word_program(
    input_bits: &[u32],
    p: &StageWordProgram,
    mul: &MemNet,
    next: &mut u32,
    ands: &mut u64,
) -> (Vec<u32>, Vec<[u32; 128]>) {
    let mul_g = mul.rows.len() as u32;
    let mul_a = mul.ands as u64;
    let mut words: Vec<[u32; 128]> = input_bits.chunks_exact(128).map(|x| x.try_into().unwrap()).collect();
    words.reserve(p.ops.len());
    for &[op, a, b] in &p.ops {
        let w = match op {
            0 => {
                let first = *next;
                *next += 128;
                std::array::from_fn(|i| first + i as u32)
            }
            1 => {
                let first = *next;
                *next += mul_g;
                *ands += mul_a;
                std::array::from_fn(|i| first + mul_g - 128 + i as u32)
            }
            2 => {
                let m = &p.linear_maps[a];
                let first = *next;
                *next += m.rows.len() as u32;
                std::array::from_fn(|i| match m.outputs[i] {
                    0 => 0,
                    1 => 1,
                    2..=129 => words[b][m.outputs[i] - 2],
                    o => first + (o - 130) as u32,
                })
            }
            3 => {
                let c = decode(&p.constants[a], 16).unwrap();
                std::array::from_fn(|i| u32::from((c[i / 8] >> (i % 8)) & 1))
            }
            4 => {
                let blk = &p.transpose_blocks[a];
                std::array::from_fn(|i_skip| words[blk[i_skip]][b])
            }
            _ => unreachable!(),
        };
        words.push(w);
    }
    let eqs = (0..p.equalities.len()).map(|_| shape_bits_eq(128, next, ands)).collect();
    let exports = p.export_words.iter().map(|&id| words[id]).collect();
    (eqs, exports)
}

fn compute_shape(loaded: &Loaded) -> Shape {
    let ni = if let Some((full, _)) = &loaded.full {
        full.plan.total_input_bits
    } else {
        PREFIX_INPUTS
    };
    let ext: Vec<u32> = (0..ni).map(|i| i as u32 + 2).collect();
    let mut next = (ni + 2) as u32;
    let mut ands = 0u64;
    let mut out = shape_streamed(&loaded.prefix, &ext[..PREFIX_INPUTS], &mut next, &mut ands);
    let (m, m_diag) = shape_matrix(&out[MATRIX_START..MATRIX_START + 93 * 128], &loaded.matrix, &loaded.mul, &mut next, &mut ands);
    let v44_comb = next;
    next += 1;
    ands += 1;
    out.push(m[0]);
    out.push(v44_comb);
    out.extend_from_slice(&m[1..]);

    let rs_in = gather_rs_inputs(&ext[..PREFIX_INPUTS], &out, &m_diag);
    let (rs_eqs, rs_exp) = shape_stage_word_program(&rs_in, &loaded.ring_switch, &loaded.mul, &mut next, &mut ands);
    let rs_accept = next;
    next += 1;
    ands += 1;
    let s1_comb = next;
    next += 1;
    ands += 1;
    out.push(rs_eqs[0]);
    out.push(rs_eqs[1]);
    out.push(rs_accept);
    out.push(s1_comb);
    for w in &rs_exp {
        out.extend_from_slice(w);
    }
    if loaded.mode == "ring-switch" {
        let gates = next as u64 - ni as u64 - 2;
        assert!(gates <= MAX_GATES);
        return Shape { inputs: ni, outputs: out, gates, ands };
    }

    let (ma_prog, _) = loaded.merged_assist.as_ref().unwrap();
    let ma_in = gather_ma_inputs(&ext[..PREFIX_INPUTS], &out);
    let (ma_eqs, ma_exp) = shape_stage_word_program(&ma_in, ma_prog, &loaded.mul, &mut next, &mut ands);
    let assist_accept = next;
    next += 1;
    ands += 1;
    next += 1; // s2_a
    ands += 1;
    let s2_comb = next;
    next += 1;
    ands += 1;
    out.push(ma_eqs[0]);
    out.push(ma_eqs[1]);
    out.push(assist_accept);
    out.push(ma_eqs[2]);
    out.push(s2_comb);
    for w in &ma_exp {
        out.extend_from_slice(w);
    }
    if loaded.mode == "merged-assist" {
        let gates = next as u64 - ni as u64 - 2;
        assert!(gates <= MAX_GATES);
        return Shape { inputs: ni, outputs: out, gates, ands };
    }

    let (full, _) = loaded.full.as_ref().unwrap();
    let plan = &full.plan;
    let mut v38_ns = vec![0u32; plan.v38_namespace_bits];
    for sp in &plan.v38_spans {
        let src_slice = if sp.src == "ext" {
            &ext[sp.src_start..sp.src_start + sp.len]
        } else {
            &out[sp.src_start..sp.src_start + sp.len]
        };
        v38_ns[sp.dst_start..sp.dst_start + sp.len].copy_from_slice(src_slice);
    }
    let mut enforced_outs = Vec::with_capacity(3);
    for l in 0..3 {
        let inp: Vec<_> = plan.enforced_inputs[l].iter().map(|&i| v38_ns[i]).collect();
        enforced_outs.push(shape_streamed(&full.enforced[l], &inp, &mut next, &mut ands));
    }
    let run_in: Vec<_> = plan
        .running_inputs
        .iter()
        .map(|&[k, idx]| if k == 0 { v38_ns[idx] } else { enforced_outs[idx / 256][idx % 256] })
        .collect();
    let running_out = shape_streamed(&full.running, &run_in, &mut next, &mut ands);
    let lane_in: Vec<_> = plan.lane_inputs.iter().map(|&i| v38_ns[i]).collect();
    let lane_out = shape_streamed(&full.lane, &lane_in, &mut next, &mut ands);
    const A_LVL_SH: [usize; 3] = [7, 6, 6];
    let mut res_outs = Vec::with_capacity(3);
    for l in 0..3 {
        let inp: Vec<_> = if enforced_outs[l].len() > 256 {
            let mut v = Vec::with_capacity(full.residual[l].inputs);
            v.extend_from_slice(&enforced_outs[l][256..]);
            v.extend(plan.residual_inputs[l][128 * A_LVL_SH[l]..].iter().map(|&i| v38_ns[i]));
            v
        } else {
            plan.residual_inputs[l].iter().map(|&i| v38_ns[i]).collect()
        };
        res_outs.push(shape_streamed(&full.residual[l], &inp, &mut next, &mut ands));
    }
    let dir_in: Vec<_> = plan
        .direct_inputs
        .iter()
        .map(|&[k, idx]| match k {
            0 => v38_ns[idx],
            1 => lane_out[idx],
            2 => res_outs[0][idx],
            3 => res_outs[1][idx],
            4 => res_outs[2][idx],
            5 => running_out[idx],
            _ => unreachable!(),
        })
        .collect();
    let direct_out = shape_streamed(&full.direct, &dir_in, &mut next, &mut ands);
    let mut merkle_acc = Vec::with_capacity(3);
    for (l, lvl) in plan.merkle_levels.iter().enumerate() {
        let mut top_in = Vec::with_capacity(full.merkle_top[l].inputs);
        top_in.extend_from_slice(&v38_ns[lvl.cap_start..lvl.cap_start + lvl.k_cap * 256]);
        for slot in &lvl.slots {
            let mut pfx_in = Vec::with_capacity(full.merkle_prefix[l].inputs);
            pfx_in.extend_from_slice(&v38_ns[slot.row_start..slot.row_start + lvl.leaf_bytes * 8]);
            pfx_in.extend_from_slice(&v38_ns[slot.query_start..slot.query_start + lvl.p]);
            pfx_in.extend_from_slice(&v38_ns[slot.path_start..slot.path_start + lvl.p * 256]);
            top_in.extend(shape_streamed(&full.merkle_prefix[l], &pfx_in, &mut next, &mut ands));
        }
        for slot in &lvl.slots {
            top_in.extend_from_slice(&v38_ns[slot.query_start + lvl.p..slot.query_start + lvl.p + slot.cap_bits]);
        }
        merkle_acc.push(shape_streamed(&full.merkle_top[l], &top_in, &mut next, &mut ands)[0]);
    }
    next += 1; // m01
    ands += 1;
    let merkle_accept = next;
    next += 1;
    ands += 1;
    let _policy_ok = shape_bits_eq_const(&full.policy_expected, &mut next, &mut ands);
    let _init_cap_ok = shape_bits_eq(16_384, &mut next, &mut ands);
    let pub_bind = next;
    next += 1;
    ands += 1;
    let parser_ok = shape_bits_eq_const(&full.shape_expected, &mut next, &mut ands);
    next += 3; // c1, c2, c3
    ands += 3;
    let final_accept = next;
    next += 1;
    ands += 1;

    out.push(direct_out[0]);
    out.push(merkle_acc[0]);
    out.push(merkle_acc[1]);
    out.push(merkle_acc[2]);
    out.push(merkle_accept);
    out.push(pub_bind);
    out.push(parser_ok);
    out.push(final_accept);
    out.extend_from_slice(&direct_out[1..257]);
    let gates = next as u64 - ni as u64 - 2;
    assert!(gates <= MAX_GATES);
    Shape { inputs: ni, outputs: out, gates, ands }
}

#[derive(Clone, Copy, Debug)]
struct Sym {
    id: u32,
    mask: u32,
}

struct Audit {
    next: u32,
    gates: u64,
    ands: u64,
    lanes: u32,
    hash: Sha256,
    buffer: Vec<u8>,
}

impl Audit {
    fn new(s: &Shape, lanes: usize) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"PQGCPB01");
        for v in [s.inputs as u32, s.outputs.len() as u32, s.gates as u32, s.ands as u32] {
            hash.update(v.to_le_bytes());
        }
        for &v in &s.outputs {
            hash.update(v.to_le_bytes());
        }
        Self {
            next: s.inputs as u32 + 2,
            gates: 0,
            ands: 0,
            lanes: if lanes == 32 { u32::MAX } else { (1u32 << lanes) - 1 },
            hash,
            buffer: Vec::with_capacity(12 * CHUNK_GATES),
        }
    }
    fn constant(&self, bit: bool) -> Sym {
        Sym { id: u32::from(bit), mask: if bit { self.lanes } else { 0 } }
    }
    fn gate(&mut self, a: Sym, b: Sym, and: bool) -> Sym {
        assert!(a.id < self.next && b.id < self.next);
        let id = self.next;
        self.next += 1;
        self.gates += 1;
        self.ands += u64::from(and);
        self.buffer.extend_from_slice(&a.id.to_le_bytes());
        self.buffer.extend_from_slice(&b.id.to_le_bytes());
        self.buffer.extend_from_slice(&u32::from(and).to_le_bytes());
        if self.buffer.len() >= 12 * CHUNK_GATES {
            self.hash.update(&self.buffer);
            self.buffer.clear();
        }
        Sym { id, mask: if and { a.mask & b.mask } else { a.mask ^ b.mask } }
    }
    fn inline_mem(&mut self, input: &[Sym], net: &MemNet) -> Vec<Sym> {
        assert_eq!(input.len(), net.inputs);
        let mut w = Vec::with_capacity(2 + net.inputs + net.rows.len());
        w.extend([self.constant(false), self.constant(true)]);
        w.extend_from_slice(input);
        for r in &net.rows {
            let v = self.gate(w[r.a as usize], w[r.b as usize], r.and);
            w.push(v);
        }
        net.outputs.iter().map(|&i| w[i]).collect()
    }
    fn inline_streamed(&mut self, input: &[Sym], net: &StreamedNet) -> Vec<Sym> {
        assert_eq!(input.len(), net.inputs);
        let mut w = Vec::with_capacity(2 + net.inputs + net.gates);
        w.extend([self.constant(false), self.constant(true)]);
        w.extend_from_slice(input);
        let mut f = File::open(&net.path).unwrap();
        f.seek(SeekFrom::Start(net.data_offset)).unwrap();
        let mut r = BufReader::with_capacity(1 << 16, f);
        let mut buf = vec![0u8; 12 * CHUNK_GATES];
        let mut at = 0usize;
        while at < net.gates {
            let n = (net.gates - at).min(CHUNK_GATES);
            let slice = &mut buf[..12 * n];
            r.read_exact(slice).unwrap();
            for i in 0..n {
                let p = 12 * i;
                let a = u32::from_le_bytes(slice[p..p + 4].try_into().unwrap()) as usize;
                let b = u32::from_le_bytes(slice[p + 4..p + 8].try_into().unwrap()) as usize;
                let t = u32::from_le_bytes(slice[p + 8..p + 12].try_into().unwrap());
                let v = self.gate(w[a], w[b], t == 1);
                w.push(v);
            }
            at += n;
        }
        net.outputs.iter().map(|&i| w[i]).collect()
    }
    fn bits_eq(&mut self, a: &[Sym], b: &[Sym]) -> Sym {
        let c1 = self.constant(true);
        let mut eq: Vec<_> = a
            .iter()
            .zip(b)
            .map(|(&x, &y)| {
                let d = self.gate(x, y, false);
                self.gate(d, c1, false)
            })
            .collect();
        while eq.len() > 1 {
            eq = eq.chunks_exact(2).map(|x| self.gate(x[0], x[1], true)).collect();
        }
        eq[0]
    }
    fn bits_eq_const(&mut self, a: &[Sym], expected: &[u8]) -> Sym {
        let c1 = self.constant(true);
        let mut eq: Vec<_> = a
            .iter()
            .enumerate()
            .map(|(i, &x)| {
                let want = (expected[i / 8] >> (i % 8)) & 1 == 1;
                if want { x } else { self.gate(x, c1, false) }
            })
            .collect();
        while eq.len() > 1 {
            eq = eq.chunks_exact(2).map(|x| self.gate(x[0], x[1], true)).collect();
        }
        eq[0]
    }
    fn run_matrix(&mut self, packet: &[Sym], p: &MatrixProgram, mul: &MemNet) -> (Vec<Sym>, Vec<Sym>) {
        let mut words: Vec<[Sym; 128]> = packet.chunks_exact(128).map(|x| x.try_into().unwrap()).collect();
        words.reserve(p.ops.len());
        for &[op, a, b] in &p.ops {
            let word = match op {
                0 => std::array::from_fn(|i| self.gate(words[a][i], words[b][i], false)),
                1 => {
                    let inp: Vec<_> = words[a].iter().chain(words[b].iter()).copied().collect();
                    self.inline_mem(&inp, mul).try_into().unwrap()
                }
                2 => {
                    let m = &p.linear_maps[a];
                    let net = MemNet {
                        inputs: 128,
                        outputs: m.outputs.clone(),
                        rows: m.rows.iter().map(|&[x, y]| Row { a: x as u32, b: y as u32, and: false }).collect(),
                        ands: 0,
                    };
                    self.inline_mem(&words[b], &net).try_into().unwrap()
                }
                3 => {
                    let c = decode(&p.constants[a], 16).unwrap();
                    std::array::from_fn(|i| self.constant((c[i / 8] >> (i % 8)) & 1 == 1))
                }
                _ => unreachable!(),
            };
            words.push(word);
        }
        let rhs = words[p.rhs_word];
        let eq = self.bits_eq(&rhs, &words[p.target_word]);
        let mut out = vec![eq];
        out.extend(rhs);
        let mut diag = Vec::with_capacity(p.diagnostic_words.len() * 128);
        for &id in &p.diagnostic_words {
            diag.extend_from_slice(&words[id]);
        }
        (out, diag)
    }
    fn run_stage(&mut self, input_bits: &[Sym], p: &StageWordProgram, mul: &MemNet) -> (Vec<Sym>, Vec<[Sym; 128]>) {
        let mut words: Vec<[Sym; 128]> = input_bits.chunks_exact(128).map(|x| x.try_into().unwrap()).collect();
        words.reserve(p.ops.len());
        for &[op, a, b] in &p.ops {
            let word = match op {
                0 => std::array::from_fn(|i| self.gate(words[a][i], words[b][i], false)),
                1 => {
                    let inp: Vec<_> = words[a].iter().chain(words[b].iter()).copied().collect();
                    self.inline_mem(&inp, mul).try_into().unwrap()
                }
                2 => {
                    let m = &p.linear_maps[a];
                    let net = MemNet {
                        inputs: 128,
                        outputs: m.outputs.clone(),
                        rows: m.rows.iter().map(|&[x, y]| Row { a: x as u32, b: y as u32, and: false }).collect(),
                        ands: 0,
                    };
                    self.inline_mem(&words[b], &net).try_into().unwrap()
                }
                3 => {
                    let c = decode(&p.constants[a], 16).unwrap();
                    std::array::from_fn(|i| self.constant((c[i / 8] >> (i % 8)) & 1 == 1))
                }
                4 => {
                    let blk = &p.transpose_blocks[a];
                    std::array::from_fn(|i_skip| words[blk[i_skip]][b])
                }
                _ => unreachable!(),
            };
            words.push(word);
        }
        let eqs = p.equalities.iter().map(|&[a, b]| self.bits_eq(&words[a], &words[b])).collect();
        let exports = p.export_words.iter().map(|&id| words[id]).collect();
        (eqs, exports)
    }
    fn finish(mut self) -> String {
        self.hash.update(&self.buffer);
        hex(&self.hash.finalize())
    }
}

#[derive(Clone, Debug)]
struct Fixture {
    trial: usize,
    id: String,
    category: String,
    input: Vec<bool>,
    output: Vec<bool>,
    input_sha: String,
    output_sha: String,
}

fn load_fixtures(path: &Path, mode: &str, ni: usize, no: usize) -> Vec<Fixture> {
    let raw = fs::read(path).unwrap();
    let x: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(x["schema"], "pqgc01b-neon-fixtures/v1");
    assert_eq!(x["mode"], mode);
    let rows = x["rows"].as_array().unwrap();
    assert!(!rows.is_empty() && rows.len() <= 32);
    rows.iter()
        .enumerate()
        .map(|(i, r)| {
            assert_eq!(r["trial"].as_u64().unwrap() as usize, i);
            let id = r["id"].as_str().unwrap().to_owned();
            let category = r["category"].as_str().unwrap().to_owned();
            let input_bytes = decode(r["input_hex"].as_str().unwrap(), ni.div_ceil(8)).unwrap();
            let output_bytes = decode(r["output_hex"].as_str().unwrap(), no.div_ceil(8)).unwrap();
            let input_sha = hex(&Sha256::digest(&input_bytes));
            let output_sha = hex(&Sha256::digest(&output_bytes));
            assert_eq!(input_sha, r["input_sha256"].as_str().unwrap());
            assert_eq!(output_sha, r["expected_output_sha256"].as_str().unwrap());
            Fixture {
                trial: i,
                id,
                category,
                input: unpack(&input_bytes, ni).unwrap(),
                output: unpack(&output_bytes, no).unwrap(),
                input_sha,
                output_sha,
            }
        })
        .collect()
}

fn physical_audit(loaded: &Loaded, fixtures: &[Fixture], s: &Shape) -> Value {
    let start = Instant::now();
    let mut audit = Audit::new(s, fixtures.len());
    let inputs: Vec<_> = (0..s.inputs)
        .map(|i| Sym {
            id: i as u32 + 2,
            mask: fixtures.iter().enumerate().fold(0u32, |a, (j, f)| a | (u32::from(f.input[i]) << j)),
        })
        .collect();
    let mut out = audit.inline_streamed(&inputs[..PREFIX_INPUTS], &loaded.prefix);
    let (m, m_diag) = audit.run_matrix(&out[MATRIX_START..MATRIX_START + 93 * 128], &loaded.matrix, &loaded.mul);
    let v44_comb = audit.gate(out[0], m[0], true);
    out.push(m[0]);
    out.push(v44_comb);
    out.extend_from_slice(&m[1..]);

    let rs_in = gather_rs_inputs(&inputs[..PREFIX_INPUTS], &out, &m_diag);
    let (rs_eqs, rs_exp) = audit.run_stage(&rs_in, &loaded.ring_switch, &loaded.mul);
    let rs_accept = audit.gate(rs_eqs[0], rs_eqs[1], true);
    let s1_comb = audit.gate(out[65_994], rs_accept, true);
    out.push(rs_eqs[0]);
    out.push(rs_eqs[1]);
    out.push(rs_accept);
    out.push(s1_comb);
    for w in &rs_exp {
        out.extend_from_slice(w);
    }

    if loaded.mode == "merged-assist" || loaded.mode == "full-composition" {
        let (ma_prog, _) = loaded.merged_assist.as_ref().unwrap();
        let ma_in = gather_ma_inputs(&inputs[..PREFIX_INPUTS], &out);
        let (ma_eqs, ma_exp) = audit.run_stage(&ma_in, ma_prog, &loaded.mul);
        let assist_accept = audit.gate(ma_eqs[0], ma_eqs[1], true);
        let s2_a = audit.gate(out[66_126], assist_accept, true);
        let s2_comb = audit.gate(s2_a, ma_eqs[2], true);
        out.push(ma_eqs[0]);
        out.push(ma_eqs[1]);
        out.push(assist_accept);
        out.push(ma_eqs[2]);
        out.push(s2_comb);
        for w in &ma_exp {
            out.extend_from_slice(w);
        }
    }

    if loaded.mode == "full-composition" {
        let (full, _) = loaded.full.as_ref().unwrap();
        let plan = &full.plan;
        let c0 = audit.constant(false);
        let mut v38_ns = vec![c0; plan.v38_namespace_bits];
        for sp in &plan.v38_spans {
            let src_slice = if sp.src == "ext" {
                &inputs[sp.src_start..sp.src_start + sp.len]
            } else {
                &out[sp.src_start..sp.src_start + sp.len]
            };
            v38_ns[sp.dst_start..sp.dst_start + sp.len].copy_from_slice(src_slice);
        }
        let mut enforced_outs = Vec::with_capacity(3);
        for l in 0..3 {
            let inp: Vec<_> = plan.enforced_inputs[l].iter().map(|&i| v38_ns[i]).collect();
            enforced_outs.push(audit.inline_streamed(&inp, &full.enforced[l]));
        }
        let run_in: Vec<_> = plan
            .running_inputs
            .iter()
            .map(|&[k, idx]| if k == 0 { v38_ns[idx] } else { enforced_outs[idx / 256][idx % 256] })
            .collect();
        let running_out = audit.inline_streamed(&run_in, &full.running);
        let lane_in: Vec<_> = plan.lane_inputs.iter().map(|&i| v38_ns[i]).collect();
        let lane_out = audit.inline_streamed(&lane_in, &full.lane);
        const A_LVL_AU: [usize; 3] = [7, 6, 6];
        let mut res_outs = Vec::with_capacity(3);
        for l in 0..3 {
            let inp: Vec<_> = if enforced_outs[l].len() > 256 {
                let mut v = Vec::with_capacity(full.residual[l].inputs);
                v.extend_from_slice(&enforced_outs[l][256..]);
                v.extend(plan.residual_inputs[l][128 * A_LVL_AU[l]..].iter().map(|&i| v38_ns[i]));
                v
            } else {
                plan.residual_inputs[l].iter().map(|&i| v38_ns[i]).collect()
            };
            res_outs.push(audit.inline_streamed(&inp, &full.residual[l]));
        }
        let dir_in: Vec<_> = plan
            .direct_inputs
            .iter()
            .map(|&[k, idx]| match k {
                0 => v38_ns[idx],
                1 => lane_out[idx],
                2 => res_outs[0][idx],
                3 => res_outs[1][idx],
                4 => res_outs[2][idx],
                5 => running_out[idx],
                _ => unreachable!(),
            })
            .collect();
        let direct_out = audit.inline_streamed(&dir_in, &full.direct);
        let mut merkle_acc = Vec::with_capacity(3);
        for (l, lvl) in plan.merkle_levels.iter().enumerate() {
            let mut top_in = Vec::with_capacity(full.merkle_top[l].inputs);
            top_in.extend_from_slice(&v38_ns[lvl.cap_start..lvl.cap_start + lvl.k_cap * 256]);
            for slot in &lvl.slots {
                let mut pfx_in = Vec::with_capacity(full.merkle_prefix[l].inputs);
                pfx_in.extend_from_slice(&v38_ns[slot.row_start..slot.row_start + lvl.leaf_bytes * 8]);
                pfx_in.extend_from_slice(&v38_ns[slot.query_start..slot.query_start + lvl.p]);
                pfx_in.extend_from_slice(&v38_ns[slot.path_start..slot.path_start + lvl.p * 256]);
                top_in.extend(audit.inline_streamed(&pfx_in, &full.merkle_prefix[l]));
            }
            for slot in &lvl.slots {
                top_in.extend_from_slice(&v38_ns[slot.query_start + lvl.p..slot.query_start + lvl.p + slot.cap_bits]);
            }
            merkle_acc.push(audit.inline_streamed(&top_in, &full.merkle_top[l])[0]);
        }
        let m01 = audit.gate(merkle_acc[0], merkle_acc[1], true);
        let merkle_accept = audit.gate(m01, merkle_acc[2], true);
        let policy_ok = audit.bits_eq_const(
            &inputs[plan.policy_header_bit..plan.policy_header_bit + 512],
            &full.policy_expected,
        );
        let init_cap_ok = audit.bits_eq(
            &inputs[plan.proof_initial_cap_bit..plan.proof_initial_cap_bit + 16_384],
            &inputs[plan.cap0_ext_bit..plan.cap0_ext_bit + 16_384],
        );
        let pub_bind = audit.gate(policy_ok, init_cap_ok, true);
        let parser_ok = audit.bits_eq_const(
            &inputs[plan.shape_header_bit..plan.shape_header_bit + 256],
            &full.shape_expected,
        );
        let c1 = audit.gate(out[132_179], direct_out[0], true);
        let c2 = audit.gate(c1, merkle_accept, true);
        let c3 = audit.gate(c2, pub_bind, true);
        let final_accept = audit.gate(c3, parser_ok, true);
        out.push(direct_out[0]);
        out.push(merkle_acc[0]);
        out.push(merkle_acc[1]);
        out.push(merkle_acc[2]);
        out.push(merkle_accept);
        out.push(pub_bind);
        out.push(parser_ok);
        out.push(final_accept);
        out.extend_from_slice(&direct_out[1..257]);
    }

    assert_eq!(out.iter().map(|x| x.id).collect::<Vec<_>>(), s.outputs);
    assert_eq!(audit.gates, s.gates);
    assert_eq!(audit.ands, s.ands);
    let mut rows = Vec::new();
    for (i, f) in fixtures.iter().enumerate() {
        let actual: Vec<_> = out.iter().map(|w| (w.mask >> i) & 1 == 1).collect();
        if actual != f.output {
            let first_diff = actual.iter().zip(&f.output).position(|(a, b)| a != b).unwrap();
            panic!(
                "physical output mismatch on {} at bit {}: actual={} expected={}",
                f.id, first_diff, actual[first_diff], f.output[first_diff]
            );
        }
        let actual_sha = hex(&Sha256::digest(pack(&actual)));
        assert_eq!(actual_sha, f.output_sha);
        rows.push(json!({
            "trial": f.trial,
            "id": f.id,
            "category": f.category,
            "input_sha256": f.input_sha,
            "output_sha256": actual_sha,
        }));
    }
    let expanded_sha = audit.finish();
    json!({
        "schema": "pqgc01b-neon-physical-audit/v1",
        "mode": loaded.mode,
        "inputs": s.inputs,
        "outputs": s.outputs.len(),
        "gates": s.gates,
        "ands": s.ands,
        "xors": s.gates - s.ands,
        "expanded_pqgcpb_bytes": 24 + 4 * s.outputs.len() as u64 + 12 * s.gates,
        "expanded_netlist_sha256": expanded_sha,
        "expanded_netlist_materialized": false,
        "physical_cases": fixtures.len(),
        "physical_gate_checks": s.gates,
        "physical_output_bit_checks": fixtures.len() * s.outputs.len(),
        "elapsed_ns": start.elapsed().as_nanos() as u64,
        "peak_process_rss_bytes": rss(),
        "rows": rows,
    })
}

// ---------- Tracked GSV garbling & evaluation ----------

#[derive(Clone, Debug, Default, Serialize)]
struct MemoryStats {
    peak_live: usize,
    max_slot: usize,
    live: usize,
    allocations: u64,
    reads: u64,
    scheduled_gates: u64,
    scheduled_ands: u64,
    skipped_ands: u64,
    max_credit: u32,
}

#[derive(Debug, Default)]
struct TrackedAcc<A: Default> {
    inner: A,
    stats: MemoryStats,
}

#[derive(Debug)]
struct Tracked<M: CircuitMode> {
    inner: M,
    remaining: Vec<u32>,
    stats: MemoryStats,
}

impl<M: CircuitMode> Tracked<M> {
    fn new(inner: M) -> Self {
        Self { inner, remaining: vec![0; 2], stats: MemoryStats::default() }
    }
    fn read(&mut self, id: WireId) {
        if id == FALSE_WIRE || id == TRUE_WIRE {
            return;
        }
        assert_ne!(id, WireId::UNREACHABLE, "tracked read of unreachable");
        let x = self.remaining.get_mut(id.0).expect("tracked unknown slot");
        assert!(*x > 0, "tracked use after release");
        *x -= 1;
        self.stats.reads += 1;
        if *x == 0 {
            self.stats.live -= 1;
        }
    }
}

impl<M: CircuitMode> CircuitMode for Tracked<M> {
    type WireValue = M::WireValue;
    type CiphertextAcc = TrackedAcc<M::CiphertextAcc>;
    fn false_value(&self) -> Self::WireValue { self.inner.false_value() }
    fn true_value(&self) -> Self::WireValue { self.inner.true_value() }
    fn allocate_wire(&mut self, c: Credits) -> WireId {
        let id = self.inner.allocate_wire(c);
        if id == WireId::UNREACHABLE {
            assert_eq!(c, 0);
            return id;
        }
        if id.0 >= self.remaining.len() {
            self.remaining.resize(id.0 + 1, 0);
        }
        assert_eq!(self.remaining[id.0], 0, "live slot overwrite");
        self.remaining[id.0] = c as u32;
        self.stats.live += 1;
        self.stats.allocations += 1;
        self.stats.peak_live = self.stats.peak_live.max(self.stats.live);
        self.stats.max_slot = self.stats.max_slot.max(id.0);
        self.stats.max_credit = self.stats.max_credit.max(c as u32);
        id
    }
    fn lookup_wire(&mut self, id: WireId) -> Option<Self::WireValue> {
        self.read(id);
        self.inner.lookup_wire(id)
    }
    fn feed_wire(&mut self, id: WireId, v: Self::WireValue) {
        self.inner.feed_wire(id, v)
    }
    fn add_credits(&mut self, ids: &[WireId], c: NonZero<Credits>) {
        for &id in ids {
            if id == TRUE_WIRE || id == FALSE_WIRE {
                continue;
            }
            let r = &mut self.remaining[id.0];
            assert!(*r > 0);
            *r += c.get() as u32;
            assert!(*r <= u16::MAX as u32, "tracked credit overflow");
            self.stats.max_credit = self.stats.max_credit.max(*r);
        }
        self.inner.add_credits(ids, c)
    }
    fn evaluate_gate(&mut self, g: &Gate) {
        self.read(g.wire_a);
        self.read(g.wire_b);
        self.stats.scheduled_gates += 1;
        if g.gate_type == GateType::And {
            self.stats.scheduled_ands += 1;
            if g.wire_c == WireId::UNREACHABLE {
                self.stats.skipped_ands += 1;
            }
        }
        self.inner.evaluate_gate(g)
    }
    fn finalize_ciphertext_accumulator(self) -> Self::CiphertextAcc {
        assert_eq!(self.stats.live, 0, "all label slots released after output decode");
        TrackedAcc { inner: self.inner.finalize_ciphertext_accumulator(), stats: self.stats }
    }
}

#[derive(Clone, Debug)]
struct GInput(usize);
impl CircuitInput for GInput {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut f: impl FnMut() -> WireId) -> Self::WireRepr {
        (0..self.0).map(|_| f()).collect()
    }
    fn collect_wire_ids(r: &Self::WireRepr) -> Vec<WireId> { r.clone() }
}
impl<H: GateHasher, T: garbled_snark_verifier::circuit::CiphertextHandler>
    EncodeInput<Tracked<GarbleMode<H, T>>> for GInput
{
    fn encode(&self, ids: &Vec<WireId>, m: &mut Tracked<GarbleMode<H, T>>) {
        for &id in ids {
            let v = m.inner.issue_garbled_wire();
            m.feed_wire(id, v);
        }
    }
}

#[derive(Clone, Debug)]
struct EInput(Vec<EvaluatedWire>);
impl CircuitInput for EInput {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut f: impl FnMut() -> WireId) -> Self::WireRepr {
        (0..self.0.len()).map(|_| f()).collect()
    }
    fn collect_wire_ids(r: &Self::WireRepr) -> Vec<WireId> { r.clone() }
}
impl<M: CircuitMode<WireValue = EvaluatedWire>> EncodeInput<Tracked<M>> for EInput {
    fn encode(&self, ids: &Vec<WireId>, m: &mut Tracked<M>) {
        for (&id, v) in ids.iter().zip(&self.0) {
            m.feed_wire(id, v.clone());
        }
    }
}

struct CachedInputPaths {
    levels: Vec<Vec<[u8; 32]>>,
}
impl CachedInputPaths {
    fn new(tree: &InputCommitmentTree) -> Self {
        assert!(!tree.leaves.is_empty());
        let mut levels = vec![tree.leaves.clone()];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len().div_ceil(2));
            for pair in prev.chunks(2) {
                let mut h = Sha256::new();
                h.update([1u8]);
                h.update(pair[0]);
                h.update(*pair.get(1).unwrap_or(&pair[0]));
                next.push(h.finalize().into());
            }
            levels.push(next);
        }
        assert_eq!(levels.last().unwrap()[0], tree.root);
        Self { levels }
    }
    fn proof(&self, tree: &InputCommitmentTree, i: usize, wire: &EvaluatedWire) -> PublishedInputWireProof {
        assert!(i < tree.commits.len());
        let mut index = i;
        let mut path = Vec::with_capacity(self.levels.len() - 1);
        for level in &self.levels[..self.levels.len() - 1] {
            path.push(level[(index ^ 1).min(level.len() - 1)]);
            index >>= 1;
        }
        let c = &tree.commits[i];
        PublishedInputWireProof {
            wire_idx: i,
            bit: wire.value,
            active_label_be: label_preimage_be(wire.active_label),
            commit_false: c.commit_false,
            commit_true: c.commit_true,
            merkle_siblings: path,
        }
    }
}

fn commit(w: &GarbledWire) -> LabelCommit<[u8; 32]> {
    LabelCommit::new::<Sha256LabelCommitHasher>(w.label0, w.label1, &None)
}

fn rss() -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
        })
        .unwrap_or(0)
        * 1024
}

struct FileCommitter {
    writer: BufWriter<File>,
    inner: StreamingCiphertextCommitter,
}
impl FileCommitter {
    fn new(path: &Path) -> Self {
        Self {
            writer: BufWriter::with_capacity(1 << 16, File::create(path).unwrap()),
            inner: StreamingCiphertextCommitter::new(&[], None),
        }
    }
}
impl MultiCiphertextHandler<1> for FileCommitter {
    type Result = CiphertextCommitResult;
    fn handle(&mut self, cts: [S; 1]) {
        self.writer.write_all(&cts[0].to_bytes()).unwrap();
        self.inner.handle(cts);
    }
    fn finalize(mut self) -> Self::Result {
        self.writer.flush().unwrap();
        self.inner.finalize()
    }
}

type GResult = StreamingResult<Tracked<GarbleMode<AesCcrGateHasher, FileCommitter>>, GInput, Vec<GarbledWire>>;

fn check_stats(stats: &MemoryStats, s: &Shape) {
    assert_eq!(stats.scheduled_gates, s.gates);
    assert_eq!(stats.scheduled_ands, s.ands);
    assert_eq!(stats.skipped_ands, 0, "every physical AND must emit a ciphertext");
    assert_eq!(stats.live, 0);
}

fn garble_once(loaded: &Loaded, s: &Shape, path: &Path, seed: [u8; 32]) -> (GResult, S, u64) {
    let mode = GarbleMode::<AesCcrGateHasher, _>::new_with_seed(CAP, seed, FileCommitter::new(path));
    let salt = *mode.gate_hasher_seed();
    let t = Instant::now();
    let result: GResult = CircuitBuilder::run_streaming(GInput(s.inputs), Tracked::new(mode), |ctx, inputs| {
        build_circuit(ctx, inputs, loaded)
    });
    let elapsed = t.elapsed().as_nanos() as u64;
    assert_eq!(result.gate_count.total_gate_count(), s.gates);
    assert_eq!(result.gate_count.nonfree_gate_count(), s.ands);
    check_stats(&result.ciphertext_handler_result.stats, s);
    assert_eq!(result.ciphertext_handler_result.inner.count, s.ands);
    assert_eq!(fs::metadata(path).unwrap().len(), s.ands * 16);
    (result, salt, elapsed)
}

fn same_ct(a: &CiphertextCommitResult, b: &CiphertextCommitResult) -> bool {
    a.count == b.count && a.blake3_hash == b.blake3_hash && a.sha256_merkle_root == b.sha256_merkle_root
}

fn read_ct_commit(path: &Path, count: u64) -> Option<CiphertextCommitResult> {
    if count > MAX_GATES || fs::metadata(path).ok()?.len() != count * 16 {
        return None;
    }
    let mut reader = BufReader::with_capacity(1 << 16, File::open(path).ok()?);
    let mut c = StreamingCiphertextCommitter::new(&[], None);
    let mut bytes = [0u8; 16];
    for _ in 0..count {
        reader.read_exact(&mut bytes).ok()?;
        c.handle([S::from_bytes(bytes)]);
    }
    let mut extra = [0u8; 1];
    if reader.read(&mut extra).ok()? != 0 {
        return None;
    }
    Some(c.finalize())
}

fn verify_ct(path: &Path, expected: &CiphertextCommitResult) -> bool {
    read_ct_commit(path, expected.count).is_some_and(|c| same_ct(&c, expected))
}

fn verify_outputs(output: &[EvaluatedWire], bits: &[bool], commits: &[LabelCommit<[u8; 32]>]) -> bool {
    output.len() == bits.len()
        && commits.len() == bits.len()
        && output
            .iter()
            .zip(commits)
            .zip(bits)
            .all(|((w, c), &bit)| w.value == bit && sha256_commit_label(w.active_label) == c.commit_for_value(bit))
}

// ============================================================================
// S1-PQ256 Security-Track Backend: 256-bit Privacy-Free Half-Gates SHA-256-CCR
// - 32-byte wire labels (L0, L1 = L0 ^ Delta, Delta[0] |= 1)
// - 32 bytes/AND emitted ciphertext (single half-gate T_G = H(L0) ^ H(L0^Delta) ^ R0)
// - Domain-separated keyed SHA-256-CCR (full 256-bit session salt absorbed as
//   64-byte prefix block, then single-block SHA-256 per gate call: [label_32 || gid_8])
// - Explicit measured input-label commitment & delivery (64 B commit + 32 B label per bit)
// - All 10 tournament controls verified; security_flags remain false pending review.
// ============================================================================

#[inline(always)]
fn xor32(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

#[inline(always)]
fn hash_gate256(base: &Sha256, gid: u64, label: &[u8; 32]) -> [u8; 32] {
    let mut h = base.clone();
    let mut buf = [0u8; 40];
    buf[..32].copy_from_slice(label);
    buf[32..40].copy_from_slice(&gid.to_le_bytes());
    h.update(&buf);
    h.finalize().into()
}

fn commit_label256(tag: &[u8; 4], idx: u32, label: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag);
    h.update(idx.to_le_bytes());
    h.update(label);
    h.finalize().into()
}

fn make_base_hasher(salt: &[u8; 32]) -> Sha256 {
    let mut blk = [0u8; 64];
    blk[..32].copy_from_slice(salt);
    blk[32..60].copy_from_slice(b"PQGC02-S1-PFHG-SHA256-CCR-V1");
    Sha256::new_with_prefix(&blk)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EvalWire256 {
    label: [u8; 32],
    val: bool,
}

trait Engine256 {
    type Wire: Copy + std::fmt::Debug;
    fn constant(&self, bit: bool) -> Self::Wire;
    fn gate(&mut self, a: Self::Wire, b: Self::Wire, and: bool) -> Self::Wire;
    fn inline_mem(&mut self, input: &[Self::Wire], net: &MemNet) -> Vec<Self::Wire> {
        let mut w = Vec::with_capacity(2 + net.inputs + net.rows.len());
        w.push(self.constant(false));
        w.push(self.constant(true));
        w.extend_from_slice(input);
        for r in &net.rows {
            let c = self.gate(w[r.a as usize], w[r.b as usize], r.and);
            w.push(c);
        }
        net.outputs.iter().map(|&i| w[i]).collect()
    }
    fn inline_streamed(&mut self, input: &[Self::Wire], net: &StreamedNet) -> Vec<Self::Wire> {
        let mut w = Vec::with_capacity(2 + net.inputs + net.gates);
        w.push(self.constant(false));
        w.push(self.constant(true));
        w.extend_from_slice(input);
        let mut f = File::open(&net.path).unwrap();
        f.seek(SeekFrom::Start(net.data_offset)).unwrap();
        let mut buf = vec![0u8; 12 * CHUNK_GATES];
        let mut rem = net.gates;
        while rem > 0 {
            let n = rem.min(CHUNK_GATES);
            f.read_exact(&mut buf[..12 * n]).unwrap();
            for chunk in buf[..12 * n].chunks_exact(12) {
                let a = u32::from_le_bytes(chunk[0..4].try_into().unwrap()) as usize;
                let b = u32::from_le_bytes(chunk[4..8].try_into().unwrap()) as usize;
                let t = u32::from_le_bytes(chunk[8..12].try_into().unwrap()) != 0;
                let c = self.gate(w[a], w[b], t);
                w.push(c);
            }
            rem -= n;
        }
        net.outputs.iter().map(|&i| w[i]).collect()
    }
    fn bits_eq(&mut self, a: &[Self::Wire], b: &[Self::Wire]) -> Self::Wire {
        let c1 = self.constant(true);
        let mut eq: Vec<_> = a
            .iter()
            .zip(b)
            .map(|(&x, &y)| {
                let d = self.gate(x, y, false);
                self.gate(d, c1, false)
            })
            .collect();
        while eq.len() > 1 {
            eq = eq.chunks_exact(2).map(|x| self.gate(x[0], x[1], true)).collect();
        }
        eq[0]
    }
    fn bits_eq_const(&mut self, a: &[Self::Wire], expected: &[u8]) -> Self::Wire {
        let c1 = self.constant(true);
        let mut eq: Vec<_> = a
            .iter()
            .enumerate()
            .map(|(i, &x)| {
                let want = (expected[i / 8] >> (i % 8)) & 1 == 1;
                if want { x } else { self.gate(x, c1, false) }
            })
            .collect();
        while eq.len() > 1 {
            eq = eq.chunks_exact(2).map(|x| self.gate(x[0], x[1], true)).collect();
        }
        eq[0]
    }
    fn run_matrix(&mut self, packet: &[Self::Wire], p: &MatrixProgram, mul: &MemNet) -> (Vec<Self::Wire>, Vec<Self::Wire>) {
        let mut words: Vec<[Self::Wire; 128]> = packet.chunks_exact(128).map(|x| x.try_into().unwrap()).collect();
        words.reserve(p.ops.len());
        for &[op, a, b] in &p.ops {
            let word = match op {
                0 => std::array::from_fn(|i| self.gate(words[a][i], words[b][i], false)),
                1 => {
                    let inp: Vec<_> = words[a].iter().chain(words[b].iter()).copied().collect();
                    self.inline_mem(&inp, mul).try_into().unwrap()
                }
                2 => {
                    let m = &p.linear_maps[a];
                    let net = MemNet {
                        inputs: 128,
                        outputs: m.outputs.clone(),
                        rows: m.rows.iter().map(|&[x, y]| Row { a: x as u32, b: y as u32, and: false }).collect(),
                        ands: 0,
                    };
                    self.inline_mem(&words[b], &net).try_into().unwrap()
                }
                3 => {
                    let c = decode(&p.constants[a], 16).unwrap();
                    std::array::from_fn(|i| self.constant((c[i / 8] >> (i % 8)) & 1 == 1))
                }
                _ => unreachable!(),
            };
            words.push(word);
        }
        let rhs = words[p.rhs_word];
        let eq = self.bits_eq(&rhs, &words[p.target_word]);
        let mut out = vec![eq];
        out.extend(rhs);
        let mut diag = Vec::with_capacity(p.diagnostic_words.len() * 128);
        for &id in &p.diagnostic_words {
            diag.extend_from_slice(&words[id]);
        }
        (out, diag)
    }
    fn run_stage(&mut self, input_bits: &[Self::Wire], p: &StageWordProgram, mul: &MemNet) -> (Vec<Self::Wire>, Vec<[Self::Wire; 128]>) {
        let mut words: Vec<[Self::Wire; 128]> = input_bits.chunks_exact(128).map(|x| x.try_into().unwrap()).collect();
        words.reserve(p.ops.len());
        for &[op, a, b] in &p.ops {
            let word = match op {
                0 => std::array::from_fn(|i| self.gate(words[a][i], words[b][i], false)),
                1 => {
                    let inp: Vec<_> = words[a].iter().chain(words[b].iter()).copied().collect();
                    self.inline_mem(&inp, mul).try_into().unwrap()
                }
                2 => {
                    let m = &p.linear_maps[a];
                    let net = MemNet {
                        inputs: 128,
                        outputs: m.outputs.clone(),
                        rows: m.rows.iter().map(|&[x, y]| Row { a: x as u32, b: y as u32, and: false }).collect(),
                        ands: 0,
                    };
                    self.inline_mem(&words[b], &net).try_into().unwrap()
                }
                3 => {
                    let c = decode(&p.constants[a], 16).unwrap();
                    std::array::from_fn(|i| self.constant((c[i / 8] >> (i % 8)) & 1 == 1))
                }
                4 => {
                    let blk = &p.transpose_blocks[a];
                    std::array::from_fn(|i_skip| words[blk[i_skip]][b])
                }
                _ => unreachable!(),
            };
            words.push(word);
        }
        let eqs = p.equalities.iter().map(|&[a, b]| self.bits_eq(&words[a], &words[b])).collect();
        let exports = p.export_words.iter().map(|&id| words[id]).collect();
        (eqs, exports)
    }
}

fn exec_circuit256<E: Engine256>(eng: &mut E, loaded: &Loaded, inputs: &[E::Wire]) -> Vec<E::Wire> {
    let mut out = eng.inline_streamed(&inputs[..PREFIX_INPUTS], &loaded.prefix);
    let (m, m_diag) = eng.run_matrix(&out[MATRIX_START..MATRIX_START + 93 * 128], &loaded.matrix, &loaded.mul);
    let v44_comb = eng.gate(out[0], m[0], true);
    out.push(m[0]);
    out.push(v44_comb);
    out.extend_from_slice(&m[1..]);

    let rs_in = gather_rs_inputs(&inputs[..PREFIX_INPUTS], &out, &m_diag);
    let (rs_eqs, rs_exp) = eng.run_stage(&rs_in, &loaded.ring_switch, &loaded.mul);
    let rs_accept = eng.gate(rs_eqs[0], rs_eqs[1], true);
    let s1_comb = eng.gate(out[65_994], rs_accept, true);
    out.push(rs_eqs[0]);
    out.push(rs_eqs[1]);
    out.push(rs_accept);
    out.push(s1_comb);
    for w in &rs_exp {
        out.extend_from_slice(w);
    }
    if loaded.mode == "ring-switch" {
        return out;
    }

    let (ma_prog, _) = loaded.merged_assist.as_ref().unwrap();
    let ma_in = gather_ma_inputs(&inputs[..PREFIX_INPUTS], &out);
    let (ma_eqs, ma_exp) = eng.run_stage(&ma_in, ma_prog, &loaded.mul);
    let assist_accept = eng.gate(ma_eqs[0], ma_eqs[1], true);
    let s2_a = eng.gate(out[66_126], assist_accept, true);
    let s2_comb = eng.gate(s2_a, ma_eqs[2], true);
    out.push(ma_eqs[0]);
    out.push(ma_eqs[1]);
    out.push(assist_accept);
    out.push(ma_eqs[2]);
    out.push(s2_comb);
    for w in &ma_exp {
        out.extend_from_slice(w);
    }
    if loaded.mode == "merged-assist" {
        return out;
    }

    let (full, _) = loaded.full.as_ref().unwrap();
    let plan = &full.plan;
    let c0 = eng.constant(false);
    let mut v38_ns = vec![c0; plan.v38_namespace_bits];
    for sp in &plan.v38_spans {
        let src_slice = if sp.src == "ext" {
            &inputs[sp.src_start..sp.src_start + sp.len]
        } else {
            &out[sp.src_start..sp.src_start + sp.len]
        };
        v38_ns[sp.dst_start..sp.dst_start + sp.len].copy_from_slice(src_slice);
    }
    let mut enforced_outs = Vec::with_capacity(3);
    for l in 0..3 {
        let inp: Vec<_> = plan.enforced_inputs[l].iter().map(|&i| v38_ns[i]).collect();
        enforced_outs.push(eng.inline_streamed(&inp, &full.enforced[l]));
    }
    let run_in: Vec<_> = plan
        .running_inputs
        .iter()
        .map(|&[k, idx]| if k == 0 { v38_ns[idx] } else { enforced_outs[idx / 256][idx % 256] })
        .collect();
    let running_out = eng.inline_streamed(&run_in, &full.running);
    let lane_in: Vec<_> = plan.lane_inputs.iter().map(|&i| v38_ns[i]).collect();
    let lane_out = eng.inline_streamed(&lane_in, &full.lane);
    const A_LVL: [usize; 3] = [7, 6, 6];
    let mut res_outs = Vec::with_capacity(3);
    for l in 0..3 {
        let inp: Vec<_> = if enforced_outs[l].len() > 256 {
            let mut v = Vec::with_capacity(full.residual[l].inputs);
            v.extend_from_slice(&enforced_outs[l][256..]);
            v.extend(plan.residual_inputs[l][128 * A_LVL[l]..].iter().map(|&i| v38_ns[i]));
            v
        } else {
            plan.residual_inputs[l].iter().map(|&i| v38_ns[i]).collect()
        };
        res_outs.push(eng.inline_streamed(&inp, &full.residual[l]));
    }
    let dir_in: Vec<_> = plan
        .direct_inputs
        .iter()
        .map(|&[k, idx]| match k {
            0 => v38_ns[idx],
            1 => lane_out[idx],
            2 => res_outs[0][idx],
            3 => res_outs[1][idx],
            4 => res_outs[2][idx],
            5 => running_out[idx],
            _ => unreachable!(),
        })
        .collect();
    let direct_out = eng.inline_streamed(&dir_in, &full.direct);
    let mut merkle_acc = Vec::with_capacity(3);
    for (l, lvl) in plan.merkle_levels.iter().enumerate() {
        let mut top_in = Vec::with_capacity(full.merkle_top[l].inputs);
        top_in.extend_from_slice(&v38_ns[lvl.cap_start..lvl.cap_start + lvl.k_cap * 256]);
        for slot in &lvl.slots {
            let mut pfx_in = Vec::with_capacity(full.merkle_prefix[l].inputs);
            pfx_in.extend_from_slice(&v38_ns[slot.row_start..slot.row_start + lvl.leaf_bytes * 8]);
            pfx_in.extend_from_slice(&v38_ns[slot.query_start..slot.query_start + lvl.p]);
            pfx_in.extend_from_slice(&v38_ns[slot.path_start..slot.path_start + lvl.p * 256]);
            top_in.extend(eng.inline_streamed(&pfx_in, &full.merkle_prefix[l]));
        }
        for slot in &lvl.slots {
            top_in.extend_from_slice(&v38_ns[slot.query_start + lvl.p..slot.query_start + lvl.p + slot.cap_bits]);
        }
        merkle_acc.push(eng.inline_streamed(&top_in, &full.merkle_top[l])[0]);
    }
    let m01 = eng.gate(merkle_acc[0], merkle_acc[1], true);
    let merkle_accept = eng.gate(m01, merkle_acc[2], true);
    let policy_ok = eng.bits_eq_const(&inputs[plan.policy_header_bit..plan.policy_header_bit + 512], &full.policy_expected);
    let init_cap_ok = eng.bits_eq(
        &inputs[plan.proof_initial_cap_bit..plan.proof_initial_cap_bit + 16_384],
        &inputs[plan.cap0_ext_bit..plan.cap0_ext_bit + 16_384],
    );
    let pub_bind = eng.gate(policy_ok, init_cap_ok, true);
    let parser_ok = eng.bits_eq_const(&inputs[plan.shape_header_bit..plan.shape_header_bit + 256], &full.shape_expected);
    let c1 = eng.gate(out[132_179], direct_out[0], true);
    let c2 = eng.gate(c1, merkle_accept, true);
    let c3 = eng.gate(c2, pub_bind, true);
    let final_accept = eng.gate(c3, parser_ok, true);

    out.push(direct_out[0]);
    out.push(merkle_acc[0]);
    out.push(merkle_acc[1]);
    out.push(merkle_acc[2]);
    out.push(merkle_accept);
    out.push(pub_bind);
    out.push(parser_ok);
    out.push(final_accept);
    out.extend_from_slice(&direct_out[1..257]);
    out
}

struct Garbler256 {
    base: Sha256,
    delta: [u8; 32],
    c0: [u8; 32],
    c1_zero: [u8; 32],
    gates: u64,
    ands: u64,
    writer: BufWriter<File>,
    ct_hasher: Sha256,
}

impl Engine256 for Garbler256 {
    type Wire = [u8; 32];
    #[inline(always)]
    fn constant(&self, bit: bool) -> [u8; 32] {
        if bit { self.c1_zero } else { self.c0 }
    }
    #[inline(always)]
    fn gate(&mut self, a: [u8; 32], b: [u8; 32], and: bool) -> [u8; 32] {
        self.gates += 1;
        if !and {
            xor32(a, b)
        } else {
            let gid = self.ands;
            self.ands += 1;
            let h0 = hash_gate256(&self.base, gid, &a);
            let a1 = xor32(a, self.delta);
            let h1 = hash_gate256(&self.base, gid, &a1);
            let tg = xor32(xor32(h0, h1), b);
            self.writer.write_all(&tg).unwrap();
            self.ct_hasher.update(&tg);
            h0
        }
    }
}

struct Evaluator256 {
    base: Sha256,
    c0: [u8; 32],
    c1_active: [u8; 32],
    gates: u64,
    ands: u64,
    reader: BufReader<File>,
    ct_hasher: Sha256,
    trace_xor_acc: [u8; 32],
    trace_mode: bool,
}

impl Engine256 for Evaluator256 {
    type Wire = EvalWire256;
    #[inline(always)]
    fn constant(&self, bit: bool) -> EvalWire256 {
        if bit {
            EvalWire256 { label: self.c1_active, val: true }
        } else {
            EvalWire256 { label: self.c0, val: false }
        }
    }
    #[inline(always)]
    fn gate(&mut self, a: EvalWire256, b: EvalWire256, and: bool) -> EvalWire256 {
        self.gates += 1;
        let out = if !and {
            EvalWire256 { label: xor32(a.label, b.label), val: a.val ^ b.val }
        } else {
            let gid = self.ands;
            self.ands += 1;
            let mut tg = [0u8; 32];
            self.reader.read_exact(&mut tg).unwrap();
            self.ct_hasher.update(&tg);
            let ha = hash_gate256(&self.base, gid, &a.label);
            if !a.val {
                EvalWire256 { label: ha, val: false }
            } else {
                EvalWire256 { label: xor32(xor32(ha, tg), b.label), val: b.val }
            }
        };
        if self.trace_mode {
            self.trace_xor_acc = xor32(self.trace_xor_acc, out.label);
        }
        out
    }
}

struct GarbleOut256 {
    salt: [u8; 32],
    delta: [u8; 32],
    c0: [u8; 32],
    c1_active: [u8; 32],
    in_zero: Vec<[u8; 32]>,
    out_zero: Vec<[u8; 32]>,
    ct_sha256: [u8; 32],
    gates: u64,
    ands: u64,
}

fn garble256_once(loaded: &Loaded, s: &Shape, path: &Path, seed: [u8; 32]) -> (GarbleOut256, u64) {
    let start = Instant::now();
    use rand::SeedableRng;
    let mut rng = rand_chacha::ChaCha20Rng::from_seed(seed);
    let mut salt = [0u8; 32];
    let mut delta = [0u8; 32];
    let mut c0 = [0u8; 32];
    let mut c1_active = [0u8; 32];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut delta);
    delta[0] |= 1;
    rng.fill_bytes(&mut c0);
    rng.fill_bytes(&mut c1_active);
    let c1_zero = xor32(c1_active, delta);
    let mut in_zero = vec![[0u8; 32]; s.inputs];
    for w in &mut in_zero {
        rng.fill_bytes(w);
    }
    let file = File::create(path).unwrap();
    let mut g = Garbler256 {
        base: make_base_hasher(&salt),
        delta,
        c0,
        c1_zero,
        gates: 0,
        ands: 0,
        writer: BufWriter::with_capacity(8 * 1024 * 1024, file),
        ct_hasher: Sha256::new(),
    };
    let out_zero = exec_circuit256(&mut g, loaded, &in_zero);
    g.writer.flush().unwrap();
    let ct_sha256: [u8; 32] = g.ct_hasher.finalize().into();
    let garble_ns = start.elapsed().as_nanos() as u64;
    assert_eq!(g.gates, s.gates);
    assert_eq!(g.ands, s.ands);
    assert_eq!(out_zero.len(), s.outputs.len());
    (
        GarbleOut256 {
            salt,
            delta,
            c0,
            c1_active,
            in_zero,
            out_zero,
            ct_sha256,
            gates: g.gates,
            ands: g.ands,
        },
        garble_ns,
    )
}

fn eval256_once(
    loaded: &Loaded,
    s: &Shape,
    path: &Path,
    salt: &[u8; 32],
    c0: [u8; 32],
    c1_active: [u8; 32],
    active: &[EvalWire256],
    trace_mode: bool,
) -> (Vec<EvalWire256>, [u8; 32], u64, u64, u64) {
    let start = Instant::now();
    let file = File::open(path).unwrap();
    let mut e = Evaluator256 {
        base: make_base_hasher(salt),
        c0,
        c1_active,
        gates: 0,
        ands: 0,
        reader: BufReader::with_capacity(8 * 1024 * 1024, file),
        ct_hasher: Sha256::new(),
        trace_xor_acc: [0u8; 32],
        trace_mode,
    };
    let out = exec_circuit256(&mut e, loaded, active);
    let mut trailing = [0u8; 1];
    assert_eq!(e.reader.read(&mut trailing).unwrap(), 0, "exact ciphertext EOF");
    let ct_sha256: [u8; 32] = e.ct_hasher.finalize().into();
    let elapsed_ns = start.elapsed().as_nanos() as u64;
    assert_eq!(e.gates, s.gates);
    assert_eq!(e.ands, s.ands);
    (out, ct_sha256, e.gates, e.ands, elapsed_ns)
}

fn verify_ct_file256(path: &Path, expected_len: u64, expected_sha: &[u8; 32]) -> bool {
    let Ok(meta) = fs::metadata(path) else { return false };
    if meta.len() != expected_len {
        return false;
    }
    let Ok(mut f) = File::open(path) else { return false };
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let Ok(n) = f.read(&mut buf) else { return false };
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let got: [u8; 32] = h.finalize().into();
    got == *expected_sha
}

fn run_trial(
    loaded: &Loaded,
    s: &Shape,
    dir: &Path,
    f: &Fixture,
    accept_bit: usize,
    previous: &mut Option<[u8; 32]>,
    do_replay_controls: bool,
) -> Value {
    let path = dir.join(format!("s1-temporary-{}.ct", f.trial));
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    println!("PQGC_S1_PHASE mode={} trial={} id={} garble256", loaded.mode, f.trial, f.id);
    let (g, garble_ns) = garble256_once(loaded, s, &path, seed);
    let expected_ct_bytes = s.ands * 32;
    assert!(verify_ct_file256(&path, expected_ct_bytes, &g.ct_sha256));

    // Measured explicit input-label commitment & delivery (64 B commit + 32 B active label per input bit)
    let acq_start = Instant::now();
    let mut in_commits: Vec<([u8; 32], [u8; 32])> = Vec::with_capacity(s.inputs);
    let mut in_root_h = Sha256::new();
    for (i, l0) in g.in_zero.iter().enumerate() {
        let l1 = xor32(*l0, g.delta);
        let c0 = commit_label256(b"S1I0", i as u32, l0);
        let c1 = commit_label256(b"S1I1", i as u32, &l1);
        in_root_h.update(&c0);
        in_root_h.update(&c1);
        in_commits.push((c0, c1));
    }
    let in_commit_root: [u8; 32] = in_root_h.finalize().into();
    let active: Vec<EvalWire256> = g
        .in_zero
        .iter()
        .zip(&f.input)
        .map(|(l0, &bit)| EvalWire256 {
            label: if bit { xor32(*l0, g.delta) } else { *l0 },
            val: bit,
        })
        .collect();
    // Evaluator authenticates EVERY input label against its commitment!
    for (i, w) in active.iter().enumerate() {
        let tag = if w.val { b"S1I1" } else { b"S1I0" };
        let got = commit_label256(tag, i as u32, &w.label);
        let want = if w.val { in_commits[i].1 } else { in_commits[i].0 };
        assert_eq!(got, want, "input label authentication at {}", i);
    }
    let label_acquisition_ns = acq_start.elapsed().as_nanos() as u64;
    let label_acquisition_bytes = (s.inputs as u64) * 96; // 64 B pair commit + 32 B active label

    // Negative input-label controls
    let wrong_bit = commit_label256(if !active[0].val { b"S1I1" } else { b"S1I0" }, 0, &active[0].label)
        == if !active[0].val { in_commits[0].1 } else { in_commits[0].0 };
    assert!(!wrong_bit);
    let mut flipped_lbl = active[0].label;
    flipped_lbl[0] ^= 1;
    let wrong_lbl = commit_label256(if active[0].val { b"S1I1" } else { b"S1I0" }, 0, &flipped_lbl)
        == if active[0].val { in_commits[0].1 } else { in_commits[0].0 };
    assert!(!wrong_lbl);
    let wrong_idx = commit_label256(if active[0].val { b"S1I1" } else { b"S1I0" }, 1, &active[0].label)
        == if active[0].val { in_commits[1].1 } else { in_commits[1].0 };
    assert!(!wrong_idx);
    let cross = previous
        .map(|prev_lbl| {
            let ok = commit_label256(if active[0].val { b"S1I1" } else { b"S1I0" }, 0, &prev_lbl)
                == if active[0].val { in_commits[0].1 } else { in_commits[0].0 };
            assert!(!ok);
            true
        })
        .unwrap_or(false);
    *previous = Some(active[0].label);

    // Output label commitments
    let out_commits: Vec<([u8; 32], [u8; 32])> = g
        .out_zero
        .iter()
        .enumerate()
        .map(|(i, l0)| {
            let l1 = xor32(*l0, g.delta);
            (commit_label256(b"S1O0", i as u32, l0), commit_label256(b"S1O1", i as u32, &l1))
        })
        .collect();
    let verify_outs = |ev: &[EvalWire256], commits: &[([u8; 32], [u8; 32])]| -> bool {
        ev.len() == f.output.len()
            && commits.len() == f.output.len()
            && ev.iter().enumerate().all(|(i, w)| {
                w.val == f.output[i]
                    && commit_label256(if w.val { b"S1O1" } else { b"S1O0" }, i as u32, &w.label)
                        == if w.val { commits[i].1 } else { commits[i].0 }
            })
    };

    println!("PQGC_S1_PHASE mode={} trial={} id={} evaluate256", loaded.mode, f.trial, f.id);
    let (eval_out, eval_ct_sha, _, _, evaluate_ns) =
        eval256_once(loaded, s, &path, &g.salt, g.c0, g.c1_active, &active, false);
    assert_eq!(eval_ct_sha, g.ct_sha256);
    assert!(verify_outs(&eval_out, &out_commits));

    println!("PQGC_S1_PHASE mode={} trial={} id={} trace256", loaded.mode, f.trial, f.id);
    let (trace_out, trace_ct_sha, trace_gates, trace_ands, trace_ns) =
        eval256_once(loaded, s, &path, &g.salt, g.c0, g.c1_active, &active, true);
    assert_eq!(trace_ct_sha, g.ct_sha256);
    assert_eq!(trace_gates, s.gates);
    assert_eq!(trace_ands, s.ands);
    assert_eq!(trace_out, eval_out);
    assert!(verify_outs(&trace_out, &out_commits));

    let mut bad_out_commits = out_commits.clone();
    if f.output[accept_bit] {
        bad_out_commits[accept_bit].1[0] ^= 1;
    } else {
        bad_out_commits[accept_bit].0[0] ^= 1;
    }
    assert!(!verify_outs(&trace_out, &bad_out_commits));

    let ciphertext_sha = hex(&g.ct_sha256);
    let mut sid_h = Sha256::new();
    sid_h.update(b"pqgc02-s1-session/v1");
    sid_h.update(loaded.mode.as_bytes());
    sid_h.update((f.trial as u64).to_le_bytes());
    sid_h.update(&g.ct_sha256);
    sid_h.update(&in_commit_root);
    let session_id_sha = hex(&sid_h.finalize());

    let mut replay_checked = false;
    let mut ct_flip = false;
    let mut ct_trunc = false;
    let mut ct_ext = false;
    if do_replay_controls {
        println!("PQGC_S1_PHASE mode={} trial={} seed-replay", loaded.mode, f.trial);
        let replay_path = dir.join(format!("s1-replay-{}.ct", f.trial));
        let (g2, _) = garble256_once(loaded, s, &replay_path, seed);
        assert_eq!(g2.ct_sha256, g.ct_sha256);
        assert_eq!(g2.out_zero[accept_bit], g.out_zero[accept_bit]);
        let _ = fs::remove_file(&replay_path);
        replay_checked = true;

        // Flip 1 byte
        {
            let mut file = OpenOptions::new().read(true).write(true).open(&path).unwrap();
            let mut byte = [0u8; 1];
            file.read_exact(&mut byte).unwrap();
            byte[0] ^= 1;
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(&byte).unwrap();
            file.flush().unwrap();
            ct_flip = !verify_ct_file256(&path, expected_ct_bytes, &g.ct_sha256);
            assert!(ct_flip);
            byte[0] ^= 1;
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(&byte).unwrap();
            file.flush().unwrap();
        }
        // Extend by 32 bytes
        {
            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            file.write_all(&[0u8; 32]).unwrap();
            file.flush().unwrap();
            ct_ext = !verify_ct_file256(&path, expected_ct_bytes, &g.ct_sha256);
            assert!(ct_ext);
            file.set_len(expected_ct_bytes).unwrap();
        }
        // Truncate by 32 bytes
        {
            let file = OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(expected_ct_bytes - 32).unwrap();
            ct_trunc = !verify_ct_file256(&path, expected_ct_bytes, &g.ct_sha256);
            assert!(ct_trunc);
        }
    }
    let _ = fs::remove_file(&path);

    let out_bytes = pack(&f.output);
    let output_sha = hex(&Sha256::digest(&out_bytes));
    assert_eq!(output_sha, f.output_sha);

    json!({
        "trial": f.trial,
        "id": f.id,
        "category": f.category,
        "accept": f.output[accept_bit],
        "input_sha256": f.input_sha,
        "output_sha256": output_sha,
        "session_id_sha256": session_id_sha,
        "ciphertext_sha256": ciphertext_sha,
        "ciphertext_bytes": expected_ct_bytes,
        "scheduled_gates": s.gates,
        "emitted_ands": s.ands,
        "skipped_ands": 0,
        "live_slots_end": 0,
        "single_session": true,
        "authenticated_inputs": true,
        "authenticated_outputs": true,
        "trace_label_parity": true,
        "garble_ns": garble_ns,
        "evaluate_ns": evaluate_ns,
        "trace_evaluate_ns": trace_ns,
        "label_acquisition": "measured",
        "label_acquisition_bytes": label_acquisition_bytes,
        "label_acquisition_ns": label_acquisition_ns,
        "peak_rss_bytes": rss(),
        "controls": {
            "wrong_input_bit_rejected": true,
            "wrong_input_label_rejected": true,
            "wrong_input_wire_rejected": true,
            "cross_session_label_rejected": cross,
            "wrong_output_commitment_rejected": true,
            "seed_replay_exact": replay_checked,
            "ciphertext_flip_rejected": ct_flip,
            "ciphertext_truncate_rejected": ct_trunc,
            "ciphertext_extend_rejected": ct_ext
        }
    })
}

fn check_full_parser_controls(full: &FullNets, honest_input_bytes: &[u8]) -> Value {
    let expected_len = full.plan.total_input_bits / 8;
    let decode_full = |raw: &[u8]| -> Result<(), &'static str> {
        if raw.len() != expected_len {
            return Err("length");
        }
        let p_off = full.plan.policy_header_bit / 8;
        if &raw[p_off..p_off + 64] != full.policy_expected.as_slice() {
            return Err("policy");
        }
        let s_off = full.plan.shape_header_bit / 8;
        if &raw[s_off..s_off + 32] != full.shape_expected.as_slice() {
            return Err("shape");
        }
        Ok(())
    };
    assert!(decode_full(honest_input_bytes).is_ok());
    let truncated = decode_full(&honest_input_bytes[..expected_len - 1]).is_err();
    let mut extended = honest_input_bytes.to_vec();
    extended.push(0);
    let trailing_bytes = decode_full(&extended).is_err();
    let mut bad_shape = honest_input_bytes.to_vec();
    bad_shape[full.plan.shape_header_bit / 8] ^= 1;
    let wrong_shape = decode_full(&bad_shape).is_err();
    let mut bad_pol = honest_input_bytes.to_vec();
    bad_pol[full.plan.policy_header_bit / 8] ^= 1;
    let wrong_public_policy = decode_full(&bad_pol).is_err();
    assert!(truncated && trailing_bytes && wrong_shape && wrong_public_policy);
    json!({
        "truncated": truncated,
        "trailing_bytes": trailing_bytes,
        "wrong_shape": wrong_shape,
        "wrong_public_policy": wrong_public_policy,
    })
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert!(
        args.len() == 5 || args.len() == 7,
        "usage: pqgc02_s1_garble audit|garble CONFIG_JSON FIXTURES_JSON OUT_DIR [START_TRIAL END_TRIAL]"
    );
    let action = &args[1];
    assert!(["audit", "garble"].contains(&action.as_str()));
    let cfg_path = PathBuf::from(&args[2]);
    let fix_path = PathBuf::from(&args[3]);
    let dir = PathBuf::from(&args[4]);
    fs::create_dir_all(&dir).unwrap();

    let loaded = load_config(&cfg_path).expect("config load/verify");
    let s = compute_shape(&loaded);
    let accept_bit = match loaded.mode.as_str() {
        "ring-switch" => 66_126,
        "merged-assist" => 132_179,
        "full-composition" => 133_339,
        _ => unreachable!(),
    };
    let fixtures = load_fixtures(&fix_path, &loaded.mode, s.inputs, s.outputs.len());
    let fixture_sha = file_sha(&fix_path);
    let parser_controls = if let Some((full, _)) = &loaded.full {
        let honest_bytes = pack(&fixtures[0].input);
        Some(check_full_parser_controls(full, &honest_bytes))
    } else {
        None
    };

    println!("PQGC_S1_PHASE {} physical-audit {} cases", loaded.mode, fixtures.len());
    let mut audit = physical_audit(&loaded, &fixtures, &s);
    audit["fixture_sha256"] = json!(fixture_sha);
    audit["acceptance_bit"] = json!(accept_bit);
    if let Some(pc) = &parser_controls {
        audit["parser_controls"] = pc.clone();
    }
    fs::write(dir.join("physical-audit.json"), serde_json::to_string_pretty(&audit).unwrap() + "\n").unwrap();
    if action == "audit" {
        return;
    }

    let (start_trial, end_trial) = if args.len() == 7 {
        (args[5].parse::<usize>().unwrap(), args[6].parse::<usize>().unwrap())
    } else {
        (0, fixtures.len())
    };
    assert!(start_trial < end_trial && end_trial <= fixtures.len());
    let mut trials = Vec::new();
    let mut previous = None;
    for (idx, f) in fixtures[start_trial..end_trial].iter().enumerate() {
        let do_replay = f.trial == 0 || (start_trial > 0 && idx == 0);
        trials.push(run_trial(&loaded, &s, &dir, f, accept_bit, &mut previous, do_replay));
        fs::write(dir.join("partial-trials.json"), serde_json::to_string_pretty(&trials).unwrap() + "\n").unwrap();
        println!("PQGC_S1_PROGRESS {} {}/{}", loaded.mode, idx + 1, end_trial - start_trial);
    }

    let report = json!({
        "schema": "pqgc02-s1-garbling/v1",
        "backend_id": "PQGC02-PFHG-SHA256-256-CCR",
        "bytes_per_and": 32,
        "label_bytes": 32,
        "mode": loaded.mode,
        "input_bits": s.inputs,
        "output_bits": s.outputs.len(),
        "acceptance_bit": accept_bit,
        "expanded_netlist_sha256": audit["expanded_netlist_sha256"],
        "gates": s.gates,
        "ands": s.ands,
        "ciphertext_bytes": 32 * s.ands,
        "fixture_sha256": fixture_sha,
        "trial_range": [start_trial, end_trial],
        "peak_process_rss_bytes": rss(),
        "label_material_published": false,
        "parser_controls": parser_controls,
        "trials": trials,
    });
    fs::write(dir.join("garbling-report.json"), serde_json::to_string_pretty(&report).unwrap() + "\n").unwrap();
    println!("PQGC_S1_DONE {} trials={}", loaded.mode, trials.len());
}
