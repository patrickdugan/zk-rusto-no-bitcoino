// This module is appended to the hash-pinned frozen runner. Private values
// deliberately have no Debug or Serialize implementation.
use super::*;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

type Checked<T> = Result<T, &'static str>;
const PUBLIC_LIMIT: u64 = 16 * 1024;
const PRIVATE_LIMIT: u64 = 128 * 1024 * 1024;
const INPUTS: u64 = 1_361_728;
const OUTPUTS: u64 = 133_596;
const ACCEPT: u64 = 133_339;
const MAGIC: &[u8; 8] = b"PQGCEV01";
const SOURCE_COMMIT: &str = "7b517378b0bb5632031796f0b957f57e54a5acc9";
const GSV_REV: &str = "af374b4a5bb5a805ecaea749c61ff446986e8f10";
const TRACE_REV: &str = "795666a6ab0912b876aad3ef35b7f9dc187574dc";
const F6_NET: &str = "ec49545782dc56e12ff034da70475c7c476f5de6d46ef33c422c6aa4675e48fa";
const F2_NET: &str = "feb0194ef5a4bd2c303123c5b8d6f9aaa6bca39b90dfa754a61743096ad0f264";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    schema: String,
    profile_id: String,
    source_commit: String,
    gsv_rev: String,
    trace05b_rev: String,
    netlist_sha256: String,
    context_sha256: String,
    producer_session_id: String,
    trial: u64,
    gates: u64,
    ands: u64,
    input_bits: u64,
    output_bits: u64,
    acceptance_bit: u64,
    ciphertext_bytes: u64,
    ciphertext_sha256: String,
    ciphertext_blake3: String,
    ciphertext_merkle_root: String,
    public_receipt_sha256: String,
    private_packet_bytes: u64,
    private_packet_sha256: String,
    proof_input_sha256: String,
    expected_output_sha256: String,
    input_commits_root: String,
    output_commits_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicReceipt {
    schema: String,
    producer_session_id: String,
    ciphertext_sha256: String,
    ciphertext_bytes: u64,
    gates: u64,
    ands: u64,
    input_sha256: String,
    output_sha256: String,
    acceptance: bool,
    source_commit: String,
    mode: String,
}

fn valid_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2 && value.bytes().all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
}

fn hex32(value: &str) -> Checked<[u8; 32]> {
    if !valid_hex(value, 32) { return Err("digest_encoding"); }
    let mut result = [0u8; 32];
    for (i, dest) in result.iter_mut().enumerate() {
        *dest = u8::from_str_radix(&value[2*i..2*i+2], 16).map_err(|_| "digest_encoding")?;
    }
    Ok(result)
}

fn profile(gates: u64, ands: u64) -> Checked<(&'static str, &'static str)> {
    match (gates, ands) {
        (1_230_788_482, 63_356_851) => Ok(("F6", F6_NET)),
        (1_270_465_374, 65_495_365) => Ok(("F2", F2_NET)),
        _ => Err("profile_geometry"),
    }
}

fn packet_size(inputs: u64, outputs: u64) -> Checked<u64> {
    80u64.checked_add(inputs.div_ceil(8))
        .and_then(|n| inputs.checked_mul(80).and_then(|x| n.checked_add(x)))
        .and_then(|n| outputs.checked_mul(64).and_then(|x| n.checked_add(x)))
        .filter(|n| *n <= PRIVATE_LIMIT).ok_or("packet_geometry")
}

fn validate_binding(binding: &Binding, context: &str) -> Checked<()> {
    if binding.schema != "pqgc04-evaluation-binding/v1" ||
       binding.source_commit != SOURCE_COMMIT || binding.gsv_rev != GSV_REV ||
       binding.trace05b_rev != TRACE_REV { return Err("binding_version"); }
    for value in [&binding.netlist_sha256, &binding.context_sha256, &binding.producer_session_id,
        &binding.ciphertext_sha256, &binding.ciphertext_blake3, &binding.ciphertext_merkle_root,
        &binding.public_receipt_sha256, &binding.private_packet_sha256,
        &binding.proof_input_sha256, &binding.expected_output_sha256,
        &binding.input_commits_root, &binding.output_commits_sha256] {
        if !valid_hex(value, 32) { return Err("digest_encoding"); }
    }
    if !valid_hex(context, 32) || binding.context_sha256 != context { return Err("context"); }
    let (id, net) = profile(binding.gates, binding.ands)?;
    if binding.profile_id != id || binding.netlist_sha256 != net ||
       binding.input_bits != INPUTS || binding.output_bits != OUTPUTS ||
       binding.acceptance_bit != ACCEPT || binding.trial >= 32 ||
       binding.ciphertext_bytes != binding.ands * 16 ||
       binding.private_packet_bytes != packet_size(INPUTS, OUTPUTS)? {
        return Err("binding_geometry");
    }
    Ok(())
}

fn verify_public_receipt(receipt: &PublicReceipt, binding: &Binding) -> Checked<()> {
    if receipt.schema != "pqgc03-public-export/v1" ||
       receipt.source_commit != binding.source_commit || receipt.mode != "full-composition" ||
       receipt.producer_session_id != binding.producer_session_id ||
       receipt.ciphertext_sha256 != binding.ciphertext_sha256 ||
       receipt.ciphertext_bytes != binding.ciphertext_bytes ||
       receipt.gates != binding.gates || receipt.ands != binding.ands ||
       receipt.input_sha256 != binding.proof_input_sha256 ||
       receipt.output_sha256 != binding.expected_output_sha256 {
        return Err("public_receipt_mismatch");
    }
    Ok(())
}

// Immediate ancestors are operator-controlled. No symlink is accepted as the
// final component, and open descriptors must match the inspected inode.
fn open_regular(path: &Path, exact: Option<u64>, limit: u64, private: bool) -> Checked<File> {
    let before = fs::symlink_metadata(path).map_err(|_| "file_metadata")?;
    if !before.file_type().is_file() || before.len() > limit ||
       exact.is_some_and(|size| before.len() != size) { return Err("file_shape"); }
    if private {
        let parent = path.parent().ok_or("private_parent")?;
        let directory = fs::symlink_metadata(parent).map_err(|_| "private_parent")?;
        if !directory.file_type().is_dir() || directory.permissions().mode() & 0o777 != 0o700 ||
           before.permissions().mode() & 0o777 != 0o600 || before.nlink() != 1 ||
           directory.uid() != before.uid() { return Err("private_permissions"); }
    }
    let file = File::open(path).map_err(|_| "file_open")?;
    let opened = file.metadata().map_err(|_| "file_metadata")?;
    if opened.dev() != before.dev() || opened.ino() != before.ino() ||
       opened.len() != before.len() || !opened.is_file() { return Err("file_changed"); }
    Ok(file)
}

fn read_public(path: &Path) -> Checked<Vec<u8>> {
    let file = open_regular(path, None, PUBLIC_LIMIT, false)?;
    let mut result = Vec::new();
    file.take(PUBLIC_LIMIT + 1).read_to_end(&mut result).map_err(|_| "public_read")?;
    if result.len() as u64 > PUBLIC_LIMIT { return Err("public_size"); }
    Ok(result)
}

fn hash_file(file: &mut File, exact: u64) -> Checked<String> {
    file.seek(SeekFrom::Start(0)).map_err(|_| "file_seek")?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 1 << 16];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buffer).map_err(|_| "file_read")?;
        if n == 0 { break; }
        total = total.checked_add(n as u64).ok_or("file_size")?;
        if total > exact { return Err("file_size"); }
        hash.update(&buffer[..n]);
    }
    if total != exact { return Err("file_size"); }
    file.seek(SeekFrom::Start(0)).map_err(|_| "file_seek")?;
    Ok(hex(&hash.finalize()))
}

fn read_array<const N: usize>(reader: &mut impl Read) -> Checked<[u8; N]> {
    let mut bytes = [0u8; N];
    reader.read_exact(&mut bytes).map_err(|_| "packet_truncated")?;
    Ok(bytes)
}

fn read_label(reader: &mut impl Read) -> Checked<S> {
    Ok(S::from_u128(u128::from_be_bytes(read_array::<16>(reader)?)))
}

fn output_hash(commits: &[LabelCommit<[u8; 32]>]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"pqgc04-output-commits/v1");
    hash.update((commits.len() as u64).to_le_bytes());
    for item in commits { hash.update(item.commit_false); hash.update(item.commit_true); }
    hex(&hash.finalize())
}

fn packet_header(reader: &mut impl Read, inputs: u64, outputs: u64) -> Checked<()> {
    let header = read_array::<32>(reader)?;
    if &header[..8] != MAGIC || header[8..12] != 1u32.to_le_bytes() ||
       header[12..16] != [0u8; 4] || header[16..24] != inputs.to_le_bytes() ||
       header[24..32] != outputs.to_le_bytes() { return Err("packet_header"); }
    packet_size(inputs, outputs)?;
    Ok(())
}

struct PrivateInputs {
    salt: S,
    true_label: S,
    false_label: S,
    active: Vec<EvaluatedWire>,
    output_commits: Vec<LabelCommit<[u8; 32]>>,
}

fn parse_packet(reader: &mut impl Read, binding: &Binding) -> Checked<PrivateInputs> {
    packet_header(reader, binding.input_bits, binding.output_bits)?;
    let salt = read_label(reader)?;
    let true_label = read_label(reader)?;
    let false_label = read_label(reader)?;
    let mut packed = vec![0u8; binding.input_bits.div_ceil(8) as usize];
    reader.read_exact(&mut packed).map_err(|_| "packet_truncated")?;
    if hex(&Sha256::digest(&packed)) != binding.proof_input_sha256 { return Err("input_digest"); }
    let bits = unpack(&packed, binding.input_bits as usize).map_err(|_| "input_encoding")?;
    let mut active = Vec::with_capacity(bits.len());
    let mut input_commits = Vec::with_capacity(bits.len());
    for bit in bits {
        let active_label = read_label(reader)?;
        let commits = LabelCommit { commit_false: read_array::<32>(reader)?, commit_true: read_array::<32>(reader)? };
        if sha256_commit_label(active_label) != commits.commit_for_value(bit) { return Err("input_label_commitment"); }
        active.push(EvaluatedWire { active_label, value: bit });
        input_commits.push(commits);
    }
    let tree = InputCommitmentTree::build(input_commits);
    if hex(&tree.root) != binding.input_commits_root { return Err("input_commitment_root"); }
    drop(tree);
    let mut output_commits = Vec::with_capacity(binding.output_bits as usize);
    for _ in 0..binding.output_bits {
        output_commits.push(LabelCommit { commit_false: read_array::<32>(reader)?, commit_true: read_array::<32>(reader)? });
    }
    if output_hash(&output_commits) != binding.output_commits_sha256 { return Err("output_commitments"); }
    let mut extra = [0u8; 1];
    if reader.read(&mut extra).map_err(|_| "packet_read")? != 0 { return Err("packet_trailing_bytes"); }
    Ok(PrivateInputs { salt, true_label, false_label, active, output_commits })
}

fn session_id(trial: u64, blake3: &[u8; 32], root: &[u8; 32]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"pqgc01b-neon-session/v1");
    hash.update(b"full-composition");
    hash.update(trial.to_le_bytes());
    hash.update(blake3);
    hash.update(root);
    hex(&hash.finalize())
}

fn private_root(path: &Path) -> Checked<()> {
    if !path.exists() {
        fs::DirBuilder::new().mode(0o700).create(path).map_err(|_| "private_directory_create")?;
        File::open(path.parent().ok_or("private_parent")?).and_then(|f| f.sync_all()).map_err(|_| "directory_sync")?;
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| "private_directory")?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() ||
       metadata.permissions().mode() & 0o777 != 0o700 { return Err("private_directory_permissions"); }
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> Checked<()> {
    let mut file = fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(path)
        .map_err(|_| "output_create")?;
    file.write_all(bytes).and_then(|_| file.sync_all()).map_err(|_| "output_write")?;
    Ok(())
}

fn publish_new(path: &Path, bytes: &[u8]) -> Checked<()> {
    let parent = path.parent().ok_or("output_parent")?;
    let filename = path.file_name().ok_or("output_name")?.to_str().ok_or("output_name")?;
    let temp = parent.join(format!(".{}.part", filename));
    write_new(&temp, bytes)?;
    fs::hard_link(&temp, path).map_err(|_| "output_publish")?;
    fs::remove_file(&temp).map_err(|_| "output_cleanup")?;
    File::open(parent).and_then(|f| f.sync_all()).map_err(|_| "directory_sync")?;
    Ok(())
}

pub(super) fn check_export_environment() -> Checked<()> {
    let private = std::env::var_os("PQGC04_PRIVATE_EXPORT_DIR");
    if let Some(path) = private {
        if std::env::var_os("PQGC03_EXPORT_DIR").is_none() { return Err("public_export_required"); }
        let context = std::env::var("PQGC04_CONTEXT_SHA256").map_err(|_| "context_required")?;
        if !valid_hex(&context, 32) { return Err("digest_encoding"); }
        private_root(Path::new(&path))?;
    } else if std::env::var_os("PQGC04_CONTEXT_SHA256").is_some() {
        return Err("private_export_required");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn export_private(
    public_root: &Path, private_root_path: &Path, context: &str,
    loaded: &Loaded, shape: &Shape, fixture: &Fixture, acceptance_bit: usize,
    garbling: &GResult, salt: S, tree: &InputCommitmentTree,
    output_commits: &[LabelCommit<[u8; 32]>], producer_session: &str, ciphertext_sha: &str,
) -> Checked<()> {
    let (id, netlist) = profile(shape.gates, shape.ands)?;
    if loaded.mode != "full-composition" || shape.inputs as u64 != INPUTS ||
       shape.outputs.len() as u64 != OUTPUTS || acceptance_bit as u64 != ACCEPT ||
       fixture.input.len() != shape.inputs || garbling.input_wire_values.len() != shape.inputs ||
       tree.commits.len() != shape.inputs || output_commits.len() != shape.outputs.len() ||
       !valid_hex(context, 32) || !valid_hex(producer_session, 32) { return Err("export_geometry"); }
    private_root(private_root_path)?;
    let private_dir = private_root_path.join(producer_session);
    fs::DirBuilder::new().mode(0o700).create(&private_dir).map_err(|_| "private_session_create")?;
    File::open(private_root_path).and_then(|f| f.sync_all()).map_err(|_| "directory_sync")?;
    let temp_path = private_dir.join(".evaluator-inputs.bin.part");
    let final_path = private_dir.join("evaluator-inputs.bin");
    let file = fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&temp_path)
        .map_err(|_| "packet_create")?;
    let mut writer = BufWriter::with_capacity(1 << 16, file);
    let write_packet = (|| -> io::Result<()> {
        writer.write_all(MAGIC)?;
        writer.write_all(&1u32.to_le_bytes())?;
        writer.write_all(&0u32.to_le_bytes())?;
        writer.write_all(&INPUTS.to_le_bytes())?;
        writer.write_all(&OUTPUTS.to_le_bytes())?;
        writer.write_all(&label_preimage_be(salt))?;
        writer.write_all(&label_preimage_be(garbling.true_wire_constant.label1))?;
        writer.write_all(&label_preimage_be(garbling.false_wire_constant.label0))?;
        writer.write_all(&pack(&fixture.input))?;
        for ((wire, &bit), commits) in garbling.input_wire_values.iter().zip(&fixture.input).zip(&tree.commits) {
            let active = EvaluatedWire::new_from_garbled(wire, bit);
            writer.write_all(&label_preimage_be(active.active_label))?;
            writer.write_all(&commits.commit_false)?;
            writer.write_all(&commits.commit_true)?;
        }
        for commits in output_commits {
            writer.write_all(&commits.commit_false)?;
            writer.write_all(&commits.commit_true)?;
        }
        writer.flush()?;
        writer.get_ref().sync_all()
    })();
    write_packet.map_err(|_| "packet_write")?;
    drop(writer);
    fs::hard_link(&temp_path, &final_path).map_err(|_| "packet_publish")?;
    fs::remove_file(&temp_path).map_err(|_| "packet_cleanup")?;
    File::open(&private_dir).and_then(|f| f.sync_all()).map_err(|_| "directory_sync")?;
    let private_bytes = packet_size(INPUTS, OUTPUTS)?;
    let mut packet = open_regular(&final_path, Some(private_bytes), PRIVATE_LIMIT, true)?;
    let private_sha = hash_file(&mut packet, private_bytes)?;
    let public_dir = public_root.join(producer_session);
    let public_raw = read_public(&public_dir.join("public-receipt.json"))?;
    let receipt: PublicReceipt = serde_json::from_slice(&public_raw).map_err(|_| "public_receipt_json")?;
    let ct = &garbling.ciphertext_handler_result.inner;
    let binding = Binding {
        schema: "pqgc04-evaluation-binding/v1".into(), profile_id: id.into(),
        source_commit: SOURCE_COMMIT.into(), gsv_rev: GSV_REV.into(), trace05b_rev: TRACE_REV.into(),
        netlist_sha256: netlist.into(), context_sha256: context.into(), producer_session_id: producer_session.into(),
        trial: fixture.trial as u64, gates: shape.gates, ands: shape.ands, input_bits: INPUTS,
        output_bits: OUTPUTS, acceptance_bit: ACCEPT, ciphertext_bytes: ct.count * 16,
        ciphertext_sha256: ciphertext_sha.into(), ciphertext_blake3: hex(&ct.blake3_hash),
        ciphertext_merkle_root: hex(&ct.sha256_merkle_root), public_receipt_sha256: hex(&Sha256::digest(&public_raw)),
        private_packet_bytes: private_bytes, private_packet_sha256: private_sha,
        proof_input_sha256: fixture.input_sha.clone(), expected_output_sha256: fixture.output_sha.clone(),
        input_commits_root: hex(&tree.root), output_commits_sha256: output_hash(output_commits),
    };
    validate_binding(&binding, context)?;
    verify_public_receipt(&receipt, &binding)?;
    if receipt.acceptance != fixture.output[acceptance_bit] { return Err("producer_acceptance_mismatch"); }
    let mut raw = serde_json::to_vec(&binding).map_err(|_| "binding_encode")?;
    raw.push(b'\n');
    publish_new(&public_dir.join("evaluation-binding.json"), &raw)
}

fn verify_ciphertext(path: &Path, binding: &Binding) -> Checked<CiphertextCommitResult> {
    let mut file = open_regular(path, Some(binding.ciphertext_bytes), binding.ciphertext_bytes, false)?;
    if hash_file(&mut file, binding.ciphertext_bytes)? != binding.ciphertext_sha256 { return Err("ciphertext_digest"); }
    let mut reader = BufReader::with_capacity(1 << 16, file);
    let mut committer = StreamingCiphertextCommitter::new(&[], None);
    for _ in 0..binding.ands {
        let mut bytes = [0u8; 16];
        reader.read_exact(&mut bytes).map_err(|_| "ciphertext_truncated")?;
        committer.handle([S::from_bytes(bytes)]);
    }
    let mut extra = [0u8; 1];
    if reader.read(&mut extra).map_err(|_| "ciphertext_read")? != 0 { return Err("ciphertext_trailing_bytes"); }
    let result = committer.finalize();
    if result.count != binding.ands || hex(&result.blake3_hash) != binding.ciphertext_blake3 ||
       hex(&result.sha256_merkle_root) != binding.ciphertext_merkle_root { return Err("ciphertext_commitment"); }
    Ok(result)
}

pub(super) fn evaluate_cli(args: &[String]) -> Checked<()> {
    if args.len() != 9 { return Err("usage"); }
    let config_path = Path::new(&args[2]);
    let binding_path = Path::new(&args[3]);
    let ciphertext_path = Path::new(&args[4]);
    let private_path = Path::new(&args[5]);
    let expected_binding_sha = &args[6];
    let expected_context = &args[7];
    let receipt_path = Path::new(&args[8]);
    if !valid_hex(expected_binding_sha, 32) || !valid_hex(expected_context, 32) { return Err("digest_encoding"); }
    let binding_raw = read_public(binding_path)?;
    let binding_sha = hex(&Sha256::digest(&binding_raw));
    if binding_sha != *expected_binding_sha { return Err("binding_digest"); }
    let binding: Binding = serde_json::from_slice(&binding_raw).map_err(|_| "binding_json")?;
    validate_binding(&binding, expected_context)?;
    let receipt_raw = read_public(&binding_path.parent().ok_or("binding_parent")?.join("public-receipt.json"))?;
    if hex(&Sha256::digest(&receipt_raw)) != binding.public_receipt_sha256 { return Err("public_receipt_digest"); }
    let producer_receipt: PublicReceipt = serde_json::from_slice(&receipt_raw).map_err(|_| "public_receipt_json")?;
    verify_public_receipt(&producer_receipt, &binding)?;
    let mut packet = open_regular(private_path, Some(binding.private_packet_bytes), PRIVATE_LIMIT, true)
        .map_err(|code| match code {
            "file_shape" => "packet_length", "private_permissions" => "packet_permissions", _ => code,
        })?;
    if hash_file(&mut packet, binding.private_packet_bytes)? != binding.private_packet_sha256 { return Err("packet_digest"); }
    let private = parse_packet(&mut BufReader::with_capacity(1 << 16, packet), &binding)?;
    if session_id(binding.trial, &hex32(&binding.ciphertext_blake3)?, &hex32(&binding.input_commits_root)?) !=
       binding.producer_session_id { return Err("producer_session"); }
    let committed_ct = verify_ciphertext(ciphertext_path, &binding)?;
    // All malformed remote package checks precede costly configuration loading
    // and the independently expanded physical circuit audit.
    println!("PQGC04_PHASE preflight_validated");
    let loaded = load_config(config_path).map_err(|_| "config_validation")?;
    let shape = compute_shape(&loaded);
    if loaded.mode != "full-composition" || shape.inputs as u64 != binding.input_bits ||
       shape.outputs.len() as u64 != binding.output_bits || shape.gates != binding.gates ||
       shape.ands != binding.ands { return Err("config_geometry"); }
    println!("PQGC04_PHASE physical_audit");
    let audit = physical_audit(&loaded, &[], &shape);
    if audit["expanded_netlist_sha256"].as_str() != Some(binding.netlist_sha256.as_str()) { return Err("expanded_netlist"); }
    println!("PQGC04_PHASE separate_evaluation");
    let mode = EvaluateMode::new(AesCcrGateHasher::from_seed(private.salt), CAP,
        private.true_label, private.false_label,
        FileSource::from_path(ciphertext_path).map_err(|_| "ciphertext_open")?);
    let evaluated: StreamingResult<_, _, Vec<EvaluatedWire>> =
        CircuitBuilder::run_streaming(EInput(private.active), Tracked::new(mode), |ctx, inputs| {
            build_circuit(ctx, inputs, &loaded)
        });
    let stats = &evaluated.ciphertext_handler_result.stats;
    if stats.scheduled_gates != shape.gates || stats.scheduled_ands != shape.ands ||
       stats.skipped_ands != 0 || stats.live != 0 ||
       evaluated.gate_count.total_gate_count() != shape.gates ||
       evaluated.gate_count.nonfree_gate_count() != shape.ands ||
       evaluated.ciphertext_handler_result.inner != committed_ct.blake3_hash {
        return Err("evaluation_shape_or_ciphertext");
    }
    if evaluated.output_value.len() != binding.output_bits as usize ||
       private.output_commits.len() != evaluated.output_value.len() { return Err("evaluation_output_shape"); }
    for (wire, commits) in evaluated.output_value.iter().zip(&private.output_commits) {
        if sha256_commit_label(wire.active_label) != commits.commit_for_value(wire.value) { return Err("output_label_commitment"); }
    }
    let computed_bits: Vec<bool> = evaluated.output_value.iter().map(|wire| wire.value).collect();
    let computed_output = hex(&Sha256::digest(pack(&computed_bits)));
    let computed_acceptance = computed_bits[binding.acceptance_bit as usize];
    if computed_output != binding.expected_output_sha256 || computed_acceptance != producer_receipt.acceptance {
        return Err("computed_output_mismatch");
    }
    // A path replacement after preflight must not turn the output receipt into
    // an assertion about a different on-disk artifact.
    let mut final_ct = open_regular(ciphertext_path, Some(binding.ciphertext_bytes), binding.ciphertext_bytes, false)?;
    if hash_file(&mut final_ct, binding.ciphertext_bytes)? != binding.ciphertext_sha256 { return Err("ciphertext_changed"); }
    let receipt = json!({
        "schema": "pqgc04-separate-evaluation/v1", "profile_id": binding.profile_id,
        "context_sha256": binding.context_sha256, "producer_session_id": binding.producer_session_id,
        "public_binding_sha256": binding_sha, "public_receipt_sha256": binding.public_receipt_sha256,
        "private_packet_bytes": binding.private_packet_bytes, "private_packet_sha256": binding.private_packet_sha256,
        "ciphertext_bytes": binding.ciphertext_bytes, "ciphertext_sha256": binding.ciphertext_sha256,
        "ciphertext_blake3": binding.ciphertext_blake3, "ciphertext_merkle_root": binding.ciphertext_merkle_root,
        "netlist_sha256": binding.netlist_sha256, "proof_input_sha256": binding.proof_input_sha256,
        "computed_output_sha256": computed_output, "input_commits_root": binding.input_commits_root,
        "output_commits_sha256": binding.output_commits_sha256,
        "inputs_verified": true, "outputs_verified": true,
        "computed_acceptance": computed_acceptance,
        "security_flags": { "post_quantum": false, "malicious_garbling": false,
            "evaluator_label_acquisition": false, "production": false },
        "settlement_authorized": false
    });
    let mut raw = serde_json::to_vec(&receipt).map_err(|_| "receipt_encode")?;
    raw.push(b'\n');
    publish_new(receipt_path, &raw)?;
    println!("PQGC04_SEPARATE_EVALUATION {}", serde_json::to_string(&receipt).map_err(|_| "receipt_encode")?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_binding() -> Binding {
        Binding {
            schema: "pqgc04-evaluation-binding/v1".into(), profile_id: "F6".into(),
            source_commit: SOURCE_COMMIT.into(), gsv_rev: GSV_REV.into(), trace05b_rev: TRACE_REV.into(),
            netlist_sha256: F6_NET.into(), context_sha256: "ab".repeat(32), producer_session_id: "01".repeat(32),
            trial: 0, gates: 1_230_788_482, ands: 63_356_851, input_bits: INPUTS,
            output_bits: OUTPUTS, acceptance_bit: ACCEPT, ciphertext_bytes: 1_013_709_616,
            ciphertext_sha256: "02".repeat(32), ciphertext_blake3: "03".repeat(32),
            ciphertext_merkle_root: "04".repeat(32), public_receipt_sha256: "05".repeat(32),
            private_packet_bytes: 117_658_680, private_packet_sha256: "06".repeat(32),
            proof_input_sha256: "07".repeat(32), expected_output_sha256: "08".repeat(32),
            input_commits_root: "09".repeat(32), output_commits_sha256: "0a".repeat(32),
        }
    }

    // A deliberately tiny parser fixture has no claim to an F6 evaluation.
    // Production validation rejects these counts before parse_packet is called.
    fn small_packet() -> (Vec<u8>, Binding) {
        let values = [S::from_u128(11), S::from_u128(22)];
        let commits = vec![
            LabelCommit { commit_false: sha256_commit_label(S::from_u128(12)), commit_true: sha256_commit_label(values[0]) },
            LabelCommit { commit_false: sha256_commit_label(values[1]), commit_true: sha256_commit_label(S::from_u128(23)) },
        ];
        let output_commits = vec![LabelCommit { commit_false: [21u8;32], commit_true: [22u8;32] }];
        let root = InputCommitmentTree::build(commits.clone()).root;
        let mut bytes = header(2, 1);
        for value in [S::from_u128(100), S::from_u128(101), S::from_u128(102)] {
            bytes.extend(label_preimage_be(value));
        }
        bytes.push(1);
        for (value, commit) in values.iter().zip(&commits) {
            bytes.extend(label_preimage_be(*value));
            bytes.extend(commit.commit_false); bytes.extend(commit.commit_true);
        }
        bytes.extend(output_commits[0].commit_false); bytes.extend(output_commits[0].commit_true);
        let mut binding = full_binding();
        binding.input_bits = 2; binding.output_bits = 1;
        binding.private_packet_bytes = bytes.len() as u64;
        binding.proof_input_sha256 = hex(&Sha256::digest([1u8]));
        binding.input_commits_root = hex(&root);
        binding.output_commits_sha256 = output_hash(&output_commits);
        (bytes, binding)
    }

    fn header(inputs: u64, outputs: u64) -> Vec<u8> {
        let mut result = MAGIC.to_vec();
        result.extend(1u32.to_le_bytes()); result.extend(0u32.to_le_bytes());
        result.extend(inputs.to_le_bytes()); result.extend(outputs.to_le_bytes()); result
    }

    #[test]
    fn fixed_geometry_and_overflow_bounds() {
        assert_eq!(packet_size(INPUTS, OUTPUTS), Ok(117_658_680));
        assert!(packet_size(u64::MAX, 1).is_err());
        assert!(packet_size(INPUTS, u64::MAX).is_err());
        assert!(profile(1, 1).is_err());
    }

    #[test]
    fn packet_header_rejects_each_field_mutation_and_truncation() {
        let good = header(INPUTS, OUTPUTS);
        assert!(packet_header(&mut good.as_slice(), INPUTS, OUTPUTS).is_ok());
        for position in [0, 8, 12, 16, 24] {
            let mut bad = good.clone(); bad[position] ^= 1;
            assert!(packet_header(&mut bad.as_slice(), INPUTS, OUTPUTS).is_err());
        }
        for end in [0, 7, 15, 31] {
            assert!(packet_header(&mut &good[..end], INPUTS, OUTPUTS).is_err());
        }
    }

    #[test]
    fn digest_encoding_rejects_case_unicode_lengths() {
        assert!(hex32(&"ab".repeat(32)).is_ok());
        for value in ["AB".repeat(32), "a".repeat(63), "0".repeat(65), "é".repeat(32), "g".repeat(64)] {
            assert!(hex32(&value).is_err());
        }
    }

    #[test]
    fn output_commitment_order_and_value_are_bound() {
        let first = LabelCommit { commit_false: [1u8;32], commit_true: [2u8;32] };
        let second = LabelCommit { commit_false: [3u8;32], commit_true: [4u8;32] };
        assert_ne!(output_hash(&[first.clone(), second.clone()]), output_hash(&[second, first.clone()]));
        assert_ne!(output_hash(&[first.clone()]), output_hash(&[LabelCommit { commit_false: first.commit_true, commit_true: first.commit_false }]));
    }

    #[test]
    fn public_receipt_rejects_duplicate_unknown_and_boolean_counts() {
        let good = r#"{"schema":"pqgc03-public-export/v1","producer_session_id":"a","ciphertext_sha256":"b","ciphertext_bytes":16,"gates":1,"ands":1,"input_sha256":"c","output_sha256":"d","acceptance":false,"source_commit":"e","mode":"full-composition"}"#;
        assert!(serde_json::from_str::<PublicReceipt>(good).is_ok());
        for bad in [good.replacen("{", "{\"schema\":\"duplicate\",", 1),
            good.replacen("{", "{\"unknown\":0,", 1), good.replace("\"gates\":1", "\"gates\":true")] {
            assert!(serde_json::from_str::<PublicReceipt>(&bad).is_err());
        }
    }

    #[test]
    fn binding_rejects_unknown_duplicate_types_and_unfrozen_geometry() {
        let good = full_binding();
        assert!(validate_binding(&good, &good.context_sha256).is_ok());
        let raw = serde_json::to_string(&good).unwrap();
        for changed in [raw.replacen("{", "{\"trial\":1,", 1), raw.replacen("{", "{\"unknown\":0,", 1),
            raw.replace("\"trial\":0", "\"trial\":false")] {
            assert!(serde_json::from_str::<Binding>(&changed).is_err());
        }
        let mut changed = good.clone(); changed.gates += 1;
        assert!(validate_binding(&changed, &good.context_sha256).is_err());
        changed = good.clone(); changed.netlist_sha256 = F2_NET.into();
        assert!(validate_binding(&changed, &good.context_sha256).is_err());
        changed = good.clone(); changed.private_packet_bytes += 1;
        assert!(validate_binding(&changed, &good.context_sha256).is_err());
        changed = good.clone(); changed.acceptance_bit += 1;
        assert!(validate_binding(&changed, &good.context_sha256).is_err());
        assert_eq!(validate_binding(&good, &"ac".repeat(32)), Err("context"));
    }

    #[test]
    fn packet_parser_checks_selected_labels_padding_roots_and_eof() {
        let (good, binding) = small_packet();
        assert!(validate_binding(&binding, &binding.context_sha256).is_err());
        assert!(parse_packet(&mut good.as_slice(), &binding).is_ok());
        for index in [81, 81 + 16 + 32, 81 + 80 + 16, 81 + 160] {
            let mut changed = good.clone(); changed[index] ^= 1;
            assert!(parse_packet(&mut changed.as_slice(), &binding).is_err());
        }
        let mut changed = good.clone(); changed.push(0);
        assert!(parse_packet(&mut changed.as_slice(), &binding).is_err());
        assert!(parse_packet(&mut &good[..good.len()-1], &binding).is_err());
        let mut changed = good.clone(); changed[80] |= 0x80;
        let mut padded = binding.clone(); padded.proof_input_sha256 = hex(&Sha256::digest([changed[80]]));
        assert!(parse_packet(&mut changed.as_slice(), &padded).is_err());
        let mut wrong_root = binding.clone(); wrong_root.input_commits_root = "00".repeat(32);
        assert!(parse_packet(&mut good.as_slice(), &wrong_root).is_err());
        let mut wrong_outputs = binding.clone(); wrong_outputs.output_commits_sha256 = "00".repeat(32);
        assert!(parse_packet(&mut good.as_slice(), &wrong_outputs).is_err());
    }

    #[test]
    fn private_files_require_exact_length_permissions_and_regular_inode() {
        use std::os::unix::fs::symlink;
        let directory = std::env::temp_dir().join(format!("pqgc04-permissions-{}-{}", std::process::id(), OsRng.next_u64()));
        private_root(&directory).unwrap();
        let path = directory.join("packet.bin");
        write_new(&path, b"private fixture").unwrap();
        assert!(open_regular(&path, Some(15), 20, true).is_ok());
        assert!(open_regular(&path, Some(14), 20, true).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open_regular(&path, Some(15), 20, true).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let linked = directory.join("linked"); symlink(&path, &linked).unwrap();
        assert!(open_regular(&linked, Some(15), 20, true).is_err());
        fs::remove_file(&linked).unwrap();
        fs::hard_link(&path, &linked).unwrap();
        assert!(open_regular(&path, Some(15), 20, true).is_err());
        fs::remove_file(&linked).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open_regular(&path, Some(15), 20, true).is_err());
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn raw_public_receipt_fields_and_session_commitment_are_bound() {
        let binding = full_binding();
        let value = json!({ "schema": "pqgc03-public-export/v1", "producer_session_id": binding.producer_session_id,
            "ciphertext_sha256": binding.ciphertext_sha256, "ciphertext_bytes": binding.ciphertext_bytes,
            "gates": binding.gates, "ands": binding.ands, "input_sha256": binding.proof_input_sha256,
            "output_sha256": binding.expected_output_sha256, "acceptance": true,
            "source_commit": binding.source_commit, "mode": "full-composition" });
        assert!(verify_public_receipt(&serde_json::from_value(value.clone()).unwrap(), &binding).is_ok());
        for key in ["producer_session_id", "ciphertext_sha256", "input_sha256", "output_sha256", "source_commit", "mode"] {
            let mut changed = value.clone(); changed[key] = json!("00".repeat(32));
            assert!(verify_public_receipt(&serde_json::from_value(changed).unwrap(), &binding).is_err());
        }
        let first = session_id(0, &[1u8;32], &[2u8;32]);
        assert_ne!(first, session_id(1, &[1u8;32], &[2u8;32]));
        assert_ne!(first, session_id(0, &[2u8;32], &[2u8;32]));
        assert_ne!(first, session_id(0, &[1u8;32], &[3u8;32]));
    }
}
