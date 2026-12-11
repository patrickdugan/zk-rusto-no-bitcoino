//! HF-03: two authenticated linear claims over a committed recurrence trace.
//!
//! This adapter uses upstream WHIR in Standard mode. It supplies no hiding
//! claim, recursive accumulator, or quantum-security reduction.

use std::{
    env, fs,
    io::Read,
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    time::Instant,
};

use ark_ff::{AdditiveGroup, Field};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use whir::{
    algebra::{
        embedding::Basefield,
        fields::{Field64, Field64_3},
    },
    buffer::Buffer,
    hash::{self, HASH_COUNTER},
    transcript::{DomainSeparator, Encoding, Proof, ProverState, VerificationResult, VerifierState},
    DecodingRegime, Mode, Params, ProtocolConfig, RateSchedule,
};

const BASE_MODULUS: u64 = 18_446_744_069_414_584_321;
const UPSTREAM: &str = "6f8c499e64d004a9cff98f25e904939f96842780";
const SCHEMA: &str = "heckefolds.hf03.whir-request.v1";
const SESSION: &str = "heckefolds/hf03/linear-query-comparison/v1";
const MAX_REQUEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PROOF_PART_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PADDED_WORDS: usize = 1 << 18;

type Ext = Field64_3;
type Embed = Basefield<Ext>;
type Config = ProtocolConfig<Embed>;

mod forms;
use forms::queries;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FormMode { Dense, Structured }

impl FormMode {
    fn other(self) -> Self {
        match self { Self::Dense => Self::Structured, Self::Structured => Self::Dense }
    }
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "dense" => Ok(Self::Dense), "structured" => Ok(Self::Structured),
            _ => Err("form mode must be dense or structured".into()),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    label: String,
    operators: Vec<Vec<Vec<String>>>,
    schedule: Vec<usize>,
    b: Vec<String>,
    initial0: Vec<String>,
    initial1: Vec<String>,
    terminal: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    statement: Statement,
    #[serde(default)]
    witness: Vec<String>,
}

struct PublicData {
    statement: Statement,
    public_encoding: PublicBytes,
    operators: Vec<Vec<Vec<u64>>>,
    b: Vec<u64>,
    initial0: Vec<u64>,
    initial1: Vec<u64>,
    terminal: Vec<u64>,
    dimension: usize,
    transitions: usize,
    trace_words: usize,
    padded_words: usize,
}

struct Parsed {
    public: PublicData,
    witness: Vec<Field64>,
}

impl std::ops::Deref for Parsed {
    type Target = PublicData;
    fn deref(&self) -> &Self::Target { &self.public }
}

#[derive(Clone)]
struct PublicBytes(Vec<u8>);

impl Encoding for PublicBytes {
    type Encoded = Vec<u8>;

    fn encode(&self) -> Self::Encoded {
        let mut out = b"heckefolds/hf03/public-statement/v1".to_vec();
        out.extend_from_slice(&(self.0.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.0);
        out
    }
}

fn residue(text: &str) -> Result<u64, String> {
    if text.is_empty()
        || text.len() > 20
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(format!("noncanonical field residue: {text}"));
    }
    let value = text.parse::<u64>().map_err(|_| "residue exceeds u64")?;
    if value >= BASE_MODULUS {
        return Err("residue must be smaller than the Goldilocks modulus".into());
    }
    Ok(value)
}

fn parse_vector(vector: &[String], expected: usize, name: &str) -> Result<Vec<u64>, String> {
    if vector.len() != expected {
        return Err(format!("{name} length must be {expected}"));
    }
    vector.iter().map(|entry| residue(entry)).collect()
}

fn parse_public(schema: &str, statement: Statement) -> Result<PublicData, String> {
    if schema != SCHEMA {
        return Err("unsupported request schema".into());
    }
    if statement.label.is_empty() || statement.label.len() > 256 {
        return Err("statement label must contain 1 through 256 bytes".into());
    }
    let d = statement.initial0.len();
    let n = statement.schedule.len();
    if !(1..=64).contains(&d) || !d.is_power_of_two() || !(1..=4096).contains(&n) {
        return Err("dimension must be a power of two in 1..64 and transitions 1..4096".into());
    }
    if statement.operators.is_empty() || statement.operators.len() > 64 {
        return Err("operator count must be 1..64".into());
    }
    let mut operators = Vec::new();
    for operator in &statement.operators {
        if operator.len() != d {
            return Err("operator must be square with the statement dimension".into());
        }
        operators.push(operator.iter().map(|row| parse_vector(row, d, "matrix row"))
            .collect::<Result<Vec<_>, _>>()?);
    }
    if statement.schedule.iter().any(|&i| i >= operators.len()) {
        return Err("schedule references an absent operator".into());
    }
    let b = parse_vector(&statement.b, n, "b")?;
    let initial0 = parse_vector(&statement.initial0, d, "initial0")?;
    let initial1 = parse_vector(&statement.initial1, d, "initial1")?;
    let terminal = parse_vector(&statement.terminal, d, "terminal")?;
    let trace_words = (n + 2).checked_mul(d).ok_or("trace size overflow")?;
    let padded_words = trace_words.checked_next_power_of_two().ok_or("padding overflow")?;
    if padded_words > MAX_PADDED_WORDS {
        return Err("padded witness exceeds the experiment limit".into());
    }
    let public_encoding = PublicBytes(serde_json::to_vec(&statement).map_err(|e| e.to_string())?);
    Ok(PublicData {
        statement, public_encoding, operators, b, initial0, initial1, terminal,
        dimension: d, transitions: n, trace_words, padded_words,
    })
}

fn parse(request: Request) -> Result<Parsed, String> {
    let public = parse_public(&request.schema, request.statement)?;
    let mut witness: Vec<Field64> = parse_vector(&request.witness, public.trace_words, "witness")?
        .into_iter().map(Field64::from).collect();
    witness.resize(public.padded_words, Field64::ZERO);
    Ok(Parsed { public, witness })
}

fn configuration(size: usize) -> Result<Config, String> {
    Config::derive(Params {
        mode: Mode::Standard,
        regime: DecodingRegime::Johnson,
        bits: 128,
        pow: 0,
        hash: hash::BLAKE3,
        size,
        rate: 1,
        folds: [2, 2],
        schedule: RateSchedule::Stepping,
    }).map_err(|e| format!("WHIR parameters: {e}"))
}

struct Produced {
    proof: Proof,
    commit_seconds: f64,
    compile_query_seconds: f64,
    evaluate_claims_seconds: f64,
    query_encoding_seconds: f64,
    prove_seconds: f64,
    total_prover_seconds: f64,
    query_encoding_bytes: usize,
    prover_hash_invocations: usize,
    residual_is_zero: bool,
    boundary_matches: bool,
    form_accounting: Value,
    outer_challenges_sha256: String,
}

/// Always prove the actual evaluations. The verifier independently requires zero
/// residual and the public boundary value, so an invalid trace produces a valid
/// opening of a value which fails the verifier's prescribed claim.
fn produce(config: &Config, parsed: &Parsed, witness: &[Field64], mode: FormMode) -> Produced {
    let total_start = Instant::now();
    let ds = DomainSeparator::protocol(config).session(&SESSION).instance(&parsed.public_encoding);
    let mut ps = ProverState::new_std(&ds);
    HASH_COUNTER.reset();
    let start = Instant::now();
    let committed = config.commit(&mut ps, Buffer::from(witness));
    let commit_seconds = start.elapsed().as_secs_f64();
    let start = Instant::now();
    let query = queries(parsed, &mut ps, mode);
    let compile_query_seconds = start.elapsed().as_secs_f64();
    let refs = query.forms.refs();
    let start = Instant::now();
    let values = query.forms.evaluate(witness);
    let evaluate_claims_seconds = start.elapsed().as_secs_f64();
    let start = Instant::now();
    config.prove(&mut ps, committed, &refs, &values);
    let prove_seconds = start.elapsed().as_secs_f64();
    let proof = ps.proof();
    let total_prover_seconds = total_start.elapsed().as_secs_f64();
    let prover_hash_invocations = HASH_COUNTER.get();
    let start = Instant::now();
    let query_encoding_bytes = refs.iter().map(|f| f.encode().len()).sum();
    let query_encoding_seconds = start.elapsed().as_secs_f64();
    Produced {
        proof, commit_seconds, compile_query_seconds, evaluate_claims_seconds,
        query_encoding_seconds, prove_seconds, total_prover_seconds, query_encoding_bytes,
        prover_hash_invocations,
        residual_is_zero: values[0] == Ext::ZERO,
        boundary_matches: values[1] == query.boundary_value,
        form_accounting: query.forms.accounting(),
        outer_challenges_sha256: query.outer_challenges_sha256,
    }
}

#[derive(Clone, Debug, Serialize)]
struct VerificationMetrics {
    full_seconds: f64,
    initialize_seconds: f64,
    compile_queries_seconds: f64,
    backend_protocol_seconds: f64,
    deferred_mle_seconds: f64,
    eof_seconds: f64,
    standalone_query_encoding_seconds: f64,
    encoded_linear_form_bytes: usize,
    backend_hash_invocations: usize,
    outer_challenges_sha256: String,
}

fn verify_measured(config: &Config, parsed: &PublicData, proof: &Proof, mode: FormMode)
    -> VerificationResult<VerificationMetrics>
{
    HASH_COUNTER.reset();
    let full_start = Instant::now();
    let ds = DomainSeparator::protocol(config).session(&SESSION).instance(&parsed.public_encoding);
    let mut vs = VerifierState::new_std(&ds, proof);
    let commitment = config.receive_commitment(&mut vs)?;
    let initialize_seconds = full_start.elapsed().as_secs_f64();
    let start = Instant::now();
    let query = queries(parsed, &mut vs, mode);
    let compile_queries_seconds = start.elapsed().as_secs_f64();
    let refs = query.forms.refs();
    let expected_values = [Ext::ZERO, query.boundary_value];
    let start = Instant::now();
    let final_claim = config.verify(&mut vs, commitment, &refs, &expected_values)?;
    let backend_protocol_seconds = start.elapsed().as_secs_f64();
    let start = Instant::now();
    final_claim.verify(&refs)?;
    let deferred_mle_seconds = start.elapsed().as_secs_f64();
    let start = Instant::now();
    vs.check_eof()?;
    let eof_seconds = start.elapsed().as_secs_f64();
    let full_seconds = full_start.elapsed().as_secs_f64();
    let backend_hash_invocations = HASH_COUNTER.get();
    // This extra measurement occurs outside the full-verifier clock. The real
    // encoding performed by config.verify is already inside backend_protocol.
    let start = Instant::now();
    let encoded_linear_form_bytes = refs.iter().map(|f| f.encode().len()).sum();
    let standalone_query_encoding_seconds = start.elapsed().as_secs_f64();
    Ok(VerificationMetrics { full_seconds, initialize_seconds, compile_queries_seconds,
        backend_protocol_seconds, deferred_mle_seconds, eof_seconds,
        standalone_query_encoding_seconds, encoded_linear_form_bytes,
        backend_hash_invocations, outer_challenges_sha256: query.outer_challenges_sha256 })
}

fn outcome(config: &Config, parsed: &PublicData, proof: &Proof, mode: FormMode) -> &'static str {
    match catch_unwind(AssertUnwindSafe(|| verify_measured(config, parsed, proof, mode))) {
        Ok(Ok(_)) => "accepted",
        Ok(Err(_)) => "rejected",
        Err(_) => "panic",
    }
}

fn measured_checked(config: &Config, public: &PublicData, proof: &Proof, mode: FormMode)
    -> Result<VerificationMetrics, String>
{
    match catch_unwind(AssertUnwindSafe(|| verify_measured(config, public, proof, mode))) {
        Ok(Ok(metrics)) => Ok(metrics),
        Ok(Err(_)) => Err("stored WHIR proof verification rejected".into()),
        Err(_) => Err("stored WHIR proof verification panic".into()),
    }
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn successor(value: &str) -> String {
    let v = residue(value).expect("already validated");
    if v == BASE_MODULUS - 1 { "0".into() } else { (v + 1).to_string() }
}

fn debug_pattern(proof: &Proof) -> Value {
    #[cfg(debug_assertions)]
    { serde_json::to_value(&proof.pattern).expect("upstream debug pattern is serializable") }
    #[cfg(not(debug_assertions))]
    { let _ = proof; Value::Null }
}

struct GeneratedArm {
    proof: Proof,
    receipt: Value,
}

fn generate_arm(request: &Request, parsed: &Parsed, config: &Config, configuration_seconds: f64,
    mode: FormMode, output: &Path) -> Result<GeneratedArm, String>
{
    let produced = produce(config, parsed, &parsed.witness, mode);
    let honest_metrics = measured_checked(config, parsed, &produced.proof, mode)?;
    let verify_seconds = honest_metrics.full_seconds;
    let verifier_hash_invocations = honest_metrics.backend_hash_invocations;
    let honest = "accepted";

    let mut wrong_terminal_request = (*request).clone();
    wrong_terminal_request.statement.terminal[0] = successor(&request.statement.terminal[0]);
    let wrong_terminal = parse(wrong_terminal_request)?;
    let mut wrong_operator_request = (*request).clone();
    let first_operator = request.statement.schedule[0];
    wrong_operator_request.statement.operators[first_operator][0][0] =
        successor(&request.statement.operators[first_operator][0][0]);
    let wrong_operator = parse(wrong_operator_request)?;

    let mut corrupted = produced.proof.clone();
    if corrupted.narg_string.is_empty() {
        return Err("unexpected empty proof transcript".into());
    }
    corrupted.narg_string[0] ^= 1;
    let mut trailing_narg = produced.proof.clone();
    trailing_narg.narg_string.push(0);
    let mut trailing_hint = produced.proof.clone();
    trailing_hint.hints.push(0);

    let mut invalid_witness = parsed.witness.clone();
    invalid_witness[2 * parsed.dimension] += Field64::ONE;
    let invalid_produced = produce(config, parsed, &invalid_witness, mode);
    let negatives = json!({
        "cross_representation": outcome(config, parsed, &produced.proof, mode.other()),
        "changed_public_terminal": outcome(config, &wrong_terminal, &produced.proof, mode),
        "changed_public_operator": outcome(config, &wrong_operator, &produced.proof, mode),
        "modified_commitment_byte": outcome(config, &parsed, &corrupted, mode),
        "trailing_transcript_byte": outcome(config, &parsed, &trailing_narg, mode),
        "trailing_hint_byte": outcome(config, &parsed, &trailing_hint, mode),
        "invalid_trace_actual_opening_verified_against_zero": outcome(config, &parsed, &invalid_produced.proof, mode),
    });
    let all_negatives_rejected = negatives.as_object().unwrap().values().all(|v| v == "rejected");

    let narg_path = output.with_extension("narg.bin");
    let hints_path = output.with_extension("hints.bin");
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&narg_path, &produced.proof.narg_string).map_err(|e| e.to_string())?;
    fs::write(&hints_path, &produced.proof.hints).map_err(|e| e.to_string())?;

    let receipt = json!({
        "schema": "heckefolds.hf03.whir-receipt.v1",
        "form_mode": mode,
        "label": parsed.statement.label,
        "backend": {"repository": "https://github.com/worldfnd/whir", "commit": UPSTREAM,
                    "mode": "Standard", "base_field_modulus": BASE_MODULUS.to_string(),
                    "challenge_extension_degree": 3, "requested_bits_per_checked_step": 128,
                    "challenge_sampling": "40 transcript bytes reduced modulo p per base-field limb",
                    "pow_bits": 0, "decoding_regime": "Johnson", "hash": "BLAKE3",
                    "folds": [2,2], "log_inverse_rate": 1, "rounds": config.num_rounds(),
                    "derived_configuration_display": config.to_string()},
        "statement": {"dimension": parsed.dimension, "transitions": parsed.transitions,
                      "operator_count": parsed.operators.len(), "trace_field_words": parsed.trace_words,
                      "padded_field_words": parsed.padded_words,
                      "padding_claim": "unused coordinates; application covectors assign zero weight",
                      "public_encoding_bytes": parsed.public_encoding.encode().len(),
                      "public_encoding_sha256": digest(&parsed.public_encoding.encode())},
        "queries": {"linear_claim_count": 2, "residual_claim_count": 1, "boundary_claim_count": 1,
                    "adjoint_matrix_vector_products": parsed.statement.schedule.iter()
                        .copied().collect::<std::collections::BTreeSet<_>>().len(),
                    "post_commitment_extension_challenges": 1 + 4 * parsed.dimension,
                    "dense_equivalent_covector_entries": 2 * parsed.padded_words,
                    "form_accounting": produced.form_accounting,
                    "prover_combined_dense_covector_elements": parsed.padded_words,
                    "outer_challenges_sha256": produced.outer_challenges_sha256,
                    "encoded_linear_form_bytes": produced.query_encoding_bytes,
                    "verifier_form_processing": "mode-specific descriptors, actual upstream encoding, deferred MLE and EOF included"},
        "honest": {"verifier_outcome": honest, "residual_is_zero": produced.residual_is_zero,
                   "boundary_matches": produced.boundary_matches},
        "negative_tests": negatives,
        "all_negative_tests_rejected": all_negatives_rejected,
        "invalid_trace_residual_is_zero": invalid_produced.residual_is_zero,
        "proof": {"narg_bytes": produced.proof.narg_string.len(), "hint_bytes": produced.proof.hints.len(),
                  "total_bytes": produced.proof.narg_string.len() + produced.proof.hints.len(),
                  "narg_sha256": digest(&produced.proof.narg_string),
                  "hints_sha256": digest(&produced.proof.hints),
                  "narg_file": narg_path.file_name().unwrap().to_string_lossy(),
                  "hints_file": hints_path.file_name().unwrap().to_string_lossy(),
                  "debug_interaction_pattern": debug_pattern(&produced.proof)},
        "timings_seconds": {"configuration": configuration_seconds,
                            "commit": produced.commit_seconds, "compile_queries": produced.compile_query_seconds,
                            "evaluate_claims": produced.evaluate_claims_seconds,
                            "query_encoding_size_measurement": produced.query_encoding_seconds,
                            "total_prover_including_form_processing": produced.total_prover_seconds,
                            "prove": produced.prove_seconds, "verify_including_forms_and_eof": verify_seconds},
        "initial_verifier_metrics": honest_metrics,
        "timing_scope": "full prover and full verifier exclude the separate diagnostic encoding pass; compile includes outer challenge fingerprint",
        "backend_hash_invocations": {"prover": produced.prover_hash_invocations, "verifier": verifier_hash_invocations,
                                     "scope": "upstream HASH_COUNTER; excludes transcript sponge and statement SHA256"},
        "scope": {"authenticated_linear_claims": true, "zero_knowledge": false, "recursive_accumulator": false,
                  "quantum_security_proved": false, "backend_target_is_per_checked_step": true},
    });
    Ok(GeneratedArm { proof: produced.proof, receipt })
}

fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(path, serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}

fn check_arm(receipt: &Value) -> Result<(), String> {
    if receipt["honest"]["verifier_outcome"] != "accepted"
        || receipt["all_negative_tests_rejected"] != true
        || receipt["honest"]["residual_is_zero"] != true
        || receipt["honest"]["boundary_matches"] != true
        || receipt["invalid_trace_residual_is_zero"] != false
    {
        return Err("WHIR arm failed acceptance/rejection checks; receipt preserved".into());
    }
    Ok(())
}

fn run(request: Request, mode: FormMode, output: &Path) -> Result<Value, String> {
    let parsed = parse(request.clone())?;
    let start = Instant::now();
    let config = configuration(parsed.padded_words)?;
    let elapsed = start.elapsed().as_secs_f64();
    let arm = generate_arm(&request, &parsed, &config, elapsed, mode, output)?;
    write_json(output, &arm.receipt)?;
    check_arm(&arm.receipt)?;
    Ok(arm.receipt)
}

fn distribution(mut values: Vec<f64>) -> Value {
    values.sort_by(f64::total_cmp);
    let n = values.len();
    json!({"samples": n, "min": values[0], "max": values[n - 1],
        "median": values[n / 2], "mean": values.iter().sum::<f64>() / n as f64,
        "p10": values[(n - 1) / 10], "p90": values[9 * (n - 1) / 10]})
}

fn summarize(samples: &[VerificationMetrics]) -> Value {
    json!({
        "full_seconds": distribution(samples.iter().map(|s| s.full_seconds).collect()),
        "initialize_seconds": distribution(samples.iter().map(|s| s.initialize_seconds).collect()),
        "compile_queries_seconds": distribution(samples.iter().map(|s| s.compile_queries_seconds).collect()),
        "backend_protocol_seconds": distribution(samples.iter().map(|s| s.backend_protocol_seconds).collect()),
        "deferred_mle_seconds": distribution(samples.iter().map(|s| s.deferred_mle_seconds).collect()),
        "eof_seconds": distribution(samples.iter().map(|s| s.eof_seconds).collect()),
        "standalone_query_encoding_seconds": distribution(samples.iter().map(|s| s.standalone_query_encoding_seconds).collect()),
    })
}

fn compare(request: Request, output: &Path) -> Result<Value, String> {
    const WARMUPS: usize = 2;
    const SAMPLES: usize = 31;
    let parsed = parse(request.clone())?;
    let start = Instant::now();
    let config = configuration(parsed.padded_words)?;
    let configuration_seconds = start.elapsed().as_secs_f64();
    let dense_path = output.with_extension("dense.json");
    let structured_path = output.with_extension("structured.json");
    let mut dense = generate_arm(&request, &parsed, &config, configuration_seconds,
        FormMode::Dense, &dense_path)?;
    let mut structured = generate_arm(&request, &parsed, &config, configuration_seconds,
        FormMode::Structured, &structured_path)?;
    write_json(&dense_path, &dense.receipt)?;
    write_json(&structured_path, &structured.receipt)?;
    check_arm(&dense.receipt)?;
    check_arm(&structured.receipt)?;
    if dense.receipt["queries"]["outer_challenges_sha256"]
        != structured.receipt["queries"]["outer_challenges_sha256"]
    {
        return Err("paired arms sampled different outer challenges".into());
    }
    let mut dense_samples = Vec::with_capacity(SAMPLES);
    let mut structured_samples = Vec::with_capacity(SAMPLES);
    let mut paired_samples = Vec::with_capacity(SAMPLES);
    for iteration in 0..WARMUPS + SAMPLES {
        let order = if iteration % 2 == 0 {
            [FormMode::Dense, FormMode::Structured]
        } else { [FormMode::Structured, FormMode::Dense] };
        let mut dense_metric = None;
        let mut structured_metric = None;
        for mode in order {
            let proof = match mode { FormMode::Dense => &dense.proof, FormMode::Structured => &structured.proof };
            let metric = measured_checked(&config, &parsed, proof, mode)?;
            match mode { FormMode::Dense => dense_metric = Some(metric), FormMode::Structured => structured_metric = Some(metric) }
        }
        if iteration >= WARMUPS {
            let d = dense_metric.unwrap();
            let s = structured_metric.unwrap();
            if d.outer_challenges_sha256 != s.outer_challenges_sha256 {
                return Err("paired verifier challenges differed".into());
            }
            paired_samples.push(json!({"iteration": iteration - WARMUPS, "order": order,
                "dense": d, "structured": s}));
            dense_samples.push(d);
            structured_samples.push(s);
        }
    }
    let dense_summary = summarize(&dense_samples);
    let structured_summary = summarize(&structured_samples);
    dense.receipt["verifier_benchmark_summary"] = dense_summary.clone();
    structured.receipt["verifier_benchmark_summary"] = structured_summary.clone();
    write_json(&dense_path, &dense.receipt)?;
    write_json(&structured_path, &structured.receipt)?;
    let result = json!({
        "schema": "heckefolds.hf03.whir-comparison.v1", "label": parsed.statement.label,
        "public_encoding_sha256": digest(&parsed.public_encoding.encode()),
        "matched_outer_challenges": true,
        "arm_receipt_files": {
            "dense": dense_path.file_name().unwrap().to_string_lossy(),
            "structured": structured_path.file_name().unwrap().to_string_lossy()},
        "arms": {"dense": dense.receipt, "structured": structured.receipt},
        "verifier_benchmark": {
            "warmups_per_arm": WARMUPS, "measured_samples_per_arm": SAMPLES,
            "order": "interleaved; alternating first arm; first measured pair starts dense",
            "dense": dense_summary, "structured": structured_summary, "paired_samples": paired_samples,
            "scope": "same process, request, config, commitment and outer challenges; representation encodings change internal WHIR challenges; standalone encoding excluded from full timings",
        },
        "interpretation": "compare verifier form processing; proof-byte differences can follow representation-dependent Fiat-Shamir query overlap",
    });
    write_json(output, &result)?;
    Ok(result)
}

fn bounded_file(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    if fs::metadata(path).map_err(|e| e.to_string())?.len() > limit {
        return Err(format!("file exceeds {limit} byte limit: {}", path.display()));
    }
    let mut bytes = Vec::new();
    fs::File::open(path).map_err(|e| e.to_string())?
        .take(limit + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err(format!("file exceeds {limit} byte limit: {}", path.display()));
    }
    Ok(bytes)
}

/// Replay stored proof bytes using public data. The request may omit its witness.
fn replay(request: Request, receipt_path: &Path) -> Result<Value, String> {
    let public = parse_public(&request.schema, request.statement)?;
    let receipt: Value = serde_json::from_slice(&bounded_file(receipt_path, MAX_REQUEST_BYTES)?)
        .map_err(|e| e.to_string())?;
    let mode: FormMode = serde_json::from_value(receipt["form_mode"].clone())
        .map_err(|_| "receipt must select dense or structured form_mode")?;
    let statement_hash = digest(&public.public_encoding.encode());
    if receipt["schema"] != "heckefolds.hf03.whir-receipt.v1"
        || receipt["backend"]["commit"] != UPSTREAM
        || receipt["backend"]["mode"] != "Standard"
        || receipt["backend"]["base_field_modulus"] != BASE_MODULUS.to_string()
        || receipt["backend"]["challenge_extension_degree"] != 3
        || receipt["backend"]["requested_bits_per_checked_step"] != 128
        || receipt["backend"]["pow_bits"] != 0
        || receipt["backend"]["decoding_regime"] != "Johnson"
        || receipt["backend"]["hash"] != "BLAKE3"
        || receipt["backend"]["folds"] != json!([2, 2])
        || receipt["backend"]["log_inverse_rate"] != 1
    {
        return Err("receipt backend parameters do not match this adapter".into());
    }
    if receipt["statement"]["public_encoding_sha256"] != statement_hash
        || receipt["statement"]["dimension"] != public.dimension
        || receipt["statement"]["transitions"] != public.transitions
        || receipt["statement"]["padded_field_words"] != public.padded_words
    {
        return Err("receipt public statement does not match the request".into());
    }
    let narg_path = receipt_path.with_extension("narg.bin");
    let hints_path = receipt_path.with_extension("hints.bin");
    if receipt["proof"]["narg_file"] != narg_path.file_name().unwrap().to_string_lossy().as_ref()
        || receipt["proof"]["hints_file"] != hints_path.file_name().unwrap().to_string_lossy().as_ref()
    {
        return Err("receipt proof file names must match its adjacent payload files".into());
    }
    let narg_string = bounded_file(&narg_path, MAX_PROOF_PART_BYTES)?;
    let hints = bounded_file(&hints_path, MAX_PROOF_PART_BYTES)?;
    if receipt["proof"]["narg_bytes"] != narg_string.len()
        || receipt["proof"]["hint_bytes"] != hints.len()
        || receipt["proof"]["total_bytes"] != narg_string.len() + hints.len()
        || receipt["proof"]["narg_sha256"] != digest(&narg_string)
        || receipt["proof"]["hints_sha256"] != digest(&hints)
    {
        return Err("stored proof payload length or SHA-256 mismatch".into());
    }
    let proof = Proof {
        narg_string, hints,
        #[cfg(debug_assertions)]
        pattern: serde_json::from_value(receipt["proof"]["debug_interaction_pattern"].clone())
            .map_err(|_| "release proof replay requires a --release adapter build")?,
    };
    let config = configuration(public.padded_words)?;
    let metrics = measured_checked(&config, &public, &proof, mode)?;
    Ok(json!({"schema": "heckefolds.hf03.whir-replay.v1", "verifier_outcome": "accepted",
        "form_mode": mode,
        "public_encoding_sha256": statement_hash, "backend_commit": UPSTREAM,
        "proof_total_bytes": proof.narg_string.len() + proof.hints.len(),
        "verify_including_forms_and_eof_seconds": metrics.full_seconds,
        "backend_hash_invocations": metrics.backend_hash_invocations, "metrics": metrics}))
}

fn main() -> Result<(), String> {
    let args: Vec<_> = env::args_os().collect();
    let mut verify_only = false;
    let mut compare_arms = false;
    let mut mode = None;
    let mut paths = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].to_str() {
            Some("--verify") => verify_only = true,
            Some("--compare") => compare_arms = true,
            Some("--form-mode") => {
                i += 1;
                let value = args.get(i).and_then(|a| a.to_str()).ok_or("--form-mode requires a value")?;
                mode = Some(FormMode::parse(value)?);
            }
            Some(value) if value.starts_with("--") => return Err(format!("unknown option {value}")),
            _ => paths.push(PathBuf::from(&args[i])),
        }
        i += 1;
    }
    if paths.len() != 2 || (verify_only && compare_arms) || (mode.is_some() && (verify_only || compare_arms)) {
        return Err("usage: heckefolds-whir-hf03 [--form-mode dense|structured | --compare | --verify] REQUEST.json OUTPUT.json".into());
    }
    let input = &paths[0];
    let output = &paths[1];
    let request: Request = serde_json::from_slice(&bounded_file(&input, MAX_REQUEST_BYTES)?)
        .map_err(|e| e.to_string())?;
    if verify_only {
        let result = replay(request, &output)?;
        println!("{}", serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?);
        return Ok(());
    }
    if compare_arms {
        compare(request, output)?;
        println!("HF-03 paired WHIR comparison: {}", output.display());
    } else {
        run(request, mode.unwrap_or(FormMode::Dense), output)?;
        println!("HF-03 WHIR receipt: {}", output.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    static BACKEND_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn valid_request_json() -> Value {
        json!({"schema": SCHEMA, "statement": {
            "label": "replay-test", "operators": [[["1"]]], "schedule": [0],
            "b": ["0"], "initial0": ["0"], "initial1": ["1"], "terminal": ["1"]
        }, "witness": ["0", "1", "1"]})
    }

    #[test]
    fn residues_are_canonical_and_bounded() {
        assert_eq!(residue("0").unwrap(), 0);
        assert_eq!(residue(&(BASE_MODULUS - 1).to_string()).unwrap(), BASE_MODULUS - 1);
        for bad in ["", "01", "+1", "-1", "1.0", "18446744069414584321"] {
            assert!(residue(bad).is_err());
        }
    }

    #[test]
    fn strict_request_rejects_unknown_fields() {
        let valid = valid_request_json();
        let request: Request = serde_json::from_value(valid.clone()).unwrap();
        assert!(parse(request).is_ok());
        let mut extra_top = valid.clone();
        extra_top.as_object_mut().unwrap().insert("extra".into(), json!(1));
        assert!(serde_json::from_value::<Request>(extra_top).unwrap_err()
            .to_string().contains("unknown field"));
        let mut extra_statement = valid;
        extra_statement["statement"].as_object_mut().unwrap().insert("extra".into(), json!(1));
        assert!(serde_json::from_value::<Request>(extra_statement).unwrap_err()
            .to_string().contains("unknown field"));
    }

    #[test]
    fn stored_proof_replay_uses_public_data_and_checks_proof_bytes() {
        let _guard = BACKEND_TEST_LOCK.lock().unwrap();
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos();
        let dir = env::temp_dir().join(format!("hf03-replay-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("receipt.json");
        let request: Request = serde_json::from_value(valid_request_json()).unwrap();
        let mut receipt = run(request, FormMode::Structured, &path).unwrap();
        assert_eq!(receipt["honest"]["verifier_outcome"], "accepted");
        assert_eq!(receipt["all_negative_tests_rejected"], true);
        fs::write(&path, serde_json::to_vec(&receipt).unwrap()).unwrap();
        let mut public_json = valid_request_json();
        public_json.as_object_mut().unwrap().remove("witness");
        let public_request: Request = serde_json::from_value(public_json).unwrap();
        assert_eq!(replay(public_request.clone(), &path).unwrap()["verifier_outcome"], "accepted");

        let narg_path = path.with_extension("narg.bin");
        let mut corrupt = fs::read(&narg_path).unwrap();
        corrupt[0] ^= 1;
        fs::write(&narg_path, &corrupt).unwrap();
        assert!(replay(public_request.clone(), &path).unwrap_err().contains("SHA-256 mismatch"));

        // Updating metadata cannot make the modified commitment authenticate.
        receipt["proof"]["narg_sha256"] = json!(digest(&corrupt));
        fs::write(&path, serde_json::to_vec(&receipt).unwrap()).unwrap();
        assert!(replay(public_request, &path).unwrap_err()
            .contains("stored WHIR proof verification rejected"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn paired_modes_share_outer_challenges_and_replay_from_public_data() {
        let _guard = BACKEND_TEST_LOCK.lock().unwrap();
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos();
        let dir = env::temp_dir().join(format!("hf03-pair-{}-{nonce}", std::process::id()));
        let path = dir.join("paired.comparison.json");
        let request: Request = serde_json::from_value(valid_request_json()).unwrap();
        let result = compare(request, &path).unwrap();
        assert_eq!(result["matched_outer_challenges"], true);
        assert_eq!(result["verifier_benchmark"]["paired_samples"].as_array().unwrap().len(), 31);
        let mut public_json = valid_request_json();
        public_json.as_object_mut().unwrap().remove("witness");
        let public_request: Request = serde_json::from_value(public_json).unwrap();
        for mode in ["dense", "structured"] {
            let receipt = dir.join(result["arm_receipt_files"][mode].as_str().unwrap());
            assert_eq!(replay(public_request.clone(), &receipt).unwrap()["verifier_outcome"], "accepted");
            assert_eq!(result["arms"][mode]["negative_tests"]["cross_representation"], "rejected");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
