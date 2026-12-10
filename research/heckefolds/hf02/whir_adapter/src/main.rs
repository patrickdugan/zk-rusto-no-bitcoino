//! HF-02: two authenticated linear claims over a committed recurrence trace.
//!
//! This adapter uses upstream WHIR in Standard mode. It supplies no hiding
//! claim, recursive accumulator, or quantum-security reduction.

use std::{
    env, fs,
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
        linear_form::{Covector, Evaluate, LinearForm},
    },
    buffer::Buffer,
    hash::{self, HASH_COUNTER},
    transcript::{
        DomainSeparator, Encoding, Proof, ProverState, VerificationResult, VerifierMessage,
        VerifierState,
    },
    DecodingRegime, Mode, Params, ProtocolConfig, RateSchedule,
};

const BASE_MODULUS: u64 = 18_446_744_069_414_584_321;
const UPSTREAM: &str = "6f8c499e64d004a9cff98f25e904939f96842780";
const SCHEMA: &str = "heckefolds.hf02.whir-request.v1";
const SESSION: &str = "heckefolds/hf02/adjoint-and-boundary/v1";
const MAX_REQUEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PADDED_WORDS: usize = 1 << 18;

type Ext = Field64_3;
type Embed = Basefield<Ext>;
type Config = ProtocolConfig<Embed>;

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
        let mut out = b"heckefolds/hf02/public-statement/v1".to_vec();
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

fn parse(request: Request) -> Result<Parsed, String> {
    if request.schema != SCHEMA {
        return Err("unsupported request schema".into());
    }
    let statement = request.statement;
    if statement.label.is_empty() || statement.label.len() > 256 {
        return Err("statement label must contain 1 through 256 bytes".into());
    }
    let d = statement.initial0.len();
    let n = statement.schedule.len();
    if !(1..=64).contains(&d) || !(1..=4096).contains(&n) {
        return Err("dimension must be 1..64 and transitions 1..4096".into());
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
    let mut witness: Vec<Field64> = parse_vector(&request.witness, trace_words, "witness")?
        .into_iter().map(Field64::from).collect();
    witness.resize(padded_words, Field64::ZERO);
    let public_encoding = PublicBytes(serde_json::to_vec(&statement).map_err(|e| e.to_string())?);
    Ok(Parsed { public: PublicData {
        statement, public_encoding, operators, b, initial0, initial1, terminal,
        dimension: d, transitions: n, trace_words, padded_words,
    }, witness })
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

struct Queries {
    forms: [Covector<Ext>; 2],
    boundary_value: Ext,
}

/// Form construction uses only the public statement and fresh transcript draws.
fn queries<T: VerifierMessage>(parsed: &PublicData, transcript: &mut T) -> Queries {
    let d = parsed.dimension;
    let n = parsed.transitions;
    let rho: Ext = transcript.verifier_message();
    let projection: Vec<Ext> = transcript.verifier_message_vec(d);
    let boundary_randomness: Vec<Ext> = transcript.verifier_message_vec(3 * d);
    let mut operator_adjoints: Vec<Option<Vec<Ext>>> = vec![None; parsed.operators.len()];
    for &index in &parsed.statement.schedule {
        if operator_adjoints[index].is_none() {
            let matrix = &parsed.operators[index];
            operator_adjoints[index] = Some((0..d).map(|i|
                (0..d).map(|j| projection[j] * Ext::from(matrix[j][i])).sum::<Ext>()
            ).collect());
        }
    }
    let mut residual_weights = vec![Ext::ZERO; parsed.padded_words];
    let mut power = Ext::ONE;
    for r in 1..=n {
        let adjoints = operator_adjoints[parsed.statement.schedule[r - 1]].as_ref()
            .expect("scheduled adjoint was cached");
        let b = Ext::from(parsed.b[r - 1]);
        for j in 0..d {
            residual_weights[(r + 1) * d + j] += power * projection[j];
            residual_weights[(r - 1) * d + j] += power * b * projection[j];
        }
        for i in 0..d {
            residual_weights[r * d + i] -= power * adjoints[i];
        }
        power *= rho;
    }
    let mut boundary_weights = vec![Ext::ZERO; parsed.padded_words];
    let mut expected = Ext::ZERO;
    for j in 0..d {
        boundary_weights[j] += boundary_randomness[j];
        boundary_weights[d + j] += boundary_randomness[d + j];
        boundary_weights[(n + 1) * d + j] += boundary_randomness[2 * d + j];
        expected += boundary_randomness[j] * Ext::from(parsed.initial0[j]);
        expected += boundary_randomness[d + j] * Ext::from(parsed.initial1[j]);
        expected += boundary_randomness[2 * d + j] * Ext::from(parsed.terminal[j]);
    }
    Queries {
        forms: [Covector::new(residual_weights), Covector::new(boundary_weights)],
        boundary_value: expected,
    }
}

fn form_refs(forms: &[Covector<Ext>; 2]) -> [&dyn LinearForm<Ext>; 2] {
    [&forms[0], &forms[1]]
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
}

/// Always prove the actual evaluations. The verifier independently requires zero
/// residual and the public boundary value, so an invalid trace produces a valid
/// opening of a value which fails the verifier's prescribed claim.
fn produce(config: &Config, parsed: &Parsed, witness: &[Field64]) -> Produced {
    let total_start = Instant::now();
    let ds = DomainSeparator::protocol(config).session(&SESSION).instance(&parsed.public_encoding);
    let mut ps = ProverState::new_std(&ds);
    HASH_COUNTER.reset();
    let start = Instant::now();
    let committed = config.commit(&mut ps, Buffer::from(witness));
    let commit_seconds = start.elapsed().as_secs_f64();
    let start = Instant::now();
    let query = queries(parsed, &mut ps);
    let compile_query_seconds = start.elapsed().as_secs_f64();
    let refs = form_refs(&query.forms);
    let start = Instant::now();
    let values = [
        query.forms[0].evaluate(&Embed::default(), witness),
        query.forms[1].evaluate(&Embed::default(), witness),
    ];
    let evaluate_claims_seconds = start.elapsed().as_secs_f64();
    let start = Instant::now();
    let query_encoding_bytes = query.forms.iter().map(|f| f.encode().len()).sum();
    let query_encoding_seconds = start.elapsed().as_secs_f64();
    let start = Instant::now();
    config.prove(&mut ps, committed, &refs, &values);
    let prove_seconds = start.elapsed().as_secs_f64();
    let proof = ps.proof();
    let total_prover_seconds = total_start.elapsed().as_secs_f64();
    Produced {
        proof, commit_seconds, compile_query_seconds, evaluate_claims_seconds,
        query_encoding_seconds, prove_seconds, total_prover_seconds, query_encoding_bytes,
        prover_hash_invocations: HASH_COUNTER.get(),
        residual_is_zero: values[0] == Ext::ZERO,
        boundary_matches: values[1] == query.boundary_value,
    }
}

fn verify(config: &Config, parsed: &PublicData, proof: &Proof) -> VerificationResult<()> {
    let ds = DomainSeparator::protocol(config).session(&SESSION).instance(&parsed.public_encoding);
    let mut vs = VerifierState::new_std(&ds, proof);
    let commitment = config.receive_commitment(&mut vs)?;
    let query = queries(parsed, &mut vs);
    let refs = form_refs(&query.forms);
    let expected_values = [Ext::ZERO, query.boundary_value];
    let final_claim = config.verify(&mut vs, commitment, &refs, &expected_values)?;
    final_claim.verify(&refs)?;
    vs.check_eof()
}

fn outcome(config: &Config, parsed: &PublicData, proof: &Proof) -> &'static str {
    match catch_unwind(AssertUnwindSafe(|| verify(config, parsed, proof))) {
        Ok(Ok(())) => "accepted",
        Ok(Err(_)) => "rejected",
        Err(_) => "panic",
    }
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn successor(value: &str) -> String {
    let v = residue(value).expect("already validated");
    if v == BASE_MODULUS - 1 { "0".into() } else { (v + 1).to_string() }
}

fn run(request: Request, output: &Path) -> Result<Value, String> {
    let parsed = parse(request.clone())?;
    let start = Instant::now();
    let config = configuration(parsed.padded_words)?;
    let configuration_seconds = start.elapsed().as_secs_f64();
    let produced = produce(&config, &parsed, &parsed.witness);
    HASH_COUNTER.reset();
    let start = Instant::now();
    let honest = outcome(&config, &parsed, &produced.proof);
    let verify_seconds = start.elapsed().as_secs_f64();
    let verifier_hash_invocations = HASH_COUNTER.get();

    let mut wrong_terminal_request = request.clone();
    wrong_terminal_request.statement.terminal[0] = successor(&request.statement.terminal[0]);
    let wrong_terminal = parse(wrong_terminal_request)?;
    let mut wrong_operator_request = request.clone();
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
    let invalid_produced = produce(&config, &parsed, &invalid_witness);
    let negatives = json!({
        "changed_public_terminal": outcome(&config, &wrong_terminal, &produced.proof),
        "changed_public_operator": outcome(&config, &wrong_operator, &produced.proof),
        "modified_commitment_byte": outcome(&config, &parsed, &corrupted),
        "trailing_transcript_byte": outcome(&config, &parsed, &trailing_narg),
        "trailing_hint_byte": outcome(&config, &parsed, &trailing_hint),
        "invalid_trace_actual_opening_verified_against_zero": outcome(&config, &parsed, &invalid_produced.proof),
    });
    let all_negatives_rejected = negatives.as_object().unwrap().values().all(|v| v == "rejected");

    let narg_path = output.with_extension("narg.bin");
    let hints_path = output.with_extension("hints.bin");
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&narg_path, &produced.proof.narg_string).map_err(|e| e.to_string())?;
    fs::write(&hints_path, &produced.proof.hints).map_err(|e| e.to_string())?;

    Ok(json!({
        "schema": "heckefolds.hf02.whir-receipt.v1",
        "label": parsed.statement.label,
        "backend": {"repository": "https://github.com/worldfnd/whir", "commit": UPSTREAM,
                    "mode": "Standard", "base_field_modulus": BASE_MODULUS.to_string(),
                    "challenge_extension_degree": 3, "requested_bits_per_checked_step": 128,
                    "pow_bits": 0, "decoding_regime": "Johnson", "hash": "BLAKE3",
                    "folds": [2,2], "log_inverse_rate": 1, "rounds": config.num_rounds()},
        "statement": {"dimension": parsed.dimension, "transitions": parsed.transitions,
                      "operator_count": parsed.operators.len(), "trace_field_words": parsed.trace_words,
                      "padded_field_words": parsed.padded_words,
                      "public_encoding_bytes": parsed.public_encoding.encode().len(),
                      "public_encoding_sha256": digest(&parsed.public_encoding.encode())},
        "queries": {"linear_claim_count": 2, "residual_claim_count": 1, "boundary_claim_count": 1,
                    "adjoint_matrix_vector_products": parsed.statement.schedule.iter()
                        .copied().collect::<std::collections::BTreeSet<_>>().len(),
                    "post_commitment_extension_challenges": 1 + 4 * parsed.dimension,
                    "dense_covector_entries": 2 * parsed.padded_words,
                    "encoded_linear_form_bytes": produced.query_encoding_bytes,
                    "verifier_form_processing": "dense O(N); final MLE and transcript form hashing included"},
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
                  "hints_file": hints_path.file_name().unwrap().to_string_lossy()},
        "timings_seconds": {"configuration": configuration_seconds,
                            "commit": produced.commit_seconds, "compile_queries": produced.compile_query_seconds,
                            "evaluate_claims": produced.evaluate_claims_seconds,
                            "query_encoding_size_measurement": produced.query_encoding_seconds,
                            "total_prover_including_form_processing": produced.total_prover_seconds,
                            "prove": produced.prove_seconds, "verify_including_forms_and_eof": verify_seconds},
        "backend_hash_invocations": {"prover": produced.prover_hash_invocations, "verifier": verifier_hash_invocations,
                                     "scope": "upstream HASH_COUNTER; excludes transcript sponge and statement SHA256"},
        "scope": {"authenticated_linear_claims": true, "zero_knowledge": false, "recursive_accumulator": false,
                  "quantum_security_proved": false, "backend_target_is_per_checked_step": true},
    }))
}

fn main() -> Result<(), String> {
    let args: Vec<_> = env::args_os().collect();
    if args.len() != 3 {
        return Err("usage: heckefolds-whir-hf02 REQUEST.json RECEIPT.json".into());
    }
    let input = PathBuf::from(&args[1]);
    let output = PathBuf::from(&args[2]);
    if fs::metadata(&input).map_err(|e| e.to_string())?.len() > MAX_REQUEST_BYTES {
        return Err("request exceeds 16 MiB limit".into());
    }
    let bytes = fs::read(&input).map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err("request exceeds 16 MiB limit".into());
    }
    let request: Request = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let receipt = run(request, &output)?;
    fs::write(&output, serde_json::to_vec_pretty(&receipt).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    println!("HF-02 WHIR receipt: {}", output.display());
    if receipt["honest"]["verifier_outcome"] != "accepted"
        || receipt["all_negative_tests_rejected"] != true
    {
        return Err("WHIR experiment did not meet acceptance/rejection checks; receipt preserved".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(serde_json::from_str::<Request>(r#"{"schema":"x","statement":{},"witness":[],"extra":1}"#).is_err());
    }
}
