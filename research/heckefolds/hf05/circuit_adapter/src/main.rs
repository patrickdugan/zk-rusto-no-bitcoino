//! HF05 public scheduling over four arithmetic circuits with the frozen HF03
//! structured Claims encoding. Full WHIR proof authentication lies outside this
//! component boundary.

#[path = "../../../hf04/circuit_adapter/src/field.rs"]
mod field;
#[path = "../../../hf04/circuit_adapter/src/gates.rs"]
mod gates;
#[path = "../../../hf04/circuit_adapter/src/harness.rs"]
mod harness;
#[path = "../../../hf04/circuit_adapter/src/query.rs"]
mod baseline_query;
#[path = "../../../hf04/circuit_adapter/src/transcript.rs"]
mod transcript;
mod model;
mod query;

use std::{collections::BTreeMap, env, fs, io::Read, path::Path, time::Instant};
use serde::Serialize;
use serde_json::{json, Value};
use harness::{Counter, GateCounts, Profiled};
use model::{Prepared, PublicPlanRequest, Request};
use query::{Boundary, Residual, Schedule, COMPACT_SCHEDULES};

const MAX_REQUEST_BYTES: u64 = 16 * 1024 * 1024;
const COMPILER_PIN: &str = "af374b4a5bb5a805ecaea749c61ff446986e8f10";
const WHIR_PIN: &str = "6f8c499e64d004a9cff98f25e904939f96842780";
const SELECTOR_VERSION: &str = "component-emitted-nonfree-free-stable-v1";
const PUBLIC_KEY_SCHEMA: &str = "heckefolds.hf05.selection-public-key.v1";
const CANDIDATE_ORDER: [&str; 4] = [
    "compact_dense_sparse",
    "compact_dense_tensor",
    "compact_tensor_sparse",
    "compact_tensor_tensor",
];
const STAGE_ORDER: [&str; 8] = [
    "input_canonicality", "adjoints", "boundary_claim", "form_construction",
    "residual_mle", "boundary_mle", "claims_absorption", "fixture_output_checks",
];

#[derive(Clone, Copy, Debug)]
enum Arm { BaselineDense, BaselineStructured, Compact(Schedule) }

impl Arm {
    fn name(self) -> &'static str {
        match self {
            Self::BaselineDense => "baseline_dense",
            Self::BaselineStructured => "baseline_structured",
            Self::Compact(schedule) => schedule.name(),
        }
    }
    fn encoding_index(self) -> usize {
        match self { Self::BaselineDense => 0, _ => 1 }
    }
    fn encoding(self) -> &'static str {
        match self { Self::BaselineDense => "hf03_dense", _ => "hf03_structured" }
    }
    fn schedule(self) -> Schedule {
        match self {
            Self::BaselineDense => Schedule { residual: Residual::Dense, boundary: Boundary::Sparse },
            Self::BaselineStructured => Schedule { residual: Residual::Tensor, boundary: Boundary::Tensor },
            Self::Compact(schedule) => schedule,
        }
    }
}

fn build_arm<C: Profiled>(c: &mut C, prepared: &Prepared, arm: Arm, input: &[gates::W]) -> baseline_query::Built {
    match arm {
        Arm::BaselineDense => baseline_query::build(c, prepared, baseline_query::Mode::Dense, input),
        Arm::BaselineStructured => baseline_query::build(c, prepared, baseline_query::Mode::Structured, input),
        Arm::Compact(schedule) => query::build(c, prepared, schedule, input),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct NativeOutputs {
    residual_mle: model::V,
    boundary_mle: model::V,
    boundary_value: model::V,
}

#[derive(Clone, Debug, Serialize)]
struct ExecutionEvidence {
    performed: bool,
    output_matches: Option<bool>,
    gate_counts_match: Option<bool>,
    output_bytes_sha256: Option<String>,
}

#[derive(Serialize)]
struct ArmReceipt {
    residual_strategy: &'static str,
    boundary_strategy: &'static str,
    encoding: &'static str,
    claims_bytes: usize,
    claims_sha256: String,
    compiled_frame_bits: usize,
    challenge_hex: String,
    native_outputs: NativeOutputs,
    gate_counts: GateCounts,
    component_gate_counts: GateCounts,
    stages: Vec<baseline_query::Stage>,
    memoized_templates: usize,
    component_calls: u64,
    execution: ExecutionEvidence,
    count_seconds: f64,
    execute_seconds: Option<f64>,
}

fn bounded_file(path: &Path) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut data = Vec::new();
    file.take(MAX_REQUEST_BYTES + 1).read_to_end(&mut data).map_err(|e| e.to_string())?;
    if data.len() as u64 > MAX_REQUEST_BYTES { return Err("request exceeds 16MiB".into()); }
    Ok(data)
}

fn component_counts(stages: &[baseline_query::Stage]) -> GateCounts {
    stages.iter().filter(|stage| stage.stage != "fixture_output_checks")
        .fold(GateCounts::default(), |mut sum, stage| {
            sum.nonfree += stage.nonfree;
            sum.free += stage.free;
            sum
        })
}

fn expected_output_bytes(prepared: &Prepared, encoding_index: usize) -> Vec<u8> {
    let mut expected = Vec::new();
    for value in [prepared.request.expected.residual_mle, prepared.request.expected.boundary_mle, prepared.request.expected.boundary_value] {
        expected.extend(model::extension_bytes(value));
    }
    expected.extend_from_slice(&prepared.squeeze[encoding_index]);
    expected.extend_from_slice(&prepared.frames[encoding_index]);
    expected
}

fn arm(prepared: &Prepared, variant: Arm, execute: bool) -> Result<ArmReceipt, String> {
    let start = Instant::now();
    let mut counter = Counter::new();
    let input = counter.inputs(prepared.input_bytes.len() * 8);
    let counted = build_arm(&mut counter, prepared, variant, &input);
    let count_seconds = start.elapsed().as_secs_f64();
    let counts = counter.counts();
    let summed = counted.stages.iter().fold(GateCounts::default(), |mut sum, stage| {
        sum.nonfree += stage.nonfree;
        sum.free += stage.free;
        sum
    });
    if summed != counts { return Err("internal stage accounting mismatch".into()); }
    if counted.stages.iter().map(|stage| stage.stage).collect::<Vec<_>>() != STAGE_ORDER {
        return Err("internal stage ordering mismatch".into());
    }
    let component_gate_counts = component_counts(&counted.stages);
    let mut execute_seconds = None;
    let mut execution = ExecutionEvidence {
        performed: false, output_matches: None, gate_counts_match: None, output_bytes_sha256: None,
    };
    let encoding_index = variant.encoding_index();
    if execute {
        let start = Instant::now();
        let (output, actual_counts) = harness::execute(harness::bits_le(&prepared.input_bytes), |c, w| build_arm(c, prepared, variant, w).output);
        execute_seconds = Some(start.elapsed().as_secs_f64());
        if actual_counts != counts {
            return Err(format!("{} count/ExecuteMode mismatch: counter {counts:?}, executor {actual_counts:?}", variant.name()));
        }
        if output.len() != 2 + 3 * 192 + 120 * 8 + counted.frame_bits || !output[0] || !output[1] {
            return Err(format!("{} component output validity or fixture comparison failed", variant.name()));
        }
        let actual_bytes = harness::bytes_le(&output[2..]);
        if actual_bytes != expected_output_bytes(prepared, encoding_index) {
            return Err(format!("{} executed MLE, canonical encoding, or transcript bytes disagree with independent fixture", variant.name()));
        }
        execution = ExecutionEvidence {
            performed: true, output_matches: Some(true), gate_counts_match: Some(true),
            output_bytes_sha256: Some(model::digest(&actual_bytes)),
        };
    }
    Ok(ArmReceipt {
        residual_strategy: variant.schedule().residual_name(),
        boundary_strategy: variant.schedule().boundary_name(),
        encoding: variant.encoding(),
        claims_bytes: prepared.frames[encoding_index].len(),
        claims_sha256: model::digest(&prepared.frames[encoding_index]),
        compiled_frame_bits: counted.frame_bits,
        challenge_hex: hex::encode(&prepared.squeeze[encoding_index]),
        native_outputs: NativeOutputs {
            residual_mle: prepared.request.expected.residual_mle,
            boundary_mle: prepared.request.expected.boundary_mle,
            boundary_value: prepared.request.expected.boundary_value,
        },
        gate_counts: counts,
        component_gate_counts,
        stages: counted.stages,
        memoized_templates: counter.template_count(),
        component_calls: counter.calls,
        execution,
        count_seconds,
        execute_seconds,
    })
}

/// serde_json::Value uses sorted object keys because preserve_order is disabled.
/// This hashes UTF-8 JSON with recursive lexicographic key ordering and no spaces.
/// Python parity: json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).
fn selection_public_key(prepared: &Prepared) -> Value {
    json!({
        "schema": PUBLIC_KEY_SCHEMA,
        "selector_version": SELECTOR_VERSION,
        "statement": prepared.request.statement,
        "incoming_cursor": prepared.request.binding.cursor,
        "stable_candidate_order": CANDIDATE_ORDER,
    })
}

fn best_index(scores: &[GateCounts]) -> usize {
    scores.iter().enumerate().min_by_key(|(index, counts)| (counts.nonfree, counts.free, *index)).unwrap().0
}

fn selection(prepared: &Prepared, arms: &BTreeMap<&'static str, ArmReceipt>) -> Result<Value, String> {
    let scores: Vec<GateCounts> = CANDIDATE_ORDER.iter().map(|name| arms[name].component_gate_counts).collect();
    let selected_arm = CANDIDATE_ORDER[best_index(&scores)];
    let candidate_scores: Vec<Value> = CANDIDATE_ORDER.iter().zip(&scores).enumerate().map(|(index, (name, counts))| {
        json!({"arm":name,"nonfree":counts.nonfree,"free":counts.free,"tie_index":index})
    }).collect();
    let public_key_bytes = serde_json::to_vec(&selection_public_key(prepared)).map_err(|e| e.to_string())?;
    Ok(json!({
        "selector_version": SELECTOR_VERSION,
        "public_key_schema": PUBLIC_KEY_SCHEMA,
        "public_key_sha256": model::digest(&public_key_bytes),
        "objective": {
            "primary":"component_nonfree_gates",
            "secondary":"component_free_gates",
            "tertiary":"stable_candidate_order",
            "excluded_stage":"fixture_output_checks",
        },
        "stable_tie_order": CANDIDATE_ORDER,
        "candidate_scores": candidate_scores,
        "selected_arm": selected_arm,
    }))
}

fn compact_invariants(arms: &BTreeMap<&'static str, ArmReceipt>, execute: bool) -> Result<Value, String> {
    let first = &arms[CANDIDATE_ORDER[0]];
    let native_outputs_equal = CANDIDATE_ORDER.iter().all(|name| arms[name].native_outputs == first.native_outputs);
    let claims_equal = CANDIDATE_ORDER.iter().all(|name| arms[name].claims_bytes == first.claims_bytes && arms[name].claims_sha256 == first.claims_sha256);
    let compiled_frame_lengths_equal = CANDIDATE_ORDER.iter().all(|name| arms[name].compiled_frame_bits == first.compiled_frame_bits);
    let squeeze_equal = CANDIDATE_ORDER.iter().all(|name| arms[name].challenge_hex == first.challenge_hex);
    if !native_outputs_equal || !claims_equal || !compiled_frame_lengths_equal || !squeeze_equal {
        return Err("compact metadata invariant failed".into());
    }
    let executed_outputs_equal = if execute {
        let equal = CANDIDATE_ORDER.iter().all(|name| {
            arms[name].execution.performed && arms[name].execution.output_bytes_sha256 == first.execution.output_bytes_sha256
        });
        if !equal { return Err("compact executed output bytes differ".into()); }
        Some(true)
    } else { None };
    Ok(json!({
        "candidate_order": CANDIDATE_ORDER,
        "native_outputs_equal": native_outputs_equal,
        "native_claims_sha256_and_length_equal": claims_equal,
        "compiled_frame_lengths_equal": compiled_frame_lengths_equal,
        "native_squeeze_equal": squeeze_equal,
        "executed_output_bytes_equal": executed_outputs_equal,
        "execution_evidence": if execute {"all four independently evaluated circuit outputs equal the same checked native bytes"} else {"native metadata and compiled frame lengths checked; circuit outputs were not evaluated"},
    }))
}

fn verify_stage_decomposition(arms: &BTreeMap<&'static str, ArmReceipt>) -> Result<(), String> {
    let dense = &arms["baseline_dense"];
    let structured = &arms["baseline_structured"];
    for schedule in COMPACT_SCHEDULES {
        let candidate = &arms[schedule.name()];
        for (index, stage) in candidate.stages.iter().enumerate() {
            if stage.stage == "fixture_output_checks" { continue; }
            let source = match stage.stage {
                "form_construction" | "residual_mle" => match schedule.residual {
                    Residual::Dense => dense, Residual::Tensor => structured,
                },
                "boundary_mle" => match schedule.boundary {
                    Boundary::Sparse => dense, Boundary::Tensor => structured,
                },
                _ => structured,
            };
            let expected = &source.stages[index];
            if (stage.stage, stage.nonfree, stage.free) != (expected.stage, expected.nonfree, expected.free) {
                return Err(format!("{} stage {} disagrees with the frozen baseline decomposition", schedule.name(), stage.stage));
            }
        }
    }
    Ok(())
}

fn common_receipt(prepared: &Prepared, request_bytes: &[u8]) -> Value {
    json!({
        "label": prepared.request.statement.label,
        "request_sha256": model::digest(request_bytes),
        "dimension": prepared.d,
        "transitions": prepared.n,
        "padded_words": prepared.size,
        "active_operator_count": prepared.active.len(),
        "compiler_pin": COMPILER_PIN,
        "whir_semantics_pin": WHIR_PIN,
        "scope":"public selection among component circuits for query construction, two deferred MLE evaluations, canonical input checks, and exact HF03 Claims absorption into a supplied retained TurboSHAKE128 state; full WHIR proof authentication and prefix/challenge consistency outside circuit",
        "constant_policy":"public matrices, schedule, b, endpoints and descriptor shape are compile-time constants in every arm; rho, projection, boundary weights, MLE point and incoming sponge state are dynamic inputs; all incoming field limbs are range checked",
        "optimization_policy":"frozen canonical Goldilocks/cubic gadgets; known zeros and identical wires fold; each complete candidate is compiled independently; selector excludes fixture_output_checks",
        "transcript":{"algorithm":"TurboSHAKE128","rate_bytes":168,"rounds":12,"domain_byte":31,"squeeze_bytes":120,"incoming_cursor":prepared.request.binding.cursor,"state_input_bytes":prepared.state.len(),"challenge_field_reduction_included":false},
        "dynamic_input_bits": prepared.input_bytes.len()*8,
        "canonical_field_input_limbs": (prepared.input_bytes.len()-200)/8,
        "gate_count_semantics":"emitted AND-class and XOR/NOT-class gates before live-output skipping, including explicit free output copies at named component boundaries; exact component composition with normalized constants/aliases and collision-checked template keys; not a measured garbled ciphertext payload",
    })
}

fn profile_compact(prepared: &Prepared) -> Result<BTreeMap<&'static str, ArmReceipt>, String> {
    let mut arms = BTreeMap::new();
    for schedule in COMPACT_SCHEDULES {
        let variant = Arm::Compact(schedule);
        arms.insert(variant.name(), arm(prepared, variant, false)?);
    }
    Ok(arms)
}

fn public_plan(prepared: &Prepared, request_bytes: &[u8]) -> Result<Value, String> {
    let arms = profile_compact(prepared)?;
    let mut receipt = common_receipt(prepared, request_bytes);
    receipt["schema"] = json!("heckefolds.hf05.public-plan.v1");
    receipt["planning_inputs"] = json!("public statement and incoming cursor only; all challenge and sponge state bits allocated as dynamic wires");
    receipt["selection"] = selection(prepared, &arms)?;
    // Placeholder-dependent metadata and expected-output checks never leave the
    // planning API. Only public component-stage counts are returned.
    receipt["candidates"] = Value::Object(arms.iter().map(|(&name, result)| {
        let stages: Vec<&baseline_query::Stage> = result.stages.iter().filter(|stage| stage.stage != "fixture_output_checks").collect();
        (name.into(), json!({
            "residual_strategy":result.residual_strategy,
            "boundary_strategy":result.boundary_strategy,
            "encoding":result.encoding,
            "claims_bytes":result.claims_bytes,
            "compiled_frame_bits":result.compiled_frame_bits,
            "component_gate_counts":result.component_gate_counts,
            "stages":stages,
        }))
    }).collect());
    Ok(receipt)
}

fn compare(prepared: &Prepared, request_bytes: &[u8], execute: bool) -> Result<Value, String> {
    if execute && prepared.size > 32 {
        return Err("streaming execution is limited to 32 padded words; use --compare for large profiles".into());
    }
    let mut arms = BTreeMap::new();
    for variant in [Arm::BaselineDense, Arm::BaselineStructured] {
        arms.insert(variant.name(), arm(prepared, variant, execute)?);
    }
    for schedule in COMPACT_SCHEDULES {
        let variant = Arm::Compact(schedule);
        arms.insert(variant.name(), arm(prepared, variant, execute)?);
    }
    verify_stage_decomposition(&arms)?;
    // This identity also detects arithmetic, framing, or lowering drift in the
    // independently copied compact implementation.
    let structured = &arms["baseline_structured"];
    let tensor = &arms["compact_tensor_tensor"];
    if structured.gate_counts != tensor.gate_counts || serde_json::to_value(&structured.stages).unwrap() != serde_json::to_value(&tensor.stages).unwrap() {
        return Err("compact tensor/tensor differs from the frozen structured baseline".into());
    }
    let selection = selection(prepared, &arms)?;
    let selected_name = selection["selected_arm"].as_str().unwrap();
    let selected = &arms[selected_name];
    let selected_execution = json!({
        "selected_arm":selected_name,
        "performed":selected.execution.performed,
        "evidence_kind": if execute {"reuse_of_independently_executed_selected_candidate"} else {"counted_only"},
        "output_matches":selected.execution.output_matches,
        "gate_counts_match":selected.execution.gate_counts_match,
        "output_bytes_sha256":selected.execution.output_bytes_sha256,
    });
    let invariants = compact_invariants(&arms, execute)?;
    let mut receipt = common_receipt(prepared, request_bytes);
    receipt["schema"] = json!("heckefolds.hf05.circuit-receipt.v1");
    receipt["fixture_kind"] = json!(prepared.request.fixture_kind);
    receipt["native_reference_checked"] = json!(true);
    receipt["selection"] = selection;
    receipt["selected_execution"] = selected_execution;
    receipt["compact_invariants"] = invariants;
    receipt["frozen_structured_identity_checked"] = json!(true);
    receipt["frozen_stage_decomposition_checked"] = json!(true);
    receipt["arms"] = serde_json::to_value(&arms).map_err(|e| e.to_string())?;
    Ok(receipt)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 || !["--compare", "--execute", "--plan"].contains(&args[1].as_str()) {
        return Err("usage: heckefolds-circuit-hf05 --compare|--execute REQUEST.json RECEIPT.json | --plan PUBLIC.json PLAN.json".into());
    }
    let request_bytes = bounded_file(Path::new(&args[2]))?;
    let planning = args[1] == "--plan";
    let prepared = if planning {
        let request: PublicPlanRequest = serde_json::from_slice(&request_bytes).map_err(|e| e.to_string())?;
        model::prepare_public_plan(request)?
    } else {
        let request: Request = serde_json::from_slice(&request_bytes).map_err(|e| e.to_string())?;
        model::prepare(request)?
    };
    let execute = args[1] == "--execute";
    let receipt = if planning { public_plan(&prepared, &request_bytes)? } else { compare(&prepared, &request_bytes, execute)? };
    let output = Path::new(&args[3]);
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() { fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
    }
    let mut encoded = serde_json::to_vec_pretty(&receipt).map_err(|e| e.to_string())?;
    encoded.push(b'\n');
    fs::write(output, encoded).map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string(&json!({
        "label":prepared.request.statement.label,"receipt":args[3],"executed":execute,
        "public_plan":planning,"selected_arm":receipt["selection"]["selected_arm"],
    })).unwrap());
    Ok(())
}

fn main() {
    if let Err(error) = run() { eprintln!("HF05 error: {error}"); std::process::exit(1); }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Prepared {
        let request: Request = serde_json::from_str(include_str!("../testdata/high-limbs-d1-n1.json")).unwrap();
        model::prepare(request).unwrap()
    }

    #[test]
    fn selector_uses_nonfree_then_free_then_stable_order() {
        assert_eq!(best_index(&[GateCounts {nonfree:10,free:1},GateCounts {nonfree:9,free:99}]),1);
        assert_eq!(best_index(&[GateCounts {nonfree:10,free:2},GateCounts {nonfree:10,free:1}]),1);
        assert_eq!(best_index(&[GateCounts {nonfree:10,free:2};4]),0);
        assert_eq!(COMPACT_SCHEDULES.map(Schedule::name),CANDIDATE_ORDER);
    }

    #[test]
    fn all_compact_circuits_execute_exact_bytes_and_selected_evidence() {
        let prepared = fixture();
        let receipt = compare(&prepared,b"unit-fixture",true).unwrap();
        assert_eq!(receipt["compact_invariants"]["executed_output_bytes_equal"],true);
        assert_eq!(receipt["selected_execution"]["performed"],true);
        assert_eq!(receipt["selected_execution"]["gate_counts_match"],true);
        assert_eq!(receipt["selected_execution"]["output_matches"],true);
        assert_eq!(receipt["selected_execution"]["selected_arm"],receipt["selection"]["selected_arm"]);
        assert_eq!(receipt["selected_execution"]["evidence_kind"],"reuse_of_independently_executed_selected_candidate");
    }

    #[test]
    fn public_only_planning_matches_full_dynamic_fixture_component_costs() {
        let prepared = fixture();
        let public = model::prepare_public_plan(PublicPlanRequest {
            schema:model::PUBLIC_PLAN_SCHEMA.into(),statement:prepared.request.statement.clone(),incoming_cursor:prepared.request.binding.cursor,
        }).unwrap();
        assert_ne!(public.input_bytes,prepared.input_bytes);
        let full_arms = profile_compact(&prepared).unwrap();
        let public_arms = profile_compact(&public).unwrap();
        assert_eq!(selection(&prepared,&full_arms).unwrap(),selection(&public,&public_arms).unwrap());
        for name in CANDIDATE_ORDER {
            assert_eq!(full_arms[name].component_gate_counts,public_arms[name].component_gate_counts);
            for (full, zero) in full_arms[name].stages.iter().zip(&public_arms[name].stages) {
                if full.stage != "fixture_output_checks" {
                    assert_eq!((full.stage,full.nonfree,full.free),(zero.stage,zero.nonfree,zero.free));
                }
            }
        }
    }

    #[test]
    fn raw_compact_inputs_reject_noncanonical_field_and_changed_dynamic_state() {
        let prepared = fixture();
        for schedule in COMPACT_SCHEDULES {
            for invalid in [field::P,u64::MAX] {
                let mut bytes = prepared.input_bytes.clone();
                bytes[..8].copy_from_slice(&invalid.to_le_bytes());
                let (output,_) = harness::execute(harness::bits_le(&bytes),|c,w|query::build(c,&prepared,schedule,w).output);
                assert!(!output[0],"noncanonical raw input must fail the circuit range check");
                assert!(!output[1],"noncanonical raw input must fail component acceptance");
            }
            let mut bytes = prepared.input_bytes.clone();
            let state_start = bytes.len()-200;
            bytes[state_start] ^= 1;
            let (output,_) = harness::execute(harness::bits_le(&bytes),|c,w|query::build(c,&prepared,schedule,w).output);
            assert!(output[0],"state mutation leaves field encodings canonical");
            assert!(!output[1],"changed dynamic state fails the fixed expected squeeze");
        }
    }

    #[test]
    fn bounded_public_parser_rejects_dynamic_fields_and_bad_public_constants() {
        let prepared = fixture();
        let request = json!({"schema":model::PUBLIC_PLAN_SCHEMA,"statement":prepared.request.statement,"incoming_cursor":prepared.request.binding.cursor});
        let mut extra = request.clone();
        extra["challenges"] = json!({});
        assert!(serde_json::from_value::<PublicPlanRequest>(extra).is_err());
        let mut cursor = request.clone();
        cursor["incoming_cursor"] = json!(168);
        assert!(model::prepare_public_plan(serde_json::from_value(cursor).unwrap()).is_err());
        let mut residue = request.clone();
        residue["statement"]["b"][0] = json!(field::P.to_string());
        assert!(model::prepare_public_plan(serde_json::from_value(residue).unwrap()).is_err());
        let mut leading_zero = request;
        leading_zero["statement"]["initial0"][0] = json!("01");
        assert!(model::prepare_public_plan(serde_json::from_value(leading_zero).unwrap()).is_err());
    }

    #[test]
    fn selector_key_binds_public_cursor_and_ignores_dynamic_fields() {
        let mut prepared = fixture();
        let key = selection_public_key(&prepared);
        prepared.request.challenges.rho = model::ZERO;
        prepared.request.expected.residual_mle = model::ZERO;
        prepared.request.binding.incoming_state_hex = "00".repeat(200);
        assert_eq!(selection_public_key(&prepared),key);
        prepared.request.binding.cursor = (prepared.request.binding.cursor+1)%168;
        assert_ne!(selection_public_key(&prepared),key);
    }
}
