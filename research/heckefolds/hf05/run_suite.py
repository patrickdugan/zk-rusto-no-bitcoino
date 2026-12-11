"""Execute six HF05 arms, audit public selection, and compare frozen HF04 costs."""

import argparse
from copy import deepcopy
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from research.heckefolds.hf04 import reference as r
from research.heckefolds.hf04.prepare_requests import json_bytes
from research.heckefolds.hf04.run_suite import (
    STAGES, integer, negative_requests, validate_receipt as validate_old_receipt,
)
from research.heckefolds.hf05.prepare_requests import registry, request_index
from research.heckefolds.hf05.schedule_algebra import boundary_gate_delta


LAB = Path(__file__).resolve().parent
CANDIDATES = ("compact_dense_sparse", "compact_dense_tensor",
              "compact_tensor_sparse", "compact_tensor_tensor")
ARMS = ("baseline_dense", "baseline_structured") + CANDIDATES
SELECTOR_VERSION = "component-emitted-nonfree-free-stable-v1"
KEY_SCHEMA = "heckefolds.hf05.selection-public-key.v1"
OBJECTIVE = {"primary": "component_nonfree_gates", "secondary": "component_free_gates",
             "tertiary": "stable_candidate_order", "excluded_stage": "fixture_output_checks"}
SEMANTIC_CONTRACT = {
    "scope": "public selection among component circuits for query construction, two deferred MLE evaluations, canonical input checks, and exact HF03 Claims absorption into a supplied retained TurboSHAKE128 state; full WHIR proof authentication and prefix/challenge consistency outside circuit",
    "constant_policy": "public matrices, schedule, b, endpoints and descriptor shape are compile-time constants in every arm; rho, projection, boundary weights, MLE point and incoming sponge state are dynamic inputs; all incoming field limbs are range checked",
    "optimization_policy": "frozen canonical Goldilocks/cubic gadgets; known zeros and identical wires fold; each complete candidate is compiled independently; selector excludes fixture_output_checks",
    "gate_count_semantics": "emitted AND-class and XOR/NOT-class gates before live-output skipping, including explicit free output copies at named component boundaries; exact component composition with normalized constants/aliases and collision-checked template keys; not a measured garbled ciphertext payload",
}


def exact(actual, expected):
    """Type-strict JSON equality; bools cannot impersonate counts or limbs."""
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(exact(actual[key], value) for key, value in expected.items())
    if isinstance(expected, (list, tuple)):
        return len(actual) == len(expected) and all(exact(a, b) for a, b in zip(actual, expected))
    return actual == expected


def public_request(request):
    return {"schema": "heckefolds.hf05.public-plan-request.v1",
            "statement": request["statement"], "incoming_cursor": request["binding"]["cursor"]}


def public_key(request):
    return {"schema": KEY_SCHEMA, "selector_version": SELECTOR_VERSION,
            "statement": request["statement"], "incoming_cursor": request["binding"]["cursor"],
            "stable_candidate_order": list(CANDIDATES)}


def expected_selection(request, arms):
    scores = [{"arm": name, **arms[name]["component_gate_counts"], "tie_index": i}
              for i, name in enumerate(CANDIDATES)]
    selected = min(scores, key=lambda item: (item["nonfree"], item["free"], item["tie_index"]))
    key = json.dumps(public_key(request), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return {"selector_version": SELECTOR_VERSION, "public_key_schema": KEY_SCHEMA,
            "public_key_sha256": sha256(key).hexdigest(), "objective": dict(OBJECTIVE),
            "stable_tie_order": list(CANDIDATES), "candidate_scores": scores,
            "selected_arm": selected["arm"]}


def require_controlled_rejection(exit_code, stderr):
    if type(exit_code) is not int or exit_code != 1:
        raise ValueError("rejection must use controlled exit code 1")
    if not isinstance(stderr, str) or not stderr.startswith("HF05 error:"):
        raise ValueError("rejection must carry the HF05 controlled-error diagnostic")


@lru_cache(maxsize=128)
def checked_reference(request_bytes):
    request = json.loads(request_bytes)
    expected, frames, _ = r.evaluate(request["statement"], request["challenges"])
    if not exact(expected, request["expected"]):
        raise ValueError("request disagrees with independent integer oracle")
    return expected, frames


def validate_receipt(request_bytes, receipt):
    request = json.loads(request_bytes)
    if request.get("schema") != "heckefolds.hf05.circuit-request.v1":
        raise ValueError("wrong request schema")
    if type(request.get("execute")) is not bool:
        raise ValueError("execution selection must be a Boolean")
    if receipt.get("schema") != "heckefolds.hf05.circuit-receipt.v1":
        raise ValueError("wrong receipt schema")
    if any(not exact(receipt.get(key), value) for key, value in SEMANTIC_CONTRACT.items()):
        raise ValueError("receipt component scope or circuit semantics differ from the native contract")
    if set(receipt.get("arms", {})) != set(ARMS):
        raise ValueError("exactly six registered arms are required")
    old_view = deepcopy(receipt)
    old_view["schema"] = "heckefolds.hf04.circuit-receipt.v1"
    old_view["arms"] = {mode: receipt["arms"]["baseline_"+mode] for mode in ("dense", "structured")}
    validate_old_receipt(request_bytes, old_view)
    for key in ("dimension", "transitions", "padded_words", "active_operator_count", "dynamic_input_bits", "canonical_field_input_limbs"):
        integer(receipt[key])
    expected_transcript = {"algorithm": "TurboSHAKE128", "rate_bytes": 168, "rounds": 12,
                           "domain_byte": 31, "squeeze_bytes": 120, "state_input_bytes": 200,
                           "incoming_cursor": request["binding"]["cursor"],
                           "challenge_field_reduction_included": False}
    if not exact(receipt["transcript"], expected_transcript):
        raise ValueError("transcript metadata JSON types differ")
    expected, frames = checked_reference(request_bytes)
    outputs = {key: expected[key] for key in ("residual_mle", "boundary_mle", "boundary_value")}
    output_prefix = b"".join(r.encode_ext(outputs[key]) for key in ("residual_mle", "boundary_mle", "boundary_value"))
    arms = receipt["arms"]
    for name, arm in arms.items():
        for key in ("claims_bytes", "compiled_frame_bits", "memoized_templates", "component_calls"):
            integer(arm[key])
        mode = "dense" if name == "baseline_dense" else "structured"
        residual = "dense_coefficients" if name in ("baseline_dense", *CANDIDATES[:2]) else "tensor"
        boundary = "sparse_interpolation" if name in ("baseline_dense", CANDIDATES[0], CANDIDATES[2]) else "tensor_equality"
        if (arm.get("residual_strategy"), arm.get("boundary_strategy"), arm.get("encoding")) != (residual, boundary, "hf03_"+mode):
            raise ValueError("arm strategy or encoding metadata differs")
        if (arm.get("claims_bytes") != len(frames[mode])
                or arm.get("claims_sha256") != sha256(frames[mode]).hexdigest()
                or arm.get("compiled_frame_bits") != 8*len(frames[mode])
                or arm.get("challenge_hex") != request["binding"][mode+"_challenge_hex"]
                or not exact(arm.get("native_outputs"), outputs)):
            raise ValueError("arm native output or compiled frame metadata differs")
        stages = arm.get("stages", [])
        if tuple(stage.get("stage") for stage in stages) != STAGES:
            raise ValueError("stage ledger is incomplete or reordered")
        for kind in ("nonfree", "free"):
            full = sum(integer(stage[kind]) for stage in stages)
            component = sum(integer(stage[kind]) for stage in stages[:-1])
            if full != integer(arm["gate_counts"][kind]) or component != integer(arm["component_gate_counts"][kind]):
                raise ValueError("stage and component gate totals differ")
        if set(arm["component_gate_counts"]) != {"nonfree", "free"}:
            raise ValueError("component counts have unexpected fields")
        permutations = (request["binding"]["cursor"] + len(frames[mode]))//168 + 1
        if stages[6]["nonfree"] != 19200*permutations:
            raise ValueError("Claims absorption differs from exact Keccak block count")
        execution = arm.get("execution", {})
        output_digest = sha256(output_prefix + bytes.fromhex(arm["challenge_hex"]) + frames[mode]).hexdigest()
        wanted = {"performed": request["execute"],
                  "output_matches": True if request["execute"] else None,
                  "gate_counts_match": True if request["execute"] else None,
                  "output_bytes_sha256": output_digest if request["execute"] else None}
        if not exact(execution, wanted):
            raise ValueError("circuit execution evidence differs from independent expected bytes")
    dense, tensor = arms["baseline_dense"], arms["baseline_structured"]
    boundary_delta = boundary_gate_delta(len(request["statement"]["schedule"]))
    for kind in ("nonfree", "free"):
        if tensor["stages"][5][kind] - dense["stages"][5][kind] != boundary_delta[kind]:
            raise ValueError("boundary gap differs from exact structural/gadget formula")
    for i in range(3):
        if dense["stages"][i] != tensor["stages"][i]:
            raise ValueError("shared stage costs differ across baselines")
    for name in CANDIDATES:
        for i, stage in enumerate(arms[name]["stages"][:-1]):
            source = tensor
            if i in (3, 4):
                source = dense if name in CANDIDATES[:2] else tensor
            elif i == 5:
                source = dense if name in (CANDIDATES[0], CANDIDATES[2]) else tensor
            if stage != source["stages"][i]:
                raise ValueError("compact stage differs from independent baseline composition")
    for key in ("stages", "gate_counts", "component_gate_counts"):
        if arms["compact_tensor_tensor"][key] != tensor[key]:
            raise ValueError("tensor/tensor differs from frozen structured ledger")
    for key in ("frozen_structured_identity_checked", "frozen_stage_decomposition_checked"):
        if receipt.get(key) is not True:
            raise ValueError("frozen circuit identity check absent")
    if not exact(receipt.get("selection"), expected_selection(request, arms)):
        raise ValueError("selection is not the declared public lexicographic minimum")
    selected_name = receipt["selection"]["selected_arm"]
    selected = {"selected_arm": selected_name, **arms[selected_name]["execution"],
                "evidence_kind": "reuse_of_independently_executed_selected_candidate" if request["execute"] else "counted_only"}
    if not exact(receipt.get("selected_execution"), selected):
        raise ValueError("selected execution evidence differs from chosen circuit")
    invariants = {"candidate_order": list(CANDIDATES), "native_outputs_equal": True,
                  "native_claims_sha256_and_length_equal": True, "compiled_frame_lengths_equal": True,
                  "native_squeeze_equal": True, "executed_output_bytes_equal": True if request["execute"] else None,
                  "execution_evidence": ("all four independently evaluated circuit outputs equal the same checked native bytes"
                                         if request["execute"] else "native metadata and compiled frame lengths checked; circuit outputs were not evaluated")}
    if not exact(receipt.get("compact_invariants"), invariants):
        raise ValueError("compact invariant evidence differs")
    return receipt


def validate_plan(public_bytes, plan, receipt):
    public = json.loads(public_bytes)
    if set(public) != {"schema", "statement", "incoming_cursor"} or public["schema"] != "heckefolds.hf05.public-plan-request.v1":
        raise ValueError("public planner request has unexpected fields")
    cursor = public["incoming_cursor"]
    if type(cursor) is not int or not 0 <= cursor < 168:
        raise ValueError("public planner cursor outside rate")
    statement = public["statement"]
    if not isinstance(statement, dict) or set(statement) != {"label", "operators", "schedule", "b", "initial0", "initial1", "terminal"}:
        raise ValueError("public statement has unexpected fields")
    if not isinstance(statement["label"], str) or not 1 <= len(statement["label"].encode()) <= 256:
        raise ValueError("public statement label outside bounds")
    constants = list(statement["b"]) + list(statement["initial0"]) + list(statement["initial1"]) + list(statement["terminal"])
    constants.extend(x for matrix in statement["operators"] for row in matrix for x in row)
    for value in constants:
        if (not isinstance(value, str) or not value.isascii() or not value.isdecimal()
                or not 1 <= len(value) <= 20 or str(int(value)) != value or not 0 <= int(value) < r.P):
            raise ValueError("public statement residue is not canonical")
    if not 1 <= len(statement["operators"]) <= 64:
        raise ValueError("public operator count outside bounds")
    d, n = len(statement["operators"][0]), len(statement["schedule"])
    N = (1 << (n+1).bit_length())*d
    r.parse(statement, {"rho": r.ZERO, "projection": [r.ZERO]*d,
                        "boundary": [r.ZERO]*(3*d), "point": [r.ZERO]*(N.bit_length()-1)})
    if plan.get("schema") != "heckefolds.hf05.public-plan.v1" or plan.get("request_sha256") != sha256(public_bytes).hexdigest():
        raise ValueError("public plan schema or request digest differs")
    expected = expected_selection({"statement": statement, "binding": {"cursor": cursor}}, receipt["arms"])
    if (not exact(plan.get("selection"), expected) or not exact(plan.get("transcript", {}).get("incoming_cursor"), cursor)
            or plan.get("label") != statement["label"]
            or (plan.get("dimension"), plan.get("transitions"), plan.get("padded_words")) != (d, n, N)):
        raise ValueError("public plan is not bound to its declared public inputs")
    common = ("label", "dimension", "transitions", "padded_words", "active_operator_count", "compiler_pin",
              "whir_semantics_pin", "scope", "constant_policy", "optimization_policy", "transcript",
              "dynamic_input_bits", "canonical_field_input_limbs", "gate_count_semantics", "selection")
    if set(plan) != set(common) | {"schema", "request_sha256", "planning_inputs", "candidates"}:
        raise ValueError("public plan has unexpected output fields")
    for key in common:
        if not exact(plan.get(key), receipt.get(key)):
            raise ValueError("public plan differs from full component: "+key)
    if plan.get("planning_inputs") != "public statement and incoming cursor only; all challenge and sponge state bits allocated as dynamic wires":
        raise ValueError("public planner input scope differs")
    candidates = plan.get("candidates", {})
    if set(candidates) != set(CANDIDATES):
        raise ValueError("public planner candidate set differs")
    for name, candidate in candidates.items():
        arm = receipt["arms"][name]
        expected = {key: arm[key] for key in ("residual_strategy", "boundary_strategy", "encoding", "claims_bytes",
                                               "compiled_frame_bits", "component_gate_counts")}
        expected["stages"] = arm["stages"][:-1]
        if not exact(candidate, expected):
            raise ValueError("public plan component costs differ or contain dynamic metadata")
    forbidden = {"arms", "native_reference_checked", "native_outputs", "compact_invariants", "selected_execution",
                 "expected", "challenges", "incoming_state_hex"}
    if forbidden & set(plan):
        raise ValueError("public plan leaks placeholder or execution metadata")
    return plan


@lru_cache(maxsize=1)
def old_receipts():
    from research.heckefolds.hf04.verify_recorded_run import read_artifact, summarize
    lab = LAB.parent/"hf04"
    metadata = json.loads((lab/"recorded_run.json").read_text())
    files = read_artifact(metadata, lab)
    summarize(metadata, files)  # Rebuild the immutable request registry before using old costs.
    prefix = metadata["paths"]["results"].rstrip("/")+"/"
    return {entry["request"]: json.loads(files[prefix+entry["receipt"]])
            for entry in json.loads(files[prefix+"suite.json"])["entries"]}


def validate_hf04_baselines(name, receipt):
    previous = old_receipts().get(name)
    if previous is None:
        return
    for mode in ("dense", "structured"):
        for key in ("gate_counts", "stages", "claims_bytes", "claims_sha256", "challenge_hex",
                    "memoized_templates", "component_calls"):
            if receipt["arms"]["baseline_"+mode].get(key) != previous["arms"][mode].get(key):
                raise ValueError(f"frozen HF04 baseline drift: {name}, {mode}, {key}")


def semantic_receipt(receipt):
    result = deepcopy(receipt)
    for arm in result.get("arms", {}).values():
        arm.pop("count_seconds", None)
        arm.pop("execute_seconds", None)
    return result


def validate_twin(receipt, base):
    if receipt["selection"] != base["selection"]:
        raise ValueError("selection changed under dynamic input mutation")
    for name in ARMS:
        for key in ("component_gate_counts", "claims_bytes", "compiled_frame_bits"):
            if receipt["arms"][name][key] != base["arms"][name][key]:
                raise ValueError("public costs changed under dynamic input mutation")
        if receipt["arms"][name]["stages"][:-1] != base["arms"][name]["stages"][:-1]:
            raise ValueError("component stages changed under dynamic input mutation")


def public_negative_requests(base):
    item = public_request(base)
    extra = deepcopy(item)
    extra["challenges"] = base["challenges"]
    yield "plan_extra_dynamic", extra
    cursor = deepcopy(item)
    cursor["incoming_cursor"] = 168
    yield "plan_invalid_cursor", cursor
    residue = deepcopy(item)
    residue["statement"]["b"][0] = str(r.P)
    yield "plan_noncanonical_public", residue


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--requests", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    binary = str(args.binary.resolve())
    args.output.mkdir(parents=True, exist_ok=True)
    fixed = registry()
    index_bytes = (args.requests/"index.json").read_bytes()
    if index_bytes != json_bytes(request_index(fixed)):
        raise ValueError("request index differs from fixed HF05 registry")
    entries, all_receipts, twins = [], {}, []
    for entry in fixed:
        name, request = entry["file"], entry["request"]
        request_path = args.requests/name
        request_bytes = request_path.read_bytes()
        if request_bytes != json_bytes(request):
            raise ValueError("request differs from independent regeneration: "+name)
        stem = Path(name).stem
        output = args.output/(stem+".receipt.json")
        public_path = args.output/(stem+".public.json")
        plan_path = args.output/(stem+".plan.json")
        subprocess.run([binary, "--execute" if request["execute"] else "--compare", str(request_path), str(output)], check=True)
        receipt = validate_receipt(request_bytes, json.loads(output.read_text()))
        validate_hf04_baselines(name, receipt)
        public_bytes = json_bytes(public_request(request))
        public_path.write_bytes(public_bytes)
        subprocess.run([binary, "--plan", str(public_path), str(plan_path)], check=True)
        validate_plan(public_bytes, json.loads(plan_path.read_text()), receipt)
        all_receipts[name] = receipt
        if entry["twin_of"]:
            validate_twin(receipt, all_receipts[entry["twin_of"]])
            twins.append({"request": name, "base": entry["twin_of"],
                          "public_key_sha256": receipt["selection"]["public_key_sha256"]})
        entries.append({"request": name, "receipt": output.name, "public_request": public_path.name,
                        "plan": plan_path.name, "execute": request["execute"],
                        "category": entry["category"], "twin_of": entry["twin_of"]})
        print(f"HF-05: six arms and public planner passed {name}; selected {receipt['selection']['selected_arm']}", flush=True)
    base = next(entry["request"] for entry in fixed if entry["file"] == "fixture-high-limbs-d1-n1.json")
    negatives = []
    cases = [("--compare", label, value) for label, value in negative_requests(base)]
    cases.extend(("--plan", label, value) for label, value in public_negative_requests(base))
    with TemporaryDirectory(prefix="hf05-rejections-") as temp:
        for command, label, value in cases:
            path = Path(temp)/(label+".json")
            path.write_bytes(json_bytes(value))
            run = subprocess.run([binary, command, str(path), str(Path(temp)/"out.json")], capture_output=True, text=True, timeout=90)
            require_controlled_rejection(run.returncode, run.stderr.strip())
            negatives.append({"case": label, "exit_code": run.returncode, "stderr": run.stderr.strip()[-2000:]})
    suite = {"schema": "heckefolds.hf05.circuit-suite.v1", "entries": entries,
             "public_twins_checked": twins, "fixture_rejections": negatives,
             "rejection_scope": "malformed-input and stale-oracle harness checks; excludes WHIR forgery testing"}
    (args.output/"suite.json").write_bytes(json_bytes(suite))
    print(f"HF-05: {len(entries)} six-arm fixtures, {len(entries)} public plans, "
          f"{len(twins)} dynamic twins and {len(negatives)} controlled rejections passed")


if __name__ == "__main__":
    main()
