"""Audit eight factor circuits, public planning, and all frozen HF06 costs."""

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
from research.heckefolds.hf04.run_suite import STAGES, integer, negative_requests, COMPILER_PIN, WHIR_PIN
from research.heckefolds.hf05.run_suite import exact, SEMANTIC_CONTRACT
from research.heckefolds.hf06.run_suite import checked_reference as frozen_reference
from research.heckefolds.hf05.schedule_algebra import boundary_gate_delta
from research.heckefolds.hf08.prepare_requests import registry, request_index
from research.heckefolds.hf06.temporal_algebra import period_profile
from research.heckefolds.hf07.mixed_algebra import factor_profile
from research.heckefolds.hf08.weighted_algebra import residual_mle, specialization as weighted_specialization


LAB = Path(__file__).resolve().parent
BASELINE_CANDIDATES = ("compact_dense_sparse", "compact_dense_tensor",
                       "compact_tensor_sparse", "compact_tensor_tensor")
FROZEN_CANDIDATES = BASELINE_CANDIDATES + ("compact_interval_sparse", "compact_periodic_sparse")
NEW_CANDIDATES = ("compact_periodic_operator_sparse", "compact_periodic_b_sparse")
HF07_CANDIDATES = FROZEN_CANDIDATES + NEW_CANDIDATES
WEIGHTED_ARM = "compact_weighted_b_sparse"
CANDIDATES = HF07_CANDIDATES + (WEIGHTED_ARM,)
ARMS = CANDIDATES
SELECTOR_VERSION = "component-emitted-nonfree-free-stable-v1"
ARITHMETIC_VERSION = "weighted-coefficient-dag-v1"
FACTOR_POLICY = "verified-operator-weighted-b-v1"
PERIOD_CAP = 32
KEY_SCHEMA = "heckefolds.hf08.selection-public-key.v1"
OBJECTIVE = {"primary": "component_nonfree_gates", "secondary": "component_free_gates",
             "tertiary": "stable_candidate_order", "excluded_stage": "fixture_output_checks"}


def public_request(request):
    return {"schema": "heckefolds.hf08.public-plan-request.v1", "statement": request["statement"],
            "incoming_cursor": request["binding"]["cursor"]}


def public_key(request):
    return {"schema": KEY_SCHEMA, "selector_version": SELECTOR_VERSION,
            "arithmetic_version": ARITHMETIC_VERSION, "factor_policy": FACTOR_POLICY, "period_cap": PERIOD_CAP,
            "statement": request["statement"], "incoming_cursor": request["binding"]["cursor"],
            "stable_candidate_order": list(CANDIDATES)}


def expected_selection(request, arms):
    scores = [{"arm": name, **arms[name]["component_gate_counts"], "tie_index": i}
              for i, name in enumerate(CANDIDATES)]
    selected = min(scores, key=lambda item: (item["nonfree"], item["free"], item["tie_index"]))
    key = json.dumps(public_key(request), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return {"selector_version": SELECTOR_VERSION, "arithmetic_version": ARITHMETIC_VERSION,
            "factor_policy": FACTOR_POLICY, "period_cap": PERIOD_CAP, "public_key_schema": KEY_SCHEMA,
            "public_key_sha256": sha256(key).hexdigest(), "objective": dict(OBJECTIVE),
            "stable_tie_order": list(CANDIDATES), "candidate_scores": scores,
            "selected_arm": selected["arm"]}


def expected_specialization(statement):
    return period_profile(statement["schedule"], list(map(int, statement["b"])))


def expected_factor_specialization(statement):
    return factor_profile(statement["schedule"], list(map(int, statement["b"])))


def require_controlled_rejection(exit_code, stderr):
    if type(exit_code) is not int or exit_code != 1:
        raise ValueError("rejection must use controlled exit code 1")
    if not isinstance(stderr, str) or not stderr.startswith("HF08 error:"):
        raise ValueError("rejection must carry the HF08 controlled-error diagnostic")


@lru_cache(maxsize=256)
def checked_reference(request_bytes):
    request = json.loads(request_bytes)
    legacy = deepcopy(request)
    legacy["schema"] = "heckefolds.hf06.circuit-request.v1"
    expected, frames = frozen_reference(json_bytes(legacy))
    data = r.parse(request["statement"], request["challenges"])
    if list(residual_mle(data)) != expected["residual_mle"]:
        raise ValueError("independent weighted residual differs from dense oracle")
    return expected, frames


def validate_receipt(request_bytes, receipt):
    request = json.loads(request_bytes)
    if request.get("schema") != "heckefolds.hf08.circuit-request.v1" or type(request.get("execute")) is not bool:
        raise ValueError("request schema or execution selection differs")
    if receipt.get("schema") != "heckefolds.hf08.circuit-receipt.v1":
        raise ValueError("wrong receipt schema")
    if any(not exact(receipt.get(key), value) for key, value in SEMANTIC_CONTRACT.items()):
        raise ValueError("receipt component scope or circuit semantics differ")
    if set(receipt.get("arms", {})) != set(CANDIDATES):
        raise ValueError("exactly nine registered compact candidates are required")
    statement = request["statement"]
    d, n = len(statement["operators"][0]), len(statement["schedule"])
    N = (1 << (n+1).bit_length())*d
    extension_inputs = 1 + 4*d + N.bit_length()-1
    required = {
        "request_sha256": sha256(request_bytes).hexdigest(), "label": statement["label"],
        "fixture_kind": request["fixture_kind"], "dimension": d, "transitions": n,
        "padded_words": N, "active_operator_count": len(set(statement["schedule"])),
        "compiler_pin": COMPILER_PIN, "whir_semantics_pin": WHIR_PIN,
        "dynamic_input_bits": 192*extension_inputs+1600,
        "canonical_field_input_limbs": 3*extension_inputs, "native_reference_checked": True,
        "temporal_specialization": expected_specialization(statement),
        "factor_specialization": expected_factor_specialization(statement),
        "weighted_specialization": weighted_specialization(statement),
        "frozen_hf07_arms_imported": True,
        "frozen_hf06_arms_imported": True, "frozen_hf05_arms_imported": True, "frozen_shared_stages_checked": True,
    }
    if any(not exact(receipt.get(key), value) for key, value in required.items()):
        raise ValueError("request binding, public shape, specialization, or frozen-source evidence differs")
    transcript = {"algorithm": "TurboSHAKE128", "rate_bytes": 168, "rounds": 12,
                  "domain_byte": 31, "squeeze_bytes": 120, "state_input_bytes": 200,
                  "incoming_cursor": request["binding"]["cursor"], "challenge_field_reduction_included": False}
    if not exact(receipt.get("transcript"), transcript):
        raise ValueError("transcript parameters or JSON types differ")
    expected, frames = checked_reference(request_bytes)
    frame = frames["structured"]
    outputs = {key: expected[key] for key in ("residual_mle", "boundary_mle", "boundary_value")}
    output_prefix = b"".join(r.encode_ext(outputs[key]) for key in ("residual_mle", "boundary_mle", "boundary_value"))
    payload_digest = sha256(output_prefix + bytes.fromhex(request["binding"]["structured_challenge_hex"]) + frame).hexdigest()
    arms = receipt["arms"]
    for name, arm in arms.items():
        for key in ("claims_bytes", "compiled_frame_bits", "memoized_templates", "component_calls"):
            integer(arm[key])
        residual = {
            "compact_dense_sparse": "dense_coefficients", "compact_dense_tensor": "dense_coefficients",
            "compact_tensor_sparse": "tensor", "compact_tensor_tensor": "tensor",
            "compact_interval_sparse": "dyadic_interval", "compact_periodic_sparse": "periodic_residue_dp",
            "compact_periodic_operator_sparse": "periodic_operator_linear_b",
            "compact_periodic_b_sparse": "linear_operator_periodic_b",
            "compact_weighted_b_sparse": "shared_weighted_coefficient_dag",
        }[name]
        boundary = "tensor_equality" if name in (FROZEN_CANDIDATES[1], FROZEN_CANDIDATES[3]) else "sparse_interpolation"
        metadata = {"residual_strategy": residual, "boundary_strategy": boundary, "encoding": "hf03_structured",
                    "claims_bytes": len(frame), "claims_sha256": sha256(frame).hexdigest(),
                    "compiled_frame_bits": 8*len(frame), "challenge_hex": request["binding"]["structured_challenge_hex"],
                    "native_outputs": outputs}
        if any(not exact(arm.get(key), value) for key, value in metadata.items()):
            raise ValueError("candidate arithmetic, exact frame, squeeze, or native outputs differ")
        stages = arm.get("stages", [])
        if tuple(stage.get("stage") for stage in stages) != STAGES:
            raise ValueError("stage ledger is incomplete or reordered")
        if set(arm.get("gate_counts", {})) != {"nonfree", "free"} or set(arm.get("component_gate_counts", {})) != {"nonfree", "free"}:
            raise ValueError("gate totals have unexpected fields")
        for kind in ("nonfree", "free"):
            full = sum(integer(stage[kind]) for stage in stages)
            component = sum(integer(stage[kind]) for stage in stages[:-1])
            if full != integer(arm["gate_counts"][kind]) or component != integer(arm["component_gate_counts"][kind]):
                raise ValueError("stage and component gate totals differ")
        if stages[6]["nonfree"] != 19200*((request["binding"]["cursor"]+len(frame))//168+1):
            raise ValueError("Claims absorption differs from exact Keccak block count")
        execution = {"performed": request["execute"], "output_matches": True if request["execute"] else None,
                     "gate_counts_match": True if request["execute"] else None,
                     "output_bytes_sha256": payload_digest if request["execute"] else None}
        if not exact(arm.get("execution"), execution):
            raise ValueError("circuit execution evidence differs from independently reconstructed bytes")
    sparse = arms["compact_tensor_sparse"]
    dense = arms["compact_dense_sparse"]
    tensor = arms["compact_tensor_tensor"]
    for name in CANDIDATES:
        for i in (0, 1, 2, 6):
            if not exact(arms[name]["stages"][i], sparse["stages"][i]):
                raise ValueError("shared input, adjoint, boundary claim, or Claims stage changed")
        if name not in (FROZEN_CANDIDATES[1], FROZEN_CANDIDATES[3]):
            if not exact(arms[name]["stages"][5], sparse["stages"][5]):
                raise ValueError("sparse boundary stage changed")
    for name in BASELINE_CANDIDATES:
        for i in (3, 4):
            source = dense if name in FROZEN_CANDIDATES[:2] else sparse
            if not exact(arms[name]["stages"][i], source["stages"][i]):
                raise ValueError("frozen residual decomposition changed")
        if name.endswith("_tensor") and not exact(arms[name]["stages"][5], tensor["stages"][5]):
            raise ValueError("frozen tensor boundary stage changed")
    for name in CANDIDATES[4:]:
        if not exact(arms[name]["stages"][3], sparse["stages"][3]):
            raise ValueError("new temporal candidate changed form construction")
    delta = boundary_gate_delta(n)
    if any(tensor["stages"][5][kind] - sparse["stages"][5][kind] != delta[kind] for kind in ("nonfree", "free")):
        raise ValueError("frozen boundary cost formula changed")
    eligible = required["temporal_specialization"]["eligible"]
    if not exact(receipt.get("periodic_fallback_identity_checked"), None if eligible else True):
        raise ValueError("fallback identity evidence differs from public eligibility")
    if not eligible:
        interval, periodic = deepcopy(arms["compact_interval_sparse"]), deepcopy(arms["compact_periodic_sparse"])
        for arm in (interval, periodic):
            for key in ("residual_strategy", "count_seconds", "execute_seconds"):
                arm.pop(key, None)
        if not exact(interval, periodic):
            raise ValueError("ineligible periodic candidate differs from its exact interval fallback")
    delegation_checks = {}
    for name in NEW_CANDIDATES:
        target = required["factor_specialization"]["candidates"][name]["delegated_to"]
        delegation_checks[name] = True if target is not None else None
        if target is not None:
            current, delegated = deepcopy(arms[name]), deepcopy(arms[target])
            for arm in (current, delegated):
                for key in ("residual_strategy", "count_seconds", "execute_seconds"):
                    arm.pop(key, None)
            if not exact(current, delegated):
                raise ValueError("factor candidate differs from its exact declared delegation")
    target = weighted_specialization(statement)["delegated_to"]
    weighted_check = True if target else None
    if not exact(receipt.get("weighted_delegation_identity_checked"), weighted_check):
        raise ValueError("weighted delegation evidence differs from public profile")
    if target:
        current, delegated = deepcopy(arms[WEIGHTED_ARM]), deepcopy(arms[target])
        for arm in (current, delegated):
            for key in ("residual_strategy", "count_seconds", "execute_seconds"):
                arm.pop(key, None)
        if not exact(current, delegated):
            raise ValueError("weighted zero-b candidate changed frozen delegation")
    if not exact(receipt.get("factor_delegation_identity_checked"), delegation_checks):
        raise ValueError("factor delegation identity evidence differs from public profile")
    if not exact(receipt.get("selection"), expected_selection(request, arms)):
        raise ValueError("selection differs from the declared public lexicographic minimum")
    selected_name = receipt["selection"]["selected_arm"]
    selected = {"selected_arm": selected_name, **arms[selected_name]["execution"],
                "evidence_kind": "reuse_of_independently_executed_selected_candidate" if request["execute"] else "counted_only"}
    if not exact(receipt.get("selected_execution"), selected):
        raise ValueError("selected execution evidence differs from chosen candidate")
    invariants = {"candidate_order": list(CANDIDATES), "native_outputs_equal": True,
                  "native_claims_sha256_and_length_equal": True, "compiled_frame_lengths_equal": True,
                  "native_squeeze_equal": True, "executed_output_bytes_equal": True if request["execute"] else None,
                  "execution_evidence": ("all nine independently evaluated circuit outputs equal the same checked native bytes"
                                         if request["execute"] else "native metadata and compiled frame lengths checked; circuit outputs were not evaluated")}
    if not exact(receipt.get("compact_invariants"), invariants):
        raise ValueError("compact invariant evidence differs")
    return receipt


@lru_cache(maxsize=1)
def old_receipts():
    from research.heckefolds.hf07.verify_recorded_run import read_artifact, summarize
    lab = LAB.parent/"hf07"
    metadata = json.loads((lab/"recorded_run.json").read_text())
    files = read_artifact(metadata, lab)
    summarize(metadata, files)
    prefix = metadata["paths"]["results"].rstrip("/")+"/"
    return {entry["request"]: json.loads(files[prefix+entry["receipt"]])
            for entry in json.loads(files[prefix+"suite.json"])["entries"]}


def validate_hf07_baselines(name, receipt):
    previous = old_receipts().get(name)
    if previous is None:
        return
    for arm_name in HF07_CANDIDATES:
        old, current = deepcopy(previous["arms"][arm_name]), deepcopy(receipt["arms"][arm_name])
        for arm in (old, current):
            arm.pop("count_seconds", None)
            arm.pop("execute_seconds", None)
        if not exact(old, current):
            raise ValueError(f"frozen HF07 candidate drift: {name}, {arm_name}")


def validate_plan(public_bytes, plan, receipt):
    public = json.loads(public_bytes)
    if set(public) != {"schema", "statement", "incoming_cursor"} or public["schema"] != "heckefolds.hf08.public-plan-request.v1":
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
    if plan.get("schema") != "heckefolds.hf08.public-plan.v1" or plan.get("request_sha256") != sha256(public_bytes).hexdigest():
        raise ValueError("public plan schema or request digest differs")
    expected = expected_selection({"statement": statement, "binding": {"cursor": cursor}}, receipt["arms"])
    if (not exact(plan.get("selection"), expected) or not exact(plan.get("transcript", {}).get("incoming_cursor"), cursor)
            or plan.get("label") != statement["label"]
            or (plan.get("dimension"), plan.get("transitions"), plan.get("padded_words")) != (d, n, N)):
        raise ValueError("public plan is not bound to its declared public inputs")
    common = ("label", "dimension", "transitions", "padded_words", "active_operator_count", "compiler_pin",
              "whir_semantics_pin", "scope", "constant_policy", "optimization_policy", "transcript",
              "dynamic_input_bits", "canonical_field_input_limbs", "gate_count_semantics", "selection", "temporal_specialization",
              "factor_specialization", "weighted_specialization")
    if set(plan) != set(common) | {"schema", "request_sha256", "planning_inputs", "candidates"}:
        raise ValueError("public plan has unexpected output fields")
    for key in common:
        if not exact(plan.get(key), receipt.get(key)):
            raise ValueError("public plan differs from full component: "+key)
    if plan.get("planning_inputs") != "public statement and incoming cursor only; all challenge and sponge state bits allocated as dynamic wires":
        raise ValueError("public planner input scope differs")
    if not exact(plan.get("temporal_specialization"), expected_specialization(statement)):
        raise ValueError("public plan period evidence differs from the entire statement")
    if not exact(plan.get("weighted_specialization"), weighted_specialization(statement)):
        raise ValueError("weighted public plan specialization differs")
    if not exact(plan.get("factor_specialization"), expected_factor_specialization(statement)):
        raise ValueError("public plan factor evidence differs from the entire statement")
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



def semantic_receipt(receipt):
    result = deepcopy(receipt)
    for arm in result.get("arms", {}).values():
        arm.pop("count_seconds", None)
        arm.pop("execute_seconds", None)
    return result


def validate_twin(receipt, base):
    if not exact(receipt["weighted_specialization"], base["weighted_specialization"]):
        raise ValueError("weighted public specialization changed under dynamic mutation")
    if not exact(receipt["factor_specialization"], base["factor_specialization"]):
        raise ValueError("public factor specialization changed under dynamic input mutation")
    if not exact(receipt["temporal_specialization"], base["temporal_specialization"]):
        raise ValueError("public specialization changed under dynamic input mutation")
    if not exact(receipt["selection"], base["selection"]):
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
    hint = deepcopy(item)
    hint["temporal_specialization"] = {"schedule_period": 1}
    yield "plan_forged_period", hint
    factor = deepcopy(item)
    factor["factor_specialization"] = {"policy": FACTOR_POLICY, "schedule_period": 1}
    yield "plan_forged_factor", factor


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
        raise ValueError("request index differs from fixed HF08 registry")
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
        validate_hf07_baselines(name, receipt)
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
        print(f"HF-08: nine arms and public planner passed {name}; selected {receipt['selection']['selected_arm']}", flush=True)
    base = next(entry["request"] for entry in fixed if entry["file"] == "fixture-high-limbs-d1-n1.json")
    negatives = []
    cases = [("--compare", label, value) for label, value in negative_requests(base)]
    cases.extend(("--plan", label, value) for label, value in public_negative_requests(base))
    with TemporaryDirectory(prefix="hf08-rejections-") as temp:
        for command, label, value in cases:
            path = Path(temp)/(label+".json")
            path.write_bytes(json_bytes(value))
            run = subprocess.run([binary, command, str(path), str(Path(temp)/"out.json")], capture_output=True, text=True, timeout=90)
            require_controlled_rejection(run.returncode, run.stderr.strip())
            negatives.append({"case": label, "exit_code": run.returncode, "stderr": run.stderr.strip()[-2000:]})
    suite = {"schema": "heckefolds.hf08.circuit-suite.v1", "entries": entries,
             "public_twins_checked": twins, "fixture_rejections": negatives,
             "rejection_scope": "malformed-input and stale-oracle harness checks; excludes WHIR forgery testing"}
    (args.output/"suite.json").write_bytes(json_bytes(suite))
    print(f"HF-08: {len(entries)} nine-arm fixtures, {len(entries)} public plans, "
          f"{len(twins)} dynamic twins and {len(negatives)} controlled rejections passed")


if __name__ == "__main__":
    main()
