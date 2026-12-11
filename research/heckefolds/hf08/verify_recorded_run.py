"""Validate the complete HF-08 artifact and derive its factor-selection table."""

import argparse
from collections import Counter
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import zipfile

from research.heckefolds.hf04.prepare_requests import json_bytes
from research.heckefolds.hf08.prepare_requests import registry
from research.heckefolds.hf08.run_suite import (
    public_request, require_controlled_rejection, semantic_receipt,
    validate_hf07_baselines, validate_plan, validate_receipt,
)


LAB = Path(__file__).resolve().parent
MAX_ARCHIVE_MEMBERS = 1024
MAX_COMPRESSED_BYTES = 16 * 1024 * 1024
MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
FROZEN_ARMS = (
    "compact_dense_sparse", "compact_dense_tensor",
    "compact_tensor_sparse", "compact_tensor_tensor",
    "compact_interval_sparse", "compact_periodic_sparse",
    "compact_periodic_operator_sparse", "compact_periodic_b_sparse",
)
NEW_ARMS = ("compact_weighted_b_sparse",)
ALL_ARMS = FROZEN_ARMS + NEW_ARMS
NEGATIVE_CASES = {
    "stale_residual_mle", "stale_boundary_mle", "stale_dense_claims_digest",
    "stale_structured_claims_digest", "stale_dense_squeeze",
    "stale_structured_squeeze", "invalid_cursor", "noncanonical_challenge",
    "changed_retained_state", "plan_extra_dynamic", "plan_invalid_cursor",
    "plan_noncanonical_public", "plan_forged_period", "plan_forged_factor",
}


@lru_cache(maxsize=2)
def _registry_snapshot(factory):
    # Cache immutable bytes; each consumer receives a fresh decoded structure.
    # The generator is a cache key so isolated tests can supply a small registry.
    return json_bytes(factory())


def _basename(value):
    if (not isinstance(value, str) or not value or value in (".", "..")
            or PurePosixPath(value).name != value or "\\" in value):
        raise ValueError("artifact and manifest filenames must be basenames")
    return value


def _member_path(value):
    if not isinstance(value, str) or not value:
        raise ValueError("archive path must be a nonempty canonical POSIX path")
    member = PurePosixPath(value)
    if (member.is_absolute() or ".." in member.parts or "\\" in value
            or member.as_posix() != value or value == "."):
        raise ValueError("unsafe archive member path")
    return value


def read_artifact(metadata, lab=LAB):
    artifact = metadata["artifact"]
    name = _basename(artifact["file"])
    path = lab / name
    if path.stat().st_size > MAX_COMPRESSED_BYTES:
        raise ValueError("compressed artifact exceeds the bounded format")
    raw = path.read_bytes()
    if (type(artifact["bytes"]) is not int or len(raw) != artifact["bytes"]
            or sha256(raw).hexdigest() != artifact["sha256"]):
        raise ValueError("recorded Actions artifact length or SHA256 mismatch")
    files = {}
    with zipfile.ZipFile(path) as archive:
        infos = archive.infolist()
        if (len(infos) > MAX_ARCHIVE_MEMBERS
                or sum(info.file_size for info in infos) > MAX_UNCOMPRESSED_BYTES):
            raise ValueError("artifact aggregate size or member count exceeds bound")
        normalized_names = set()
        for info in infos:
            spelling = info.filename[:-1] if info.is_dir() else info.filename
            member = _member_path(spelling)
            if member in normalized_names:
                raise ValueError("duplicate or aliased artifact member")
            normalized_names.add(member)
            if info.is_dir():
                continue
            if info.file_size > MAX_MEMBER_BYTES:
                raise ValueError("oversized artifact member")
            files[member] = archive.read(info)
    return files


def _expected_entries(records):
    entries = []
    for item in records:
        name = _basename(item["file"])
        if not name.endswith(".json"):
            raise ValueError("registered request filename must end in .json")
        stem = name[:-5]
        entries.append({
            "request": name,
            "receipt": stem + ".receipt.json",
            "public_request": stem + ".public.json",
            "plan": stem + ".plan.json",
            "execute": item["request"]["execute"],
            "category": item["category"],
            "twin_of": item.get("twin_of"),
        })
    return entries


def _registered_archive(metadata, files):
    """Bind every artifact path to independently regenerated registry bytes."""
    if metadata.get("schema") != "heckefolds.hf08.recorded-run.v1":
        raise ValueError("unsupported recorded-run schema")
    records = json.loads(_registry_snapshot(registry))
    names = [item["file"] for item in records]
    if not names or len(set(names)) != len(names):
        raise ValueError("registered request filenames must be nonempty and unique")
    expected_requests = {item["file"]: json_bytes(item["request"]) for item in records}
    expected_index = [{
        "file": item["file"],
        "sha256": sha256(expected_requests[item["file"]]).hexdigest(),
        "execute": item["request"]["execute"],
        "category": item["category"],
        "twin_of": item.get("twin_of"),
    } for item in records]
    paths = metadata["paths"]
    if set(paths) != {"requests", "results", "cargo_lock", "environment"}:
        raise ValueError("recorded path manifest differs")
    paths = {kind: _member_path(value) for kind, value in paths.items()}
    request_prefix = paths["requests"] + "/"
    receipt_prefix = paths["results"] + "/"
    if files.get(request_prefix + "index.json") != json_bytes(expected_index):
        raise ValueError("recorded request index differs from independently regenerated registry")
    expected_entries = _expected_entries(records)
    suite = json.loads(files[receipt_prefix + "suite.json"])
    if suite.get("schema") != "heckefolds.hf08.circuit-suite.v1":
        raise ValueError("unsupported circuit suite schema")
    # Canonical JSON comparison preserves the distinction between 1 and true.
    if json_bytes(suite.get("entries")) != json_bytes(expected_entries):
        raise ValueError("suite entries differ from the exact registered manifest")
    expected_members = {
        request_prefix + "index.json", receipt_prefix + "suite.json",
        paths["environment"], paths["cargo_lock"],
    }
    for item, entry in zip(records, expected_entries):
        expected_members.add(request_prefix + item["file"])
        for kind in ("receipt", "public_request", "plan"):
            expected_members.add(receipt_prefix + entry[kind])
    if len(expected_members) != 4 * len(records) + 4:
        raise ValueError("artifact manifest contains colliding paths")
    if set(files) != expected_members:
        missing = sorted(expected_members - set(files))
        extra = sorted(set(files) - expected_members)
        raise ValueError(f"artifact file set differs: missing={missing}, extra={extra}")
    for item, entry in zip(records, expected_entries):
        if files[request_prefix + item["file"]] != expected_requests[item["file"]]:
            raise ValueError("recorded input differs from independently regenerated request")
        expected_public = json_bytes(public_request(item["request"]))
        if files[receipt_prefix + entry["public_request"]] != expected_public:
            raise ValueError("public-plan input differs from the registered public statement and cursor")
    return records, expected_entries, paths, suite


def _decomposition(receipt):
    stages = {name: {stage["stage"]: {kind: stage[kind] for kind in ("nonfree", "free")}
                     for stage in receipt["arms"][name]["stages"]}
              for name in ALL_ARMS}
    for stage in ("input_canonicality", "adjoints", "boundary_claim"):
        if any(stages[name][stage] != stages["compact_tensor_sparse"][stage] for name in ALL_ARMS):
            raise ValueError("shared canonicality, adjoint, or boundary-claim cost differs")
    for name in FROZEN_ARMS[:4]:
        residual = "compact_dense_sparse" if name.startswith("compact_dense_") else "compact_tensor_tensor"
        boundary = "compact_dense_sparse" if name.endswith("_sparse") else "compact_tensor_tensor"
        for stage in stages[name]:
            if stage == "fixture_output_checks":
                continue
            source = residual if stage in ("form_construction", "residual_mle") else (
                boundary if stage == "boundary_mle" else "compact_tensor_tensor")
            if stages[name][stage] != stages[source][stage]:
                raise ValueError("compact stage cost differs from the frozen baseline decomposition")
    for name in ALL_ARMS[4:]:
        for stage in stages[name]:
            if stage not in ("residual_mle", "fixture_output_checks"):
                if stages[name][stage] != stages["compact_tensor_sparse"][stage]:
                    raise ValueError("temporal optimization changed a shared component stage")
    specialization = receipt["temporal_specialization"]
    if specialization["eligible"] is False:
        if stages["compact_periodic_sparse"] != stages["compact_interval_sparse"]:
            raise ValueError("ineligible periodic candidate differs from exact interval fallback")
    for name in NEW_ARMS:
        delegate = receipt["weighted_specialization"]["delegated_to"]
        if delegate is not None:
            if delegate not in ("compact_interval_sparse", "compact_periodic_sparse"):
                raise ValueError("weighted candidate declares an invalid frozen delegate")
            if stages[name] != stages[delegate]:
                raise ValueError("weighted candidate differs from its declared frozen delegate")
    return stages


def _verify_twins(records, receipts, suite):
    by_name = {item["file"]: item for item in records}
    expected = []
    for item in records:
        base_name = item.get("twin_of")
        if base_name is None:
            continue
        if base_name not in by_name or base_name == item["file"]:
            raise ValueError("public twin refers to an absent or identical request")
        request, base = item["request"], by_name[base_name]["request"]
        if public_request(request) != public_request(base):
            raise ValueError("public twin changed the public statement or cursor")
        if (request["challenges"] == base["challenges"]
                and request["binding"]["incoming_state_hex"] == base["binding"]["incoming_state_hex"]):
            raise ValueError("public twin must vary dynamic inputs")
        receipt, previous = receipts[item["file"]], receipts[base_name]
        if receipt["selection"] != previous["selection"]:
            raise ValueError("public twin changed selection or candidate costs")
        if receipt["temporal_specialization"] != previous["temporal_specialization"]:
            raise ValueError("public twin changed temporal specialization")
        if receipt["weighted_specialization"] != previous["weighted_specialization"]:
            raise ValueError("public twin changed weighted specialization")
        if receipt["factor_specialization"] != previous["factor_specialization"]:
            raise ValueError("public twin changed independent factor specialization")
        if receipt["factor_delegation_identity_checked"] != previous["factor_delegation_identity_checked"]:
            raise ValueError("public twin changed delegation identity evidence")
        for name in ALL_ARMS:
            arm, earlier = receipt["arms"][name], previous["arms"][name]
            if arm["component_gate_counts"] != earlier["component_gate_counts"]:
                raise ValueError("public twin changed component gate counts")
            current_stages = [stage for stage in arm["stages"] if stage["stage"] != "fixture_output_checks"]
            earlier_stages = [stage for stage in earlier["stages"] if stage["stage"] != "fixture_output_checks"]
            if current_stages != earlier_stages:
                raise ValueError("public twin changed a component stage")
        expected.append({"request": item["file"], "base": base_name,
                         "public_key_sha256": receipt["selection"]["public_key_sha256"]})
    if json_bytes(suite.get("public_twins_checked")) != json_bytes(expected):
        raise ValueError("public twin evidence manifest differs")
    return expected


def _check_rejections(suite):
    negatives = suite.get("fixture_rejections", [])
    if len(negatives) != len(NEGATIVE_CASES) or {case["case"] for case in negatives} != NEGATIVE_CASES:
        raise ValueError("component harness rejection set differs")
    for case in negatives:
        require_controlled_rejection(case["exit_code"], case["stderr"])
    return negatives


def _check_lock(metadata, files, paths):
    lock = files[paths["cargo_lock"]]
    if sha256(lock).hexdigest() != metadata["cargo_lock_sha256"]:
        raise ValueError("pinned dependency lock differs")
    if lock != (LAB / "circuit_adapter/Cargo.lock").read_bytes():
        raise ValueError("published Cargo.lock differs from measured dependency lock")


def factor_class(profile):
    """Name the independently verified public structure for result grouping."""
    has_schedule = profile["schedule_period"] is not None
    has_b = profile["b_period"] is not None
    if profile["b_all_zero"]:
        return "zero_b_periodic_operator" if has_schedule else "zero_b_aperiodic_operator"
    if has_schedule and has_b:
        return "both_periodic_nonzero_b"
    if has_schedule:
        return "periodic_operator_only"
    if has_b:
        return "periodic_b_only"
    return "neither_periodic"


def summarize(metadata, files):
    records, entries, paths, suite = _registered_archive(metadata, files)
    negatives = _check_rejections(suite)
    _check_lock(metadata, files, paths)
    request_prefix, receipt_prefix = paths["requests"] + "/", paths["results"] + "/"
    rows, receipts = [], {}
    for item, entry in zip(records, entries):
        name, request = item["file"], item["request"]
        payload = files[request_prefix + name]
        receipt = validate_receipt(payload, json.loads(files[receipt_prefix + entry["receipt"]]))
        validate_hf07_baselines(name, receipt)
        validate_plan(files[receipt_prefix + entry["public_request"]],
                      json.loads(files[receipt_prefix + entry["plan"]]), receipt)
        receipts[name] = receipt
        stages = _decomposition(receipt)
        component = {
            mode: {kind: receipt["arms"][mode]["gate_counts"][kind]
                   - stages[mode]["fixture_output_checks"][kind] for kind in ("nonfree", "free")}
            for mode in ALL_ARMS
        }
        cursor = request["binding"]["cursor"]
        permutations = {}
        for mode in ALL_ARMS:
            length = receipt["arms"][mode]["claims_bytes"]
            permutations[mode] = {
                "fixture_cursor": (cursor + length) // 168 + 1,
                "minimum_any_cursor": length // 168 + 1,
                "maximum_any_cursor": (167 + length) // 168 + 1,
            }
            if stages[mode]["claims_absorption"]["nonfree"] != 19200 * permutations[mode]["fixture_cursor"]:
                raise ValueError("Keccak nonfree count differs from exact round/block formula")
        selected = receipt["selection"]["selected_arm"]
        selected_counts = component[selected]
        best_old = min(enumerate(FROZEN_ARMS), key=lambda pair: (
            component[pair[1]]["nonfree"], component[pair[1]]["free"], pair[0]))[1]
        best_old_counts = component[best_old]
        if (selected_counts["nonfree"], selected_counts["free"]) > (
                best_old_counts["nonfree"], best_old_counts["free"]):
            raise ValueError("selected candidate is worse than a retained frozen candidate")
        interval = component["compact_interval_sparse"]
        periodic = component["compact_periodic_sparse"]
        factors = receipt["factor_specialization"]
        rows.append({
            "request": name, "label": receipt["label"], "category": item["category"],
            "twin_of": item.get("twin_of"), "fixture_kind": request["fixture_kind"],
            "dimension": receipt["dimension"], "transitions": receipt["transitions"],
            "padded_words": receipt["padded_words"], "active_operator_count": receipt["active_operator_count"],
            "executed": request["execute"], "incoming_cursor": cursor,
            "temporal_specialization": receipt["temporal_specialization"],
            "factor_specialization": factors,
            "weighted_specialization": receipt["weighted_specialization"],
            "weighted_delegation_identity_checked": receipt["weighted_delegation_identity_checked"],
            "factor_eligibility_class": factor_class(factors),
            "factor_delegation_identity_checked": receipt["factor_delegation_identity_checked"],
            "selected_arm": selected,
            "selection_public_key_sha256": receipt["selection"]["public_key_sha256"],
            "selected_component_gates": selected_counts,
            "best_hf07_arm": best_old,
            "best_hf07_component_gates": best_old_counts,
            "component_gates": component, "stages": stages,
            "claims_bytes": {mode: receipt["arms"][mode]["claims_bytes"] for mode in ALL_ARMS},
            "keccak_permutations": permutations,
            "nonfree_saved_vs_best_hf07": best_old_counts["nonfree"] - selected_counts["nonfree"],
            "free_saved_vs_best_hf07": best_old_counts["free"] - selected_counts["free"],
            "nonfree_ratio_best_hf07_over_selected": best_old_counts["nonfree"] / selected_counts["nonfree"],
            "interval_nonfree_saved_vs_best_hf07": best_old_counts["nonfree"] - interval["nonfree"],
            "periodic_nonfree_saved_vs_interval": interval["nonfree"] - periodic["nonfree"],
            "new_arm_nonfree_saved_vs_best_hf07": {
                name: best_old_counts["nonfree"] - component[name]["nonfree"] for name in NEW_ARMS},
            "new_arm_free_saved_vs_best_hf07": {
                name: best_old_counts["free"] - component[name]["free"] for name in NEW_ARMS},
            "counter_seconds": {mode: receipt["arms"][mode]["count_seconds"] for mode in ALL_ARMS},
        })
    twins = _verify_twins(records, receipts, suite)
    executed = sum(item["request"]["execute"] is True for item in records)
    grid = [row for row in rows if row["fixture_kind"] == "hf03_shape"]
    eligible = sum(row["temporal_specialization"]["eligible"] is True for row in rows)
    return {
        "schema": "heckefolds.hf08.circuit-summary.v1",
        "source_commit": metadata["source_commit"], "workflow_run_id": metadata["workflow_run_id"],
        "artifact_sha256": metadata["artifact"]["sha256"],
        "registered_requests": len(records), "paired_shapes": len(grid),
        "counted_query_arms": len(ALL_ARMS) * len(records), "executed_requests": executed,
        "executed_query_arms": len(ALL_ARMS) * executed, "public_plan_queries": len(records),
        "planned_candidate_circuits": len(ALL_ARMS) * len(records), "fixture_rejections": len(negatives),
        "public_twins_checked": len(twins),
        "category_counts": dict(sorted(Counter(item["category"] for item in records).items())),
        "selected_arm_counts": dict(sorted(Counter(row["selected_arm"] for row in rows).items())),
        "best_hf07_arm_counts": dict(sorted(Counter(row["best_hf07_arm"] for row in rows).items())),
        "factor_eligibility_counts": dict(sorted(Counter(row["factor_eligibility_class"] for row in rows).items())),
        "factor_delegation_counts": {
            name: dict(sorted(Counter(
                row["weighted_specialization"]["delegated_to"] or "weighted_evaluation"
                for row in rows).items())) for name in NEW_ARMS},
        "new_candidate_comparison_counts": {
            name: {
                "lower_nonfree_than_best_hf07": sum(row["new_arm_nonfree_saved_vs_best_hf07"][name] > 0 for row in rows),
                "equal_nonfree_to_best_hf07": sum(row["new_arm_nonfree_saved_vs_best_hf07"][name] == 0 for row in rows),
                "higher_nonfree_than_best_hf07": sum(row["new_arm_nonfree_saved_vs_best_hf07"][name] < 0 for row in rows),
            } for name in NEW_ARMS},
        "periodic_eligible_requests": eligible,
        "periodic_fallback_requests": len(rows) - eligible,
        "selected_lower_nonfree_than_hf07_fixtures": sum(row["nonfree_saved_vs_best_hf07"] > 0 for row in rows),
        "selected_equal_nonfree_to_hf07_fixtures": sum(row["nonfree_saved_vs_best_hf07"] == 0 for row in rows),
        "selected_higher_nonfree_than_hf07_fixtures": sum(row["nonfree_saved_vs_best_hf07"] < 0 for row in rows),
        "selected_better_lexicographic_than_hf07_fixtures": sum(
            (row["selected_component_gates"]["nonfree"], row["selected_component_gates"]["free"])
            < (row["best_hf07_component_gates"]["nonfree"], row["best_hf07_component_gates"]["free"])
            for row in rows),
        "periodic_lower_nonfree_than_interval_fixtures": sum(row["periodic_nonfree_saved_vs_interval"] > 0 for row in rows),
        "periodic_equal_nonfree_to_interval_fixtures": sum(row["periodic_nonfree_saved_vs_interval"] == 0 for row in rows),
        "periodic_higher_nonfree_than_interval_fixtures": sum(row["periodic_nonfree_saved_vs_interval"] < 0 for row in rows),
        "minimum_nonfree_ratio_best_hf07_over_selected": min(row["nonfree_ratio_best_hf07_over_selected"] for row in rows),
        "maximum_nonfree_ratio_best_hf07_over_selected": max(row["nonfree_ratio_best_hf07_over_selected"] for row in rows),
        "grid_minimum_nonfree_ratio_best_hf07_over_selected": min((row["nonfree_ratio_best_hf07_over_selected"] for row in grid), default=None),
        "grid_maximum_nonfree_ratio_best_hf07_over_selected": max((row["nonfree_ratio_best_hf07_over_selected"] for row in grid), default=None),
        "component_scope": "emitted gates for canonical input checks, adjoints, boundary claim, form construction, both MLEs, exact HF03 structured Claims absorption and raw 120-byte squeeze; fixture comparator excluded; independent factor optimization selected only from public statement and cursor",
        "rows": sorted(rows, key=lambda row: row["request"]),
    }


def compare_results(metadata, files, directory):
    """Validate fresh evidence before comparing deterministic receipt fields."""
    records, entries, paths, suite = _registered_archive(metadata, files)
    _check_rejections(suite)
    _check_lock(metadata, files, paths)
    prefix, request_prefix = paths["results"] + "/", paths["requests"] + "/"
    expected_names = {"suite.json"}
    for entry in entries:
        expected_names.update(entry[kind] for kind in ("receipt", "public_request", "plan"))
    if {path.name for path in directory.iterdir()} != expected_names or any(not (directory / name).is_file() for name in expected_names):
        raise ValueError("fresh result file set differs from registered manifest")
    current_suite = json.loads((directory / "suite.json").read_bytes())
    if json_bytes(current_suite) != json_bytes(suite):
        raise ValueError("fresh suite evidence differs from the recorded suite")
    current_receipts = {}
    for item, entry in zip(records, entries):
        payload = files[request_prefix + item["file"]]
        previous = validate_receipt(payload, json.loads(files[prefix + entry["receipt"]]))
        current = validate_receipt(payload, json.loads((directory / entry["receipt"]).read_bytes()))
        validate_hf07_baselines(item["file"], current)
        current_receipts[item["file"]] = current
        if semantic_receipt(previous) != semantic_receipt(current):
            raise ValueError(f"fresh circuit receipt differs: {entry['receipt']}")
        public_bytes = (directory / entry["public_request"]).read_bytes()
        if public_bytes != files[prefix + entry["public_request"]]:
            raise ValueError(f"fresh public-plan input differs: {entry['public_request']}")
        previous_plan = json.loads(files[prefix + entry["plan"]])
        current_plan = json.loads((directory / entry["plan"]).read_bytes())
        validate_plan(public_bytes, previous_plan, previous)
        validate_plan(public_bytes, current_plan, current)
        if previous_plan != current_plan:
            raise ValueError(f"fresh public plan differs: {entry['plan']}")
    _verify_twins(records, current_receipts, current_suite)


def _extract(files, destination):
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()
    for name, content in files.items():
        path = root / _member_path(name)
        if not path.resolve().is_relative_to(root):
            raise ValueError("existing extraction path escapes destination")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check-summary", type=Path)
    parser.add_argument("--write-summary", type=Path)
    parser.add_argument("--extract", type=Path)
    parser.add_argument("--compare-results", type=Path)
    args = parser.parse_args()
    metadata = json.loads((LAB / "recorded_run.json").read_text())
    files = read_artifact(metadata)
    summary = summarize(metadata, files)
    if args.check_summary and args.check_summary.read_bytes() != json_bytes(summary):
        raise SystemExit("HF-08 recorded summary differs")
    if args.write_summary:
        args.write_summary.write_bytes(json_bytes(summary))
    if args.extract:
        _extract(files, args.extract)
    if args.compare_results:
        compare_results(metadata, files, args.compare_results)
    print(f"HF-08 verified {summary['counted_query_arms']} counted arms, "
          f"{summary['executed_query_arms']} executed query arms, "
          f"{summary['public_plan_queries']} public plans, and "
          f"{summary['fixture_rejections']} harness rejections")


if __name__ == "__main__":
    main()
