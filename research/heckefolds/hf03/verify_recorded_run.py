"""Check the pinned native experiment, recompute paired statistics, and extract."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
import math
from pathlib import Path, PurePosixPath
import zipfile

from research.heckefolds.hf03.prepare_requests import requests


HERE = Path(__file__).resolve().parent
MODES = ("dense", "structured")
STAGES = ("full_seconds", "initialize_seconds", "compile_queries_seconds",
          "backend_protocol_seconds", "deferred_mle_seconds", "eof_seconds",
          "standalone_query_encoding_seconds")


def sha(data):
    return sha256(data).hexdigest()


def public_encoding(statement):
    ordered = {key: statement[key] for key in
               ("label", "operators", "schedule", "b", "initial0", "initial1", "terminal")}
    data = json.dumps(ordered, separators=(",", ":"), ensure_ascii=False).encode()
    return b"heckefolds/hf03/public-statement/v1" + len(data).to_bytes(8, "little") + data


def distribution(values):
    if len(values) != 31 or any(not math.isfinite(v) or v < 0 for v in values):
        raise ValueError("expected 31 finite nonnegative timing observations")
    ordered = sorted(values)
    return {"samples": 31, "min": ordered[0], "max": ordered[-1],
            "median": ordered[15], "mean": sum(ordered) / 31,
            "p10": ordered[3], "p90": ordered[27]}


def same_statistics(actual, expected):
    if set(actual) != set(expected):
        return False
    return all(math.isclose(actual[key], expected[key], rel_tol=1e-12, abs_tol=1e-15)
               for key in expected)


def basename(name):
    if not isinstance(name, str) or PurePosixPath(name).name != name or "\\" in name:
        raise ValueError("artifact reference must be a basename")
    return name


def validate(manifest, archive_path=None, extract=None):
    archive_path = archive_path or HERE / basename(manifest["archive_name"])
    raw = archive_path.read_bytes()
    if sha(raw) != manifest["archive_sha256"] or len(raw) != manifest["archive_bytes"]:
        raise ValueError("recorded Actions artifact length or SHA-256 mismatch")
    files = {}
    with zipfile.ZipFile(BytesIO(raw)) as archive:
        entries = archive.infolist()
        if len(entries) > 1000 or sum(e.file_size for e in entries) > 128 * 1024 * 1024:
            raise ValueError("artifact exceeds the recorded experiment bounds")
        for entry in entries:
            if entry.is_dir():
                continue
            name = PurePosixPath(entry.filename)
            if (name.is_absolute() or ".." in name.parts or "\\" in entry.filename
                    or entry.file_size > 16 * 1024 * 1024 or entry.filename in files):
                raise ValueError("unsafe or duplicate artifact member")
            files[entry.filename] = archive.read(entry)
    request_prefix, result_prefix = "tmp/hf03-requests/", "tmp/hf03-results/"
    expected_requests = {r["statement"]["label"] + ".json": r for r in requests()}
    actual_names = {PurePosixPath(name).name for name in files
                    if name.startswith(request_prefix) and name.endswith(".json")}
    if actual_names != set(expected_requests):
        raise ValueError("artifact request coverage differs from the registered suite")
    rows, payload_checks, negative_checks = [], 0, 0
    for request_name, regenerated in sorted(expected_requests.items()):
        request = json.loads(files[request_prefix + request_name])
        if request != regenerated:
            raise ValueError("recorded request does not regenerate exactly")
        statement = request["statement"]
        label = statement["label"]
        comparison = json.loads(files[result_prefix + label + ".comparison.json"])
        encoded = public_encoding(statement)
        statement_hash = sha(encoded)
        if (comparison["schema"] != "heckefolds.hf03.whir-comparison.v1"
                or comparison["public_encoding_sha256"] != statement_hash
                or comparison["matched_outer_challenges"] is not True):
            raise ValueError("comparison public binding failed")
        arm_files = comparison["arm_receipt_files"]
        if set(arm_files) != set(MODES) or len({basename(name) for name in arm_files.values()}) != 2:
            raise ValueError("comparison must preserve two distinct registered arm receipts")
        benchmark = comparison["verifier_benchmark"]
        samples = benchmark["paired_samples"]
        if benchmark["warmups_per_arm"] != 2 or benchmark["measured_samples_per_arm"] != 31 or len(samples) != 31:
            raise ValueError("timing coverage differs from the experiment contract")
        arms = {}
        for mode in MODES:
            receipt_name = basename(arm_files[mode])
            receipt = json.loads(files[result_prefix + receipt_name])
            if receipt != comparison["arms"][mode] or receipt["form_mode"] != mode:
                raise ValueError("embedded and standalone arm receipts disagree")
            if (receipt["honest"] != {"verifier_outcome": "accepted", "residual_is_zero": True,
                                     "boundary_matches": True}
                    or receipt["all_negative_tests_rejected"] is not True
                    or receipt["invalid_trace_residual_is_zero"] is not False):
                raise ValueError("honest or invalid-trace gate failed")
            negatives = receipt["negative_tests"]
            if len(negatives) != 7 or any(v != "rejected" for v in negatives.values()):
                raise ValueError("seven strict negative outcomes are required for every arm")
            negative_checks += len(negatives)
            if (receipt["statement"]["public_encoding_sha256"] != statement_hash
                    or receipt["statement"]["public_encoding_bytes"] != len(encoded)
                    or receipt["queries"]["linear_claim_count"] != 2):
                raise ValueError("arm public statement or claim count differs")
            for stem, size_key in (("narg", "narg_bytes"), ("hints", "hint_bytes")):
                filename = basename(receipt["proof"][stem + "_file"])
                expected_name = str(PurePosixPath(receipt_name).with_suffix("." + stem + ".bin"))
                if filename != expected_name:
                    raise ValueError("proof parts must be adjacent to their arm receipt")
                payload = files[result_prefix + filename]
                if len(payload) != receipt["proof"][size_key] or sha(payload) != receipt["proof"][stem + "_sha256"]:
                    raise ValueError("proof payload bytes failed length or digest check")
                payload_checks += 1
            if receipt["proof"]["total_bytes"] != receipt["proof"]["narg_bytes"] + receipt["proof"]["hint_bytes"]:
                raise ValueError("complete proof size differs from the two payloads")
            reconstructed = {stage: distribution([sample[mode][stage] for sample in samples]) for stage in STAGES}
            for stage in STAGES:
                if (not same_statistics(benchmark[mode][stage], reconstructed[stage])
                        or not same_statistics(receipt["verifier_benchmark_summary"][stage], reconstructed[stage])):
                    raise ValueError("timing summary does not match the raw paired samples")
            arms[mode] = {
                "proof_bytes": receipt["proof"]["total_bytes"],
                "narg_bytes": receipt["proof"]["narg_bytes"],
                "hint_bytes": receipt["proof"]["hint_bytes"],
                "encoded_linear_form_bytes": receipt["queries"]["encoded_linear_form_bytes"],
                "form_accounting": receipt["queries"]["form_accounting"],
                "backend_hash_invocations": receipt["backend_hash_invocations"],
                "outer_challenges_sha256": receipt["queries"]["outer_challenges_sha256"],
                "timing_distribution_seconds": reconstructed,
                "total_prover_seconds_single_sample": receipt["timings_seconds"]["total_prover_including_form_processing"],
            }
        for i, sample in enumerate(samples):
            expected_order = ["dense", "structured"] if i % 2 == 0 else ["structured", "dense"]
            if sample["iteration"] != i or sample["order"] != expected_order:
                raise ValueError("measured pairing order differs from the contract")
            for mode in MODES:
                if (sample[mode]["outer_challenges_sha256"] != arms[mode]["outer_challenges_sha256"]
                        or sample[mode]["encoded_linear_form_bytes"] != arms[mode]["encoded_linear_form_bytes"]):
                    raise ValueError("paired sample descriptor differs from its recorded arm")
        if arms["dense"]["outer_challenges_sha256"] != arms["structured"]["outer_challenges_sha256"]:
            raise ValueError("outer challenges differ across form modes")
        ratios = [s["dense"]["full_seconds"] / s["structured"]["full_seconds"] for s in samples]
        family, d, n = label.rsplit("-", 2)
        rows.append({"label": label, "family": family, "state_dimension": int(d[1:]),
                     "transitions": int(n[1:]), "public_statement_sha256": statement_hash,
                     "arms": arms, "paired_full_verifier_speedup": distribution(ratios),
                     "ratio_of_full_verifier_medians": arms["dense"]["timing_distribution_seconds"]["full_seconds"]["median"]
                     / arms["structured"]["timing_distribution_seconds"]["full_seconds"]["median"]})
    locks = [data for name, data in files.items() if PurePosixPath(name).name == "Cargo.lock"]
    if len(locks) != 1 or locks[0] != (HERE / "whir_adapter/Cargo.lock").read_bytes():
        raise ValueError("recorded dependency lock differs from the checked-in lock")
    if extract is not None:
        extract.mkdir(parents=True, exist_ok=True)
        for name, data in files.items():
            destination = extract.joinpath(*PurePosixPath(name).parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
    return {
        "schema": "heckefolds.hf03.recorded-backend-summary.v1", "provenance": manifest,
        "statements": len(rows), "honest_proofs": 2 * len(rows),
        "negative_rejections": negative_checks, "proof_payload_hash_checks": payload_checks,
        "measured_verifier_calls": 62 * len(rows), "rows": rows,
        "environment_text": files["tmp/hf03-environment.txt"].decode(),
        "native_replay_scope": "this script verifies provenance, bytes and arithmetic summaries; native WHIR replay is a separate CI gate",
        "statistical_scope": "31 paired repetitions of fixed proof bytes per case on one runner; descriptive timing distribution",
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=HERE / "recorded_run.json")
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--extract", type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--output-summary", type=Path)
    group.add_argument("--check-summary", type=Path)
    args = parser.parse_args()
    result = validate(json.loads(args.manifest.read_text()), args.archive, args.extract)
    if args.output_summary:
        args.output_summary.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    if args.check_summary and json.loads(args.check_summary.read_text()) != result:
        raise SystemExit("HF-03 recorded backend summary mismatch")
    print(f"HF-03: checked {result['statements']} pairs, {result['proof_payload_hash_checks']} proof parts, "
          f"{result['negative_rejections']} negative outcomes and {result['measured_verifier_calls']} timing samples")


if __name__ == "__main__":
    main()
