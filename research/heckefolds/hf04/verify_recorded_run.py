"""Verify the preserved Actions artifact and derive the HF-04 result table."""

import argparse
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import zipfile

from research.heckefolds.hf04.prepare_requests import json_bytes, requests
from research.heckefolds.hf04.run_suite import require_controlled_rejection, semantic_receipt, validate_receipt


LAB = Path(__file__).resolve().parent
MAX_ARCHIVE_MEMBERS = 256
MAX_UNCOMPRESSED_BYTES = 64*1024*1024


def read_artifact(metadata, lab=LAB):
    artifact = metadata["artifact"]
    name = artifact["file"]
    if not isinstance(name, str) or not name or Path(name).name != name or "\\" in name:
        raise ValueError("artifact filename must be a basename")
    path = lab / name
    if path.stat().st_size > 16*1024*1024:
        raise ValueError("compressed artifact exceeds the bounded format")
    raw = path.read_bytes()
    if len(raw) != artifact["bytes"] or sha256(raw).hexdigest() != artifact["sha256"]:
        raise ValueError("recorded Actions artifact length or SHA256 mismatch")
    files = {}
    with zipfile.ZipFile(path) as archive:
        infos = archive.infolist()
        if len(infos) > MAX_ARCHIVE_MEMBERS or sum(info.file_size for info in infos) > MAX_UNCOMPRESSED_BYTES:
            raise ValueError("artifact aggregate size or member count exceeds bound")
        normalized_names = set()
        for info in infos:
            member = PurePosixPath(info.filename)
            spelling = info.filename.rstrip("/") if info.is_dir() else info.filename
            if (not spelling or member.is_absolute() or ".." in member.parts or "\\" in info.filename
                    or member.as_posix() != spelling or member.as_posix() in normalized_names):
                raise ValueError("unsafe artifact member path")
            normalized_names.add(member.as_posix())
            if info.is_dir():
                continue
            if info.filename in files or info.file_size > 32*1024*1024:
                raise ValueError("duplicate or oversized artifact member")
            files[info.filename] = archive.read(info)
    return files


def summarize(metadata, files):
    expected_requests = {request["statement"]["label"]+".json": json_bytes(request)
                         for request in requests()}
    request_prefix = metadata["paths"]["requests"].rstrip("/") + "/"
    receipt_prefix = metadata["paths"]["results"].rstrip("/") + "/"
    index = json.loads(files[request_prefix + "index.json"])
    suite = json.loads(files[receipt_prefix + "suite.json"])
    if suite.get("schema") != "heckefolds.hf04.circuit-suite.v1":
        raise ValueError("unsupported circuit suite schema")
    if len(index) != 32 or len(suite["entries"]) != 32:
        raise ValueError("expected 27 registered shapes and five execution fixtures")
    names = {entry["file"] for entry in index}
    if len(names) != 32 or names != set(expected_requests):
        raise ValueError("registered request set differs")
    pairs = {entry["request"]: entry for entry in suite["entries"]}
    if set(pairs) != names:
        raise ValueError("paired receipt index differs from request set")
    if len({entry["receipt"] for entry in pairs.values()}) != 32:
        raise ValueError("receipts must be distinct per request")
    rows, executed = [], 0
    for entry in index:
        name = entry["file"]
        payload = files[request_prefix + name]
        if sha256(payload).hexdigest() != entry["sha256"]:
            raise ValueError("request index checksum differs")
        if payload != expected_requests[name]:
            raise ValueError("recorded input differs from independently regenerated request")
        request = json.loads(payload)
        pair = pairs[name]
        if pair["execute"] is not request["execute"] or entry["execute"] is not request["execute"]:
            raise ValueError("execution selection differs")
        receipt_name = pair["receipt"]
        if PurePosixPath(receipt_name).name != receipt_name or "\\" in receipt_name:
            raise ValueError("receipt filename must be a basename")
        receipt = validate_receipt(payload, json.loads(files[receipt_prefix+receipt_name]))
        stages = {mode: {x["stage"]: {kind: x[kind] for kind in ("nonfree", "free")}
                         for x in arm["stages"]} for mode, arm in receipt["arms"].items()}
        included = {mode: {kind: arm["gate_counts"][kind] - stages[mode]["fixture_output_checks"][kind]
                           for kind in ("nonfree", "free")} for mode, arm in receipt["arms"].items()}
        cursor = request["binding"]["cursor"]
        permutations = {}
        for mode, arm in receipt["arms"].items():
            length = arm["claims_bytes"]
            permutations[mode] = {"fixture_cursor": (cursor+length)//168+1,
                                  "minimum_any_cursor": length//168+1,
                                  "maximum_any_cursor": (167+length)//168+1}
            if stages[mode]["claims_absorption"]["nonfree"] != 19200*permutations[mode]["fixture_cursor"]:
                raise ValueError("Keccak nonfree gate count differs from exact round/block formula")
        for stage in ("input_canonicality", "adjoints", "boundary_claim"):
            if stages["dense"][stage] != stages["structured"][stage]:
                raise ValueError("shared input/adjoint/boundary construction differs across arms")
        row = {"label": receipt["label"], "dimension": receipt["dimension"],
               "transitions": receipt["transitions"], "padded_words": receipt["padded_words"],
               "fixture_kind": request["fixture_kind"], "executed": request["execute"],
               "incoming_cursor": cursor, "stages": stages, "component_gates": included,
               "nonfree_ratio_dense_over_structured": included["dense"]["nonfree"] / included["structured"]["nonfree"],
               "claims_bytes": {mode: arm["claims_bytes"] for mode, arm in receipt["arms"].items()},
               "keccak_permutations": permutations,
               "counter_seconds": {mode: arm["count_seconds"] for mode, arm in receipt["arms"].items()}}
        rows.append(row)
        executed += 2 if request["execute"] else 0
    negatives = suite["fixture_rejections"]
    expected_negatives = {"stale_residual_mle", "stale_boundary_mle", "stale_dense_claims_digest",
                          "stale_structured_claims_digest", "stale_dense_squeeze", "stale_structured_squeeze",
                          "invalid_cursor", "noncanonical_challenge", "changed_retained_state"}
    if {case["case"] for case in negatives} != expected_negatives or len(negatives) != 9:
        raise ValueError("component harness rejection set differs")
    for case in negatives:
        require_controlled_rejection(case["exit_code"], case["stderr"])
    lock = files[metadata["paths"]["cargo_lock"]]
    if sha256(lock).hexdigest() != metadata["cargo_lock_sha256"]:
        raise ValueError("pinned dependency lock differs")
    if lock != (LAB/"circuit_adapter/Cargo.lock").read_bytes():
        raise ValueError("published Cargo.lock differs from the measured dependency lock")
    grid = [row for row in rows if row["fixture_kind"] == "hf03_shape"]
    return {"schema": "heckefolds.hf04.circuit-summary.v1", "source_commit": metadata["source_commit"],
            "workflow_run_id": metadata["workflow_run_id"], "artifact_sha256": metadata["artifact"]["sha256"],
            "paired_shapes": len(grid), "paired_execution_fixtures": executed//2,
            "counted_query_arms": 2*len(rows), "executed_query_arms": executed,
            "fixture_rejections": len(negatives),
            "structured_lower_nonfree_shapes": sum(row["nonfree_ratio_dense_over_structured"] > 1 for row in grid),
            "minimum_nonfree_ratio": min(row["nonfree_ratio_dense_over_structured"] for row in grid),
            "maximum_nonfree_ratio": max(row["nonfree_ratio_dense_over_structured"] for row in grid),
            "component_scope": "input checks, adjoints, boundary claim, form construction, both MLEs, exact Claims absorption and raw120byte squeeze; fixture comparison gates excluded",
            "rows": sorted(rows, key=lambda row: row["label"])}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check-summary", type=Path)
    parser.add_argument("--write-summary", type=Path)
    parser.add_argument("--extract", type=Path)
    parser.add_argument("--compare-results", type=Path)
    args = parser.parse_args()
    metadata = json.loads((LAB/"recorded_run.json").read_text())
    files = read_artifact(metadata)
    summary = summarize(metadata, files)
    if args.check_summary and args.check_summary.read_bytes() != json_bytes(summary):
        raise SystemExit("HF-04 recorded summary differs")
    if args.write_summary:
        args.write_summary.write_bytes(json_bytes(summary))
    if args.extract:
        args.extract.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            path = args.extract / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
    if args.compare_results:
        prefix = metadata["paths"]["results"].rstrip("/") + "/"
        suite = json.loads(files[prefix+"suite.json"])
        for entry in suite["entries"]:
            name = entry["receipt"]
            previous = json.loads(files[prefix+name])
            current = json.loads((args.compare_results/name).read_text())
            if semantic_receipt(previous) != semantic_receipt(current):
                raise SystemExit(f"HF-04 fresh circuit profile differs: {name}")
    print(f"HF-04 verified {summary['counted_query_arms']} counted arms, "
          f"{summary['executed_query_arms']} executed query arms, and {summary['fixture_rejections']} harness rejections")


if __name__ == "__main__":
    main()
