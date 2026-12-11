"""Validate the recorded Actions artifact and optionally extract it for replay."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import zipfile

from research.heckefolds.hf02.prepare_requests import make_request


HERE = Path(__file__).resolve().parent
ARCHIVE_NAME = "hf02-whir-run-04688a.zip"
ARCHIVE_SHA256 = "747b403f231d1cb11a18fc6e812116585a1cff349d8d65445dab37921b25dda4"
SOURCE_COMMIT = "04688a454af15cb76035f82ad32252224ffdf319"
RUN_URL = "https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48676940206"


def sha(data):
    return sha256(data).hexdigest()


def public_encoding(statement):
    ordered = {key: statement[key] for key in
               ("label", "operators", "schedule", "b", "initial0", "initial1", "terminal")}
    payload = json.dumps(ordered, separators=(",", ":"), ensure_ascii=False).encode()
    return b"heckefolds/hf02/public-statement/v1" + len(payload).to_bytes(8, "little") + payload


def validate(archive_path, extract=None):
    raw = archive_path.read_bytes()
    if sha(raw) != ARCHIVE_SHA256:
        raise ValueError("recorded Actions artifact SHA-256 mismatch")
    with zipfile.ZipFile(BytesIO(raw)) as archive:
        files = {}
        for entry in archive.infolist():
            if entry.is_dir():
                continue
            name = PurePosixPath(entry.filename)
            if name.is_absolute() or ".." in name.parts or entry.file_size > 16 * 1024 * 1024:
                raise ValueError("unexpected artifact member")
            if entry.filename in files:
                raise ValueError("duplicate artifact member")
            files[entry.filename] = archive.read(entry)
    receipts_prefix = "tmp/hf02-receipts/"
    requests_prefix = "tmp/hf02-requests/"
    rows = []
    binary_checks = 0
    for name in sorted(files):
        if not name.startswith(requests_prefix) or not name.endswith(".json"):
            continue
        basename = PurePosixPath(name).name
        request = json.loads(files[name])
        receipt = json.loads(files[receipts_prefix + basename])
        statement = request["statement"]
        label = statement["label"]
        family, d, n = label.rsplit("-", 2)
        regenerated = make_request(family, int(d[1:]), int(n[1:]))
        if request != regenerated:
            raise ValueError(f"request regeneration failed: {label}")
        encoded = public_encoding(statement)
        if sha(encoded) != receipt["statement"]["public_encoding_sha256"]:
            raise ValueError(f"public statement binding mismatch: {label}")
        if len(encoded) != receipt["statement"]["public_encoding_bytes"]:
            raise ValueError(f"public statement length mismatch: {label}")
        if receipt["honest"]["verifier_outcome"] != "accepted":
            raise ValueError("recorded honest proof failed")
        negatives = receipt["negative_tests"]
        if len(negatives) != 6 or any(value != "rejected" for value in negatives.values()):
            raise ValueError("recorded negative checks failed")
        for stem in ("narg", "hints"):
            filename = receipt["proof"][stem + "_file"]
            if PurePosixPath(filename).name != filename:
                raise ValueError("proof filename must be a basename")
            data = files[receipts_prefix + filename]
            size_key = "narg_bytes" if stem == "narg" else "hint_bytes"
            if len(data) != receipt["proof"][size_key] or sha(data) != receipt["proof"][stem + "_sha256"]:
                raise ValueError(f"proof bytes differ: {filename}")
            binary_checks += 1
        if receipt["proof"]["total_bytes"] != receipt["proof"]["narg_bytes"] + receipt["proof"]["hint_bytes"]:
            raise ValueError("proof byte count omits a payload")
        rows.append(receipt)
    if len(rows) != 12 or binary_checks != 24:
        raise ValueError("unexpected experiment coverage")
    lockfiles = [data for name, data in files.items() if PurePosixPath(name).name == "Cargo.lock"]
    if len(lockfiles) != 1 or sha(lockfiles[0]) != sha((HERE / "whir_adapter/Cargo.lock").read_bytes()):
        raise ValueError("recorded dependency lock differs from the checked-in lock")
    if extract is not None:
        extract.mkdir(parents=True, exist_ok=True)
        for name, data in files.items():
            destination = extract.joinpath(*PurePosixPath(name).parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
    return {
        "schema": "heckefolds.hf02.recorded-backend-run.v1",
        "source_commit": SOURCE_COMMIT,
        "run_url": RUN_URL,
        "artifact_id": 16470132448,
        "artifact_sha256": ARCHIVE_SHA256,
        "artifact_bytes": len(raw),
        "environment": {"rustc": "1.100.1 (20ddd0171 2026-11-25)",
                        "target": "x86_64-unknown-linux-gnu", "LLVM": "23.1.5",
                        "runner": "Ubuntu 26.04.1", "RAYON_NUM_THREADS": 1},
        "honest_accepts": 12, "negative_rejections": 72,
        "proof_payload_hash_checks": binary_checks,
        "native_replay_status": "requires the pinned Rust adapter; this script checks provenance and bytes",
        "receipts": rows,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", type=Path, default=HERE / ARCHIVE_NAME)
    parser.add_argument("--extract", type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--output-summary", type=Path)
    group.add_argument("--check-summary", type=Path)
    args = parser.parse_args()
    result = validate(args.archive, args.extract)
    if args.output_summary:
        args.output_summary.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    if args.check_summary and json.loads(args.check_summary.read_text()) != result:
        raise SystemExit("recorded backend summary mismatch")
    print("HF-02: verified 12 public statements, 24 proof payloads and 72 recorded negative rejections")


if __name__ == "__main__":
    main()
