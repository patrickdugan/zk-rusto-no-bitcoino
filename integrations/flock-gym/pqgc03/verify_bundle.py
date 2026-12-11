#!/usr/bin/env python3
"""Seal or verify the commit-backed, public PQGC-03 reproduction bundle."""
import argparse
import json
from pathlib import Path
import stat

import pqgc_session as pq
import prepare_export_runner


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREFIX = "integrations/flock-gym/pqgc03/"
MEMBERS = [".gitignore", "README.md", "PRODUCER_EXPORT.md", "pqgc_session.py", "export_bridge.rs",
           "prepare_export_runner.py", "test_session.py", "test_adversarial.py", "test_export_bridge.py",
           "benchmark_transport.py", "run_checks.py", "verify_bundle.py",
           "receipts/transport-f6.json", "receipts/local-verification.json", "receipts/export-runner-build.json"]
OPTIONAL = ["HANDOFF.md", "receipts/hosted-ci.json"]
WORKFLOW = ".github/workflows/pqgc03-production.yml"


def entry(path: str) -> dict:
    file = ROOT / path
    pq.require(not file.is_symlink() and stat.S_ISREG(file.stat().st_mode), "bundle file type")
    raw = pq.read_bounded(file, 1024 * 1024)
    return {"path": path, "bytes": len(raw), "sha256": pq.sha256(raw)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the public checksum manifest after reviewed changes")
    args = parser.parse_args()
    paths = [PREFIX + path for path in MEMBERS]
    paths += [PREFIX + path for path in OPTIONAL if (HERE / path).exists()]
    paths.append(WORKFLOW)
    bundle = {"schema": "pqgc03-reproduction-bundle/v1", "source_commit": pq.SOURCE_COMMIT,
              "scope": "staging transport and public producer export", "files": [entry(path) for path in sorted(paths)]}
    destination = HERE / "bundle.json"
    if args.write:
        destination.write_bytes(pq.canonical(bundle))
    saved = pq.parse_json(pq.read_bounded(destination), canonical_only=True)
    pq.require(saved == bundle, "bundle member/digest mismatch")
    benchmark = pq.parse_json(pq.read_bounded(HERE / "receipts/transport-f6.json"))
    pq.require(benchmark["status"] == "PASS" and benchmark["scope"] == "synthetic transport only"
               and benchmark["fresh_full_garbling"] is False, "benchmark scope/status")
    pq.require(benchmark["ciphertext_bytes"] == pq.PROFILES["F6"]["ciphertext_bytes"], "benchmark length")
    pq.require(benchmark["security_flags"] == pq.SECURITY_FLAGS, "benchmark security flags")
    for name, digest in benchmark["source_sha256"].items():
        pq.require(name in ("pqgc_session.py", "benchmark_transport.py"), "benchmark source path")
        pq.require(pq.sha256((HERE / name).read_bytes()) == digest, "benchmark source drift")
    local = pq.parse_json(pq.read_bounded(HERE / "receipts/local-verification.json"))
    pq.require(local["status"] == "PASS" and local["fresh_full_garbling"] is False, "local verification status")
    for name, digest in local["source_sha256"].items():
        pq.require(name in MEMBERS and "/" not in name, "verification source path")
        pq.require(pq.sha256((HERE / name).read_bytes()) == digest, "verification source drift")
    generated, build = prepare_export_runner.generate()
    pq.require(pq.parse_json(pq.read_bounded(HERE / "receipts/export-runner-build.json")) == build, "export build digest drift")
    pq.require(pq.sha256(generated) == build["generated_sha256"], "generated runner digest")
    print(json.dumps({"status": "PQGC03_BUNDLE_VERIFIED", "members": len(paths),
                      "bundle_sha256": pq.sha256(destination.read_bytes()), "fresh_full_garbling": False}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
