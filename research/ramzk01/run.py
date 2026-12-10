#!/usr/bin/env python3
"""Reproduce every deterministic RAMZK-01 CPU receipt with the standard library."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ramzk import auth, committed, ramfri, zetaproofs
from ramzk import parameters


def canonical_json(value):
    return json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n"


def source_manifest():
    return {str(path.relative_to(HERE)): sha256(path.read_bytes()).hexdigest()
            for path in sorted(HERE.rglob("*.py")) if "__pycache__" not in path.parts}


def run():
    results = {"ramfri.json": ramfri.run_experiment(),
               "zetaproofs.json": zetaproofs.run_experiment(),
               "authentication.json": auth.run_experiment(),
               "committed_membership.json": committed.run_experiment(),
               "parameters.json": parameters.run_experiment()}
    results["manifest.json"] = {
        "schema": "ramzk01.receipt_manifest.v1",
        "experiment_date": "2026-12-11",
        "repository": "https://github.com/patrickdugan/zk-rusto-no-bitcoino",
        "base_commit": "b1eeb8ccb397d8f50518ea4acbd85ce1badbce56",
        "source_sha256": source_manifest(),
        "receipt_sha256": {name: sha256(canonical_json(value).encode()).hexdigest()
                           for name, value in sorted(results.items())},
        "dependencies": "Python >=3.11 standard library",
        "deterministic_fixtures": True,
        "security_claim": "public reference kernels and membership openings; no complete ZK/PQ argument",
    }
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path, help="write deterministic receipts")
    mode.add_argument("--check", type=Path, help="recompute and compare existing receipts")
    args = parser.parse_args()
    results = run()
    directory = args.output or args.check
    if args.output:
        directory.mkdir(parents=True, exist_ok=True)
        for name, result in results.items():
            (directory / name).write_text(canonical_json(result), encoding="utf-8")
        print(f"wrote {len(results)} deterministic receipts to {directory}")
    else:
        mismatches = []
        for name, result in results.items():
            path = directory / name
            if not path.is_file() or path.read_bytes() != canonical_json(result).encode():
                mismatches.append(name)
        if mismatches:
            raise SystemExit("receipt mismatch: " + ", ".join(mismatches))
        print(f"all {len(results)} deterministic receipts matched")


if __name__ == "__main__":
    main()
