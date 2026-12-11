#!/usr/bin/env python3
"""Replay RAMZK-02 exact certificates and native cryptographic experiments."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE.parent / "ramzk01"
sys.path[:0] = [str(HERE), str(PREVIOUS)]
from ramzk02 import cost_plan, private_matrix, ramfri_soundness, sigma


def canonical_json(value):
    return json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n"


def dependency_manifest():
    original = json.loads((PREVIOUS / "results" / "manifest.json").read_text())
    expected = {name: value for name, value in original["source_sha256"].items()
                if name.startswith("ramzk/")}
    for name, value in expected.items():
        if sha256((PREVIOUS / name).read_bytes()).hexdigest() != value:
            raise ValueError("RAMZK-01 dependency changed: " + name)
    return {"commit": "94be68da3cd901d0ba77fb6eb2e71e4948e70c2c",
            "reference_manifest_sha256": sha256((PREVIOUS / "results" / "manifest.json").read_bytes()).hexdigest(),
            "source_sha256": expected}


def run():
    dependencies = dependency_manifest()
    results = {"ramfri_soundness.json": ramfri_soundness.run_experiment(),
               "sigma.json": sigma.run_experiment(),
               "crt_constraints.json": cost_plan.run_experiment(),
               "private_matrix.json": private_matrix.run_experiment()}
    results["manifest.json"] = {
        "schema": "ramzk02.manifest.v1", "date": "2026-12-11",
        "base_commit": "94be68da3cd901d0ba77fb6eb2e71e4948e70c2c",
        "dependencies": dependencies,
        "runtime": "Python >=3.11, libsodium with Ristretto255 API (>=1.0.18)",
        "source_sha256": {path.relative_to(HERE).as_posix(): sha256(path.read_bytes()).hexdigest()
                          for path in sorted(HERE.rglob("*.py")) if "__pycache__" not in path.parts},
        "receipt_sha256": {name: sha256(canonical_json(value).encode()).hexdigest()
                           for name, value in sorted(results.items())},
        "seeded_data_scope": "public reproducibility fixtures; live verifier defaults to operating-system randomness",
        "post_quantum_protocol": False,
        "zero_knowledge_scope": "interactive honest-verifier protocols with classical binding assumptions",
    }
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--check", type=Path)
    args = parser.parse_args()
    results = run()
    directory = args.output or args.check
    if args.output:
        directory.mkdir(parents=True, exist_ok=True)
        for name, value in results.items():
            (directory / name).write_text(canonical_json(value), encoding="utf-8")
        print(f"wrote {len(results)} RAMZK-02 receipts")
    else:
        failures = [name for name, value in results.items()
                    if not (directory / name).is_file()
                    or (directory / name).read_bytes() != canonical_json(value).encode()]
        if failures:
            raise SystemExit("receipt mismatch: " + ", ".join(failures))
        print(f"all {len(results)} RAMZK-02 receipts matched")


if __name__ == "__main__":
    main()
