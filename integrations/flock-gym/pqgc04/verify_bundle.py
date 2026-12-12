#!/usr/bin/env python3
"""Verify the public PQGC-04 source and receipt bundle; --write refreshes it."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MANIFEST = HERE / "bundle.json"
WORKFLOW = ROOT / ".github/workflows/pqgc04-split-evaluation.yml"


def members() -> list[Path]:
    return sorted([p for p in HERE.rglob("*") if p.is_file() and p != MANIFEST
                   and "__pycache__" not in p.parts
                   and (p.name == ".gitignore" or p.suffix in (".py", ".rs", ".md", ".json"))]
                  + [WORKFLOW])


def record() -> dict:
    files = []
    for path in members():
        if path.is_symlink():
            raise ValueError("bundle member is a symlink")
        raw = path.read_bytes()
        files.append({"path": path.relative_to(ROOT).as_posix(), "bytes": len(raw),
                      "sha256": hashlib.sha256(raw).hexdigest()})
    return {"schema": "pqgc04-public-bundle/v1",
            "base_commit": "a45f6e8b151a7c4fc48ff48e9ba8f73ee3dda046",
            "frozen_garbler_sha256": "f628615a3fbea8b03b5b4c0c68e6b0ec9bef445b09db64caa9cdc5ce914bae84",
            "member_count": len(files), "files": files}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    try:
        actual = record()
        if args.write:
            MANIFEST.write_text(json.dumps(actual, sort_keys=True, indent=2) + "\n")
        else:
            expected = json.loads(MANIFEST.read_bytes())
            if actual != expected:
                raise ValueError("bundle membership or member digest differs")
        print(json.dumps({"status": "PASS", "member_count": actual["member_count"],
                          "bundle_sha256": hashlib.sha256(MANIFEST.read_bytes()).hexdigest()}, sort_keys=True))
        return 0
    except (OSError, ValueError) as exc:
        print("pqgc04 bundle: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
