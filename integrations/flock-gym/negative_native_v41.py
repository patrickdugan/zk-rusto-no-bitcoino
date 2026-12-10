#!/usr/bin/env python3
"""Exercise four native V41 capture guards using disposable mutations."""
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
import json
import re
import subprocess
import sys
import time


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def bounded(path, limit):
    check(path.stat().st_size <= limit, f"capture size {path.name}")
    with path.open("rb") as f:
        value = f.read(limit + 1)
    check(len(value) <= limit, f"capture size {path.name}")
    return value


def main():
    check(
        len(sys.argv) == 5,
        "usage: negative_native_v41.py SYNTHETIC_NATIVE_DIR "
        "FULL_TRANSCRIPT_DIR V37_NETLIST EXPECTED_TRANSCRIPT_SHA256",
    )
    native, netdir, arithmetic = [Path(x).resolve(strict=True) for x in sys.argv[1:4]]
    expected_hash = sys.argv[4]
    check(native.is_dir() and netdir.is_dir() and arithmetic.is_file(), "input paths")
    check(re.fullmatch(r"[0-9a-f]{64}", expected_hash) is not None, "digest encoding")
    replay = Path(__file__).with_name("replay_native_v41.mjs").resolve(strict=True)
    captures = sorted(p for p in native.iterdir() if p.is_file())
    baseline = {p.name: digest(p) for p in captures}
    original = bounded(native / "trace41-prefix.tsv", 32768)
    rows = [line.split("\t") for line in original.decode("ascii").splitlines()]
    check(len(rows) == 92, "original prefix row count")
    metadata = json.loads(bounded(native / "prefix-shape.json", 4096))
    histogram = json.loads(bounded(native / "prefix-hash-shapes.json", 8192))
    checks = [
        ("constant_iv", "constant IV prefix start"),
        ("statement_cap_alias", "native source alias cap0"),
        ("public_geometry", "registered native prefix geometry"),
        ("prefix_histogram", "independent native prefix histogram parity"),
    ]
    results = []
    with TemporaryDirectory(prefix="pqgc-v41-native-neg-") as temporary:
        root = Path(temporary)
        for kind, expected_error in checks:
            case = root / kind
            case.mkdir()
            for path in captures:
                (case / path.name).symlink_to(path)
            if kind in ("constant_iv", "statement_cap_alias"):
                changed_rows = [row.copy() for row in rows]
                index = 0 if kind == "constant_iv" else 5
                value = bytearray.fromhex(changed_rows[index][1])
                check(len(value) == (32 if index == 0 else 2048), "mutation width")
                value[0] ^= 1
                changed_rows[index][1] = value.hex()
                name = "trace41-prefix.tsv"
                payload = ("\n".join("\t".join(row) for row in changed_rows) + "\n").encode()
            elif kind == "public_geometry":
                changed = metadata.copy()
                check(changed["n_log"] == 8, "original native geometry")
                changed["n_log"] = 9
                name = "prefix-shape.json"
                payload = (json.dumps(changed) + "\n").encode()
            else:
                changed = [row.copy() for row in histogram]
                check(len(changed) == 8 and changed[0]["count"] == 4, "original histogram")
                changed[0]["count"] += 1
                name = "prefix-hash-shapes.json"
                payload = (json.dumps(changed) + "\n").encode()
            target = case / name
            check(target.is_symlink(), "temporary capture link")
            target.unlink()
            target.write_bytes(payload)
            started = time.monotonic()
            try:
                result = subprocess.run(
                    ["node", str(replay), str(case), str(netdir), str(arithmetic), expected_hash],
                    cwd=replay.parent,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                raise RuntimeError(f"{kind}: replay exceeded 60 seconds") from None
            errors = [line for line in result.stderr.splitlines() if line.startswith("Error: ")]
            check(
                result.returncode == 1
                and errors == ["Error: " + expected_error]
                and not result.stdout,
                f"{kind}: expected replay guard was not observed (exit {result.returncode})",
            )
            results.append({
                "kind": kind,
                "rejected": True,
                "exit": result.returncode,
                "error": expected_error,
                "seconds": round(time.monotonic() - started, 3),
                "stderr_sha256": hashlib.sha256(result.stderr.encode()).hexdigest(),
            })
    after = {p.name: digest(p) for p in native.iterdir() if p.is_file()}
    check(after == baseline, "original native captures changed")
    print(json.dumps({
        "schema": "pqgc01b-native-replay-parser-negatives/v41",
        "cases": results,
        "rejected": len(results),
        "source_script_sha256": digest(replay),
        "negative_script_sha256": digest(Path(__file__)),
        "original_native_trace_unchanged": True,
        "original_native_files_unchanged": True,
    }, indent=2))


if __name__ == "__main__":
    main()
