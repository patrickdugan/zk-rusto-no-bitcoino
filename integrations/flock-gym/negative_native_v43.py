#!/usr/bin/env python3
"""Exercise V43 lincheck capture guards using disposable mutations."""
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


def flipped(value):
    check(isinstance(value, str) and re.fullmatch(r"[0-9a-f]+", value), "hex mutation")
    raw = bytearray.fromhex(value)
    raw[0] ^= 1
    return raw.hex()


def main():
    check(
        len(sys.argv) == 5,
        "usage: negative_native_v43.py SYNTHETIC_NATIVE_DIR "
        "NETLIST_DIR V37_NETLIST EXPECTED_CONNECTED_SHA256",
    )
    native, netdir, arithmetic = [Path(x).resolve(strict=True) for x in sys.argv[1:4]]
    expected_hash = sys.argv[4]
    check(native.is_dir() and netdir.is_dir() and arithmetic.is_file(), "input paths")
    check(re.fullmatch(r"[0-9a-f]{64}", expected_hash) is not None, "digest encoding")
    replay = Path(__file__).with_name("replay_native_v43.mjs").resolve(strict=True)
    captures = sorted(p for p in native.iterdir() if p.is_file())
    baseline = {p.name: digest(p) for p in captures}
    capture = json.loads(bounded(native / "lincheck43.json", 65536))
    check(capture["schema"] == "pqgc01b-native-lincheck/v43" and capture["m"] == 22, "original geometry")
    check(capture["matrix_words"] == capture["output_words"][70*32:], "original matrix alias")
    check(capture["ring_ab"] == capture["outgoing_ab"] and capture["ring_c"] == capture["outgoing_c"], "original ring alias")
    checks = [
        ("round_pairs_encoding", "native lincheck encoding round_pairs"),
        ("proof_source_alias", "lincheck proof alias lc_one_0"),
        ("derived_rho", "lincheck challenge alias lc_r_0"),
        ("zerocheck_claim_alias", "native lincheck zerocheck claim alias"),
        ("matrix_output_alias", "native lincheck matrix output alias"),
        ("ring_claim_alias", "native lincheck ring aliases"),
        ("matrix_rhs", "native captured real matrix endpoint"),
        ("geometry", "registered native lincheck geometry"),
    ]
    results = []
    with TemporaryDirectory(prefix="pqgc-v43-native-neg-") as temporary:
        root = Path(temporary)
        for kind, expected_error in checks:
            case = root / kind
            case.mkdir()
            for path in captures:
                (case / path.name).symlink_to(path)
            name = "lincheck43.json"
            changed = capture.copy()
            if kind == "round_pairs_encoding":
                changed["round_pairs"] = changed["round_pairs"][:-2]
            elif kind == "proof_source_alias":
                changed["round_pairs"] = flipped(changed["round_pairs"])
            elif kind == "derived_rho":
                changed["round_rhos"] = flipped(changed["round_rhos"])
            elif kind == "zerocheck_claim_alias":
                changed["input_claim"] = flipped(changed["input_claim"])
            elif kind == "matrix_output_alias":
                changed["matrix_words"] = flipped(changed["matrix_words"])
            elif kind == "ring_claim_alias":
                changed["ring_ab"] = flipped(changed["ring_ab"])
            elif kind == "matrix_rhs":
                changed["matrix_rhs"] = flipped(changed["matrix_rhs"])
            else:
                check(kind == "geometry", "registered negative case")
                changed["const_pin_cols"] = [11707]
            target = case / name
            check(target.is_symlink(), "temporary capture link")
            target.unlink()
            target.write_text(json.dumps(changed) + "\n")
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
        "schema": "pqgc01b-native-replay-parser-negatives/v43",
        "cases": results,
        "rejected": len(results),
        "source_script_sha256": digest(replay),
        "negative_script_sha256": digest(Path(__file__)),
        "original_native_trace_unchanged": True,
        "original_native_files_unchanged": True,
    }, indent=2))


if __name__ == "__main__":
    main()
