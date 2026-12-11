#!/usr/bin/env python3
"""Record reproducible local checks without manufacturing new garbling evidence."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

import pqgc_session as pq


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
COMMANDS = [
    ["node", "integrations/flock-gym/pqgc02/tournament.mjs", "audit"],
    [sys.executable, "integrations/flock-gym/pqgc02/verify_bundle.py"],
    ["node", "integrations/flock-gym/pqgc02/entrants/verify_entrants.mjs"],
    ["node", "integrations/flock-gym/pqgc02/results/verify_results.mjs"],
    [sys.executable, "-m", "unittest", "discover", "-s", "integrations/flock-gym/pqgc03", "-p", "test_*.py", "-v"],
    [sys.executable, "integrations/flock-gym/pqgc03/prepare_export_runner.py", "--check"],
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    checks = []
    for command in COMMANDS:
        start = time.perf_counter()
        process = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=180)
        if len(process.stdout) + len(process.stderr) > 128 * 1024:
            raise RuntimeError("verification output exceeds bounded receipt budget")
        public_command = ["python3" if item == sys.executable else item for item in command]
        checks.append({"command": public_command, "exit_code": process.returncode,
                       "seconds": round(time.perf_counter() - start, 6),
                       "stdout": process.stdout.decode(), "stderr": process.stderr.decode()})
    record = {
        "schema": "pqgc03-local-verification/v1", "status": "PASS" if all(c["exit_code"] == 0 for c in checks) else "FAIL",
        "source_commit": pq.SOURCE_COMMIT, "scope": "transport, exporter and preserved tournament receipts",
        "fresh_full_garbling": False,
        "rustc_available": __import__("shutil").which("rustc") is not None,
        "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
        "runtime": {"python": platform.python_version(), "system": platform.system(), "machine": platform.machine()},
        "checks": checks,
        "source_sha256": {name: pq.sha256((HERE / name).read_bytes()) for name in
                          ("pqgc_session.py", "export_bridge.rs", "prepare_export_runner.py", "test_session.py", "test_adversarial.py", "test_export_bridge.py")},
        "security_flags": pq.SECURITY_FLAGS.copy(),
    }
    pq.write_once(args.out, pq.canonical(record))
    print(json.dumps({"status": record["status"], "checks": len(checks), "rustc_available": record["rustc_available"]}))
    return 0 if record["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
