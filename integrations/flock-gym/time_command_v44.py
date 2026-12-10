#!/usr/bin/env python3
"""Run a locked command and record its exit, child resources and complete log."""
import hashlib
import json
import resource
import subprocess
import sys
import time
from pathlib import Path

assert len(sys.argv) >= 4, "usage: time_command_v44.py LOCKFILE OUTPUT_PREFIX COMMAND [ARG ...]"
lock, prefix = map(Path, sys.argv[1:3])
prefix.parent.mkdir(parents=True, exist_ok=True)
before = hashlib.sha256(lock.read_bytes()).hexdigest()
start = time.monotonic()
with Path(str(prefix) + ".log").open("wb") as output:
    result = subprocess.run(sys.argv[3:], stdout=output, stderr=subprocess.STDOUT, check=False)
elapsed = time.monotonic() - start
usage = resource.getrusage(resource.RUSAGE_CHILDREN)
after = hashlib.sha256(lock.read_bytes()).hexdigest()
record = {
    "wall_seconds": elapsed,
    "user_seconds": usage.ru_utime,
    "system_seconds": usage.ru_stime,
    "maxrss_kib": usage.ru_maxrss,
    "exit": result.returncode,
    "lock_sha256": before,
    "lock_unchanged": before == after,
}
Path(str(prefix) + ".exit").write_text(str(result.returncode) + "\n")
Path(str(prefix) + "-resource.json").write_text(json.dumps(record, indent=2) + "\n")
print(json.dumps(record, indent=2))
if result.returncode:
    print(Path(str(prefix) + ".log").read_text(errors="replace")[-16000:])
assert before == after, "dependency lockfile changed"
raise SystemExit(result.returncode)
