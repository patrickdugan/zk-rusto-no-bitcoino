#!/usr/bin/env python3
"""Measure explicit bounded reference retention against the unchanged full API."""
import argparse
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
CMD = ["cargo", "test", "--release", "--locked", "-j4", "--test",
       "trace07d_reference_window", "--", "--nocapture", "--test-threads=1"]
IDENTITY = ("summary", "selected_checkpoint_hashes_sha256", "witness_serialized_sha256",
            "packed_witness_sha256", "descriptor_id", "operator_window_root",
            "verdict_valid", "native_nonfree")


def require(ok, reason):
    if not ok:
        raise AssertionError(reason)


def measure(mode, start, base):
    rss = base / f"{start}-{mode}.rss"
    env = dict(os.environ, TRACE07D_MODE=mode, TRACE07D_START=str(start))
    t = time.perf_counter()
    p = subprocess.run(["/usr/bin/time", "-f", "%M", "-o", str(rss), *CMD],
                       cwd=BASE, env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True, timeout=180)
    wall = time.perf_counter() - t
    if p.returncode:
        print(p.stdout, flush=True)
        raise AssertionError(f"{start}/{mode} failed")
    rows = [json.loads(line.split("TRACE07D_REFERENCE ", 1)[1])
            for line in p.stdout.splitlines() if "TRACE07D_REFERENCE " in line]
    require(len(rows) == 1, "one reference receipt")
    r = rows[0]
    require(r["mode"] == mode and r["case_id"] == f"shard0_cpu-{start}", "exact case")
    r.update(peak_rss_kib=int(rss.read_text().strip()), wall_seconds=wall)
    require(r["peak_rss_kib"] > 0, "measured peak")
    return r


def run(out):
    t = time.perf_counter()
    cases = []
    with tempfile.TemporaryDirectory(prefix="trace07d-") as tmp:
        for start in (0, 32):
            order = ("full", "window") if start == 0 else ("window", "full")
            arms = {mode: measure(mode, start, Path(tmp)) for mode in order}
            a, b = arms["full"], arms["window"]
            require(all(a[k] == b[k] for k in IDENTITY), "full/compact identity")
            require(a["retained_checkpoints"] == a["summary"]["total_steps"] + 1
                    and a["retained_step_kinds"] == a["summary"]["total_steps"], "full inventory")
            require(b["retained_checkpoints"] == 9 and b["retained_step_kinds"] == 0, "window inventory")
            require(a["summary"]["accepted"] and a["verdict_valid"] == (start == 0), "pinned verdict")
            row = {"case_id": a["case_id"], "order": order, "arms": arms,
                   "saved_mib": (a["peak_rss_kib"] - b["peak_rss_kib"]) / 1024,
                   "reference_time_reduction": 1 - b["reference_seconds"] / a["reference_seconds"]}
            cases.append(row)
            print("TRACE07D_CASE", json.dumps(row, sort_keys=True), flush=True)
    r = {"schema": "whir-trace07d/compact-checkpoints/v1", "cases": cases,
         "memory_gate_passed": all(c["saved_mib"] >= 128 for c in cases),
         "ciphertext_transfer_reduced": False, "malicious_garbler_qualified": False,
         "trustless_funded_verdict_binding": False, "production_ready": False,
         "seconds": time.perf_counter() - t}
    out.write_text(json.dumps(r, indent=2, sort_keys=True) + "\n")
    print("TRACE07D_RECEIPT", json.dumps(r, sort_keys=True), flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    run(p.parse_args().out)
