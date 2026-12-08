#!/usr/bin/env python3
"""Matched CPU process peak-RSS and commitment checks on public fixtures."""
import argparse
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from regtest_trace06e_funded_seed import prepare, hash_file, MAX_CT, BASE, require

CMD = ["cargo", "test", "--release", "--locked", "-j4", "--test",
       "trace07e_composed_roles", "--", "--nocapture", "--test-threads=1"]


def evaluate(arm, start, public, digest, release, base, *, expected_failure=None):
    reference, mode = arm.split("_", 1)
    require(reference in ("full", "window") and mode in ("evaluate", "stream"), "registered arm")
    label = base / "label.bin"
    receipt = base / "evaluation.json"
    rss_file = base / "peak-rss.txt"
    for p in (label, receipt, rss_file):
        require(not p.exists(), "fresh output path")
    env = {k: v for k, v in os.environ.items() if not k.startswith("TRACE06E_")}
    env.update(TRACE07E_REFERENCE=reference, TRACE06E_ROLE=mode, TRACE06E_START=str(start), TRACE06E_PUBLIC_DIR=str(public),
               TRACE06E_EXPECTED_OFFER_SHA=digest.hex(), TRACE06E_CONFIRMED_SEED=str(release),
               TRACE06E_EVAL_LABEL=str(label), TRACE06E_EVAL_RECEIPT=str(receipt))
    t = time.perf_counter()
    proc = subprocess.run(["/usr/bin/time", "-f", "%M", "-o", str(rss_file), *CMD],
                          cwd=BASE, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=180)
    wall = time.perf_counter() - t
    if expected_failure is not None:
        require(proc.returncode != 0 and not label.exists() and not receipt.exists(),
                "stream negative emitted result or succeeded")
        require(expected_failure in proc.stdout, "negative failed for wrong reason")
        rss_file.unlink(missing_ok=True)
        return {"returncode": proc.returncode, "reason": expected_failure, "output_emitted": False}
    if proc.returncode:
        print(proc.stdout, flush=True)
        raise AssertionError("real evaluator failed")
    stages = [json.loads(line.split("TRACE07E_STAGE ", 1)[1])
              for line in proc.stdout.splitlines() if "TRACE07E_STAGE " in line]
    expected_stages = ["entry", "before_reference_trace", "after_reference_trace",
                       "after_witness_path", "before_direct_execution", "after_direct_execution",
                       "after_reference_preparation", "before_input_preparation", "after_input_preparation",
                       "before_ciphertext_preparation", "after_ciphertext_preparation",
                       "before_garbled_evaluation", "after_garbled_evaluation", "after_producer_join",
                       "after_receipt"]
    require([x["stage"] for x in stages] == expected_stages, "exact profile stages")
    require(all(x["rss_kib"] > 0 and x["hwm_kib"] > 0 for x in stages), "positive memory samples")
    refs = [json.loads(line.split("TRACE07E_REFERENCE ", 1)[1])
            for line in proc.stdout.splitlines() if "TRACE07E_REFERENCE " in line]
    require(len(refs) == 1 and refs[0]["reference_mode"] == reference, "reference receipt")
    data = json.loads(receipt.read_text())
    require(len(label.read_bytes()) == 16, "exact result label length")
    require(data["full_ciphertext_commitments_match"] and data["actual_output_commitment_match"],
            "full verified result")
    row = {"peak_rss_kib": int(rss_file.read_text().strip()), "wall_seconds": wall,
           "evaluation": data, "reference": refs[0], "stages": stages}
    require(row["peak_rss_kib"] > 0, "valid peak measurement")
    for p in (label, receipt, rss_file):
        p.unlink()
    return row


def run(manifest, out):
    t = time.perf_counter()
    rows = {r["case_id"]: r for r in manifest["windows"]}
    results = []
    negatives = {}
    with tempfile.TemporaryDirectory(prefix="trace07e-") as tmp:
        root = Path(tmp)
        for start in (0, 32):
            row = rows[f"shard0_cpu-{start}"]
            base = root / f"case-{start}"
            public, offer, digest, seed, _, _ = prepare(start, base, row)
            release = base / "release.bin"
            release.write_bytes(seed)
            ct = public / "ciphertext.bin"
            pin = (offer["ciphertext_sha256"], offer["ciphertext_bytes"])
            order = ("full_evaluate", "full_stream", "window_evaluate", "window_stream")
            if start == 32:
                order = tuple(reversed(order))
            arms = {arm: evaluate(arm, start, public, digest, release, base) for arm in order}
            identity = ("summary", "selected_checkpoint_hashes_sha256", "witness_serialized_sha256",
                        "packed_witness_sha256", "descriptor_id", "operator_window_root", "native_verdict", "native_nonfree")
            reference = arms["full_evaluate"]["reference"]
            labels = set()
            for arm in order:
                r = arms[arm]["reference"]
                ev = arms[arm]["evaluation"]
                require(all(r[k] == reference[k] for k in identity), "reference parity")
                require(ev["streaming"] == arm.endswith("_stream") and
                        ev["ciphertext_bytes"] == pin[1] and ev["offer_sha256"] == digest.hex() and
                        ev["verdict_valid"] == row["reference_verdict_valid"], "matched evaluator identity")
                if arm.startswith("full_"):
                    require(r["retained_checkpoints"] == r["summary"]["total_steps"] + 1 and
                            r["retained_step_kinds"] == r["summary"]["total_steps"], "full retention")
                else:
                    require(r["retained_checkpoints"] == 9 and r["retained_step_kinds"] == 0, "window retention")
                labels.add(ev["output_label_sha256"])
            require(len(labels) == 1, "matched output label")
            compact = arms["window_stream"]["peak_rss_kib"]
            result = {"case_id": row["case_id"], "ciphertext_bytes": pin[1], "order": order, "arms": arms,
                      "reference_saved_mib": (arms["full_stream"]["peak_rss_kib"] - compact) / 1024,
                      "stream_saved_mib": (arms["window_evaluate"]["peak_rss_kib"] - compact) / 1024}
            results.append(result)
            print("TRACE07E_CASE", json.dumps(result, sort_keys=True), flush=True)
            if start == 32:
                with ct.open("r+b") as f:
                    first = f.read(1)
                    f.seek(0)
                    f.write(bytes([first[0] ^ 1]))
                negatives["altered"] = evaluate("window_stream", start, public, digest, release, base,
                                                 expected_failure="stream commitment mismatch")
                with ct.open("r+b") as f:
                    f.write(first)
                    f.seek(-16, os.SEEK_END)
                    tail = f.read(16)
                    f.truncate(pin[1] - 16)
                negatives["truncated"] = evaluate("window_stream", start, public, digest, release, base,
                                                   expected_failure="stream length")
                with ct.open("ab") as f:
                    f.write(tail)
                    f.write(b"x")
                negatives["trailing"] = evaluate("window_stream", start, public, digest, release, base,
                                                  expected_failure="stream length")
                with ct.open("r+b") as f:
                    f.truncate(pin[1])
                require(hash_file(ct, MAX_CT) == pin, "exact restoration")
                recovery = evaluate("window_stream", start, public, digest, release, base)
                require(recovery["evaluation"]["output_label_sha256"] ==
                        arms["window_stream"]["evaluation"]["output_label_sha256"], "restored replay")
                negatives["restored_replay"] = recovery
            shutil.rmtree(base)
        result = {"schema": "whir-trace07e/composed-memory/v1", "cases": results,
                  "negative_controls": negatives,
                  "reference_memory_gate_passed": all(r["reference_saved_mib"] >= 128 for r in results),
                  "stream_memory_gate_passed": all(r["stream_saved_mib"] >= 64 for r in results),
                  "ciphertext_transfer_reduced": False, "malicious_garbler_qualified": False,
                  "trustless_funded_verdict_binding": False, "production_ready": False,
                  "seconds": time.perf_counter() - t}
        out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print("TRACE07E_RECEIPT", json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--manifest", type=Path, default=Path("receipts/trace06b_terminal_manifest.json"))
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    run(json.loads(a.manifest.read_text()), a.out)
