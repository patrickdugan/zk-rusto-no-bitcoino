#!/usr/bin/env python3
"""Matched CPU process peak-RSS and commitment checks on public fixtures."""
import argparse
import json
import os
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

from regtest_trace06e_funded_seed import prepare, hash_file, MAX_CT, BASE, require

CMD = ["cargo", "test", "--release", "--locked", "-j4", "--test",
       "trace07c_profile_roles", "--", "--nocapture", "--test-threads=1"]


def evaluate(mode, start, public, digest, release, base, *, expected_failure=None):
    label = base / "label.bin"
    receipt = base / "evaluation.json"
    rss_file = base / "peak-rss.txt"
    for p in (label, receipt, rss_file):
        require(not p.exists(), "fresh output path")
    env = {k: v for k, v in os.environ.items() if not k.startswith("TRACE06E_")}
    env.update(TRACE06E_ROLE=mode, TRACE06E_START=str(start), TRACE06E_PUBLIC_DIR=str(public),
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
    stages = [json.loads(line.split("TRACE07C_STAGE ", 1)[1])
              for line in proc.stdout.splitlines() if "TRACE07C_STAGE " in line]
    expected_stages = ["entry", "before_reference_trace", "after_reference_trace",
                       "after_witness_path", "before_direct_execution", "after_direct_execution",
                       "after_reference_preparation", "before_input_preparation", "after_input_preparation",
                       "before_ciphertext_preparation", "after_ciphertext_preparation",
                       "before_garbled_evaluation", "after_garbled_evaluation", "after_producer_join",
                       "after_receipt"]
    require([x["stage"] for x in stages] == expected_stages, "exact profile stage inventory")
    require(all(x["rss_kib"] > 0 and x["hwm_kib"] > 0 for x in stages), "positive memory samples")
    observed_peak = max(x["hwm_kib"] for x in stages)
    first_near_peak = next(x["stage"] for x in stages if observed_peak - x["hwm_kib"] <= 16 * 1024)
    pre_evaluator_near_peak = expected_stages.index(first_near_peak) <= expected_stages.index("after_reference_preparation")
    data = json.loads(receipt.read_text())
    require(len(label.read_bytes()) == 16, "exact result label length")
    require(data["full_ciphertext_commitments_match"] and data["actual_output_commitment_match"],
            "full verified result")
    row = {"peak_rss_kib": int(rss_file.read_text().strip()), "wall_seconds": wall,
           "evaluation": data, "stages": stages, "observed_hwm_kib": observed_peak,
           "first_near_peak": first_near_peak, "pre_evaluator_near_peak": pre_evaluator_near_peak}
    require(row["peak_rss_kib"] > 0, "valid peak measurement")
    for p in (label, receipt, rss_file):
        p.unlink()
    return row


def run(manifest, out):
    t = time.perf_counter()
    rows = {r["case_id"]: r for r in manifest["windows"]}
    results = []
    negatives = {}
    with tempfile.TemporaryDirectory(prefix="trace07c-") as tmp:
        root = Path(tmp)
        for start in (0, 32):
            row = rows[f"shard0_cpu-{start}"]
            base = root / f"case-{start}"
            public, offer, digest, seed, _, _ = prepare(start, base, row)
            release = base / "release.bin"
            release.write_bytes(seed)
            ct = public / "ciphertext.bin"
            pin = (offer["ciphertext_sha256"], offer["ciphertext_bytes"])
            pairs = []
            for repetition in range(3):
                order = ("evaluate", "stream") if (repetition + (start == 32)) % 2 == 0 else ("stream", "evaluate")
                arms = {mode: evaluate(mode, start, public, digest, release, base) for mode in order}
                for mode in order:
                    ev = arms[mode]["evaluation"]
                    require(ev["streaming"] == (mode == "stream") and
                            ev["ciphertext_bytes"] == pin[1] and ev["offer_sha256"] == digest.hex() and
                            ev["verdict_valid"] == row["reference_verdict_valid"], "matched role identity")
                require(arms["stream"]["evaluation"]["output_label_sha256"] ==
                        arms["evaluate"]["evaluation"]["output_label_sha256"], "matched label")
                if pairs:
                    require(arms["stream"]["evaluation"]["output_label_sha256"] ==
                            pairs[0]["arms"]["stream"]["evaluation"]["output_label_sha256"], "same-instance repeat label")
                pair = {"repetition": repetition, "order": order, "arms": arms,
                        "saved_mib": (arms["evaluate"]["peak_rss_kib"] - arms["stream"]["peak_rss_kib"]) / 1024,
                        "internal_reduction": 1 - arms["stream"]["evaluation"]["seconds"] / arms["evaluate"]["evaluation"]["seconds"]}
                pairs.append(pair)
                print("TRACE07C_PAIR", json.dumps({"case_id": row["case_id"], **pair}, sort_keys=True), flush=True)
            result = {"case_id": row["case_id"], "ciphertext_bytes": pin[1], "pairs": pairs,
                      "median_internal_reduction": 1 - statistics.median(p["arms"]["stream"]["evaluation"]["seconds"] for p in pairs) /
                      statistics.median(p["arms"]["evaluate"]["evaluation"]["seconds"] for p in pairs),
                      "median_wall_reduction": 1 - statistics.median(p["arms"]["stream"]["wall_seconds"] for p in pairs) /
                      statistics.median(p["arms"]["evaluate"]["wall_seconds"] for p in pairs)}
            results.append(result)
            if start == 32:
                with ct.open("r+b") as f:
                    first = f.read(1)
                    f.seek(0)
                    f.write(bytes([first[0] ^ 1]))
                negatives["altered"] = evaluate("stream", start, public, digest, release, base,
                                                 expected_failure="stream commitment mismatch")
                with ct.open("r+b") as f:
                    f.write(first)
                    f.seek(-16, os.SEEK_END)
                    tail = f.read(16)
                    f.truncate(pin[1] - 16)
                negatives["truncated"] = evaluate("stream", start, public, digest, release, base,
                                                   expected_failure="stream length")
                with ct.open("ab") as f:
                    f.write(tail)
                    f.write(b"x")
                negatives["trailing"] = evaluate("stream", start, public, digest, release, base,
                                                  expected_failure="stream length")
                with ct.open("r+b") as f:
                    f.truncate(pin[1])
                require(hash_file(ct, MAX_CT) == pin, "exact restoration")
                recovery = evaluate("stream", start, public, digest, release, base)
                require(recovery["evaluation"]["output_label_sha256"] ==
                        arms["stream"]["evaluation"]["output_label_sha256"], "restored replay")
                negatives["restored_replay"] = recovery
            shutil.rmtree(base)
        all_pairs = [p for r in results for p in r["pairs"]]
        require(len(all_pairs) == 6, "six frozen pairs")
        result = {"schema": "whir-trace07c/memory-attribution/v1", "cases": results,
                  "negative_controls": negatives,
                  "pre_evaluator_peak_supported": all(a["pre_evaluator_near_peak"] for p in all_pairs for a in p["arms"].values()),
                  "faster_pairs": sum(p["internal_reduction"] > 0 for p in all_pairs),
                  "timing_gate_passed": all(r["median_internal_reduction"] >= .15 for r in results)
                  and sum(p["internal_reduction"] > 0 for p in all_pairs) >= 5,
                  "ciphertext_transfer_reduced": False, "malicious_garbler_qualified": False,
                  "trustless_funded_verdict_binding": False, "production_ready": False,
                  "seconds": time.perf_counter() - t}
        out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print("TRACE07C_RECEIPT", json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--manifest", type=Path, default=Path("receipts/trace06b_terminal_manifest.json"))
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    run(json.loads(a.manifest.read_text()), a.out)
