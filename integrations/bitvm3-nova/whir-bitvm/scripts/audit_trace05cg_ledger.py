#!/usr/bin/env python3
"""Independently audit a TRACE05CG composition receipt; never execute its data."""
import argparse
import copy
import hashlib
import json
from collections import Counter
from pathlib import Path
import zipfile

SCHEMA = "whir-trace05c/compositional-cost-ledger/v1"
EXPECTED_SHA256 = "a47b4de2575b4bd436cd5d642e83085ce0d8b72594d56e600e7dc1333f2ce99e"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def audit(j):
    require(j["schema"] == SCHEMA and j["width"] == 8, "schema or width")
    require(j["boundary_eq_nonfree"] == 4625 and j["shared_boundary_delta"] == 241454, "gate constants")
    generic = {int(k): v for k, v in j["generic_counts"].items()}
    pinned = {int(k): v for k, v in j["pinned_memory_counts"].items()}
    require(set(generic) == set(range(6)) and set(pinned) == set(range(15)), "template coverage")
    require(all(type(v) is int and v > 0 for v in (*generic.values(), *pinned.values())), "template cost")
    rows = []
    expected_labels = {"shard0_cpu", "shard0_gpu", "shard1_cpu", "shard1_gpu"}
    require(len(j["fixture_runs"]) == 4 and {f["label"] for f in j["fixture_runs"]} == expected_labels, "fixture coverage")
    for f in j["fixture_runs"]:
        counts, lengths = Counter(), Counter()
        local = control = shared = max_shared = over_budget = 0
        shapes = set()
        for row in f["shape_histogram"]:
            ops, n = tuple(row["opcodes"]), row["count"]
            require(1 <= len(ops) <= 8 and type(n) is int and n > 0, "shape or multiplicity")
            require(ops not in shapes and all(o in pinned for o in ops), "duplicate or invalid shape")
            shapes.add(ops)
            length = len(ops)
            g = sum(pinned[o] for o in ops)
            c = g + (length - 1) * 4625 + 62 + 2 * length
            s = c - (length - 1) * 241454
            require(s > 0, "nonpositive leaf cost")
            local += n * g
            control += n * c
            shared += n * s
            max_shared = max(max_shared, s)
            over_budget += n * (16 * s > 2**30)
            lengths[length] += n
            for o in ops:
                counts[o] += n
        mem_leaves = sum(lengths.values())
        mem_steps = sum(counts.values())
        require(len(shapes) == f["distinct_opcode_shapes"], "shape coverage")
        require(dict(lengths) == {int(k): v for k, v in f["length_histogram"].items()}, "length histogram")
        require(mem_leaves == f["memory_leaves"] and mem_steps == f["memory_steps"], "memory coverage")
        require(mem_steps + f["nonmemory_steps"] == f["steps"], "step coverage")
        require(mem_leaves + f["nonmemory_steps"] == f["leaves"], "leaf coverage")
        require(counts[14] == f["branches"], "branch count")
        other_cost = f["baseline_generic_nonfree"] - mem_steps * generic[5]
        require(other_cost >= 0, "non-memory cost")
        require(local + other_cost == f["pinned_local_nonfree"], "pinned ledger")
        require(control + other_cost == f["independent_path_nonfree"], "control ledger")
        require(shared + other_cost == f["shared_path_nonfree"], "linked ledger")
        require(control - shared == (mem_steps - mem_leaves) * 241454 == f["shared_boundary_savings"], "sharing delta")
        require(16 * max_shared == f["max_projected_leaf_ciphertext_bytes"], "leaf peak")
        require(over_budget == f["leaves_above_1gib"], "budget count")
        for sample in f["sampled_exact_composition_checks"]:
            require(sample["composition_count_match"], "sample check")
            require(sample["measured_control"] - sample["measured_shared"] == (sample["length"] - 1) * 241454, "sample delta")
        rows.append({"label": f["label"], "shapes": len(shapes), "steps": f["steps"], "leaves": f["leaves"],
                     "baseline_nonfree": f["baseline_generic_nonfree"], "pinned_nonfree": local + other_cost,
                     "control_nonfree": control + other_cost, "shared_nonfree": shared + other_cost,
                     "bound_projection_nonfree": shared + other_cost + 512 * mem_leaves,
                     "max_projected_bound_leaf_bytes": 16 * (max_shared + 512),
                     "sampled_windows": len(f["sampled_exact_composition_checks"])})
    totals = {k: sum(r[k] for r in rows) for k in ("steps", "leaves", "baseline_nonfree", "pinned_nonfree", "control_nonfree", "shared_nonfree", "bound_projection_nonfree", "sampled_windows")}
    for k in ("steps", "leaves", "baseline_nonfree", "pinned_nonfree", "control_nonfree", "shared_nonfree"):
        require(totals[k] == j["aggregate_" + k], "aggregate " + k)
    require(len(j["local_samples"]) == 4 * j["distinct_real_signatures"], "local sample count")
    require(all(j[k] is False for k in ("formal_implementation_refinement", "full_macro_schedule_enforcement", "full_trace_garbling_executed", "production_ready")), "scope promotion")
    return {"schema": "whir-trace05cg/independent-ledger-audit/v1", "rows": rows, "totals": totals,
            "bound_projection_ratio": totals["baseline_nonfree"] / totals["bound_projection_nonfree"],
            "average_bound_ciphertext_tib": 4 * totals["bound_projection_nonfree"] / 2**40,
            "scope": "shape arithmetic and sample deltas; no exhaustive all-PC circuit count or full trace garbling"}


def negative_canaries(j):
    edits = [lambda x: x["fixture_runs"][0]["shape_histogram"][0].__setitem__("count", 0),
             lambda x: x["fixture_runs"][0]["shape_histogram"].append(x["fixture_runs"][0]["shape_histogram"][0]),
             lambda x: x["fixture_runs"][0].__setitem__("shared_path_nonfree", 0),
             lambda x: x["fixture_runs"][0].__setitem__("memory_steps", 0),
             lambda x: x.__setitem__("full_trace_garbling_executed", True)]
    for edit in edits:
        bad = copy.deepcopy(j)
        edit(bad)
        try:
            audit(bad)
        except ValueError:
            continue
        raise AssertionError("invalid ledger accepted")
    return len(edits)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("receipt", type=Path, help="raw receipt.json or original artifact ZIP")
    p.add_argument("--verify-original", action="store_true")
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    if a.receipt.suffix == ".zip":
        with zipfile.ZipFile(a.receipt) as z:
            raw = z.read("receipt.json")
    else:
        raw = a.receipt.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if a.verify_original:
        require(digest == EXPECTED_SHA256, "original receipt SHA-256")
    j = json.loads(raw)
    result = audit(j)
    result["source_receipt_sha256"] = digest
    result["negative_canaries"] = negative_canaries(j)
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if a.out:
        a.out.write_text(text, encoding="utf-8")
    else:
        print(text, end="")


if __name__ == "__main__":
    main()
