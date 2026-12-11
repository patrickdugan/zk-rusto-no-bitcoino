"""Deterministic query identities and resource ledger for the paired CPU study."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from research.heckefolds.hf02.prepare_requests import GOLDILOCKS
from research.heckefolds.hf02.queries import Problem
from research.heckefolds.hf03.prepare_requests import requests
from research.heckefolds.hf03.structured import FieldOps, StructuredQueries, dense_mle


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def run():
    rows, checks, shapes = [], 0, {}
    for request in requests():
        s = request["statement"]
        p = Problem(tuple(tuple(tuple(map(int, row)) for row in matrix) for matrix in s["operators"]),
                    tuple(s["schedule"]), tuple(map(int, s["b"])), GOLDILOCKS)
        flat = tuple(map(int, request["witness"]))
        trace = tuple(flat[i:i + p.d] for i in range(0, len(flat), p.d))
        assert all(not any(error) for error in p.errors(trace))
        forms = StructuredQueries.compile(p, 17, tuple(3 * j + 1 for j in range(p.d)),
                                          tuple(7 * j + 2 for j in range(3 * p.d)))
        dense = forms.dense_forms()
        assert p.dot(dense[0][:len(flat)], trace) == 0
        bits = forms.padded_words.bit_length() - 1
        points = ((0,) * bits, (1,) * bits, tuple(j * 5 + 3 for j in range(bits)),
                  tuple(GOLDILOCKS - 1 - 2 * j for j in range(bits)))
        for point in points:
            assert forms.residual_mle(point) == dense_mle(dense[0], point, GOLDILOCKS)
            assert forms.boundary_mle(point) == dense_mle(dense[1], point, GOLDILOCKS)
            checks += 2
        dense_ops, structured_ops = FieldOps(GOLDILOCKS), FieldOps(GOLDILOCKS)
        dense_mle(dense[0], points[2], GOLDILOCKS, dense_ops)
        dense_mle(dense[1], points[2], GOLDILOCKS, dense_ops)
        forms.residual_mle(points[2], structured_ops)
        forms.boundary_mle(points[2], structured_ops)
        ledger = forms.storage_ledger()
        ledger["dense_final_mle_reference_operations"] = dense_ops.counts()
        ledger["structured_final_mle_reference_operations"] = structured_ops.counts()
        key = (p.d, p.n)
        if key in shapes:
            assert ledger == shapes[key]
        else:
            shapes[key] = ledger
        rows.append({"label": s["label"], "request_sha256": digest(request),
                     "public_statement_sha256": digest(s), "ledger": ledger})
    return {
        "schema": "heckefolds.hf03.query-receipt.v1",
        "base_HF02_commit": "a46e9c5430f8de0c3125f810eda297e6edbb10c7",
        "public_requests": len(rows), "paired_proof_arms": 2 * len(rows),
        "dense_structured_mle_identity_checks": checks,
        "same_ledger_across_operator_families": True,
        "point_order": "MSB-first; time prefix, coordinate suffix",
        "layout": "time-major trace, power-of-two dimension, unused zero-weight padding",
        "timing_scope": "native Rust measurements are separate; operation counts describe this Python reference",
        "shared_work": "same public matrices, schedule, witness, two prescribed claims, and cached matrix adjoints",
        "prover_scope": "upstream prover still uses witness-sized buffers and reads the committed trace",
        "rows": rows,
    }


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--output", type=Path)
    group.add_argument("--check", type=Path)
    args = parser.parse_args()
    result = run()
    if args.check:
        if json.loads(args.check.read_text()) != result:
            raise SystemExit("HF-03 query receipt mismatch")
        print("HF-03: query receipt matches")
    else:
        args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
        print("HF-03: query receipt written")


if __name__ == "__main__":
    main()
