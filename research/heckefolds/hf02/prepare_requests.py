"""Generate public mixed-word statements and synthetic trace witnesses for WHIR."""

import argparse
import json
from pathlib import Path

from research.heckefolds.hf02.algebra import build_module, generic_commuting_module


GOLDILOCKS = 18446744069414584321
SCHEMA = "heckefolds.hf02.whir-request.v1"


def noncommuting_module(dimension, field):
    if type(dimension) is not int or dimension < 2:
        raise ValueError("the noncommuting control requires dimension at least two")
    left = [[(3 + i * 7 + j * 11 + int(i == j)) % field
             for j in range(dimension)] for i in range(dimension)]
    right = [[(5 + i * i * 3 + j * 5 + 2 * int(i == j)) % field
              for j in range(dimension)] for i in range(dimension)]
    return {"matrices_mod_field": {"2": left, "3": right}}


def make_request(family, dimension, transitions):
    if family == "hecke":
        module = build_module(dimension, GOLDILOCKS)
    elif family == "generic_commuting":
        module = generic_commuting_module(dimension, GOLDILOCKS)
    elif family == "generic_noncommuting":
        module = noncommuting_module(dimension, GOLDILOCKS)
    else:
        raise ValueError("unknown operator family")
    matrices = [module["matrices_mod_field"][key] for key in ("2", "3")]
    # This is an actual word in the two generators. Its first-order recurrence
    # uses b_r=0; v0 is a dummy zero row and v1 is the word's input vector.
    schedule = [((r * r + 3 * r + r // 3) % 7) % 2 for r in range(transitions)]
    trace = [[0] * dimension, [j + 1 for j in range(dimension)]]
    for index in schedule:
        trace.append([sum(a * x for a, x in zip(row, trace[-1])) % GOLDILOCKS
                      for row in matrices[index]])
    statement = {
        "label": f"{family}-d{dimension}-n{transitions}",
        "operators": [[[str(x) for x in row] for row in matrix] for matrix in matrices],
        "schedule": schedule,
        "b": ["0"] * transitions,
        "initial0": [str(x) for x in trace[0]],
        "initial1": [str(x) for x in trace[1]],
        "terminal": [str(x) for x in trace[-1]],
    }
    return {"schema": SCHEMA, "statement": statement,
            "witness": [str(x) for row in trace for x in row]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    dimensions = (2,) if args.smoke else (2, 8)
    transitions = (16,) if args.smoke else (16, 128)
    count = 0
    for family in ("hecke", "generic_commuting", "generic_noncommuting"):
        for dimension in dimensions:
            for n in transitions:
                request = make_request(family, dimension, n)
                path = args.output_dir / (request["statement"]["label"] + ".json")
                path.write_text(json.dumps(request, indent=2, sort_keys=True) + "\n")
                count += 1
    print(f"HF-02: wrote {count} synthetic word requests")


if __name__ == "__main__":
    main()
