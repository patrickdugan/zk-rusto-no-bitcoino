"""HF08 retains a fixed 42-case subset of HF07 and adds weighted-fold controls."""

import argparse
from copy import deepcopy
from pathlib import Path

from research.heckefolds.hf04 import reference as r
from research.heckefolds.hf04.prepare_requests import json_bytes, make_request
from research.heckefolds.hf06.prepare_requests import statement, registered_schedule
from research.heckefolds.hf07.prepare_requests import (
    registry as frozen_registry, request_index, arbitrary_sequence, arbitrary_b,
)

SCHEMA = "heckefolds.hf08.circuit-request.v1"


def registry():
    entries = []
    for old in frozen_registry():
        name = old["file"]
        if (name.startswith("hf07-") or name in
                ("fixture-high-limbs-d1-n1.json", "hf06-aperiodic-b-d16-n1024.json")):
            item = deepcopy(old)
            item["request"]["schema"] = SCHEMA
            entries.append(item)
    if len(entries) != 42:
        raise ValueError("frozen HF07 subset cardinality changed")
    for name, d, n, coefficients in (
        ("hf08-repeated64", 16, 1024, arbitrary_b("hf08-block64", 64)*16),
        ("hf08-unique64", 16, 1024, arbitrary_sequence("hf08-unique64", 1024, modulus=r.P)),
        ("hf08-unique64", 1, 65, arbitrary_sequence("hf08-small-unique64", 65, modulus=r.P)),
    ):
        label = f"{name}-d{d}-n{n}"
        request = make_request(statement(label, d, registered_schedule(n), coefficients))
        request["schema"], request["fixture_kind"] = SCHEMA, "factor_sweep"
        entries.append({"file": label+".json", "request": request,
                        "category": "weighted_control", "twin_of": None})
    if len(entries) != 45 or sum(e["request"]["execute"] for e in entries) != 12:
        raise ValueError("HF08 registered counts changed")
    return entries


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    entries = registry()
    for entry in entries:
        (args.output_dir/entry["file"]).write_bytes(json_bytes(entry["request"]))
    (args.output_dir/"index.json").write_bytes(json_bytes(request_index(entries)))
    print(f"HF08: prepared {len(entries)} registered requests, 12 bounded executions")


if __name__ == "__main__":
    main()
