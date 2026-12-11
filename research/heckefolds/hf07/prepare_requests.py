"""Registered HF07 factor experiment with all frozen HF06 inputs retained."""

import argparse
from copy import deepcopy
from hashlib import sha256, shake_256
from pathlib import Path

from research.heckefolds.hf04 import reference as r
from research.heckefolds.hf04.prepare_requests import json_bytes, make_request
from research.heckefolds.hf05.prepare_requests import dynamic_twin
from research.heckefolds.hf06.prepare_requests import (
    finite_period, registered_schedule, statement, registry as old_registry,
)


SCHEMA = "heckefolds.hf07.circuit-request.v1"
FACTOR_VALUES = (0, 2, r.P-1, 123456789, 7)


def arbitrary_sequence(label, n, *, modulus):
    raw = shake_256(("heckefolds/hf07/public-sequence/v1/"+label).encode()).digest(16*n)
    return [int.from_bytes(raw[16*i:16*(i+1)], "little") % modulus for i in range(n)]


def arbitrary_b(label, n):
    return [FACTOR_VALUES[index] for index in arbitrary_sequence(label, n, modulus=len(FACTOR_VALUES))]


def registry():
    entries = []

    def add(value, category, *, filename=None, twin_of=None):
        value = deepcopy(value)
        value["schema"] = SCHEMA
        entries.append({"file": filename or value["statement"]["label"]+".json", "request": value,
                        "category": category, "twin_of": twin_of})

    def new(label, d, schedule, b, category, *, execute=False, periods=None):
        if periods is not None and (finite_period(schedule), finite_period(b)) != periods:
            raise ValueError("registered public sequence periods differ: "+label)
        value = make_request(statement(label, d, schedule, b), execute=execute)
        value["fixture_kind"] = "factor_sweep"
        add(value, category)

    for old in old_registry():
        add(old["request"], "hf06_regression", filename=old["file"], twin_of=old["twin_of"])

    # Matched public grids retain the same operators and starting endpoints.
    # Terminal endpoints are recomputed for the declared recurrence.
    for d in (2, 16):
        for n in (65, 128, 1024):
            schedules = {
                "periodic": registered_schedule(n),
                "aperiodic": arbitrary_sequence(f"grid-schedule-d{d}-n{n}", n, modulus=2),
            }
            coefficients = {
                "periodic": [FACTOR_VALUES[i % len(FACTOR_VALUES)] for i in range(n)],
                "aperiodic": arbitrary_b(f"grid-b-d{d}-n{n}", n),
            }
            for schedule_kind, schedule in schedules.items():
                for b_kind, b in coefficients.items():
                    label = f"hf07-grid-s{schedule_kind}-b{b_kind}-d{d}-n{n}"
                    new(label, d, schedule, b, "factor_grid", periods=(
                        21 if schedule_kind == "periodic" else None,
                        len(FACTOR_VALUES) if b_kind == "periodic" else None))

    b3 = (0, 123456789, r.P-1)
    new("hf07-exec-operator-d1-n14", 1, [0, 1, 0]*4+[0, 1],
        arbitrary_b("exec-operator", 14), "factor_execution", execute=True)
    new("hf07-exec-b-d1-n14", 1, arbitrary_sequence("exec-b", 14, modulus=2),
        [b3[i % 3] for i in range(14)], "factor_execution", execute=True)
    new("hf07-exec-both-d2-n14", 2, [i % 2 for i in range(14)],
        [b3[i % 3] for i in range(14)], "factor_execution", execute=True)
    new("hf07-exec-general-b-d1-n30", 1, registered_schedule(30),
        [FACTOR_VALUES[i % len(FACTOR_VALUES)] for i in range(30)],
        "factor_execution", execute=True)
    new("hf07-exec-noncontiguous-d2-n6", 2, [0, 2, 0, 2, 0, 2],
        [b3[i % 3] for i in range(6)], "factor_execution", execute=True)
    new("hf07-exec-single-operator-d2-n14", 2, [0]*14,
        [b3[i % 3] for i in range(14)], "factor_execution", execute=True)
    new("hf07-exec-zero-b-d1-n30", 1, registered_schedule(30), [0]*30,
        "factor_execution", execute=True)
    new("hf07-exec-sparse-b-d1-n30", 1, registered_schedule(30), [0]*29+[r.P-1],
        "factor_execution", execute=True)
    new("hf07-exec-trailing-zero-b-d1-n30", 1, registered_schedule(30), [2, 7, r.P-1]+[0]*27,
        "factor_execution", execute=True)

    new("hf07-op-cap32-aperiodic-b-d1-n65", 1,
        [int(i % 32 == 31) for i in range(65)], arbitrary_b("cap32-b", 65),
        "factor_cap", periods=(32, None))
    new("hf07-op-overcap33-periodic-b-d1-n65", 1,
        [int(i % 33 == 32) for i in range(65)], [b3[i % 3] for i in range(65)],
        "factor_cap", periods=(None, 3))
    new("hf07-b-cap32-aperiodic-schedule-d2-n65", 2,
        arbitrary_sequence("b-cap32-schedule", 65, modulus=2),
        [2*int(i % 32 == 31) for i in range(65)], "factor_cap", periods=(None, 32))
    late_b = [b3[i % 3] for i in range(65)]
    late_b[-1] = (late_b[-1]+1) % r.P
    new("hf07-b-late-mutation-d2-n65", 2, registered_schedule(65), late_b,
        "factor_cap", periods=(21, None))
    late_schedule = registered_schedule(65)
    late_schedule[-1] ^= 1
    new("hf07-schedule-late-mutation-d2-n65", 2, late_schedule,
        [b3[i % 3] for i in range(65)], "factor_cap", periods=(None, 3))

    by_name = {entry["file"]: entry for entry in entries}
    for ordinal, name in enumerate(("hf07-exec-operator-d1-n14.json", "hf07-exec-b-d1-n14.json"), 1):
        twin = dynamic_twin(by_name[name]["request"], ordinal)
        add(twin, "public_twin", filename=name[:-5]+".twin.json", twin_of=name)

    if len(entries) != 189 or len({entry["file"] for entry in entries}) != 189:
        raise ValueError("HF07 fixed registry cardinality changed")
    if sum(entry["request"]["execute"] for entry in entries) != 50:
        raise ValueError("HF07 bounded execution registration changed")
    if sum(entry["twin_of"] is not None for entry in entries) != 8:
        raise ValueError("HF07 dynamic twin registration changed")
    return entries


def request_index(entries):
    return [{"file": entry["file"], "sha256": sha256(json_bytes(entry["request"])).hexdigest(),
             "execute": entry["request"]["execute"], "category": entry["category"],
             "twin_of": entry["twin_of"]} for entry in entries]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    entries = registry()
    for entry in entries:
        (args.output_dir/entry["file"]).write_bytes(json_bytes(entry["request"]))
    (args.output_dir/"index.json").write_bytes(json_bytes(request_index(entries)))
    print(f"HF-07: prepared {len(entries)} requests with 50 bounded executions", flush=True)


if __name__ == "__main__":
    main()
