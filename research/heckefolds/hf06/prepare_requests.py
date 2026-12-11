"""Pre-registered HF06 temporal experiment and immutable HF05 regression inputs."""

import argparse
from copy import deepcopy
from hashlib import sha256, shake_256
from pathlib import Path

from research.heckefolds.hf03.prepare_requests import make_request as statement_request
from research.heckefolds.hf04.prepare_requests import json_bytes, make_request
from research.heckefolds.hf04 import reference as r
from research.heckefolds.hf05.prepare_requests import registry as old_registry, dynamic_twin


SCHEMA = "heckefolds.hf06.circuit-request.v1"
PERIOD_CAP = 32
PERIOD_LENGTHS = (20, 21, 22, 41, 42, 43, 62, 63, 64, 65)


def finite_period(sequence, cap=PERIOD_CAP):
    for period in range(1, min(len(sequence), cap)+1):
        if all(value == sequence[i % period] for i, value in enumerate(sequence)):
            return period
    return None


def registered_schedule(n, rotation=0):
    return [((j*j + 3*j + j//3) % 7) % 2 for j in range(rotation, rotation+n)]


def arbitrary_sequence(label, n, *, modulus):
    raw = shake_256(("heckefolds/hf06/public-sequence/v1/"+label).encode()).digest(16*n)
    return [int.from_bytes(raw[16*i:16*(i+1)], "little") % modulus for i in range(n)]


def statement(label, d, schedule, b):
    n = len(schedule)
    result = deepcopy(statement_request("hecke", d, n)["statement"])
    operators = [[[int(x) for x in row] for row in matrix] for matrix in result["operators"]]
    if max(schedule) >= 2:
        operators.append([[(13+3*i+7*j+int(i == j)) % r.P for j in range(d)] for i in range(d)])
    previous = list(map(int, result["initial0"]))
    current = list(map(int, result["initial1"]))
    for index, coefficient in zip(schedule, b):
        following = [(sum(operators[index][i][j]*current[j] for j in range(d))
                      - coefficient*previous[i]) % r.P for i in range(d)]
        previous, current = current, following
    result.update(label=label, operators=[[[str(x) for x in row] for row in matrix] for matrix in operators],
                  schedule=list(schedule), b=list(map(str, b)), terminal=list(map(str, current)))
    return result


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
        value["fixture_kind"] = "temporal_sweep"
        add(value, category)

    for old in old_registry():
        add(old["request"], "hf05_regression", filename=old["file"], twin_of=old["twin_of"])

    for d in (1, 2):
        for n in PERIOD_LENGTHS:
            new(f"hf06-period21-d{d}-n{n}", d, registered_schedule(n), [0]*n,
                "period_boundary", execute=d == 1 and n <= 30)
    new("hf06-period21-d1-n30", 1, registered_schedule(30), [0]*30,
        "period_execution", execute=True)

    for rotation in (1, 7, 20):
        new(f"hf06-rotation{rotation}-d2-n65", 2, registered_schedule(65, rotation), [0]*65,
            "period_rotation", periods=(21, 1))

    new("hf06-schedule-cap32-d1-n65", 1, [int(i % 32 == 31) for i in range(65)], [0]*65,
        "period_cap", periods=(32, 1))
    new("hf06-schedule-overcap33-d1-n65", 1, [int(i % 33 == 32) for i in range(65)], [0]*65,
        "period_cap", periods=(None, 1))
    late = registered_schedule(65)
    late[-1] ^= 1
    new("hf06-schedule-late-mutation-d2-n65", 2, late, [0]*65,
        "period_cap", periods=(None, 1))
    new("hf06-b-cap32-d2-n65", 2, registered_schedule(65), [2*int(i % 32 == 31) for i in range(65)],
        "period_cap", periods=(21, 32))
    new("hf06-b-overcap33-d2-n65", 2, registered_schedule(65), [7*int(i % 33 == 32) for i in range(65)],
        "period_cap", periods=(21, None))

    for n in (64, 128):
        label = f"hf06-aperiodic-d2-n{n}"
        new(label, 2, arbitrary_sequence(label, n, modulus=2), [0]*n,
            "aperiodic_schedule", periods=(None, 1))
    new("hf06-aperiodic-schedule-d16-n1024", 16,
        arbitrary_sequence("schedule1024", 1024, modulus=2), [0]*1024,
        "matched_aperiodic", periods=(None, 1))
    new("hf06-aperiodic-b-d16-n1024", 16, registered_schedule(1024),
        [[0, 1, 2, 7][index] for index in arbitrary_sequence("b1024", 1024, modulus=4)],
        "matched_aperiodic", periods=(21, None))
    b3 = [0, 123456789, r.P-1]
    new("hf06-periodic-b-d2-n65", 2, registered_schedule(65), [b3[i % 3] for i in range(65)],
        "coefficient_period", periods=(21, 3))
    new("hf06-aperiodic-b-d2-n65", 2, registered_schedule(65),
        arbitrary_sequence("b65", 65, modulus=r.P), "coefficient_period", periods=(21, None))
    new("hf06-aperiodic-schedule-periodic-b-d2-n65", 2,
        arbitrary_sequence("schedule65", 65, modulus=2), [b3[i % 3] for i in range(65)],
        "coefficient_period", periods=(None, 3))

    b5 = [0, 2, r.P-1, 123456789, 7]
    new("hf06-mixed-periods-d1-n14", 1, [i % 3 for i in range(14)], [b5[i % 5] for i in range(14)],
        "period_execution", execute=True, periods=(3, 5))
    new("hf06-rotated-general-b-d1-n30", 1, registered_schedule(30, 7), [b3[i % 3] for i in range(30)],
        "period_execution", execute=True)

    by_name = {entry["file"]: entry for entry in entries}
    for ordinal, name in enumerate(("hf06-period21-d1-n30.json", "hf06-mixed-periods-d1-n14.json"), 1):
        twin = dynamic_twin(by_name[name]["request"], ordinal)
        add(twin, "public_twin", filename=name[:-5]+".twin.json", twin_of=name)
    if len(entries) != 149 or len({entry["file"] for entry in entries}) != 149:
        raise ValueError("HF06 fixed registry cardinality changed")
    if sum(entry["request"]["execute"] for entry in entries) != 39:
        raise ValueError("HF06 bounded execution registration changed")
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
    print(f"HF-06: prepared {len(entries)} requests with 39 bounded executions", flush=True)


if __name__ == "__main__":
    main()
