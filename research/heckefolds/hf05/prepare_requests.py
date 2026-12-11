"""Fixed HF05 registry: frozen baselines, public crossover sweep and dynamic twins."""

import argparse
from copy import deepcopy
from hashlib import sha256, shake_256
from pathlib import Path

from research.heckefolds.hf03.prepare_requests import make_request as statement_request
from research.heckefolds.hf04.prepare_requests import (
    json_bytes, make_request, requests as old_requests,
)
from research.heckefolds.hf04 import reference as r
from research.heckefolds.hf04 import keccak_reference as k


SCHEMA = "heckefolds.hf05.circuit-request.v1"
DIMENSIONS = (1, 2, 4, 8, 16)
TRANSITIONS = (1, 2, 3, 4, 6, 7, 8, 12, 14, 15, 16, 30, 31, 32)


def upgrade(request, kind=None):
    result = deepcopy(request)
    result["schema"] = SCHEMA
    if kind is not None:
        result["fixture_kind"] = kind
    return result


def alias_statements():
    """Public constants exercise zero folding, wire aliases, K1 and K3."""
    definitions = (
        ("zero", 2, 3, ("zero",), (0, 0, 0), False),
        ("identity", 2, 3, ("identity",), (0, 0, 0), False),
        ("repeated-columns", 2, 3, ("repeated",), (0, 0, 0), False),
        ("zero-identity", 4, 3, ("zero", "identity", "repeated"), (0, 1, 2), False),
        ("shared-operators", 2, 6, ("identity", "identity", "repeated"), (0, 1, 2, 2, 1, 0), False),
        ("zero-b", 4, 3, ("zero", "identity", "repeated"), (0, 1, 2), True),
    )
    for name, d, n, types, schedule, zero_b in definitions:
        matrices = {
            "zero": [[0]*d for _ in range(d)],
            "identity": [[int(i == j) for j in range(d)] for i in range(d)],
            "repeated": [[5+8*i]*d for i in range(d)],
        }
        operators = [deepcopy(matrices[kind]) for kind in types]
        b = [0 if zero_b else (0, 1, r.P-1)[i % 3] for i in range(n)]
        if name == "shared-operators":
            b = [0, 1, 2, 123456789, r.P-1, 195660]
        initial0, initial1 = list(range(d)), list(range(2, d+2))
        previous, current = initial0, initial1
        for index, coefficient in zip(schedule, b):
            matrix = operators[index]
            following = [(sum(matrix[i][j]*current[j] for j in range(d))
                          - coefficient*previous[i]) % r.P for i in range(d)]
            previous, current = current, following
        yield {"label": f"hf05-alias-{name}-d{d}-n{n}",
               "operators": [[[str(x) for x in row] for row in matrix] for matrix in operators],
               "schedule": list(schedule), "b": list(map(str, b)),
               "initial0": list(map(str, initial0)), "initial1": list(map(str, initial1)),
               "terminal": list(map(str, current))}


def dynamic_twin(base, ordinal):
    """Change all private/runtime inputs with byte-identical public parameters."""
    request = deepcopy(base)
    seed = f"heckefolds/hf05/dynamic-twin/v1/{ordinal}".encode()
    counter = 0

    def draw():
        nonlocal counter
        raw = shake_256(seed + counter.to_bytes(8, "little")).digest(48)
        counter += 1
        return [int.from_bytes(raw[i:i+16], "little") % r.P for i in range(0, 48, 16)]

    old = request["challenges"]
    request["challenges"] = {"rho": draw(),
                             "projection": [draw() for _ in old["projection"]],
                             "boundary": [draw() for _ in old["boundary"]],
                             "point": [draw() for _ in old["point"]]}
    if ordinal in (1, 2, 4):
        request["challenges"]["rho"] = list({1: r.ZERO, 2: r.ONE, 4: (r.P-1,)*3}[ordinal])
    expected, encoded, _ = r.evaluate(request["statement"], request["challenges"])
    cursor = request["binding"]["cursor"]
    prefix = shake_256(seed + b"/retained-state").digest(168 + cursor)
    state, actual_cursor = k.absorb([0]*25, 0, prefix)
    assert cursor == actual_cursor
    state_hex = b"".join(word.to_bytes(8, "little") for word in state).hex()
    request["binding"] = {"cursor": cursor, "prefix_hex": prefix.hex(),
                          "incoming_state_hex": state_hex}
    for mode, claims in encoded.items():
        request["binding"][f"{mode}_challenge_hex"] = k.transition(state_hex, cursor, claims).hex()
    request["expected"] = expected
    request["fixture_kind"] = "public_twin"
    request["execute"] = True
    return request


def registry():
    entries = []

    def add(request, category, *, filename=None, twin_of=None):
        entries.append({"file": filename or request["statement"]["label"]+".json",
                        "request": request, "category": category, "twin_of": twin_of})

    for request in old_requests():
        add(upgrade(request), "hf04_regression")
    old_labels = {entry["request"]["statement"]["label"] for entry in entries}
    for d in DIMENSIONS:
        for n in TRANSITIONS:
            statement = statement_request("hecke", d, n)["statement"]
            if statement["label"] in old_labels:
                continue
            execute = d*n <= 8 or (d, n) in ((1, 14), (2, 6))
            add(upgrade(make_request(statement, execute=execute), "crossover_sweep"), "hecke_crossover")
    for statement in alias_statements():
        add(upgrade(make_request(statement, execute=True), "crossover_sweep"), "alias_general_b")
    by_label = {entry["request"]["statement"]["label"]: entry for entry in entries}
    hecke_label = lambda d, n: statement_request("hecke", d, n)["statement"]["label"]
    twins = ("fixture-high-limbs-d1-n1", "hf05-alias-zero-identity-d4-n3",
             hecke_label(2, 3), hecke_label(4, 3))
    for ordinal, label in enumerate(twins, 1):
        base = by_label[label]
        add(dynamic_twin(base["request"], ordinal), "public_twin",
            filename=label+".twin.json", twin_of=base["file"])
    if len(entries) != 109 or len({entry["file"] for entry in entries}) != 109:
        raise ValueError("HF05 fixed registry cardinality changed")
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
    print(f"HF-05: prepared {len(entries)} requests; "
          f"{sum(entry['request']['execute'] for entry in entries)} bounded executions", flush=True)


if __name__ == "__main__":
    main()
