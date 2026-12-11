"""Generate paired component inputs and independently computed known answers."""

import argparse
from copy import deepcopy
from hashlib import sha256, shake_256
import json
from pathlib import Path

from research.heckefolds.hf03.prepare_requests import make_request as hf03_request
from research.heckefolds.hf04 import keccak_reference as k
from research.heckefolds.hf04 import reference as r


class Draw:
    def __init__(self, label):
        self.seed = ("heckefolds/hf04/component-fixture/v1/" + label).encode()
        self.counter = 0

    def ext(self):
        raw = shake_256(self.seed + self.counter.to_bytes(8, "little")).digest(48)
        self.counter += 1
        return [int.from_bytes(raw[i:i+16], "little") % r.P for i in range(0, 48, 16)]


def hf03_retained_cursor(statement):
    # Exact serde_json struct field order in the frozen HF-03 adapter. Standard
    # mode absorbs168 initialization bytes, U32(instance length), the35-byte
    # instance tag, U64(JSON length), JSON, then one32-byte Merkle root.
    keys = ("label", "operators", "schedule", "b", "initial0", "initial1", "terminal")
    encoded = json.dumps({key: statement[key] for key in keys}, ensure_ascii=False,
                         separators=(",", ":")).encode()
    return (247 + len(encoded)) % 168


def make_request(statement, *, cursor=None, execute=False, rho=None, boolean_point=None):
    label = statement["label"]
    if cursor is None:
        cursor = hf03_retained_cursor(statement)
    d, n = len(statement["operators"][0]), len(statement["schedule"])
    N = (1 << (n+1).bit_length()) * d
    draw = Draw(label)
    challenges = {"rho": draw.ext(), "projection": [draw.ext() for _ in range(d)],
                  "boundary": [draw.ext() for _ in range(3*d)],
                  "point": [draw.ext() for _ in range(N.bit_length()-1)]}
    if rho is not None:
        challenges["rho"] = list(rho)
    if boolean_point is not None:
        challenges["point"] = [list(r.ONE if boolean_point >> bit & 1 else r.ZERO)
                               for bit in reversed(range(N.bit_length()-1))]
    expected, encoded, _ = r.evaluate(statement, challenges)
    prefix = shake_256(("heckefolds/hf04/retained-state/v1/" + label).encode()).digest(168 + cursor)
    state, actual_cursor = k.absorb([0]*25, 0, prefix)
    assert actual_cursor == cursor
    state_hex = b"".join(word.to_bytes(8, "little") for word in state).hex()
    binding = {"incoming_state_hex": state_hex, "cursor": cursor, "prefix_hex": prefix.hex()}
    for mode, claims in encoded.items():
        binding[f"{mode}_challenge_hex"] = k.transition(state_hex, cursor, claims).hex()
    return {"schema": r.SCHEMA, "fixture_kind": "execution_fixture" if execute else "hf03_shape",
            "execute": execute, "statement": statement, "challenges": challenges,
            "expected": expected, "binding": binding}


def execution_requests():
    statement = {
        "label": "fixture-general-b-d2-n3",
        "operators": [
            [["0", "1"], [str(r.P-1), "2"]],
            [["5", "8"], ["13", "21"]],
            [["1", str(r.P-1)], ["3", "0"]],
        ],
        "schedule": [2, 0, 2], "b": ["0", "1", str(r.P-1)],
        "initial0": ["0", "1"], "initial1": ["2", "3"], "terminal": ["5", "8"],
    }
    yield make_request(statement, cursor=167, execute=True)
    for label, n, rho, cursor in (("rho-zero", 2, r.ZERO, 0), ("rho-one", 1, r.ONE, 1)):
        item = deepcopy(statement)
        item["label"] = f"fixture-{label}-d2-n{n}"
        item["schedule"], item["b"] = item["schedule"][:n], ["0"]*n
        yield make_request(item, cursor=cursor, execute=True, rho=rho)
    item = deepcopy(statement)
    item["label"] = "fixture-padding-point-d2-n3"
    yield make_request(item, cursor=47, execute=True, boolean_point=15)
    item = {
        "label": "fixture-high-limbs-d1-n1",
        "operators": [[[str(r.P-1)]]], "schedule": [0], "b": [str(r.P-1)],
        "initial0": [str(r.P-1)], "initial1": ["1"], "terminal": [str(r.P-1)],
    }
    yield make_request(item, cursor=167, execute=True, rho=(r.P-1,)*3)


def requests(smoke=False):
    yield from execution_requests()
    if not smoke:
        for family in ("hecke", "generic_commuting", "generic_noncommuting"):
            for d in (2, 8, 16):
                for n in (16, 128, 1024):
                    yield make_request(hf03_request(family, d, n)["statement"])


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    index = []
    for request in requests(args.smoke):
        name = request["statement"]["label"] + ".json"
        payload = json_bytes(request)
        (args.output_dir / name).write_bytes(payload)
        index.append({"file": name, "sha256": sha256(payload).hexdigest(),
                      "execute": request["execute"]})
        print(f"HF-04: prepared {name}", flush=True)
    (args.output_dir / "index.json").write_bytes(json_bytes(index))
    print(f"HF-04: prepared {len(index)} paired component requests")


if __name__ == "__main__":
    main()
