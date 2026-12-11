"""Generate paired HF-03 fixtures with identical public statements for both arms."""

import argparse
import json
from pathlib import Path

from research.heckefolds.hf02.prepare_requests import make_request as hf02_request


FAMILIES = ("hecke", "generic_commuting", "generic_noncommuting")
DIMENSIONS = (2, 8, 16)
TRANSITIONS = (16, 128, 1024)
SCHEMA = "heckefolds.hf03.whir-request.v1"


def make_request(family, dimension, transitions):
    request = hf02_request(family, dimension, transitions)
    request["schema"] = SCHEMA
    return request


def requests(smoke=False):
    for family in FAMILIES:
        for dimension in ((2,) if smoke else DIMENSIONS):
            for transitions in ((16,) if smoke else TRANSITIONS):
                yield make_request(family, dimension, transitions)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    for request in requests(args.smoke):
        name = request["statement"]["label"] + ".json"
        (args.output_dir / name).write_text(json.dumps(request, sort_keys=True, indent=2) + "\n")
        count += 1
    print(f"HF-03: wrote {count} shared requests for paired dense and structured forms")


if __name__ == "__main__":
    main()
