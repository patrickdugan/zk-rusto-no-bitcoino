"""Run the compiled adapter and preserve one receipt per request."""

import argparse
import json
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--requests", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    receipts = []
    requests = sorted(args.requests.glob("*.json"))
    if not requests:
        raise SystemExit("No requests found")
    for request in requests:
        receipt = args.output / request.name
        subprocess.run([str(args.binary.resolve()), str(request), str(receipt)], check=True)
        value = json.loads(receipt.read_text())
        receipts.append(value)
        print(json.dumps({"request": request.name, "receipt": value}, sort_keys=True), flush=True)
    (args.output / "suite.json").write_text(json.dumps(receipts, indent=2, sort_keys=True) + "\n")
    print(f"HF-02: completed {len(receipts)} actual WHIR calls")


if __name__ == "__main__":
    main()
