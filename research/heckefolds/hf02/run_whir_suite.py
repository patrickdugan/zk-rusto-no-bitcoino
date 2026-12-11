"""Run the compiled adapter and preserve one receipt per request."""

import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--requests", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    receipts = []
    requests = sorted(args.requests.glob("*.json"))
    if not requests:
        raise SystemExit("No requests found")
    if args.verify_only:
        with TemporaryDirectory(prefix="hf02-public-") as temp:
            for request in requests:
                public = json.loads(request.read_text())
                public.pop("witness", None)
                public_path = Path(temp) / request.name
                public_path.write_text(json.dumps(public, sort_keys=True) + "\n")
                subprocess.run([str(args.binary.resolve()), "--verify", str(public_path),
                                str(args.output / request.name)], check=True)
        print(f"HF-02: replayed {len(requests)} saved proofs using public statements only")
        return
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
