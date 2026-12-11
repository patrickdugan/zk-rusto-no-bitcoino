"""Run paired native proofs or replay their saved payloads with public inputs."""

import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def receipt_paths(comparison_path):
    comparison = json.loads(comparison_path.read_text())
    files = comparison["arm_receipt_files"]
    if set(files) != {"dense", "structured"}:
        raise ValueError("comparison must contain both registered form modes")
    paths = {}
    for mode, name in files.items():
        if not isinstance(name, str) or Path(name).name != name or "\\" in name:
            raise ValueError("receipt filename must be a basename")
        path = comparison_path.parent / name
        if not path.is_file():
            raise ValueError("paired arm receipt is absent")
        if json.loads(path.read_text()).get("form_mode") != mode:
            raise ValueError("receipt form mode does not match the comparison arm")
        paths[mode] = path
    if len({path.name for path in paths.values()}) != 2:
        raise ValueError("comparison must name two distinct arm receipts")
    return paths


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--requests", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    binary = str(args.binary.resolve())
    requests = sorted(args.requests.glob("*.json"))
    if not requests:
        raise SystemExit("No requests found")
    args.output.mkdir(parents=True, exist_ok=True)
    index = []
    with TemporaryDirectory(prefix="hf03-public-") as temporary:
        for request_path in requests:
            request = json.loads(request_path.read_text())
            comparison_path = args.output / (request_path.stem + ".comparison.json")
            if not args.verify_only:
                subprocess.run([binary, "--compare", str(request_path), str(comparison_path)], check=True)
            arm_paths = receipt_paths(comparison_path)
            if args.verify_only:
                request.pop("witness", None)
                public_path = Path(temporary) / request_path.name
                public_path.write_text(json.dumps(request, sort_keys=True) + "\n")
                for arm_path in arm_paths.values():
                    subprocess.run([binary, "--verify", str(public_path), str(arm_path)], check=True)
            index.append({"request": request_path.name, "comparison": comparison_path.name,
                          "arm_receipt_files": {mode: path.name for mode, path in arm_paths.items()}})
            print(f"HF-03: {'replayed' if args.verify_only else 'compared'} {request_path.stem}", flush=True)
    if not args.verify_only:
        (args.output / "suite.json").write_text(json.dumps(index, sort_keys=True, indent=2) + "\n")
    print(f"HF-03: {'public-only replay' if args.verify_only else 'paired proof generation'} passed "
          f"for {len(index)} statements and {2 * len(index)} proof arms")


if __name__ == "__main__":
    main()
