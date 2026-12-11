"""Build or verify the deterministic HF-02 source, receipt, and proof bundle."""

import argparse
import gzip
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import tarfile


SOURCE_NAMES = (
    "README.md", "REPORT.md", "algebra.py", "test_algebra.py",
    "queries.py", "test_queries.py", "prepare_requests.py", "run_whir_suite.py",
    "study.py", "algebra_receipt.json", "backend_summary.json",
    "verify_recorded_run.py", "hf02-whir-run-04688a.zip", "package_bundle.py",
    "whir_adapter/Cargo.toml", "whir_adapter/Cargo.lock",
    "whir_adapter/README.md", "whir_adapter/.gitignore",
    "whir_adapter/src/main.rs",
)


def render():
    lab = Path(__file__).resolve().parent
    root = lab.parents[2]
    paths = [lab / name for name in SOURCE_NAMES]
    paths.extend((lab.parent / "hecke.py", lab.parent / ".gitignore",
                  root / ".github/workflows/heckefolds-hf02.yml"))
    entries = {path: path.read_bytes() for path in paths}
    manifest = "".join(
        f"{sha256(entries[path]).hexdigest()}  {Path(os.path.relpath(path, lab)).as_posix()}\n"
        for path in sorted(paths)
    ).encode()
    entries[lab / "SHA256SUMS"] = manifest
    tar_bytes = BytesIO()
    with tarfile.open(fileobj=tar_bytes, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for path, data in sorted(entries.items()):
            info = tarfile.TarInfo(path.relative_to(root).as_posix())
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            archive.addfile(info, BytesIO(data))
    compressed = BytesIO()
    with gzip.GzipFile(fileobj=compressed, mode="wb", filename="", mtime=0) as output:
        output.write(tar_bytes.getvalue())
    payload = compressed.getvalue()
    return lab, {
        "SHA256SUMS": manifest,
        "hf02-bundle.tar.gz": payload,
        "hf02-bundle.sha256": f"{sha256(payload).hexdigest()}  hf02-bundle.tar.gz\n".encode(),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    lab, outputs = render()
    for name, data in outputs.items():
        destination = lab / name
        if args.check:
            if not destination.exists() or destination.read_bytes() != data:
                raise SystemExit(f"Bundle mismatch: {name}")
        else:
            destination.write_bytes(data)
    print("HF-02: bundle matches sources" if args.check else "HF-02: bundle written")
    print(outputs["hf02-bundle.sha256"].decode().strip())


if __name__ == "__main__":
    main()
