"""Deterministic HF08 source, inherited code, and native evidence bundle."""

import argparse
import gzip
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import tarfile

from research.heckefolds.hf04.package_bundle import SOURCE_NAMES as HF04_SOURCE_NAMES
from research.heckefolds.hf05.package_bundle import SOURCE_NAMES as HF05_SOURCE_NAMES
from research.heckefolds.hf06.package_bundle import SOURCE_NAMES as HF06_SOURCE_NAMES
from research.heckefolds.hf07.package_bundle import SOURCE_NAMES as HF07_SOURCE_NAMES


SOURCE_NAMES = (
    "README.md", "REPORT.md", "EXPERIMENT.md",
    "weighted_algebra.py", "test_weighted_algebra.py", "test_receipts.py", "test_archives.py",
    "prepare_requests.py", "run_suite.py", "verify_recorded_run.py", "package_bundle.py",
    "recorded_run.json", "circuit_summary.json", "hf08-circuits-recorded.zip",
    "circuit_adapter/Cargo.toml", "circuit_adapter/Cargo.lock", "circuit_adapter/README.md",
    "circuit_adapter/FROZEN_SOURCE_HASHES.json", "circuit_adapter/testdata/high-limbs-d1-n1.json",
    "circuit_adapter/src/main.rs", "circuit_adapter/src/model.rs", "circuit_adapter/src/query.rs",
    "circuit_adapter/src/weighted_temporal.rs", "circuit_adapter/src/weighted_tests.rs",
)


def render():
    lab = Path(__file__).resolve().parent
    root = lab.parents[2]
    paths = [lab/name for name in SOURCE_NAMES]
    paths.extend(lab.parent/"hf07"/name for name in HF07_SOURCE_NAMES)
    paths.extend(lab.parent/"hf06"/name for name in HF06_SOURCE_NAMES)
    paths.extend(lab.parent/"hf05"/name for name in HF05_SOURCE_NAMES)
    paths.extend(lab.parent/"hf04"/name for name in HF04_SOURCE_NAMES)
    paths.extend(lab.parent/name for name in (
        "hecke.py", ".gitignore", "hf02/algebra.py", "hf02/prepare_requests.py", "hf03/prepare_requests.py",
    ))
    paths.extend(root/".github/workflows"/name for name in
                 ("heckefolds-hf04.yml", "heckefolds-hf05.yml", "heckefolds-hf06.yml", "heckefolds-hf07.yml", "heckefolds-hf08.yml"))
    paths.append(root/"AGENTS.md")
    entries = {path: path.read_bytes() for path in paths}
    manifest = "".join(f"{sha256(entries[path]).hexdigest()}  {Path(os.path.relpath(path, lab)).as_posix()}\n"
                       for path in sorted(entries)).encode()
    entries[lab/"SHA256SUMS"] = manifest
    raw = BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for path, data in sorted(entries.items()):
            info = tarfile.TarInfo(path.relative_to(root).as_posix())
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            archive.addfile(info, BytesIO(data))
    compressed = BytesIO()
    with gzip.GzipFile(fileobj=compressed, mode="wb", filename="", mtime=0) as out:
        out.write(raw.getvalue())
    payload = compressed.getvalue()
    return lab, {"SHA256SUMS": manifest, "hf08-bundle.tar.gz": payload,
                 "hf08-bundle.sha256": f"{sha256(payload).hexdigest()}  hf08-bundle.tar.gz\n".encode()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    lab, outputs = render()
    for name, data in outputs.items():
        path = lab/name
        if args.check:
            if not path.exists() or path.read_bytes() != data:
                raise SystemExit("HF-08 bundle mismatch: "+name)
        else:
            path.write_bytes(data)
    print("HF-08: bundle matches sources" if args.check else "HF-08: bundle written")
    print(outputs["hf08-bundle.sha256"].decode().strip())


if __name__ == "__main__":
    main()
