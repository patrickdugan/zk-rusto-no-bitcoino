"""Deterministic HFC-01 standalone source/evidence archive and digest replay."""

from __future__ import annotations

import argparse
import gzip
from hashlib import sha256
import io
from pathlib import Path
import tarfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ARCHIVE = HERE / "hfc01-bundle.tar.gz"
ARCHIVE_HASH = HERE / "hfc01-bundle.sha256"
MANIFEST = HERE / "SHA256SUMS"


def sources():
    result = [path for path in HERE.iterdir() if path.is_file() and path.suffix in (".py", ".md", ".json")]
    result.extend([ROOT / "AGENTS.md", ROOT / "research/heckefolds/hecke.py",
                   ROOT / "research/heckefolds/FRAMEWORK.md"])
    workflow = ROOT / ".github/workflows/heckefolds-hfc01.yml"
    if workflow.exists():
        result.append(workflow)
    for path in result:
        if path.is_symlink():
            raise ValueError("symlink source is outside the deterministic bundle policy")
    return sorted(result, key=lambda path: path.relative_to(ROOT).as_posix())


def manifest_bytes(paths):
    return "".join(f"{sha256(path.read_bytes()).hexdigest()}  {path.relative_to(ROOT).as_posix()}\n"
                   for path in paths).encode("ascii")


def archive_bytes(paths, manifest):
    payloads = {path.relative_to(ROOT).as_posix(): path.read_bytes() for path in paths}
    payloads[MANIFEST.relative_to(ROOT).as_posix()] = manifest
    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, data in sorted(payloads.items()):
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime = len(data), 0o644, 0
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    paths = sources()
    manifest = manifest_bytes(paths)
    archive = archive_bytes(paths, manifest)
    archive_digest = sha256(archive).hexdigest()
    digest_line = f"{archive_digest}  {ARCHIVE.relative_to(ROOT).as_posix()}\n".encode("ascii")
    if args.write:
        MANIFEST.write_bytes(manifest)
        ARCHIVE.write_bytes(archive)
        ARCHIVE_HASH.write_bytes(digest_line)
    elif MANIFEST.read_bytes() != manifest or ARCHIVE.read_bytes() != archive or ARCHIVE_HASH.read_bytes() != digest_line:
        raise SystemExit("HFC-01 source manifest or deterministic bundle differs")
    print(f"HFC-01 bundle passed: {len(paths)} source/evidence files, {len(archive)} bytes, SHA-256 {archive_digest}")


if __name__ == "__main__":
    main()
