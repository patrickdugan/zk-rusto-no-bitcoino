#!/usr/bin/env python3
"""Build or check a byte-reproducible source, proof-note and receipt archive."""

from __future__ import annotations

import argparse
import gzip
from hashlib import sha256
import io
from pathlib import Path
import tarfile

HERE = Path(__file__).resolve().parent
ARCHIVE = HERE / "bundle" / "ramzk01-cpu.tar.gz"
CHECKSUM = ARCHIVE.with_suffix(ARCHIVE.suffix + ".sha256")


def build_bytes():
    stream = io.BytesIO()
    paths = sorted(path for path in HERE.rglob("*")
                   if path.is_file() and "bundle" not in path.relative_to(HERE).parts
                   and "__pycache__" not in path.parts
                   and (path.suffix in (".py", ".md", ".json") or path.name == ".gitignore"))
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for path in paths:
            if path.is_symlink():
                raise ValueError("bundle sources must be ordinary files")
            content = path.read_bytes()
            info = tarfile.TarInfo("ramzk01/" + path.relative_to(HERE).as_posix())
            info.size, info.mode, info.mtime = len(content), 0o644, 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            archive.addfile(info, io.BytesIO(content))
    compressed = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=compressed, mtime=0, compresslevel=9) as output:
        output.write(stream.getvalue())
    return compressed.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    content = build_bytes()
    checksum = sha256(content).hexdigest() + "  " + ARCHIVE.name + "\n"
    if args.write:
        ARCHIVE.parent.mkdir(parents=True, exist_ok=True)
        ARCHIVE.write_bytes(content)
        CHECKSUM.write_text(checksum, encoding="ascii")
        print(f"wrote {ARCHIVE.name}: {len(content)} bytes; {checksum.strip()}")
    else:
        if not ARCHIVE.is_file():
            raise SystemExit("archive is missing")
        actual = ARCHIVE.read_bytes()
        # Compare the exact tar payload across Python/zlib versions. Rebuilding
        # with a different compressor may choose different equivalent streams.
        if gzip.decompress(actual) != gzip.decompress(content):
            raise SystemExit("archive differs from its current sources")
        actual_checksum = sha256(actual).hexdigest() + "  " + ARCHIVE.name + "\n"
        if not CHECKSUM.is_file() or CHECKSUM.read_text(encoding="ascii") != actual_checksum:
            raise SystemExit("archive checksum file differs")
        print(f"bundle matches current sources: {actual_checksum.strip()}")


if __name__ == "__main__":
    main()
