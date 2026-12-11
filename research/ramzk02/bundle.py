#!/usr/bin/env python3
"""Bundle RAMZK-02 and its frozen RAMZK-01 dependencies for local replay."""

import argparse
import gzip
from hashlib import sha256
import io
from pathlib import Path
import tarfile

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
ARCHIVE = HERE / "bundle" / "ramzk02-cpu.tar.gz"
CHECKSUM = ARCHIVE.with_suffix(ARCHIVE.suffix + ".sha256")


def build():
    paths = []
    for directory in (HERE, RESEARCH / "ramzk01"):
        for path in directory.rglob("*"):
            if (not path.is_file() or "__pycache__" in path.parts
                    or (directory == HERE and "bundle" in path.relative_to(HERE).parts)):
                continue
            if path.suffix in (".py", ".md", ".json", ".gz", ".sha256") or path.name == ".gitignore":
                paths.append(path)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for path in sorted(paths):
            if path.is_symlink():
                raise ValueError("bundle sources must be ordinary files")
            data = path.read_bytes()
            info = tarfile.TarInfo("RAMZK02/research/" + path.relative_to(RESEARCH).as_posix())
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            archive.addfile(info, io.BytesIO(data))
    output = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0, compresslevel=9) as zipped:
        zipped.write(raw.getvalue())
    return output.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    content = build()
    if args.write:
        ARCHIVE.parent.mkdir(parents=True, exist_ok=True)
        ARCHIVE.write_bytes(content)
        CHECKSUM.write_text(sha256(content).hexdigest() + "  " + ARCHIVE.name + "\n")
    else:
        actual = ARCHIVE.read_bytes()
        if gzip.decompress(actual) != gzip.decompress(content):
            raise SystemExit("RAMZK-02 bundle content mismatch")
        if CHECKSUM.read_text() != sha256(actual).hexdigest() + "  " + ARCHIVE.name + "\n":
            raise SystemExit("RAMZK-02 bundle checksum mismatch")
    print(sha256(ARCHIVE.read_bytes()).hexdigest() + "  " + ARCHIVE.name)


if __name__ == "__main__":
    main()
