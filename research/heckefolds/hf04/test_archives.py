from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

from research.heckefolds.hf04.verify_recorded_run import read_artifact


class ArchiveBoundaryTests(unittest.TestCase):
    def archive(self, root, entries):
        path = root/"artifact.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for name, data in entries:
                archive.writestr(name, data)
        raw = path.read_bytes()
        return {"artifact": {"file": "artifact.zip", "bytes": len(raw), "sha256": sha256(raw).hexdigest()}}

    def test_canonical_paths_and_alias_rejection(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = self.archive(root, [("tmp/results/a.json", b"original")])
            self.assertEqual(read_artifact(meta, root), {"tmp/results/a.json": b"original"})
            for path in ("tmp/results/./a.json", "tmp/results//a.json", "../a.json", "/a.json", "tmp\\a.json"):
                meta = self.archive(root, [("tmp/results/a.json", b"original"), (path, b"replacement")])
                with self.assertRaises(ValueError):
                    read_artifact(meta, root)

    def test_aggregate_size_and_member_limits(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = self.archive(root, [("a", b"0123456789"), ("b", b"abcdefghij")])
            with patch("research.heckefolds.hf04.verify_recorded_run.MAX_ARCHIVE_MEMBERS", 1):
                with self.assertRaises(ValueError):
                    read_artifact(meta, root)
            with patch("research.heckefolds.hf04.verify_recorded_run.MAX_UNCOMPRESSED_BYTES", 19):
                with self.assertRaises(ValueError):
                    read_artifact(meta, root)

    def test_filename_and_digest_are_bound(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("../artifact.zip", "/tmp/artifact.zip", "", "dir\\artifact.zip"):
                with self.assertRaises(ValueError):
                    read_artifact({"artifact": {"file": name}}, root)
            meta = self.archive(root, [("a", b"fixture")])
            meta["artifact"]["sha256"] = "00"*32
            with self.assertRaises(ValueError):
                read_artifact(meta, root)


if __name__ == "__main__":
    unittest.main()
