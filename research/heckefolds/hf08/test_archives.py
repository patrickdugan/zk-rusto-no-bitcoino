"""Bounded archive parsing and canonical-name checks are independent of receipts."""

from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import warnings
import zipfile

from research.heckefolds.hf08.verify_recorded_run import read_artifact, _basename, _member_path


def archive_bytes(entries):
    output = BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(output, "w") as archive:
            for name, value in entries:
                archive.writestr(name, value)
    return output.getvalue()


class ArchiveTests(unittest.TestCase):
    def read(self, data, **changes):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/"data.zip").write_bytes(data)
            artifact = {"file": "data.zip", "bytes": len(data), "sha256": sha256(data).hexdigest()}
            artifact.update(changes)
            return read_artifact({"artifact": artifact}, root)

    def test_small_canonical_archive_read(self):
        self.assertEqual(self.read(archive_bytes([("receipt/a.json", b"{}\n")])),
                         {"receipt/a.json": b"{}\n"})

    def test_unsafe_duplicate_and_aliased_member_rejections(self):
        for entries in (([('../escape', b'x')]), ([('/escape', b'x')]),
                        ([('a\\b', b'x')]), ([('a//b', b'x')]),
                        ([('a', b'x'), ('a', b'y')]), ([('a/', b''), ('a', b'x')])):
            with self.assertRaises(ValueError):
                self.read(archive_bytes(entries))

    def test_digest_length_and_artifact_name_rejections(self):
        data = archive_bytes([("a", b"x")])
        for change in ({"sha256": "00"*32}, {"bytes": len(data)+1}, {"bytes": True}, {"file": "../data.zip"}):
            with self.assertRaises(ValueError):
                self.read(data, **change)

    def test_path_helpers_require_canonical_names(self):
        for value in ("", ".", "..", "a/b", "a\\b", None):
            with self.assertRaises(ValueError):
                _basename(value)
        for value in ("a/../b", "a/./b", "/a", "", None):
            with self.assertRaises(ValueError):
                _member_path(value)


if __name__ == "__main__":
    unittest.main()
