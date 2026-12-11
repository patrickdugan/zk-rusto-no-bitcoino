"""Prevent paired replay evidence from aliasing one proof under both arm names."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from research.heckefolds.hf03.run_whir_suite import receipt_paths


class ReplayPairTests(unittest.TestCase):
    def test_pair_identity_and_safe_names(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            for mode in ("dense", "structured"):
                (root / (mode + ".json")).write_text(json.dumps({"form_mode": mode}))
            comparison = root / "case.comparison.json"
            good = {"dense": "dense.json", "structured": "structured.json"}
            comparison.write_text(json.dumps({"arm_receipt_files": good}))
            self.assertEqual(set(receipt_paths(comparison)), {"dense", "structured"})
            for bad in ({"dense": "dense.json", "structured": "dense.json"},
                        {"dense": "structured.json", "structured": "dense.json"},
                        {"dense": "../dense.json", "structured": "structured.json"},
                        {"dense": "dense.json"}):
                comparison.write_text(json.dumps({"arm_receipt_files": bad}))
                with self.assertRaises(ValueError):
                    receipt_paths(comparison)


if __name__ == "__main__":
    unittest.main()
