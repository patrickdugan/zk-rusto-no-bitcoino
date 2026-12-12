from __future__ import annotations

import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest

from . import f6_reproduce as recipe


class RecipeTests(unittest.TestCase):
    def test_plan_has_all_phases_and_records_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            steps = recipe.make_steps(work, recipe.REPOSITORY, work / "trace", work / "flock",
                                      "pqgc04_split_garble", work / "generated.rs")
            self.assertEqual(set(step.phase for step in steps), set(recipe.PHASES))
            self.assertEqual(len({step.name for step in steps}), len(steps))
            self.assertTrue(all(step.outputs for step in steps))
            install = next(step for step in steps if step.name == "install-runner")
            self.assertIn(str(work / "generated.rs"), install.argv)
            native = next(step for step in steps if step.name == "capture-native")
            self.assertIn("--locked", native.argv)
            self.assertEqual(native.env["PQGC_V44_PLAN_DIR"], str(work / "work/round0-v48-repro/plans"))

    def test_log_cap_drains_output_without_republishing_content(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "logs").mkdir()
            step = recipe.Step("loud", "programs", [sys.executable, "-c",
                f"import sys;sys.stdout.buffer.write(b'x'*{recipe.LOG_LIMIT + 1024})"])
            with contextlib.redirect_stdout(io.StringIO()):
                receipt = recipe.capture_command(step, work, 20)
            self.assertTrue(receipt["log_truncated"])
            self.assertEqual((work / "logs/loud.log").stat().st_size, recipe.LOG_LIMIT)
            self.assertNotIn("x" * 10, str(receipt))

    def test_output_receipt_detects_nested_capture_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            capture = work / "native-capture"
            capture.mkdir()
            (capture / "proof.bin").write_bytes(b"one")
            before = recipe.output_record(capture, work)
            (capture / "proof.bin").write_bytes(b"two")
            self.assertNotEqual(before["sha256"], recipe.output_record(capture, work)["sha256"])
            (capture / "alias").symlink_to(capture / "proof.bin")
            with self.assertRaisesRegex(ValueError, "symlink"):
                recipe.output_record(capture, work)


if __name__ == "__main__":
    unittest.main()
