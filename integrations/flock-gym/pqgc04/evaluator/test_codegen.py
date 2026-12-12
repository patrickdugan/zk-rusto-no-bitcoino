"""Host-independent checks for the pinned separate-evaluator source generator."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

try:
    from . import prepare_split_runner as generator
except ImportError:
    import prepare_split_runner as generator


class SplitGeneratorTests(unittest.TestCase):
    def test_frozen_parent_source_survives_exactly(self):
        generated, record = generator.generate()
        base, _ = generator.prior_generator().generate()
        prefix = generated.decode().split("\nmod pqgc04_split {\n", 1)[0]
        recovered = prefix.replace(generator.PRIVATE_HOOK, "", 1).replace(
            "fn frozen_main() {", "fn main() {", 1
        )
        self.assertEqual(recovered.encode(), base)
        self.assertEqual(record["pqgc03_generated_sha256"], generator.PQGC03_GENERATED_SHA256)
        self.assertEqual(record["generated_sha256"], hashlib.sha256(generated).hexdigest())
        self.assertEqual(generated.count(b"fn main() {"), 1)
        self.assertEqual(generated.count(b"fn frozen_main() {"), 1)

    def test_mutated_frozen_runner_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "runner.rs"
            source.write_bytes(generator.SOURCE.read_bytes() + b"\n// mutation\n")
            with self.assertRaisesRegex(ValueError, "frozen runner digest mismatch"):
                generator.generate(source)

    def test_mutated_parent_generation_is_rejected(self):
        prior = generator.prior_generator()
        raw, record = prior.generate()
        with patch.object(prior, "generate", return_value=(raw + b"\n", record)):
            with patch.object(generator, "prior_generator", return_value=prior):
                with self.assertRaisesRegex(ValueError, "frozen PQGC03 generated source mismatch"):
                    generator.generate()

    def test_helper_edits_change_both_build_hashes(self):
        original, record = generator.generate()
        with tempfile.TemporaryDirectory() as temp:
            bridge = Path(temp) / "bridge.rs"
            bridge.write_bytes(generator.BRIDGE.read_bytes() + b"\n// codegen test\n")
            changed, changed_record = generator.generate(bridge=bridge)
        self.assertNotEqual(original, changed)
        self.assertNotEqual(record["bridge_sha256"], changed_record["bridge_sha256"])
        self.assertNotEqual(record["generated_sha256"], changed_record["generated_sha256"])
        self.assertEqual(record["source_sha256"], changed_record["source_sha256"])

    def test_cli_new_output_is_private_and_cannot_be_overwritten(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "pqgc04_split_garble.rs"
            command = [sys.executable, str(Path(generator.__file__)), "--output", str(target)]
            first = subprocess.run(command, capture_output=True, text=True, check=True)
            record = json.loads(first.stdout)
            before = target.read_bytes()
            self.assertEqual(hashlib.sha256(before).hexdigest(), record["generated_sha256"])
            self.assertEqual(os.stat(target).st_mode & 0o777, 0o600)
            second = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(second.returncode, 2)
            self.assertEqual(target.read_bytes(), before)

    def test_cli_check_reports_without_writing(self):
        command = [sys.executable, str(Path(generator.__file__)), "--check"]
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        record = json.loads(result.stdout)
        self.assertEqual(record["schema"], "pqgc04-split-runner-build/v1")
        self.assertEqual(record, generator.generate()[1])


if __name__ == "__main__":
    unittest.main()
