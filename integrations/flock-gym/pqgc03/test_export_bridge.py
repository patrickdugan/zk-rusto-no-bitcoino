"""Source-preservation and public-boundary checks for the producer bridge."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import prepare_export_runner as producer


class ProducerBridgeTests(unittest.TestCase):
    def test_generated_runner_preserves_frozen_source_exactly(self) -> None:
        raw, record = producer.generate()
        text = raw.decode()
        body, separator, helper = text.rpartition("\nmod pqgc03_export {\n")
        self.assertTrue(separator)
        restored = body.replace(producer.EXPORT_HOOK, "", 1).replace(producer.AUDIT_HOOK, "", 1)
        self.assertEqual(restored, producer.SOURCE.read_text())
        self.assertEqual(helper, producer.BRIDGE.read_text() + "\n}\n")
        self.assertEqual(record["source_sha256"], producer.SOURCE_SHA256)
        self.assertEqual(record["generated_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(text.count(producer.EXPORT_HOOK), 1)
        self.assertEqual(text.count(producer.AUDIT_HOOK), 1)
        self.assertEqual(producer.generate(), (raw, record))

    def test_netlist_digest_gate_precedes_any_exportable_trial(self) -> None:
        raw, _ = producer.generate()
        text = raw.decode()
        self.assertIn('audit["expanded_netlist_sha256"].as_str(), Some(expected_netlist)', producer.AUDIT_HOOK)
        self.assertIn('"ec49545782dc56e12ff034da70475c7c476f5de6d46ef33c422c6aa4675e48fa"', producer.AUDIT_HOOK)
        self.assertIn('"feb0194ef5a4bd2c303123c5b8d6f9aaa6bca39b90dfa754a61743096ad0f264"', producer.AUDIT_HOOK)
        self.assertIn(producer.AUDIT_MARKER + producer.AUDIT_HOOK, text)
        self.assertLess(text.index(producer.AUDIT_HOOK), text.index("trials.push(run_trial("))

    def test_changed_source_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            changed = Path(td) / "changed.rs"
            changed.write_bytes(producer.SOURCE.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                producer.generate(changed)

    def test_hook_cannot_pass_secret_material_to_exporter(self) -> None:
        public_fields = set(re.findall(r"^\s{12}(\w+):", producer.EXPORT_HOOK, re.M))
        self.assertEqual(public_fields, {
            "producer_session_id", "ciphertext_sha256", "ciphertext_bytes",
            "gates", "ands", "input_sha256", "output_sha256", "acceptance",
        })
        for forbidden in ["seed", "input_wire_values", "output_value", "active_label", "label0", "label1", "delta"]:
            self.assertNotRegex(producer.EXPORT_HOOK, rf"\b{forbidden}\b")
        self.assertIn('"full-composition"', producer.EXPORT_HOOK)
        self.assertIn("1_230_788_482, 63_356_851", producer.EXPORT_HOOK)
        self.assertIn("1_270_465_374, 65_495_365", producer.EXPORT_HOOK)

    def test_write_new_cannot_replace_existing_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "runner.rs"
            producer.write_new(target, b"original")
            with self.assertRaises(FileExistsError):
                producer.write_new(target, b"replacement")
            self.assertEqual(target.read_bytes(), b"original")

    def test_check_cli_verifies_without_writing(self) -> None:
        process = subprocess.run(
            ["python3", str(producer.HERE / "prepare_export_runner.py"), "--check"],
            check=True, text=True, capture_output=True,
        )
        record = json.loads(process.stdout)
        self.assertEqual(record["schema"], "pqgc03-export-runner-build/v1")
        self.assertEqual(record["source_sha256"], producer.SOURCE_SHA256)

    @unittest.skipUnless(shutil.which("rustc"), "rustc unavailable; independent Rust tests run in hosted CI")
    def test_standalone_rust_bridge_failure_controls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            binary = Path(td) / "export-tests"
            subprocess.run(
                ["rustc", "--edition=2021", "--test", str(producer.BRIDGE), "-o", str(binary)],
                check=True, capture_output=True, text=True,
            )
            subprocess.run([str(binary)], check=True, capture_output=True, text=True)


if __name__ == "__main__":
    unittest.main()
