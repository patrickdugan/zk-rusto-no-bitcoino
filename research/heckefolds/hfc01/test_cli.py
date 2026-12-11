"""CLI end-to-end public binding and bounded-input checks."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from research.heckefolds.hfc01 import examples as e
from research.heckefolds.hfc01 import framework as f


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hfc01-cli-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        program, _, _ = e.polynomial()
        self.write("program.json", program)
        self.write("public.json", {"x": 3})
        self.write("private.json", {"y": 7})
        self.write("expected-public.json", {"x": 3})
        self.write("expected-outputs.json", {"result": 52})

    def write(self, filename, value):
        (self.directory / filename).write_bytes(f.canonical_bytes(value))

    def run_cli(self, command, *arguments):
        return subprocess.run([sys.executable, "-m", "research.heckefolds.hfc01.cli", command,
                               "--program", str(self.directory / "program.json"), *arguments],
                              capture_output=True, text=True, check=False, timeout=15)

    def execute(self):
        result = self.run_cli("execute", "--public", str(self.directory / "public.json"),
                              "--private", str(self.directory / "private.json"),
                              "--output", str(self.directory / "execution.json"))
        self.assertEqual(result.returncode, 0, result.stderr)

    def verify(self):
        return self.run_cli("verify", "--instance", str(self.directory / "execution.json"),
                            "--expected-public", str(self.directory / "expected-public.json"),
                            "--expected-outputs", str(self.directory / "expected-outputs.json"))

    def test_plan_execute_verify_roundtrip(self):
        planned = self.run_cli("plan", "--output", str(self.directory / "plan.json"))
        self.assertEqual(planned.returncode, 0, planned.stderr)
        self.assertEqual(json.loads((self.directory / "plan.json").read_text())["constraints"], 2)
        self.execute()
        execution = json.loads((self.directory / "execution.json").read_text())
        self.assertEqual(execution["verification_kind"], "native_full_witness")
        self.assertEqual(execution["outputs"], {"result": 52})
        self.assertEqual(len(execution["instance"]["z"]), 5)
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertTrue(json.loads(verified.stdout)["verified"])
        # The verifier also accepts the canonical raw native instance format.
        self.write("execution.json", execution["instance"])
        self.assertEqual(self.verify().returncode, 0)

    def test_independent_expected_values_reject_changed_claim(self):
        self.execute()
        self.write("expected-public.json", {"x": 4})
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)["verified"])
        self.write("expected-public.json", {"x": 3})
        self.write("expected-outputs.json", {"result": 53})
        self.assertEqual(self.verify().returncode, 1)

    def test_tampered_execution_envelope_and_witness_rejected(self):
        self.execute()
        execution = json.loads((self.directory / "execution.json").read_text())
        execution["outputs"]["result"] = 53
        self.write("execution.json", execution)
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stderr)["status"], "rejected")
        execution["outputs"]["result"] = 52
        execution["instance"]["z"][2] = 8
        self.write("execution.json", execution)
        self.assertEqual(self.verify().returncode, 1)

    def test_bad_json_and_oversized_file_exit_one(self):
        for bad in (b'{"schema":1,"schema":2}', b'{"schema":NaN}', b'{broken'):
            (self.directory / "program.json").write_bytes(bad)
            result = self.run_cli("plan", "--output", str(self.directory / "plan.json"))
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertNotIn("Traceback", result.stderr)
        with (self.directory / "program.json").open("wb") as stream:
            stream.truncate(f.MAX_BYTES + 1)
        result = self.run_cli("plan", "--output", str(self.directory / "plan.json"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("at most 1 MiB", result.stderr)

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK"),
                         "requires POSIX nonblocking FIFO support")
    def test_fifo_without_writer_exits_one_without_blocking(self):
        program = self.directory / "program.json"
        program.unlink()
        os.mkfifo(program)
        result = subprocess.run([sys.executable, "-m", "research.heckefolds.hfc01.cli", "plan",
                                 "--program", str(program), "--output", str(self.directory / "plan.json")],
                                capture_output=True, text=True, check=False, timeout=3)
        self.assertEqual(result.returncode, 1)
        self.assertIn("regular JSON file", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
