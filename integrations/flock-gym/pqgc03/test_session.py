"""Transport lifecycle and process-failure tests, with synthetic test bytes."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import pqgc_session as pq


class Unseekable(io.BytesIO):
    def seekable(self):
        return False


class TinyReads(Unseekable):
    def read(self, size=-1):
        return super().read(min(size, 17))


class TinyWrites(io.BytesIO):
    def write(self, value):
        return super().write(value[:13])


class SessionLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pqgc03-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.raw = hashlib.shake_256(b"pqgc03 deterministic test payload").digest(pq.PROFILES["TEST"]["ciphertext_bytes"])
        self.source = self.root / "ciphertext.ct"
        self.source.write_bytes(self.raw)
        self.manifest_path = self.root / "manifest.json"
        self.manifest = pq.build_manifest(self.source, self.manifest_path, profile_id="TEST",
                                          context_sha256=pq.sha256(b"transport test context"),
                                          synthetic=True, chunk_bytes=65536)
        self.trust = dict(expected_sha256=pq.sha256(self.manifest_path.read_bytes()),
                          expected_context_sha256=self.manifest["context"]["context_sha256"],
                          expected_network="regtest", allow_synthetic=True)
        self.spool = self.root / "spool"
        self.store = pq.Store(self.spool)

    def test_restart_resumes_only_verified_complete_chunks(self):
        with self.assertRaisesRegex(pq.SessionError, "truncated"):
            self.store.receive(self.manifest, TinyReads(self.raw[:65536 + 3]), **self.trust)
        restarted = pq.Store(self.spool)
        progress = restarted.inspect(self.manifest, **self.trust)
        self.assertEqual(progress["resume_offset"], 65536)
        result = restarted.receive(self.manifest, TinyReads(self.raw[65536:]), source_offset=65536, **self.trust)
        self.assertEqual(result["state"], "SYNTHETIC_TRANSPORT_VERIFIED")
        self.assertEqual((self.spool / self.manifest["session_id"] / "ciphertext.bin").read_bytes(), self.raw)
        self.assertIsNone(result["evaluator_verdict"])

    def test_atomic_publish_recovered_after_process_boundary_failure(self):
        with mock.patch.object(self.store, "_finish", side_effect=OSError("injected receipt failure")):
            with self.assertRaises(OSError):
                self.store.receive(self.manifest, io.BytesIO(self.raw), **self.trust)
        directory = self.spool / self.manifest["session_id"]
        self.assertTrue((directory / "ciphertext.bin").exists())
        self.assertFalse((directory / "receipt.json").exists())
        result = pq.Store(self.spool).receive(self.manifest, io.BytesIO(b""), **self.trust)
        self.assertTrue(result["transport_verified"])
        self.assertTrue((directory / "receipt.json").exists())

    def test_abrupt_process_exit_keeps_resume_boundary(self):
        child = r'''
import io, json, os, sys
from pathlib import Path
import pqgc_session as p
m = json.loads(Path(sys.argv[1]).read_bytes())
trust = dict(expected_sha256=p.sha256(Path(sys.argv[1]).read_bytes()), expected_context_sha256=m["context"]["context_sha256"], expected_network="regtest", allow_synthetic=True)
class ExitSource:
    def __init__(self): self.f = open(sys.argv[2], "rb"); self.reads = 0
    def seekable(self): return False
    def read(self, n):
        self.reads += 1
        if self.reads == 3: os._exit(79)
        return self.f.read(n)
p.Store(Path(sys.argv[3])).receive(m, ExitSource(), **trust)
'''
        process = subprocess.run([sys.executable, "-c", child, str(self.manifest_path), str(self.source), str(self.spool)],
                                 cwd=Path(pq.__file__).parent, capture_output=True, timeout=20)
        self.assertEqual(process.returncode, 79, process.stderr)
        restarted = pq.Store(self.spool)
        self.assertEqual(restarted.inspect(self.manifest, **self.trust)["resume_offset"], 2 * 65536)
        restarted.receive(self.manifest, io.BytesIO(self.raw), **self.trust)

    def test_sender_handles_short_writes_and_resume(self):
        out = TinyWrites()
        pq.send_ciphertext(self.manifest, io.BytesIO(self.raw), out, offset=65536, **self.trust)
        self.assertEqual(out.getvalue(), self.raw[65536:])
        with self.assertRaises(pq.SessionError):
            pq.send_ciphertext(self.manifest, io.BytesIO(self.raw), out, offset=3, **self.trust)

    def test_frozen_profiles_match_tournament_receipts(self):
        root = Path(pq.__file__).parent.parent / "pqgc02/results"
        for profile_id in ("F6", "F2"):
            old = json.loads((root / f"result-{profile_id.lower()}-fixed-confirmation.json").read_text())
            new = pq.PROFILES[profile_id]
            for field in ("gates", "ands", "ciphertext_bytes", "input_contract_sha256", "output_contract_sha256"):
                self.assertEqual(new[field], old[field])
            self.assertEqual(new["netlist_sha256"], old["netlist_sha256"])
            self.assertEqual(new["candidate_commit"], old["code_commit"])
            self.assertEqual(pq.SECURITY_FLAGS, old["security_flags"])

    def test_source_size_and_manifest_budget_fail_before_streaming(self):
        with self.assertRaisesRegex(pq.SessionError, "length"):
            pq.build_manifest(self.source, self.root / "wrong.json", context_sha256="a" * 64, synthetic=True)
        with self.assertRaisesRegex(pq.SessionError, "manifest budget"):
            pq.build_manifest(self.root / "does-not-exist", self.root / "wrong.json", context_sha256="a" * 64,
                              synthetic=True, chunk_bytes=65536)

    def test_pipe_idle_timeout_is_bounded(self):
        reader, writer = os.pipe()
        try:
            stream = pq.PipeInput(reader, idle_seconds=0.01, total_seconds=1)
            with self.assertRaisesRegex(pq.SessionError, "timeout"):
                stream.read(16)
            os.write(writer, b"short")
            self.assertEqual(stream.read(16), b"short")
        finally:
            os.close(reader)
            os.close(writer)

    def test_disk_shortage_preserves_reservation_for_retry(self):
        with mock.patch.object(pq.shutil, "disk_usage", return_value=type("Usage", (), {"free": 0})()):
            with self.assertRaisesRegex(pq.SessionError, "insufficient"):
                self.store.receive(self.manifest, io.BytesIO(self.raw), **self.trust)
        self.assertTrue(self.store.receive(self.manifest, io.BytesIO(self.raw), **self.trust)["transport_verified"])

    def test_cli_pipe_sender_receiver_exchange(self):
        common = ["--manifest", str(self.manifest_path), "--expected-sha256", self.trust["expected_sha256"],
                  "--expected-context-sha256", self.trust["expected_context_sha256"], "--expected-network", "regtest",
                  "--allow-synthetic"]
        script = str(Path(pq.__file__))
        sender = subprocess.Popen([sys.executable, script, "send", *common, "--source", str(self.source)],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        receiver = subprocess.run([sys.executable, script, "receive", *common, "--source", "-", "--spool", str(self.spool)],
                                  stdin=sender.stdout, capture_output=True, timeout=20)
        sender.stdout.close()
        sender.wait(timeout=20)
        stderr = sender.stderr.read()
        sender.stderr.close()
        self.assertEqual(sender.returncode, 0, stderr)
        self.assertEqual(receiver.returncode, 0, receiver.stderr)
        receipt = json.loads(receiver.stdout)
        self.assertEqual(receipt["state"], "SYNTHETIC_TRANSPORT_VERIFIED")
        self.assertFalse(receipt["settlement_authorized"])

    def test_release_status_keeps_full_cost_unknown(self):
        status = pq.release_status()
        self.assertEqual(status["core_ciphertext_bytes"], 1013709616)
        self.assertIsNone(status["production_total_bytes"])
        self.assertIsNone(status["label_acquisition_bytes"])
        self.assertFalse(any(status["security_flags"].values()))


if __name__ == "__main__":
    unittest.main()
