"""Exercise frozen provenance, workspace safety, and resumable subprocesses."""
import contextlib
import io
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import neon_gym as N


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pqgc-neon-runner-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def workspace(self):
        work = N.owned_work(self.root / "managed", create=True)
        for name in ("receipts", "logs"):
            (work / name).mkdir(exist_ok=True)
        return work

    @contextlib.contextmanager
    def replay_environment(self, sequence):
        def frozen_git(directory, *args):
            if args == ("rev-parse", "HEAD"):
                return (N.PINS[directory.name][1] + "\n").encode()
            if args == ("status", "--porcelain", "--untracked-files=no"):
                return b""
            raise AssertionError(f"Unexpected Git operation: {directory} {args}")

        with mock.patch.object(N, "tools", return_value={"missing": [], "replay_ready": True}), \
                mock.patch.object(N, "git", side_effect=frozen_git), \
                mock.patch.object(N, "steps", return_value=sequence), \
                contextlib.redirect_stdout(io.StringIO()):
            yield

    def test_frozen_archive_keeps_historical_scope(self):
        receipt = N.verify_baseline()
        self.assertEqual(receipt["archive_commit"], N.ARCHIVE)
        self.assertEqual(receipt["tested_commit"], N.TESTED)
        self.assertEqual(receipt["bundle_sha256"], N.BUNDLE)
        self.assertEqual((receipt["bundle_bytes"], receipt["bundle_members"]), (133315, 35))
        self.assertTrue(receipt["all_members_match_git"])
        self.assertTrue(receipt["historical_v44_hosted_pass"])
        self.assertIs(receipt["full_verifier_complete"], False)

    def test_frozen_bundle_byte_mutation_is_rejected(self):
        real_git = N.git

        def changed_bundle(directory, *args):
            value = real_git(directory, *args)
            if args == ("show", f"{N.ARCHIVE}:integrations/flock-gym/sources_v44.zip"):
                value = value[:-1] + bytes([value[-1] ^ 1])
            return value

        with mock.patch.object(N, "git", side_effect=changed_bundle):
            with self.assertRaisesRegex(ValueError, "V44 bundle digest"):
                N.verify_baseline()

    def test_existing_unowned_workspace_preserves_user_data(self):
        work = self.root / "existing"
        work.mkdir()
        data = work / "user-data.txt"
        data.write_bytes(b"Preserve these bytes.\n")
        with self.assertRaisesRegex(ValueError, "no Neon ownership marker"):
            N.owned_work(work, create=True)
        self.assertEqual(data.read_bytes(), b"Preserve these bytes.\n")
        self.assertEqual(list(work.iterdir()), [data])

    def test_workspace_rejects_any_checkout_and_git_worktree(self):
        for kind in ("directory", "file"):
            with self.subTest(git_marker=kind):
                checkout = self.root / kind
                checkout.mkdir()
                marker = checkout / ".git"
                if kind == "directory":
                    marker.mkdir()
                else:
                    marker.write_text("gitdir: /unused/worktree-metadata\n")
                work = checkout / "nested" / "managed"
                with self.assertRaisesRegex(ValueError, "outside every Git checkout"):
                    N.owned_work(work, create=True)
                self.assertFalse(work.parent.exists())

    def test_checkpoint_detects_same_length_mutation(self):
        work = self.workspace()
        output = work / "output.bin"
        output.write_bytes(b"abcd")
        recorded = N.snapshot(work, ["output.bin"])
        N.same_outputs(work, recorded)
        output.write_bytes(b"wxyz")
        self.assertEqual(output.stat().st_size, recorded["output.bin"]["bytes"])
        with self.assertRaisesRegex(ValueError, "Checkpoint output changed"):
            N.same_outputs(work, recorded)

    def test_checkpoint_rejects_direct_and_nested_symlinks(self):
        work = self.workspace()
        output = work / "output.bin"
        output.write_bytes(b"abcd")
        recorded = N.snapshot(work, ["output.bin"])["output.bin"]
        (work / "alias.bin").symlink_to(output)
        with self.assertRaisesRegex(ValueError, "symlink output"):
            N.snapshot(work, ["alias.bin"])
        with self.assertRaisesRegex(ValueError, "Checkpoint path escapes workspace"):
            N.same_outputs(work, {"alias.bin": recorded})
        tree = work / "tree"
        tree.mkdir()
        (tree / "alias.bin").symlink_to(output)
        with self.assertRaisesRegex(ValueError, "Symlink in outputs"):
            N.snapshot(work, ["tree"])

    def test_checkpoint_rejects_parent_absolute_and_linked_escapes(self):
        work = self.workspace()
        outside = self.root / "outside.bin"
        outside.write_bytes(b"abcd")
        (work / "outside-link").symlink_to(self.root, target_is_directory=True)
        recorded = {"bytes": 4, "sha256": N.file_digest(outside)}
        for relative in ("../outside.bin", str(outside), "outside-link/outside.bin"):
            with self.subTest(path=relative):
                with self.assertRaisesRegex(ValueError, "Output escapes workspace"):
                    N.snapshot(work, [relative])
                with self.assertRaisesRegex(ValueError, "Checkpoint path escapes workspace"):
                    N.same_outputs(work, {relative: recorded})

    def test_failed_command_preserves_stdout_and_stderr(self):
        work = self.workspace()
        code = "import sys; print('saved output', flush=True); print('saved error', file=sys.stderr, flush=True); sys.exit(7)"
        step = N.Step("fails", "plans", [sys.executable, "-c", code], "logs/fails.stdout.log", [])
        with self.assertRaisesRegex(ValueError, "Step fails exited 7"):
            N.execute(work, step, os.environ, 2)
        self.assertEqual((work / "logs/fails.stdout.log").read_text(), "saved output\n")
        self.assertEqual((work / "logs/fails.stderr.log").read_text(), "saved error\n")

    @unittest.skipUnless(hasattr(os, "killpg"), "The replay runner uses POSIX process groups")
    def test_timeout_stops_the_process_group_quickly(self):
        work = self.workspace()
        code = """import signal, subprocess, sys, time
from pathlib import Path
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])
def stopped(signum, frame):
    child.wait(timeout=2)
    raise SystemExit(0)
signal.signal(signal.SIGTERM, stopped)
Path('child.pid').write_text(str(child.pid))
print('parent ready', flush=True)
time.sleep(30)
"""
        step = N.Step("timeout", "plans", [sys.executable, "-c", code], "logs/timeout.stdout.log", [])
        started = time.monotonic()
        try:
            with self.assertRaises(subprocess.TimeoutExpired):
                N.execute(work, step, os.environ, 0.15)
            self.assertLess(time.monotonic() - started, 2)
            child = int((work / "child.pid").read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(child, 0)
            self.assertEqual((work / "logs/timeout.stdout.log").read_text(), "parent ready\n")
        finally:
            pid_file = work / "child.pid"
            if pid_file.exists():
                try:
                    os.kill(int(pid_file.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_interrupted_plans_resume_and_reject_changed_cached_output(self):
        work = self.workspace()
        (work / "fail.marker").write_text("fail the second step once\n")
        first = """from pathlib import Path
counter = Path('counter.txt')
counter.write_text(str(int(counter.read_text()) + 1) if counter.exists() else '1')
Path('first.bin').write_bytes(b'abcd')
print('first completed')
"""
        second = """from pathlib import Path
import sys
print('second attempted', flush=True)
if Path('fail.marker').exists():
    sys.exit(7)
Path('second.bin').write_bytes(b'done')
"""
        sequence = [
            N.Step("first", "plans", [sys.executable, "-c", first], "logs/first.stdout.log", ["counter.txt", "first.bin", "logs/first.stdout.log"]),
            N.Step("second", "plans", [sys.executable, "-c", second], "logs/second.stdout.log", ["second.bin", "logs/second.stdout.log"]),
        ]
        with self.replay_environment(sequence):
            with self.assertRaisesRegex(ValueError, "Step second exited 7"):
                N.run(work, "plans", 60, False, "node", 1)
            partial = N.read_json(work / "state.json")
            self.assertEqual(set(partial["completed"]), {"first"})
            self.assertEqual(partial["phases"], [])
            self.assertEqual(partial["blocked"]["step"], "second")
            self.assertEqual((work / "counter.txt").read_text(), "1")
            (work / "fail.marker").unlink()
            result = N.run(work, "plans", 60, True, "node", 1)
            self.assertEqual(result["status"], "BASELINE_PARTIAL")
            self.assertIs(result["full_verifier_complete"], False)
            self.assertEqual(result["completed_phases"], ["plans"])
            self.assertEqual((work / "counter.txt").read_text(), "1")
            self.assertEqual((work / "second.bin").read_bytes(), b"done")
            complete = N.read_json(work / "state.json")
            self.assertEqual(complete["completed"]["first"], partial["completed"]["first"])
            self.assertNotIn("blocked", complete)
            (work / "first.bin").write_bytes(b"wxyz")
            with self.assertRaisesRegex(ValueError, "Checkpoint output changed: first.bin"):
                N.run(work, "plans", 60, True, "node", 1)
            self.assertEqual((work / "counter.txt").read_text(), "1")

    def test_checkpoint_cannot_claim_an_unfinished_phase(self):
        work = self.workspace()
        sequence = [N.Step("unfinished", "plans", [sys.executable, "-c", "pass"], "logs/unfinished.log", [])]
        N.write_json(work / "state.json", {
            "schema": "pqgc-neon-progress/v1", "driver_sha256": N.file_digest(Path(N.__file__)),
            "completed": {}, "phases": ["plans"],
        })
        with self.replay_environment(sequence), mock.patch.object(N, "execute") as execute:
            with self.assertRaisesRegex(ValueError, "Checkpoint claims an unfinished phase"):
                N.run(work, "plans", 60, True, "node", 1)
            execute.assert_not_called()
        self.assertFalse((work / "logs/unfinished.log").exists())


if __name__ == "__main__":
    unittest.main()
