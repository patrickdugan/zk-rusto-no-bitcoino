"""Hostile-input and concurrent-handoff checks for the PQGC session transport.

All payloads in this module are deterministic synthetic transport bytes.  These
tests make no claim about proof acceptance or garbled-circuit execution.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import pqgc_session as pq


class AdversarialSessionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="pqgc03-adversarial-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.payload = b"".join(
            hashlib.sha256(i.to_bytes(8, "big")).digest() for i in range(6145)
        )[:196624]
        self.payload_path = self.root / "synthetic.ct"
        self.payload_path.write_bytes(self.payload)
        self.manifest_path = self.root / "manifest.json"
        self.context = hashlib.sha256(b"owned synthetic settlement context").hexdigest()
        self.manifest = pq.build_manifest(
            self.payload_path,
            self.manifest_path,
            profile_id="TEST",
            context_sha256=self.context,
            network="regtest",
            application="espressovm",
            expires_at=int(time.time()) + 3600,
            synthetic=True,
            chunk_bytes=65536,
        )
        self.anchor = hashlib.sha256(self.manifest_path.read_bytes()).hexdigest()
        self.store = pq.Store(self.root / "store")

    def arguments(self, **overrides):
        result = {
            "expected_sha256": self.anchor,
            "expected_context_sha256": self.context,
            "expected_network": "regtest",
            "allow_synthetic": True,
        }
        result.update(overrides)
        return result

    def load(self, **overrides):
        return pq.load_manifest(self.manifest_path, **self.arguments(**overrides))

    def receive(self, payload=None, **overrides):
        return self.store.receive(
            self.manifest,
            io.BytesIO(self.payload if payload is None else payload),
            **self.arguments(**overrides),
        )

    def write_raw(self, value):
        self.manifest_path.write_bytes(value)
        self.anchor = hashlib.sha256(value).hexdigest()

    def adopt_manifest(self, value):
        self.manifest = value
        self.write_raw(pq.canonical(value))

    def fixture_for_handoff(self):
        """Patch F6 sizes only inside this test; never export measured evidence."""
        profile = {
            **pq.PROFILES["F6"],
            "gates": len(self.payload) // 16,
            "ands": len(self.payload) // 16,
            "ciphertext_bytes": len(self.payload),
        }
        controlled_profile = patch.dict(pq.PROFILES, {"F6": profile})
        controlled_profile.start()
        self.addCleanup(controlled_profile.stop)
        receipt_path = self.root / "unit-test-public-receipt.json"
        receipt = {
            "schema": "pqgc03-public-export/v1",
            "producer_session_id": hashlib.sha256(b"unit test producer session").hexdigest(),
            "ciphertext_sha256": hashlib.sha256(self.payload).hexdigest(),
            "ciphertext_bytes": len(self.payload),
            "gates": profile["gates"],
            "ands": profile["ands"],
            "input_sha256": hashlib.sha256(b"unit test input").hexdigest(),
            "output_sha256": hashlib.sha256(b"unit test output").hexdigest(),
            "acceptance": False,
            "source_commit": pq.SOURCE_COMMIT,
            "mode": "full-composition",
        }
        receipt_path.write_bytes(pq.canonical(receipt))
        handoff_manifest_path = self.root / "handoff-manifest.json"
        self.manifest = pq.build_manifest(
            self.payload_path,
            handoff_manifest_path,
            profile_id="F6",
            context_sha256=self.context,
            network="regtest",
            expires_at=int(time.time()) + 3600,
            public_receipt=receipt_path,
            chunk_bytes=65536,
        )
        self.manifest_path = handoff_manifest_path
        self.anchor = hashlib.sha256(self.manifest_path.read_bytes()).hexdigest()

    def additional_fixture(self, tag):
        payload = bytes([self.payload[0] ^ tag]) + self.payload[1:]
        source = self.root / f"additional-{tag}.ct"
        source.write_bytes(payload)
        manifest_path = self.root / f"additional-{tag}.json"
        context = hashlib.sha256(f"additional context {tag}".encode()).hexdigest()
        manifest = pq.build_manifest(
            source,
            manifest_path,
            profile_id="TEST",
            context_sha256=context,
            network="regtest",
            expires_at=int(time.time()) + 3600,
            synthetic=True,
            chunk_bytes=65536,
        )
        trust = self.arguments(
            expected_sha256=hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
            expected_context_sha256=context,
        )
        return payload, manifest, trust

    def test_valid_synthetic_package_remains_in_transport_scope(self):
        self.assertEqual(self.load(), self.manifest)
        receipt = self.receive()
        self.assertEqual(receipt["state"], "SYNTHETIC_TRANSPORT_VERIFIED")
        self.assertIsNone(receipt["evaluator_verdict"])
        self.assertIs(receipt["settlement_authorized"], False)
        self.store.inspect(self.manifest, **self.arguments())
        with self.assertRaises(pq.SessionError):
            self.store.claim(self.manifest, request_id="01" * 32, **self.arguments())

    def test_external_anchor_is_mandatory(self):
        with self.assertRaises(pq.SessionError):
            self.load(expected_sha256="00" * 32)

    def test_changed_context_rejected_before_payload_processing(self):
        with self.assertRaises(pq.SessionError):
            self.receive(expected_context_sha256="ab" * 32)

    def test_changed_network_rejected(self):
        with self.assertRaises(pq.SessionError):
            self.load(expected_network="testnet")

    def test_synthetic_profile_requires_receiver_opt_in(self):
        with self.assertRaises(pq.SessionError):
            self.load(allow_synthetic=False)

    def test_duplicate_top_level_key_rejected_even_with_matching_anchor(self):
        raw = self.manifest_path.read_bytes()
        duplicate = b'{"schema":"pqgc03-session/v1",' + raw[1:]
        self.write_raw(duplicate)
        with self.assertRaises(pq.SessionError):
            self.load()

    def test_noncanonical_json_rejected_even_with_matching_anchor(self):
        self.write_raw(json.dumps(self.manifest, separators=(",", ":")).encode())
        with self.assertRaises(pq.SessionError):
            self.load()

    def test_trailing_json_object_rejected(self):
        self.write_raw(self.manifest_path.read_bytes() + b"{}\n")
        with self.assertRaises(pq.SessionError):
            self.load()

    def test_invalid_utf8_rejected(self):
        self.write_raw(b"\xff" + self.manifest_path.read_bytes())
        with self.assertRaises(pq.SessionError):
            self.load()

    def test_deeply_nested_json_fails_with_session_error(self):
        self.write_raw(b'{"nested":' + b"[" * 2000 + b"0" + b"]" * 2000 + b"}\n")
        with self.assertRaises(pq.SessionError):
            self.load()

    def test_unknown_fields_rejected_at_every_manifest_layer(self):
        original = copy.deepcopy(self.manifest)
        for location in ((), ("context",), ("artifact",), ("artifact", "chunks", 0),
                         ("profile",), ("evidence",), ("security_flags",)):
            with self.subTest(location=location):
                mutated = copy.deepcopy(original)
                value = mutated
                for key in location:
                    value = value[key]
                value["unexpected"] = "untrusted"
                self.adopt_manifest(mutated)
                with self.assertRaises(pq.SessionError):
                    self.load()

    def test_boolean_cannot_replace_integer_fields(self):
        original = copy.deepcopy(self.manifest)
        paths = (("created_at",), ("expires_at",), ("artifact", "bytes"),
                 ("artifact", "chunk_bytes"), ("artifact", "chunks", 0, "index"),
                 ("artifact", "chunks", 0, "bytes"), ("profile", "gates"), ("profile", "ands"))
        for path in paths:
            with self.subTest(path=path):
                mutated = copy.deepcopy(original)
                value = mutated
                for key in path[:-1]:
                    value = value[key]
                value[path[-1]] = True
                self.adopt_manifest(mutated)
                with self.assertRaises(pq.SessionError):
                    self.load()

    def test_declared_security_or_circuit_binding_cannot_be_promoted(self):
        original = copy.deepcopy(self.manifest)
        for flag in pq.SECURITY_FLAGS:
            with self.subTest(flag=flag):
                mutated = copy.deepcopy(original)
                mutated["security_flags"][flag] = True
                self.adopt_manifest(mutated)
                with self.assertRaises(pq.SessionError):
                    self.load()
        mutated = copy.deepcopy(original)
        mutated["context"]["binding"] = "circuit-proven"
        self.adopt_manifest(mutated)
        with self.assertRaises(pq.SessionError):
            self.load()

    def test_unknown_profile_schema_and_network_rejected(self):
        original = copy.deepcopy(self.manifest)
        for path, replacement in ((("schema",), "pqgc03-session/v9000"),
                                  (("profile", "id"), "S1"),
                                  (("context", "network"), "mainnet")):
            with self.subTest(path=path):
                mutated = copy.deepcopy(original)
                value = mutated
                for key in path[:-1]:
                    value = value[key]
                value[path[-1]] = replacement
                self.adopt_manifest(mutated)
                with self.assertRaises(pq.SessionError):
                    self.load()

    def test_chunk_geometry_cannot_be_changed(self):
        original = copy.deepcopy(self.manifest)
        for kind in ("missing", "duplicate", "swap", "oversized", "negative"):
            with self.subTest(kind=kind):
                mutated = copy.deepcopy(original)
                chunks = mutated["artifact"]["chunks"]
                if kind == "missing":
                    chunks.pop()
                elif kind == "duplicate":
                    chunks.append(copy.deepcopy(chunks[0]))
                elif kind == "swap":
                    chunks[0], chunks[1] = chunks[1], chunks[0]
                elif kind == "oversized":
                    chunks[-1]["bytes"] = 65536
                else:
                    chunks[0]["index"] = -1
                self.adopt_manifest(mutated)
                with self.assertRaises(pq.SessionError):
                    self.load()

    def test_payload_bit_flip_rejected(self):
        bad = bytearray(self.payload)
        bad[65536 + 19] ^= 0x80
        with self.assertRaises(pq.SessionError):
            self.receive(bytes(bad))

    def test_truncated_payload_rejected(self):
        with self.assertRaises(pq.SessionError):
            self.receive(self.payload[:-1])

    def test_extended_payload_rejected(self):
        with self.assertRaises(pq.SessionError):
            self.receive(self.payload + b"\0")

    def test_reordered_chunks_rejected(self):
        payload = self.payload[65536:131072] + self.payload[:65536] + self.payload[131072:]
        self.assertNotEqual(payload, self.payload)
        with self.assertRaises(pq.SessionError):
            self.receive(payload)

    def test_resume_rechecks_previously_saved_bytes(self):
        with self.assertRaises(pq.SessionError):
            self.receive(self.payload[:65536 + 11])
        progress = self.store.inspect(self.manifest, **self.arguments())
        self.assertEqual(progress["resume_offset"], 65536)
        partial = self.root / "store" / self.manifest["session_id"] / "ciphertext.part"
        with partial.open("r+b") as stream:
            stream.seek(19)
            stream.write(bytes([self.payload[19] ^ 0x80]))
        with self.assertRaises(pq.SessionError):
            self.receive()

    def test_partial_tail_is_trimmed_then_resumed(self):
        with self.assertRaises(pq.SessionError):
            self.receive(self.payload[:65536])
        partial = self.root / "store" / self.manifest["session_id"] / "ciphertext.part"
        with partial.open("ab") as stream:
            stream.write(b"interrupted write")
        progress = self.store.inspect(self.manifest, **self.arguments())
        self.assertEqual(progress["resume_offset"], 65536)
        self.assertEqual(partial.stat().st_size, 65536)
        self.receive()

    def test_final_payload_is_rechecked_on_inspection(self):
        self.receive()
        final = self.root / "store" / self.manifest["session_id"] / "ciphertext.bin"
        with final.open("r+b") as stream:
            stream.seek(65539)
            stream.write(bytes([self.payload[65539] ^ 1]))
        with self.assertRaises(pq.SessionError):
            self.store.inspect(self.manifest, **self.arguments())

    def test_spool_root_symlink_rejected(self):
        alias = self.root / "spool-link"
        alias.symlink_to(self.root / "store", target_is_directory=True)
        with self.assertRaises(pq.SessionError):
            pq.Store(alias)

    def test_partial_symlink_cannot_overwrite_outside_file(self):
        with self.assertRaises(pq.SessionError):
            self.receive(b"")
        victim = self.root / "outside"
        victim.write_bytes(b"keep this outside file")
        partial = self.root / "store" / self.manifest["session_id"] / "ciphertext.part"
        partial.unlink()
        partial.symlink_to(victim)
        with self.assertRaises(pq.SessionError):
            self.receive()
        self.assertEqual(victim.read_bytes(), b"keep this outside file")

    def test_replayed_ciphertext_under_new_context_rejected(self):
        self.receive()
        mutated = copy.deepcopy(self.manifest)
        mutated["session_id"] = "bc" * 32
        mutated["context"]["context_sha256"] = "de" * 32
        self.context = "de" * 32
        self.adopt_manifest(mutated)
        with self.assertRaises(pq.SessionError):
            self.receive()

    def test_replayed_session_with_changed_manifest_rejected(self):
        self.receive()
        mutated = copy.deepcopy(self.manifest)
        mutated["expires_at"] += 1
        self.adopt_manifest(mutated)
        with self.assertRaises(pq.SessionError):
            self.receive()

    def test_concurrent_claim_is_consumed_once(self):
        self.fixture_for_handoff()
        self.receive()

        def claim(worker):
            try:
                request_id = hashlib.sha256(f"claim-worker-{worker}".encode()).hexdigest()
                pq.Store(self.root / "store").claim(
                    self.manifest, request_id=request_id, **self.arguments()
                )
                return "claimed"
            except pq.SessionError:
                return "rejected"

        with ThreadPoolExecutor(max_workers=4) as workers:
            outcomes = list(workers.map(claim, range(4)))
        self.assertEqual(outcomes.count("claimed"), 1)
        self.assertEqual(outcomes.count("rejected"), 3)

    def test_handoff_retry_requires_the_original_request_id(self):
        self.fixture_for_handoff()
        self.receive()
        request_id = "ab" * 32
        first = self.store.claim(self.manifest, request_id=request_id, **self.arguments())
        second = self.store.claim(self.manifest, request_id=request_id, **self.arguments())
        self.assertEqual(first, second)
        self.assertIs(first["settlement_authorized"], False)
        self.assertIsNone(first["evaluator_verdict"])
        with self.assertRaises(pq.SessionError):
            self.store.claim(self.manifest, request_id="cd" * 32, **self.arguments())
        with self.assertRaises(pq.SessionError):
            self.receive()

    def test_retirement_frees_active_quota_and_keeps_replay_tombstones(self):
        self.store = pq.Store(
            self.root / "limited-store",
            pq.Limits(max_session_bytes=len(self.payload), max_spool_bytes=4 * 1024**2,
                      max_sessions=1, max_history_entries=8, disk_margin_bytes=0),
        )
        self.receive()
        payload2, manifest2, trust2 = self.additional_fixture(1)
        with self.assertRaisesRegex(pq.SessionError, "session count quota"):
            self.store.receive(manifest2, io.BytesIO(payload2), **trust2)
        retired = self.store.retire(self.manifest, **self.arguments())
        self.assertEqual(retired["state"], "RETIRED")
        self.assertIs(retired["replay_tombstone_retained"], True)
        session_dir = self.root / "limited-store" / self.manifest["session_id"]
        self.assertFalse((session_dir / "ciphertext.bin").exists())
        self.assertTrue((session_dir / "manifest.json").is_file())
        self.assertTrue((session_dir / "receipt.json").is_file())
        self.store.receive(manifest2, io.BytesIO(payload2), **trust2)
        self.store.retire(manifest2, **trust2)

        # Original session, original ciphertext under a new context, and the
        # original context with different ciphertext each remain spent.
        with self.assertRaisesRegex(pq.SessionError, "retired session replay"):
            self.receive()
        replay = copy.deepcopy(self.manifest)
        replay["session_id"] = "fa" * 32
        replay["context"]["context_sha256"] = "fb" * 32
        replay_trust = self.arguments(
            expected_sha256=hashlib.sha256(pq.canonical(replay)).hexdigest(),
            expected_context_sha256="fb" * 32,
        )
        with self.assertRaisesRegex(pq.SessionError, "replayed context, ciphertext, or manifest"):
            self.store.receive(replay, io.BytesIO(self.payload), **replay_trust)
        payload3, manifest3, trust3 = self.additional_fixture(2)
        manifest3["context"]["context_sha256"] = self.context
        trust3.update(expected_sha256=hashlib.sha256(pq.canonical(manifest3)).hexdigest(),
                      expected_context_sha256=self.context)
        with self.assertRaisesRegex(pq.SessionError, "replayed context, ciphertext, or manifest"):
            self.store.receive(manifest3, io.BytesIO(payload3), **trust3)

    def test_expired_artifact_can_be_retired_but_not_served(self):
        self.receive()
        with patch.object(pq.time, "time", return_value=self.manifest["expires_at"] + 1):
            with self.assertRaises(pq.SessionError):
                self.store.inspect(self.manifest, **self.arguments())
            with self.assertRaises(pq.SessionError):
                self.receive()
            retired = self.store.retire(self.manifest, **self.arguments())
            self.assertEqual(retired["state"], "RETIRED")

    def test_retirement_requires_original_authenticated_manifest(self):
        self.receive()
        final = self.root / "store" / self.manifest["session_id"] / "ciphertext.bin"
        with self.assertRaises(pq.SessionError):
            self.store.retire(self.manifest, **self.arguments(expected_sha256="00" * 32))
        self.assertTrue(final.is_file())
        with self.assertRaises(pq.SessionError):
            self.store.retire(self.manifest, **self.arguments(expected_context_sha256="11" * 32))
        self.assertTrue(final.is_file())
        changed = copy.deepcopy(self.manifest)
        changed["expires_at"] += 1
        changed_anchor = hashlib.sha256(pq.canonical(changed)).hexdigest()
        with self.assertRaises(pq.SessionError):
            self.store.retire(changed, **self.arguments(expected_sha256=changed_anchor))
        self.assertTrue(final.is_file())

    def test_retirement_preserves_bounded_history_quota(self):
        self.store = pq.Store(
            self.root / "history-limited",
            pq.Limits(max_session_bytes=len(self.payload), max_spool_bytes=4 * 1024**2,
                      max_sessions=1, max_history_entries=1, disk_margin_bytes=0),
        )
        self.receive()
        self.store.retire(self.manifest, **self.arguments())
        payload2, manifest2, trust2 = self.additional_fixture(1)
        with self.assertRaisesRegex(pq.SessionError, "replay history quota"):
            self.store.receive(manifest2, io.BytesIO(payload2), **trust2)


if __name__ == "__main__":
    unittest.main()
