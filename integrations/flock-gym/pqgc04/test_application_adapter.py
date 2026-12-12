"""Small pin, context and scope controls; full fresh F6 runs exercise the client."""
from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import application_adapter as app


HERE = Path(__file__).resolve().parent
SIDECAR = HERE.parents[2]
REPOSITORY = Path(os.environ.get("PQGC04_ESPRESSOVM_REPOSITORY", str(SIDECAR.parent / "EspressoVM")))


class ApplicationPinControls(unittest.TestCase):
    def test_wrong_checkout_head_rejected_before_import(self):
        response = subprocess.CompletedProcess([], 0, b"0" * 40 + b"\n", b"")
        with mock.patch.object(app, "_git", return_value=response):
            with self.assertRaisesRegex(app.ApplicationAdapterError, "commit mismatch"):
                app.prepare_case(Path("/absent"), {"case_id": "honest", "proof_input_sha256": "11" * 32},
                                 "22" * 32, SIDECAR)

    def test_bad_case_and_nonce_fail_before_checkout(self):
        for case, nonce in (({"case_id": "../honest", "proof_input_sha256": "11" * 32}, "22" * 32),
                            ({"case_id": "honest", "proof_input_sha256": "AB" * 32}, "22" * 32),
                            ({"case_id": "honest", "proof_input_sha256": "11" * 32}, "bad")):
            with self.subTest(case=case, nonce=nonce), mock.patch.object(app, "_git") as git:
                with self.assertRaises(app.ApplicationAdapterError):
                    app.prepare_case(Path("/absent"), case, nonce, SIDECAR)
                git.assert_not_called()


@unittest.skipUnless((REPOSITORY / "src/espressovm/artifact_admission.py").is_file(),
                     "set PQGC04_ESPRESSOVM_REPOSITORY to the pinned checkout")
class PinnedApplicationContextControls(unittest.TestCase):
    def prepare(self, *, nonce="22" * 32, input_sha="11" * 32):
        return app.prepare_case(REPOSITORY, {"case_id": "honest", "proof_input_sha256": input_sha},
                                nonce, SIDECAR)

    def test_real_pins_and_zero_payout_context(self):
        case = self.prepare()
        self.assertEqual(case.provenance["commit"], app.ESPRESSOVM_COMMIT)
        self.assertEqual(case.provenance["artifact_admission_sha256"], app.ADAPTER_SHA256)
        self.assertEqual(case.provenance["proof_system_sha256"], app.PROOF_SYSTEM_SHA256)
        self.assertEqual(case.application, "espressovm")
        self.assertEqual(case.context["schema"], "espressovm-pqgc-context/v1")
        self.assertEqual(case.context["statement"]["payout_amount_sats"], 0)
        self.assertEqual(case.context_sha256,
                         app.digest(case._adapter._canonical(case.context)))

    def test_context_binds_nonce_and_fixture_input(self):
        first = self.prepare().context_sha256
        self.assertEqual(first, self.prepare().context_sha256)
        self.assertNotEqual(first, self.prepare(nonce="33" * 32).context_sha256)
        self.assertNotEqual(first, self.prepare(input_sha="44" * 32).context_sha256)

    def test_modified_core_source_rejected(self):
        with tempfile.TemporaryDirectory(prefix="pqgc04-core-pin-") as temporary:
            root = Path(temporary)
            target = root / app.CORE_PATH
            target.parent.mkdir(parents=True)
            target.write_bytes((SIDECAR / app.CORE_PATH).read_bytes() + b"# modified\n")
            with self.assertRaisesRegex(app.ApplicationAdapterError, "source digest mismatch"):
                app.prepare_case(REPOSITORY, {"case_id": "honest", "proof_input_sha256": "11" * 32},
                                 "22" * 32, root)

    def test_receipt_keeps_admission_scope(self):
        case = self.prepare()
        result = case._adapter.ArtifactAdmission(
            schema="espressovm-pqgc-artifact-admission/v1", state="ARTIFACT_READY_FOR_EVALUATION",
            statement_id=case.context["statement"]["statement_id"], session_id="33" * 32,
            manifest_sha256="44" * 32, context_sha256=case.context_sha256,
            profile_id="F6", network="staging", ciphertext_bytes=1_013_709_616,
            ciphertext_sha256="55" * 32, handoff_state=None, request_id=None)
        record = case.safe_receipt(result)
        self.assertEqual(set(record), app.ARTIFACT_FIELDS)
        self.assertEqual(record["security_qualification"], "UNVERIFIED")
        self.assertIsNone(record["evaluator_verdict"])
        self.assertIs(record["settlement_authorized"], False)
        for field, value in (("settlement_authorized", True), ("evaluator_verdict", {"accepted": True}),
                             ("security_qualification", "QUALIFIED"), ("context_binding", "circuit-proven")):
            with self.subTest(field=field), self.assertRaises(app.ApplicationAdapterError):
                case.safe_receipt(replace(result, **{field: value}))


if __name__ == "__main__":
    unittest.main()
