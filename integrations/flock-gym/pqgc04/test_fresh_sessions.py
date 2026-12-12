"""Check binding boundaries without pretending to run a large GSV circuit."""
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

import run_fresh_sessions as run


def paired(acceptance=True):
    case = {"trial": 0, "case_id": "honest", "expected_acceptance": acceptance,
            "proof_input_sha256": "1" * 64, "expected_output_sha256": "2" * 64}
    manifest = {"session_id": "3" * 64, "artifact": {"sha256": "4" * 64},
                "evidence": {"public_receipt_sha256": "5" * 64,
                             "proof_input_sha256": case["proof_input_sha256"],
                             "reported_output_sha256": case["expected_output_sha256"],
                             "producer_reported_acceptance": acceptance}}
    binding = {"schema": "pqgc04-evaluation-binding/v1", "profile_id": "F6",
               "source_commit": run.pq.SOURCE_COMMIT,
               "gsv_rev": "af374b4a5bb5a805ecaea749c61ff446986e8f10",
               "trace05b_rev": "795666a6ab0912b876aad3ef35b7f9dc187574dc",
               "netlist_sha256": run.PROFILE["netlist_sha256"], "context_sha256": "6" * 64,
               "producer_session_id": manifest["session_id"], "trial": 0,
               "gates": run.PROFILE["gates"], "ands": run.PROFILE["ands"],
               "input_bits": 1_361_728, "output_bits": 133_596, "acceptance_bit": 133_339,
               "ciphertext_bytes": run.PROFILE["ciphertext_bytes"],
               "ciphertext_sha256": manifest["artifact"]["sha256"],
               "public_receipt_sha256": manifest["evidence"]["public_receipt_sha256"],
               "private_packet_bytes": run.PRIVATE_PACKET_BYTES,
               "proof_input_sha256": case["proof_input_sha256"],
               "expected_output_sha256": case["expected_output_sha256"],
               "ciphertext_blake3": "7" * 64, "ciphertext_merkle_root": "8" * 64,
               "private_packet_sha256": "9" * 64, "input_commits_root": "a" * 64,
               "output_commits_sha256": "b" * 64}
    receipt = {key: binding[key] for key in run.EVALUATION_FIELDS if key in binding}
    receipt.update(schema="pqgc04-separate-evaluation/v1",
                   public_binding_sha256=run.pq.sha256(run.pq.canonical(binding)),
                   computed_output_sha256=case["expected_output_sha256"],
                   inputs_verified=True, outputs_verified=True, computed_acceptance=acceptance,
                   security_flags=run.pq.SECURITY_FLAGS.copy(), settlement_authorized=False)
    return case, manifest, binding, receipt


class BindingTests(unittest.TestCase):
    def test_accepting_and_rejecting_evaluator_results_remain_bound(self):
        for acceptance in (True, False):
            case, manifest, binding, receipt = paired(acceptance)
            sha = run.validate_binding(binding, manifest, run.pq.canonical(binding), case, "6" * 64)
            run.validate_evaluation(receipt, binding, sha, case)
            self.assertIs(receipt["computed_acceptance"], acceptance)
            self.assertIs(receipt["settlement_authorized"], False)

    def test_cross_session_and_cross_artifact_bindings_fail(self):
        for key in ("producer_session_id", "ciphertext_sha256", "public_receipt_sha256",
                    "proof_input_sha256", "expected_output_sha256", "context_sha256", "netlist_sha256"):
            case, manifest, binding, _ = paired()
            binding[key] = "f" * 64
            with self.subTest(key=key), self.assertRaises(run.pq.SessionError):
                run.validate_binding(binding, manifest, run.pq.canonical(binding), case, "6" * 64)

    def test_extra_fields_and_bool_counts_are_rejected(self):
        for change in ({"seed": "never-export"}, {"private_packet_bytes": True}, {"trial": False}):
            case, manifest, binding, _ = paired()
            binding.update(change)
            with self.subTest(change=change), self.assertRaises(run.pq.SessionError):
                run.validate_binding(binding, manifest, run.pq.canonical(binding), case, "6" * 64)

    def test_evaluator_cannot_upgrade_scope_or_substitute_producer_result(self):
        for change in ({"computed_acceptance": False}, {"computed_acceptance": 1},
                       {"computed_output_sha256": "0" * 64}, {"outputs_verified": False},
                       {"settlement_authorized": True}, {"public_binding_sha256": "0" * 64},
                       {"security_flags": {**run.pq.SECURITY_FLAGS, "production": True}}):
            case, _, binding, receipt = paired()
            sha = receipt["public_binding_sha256"]
            receipt.update(change)
            with self.subTest(change=change), self.assertRaises(run.pq.SessionError):
                run.validate_evaluation(receipt, binding, sha, case)

    def test_every_evaluator_identity_field_is_checked(self):
        keys = [k for k in run.EVALUATION_FIELDS if k in paired()[2] and k != "schema"]
        for key in keys:
            case, _, binding, receipt = paired()
            sha = receipt["public_binding_sha256"]
            receipt[key] = receipt[key] + 1 if type(receipt[key]) is int else "mismatched"
            with self.subTest(key=key), self.assertRaises(run.pq.SessionError):
                run.validate_evaluation(receipt, binding, sha, case)


class ChildProcessTests(unittest.TestCase):
    def test_only_the_expected_clean_rejection_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for index, (code, message, passes) in enumerate(((2, "binding_digest", True),
                                                           (101, "binding_digest", False),
                                                           (2, "context", False),
                                                           (0, "binding_digest", False))):
                args = [sys.executable, "-c", "import sys; print('PQGC04_ERROR " + message
                        + "'); sys.exit(" + str(code) + ")"]
                if passes:
                    result = run.checked_process(args, root / str(index), expected_rejection="binding_digest")
                    self.assertEqual(result["exit_code"], 2)
                else:
                    with self.assertRaises(run.ChildFailure):
                        run.checked_process(args, root / str(index), expected_rejection="binding_digest")

    def test_arbitrary_child_output_does_not_enter_public_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = [sys.executable, "-c", "import sys; print('PRIVATE_EXAMPLE'); "
                    "print('PQGC04_PHASE packet'); print('PQGC04_ERROR bad code'); sys.exit(101)"]
            with self.assertRaises(run.ChildFailure) as caught:
                run.checked_process(args, root / "failure.log")
            record = caught.exception.safe_record
            self.assertEqual(record["safe_messages"], ["PQGC04_PHASE packet"])
            self.assertNotIn("PRIVATE_EXAMPLE", json.dumps(record))

    def test_mutation_restores_original_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bytes"
            path.write_bytes(b"abc")
            with run.flip_first_byte(path):
                self.assertNotEqual(path.read_bytes(), b"abc")
            self.assertEqual(path.read_bytes(), b"abc")


class FixtureSelectionTests(unittest.TestCase):
    def document(self):
        rows = []
        for index, (case_id, accept) in enumerate((("honest", True), ("inherited_reject_final_c", False))):
            input_raw = bytes([index]) * 170_216
            output = bytearray(16_700)
            if accept:
                output[133_339 // 8] |= 1 << (133_339 % 8)
            rows.append({"trial": index, "id": case_id, "acceptance": accept,
                         "input_hex": input_raw.hex(), "output_hex": output.hex(),
                         "input_sha256": run.pq.sha256(input_raw),
                         "expected_output_sha256": run.pq.sha256(output)})
        return {"schema": "pqgc01b-neon-fixtures/v1", "mode": "full-composition",
                "input_bits": 1_361_728, "output_bits": 133_596, "acceptance_bit": 133_339,
                "rows": rows}

    def test_selects_well_formed_honest_and_rejecting_cases(self):
        cases = run.select_cases(self.document())
        self.assertEqual([c["expected_acceptance"] for c in cases], [True, False])
        self.assertTrue(all("input_hex" not in c for c in cases))

    def test_reject_case_cannot_be_replaced_with_a_parser_error(self):
        document = self.document()
        document["rows"][1]["id"] = "invalid_parser_shape"
        with self.assertRaises(run.pq.SessionError):
            run.select_cases(document)

    def test_claimed_acceptance_must_match_packed_output(self):
        document = self.document()
        document["rows"][1]["output_hex"] = document["rows"][0]["output_hex"]
        document["rows"][1]["expected_output_sha256"] = document["rows"][0]["expected_output_sha256"]
        with self.assertRaises(run.pq.SessionError):
            run.select_cases(document)


if __name__ == "__main__":
    unittest.main()
