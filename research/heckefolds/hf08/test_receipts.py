"""Mutation checks using a synthetic zero-b delegation fixture.

The fixture derives its eighth-candidate data from preserved HF07 evidence.
It supplies a synthetic ninth candidate via the exact zero-b delegation, and
is used only to exercise the validator. It is not an HF08 native measurement.
"""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import unittest
import zipfile

from research.heckefolds.hf04.prepare_requests import json_bytes
from research.heckefolds.hf08.run_suite import (
    CANDIDATES, WEIGHTED_ARM, expected_selection, validate_receipt, validate_plan,
    public_request, require_controlled_rejection,
)
from research.heckefolds.hf08.weighted_algebra import specialization


def delegated_fixture():
    lab = Path(__file__).resolve().parent.parent/"hf07"
    metadata = json.loads((lab/"recorded_run.json").read_text())
    raw = (lab/metadata["artifact"]["file"]).read_bytes()
    if sha256(raw).hexdigest() != metadata["artifact"]["sha256"]:
        raise ValueError("frozen artifact changed")
    name = "hf07-exec-zero-b-d1-n30"
    with zipfile.ZipFile(lab/metadata["artifact"]["file"]) as archive:
        request = json.loads(archive.read(metadata["paths"]["requests"]+"/"+name+".json"))
        receipt = json.loads(archive.read(metadata["paths"]["results"]+"/"+name+".receipt.json"))
    request["schema"] = "heckefolds.hf08.circuit-request.v1"
    receipt["schema"] = "heckefolds.hf08.circuit-receipt.v1"
    request_bytes = json_bytes(request)
    receipt["request_sha256"] = sha256(request_bytes).hexdigest()
    receipt["weighted_specialization"] = specialization(request["statement"])
    receipt["weighted_delegation_identity_checked"] = True
    receipt["frozen_hf07_arms_imported"] = True
    delegate = receipt["weighted_specialization"]["delegated_to"]
    receipt["arms"][WEIGHTED_ARM] = deepcopy(receipt["arms"][delegate])
    receipt["arms"][WEIGHTED_ARM]["residual_strategy"] = "shared_weighted_coefficient_dag"
    receipt["selection"] = expected_selection(request, receipt["arms"])
    selected = receipt["selection"]["selected_arm"]
    receipt["selected_execution"] = {"selected_arm": selected,
        **receipt["arms"][selected]["execution"],
        "evidence_kind": "reuse_of_independently_executed_selected_candidate"}
    receipt["compact_invariants"]["candidate_order"] = list(CANDIDATES)
    receipt["compact_invariants"]["execution_evidence"] = "all nine independently evaluated circuit outputs equal the same checked native bytes"
    return request_bytes, receipt


class ReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.request, cls.receipt = delegated_fixture()

    def test_synthetic_zero_delegation_receipt_validates(self):
        validate_receipt(self.request, self.receipt)

    def test_weighted_receipt_mutations_rejected(self):
        edits = (
            lambda r: r["arms"].pop(WEIGHTED_ARM),
            lambda r: r["arms"][WEIGHTED_ARM]["component_gate_counts"].update(nonfree=1),
            lambda r: r["weighted_specialization"].update(schedule_period=None),
            lambda r: r.update(weighted_delegation_identity_checked=None),
            lambda r: r["selection"].update(public_key_sha256="00"*32),
            lambda r: r["selection"].update(selected_arm=WEIGHTED_ARM),
            lambda r: r["arms"][WEIGHTED_ARM]["execution"].update(output_matches=False),
            lambda r: r["arms"][WEIGHTED_ARM].update(memoized_templates=0),
            lambda r: r["arms"][WEIGHTED_ARM]["stages"][4].update(nonfree=True),
            lambda r: r.update(frozen_hf07_arms_imported=False),
        )
        for edit in edits:
            receipt = deepcopy(self.receipt)
            edit(receipt)
            with self.assertRaises((ValueError, KeyError)):
                validate_receipt(self.request, receipt)

    def test_controlled_rejections_exclude_panics(self):
        require_controlled_rejection(1, "HF08 error: malformed request")
        for code, error in ((0, "HF08 error: x"), (101, "panic"), (1, "thread panicked"), (True, "HF08 error: x")):
            with self.assertRaises(ValueError):
                require_controlled_rejection(code, error)


if __name__ == "__main__":
    unittest.main()
