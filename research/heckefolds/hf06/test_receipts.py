"""HF06 receipt mutations using explicitly artificial in-memory scaffolding.

No object built here is native measurement evidence. The old fixture supplies
convenient stage shapes; new-stage costs and execution flags are simulated
contract values. These helpers never write research artifacts or summaries.
"""

from copy import deepcopy
from hashlib import sha256
import json
import unittest

from research.heckefolds.hf04 import reference as r
from research.heckefolds.hf04.prepare_requests import json_bytes, make_request
from research.heckefolds.hf05.schedule_algebra import boundary_gate_delta
from research.heckefolds.hf05.test_receipts import (
    ARTIFICIAL_MARKER, artificial_receipt as old_scaffold, retotal, selected_evidence,
)
from research.heckefolds.hf06 import run_suite as v
from research.heckefolds.hf06.prepare_requests import registered_schedule


def artificial_receipt(executed=False, statement=None):
    """Create artificial contract data; costs do not assert an HF06 execution."""
    request, _, receipt = old_scaffold(executed)
    if statement is not None:
        request = make_request(deepcopy(statement), execute=executed)
    request["schema"] = "heckefolds.hf06.circuit-request.v1"
    payload = json_bytes(request)
    expected, frames, _ = r.evaluate(request["statement"], request["challenges"])
    frame = frames["structured"]
    output = {key: expected[key] for key in ("residual_mle", "boundary_mle", "boundary_value")}
    output_prefix = b"".join(r.encode_ext(output[key]) for key in ("residual_mle", "boundary_mle", "boundary_value"))
    digest = sha256(output_prefix + bytes.fromhex(request["binding"]["structured_challenge_hex"]) + frame).hexdigest()
    old_arms = receipt["arms"]
    arms = {name: deepcopy(old_arms[name]) for name in v.FROZEN_CANDIDATES}
    for name, strategy in (("compact_interval_sparse", "dyadic_interval"),
                           ("compact_periodic_sparse", "periodic_residue_dp")):
        arms[name] = deepcopy(old_arms["compact_tensor_sparse"])
        arms[name]["residual_strategy"] = strategy
    d, n = len(request["statement"]["operators"][0]), len(request["statement"]["schedule"])
    N = (1 << (n+1).bit_length())*d
    delta = boundary_gate_delta(n)
    sparse_cost = arms["compact_tensor_sparse"]["stages"][5]
    for name, arm in arms.items():
        if name.endswith("_tensor"):
            for kind in ("nonfree", "free"):
                arm["stages"][5][kind] = sparse_cost[kind]+delta[kind]
        arm["stages"][6]["nonfree"] = 19200*((request["binding"]["cursor"]+len(frame))//168+1)
        arm.update({"claims_bytes": len(frame), "claims_sha256": sha256(frame).hexdigest(),
                    "compiled_frame_bits": 8*len(frame),
                    "challenge_hex": request["binding"]["structured_challenge_hex"],
                    "native_outputs": deepcopy(output),
                    "execution": {"performed": executed, "output_matches": True if executed else None,
                                  "gate_counts_match": True if executed else None,
                                  "output_bytes_sha256": digest if executed else None}})
        retotal(arm)
    extension_inputs = 1+4*d+N.bit_length()-1
    specialization = v.expected_specialization(request["statement"])
    receipt.update({"schema": "heckefolds.hf06.circuit-receipt.v1",
                    "request_sha256": sha256(payload).hexdigest(), "label": request["statement"]["label"],
                    "fixture_kind": request["fixture_kind"], "dimension": d, "transitions": n,
                    "padded_words": N, "active_operator_count": len(set(request["statement"]["schedule"])),
                    "dynamic_input_bits": 192*extension_inputs+1600,
                    "canonical_field_input_limbs": 3*extension_inputs, "arms": arms,
                    "temporal_specialization": specialization, "frozen_hf05_arms_imported": True,
                    "frozen_shared_stages_checked": True,
                    "periodic_fallback_identity_checked": None if specialization["eligible"] else True})
    receipt["transcript"]["incoming_cursor"] = request["binding"]["cursor"]
    receipt["selection"] = v.expected_selection(request, arms)
    receipt["selected_execution"] = selected_evidence(receipt)
    receipt["compact_invariants"]["candidate_order"] = list(v.CANDIDATES)
    if executed:
        receipt["compact_invariants"]["execution_evidence"] = "all six independently evaluated circuit outputs equal the same checked native bytes"
    return request, payload, receipt


def artificial_plan(request, receipt):
    """Generate an in-memory plan from artificial receipt data only."""
    public_bytes = json_bytes(v.public_request(request))
    common = ("label", "dimension", "transitions", "padded_words", "active_operator_count", "compiler_pin",
              "whir_semantics_pin", "scope", "constant_policy", "optimization_policy", "transcript",
              "dynamic_input_bits", "canonical_field_input_limbs", "gate_count_semantics", "selection", "temporal_specialization")
    plan = {key: deepcopy(receipt[key]) for key in common}
    plan.update({"schema": "heckefolds.hf06.public-plan.v1", "request_sha256": sha256(public_bytes).hexdigest(),
                 "planning_inputs": "public statement and incoming cursor only; all challenge and sponge state bits allocated as dynamic wires",
                 "candidates": {}})
    for name, arm in receipt["arms"].items():
        candidate = {key: deepcopy(arm[key]) for key in ("residual_strategy", "boundary_strategy", "encoding",
                                                       "claims_bytes", "compiled_frame_bits", "component_gate_counts")}
        candidate["stages"] = deepcopy(arm["stages"][:-1])
        plan["candidates"][name] = candidate
    return public_bytes, plan


def late_mutation_statement():
    schedule = registered_schedule(65)
    schedule[-1] ^= 1
    return {"label": "artificial-late-mutation-d1-n65", "operators": [[["2"]], [["3"]]],
            "schedule": schedule, "b": ["0"]*65, "initial0": ["0"], "initial1": ["1"],
            "terminal": ["7"]}


class ReceiptMutationTests(unittest.TestCase):
    def setUp(self):
        self.request, self.payload, self.receipt = artificial_receipt()
        self.public_bytes, self.plan = artificial_plan(self.request, self.receipt)

    def test_scaffolds_are_marked_and_validate_without_evidence_files(self):
        for executed in (False, True):
            request, payload, receipt = artificial_receipt(executed)
            self.assertEqual(receipt["test_only_artificial_metadata"], ARTIFICIAL_MARKER)
            self.assertIs(v.validate_receipt(payload, receipt), receipt)
            public_bytes, plan = artificial_plan(request, receipt)
            self.assertIs(v.validate_plan(public_bytes, plan, receipt), plan)
        request, payload, receipt = artificial_receipt(statement=late_mutation_statement())
        self.assertFalse(receipt["temporal_specialization"]["eligible"])
        self.assertIs(v.validate_receipt(payload, receipt), receipt)

    def test_period_metadata_and_json_types_are_recomputed(self):
        changes = (("period_cap", 33), ("schedule_period", True), ("b_period", True),
                   ("eligible", 1), ("schedule_period", None), ("b_period", 2),
                   ("periodic_fallback_as", "compact_tensor_sparse"),
                   ("period_policy", "sampled_prefix_only"))
        for key, value in changes:
            receipt = deepcopy(self.receipt)
            receipt["temporal_specialization"][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                v.validate_receipt(self.payload, receipt)

    def test_late_public_mutation_cannot_keep_forged_periodic_eligibility(self):
        request, payload, receipt = artificial_receipt(statement=late_mutation_statement())
        receipt["temporal_specialization"].update(schedule_period=21, eligible=True, periodic_fallback_as=None)
        receipt["periodic_fallback_identity_checked"] = None
        with self.assertRaises(ValueError):
            v.validate_receipt(payload, receipt)
        public_bytes, plan = artificial_plan(request, receipt)
        with self.assertRaises(ValueError):
            v.validate_plan(public_bytes, plan, receipt)

    def test_fallback_ledger_cannot_diverge_after_scores_are_repaired(self):
        request, payload, receipt = artificial_receipt(statement=late_mutation_statement())
        receipt["arms"]["compact_periodic_sparse"]["stages"][4]["nonfree"] += 1
        retotal(receipt["arms"]["compact_periodic_sparse"])
        receipt["selection"] = v.expected_selection(request, receipt["arms"])
        receipt["selected_execution"] = selected_evidence(receipt)
        with self.assertRaises(ValueError):
            v.validate_receipt(payload, receipt)

    def test_selector_binds_arithmetic_version_cap_and_complete_stable_order(self):
        for key, value in (("arithmetic_version", "different-arithmetic"), ("period_cap", 33),
                           ("public_key_sha256", "00"*32), ("stable_tie_order", list(reversed(v.CANDIDATES)))):
            receipt = deepcopy(self.receipt)
            receipt["selection"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                v.validate_receipt(self.payload, receipt)
        altered = deepcopy(self.request)
        altered["binding"]["cursor"] = (altered["binding"]["cursor"]+1)%168
        self.assertNotEqual(v.expected_selection(altered, self.receipt["arms"])["public_key_sha256"],
                            self.receipt["selection"]["public_key_sha256"])

    def test_selected_minimum_and_execution_evidence_remain_bound(self):
        wrong = deepcopy(self.receipt)
        wrong["selection"]["selected_arm"] = next(name for name in v.CANDIDATES if name != wrong["selection"]["selected_arm"])
        wrong["selected_execution"] = selected_evidence(wrong)
        with self.assertRaises(ValueError):
            v.validate_receipt(self.payload, wrong)
        request, payload, receipt = artificial_receipt(True)
        receipt["selected_execution"]["output_bytes_sha256"] = "00"*32
        with self.assertRaises(ValueError):
            v.validate_receipt(payload, receipt)

    def test_new_temporal_arms_preserve_shared_stage_contract(self):
        for name in v.CANDIDATES[-2:]:
            for stage in (0, 1, 2, 3, 5, 6):
                receipt = deepcopy(self.receipt)
                receipt["arms"][name]["stages"][stage]["free"] += 1
                retotal(receipt["arms"][name])
                receipt["selection"] = v.expected_selection(self.request, receipt["arms"])
                receipt["selected_execution"] = selected_evidence(receipt)
                with self.subTest(name=name, stage=stage), self.assertRaises(ValueError):
                    v.validate_receipt(self.payload, receipt)

    def test_public_plan_binds_statement_cursor_and_specialization(self):
        for field in ("cursor", "public_coefficient"):
            public = json.loads(self.public_bytes)
            if field == "cursor":
                public["incoming_cursor"] = (public["incoming_cursor"]+1)%168
            else:
                public["statement"]["b"][0] = "7"
            payload = json_bytes(public)
            plan = deepcopy(self.plan)
            plan["request_sha256"] = sha256(payload).hexdigest()
            with self.subTest(field=field), self.assertRaises(ValueError):
                v.validate_plan(payload, plan, self.receipt)
        changed = deepcopy(self.plan)
        changed["temporal_specialization"]["b_period"] = 2
        with self.assertRaises(ValueError):
            v.validate_plan(self.public_bytes, changed, self.receipt)

    def test_public_plan_rejects_supplied_period_hint_and_dynamic_metadata(self):
        for field, value in (("temporal_specialization", {"schedule_period": 1}), ("challenges", {})):
            public = json.loads(self.public_bytes)
            public[field] = value
            payload = json_bytes(public)
            plan = deepcopy(self.plan)
            plan["request_sha256"] = sha256(payload).hexdigest()
            with self.subTest(field=field), self.assertRaises(ValueError):
                v.validate_plan(payload, plan, self.receipt)
        plan = deepcopy(self.plan)
        plan["candidates"]["compact_periodic_sparse"]["native_outputs"] = {}
        with self.assertRaises(ValueError):
            v.validate_plan(self.public_bytes, plan, self.receipt)

    def test_byte_outputs_and_execution_flags_are_type_strict(self):
        for key, value in (("claims_bytes", float(self.receipt["arms"]["compact_interval_sparse"]["claims_bytes"])),
                           ("claims_sha256", "00"*32), ("challenge_hex", "00"*120)):
            receipt = deepcopy(self.receipt)
            receipt["arms"]["compact_interval_sparse"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                v.validate_receipt(self.payload, receipt)
        request, payload, receipt = artificial_receipt(True)
        receipt["arms"]["compact_periodic_sparse"]["execution"]["performed"] = 1
        with self.assertRaises(ValueError):
            v.validate_receipt(payload, receipt)

    def test_public_specialization_and_selection_ignore_dynamic_fixture_values(self):
        changed = deepcopy(self.request)
        changed["challenges"]["rho"] = [0, 0, 0]
        changed["binding"]["incoming_state_hex"] = "00"*200
        changed["expected"]["residual_mle"] = [0, 0, 0]
        self.assertEqual(v.expected_specialization(changed["statement"]), self.receipt["temporal_specialization"])
        self.assertEqual(v.expected_selection(changed, self.receipt["arms"]), self.receipt["selection"])


if __name__ == "__main__":
    unittest.main()
