"""HF07 receipt mutations using explicitly artificial in-memory scaffolding.

The inherited fixtures provide stage shapes. Additional candidate costs are
simulated contract data. These helpers write no measured artifacts or summaries.
"""

from copy import deepcopy
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from research.heckefolds.hf04 import reference as r
from research.heckefolds.hf04.prepare_requests import json_bytes
from research.heckefolds.hf05.test_receipts import ARTIFICIAL_MARKER, retotal, selected_evidence
from research.heckefolds.hf06.test_receipts import artificial_receipt as old_scaffold
from research.heckefolds.hf06.prepare_requests import arbitrary_sequence, registered_schedule
from research.heckefolds.hf07 import run_suite as v


NEW_ARMS = ("compact_periodic_operator_sparse", "compact_periodic_b_sparse")
STRATEGIES = ("periodic_operator_linear_b", "linear_operator_periodic_b")


def artificial_receipt(executed=False, statement=None):
    """Create marked contract data without asserting a native HF07 measurement."""
    request, _, receipt = old_scaffold(executed, statement)
    request["schema"] = "heckefolds.hf07.circuit-request.v1"
    payload = json_bytes(request)
    factors = v.expected_factor_specialization(request["statement"])
    for name, strategy in zip(NEW_ARMS, STRATEGIES):
        delegate = factors["candidates"][name]["delegated_to"]
        source = delegate or "compact_interval_sparse"
        arm = deepcopy(receipt["arms"][source])
        arm["residual_strategy"] = strategy
        if delegate is None:
            arm["stages"][4]["nonfree"] += 17
            arm["stages"][4]["free"] += 29
            retotal(arm)
        receipt["arms"][name] = arm
    receipt.update({
        "schema": "heckefolds.hf07.circuit-receipt.v1",
        "request_sha256": sha256(payload).hexdigest(),
        "factor_specialization": factors,
        "frozen_hf06_arms_imported": True,
        "factor_delegation_identity_checked": {
            name: True if factors["candidates"][name]["delegated_to"] is not None else None
            for name in NEW_ARMS},
    })
    receipt["selection"] = v.expected_selection(request, receipt["arms"])
    receipt["selected_execution"] = selected_evidence(receipt)
    receipt["compact_invariants"]["candidate_order"] = list(v.CANDIDATES)
    if executed:
        receipt["compact_invariants"]["execution_evidence"] = "all eight independently evaluated circuit outputs equal the same checked native bytes"
    return request, payload, receipt


def artificial_plan(request, receipt):
    """Build a plan from artificial metadata for parser and binding mutations."""
    public_bytes = json_bytes(v.public_request(request))
    common = (
        "label", "dimension", "transitions", "padded_words", "active_operator_count", "compiler_pin",
        "whir_semantics_pin", "scope", "constant_policy", "optimization_policy", "transcript",
        "dynamic_input_bits", "canonical_field_input_limbs", "gate_count_semantics", "selection",
        "temporal_specialization", "factor_specialization",
    )
    plan = {key: deepcopy(receipt[key]) for key in common}
    plan.update({
        "schema": "heckefolds.hf07.public-plan.v1", "request_sha256": sha256(public_bytes).hexdigest(),
        "planning_inputs": "public statement and incoming cursor only; all challenge and sponge state bits allocated as dynamic wires",
        "candidates": {},
    })
    for name, arm in receipt["arms"].items():
        candidate = {key: deepcopy(arm[key]) for key in (
            "residual_strategy", "boundary_strategy", "encoding", "claims_bytes",
            "compiled_frame_bits", "component_gate_counts")}
        candidate["stages"] = deepcopy(arm["stages"][:-1])
        plan["candidates"][name] = candidate
    return public_bytes, plan


def public_statement(schedule=None, b=None):
    schedule = registered_schedule(65) if schedule is None else schedule
    b = [0]*len(schedule) if b is None else b
    return {
        "label": "artificial-independent-factors", "operators": [[["2"]], [["3"]]],
        "schedule": list(schedule), "b": list(map(str, b)),
        "initial0": ["0"], "initial1": ["1"], "terminal": ["7"],
    }


def late_b_statement():
    b = [0]*65
    b[-1] = r.P-1
    return public_statement(b=b)


def late_schedule_statement():
    schedule = registered_schedule(65)
    schedule[-1] ^= 1
    return public_statement(schedule, [2, 7, 11]*21+[2, 7])


def repair_selection(request, receipt):
    receipt["selection"] = v.expected_selection(request, receipt["arms"])
    receipt["selected_execution"] = selected_evidence(receipt)


class ReceiptMutationTests(unittest.TestCase):
    def setUp(self):
        self.request, self.payload, self.receipt = artificial_receipt()
        self.public_bytes, self.plan = artificial_plan(self.request, self.receipt)

    def test_scaffolds_are_marked_and_all_factor_branches_validate(self):
        for executed in (False, True):
            request, payload, receipt = artificial_receipt(executed)
            self.assertEqual(receipt["test_only_artificial_metadata"], ARTIFICIAL_MARKER)
            self.assertIs(v.validate_receipt(payload, receipt), receipt)
            public_bytes, plan = artificial_plan(request, receipt)
            self.assertIs(v.validate_plan(public_bytes, plan, receipt), plan)
        statements = (
            public_statement(), late_b_statement(), late_schedule_statement(),
            public_statement(arbitrary_sequence("test-schedule", 65, modulus=2),
                             arbitrary_sequence("test-b", 65, modulus=r.P)),
        )
        for statement in statements:
            request, payload, receipt = artificial_receipt(statement=statement)
            self.assertIs(v.validate_receipt(payload, receipt), receipt)
            public_bytes, plan = artificial_plan(request, receipt)
            self.assertIs(v.validate_plan(public_bytes, plan, receipt), plan)

    def test_factor_profile_values_and_json_types_are_recomputed(self):
        changes = (
            ("period_cap", 33), ("schedule_period", True), ("b_period", True),
            ("b_all_zero", 1), ("b_all_zero", not self.receipt["factor_specialization"]["b_all_zero"]),
            ("schedule_period", None),
            ("policy", "unverified_sampled_prefix"),
        )
        for key, value in changes:
            receipt = deepcopy(self.receipt)
            receipt["factor_specialization"][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                v.validate_receipt(self.payload, receipt)
        for name in NEW_ARMS:
            for key, value in (("operator_method", "invented"), ("b_method", "invented"),
                               ("delegated_to", "compact_tensor_sparse")):
                receipt = deepcopy(self.receipt)
                receipt["factor_specialization"]["candidates"][name][key] = value
                with self.subTest(arm=name, key=key), self.assertRaises(ValueError):
                    v.validate_receipt(self.payload, receipt)

    def test_late_b_mutation_preserves_only_the_verified_operator_period(self):
        request, payload, receipt = artificial_receipt(statement=late_b_statement())
        profile = receipt["factor_specialization"]
        self.assertEqual(profile["schedule_period"], 21)
        self.assertIsNone(profile["b_period"])
        self.assertIsNone(profile["candidates"][NEW_ARMS[0]]["delegated_to"])
        self.assertEqual(profile["candidates"][NEW_ARMS[1]]["delegated_to"], "compact_interval_sparse")
        profile["b_period"] = 1
        profile["b_all_zero"] = True
        profile["candidates"][NEW_ARMS[0]]["delegated_to"] = "compact_periodic_sparse"
        receipt["factor_delegation_identity_checked"][NEW_ARMS[0]] = True
        with self.assertRaises(ValueError):
            v.validate_receipt(payload, receipt)

    def test_late_schedule_mutation_preserves_only_the_verified_b_period(self):
        request, payload, receipt = artificial_receipt(statement=late_schedule_statement())
        profile = receipt["factor_specialization"]
        self.assertIsNone(profile["schedule_period"])
        self.assertEqual(profile["b_period"], 3)
        self.assertEqual(profile["candidates"][NEW_ARMS[0]]["delegated_to"], "compact_interval_sparse")
        self.assertIsNone(profile["candidates"][NEW_ARMS[1]]["delegated_to"])
        profile["schedule_period"] = 21
        profile["candidates"][NEW_ARMS[0]]["delegated_to"] = None
        receipt["factor_delegation_identity_checked"][NEW_ARMS[0]] = None
        with self.assertRaises(ValueError):
            v.validate_receipt(payload, receipt)

    def test_delegated_complete_ledger_and_template_metadata_cannot_diverge(self):
        for statement in (public_statement(), late_schedule_statement()):
            request, payload, baseline = artificial_receipt(statement=statement)
            for name in NEW_ARMS:
                if baseline["factor_specialization"]["candidates"][name]["delegated_to"] is None:
                    continue
                for target in ("residual_stage", "memoized_templates", "component_calls"):
                    receipt = deepcopy(baseline)
                    if target == "residual_stage":
                        receipt["arms"][name]["stages"][4]["nonfree"] += 1
                        retotal(receipt["arms"][name])
                    else:
                        receipt["arms"][name][target] += 1
                    repair_selection(request, receipt)
                    with self.subTest(arm=name, target=target), self.assertRaises(ValueError):
                        v.validate_receipt(payload, receipt)

    def test_delegation_identity_flags_follow_the_public_profile(self):
        _, payload, delegated = artificial_receipt(statement=public_statement())
        for name in NEW_ARMS:
            for value in (None, False, 1):
                receipt = deepcopy(delegated)
                receipt["factor_delegation_identity_checked"][name] = value
                with self.subTest(arm=name, value=value), self.assertRaises(ValueError):
                    v.validate_receipt(payload, receipt)
        _, payload, receipt = artificial_receipt(statement=late_b_statement())
        receipt["factor_delegation_identity_checked"][NEW_ARMS[0]] = True
        with self.assertRaises(ValueError):
            v.validate_receipt(payload, receipt)

    def test_frozen_whole_arm_period_metadata_and_fallback_are_preserved(self):
        request, payload, receipt = artificial_receipt(statement=late_b_statement())
        receipt["temporal_specialization"].update(b_period=1, eligible=True, periodic_fallback_as=None)
        receipt["periodic_fallback_identity_checked"] = None
        with self.assertRaises(ValueError):
            v.validate_receipt(payload, receipt)
        request, payload, receipt = artificial_receipt(statement=late_b_statement())
        receipt["arms"]["compact_periodic_sparse"]["stages"][4]["nonfree"] += 1
        retotal(receipt["arms"]["compact_periodic_sparse"])
        repair_selection(request, receipt)
        with self.assertRaises(ValueError):
            v.validate_receipt(payload, receipt)

    def test_all_six_retained_arm_identities_include_template_metadata(self):
        name = "artificial-retained-input.json"
        previous = deepcopy(self.receipt)
        with patch.object(v, "old_receipts", return_value={name: previous}):
            timed = deepcopy(self.receipt)
            for arm_name in v.FROZEN_CANDIDATES:
                timed["arms"][arm_name]["count_seconds"] = 987.0
                timed["arms"][arm_name]["execute_seconds"] = 654.0
            v.validate_hf06_baselines(name, timed)
            for arm_name in v.FROZEN_CANDIDATES:
                changed = deepcopy(self.receipt)
                changed["arms"][arm_name]["component_calls"] += 1
                with self.subTest(arm=arm_name), self.assertRaises(ValueError):
                    v.validate_hf06_baselines(name, changed)
    def test_selector_binds_factor_policy_arithmetic_cap_and_candidate_order(self):
        for key, value in (("factor_policy", "joint_period_required"),
                           ("arithmetic_version", "different-arithmetic"), ("period_cap", 33),
                           ("public_key_sha256", "00"*32),
                           ("stable_tie_order", list(reversed(v.CANDIDATES)))):
            receipt = deepcopy(self.receipt)
            receipt["selection"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                v.validate_receipt(self.payload, receipt)
        changed = deepcopy(self.request)
        changed["binding"]["cursor"] = (changed["binding"]["cursor"]+1)%168
        self.assertNotEqual(v.expected_selection(changed, self.receipt["arms"])["public_key_sha256"],
                            self.receipt["selection"]["public_key_sha256"])

    def test_selected_minimum_and_execution_payload_remain_bound(self):
        wrong = deepcopy(self.receipt)
        wrong["selection"]["selected_arm"] = next(name for name in v.CANDIDATES
                                                   if name != wrong["selection"]["selected_arm"])
        wrong["selected_execution"] = selected_evidence(wrong)
        with self.assertRaises(ValueError):
            v.validate_receipt(self.payload, wrong)
        _, payload, receipt = artificial_receipt(True)
        receipt["selected_execution"]["output_bytes_sha256"] = "00"*32
        with self.assertRaises(ValueError):
            v.validate_receipt(payload, receipt)

    def test_new_arms_preserve_every_shared_component_stage(self):
        for name in NEW_ARMS:
            for stage in (0, 1, 2, 3, 5, 6):
                receipt = deepcopy(self.receipt)
                receipt["arms"][name]["stages"][stage]["free"] += 1
                retotal(receipt["arms"][name])
                repair_selection(self.request, receipt)
                with self.subTest(arm=name, stage=stage), self.assertRaises(ValueError):
                    v.validate_receipt(self.payload, receipt)

    def test_public_plan_binds_statement_cursor_and_factor_profile(self):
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
        plan = deepcopy(self.plan)
        plan["factor_specialization"]["b_all_zero"] = not plan["factor_specialization"]["b_all_zero"]
        with self.assertRaises(ValueError):
            v.validate_plan(self.public_bytes, plan, self.receipt)

    def test_public_plan_rejects_factor_hints_and_dynamic_output_metadata(self):
        for field, value in (("factor_specialization", {"b_all_zero": True}),
                             ("temporal_specialization", {"schedule_period": 1}),
                             ("challenges", {})):
            public = json.loads(self.public_bytes)
            public[field] = value
            payload = json_bytes(public)
            plan = deepcopy(self.plan)
            plan["request_sha256"] = sha256(payload).hexdigest()
            with self.subTest(field=field), self.assertRaises(ValueError):
                v.validate_plan(payload, plan, self.receipt)
        plan = deepcopy(self.plan)
        plan["candidates"][NEW_ARMS[0]]["native_outputs"] = {}
        with self.assertRaises(ValueError):
            v.validate_plan(self.public_bytes, plan, self.receipt)

    def test_payload_metadata_execution_flags_and_frozen_flags_are_type_strict(self):
        for key, value in (("claims_bytes", float(self.receipt["arms"][NEW_ARMS[0]]["claims_bytes"])),
                           ("claims_sha256", "00"*32), ("challenge_hex", "00"*120)):
            receipt = deepcopy(self.receipt)
            receipt["arms"][NEW_ARMS[0]][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                v.validate_receipt(self.payload, receipt)
        _, payload, receipt = artificial_receipt(True)
        receipt["arms"][NEW_ARMS[1]]["execution"]["performed"] = 1
        with self.assertRaises(ValueError):
            v.validate_receipt(payload, receipt)
        for flag in ("frozen_hf05_arms_imported", "frozen_hf06_arms_imported"):
            receipt = deepcopy(self.receipt)
            receipt[flag] = 1
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                v.validate_receipt(self.payload, receipt)

    def test_public_factor_selection_ignores_dynamic_fixture_values(self):
        changed = deepcopy(self.request)
        changed["challenges"]["rho"] = [0, 0, 0]
        changed["binding"]["incoming_state_hex"] = "00"*200
        changed["expected"]["residual_mle"] = [0, 0, 0]
        self.assertEqual(v.expected_factor_specialization(changed["statement"]),
                         self.receipt["factor_specialization"])
        self.assertEqual(v.expected_selection(changed, self.receipt["arms"]), self.receipt["selection"])


if __name__ == "__main__":
    unittest.main()
