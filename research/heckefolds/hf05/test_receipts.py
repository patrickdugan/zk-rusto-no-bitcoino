"""Mutation tests for the HF05 receipt contract.

The receipt scaffold in this file is ARTIFICIAL TEST METADATA. It splices
read-only HF04 ledgers to exercise the HF05 validator before a native HF05
artifact exists. Any execution flags and hashes in this scaffold are simulated
contract values; these objects must never enter research evidence or summaries.
"""

from copy import deepcopy
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import unittest

from research.heckefolds.hf04 import reference as r
from research.heckefolds.hf04 import keccak_reference as k
from research.heckefolds.hf04.prepare_requests import json_bytes
from research.heckefolds.hf04.verify_recorded_run import read_artifact
from research.heckefolds.hf05.run_suite import (
    ARMS, CANDIDATES, SEMANTIC_CONTRACT, expected_selection, public_request,
    require_controlled_rejection, validate_plan, validate_receipt, validate_twin,
)


ARTIFICIAL_MARKER = "ARTIFICIAL UNIT-TEST METADATA; NEVER NATIVE EXECUTION EVIDENCE"


@lru_cache(maxsize=1)
def frozen_fixture():
    lab = Path(__file__).resolve().parent.parent / "hf04"
    metadata = json.loads((lab / "recorded_run.json").read_text())
    files = read_artifact(metadata, lab)
    request_path = metadata["paths"]["requests"].rstrip("/") + "/fixture-high-limbs-d1-n1.json"
    receipt_path = metadata["paths"]["results"].rstrip("/") + "/fixture-high-limbs-d1-n1.receipt.json"
    return json.loads(files[request_path]), json.loads(files[receipt_path])


def retotal(arm):
    arm["gate_counts"] = {kind: sum(stage[kind] for stage in arm["stages"])
                          for kind in ("nonfree", "free")}
    arm["component_gate_counts"] = {kind: sum(stage[kind] for stage in arm["stages"][:-1])
                                    for kind in ("nonfree", "free")}


def selected_evidence(receipt):
    name = receipt["selection"]["selected_arm"]
    execution = receipt["arms"][name]["execution"]
    return {"selected_arm": name, **deepcopy(execution),
            "evidence_kind": ("reuse_of_independently_executed_selected_candidate"
                              if execution["performed"] else "counted_only")}


def artificial_receipt(executed=False, *, zero_challenges=False):
    """Compose validator scaffolding, without asserting an HF05 measurement."""
    old_request, old_receipt = frozen_fixture()
    request, receipt = deepcopy(old_request), deepcopy(old_receipt)
    request["schema"] = "heckefolds.hf05.circuit-request.v1"
    request["execute"] = executed
    if zero_challenges:
        for name, values in request["challenges"].items():
            request["challenges"][name] = [0, 0, 0] if name == "rho" else [[0, 0, 0] for _ in values]
        request["expected"], encoded, _ = r.evaluate(request["statement"], request["challenges"])
        for mode, frame in encoded.items():
            request["binding"][mode + "_challenge_hex"] = k.transition(
                request["binding"]["incoming_state_hex"], request["binding"]["cursor"], frame).hex()
    payload = json_bytes(request)
    receipt["schema"] = "heckefolds.hf05.circuit-receipt.v1"
    receipt.update(deepcopy(SEMANTIC_CONTRACT))
    receipt["test_only_artificial_metadata"] = ARTIFICIAL_MARKER
    receipt["request_sha256"] = sha256(payload).hexdigest()
    receipt["arms"] = {}
    expected, frames, _ = r.evaluate(request["statement"], request["challenges"])
    native_outputs = {key: expected[key] for key in ("residual_mle", "boundary_mle", "boundary_value")}
    output_prefix = b"".join(r.encode_ext(native_outputs[key])
                             for key in ("residual_mle", "boundary_mle", "boundary_value"))
    for name in ARMS:
        mode = "dense" if name == "baseline_dense" else "structured"
        residual_dense = name in ("baseline_dense", *CANDIDATES[:2])
        boundary_sparse = name in ("baseline_dense", CANDIDATES[0], CANDIDATES[2])
        arm = deepcopy(old_receipt["arms"][mode])
        if name in CANDIDATES:
            for index in (3, 4):
                source = "dense" if residual_dense else "structured"
                arm["stages"][index] = deepcopy(old_receipt["arms"][source]["stages"][index])
            source = "dense" if boundary_sparse else "structured"
            arm["stages"][5] = deepcopy(old_receipt["arms"][source]["stages"][5])
        arm.update({"residual_strategy": "dense_coefficients" if residual_dense else "tensor",
                    "boundary_strategy": "sparse_interpolation" if boundary_sparse else "tensor_equality",
                    "encoding": "hf03_" + mode,
                    "claims_bytes": len(frames[mode]),
                    "claims_sha256": sha256(frames[mode]).hexdigest(),
                    "challenge_hex": request["binding"][mode + "_challenge_hex"],
                    "compiled_frame_bits": 8 * len(frames[mode]),
                    "native_outputs": deepcopy(native_outputs)})
        output_bytes = output_prefix + bytes.fromhex(arm["challenge_hex"]) + frames[mode]
        arm["execution"] = {"performed": executed,
                            "output_matches": True if executed else None,
                            "gate_counts_match": True if executed else None,
                            "output_bytes_sha256": sha256(output_bytes).hexdigest() if executed else None}
        retotal(arm)
        receipt["arms"][name] = arm
    receipt["selection"] = deepcopy(expected_selection(request, receipt["arms"]))
    receipt["selected_execution"] = selected_evidence(receipt)
    receipt["frozen_structured_identity_checked"] = True
    receipt["frozen_stage_decomposition_checked"] = True
    receipt["compact_invariants"] = {
        "candidate_order": list(CANDIDATES), "native_outputs_equal": True,
        "native_claims_sha256_and_length_equal": True, "compiled_frame_lengths_equal": True,
        "native_squeeze_equal": True, "executed_output_bytes_equal": True if executed else None,
        "execution_evidence": ("all four independently evaluated circuit outputs equal the same checked native bytes"
                               if executed else "native metadata and compiled frame lengths checked; circuit outputs were not evaluated"),
    }
    return request, payload, receipt


def artificial_plan(request, receipt):
    """Build in-memory plan scaffolding from artificial receipt data only."""
    public_bytes = json_bytes(public_request(request))
    keys = ("label", "dimension", "transitions", "padded_words", "active_operator_count", "compiler_pin",
            "whir_semantics_pin", "scope", "constant_policy", "optimization_policy", "transcript",
            "dynamic_input_bits", "canonical_field_input_limbs", "gate_count_semantics", "selection")
    plan = {key: deepcopy(receipt[key]) for key in keys}
    plan.update({"schema": "heckefolds.hf05.public-plan.v1",
                 "request_sha256": sha256(public_bytes).hexdigest(),
                 "planning_inputs": "public statement and incoming cursor only; all challenge and sponge state bits allocated as dynamic wires",
                 "candidates": {}})
    for name in CANDIDATES:
        arm = receipt["arms"][name]
        candidate = {key: deepcopy(arm[key]) for key in ("residual_strategy", "boundary_strategy", "encoding",
                                                       "claims_bytes", "compiled_frame_bits", "component_gate_counts")}
        candidate["stages"] = deepcopy(arm["stages"][:-1])
        plan["candidates"][name] = candidate
    return public_bytes, plan


class ReceiptMutationTests(unittest.TestCase):
    def setUp(self):
        self.request, self.payload, self.receipt = artificial_receipt()
        self.public_bytes, self.plan = artificial_plan(self.request, self.receipt)

    def reject_receipt(self, mutate, *, executed=False):
        request, payload, receipt = artificial_receipt(executed)
        mutate(receipt)
        with self.assertRaises(ValueError):
            validate_receipt(payload, receipt)

    def test_artificial_scaffolds_are_explicitly_marked_and_validate(self):
        for executed in (False, True):
            with self.subTest(executed=executed):
                request, payload, receipt = artificial_receipt(executed)
                self.assertEqual(receipt["test_only_artificial_metadata"], ARTIFICIAL_MARKER)
                self.assertEqual(receipt["scope"], SEMANTIC_CONTRACT["scope"])
                self.assertIs(validate_receipt(payload, receipt), receipt)
                public_bytes, plan = artificial_plan(request, receipt)
                self.assertEqual(plan["scope"], SEMANTIC_CONTRACT["scope"])
                self.assertIs(validate_plan(public_bytes, plan, receipt), plan)

    def test_native_contract_cannot_change_with_a_matching_public_plan(self):
        replacements = {
            "scope": "full WHIR proof authentication is included",
            "constant_policy": "all field challenges are compile-time constants",
            "optimization_policy": "fixture comparison gates select the winner",
            "gate_count_semantics": "ciphertext bytes after live-output skipping",
        }
        for key, replacement in replacements.items():
            with self.subTest(field=key):
                receipt, plan = deepcopy(self.receipt), deepcopy(self.plan)
                receipt[key] = replacement
                plan[key] = replacement
                self.assertEqual(plan[key], receipt[key])
                with self.assertRaises(ValueError):
                    # The suite validates the receipt before its matching plan.
                    checked = validate_receipt(self.payload, receipt)
                    validate_plan(self.public_bytes, plan, checked)

    def test_selector_orders_nonfree_then_free_then_declared_tie_order(self):
        cases = (
            ([(20, 1), (19, 999), (21, 0), (22, 0)], CANDIDATES[1]),
            ([(20, 2), (20, 1), (21, 0), (22, 0)], CANDIDATES[1]),
            ([(20, 2)] * 4, CANDIDATES[0]),
        )
        for counts, wanted in cases:
            with self.subTest(counts=counts):
                arms = {name: {"component_gate_counts": {"nonfree": nonfree, "free": free}}
                        for name, (nonfree, free) in zip(CANDIDATES, counts)}
                self.assertEqual(expected_selection(self.request, arms)["selected_arm"], wanted)

    def test_selector_key_binds_cursor_and_ignores_runtime_values(self):
        baseline = expected_selection(self.request, self.receipt["arms"])
        changed = deepcopy(self.request)
        changed["challenges"]["rho"] = [0, 0, 0]
        changed["expected"]["residual_mle"] = [0, 0, 0]
        changed["binding"]["incoming_state_hex"] = "00" * 200
        self.assertEqual(expected_selection(changed, self.receipt["arms"]), baseline)
        changed["binding"]["cursor"] = (changed["binding"]["cursor"] + 1) % 168
        self.assertNotEqual(expected_selection(changed, self.receipt["arms"])["public_key_sha256"],
                            baseline["public_key_sha256"])

    def test_wrong_minimum_rejected_with_self_consistent_selected_evidence(self):
        def mutate(receipt):
            correct = receipt["selection"]["selected_arm"]
            receipt["selection"]["selected_arm"] = next(name for name in CANDIDATES if name != correct)
            receipt["selected_execution"] = selected_evidence(receipt)
        self.reject_receipt(mutate)

    def test_selector_digest_objective_scores_and_stable_order_are_bound(self):
        mutations = (
            lambda x: x["selection"].__setitem__("public_key_sha256", "00" * 32),
            lambda x: x["selection"]["objective"].__setitem__("primary", "component_free_gates"),
            lambda x: x["selection"]["candidate_scores"][0].__setitem__("nonfree", 0),
            lambda x: x["selection"]["stable_tie_order"].reverse(),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                self.reject_receipt(mutate)

    def test_compact_stage_splice_rejected_after_totals_and_selection_are_repaired(self):
        for stage_index in (0, 3, 4, 5, 6):
            with self.subTest(stage_index=stage_index):
                receipt = deepcopy(self.receipt)
                arm = receipt["arms"]["compact_dense_sparse"]
                arm["stages"][stage_index]["free"] += 1
                retotal(arm)
                receipt["selection"] = expected_selection(self.request, receipt["arms"])
                receipt["selected_execution"] = selected_evidence(receipt)
                with self.assertRaisesRegex(ValueError, "baseline composition"):
                    validate_receipt(self.payload, receipt)

    def test_compact_claims_frame_squeeze_and_native_outputs_are_bound(self):
        mutations = (
            lambda arm: arm.__setitem__("claims_sha256", "00" * 32),
            lambda arm: arm.__setitem__("claims_bytes", arm["claims_bytes"] + 1),
            lambda arm: arm.__setitem__("compiled_frame_bits", arm["compiled_frame_bits"] + 1),
            lambda arm: arm.__setitem__("challenge_hex", "00" * 120),
            lambda arm: arm["native_outputs"]["boundary_mle"].__setitem__(0, 0),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                self.reject_receipt(lambda x: mutate(x["arms"][CANDIDATES[1]]))

    def test_selected_execution_requires_chosen_arm_status_and_payload_hash(self):
        mutations = (
            lambda x: x["selected_execution"].__setitem__("selected_arm", "baseline_dense"),
            lambda x: x["selected_execution"].__setitem__("gate_counts_match", False),
            lambda x: x["selected_execution"].__setitem__("evidence_kind", "unverified_minimum"),
            lambda x: x["selected_execution"].__setitem__("output_bytes_sha256", "00" * 32),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                self.reject_receipt(mutate, executed=True)

    def test_executed_payload_hash_is_independently_recomputed(self):
        def mutate(receipt):
            selected = receipt["selection"]["selected_arm"]
            receipt["arms"][selected]["execution"]["output_bytes_sha256"] = "00" * 32
            receipt["selected_execution"] = selected_evidence(receipt)
        self.reject_receipt(mutate, executed=True)

    def test_count_only_receipt_cannot_claim_evaluated_outputs(self):
        self.reject_receipt(lambda x: x["compact_invariants"].__setitem__("executed_output_bytes_equal", True))
        self.reject_receipt(lambda x: x["arms"][CANDIDATES[0]]["execution"].__setitem__("output_bytes_sha256", "00" * 32))

    def test_boolean_integer_aliases_are_rejected_in_semantic_fields(self):
        mutations = (
            lambda x: x["arms"][CANDIDATES[0]]["execution"].__setitem__("performed", 1),
            lambda x: x["compact_invariants"].__setitem__("native_outputs_equal", 1),
            lambda x: x["selection"]["candidate_scores"][0].__setitem__("tie_index", False),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                self.reject_receipt(mutate, executed=True)

    def test_zero_native_limb_cannot_be_encoded_as_false(self):
        # Recompute the independent native fixture with zero challenges, then
        # change only the JSON type of a single legitimate zero result.
        request, payload, receipt = artificial_receipt(zero_challenges=True)
        self.assertEqual(request["expected"]["boundary_value"], [0, 0, 0])
        validate_receipt(payload, receipt)
        receipt["arms"][CANDIDATES[0]]["native_outputs"]["boundary_value"][0] = False
        with self.assertRaises(ValueError):
            validate_receipt(payload, receipt)

    def test_claims_and_compiled_frame_sizes_require_json_integers(self):
        for key in ("claims_bytes", "compiled_frame_bits"):
            with self.subTest(key=key):
                self.reject_receipt(lambda x: x["arms"][CANDIDATES[0]].__setitem__(
                    key, float(x["arms"][CANDIDATES[0]][key])))

    def test_public_plan_rejects_dynamic_input_or_output_metadata(self):
        public = json.loads(self.public_bytes)
        public["challenges"] = deepcopy(self.request["challenges"])
        changed_bytes = json_bytes(public)
        plan = deepcopy(self.plan)
        plan["request_sha256"] = sha256(changed_bytes).hexdigest()
        with self.assertRaises(ValueError):
            validate_plan(changed_bytes, plan, self.receipt)
        for mutate in (
            lambda x: x.__setitem__("incoming_state_hex", "00" * 200),
            lambda x: x["candidates"][CANDIDATES[0]].__setitem__("native_outputs", {}),
            lambda x: x["candidates"][CANDIDATES[0]]["stages"].append(
                {"stage": "fixture_output_checks", "nonfree": 0, "free": 0}),
        ):
            plan = deepcopy(self.plan)
            mutate(plan)
            with self.subTest(mutation=mutate), self.assertRaises(ValueError):
                validate_plan(self.public_bytes, plan, self.receipt)

    def test_public_cursor_is_bound_after_request_digest_is_recomputed(self):
        public = json.loads(self.public_bytes)
        public["incoming_cursor"] = (public["incoming_cursor"] + 1) % 168
        changed_bytes = json_bytes(public)
        plan = deepcopy(self.plan)
        plan["request_sha256"] = sha256(changed_bytes).hexdigest()
        with self.assertRaises(ValueError):
            validate_plan(changed_bytes, plan, self.receipt)

    def test_public_statement_is_bound_after_request_digest_is_recomputed(self):
        public = json.loads(self.public_bytes)
        public["statement"]["b"][0] = str((int(public["statement"]["b"][0]) + 1) % r.P)
        changed_bytes = json_bytes(public)
        plan = deepcopy(self.plan)
        plan["request_sha256"] = sha256(changed_bytes).hexdigest()
        with self.assertRaises(ValueError):
            validate_plan(changed_bytes, plan, self.receipt)

    def test_public_decimal_and_cursor_fields_require_canonical_types(self):
        mutations = (
            lambda x: x["statement"]["b"].__setitem__(0, "01"),
            lambda x: x["statement"]["b"].__setitem__(0, 1),
            lambda x: x["statement"]["operators"][0][0].__setitem__(0, str(r.P)),
            lambda x: x["statement"].__setitem__("unexpected", "field"),
            lambda x: x.__setitem__("incoming_cursor", True),
            lambda x: x.__setitem__("incoming_cursor", 168),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                public = json.loads(self.public_bytes)
                mutate(public)
                changed_bytes = json_bytes(public)
                receipt, plan = deepcopy(self.receipt), deepcopy(self.plan)
                plan["request_sha256"] = sha256(changed_bytes).hexdigest()
                # Repair the public digest and matching metadata so canonical
                # parsing itself must reject the changed public field.
                changed_request = deepcopy(self.request)
                changed_request["statement"] = deepcopy(public["statement"])
                changed_request["binding"]["cursor"] = public["incoming_cursor"]
                receipt["selection"] = expected_selection(changed_request, receipt["arms"])
                plan["selection"] = deepcopy(receipt["selection"])
                receipt["transcript"]["incoming_cursor"] = public["incoming_cursor"]
                plan["transcript"]["incoming_cursor"] = public["incoming_cursor"]
                with self.assertRaises(ValueError):
                    validate_plan(changed_bytes, plan, receipt)

    def test_dynamic_twin_costs_and_stage_ledgers_remain_public(self):
        twin = deepcopy(self.receipt)
        for arm in twin["arms"].values():
            arm["stages"][-1]["free"] += 1
            arm["gate_counts"]["free"] += 1
            arm["challenge_hex"] = "00" * 120
        validate_twin(twin, self.receipt)
        twin["arms"][CANDIDATES[0]]["stages"][4]["free"] += 1
        with self.assertRaises(ValueError):
            validate_twin(twin, self.receipt)

    def test_controlled_rejections_reject_panics_and_boolean_exit_codes(self):
        require_controlled_rejection(1, "HF05 error: deliberate unit-test rejection")
        for code, stderr in ((0, ""), (101, "panicked"), (-11, "segmentation fault"),
                             (True, "HF05 error: rejected"), (1, "unrelated failure")):
            with self.subTest(code=code, stderr=stderr), self.assertRaises(ValueError):
                require_controlled_rejection(code, stderr)

    def test_frozen_source_hashes_and_lock_graph_match_the_recorded_manifest(self):
        lab = Path(__file__).resolve().parent
        root = lab.parents[2]
        manifest = json.loads((lab / "circuit_adapter" / "HF04_SOURCE_HASHES.json").read_text())
        self.assertEqual(manifest["schema"], "heckefolds.hf05.frozen-sources.v1")
        self.assertEqual(len(manifest["files"]), 8)
        self.assertEqual(len({entry["path"] for entry in manifest["files"]}), 8)
        for entry in manifest["files"]:
            path = root / entry["path"]
            self.assertEqual(sha256(path.read_bytes()).hexdigest(), entry["sha256"], entry["path"])
        previous_lock = (lab.parent / "hf04" / "circuit_adapter" / "Cargo.lock").read_text()
        current_lock = (lab / "circuit_adapter" / "Cargo.lock").read_text()
        self.assertEqual(current_lock, previous_lock.replace(
            'name = "heckefolds-circuit-hf04"', 'name = "heckefolds-circuit-hf05"'))


if __name__ == "__main__":
    unittest.main()
