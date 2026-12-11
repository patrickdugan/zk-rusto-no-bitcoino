from copy import deepcopy
from hashlib import sha256
import unittest

from research.heckefolds.hf04.prepare_requests import execution_requests, json_bytes
from research.heckefolds.hf04.run_suite import COMPILER_PIN, WHIR_PIN, STAGES, validate_receipt


class ReceiptContractTests(unittest.TestCase):
    def setUp(self):
        self.request = next(execution_requests())
        self.payload = json_bytes(self.request)
        self.receipt = {
            "schema": "heckefolds.hf04.circuit-receipt.v1",
            "request_sha256": sha256(self.payload).hexdigest(),
            "label": self.request["statement"]["label"], "dimension": 2,
            "transitions": 3, "padded_words": 16, "active_operator_count": 2,
            "compiler_pin": COMPILER_PIN, "whir_semantics_pin": WHIR_PIN,
            "native_reference_checked": True, "arms": {},
        }
        for mode in ("dense", "structured"):
            self.receipt["arms"][mode] = {
                "claims_bytes": self.request["expected"][f"{mode}_claims_bytes"],
                "claims_sha256": self.request["expected"][f"{mode}_claims_sha256"],
                "challenge_hex": self.request["binding"][f"{mode}_challenge_hex"],
                "stages": [{"stage": stage, "nonfree": 1, "free": 2} for stage in STAGES],
                "gate_counts": {"nonfree": 8, "free": 16},
                "execution": {"performed": True, "output_matches": True, "gate_counts_match": True},
            }

    def test_valid_contract(self):
        self.assertIs(validate_receipt(self.payload, self.receipt), self.receipt)

    def test_modes_and_stage_counts_are_bound(self):
        for mutate in (
            lambda x: x["arms"].pop("structured"),
            lambda x: x["arms"].__setitem__("structured", deepcopy(x["arms"]["dense"])),
            lambda x: x["arms"]["dense"]["gate_counts"].__setitem__("nonfree", 7),
            lambda x: x["arms"]["dense"]["stages"][0].__setitem__("nonfree", True),
            lambda x: x["arms"]["dense"]["stages"].reverse(),
        ):
            item = deepcopy(self.receipt)
            mutate(item)
            with self.assertRaises(ValueError):
                validate_receipt(self.payload, item)

    def test_execution_and_source_pins_are_required(self):
        for mutate in (
            lambda x: x["arms"]["structured"]["execution"].__setitem__("gate_counts_match", False),
            lambda x: x.__setitem__("compiler_pin", "00"*20),
            lambda x: x.__setitem__("whir_semantics_pin", "00"*20),
            lambda x: x.__setitem__("request_sha256", "00"*32),
            lambda x: x.__setitem__("native_reference_checked", False),
            lambda x: x.__setitem__("padded_words", 32),
        ):
            item = deepcopy(self.receipt)
            mutate(item)
            with self.assertRaises(ValueError):
                validate_receipt(self.payload, item)


if __name__ == "__main__":
    unittest.main()
