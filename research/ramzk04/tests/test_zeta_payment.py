import json
from pathlib import Path
import unittest

from ramzk04.zeta_payment import (
    cross_backend_linkage_ledger,
    payment_subrelation_fixtures,
    run_zeta_payment_experiment,
)


class ZetaPaymentTests(unittest.TestCase):
    def test_payment_fixture_exact_sum(self):
        fixtures = payment_subrelation_fixtures(10_000)
        for n in (2, 4):
            A, B, C = fixtures[n]
            self.assertEqual(len(A), n)
            self.assertEqual(C[0][0], 10_000)

    def test_native_zeta_payment_experiment_and_linkage(self):
        root = Path(__file__).resolve().parents[1]
        receipt = json.loads((root / "fixtures" / "ramzk03_honest_payment.json").read_text("utf-8"))
        out = run_zeta_payment_experiment(receipt)
        self.assertEqual(out["schema"], "ramzk04.zetaproofs_payment_subrelation.v1")
        self.assertTrue(out["all_honest_accepted"])
        self.assertTrue(out["shared_input_commitments_verified"])
        self.assertEqual(len(out["rows"]), 6)
        self.assertTrue(all(out["tamper_controls"].values()))
        self.assertFalse(out["post_quantum"])
        # CRT linkage must add positive auxiliary bit-OR proofs and prover bytes over large-field Freivalds.
        for key in ("n2", "n4"):
            delta = out["intra_zetaproofs_linkage_deltas"][key]
            self.assertGreater(delta["crt_extra_auxiliary_bit_or_proofs"], 0)
            self.assertGreater(delta["crt_extra_prover_bytes"], 0)
            self.assertGreater(delta["crt_vs_field_byte_ratio"], 5.0)

    def test_cross_backend_linkage_ledger_explicit(self):
        ledger = cross_backend_linkage_ledger(630_000, 10_000)
        self.assertEqual(ledger["executed_public_amount_anchor"]["extra_r1cs_constraints"], 0)
        self.assertGreater(
            ledger["analyzed_private_amount_bridge_not_executed"]["option_b1_non_native_pedersen_in_r1cs"][
                "estimated_extra_r1cs_constraints"
            ],
            500_000,
        )


if __name__ == "__main__":
    unittest.main()
