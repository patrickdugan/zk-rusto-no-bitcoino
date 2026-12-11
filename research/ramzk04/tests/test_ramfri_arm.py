import unittest

from ramzk04.ramfri_arm import (
    evaluate_evaluation_binding,
    evaluate_folding_and_correlated_agreement,
    evaluate_tester_redesign,
    run_ramfri_arm,
)


class RamFriArmTests(unittest.TestCase):
    def test_tester_redesign_exact_constants(self):
        res = evaluate_tester_redesign(257)
        by_name = {t["tester"]: t for t in res["testers"]}
        self.assertEqual(by_name["single_vertex_baseline"]["exact_alpha"], "2/43")
        self.assertEqual(by_name["single_vertex_baseline"]["min_queries_128bit_with_replacement"], 2263)
        self.assertEqual(by_name["edge_pair_2vertex"]["exact_alpha"], "4/43")
        self.assertEqual(by_name["edge_pair_2vertex"]["min_queries_128bit_with_replacement"], 1109)
        self.assertEqual(by_name["closed_star_5vertex"]["exact_alpha"], "10/43")
        self.assertEqual(by_name["closed_star_5vertex"]["min_queries_128bit_with_replacement"], 416)
        # All three finite PG(2,3) testers still open all 52 symbols.
        for t in res["testers"]:
            self.assertEqual(t["opened_symbols"], 52)
            self.assertFalse(t["sublinear_opening_achieved"])

    def test_folding_and_correlated_agreement(self):
        res = evaluate_folding_and_correlated_agreement(257)
        self.assertFalse(res["dyadic_folding_tower_available"])
        self.assertEqual(res["two_fold_code_plus_defect_distances"], {"0": 1, "43": 256})
        self.assertGreaterEqual(res["two_fold_defect_pair_min_sampled_distance"], 24)

    def test_evaluation_binding_attack_and_rs_control(self):
        res = evaluate_evaluation_binding(257)
        self.assertTrue(res["unbound_local_tester_equivocation_attack"]["attack_succeeded"])
        self.assertTrue(res["pg23_dual_vector_binding"]["accepts_true_y"])
        self.assertTrue(res["pg23_dual_vector_binding"]["rejects_forged_y"])
        self.assertTrue(res["pg23_dual_vector_binding"]["still_requires_full_52_symbol_proximity_check"])
        self.assertTrue(res["rs_quotient_control_F257"]["exact_mds_gap_verified"])
        self.assertEqual(res["rs_quotient_control_F257"]["forged_quotient_distance_to_RS16_3"], 13)

    def test_full_ramfri_arm_decision(self):
        out = run_ramfri_arm()
        self.assertEqual(out["decision"], "KEEP_SEPARATE_CODING_RESEARCH_ARM_DO_NOT_REPLACE_WHIR")
        self.assertTrue(out["separate_from_payment_proof_backend"])
        self.assertFalse(out["replaces_whir"])
        self.assertEqual(len(out["explicit_requirements_ledger"]), 5)


if __name__ == "__main__":
    unittest.main()
