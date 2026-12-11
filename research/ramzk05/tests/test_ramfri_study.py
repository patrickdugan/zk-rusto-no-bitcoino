import unittest

from ramzk05.ramfri_study import (
    build_pg2,
    evaluate_sumcheck_plus_rs_quotient_binding,
    evaluate_tensor_ligero_binding_on_tanner,
    run_ramfri_study,
)


class Ramzk05RamfriTests(unittest.TestCase):
    def test_pg2_prime_and_prime_power_graphs(self):
        expected = {
            3: (26, 52, 4),
            4: (42, 105, 5),
            5: (62, 186, 6),
            7: (114, 456, 8),
            8: (146, 657, 9),
        }
        for q, (v, e, d) in expected.items():
            g = build_pg2(q)
            self.assertEqual((g.vertices, len(g.edges), g.degree), (v, e, d))

    def test_tensor_and_rs_evaluation_binding(self):
        t4 = evaluate_tensor_ligero_binding_on_tanner(4, 3, num_rows=8)
        self.assertTrue(t4["honest_verified"])
        self.assertTrue(t4["forged_y_rejected_in_24_cols"])
        self.assertGreaterEqual(t4["forged_codeword_disagreeing_columns"], t4["certified_d_ss"])

        rs = evaluate_sumcheck_plus_rs_quotient_binding(4, blowup=4)
        self.assertTrue(rs["sumcheck_verified"])
        self.assertEqual(rs["honest_quotient_distance"], 0)
        self.assertEqual(rs["forged_quotient_certified_mds_distance"], 49)

    def test_full_ramfri_study_keeps_whir_operational(self):
        res = run_ramfri_study()
        self.assertFalse(res["replaces_whir"])
        self.assertTrue(res["separate_from_payment_proof_backend"])
        self.assertEqual(res["decision"], "KEEP_SEPARATE_CODING_RESEARCH_ARM_RETAIN_WHIR_OPERATIONAL")
        insts = res["larger_graphs_and_local_codes"]["instances"]
        self.assertEqual(len(insts), 8)
        # Baseline PG(2,3) matches exact [52, 3, 24]
        base = insts[0]
        self.assertEqual((base["block_length_n"], base["dimension_k"], base["distance_observed"]), (52, 3, 24))
        # Every local tester across all 8 graphs saturates 100% of symbols at 128-bit i.i.d. soundness
        for row in insts:
            for tester in row["testers"]:
                self.assertFalse(tester["sublinear_opening_achieved"])


if __name__ == "__main__":
    unittest.main()
