from itertools import product
import unittest

from ramzk02.cost_plan import (
    GROUP_ORDER, PRIMES_11, compile_crt, constraint_counts,
    evaluate_constraints, plan_crt, run_experiment,
)


class CostPlanTests(unittest.TestCase):
    def test_exact_integer_witnesses_and_counts(self):
        receipt = run_experiment()
        self.assertTrue(all(row["honest_constraints_hold"] for row in receipt["fixtures"]))

    def test_exhaustive_scalar_signed_inputs(self):
        for a, b in product(range(-4, 4), repeat=2):
            for r0, r1 in product(range(3), range(5)):
                compiled = compile_crt([[a]], [[b]], [[a*b]], [3, 5, 7], [[r0], [r1], [1]], 3)
                self.assertTrue(compiled["diagnostics"]["all_relations_hold"])

    def test_public_plan_ignores_witness_and_matches_both_openings(self):
        public = plan_crt([[0]], [3, 5], [[1], [1]], 2)
        for a, b in ((0, 1), (1, 0)):
            compiled = compile_crt([[a]], [[b]], [[0]], [3, 5], [[1], [1]], 2)
            self.assertEqual({k: compiled[k] for k in public}, public)
        self.assertNotIn("inputs", public)
        self.assertNotIn("auxiliaries", public)

    def test_range_and_linkage_mutations(self):
        compiled = compile_crt([[-2]], [[3]], [[-6]], [3, 5, 7], [[1], [1], [1]], 3)
        values = {**compiled["inputs"], **compiled["auxiliaries"]}
        for name in compiled["auxiliary_names"]:
            bad = dict(values)
            bad[name] += 1
            self.assertFalse(evaluate_constraints(compiled, bad)["all_relations_hold"])
        noncanonical = dict(values)
        noncanonical["V_0_0"] = 3
        self.assertFalse(evaluate_constraints(compiled, noncanonical)["range_ok"])
        with self.assertRaises(ValueError):
            evaluate_constraints(compiled, {**values, "extra": 1})

    def test_false_product_retains_residual(self):
        c = compile_crt([[2]], [[3]], [[7]], [3, 5, 7], [[1], [1], [1]], 3)
        self.assertFalse(c["diagnostics"]["all_relations_hold"])
        self.assertTrue(any(c["diagnostics"]["linear_residuals"]))

    def test_parser_and_crt_bounds(self):
        calls = [
            lambda: plan_crt([[0]], [3, 3], [[0], [0]], 2),
            lambda: plan_crt([[0]], [9], [[0]], 2),
            lambda: plan_crt([[0]], [3], [[0]], 2),
            lambda: plan_crt([[0]], [3, 5], [[3], [0]], 2),
            lambda: plan_crt([[0]], [3, 5], [[True], [0]], 2),
            lambda: plan_crt([[True]], [3, 5], [[0], [0]], 2),
            lambda: plan_crt([[0]], [3, 5], [[0]], 2),
            lambda: compile_crt([[4]], [[0]], [[0]], [3, 5, 7], [[0], [0], [0]], 3),
        ]
        for call in calls:
            with self.assertRaises(ValueError):
                call()

    def test_planned_no_wrap_and_quotient_endpoint_coverage(self):
        compiled = compile_crt([[-8]], [[-8]], [[64]], PRIMES_11,
                               [[p-1] for p in PRIMES_11], 4)
        self.assertTrue(compiled["diagnostics"]["all_relations_hold"])
        bounds = compiled["public_no_wrap_bounds"]
        self.assertTrue(all(row["linear_residual_abs_upper_bound"] < GROUP_ORDER for row in bounds["shards"]))
        costs = constraint_counts(128, 16, PRIMES_11)
        self.assertEqual(costs["small_prime_crt"]["multiplication_proofs"], 11 * 128 ** 2)
        self.assertEqual(costs["large_field_freivalds"]["multiplication_proofs"], 128 ** 2)


if __name__ == "__main__":
    unittest.main()
