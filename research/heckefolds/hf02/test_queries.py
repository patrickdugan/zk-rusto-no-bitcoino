"""Independent reference checks for the one-covector compiler."""

import unittest

from research.heckefolds.hf02.algebra import build_module, matrix_multiply
from research.heckefolds.hf02.prepare_requests import GOLDILOCKS, make_request
from research.heckefolds.hf02.queries import Problem, projection_reuse_fixture


class QueryTests(unittest.TestCase):
    def test_adjoint_identity_for_arbitrary_errors_and_boundaries(self):
        cases = 0
        for q in (2, 3, 5, 17):
            for d in (1, 2, 3):
                operators = tuple(tuple(tuple(i * 5 + j * 7 + 2 + k * (i + 1)
                                              for j in range(d)) for i in range(d)) for k in (0, 1))
                for n in (1, 2, 3, 7):
                    p = Problem(operators, tuple(r % 2 for r in range(n)),
                                tuple(r + 1 for r in range(n)), q)
                    errors = [tuple(3 * r + j + 1 for j in range(d)) for r in range(n)]
                    trace = p.trace(tuple(range(d)), tuple(j + 2 for j in range(d)), errors)
                    a = tuple(2 * j + 1 for j in range(d))
                    for rho in range(q):
                        self.assertEqual(p.dot(p.weights(rho, a), trace),
                                         p.residual_projection(trace, rho, a))
                        cases += 1
        self.assertEqual(cases, 324)

    def test_boundary_covector_uses_all_public_endpoints(self):
        p = Problem((((2, 1), (1, 3)),), (0, 0), (0, 0), 17)
        trace = p.trace((1, 2), (3, 4))
        for index in range(6):
            beta = [0] * 6
            beta[index] = 1
            weights, target = p.endpoint_weights(beta, trace[0], trace[1], trace[-1])
            self.assertEqual(p.dot(weights, trace), target)
            changed = [list(v) for v in trace]
            changed[(0, 1, p.n + 1)[index // 2]][index % 2] += 1
            self.assertNotEqual(p.dot(weights, changed), target)

    def test_cached_adjoint_count_depends_on_alphabet(self):
        p = Problem((((2, 1), (1, 3)), ((3, 4), (7, 2))), (0, 1) * 64, (0,) * 128, 101)
        self.assertEqual(len(p.adjoints((1, 3))), 2)
        self.assertEqual(len(p.weights(5, (1, 3))), 260)

    def test_projection_reuse_attack_and_independent_repairs(self):
        receipt = projection_reuse_fixture()
        self.assertEqual(receipt["same_rho_projection"], {"accepted": 17, "cases": 17})
        self.assertEqual(receipt["independent_eta_projection"], {"accepted": 17, "cases": 289})
        self.assertEqual(receipt["full_uniform_projection"], {"accepted": 289, "cases": 4913})

    def test_generated_requests_are_actual_mixed_words(self):
        for family in ("hecke", "generic_commuting", "generic_noncommuting"):
            request = make_request(family, 2, 16)
            s = request["statement"]
            operators = tuple(tuple(tuple(map(int, row)) for row in matrix) for matrix in s["operators"])
            p = Problem(operators, tuple(s["schedule"]), tuple(map(int, s["b"])), GOLDILOCKS)
            flat = tuple(map(int, request["witness"]))
            trace = tuple(flat[i:i + 2] for i in range(0, len(flat), 2))
            self.assertTrue(all(not any(error) for error in p.errors(trace)))
            self.assertEqual(trace[0], tuple(map(int, s["initial0"])))
            self.assertEqual(trace[1], tuple(map(int, s["initial1"])))
            self.assertEqual(trace[-1], tuple(map(int, s["terminal"])))
            self.assertEqual(set(p.b), {0})
            if family == "generic_noncommuting":
                self.assertNotEqual(matrix_multiply(operators[0], operators[1], GOLDILOCKS),
                                    matrix_multiply(operators[1], operators[0], GOLDILOCKS))

    def test_switching_tau_primes_changes_the_word_semantics(self):
        m = build_module(2, 65537)
        a, b = [m["matrices_mod_field"][str(p)] for p in (2, 3)]
        word = Problem((a, b), (0, 1), (0, 0), 65537)
        switched = Problem((a, b), (0, 1), (pow(2, 23, 65537), pow(3, 23, 65537)), 65537)
        self.assertNotEqual(word.trace((0, 0), (1, 2))[-1],
                            switched.trace((0, 0), (1, 2))[-1])
        product = matrix_multiply(b, a, 65537)
        self.assertEqual(word.trace((0, 0), (1, 2))[-1],
                         tuple(sum(x * y for x, y in zip(row, (1, 2))) % 65537 for row in product))

    def test_malformed_inputs_rejected(self):
        for args in [((((1,),),), (), (), 17), ((((1,),),), (1,), (0,), 17),
                     ((((0.5,),),), (0,), (0,), 17), ((((1,),),), (0,), (0,), 15)]:
            with self.assertRaises(ValueError):
                Problem(*args)
        p = Problem((((1,),),), (0,), (0,), 17)
        with self.assertRaises(ValueError):
            p.weights(0.5, (1,))
        with self.assertRaises(ValueError):
            p.endpoint_weights((1, 2), (0,), (0,), (0,))
        with self.assertRaises(ValueError):
            p.dot((1,), ((0,), (0,), (0,)))


if __name__ == "__main__":
    unittest.main()
