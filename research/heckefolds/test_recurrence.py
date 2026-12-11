"""Independent identities and adversarial counterexamples for HF-01."""

import unittest

from research.heckefolds.recurrence import (
    Recurrence, accepting_challenges, fast_terminal, polynomial_with_roots,
)


class RecurrenceTests(unittest.TestCase):
    def setUp(self):
        self.instance = Recurrence(((2, 3), (5, 7)), 11, 101)

    def test_valid_trace_and_linear_combination(self):
        f = self.instance
        left = f.trace((1, 2), (3, 4), 16)
        right = f.trace((9, 1), (7, 3), 16)
        for alpha in (0, 1, 17, 100):
            self.assertTrue(all(e == (0, 0) for e in f.errors(f.fold(left, right, alpha))))

    def test_horner_matches_independent_power_sum(self):
        f = self.instance
        errors = ((1, 8), (4, 9), (7, 3), (11, 15))
        for rho in range(f.field):
            expected = tuple(sum(pow(rho, r, f.field) * e[j]
                                 for r, e in enumerate(errors)) % f.field
                             for j in range(2))
            self.assertEqual(f.weighted(errors, rho), expected)

    def test_full_sum_and_endpoint_identity_for_arbitrary_traces(self):
        f = self.instance
        for n in (1, 2, 8, 16):
            errors = tuple(((r * r + 3) % 101, (7 * r + 1) % 101)
                           for r in range(n))
            trace = f.trace_from_errors((5, 8), (13, 21), errors)
            self.assertEqual(f.errors(trace), errors)
            for rho in range(f.field):
                residual = f.residual(trace, rho)
                self.assertEqual(f.batched_residual(trace, rho), residual)
                self.assertEqual(f.endpoint_lhs(trace, rho),
                                 tuple(rho * x % f.field for x in residual))

    def test_tight_degree_bound(self):
        f = self.instance
        roots = list(range(15))
        coeffs = polynomial_with_roots(roots, f.field)
        trace = f.trace_from_errors((0, 0), (0, 0), [(c, 0) for c in coeffs])
        self.assertEqual(accepting_challenges(f, trace), roots)

    def test_zero_challenge_endpoint_trap(self):
        f = self.instance
        trace = f.trace_from_errors((0, 0), (0, 0), [(1, 0), (0, 0)])
        self.assertEqual(f.residual(trace, 0), (1, 0))
        self.assertEqual(f.endpoint_lhs(trace, 0), (0, 0))

    def test_challenge_reuse_cancels_two_fixed_invalid_traces(self):
        f = self.instance
        left = f.trace_from_errors((0, 0), (0, 0), [(0, 0), (1, 0)])
        right = f.trace_from_errors((0, 0), (0, 0), [(-1, 0), (0, 0)])
        self.assertTrue(any(any(e) for e in f.errors(left)))
        self.assertTrue(any(any(e) for e in f.errors(right)))
        for rho in range(f.field):
            self.assertEqual(f.residual(f.fold(left, right, rho), rho), (0, 0))

    def test_independent_fold_challenge_counts_exactly(self):
        f = Recurrence(((2, 3), (5, 7)), 11, 17)
        left = ((0, 0), (1, 0))
        right = ((16, 0), (0, 0))
        accepted = 0
        for rho in range(f.field):
            a = f.weighted(left, rho)
            b = f.weighted(right, rho)
            for alpha in range(f.field):
                accepted += all((x + alpha * y) % f.field == 0 for x, y in zip(a, b))
        self.assertEqual(accepted, 17)

    def test_adaptive_trace_after_challenge_passes(self):
        f = self.instance
        for rho in range(f.field):
            trace = f.trace_from_errors((0, 0), (0, 0), [(-rho, 0), (1, 0)])
            self.assertTrue(any(any(e) for e in f.errors(trace)))
            self.assertEqual(f.residual(trace, rho), (0, 0))

    def test_large_degree_polynomial_can_vanish_on_entire_field(self):
        f = Recurrence(((3,),), 2, 17)
        coefficients = [0] * 18
        coefficients[1] = -1
        coefficients[17] = 1
        trace = f.trace_from_errors((0,), (0,), [(c,) for c in coefficients])
        self.assertTrue(any(any(e) for e in f.errors(trace)))
        self.assertEqual(accepting_challenges(f, trace), list(range(17)))

    def test_input_validation(self):
        for matrix, q in [(((1,),), 15), (((1, 2),), 17), ((), 17)]:
            with self.assertRaises(ValueError):
                Recurrence(matrix, 3, q)
        with self.assertRaises(ValueError):
            self.instance.trace((1,), (2,), 4)
        with self.assertRaises(ValueError):
            self.instance.errors(((1, 2), (3, 4)))
        with self.assertRaises(ValueError):
            self.instance.fold(self.instance.trace((0, 0), (0, 0), 2),
                               self.instance.trace((0, 0), (0, 0), 3), 5)
        for matrix, b, q in [(((0.5,),), 0, 101), (((1,),), 0.5, 101),
                             (((1,),), 0, 101.0), (((True,),), 0, 101)]:
            with self.assertRaises(ValueError):
                Recurrence(matrix, b, q)
        with self.assertRaises(ValueError):
            self.instance.vector((0.5, 1))
        with self.assertRaises(ValueError):
            self.instance.weighted([(1, 2)], 0.5)
        with self.assertRaises(ValueError):
            self.instance.trace((0, 0), (0, 0), 2.0)
        with self.assertRaises(ValueError):
            fast_terminal(self.instance, (0, 0), (0, 0), True)

    def test_fast_terminal_matches_sequential_replay(self):
        for f in (self.instance, Recurrence(((77,),), 28, 101),
                  Recurrence(((0, 1), (0, 0)), 0, 3)):
            v0 = tuple(range(1, f.dimension + 1))
            v1 = f.action(v0)
            for n in (1, 2, 3, 8, 17, 64):
                expected = f.trace(v0, v1, n)[-1]
                actual, products = fast_terminal(f, v0, v1, n)
                self.assertEqual(actual, expected)
                self.assertEqual(products, n.bit_length() - 1 + n.bit_count())
        for q in (2, 3, 17, 101):
            for dimension in (1, 2, 3):
                matrix = tuple(tuple(7 * i + 11 * j + int(i == j)
                                     for j in range(dimension)) for i in range(dimension))
                for b in (0, 7):
                    f = Recurrence(matrix, b, q)
                    for offset in (0, 1):
                        v0 = tuple(i + 1 + offset for i in range(dimension))
                        v1 = tuple(2 * i + 3 + 2 * offset for i in range(dimension))
                        for n in (1, 2, 3, 8, 17, 64):
                            with self.subTest(q=q, d=dimension, b=b, offset=offset, n=n):
                                actual, products = fast_terminal(f, v0, v1, n)
                                self.assertEqual(actual, f.trace(v0, v1, n)[-1])
                                self.assertEqual(products, n.bit_length() - 1 + n.bit_count())


if __name__ == "__main__":
    unittest.main()
