"""Exact Hecke derivation and independent finite-field span checks for HF-02."""

import unittest

from research.heckefolds.hecke import build_fixture
from research.heckefolds.hf02.algebra import (
    _prime_field, build_module, cusp_basis, generated_algebra,
    generic_commuting_module, hecke_matrix, identity, matrix_linear_combination,
    matrix_multiply, minimal_polynomial,
)


class AlgebraTests(unittest.TestCase):
    def test_weight24_matches_independent_hf01_fixture(self):
        old = build_fixture()
        new = build_module(2)
        for name in ("2", "3"):
            self.assertEqual(new["matrices_exact"][name], old["s24"]["matrices"][name])
        self.assertEqual(new["nonpivot_coefficient_identities"], 16)

    def test_higher_weight_coefficient_checks_and_commutation(self):
        for dimension in (4, 8, 16):
            with self.subTest(dimension=dimension):
                module = build_module(dimension)
                self.assertEqual(module["coefficient_identities"], 2 * dimension * (dimension + 4))
                self.assertEqual(module["nonpivot_coefficient_identities"], 8 * dimension)
                self.assertTrue(module["commute_exactly"])
                self.assertLessEqual(module["algebra"]["dimension"], dimension * dimension)
                self.assertLessEqual(module["minimal_polynomial_T2"]["degree"], dimension)

    def test_basis_has_the_claimed_triangular_pivots(self):
        basis = cusp_basis(4, 20)
        for index, series in enumerate(basis, 1):
            self.assertEqual(series[:index], [0] * index)
            self.assertEqual(series[index], 1)

    def test_generator_coordinates_expand_to_the_actual_matrices(self):
        for field in (3, 101, 65537):
            for factory in (build_module, generic_commuting_module):
                module = factory(4, field)
                algebra = module["algebra"]
                for name, expected in module["matrices_mod_field"].items():
                    actual = matrix_linear_combination(algebra["generator_coordinates"][name],
                                                       algebra["basis_matrices"], field)
                    self.assertEqual(actual, expected)

    def test_minimal_polynomial_annihilates_generator(self):
        for dimension in (2, 4, 8):
            for factory in (build_module, generic_commuting_module):
                module = factory(dimension, 101)
                matrix = module["matrices_mod_field"]["2"]
                polynomial = module["minimal_polynomial_T2"]["coefficients_low_to_high"]
                powers = [identity(dimension)]
                for _ in polynomial[1:]:
                    powers.append(matrix_multiply(powers[-1], matrix, 101))
                value = matrix_linear_combination(polynomial, powers, 101)
                self.assertEqual(value, [[0] * dimension for _ in range(dimension)])

    def test_companion_control_preserves_dimension_in_small_characteristic(self):
        for dimension in (1, 2, 4, 8):
            for field in (2, 3, 101):
                module = generic_commuting_module(dimension, field)
                self.assertEqual(module["algebra"]["dimension"], dimension)
                self.assertEqual(module["minimal_polynomial_T2"]["degree"], dimension)

    def test_noncommuting_generators_can_span_the_full_matrix_algebra(self):
        algebra = generated_algebra({"x": [[0, 1], [0, 0]], "y": [[0, 0], [1, 0]]}, 101)
        self.assertEqual(algebra["dimension"], 4)
        self.assertEqual(algebra["generator_closure_checks"], 8)

    def test_nilpotent_minimal_polynomial(self):
        matrix = [[0, 1, 0], [0, 0, 1], [0, 0, 0]]
        self.assertEqual(minimal_polynomial(matrix, 3),
                         {"degree": 3, "coefficients_low_to_high": [0, 0, 0, 1]})

    def test_bad_characteristic_requires_both_hecke_generators(self):
        module = build_module(4, 3)
        self.assertEqual(module["minimal_polynomial_T2"]["degree"], 3)
        self.assertEqual(module["algebra"]["dimension"], 4)

    def test_weight192_characteristic_three_rank_by_bulk_monomial_elimination(self):
        # This independently builds all A^i B^j for 0<=i,j<d and computes
        # their rank by bulk elimination, rather than incremental closure.
        d, field = 16, 3
        module = build_module(d, field)
        generators = module["matrices_mod_field"]
        powers = {}
        for name in ("2", "3"):
            powers[name] = [identity(d)]
            for _ in range(d - 1):
                powers[name].append(matrix_multiply(powers[name][-1], generators[name], field))
        rows = []
        for left in powers["2"]:
            for right in powers["3"]:
                matrix = matrix_multiply(left, right, field)
                rows.append([value for row in matrix for value in row])
        rank = 0
        for column in range(d * d):
            pivot = next((i for i in range(rank, len(rows)) if rows[i][column]), None)
            if pivot is None:
                continue
            rows[rank], rows[pivot] = rows[pivot], rows[rank]
            inverse = pow(rows[rank][column], -1, field)
            rows[rank] = [(x * inverse) % field for x in rows[rank]]
            for i in range(rank + 1, len(rows)):
                factor = rows[i][column]
                if factor:
                    rows[i] = [(a - factor * b) % field for a, b in zip(rows[i], rows[rank])]
            rank += 1
        self.assertEqual(rank, 11)
        self.assertEqual(module["algebra"]["dimension"], rank)
        self.assertEqual(module["minimal_polynomial_T2"]["degree"], 6)

    def test_insufficient_precision_and_malformed_inputs_rejected(self):
        with self.assertRaises(ValueError):
            hecke_matrix(3, cusp_basis(4, 4), 48)
        for dimension, field, extra in [(0, 101, 4), (2, 15, 4), (2, 101, 0),
                                         (2.0, 101, 4), (2, True, 4), (33, 101, 4)]:
            with self.assertRaises(ValueError):
                build_module(dimension, field, extra)
        with self.assertRaises(ValueError):
            matrix_multiply([[0.5]], [[1]], 101)
        with self.assertRaises(ValueError):
            generated_algebra({"x": [[1]], "y": identity(2)}, 101)

    def test_field_validation_includes_64_bit_prime_and_strong_pseudoprimes(self):
        _prime_field(2**64 - 2**32 + 1)
        for composite in (341, 3215031751, 341550071728321, 3825123056546413051):
            with self.assertRaises(ValueError):
                _prime_field(composite)
        with self.assertRaises(ValueError):
            _prime_field(2**64 + 1)


if __name__ == "__main__":
    unittest.main()
