"""Exact arithmetic and independent coefficient checks for HF-01 fixtures."""

import unittest

from research.heckefolds.hecke import (
    build_fixture,
    delta_qexp,
    eisenstein4_qexp,
    hecke_coefficient,
    hecke_matrix_s24,
    matmul,
    quotient_multiply,
    s24_basis,
    verify_quotient_words,
)


class HeckeFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = build_fixture()

    def test_delta_initial_coefficients(self):
        self.assertEqual(
            delta_qexp(12),
            [0, 1, -24, 252, -1472, 4830, -6048, -16744, 84480, -113643, -115920, 534612, -370944],
        )

    def test_e4_normalization_and_basis_pivots(self):
        self.assertEqual(eisenstein4_qexp(4), [1, 240, 2160, 6720, 17520])
        basis = s24_basis(8)
        self.assertEqual(basis[0][:4], [0, 1, 696, 162252])
        self.assertEqual(basis[1][:4], [0, 0, 1, -48])

    def test_t2_matrix_and_characteristic_polynomial(self):
        self.assertEqual(self.fixture["s24"]["matrices"]["2"], [[696, 1], [20736000, 384]])
        self.assertEqual(
            self.fixture["s24"]["T2_characteristic_polynomial_low_to_high"],
            [-20468736, -1080, 1],
        )

    def test_matrix_relations_from_independent_qexp_images(self):
        self.assertTrue(all(self.fixture["s24"]["relations"].values()))
        self.assertEqual(self.fixture["s24"]["coefficient_identities"], 192)
        self.assertEqual(self.fixture["s24"]["nonpivot_coefficient_identities"], 168)

    def test_scalar_tau_relations_and_eigenvalues(self):
        self.assertTrue(all(self.fixture["delta12"]["relations"].values()))
        self.assertEqual(self.fixture["delta12"]["eigenvalue_coefficient_identities"], 96)

    def test_affine_generator_and_cayley_hamilton_relations(self):
        relations = self.fixture["s24"]["relations"]
        self.assertTrue(relations["T3_equals_195660_I_minus_48_T2"])
        self.assertTrue(relations["T2_squared_equals_1080_T2_plus_20468736_I"])

    def test_characteristic_three_is_nonzero_nilpotent(self):
        result = self.fixture["s24"]["characteristic_three"]
        self.assertEqual(result["T2"], [[0, 1], [0, 0]])
        self.assertTrue(result["nonzero"])
        self.assertTrue(result["square_zero"])

    def test_quotient_multiplication_uses_each_characteristic_polynomial(self):
        self.assertEqual(quotient_multiply([0, 1], [0, 1]), [20468736 % 101, 1080 % 101])
        self.assertEqual(quotient_multiply([0, 1], [0, 1], field=101, trace=3, determinant=1), [100, 3])
        self.assertEqual(quotient_multiply([0, 1], [0, 1], field=3), [0, 0])

    def test_quotient_words_match_dense_and_grouped_products(self):
        receipt = verify_quotient_words()
        self.assertEqual(receipt["word_count"], 32)
        self.assertEqual(receipt["minimum_word_length"], 1)
        self.assertEqual(receipt["maximum_word_length"], 64)
        self.assertEqual(receipt["total_word_letters"], 1025)
        for family in receipt["families"].values():
            self.assertEqual(family["quotient_dimension"], 2)
            self.assertEqual(family["quotient_vs_sequential_dense_checks"], 32)
            self.assertEqual(family["grouped_power_vs_sequential_dense_checks"], 32)

    def test_quotient_words_work_in_characteristic_three(self):
        receipt = verify_quotient_words(field=3)
        self.assertEqual(receipt["families"]["hecke"]["quotient_vs_sequential_dense_checks"], 32)

    def test_quotient_malformed_arguments_rejected(self):
        with self.assertRaises(ValueError):
            quotient_multiply([1, 0], [1, 0], field=9)
        with self.assertRaises(ValueError):
            quotient_multiply([1], [1, 0])
        with self.assertRaises(ValueError):
            quotient_multiply([1.0, 0], [1, 0])

    def test_hecke_coefficient_includes_nontrivial_divisor_terms(self):
        delta = delta_qexp(16)
        self.assertEqual(hecke_coefficient(delta, 4, 4, 12), delta[16] + 2**11 * delta[4] + 4**11 * delta[1])
        self.assertEqual(hecke_coefficient(delta, 4, 4, 12), delta[4] ** 2)

    def test_insufficient_precision_rejected(self):
        with self.assertRaises(ValueError):
            hecke_coefficient(delta_qexp(8), 3, 3, 12)
        with self.assertRaises(ValueError):
            hecke_matrix_s24(3, s24_basis(5))

    def test_malformed_fixture_arguments_rejected(self):
        for value in (-1, 1.5, True):
            with self.assertRaises(ValueError):
                delta_qexp(value)
        with self.assertRaises(ValueError):
            hecke_coefficient([0, 1, -24], 0, 1, 12)
        with self.assertRaises(ValueError):
            build_fixture(check_through=2)
        with self.assertRaises(ValueError):
            hecke_matrix_s24(2, [[0, 1, 0], [0, 1, 1]])
        with self.assertRaises(ValueError):
            matmul([[1]], [[1]])


if __name__ == "__main__":
    unittest.main()
