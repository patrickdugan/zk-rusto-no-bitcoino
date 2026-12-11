"""Independent identities and rank witnesses for the HF-03 generator extension."""

import unittest

from research.heckefolds.hf02.algebra import (
    build_module, identity, matrix_linear_combination, matrix_multiply,
)
from research.heckefolds.hf03.algebra_ext import (
    GOLDILOCKS, build_extension, bulk_rank, escape_certificate, run,
)


class AlgebraExtensionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.critical = build_extension(16, 3)

    def test_existing_generators_match_immutable_hf02(self):
        for d in (2, 4, 8, 16):
            old, new = build_module(d, 65537), build_extension(d, 65537)
            for name in ("2", "3"):
                self.assertEqual(new["matrices_exact"][name], old["matrices_exact"][name])

    def test_exact_and_nonpivot_coefficient_counts(self):
        for d in (2, 4, 8, 16):
            module = build_extension(d, 65537)
            self.assertEqual(module["coefficient_identities"], 4 * d * (d + 4))
            self.assertEqual(module["nonpivot_coefficient_identities"], 16 * d)
            self.assertEqual(len(module["exact_commutation_pairs"]), 6)
            self.assertTrue(all(module["exact_commutation_pairs"].values()))

    def test_mod3_extension_grows_eleven_fifteen_sixteen(self):
        profiles = self.critical["generator_sets"]
        self.assertEqual([profiles[key]["dimension"] for key in ("2,3", "2,3,5", "2,3,5,7")],
                         [11, 15, 16])
        self.assertEqual([profiles[key]["independent_bulk_monomials"]["monomial_count"]
                          for key in ("2,3", "2,3,5", "2,3,5,7")], [18, 108, 324])
        self.assertEqual([profiles[key]["independent_bulk_monomials"]["bulk_rank"]
                          for key in ("2,3", "2,3,5", "2,3,5,7")], [11, 15, 16])

    def test_escape_certificates_separate_new_generator_actions(self):
        for profile_name, generator in (("2,3", "5"), ("2,3", "7"), ("2,3,5", "7")):
            profile = self.critical["generator_sets"][profile_name]
            certificate = profile["all_generator_membership"][generator]["escape_certificate"]
            state = certificate["state_coefficients"]
            for matrix in profile["basis_matrices"]:
                self.assertEqual(sum(x * y for x, y in zip(matrix[0], state)) % 3, 0)
            target = self.critical["matrices_mod_field"][generator]
            self.assertEqual(sum(x * y for x, y in zip(target[0], state)) % 3, 1)

    def test_membership_coordinates_reconstruct_every_contained_generator(self):
        for profile in self.critical["generator_sets"].values():
            for name, membership in profile["all_generator_membership"].items():
                if membership["contained"]:
                    expanded = matrix_linear_combination(membership["coordinates"], profile["basis_matrices"], 3)
                    self.assertEqual(expanded, self.critical["matrices_mod_field"][name])

    def test_rank11_presentation_has_eleven_surviving_monomials(self):
        presentation = self.critical["rank11_presentation"]
        self.assertTrue(all(presentation["vanishing_relations"].values()))
        self.assertEqual(presentation["independent_monomial_rank"], 11)
        self.assertEqual(len(presentation["surviving_monomial_exponents"]), 11)

    def test_T3_is_exact_Frobenius_decimation_in_the_reduced_basis(self):
        for d in (2, 4, 8, 16):
            module = build_extension(d, 3)
            matrix = module["matrices_mod_field"]["3"]
            expected = [[int(j + 1 == 3 * (i + 1)) for j in range(d)] for i in range(d)]
            self.assertEqual(matrix, expected)
            self.assertEqual(module["operator_nonzero_entries_mod_field"]["3"], d // 3)
            self.assertEqual(module["operator_ranks_mod_field"]["3"], d // 3)

    def test_large_fields_keep_all_selected_algebras_at_module_dimension(self):
        for q in (65537, GOLDILOCKS):
            for d in (2, 4, 8, 16):
                module = build_extension(d, q)
                self.assertEqual([x["dimension"] for x in module["generator_sets"].values()], [d, d, d])
                self.assertTrue(all(x["contained"] for profile in module["generator_sets"].values()
                                    for x in profile["all_generator_membership"].values()))

    def test_each_reported_minimal_polynomial_annihilates_its_generator(self):
        for name, data in self.critical["minimal_polynomials"].items():
            polynomial = data["coefficients_low_to_high"]
            matrix = self.critical["matrices_mod_field"][name]
            powers = [identity(16)]
            for _ in polynomial[1:]:
                powers.append(matrix_multiply(powers[-1], matrix, 3))
            self.assertEqual(matrix_linear_combination(polynomial, powers, 3), [[0] * 16 for _ in range(16)])

    def test_receipt_counts_distinct_integer_fixtures_once(self):
        receipt = run()
        self.assertEqual(receipt["profile_count"], 12)
        self.assertEqual(receipt["unique_integer_coefficient_identities"], 1840)
        self.assertEqual(receipt["unique_nonpivot_integer_coefficient_identities"], 480)

    def test_bulk_rank_and_malformed_parameters(self):
        self.assertEqual(bulk_rank([[1, 2, 0], [2, 1, 0], [0, 0, 1]], 3), 2)
        for args in ((0, 3, 4), (17, 3, 4), (2, 15, 4), (2, 3, 0), (2.0, 3, 4)):
            with self.assertRaises(ValueError):
                build_extension(*args)
        with self.assertRaises(ValueError):
            bulk_rank([[1], [1, 2]], 3)
        with self.assertRaises(AssertionError):
            escape_certificate([identity(2)], identity(2), 3)


if __name__ == "__main__":
    unittest.main()
