import random
import unittest
from fractions import Fraction
from itertools import product

from ramzk.ramfri import (
    _kernel_basis, projective_plane, sparse_echelon, tanner_rows, tanner_syndrome,
)
from ramzk02.ramfri_soundness import (
    FiniteDecoder, _inverse, canonical_repair, finite_proximity_certificate,
    iid_repetitions, run_experiment, single_vertex_defects, without_replacement_pass,
)


def exhaustive_nearest(generators, word, field):
    return min(sum(value != sum(c * row[i] for c, row in zip(coefficients, generators)) % field
                   for i, value in enumerate(word))
               for coefficients in product(range(field), repeat=len(generators)))


class FiniteSoundnessTests(unittest.TestCase):
    def test_inverse_and_singular_matrix(self):
        matrix = ((1, 2, 3), (0, 1, 4), (4, 2, 0))
        inverse = _inverse(matrix, 7)
        self.assertIsNotNone(inverse)
        self.assertEqual([[sum(matrix[i][k] * inverse[k][j] for k in range(3)) % 7
                           for j in range(3)] for i in range(3)],
                         [[int(i == j) for j in range(3)] for i in range(3)])
        self.assertIsNone(_inverse(((1, 2), (2, 4)), 7))

    def test_decoder_matches_entire_tiny_ambient_space(self):
        generators = ((1, 0, 1, 1), (0, 1, 1, 2))
        decoder = FiniteDecoder.build(generators, 3)
        for word in product(range(3), repeat=4):
            self.assertEqual(decoder.nearest(word)["distance"],
                             exhaustive_nearest(generators, word, 3))

    def test_zero_columns_and_repeated_directions(self):
        generators = ((0, 1, 2, 0, 1), (0, 0, 0, 1, 1))
        decoder = FiniteDecoder.build(generators, 5)
        for word in ((1, 2, 4, 3, 0), (0, 2, 4, 3, 0), (4, 2, 1, 4, 2), (0,) * 5):
            self.assertEqual(decoder.nearest(word)["distance"],
                             exhaustive_nearest(generators, word, 5))

    def test_rank_one_decoder(self):
        decoder = FiniteDecoder.build(((0, 1, 2, 3),), 5)
        for word in product(range(5), repeat=4):
            self.assertEqual(decoder.nearest(word)["distance"],
                             exhaustive_nearest(decoder.generators, word, 5))

    def test_f7_nearest_against_all_343_codewords(self):
        graph = projective_plane(3)
        generators = _kernel_basis(sparse_echelon(tanner_rows(graph, 7), 7), len(graph.edges), 7)
        decoder = FiniteDecoder.build(generators, 7)
        cases = single_vertex_defects(field=7)
        rng = random.Random(4802)
        words = [row["word"] for row in cases["single_vertex_cases"]]
        words.extend([[rng.randrange(7) for _ in graph.edges] for _ in range(8)])
        for word in words:
            self.assertEqual(decoder.nearest(word)["distance"], exhaustive_nearest(generators, word, 7))

    def test_single_syndrome_coset_scaling_and_code_translation(self):
        graph = projective_plane(3)
        cases = single_vertex_defects(field=7)
        generators = _kernel_basis(sparse_echelon(tanner_rows(graph, 7), 7), len(graph.edges), 7)
        decoder = FiniteDecoder.build(generators, 7)
        for case in cases["single_vertex_cases"]:
            for scalar in range(1, 7):
                word = [(scalar * value + generators[scalar % 3][i]) % 7
                        for i, value in enumerate(case["word"])]
                self.assertEqual(decoder.nearest(word)["distance"], case["distance"])
                failed = [v for v, syndrome in enumerate(tanner_syndrome(graph, word, 7)) if any(syndrome)]
                self.assertEqual(failed, [case["vertex"]])

    def test_constructive_covering_radius_bound(self):
        graph = projective_plane(3)
        rng = random.Random(6202)
        for field in (7, 257):
            for _ in range(8):
                word = [rng.randrange(field) for _ in graph.edges]
                repaired = canonical_repair(graph, word, field)
                self.assertEqual(repaired["covering_radius_upper_bound"], 49)
                self.assertLessEqual(repaired["changed_coordinates"], 49)
                self.assertFalse(any(any(s) for s in tanner_syndrome(graph, repaired["codeword"], field)))

    def test_global_constant_and_witness_coverage(self):
        classification = single_vertex_defects()
        cases = classification["single_vertex_cases"]
        self.assertEqual([r["vertex"] for r in cases], [0, 3, 6, 9, 13, 16, 19, 22])
        self.assertEqual([r["distance"] for r in cases], [42, 43, 42, 40, 42, 43, 42, 40])
        self.assertEqual(sum(r["nonzero_syndromes_covered"] for r in cases), 2048)
        certificate = finite_proximity_certificate(classification)
        self.assertTrue(certificate["alpha_is_exact"])
        self.assertEqual(certificate["alpha_lower_bound"], {"numerator": 2, "denominator": 43})
        self.assertGreaterEqual(Fraction(4, 49), Fraction(2, 43))

    def test_sampling_thresholds_exact(self):
        for vertices in range(1, 9):
            for bad in range(1, vertices + 1):
                for bits in (1, 4, 12):
                    count = iid_repetitions(vertices, bad, bits)
                    error = Fraction(vertices - bad, vertices)
                    self.assertLessEqual(error ** count, Fraction(1, 1 << bits))
                    self.assertGreater(error ** (count - 1), Fraction(1, 1 << bits))
        self.assertEqual(iid_repetitions(26, 1, 128), 2263)
        self.assertEqual(without_replacement_pass(26, 1, 25), Fraction(1, 26))
        self.assertEqual(without_replacement_pass(26, 1, 26), 0)

    def test_receipt_authenticates_full_scheduled_work(self):
        receipt = run_experiment()
        query = receipt["query_and_authentication"]
        self.assertEqual(query["iid_queries_needed"], 2263)
        self.assertTrue(query["exact_threshold_verified"])
        self.assertTrue(query["all_symbols_opened"])
        self.assertEqual(query["opened_edge_symbols"], 52)
        self.assertTrue(query["honest_membership_accepted"])
        self.assertTrue(query["far_single_defect_word_rejected"])

    def test_malformed_and_resource_bounds(self):
        invalid_builds = [([], 7), ([(1, 2), (1, 2)], 7), ([(1,)], 9),
                          ([(True,)], 7), ([(7,)], 7), ([(1,)] * 4, 7),
                          ([(1,) * 129], 7), ([(1, 2), (3,)], 7)]
        for generators, field in invalid_builds:
            with self.assertRaises(ValueError):
                FiniteDecoder.build(generators, field)
        decoder = FiniteDecoder.build(((1, 2),), 7)
        for word in ([], [1], [1, True], [-1, 0], [7, 0], iter([1, 2])):
            with self.assertRaises(ValueError):
                decoder.nearest(word)
        for arguments in ((26, 0, 128), (513, 1, 128), (26, 1, True), (26, 1, 257)):
            with self.assertRaises(ValueError):
                iid_repetitions(*arguments)
        for arguments in ((26, 27, 1), (26, 1, 27), (True, 1, 1)):
            with self.assertRaises(ValueError):
                without_replacement_pass(*arguments)


if __name__ == "__main__":
    unittest.main()
