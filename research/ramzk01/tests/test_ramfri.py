"""Adversarial and exact small-instance checks for the RamFRI feasibility arm."""

from fractions import Fraction
from itertools import product
import unittest

from ramzk.ramfri import (
    check_geometry, cycle_basis, cycle_distance_for_syndrome, cycle_syndrome, exhaustive_small_cycle_code,
    exhaustive_projective_distance, _kernel_basis,
    independent_pass_probability, projective_plane, sampled_work, six_cycle_edges,
    sparse_echelon, spectral_distance_lower_bound, tanner_distance_lower_bound, tanner_rows, tanner_syndrome,
    walk_pass_probability, word_with_cycle_syndrome,
)


class RamFRITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.graph = projective_plane(2)

    def test_projective_plane_exact_geometry(self):
        for q in (2, 3, 5, 7, 11):
            graph = projective_plane(q)
            receipt = check_geometry(graph)
            self.assertEqual(graph.vertices, 2 * (q * q + q + 1))
            self.assertEqual(len(graph.edges), (q + 1) * (q * q + q + 1))
            self.assertTrue(receipt["gram_identity_exact"])
            self.assertTrue(receipt["regular"])
            self.assertTrue(receipt["connected"])
            self.assertEqual(receipt["trivial_eigenvalues"], [q + 1, -q - 1])

    def test_tiny_cycle_code_exhaustive_distance(self):
        receipt = exhaustive_small_cycle_code(self.graph)
        self.assertEqual(receipt, {"dimension": 8, "codewords": 256,
                                  "all_syndromes_zero": True, "minimum_nonzero_weight": 6})

    def test_six_cycle_passes_binary_membership(self):
        graph = projective_plane(7)
        word = [0] * len(graph.edges)
        for e in six_cycle_edges(graph):
            word[e] = 1
        self.assertEqual(sum(word), 6)
        self.assertFalse(any(cycle_syndrome(graph, word)))

    def test_weighted_checks_detect_signed_six_cycle(self):
        graph = projective_plane(7)
        word = [0] * len(graph.edges)
        for i, e in enumerate(six_cycle_edges(graph)):
            word[e] = 1 if i % 2 == 0 else 256
        syndrome = tanner_syndrome(graph, word)
        self.assertFalse(any(a for a, _ in syndrome))
        self.assertEqual(sum(bool(b) for _, b in syndrome), 6)

    def test_single_symbol_rejects_at_both_endpoints(self):
        graph = self.graph
        for e in range(len(graph.edges)):
            word = [0] * len(graph.edges)
            word[e] = 1
            self.assertEqual(sum(cycle_syndrome(graph, word)), 2)
            self.assertEqual(sum(any(s) for s in tanner_syndrome(graph, word)), 2)

    def test_local_component_distance_exact(self):
        # For d=3, solve both constraints over F_5 exhaustively.
        valid = [w for w in product(range(5), repeat=3)
                 if sum(w) % 5 == 0 and sum((i + 1) * w[i] for i in range(3)) % 5 == 0]
        self.assertEqual(len(valid), 5)
        self.assertEqual(min(sum(x != 0 for x in w) for w in valid if any(w)), 3)

    def test_echelon_detects_dependent_rows(self):
        self.assertEqual(len(sparse_echelon(({0: 1, 1: 2}, {0: 2, 1: 4}, {1: 1}), 257)), 2)
        graph = projective_plane(3)
        self.assertLessEqual(len(sparse_echelon(tanner_rows(graph), 257)), len(graph.edges))

    def test_projective_scan_matches_full_message_enumeration(self):
        graph, field = projective_plane(3), 7
        basis = _kernel_basis(sparse_echelon(tanner_rows(graph, field), field), len(graph.edges), field)
        self.assertLessEqual(len(basis), 3)
        weights = []
        for coefficients in product(range(field), repeat=len(basis)):
            if not any(coefficients):
                continue
            word = [sum(c * row[e] for c, row in zip(coefficients, basis)) % field
                    for e in range(len(graph.edges))]
            weights.append(sum(bool(x) for x in word))
        receipt = exhaustive_projective_distance(graph, field)
        self.assertEqual(receipt["minimum_distance"], min(weights))
        self.assertEqual(receipt["nonzero_codewords_covered"], len(weights))
        self.assertEqual(receipt["projective_rays_enumerated"] * (field - 1), field**len(basis) - 1)
        self.assertFalse(any(any(s) for s in tanner_syndrome(graph, receipt["minimum_word"], field)))

    def test_syndrome_construction_and_parity_obstruction(self):
        target = {0, 2, 5, 9}
        word = word_with_cycle_syndrome(self.graph, target)
        self.assertEqual({i for i, value in enumerate(cycle_syndrome(self.graph, word)) if value}, target)
        with self.assertRaises(ValueError):
            word_with_cycle_syndrome(self.graph, {0})

    def test_distance_matches_exhaustive_nearest_codeword(self):
        graph = self.graph
        codewords = [0]
        for basis_word in cycle_basis(graph):
            codewords += [w ^ basis_word for w in codewords]
        for error in (0, 1, 3, 17, 127, 2026, 17777, (1 << len(graph.edges)) - 1):
            word = [(error >> e) & 1 for e in range(len(graph.edges))]
            bad = {v for v, s in enumerate(cycle_syndrome(graph, word)) if s}
            self.assertEqual(cycle_distance_for_syndrome(graph, bad),
                             min((error ^ w).bit_count() for w in codewords))

    def test_walk_probability_matches_exhaustive_paths(self):
        graph, bad, queries = self.graph, {0, 1, 7, 11}, 4
        successful = 0
        total = 0
        for start in range(graph.vertices):
            for ports in product(range(graph.degree), repeat=queries - 1):
                vertex = start
                passed = vertex not in bad
                for port in ports:
                    vertex = graph.neighbors[vertex][port]
                    passed = passed and vertex not in bad
                successful += passed
                total += 1
        self.assertEqual(walk_pass_probability(graph, bad, queries), Fraction(successful, total))

    def test_bipartite_periodicity_is_retained(self):
        graph = self.graph
        whole_left = set(range(graph.side_size))
        self.assertEqual(walk_pass_probability(graph, whole_left, 1), Fraction(1, 2))
        self.assertEqual(walk_pass_probability(graph, whole_left, 2), 0)
        self.assertEqual(independent_pass_probability(graph.vertices, graph.side_size, 2), Fraction(1, 4))

    def test_sampler_boundary_cases(self):
        graph = self.graph
        for queries in (1, 2, 8):
            self.assertEqual(walk_pass_probability(graph, set(), queries), 1)
            self.assertEqual(walk_pass_probability(graph, set(range(graph.vertices)), queries), 0)
            self.assertEqual(independent_pass_probability(graph.vertices, 0, queries), 1)

    def test_distance_bound_exact_integer_rounding(self):
        self.assertEqual([spectral_distance_lower_bound(projective_plane(q)) for q in (2, 3, 5, 7, 11)],
                         [12, 13, 12, 8, 3])
        self.assertEqual([tanner_distance_lower_bound(projective_plane(q)) for q in (2, 3, 5, 7, 11)],
                         [21, 21, 21, 21, 21])

    def test_repeated_queries_reuse_opened_cells(self):
        graph = self.graph
        work = sampled_work(graph, [0, 0, 0], "grs_two_checks")
        self.assertEqual(work["distinct_checks"], 1)
        self.assertEqual(work["authenticated_leaf_openings"], graph.degree)
        self.assertEqual(work["field_additions"], 2 * (graph.degree - 1))

    def test_rejects_malformed_inputs(self):
        for q in (0, 1, 4, 32, True, 3.0, 10**100):
            with self.assertRaises(ValueError):
                projective_plane(q)
        for field in (2, 4, 256, 65539):
            with self.assertRaises(ValueError):
                tanner_rows(self.graph, field)
        for word in ([], [0] * (len(self.graph.edges) - 1), [2] * len(self.graph.edges),
                     [True] * len(self.graph.edges)):
            with self.assertRaises(ValueError):
                cycle_syndrome(self.graph, word)
        for count in (0, -1, 129, True):
            with self.assertRaises(ValueError):
                walk_pass_probability(self.graph, set(), count)
        with self.assertRaises(ValueError):
            walk_pass_probability(self.graph, {-1}, 3)
        with self.assertRaises(ValueError):
            independent_pass_probability(14, 15, 3)
        with self.assertRaises(ValueError):
            sampled_work(self.graph, [0], "unknown")


if __name__ == "__main__":
    unittest.main()
