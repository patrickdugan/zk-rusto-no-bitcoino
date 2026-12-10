from dataclasses import replace
import unittest

from ramzk.auth import MerkleTree
from ramzk.committed import check, context, prepare, required_cells, run_experiment
from ramzk.ramfri import projective_plane


class CommittedTests(unittest.TestCase):
    def test_composition_receipt(self):
        receipt = run_experiment()
        self.assertTrue(receipt["honest_accepted"])
        self.assertTrue(all(receipt["attack_expectations"].values()))

    def test_authentic_noncanonical_field_element_rejected(self):
        graph = projective_plane(3)
        values = [b"\x00\x00"] * len(graph.edges)
        values[graph.incident_edges[0][0]] = (257).to_bytes(2, "big")
        tree = MerkleTree(values, context(3))
        self.assertFalse(check(tree.root, 3, [0], tree.open(required_cells(graph, [0]))))

    def test_all_vertices_check_full_local_membership(self):
        graph = projective_plane(3)
        zero = [0] * len(graph.edges)
        tree = prepare(3, zero)
        queries = list(range(graph.vertices))
        self.assertTrue(check(tree.root, 3, queries, tree.open(required_cells(graph, queries))))
        for edge in range(len(graph.edges)):
            bad = zero[:]
            bad[edge] = 1
            altered = prepare(3, bad)
            self.assertFalse(check(altered.root, 3, queries, altered.open(required_cells(graph, queries))))

    def test_malformed_queries(self):
        graph = projective_plane(3)
        tree = prepare(3, [0] * len(graph.edges))
        proof = tree.open(required_cells(graph, [0]))
        for queries in ([], [True], [-1], [graph.vertices], [0] * 129):
            self.assertFalse(check(tree.root, 3, queries, proof))


if __name__ == "__main__":
    unittest.main()
