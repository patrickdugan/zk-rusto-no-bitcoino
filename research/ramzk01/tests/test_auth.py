from dataclasses import replace
import itertools
import unittest

from ramzk.auth import MerkleTree, MultiProof, run_experiment, verification_cost, verify


class AuthenticationTests(unittest.TestCase):
    def test_all_nonempty_query_subsets_with_padding(self):
        for count in range(1, 9):
            tree = MerkleTree([bytes([i]) for i in range(count)], b"statement")
            for size in range(1, count + 1):
                for indices in itertools.combinations(range(count), size):
                    self.assertTrue(verify(tree.root, tree.context, count, indices, tree.open(indices)))

    def test_all_mutations_rejected(self):
        self.assertTrue(all(run_experiment()["tamper_cases_rejected"].values()))

    def test_same_bytes_different_lengths_or_contexts(self):
        one = MerkleTree([b"a", b"b", b"c"], b"s")
        two = MerkleTree([b"a", b"b", b"c", b""], b"s")
        three = MerkleTree([b"a", b"b", b"c"], b"t")
        self.assertEqual(len({one.root, two.root, three.root}), 3)

    def test_malformed_and_oversized_inputs(self):
        for values, context in (([], b"x"), ([b"x"], b""), ([b"x" * 4097], b"x")):
            with self.assertRaises(ValueError):
                MerkleTree(values, context)
        tree = MerkleTree([b"x", b"y"], b"s")
        for indices in ([], [-1], [2], [0, 0], [True], iter([0])):
            with self.assertRaises(ValueError):
                tree.open(indices)
        good = tree.open([0])
        self.assertFalse(verify(tree.root, b"s", 2, iter([0]), good))
        for bad in (None, replace(good, count=True), replace(good, siblings=((0, 1, b"x"),)),
                    replace(good, siblings=((True, 1, b"x" * 32),))):
            self.assertFalse(verify(tree.root, b"s", 2, [0], bad))

    def test_authenticated_alternate_word_has_its_own_root(self):
        first = MerkleTree([b"0", b"0"], b"s")
        alternate = MerkleTree([b"1", b"1"], b"s")
        proof = alternate.open([0, 1])
        self.assertTrue(verify(alternate.root, b"s", 2, [0, 1], proof))
        self.assertFalse(verify(first.root, b"s", 2, [0, 1], proof))

    def test_sha_cost_includes_padding_and_hash_input_lengths(self):
        tree = MerkleTree([b"x"], b"s")
        cost = verification_cost(tree.root, b"s", 1, [0], tree.open([0]))
        self.assertEqual(cost["verifier_sha256_calls"], 2)
        self.assertEqual(cost["verifier_sha256_compression_blocks"], 3)


if __name__ == "__main__":
    unittest.main()
