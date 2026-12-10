import copy
from fractions import Fraction
from itertools import product
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ramzk.zetaproofs import (
    MAX_DIMENSION, freivalds_check, make_residue_bundle, matmul,
    repetitions_for_target, residual_bound, sample_verifier_challenges,
    soundness_bound, validate_statement, verify_exact, verify_residue_bundle,
    _attack_receipt, _exhaustive_receipt, _portfolio_primes, _costs,
)


class ZetaProofsTests(unittest.TestCase):
    def setUp(self):
        self.A = [[-2, 3], [4, -5]]
        self.B = [[7, -11], [-13, 17]]
        self.C = [[-53, 73], [93, -129]]
        self.primes = [101, 103]

    def test_signed_exact_product_and_public_bound(self):
        self.assertEqual(matmul(self.A, self.B), self.C)
        self.assertEqual(residual_bound(self.A, self.B, self.C), 299)
        self.assertTrue(verify_exact(self.A, self.B, self.C, self.primes))
        C = copy.deepcopy(self.C)
        C[0][1] -= 1
        self.assertFalse(verify_exact(self.A, self.B, C, self.primes))

    def test_rectangular_identity(self):
        A, B = [[1, -2, 3], [-1, 4, -5]], [[2], [7], [-3]]
        C = matmul(A, B)
        self.assertEqual(C, [[-21], [41]])
        self.assertTrue(freivalds_check(A, B, C, [101, 103], [[[1]], [[1]]]))

    def test_recomputed_bound_cannot_be_understated(self):
        for bound in [0, 1, 298]:
            with self.subTest(bound=bound), self.assertRaises(ValueError):
                verify_exact(self.A, self.B, self.C, self.primes, bound)
        self.assertTrue(verify_exact(self.A, self.B, self.C, self.primes, 300))

    def test_strict_crt_boundary_both_signs(self):
        for value in [15, -15]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                verify_exact([[0]], [[0]], [[value]], [3, 5])
        self.assertFalse(verify_exact([[0]], [[0]], [[14]], [3, 5]))

    def test_full_modulus_alias_needs_verifiable_bound(self):
        with self.assertRaises(ValueError):
            verify_exact([[1]], [[1]], [[16]], [3, 5], 1)
        with self.assertRaises(ValueError):
            verify_exact([[1]], [[1]], [[16]], [3, 5])

    def test_prime_list_validation(self):
        for primes in [[], [3, 3], [3, 9], [True], [1], [0], [-3], [65537], "3"]:
            with self.subTest(primes=primes), self.assertRaises(ValueError):
                verify_exact([[0]], [[0]], [[0]], primes)

    def test_matrix_parser_limits(self):
        for A in [[], [[1], [1, 2]], [[True]], [[1.5]], [[1 << 64]], [[0]] * (MAX_DIMENSION + 1)]:
            with self.subTest(A=str(A)[:50]), self.assertRaises(ValueError):
                verify_exact(A, [[1]], [[1]], [3])
        with self.assertRaises(ValueError):
            verify_exact([[1, 2]], [[1]], [[1]], [3])
        with self.assertRaises(ValueError):
            verify_exact([[1]], [[1]], [[1, 2]], [3])

    def test_residue_bundle_linkage_and_shard_completeness(self):
        bundle = make_residue_bundle(self.A, self.B, self.C, self.primes)
        self.assertTrue(verify_residue_bundle(self.A, self.B, self.C, self.primes, bundle))
        for name in ["A", "B", "C"]:
            changed = copy.deepcopy(bundle)
            changed[0][name][0][0] = (changed[0][name][0][0] + 1) % self.primes[0]
            self.assertFalse(verify_residue_bundle(self.A, self.B, self.C, self.primes, changed))
        self.assertFalse(verify_residue_bundle(self.A, self.B, self.C, self.primes, bundle[::-1]))
        with self.assertRaises(ValueError):
            verify_residue_bundle(self.A, self.B, self.C, self.primes, bundle[:-1])
        changed = copy.deepcopy(bundle)
        changed[0]["prime"] = True
        with self.assertRaises(ValueError):
            verify_residue_bundle(self.A, self.B, self.C, self.primes, changed)

    def test_canonical_residue_linkage(self):
        bundle = make_residue_bundle(self.A, self.B, self.C, self.primes)
        bundle[0]["A"][0][0] += self.primes[0]
        self.assertFalse(verify_residue_bundle(self.A, self.B, self.C, self.primes, bundle))

    def test_challenge_parser_limits(self):
        for challenges in [[], [[[0, 0]]], [[], []], [[[True, 0]], [[0, 0]]],
                           [[[101, 0]], [[0, 0]]], [[[-1, 0]], [[0, 0]]],
                           [[[0]], [[0]]], [[[0, 0], [0, 0]], [[0, 0]]]]:
            with self.subTest(challenges=challenges), self.assertRaises(ValueError):
                freivalds_check(self.A, self.B, self.C, self.primes, challenges)

    def test_invalid_repetition_parameters(self):
        for t in [0, -1, True, 257, 1.0]:
            with self.subTest(t=t), self.assertRaises(ValueError):
                soundness_bound(2, [3, 5], t)
        for H in [-1, True, 15]:
            with self.subTest(H=H), self.assertRaises(ValueError):
                soundness_bound(H, [3, 5], 1)

    def test_exact_cross_shard_worst_case(self):
        # Residual 15 is invisible in characteristics 3 and 5.
        misses = sum(freivalds_check([[0]], [[0]], [[15]], [3, 5, 7], [[[a]], [[b]], [[c]]])
                     for a, b, c in product(range(3), range(5), range(7)))
        self.assertEqual(misses, 15)
        self.assertEqual(soundness_bound(15, [3, 5, 7], 1), Fraction(1, 7))
        self.assertGreater(Fraction(misses, 105), Fraction(1, 105))
        self.assertEqual(soundness_bound(15, [3, 5, 7], 2), Fraction(1, 49))

    def test_exact_divisor_bound_against_all_scalar_residuals(self):
        for H in [1, 2, 3, 5, 7, 14, 15, 34, 104]:
            masses = []
            for e in range(1, H + 1):
                active = [p for p in [3, 5, 7] if e % p]
                mass = Fraction(1)
                for p in active:
                    mass /= p
                masses.append(mass)
            self.assertEqual(max(masses), soundness_bound(H, [3, 5, 7], 1))

    def test_zero_residual_bound(self):
        self.assertEqual(soundness_bound(0, [3, 5], 1), 0)
        self.assertTrue(verify_exact([[0]], [[0]], [[0]], [2]))

    def test_exhaustive_rank_probability(self):
        receipt = _exhaustive_receipt()
        self.assertTrue(all(row["passed"] for row in receipt["rank_checks"]))
        self.assertTrue(receipt["cross_shard_counterexample"]["correct_bound_is_tight"])

    def test_fixed_challenge_adaptation_is_reproducible(self):
        zero = [[0, 0], [0, 0]]
        C = [[-2, 1], [0, 0]]
        self.assertFalse(verify_exact(zero, zero, C, [5, 7]))
        self.assertTrue(freivalds_check(zero, zero, C, [5, 7], [[[1, 2]], [[1, 2]]]))
        self.assertFalse(freivalds_check(zero, zero, C, [5, 7], [[[0, 1]], [[0, 1]]]))

    def test_fresh_sampler_is_canonical_and_bounded(self):
        challenges = sample_verifier_challenges([3, 5], 2, 3)
        self.assertEqual([len(rounds) for rounds in challenges], [2, 2])
        for p, rounds in zip([3, 5], challenges):
            self.assertTrue(all(len(r) == 3 and all(type(x) is int and 0 <= x < p for x in r) for r in rounds))
        for args in [([3], True, 2), ([3], 1, True), ([3, 3], 1, 2)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                sample_verifier_challenges(*args)

    def test_128_bit_oracle_target_uses_exact_arithmetic(self):
        H, primes = 150_000_000_000, [65521, 65519, 65497]
        t = repetitions_for_target(H, primes, 128)
        self.assertEqual(t, 9)
        self.assertLessEqual(soundness_bound(H, primes, t), Fraction(1, 2 ** 128))
        self.assertGreater(soundness_bound(H, primes, t - 1), Fraction(1, 2 ** 128))

    def test_attack_receipt_expectations(self):
        receipt = _attack_receipt()
        self.assertTrue(all(row["expectation_met"] for row in receipt))

    def test_eleven_prime_portfolio_error_bound_and_cost(self):
        primes = _portfolio_primes()
        self.assertEqual(primes, (65521, 65519, 65497, 65479, 65449, 65447,
                                  65437, 65423, 65419, 65413, 65407))
        H = 154_383_868_008
        probability = soundness_bound(H, primes, 1)
        self.assertEqual(probability, Fraction(1, 22012138654083682327558338780571706240627131))
        self.assertLessEqual(probability, Fraction(1, 2 ** 128))
        # Eleven distinct shards expose at least nine nonzero fields here.
        # Removing one shard leaves only eight in the worst case.
        self.assertGreater(soundness_bound(H, primes[:-1], 1), Fraction(1, 2 ** 128))
        costs = _costs(128, 128, 128, len(primes), 1)
        self.assertEqual(costs["freivalds_field_multiplications"], 33 * 128 * 128)
        self.assertIn("algebraic", costs["count_model"])

    def test_eleven_prime_actual_verifier_replay(self):
        primes = _portfolio_primes()
        vectors = [[[1, 2]] for _ in primes]
        self.assertTrue(freivalds_check(self.A, self.B, self.C, primes, vectors))
        changed = copy.deepcopy(self.C)
        changed[0][0] += 1
        self.assertFalse(freivalds_check(self.A, self.B, changed, primes, vectors))


if __name__ == "__main__":
    unittest.main()
