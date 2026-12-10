import unittest
from fractions import Fraction
from itertools import product
from math import prod

from ramzk.parameters import (
    allocation_error, best_uniform_allocation, largest_invisible_divisor,
    optimize_allocation, run_experiment,
)
from ramzk.zetaproofs import soundness_bound


def scalar_error(e, primes, counts):
    denominator = prod(p ** t for p, t in zip(primes, counts) if e % p)
    return Fraction(1, denominator)


class ParameterTests(unittest.TestCase):
    def test_all_bounded_scalars_match_subset_theorem(self):
        primes = (3, 5, 7)
        for counts in product(range(3), repeat=3):
            running = Fraction(0)
            for H in range(prod(primes)):
                if H:
                    running = max(running, scalar_error(H, primes, counts))
                self.assertEqual(allocation_error(H, primes, counts), running)

    def test_uniform_matches_existing_zetaproofs_bound(self):
        primes = (3, 5, 7)
        for H in range(prod(primes)):
            for t in range(1, 4):
                self.assertEqual(allocation_error(H, primes, (t,) * 3),
                                 soundness_bound(H, primes, t))
        self.assertEqual(largest_invisible_divisor(15, primes), 15)

    def test_optimizer_matches_independent_scalar_enumeration(self):
        H, primes, weights = 15, (3, 5, 7), (1, 2, 3)
        target, cap = Fraction(1, 1000), 5
        feasible = []
        for counts in product(range(cap + 1), repeat=len(primes)):
            error = max(scalar_error(e, primes, counts) for e in range(1, H + 1))
            if error <= target:
                feasible.append((sum(w * t for w, t in zip(weights, counts)),
                                 sum(counts), counts))
        result = optimize_allocation(H, primes, target, cap, weights)
        self.assertIsNotNone(result)
        self.assertEqual((result.weighted_cost, sum(result.repetitions), result.repetitions),
                         min(feasible))
        self.assertEqual(result.error, scalar_error(result.rank_one_residual,
                                                    primes, result.repetitions))

    def test_mixed_counts_save_operations_at_same_target(self):
        target = Fraction(1, 1_000_000)
        mixed = optimize_allocation(15, (3, 5, 7), target)
        uniform = best_uniform_allocation(15, (3, 5, 7), target)
        self.assertEqual(mixed.repetitions, (0, 9, 8))
        self.assertEqual(mixed.weighted_cost, 17)
        self.assertEqual(uniform.repetitions, (8, 8, 8))
        self.assertEqual(uniform.weighted_cost, 24)
        self.assertLessEqual(mixed.error, target)
        self.assertEqual(mixed.error, scalar_error(mixed.rank_one_residual,
                                                  (3, 5, 7), mixed.repetitions))

    def test_no_solution_and_zero_bound(self):
        self.assertIsNone(optimize_allocation(15, (3, 5, 7), Fraction(1, 10**20), 1))
        result = optimize_allocation(0, (3, 5), Fraction(1, 10**20), 1)
        self.assertEqual(result.error, 0)
        self.assertEqual(result.weighted_cost, 0)
        self.assertEqual(result.rank_one_residual, 0)

    def test_malformed_and_resource_bounds(self):
        calls = [
            lambda: allocation_error(15, (3, 5), (1, 1)),
            lambda: allocation_error(1, (3, 3), (1, 1)),
            lambda: allocation_error(1, (3, 9), (1, 1)),
            lambda: allocation_error(1, (3, 5), (True, 1)),
            lambda: allocation_error(1, (3, 5), (-1, 1)),
            lambda: allocation_error(1, (3, 5), (1,)),
            lambda: optimize_allocation(1, (3, 5), 0.1),
            lambda: optimize_allocation(1, (3, 5), Fraction(1)),
            lambda: optimize_allocation(1, (3, 5), Fraction(0)),
            lambda: optimize_allocation(1, (3, 5), Fraction(1, 2), weights=(0, 1)),
            lambda: optimize_allocation(1, (3, 5, 7, 11, 13), Fraction(1, 2), 32),
            lambda: optimize_allocation(1, (3, 5, 7, 11, 13, 17), Fraction(1, 2), 1),
        ]
        for call in calls:
            with self.assertRaises(ValueError):
                call()

    def test_receipt_attainments(self):
        receipt = run_experiment()
        for case in receipt["cases"]:
            for label in ("uniform", "mixed"):
                result = case[label]
                error = result["exact_worst_case_error"]
                self.assertEqual(Fraction(int(error["numerator"]), int(error["denominator"])),
                                 scalar_error(result["rank_one_residual_attaining_error"],
                                              case["primes"], result["repetitions"]))

    def test_128_bit_prime_count_tradeoff(self):
        H, target = 256 * 32767 ** 2, Fraction(1, 2 ** 128)
        primes = (65521, 65519, 65497, 65479, 65449)
        expected_rounds = {3: 27, 4: 19, 5: 15}
        for count in (3, 4, 5):
            result = optimize_allocation(H, primes[:count], target)
            self.assertEqual(sum(result.repetitions), expected_rounds[count])
            self.assertLessEqual(result.error, target)

    def test_eleven_round_portfolio_and_attainment(self):
        receipt = run_experiment()
        portfolios = receipt["validated_portfolios"]
        self.assertEqual([p["meets_128bit_algebraic_target"] for p in portfolios],
                         [False, True])
        self.assertTrue(receipt["round_count_lower_bound"]["hypotheses_checked"])
        for portfolio in portfolios:
            value = portfolio["exact_worst_case_error"]
            self.assertEqual(Fraction(int(value["numerator"]), int(value["denominator"])),
                             scalar_error(portfolio["rank_one_residual_attaining_error"],
                                          portfolio["primes"], portfolio["repetitions"]))
        # H covers every product of two allowed primes; therefore a residual
        # hiding the two hottest primes is admissible for any ten-round plan.
        primes = tuple(portfolios[1]["primes"])
        H = portfolios[1]["residual_bound"]
        for counts in ((1,) * 10 + (0,), (2,) * 5 + (0,) * 6,
                       (7, 2, 1) + (0,) * 8, (10,) + (0,) * 10):
            hot = sorted(range(len(primes)), key=lambda i: counts[i], reverse=True)[:2]
            witness = prod(primes[i] for i in hot)
            self.assertLessEqual(witness, H)
            self.assertGreater(scalar_error(witness, primes, counts), Fraction(1, 2 ** 128))


if __name__ == "__main__":
    unittest.main()
