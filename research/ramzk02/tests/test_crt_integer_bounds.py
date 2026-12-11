"""Independent finite checks of the integer-lifting assumptions.

The dot-product sweep treats each canonical challenge coordinate as an
arbitrary element of its full domain. It also treats the public target as
an arbitrary canonical residue, which covers every possible public C.
These tests use integer arithmetic and the public compiler's advertised
bounds; they do not rely on the private prover's witness construction.
"""

from itertools import product
import unittest

from ramzk02.cost_plan import GROUP_ORDER, PRIMES_11, compile_crt, plan_crt


class CRTIntegerBoundTests(unittest.TestCase):
    def test_exhaustive_signed_dots_and_all_canonical_targets(self):
        checked = 0
        primes = (2, 3, 5, 7)
        for n, magnitude in product((1, 2), (1, 2, 4)):
            plan = plan_crt([[0] * n for _ in range(n)], primes,
                            [[0] * n for _ in primes], magnitude.bit_length())
            shards = plan["public_no_wrap_bounds"]["shards"]
            for p, shard in zip(primes, shards):
                K = shard["quotient_magnitude_bound"]
                residual_bound = shard["linear_residual_abs_upper_bound"]
                for signed in product(range(-magnitude, magnitude), repeat=n):
                    for canonical in product(range(p), repeat=n):
                        total = sum(a * b for a, b in zip(signed, canonical))
                        qb, residue = divmod(total, p)
                        self.assertTrue(-K <= qb < K)
                        self.assertTrue(0 <= residue < p)
                        self.assertEqual(total - residue - p * qb, 0)
                        for target in range(p):
                            qa = (total - target) // p
                            self.assertTrue(-K <= qa < K)
                            # An adversarial quotient's extrema suffice: the
                            # absolute residual is convex in that quotient.
                            for adversarial in (-K, K - 1):
                                residual = total - target - p * adversarial
                                self.assertLessEqual(abs(residual), residual_bound)
                                self.assertLess(abs(residual), GROUP_ORDER)
                            checked += 1
        self.assertEqual(checked, 43470)

    def test_two_shifted_ranges_characterize_canonical_field_residues(self):
        def in_signed_range_mod_order(value, bits):
            residue = value % GROUP_ORDER
            half = 1 << (bits - 1)
            return residue < half or residue >= GROUP_ORDER - half

        for p in (2, 3, 5, 7, 11, 17, 257, 65521):
            bits = (p - 1).bit_length()
            shift = 1 << (bits - 1)
            top = (1 << bits) - 1
            # The first range restricts a field opening to [0, top].
            # The final candidates also exercise negative representatives
            # whose canonical field values lie close to the group order.
            candidates = list(range(top + 1)) + [GROUP_ORDER - i for i in range(1, top + 1)]
            for value in candidates:
                lower = in_signed_range_mod_order(value - shift, bits)
                complement = in_signed_range_mod_order(p - 1 - value - shift, bits)
                self.assertEqual(lower and complement, 0 <= value < p)
            self.assertLess(2 * top + p - 1, GROUP_ORDER)
            # Without the derived complement, the first illegal residue
            # passes the lower range whenever p is not a power of two.
            if p <= top:
                self.assertTrue(in_signed_range_mod_order(p - shift, bits))
                self.assertFalse(in_signed_range_mod_order(-1 - shift, bits))

    def test_quotient_ranges_exclude_modular_division_forgery(self):
        # Br=0 with v=1 makes the integer linkage impossible. Omitting the
        # quotient range lets division in F_L supply a modular solution.
        for p in (2, 3, 5, 7, 257, 65521):
            primes = (p, 65519) if p != 65519 else (p, 65521)
            plan = plan_crt([[0]], primes, [[1], [1]], 2)
            K = plan["public_no_wrap_bounds"]["shards"][0]["quotient_magnitude_bound"]
            quotient = -pow(p, -1, GROUP_ORDER) % GROUP_ORDER
            if quotient > GROUP_ORDER // 2:
                quotient -= GROUP_ORDER
            residual = -1 - p * quotient
            self.assertEqual(residual % GROUP_ORDER, 0)
            self.assertNotEqual(residual, 0)
            self.assertGreaterEqual(abs(residual), GROUP_ORDER)
            self.assertFalse(-K <= quotient < K)
            # The same forged quotient would apply to A*V=0 and target=1.
            self.assertEqual((0 - 1 - p * quotient) % GROUP_ORDER, 0)

    def test_full_compiler_endpoints_keep_integer_lifts_unique(self):
        largest_linkage_bound = 0
        for n, bits in product((1, 8), (1, 32)):
            magnitude = 1 << (bits - 1)
            challenges = [[p - 1] * n for p in PRIMES_11]
            C = [[(1 << 80) * (-1 if (i + j) % 2 else 1)
                  for j in range(n)] for i in range(n)]
            plan = plan_crt(C, PRIMES_11, challenges, bits)
            bounds = plan["public_no_wrap_bounds"]
            self.assertEqual(bounds["integer_residual_bound"], n * magnitude ** 2 + (1 << 80))
            self.assertLess(bounds["integer_residual_bound"], GROUP_ORDER)
            self.assertLess(bounds["integer_residual_bound"], bounds["prime_product"])
            for shard in bounds["shards"]:
                self.assertLess(shard["linear_residual_abs_upper_bound"], GROUP_ORDER)
                self.assertLess(shard["canonical_complement_abs_upper_bound"], GROUP_ORDER)
                self.assertLessEqual(shard["quotient_signed_bits"], 36)
                largest_linkage_bound = max(largest_linkage_bound, shard["linear_residual_abs_upper_bound"])

            # The lower signed endpoint realizes the M^2 term in H.
            A = B = [[-magnitude] * n for _ in range(n)]
            true_C = [[n * magnitude ** 2] * n for _ in range(n)]
            compiled = compile_crt(A, B, true_C, PRIMES_11, challenges, bits)
            self.assertTrue(compiled["diagnostics"]["all_relations_hold"])
        self.assertEqual(largest_linkage_bound, 3376909446610928)

    def test_product_field_aliases_preserve_the_bounded_residual(self):
        # Product commitments identify scalars modulo L. Replacing a product
        # representative by z+t*L leaves the final linkage congruence intact.
        # Its bounded representative therefore decides the integer equation.
        p, n, magnitude = 5, 2, 2
        plan = plan_crt([[0, 0], [0, 0]], (3, p, 7), [[1, 1]] * 3, 2)
        bound = plan["public_no_wrap_bounds"]["shards"][1]
        K = bound["quotient_magnitude_bound"]
        for a in product(range(-magnitude, magnitude), repeat=n):
            for v in product(range(p), repeat=n):
                total = sum(x * y for x, y in zip(a, v))
                for target in range(p):
                    for quotient in (-K, -1, 0, 1, K - 1):
                        residual = total - target - p * quotient
                        self.assertLess(abs(residual), GROUP_ORDER)
                        for alias in (-2, -1, 0, 1, 2):
                            lifted = residual + alias * GROUP_ORDER
                            self.assertEqual(lifted % GROUP_ORDER == 0, residual == 0)


if __name__ == "__main__":
    unittest.main()
