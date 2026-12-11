import itertools
import json
from pathlib import Path
import unittest

from research.heckefolds.hf04 import reference as f
from research.heckefolds.hf08.weighted_algebra import weighted_fold, residual_mle, specialization
from research.heckefolds.hf08.prepare_requests import registry


def direct(coefficients, rho, point):
    power, value = f.ONE, f.ZERO
    for j, scalar in enumerate(coefficients):
        value = f.add(value, f.scale(f.mul(power, f.equality_at(j, point)), scalar))
        power = f.mul(power, rho)
    return value


class WeightedAlgebraTests(unittest.TestCase):
    def test_full_small_boolean_cubes_and_padding(self):
        for n in (1, 2, 3, 6, 7, 8, 14):
            ell = (n+1).bit_length()
            coefficients = tuple((0, 2, f.P-1, 123456789, 7)[j % 5] for j in range(n))
            for point in itertools.product((f.ZERO, f.ONE), repeat=ell):
                for rho in (f.ZERO, f.ONE, (2, 3, 5)):
                    self.assertEqual(weighted_fold(coefficients, rho, point), direct(coefficients, rho, point))

    def test_arbitrary_cubic_points_and_high_limbs(self):
        for n in (3, 31, 32, 33, 65, 128, 1024):
            coefficients = tuple((j*j*982451653 + 2*j + 7) % f.P for j in range(n))
            point = tuple((11+i, 13, 17) for i in range((n+1).bit_length()))
            for rho in (f.ZERO, f.ONE, (f.P-1, f.P-2, f.P-3)):
                self.assertEqual(weighted_fold(coefficients, rho, point), direct(coefficients, rho, point))

    def test_leading_and_trailing_zeros_preserve_exponents(self):
        point = ((11, 13, 17),)*7
        for coefficients in ((0, 0, 7)+(0,)*62, (2, 7, f.P-1)+(0,)*62, (0,)*65):
            for rho in (f.ZERO, f.ONE, (2, 3, 5)):
                self.assertEqual(weighted_fold(coefficients, rho, point), direct(coefficients, rho, point))

    def test_memoized_and_expanded_equal_on_repeated_subvectors(self):
        point = tuple((17+i, 13, 7) for i in range(8))
        for coefficients in ((2, 7)*65, (0, 2, f.P-1, 7)*32, (2,)*128):
            for rho in (f.ZERO, (2, 3, 5)):
                self.assertEqual(weighted_fold(coefficients, rho, point),
                                 weighted_fold(coefficients, rho, point, memoize=False))

    def test_registered_residuals_equal_original_dense_functional(self):
        entries = registry()
        self.assertEqual(len(entries), 45)
        self.assertEqual(sum(e["request"]["execute"] for e in entries), 12)
        for entry in entries:
            request = entry["request"]
            data = f.parse(request["statement"], request["challenges"])
            self.assertEqual(list(residual_mle(data)), request["expected"]["residual_mle"], entry["file"])

    def test_zero_coefficient_delegation_is_public(self):
        for schedule, expected in (([0, 1]*33, "compact_periodic_sparse"),
                                   ([0]*64+[1], "compact_interval_sparse")):
            result = specialization({"schedule": schedule, "b": ["0"]*len(schedule)})
            self.assertEqual(result["delegated_to"], expected)
            self.assertEqual(result["b_method"], "zero")

    def test_malformed_coefficients_and_challenges_rejected(self):
        for coefficients, rho, point in (([], f.ONE, [f.ZERO]), ([f.P], f.ONE, [f.ZERO]),
                                         ([True], f.ONE, [f.ZERO]), ([1]*3, f.ONE, [f.ZERO]),
                                         ([1], [0, f.P, 0], [f.ZERO]), ([1], f.ONE, [])):
            with self.assertRaises(ValueError):
                weighted_fold(coefficients, rho, point)

    def test_frozen_import_source_digests(self):
        from hashlib import sha256
        root = Path(__file__).resolve().parents[3]
        manifest = json.loads((Path(__file__).parent/"circuit_adapter/FROZEN_SOURCE_HASHES.json").read_text())
        for entry in manifest["files"]:
            self.assertEqual(sha256((root/entry["path"]).read_bytes()).hexdigest(), entry["sha256"])


if __name__ == "__main__":
    unittest.main()
