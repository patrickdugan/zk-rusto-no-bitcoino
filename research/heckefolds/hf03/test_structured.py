"""Cross-check structured MLEs against independently materialized HF-02 forms."""

from itertools import product
import unittest

from research.heckefolds.hf02.queries import Problem
from research.heckefolds.hf03.structured import (
    FieldOps, StructuredQueries, dense_mle, equality_at, equality_weights,
)


class StructuredTests(unittest.TestCase):
    def fixture(self, d, n, field, rho=0, second_order=False):
        operators = tuple(tuple(tuple(3 + 7 * i + 11 * j + k * (i + 2)
                                      for j in range(d)) for i in range(d)) for k in (0, 1))
        p = Problem(operators, tuple((r + r // 3) % 2 for r in range(n)),
                    tuple((r + 1) if second_order else 0 for r in range(n)), field)
        return StructuredQueries.compile(p, rho, tuple(2 * j + 1 for j in range(d)),
                                          tuple(3 * j + 2 for j in range(3 * d)))

    def test_msb_first_bit_order(self):
        field, values = 17, tuple(range(16))
        for index in range(16):
            point = tuple((index >> bit) & 1 for bit in reversed(range(4)))
            self.assertEqual(dense_mle(values, point, field), index)
            self.assertEqual(equality_weights(point, FieldOps(field)),
                             [int(i == index) for i in range(16)])

    def test_arbitrary_point_equivalence_including_zero_challenges_and_second_order(self):
        checks = 0
        for field in (2, 3, 17, 65537):
            for d in (1, 2, 4, 8):
                for n in (1, 2, 5, 16):
                    for rho in (0, 1, field - 1):
                        for second_order in (False, True):
                            forms = self.fixture(d, n, field, rho, second_order)
                            bits = forms.padded_words.bit_length() - 1
                            for point in ((0,) * bits, (1,) * bits,
                                          tuple((3 * j + 2) % field for j in range(bits))):
                                dense = forms.dense_forms()
                                self.assertEqual(forms.residual_mle(point), dense_mle(dense[0], point, field))
                                self.assertEqual(forms.boundary_mle(point), dense_mle(dense[1], point, field))
                                checks += 2
        self.assertEqual(checks, 2304)

    def test_boolean_cube_recovers_every_coefficient_and_padding(self):
        for d in (1, 2, 4):
            forms = self.fixture(d, 3, 17, 5, True)
            dense = forms.dense_forms()
            bits = forms.padded_words.bit_length() - 1
            for index, point in enumerate(product((0, 1), repeat=bits)):
                self.assertEqual(forms.residual_mle(point), dense[0][index])
                self.assertEqual(forms.boundary_mle(point), dense[1][index])
                if index >= (forms.problem.n + 2) * d:
                    self.assertEqual((dense[0][index], dense[1][index]), (0, 0))

    def test_sparse_boundary_matches_full_time_tensor(self):
        for field in (2, 17):
            for point in ((0, 1, 0), (1, 0, 1), (2, 3, 5)):
                all_weights = equality_weights(point, FieldOps(field))
                self.assertEqual([equality_at(i, point, FieldOps(field)) for i in range(8)], all_weights)

    def test_full_field_small_cube_exhaustion(self):
        forms = self.fixture(2, 1, 3, 0, True)
        dense = forms.dense_forms()
        for point in product(range(3), repeat=3):
            self.assertEqual(forms.residual_mle(point), dense_mle(dense[0], point, 3))
            self.assertEqual(forms.boundary_mle(point), dense_mle(dense[1], point, 3))

    def test_reference_operation_and_storage_counts(self):
        forms = self.fixture(16, 1024, 65537, 17)
        point = tuple(range(1, forms.padded_words.bit_length()))
        dense_ops, structured_ops = FieldOps(65537), FieldOps(65537)
        dense = forms.dense_forms()
        self.assertEqual(dense_mle(dense[0], point, 65537, dense_ops), forms.residual_mle(point, structured_ops))
        self.assertLess(structured_ops.multiplications, dense_ops.multiplications)
        self.assertEqual(forms.storage_ledger()["dense_form_extension_elements"], 65536)
        self.assertEqual(forms.storage_ledger()["structured_challenge_and_adjoint_extension_elements"], 97)

    def test_shape_and_challenge_validation(self):
        with self.assertRaises(ValueError):
            self.fixture(3, 4, 17)
        forms = self.fixture(2, 4, 17)
        for point in ((), (0.5,) * 4):
            with self.assertRaises(ValueError):
                forms.residual_mle(point)
        with self.assertRaises(ValueError):
            StructuredQueries.compile(forms.problem, 0.5, (1, 2), tuple(range(6)))
        with self.assertRaises(ValueError):
            StructuredQueries.compile(forms.problem, 1, (1, 2), (1, 2))
        with self.assertRaises(ValueError):
            forms.boundary_mle((0,) * 4, FieldOps(3))


if __name__ == "__main__":
    unittest.main()
