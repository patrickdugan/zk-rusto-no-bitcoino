import copy
from fractions import Fraction
import itertools
import json
from pathlib import Path
import random
import unittest

from research.heckefolds.hf04 import reference as f
from research.heckefolds.hf05 import schedule_algebra as a


def example(d, n, b_profile="mixed", operator_profile="general"):
    rng = random.Random(20261211 + 100003*d + 991*n)
    if operator_profile == "general":
        matrices = [[[str(rng.randrange(f.P)) for _ in range(d)] for _ in range(d)]
                    for _ in range(3)]
    else:
        matrices = [[[str(int(i == j) if operator_profile == "identity" else 0)
                      for j in range(d)] for i in range(d)] for _ in range(3)]
    scalar_cycle = (1, f.P - 1, 0, 2, rng.randrange(2, f.P - 2))
    b = [0 if b_profile == "zero" else scalar_cycle[r % len(scalar_cycle)]
         for r in range(n)]
    statement = {
        "label": "hf05-algebra-audit",
        "operators": matrices,
        "schedule": [(2, 0, 2, 1)[r % 4] for r in range(n)],
        "b": list(map(str, b)),
        "initial0": [str(rng.randrange(f.P)) for _ in range(d)],
        "initial1": [str(rng.randrange(f.P)) for _ in range(d)],
        "terminal": [str(rng.randrange(f.P)) for _ in range(d)],
    }
    draw = lambda: [rng.randrange(f.P) for _ in range(3)]
    width = (1 << (n + 1).bit_length()) * d
    challenges = {"rho": draw(), "projection": [draw() for _ in range(d)],
                  "boundary": [draw() for _ in range(3*d)],
                  "point": [draw() for _ in range(width.bit_length()-1)]}
    return statement, challenges


class ScheduleAlgebraTests(unittest.TestCase):
    def test_arbitrary_cubic_points_general_b_and_rho_edges(self):
        checked = 0
        for d, n, profile in itertools.product((1, 2, 4), (1, 2, 3, 6, 7, 14, 15), ("zero", "mixed")):
            statement, challenges = example(d, n, profile)
            for rho in (challenges["rho"], f.ZERO, f.ONE, (f.P-1,)*3):
                challenges["rho"] = rho
                data = f.parse(statement, challenges)
                dense = f.dense_forms(data)
                self.assertEqual(a.tensor_mle_horner(data), f.mle(dense[0], data["point"]))
                self.assertEqual(a.sparse_boundary_mle(data), f.mle(dense[1], data["point"]))
                checked += 1
        self.assertEqual(checked, 168)

    def test_boolean_points_and_padded_rows(self):
        checked = 0
        for d, n in ((1, 1), (2, 3), (4, 6)):
            statement, challenges = example(d, n)
            data = f.parse(statement, challenges)
            residual, boundary = f.dense_forms(data)
            for index in range(data["N"]):
                data["point"] = tuple(f.ONE if index >> bit & 1 else f.ZERO
                                      for bit in reversed(range(data["N"].bit_length()-1)))
                self.assertEqual(a.tensor_mle_horner(data), residual[index])
                self.assertEqual(a.sparse_boundary_mle(data), boundary[index])
                if index >= (n + 2) * d:
                    self.assertEqual(residual[index], f.ZERO)
                    self.assertEqual(boundary[index], f.ZERO)
                checked += 1
        self.assertEqual(checked, 52)

    def test_prefix_weights_against_separate_equality_products(self):
        rng = random.Random(20261212)
        for bits in range(2, 8):
            point = [tuple(rng.randrange(f.P) for _ in range(3)) for _ in range(bits)]
            for needed in range((1 << (bits - 1)) + 1, (1 << bits) + 1):
                self.assertEqual(a.prefix_basis(point, needed),
                                 [f.equality_at(row, point) for row in range(needed)])

    def test_boundary_shape_does_not_prune_numerical_zero(self):
        for n in (1, 2, 3, 6, 7, 31, 1024):
            bits = (n + 1).bit_length()
            positions = (0, 1, n + 1)
            rows = {row: (row + 1, row + 2, row + 3) for row in positions}
            _, expected_trace = a.sparse_time_mle(rows, [(7, 11, 13)] * bits)
            for value, point in ((f.ZERO, f.ZERO), (f.ONE, f.ONE), ((f.P-1,)*3, f.ZERO)):
                result, trace = a.sparse_time_mle(dict.fromkeys(positions, value), [point] * bits)
                self.assertEqual(trace, expected_trace)
                self.assertEqual(len(trace), 2 * bits - 1)
                if value == f.ZERO:
                    self.assertEqual(result, f.ZERO)

    def test_exact_public_tree_formulas(self):
        for n in range(1, 4097):
            bits, hamming = (n + 1).bit_length(), (n + 1).bit_count()
            tree = a.boundary_tree_profile(n, 8)
            self.assertEqual(tree["time_interpolation_nodes"], 2*bits - 1)
            self.assertEqual(tree["binary_nodes"], 2)
            self.assertEqual(tree["left_only_nodes"], 2*bits - hamming - 2)
            self.assertEqual(tree["right_only_nodes"], hamming - 1)
            self.assertEqual(tree["coordinate_interpolation_nodes"], 21)
            self.assertEqual(tree["equality_dynamic_products"], 3*bits)
            self.assertEqual(a.prefix_tree_profile(n)["products_after_unit_folding"],
                             2*n + bits - hamming)
            self.assertGreater(a.boundary_gate_delta(n)["nonfree"], 0)
            self.assertGreater(a.boundary_gate_delta(n)["free"], 0)

    def test_frozen_boundary_ledgers_reconstruct_gadget_costs_and_delta(self):
        ledger = Path(__file__).resolve().parents[1] / "hf04" / "circuit_summary.json"
        rows = json.loads(ledger.read_text())["rows"]
        equations = []
        checked = 0
        for row in rows:
            d, n = row["dimension"], row["transitions"]
            bits, hamming, coordinate = (n + 1).bit_length(), (n + 1).bit_count(), 3*(d-1)
            predicted = a.boundary_gate_costs(n, d)
            for mode, label in (("dense", "sparse"), ("structured", "equality")):
                actual = row["stages"][mode]["boundary_mle"]
                self.assertEqual(predicted[label], actual, (row["label"], mode))
                coefficients = ([coordinate + 2*bits - hamming, coordinate + 2,
                                 coordinate + 2*bits - 1, 2*bits - hamming - 2, 0]
                                if mode == "dense" else
                                [coordinate + 2, coordinate, coordinate + 3*bits,
                                 0, 3*bits - hamming - 1])
                equations.append(list(map(Fraction, coefficients + [actual["nonfree"], actual["free"]])))
                checked += 1
            self.assertEqual(a.boundary_gate_delta(n),
                             {kind: predicted["equality"][kind] - predicted["sparse"][kind]
                              for kind in ("nonfree", "free")})
        self.assertEqual(checked, 64)

        # Recover the five operation pairs from the recorded stages themselves.
        # Rank five establishes uniqueness; every other equation must agree.
        pivot = 0
        for column in range(5):
            chosen = next((i for i in range(pivot, len(equations)) if equations[i][column]), None)
            self.assertIsNotNone(chosen)
            equations[pivot], equations[chosen] = equations[chosen], equations[pivot]
            divisor = equations[pivot][column]
            equations[pivot] = [value/divisor for value in equations[pivot]]
            for i, equation in enumerate(equations):
                if i != pivot and equation[column]:
                    multiplier = equation[column]
                    equations[i] = [x - multiplier*y for x, y in zip(equation, equations[pivot])]
            pivot += 1
        self.assertEqual(pivot, 5)
        for name, equation in zip(("add", "sub", "mul", "neg", "complement"), equations[:5]):
            self.assertEqual(equation[5:], [a.BOUNDARY_GADGET_COSTS[name]["nonfree"],
                                           a.BOUNDARY_GADGET_COSTS[name]["free"]])
        self.assertTrue(all(all(value == 0 for value in equation) for equation in equations[5:]))

    def test_public_identity_and_zero_operators(self):
        for d, n, profile in itertools.product((1, 2, 4), (1, 2, 7), ("identity", "zero")):
            statement, challenges = example(d, n, operator_profile=profile)
            data = f.parse(statement, challenges)
            dense = f.dense_forms(data)
            self.assertEqual(a.tensor_mle_horner(data), f.mle(dense[0], data["point"]))
            self.assertEqual(a.sparse_boundary_mle(data), f.mle(dense[1], data["point"]))

    def test_empty_coordinate_point_and_public_support_validation(self):
        value = (f.P-1, 17, 23)
        self.assertEqual(a.sparse_time_mle({0: value}, []), (value, ()))
        self.assertEqual(a.prefix_basis([], 1), [f.ONE])
        for rows, point in (({1: value}, []), ({-1: value}, [f.ONE]), ({True: value}, [f.ONE])):
            with self.assertRaises(ValueError):
                a.sparse_time_mle(rows, point)
        for needed in (0, 5, True):
            with self.assertRaises(ValueError):
                a.prefix_basis([f.ONE, f.ONE], needed)

    def test_oracle_does_not_mutate_claims_data(self):
        statement, challenges = example(4, 7)
        data = f.parse(statement, challenges)
        saved = copy.deepcopy(data)
        a.tensor_mle_horner(data)
        a.sparse_boundary_mle(data)
        self.assertEqual(data, saved)


if __name__ == "__main__":
    unittest.main()
