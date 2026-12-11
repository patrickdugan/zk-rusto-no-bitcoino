"""Dense functional checks for independent HF-07 temporal specialization."""

from copy import deepcopy
import random
import unittest

from research.heckefolds.hf04 import reference as f
from research.heckefolds.hf06 import temporal_algebra as frozen
from research.heckefolds.hf07 import mixed_algebra as a


def schedule21(n, phase=0):
    return [((j*j + 3*j + j//3) % 7) % 2 for j in range(phase, phase+n)]


def statement(d, schedule, b):
    operators = [[[(3 + 13*k + 7*i + 11*j + int(i == j)) % f.P
                   for j in range(d)] for i in range(d)] for k in range(max(schedule)+1)]
    return {"label": "hf07-independent-algebra",
            "operators": [[[str(x) for x in row] for row in matrix] for matrix in operators],
            "schedule": list(schedule), "b": list(map(str, b)),
            "initial0": [str(j) for j in range(d)], "initial1": [str(j+2) for j in range(d)],
            "terminal": [str(3*j+5) for j in range(d)]}


class MixedAlgebraTests(unittest.TestCase):
    def setUp(self):
        self.rng = random.Random(70061211)

    def draw(self):
        return tuple(self.rng.randrange(f.P) for _ in range(3))

    def data(self, public, rho=None, point=None):
        d, n = len(public["operators"][0]), len(public["schedule"])
        size = (1 << (n+1).bit_length()) * d
        return f.parse(public, {"rho": self.draw() if rho is None else rho,
                               "projection": [self.draw() for _ in range(d)],
                               "boundary": [self.draw() for _ in range(3*d)],
                               "point": [self.draw() for _ in range(size.bit_length()-1)] if point is None else point})

    def check_dense(self, data):
        expected = f.mle(f.dense_forms(data)[0], data["point"])
        for method in a.METHOD_ARMS:
            self.assertEqual(a.residual_mle(data, method), expected)

    def test_public_profile_selects_each_factor_independently(self):
        schedule = [i % 3 for i in range(65)]
        b = ([0, 2, 123456789, f.P-1, 1] * 13)
        late_schedule, late_b = schedule.copy(), b.copy()
        late_schedule[-1] = 7
        late_b[-1] = 271828182
        for ss, bb, qs, qb in ((schedule,b,3,5), (late_schedule,b,None,5),
                               (schedule,late_b,3,None), (late_schedule,late_b,None,None)):
            profile = a.factor_profile(ss, bb)
            self.assertEqual(profile, {
                "policy": "independent_verified_periods-v1", "period_cap": 32,
                "schedule_period": qs, "b_period": qb, "b_all_zero": False,
                "candidates": {
                    a.OPERATOR_ARM: {"operator_method": "linear" if qs is None else "periodic",
                                     "b_method": "linear",
                                     "delegated_to": "compact_interval_sparse" if qs is None else None},
                    a.B_ARM: {"operator_method": "linear", "b_method": "linear" if qb is None else "periodic",
                              "delegated_to": "compact_interval_sparse" if qb is None else None},
                }})
            self.check_dense(self.data(statement(2, ss, bb)))

    def test_zero_coefficients_delegate_without_an_unused_periodic_factor(self):
        for schedule in (schedule21(65), [0]*64+[1]):
            profile = a.factor_profile(schedule, [0]*65)
            self.assertTrue(profile["b_all_zero"])
            self.assertEqual(profile["b_period"], 1)
            op = profile["candidates"][a.OPERATOR_ARM]
            bb = profile["candidates"][a.B_ARM]
            self.assertEqual(op["b_method"], "zero")
            self.assertEqual(bb, {"operator_method": "linear", "b_method": "zero",
                                  "delegated_to": "compact_interval_sparse"})
            delegate = "compact_periodic_sparse" if profile["schedule_period"] else "compact_interval_sparse"
            self.assertEqual(op["delegated_to"], delegate)
            data = self.data(statement(2, schedule, [0]*65))
            for method, record in profile["candidates"].items():
                mode = "periodic_operator" if method == a.OPERATOR_ARM else "periodic_b"
                old = "periodic" if record["delegated_to"] == "compact_periodic_sparse" else "interval"
                self.assertEqual(a.temporal_sums(data, mode), frozen.temporal_sums(data, old))
            self.check_dense(data)

    def test_partial_periods_preserve_rotations_and_cap_boundaries(self):
        cases = 0
        for shift in (0, 1, 7, 20):
            schedule = schedule21(65, shift)
            for period in (1, 2, 5, 21, 32, 33):
                coefficients = [(i % period) + 1 for i in range(65)]
                for rho in (f.ZERO, f.ONE, self.draw()):
                    data = self.data(statement(2, schedule, coefficients), rho=rho)
                    profile = a.factor_profile(schedule, coefficients)
                    self.assertEqual(profile["schedule_period"], 21)
                    self.assertEqual(profile["b_period"], period if period <= 32 else None)
                    self.check_dense(data)
                    cases += 1
        self.assertEqual(cases, 72)

    def test_nonperiodic_schedule_keeps_periodic_b_at_padding_boundaries(self):
        cases = 0
        for n in (31, 32, 33, 63, 64, 65):
            schedule = [0] * (n-1) + [2]
            coefficients = [0, 2, f.P-1, 123456789, 7] * ((n+4)//5)
            coefficients = coefficients[:n]
            for d in (1, 2, 4):
                for rho in (f.ZERO, f.ONE, self.draw()):
                    data = self.data(statement(d, schedule, coefficients), rho=rho)
                    profile = a.factor_profile(schedule, coefficients)
                    self.assertEqual(profile["schedule_period"], n if n <= 32 else None)
                    self.assertEqual(profile["candidates"][a.B_ARM]["b_method"], "periodic")
                    self.check_dense(data)
                    cases += 1
        self.assertEqual(cases, 54)

    def test_operator_period_survives_late_b_mutations(self):
        cases = 0
        for n in (33, 42, 43, 63, 64, 65):
            schedule = schedule21(n, 7)
            coefficients = ([0, 1, 2, 7] * ((n+3)//4))[:n]
            coefficients[-1] = f.P-1
            for d in (1, 2, 4):
                for rho in (f.ZERO, f.ONE, (f.P-1,)*3):
                    data = self.data(statement(d, schedule, coefficients), rho=rho)
                    profile = a.factor_profile(schedule, coefficients)
                    self.assertIsNone(profile["b_period"])
                    self.assertEqual(profile["candidates"][a.OPERATOR_ARM]["operator_method"], "periodic")
                    self.check_dense(data)
                    cases += 1
        self.assertEqual(cases, 54)

    def test_active_operator_remapping_preserves_public_factor_profiles(self):
        for n in (3, 14, 65):
            for raw in ([4 if i % 3 else 1 for i in range(n)], [4]*n):
                b = ([0, 2, 123456789, f.P-1, 1] * ((n+4)//5))[:n]
                data = self.data(statement(2, raw, b))
                self.assertEqual(a.factor_profile(raw, b), a.factor_profile(data["schedule"], data["b"]))
                self.assertEqual(set(data["schedule"]), set(range(len(set(raw)))))
                self.check_dense(data)

    def test_full_boolean_cubes_check_phase_padding_and_noncontiguous_operators(self):
        cases = 0
        for d in (1, 2):
            for n in (1, 2, 3, 6):
                public = statement(d, ([4, 1, 4] * 2)[:n], ([2, f.P-1, 123456789] * 2)[:n])
                for rho in (f.ZERO, f.ONE, self.draw()):
                    data = self.data(public, rho=rho)
                    dense = f.dense_forms(data)[0]
                    for index in range(data["N"]):
                        data["point"] = tuple(f.ONE if index >> bit & 1 else f.ZERO
                                              for bit in reversed(range(data["N"].bit_length()-1)))
                        for method in a.METHOD_ARMS:
                            self.assertEqual(a.residual_mle(data, method), dense[index])
                        cases += 1
        self.assertEqual(cases, 216)

    def test_zero_rho_retains_each_initial_temporal_contribution(self):
        for schedule, b in ((schedule21(65), [2]*64+[7]),
                            ([0]*64+[4], ([2, 7, f.P-1]*22)[:65])):
            data = self.data(statement(2, schedule, b), rho=f.ZERO)
            time = data["point"][:data["T"].bit_length()-1]
            expected_p = f.add(f.equality_at(2, time), f.scale(f.equality_at(0, time), b[0]))
            expected_c = tuple(f.equality_at(1, time) if k == data["schedule"][0] else f.ZERO
                               for k in range(len(data["adjoints"])))
            for method in a.METHOD_ARMS:
                self.assertEqual(a.temporal_sums(data, method), (expected_p, expected_c))

    def test_trailing_zero_b_keeps_its_anchored_power_and_public_shape(self):
        cases = 0
        schedule = schedule21(30, 7)
        for b in ([2, 7, f.P-1] + [0]*27, [0, 0, f.P-1] + [0]*27,
                  [2] + [0]*29, [0]*30):
            for d in (1, 2):
                for rho in (f.ZERO, f.ONE, self.draw()):
                    data = self.data(statement(d, schedule, b), rho=rho)
                    profile = a.factor_profile(schedule, b)
                    self.assertEqual(profile["candidates"][a.OPERATOR_ARM]["operator_method"], "periodic")
                    self.check_dense(data)
                    self.assertEqual(data["n"], 30)
                    self.assertEqual(len(data["b"]), 30)
                    cases += 1
        self.assertEqual(cases, 24)

    def test_profile_and_methods_reject_noncanonical_or_inconsistent_inputs(self):
        for schedule, b in (([], []), ([0], []), ([True], [0]), ([0], [True]),
                            ([0], [f.P]), ([0], [-1]), ([0], ["1"]), ([0]*4097, [0]*4097)):
            with self.assertRaises(ValueError):
                a.factor_profile(schedule, b)
        data = self.data(statement(1, [0], [0]))
        with self.assertRaises(ValueError):
            a.temporal_sums(data, "periodic")
        with self.assertRaises(ValueError):
            a.residual_mle(data, "unknown")

    def test_factor_evaluation_preserves_inputs_and_exact_claims(self):
        for schedule, b in ((schedule21(65), [0]*64+[f.P-1]),
                            ([0]*64+[4], ([1, 2, f.P-1, 7]*17)[:65]),
                            (schedule21(65), [0]*65)):
            data = self.data(statement(4, schedule, b), rho=(f.P-1,)*3)
            before, claims = deepcopy(data), f.claims(data)
            self.check_dense(data)
            self.assertEqual(data, before)
            self.assertEqual(f.claims(data), claims)


if __name__ == "__main__":
    unittest.main()
