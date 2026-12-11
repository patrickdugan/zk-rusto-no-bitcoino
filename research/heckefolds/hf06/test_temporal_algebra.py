"""Independent dense-MLE checks for division-free HF06 temporal algebra."""

from copy import deepcopy
import random
import unittest

from research.heckefolds.hf04 import reference as f
from research.heckefolds.hf06 import temporal_algebra as a


RNG = random.Random(60061211)


def draw(rng=RNG):
    return tuple(rng.randrange(f.P) for _ in range(3))


def direct_interval(point, rho, lower, upper, coefficients=(1,), phase=0):
    """Dense coefficient vector followed by the frozen bottom-up MLE."""
    vector = [f.ZERO] * (1 << len(point))
    power = f.ONE
    for time in range(lower, upper):
        coefficient = coefficients[(time - lower + phase) % len(coefficients)]
        vector[time] = f.scale(power, coefficient)
        power = f.mul(power, rho)
    return f.mle(vector, point)


def statement(d, n, schedule=None, b=None):
    if schedule is None:
        schedule = [((i*i + 3*i + i//3) % 7) % 2 for i in range(n)]
    if b is None:
        b = [0, 1, 2, 123456789, f.P-1] * ((n + 4)//5)
        b = b[:n]
    operators = [[[(3 + 13*k + 7*i + 11*j + int(i == j)) % f.P
                   for j in range(d)] for i in range(d)] for k in range(3)]
    return {"label": f"hf06-algebra-d{d}-n{n}",
            "operators": [[[str(x) for x in row] for row in matrix] for matrix in operators],
            "schedule": schedule, "b": list(map(str, b)),
            "initial0": [str(j) for j in range(d)],
            "initial1": [str(j+2) for j in range(d)],
            "terminal": [str(3*j+5) for j in range(d)]}


def data_for(public, rho=None, point=None):
    d, n = len(public["operators"][0]), len(public["schedule"])
    size = (1 << (n+1).bit_length()) * d
    challenges = {"rho": draw() if rho is None else rho,
                  "projection": [draw() for _ in range(d)],
                  "boundary": [draw() for _ in range(3*d)],
                  "point": [draw() for _ in range(size.bit_length()-1)] if point is None else point}
    return f.parse(public, challenges)


class TemporalAlgebraTests(unittest.TestCase):
    def test_full_cube_geometric_identity_at_cubic_and_edge_rho(self):
        cases = 0
        for bits in range(8):
            point = [draw() for _ in range(bits)]
            for rho in (f.ZERO, f.ONE, (f.P-1,)*3, draw()):
                context = a.TemporalContext(point, rho)
                expected = direct_interval(point, rho, 0, 1 << bits)
                self.assertEqual(context.geometric_suffixes()[-1], expected)
                self.assertEqual(context.geometric_interval(0, 1 << bits), expected)
                self.assertEqual(context.residue_suffixes(1)[-1][0], expected)
                cases += 1
        self.assertEqual(cases, 32)

    def test_every_small_anchored_interval_including_empty(self):
        cases = 0
        for bits in range(5):
            point = [draw() for _ in range(bits)]
            for rho in (f.ZERO, f.ONE, draw()):
                context = a.TemporalContext(point, rho)
                for lower in range((1 << bits) + 1):
                    for upper in range(lower, (1 << bits) + 1):
                        expected = direct_interval(point, rho, lower, upper)
                        self.assertEqual(context.geometric_interval(lower, upper), expected)
                        cases += 1
        self.assertEqual(cases, 666)

    def test_periodic_interval_phases_truncations_and_nontrivial_coefficients(self):
        point = [draw() for _ in range(7)]
        intervals = ((0, 0), (0, 128), (1, 127), (2, 23), (20, 65), (31, 97))
        cases = 0
        for period in (1, 2, 3, 5, 21, 32):
            coefficients = tuple((17*i*i + 123456789*i + 2) % f.P for i in range(period))
            for rho in (f.ZERO, f.ONE, draw()):
                context = a.TemporalContext(point, rho)
                for lower, upper in intervals:
                    for phase in (0, 1, period-1):
                        actual = context.periodic_interval(lower, upper, coefficients, phase)
                        expected = direct_interval(point, rho, lower, upper, coefficients, phase)
                        self.assertEqual(actual, expected)
                        cases += 1
        self.assertEqual(cases, 324)

    def test_suffix_residue_collisions_add_both_branches(self):
        point = [draw() for _ in range(7)]
        for rho in (f.ZERO, f.ONE, draw()):
            context = a.TemporalContext(point, rho)
            for period in (1, 2, 4, 7, 21, 32):
                for size, residues in enumerate(context.residue_suffixes(period)):
                    suffix = point[len(point)-size:] if size else []
                    for residue in range(period):
                        indicator = tuple(int(index == residue) for index in range(period))
                        expected = direct_interval(suffix, rho, 0, 1 << size, indicator)
                        self.assertEqual(residues[residue], expected)

    def test_smallest_finite_period_rotation_cap_and_late_perturbations(self):
        registered = [((i*i + 3*i + i//3) % 7) % 2 for i in range(150)]
        self.assertEqual(a.detect_period(registered), 21)
        for shift in (0, 1, 5, 20):
            pattern = registered[shift:shift+21]
            repeated = (pattern * 6)[:107]
            self.assertEqual(a.detect_period(repeated), 21)
        for length in range(1, 33):
            self.assertEqual(a.detect_period(list(range(length))), length)
        self.assertIsNone(a.detect_period(list(range(33))))
        self.assertEqual(a.detect_period((list(range(32))*3)[:95]), 32)
        changed = registered[:65]
        changed[-1] = 123456789
        self.assertIsNone(a.detect_period(changed))
        late32 = (list(range(32))*3)[:65]
        late32[-1] = 123456789
        self.assertIsNone(a.detect_period(late32))
        for index in range(129):
            self.assertEqual(registered[index], registered[index+21])

    def test_periodic_whole_arm_fallback_for_either_public_sequence(self):
        schedule = [i % 3 for i in range(65)]
        b = [0, 2, 123456789, f.P-1, 1] * 13
        eligible = a.period_profile(schedule, b)
        self.assertEqual(eligible, {"period_cap": 32, "schedule_period": 3,
                                  "b_period": 5, "eligible": True,
                                  "periodic_fallback_as": None,
                                  "period_policy": "smallest_verified_finite_prefix_period"})
        for change_schedule, change_b in ((True, False), (False, True), (True, True)):
            ss, bb = list(schedule), list(b)
            if change_schedule:
                ss[-1] = 2 if ss[-1] != 2 else 1
            if change_b:
                bb[-1] = 271828182
            profile = a.period_profile(ss, bb)
            self.assertFalse(profile["eligible"])
            self.assertEqual(profile["periodic_fallback_as"], "compact_interval_sparse")
            data = data_for(statement(2, 65, ss, bb), rho=draw())
            self.assertEqual(a.temporal_sums(data, "periodic"), a.temporal_sums(data, "interval"))
            self.assertEqual(a.residual_mle(data, "periodic"), f.mle(f.dense_forms(data)[0], data["point"]))

    def test_residual_general_b_across_period_and_padding_boundaries(self):
        cases = 0
        lengths = (1, 2, 3, 6, 7, 14, 15, 20, 21, 22, 31, 32, 33, 42, 43, 64, 65)
        for d in (1, 2, 4):
            for n in lengths:
                for rho in (f.ZERO, f.ONE, draw()):
                    data = data_for(statement(d, n), rho=rho)
                    expected = f.mle(f.dense_forms(data)[0], data["point"])
                    for method in ("interval", "periodic"):
                        self.assertEqual(a.residual_mle(data, method), expected)
                    cases += 1
        self.assertEqual(cases, 153)

    def test_full_boolean_cubes_check_phase_and_padding(self):
        cases = 0
        for d in (1, 2):
            for n in (1, 2, 3):
                public = statement(d, n, schedule=[2, 0, 2][:n], b=[2, f.P-1, 123456789][:n])
                size = (1 << (n+1).bit_length()) * d
                for rho in (f.ZERO, f.ONE, draw()):
                    data = data_for(public, rho=rho)
                    dense = f.dense_forms(data)[0]
                    for index in range(size):
                        data["point"] = tuple(f.ONE if index >> bit & 1 else f.ZERO
                                              for bit in reversed(range(size.bit_length()-1)))
                        self.assertEqual(a.residual_mle(data, "interval"), dense[index])
                        self.assertEqual(a.residual_mle(data, "periodic"), dense[index])
                        cases += 1
        self.assertEqual(cases, 144)

    def test_public_interval_cover_shapes_through_maximum_transition_count(self):
        for n in range(1, 4097):
            bits = (n+1).bit_length()
            for lower, upper in ((0, n), (1, n+1), (2, n+2)):
                blocks = a.interval_shape(bits, lower, upper)
                self.assertLessEqual(len(blocks), 2*bits)
                cursor = lower
                for first, size in blocks:
                    self.assertEqual(first, cursor)
                    self.assertEqual(first % (1 << size), 0)
                    cursor += 1 << size
                self.assertEqual(cursor, upper)
        for point in ([f.ZERO]*7, [f.ONE]*7, [draw() for _ in range(7)]):
            context = a.TemporalContext(point, f.ZERO)
            blocks = context.prefix_blocks(2, 97)
            self.assertEqual(tuple((first, size) for first, size, _ in blocks), a.interval_shape(7, 2, 97))

    def test_malformed_helper_inputs_are_bounded_and_canonical(self):
        for values, cap in (([], 32), ([0], 0), ([0], 33), ([True], 32), ([f.P], 32), ([0]*4097, 32)):
            with self.assertRaises(ValueError):
                a.detect_period(values, cap)
        for args in ((-1, 0, 0), (14, 0, 1), (3, -1, 2), (3, 2, 1), (3, 0, 9), (3, False, 2)):
            with self.assertRaises(ValueError):
                a.interval_shape(*args)
        context = a.TemporalContext([draw() for _ in range(3)], draw())
        for coefficients, phase in (((), 0), ((1,)*33, 0), ((True,), 0), ((f.P,), 0), ((1,), True)):
            with self.assertRaises(ValueError):
                context.periodic_interval(0, 8, coefficients, phase)
        with self.assertRaises(ValueError):
            a.period_profile([0, 1], [0])
        with self.assertRaises(ValueError):
            a.temporal_sums(data_for(statement(1, 1)), "unknown")

    def test_temporal_evaluation_preserves_input_and_exact_claims(self):
        data = data_for(statement(4, 43), rho=(f.P-1,)*3)
        before = deepcopy(data)
        frames_before = f.claims(data)
        for method in ("interval", "periodic"):
            a.residual_mle(data, method)
        self.assertEqual(data, before)
        self.assertEqual(f.claims(data), frames_before)


if __name__ == "__main__":
    unittest.main()
