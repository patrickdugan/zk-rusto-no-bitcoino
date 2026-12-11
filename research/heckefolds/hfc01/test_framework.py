"""Meaningful compiler, statement-binding, nonlinear-fold, and parser checks."""

import copy
from dataclasses import replace
import unittest

from research.heckefolds.hfc01 import examples as e
from research.heckefolds.hfc01 import framework as f


class CompilerTests(unittest.TestCase):
    def test_polynomial_against_direct_field_arithmetic(self):
        program, assignments, instances = e.polynomial()
        shape = f.compile_program(program)
        for (public, private), instance in zip(assignments, instances):
            result = (private["y"] ** 2 + public["x"]) % f.P
            self.assertTrue(f.verify_execution(shape, instance, public, {"result": result}))
        self.assertEqual(f.plan(program)["constraints"], 2)
        self.assertEqual(f.plan(program)["matrix_nonzeros"], 7)

    def test_all_field_operations_and_duplicate_terms(self):
        builder = f.Builder()
        x = builder.input("x", "public")
        zero = builder.sub(x, x)
        doubled = builder.add(x, x)
        builder.assert_equal(zero, builder.constant(0))
        builder.output("result", builder.sub(builder.mul(doubled, doubled), x))
        shape = f.compile_program(builder.program())
        for value in (0, 1, 2, 293, f.P - 1):
            instance = f.execute(shape, {"x": value}, {})
            self.assertTrue(f.verify_execution(shape, instance, {"x": value},
                                             {"result": (4 * value * value - value) % f.P}))

    def test_public_input_and_output_bindings_are_independent(self):
        program, assignments, instances = e.polynomial()
        shape, instance = f.compile_program(program), instances[0]
        self.assertFalse(f.verify_execution(shape, instance, {"x": 4}, {"result": 52}))
        self.assertFalse(f.verify_execution(shape, instance, {"x": 3}, {"result": 53}))
        self.assertFalse(f.verify_execution(shape, instance, {}, {"result": 52}))
        changed = f.execute(shape, {"x": 4}, {"y": 7})
        self.assertTrue(f.verify_relaxed(shape, changed))
        self.assertFalse(f.verify_execution(shape, changed, {"x": 3}, {"result": 52}))

    def test_public_slot_and_witness_mutations_are_rejected(self):
        program, _, instances = e.polynomial()
        shape, instance = f.compile_program(program), instances[0]
        for index in range(len(instance.z)):
            z = list(instance.z)
            z[index] = (z[index] + 1) % f.P
            self.assertFalse(f.verify_relaxed(shape, replace(instance, z=tuple(z))))
        public = dict(instance.public)
        public["output:result"] += 1
        self.assertFalse(f.verify_relaxed(shape, replace(instance, public=tuple(public.items()))))

    def test_assertions_are_compiled_and_invalid_execution_fails(self):
        builder = f.Builder()
        x, y = builder.input("x"), builder.input("y")
        builder.assert_equal(x, y)
        builder.output("x", x)
        shape = f.compile_program(builder.program())
        self.assertEqual(len(shape.rows), 1)
        with self.assertRaises(ValueError):
            f.execute(shape, {}, {"x": 2, "y": 3})
        self.assertTrue(f.verify_relaxed(shape, f.execute(shape, {}, {"x": 2, "y": 2})))

    def test_select_enforces_boolean_condition(self):
        program, _, _ = e.conditional_accumulator()
        shape = f.compile_program(program)
        for bit, expected in ((0, 10), (1, 19)):
            instance = f.execute(shape, {"state": 10, "delta": 3}, {"enabled": bit})
            self.assertEqual(f.output_values(shape, instance), {"next": expected})
        for bad in (2, 5, f.P - 1):
            with self.assertRaises(ValueError):
                f.execute(shape, {"state": 10, "delta": 3}, {"enabled": bad})

    def test_hecke_builtin_against_independent_trace(self):
        program, assignments, instances = e.hecke_recurrence()
        shape = f.compile_program(program)
        for (public, _), instance in zip(assignments, instances):
            trace = e.direct_trace(e.hecke_spec(), [public["v0_0"], public["v0_1"]],
                                   [public["v1_0"], public["v1_1"]])
            expected = {f"terminal{i}": value for i, value in enumerate(trace[-1])}
            self.assertTrue(f.verify_execution(shape, instance, public, expected))
        bad = dict(assignments[0][1])
        bad["v4_0"] = (bad["v4_0"] + 1) % f.P
        with self.assertRaises(ValueError):
            f.execute(shape, assignments[0][0], bad)
        self.assertEqual(len(program["assertions"]), 12)

    def test_hecke_genuine_fixture_matches_frozen_qexp(self):
        from research.heckefolds.hecke import hecke_matrix_s24, s24_basis
        basis = s24_basis(6)
        expected = [[[value % f.P for value in row] for row in hecke_matrix_s24(index, basis)]
                    for index in (2, 3)]
        self.assertEqual(e.hecke_spec()["operators"], expected)

    def test_public_plan_independent_of_all_assignments(self):
        program, _, _ = e.polynomial()
        baseline = f.plan(program)
        shape = f.compile_program(program)
        for x, y in ((0, 0), (13, 29), (f.P - 1, f.P - 1)):
            f.execute(shape, {"x": x}, {"y": y})
            self.assertEqual(f.plan(program), baseline)
        changed = copy.deepcopy(program)
        changed["nodes"][1]["visibility"] = "public"
        self.assertNotEqual(f.plan(changed)["shape_digest"], baseline["shape_digest"])

    def test_wire_sharing_and_canonical_program_roundtrip(self):
        builder = f.Builder()
        x = builder.input("x")
        self.assertEqual(builder.constant(9), builder.constant(9))
        self.assertEqual(builder.mul(x, x), builder.mul(x, x))
        builder.output("square", builder.mul(x, x))
        document = builder.program()
        shape = f.compile_program(document)
        self.assertEqual(shape, f.compile_program(f.canonical_bytes(document)))


class FoldTests(unittest.TestCase):
    def setUp(self):
        self.program, self.assignments, self.instances = e.polynomial()
        self.shape = f.compile_program(self.program)

    def verify(self, left, right, alpha, folded, term):
        expected_left = {"input:x": 3, "output:result": 52}
        expected_right = {"input:x": 5, "output:result": 126}
        return f.verify_fold(self.shape, left, right, alpha, folded, term, expected_left, expected_right)

    def test_cross_term_for_every_boundary_challenge(self):
        for alpha in (0, 1, 2, 3, 47, f.P - 1):
            left, right = self.instances[:2]
            folded, term = f.fold(self.shape, left, right, alpha)
            self.assertTrue(self.verify(left, right, alpha, folded, term))
            self.assertTrue(f.verify_relaxed(self.shape, folded))
            self.assertEqual(folded.u, (1 + alpha) % f.P)
            self.assertEqual(dict(folded.public)["input:x"], (3 + 5 * alpha) % f.P)
        self.assertNotEqual(f.cross_term(self.shape, *self.instances[:2]), (0, 0))

    def test_omitting_multiplication_cross_term_breaks_relation(self):
        folded, _ = f.fold(self.shape, *self.instances[:2], 7)
        broken = replace(folded, error=(0,) * len(folded.error))
        self.assertFalse(f.verify_relaxed(self.shape, broken))

    def test_nonzero_relaxed_error_requires_alpha_squared(self):
        left, _ = f.fold(self.shape, *self.instances[:2], 2)
        right, _ = f.fold(self.shape, self.instances[1], self.instances[2], 3)
        alpha = 7
        combined, term = f.fold(self.shape, left, right, alpha)
        self.assertTrue(f.verify_relaxed(self.shape, combined))
        wrong = tuple((a + alpha * t + alpha * b) % f.P
                      for a, t, b in zip(left.error, term, right.error))
        self.assertFalse(f.verify_relaxed(self.shape, replace(combined, error=wrong)))

    def test_same_size_different_program_rejected(self):
        changed = copy.deepcopy(self.program)
        changed["nodes"][2]["op"] = "add"
        other_shape = f.compile_program(changed)
        other = f.execute(other_shape, {"x": 3}, {"y": 7})
        self.assertEqual(other_shape.variables, self.shape.variables)
        self.assertEqual(len(other_shape.rows), len(self.shape.rows))
        with self.assertRaises(ValueError):
            f.fold(self.shape, self.instances[0], other, 7)

    def test_visibility_name_and_output_mapping_change_shape(self):
        for change in ("visibility", "name", "output_name", "output_wire"):
            changed = copy.deepcopy(self.program)
            if change == "visibility":
                changed["nodes"][1]["visibility"] = "public"
            elif change == "name":
                changed["nodes"][0]["name"] = "other"
            elif change == "output_name":
                changed["outputs"][0]["name"] = "other"
            else:
                changed["outputs"][0]["wire"] = 2
            self.assertNotEqual(f.compile_program(changed).shape_digest, self.shape.shape_digest)

    def test_fold_receipt_mutations_rejected(self):
        left, right = self.instances[:2]
        folded, term = f.fold(self.shape, left, right, 7)
        changed_term = list(term)
        changed_term[0] = (changed_term[0] + 1) % f.P
        self.assertFalse(self.verify(left, right, 7, folded, changed_term))
        self.assertFalse(self.verify(left, right, 8, folded, term))
        self.assertFalse(self.verify(left, right, 7, folded, term[:-1]))
        document = folded.document()
        document["shape_digest"] = "0" * 64
        with self.assertRaises(ValueError):
            f.parse_instance(self.shape, document)

    def test_fold_rejects_changed_expected_public_vector(self):
        left, right = self.instances[:2]
        folded, term = f.fold(self.shape, left, right, 7)
        self.assertFalse(f.verify_fold(self.shape, left, right, 7, folded, term,
                                      {"input:x": 4, "output:result": 52},
                                      {"input:x": 5, "output:result": 126}))
        self.assertFalse(f.verify_fold(self.shape, left, right, 7, folded, term, {}, {}))

    def test_instance_roundtrip_and_zero_u_case(self):
        folded, _ = f.fold(self.shape, *self.instances[:2], f.P - 1)
        self.assertEqual(folded.u, 0)
        self.assertTrue(f.verify_relaxed(self.shape, folded))
        self.assertEqual(f.parse_instance(self.shape, f.canonical_bytes(folded.document())), folded)
        self.assertFalse(f.verify_execution(self.shape, folded, {"x": (3 - 5) % f.P},
                                           {"result": (52 - 126) % f.P}))

    def test_chain_continuity_and_folding_are_separate_checks(self):
        program, assignments, instances = e.conditional_accumulator()
        shape = f.compile_program(program)
        public = [a[0] for a in assignments]
        expected = [{"next": value} for value in (8, 8, 33, 82)]
        self.assertTrue(f.verify_chain(shape, instances, public, expected, [("next", "state")]))
        folded, _ = f.fold_sequence(shape, instances, [7, 11, 13])
        self.assertTrue(f.verify_relaxed(shape, folded))
        altered_public = copy.deepcopy(public)
        altered_public[2]["state"] = 999
        altered_instances = list(instances)
        altered_instances[2] = f.execute(shape, altered_public[2], assignments[2][1])
        altered_expected = copy.deepcopy(expected)
        altered_expected[2]["next"] = 1024
        self.assertTrue(f.verify_relaxed(shape, f.fold_sequence(shape, altered_instances, [7, 11, 13])[0]))
        self.assertFalse(f.verify_chain(shape, altered_instances, altered_public, altered_expected, [("next", "state")]))

    def test_one_instance_sequence_validated(self):
        self.assertEqual(f.fold_sequence(self.shape, self.instances[:1], []), (self.instances[0], ()))
        with self.assertRaises(ValueError):
            f.fold_sequence(self.shape, [], [])
        with self.assertRaises(ValueError):
            f.fold_sequence(self.shape, self.instances, [1])


class MalformedTests(unittest.TestCase):
    def setUp(self):
        self.program, _, self.instances = e.polynomial()

    def test_strict_program_schema_and_topological_order(self):
        mutations = []
        for key, value in (("schema", "wrong"), ("field", 17), ("extra", 1)):
            item = copy.deepcopy(self.program)
            item[key] = value
            mutations.append(item)
        for key, value in (("left", 2), ("right", -1), ("left", True), ("op", "hint")):
            item = copy.deepcopy(self.program)
            item["nodes"][2][key] = value
            mutations.append(item)
        item = copy.deepcopy(self.program)
        item["nodes"][1]["name"] = "x"
        mutations.append(item)
        item = copy.deepcopy(self.program)
        item["outputs"][0]["wire"] = 999
        mutations.append(item)
        for item in mutations:
            with self.assertRaises(ValueError):
                f.compile_program(item)

    def test_bounds_and_json_duplicates(self):
        with self.assertRaises(ValueError):
            f.compile_program(b" " * (f.MAX_BYTES + 1))
        for malformed in ('{"x":1,"x":2}', '{"x":NaN}', '[' * 10000):
            with self.assertRaises(ValueError):
                f.read_json(malformed)
        item = copy.deepcopy(self.program)
        item["nodes"] = [{"op": "constant", "value": 0}] * (f.MAX_NODES + 1)
        with self.assertRaises(ValueError):
            f.compile_program(item)

    def test_noncanonical_field_and_assignment_rejected(self):
        shape = f.compile_program(self.program)
        for value in (True, -1, f.P, 1.0, "1"):
            with self.assertRaises(ValueError):
                f.execute(shape, {"x": value}, {"y": 7})
            with self.assertRaises(ValueError):
                f.fold(shape, *self.instances[:2], value)
        for public, private in (({}, {"y": 7}), ({"x": 3, "z": 4}, {"y": 7}), ({"x": 3}, {"y": 7, "x": 3})):
            with self.assertRaises(ValueError):
                f.execute(shape, public, private)

    def test_instance_shape_and_dimensions(self):
        shape = f.compile_program(self.program)
        for key, value in (("u", True), ("z", [1]), ("error", [0]), ("schema", "wrong"), ("public", {})):
            document = self.instances[0].document()
            document[key] = value
            with self.assertRaises(ValueError):
                f.parse_instance(shape, document)

    def test_builtin_rejects_bad_public_inputs(self):
        builder = f.Builder()
        trace = [[builder.input(f"x{i}")] for i in range(3)]
        for operators, schedule, coefficients in (([[[1]]], [1], [0]), ([[[1]]], [0], []),
                                                    ([[[f.P]]], [0], [0]), ([[[1, 2]]], [0], [0])):
            with self.assertRaises(ValueError):
                f.hecke_trace(builder, operators, schedule, coefficients, trace)


if __name__ == "__main__":
    unittest.main()
