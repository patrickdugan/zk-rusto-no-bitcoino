import copy
import random
import unittest

from ramzk02 import sigma as s
from ramzk02 import private_matrix as p


class FixedChallenges:
    """Explicit test fixture. Its outputs deliberately lack unpredictability."""
    def __init__(self, values):
        self.values = iter(values)

    def randrange(self, modulus):
        value = next(self.values)
        assert 0 <= value < modulus
        return value


class PrivateMatrixTests(unittest.TestCase):
    A = [[1, -2], [3, 4]]
    B = [[5, 6], [-7, 7]]
    C = [[19, -8], [-13, 46]]

    def pair(self, mode="direct", C=None, verifier_rng=None):
        verifier = p.Verifier(self.C if C is None else C, mode=mode, input_bits=4,
                              fixture_rng=random.Random(17) if verifier_rng is None else verifier_rng)
        prover = p.Prover(self.A, self.B, verifier.statement, fixture_rng=random.Random(19))
        return prover, verifier

    def arithmetic(self, mode="direct", C=None, verifier_rng=None):
        prover, verifier = self.pair(mode, C, verifier_rng)
        first = prover.input_first()
        challenge = verifier.begin(first)
        response = prover.input_response(challenge)
        vectors = verifier.accept_ranges(response)
        self.assertIsNotNone(vectors)
        arithmetic = prover.arithmetic_first(vectors)
        return prover, verifier, arithmetic

    def test_all_modes_complete_and_have_expected_cost(self):
        rows = [p.execute(self.A, self.B, self.C, mode, input_bits=4, fixture_seed=17)
                for mode in ("direct", "field", "crt")]
        self.assertTrue(all(row["accepted"] for row in rows))
        self.assertEqual([row["component_counts"]["multiplication_proofs"] for row in rows], [8, 4, 44])
        self.assertEqual([row["component_counts"]["linear_proofs"] for row in rows], [4, 2, 44])
        self.assertEqual(len({row["input_commitment_digest"] for row in rows}), 1)
        self.assertTrue(all(row["verifier_native_calls"]["crypto_scalarmult_ristretto255"] > 0 for row in rows))

    def test_false_public_product_rejected_by_all_modes(self):
        false_C = copy.deepcopy(self.C)
        false_C[0][0] += 1
        for mode in ("direct", "field", "crt"):
            row = p.execute(self.A, self.B, false_C, mode, input_bits=4, fixture_seed=29)
            self.assertFalse(row["accepted"], mode)

    def test_input_commitment_mutation_rejected_before_vectors(self):
        prover, verifier = self.pair()
        first = prover.input_first()
        first["commitments"]["A_0_0"] = s.add(first["commitments"]["A_0_0"], s.G)
        challenge = verifier.begin(first)
        self.assertIsNone(verifier.accept_ranges(prover.input_response(challenge)))
        self.assertEqual(verifier.stage, "rejected")
        with self.assertRaises(ValueError):
            verifier.arithmetic_challenge({})

    def test_range_response_mutation_rejected_before_vectors(self):
        prover, verifier = self.pair()
        challenge = verifier.begin(prover.input_first())
        response = prover.input_response(challenge)
        bit = response["ranges"]["A_0_0"]["or"][0]
        bit["s0"] = (bit["s0"] + 1) % s.L
        self.assertIsNone(verifier.accept_ranges(response))

    def test_received_first_messages_are_frozen(self):
        prover, verifier = self.pair("crt")
        first = prover.input_first()
        challenge = verifier.begin(first)
        first["commitments"]["A_0_0"] = s.G
        first["ranges"]["A_0_0"]["or"][0]["T0"] = s.H
        vectors = verifier.accept_ranges(prover.input_response(challenge))
        self.assertIsNotNone(vectors)
        arithmetic = prover.arithmetic_first(vectors)
        challenge = verifier.arithmetic_challenge(arithmetic)
        arithmetic["aux"][next(iter(arithmetic["aux"]))] = s.G
        arithmetic["multiplication"][0]["T1"] = s.H
        arithmetic["ranges"].clear()
        self.assertTrue(verifier.finish(prover.arithmetic_response(challenge)))

    def test_public_settings_are_frozen(self):
        C = copy.deepcopy(self.C)
        verifier = p.Verifier(C, mode="crt", input_bits=4)
        original = verifier.statement
        C[0][0] += 1
        exposed = verifier.statement
        exposed["mode"] = "field"
        exposed["primes"] = ()
        self.assertEqual(verifier.statement, original)

    def test_external_input_anchor(self):
        prover, source = self.pair()
        first = prover.input_first()
        anchor = p.input_digest(first["commitments"], 2, 4)
        verifier = p.Verifier(self.C, "direct", 4, expected_input_digest=anchor,
                              fixture_rng=random.Random(17))
        verifier.begin(first)
        self.assertEqual(verifier.commitment_digest, anchor)
        wrong = p.Verifier(self.C, "direct", 4, expected_input_digest="0" * 64)
        with self.assertRaises(ValueError):
            wrong.begin(first)
        with self.assertRaises(ValueError):
            p.Verifier(self.C, "direct", 4, expected_input_digest="bad")

    def test_context_mode_and_prime_schedule_mutations(self):
        prover, verifier = self.pair("crt")
        first = prover.input_first()
        bad = copy.deepcopy(first)
        bad["context"] = "0" * 64
        with self.assertRaises(ValueError):
            verifier.begin(bad)
        altered_mode = p.Verifier(self.C, "field", 4)
        with self.assertRaises(ValueError):
            altered_mode.begin(first)
        reordered = p.Verifier(self.C, "crt", 4, primes=tuple(reversed(p.PRIMES_11)))
        with self.assertRaises(ValueError):
            reordered.begin(first)
        e = verifier.begin(first)
        vectors = verifier.accept_ranges(prover.input_response(e))
        bad = copy.deepcopy(vectors)
        bad["mode"] = "field"
        with self.assertRaises(ValueError):
            prover.arithmetic_first(bad)
        bad = copy.deepcopy(vectors)
        bad["vectors"] = bad["vectors"][:-1]
        with self.assertRaises(ValueError):
            prover.arithmetic_first(bad)

    def test_missing_ranges_auxiliaries_and_shard_proofs_rejected(self):
        prover, verifier = self.pair("crt")
        first = prover.input_first()
        bad = copy.deepcopy(first)
        bad["ranges"].pop("A_0_0")
        with self.assertRaises(ValueError):
            verifier.begin(bad)
        e = verifier.begin(first)
        vectors = verifier.accept_ranges(prover.input_response(e))
        arithmetic = prover.arithmetic_first(vectors)
        for kind in ("aux", "ranges", "multiplication", "linear"):
            bad = copy.deepcopy(arithmetic)
            if type(bad[kind]) is dict:
                bad[kind].pop(next(iter(bad[kind])))
            else:
                bad[kind] = bad[kind][:-1]
            with self.assertRaises(ValueError):
                verifier.arithmetic_challenge(bad)
        e = verifier.arithmetic_challenge(arithmetic)
        response = prover.arithmetic_response(e)
        bad = copy.deepcopy(response)
        bad["ranges"].pop(next(iter(bad["ranges"])))
        with self.assertRaises(ValueError):
            verifier.finish(bad)
        self.assertTrue(verifier.finish(response))

    def test_auxiliary_commitment_and_scalar_mutations(self):
        prover, verifier, arithmetic = self.arithmetic()
        name = next(iter(arithmetic["aux"]))
        arithmetic["aux"][name] = s.add(arithmetic["aux"][name], s.G)
        e = verifier.arithmetic_challenge(arithmetic)
        self.assertFalse(verifier.finish(prover.arithmetic_response(e)))
        prover, verifier, arithmetic = self.arithmetic()
        e = verifier.arithmetic_challenge(arithmetic)
        response = prover.arithmetic_response(e)
        response["multiplication"][0]["u"] = (response["multiplication"][0]["u"] + 1) % s.L
        self.assertFalse(verifier.finish(response))

    def test_noncanonical_scalars_points_and_schema_rejected(self):
        prover, verifier = self.pair()
        first = prover.input_first()
        for point in (b"\xff" * 32, bytearray(32), bytes(31)):
            bad = copy.deepcopy(first)
            bad["commitments"]["A_0_0"] = point
            with self.assertRaises(ValueError):
                verifier.begin(bad)
        e = verifier.begin(first)
        response = prover.input_response(e)
        for value in (True, -1, s.L):
            bad = copy.deepcopy(response)
            bad["ranges"]["A_0_0"]["or"][0]["s0"] = value
            with self.assertRaises(ValueError):
                verifier.accept_ranges(bad)
        with self.assertRaises(ValueError):
            verifier.accept_ranges({**response, "plan": {}})

    def test_stage_order_and_one_use_states(self):
        prover, verifier = self.pair()
        with self.assertRaises(ValueError):
            verifier.accept_ranges({})
        with self.assertRaises(ValueError):
            prover.arithmetic_first({})
        e = verifier.begin(prover.input_first())
        with self.assertRaises(ValueError):
            verifier.begin({})
        response = prover.input_response(e)
        with self.assertRaises(ValueError):
            prover.input_response(e + 1)
        vectors = verifier.accept_ranges(response)
        arithmetic = prover.arithmetic_first(vectors)
        e = verifier.arithmetic_challenge(arithmetic)
        response = prover.arithmetic_response(e)
        with self.assertRaises(ValueError):
            prover.arithmetic_response(e + 1)
        self.assertTrue(verifier.finish(response))
        with self.assertRaises(ValueError):
            verifier.finish(response)

    def test_replay_against_fresh_input_challenge_rejected(self):
        prover, one = self.pair(verifier_rng=FixedChallenges([3]))
        two = p.Verifier(self.C, "direct", 4, fixture_rng=FixedChallenges([5]))
        first = prover.input_first()
        e = one.begin(first)
        self.assertNotEqual(e, two.begin(first))
        response = prover.input_response(e)
        self.assertIsNone(two.accept_ranges(response))

    def test_replay_against_fresh_arithmetic_challenge_rejected(self):
        prover, one = self.pair(verifier_rng=FixedChallenges([3, 5]))
        two = p.Verifier(self.C, "direct", 4, fixture_rng=FixedChallenges([3, 7]))
        first = prover.input_first()
        self.assertEqual(one.begin(first), two.begin(first))
        response = prover.input_response(3)
        vectors = one.accept_ranges(response)
        self.assertEqual(vectors, two.accept_ranges(response))
        arithmetic = prover.arithmetic_first(vectors)
        self.assertEqual(one.arithmetic_challenge(arithmetic), 5)
        self.assertEqual(two.arithmetic_challenge(arithmetic), 7)
        response = prover.arithmetic_response(5)
        self.assertTrue(one.finish(response))
        self.assertFalse(two.finish(response))

    def test_zero_arithmetic_challenge_demonstrates_knowledge_error(self):
        false_C = copy.deepcopy(self.C)
        false_C[0][0] += 1
        prover, verifier, arithmetic = self.arithmetic(C=false_C, verifier_rng=FixedChallenges([3, 0]))
        e = verifier.arithmetic_challenge(arithmetic)
        self.assertEqual(e, 0)
        self.assertTrue(verifier.finish(prover.arithmetic_response(e)))

    def test_canonical_residue_complement_binds_false_opening(self):
        prime, bits, blind = 65521, 16, 79
        plan = {"auxiliary_names": ["V"], "ranges": {"V": {
            "kind": "canonical", "bits": bits, "upper_exclusive": prime}}}
        specs = p._aux_ranges(plan)
        # v=p fits the lower 16-bit interval; its complement equals -1.
        commitments = {"V": s.commit(prime, blind)}
        lower = specs["V:lower"]
        first, state = s.range_first(prime - 32768, blind, bits, random.Random(23))
        self.assertTrue(s.range_verify(p._range_point(commitments, lower), bits, first, 17, s.range_respond(state, 17)))
        complement = specs["V:complement"]
        first, state = s.range_first(-32768, -blind % s.L, bits, random.Random(23))
        self.assertFalse(s.range_verify(p._range_point(commitments, complement), bits, first, 17, s.range_respond(state, 17)))

    def test_parameter_bounds_and_real_randomness_default(self):
        for settings in ({"mode": "bad"}, {"input_bits": 17}, {"input_bits": True},
                         {"primes": (65521,)}, {"primes": p.PRIMES_11 + (65407,)},
                         {"algebraic_target_bits": 129}):
            with self.assertRaises(ValueError):
                p.Verifier(self.C, **settings)
        with self.assertRaises(ValueError):
            p.Verifier([[0] * 5 for _ in range(5)])
        verifier = p.Verifier([[1]], "direct", 2)
        self.assertIsNone(verifier._rng)
        prover = p.Prover([[1]], [[1]], verifier.statement)
        self.assertIsNone(prover._rng)
        first = prover.input_first()
        e = verifier.begin(first)
        self.assertTrue(0 <= e < s.L)

    def test_deterministic_receipt_is_reproducible(self):
        one = p.execute(self.A, self.B, self.C, "field", input_bits=4, fixture_seed=101)
        two = p.execute(self.A, self.B, self.C, "field", input_bits=4, fixture_seed=101)
        self.assertEqual(one, two)
        self.assertNotIn("A", one)
        self.assertNotIn("B", one)
        self.assertEqual(len(one["transcript_sha256"]), 64)

    def test_four_by_four_full_crt_capacity(self):
        A = [[(i * 7 - j * 3) for j in range(4)] for i in range(4)]
        B = [[(i * 5 + j * 2 - 9) for j in range(4)] for i in range(4)]
        row = p.execute(A, B, p._matmul(A, B), "crt", 16, fixture_seed=31)
        self.assertTrue(row["accepted"])
        self.assertEqual(row["component_counts"]["auxiliary_commitments"], 308)
        self.assertEqual(row["component_counts"]["total_bit_or_proofs"], 3592)

    def test_receipt_adversarial_controls(self):
        checks = p.adversarial_checks()
        self.assertGreaterEqual(len(checks), 15)
        self.assertTrue(all(checks.values()))


if __name__ == "__main__":
    unittest.main()
