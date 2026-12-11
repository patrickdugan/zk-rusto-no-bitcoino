import copy
import random
import unittest

from ramzk02 import sigma as s


class SigmaTests(unittest.TestCase):
    def setUp(self):
        self.rng = random.Random(2026121102)

    def test_native_group_known_base_and_identity(self):
        self.assertEqual(s.G.hex(), "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76")
        self.assertEqual(s.canonical_point(s.IDENTITY), s.IDENTITY)
        self.assertEqual(s.scale(0, s.G), s.IDENTITY)
        self.assertEqual(s.scale(s.L, s.H), s.IDENTITY)
        self.assertEqual(s.scale(7, s.IDENTITY), s.IDENTITY)
        self.assertEqual(s.add(s.G, s.IDENTITY), s.G)
        self.assertEqual(s.sub(s.G, s.G), s.IDENTITY)
        self.assertNotIn(s.H, (s.G, s.IDENTITY))

    def test_commitment_homomorphism_and_negative_values(self):
        for a, b in ((-13, 19), (0, 0), (2**32, -2**32)):
            ra, rb = s.scalar(self.rng), s.scalar(self.rng)
            self.assertEqual(s.add(s.commit(a, ra), s.commit(b, rb)), s.commit(a + b, (ra + rb) % s.L))
            self.assertEqual(s.scale(-3, s.commit(a, ra)), s.commit(-3 * a, -3 * ra % s.L))

    def test_strict_point_and_scalar_parsers(self):
        for point in (b"", bytes(31), bytes(33), b"\xff" * 32, "00" * 32, bytearray(32)):
            with self.assertRaises(ValueError):
                s.canonical_point(point)
        for value in (-1, s.L, True, 1.0, "1", None):
            with self.assertRaises(ValueError):
                s.canonical_scalar(value)
        self.assertEqual(s.canonical_scalar(0), 0)
        self.assertEqual(s.canonical_scalar(s.L - 1), s.L - 1)

    def test_product_completeness_and_mutations(self):
        for a in (-7, 0, 13):
            for b in (-11, 0, 19):
                ra, rb, rz = [s.scalar(self.rng) for _ in range(3)]
                ca, cb, cz = s.commit(a, ra), s.commit(b, rb), s.commit(a * b, rz)
                first, state = s.mul_first(a, ra, cb, rb, rz, self.rng)
                response = s.mul_respond(state, 17)
                self.assertTrue(s.mul_verify(ca, cb, cz, first, 17, response))
                self.assertFalse(s.mul_verify(ca, cb, s.add(cz, s.G), first, 17, response))
                self.assertFalse(s.mul_verify(ca, cb, cz, {**first, "T1": s.add(first["T1"], s.G)}, 17, response))
                self.assertFalse(s.mul_verify(ca, cb, cz, first, 17, {**response, "u": response["u"] + s.L}))
                self.assertFalse(s.mul_verify(ca, cb, cz, first, 17, {**response, "extra": 0}))

    def test_product_special_soundness_extraction(self):
        a, b, ra, rb, rz = 13, -17, 19, 23, 29
        cb = s.commit(b, rb)
        first, state = s.mul_first(a, ra, cb, rb, rz, self.rng)
        # Explicitly cloned state models the extractor's rewind experiment.
        one, two = s.mul_respond(copy.deepcopy(state), 31), s.mul_respond(copy.deepcopy(state), 37)
        inv = pow(31 - 37, -1, s.L)
        av = (one["u"] - two["u"]) * inv % s.L
        rv = (one["v"] - two["v"]) * inv % s.L
        tv = (one["w"] - two["w"]) * inv % s.L
        self.assertEqual(av, a)
        self.assertEqual(rv, ra)
        self.assertEqual(s.add(s.scale(av, cb), s.scale(tv, s.H)), s.commit(a * b, rz))

    def test_linear_relation_and_extraction(self):
        values, blinds, coeffs = [-3, 7, 9], [11, 13, 17], [2, -5, 3]
        target = sum(a * b for a, b in zip(values, coeffs))
        point = s.linear_combination([s.commit(x, r) for x, r in zip(values, blinds)], coeffs, target)
        blind = sum(a * b for a, b in zip(blinds, coeffs)) % s.L
        first, state = s.linear_first(blind, self.rng)
        left = s.linear_respond(copy.deepcopy(state), 41)
        right = s.linear_respond(copy.deepcopy(state), 43)
        self.assertTrue(s.linear_verify(point, first, 41, left))
        self.assertFalse(s.linear_verify(s.add(point, s.G), first, 41, left))
        extracted = (left["s"] - right["s"]) * pow(41 - 43, -1, s.L) % s.L
        self.assertEqual(extracted, blind)

    def test_bit_or_completeness_mutations_and_extraction(self):
        for bit in (0, 1):
            blind = s.scalar(self.rng)
            B = s.commit(bit, blind)
            first, state = s.bit_first(bit, blind, self.rng)
            one, two = s.bit_respond(copy.deepcopy(state), 47), s.bit_respond(copy.deepcopy(state), 53)
            self.assertTrue(s.bit_verify(B, first, 47, one))
            self.assertFalse(s.bit_verify(B, first, 47, {**one, "c0": (one["c0"] + 1) % s.L}))
            c, response = "c" + str(bit), "s" + str(bit)
            extracted = (one[response] - two[response]) * pow(one[c] - two[c], -1, s.L) % s.L
            self.assertEqual(extracted, blind)

    def test_every_four_bit_signed_value(self):
        for value in range(-8, 8):
            blind = s.scalar(self.rng)
            first, state = s.range_first(value, blind, 4, self.rng)
            self.assertEqual(sum((1 << i) * bit for i, bit in enumerate(state.bits)), value + 8)
            self.assertEqual(sum((1 << i) * r for i, r in enumerate(state.blindings)) % s.L, blind)
            response = s.range_respond(state, 59)
            self.assertTrue(s.range_verify(s.commit(value, blind), 4, first, 59, response))
            self.assertFalse(s.range_verify(s.commit(value + 1, blind), 4, first, 59, response))

    def test_range_boundaries_linkage_and_schema(self):
        for bits in (1, 16, 64):
            shift = 1 << (bits - 1)
            for value in (-shift, shift - 1):
                blind = s.scalar(self.rng)
                first, state = s.range_first(value, blind, bits, self.rng)
                response = s.range_respond(state, 61)
                self.assertTrue(s.range_verify(s.commit(value, blind), bits, first, 61, response))
            for value in (-shift - 1, shift):
                with self.assertRaises(ValueError):
                    s.range_first(value, 7, bits, self.rng)
        first, state = s.range_first(3, 7, 4, self.rng)
        response = s.range_respond(state, 67)
        C = s.commit(3, 7)
        for bad in ({**first, "bits": first["bits"][:-1]}, {**first, "or": []},
                    {**first, "bits": (b"\xff" * 32,) + first["bits"][1:]},
                    {**first, "bits": (s.add(first["bits"][0], s.G),) + first["bits"][1:]},
                    {**first, "extra": 0}):
            self.assertFalse(s.range_verify(C, 4, bad, 67, response))
        for bits in (0, 65, True, 4.0):
            self.assertFalse(s.range_verify(C, bits, first, 67, response))

    def test_signed_residue_link_from_range_top_bit(self):
        p = 65521
        for value in (-32768, -1, 0, 32767):
            blind = s.scalar(self.rng)
            first, state = s.range_first(value, blind, 16, self.rng)
            C = s.commit(value, blind)
            derived = s.sub(s.add(C, s.scale(p, s.G)), s.scale(p, first["bits"][-1]))
            derived_blind = (blind - p * state.blindings[-1]) % s.L
            self.assertEqual(derived, s.commit(value % p, derived_blind))

    def test_fixed_challenge_simulators_accept(self):
        ca, cb, cz = s.commit(13, 19), s.commit(17, 23), s.commit(-999, 29)
        # The product relation is deliberately false under these openings.
        # A prescribed challenge still permits a simulated transcript, which
        # demonstrates why verifier timing is part of the protocol.
        first, response = s.mul_simulate(ca, cb, cz, 71, self.rng)
        self.assertTrue(s.mul_verify(ca, cb, cz, first, 71, response))
        linear, lr = s.linear_simulate(ca, 71, self.rng)
        self.assertTrue(s.linear_verify(ca, linear, 71, lr))
        bits, br = s.bit_simulate(ca, 71, self.rng)
        self.assertTrue(s.bit_verify(ca, bits, 71, br))
        rf, rr = s.range_simulate(ca, 4, 71, self.rng)
        self.assertTrue(s.range_verify(ca, 4, rf, 71, rr))

    def test_nonce_states_are_one_use(self):
        constructors = [
            (lambda: s.mul_first(2, 3, s.commit(5, 7), 7, 11, self.rng), s.mul_respond),
            (lambda: s.linear_first(3, self.rng), s.linear_respond),
            (lambda: s.bit_first(1, 3, self.rng), s.bit_respond),
            (lambda: s.range_first(2, 3, 4, self.rng), s.range_respond)]
        for construct, respond in constructors:
            _, state = construct()
            respond(state, 73)
            with self.assertRaises(ValueError):
                respond(state, 79)

    def test_public_encoding_is_typed_and_rejects_secret_state(self):
        candidates = [b"12", "12", 12, [12], {"bytes": "3132"}, True, None]
        self.assertEqual(len({s.encode_public(x) for x in candidates}), len(candidates))
        _, state = s.range_first(3, 5, 4, self.rng)
        with self.assertRaises(TypeError):
            s.encode_public(state)
        with self.assertRaises(ValueError):
            s.encode_public({0: 1})

    def test_operation_meter_and_receipt(self):
        s.reset_counts()
        s.add(s.G, s.H)
        s.scale(7, s.H)
        counts = s.counts()
        self.assertEqual(counts["crypto_core_ristretto255_add"], 1)
        self.assertEqual(counts["crypto_scalarmult_ristretto255"], 1)
        self.assertEqual(counts["native_point_validation"], 3)
        receipt = s.run_experiment()
        self.assertTrue(receipt["honest_accepted"])
        self.assertTrue(all(receipt["mutation_rejections"].values()))
        self.assertTrue(all(receipt["simulator_acceptances"].values()))
        self.assertFalse(receipt["post_quantum"])


if __name__ == "__main__":
    unittest.main()
