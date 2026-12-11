import hashlib
import itertools
import random
import unittest

from research.heckefolds.hf04 import keccak_reference as k
from research.heckefolds.hf04 import reference as r


def example(d=2, n=3, seed=7):
    rng = random.Random(seed)
    statement = {
        "label": "oracle-fixture",
        "operators": [[[str(rng.randrange(r.P)) for _ in range(d)] for _ in range(d)] for _ in range(3)],
        "schedule": [2 if i % 2 else 0 for i in range(n)],
        "b": [str(rng.randrange(r.P)) for _ in range(n)],
        "initial0": [str(i + 1) for i in range(d)],
        "initial1": [str(i + 3) for i in range(d)],
        "terminal": [str(i + 7) for i in range(d)],
    }
    draw = lambda: [rng.randrange(r.P) for _ in range(3)]
    N = (1 << (n + 1).bit_length()) * d
    challenges = {"rho": draw(), "projection": [draw() for _ in range(d)],
                  "boundary": [draw() for _ in range(3*d)],
                  "point": [draw() for _ in range(N.bit_length()-1)]}
    return statement, challenges


class ExtensionReferenceTests(unittest.TestCase):
    def test_cubic_relation_and_high_limbs(self):
        u = (0, 1, 0)
        self.assertEqual(r.mul(r.mul(u, u), u), (2, 0, 0))
        self.assertEqual(r.mul((r.P-1,)*3, (r.P-1,)*3), (5, 4, 3))
        self.assertEqual(r.add((r.P-1,)*3, r.ONE), (0, r.P-1, r.P-1))

    def test_dense_structured_general_b_noncommuting_and_remapped_schedule(self):
        checked = 0
        for d, n, seed in itertools.product((1, 2, 4), (1, 2, 3, 5), range(4)):
            statement, challenges = example(d, n, seed)
            for rho in (challenges["rho"], list(r.ZERO), list(r.ONE)):
                challenges["rho"] = rho
                expected, encoded, data = r.evaluate(statement, challenges)
                K = len(data["adjoints"])
                self.assertEqual(len(encoded["dense"]), 138 + 48 * data["N"])
                self.assertEqual(len(encoded["structured"]), 292 + 24*d*(K+4) + 8*K + 16*n)
                self.assertEqual(expected["dense_claims_sha256"], hashlib.sha256(encoded["dense"]).hexdigest())
                checked += 1
        self.assertEqual(checked, 144)

    def test_boolean_points_select_coefficients_and_padding(self):
        statement, challenges = example(2, 3)
        data = r.parse(statement, challenges)
        dense = r.dense_forms(data)
        for index in range(data["N"]):
            challenges["point"] = [list(r.ONE if index >> bit & 1 else r.ZERO)
                                   for bit in reversed(range(data["N"].bit_length()-1))]
            result, _, _ = r.evaluate(statement, challenges)
            self.assertEqual(tuple(result["residual_mle"]), dense[0][index])
            self.assertEqual(tuple(result["boundary_mle"]), dense[1][index])
        self.assertEqual(dense[0][(data["n"]+2)*data["d"]:], [r.ZERO]*6)

    def test_strict_extension_input_boundaries(self):
        for bad in ((r.P, 0, 0), (-1, 0, 0), (True, 0, 0), (1, 2), (1, 2, 3, 4)):
            with self.assertRaises(ValueError):
                r.ext(bad)

    def test_canonical_little_endian_extension_encoding(self):
        value = (1, 0x123456789ABCDEF, r.P-1)
        self.assertEqual(r.encode_ext(value).hex(), "0100000000000000efcdab896745230100000000ffffffff")


class SpongeReferenceTests(unittest.TestCase):
    def test_rfc9861_turboshake128_vectors(self):
        # RFC 9861 section 5.1, D=0x1f; independently published known answers.
        self.assertEqual(k.turbo(b"", 64).hex(),
            "1e415f1c5983aff2169217277d17bb538cd945a397ddec541f1ce41af2c1b74c"
            "3e8ccae2a4dae56c84a04c2385c03c15e8193bdf58737363321691c05462c8df")
        self.assertEqual(k.turbo(bytes(range(17)), 32).hex(),
            "9c97d036a3bac819db70ede0ca554ec6e4c2a1a4ffbfd9ec269ca6a111161233")
        self.assertEqual(k.turbo(b"", 10032)[-32:].hex(),
            "a3b9b0385900ce761f22aed548e754da10a5242d62e8c658e3f3a923a7555607")

    def test_24_round_permutation_against_hashlib(self):
        for size in (0, 1, 135, 136, 137, 168, 500):
            message = bytes(i % 251 for i in range(size))
            state, cursor = k.absorb([0]*25, 0, message, rate=136, rounds=24)
            self.assertEqual(k.squeeze(state, cursor, 32, rate=136, rounds=24, delimiter=6),
                             hashlib.sha3_256(message).digest())

    def test_retained_state_and_block_boundaries(self):
        for cursor, size in itertools.product((0, 1, 47, 167), (0, 1, 167, 168, 169, 336)):
            prefix = bytes((i * 17 + 1) % 256 for i in range(168 + cursor))
            message = bytes((i * 13 + 9) % 256 for i in range(size))
            state, actual_cursor = k.absorb([0]*25, 0, prefix)
            self.assertEqual(actual_cursor, cursor)
            raw = b"".join(word.to_bytes(8, "little") for word in state).hex()
            # Drawing arbitrary earlier output leaves the retained state intact.
            k.squeeze(state, cursor, 7800)
            self.assertEqual(k.transition(raw, cursor, message), k.turbo(prefix + message))
            self.assertEqual(k.permutation_count(cursor, size), (cursor + size)//168 + 1)

    def test_draft_session_initialization_vectors(self):
        # draft-irtf-cfrg-fiat-shamir-04, C.1.2. init pads 32-byte ID to rate.
        prefix = bytes(range(32)) + bytes(136)
        self.assertEqual(k.turbo(prefix, 32).hex(),
            "7ad8a3af35a3083c055e4a953ff001cdd9eeb1198f4be7a3a9ec5a209434619b")
        self.assertEqual(k.turbo(prefix+b"hello world", 64).hex(),
            "8b804d7a8c524c242a94e86f7ddfec329d90e29c1f584a98812e63029a0bdb07"
            "5b12c545bf9e2aa17c88673b6d9df4b08e728dc47f7d7094cee59a0d7d989634")


if __name__ == "__main__":
    unittest.main()
