"""Self-contained RegVM-04 SHA-256 vs Poseidon2 frontier checks for zk-rusto-no-bitcoino."""
from __future__ import annotations

import unittest

M31_P = (1 << 31) - 1
KOALABEAR_P = (1 << 31) - (1 << 24) + 1
BABYBEAR_P = (1 << 31) - (1 << 27) + 1
GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1


def verify_quotient_mul(a: int, b: int, q: int, r: int, p: int) -> bool:
    """Exact witness-quotient check proved sound in REGVM-04 VerifierFrontier.lean."""
    return 0 <= a < p and 0 <= b < p and 0 <= r < p and a * b == q * p + r


def required_annex_bytes(charged_work: int, natural_witness_bytes: int) -> int:
    allowance = 571 + natural_witness_bytes
    if charged_work <= allowance:
        return 0
    deficit = charged_work - allowance
    a = max(1, deficit - 5)
    while True:
        cs_len = 1 if a < 253 else (3 if a <= 0xFFFF else 5)
        if a + cs_len >= deficit:
            return a
        a += 1


class TestZkRustoRegVMFrontier(unittest.TestCase):
    def test_all_four_prime_fields_quotient_soundness(self) -> None:
        for p in (M31_P, KOALABEAR_P, BABYBEAR_P, GOLDILOCKS_P):
            a, b = p - 3, p - 7
            q, r = divmod(a * b, p)
            self.assertTrue(verify_quotient_mul(a, b, q, r, p))
            self.assertFalse(verify_quotient_mul(a, b, q, (r + 1) % p, p))
            self.assertFalse(verify_quotient_mul(a, b, q - 1, r + p, p))

    def test_annex_padding_matches_measured_kernels(self) -> None:
        # FRI Q=32 self-funds (4,581 work <= 571 + 11,672 witness -> 0 annex!)
        self.assertEqual(required_annex_bytes(4_581, 11_672), 0)
        # WHIR v12 Q16 self-funds (3,654 work <= 571 + 6,663 witness -> 0 annex!)
        self.assertEqual(required_annex_bytes(3_654, 6_663), 0)
        # Sumcheck v20 needs exact 708-byte annex (2,209 work vs 571 + 927 natural witness)
        self.assertEqual(required_annex_bytes(2_209, 927), 708)

    def test_poseidon2_cliff_exceeds_block_ceiling(self) -> None:
        p2_perm_work = 12_245
        path_level_work = 3.12
        self.assertGreater(p2_perm_work / path_level_work, 3_900)
        self.assertGreater(1_201 * p2_perm_work, 13_632_876)


if __name__ == "__main__":
    unittest.main()
