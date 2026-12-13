"""Unit and real-public-Signet-fixture tests for BIP-325 Signet header continuity."""

import json
import unittest
from pathlib import Path

from signet_headers import (
    SIGNET_GENESIS_DISPLAY,
    SIGNET_LIMIT_BITS,
    SignetHeader,
    extract_bip325_commitment,
    genesis,
    hash256,
    replay,
    verify_merkle_inclusion,
)

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
TESTNET4_BIN = HERE.parent / "bitvm3-nova" / "m12" / "fixtures" / "testnet4-headers-0-80.bin"


class SignetHeadersTests(unittest.TestCase):
    def test_real_public_signet_genesis_prefix_and_partition_agreement(self):
        raw = bytes.fromhex((FIXTURES / "signet-genesis-0-4.hex").read_text(encoding="utf-8").strip())
        self.assertEqual(len(raw), 5 * 80)
        states = [replay(raw, b) for b in (1, 2, 4, 64)]
        self.assertTrue(all(s == states[0] for s in states))
        s = states[0]
        self.assertEqual(s.height, 4)
        self.assertEqual(len(s.encode()), 161)
        self.assertTrue(s.encode().startswith(b"SGHDRCP1"))
        self.assertEqual(s.period_bits, SIGNET_LIMIT_BITS)
        self.assertEqual(s.chainwork, 5 * 4_838_420)

    def test_rejects_testnet4_genesis_on_signet(self):
        t4_raw = TESTNET4_BIN.read_bytes()[:80]
        with self.assertRaisesRegex(ValueError, "signet genesis identity"):
            genesis(t4_raw)

    def test_real_public_signet_tip_window_and_bip325_coinbase_inclusion(self):
        meta = json.loads((FIXTURES / "signet_fixtures_meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["genesis_hash"], SIGNET_GENESIS_DISPLAY)
        tip_raw = bytes.fromhex((FIXTURES / "signet-tip-window.hex").read_text(encoding="utf-8").strip())
        self.assertEqual(len(tip_raw), 13 * 80)
        hdrs = [SignetHeader(tip_raw[i * 80 : (i + 1) * 80]) for i in range(13)]
        for i, h in enumerate(hdrs):
            h.check_pow()
            if i > 0:
                self.assertEqual(h.parent, hdrs[i - 1].digest)
                self.assertGreaterEqual(h.version, 4)

        cb_merkle = bytes.fromhex((FIXTURES / "signet-tip-coinbase-merkle.hex").read_text(encoding="utf-8").strip())
        cb_stripped = cb_merkle[:225]
        sibs = [cb_merkle[225 + 32 * k : 225 + 32 * (k + 1)] for k in range(8)]
        txid_le = hash256(cb_stripped)
        self.assertEqual(txid_le[::-1].hex(), meta["coinbase_inclusion"]["coinbase_txid"])
        verify_merkle_inclusion(txid_le, 0, sibs, hdrs[11].merkle_root)

        commit = extract_bip325_commitment(cb_stripped)
        self.assertEqual(len(commit), 79)
        self.assertTrue(commit.startswith(bytes.fromhex("ecc7daa2")))

        # Negative: corrupt BIP-325 magic -> MUST reject
        bad_cb = bytearray(cb_stripped)
        bad_cb[142] ^= 1
        with self.assertRaisesRegex(ValueError, "bip325"):
            extract_bip325_commitment(bytes(bad_cb))

        # Negative: corrupt Merkle sibling -> MUST reject
        bad_sibs = list(sibs)
        bad_sibs[0] = bytes([bad_sibs[0][0] ^ 1]) + bad_sibs[0][1:]
        with self.assertRaisesRegex(ValueError, "merkle root mismatch"):
            verify_merkle_inclusion(txid_le, 0, bad_sibs, hdrs[11].merkle_root)


if __name__ == "__main__":
    unittest.main()
