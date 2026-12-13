#!/usr/bin/env python3
"""Independent Python oracle emitting expected `pq-signet01` RISC Zero journals & witness files."""

from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

from signet_headers import (
    SIGNET_GENESIS,
    SIGNET_LIMIT_BITS,
    SignetHeader,
    extract_bip325_commitment,
    hash256,
    replay,
    verify_merkle_inclusion,
    work,
)

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"


def compute_mode0_journal(gen_raw: bytes) -> bytes:
    assert len(gen_raw) == 5 * 80
    cp = replay(gen_raw, batch=1)
    assert cp.height == 4
    first_hash = SignetHeader(gen_raw[:80]).digest
    hdrs_sha = hashlib.sha256(b"SGHDR01" + gen_raw).digest()
    return (
        b"SGZK\x01\x00"
        + SIGNET_GENESIS
        + struct.pack("<I", 0)
        + first_hash
        + struct.pack("<I", 4)
        + cp.tip
        + struct.pack("<Q", cp.chainwork)
        + hdrs_sha
    )


def compute_mode1_journal(tip_raw: bytes, cb_merkle: bytes, start_h: int, target_h: int, tip_bits: int) -> bytes:
    assert len(tip_raw) == 13 * 80
    assert len(cb_merkle) == 225 + 8 * 32
    hdrs = [SignetHeader(tip_raw[i * 80 : (i + 1) * 80]) for i in range(13)]
    times = []
    for i, h in enumerate(hdrs):
        assert h.bits == tip_bits
        h.check_pow()
        if i > 0:
            assert h.parent == hdrs[i - 1].digest
            assert h.version >= 4
        if i >= 11:
            past = sorted(times[max(0, i - 11) :])
            assert h.timestamp > past[len(past) // 2]
        times.append(h.timestamp)
    cb = cb_merkle[:225]
    sibs = [cb_merkle[225 + 32 * k : 225 + 32 * (k + 1)] for k in range(8)]
    txid_le = hash256(cb)
    verify_merkle_inclusion(txid_le, 0, sibs, hdrs[11].merkle_root)
    bip325_payload = extract_bip325_commitment(cb)
    bip325_sha = hashlib.sha256(bip325_payload).digest()
    confirm_work = 2 * work(tip_bits)
    return (
        b"SGZK\x01\x01"
        + SIGNET_GENESIS
        + struct.pack("<I", start_h)
        + hdrs[0].digest
        + struct.pack("<I", start_h + 12)
        + hdrs[-1].digest
        + struct.pack("<Q", confirm_work)
        + struct.pack("<I", target_h)
        + hdrs[11].digest
        + txid_le
        + bip325_sha
    )


def main() -> int:
    out_dir = Path(sys.argv[1])
    out_dir.mkdir(parents=True, exist_ok=True)
    meta = json.loads((FIXTURES / "signet_fixtures_meta.json").read_text(encoding="utf-8"))
    gen_raw = bytes.fromhex((FIXTURES / "signet-genesis-0-4.hex").read_text(encoding="utf-8").strip())
    tip_raw = bytes.fromhex((FIXTURES / "signet-tip-window.hex").read_text(encoding="utf-8").strip())
    cb_merkle = bytes.fromhex((FIXTURES / "signet-tip-coinbase-merkle.hex").read_text(encoding="utf-8").strip())

    start_h = int(meta["tip_window_range"][0])
    target_h = int(meta["coinbase_inclusion"]["block_height"])
    tip_bits = int(meta["tip_window_bits_hex"][0], 16)

    j0 = compute_mode0_journal(gen_raw)
    j1 = compute_mode1_journal(tip_raw, cb_merkle, start_h, target_h, tip_bits)
    assert len(j0) == 150, len(j0)
    assert len(j1) == 218, len(j1)

    (out_dir / "signet_genesis").write_bytes(b"\x00" + gen_raw)
    (out_dir / "signet_tip").write_bytes(b"\x01" + tip_raw + cb_merkle)
    print(f"signet_genesis {j0.hex()}")
    print(f"signet_tip {j1.hex()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
