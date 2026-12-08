#!/usr/bin/env python3
"""CPU-only lossless ciphertext cost on pinned real research fixtures."""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import random
import shutil
import tempfile
import time
import zlib
from pathlib import Path

from regtest_trace06e_funded_seed import prepare, role

CHUNK = 1 << 20
MAX_BYTES = 300 * CHUNK
CODECS = ("zlib1", "lzma0")


def require(ok, reason):
    if not ok:
        raise AssertionError(reason)


def identity(path):
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        for b in iter(lambda: f.read(CHUNK), b""):
            size += len(b)
            require(size <= MAX_BYTES, "bounded decoded data")
            h.update(b)
    return size, h.hexdigest()


def compress(source, dest, codec):
    t = time.perf_counter()
    enc = zlib.compressobj(1) if codec == "zlib1" else lzma.LZMACompressor(preset=0)
    with source.open("rb") as src, dest.open("wb") as dst:
        for b in iter(lambda: src.read(CHUNK), b""):
            dst.write(enc.compress(b))
        dst.write(enc.flush())
    return {"encoded_bytes": dest.stat().st_size, "encode_seconds": time.perf_counter() - t}


def restore(source, dest, codec, expected):
    """Strict one-member decode, bounded output, no trailing bytes."""
    t = time.perf_counter()
    expected_size, expected_hash = expected
    require(0 <= expected_size <= MAX_BYTES, "bounded expected data")
    dec = zlib.decompressobj() if codec == "zlib1" else lzma.LZMADecompressor(memlimit=64 * CHUNK)
    n = 0
    h = hashlib.sha256()
    with source.open("rb") as src, dest.open("wb") as dst:
        for b in iter(lambda: src.read(CHUNK), b""):
            require(not dec.eof, "trailing input")
            while True:
                out = dec.decompress(b, CHUNK)
                n += len(out)
                require(n <= expected_size, "decoded output exceeds commitment")
                h.update(out)
                dst.write(out)
                if dec.eof:
                    require(not dec.unused_data, "trailing input")
                    break
                if codec == "zlib1":
                    b = dec.unconsumed_tail
                    if not b and len(out) < CHUNK:
                        break
                else:
                    if dec.needs_input:
                        break
                    b = b""
        require(dec.eof, "truncated member")
    require((n, h.hexdigest()) == (expected_size, expected_hash), "decoded commitment mismatch")
    return {"restored_bytes": n, "sha256": h.hexdigest(), "decode_seconds": time.perf_counter() - t}


def controls(base):
    rng = random.Random(707)
    rows = []
    for name, data in (("repeated", b"TRACE07A" * (CHUNK // 8)), ("pseudorandom", rng.randbytes(CHUNK))):
        src = base / "control.bin"
        src.write_bytes(data)
        pin = identity(src)
        for codec in CODECS:
            ct, restored = base / "control.enc", base / "control.dec"
            m = compress(src, ct, codec)
            m.update(restore(ct, restored, codec, pin))
            raw = ct.read_bytes()
            # Deflate padding may admit a distinct encoding of identical data.
            # Record that observation rather than treating byte-level aliases as
            # failed decoded-ciphertext integrity. The terminal checksum/footer
            # mutation below is the registered unambiguous damage control.
            middle = bytearray(raw)
            middle[len(middle) // 2] ^= 1
            ct.write_bytes(middle)
            try:
                restore(ct, restored, codec, pin)
            except (AssertionError, zlib.error, lzma.LZMAError, EOFError):
                middle_status = "rejected"
            else:
                require(identity(restored) == pin, "accepted alias changed data")
                middle_status = "accepted_identical_decoded_bytes"
            changed = bytearray(raw)
            changed[-1] ^= 1
            failures = []
            for kind, bad in (("truncated", raw[:-1]), ("corrupt", bytes(changed)), ("trailing", raw + b"x")):
                ct.write_bytes(bad)
                try:
                    restore(ct, restored, codec, pin)
                except (AssertionError, zlib.error, lzma.LZMAError, EOFError):
                    failures.append(kind)
                else:
                    raise AssertionError(f"{codec}: accepted {kind}")
            rows.append({"case": name, "codec": codec, "raw_bytes": pin[0], **m, "rejected": failures, "middle_flip_status": middle_status})
            ct.unlink()
            restored.unlink()
    src.unlink()
    require(all(r["encoded_bytes"] < r["raw_bytes"] // 20 for r in rows if r["case"] == "repeated"), "positive control")
    require(all(r["encoded_bytes"] >= r["raw_bytes"] * .99 for r in rows if r["case"] == "pseudorandom"), "random control")
    return rows


def audit_costs(raw_bytes):
    # Idealized single-unopened-object counting only, not a security proof.
    return [{"objects": n, "opened": n - 1, "ciphertext_bytes_if_all_transferred": n * raw_bytes,
             "one_bad_miss_probability_numerator": 1, "one_bad_miss_probability_denominator": n}
            for n in (2, 8, 32, 128)]


def run(manifest, out, *, controls_only=False):
    t = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="trace07a-") as tmp:
        base = Path(tmp)
        result = {"schema": "whir-trace07a/ciphertext-cost/v1", "controls": controls(base),
                  "cases": [], "controls_only": controls_only,
                  "malicious_garbler_qualified": False, "trustless_funded_verdict_binding": False,
                  "production_ready": False}
        if not controls_only:
            rows = {r["case_id"]: r for r in manifest["windows"]}
            for start in (0, 32):
                row = rows[f"shard0_cpu-{start}"]
                case = base / f"case-{start}"
                public, offer, digest, seed, _, _ = prepare(start, case, row)
                source = public / "ciphertext.bin"
                pin = identity(source)
                require(pin == (offer["ciphertext_bytes"], offer["ciphertext_sha256"]), "offer ciphertext identity")
                original = case / "original.bin"
                source.rename(original)
                copied = case / "copy.bin"
                t0 = time.perf_counter()
                shutil.copyfile(original, copied)
                copy_seconds = time.perf_counter() - t0
                require(identity(copied) == pin, "raw copy identity")
                copied.unlink()
                release = case / "release.bin"
                release.write_bytes(seed)
                label = case / "label.bin"
                evaluation = case / "evaluation.json"
                codecs = []
                for codec in CODECS:
                    encoded = case / "ciphertext.enc"
                    m = compress(original, encoded, codec)
                    m.update(restore(encoded, source, codec, pin))
                    require(identity(source) == pin, "restored file identity")
                    role("evaluate", start, public, TRACE06E_EXPECTED_OFFER_SHA=digest.hex(),
                         TRACE06E_CONFIRMED_SEED=release, TRACE06E_EVAL_LABEL=label,
                         TRACE06E_EVAL_RECEIPT=evaluation)
                    receipt = json.loads(evaluation.read_text())
                    require(receipt["actual_output_commitment_match"] and
                            receipt["verdict_valid"] == row["reference_verdict_valid"] and
                            receipt["offer_sha256"] == digest.hex(), "independent evaluation")
                    codecs.append({"codec": codec, **m, "saved_fraction": 1 - m["encoded_bytes"] / pin[0],
                                   "evaluation": receipt})
                    for p in (encoded, source, label, evaluation):
                        p.unlink()
                record = {"case_id": row["case_id"], "raw_bytes": pin[0], "raw_sha256": pin[1],
                          "copy_seconds": copy_seconds, "codecs": codecs, "idealized_audit_costs": audit_costs(pin[0])}
                result["cases"].append(record)
                print("TRACE07A_CASE", json.dumps(record, sort_keys=True), flush=True)
                shutil.rmtree(case)
        result["codec_gate_passed"] = (not controls_only and any(
            all(next(m["saved_fraction"] for m in c["codecs"] if m["codec"] == codec) >= .05
                for c in result["cases"]) for codec in CODECS))
        result["seconds"] = time.perf_counter() - t
        out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print("TRACE07A_RECEIPT", json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=Path("receipts/trace06b_terminal_manifest.json"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--controls-only", action="store_true")
    args = parser.parse_args()
    run(None if args.controls_only else json.loads(args.manifest.read_text()), args.out,
        controls_only=args.controls_only)
