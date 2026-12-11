#!/usr/bin/env python3
"""Exercise a fully materialized F6/F2-sized synthetic transport and restart.

This creates deterministic bytes with no proof or labels. The resulting receipt
is a transport measurement, never a fresh garbling or cryptographic experiment.
Temporary payloads and spools are removed; only the requested JSON is retained.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import resource
import sys
import tempfile
import time
from datetime import datetime, timezone

import pqgc_session as pq


def run(profile_id: str, workdir: Path | None = None) -> dict:
    phases = {}
    profile = pq.PROFILES[profile_id]
    size = profile["ciphertext_bytes"]
    start = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="pqgc03-transport-", dir=workdir) as temporary:
        root = Path(temporary)
        source = root / "synthetic.ct"
        # Materialize every byte. Each 1MiB block has a distinct public index.
        with source.open("wb", buffering=0) as stream:
            remaining, block_index = size, 0
            while remaining:
                take = min(remaining, 1024 * 1024)
                block = hashlib.shake_256(b"pqgc03 synthetic transport v1" + block_index.to_bytes(8, "little")).digest(take)
                pq._write_all(stream, block)
                remaining -= take
                block_index += 1
            os.fsync(stream.fileno())
        phases["materialize_seconds"] = time.perf_counter() - start
        context = pq.sha256(b"pqgc03 synthetic transport benchmark " + profile_id.encode())
        manifest_path = root / "manifest.json"
        start = time.perf_counter()
        manifest = pq.build_manifest(source, manifest_path, profile_id=profile_id, synthetic=True,
                                     context_sha256=context, application="pqgc03-benchmark", network="staging")
        phases["pack_seconds"] = time.perf_counter() - start
        trust = dict(expected_sha256=pq.sha256(manifest_path.read_bytes()), expected_context_sha256=context,
                     expected_network="staging", allow_synthetic=True)
        spool = root / "spool"
        receiver = pq.Store(spool)
        interrupted_after = min(size - 1, 2 * pq.DEFAULT_CHUNK_BYTES + 13)
        with source.open("rb") as stream:
            prefix = stream.read(interrupted_after)
        try:
            receiver.receive(manifest, io.BytesIO(prefix), **trust)
        except pq.SessionError as error:
            pq.require("truncated" in str(error), "unexpected interruption failure")
        else:
            raise RuntimeError("interrupted stream unexpectedly completed")
        del prefix
        # A new Store reopens persistent state instead of relying on memory.
        receiver = pq.Store(spool)
        progress = receiver.inspect(manifest, **trust)
        resume_offset = progress["resume_offset"]
        expected_offset = (interrupted_after // pq.DEFAULT_CHUNK_BYTES) * pq.DEFAULT_CHUNK_BYTES
        pq.require(resume_offset == expected_offset, "restart boundary mismatch")
        start = time.perf_counter()
        with source.open("rb", buffering=0) as stream:
            admitted = receiver.receive(manifest, stream, **trust)
        phases["resumed_receive_seconds"] = time.perf_counter() - start
        start = time.perf_counter()
        checked = pq.Store(spool).inspect(manifest, **trust)
        phases["independent_rehash_seconds"] = time.perf_counter() - start
        pq.require(checked["transport_verified"] and checked["ciphertext_sha256"] == manifest["artifact"]["sha256"],
                   "transport rehash failed")
        pq.require(checked["evaluator_verdict"] is None and not checked["settlement_authorized"], "scope upgraded")
        try:
            receiver.claim(manifest, request_id=pq.sha256(b"synthetic handoff prohibited"), **trust)
        except pq.SessionError:
            synthetic_handoff_rejected = True
        else:
            raise RuntimeError("synthetic artifact reached evaluator handoff")
        retired = receiver.retire(manifest, **trust)
        try:
            with source.open("rb") as stream:
                receiver.receive(manifest, stream, **trust)
        except pq.SessionError:
            retired_replay_rejected = True
        else:
            raise RuntimeError("retired session replay accepted")
        result = {
            "schema": "pqgc03-transport-benchmark/v1", "status": "PASS",
            "scope": "synthetic transport only", "fresh_full_garbling": False,
            "profile_id": profile_id, "profile_netlist_sha256": profile["netlist_sha256"],
            "ciphertext_bytes": size, "ciphertext_sha256": manifest["artifact"]["sha256"],
            "manifest_bytes": len(manifest_path.read_bytes()), "manifest_sha256": trust["expected_sha256"],
            "chunk_bytes": manifest["artifact"]["chunk_bytes"], "chunk_count": len(manifest["artifact"]["chunks"]),
            "interrupted_after_bytes": interrupted_after, "verified_resume_offset": resume_offset,
            "full_file_rehashed": True, "synthetic_handoff_rejected": synthetic_handoff_rejected,
            "retired_replay_rejected": retired_replay_rejected, "retirement_state": retired["state"],
            "admission_state": admitted["state"], "peak_rss_bytes": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
            "timings": {key: round(value, 6) for key, value in phases.items()},
            "runtime": {"python": platform.python_version(), "system": platform.system(), "machine": platform.machine()},
            "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
            "source_sha256": {name: pq.sha256((Path(__file__).parent / name).read_bytes())
                              for name in ("pqgc_session.py", "benchmark_transport.py")},
            "security_flags": pq.SECURITY_FLAGS.copy(),
        }
        pq.require(result["peak_rss_bytes"] <= 256 * 1024 * 1024, "transport process exceeds 256MiB RSS gate")
        return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("F6", "F2", "TEST"), default="F6")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--workdir", type=Path)
    args = parser.parse_args()
    try:
        result = run(args.profile, args.workdir)
        pq.write_once(args.out, pq.canonical(result))
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (pq.SessionError, OSError, RuntimeError) as error:
        print(json.dumps({"status": "FAIL", "scope": "synthetic transport only", "error": str(error)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
