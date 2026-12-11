#!/usr/bin/env python3
"""Bounded, resumable PQGC ciphertext admission for a private POSIX staging spool.

The caller authenticates the manifest digest and context through its own control
channel. This module verifies transport integrity. Evaluator verdicts and Bitcoin
settlement are outside its authority. Only the Python standard library is used.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import select
import secrets
import shutil
import sqlite3
import stat
import sys
import time
from dataclasses import dataclass
from typing import BinaryIO


SOURCE_COMMIT = "7b517378b0bb5632031796f0b957f57e54a5acc9"
CANDIDATE_COMMIT = "d878c63dbcb466d0f6d5885502a76219645554a6"
MANIFEST_LIMIT = 256 * 1024
MIN_CHUNK_BYTES = 64 * 1024
MAX_CHUNK_BYTES = 16 * 1024 * 1024
DEFAULT_CHUNK_BYTES = 4 * 1024 * 1024
MAX_CHUNKS = 16384
MAX_LIFETIME_SECONDS = 7 * 24 * 60 * 60
NETWORKS = ("regtest", "signet", "testnet4", "staging")
SECURITY_FLAGS = {
    "post_quantum": False,
    "malicious_garbling": False,
    "evaluator_label_acquisition": False,
    "production": False,
}
OPEN_REQUIREMENTS = [
    "authenticated evaluator input-label delivery",
    "malicious-garbler security qualification",
    "application statement to circuit input binding",
    "independent evaluator and output-label verification",
    "independent cryptographic release review",
]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def _profile(arm: str, netlist: str, gates: int, ands: int) -> dict:
    return {
        "id": arm, "backend_id": "GSV-Half-Gates-AES-CCR",
        "source_commit": SOURCE_COMMIT, "candidate_commit": CANDIDATE_COMMIT,
        "netlist_sha256": netlist, "gates": gates, "ands": ands,
        "bytes_per_and": 16, "ciphertext_bytes": ands * 16,
        "input_bytes": 170216, "output_bits": 133596, "acceptance_bit": 133339,
        "input_contract_sha256": "f33bd2e6334f9ddfde07076ed71494689f937d13ee327fe27755318fa699f02b",
        "output_contract_sha256": "81878e93c98d7bc5dc6765f03e39278a22f3081a951a949a02d2f6a168fb4639",
    }


PROFILES = {
    "F6": _profile("F6", "ec49545782dc56e12ff034da70475c7c476f5de6d46ef33c422c6aa4675e48fa", 1230788482, 63356851),
    "F2": _profile("F2", "feb0194ef5a4bd2c303123c5b8d6f9aaa6bca39b90dfa754a61743096ad0f264", 1270465374, 65495365),
}
# An explicit small transport fixture, barred from evaluator handoff.
PROFILES["TEST"] = {
    **_profile("TEST", sha256(b"pqgc03 synthetic transport fixture; no circuit"), 12289, 12289),
    "backend_id": "synthetic-transport-only", "input_bytes": 0,
    "output_bits": 0, "acceptance_bit": 0,
    "input_contract_sha256": sha256(b"pqgc03 no proof input"),
    "output_contract_sha256": sha256(b"pqgc03 no proof output"),
}


class SessionError(Exception):
    """Fail-closed input, integrity, resource, or lifecycle error."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SessionError(message)


def _keys(value: object, keys: str, name: str) -> dict:
    require(type(value) is dict and set(value) == set(keys.split()), f"{name}: fields")
    return value


def _integer(value: object, low: int, high: int, name: str) -> int:
    require(type(value) is int and low <= value <= high, f"{name}: integer/range")
    return value


def _hex(value: object, name: str) -> str:
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
            f"{name}: lowercase SHA-256 encoding")
    return value


def _pairs(pairs: list) -> dict:
    out = {}
    for key, value in pairs:
        require(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def parse_json(raw: bytes, limit: int = MANIFEST_LIMIT, *, canonical_only: bool = False) -> dict:
    require(type(raw) is bytes and 0 < len(raw) <= limit, "JSON size bound")
    try:
        value = json.loads(raw, object_pairs_hook=_pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(SessionError("JSON constant")))
        require(type(value) is dict, "JSON object required")
        if canonical_only:
            require(canonical(value) == raw, "noncanonical JSON")
        return value
    except (ValueError, UnicodeError, RecursionError, OverflowError) as exc:
        raise SessionError("invalid JSON") from exc


def _open_regular(path: Path, *, writable: bool = False, create: bool = False) -> BinaryIO:
    flags = (os.O_RDWR if writable else os.O_RDONLY) | os.O_NOFOLLOW | os.O_NONBLOCK
    if create:
        flags |= os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(path, flags, 0o600)
        try:
            require(stat.S_ISREG(os.fstat(fd).st_mode), "regular file required")
            return os.fdopen(fd, "r+b" if writable else "rb", buffering=0)
        except BaseException:
            os.close(fd)
            raise
    except OSError as exc:
        raise SessionError(f"regular file open failed: {exc.strerror}") from exc


def read_bounded(path: Path, limit: int = MANIFEST_LIMIT) -> bytes:
    with _open_regular(Path(path)) as stream:
        require(os.fstat(stream.fileno()).st_size <= limit, "file size bound")
        raw = stream.read(limit + 1)
        require(len(raw) <= limit, "file size bound")
        return raw


def _private_dir(path: Path) -> None:
    # Ancestors are operator-controlled. The spool itself must be private and
    # owned by this uid; a remote manifest never supplies filesystem paths.
    require(not path.is_symlink(), "directory symlink")
    created = not path.exists()
    require(path.parent.is_dir(), "operator-controlled parent directory must exist")
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid(), "private directory ownership")
    require(stat.S_IMODE(info.st_mode) & 0o077 == 0, "directory must have mode 0700")
    if created:
        _sync_dir(path.parent)


def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_once(path: Path, raw: bytes) -> None:
    """Atomic publication, preserving an existing identical result on recovery."""
    path = Path(path)
    if path.exists() or path.is_symlink():
        require(read_bounded(path, len(raw)) == raw, "existing publication differs")
        return
    temp = path.with_name(".publish-" + secrets.token_hex(16))
    try:
        with _open_regular(temp, writable=True, create=True) as stream:
            _write_all(stream, raw)
            os.fsync(stream.fileno())
        try:
            os.link(temp, path, follow_symlinks=False)
        except FileExistsError:
            require(read_bounded(path, len(raw)) == raw, "concurrent publication differs")
        _sync_dir(path.parent)
    finally:
        if temp.exists():
            temp.unlink()


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    require(0 <= size <= MAX_CHUNK_BYTES, "read buffer bound")
    value = bytearray()
    while len(value) < size:
        block = stream.read(size - len(value))
        if not block:
            raise SessionError("truncated ciphertext")
        require(type(block) is bytes and len(block) <= size - len(value), "invalid stream read")
        value.extend(block)
    return bytes(value)


def _write_all(stream: BinaryIO, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = stream.write(view)
        require(type(written) is int and 0 < written <= len(view), "short write without progress")
        view = view[written:]


def _chunk_size(value: object) -> int:
    size = _integer(value, MIN_CHUNK_BYTES, MAX_CHUNK_BYTES, "chunk bytes")
    require(size & (size - 1) == 0, "chunk size must be a power of two")
    return size


class PipeInput:
    """A CLI pipe reader with idle and whole-transfer deadlines.

    Direct library users supply their own deadline-aware BinaryIO. A network
    transport can map the same timeout policy to its socket implementation.
    """

    def __init__(self, fd: int, idle_seconds: float = 30, total_seconds: float = 3600):
        require(0 < idle_seconds <= total_seconds <= 86400, "pipe timeout range")
        self.fd = fd
        self.idle_seconds = idle_seconds
        self.deadline = time.monotonic() + total_seconds

    def seekable(self) -> bool:
        return False

    def read(self, size: int) -> bytes:
        _integer(size, 1, MAX_CHUNK_BYTES, "pipe read size")
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "transfer deadline exceeded")
        ready, _, _ = select.select([self.fd], [], [], min(self.idle_seconds, remaining))
        require(bool(ready), "ciphertext input timeout")
        # os.read returns available bytes; BufferedReader.read(size) can block
        # waiting for a full size after readiness has already been signaled.
        return os.read(self.fd, min(size, MIN_CHUNK_BYTES))


def validate_manifest(manifest: dict, *, expected_sha256: str,
                      expected_context_sha256: str, expected_network: str,
                      allow_synthetic: bool = False, now: int | None = None) -> dict:
    _hex(expected_sha256, "trusted manifest digest")
    _hex(expected_context_sha256, "trusted context digest")
    require(expected_network in NETWORKS, "unsupported deployment network")
    try:
        raw = canonical(manifest)
    except (TypeError, ValueError, RecursionError) as exc:
        raise SessionError("invalid manifest object") from exc
    require(len(raw) <= MANIFEST_LIMIT, "manifest size bound")
    require(hmac.compare_digest(sha256(raw), expected_sha256), "trusted manifest digest mismatch")
    m = _keys(manifest, "schema session_id created_at expires_at profile context artifact evidence security_flags", "manifest")
    require(m["schema"] == "pqgc03-session/v1", "unsupported manifest version")
    _hex(m["session_id"], "session id")
    now = int(time.time()) if now is None else now
    created = _integer(m["created_at"], 0, 2**53 - 1, "creation time")
    expires = _integer(m["expires_at"], created + 1, created + MAX_LIFETIME_SECONDS, "expiry time")
    require(created <= now + 300 and now < expires, "session expired or future creation time")
    p = m["profile"]
    require(type(p) is dict and type(p.get("id")) is str and p["id"] in PROFILES, "unknown profile")
    # Canonical byte equality rejects bool-for-int and all extra fields.
    require(canonical(p) == canonical(PROFILES[p["id"]]), "frozen profile mismatch")
    require(canonical(m["security_flags"]) == canonical(SECURITY_FLAGS), "unqualified security flags")
    c = _keys(m["context"], "application network context_sha256 binding", "context")
    require(type(c["application"]) is str and re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", c["application"]) is not None,
            "application identifier")
    require(c["network"] == expected_network, "network mismatch")
    _hex(c["context_sha256"], "context digest")
    require(hmac.compare_digest(c["context_sha256"], expected_context_sha256), "context mismatch")
    require(c["binding"] == "external-context-only", "unsupported relation binding")
    a = _keys(m["artifact"], "kind bytes sha256 chunk_bytes chunks", "artifact")
    require(a["kind"] in ("garbler-ciphertext", "synthetic-transport-fixture"), "artifact kind")
    synthetic = a["kind"] == "synthetic-transport-fixture"
    require(not synthetic or allow_synthetic, "synthetic fixture requires explicit opt-in")
    require(p["id"] != "TEST" or synthetic, "test profile requires synthetic fixture")
    _integer(a["bytes"], 1, 2**31, "ciphertext size")
    require(a["bytes"] == p["ciphertext_bytes"], "profile ciphertext length mismatch")
    _hex(a["sha256"], "ciphertext digest")
    chunk_bytes = _chunk_size(a["chunk_bytes"])
    count = (a["bytes"] + chunk_bytes - 1) // chunk_bytes
    chunks = a["chunks"]
    require(type(chunks) is list and len(chunks) == count and count <= MAX_CHUNKS, "chunk count bound")
    for index, chunk in enumerate(chunks):
        _keys(chunk, "index bytes sha256", "chunk")
        _integer(chunk["index"], index, index, "chunk index")
        length = min(chunk_bytes, a["bytes"] - index * chunk_bytes)
        _integer(chunk["bytes"], length, length, "chunk length")
        _hex(chunk["sha256"], "chunk digest")
    e = _keys(m["evidence"], "public_receipt_sha256 producer_session_id proof_input_sha256 reported_output_sha256 producer_reported_acceptance", "evidence")
    if synthetic:
        require(all(value is None for value in e.values()), "synthetic fixture carries producer evidence")
    else:
        for key in ("public_receipt_sha256", "producer_session_id", "proof_input_sha256", "reported_output_sha256"):
            _hex(e[key], key)
        require(e["producer_session_id"] == m["session_id"], "producer session id mismatch")
        require(type(e["producer_reported_acceptance"]) is bool, "producer reported acceptance type")
    return m


def load_manifest(path: Path, **trust) -> dict:
    raw = read_bounded(Path(path))
    require(sha256(raw) == trust.get("expected_sha256"), "trusted manifest digest mismatch")
    return validate_manifest(parse_json(raw, canonical_only=True), **trust)


def build_manifest(ciphertext: Path, manifest_out: Path, *, profile_id: str = "F6",
                   context_sha256: str, network: str = "regtest", application: str = "espressovm",
                   expires_at: int | None = None, public_receipt: Path | None = None,
                   synthetic: bool = False, session_id: str | None = None,
                   chunk_bytes: int = DEFAULT_CHUNK_BYTES) -> dict:
    require(profile_id in PROFILES, "unknown profile")
    require(type(synthetic) is bool, "synthetic type")
    profile = PROFILES[profile_id].copy()
    chunk_bytes = _chunk_size(chunk_bytes)
    estimated_chunks = (profile["ciphertext_bytes"] + chunk_bytes - 1) // chunk_bytes
    require(estimated_chunks <= MAX_CHUNKS and estimated_chunks * 128 + 8192 <= MANIFEST_LIMIT,
            "chunk table exceeds manifest budget; increase chunk size")
    chunks, total_hash = [], hashlib.sha256()
    evidence = dict.fromkeys(("public_receipt_sha256", "producer_session_id", "proof_input_sha256",
                              "reported_output_sha256", "producer_reported_acceptance"))
    if synthetic:
        require(public_receipt is None, "synthetic fixture receipt prohibited")
        session_id = session_id or secrets.token_hex(32)
    else:
        require(profile_id != "TEST" and public_receipt is not None, "producer public receipt required")
        receipt_raw = read_bounded(Path(public_receipt), 16 * 1024)
        receipt = _keys(parse_json(receipt_raw, 16 * 1024),
                        "schema producer_session_id ciphertext_sha256 ciphertext_bytes gates ands input_sha256 output_sha256 acceptance source_commit mode",
                        "producer public receipt")
        require(receipt["schema"] == "pqgc03-public-export/v1" and receipt["source_commit"] == SOURCE_COMMIT
                and receipt["mode"] == "full-composition", "producer source/mode/schema mismatch")
        for key in ("producer_session_id", "ciphertext_sha256", "input_sha256", "output_sha256"):
            _hex(receipt[key], key)
        for key in ("gates", "ands", "ciphertext_bytes"):
            _integer(receipt[key], profile[key], profile[key], "producer " + key)
        require(type(receipt["acceptance"]) is bool, "producer acceptance type")
        require(session_id is None or session_id == receipt["producer_session_id"], "producer session override")
        session_id = receipt["producer_session_id"]
        evidence.update(public_receipt_sha256=sha256(receipt_raw), producer_session_id=session_id,
                        proof_input_sha256=receipt["input_sha256"], reported_output_sha256=receipt["output_sha256"],
                        producer_reported_acceptance=receipt["acceptance"])
    now = int(time.time())
    expires_at = now + 24 * 60 * 60 if expires_at is None else expires_at
    # Check metadata and budget before reading a large artifact.
    _hex(session_id, "session id")
    _hex(context_sha256, "context digest")
    require(network in NETWORKS, "unsupported deployment network")
    require(type(application) is str and re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", application) is not None,
            "application identifier")
    _integer(expires_at, now + 1, now + MAX_LIFETIME_SECONDS, "expiry time")
    with _open_regular(Path(ciphertext)) as stream:
        before = os.fstat(stream.fileno())
        require(before.st_size == profile["ciphertext_bytes"], "profile ciphertext length mismatch")
        remaining = before.st_size
        while remaining:
            block = _read_exact(stream, min(remaining, chunk_bytes))
            total_hash.update(block)
            chunks.append({"index": len(chunks), "bytes": len(block), "sha256": sha256(block)})
            remaining -= len(block)
        require(stream.read(1) == b"", "ciphertext trailing bytes")
        after = os.fstat(stream.fileno())
        require((before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns), "ciphertext changed while packing")
    digest = total_hash.hexdigest()
    if not synthetic:
        require(digest == receipt["ciphertext_sha256"], "producer ciphertext digest mismatch")
    manifest = {
        "schema": "pqgc03-session/v1", "session_id": session_id,
        "created_at": now, "expires_at": expires_at, "profile": profile,
        "context": {"application": application, "network": network, "context_sha256": context_sha256,
                    "binding": "external-context-only"},
        "artifact": {"kind": "synthetic-transport-fixture" if synthetic else "garbler-ciphertext",
                     "bytes": profile["ciphertext_bytes"], "sha256": digest,
                     "chunk_bytes": chunk_bytes, "chunks": chunks},
        "evidence": evidence, "security_flags": SECURITY_FLAGS.copy(),
    }
    raw = canonical(manifest)
    validate_manifest(manifest, expected_sha256=sha256(raw), expected_context_sha256=context_sha256,
                      expected_network=network, allow_synthetic=synthetic)
    write_once(Path(manifest_out), raw)
    return manifest


@dataclass(frozen=True)
class Limits:
    max_session_bytes: int = 2 * 1024**3
    max_spool_bytes: int = 4 * 1024**3
    max_sessions: int = 8
    max_history_entries: int = 10000
    disk_margin_bytes: int = 16 * 1024**2


class Store:
    """Private local spool; sqlite reservations survive process crashes.

    Peer-controlled bytes are always checked. The local owner and control plane
    are trusted. Keep the spool on a local filesystem with working flock/fsync;
    restore its database and payloads together. Never reset its replay history
    while keeping the same application contexts live.
    """

    def __init__(self, root: Path, limits: Limits = Limits()):
        self.root = Path(root)
        self.limits = limits
        for name, value in vars(limits).items():
            _integer(value, 0 if name == "disk_margin_bytes" else 1, 2**53 - 1, name)
        _private_dir(self.root)
        self.db_path = self.root / "ledger.sqlite3"
        with self._lock(self.root / ".store.lock"):
            if not self.db_path.exists() and not self.db_path.is_symlink():
                with _open_regular(self.db_path, writable=True, create=True):
                    pass
            with self._database() as db:
                db.execute("""CREATE TABLE IF NOT EXISTS sessions (
                    sid TEXT PRIMARY KEY, digest TEXT NOT NULL UNIQUE,
                    context_key TEXT NOT NULL UNIQUE, ciphertext_sha256 TEXT NOT NULL UNIQUE,
                    bytes INTEGER NOT NULL, state TEXT NOT NULL,
                    request_id TEXT, expires_at INTEGER NOT NULL)""")
            _sync_dir(self.root)

    @contextlib.contextmanager
    def _lock(self, path: Path):
        try:
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        except OSError as exc:
            raise SessionError("lock open failed") from exc
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                    and stat.S_IMODE(info.st_mode) & 0o077 == 0, "unsafe lock file")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise SessionError("session/store busy") from exc
            yield
        finally:
            os.close(fd)

    @contextlib.contextmanager
    def _database(self):
        # SQLite companion files are created beneath the private root. Reject
        # pre-existing links before SQLite opens any of them.
        for suffix in ("", "-journal", "-wal", "-shm"):
            path = Path(str(self.db_path) + suffix)
            require(not path.is_symlink(), "database symlink")
            if path.exists():
                info = path.lstat()
                require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                        and stat.S_IMODE(info.st_mode) & 0o077 == 0, "unsafe database file")
        db = sqlite3.connect(self.db_path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA journal_mode=DELETE")
            with db:
                yield db
        finally:
            db.close()

    def _reserve(self, m: dict, digest: str) -> None:
        require(m["artifact"]["bytes"] <= self.limits.max_session_bytes, "session byte quota")
        context_key = sha256(canonical(m["context"]))
        with self._lock(self.root / ".store.lock"), self._database() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM sessions WHERE sid=?", (m["session_id"],)).fetchone()
            if row:
                require(row["digest"] == digest, "session replay with changed manifest")
                require(row["state"] not in ("retiring", "retired"), "retired session replay")
                return
            history = db.execute("SELECT count(*) FROM sessions").fetchone()[0]
            count, used = db.execute("SELECT count(*), coalesce(sum(bytes),0) FROM sessions WHERE state != 'retired'").fetchone()
            require(history < self.limits.max_history_entries, "replay history quota")
            require(count < self.limits.max_sessions, "session count quota")
            # Bound retained manifests/receipts, database rows, locks and one
            # publication temporary per session alongside payload reservations.
            metadata_reserve = (history + 1) * (2 * MANIFEST_LIMIT + 16384)
            require(used + m["artifact"]["bytes"] + metadata_reserve <= self.limits.max_spool_bytes,
                    "spool byte quota")
            try:
                db.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?)",
                           (m["session_id"], digest, context_key, m["artifact"]["sha256"],
                            m["artifact"]["bytes"], "receiving", None, m["expires_at"]))
            except sqlite3.IntegrityError as exc:
                raise SessionError("replayed context, ciphertext, or manifest") from exc

    def _row(self, sid: str) -> dict:
        with self._database() as db:
            row = db.execute("SELECT * FROM sessions WHERE sid=?", (sid,)).fetchone()
            require(row is not None, "session is not registered")
            return dict(row)

    def _session_dir(self, m: dict) -> Path:
        path = self.root / m["session_id"]
        _private_dir(path)
        return path

    def _scan(self, stream: BinaryIO, m: dict, *, partial: bool) -> tuple[int, object]:
        """Recheck every saved complete chunk; trim only an incomplete tail."""
        size = os.fstat(stream.fileno()).st_size
        require(size <= m["artifact"]["bytes"], "saved ciphertext exceeds declared length")
        stream.seek(0)
        digest, complete = hashlib.sha256(), 0
        for chunk in m["artifact"]["chunks"]:
            if size - complete < chunk["bytes"]:
                require(partial, "saved ciphertext is truncated")
                stream.truncate(complete)
                os.fsync(stream.fileno())
                break
            block = _read_exact(stream, chunk["bytes"])
            require(sha256(block) == chunk["sha256"], "saved chunk digest mismatch")
            digest.update(block)
            complete += len(block)
        if not partial:
            require(complete == m["artifact"]["bytes"] and stream.read(1) == b"", "saved ciphertext length")
            require(digest.hexdigest() == m["artifact"]["sha256"], "saved ciphertext digest mismatch")
        return complete, digest

    def _receipt(self, m: dict, digest: str) -> dict:
        fixture = m["artifact"]["kind"] == "synthetic-transport-fixture"
        return {
            "schema": "pqgc03-admission/v1",
            "state": "SYNTHETIC_TRANSPORT_VERIFIED" if fixture else "ARTIFACT_READY_FOR_EVALUATION",
            "session_id": m["session_id"], "manifest_sha256": digest,
            "profile_id": m["profile"]["id"], "network": m["context"]["network"],
            "context_sha256": m["context"]["context_sha256"],
            "context_binding": "external-context-only", "ciphertext_file": "ciphertext.bin",
            "ciphertext_bytes": m["artifact"]["bytes"], "ciphertext_sha256": m["artifact"]["sha256"],
            "transport_verified": True, "evaluator_verdict": None, "settlement_authorized": False,
            "security_flags": SECURITY_FLAGS.copy(), "label_acquisition_bytes": None,
            "open_requirements": OPEN_REQUIREMENTS.copy(),
        }

    def _finish(self, m: dict, digest: str, directory: Path) -> dict:
        receipt = self._receipt(m, digest)
        write_once(directory / "receipt.json", canonical(receipt))
        with self._database() as db:
            db.execute("UPDATE sessions SET state='verified' WHERE sid=? AND state='receiving'", (m["session_id"],))
        return receipt

    def receive(self, manifest: dict, source: BinaryIO, *, source_offset: int = 0, **trust) -> dict:
        m = validate_manifest(manifest, **trust)
        digest = trust["expected_sha256"]
        _integer(source_offset, 0, m["artifact"]["bytes"], "source offset")
        self._reserve(m, digest)
        directory = self._session_dir(m)
        with self._lock(directory / ".lock"):
            require(self._row(m["session_id"])["state"] in ("receiving", "verified"),
                    "session already handed off or retired")
            write_once(directory / "manifest.json", canonical(m))
            final = directory / "ciphertext.bin"
            partial = directory / "ciphertext.part"
            if final.exists() or final.is_symlink():
                with _open_regular(final) as saved:
                    self._scan(saved, m, partial=False)
                # Crash after atomic rename is repaired through the same path.
                return self._finish(m, digest, directory)
            if not partial.exists() and not partial.is_symlink():
                with _open_regular(partial, writable=True, create=True):
                    pass
                _sync_dir(directory)
            with _open_regular(partial, writable=True) as target:
                offset, running_hash = self._scan(target, m, partial=True)
                require(source_offset <= offset, "source starts beyond verified resume offset")
                require(source_offset == 0 or source_offset == offset, "source offset must match verified boundary")
                remaining = m["artifact"]["bytes"] - offset
                require(shutil.disk_usage(self.root).free >= remaining + self.limits.disk_margin_bytes, "insufficient spool disk")
                # Seekable local files avoid retransmitting the saved prefix.
                # Pipes may start at the independently inspected resume offset.
                if source.seekable():
                    source.seek(offset - source_offset)
                else:
                    skipped = source_offset
                    for chunk in m["artifact"]["chunks"]:
                        if skipped >= offset:
                            break
                        block = _read_exact(source, chunk["bytes"])
                        require(sha256(block) == chunk["sha256"], "retransmitted prefix digest mismatch")
                        skipped += len(block)
                target.seek(offset)
                for chunk in m["artifact"]["chunks"]:
                    if chunk["index"] * m["artifact"]["chunk_bytes"] < offset:
                        continue
                    block = _read_exact(source, chunk["bytes"])
                    require(sha256(block) == chunk["sha256"], "incoming chunk digest mismatch")
                    _write_all(target, block)
                    # Each acknowledged boundary survives a process/power failure
                    # according to the filesystem's fsync contract.
                    os.fsync(target.fileno())
                    running_hash.update(block)
                require(source.read(1) == b"", "ciphertext trailing bytes")
                require(running_hash.hexdigest() == m["artifact"]["sha256"], "ciphertext full digest mismatch")
                os.fsync(target.fileno())
            require(not final.exists() and not final.is_symlink(), "final artifact already exists")
            os.rename(partial, final)
            _sync_dir(directory)
            return self._finish(m, digest, directory)

    def inspect(self, manifest: dict, **trust) -> dict:
        m = validate_manifest(manifest, **trust)
        row = self._row(m["session_id"])
        require(row["digest"] == trust["expected_sha256"], "registered manifest mismatch")
        require(row["state"] not in ("retiring", "retired"), "session retired")
        directory = self._session_dir(m)
        with self._lock(directory / ".lock"):
            require(self._row(m["session_id"])["state"] not in ("retiring", "retired"), "session retired")
            require(read_bounded(directory / "manifest.json") == canonical(m), "saved manifest mismatch")
            final = directory / "ciphertext.bin"
            if final.exists() or final.is_symlink():
                with _open_regular(final) as stream:
                    self._scan(stream, m, partial=False)
                receipt = self._finish(m, trust["expected_sha256"], directory)
                receipt["handoff_state"] = self._row(m["session_id"])["state"]
                return receipt
            partial = directory / "ciphertext.part"
            offset = 0
            if partial.exists() or partial.is_symlink():
                with _open_regular(partial, writable=True) as stream:
                    offset, _ = self._scan(stream, m, partial=True)
            return {"schema": "pqgc03-progress/v1", "state": "RECEIVING", "session_id": m["session_id"],
                    "manifest_sha256": trust["expected_sha256"], "resume_offset": offset,
                    "next_chunk": (offset + m["artifact"]["chunk_bytes"] - 1) // m["artifact"]["chunk_bytes"],
                    "transport_verified": False, "evaluator_verdict": None, "settlement_authorized": False}

    def claim(self, manifest: dict, *, request_id: str, **trust) -> dict:
        """At-most-once handoff reservation; a stable caller id supports retries.

        This method never invokes a verifier or changes an application balance.
        The caller must retain control of the private spool throughout evaluation.
        """
        m = validate_manifest(manifest, **trust)
        require(m["artifact"]["kind"] == "garbler-ciphertext", "synthetic fixture cannot be handed to evaluator")
        _hex(request_id, "handoff request id")
        directory = self._session_dir(m)
        with self._lock(directory / ".lock"):
            row = self._row(m["session_id"])
            require(row["digest"] == trust["expected_sha256"], "registered manifest mismatch")
            require(row["state"] in ("verified", "handed_off"), "artifact is not verified")
            require(row["state"] != "handed_off" or row["request_id"] == request_id, "session already handed off")
            require(read_bounded(directory / "manifest.json") == canonical(m), "saved manifest mismatch")
            with _open_regular(directory / "ciphertext.bin") as stream:
                self._scan(stream, m, partial=False)
            receipt = self._receipt(m, trust["expected_sha256"])
            require(read_bounded(directory / "receipt.json") == canonical(receipt), "saved receipt mismatch")
            with self._database() as db:
                db.execute("UPDATE sessions SET state='handed_off', request_id=? WHERE sid=?", (request_id, m["session_id"]))
            return {**receipt, "handoff_state": "handed_off", "request_id": request_id}

    def retire(self, manifest: dict, **trust) -> dict:
        """Delete the payload while preserving the replay record and audit files.

        Expired sessions can be retired using their authenticated original
        manifest. That exception permits cleanup only; it never permits receive,
        inspect, or handoff after expiry. A crash in retirement keeps its byte
        reservation until the same retirement request completes.
        """
        require(type(manifest) is dict and type(manifest.get("created_at")) is int,
                "retirement manifest creation time")
        local_trust = {**trust, "now": manifest["created_at"]}
        m = validate_manifest(manifest, **local_trust)
        row = self._row(m["session_id"])
        require(row["digest"] == trust["expected_sha256"], "registered manifest mismatch")
        directory = self._session_dir(m)
        with self._lock(directory / ".lock"):
            with self._database() as db:
                db.execute("UPDATE sessions SET state='retiring' WHERE sid=?", (m["session_id"],))
            for filename in ("ciphertext.bin", "ciphertext.part"):
                path = directory / filename
                if path.exists() or path.is_symlink():
                    # Inspect the final component before unlinking. Even a
                    # malformed local path cannot redirect deletion elsewhere.
                    info = path.lstat()
                    require(stat.S_ISREG(info.st_mode), "retirement payload is not regular")
                    path.unlink()
            _sync_dir(directory)
            with self._database() as db:
                db.execute("UPDATE sessions SET state='retired' WHERE sid=?", (m["session_id"],))
            return {"schema": "pqgc03-retired/v1", "state": "RETIRED", "session_id": m["session_id"],
                    "manifest_sha256": trust["expected_sha256"], "replay_tombstone_retained": True,
                    "settlement_authorized": False}


def send_ciphertext(manifest: dict, source: BinaryIO, destination: BinaryIO, *, offset: int = 0, **trust) -> None:
    m = validate_manifest(manifest, **trust)
    _integer(offset, 0, m["artifact"]["bytes"], "send offset")
    require(offset == m["artifact"]["bytes"] or offset % m["artifact"]["chunk_bytes"] == 0, "send offset boundary")
    require(source.seekable(), "send requires seekable ciphertext")
    source.seek(0, io.SEEK_END)
    require(source.tell() == m["artifact"]["bytes"], "send ciphertext length")
    source.seek(offset)
    for chunk in m["artifact"]["chunks"]:
        if chunk["index"] * m["artifact"]["chunk_bytes"] < offset:
            continue
        block = _read_exact(source, chunk["bytes"])
        require(sha256(block) == chunk["sha256"], "send chunk digest mismatch")
        _write_all(destination, block)
    require(source.read(1) == b"", "send trailing bytes")
    destination.flush()


def release_status(profile_id: str = "F6") -> dict:
    require(profile_id in ("F6", "F2"), "unknown release profile")
    p = PROFILES[profile_id]
    return {"schema": "pqgc03-release-status/v1", "profile": p, "state": "STAGING_ONLY",
            "allowed_networks": list(NETWORKS), "security_flags": SECURITY_FLAGS.copy(),
            "core_ciphertext_bytes": p["ciphertext_bytes"], "proof_payload_bytes": p["input_bytes"],
            "label_acquisition_bytes": None, "production_total_bytes": None,
            "open_requirements": OPEN_REQUIREMENTS.copy()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    pack = commands.add_parser("pack", help="bind ciphertext to a public producer receipt")
    pack.add_argument("--ciphertext", type=Path, required=True)
    pack.add_argument("--out", type=Path, required=True)
    pack.add_argument("--profile", choices=PROFILES, default="F6")
    pack.add_argument("--context-sha256", required=True)
    pack.add_argument("--network", choices=NETWORKS, default="regtest")
    pack.add_argument("--application", default="espressovm")
    pack.add_argument("--expires-at", type=int)
    pack.add_argument("--public-receipt", type=Path)
    pack.add_argument("--synthetic", action="store_true")
    pack.add_argument("--chunk-bytes", type=int, default=DEFAULT_CHUNK_BYTES)
    for command in ("receive", "inspect", "claim", "send", "retire"):
        item = commands.add_parser(command)
        item.add_argument("--manifest", type=Path, required=True)
        item.add_argument("--expected-sha256", required=True)
        item.add_argument("--expected-context-sha256", required=True)
        item.add_argument("--expected-network", choices=NETWORKS, required=True)
        item.add_argument("--allow-synthetic", action="store_true")
        if command != "send":
            item.add_argument("--spool", type=Path, required=True)
        if command in ("receive", "send"):
            item.add_argument("--source", required=True, help="ciphertext file; '-' for receiver stdin")
            item.add_argument("--offset", type=int, default=0)
        if command == "receive":
            item.add_argument("--idle-timeout", type=float, default=30)
            item.add_argument("--transfer-timeout", type=float, default=3600)
        if command == "claim":
            item.add_argument("--request-id", required=True)
    release = commands.add_parser("release-status")
    release.add_argument("--profile", choices=("F6", "F2"), default="F6")
    args = parser.parse_args(argv)
    try:
        if args.command == "pack":
            m = build_manifest(args.ciphertext, args.out, profile_id=args.profile,
                               context_sha256=args.context_sha256, network=args.network,
                               application=args.application, expires_at=args.expires_at,
                               public_receipt=args.public_receipt, synthetic=args.synthetic,
                               chunk_bytes=args.chunk_bytes)
            result = {"schema": "pqgc03-packed/v1", "manifest_sha256": sha256(canonical(m)),
                      "session_id": m["session_id"], "ciphertext_bytes": m["artifact"]["bytes"],
                      "manifest_bytes": len(canonical(m))}
        elif args.command == "release-status":
            result = release_status(args.profile)
        else:
            trust = {"expected_sha256": args.expected_sha256,
                     "expected_context_sha256": args.expected_context_sha256,
                     "expected_network": args.expected_network, "allow_synthetic": args.allow_synthetic}
            if args.command == "retire":
                raw = read_bounded(args.manifest)
                require(sha256(raw) == trust["expected_sha256"], "trusted manifest digest mismatch")
                m = parse_json(raw, canonical_only=True)
            else:
                m = load_manifest(args.manifest, **trust)
            if args.command in ("inspect", "claim", "retire"):
                store = Store(args.spool)
                if args.command == "inspect":
                    result = store.inspect(m, **trust)
                elif args.command == "retire":
                    result = store.retire(m, **trust)
                else:
                    result = store.claim(m, request_id=args.request_id, **trust)
            else:
                if args.source == "-":
                    require(args.command == "receive", "sender requires a regular source file")
                    manager = contextlib.nullcontext(PipeInput(sys.stdin.buffer.fileno(), args.idle_timeout, args.transfer_timeout))
                else:
                    manager = _open_regular(Path(args.source))
                with manager as source:
                    if args.command == "send":
                        send_ciphertext(m, source, sys.stdout.buffer, offset=args.offset, **trust)
                        return 0
                    result = Store(args.spool).receive(m, source, source_offset=args.offset, **trust)
        sys.stdout.buffer.write(canonical(result))
        return 0
    except (SessionError, OSError, sqlite3.Error) as exc:
        # Error receipts never carry application acceptance or labels.
        sys.stderr.buffer.write(canonical({"schema": "pqgc03-error/v1", "error": str(exc),
                                          "settlement_authorized": False}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
