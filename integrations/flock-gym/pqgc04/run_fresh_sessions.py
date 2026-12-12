#!/usr/bin/env python3
"""Run fresh F6 producer, transport and separate-process evaluator sessions.

All proof bytes and active labels stay in an owner-only disposable workspace.
The output is a bounded public engineering receipt. The locally authenticated
binding and private label packet exercise a trusted producer/control plane.
Application-statement binding and label acquisition remain separate work.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "pqgc03"))
import pqgc_session as pq

PROFILE = pq.PROFILES["F6"]
BINDING_FIELDS = set("""schema profile_id source_commit gsv_rev trace05b_rev
netlist_sha256 context_sha256 producer_session_id trial gates ands input_bits
output_bits acceptance_bit ciphertext_bytes ciphertext_sha256 ciphertext_blake3
ciphertext_merkle_root public_receipt_sha256 private_packet_bytes
private_packet_sha256 proof_input_sha256 expected_output_sha256 input_commits_root
output_commits_sha256""".split())
EVALUATION_FIELDS = set("""schema profile_id context_sha256 producer_session_id
public_binding_sha256 public_receipt_sha256 private_packet_bytes
private_packet_sha256 ciphertext_bytes ciphertext_sha256 ciphertext_blake3
ciphertext_merkle_root netlist_sha256 proof_input_sha256 computed_output_sha256
input_commits_root output_commits_sha256 inputs_verified outputs_verified
computed_acceptance security_flags settlement_authorized""".split())
PRIVATE_PACKET_BYTES = 117_658_680


class ChildFailure(pq.SessionError):
    def __init__(self, safe_record: dict):
        self.safe_record = safe_record
        super().__init__("child process failed: " + safe_record["log_name"])


def safe_child_messages(log: Path) -> list[str]:
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size - 256 * 1024))
        lines = stream.read(256 * 1024).decode("utf-8", errors="replace").splitlines()
    pattern = r"PQGC04_(?:ERROR|PHASE) [a-z0-9_-]{1,64}"
    return [line for line in lines if re.fullmatch(pattern, line)][-8:]


def digest_file(path: Path) -> str:
    with pq._open_regular(path) as stream:
        h = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
        return h.hexdigest()


def load_json(path: Path, limit: int = pq.MANIFEST_LIMIT) -> dict:
    return pq.parse_json(pq.read_bounded(path, limit), limit)


def select_cases(document: dict) -> list[dict]:
    pq.require(document.get("schema") == "pqgc01b-neon-fixtures/v1"
               and document.get("mode") == "full-composition", "fixture schema/mode")
    pq.require(document.get("input_bits") == 1_361_728
               and document.get("output_bits") == 133_596
               and document.get("acceptance_bit") == 133_339, "fixture geometry")
    rows = document.get("rows")
    pq.require(type(rows) is list and 2 <= len(rows) <= 32, "fixture row count")
    for index, row in enumerate(rows):
        pq.require(type(row) is dict and type(row.get("trial")) is int
                   and row["trial"] == index, "fixture trial sequence")
    honest = next((row for row in rows if row.get("id") == "honest"), None)
    reject = next((row for row in rows if row.get("id") == "inherited_reject_final_c"), None)
    pq.require(honest is not None and reject is not None, "required native cases absent")
    selected = []
    for row, expected in ((honest, True), (reject, False)):
        pq.require(row.get("acceptance") is expected, "fixture acceptance")
        try:
            raw_input = bytes.fromhex(row["input_hex"])
            raw_output = bytes.fromhex(row["output_hex"])
        except (KeyError, TypeError, ValueError) as exc:
            raise pq.SessionError("fixture byte encoding") from exc
        pq.require(len(raw_input) == 170_216 and len(raw_output) == 16_700,
                   "fixture byte lengths")
        pq.require(raw_output[-1] >> 4 == 0, "fixture output tail padding")
        actual = bool((raw_output[133_339 // 8] >> (133_339 % 8)) & 1)
        pq.require(actual is expected, "fixture acceptance bit mismatch")
        pq.require(pq.sha256(raw_input) == row.get("input_sha256")
                   and pq.sha256(raw_output) == row.get("expected_output_sha256"),
                   "fixture digest mismatch")
        selected.append({"trial": row["trial"], "case_id": row["id"],
                         "expected_acceptance": expected,
                         "proof_input_sha256": row["input_sha256"],
                         "expected_output_sha256": row["expected_output_sha256"]})
    return selected


def validate_binding(binding: dict, manifest: dict, binding_raw: bytes,
                     case: dict, context_sha: str) -> str:
    pq.require(set(binding) == BINDING_FIELDS, "evaluation binding fields")
    expected = {
        "schema": "pqgc04-evaluation-binding/v1", "profile_id": "F6",
        "source_commit": pq.SOURCE_COMMIT,
        "gsv_rev": "af374b4a5bb5a805ecaea749c61ff446986e8f10",
        "trace05b_rev": "795666a6ab0912b876aad3ef35b7f9dc187574dc",
        "netlist_sha256": PROFILE["netlist_sha256"], "context_sha256": context_sha,
        "producer_session_id": manifest["session_id"], "trial": case["trial"],
        "gates": PROFILE["gates"], "ands": PROFILE["ands"],
        "input_bits": 1_361_728, "output_bits": 133_596, "acceptance_bit": 133_339,
        "ciphertext_bytes": PROFILE["ciphertext_bytes"],
        "ciphertext_sha256": manifest["artifact"]["sha256"],
        "public_receipt_sha256": manifest["evidence"]["public_receipt_sha256"],
        "proof_input_sha256": case["proof_input_sha256"],
        "expected_output_sha256": case["expected_output_sha256"],
        "private_packet_bytes": PRIVATE_PACKET_BYTES,
    }
    for key, value in expected.items():
        pq.require(type(binding.get(key)) is type(value) and binding[key] == value,
                   "evaluation binding mismatch: " + key)
    for key in ("ciphertext_blake3", "ciphertext_merkle_root", "private_packet_sha256",
                "input_commits_root", "output_commits_sha256"):
        pq._hex(binding[key], "evaluation binding " + key)
    pq.require(manifest["evidence"]["proof_input_sha256"] == case["proof_input_sha256"]
               and manifest["evidence"]["reported_output_sha256"] == case["expected_output_sha256"]
               and manifest["evidence"]["producer_reported_acceptance"] is case["expected_acceptance"],
               "producer fixture parity")
    return pq.sha256(binding_raw)


def validate_evaluation(receipt: dict, binding: dict, binding_sha: str, case: dict) -> None:
    pq.require(set(receipt) == EVALUATION_FIELDS, "separate evaluator receipt fields")
    pq.require(receipt["schema"] == "pqgc04-separate-evaluation/v1", "separate evaluator schema")
    for key in ("profile_id", "context_sha256", "producer_session_id", "public_receipt_sha256",
                "private_packet_bytes", "private_packet_sha256", "ciphertext_bytes",
                "ciphertext_sha256", "ciphertext_blake3", "ciphertext_merkle_root",
                "netlist_sha256", "proof_input_sha256", "input_commits_root",
                "output_commits_sha256"):
        pq.require(type(receipt[key]) is type(binding[key]) and receipt[key] == binding[key],
                   "separate evaluator binding mismatch: " + key)
    pq.require(receipt["public_binding_sha256"] == binding_sha, "separate evaluator binding digest")
    pq.require(receipt["inputs_verified"] is True and receipt["outputs_verified"] is True,
               "separate evaluator label checks")
    pq.require(receipt["computed_acceptance"] is case["expected_acceptance"]
               and receipt["computed_output_sha256"] == case["expected_output_sha256"],
               "separate evaluator native parity")
    pq.require(pq.canonical(receipt["security_flags"]) == pq.canonical(pq.SECURITY_FLAGS)
               and receipt["settlement_authorized"] is False, "separate evaluator scope upgrade")


def checked_process(arguments: list[str], log: Path, *, env: dict | None = None,
                    expected_rejection: str | None = None, timeout: float = 3600) -> dict:
    start = time.perf_counter()
    with log.open("xb") as output:
        os.chmod(log, 0o600)
        process = subprocess.Popen(arguments, stdout=output, stderr=subprocess.STDOUT,
                                   env=env, start_new_session=True)
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise ChildFailure({"log_name": log.name, "exit_code": process.returncode,
                                "timed_out": True, "safe_messages": safe_child_messages(log)}) from None
    result = {"exit_code": code, "elapsed_seconds": round(time.perf_counter() - start, 6),
              "pid": process.pid}
    expected = code == 2 if expected_rejection is not None else code == 0
    messages = safe_child_messages(log)
    if expected_rejection is not None:
        expected = expected and "PQGC04_ERROR " + expected_rejection in messages
    if not expected:
        raise ChildFailure({**result, "log_name": log.name, "timed_out": False,
                            "expected_rejection": expected_rejection, "safe_messages": messages})
    return result


@contextmanager
def flip_first_byte(path: Path):
    with path.open("r+b", buffering=0) as stream:
        original = stream.read(1)
        pq.require(len(original) == 1, "mutation requires a nonempty regular file")
        stream.seek(0)
        stream.write(bytes([original[0] ^ 1]))
        os.fsync(stream.fileno())
        try:
            yield
        finally:
            stream.seek(0)
            stream.write(original)
            os.fsync(stream.fileno())


def expect_session_error(operation) -> None:
    try:
        operation()
    except pq.SessionError:
        return
    raise pq.SessionError("negative transport control unexpectedly succeeded")


def run_case(runner: Path, config: Path, fixtures: Path, root: Path, case: dict,
             nonce: str, previous_packet: Path | None,
             espressovm_repository: Path | None = None) -> tuple[dict, Path]:
    case_root = root / case["case_id"]
    case_root.mkdir(mode=0o700)
    public_root, private_root = case_root / "export", case_root / "private"
    context = {"schema": "pqgc04-local-control-context/v1", "network": "staging",
               "application": "pqgc04-reproduction", "run_nonce": nonce,
               "case_id": case["case_id"], "proof_input_sha256": case["proof_input_sha256"],
               "statement_binding": "external-context-only"}
    context_sha = pq.sha256(pq.canonical(context))
    adapter = None
    if espressovm_repository is not None:
        from application_adapter import prepare_case
        adapter = prepare_case(espressovm_repository, case, nonce, HERE.parents[2])
        context, context_sha = adapter.context, adapter.context_sha256
    environment = {**os.environ, "PQGC03_EXPORT_DIR": str(public_root),
                   "PQGC04_PRIVATE_EXPORT_DIR": str(private_root),
                   "PQGC04_CONTEXT_SHA256": context_sha, "RUST_BACKTRACE": "0"}
    print("PQGC04 case=" + case["case_id"] + " phase=fresh-garble", flush=True)
    producer = checked_process([str(runner), "garble", str(config), str(fixtures),
                                str(case_root / "producer"), str(case["trial"]),
                                str(case["trial"] + 1)], case_root / "producer.log", env=environment)
    sessions = list(public_root.iterdir())
    pq.require(len(sessions) == 1 and sessions[0].is_dir()
               and re.fullmatch(r"[0-9a-f]{64}", sessions[0].name) is not None,
               "producer exported session count/identity")
    exported = sessions[0]
    source = exported / "ciphertext.ct"
    packet = private_root / exported.name / "evaluator-inputs.bin"
    binding_path = exported / "evaluation-binding.json"
    binding_raw = pq.read_bounded(binding_path)
    binding = pq.parse_json(binding_raw)
    manifest_path = case_root / "manifest.json"
    start = time.perf_counter()
    manifest = pq.build_manifest(source, manifest_path, profile_id="F6", context_sha256=context_sha,
                                 application=adapter.application if adapter else "pqgc04-reproduction", network="staging",
                                 public_receipt=exported / "public-receipt.json")
    pack_seconds = time.perf_counter() - start
    binding_sha = validate_binding(binding, manifest, binding_raw, case, context_sha)
    pq.require(packet.stat().st_size == PRIVATE_PACKET_BYTES, "private packet byte count")
    trust = {"expected_sha256": pq.sha256(manifest_path.read_bytes()),
             "expected_context_sha256": context_sha, "expected_network": "staging"}
    spool = case_root / "spool"
    receiver = pq.Store(spool)
    interrupted_after = 2 * pq.DEFAULT_CHUNK_BYTES + 13
    with source.open("rb") as stream:
        prefix = stream.read(interrupted_after)
    try:
        receiver.receive(manifest, io.BytesIO(prefix), **trust)
    except pq.SessionError as error:
        pq.require("truncated" in str(error), "unexpected interrupted-transfer failure")
    else:
        raise pq.SessionError("interrupted ciphertext unexpectedly admitted")
    del prefix
    receiver = pq.Store(spool)
    progress = receiver.inspect(manifest, **trust)
    pq.require(progress["resume_offset"] == 2 * pq.DEFAULT_CHUNK_BYTES, "verified resume boundary")
    start = time.perf_counter()
    application_admission = None
    if adapter is None:
        with source.open("rb", buffering=0) as stream:
            admitted = receiver.receive(manifest, stream, **trust)
    else:
        application_admission = {
            "provenance": adapter.provenance,
            "scope": "owned placeholder settlement statement with zero payout",
            "received": adapter.receive(manifest_path, spool, source,
                                        expected_manifest_sha256=trust["expected_sha256"]),
            "inspected": adapter.inspect(manifest_path, spool,
                                         expected_manifest_sha256=trust["expected_sha256"]),
        }
        admitted = receiver.inspect(manifest, **trust)
    receive_seconds = time.perf_counter() - start
    request_id = pq.sha256(b"pqgc04 separate evaluator request/v1" + bytes.fromhex(binding_sha))
    start = time.perf_counter()
    if adapter is not None:
        application_admission["claimed"] = adapter.claim(
            manifest_path, spool, expected_manifest_sha256=trust["expected_sha256"], request_id=request_id)
    claim = pq.Store(spool).claim(manifest, request_id=request_id, **trust)
    claim_seconds = time.perf_counter() - start
    if application_admission is not None:
        for operation in ("received", "inspected", "claimed"):
            admission = application_admission[operation]
            pq.require(admission["session_id"] == manifest["session_id"]
                       and admission["manifest_sha256"] == trust["expected_sha256"]
                       and admission["ciphertext_sha256"] == manifest["artifact"]["sha256"]
                       and admission["context_sha256"] == context_sha,
                       "application admission artifact binding")
        pq.require(application_admission["claimed"]["request_id"] == request_id
                   and application_admission["claimed"]["handoff_state"] == "handed_off",
                   "application admission claim identity")
    pq.require(claim == pq.Store(spool).claim(manifest, request_id=request_id, **trust),
               "idempotent claim mismatch")
    expect_session_error(lambda: pq.Store(spool).claim(manifest, request_id="0" * 64, **trust))
    for receipt in (admitted, claim):
        pq.require(receipt["state"] == "ARTIFACT_READY_FOR_EVALUATION"
                   and receipt["evaluator_verdict"] is None
                   and receipt["settlement_authorized"] is False, "transport scope upgraded")
    received = spool / manifest["session_id"] / "ciphertext.bin"
    pq.require(received.is_file() and not received.is_symlink()
               and received.resolve() != source.resolve(), "received ciphertext path")
    source.unlink()
    pq.require(not source.exists(), "producer copy removal")
    print("PQGC04 case=" + case["case_id"] + " phase=separate-evaluate", flush=True)
    evaluation_path = case_root / "separate-evaluation.json"

    def evaluator_args(output: Path, *, digest: str = binding_sha, context_digest: str = context_sha,
                       private_packet: Path = packet) -> list[str]:
        return [str(runner), "evaluate-session", str(config), str(binding_path), str(received),
                str(private_packet), digest, context_digest, str(output)]

    evaluator = checked_process(evaluator_args(evaluation_path), case_root / "evaluator.log",
                                env={**os.environ, "RUST_BACKTRACE": "0"})
    pq.require(producer["pid"] != evaluator["pid"], "producer/evaluator process identity")
    evaluated = load_json(evaluation_path)
    validate_evaluation(evaluated, binding, binding_sha, case)
    controls = {}

    def reject(name: str, code: str, **kwargs) -> None:
        output = case_root / (name + "-unexpected-receipt.json")
        result = checked_process(evaluator_args(output, **kwargs), case_root / (name + ".log"),
                                 env={**os.environ, "RUST_BACKTRACE": "0"},
                                 expected_rejection=code, timeout=180)
        pq.require(not output.exists(), "rejected evaluator wrote a receipt")
        controls[name] = {"rejected": True, "exit_code": result["exit_code"],
                          "rejection_code": code, "elapsed_seconds": result["elapsed_seconds"]}

    reject("wrong_binding_digest", "binding_digest", digest="0" * 64)
    reject("wrong_context", "context", context_digest="0" * 64)
    with flip_first_byte(packet):
        reject("damaged_private_packet", "packet_digest")
    with packet.open("r+b", buffering=0) as stream:
        stream.seek(-1, io.SEEK_END)
        last = stream.read(1)
        stream.truncate(PRIVATE_PACKET_BYTES - 1)
        try:
            reject("truncated_private_packet", "packet_length")
        finally:
            stream.seek(0, io.SEEK_END)
            stream.write(last)
            os.fsync(stream.fileno())
    os.chmod(packet, 0o644)
    try:
        reject("publicly_readable_private_packet", "packet_permissions")
    finally:
        os.chmod(packet, 0o600)
    with flip_first_byte(received):
        reject("damaged_received_ciphertext", "ciphertext_digest")
    if previous_packet is not None:
        reject("cross_session_private_packet", "packet_digest", private_packet=previous_packet)
    retired = receiver.retire(manifest, **trust)
    expect_session_error(lambda: pq.Store(spool).claim(manifest, request_id=request_id, **trust))
    pq.require(retired["state"] == "RETIRED" and retired["replay_tombstone_retained"] is True,
               "session retirement")
    producer_report = load_json(case_root / "producer" /
                               ("full-composition-" + str(case["trial"]) + "-" + str(case["trial"] + 1) + ".json"))
    trial = producer_report["trials"][0]
    pq.require(producer_report["expanded_netlist_sha256"] == PROFILE["netlist_sha256"],
               "producer physical audit mismatch")
    result = {
        **case, "status": "PASS", "context": context, "context_sha256": context_sha,
        "application_admission": application_admission,
        "producer_session_id": manifest["session_id"], "manifest_sha256": trust["expected_sha256"],
        "manifest_bytes": manifest_path.stat().st_size, "public_binding_sha256": binding_sha,
        "public_binding_bytes": len(binding_raw), "ciphertext_sha256": manifest["artifact"]["sha256"],
        "ciphertext_bytes": PROFILE["ciphertext_bytes"], "private_packet_bytes": packet.stat().st_size,
        "public_binding": binding, "separate_evaluation": evaluated,
        "transport": {"admission_state": admitted["state"], "chunk_count": len(manifest["artifact"]["chunks"]),
                      "chunk_bytes": manifest["artifact"]["chunk_bytes"],
                      "interrupted_after_bytes": interrupted_after,
                      "verified_resume_offset": progress["resume_offset"],
                      "same_request_retry_equal": True, "different_request_rejected": True,
                      "producer_copy_removed_before_evaluation": True,
                      "evaluated_received_copy": True, "retired_claim_rejected": True,
                      "replay_tombstone_retained": True, "evaluator_verdict": None,
                      "settlement_authorized": False},
        "controls": controls,
        "timings": {"producer_seconds": producer["elapsed_seconds"],
                    "separate_evaluator_seconds": evaluator["elapsed_seconds"],
                    "pack_seconds": round(pack_seconds, 6), "resumed_receive_seconds": round(receive_seconds, 6),
                    "claim_rehash_seconds": round(claim_seconds, 6),
                    "garble_ns": trial["garble_ns"], "producer_evaluate_ns": trial["evaluate_ns"],
                    "producer_trace_ns": trial["trace_evaluate_ns"]},
        "producer_peak_rss_bytes": producer_report["peak_process_rss_bytes"],
        "fresh_os_random_seed": True, "separate_process": True,
        "security_flags": pq.SECURITY_FLAGS.copy(), "settlement_authorized": False,
    }
    print("PQGC04 case=" + case["case_id"] + " status=PASS acceptance="
          + str(evaluated["computed_acceptance"]).lower(), flush=True)
    return result, packet


def run(runner: Path, config: Path, fixtures: Path, workdir: Path, out: Path,
        espressovm_repository: Path | None = None) -> dict:
    runner, config, fixtures, workdir, out = [p.resolve() for p in (runner, config, fixtures, workdir, out)]
    pq.require(not workdir.exists() and not workdir.is_symlink(), "session workspace must be new")
    pq.require(not out.exists() and out.parent.is_dir(), "receipt destination must be new")
    document = load_json(fixtures, 32 * 1024 * 1024)
    cases = select_cases(document)
    workdir.mkdir(mode=0o700)
    started = datetime.now(timezone.utc).isoformat()
    nonce = secrets.token_hex(32)
    results, previous_packet = [], None
    try:
        for case in cases:
            result, previous_packet = run_case(runner, config, fixtures, workdir, case, nonce, previous_packet,
                                               espressovm_repository)
            results.append(result)
        pq.require(len({r["producer_session_id"] for r in results}) == 2
                   and len({r["ciphertext_sha256"] for r in results}) == 2
                   and len({r["public_binding"]["private_packet_sha256"] for r in results}) == 2,
                   "fresh session identity/digest collision")
        result = {"schema": "pqgc04-fresh-f6-sessions/v1", "status": "PASS", "profile_id": "F6",
                  "scope": "fresh F6 garbling and separate-process evaluation with a trusted local producer",
                  "started_at_utc": started, "completed_at_utc": datetime.now(timezone.utc).isoformat(),
                  "source_commit": os.environ.get("GITHUB_SHA"), "runner_sha256": digest_file(runner),
                  "fixture_file_sha256": digest_file(fixtures), "config_file_sha256": digest_file(config),
                  "transport_source_sha256": digest_file(HERE.parent / "pqgc03/pqgc_session.py"),
                  "orchestrator_sha256": digest_file(Path(__file__)), "fresh_full_garbling": True,
                  "honest_cases": 1, "rejecting_cases": 1, "separate_evaluator_processes": 2,
                  "real_espressovm_admission": espressovm_repository is not None,
                  "different_session_ids": True, "different_ciphertext_hashes": True,
                  "ciphertext_bytes_per_session": PROFILE["ciphertext_bytes"],
                  "private_packet_bytes_per_session": PRIVATE_PACKET_BYTES,
                  "temporary_label_material_published": False,
                  "authenticated_label_acquisition_bytes": None, "production_total_bytes": None,
                  "cases": results, "security_flags": pq.SECURITY_FLAGS.copy(),
                  "settlement_authorized": False,
                  "open_requirements": ["authenticated evaluator input-label delivery",
                                        "malicious-garbler security qualification",
                                        "application statement to circuit input binding",
                                        "independent cryptographic release review"]}
        pq.write_once(out, pq.canonical(result))
        return result
    except (pq.SessionError, OSError, KeyError, IndexError, TypeError, ValueError) as exc:
        failure = {"schema": "pqgc04-fresh-f6-failure/v1", "status": "FAIL",
                   "started_at_utc": started, "completed_cases": results,
                   "error_type": type(exc).__name__, "settlement_authorized": False}
        if isinstance(exc, ChildFailure):
            failure["child_failure"] = exc.safe_record
        pq.write_once(out.with_name(out.stem + "-failure.json"), pq.canonical(failure))
        raise
    finally:
        shutil.rmtree(workdir)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runner", "config", "fixtures", "workdir", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--espressovm-repository", type=Path)
    args = parser.parse_args()
    try:
        result = run(args.runner, args.config, args.fixtures, args.workdir, args.out, args.espressovm_repository)
        print(json.dumps({"status": result["status"], "fresh_sessions": len(result["cases"]),
                          "computed_acceptance": [r["separate_evaluation"]["computed_acceptance"]
                                                  for r in result["cases"]],
                          "ciphertext_bytes_per_session": result["ciphertext_bytes_per_session"],
                          "private_packet_bytes_per_session": result["private_packet_bytes_per_session"],
                          "settlement_authorized": False}, sort_keys=True))
        return 0
    except (pq.SessionError, OSError, KeyError, IndexError, TypeError, ValueError) as exc:
        # Error strings here contain fixed diagnostics, path names or public
        # field names. Native panic/debug output stays in the disposable log.
        print(json.dumps({"status": "FAIL", "error": str(exc), "settlement_authorized": False}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
