#!/usr/bin/env python3
"""Replay the frozen V44 baseline and expose the Neon completion contract."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import time
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ARCHIVE = "97bab2b49563a3455ca7ad919513113b9af82653"
TESTED = "a45e1a3a53c62438d121b313f01e2c07474dd26a"
FLOCK = "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
TRACE = "795666a6ab0912b876aad3ef35b7f9dc187574dc"
GSV = "af374b4a5bb5a805ecaea749c61ff446986e8f10"
BUNDLE = "3f8845d2158ddc8334afaa68b8dea12412ba5446d38cd083efaec7938a4b22da"
REPO = "https://github.com/patrickdugan/zk-rusto-no-bitcoino.git"
PINS = {"baseline-sidecar": (REPO, ARCHIVE), "flock": ("https://github.com/succinctlabs/flock.git", FLOCK), "trace05b": (REPO, TRACE)}
PHASES = ("plans", "native", "oracle", "build", "physical", "garble", "compare")
FIXED_HASHES = {
    "netlists/f128.bristol": "50d3d96ac630ad9b3aaf227c871db3ee83ae017de43232a2e0df79c0788868b0",
    "netlists/lincheck-transcript.pqgcpb": "16f92736cc2e24b38e5f8eb77d1fe90f0d1821dc08d27b4c88bd03355efa0fcc",
    "netlists/matrix-program-v44.json": "0f2206c6b6a86360848d158052c1ff1d53a9cd3d8d9bfa9c5599b972bc51ea01",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_json(path, cap=4 * 1024 * 1024):
    with path.open("rb") as stream:
        raw = stream.read(cap + 1)
    require(len(raw) <= cap, f"JSON byte cap: {path.name}")
    return json.loads(raw)


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".pending")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def git(directory, *args):
    return subprocess.check_output(["git", "-C", str(directory), *args], stderr=subprocess.PIPE, timeout=120)


def tool_version(argv, env=None):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=20, env=env)
        text = (result.stdout + result.stderr).strip()
        return {"available": result.returncode == 0, "version": text[:1024]}
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"available": False, "version": str(error)[:1024]}


def tools(node="node"):
    env = dict(os.environ, RUSTUP_TOOLCHAIN="1.100.1")
    versions = {"git": tool_version(["git", "--version"]), "node": tool_version([node, "--version"]), "rustc": tool_version(["rustc", "--version"], env), "cargo": tool_version(["cargo", "--version"], env)}
    missing = []
    if sys.version_info < (3, 11):
        missing.append("Python >=3.11")
    if platform.system() != "Linux":
        missing.append("Linux or WSL2 for the registered RSS units")
    if not versions["git"]["available"]:
        missing.append("Git")
    if not versions["node"]["available"] or not versions["node"]["version"].startswith("v22."):
        missing.append("Node 22")
    if not versions["rustc"]["available"] or not versions["rustc"]["version"].startswith("rustc 1.100.1 "):
        missing.append("Rust 1.100.1")
    if not versions["cargo"]["available"]:
        missing.append("Cargo for Rust 1.100.1")
    return {"python": sys.version.split()[0], "platform": platform.system(), "versions": versions, "missing": missing, "replay_ready": not missing}


def verify_baseline():
    """Check immutable Git objects so later Neon edits cannot rewrite the baseline."""
    folder = "integrations/flock-gym/"
    get = lambda name: git(ROOT, "show", f"{ARCHIVE}:{folder}{name}")
    blob = get("sources_v44.zip")
    receipt = json.loads(get("sources_v44_receipt.json"))
    require(len(blob) == receipt["bytes"] == 133315, "V44 bundle byte count")
    require(digest(blob) == receipt["sha256"] == BUNDLE, "V44 bundle digest")
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        names = archive.namelist()
        expected = set(receipt["source_sha256"]) | {"V44_BUNDLE_MANIFEST.json"}
        require(len(names) == len(set(names)) == 35 and set(names) == expected, "V44 bundle membership")
        require(archive.testzip() is None, "V44 ZIP integrity")
        for name, sha in receipt["source_sha256"].items():
            value = archive.read(name)
            require(digest(value) == sha, f"V44 member hash: {name}")
            require(value == git(ROOT, "show", f"{ARCHIVE}:{name}"), f"V44 Git/archive member: {name}")
    hosted = json.loads(get("native_v44_receipt.json"))
    require(hosted["hosted_passed"] is True and hosted["tested_code_commit"] == TESTED, "V44 hosted provenance")
    require(hosted["comparison"]["native_cases"] == 21 and hosted["comparison"]["complete_verifier_garbled"] is False, "V44 scope")
    require(hosted["comparison"]["arms"][1]["ciphertext_bytes"] == 423459184, "V44 connected bytes")
    require(hosted["comparison"]["arms"][1]["combined_accept"] == [True, False, False, False], "V44 connected decisions")
    return {"archive_commit": ARCHIVE, "tested_commit": TESTED, "bundle_sha256": BUNDLE, "bundle_bytes": len(blob), "bundle_members": len(names), "all_members_match_git": True, "historical_v44_hosted_pass": True, "full_verifier_complete": False}


def check(node="node", require_tools=False):
    baseline = verify_baseline()
    contract = read_json(HERE / "stages.json")
    require(contract is not None, "stage contract")
    environment = tools(node)
    if require_tools:
        require(environment["replay_ready"], "Missing replay prerequisites: " + ", ".join(environment["missing"]))
    return {"schema": "pqgc-neon-preflight/v1", "status": "CHECK_PASS" if environment["replay_ready"] else "CHECK_PASS_TOOLS_MISSING", "baseline": baseline, "environment": environment, "stage_contract_sha256": file_digest(HERE / "stages.json"), "fresh_baseline_replayed": False}


def owned_work(path, create=False):
    work = path.expanduser().resolve()
    require(work != ROOT and ROOT not in work.parents, "Work directory must be outside the research checkout")
    require(not any((parent / ".git").exists() for parent in (work, *work.parents)), "Work directory must be outside every Git checkout")
    marker = work / "WORKSPACE.json"
    expected = {"schema": "pqgc-neon-workspace/v1", "pins": {name: {"url": url, "commit": sha} for name, (url, sha) in PINS.items()}}
    if create and not marker.exists():
        require(not work.exists() or not any(work.iterdir()), "Existing nonempty work directory has no Neon ownership marker")
        work.mkdir(parents=True, exist_ok=True)
        write_json(marker, expected)
    require(marker.is_file() and read_json(marker) == expected, "Missing or incompatible Neon workspace marker; bootstrap a fresh directory")
    return work


def bootstrap(path):
    work = owned_work(path, True)
    require(shutil.disk_usage(work).free >= 12 * 1024**3, "Bootstrap needs at least 12 GiB free; reserve 24 GiB for the full run")
    for name, (url, sha) in PINS.items():
        target = work / name
        if not target.exists():
            target.mkdir()
            subprocess.run(["git", "init", str(target)], check=True, capture_output=True, timeout=30)
            subprocess.run(["git", "-C", str(target), "remote", "add", "origin", url], check=True, timeout=30)
        require(git(target, "remote", "get-url", "origin").decode().strip() == url, f"Origin mismatch: {name}")
        current = subprocess.run(["git", "-C", str(target), "rev-parse", "HEAD"], capture_output=True, text=True)
        if current.returncode == 0:
            require(current.stdout.strip() == sha, f"Pinned checkout moved: {name}")
        else:
            subprocess.run(["git", "-C", str(target), "fetch", "--depth=1", "origin", sha], check=True, timeout=600)
            subprocess.run(["git", "-C", str(target), "checkout", "--detach", sha], check=True, timeout=120)
        require(git(target, "rev-parse", "HEAD").decode().strip() == sha, f"Checkout pin: {name}")
    for name in ("plans", "netlists", "native-synthetic", "fixtures", "receipts", "logs"):
        (work / name).mkdir(exist_ok=True)
    pkg = work / "trace05b/integrations/bitvm3-nova/whir-bitvm"
    require(all(GSV in (pkg / name).read_text() for name in ("Cargo.toml", "Cargo.lock")), "GSV dependency pin")
    return {"schema": "pqgc-neon-bootstrap/v1", "status": "BOOTSTRAP_PASS", "work_dir": str(work), "pins": {name: sha for name, (_, sha) in PINS.items()}, "full_verifier_complete": False}


@dataclass
class Step:
    id: str
    phase: str
    argv: list[str]
    stdout: str
    outputs: list[str]
    action: str = "command"
    env: dict[str, str] | None = None


def steps(work, node="node"):
    d = work / "baseline-sidecar/integrations/flock-gym"
    pkg = work / "trace05b/integrations/bitvm3-nova/whir-bitvm"
    result = [Step("provenance", "plans", [node], "receipts/runtime.json", ["receipts/runtime.json"], "provenance")]
    def add(identifier, phase, program, args, stdout=None, outputs=(), env=None):
        out = stdout or f"logs/{identifier}.stdout.log"
        result.append(Step(identifier, phase, program + list(map(str, args)), out, [out, *outputs], env=env))
    def js(identifier, script, args, output, files=()):
        add(identifier, "plans", [node, "--max-old-space-size=4096", str(d / script)], args, "receipts/" + output, files)
    js("public-balanced", "matrix_balanced_probe.mjs", ["plans"], "matrix-balanced.json", ["plans/matrix_forward_dag.bin", "plans/matrix_balanced_dag.bin"])
    js("public-rank", "matrix_rank_probe.mjs", ["plans"], "matrix-rank.json", ["plans/matrix_rank_256.bin"])
    js("f128", "mixed675_bristol.mjs", ["netlists/f128.bristol"], "f128-construction.json", ["netlists/f128.bristol"])
    for identifier, script, args, output, produced in [
        ("v39", "inner_transcript_v39.mjs", ["netlists", "netlists/f128.bristol"], "v39-construction.json", "inner-transcript.pqgcpb"),
        ("v40", "merged_transcript_v40.mjs", ["netlists", "netlists/inner-transcript.pqgcpb"], "v40-construction.json", "merged-transcript.pqgcpb"),
        ("v41", "full_transcript_v41.mjs", ["netlists", "netlists/merged-transcript.pqgcpb"], "v41-construction.json", "full-transcript.pqgcpb"),
        ("inverse", "extension_fragments_v21.mjs", ["netlists/f128.bristol", "netlists"], "inverse-construction.json", "inverse6750.bristol"),
        ("zerocheck", "zerocheck_v42.mjs", ["netlists", "netlists/f128.bristol", "netlists/inverse6750.bristol"], "zerocheck-construction.json", "zerocheck.pqgcpb"),
        ("zerocheck-connected", "connect_zerocheck_v42.mjs", ["netlists", "netlists/full-transcript.pqgcpb", "netlists/zerocheck.pqgcpb"], "zerocheck-transcript-construction.json", "zerocheck-transcript.pqgcpb"),
        ("lincheck", "lincheck_v43.mjs", ["netlists", "netlists/f128.bristol"], "lincheck-construction.json", "lincheck.pqgcpb"),
        ("lincheck-connected", "connect_lincheck_v43.mjs", ["netlists", "netlists/zerocheck-transcript.pqgcpb", "netlists/lincheck.pqgcpb"], "v43-construction.json", "lincheck-transcript.pqgcpb"),
        ("matrix-program", "matrix_program_v44.mjs", ["netlists", "plans/matrix_balanced_dag.bin", "plans/matrix_rank_256.bin"], "matrix-construction.json", "matrix-program-v44.json"),
    ]:
        js(identifier, script, args, output, ["netlists/" + produced])
    add("bundle", "plans", [sys.executable, str(d / "make_bundle_v44.py")], ["--check"], "receipts/sources-bundle.json")
    add("ledger", "plans", [sys.executable, str(d / "ledger_v44.py")], [work / "flock"], "receipts/ledger.json")
    add("source-audit", "plans", [sys.executable, str(d / "source_audit_v44.py")], [work / "flock"], "receipts/source-audit.json")
    result.append(Step("plan-gate", "plans", [], "receipts/plan-gate.json", ["receipts/plan-gate.json"], "plan-gate"))
    add("instrument", "native", [sys.executable, str(d / "instrument_v44_reference.py")], [work / "flock"], outputs=["flock/crates", "flock/Cargo.lock", "flock/Cargo.toml"])
    native_env = {"PQGC_V39_DIR": str(work / "native-synthetic"), "PQGC_V44_PLAN_DIR": str(work / "plans"), "CARGO_TARGET_DIR": str(work / "target-native")}
    timed = [sys.executable, str(d / "time_command_v44.py")]
    add("native-capture", "native", timed, [work / "flock/Cargo.lock", work / "receipts/native44", "cargo", "bench", "--locked", "--manifest-path", work / "flock/Cargo.toml", "-p", "flock-prover", "--bench", "verifier_hash_count", "--features", "hash-count,mul-count"], outputs=["native-synthetic", "receipts/native44.log", "receipts/native44.exit", "receipts/native44-resource.json"], env=native_env)
    add("native-receipt", "native", [sys.executable, str(d / "capture_native_v44_receipt.py")], ["native-synthetic", "plans", "receipts"], "receipts/native-capture.json")
    add("matrix-oracle", "oracle", [node, str(d / "matrix_controls_v44.mjs")], ["native-synthetic", "plans", "netlists/matrix-program-v44.json"], "receipts/matrix-controls.json")
    add("native-replay", "oracle", [node, str(d / "replay_native_v44.mjs")], ["native-synthetic", "netlists/matrix-program-v44.json", "fixtures"], "receipts/native-replay.json", ["fixtures"])
    add("connected-oracle", "oracle", [node, str(d / "connected_matrix_controls_v44.mjs")], ["fixtures/matrix-connected-fixtures.json", "plans"], "receipts/connected-matrix-controls.json")
    result.append(Step("install-runner", "build", [], "logs/install-runner.stdout.log", ["logs/install-runner.stdout.log", "trace05b/integrations/bitvm3-nova/whir-bitvm/src/bin/pqgc01b_matrix_v44_garble.rs"], "install-runner"))
    binary = work / "target-garbler/release/pqgc01b_matrix_v44_garble"
    add("build-runner", "build", timed, [pkg / "Cargo.lock", work / "receipts/build", "cargo", "build", "--release", "--locked", "--manifest-path", pkg / "Cargo.toml", "--bin", "pqgc01b_matrix_v44_garble"], outputs=[str(binary.relative_to(work)), "receipts/build.log", "receipts/build.exit", "receipts/build-resource.json"], env={"CARGO_TARGET_DIR": str(work / "target-garbler")})
    add("hostile-parser", "build", [sys.executable, str(d / "matrix_hostile_v44.py")], [binary, "netlists/matrix-program-v44.json", "netlists/f128.bristol"], "receipts/matrix-hostile.json")
    for name, phase, action, mode, prefix, fixture in [
        ("matrix-all", "physical", "audit", "matrix", "-", "matrix-all-fixtures.json"),
        ("matrix", "garble", "garble", "matrix", "-", "matrix-fixtures.json"),
        ("matrix-connected", "garble", "garble", "matrix-connected", "netlists/lincheck-transcript.pqgcpb", "matrix-connected-fixtures.json"),
    ]:
        args = [pkg / "Cargo.lock", work / f"receipts/{name}/run", binary, action, mode, "netlists/matrix-program-v44.json", "netlists/f128.bristol", prefix, "fixtures/" + fixture, "receipts/" + name]
        add(name, phase, timed, args, outputs=["receipts/" + name])
    add("comparison", "compare", [sys.executable, str(d / "compare_matrix_v44.py")], ["receipts", "fixtures"], "receipts/comparison.json")
    result.append(Step("seal", "compare", [], "receipts/neon-baseline.json", ["receipts/neon-baseline.json", "receipts/SHA256SUMS"], "seal"))
    return result


def plan(work, node="node"):
    work = work.expanduser().resolve()
    return {"schema": "pqgc-neon-run-plan/v1", "baseline_archive": ARCHIVE, "work_dir": str(work), "phases": list(PHASES), "execution": "Sequential arms; bounded timeout per invocation; successful steps resume only after output hashes match.", "steps": [asdict(s) for s in steps(work, node)]}


def snapshot(work, paths):
    files = set()
    for relative in paths:
        target = work / relative
        require(target.exists() and not target.is_symlink(), f"Missing or symlink output: {relative}")
        for path in target.rglob("*") if target.is_dir() else [target]:
            require(not path.is_symlink(), f"Symlink in outputs: {path}")
            if path.is_file():
                require(path.resolve().is_relative_to(work), "Output escapes workspace")
                files.add(path)
    require(len(files) <= 20000, "Checkpoint file count cap")
    return {str(path.relative_to(work)): {"bytes": path.stat().st_size, "sha256": file_digest(path)} for path in sorted(files)}


def same_outputs(work, recorded):
    for relative, expected in recorded.items():
        path = work / relative
        require(path.resolve().is_relative_to(work) and not path.is_symlink(), "Checkpoint path escapes workspace")
        require(path.is_file() and path.stat().st_size == expected["bytes"] and file_digest(path) == expected["sha256"], f"Checkpoint output changed: {relative}")


def action(work, name, env=None, node="node"):
    d = work / "baseline-sidecar/integrations/flock-gym"
    if name == "provenance":
        cpu = subprocess.check_output(["lscpu"], text=True, timeout=20)
        require(len(cpu) <= 65536, "CPU description byte cap")
        lock_paths = ("flock/Cargo.lock", "trace05b/integrations/bitvm3-nova/whir-bitvm/Cargo.lock")
        write_json(work / "receipts/runtime.json", {
            "schema": "pqgc-neon-runtime/v1", "scope": "Runtime at baseline start",
            "environment": tools(node), "cpu_lscpu": cpu,
            "threads": int(env["RAYON_NUM_THREADS"]),
            "pins": {name: sha for name, (_, sha) in PINS.items()},
            "garbler_commit": GSV,
            "cargo_locks_sha256": {name: file_digest(work / name) for name in lock_paths},
        })
    elif name == "plan-gate":
        pairs = [("f128-construction.json", "mixed675_bristol_receipt.json"), ("inverse-construction.json", "extension_fragments_v21_receipt.json"), ("matrix-construction.json", "matrix_program_v44_receipt.json"), ("ledger.json", "ledger_v44_receipt.json"), ("source-audit.json", "source_audit_v44_receipt.json")]
        for generated, expected in pairs:
            require(read_json(work / "receipts" / generated) == read_json(d / expected), f"Construction receipt: {generated}")
        require(read_json(work / "receipts/v43-construction.json") == read_json(d / "connected_lincheck_v43_receipt.json")["circuit"], "V43 constructor")
        for relative, sha in FIXED_HASHES.items():
            require(file_digest(work / relative) == sha, f"Generated digest: {relative}")
        write_json(work / "receipts/plan-gate.json", {"passed": True, "fixed_hashes": FIXED_HASHES, "fresh_native_replay_pending": True})
    elif name == "install-runner":
        destination = work / "trace05b/integrations/bitvm3-nova/whir-bitvm/src/bin/pqgc01b_matrix_v44_garble.rs"
        destination.parent.mkdir(exist_ok=True)
        shutil.copyfile(d / destination.name, destination)
        (work / "logs/install-runner.stdout.log").write_text(file_digest(destination) + "\n")
    elif name == "seal":
        require(read_json(work / "receipts/comparison.json")["passed"] is True, "Baseline comparison failed")
        receipts = work / "receipts"
        require(not list(receipts.rglob("*.ct")), "Ciphertext remains in receipt directory")
        write_json(receipts / "neon-baseline.json", {"schema": "pqgc-neon-baseline/v1", "status": "V44_REPLAY_PASS", "archive_commit": ARCHIVE, "comparison_sha256": file_digest(receipts / "comparison.json"), "full_verifier_complete": False})
        lines = [f"{file_digest(p)}  ./{p.relative_to(receipts)}" for p in sorted(receipts.rglob("*")) if p.is_file() and p.name != "SHA256SUMS"]
        (receipts / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    else:
        raise ValueError("Unknown action")


def stop_process(process):
    os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)


def execute(work, step, env, seconds):
    if step.action != "command":
        action(work, step.action, env, step.argv[0] if step.action == "provenance" else "node")
        return
    out = work / step.stdout
    out.parent.mkdir(parents=True, exist_ok=True)
    err = work / "logs" / (step.id + ".stderr.log")
    with out.open("wb") as stdout, err.open("wb") as stderr:
        process = subprocess.Popen(step.argv, cwd=work, env=dict(env, **(step.env or {})), stdout=stdout, stderr=stderr, start_new_session=True)
        try:
            code = process.wait(timeout=seconds)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            stop_process(process)
            raise
    require(code == 0, f"Step {step.id} exited {code}; inspect {out} and {err}")


def run(path, phase, budget, resume, node, threads):
    work = owned_work(path)
    require(60 <= budget <= 86400, "Budget must be between 60 and 86400 seconds")
    require(1 <= threads <= 8, "Thread count must be between one and eight")
    environment = tools(node)
    needed = environment["missing"]
    if phase == "plans":
        needed = [x for x in needed if x not in ("Rust 1.100.1", "Cargo for Rust 1.100.1")]
    require(not needed, "Missing replay prerequisites: " + ", ".join(needed))
    for name, (_, sha) in PINS.items():
        require(git(work / name, "rev-parse", "HEAD").decode().strip() == sha, f"Checkout pin changed: {name}")
    state_path = work / "state.json"
    state = read_json(state_path) if state_path.exists() else {"schema": "pqgc-neon-progress/v1", "driver_sha256": file_digest(Path(__file__)), "completed": {}, "phases": []}
    require(state["schema"] == "pqgc-neon-progress/v1" and state["driver_sha256"] == file_digest(Path(__file__)), "Driver changed; use a fresh managed workspace")
    sequence = steps(work, node)
    known = {step.id for step in sequence}
    require(set(state["completed"]) <= known, "Unknown checkpoint step")
    require(state["phases"] == list(PHASES[:len(state["phases"])]), "Checkpoint phases must form an ordered prefix")
    for finished in state["phases"]:
        require({s.id for s in sequence if s.phase == finished} <= set(state["completed"]), "Checkpoint claims an unfinished phase")
    for name in ("baseline-sidecar", "trace05b"):
        require(not git(work / name, "status", "--porcelain", "--untracked-files=no").strip(), f"Frozen tracked sources changed: {name}")
    if "instrument" not in state["completed"]:
        require(not git(work / "flock", "status", "--porcelain", "--untracked-files=no").strip(), "Flock is modified before a completed instrumentation checkpoint; use a fresh workspace")
    chosen = list(PHASES) if phase == "all" else [phase]
    required = PHASES[:PHASES.index(chosen[0])]
    require(all(p in state["phases"] for p in required), "Earlier baseline phases must pass first: " + ", ".join(required))
    if state["completed"]:
        require(resume, "Existing progress requires --resume")
        for record in state["completed"].values():
            same_outputs(work, record["outputs"])
    env = dict(os.environ, RUSTUP_TOOLCHAIN="1.100.1", RAYON_NUM_THREADS=str(threads), CARGO_BUILD_JOBS=str(threads), CUDA_VISIBLE_DEVICES="", CARGO_TERM_COLOR="never")
    (work / "receipts/sidecar-head.txt").write_text(ARCHIVE + "\n")
    deadline = time.monotonic() + budget
    for current_phase in chosen:
        for step in (s for s in sequence if s.phase == current_phase):
            if step.id in state["completed"]:
                continue
            remaining = deadline - time.monotonic()
            require(remaining > 0, "Budget exhausted; resume the managed workspace")
            print(f"NEON_STEP {step.phase}/{step.id}", flush=True)
            start = time.monotonic()
            try:
                execute(work, step, env, remaining)
                state["completed"][step.id] = {"elapsed_seconds": time.monotonic() - start, "outputs": snapshot(work, step.outputs)}
                state.pop("blocked", None)
            except BaseException as error:
                state["blocked"] = {"phase": current_phase, "step": step.id, "reason": str(error), "elapsed_seconds": time.monotonic() - start}
                write_json(state_path, state)
                raise
            write_json(state_path, state)
        if current_phase not in state["phases"]:
            state["phases"].append(current_phase)
        write_json(state_path, state)
    return {"schema": "pqgc-neon-run-result/v1", "status": "V44_REPLAY_PASS" if "compare" in state["phases"] else "BASELINE_PARTIAL", "completed_phases": state["phases"], "work_dir": str(work), "full_verifier_complete": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("check"); p.add_argument("--node", default="node"); p.add_argument("--require-tools", action="store_true")
    p = sub.add_parser("plan"); p.add_argument("--work-dir", type=Path, default=Path("/ABS/NEON_WORK")); p.add_argument("--node", default="node")
    p = sub.add_parser("bootstrap"); p.add_argument("--work-dir", type=Path, required=True)
    p = sub.add_parser("run"); p.add_argument("--work-dir", type=Path, required=True); p.add_argument("--phase", choices=(*PHASES, "all"), required=True); p.add_argument("--budget-seconds", type=int, default=21600); p.add_argument("--resume", action="store_true"); p.add_argument("--node", default="node"); p.add_argument("--threads", type=int, default=4)
    p = sub.add_parser("assess"); p.add_argument("evidence", type=Path); p.add_argument("--evidence-root", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "check":
        result = check(args.node, args.require_tools)
    elif args.command == "plan":
        result = plan(args.work_dir, args.node)
    elif args.command == "bootstrap":
        result = bootstrap(args.work_dir)
    elif args.command == "run":
        result = run(args.work_dir, args.phase, args.budget_seconds, args.resume, args.node, args.threads)
    else:
        from evidence import assess
        result = assess(args.evidence, args.evidence_root)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        print(json.dumps({"status": "BLOCKED", "reason": str(error), "full_verifier_complete": False}), file=sys.stderr)
        raise SystemExit(2)
