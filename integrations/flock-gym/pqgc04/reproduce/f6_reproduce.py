#!/usr/bin/env python3
"""Rebuild frozen F6 inputs in a private workspace using pinned checkouts.

This recipe compiles the existing circuit. It does not change its parameters or
declare a producer receipt to be an independently verified proof. Raw native
captures, fixtures, build logs and exported evaluator material stay private.
Only the workspace's public/ directory is intended for publication.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tarfile
import time


SOURCE = "7b517378b0bb5632031796f0b957f57e54a5acc9"
TRACE = "795666a6ab0912b876aad3ef35b7f9dc187574dc"
FLOCK = "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
GSV = "af374b4a5bb5a805ecaea749c61ff446986e8f10"
NETLIST = "ec49545782dc56e12ff034da70475c7c476f5de6d46ef33c422c6aa4675e48fa"
GATES = 1_230_788_482
ANDS = 63_356_851
PHASES = ("programs", "netlists", "native", "fixtures", "runner", "audit")
LOG_LIMIT = 8 * 1024 * 1024
HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[3]


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def json_bytes(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def save_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(path.name + ".pending")
    with temporary.open("wb") as stream:
        stream.write(json_bytes(value))
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def check(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def git(directory: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(directory), *args],
                                   stderr=subprocess.PIPE, text=True, timeout=120).strip()


def require_checkout(path: Path, expected: str) -> None:
    check(git(path, "rev-parse", "HEAD") == expected, f"wrong upstream revision: {path.name}")


def tree_hashes(path: Path) -> dict[str, str]:
    result = {}
    for item in sorted(path.rglob("*")):
        check(not item.is_symlink(), "source tree contains a symlink")
        if item.is_file():
            result[item.relative_to(path).as_posix()] = digest(item)
    return result


def extract_frozen_gym(repository: Path, destination: Path) -> None:
    archive = destination.parent / "frozen-sources.tar"
    with archive.open("wb") as output:
        subprocess.run(["git", "-C", str(repository), "archive", "--format=tar", SOURCE,
                        "integrations/flock-gym"], stdout=output, check=True, timeout=180)
    with tarfile.open(archive) as source:
        for member in source.getmembers():
            relative = Path(member.name)
            check(not relative.is_absolute() and ".." not in relative.parts,
                  "unsafe frozen archive member")
            target = destination / relative
            if member.isdir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
            else:
                check(member.isfile(), "frozen archive contains a nonregular member")
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                stream = source.extractfile(member)
                check(stream is not None, "unreadable archive member")
                with stream, target.open("xb") as output:
                    shutil.copyfileobj(stream, output, 64 * 1024)
    archive.unlink()


MATRIX_DRIVER = r'''import { readFileSync, writeFileSync } from "node:fs";
import { compileMatrixF2 } from "./pqgc02_f2_compile.mjs";
const dag = readFileSync("./work/round0-v48-repro/plans/matrix_balanced_dag.bin");
const rank = JSON.parse(readFileSync("./work/f2_split_rank.json", "utf8"));
const result = compileMatrixF2(dag, rank, true);
if (result.program.diagnostic_words.length !== 64 || result.counts[1] !== 30802)
  throw Error("F6 matrix must export 64 skip weights and contain 30,802 multiplications");
writeFileSync("./work/matrix-program-f6.json", JSON.stringify(result.program) + "\n");
console.log(JSON.stringify({schema:"pqgc04-f6-matrix/v1",multiplications:result.counts[1],diagnostic_words:64}));
'''


def prepare(work: Path, repository: Path) -> dict:
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    metadata = work / "source-manifest.json"
    if metadata.exists():
        saved = json.loads(metadata.read_text())
        check(saved["source_commit"] == SOURCE, "workspace source revision changed")
        check(saved["baseline_files"] == tree_hashes(work / "baseline"), "baseline source changed")
        check(saved["compiler_files"] == tree_hashes(work / "compiler"), "compiler source changed")
        return saved
    check(not (work / "baseline").exists() and not (work / "compiler").exists(),
          "incomplete preparation requires a fresh workspace")
    extract_frozen_gym(repository, work / "baseline")
    base = work / "baseline/integrations/flock-gym"
    compiler = work / "compiler"
    shutil.copytree(base, compiler)
    for name in ("work", "work/round0-v48-repro/plans", "netlists", "configs",
                 "reference-programs", "native-capture", "fixtures", "logs", "public", "audit"):
        (work / name).mkdir(parents=True, exist_ok=True, mode=0o700)
    entrants = base / "pqgc02/entrants"
    for name in ("f1_gf128_633_exact.json", "f1_gf256_1365.json"):
        shutil.copyfile(entrants / "f1_ag_multipliers" / name, work / "work" / name)
    shutil.copyfile(entrants / "f2_split_matrix/f2_split_rank.json", work / "work/f2_split_rank.json")
    # The archived entrant programs use ../../ imports and ./work inputs.
    # Their bytes are preserved in a matching disposable directory layout.
    helpers = compiler / "repro/helpers"
    helpers.mkdir(parents=True, mode=0o700)
    for relative in ("f1_ag_multipliers/pqgc02_f1_compile_bristol.mjs",
                     "f2_split_matrix/pqgc02_f2_compile.mjs",
                     "f5_endpoint_fusion/pqgc02_f5_v46_compile.mjs"):
        shutil.copyfile(entrants / relative, helpers / Path(relative).name)
    (helpers / "f6_matrix_driver.mjs").write_text(MATRIX_DRIVER)
    subprocess.run([sys.executable, str(entrants / "garblers/pqgc02_patch_sidecar.py"),
                    "f6", str(compiler)], cwd=work, check=True, timeout=120,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    record = {
        "schema": "pqgc04-f6-reproduction-sources/v1", "source_commit": SOURCE,
        "trace05b_commit": TRACE, "flock_commit": FLOCK, "gsv_commit": GSV,
        "baseline_files": tree_hashes(work / "baseline"),
        "compiler_files": tree_hashes(compiler),
    }
    save_json(metadata, record)
    save_json(work / "public/source-manifest.json", record)
    return record


@dataclass
class Step:
    name: str
    phase: str
    argv: list[str]
    outputs: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)


def make_steps(work: Path, repository: Path, trace: Path, flock: Path,
               runner_name: str, runner_source: Path | None) -> list[Step]:
    base = work / "baseline/integrations/flock-gym"
    d = work / "compiler"
    n = work / "netlists"
    plans = work / "work/round0-v48-repro/plans"
    refs = work / "reference-programs"
    h = d / "repro/helpers"
    steps: list[Step] = []

    def add(name: str, phase: str, argv: list, outputs: list = (), env: dict | None = None):
        steps.append(Step(name, phase, list(map(str, argv)), list(map(str, outputs)), env or {}))

    def node(name: str, phase: str, script: Path, args: list, outputs: list = ()):
        add(name, phase, ["node", "--max-old-space-size=4096", script, *args], outputs)

    node("matrix-balanced", "programs", base / "matrix_balanced_probe.mjs", [plans],
         [plans / "matrix_forward_dag.bin", plans / "matrix_transpose_dag.bin", plans / "matrix_balanced_dag.bin"])
    node("matrix-rank", "programs", base / "matrix_rank_probe.mjs", [plans], [plans / "matrix_rank_256.bin"])
    node("ag-primitives", "programs", h / "pqgc02_f1_compile_bristol.mjs", [],
         [work / "work/f128_ag633.bristol", work / "work/f256_ag1365.bristol"])
    node("matrix-f6", "programs", h / "f6_matrix_driver.mjs", [], [work / "work/matrix-program-f6.json"])
    node("merged-f5", "programs", h / "pqgc02_f5_v46_compile.mjs", [], [work / "work/merged-assist-program-f5.json"])
    node("reference-matrix", "programs", base / "matrix_program_v44.mjs",
         [refs, plans / "matrix_balanced_dag.bin", plans / "matrix_rank_256.bin"], [refs / "matrix-program-v44.json"])
    node("reference-ring", "programs", base / "ring_switch_program_v45.mjs", [refs], [refs / "ring-switch-program-v45.json"])
    node("reference-merged", "programs", base / "merged_assist_program_v46.mjs", [refs], [refs / "merged-assist-program-v46.json"])

    add("install-f6-programs", "netlists", [sys.executable, HERE / "f6_reproduce.py", "install-programs", "--workspace", work],
        [n / "f128.bristol", n / "f256.bristol", n / "matrix-program-v44.json", n / "merged-assist-program-v46.json"])
    net_jobs = [
        ("v39", "inner_transcript_v39.mjs", [n, n / "f128.bristol"], ["inner-transcript.pqgcpb"]),
        ("v40", "merged_transcript_v40.mjs", [n, n / "inner-transcript.pqgcpb"], ["merged-transcript.pqgcpb"]),
        ("v41", "full_transcript_v41.mjs", [n, n / "merged-transcript.pqgcpb"], ["full-transcript.pqgcpb"]),
        ("inverse", "extension_fragments_v21.mjs", [n / "f128.bristol", n], ["inverse6750.bristol"]),
        ("v42", "zerocheck_v42.mjs", [n, n / "f128.bristol", n / "inverse6750.bristol"], ["zerocheck.pqgcpb"]),
        ("v42-connect", "connect_zerocheck_v42.mjs", [n, n / "full-transcript.pqgcpb", n / "zerocheck.pqgcpb"], ["zerocheck-transcript.pqgcpb"]),
        ("v43", "lincheck_v43.mjs", [n, n / "f128.bristol"], ["lincheck.pqgcpb"]),
        ("v43-connect", "connect_lincheck_v43.mjs", [n, n / "zerocheck-transcript.pqgcpb", n / "lincheck.pqgcpb"], ["lincheck-transcript.pqgcpb"]),
        ("ring-f5", "ring_switch_program_v45.mjs", [n], ["ring-switch-program-v45.json"]),
        ("v37", "enforced_sum_v37.mjs", ["all", n, n / "f256.bristol"], ["enforced-l0.pqgcpb", "enforced-l1.pqgcpb", "enforced-l2.pqgcpb"]),
        ("v36", "running_claim_v36.mjs", [n, n / "f128.bristol", n / "f256.bristol"], ["running.pqgcpb"]),
        ("v34", "original_basis_v34.mjs", ["lane", n, n / "f128.bristol", n / "f256.bristol"], ["lane.pqgcpb"]),
        ("v32-l0", "complete_residual_v32.mjs", [0, n, n / "f128.bristol", n / "f256.bristol"], ["slim-residual-l0.pqgcpb"]),
        ("v32-l1", "complete_residual_v32.mjs", [1, n, n / "f128.bristol", n / "f256.bristol"], ["slim-residual-l1.pqgcpb"]),
        ("v32-l2", "complete_residual_v32.mjs", [2, n, n / "f128.bristol", n / "f256.bristol"], ["slim-residual-l2.pqgcpb"]),
        ("v33", "final_residual_v33.mjs", ["direct", n, n / "f128.bristol", n / "f256.bristol"], ["direct.pqgcpb"]),
        ("v38", "merkle_binding_v38.mjs", [n, "all"], [f"merkle-l{i}-{part}.pqgcpb" for i in range(3) for part in ("prefix", "top")]),
        ("v47-plan", "full_composition_plan_v47.mjs", [n, n], ["full-composition-plan-v47.json"]),
    ]
    for name, script, args, outputs in net_jobs:
        node(name, "netlists", d / script, args, [n / value for value in outputs])
    node("runner-configs", "netlists", d / "build_neon_stage_artifacts.mjs",
         ["make-configs", n, work / "configs"], [work / "configs/full-composition-config.json"])
    add("check-f6-ledger", "netlists", [sys.executable, HERE / "f6_reproduce.py", "check-netlists", "--workspace", work],
        [work / "public/netlist-ledger.json"])

    # Instrument a clean pinned Flock checkout once. Cargo outputs go elsewhere.
    add("instrument-flock", "native", [sys.executable, base / "instrument_v47_reference.py", flock],
        [flock / "crates"])
    add("capture-native", "native", ["cargo", "bench", "--locked", "--manifest-path", flock / "Cargo.toml",
        "-p", "flock-prover", "--bench", "verifier_hash_count", "--features", "hash-count,mul-count"],
        [work / "native-capture"],
        {"CARGO_TARGET_DIR": str(work / "target-native"), "PQGC_V39_DIR": str(work / "native-capture"),
         "PQGC_V44_PLAN_DIR": str(plans)})

    # The original independent replay consumes only external wire maps from the
    # F6 plan; its unmodified reference programs retain the original semantics.
    parent_receipt = json.loads((repository / "integrations/flock-gym/neon-complete/stage2/merged-assist-physical-channel.json").read_text())
    node("native-reference-replay", "fixtures", base / "replay_native_v47.mjs",
         [work / "native-capture", refs / "matrix-program-v44.json", refs / "ring-switch-program-v45.json",
          refs / "merged-assist-program-v46.json", n / "full-composition-plan-v47.json", work / "fixtures",
          parent_receipt["expanded_netlist_sha256"], SOURCE, SOURCE],
         [work / "fixtures/full-composition-fixtures.json", work / "fixtures/full-composition-native-channel.json",
          work / "fixtures/full-composition-independent-channel.json"])
    add("check-fixture-lock", "fixtures", [sys.executable, HERE / "f6_reproduce.py", "check-fixtures", "--workspace", work,
                                           "--repository", repository], [work / "public/fixture-parity.json"])

    pkg = trace / "integrations/bitvm3-nova/whir-bitvm"
    source_path = pkg / "src/bin" / f"{runner_name}.rs"
    if runner_source:
        add("install-runner", "runner", [sys.executable, HERE / "f6_reproduce.py", "install-runner", "--workspace", work,
                                          "--trace-root", trace, "--runner-source", runner_source,
                                          "--runner-name", runner_name], [source_path])
    else:
        add("install-runner", "runner", [sys.executable,
            repository / "integrations/flock-gym/pqgc03/prepare_export_runner.py", "--output", source_path], [source_path])
    add("build-runner", "runner", ["cargo", "build", "--release", "--locked", "--manifest-path", pkg / "Cargo.toml",
                                    "--bin", runner_name], [work / "target-garbler/release" / runner_name],
        {"CARGO_TARGET_DIR": str(work / "target-garbler")})
    add("audit-f6", "audit", [work / "target-garbler/release" / runner_name, "audit",
        work / "configs/full-composition-config.json", work / "fixtures/full-composition-fixtures.json", work / "audit"],
        [work / "audit/physical-audit.json"])
    add("check-f6-audit", "audit", [sys.executable, HERE / "f6_reproduce.py", "check-audit", "--workspace", work],
        [work / "public/physical-audit.json"])
    return steps


def capture_command(step: Step, work: Path, timeout: int) -> dict:
    log_path = work / "logs" / (step.name + ".log")
    env = {**os.environ, "RAYON_NUM_THREADS": "4", "CARGO_BUILD_JOBS": "4",
           "CUDA_VISIBLE_DEVICES": "", "CARGO_TERM_COLOR": "never", **step.env}
    started, last_notice, saved, total = time.monotonic(), time.monotonic(), 0, 0
    print(json.dumps({"event": "start", "step": step.name}), flush=True)
    with log_path.open("wb") as log:
        proc = subprocess.Popen(step.argv, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ)
        try:
            while selector.get_map():
                elapsed = time.monotonic() - started
                if elapsed > timeout:
                    raise TimeoutError(f"step timed out: {step.name}")
                if time.monotonic() - last_notice > 30:
                    print(json.dumps({"event": "running", "step": step.name, "seconds": round(elapsed)}), flush=True)
                    last_notice = time.monotonic()
                for event, _ in selector.select(timeout=1):
                    data = os.read(event.fd, 64 * 1024)
                    if not data:
                        selector.unregister(event.fileobj)
                        continue
                    total += len(data)
                    keep = data[:max(0, LOG_LIMIT - saved)]
                    log.write(keep)
                    saved += len(keep)
            code = proc.wait(timeout=10)
            check(code == 0, f"step {step.name} failed with exit {code}; inspect its private log")
        except BaseException:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            raise
        finally:
            selector.close()
            proc.stdout.close()
    result = {"step": step.name, "elapsed_seconds": round(time.monotonic() - started, 3),
              "log_bytes": total, "log_truncated": total > LOG_LIMIT}
    print(json.dumps({"event": "complete", **result}), flush=True)
    return result


def output_record(path: Path, work: Path) -> dict:
    check(path.exists() and not path.is_symlink(), f"missing output: {path.name}")
    try:
        name = path.relative_to(work).as_posix()
    except ValueError:
        name = "upstream/" + path.name
    if path.is_dir():
        files = tree_hashes(path)
        return {"path": name, "bytes": sum((path / name).stat().st_size for name in files),
                "files": len(files), "sha256": hashlib.sha256(json_bytes(files)).hexdigest()}
    check(path.is_file(), "nonregular output")
    return {"path": name, "bytes": path.stat().st_size, "sha256": digest(path)}


def run_phase(args) -> None:
    work, repository = args.workspace, args.repository
    source = prepare(work, repository)
    if args.phase == "native":
        require_checkout(args.flock_root, FLOCK)
    if args.phase == "runner":
        require_checkout(args.trace_root, TRACE)
        lock = args.trace_root / "integrations/bitvm3-nova/whir-bitvm/Cargo.lock"
        check(GSV in lock.read_text(), "GSV revision is absent from locked build")
    journal_path = work / "journal.json"
    journal = json.loads(journal_path.read_text()) if journal_path.exists() else {"schema": "pqgc04-f6-journal/v1", "steps": {}}
    reports = []
    source_hash = hashlib.sha256(json_bytes(source)).hexdigest()
    for step in make_steps(work, repository, args.trace_root, args.flock_root, args.runner_name, args.runner_source):
        if step.phase != args.phase:
            continue
        signature = hashlib.sha256(json_bytes({"step": asdict(step), "source_manifest": source_hash,
                                                "recipe": digest(Path(__file__))})).hexdigest()
        cached = journal["steps"].get(step.name)
        paths = list(map(Path, step.outputs))
        if cached:
            check(cached["signature"] == signature, f"recipe changed for completed step {step.name}")
            check(cached["outputs"] == [output_record(path, work) for path in paths],
                  f"completed output changed for {step.name}")
            print(json.dumps({"event": "resume-verified", "step": step.name}), flush=True)
            reports.append(cached["receipt"])
            continue
        if step.name == "instrument-flock":
            check(not git(args.flock_root, "status", "--porcelain", "--untracked-files=no"),
                  "Flock must be clean before first instrumentation")
        try:
            receipt = capture_command(step, work, args.step_timeout)
        except (ValueError, OSError, TimeoutError) as exc:
            failure = {"schema": "pqgc04-reconstruction-failure/v1", "status": "FAIL",
                       "phase": args.phase, "step": step.name, "error_type": type(exc).__name__}
            # Compiler error headers and source locations diagnose build failures
            # without republishing arbitrary native proof or runtime output.
            if step.name in ("build-runner", "capture-native"):
                log_path = work / "logs" / (step.name + ".log")
                if log_path.is_file():
                    lines = log_path.read_text(errors="replace").splitlines()
                    failure["compiler_diagnostics"] = [line[:500] for line in lines
                        if re.match(r"^(error(?:\[E[0-9]+\])?: |\s*--> )", line)][:32]
            save_json(work / "public" / f"phase-{args.phase}-failure.json", failure)
            raise
        outputs = [output_record(path, work) for path in paths]
        journal["steps"][step.name] = {"signature": signature, "outputs": outputs, "receipt": receipt}
        save_json(journal_path, journal)
        reports.append(receipt)
    save_json(work / "public" / f"phase-{args.phase}.json", {
        "schema": "pqgc04-f6-phase/v1", "phase": args.phase, "source_commit": SOURCE,
        "steps": reports, "fresh_garbling_completed": False,
    })


def install_programs(work: Path) -> None:
    names = {"f128_ag633.bristol": "f128.bristol", "f256_ag1365.bristol": "f256.bristol",
             "matrix-program-f6.json": "matrix-program-v44.json", "merged-assist-program-f5.json": "merged-assist-program-v46.json"}
    for source, target in names.items():
        shutil.copyfile(work / "work" / source, work / "netlists" / target)


def check_fixtures(work: Path, repository: Path) -> dict:
    fixtures = json.loads((work / "fixtures/full-composition-fixtures.json").read_text())
    expected = json.loads((repository / "integrations/flock-gym/pqgc02/results/evidence/f6-fixed-confirmation/physical.json").read_text())
    expected_rows = {row["id"]: row for row in expected["rows"]}
    check(fixtures["input_bits"] == 1_361_728 and fixtures["output_bits"] == 133_596, "fixture contract")
    rows = []
    check(len(fixtures["rows"]) == 12, "historical fixture count")
    for index, row in enumerate(fixtures["rows"]):
        reference = expected_rows[row["id"]]
        check(row["trial"] == index, "fixture trial order")
        input_bytes, output_bytes = bytes.fromhex(row["input_hex"]), bytes.fromhex(row["output_hex"])
        inp, out = hashlib.sha256(input_bytes).hexdigest(), hashlib.sha256(output_bytes).hexdigest()
        check(inp == row["input_sha256"] == reference["input_sha256"], "frozen input mismatch")
        check(out == row["expected_output_sha256"] == reference["output_sha256"], "frozen output mismatch")
        check(len(input_bytes) == 170216 and len(output_bytes) == 16700, "fixture byte count")
        rows.append({"trial": index, "id": row["id"], "input_sha256": inp, "output_sha256": out,
                     "acceptance": row["acceptance"]})
    record = {"schema": "pqgc04-fixture-parity/v1", "historical_cases": rows,
              "fresh_garbling_completed": False, "fixture_bytes_published": False}
    save_json(work / "public/fixture-parity.json", record)
    return record


def check_audit(work: Path) -> dict:
    value = json.loads((work / "audit/physical-audit.json").read_text())
    check(value["expanded_netlist_sha256"] == NETLIST, "F6 expanded netlist mismatch")
    check((value["gates"], value["ands"], value["inputs"], value["outputs"]) ==
          (GATES, ANDS, 1361728, 133596), "F6 physical geometry mismatch")
    save_json(work / "public/physical-audit.json", value)
    return value


def check_netlists(work: Path) -> dict:
    """Recount the compiled seven-component ledger before the Rust audit."""
    import struct
    config = json.loads((work / "configs/full-composition-config.json").read_text())
    check(config["mode"] == "full-composition", "full-composition runner configuration required")
    expected = json.loads((work / "baseline/integrations/flock-gym/pqgc02/entrants/exact-ledgers.json").read_text())["F6"]
    artifacts = {}

    def pinned(pin: dict) -> Path:
        path = Path(pin["path"])
        check(path.is_relative_to(work) and path.is_file() and not path.is_symlink(), "netlist pin escapes workspace")
        actual = digest(path)
        check(actual == pin["sha256"], "compiled configuration digest mismatch")
        artifacts[path.name] = {"bytes": path.stat().st_size, "sha256": actual}
        return path

    def header(pin: dict) -> tuple[int, int]:
        path = pinned(pin)
        with path.open("rb") as stream:
            magic, inputs, outputs, gates, ands = struct.unpack("<8sIIII", stream.read(24))
        check(magic == b"PQGCPB01" and path.stat().st_size == 24 + 4 * outputs + 12 * gates,
              "compiled netlist header or exact size")
        if "inputs" in pin:
            check((inputs, outputs, gates, ands) == tuple(pin[key] for key in ("inputs", "outputs", "gates", "ands")),
                  "compiled netlist geometry pin")
        return gates, ands

    primitive = pinned(config["f128_bristol"]).read_text().splitlines()
    mul_gates = int(primitive[0].split()[0])
    mul_ands = sum(line.endswith(" AND") for line in primitive[4:])
    check((mul_gates, mul_ands) == (23809, 633), "F6 GF128 primitive")

    def word(pin: dict, equalities: int, extra: int) -> tuple[int, int]:
        program = json.loads(pinned(pin).read_text())
        xor_count, mul_count, linear_gates = 0, 0, 0
        for op, left, _ in program["ops"]:
            xor_count += op == 0
            mul_count += op == 1
            if op == 2:
                linear_gates += len(program["linear_maps"][left]["rows"])
        return (128 * xor_count + mul_gates * mul_count + linear_gates + 383 * equalities + extra,
                mul_ands * mul_count + 127 * equalities + extra)

    totals = [header(config["prefix_v43"]), word(config["matrix_v44"], 1, 1),
              word(config["ring_switch_v45"], 2, 2), word(config["merged_assist_v46"], 3, 3)]
    plan = json.loads(pinned(config["full_plan_v47"]).read_text())
    check(plan["total_input_bits"] == 1361728, "F6 input contract size")
    inner = [*plan["enforced_nets"], plan["running_net"], plan["lane_net"], *plan["residual_nets"], plan["direct_net"]]
    inner_counts = [header(pin) for pin in inner]
    totals.append(tuple(sum(count[i] for count in inner_counts) for i in (0, 1)))
    merkle_gates, merkle_ands = 2, 2
    for level, queries in enumerate((119, 60, 41)):
        prefix, top = header(plan["merkle_prefix_nets"][level]), header(plan["merkle_top_nets"][level])
        merkle_gates += queries * prefix[0] + top[0]
        merkle_ands += queries * prefix[1] + top[1]
    totals.extend([(merkle_gates, merkle_ands), (50515, 17154)])
    rows = []
    for (gates, ands), reference in zip(totals, expected["ledger"], strict=True):
        check((gates, ands) == (reference["gates"], reference["ands"]), "F6 component ledger mismatch: " + reference["id"])
        rows.append({"id": reference["id"], "gates": gates, "ands": ands, "ciphertext_bytes": 16 * ands})
    check(sum(gates for gates, _ in totals) == GATES and sum(ands for _, ands in totals) == ANDS,
          "F6 total ledger mismatch")
    record = {"schema": "pqgc04-f6-netlist-ledger/v1", "source_commit": SOURCE,
              "gates": GATES, "ands": ANDS, "ciphertext_bytes": 16 * ANDS,
              "expected_expanded_netlist_sha256": NETLIST, "expanded_digest_recomputed": False,
              "compiled_artifacts": artifacts, "components": rows, "fresh_garbling_completed": False}
    save_json(work / "public/netlist-ledger.json", record)
    return record


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "plan", "run", "install-programs", "install-runner", "check-fixtures", "check-netlists", "check-audit"))
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--repository", type=Path, default=REPOSITORY)
    parser.add_argument("--trace-root", type=Path)
    parser.add_argument("--flock-root", type=Path)
    parser.add_argument("--phase", choices=PHASES)
    parser.add_argument("--runner-name", default="pqgc03_export_garble")
    parser.add_argument("--runner-source", type=Path)
    parser.add_argument("--step-timeout", type=int, default=3600)
    args = parser.parse_args()
    args.workspace, args.repository = args.workspace.resolve(), args.repository.resolve()
    args.trace_root = (args.trace_root or args.workspace / "trace05b").resolve()
    args.flock_root = (args.flock_root or args.workspace / "flock").resolve()
    if args.runner_source:
        args.runner_source = args.runner_source.resolve()
    try:
        import re
        check(re.fullmatch(r"[a-z][a-z0-9_]{0,63}", args.runner_name) is not None, "runner binary name")
        check(1 <= args.step_timeout <= 7200, "step timeout bound")
        if args.command == "prepare":
            value = prepare(args.workspace, args.repository)
            print(json.dumps({"schema": value["schema"], "source_commit": SOURCE, "compiler_files": len(value["compiler_files"])}))
        elif args.command == "plan":
            print(json.dumps([asdict(step) for step in make_steps(args.workspace, args.repository, args.trace_root,
                              args.flock_root, args.runner_name, args.runner_source)], indent=2))
        elif args.command == "run":
            check(args.phase is not None, "run requires --phase")
            run_phase(args)
        elif args.command == "install-programs":
            install_programs(args.workspace)
        elif args.command == "install-runner":
            check(args.runner_source is not None, "runner source required")
            target = args.trace_root / "integrations/bitvm3-nova/whir-bitvm/src/bin" / f"{args.runner_name}.rs"
            with args.runner_source.open("rb") as source, target.open("xb") as output:
                shutil.copyfileobj(source, output, 65536)
        elif args.command == "check-fixtures":
            check_fixtures(args.workspace, args.repository)
        elif args.command == "check-netlists":
            check_netlists(args.workspace)
        elif args.command == "check-audit":
            check_audit(args.workspace)
        return 0
    except (OSError, ValueError, subprocess.SubprocessError, TimeoutError) as error:
        print(json.dumps({"schema": "pqgc04-reproduction-error/v1", "error": str(error)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
