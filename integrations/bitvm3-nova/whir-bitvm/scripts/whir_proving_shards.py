#!/usr/bin/env python3
"""Resource-bounded, calibrated, resumable sharded Spartan-WHIR SPARK proving coordinator.

Adapts:
- `integrations/bitvm2-nova/proving_shards.py` + `proving_process.py` (preflight RAM/VRAM
  admission, Windows Job Object / Linux RSS-enforced bounded child execution, independent cold
  verification, and cryptographic shard continuity), and
- `integrations/bitvm3-nova/prover` (`run.json` pinning, content-addressed disk memoization,
  `progress.jsonl`, and crash-safe resume)

to the transparent Spartan-WHIR SPARK prover (`whir_shard_prover`) for SatsHedgeZero multi-trade
settlement batches (`lnmarkets/sha256-transcript-accounting/v2`).

Output is a cryptographically continuous, independently cold-verified Spartan-WHIR SPARK
multiproof set (`journal_anchor` + `S` uniform `k`-row shards sharing cached SPARK keys),
strictly keeping native multiproof verification separate from BitVM3 Boolean/garbled circuit
verification (`whir-bitvm`).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from hashlib import sha256
from hmac import compare_digest
import json
import math
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

MAX_K = 16
MAX_SHARDS = 1024
MAX_THREADS = 256
MAX_MEMORY_MIB = 1 << 20
CONSTRAINTS_PER_ROW = 442_707
ANCHOR_CONSTRAINTS = 220_040


# ---------------------------------------------------------------------------
# Basic deterministic hashing / strict JSON helpers
# ---------------------------------------------------------------------------


def file_sha256(path: Path) -> str:
    h = sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_json_strict(path: Path, limit: int = 8 << 20) -> Any:
    def unique(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key '{k}'")
            out[k] = v
        return out

    with Path(path).open("rb") as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("JSON payload exceeds explicit byte cap")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Host RAM + NVIDIA GPU Telemetry & Strict Preflight Budget Admission
# ---------------------------------------------------------------------------


def probe_host_memory() -> Tuple[int, int]:
    """Return `(total_bytes, available_bytes)` from OS memory counters."""
    if os.name == "nt":
        import ctypes as C

        class MemoryStatusEx(C.Structure):
            _fields_ = [
                ("length", C.c_uint32),
                ("load", C.c_uint32),
                ("total", C.c_uint64),
                ("available", C.c_uint64),
                ("pagefile", C.c_uint64),
                ("available_pagefile", C.c_uint64),
                ("virtual", C.c_uint64),
                ("available_virtual", C.c_uint64),
                ("extended", C.c_uint64),
            ]

        st = MemoryStatusEx()
        st.length = C.sizeof(st)
        if not C.windll.kernel32.GlobalMemoryStatusEx(C.byref(st)):
            raise ValueError("GlobalMemoryStatusEx failed")
        return int(st.total), int(st.available)

    total_kb = avail_kb = 0
    with open("/proc/meminfo", "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("MemTotal:"):
                total_kb = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                avail_kb = int(line.split()[1])
    if total_kb <= 0 or avail_kb <= 0:
        raise ValueError("unable to read /proc/meminfo MemTotal/MemAvailable")
    return total_kb * 1024, avail_kb * 1024


def probe_gpu_telemetry() -> Optional[Dict[str, Any]]:
    """Query live NVIDIA GPU VRAM & utilization via `nvidia-smi` if present."""
    smi = shutil.which("nvidia-smi")
    if not smi:
        return None
    try:
        out = subprocess.check_output(
            [
                smi,
                "--query-gpu=name,memory.total,memory.used,memory.free,utilization.gpu",
                "--format=csv,noheader,nounits",
            ],
            stderr=subprocess.DEVNULL,
            timeout=5,
            text=True,
        ).strip()
        if not out:
            return None
        first = [p.strip() for p in out.splitlines()[0].split(",")]
        return {
            "available": True,
            "name": first[0],
            "total_vram_mib": int(float(first[1])),
            "used_vram_mib": int(float(first[2])),
            "free_vram_mib": int(float(first[3])),
            "utilization_pct": int(float(first[4])),
        }
    except Exception:
        return None


def admit_whir_budget(
    *,
    memory_mib: int,
    parallel: int,
    verify_parallel: int,
    total_memory_mib: int,
    reserve_memory_mib: int,
    available_bytes: int,
    gpu_vram_mib: int = 0,
    gpu_parallel: int = 0,
    reserve_vram_mib: int = 1024,
    free_vram_mib: Optional[int] = None,
) -> Dict[str, Any]:
    """Fail-closed scheduler admission before launching any proving worker."""
    for label, val in (
        ("child memory_mib", memory_mib),
        ("parallel", parallel),
        ("verify_parallel", verify_parallel),
        ("total_memory_mib", total_memory_mib),
    ):
        if type(val) is not int or val <= 0:
            raise ValueError(f"positive integer {label} required")
    if verify_parallel > parallel:
        raise ValueError("verify_parallel must be <= parallel")
    if type(reserve_memory_mib) is not int or reserve_memory_mib < 0:
        raise ValueError("non-negative reserve_memory_mib required")
    if type(available_bytes) is not int or available_bytes < 0:
        raise ValueError("non-negative available_bytes required")

    aggregate_bytes = max(parallel, verify_parallel) * memory_mib * (1 << 20)
    budget_bytes = total_memory_mib * (1 << 20)
    reserve_bytes = reserve_memory_mib * (1 << 20)
    if aggregate_bytes > budget_bytes:
        raise ValueError(
            f"concurrent worker RAM ({aggregate_bytes >> 20} MiB) exceeds total_memory_mib ({total_memory_mib} MiB)"
        )
    if aggregate_bytes + reserve_bytes > available_bytes:
        raise ValueError(
            f"available RAM ({available_bytes >> 20} MiB) cannot cover admitted workers "
            f"({aggregate_bytes >> 20} MiB) + host reserve ({reserve_memory_mib} MiB)"
        )

    gpu_info: Optional[Dict[str, Any]] = None
    if gpu_parallel > 0 or gpu_vram_mib > 0:
        if free_vram_mib is None:
            raise ValueError("GPU budget requested but no GPU telemetry available")
        req_vram = max(1, gpu_parallel) * gpu_vram_mib
        if req_vram + reserve_vram_mib > free_vram_mib:
            raise ValueError(
                f"free VRAM ({free_vram_mib} MiB) cannot cover GPU workers ({req_vram} MiB) "
                f"+ reserve ({reserve_vram_mib} MiB)"
            )
        gpu_info = {
            "gpu_parallel": max(1, gpu_parallel),
            "per_worker_vram_mib": gpu_vram_mib,
            "reserve_vram_mib": reserve_vram_mib,
            "observed_free_vram_mib": free_vram_mib,
        }

    return {
        "child_memory_mib": memory_mib,
        "parallel": parallel,
        "verify_parallel": verify_parallel,
        "total_proving_memory_mib": total_memory_mib,
        "host_reserve_memory_mib": reserve_memory_mib,
        "maximum_concurrent_limit_bytes": aggregate_bytes,
        "observed_available_bytes": available_bytes,
        "gpu_budget": gpu_info,
    }


# ---------------------------------------------------------------------------
# Shard Plan & Power-of-Two R1CS Utilization Model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WhirShardSpec:
    index: int
    start_row: int
    end_row: int

    @property
    def k(self) -> int:
        return self.end_row - self.start_row

    def to_dict(self) -> Dict[str, int]:
        est_cons = self.k * CONSTRAINTS_PER_ROW
        padded = 1 << max(1, (est_cons - 1).bit_length())
        return {
            "index": self.index,
            "start_row": self.start_row,
            "end_row": self.end_row,
            "k": self.k,
            "est_constraints": est_cons,
            "padded_domain": padded,
            "domain_utilization_pct": round(100.0 * est_cons / padded, 2),
        }


@dataclass(frozen=True)
class WhirProvingPlan:
    total_rows: int
    k: int
    shards: Tuple[WhirShardSpec, ...]
    parallel: int
    verify_parallel: int
    threads: int
    memory_mib: int
    gc_tuned: bool

    def summary(self) -> Dict[str, Any]:
        unique_ks = sorted({s.k for s in self.shards})
        return {
            "schema": "whir-bitvm-sharded-plan/v1",
            "total_rows": self.total_rows,
            "k": self.k,
            "shard_count": len(self.shards),
            "unique_shard_sizes": unique_ks,
            "shared_key_setups_required": 1 + len(unique_ks),
            "parallel": self.parallel,
            "verify_parallel": self.verify_parallel,
            "threads": self.threads,
            "memory_mib": self.memory_mib,
            "gc_tuned": self.gc_tuned,
            "shards": [s.to_dict() for s in self.shards],
        }


def plan_whir_shards(
    *,
    total_rows: int,
    k: int,
    parallel: int,
    verify_parallel: int,
    threads: int,
    memory_mib: int,
    gc_tuned: bool = True,
) -> WhirProvingPlan:
    if type(total_rows) is not int or total_rows <= 0:
        raise ValueError("total_rows must be positive integer")
    if type(k) is not int or not 1 <= k <= MAX_K:
        raise ValueError(f"k must be in 1..={MAX_K}")
    if type(threads) is not int or not 1 <= threads <= MAX_THREADS:
        raise ValueError(f"threads must be in 1..={MAX_THREADS}")
    if type(memory_mib) is not int or not 256 <= memory_mib <= MAX_MEMORY_MIB:
        raise ValueError(f"memory_mib must be in 256..={MAX_MEMORY_MIB}")

    specs: List[WhirShardSpec] = []
    idx = 0
    pos = 0
    while pos < total_rows:
        end = min(pos + k, total_rows)
        specs.append(WhirShardSpec(index=idx, start_row=pos, end_row=end))
        idx += 1
        pos = end
    if len(specs) > MAX_SHARDS:
        raise ValueError(f"shard count {len(specs)} exceeds MAX_SHARDS={MAX_SHARDS}")
    eff_parallel = min(parallel, len(specs))
    eff_vparallel = min(verify_parallel, eff_parallel)
    if eff_parallel <= 0 or eff_vparallel <= 0:
        raise ValueError("parallel and verify_parallel must be positive")
    return WhirProvingPlan(
        total_rows=total_rows,
        k=k,
        shards=tuple(specs),
        parallel=eff_parallel,
        verify_parallel=eff_vparallel,
        threads=threads,
        memory_mib=memory_mib,
        gc_tuned=gc_tuned,
    )


# ---------------------------------------------------------------------------
# Bounded Child Process Runner (Windows Job Object OR Linux RSS Watchdog)
# ---------------------------------------------------------------------------


def _read_proc_rss_bytes(pid: int) -> Tuple[int, int]:
    """Read `(VmRSS_bytes, VmHWM_bytes)` for a Linux process."""
    rss = hwm = 0
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1]) * 1024
                elif line.startswith("VmHWM:"):
                    hwm = int(line.split()[1]) * 1024
    except OSError:
        pass
    return rss, hwm


def run_bounded_worker(
    executable: Path,
    arguments: Sequence[str],
    *,
    cwd: Path,
    owned_root: Path,
    stdout_path: Path,
    stderr_path: Path,
    memory_mib: int,
    wall_seconds: float,
    threads: int,
    output_limit_bytes: int = 16 << 20,
    allow_gpu: bool = False,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """Execute one trusted worker under hard RAM, wall-time, thread, and output caps."""
    if cancel_event is not None and cancel_event.is_set():
        raise RuntimeError("cancelled before worker launch")

    # On Windows, reuse bitvm2-nova's exact Windows Job Object implementation when CPU-only!
    if os.name == "nt" and not allow_gpu:
        b2_dir = Path(__file__).resolve().parents[3] / "bitvm2-nova"
        if (b2_dir / "proving_process.py").is_file():
            if str(b2_dir) not in sys.path:
                sys.path.insert(0, str(b2_dir))
            import proving_process  # type: ignore[import-not-found]

            res = proving_process.run_bounded(
                executable.resolve(),
                list(arguments),
                cwd=cwd,
                owned_root=owned_root,
                stdout_path=stdout_path,
                stderr_path=stderr_path,
                memory_mib=memory_mib,
                wall_seconds=wall_seconds,
                threads=threads,
                output_limit_bytes=output_limit_bytes,
                cancel_event=cancel_event,
            )
            return res.summary()

    # Linux / WSL2 process-group + live RSS watchdog enforcement (with optional GPU pass-through)
    env = dict(os.environ)
    env["RAYON_NUM_THREADS"] = str(threads)
    if not allow_gpu:
        env["CUDA_VISIBLE_DEVICES"] = ""

    mem_limit_bytes = memory_mib * (1 << 20)
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    stderr_path.parent.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()
    peak_rss = 0
    reason: Optional[str] = None
    exit_code: Optional[int] = None

    with stdout_path.open("wb") as out_f, stderr_path.open("wb") as err_f:
        popen_kwargs: Dict[str, Any] = {
            "cwd": str(cwd),
            "env": env,
            "stdout": out_f,
            "stderr": err_f,
        }
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen([str(executable), *arguments], **popen_kwargs)
        try:
            while True:
                rc = proc.poll()
                if os.name != "nt":
                    rss, hwm = _read_proc_rss_bytes(proc.pid)
                    peak_rss = max(peak_rss, rss, hwm)
                    if rss > mem_limit_bytes or hwm > mem_limit_bytes:
                        reason = "memory_limit"
                if cancel_event is not None and cancel_event.is_set():
                    reason = reason or "cancelled"
                if time.monotonic() - t0 >= wall_seconds:
                    reason = reason or "timeout"
                out_size = stdout_path.stat().st_size + stderr_path.stat().st_size
                if out_size > output_limit_bytes:
                    reason = reason or "output_limit"
                if reason is not None:
                    try:
                        if os.name != "nt":
                            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                        else:
                            proc.kill()
                    except OSError:
                        pass
                    proc.wait(timeout=5)
                    exit_code = proc.returncode
                    break
                if rc is not None:
                    exit_code = rc
                    break
                time.sleep(0.05)
        finally:
            if proc.poll() is None:
                try:
                    if os.name != "nt":
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    else:
                        proc.kill()
                except OSError:
                    pass
                proc.wait(timeout=5)

    elapsed = time.monotonic() - t0
    if reason is None:
        reason = "completed" if exit_code == 0 else "nonzero_exit"
    return {
        "succeeded": reason == "completed" and exit_code == 0,
        "exit_code": exit_code,
        "termination_reason": reason,
        "elapsed_seconds": round(elapsed, 3),
        "stdout_bytes": stdout_path.stat().st_size,
        "stderr_bytes": stderr_path.stat().st_size,
        "memory_limit_bytes": mem_limit_bytes,
        "peak_process_working_set_bytes": peak_rss,
        "thread_environment_limit": threads,
        "platform": "linux-pgroup-rss-watchdog" if os.name != "nt" else "windows-subprocess",
    }


# ---------------------------------------------------------------------------
# Cryptographic Shard Continuity Verification (Pure, Auditable, Fail-Closed)
# ---------------------------------------------------------------------------


def validate_whir_shard_continuity(
    *,
    plan: WhirProvingPlan,
    batch: Dict[str, Any],
    anchor_cold: Dict[str, Any],
    shard_colds: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """Validate end-to-end cryptographic continuity strictly from cold-verifier receipts."""
    if anchor_cold.get("verified") is not True or anchor_cold.get("kind") != "journal_anchor":
        raise ValueError("journal_anchor cold verification did not succeed")
    a_state = anchor_cold.get("decoded_public_state", {})
    if not compare_digest(a_state.get("journal_sha256_hex", ""), batch["journal_sha256_hex"]):
        raise ValueError("anchor journal_sha256_hex differs from prepared batch")
    if not compare_digest(a_state.get("initial_chain_hex", ""), batch["initial_chain_hex"]):
        raise ValueError("anchor initial_chain_hex differs from prepared batch")
    if a_state.get("total_rows") != batch["rows"] or batch["rows"] != plan.total_rows:
        raise ValueError("anchor total_rows differs from prepared batch / plan")
    if a_state.get("final_totals") != batch["final_totals"]:
        raise ValueError("anchor final_totals differs from prepared batch")

    if len(shard_colds) != len(plan.shards):
        raise ValueError("cold receipt count differs from planned shard count")

    cur_chain = batch["initial_chain_hex"]
    cur_totals = [0, 0, 0]
    vk_by_k: Dict[int, str] = {}
    verified_row_shas: List[str] = []

    for spec, cold in zip(plan.shards, shard_colds, strict=True):
        if cold.get("verified") is not True or cold.get("kind") != "row_shard":
            raise ValueError(f"shard {spec.index} cold verification failed")
        st = cold.get("decoded_public_state", {})
        if st.get("k") != spec.k:
            raise ValueError(f"shard {spec.index} k={st.get('k')} differs from planned k={spec.k}")
        if not compare_digest(st.get("start_chain_hex", ""), cur_chain):
            raise ValueError(f"shard {spec.index} start_chain discontinuity")
        if st.get("start_totals") != cur_totals:
            raise ValueError(f"shard {spec.index} start_totals discontinuity")

        # Verify equal-k shards share the exact same SPARK verifying key!
        vk_sha = cold.get("vk_sha256", "")
        if len(vk_sha) != 64:
            raise ValueError(f"shard {spec.index} missing valid vk_sha256")
        if spec.k in vk_by_k:
            if not compare_digest(vk_by_k[spec.k], vk_sha):
                raise ValueError(
                    f"shard {spec.index} vk_sha256 differs from earlier k={spec.k} shard"
                )
        else:
            vk_by_k[spec.k] = vk_sha

        shas = st.get("transcript_shas_hex", [])
        if len(shas) != spec.k:
            raise ValueError(f"shard {spec.index} transcript_sha count mismatch")
        for off, got_sha in enumerate(shas):
            exp_sha = batch["row_boundaries"][spec.start_row + off]["transcript_sha256_hex"]
            if not compare_digest(got_sha, exp_sha):
                raise ValueError(f"shard {spec.index} row {spec.start_row + off} transcript sha mismatch")
        verified_row_shas.extend(shas)

        cur_chain = st["end_chain_hex"]
        cur_totals = st["end_totals"]

    if not compare_digest(cur_chain, batch["final_chain_hex"]):
        raise ValueError("final shard end_chain_hex differs from batch final_chain_hex")
    if cur_totals != batch["final_totals"]:
        raise ValueError("final shard end_totals differs from journal anchor final_totals")
    if len(verified_row_shas) != batch["rows"]:
        raise ValueError("verified transcript count differs from batch row count")

    return {
        "schema": "whir-bitvm-shard-continuity/v1",
        "continuity_verified": True,
        "journal_sha256_hex": batch["journal_sha256_hex"],
        "initial_chain_hex": batch["initial_chain_hex"],
        "final_chain_hex": batch["final_chain_hex"],
        "final_totals": batch["final_totals"],
        "total_rows": batch["rows"],
        "shard_count": len(plan.shards),
        "anchor_vk_sha256": anchor_cold["vk_sha256"],
        "shard_vk_sha256_by_k": {str(k): v for k, v in sorted(vk_by_k.items())},
        "recursively_merged_snark": False,
        "native_multiproof_set": True,
    }


# ---------------------------------------------------------------------------
# Resumable Disk-Backed Memoization (`run.json`, `memo/`, `progress.jsonl`)
# ---------------------------------------------------------------------------


def _run_config_digest(run_cfg: Dict[str, Any]) -> str:
    canonical = json.dumps(run_cfg, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(b"whir-shard-run/v1" + canonical).hexdigest()


def _memo_key(run_digest: str, task_kind: str, payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(f"{run_digest}:{task_kind}:".encode("utf-8") + canonical).hexdigest()


def _load_or_init_run_config(run_dir: Path, fresh: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    cfg_path = run_dir / "run.json"
    if cfg_path.is_file():
        stored = read_json_strict(cfg_path)
        if stored != fresh:
            raise ValueError(
                f"{cfg_path} pins a different run configuration; use a fresh --run-dir or identical options"
            )
        return stored, True
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "memo").mkdir(exist_ok=True)
    (run_dir / "logs").mkdir(exist_ok=True)
    _atomic_write_json(cfg_path, fresh)
    return fresh, False


# ---------------------------------------------------------------------------
# Subcommand 1: `calibrate` — Live Empirical Hardware & Shard Calibration
# ---------------------------------------------------------------------------


def cmd_calibrate(args: argparse.Namespace) -> Dict[str, Any]:
    prover_bin = Path(args.prover_bin).resolve(strict=True)
    total_ram, free_ram = probe_host_memory()
    gpu = probe_gpu_telemetry()
    cpu_cores = os.cpu_count() or 4
    ks = [int(x) for x in args.candidates.split(",") if x.strip()]
    if not ks or any(not 1 <= k <= MAX_K for k in ks):
        raise ValueError("invalid --candidates k list")

    # Preflight memory check for calibration probe itself
    admit_whir_budget(
        memory_mib=args.memory_mib,
        parallel=1,
        verify_parallel=1,
        total_memory_mib=args.total_memory_mib,
        reserve_memory_mib=args.reserve_memory_mib,
        available_bytes=free_ram,
    )

    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="whir_calibrate_") as tmp_str:
        tmp = Path(tmp_str)
        batch_path = tmp / "cal_batch.json"
        max_k = max(ks)
        prep = run_bounded_worker(
            prover_bin,
            ["prepare-batch", "--scenario", f"demo-{max_k}", "--out", str(batch_path)],
            cwd=tmp,
            owned_root=tmp,
            stdout_path=tmp / "prep.out",
            stderr_path=tmp / "prep.err",
            memory_mib=min(2048, args.memory_mib),
            wall_seconds=120,
            threads=args.threads,
        )
        if not prep["succeeded"]:
            raise RuntimeError(f"calibration prepare-batch failed: {prep}")

        key_cache = tmp / "key_cache"
        measurements: List[Dict[str, Any]] = []

        # Measure journal anchor once
        anchor_dir = tmp / "anchor"
        a_res = run_bounded_worker(
            prover_bin,
            [
                "prove-anchor",
                "--batch",
                str(batch_path),
                "--out-dir",
                str(anchor_dir),
                *(["--gc-tuned"] if args.gc_tuned else []),
                "--key-cache",
                str(key_cache),
            ],
            cwd=tmp,
            owned_root=tmp,
            stdout_path=tmp / "anchor.out",
            stderr_path=tmp / "anchor.err",
            memory_mib=args.memory_mib,
            wall_seconds=args.wall_seconds,
            threads=args.threads,
        )
        anchor_rec = read_json_strict(tmp / "anchor.out") if a_res["succeeded"] else None
        anchor_peak_mib = round(
            max(
                a_res.get("peak_process_working_set_bytes") or 0,
                (anchor_rec or {}).get("peak_rss_bytes", 0),
            )
            / (1 << 20),
            1,
        )

        # Sweep candidate shard sizes k
        for k in ks:
            s_dir = tmp / f"shard_k{k}"
            r = run_bounded_worker(
                prover_bin,
                [
                    "prove-shard",
                    "--batch",
                    str(batch_path),
                    "--start",
                    "0",
                    "--end",
                    str(k),
                    "--out-dir",
                    str(s_dir),
                    *(["--gc-tuned"] if args.gc_tuned else []),
                    "--key-cache",
                    str(key_cache),
                ],
                cwd=tmp,
                owned_root=tmp,
                stdout_path=tmp / f"k{k}.out",
                stderr_path=tmp / f"k{k}.err",
                memory_mib=args.memory_mib,
                wall_seconds=args.wall_seconds,
                threads=args.threads,
            )
            rec = read_json_strict(tmp / f"k{k}.out") if r["succeeded"] else None
            peak_bytes = max(
                r.get("peak_process_working_set_bytes") or 0,
                (rec or {}).get("peak_rss_bytes", 0),
            )
            peak_mib = round(peak_bytes / (1 << 20), 1)
            fits = bool(r["succeeded"] and peak_mib <= args.memory_mib * 0.92)
            # Compute max safe parallel workers for this k inside total_memory_mib & free RAM
            # Use 1.35x safety headroom over observed peak RSS to absorb bincode key-load spikes.
            safe_worker_mib = max(int(math.ceil(peak_mib * 1.35)), 512) if peak_mib > 0 else args.memory_mib
            usable_ram_mib = min(args.total_memory_mib, max(0, (free_ram >> 20) - args.reserve_memory_mib))
            max_par_ram = max(0, usable_ram_mib // safe_worker_mib) if fits else 0
            max_par_cpu = max(1, cpu_cores // max(1, args.threads))
            rec_parallel = min(max_par_ram, max_par_cpu, args.max_parallel)

            prove_s = (rec or {}).get("timing_seconds", {}).get("prove", 0.0)
            setup_s = (rec or {}).get("timing_seconds", {}).get("setup", 0.0)
            verify_s = (rec or {}).get("timing_seconds", {}).get("native_verify", 0.0)
            steady_rows_per_min = (
                round((k * 60.0 / prove_s) * max(1, rec_parallel), 2) if (fits and prove_s > 0) else 0.0
            )
            measurements.append(
                {
                    "k": k,
                    "succeeded": bool(r["succeeded"]),
                    "termination_reason": r["termination_reason"],
                    "fits_memory_cap": fits,
                    "constraints": (rec or {}).get("constraints"),
                    "nonzero_matrix_entries": (rec or {}).get("nonzero_matrix_entries"),
                    "proof_bytes": (rec or {}).get("proof_bytes"),
                    "peak_rss_mib": peak_mib,
                    "recommended_child_memory_mib": min(args.memory_mib, max(safe_worker_mib, 1024)),
                    "recommended_parallel": rec_parallel,
                    "setup_seconds": round(setup_s, 3),
                    "prove_seconds": round(prove_s, 3),
                    "native_verify_seconds": round(verify_s, 4),
                    "steady_state_rows_per_min_single": round(k * 60.0 / prove_s, 2) if prove_s > 0 else 0.0,
                    "steady_state_rows_per_min_parallel": steady_rows_per_min,
                }
            )

        # Optional live GPU VRAM calibration using whir_gpu_bench receipt or live run
        gpu_calibration: Optional[Dict[str, Any]] = None
        if args.gpu_bench_receipt and Path(args.gpu_bench_receipt).is_file():
            g_rec = read_json_strict(Path(args.gpu_bench_receipt))
            peak_25 = max(
                (e.get("peak_vram_mib", 0.0) for e in g_rec.get("end_to_end_whir_proving", [])),
                default=1412.0,
            )
            free_vram = gpu["free_vram_mib"] if gpu else 0
            usable_vram = max(0, min(args.vram_mib, free_vram - args.reserve_vram_mib))
            gpu_calibration = {
                "gpu_detected": gpu,
                "vram_budget_mib": args.vram_mib,
                "reserve_vram_mib": args.reserve_vram_mib,
                "measured_nvars25_peak_vram_mib": peak_25,
                "max_concurrent_gpu_whir_workers": int(usable_vram // max(1, int(math.ceil(peak_25 * 1.15)))),
                "note": "spartan-whir@14d6da42 seals PCS on CPU; GPU WHIR kernels accelerate standalone p3_whir commitments/openings 20-33.5x (fused) / 1.6-3.4x (drop-in).",
            }

        feasible = [m for m in measurements if m["fits_memory_cap"] and m["recommended_parallel"] >= 1]
        if not feasible:
            raise RuntimeError("no candidate shard size k fit within the requested RAM cap")
        best = max(
            feasible,
            key=lambda m: (m["steady_state_rows_per_min_parallel"], m["steady_state_rows_per_min_single"]),
        )
        # Also pick the best strictly-single-worker (<= memory_mib total) profile for 6 GiB total cap
        best_single = max(feasible, key=lambda m: m["steady_state_rows_per_min_single"])

        report = {
            "schema": "whir-bitvm-calibration/v1",
            "host_telemetry": {
                "cpu_logical_cores": cpu_cores,
                "total_ram_mib": total_ram >> 20,
                "available_ram_mib": free_ram >> 20,
                "gpu": gpu,
            },
            "constraints": {
                "memory_mib_per_worker": args.memory_mib,
                "total_memory_mib": args.total_memory_mib,
                "reserve_memory_mib": args.reserve_memory_mib,
                "threads_per_worker": args.threads,
                "max_parallel": args.max_parallel,
                "gc_tuned": args.gc_tuned,
            },
            "journal_anchor_probe": {
                "succeeded": bool(a_res["succeeded"]),
                "peak_rss_mib": anchor_peak_mib,
                "constraints": (anchor_rec or {}).get("constraints"),
                "setup_seconds": round((anchor_rec or {}).get("timing_seconds", {}).get("setup", 0.0), 3),
                "prove_seconds": round((anchor_rec or {}).get("timing_seconds", {}).get("prove", 0.0), 3),
                "proof_bytes": (anchor_rec or {}).get("proof_bytes"),
            },
            "shard_sweep": measurements,
            "recommended_profile": {
                "k": best["k"],
                "parallel": best["recommended_parallel"],
                "verify_parallel": best["recommended_parallel"],
                "threads": args.threads,
                "memory_mib": best["recommended_child_memory_mib"],
                "gc_tuned": args.gc_tuned,
                "projected_rows_per_min": best["steady_state_rows_per_min_parallel"],
            },
            "recommended_strict_6gib_profile": {
                "k": best_single["k"],
                "parallel": 1,
                "verify_parallel": 1,
                "threads": min(4, args.threads),
                "memory_mib": min(6144, best_single["recommended_child_memory_mib"]),
                "gc_tuned": args.gc_tuned,
                "projected_rows_per_min": best_single["steady_state_rows_per_min_single"],
            },
            "gpu_calibration": gpu_calibration,
        }
        _atomic_write_json(out_path, report)
        print(json.dumps(report, indent=2))
        return report


# ---------------------------------------------------------------------------
# Subcommand 2: `prove` — Resumable, Bounded, Cold-Verified Sharded Proving
# ---------------------------------------------------------------------------


def cmd_prove(args: argparse.Namespace) -> Dict[str, Any]:
    started = time.perf_counter()
    prover_bin = Path(args.prover_bin).resolve(strict=True)
    bin_sha = file_sha256(prover_bin)

    # Optionally load calibrated profile defaults
    k = args.k
    parallel = args.parallel
    verify_parallel = args.verify_parallel
    threads = args.threads
    memory_mib = args.memory_mib
    gc_tuned = args.gc_tuned
    if args.calibration:
        cal = read_json_strict(Path(args.calibration))
        prof_key = "recommended_strict_6gib_profile" if args.strict_6gib else "recommended_profile"
        prof = cal[prof_key]
        k = k if k is not None else int(prof["k"])
        parallel = parallel if parallel is not None else int(prof["parallel"])
        verify_parallel = verify_parallel if verify_parallel is not None else int(prof["verify_parallel"])
        threads = threads if threads is not None else int(prof["threads"])
        memory_mib = memory_mib if memory_mib is not None else int(prof["memory_mib"])
        if not gc_tuned:
            gc_tuned = bool(prof.get("gc_tuned", True))
    k = k or 4
    parallel = parallel or 1
    verify_parallel = verify_parallel or parallel
    threads = threads or 4
    memory_mib = memory_mib or 6144

    run_dir = Path(args.run_dir).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "logs").mkdir(exist_ok=True)

    # Prepare or reuse deterministic batch input
    batch_path = Path(args.batch).resolve() if args.batch else (run_dir / "batch_input.json")
    if not batch_path.is_file():
        if not args.scenario:
            raise ValueError("provide --scenario (e.g. three-party, demo-8, demo-16) or existing --batch")
        prep = run_bounded_worker(
            prover_bin,
            ["prepare-batch", "--scenario", args.scenario, "--out", str(batch_path)],
            cwd=run_dir,
            owned_root=run_dir,
            stdout_path=run_dir / "logs" / f"prepare-{int(time.time()*1000)}.out",
            stderr_path=run_dir / "logs" / f"prepare-{int(time.time()*1000)}.err",
            memory_mib=min(2048, memory_mib),
            wall_seconds=120,
            threads=threads,
        )
        if not prep["succeeded"]:
            raise RuntimeError(f"prepare-batch failed: {prep}")

    batch = read_json_strict(batch_path)
    batch_sha = file_sha256(batch_path)

    plan = plan_whir_shards(
        total_rows=int(batch["rows"]),
        k=k,
        parallel=parallel,
        verify_parallel=verify_parallel,
        threads=threads,
        memory_mib=memory_mib,
        gc_tuned=gc_tuned,
    )
    total_ram, free_ram = probe_host_memory()
    budget = admit_whir_budget(
        memory_mib=plan.memory_mib,
        parallel=plan.parallel,
        verify_parallel=plan.verify_parallel,
        total_memory_mib=args.total_memory_mib,
        reserve_memory_mib=args.reserve_memory_mib,
        available_bytes=free_ram,
    )
    if args.plan_only:
        out = {
            "schema": "whir-bitvm-sharded-plan-only/v1",
            "batch_label": batch["label"],
            "batch_sha256": batch_sha,
            "plan": plan.summary(),
            "memory_budget": budget,
            "real_proving_executed": False,
        }
        print(json.dumps(out, indent=2))
        return out

    run_cfg = {
        "schema": "whir-bitvm-run-config/v1",
        "batch_label": batch["label"],
        "batch_sha256": batch_sha,
        "prover_binary_sha256": bin_sha,
        "total_rows": plan.total_rows,
        "k": plan.k,
        "gc_tuned": plan.gc_tuned,
    }
    _, resumed = _load_or_init_run_config(run_dir, run_cfg)
    run_digest = _run_config_digest(run_cfg)
    memo_dir = run_dir / "memo"
    key_cache_dir = Path(args.key_cache).resolve() if args.key_cache else (run_dir / "key_cache")
    key_cache_dir.mkdir(parents=True, exist_ok=True)
    progress_log = run_dir / "progress.jsonl"
    progress_lock = threading.Lock()
    proc_lock = threading.Lock()
    process_records: List[Dict[str, Any]] = []
    cancel = threading.Event()
    seq = [0]

    def log_progress(entry: Dict[str, Any]) -> None:
        with progress_lock:
            with progress_log.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, sort_keys=True) + "\n")

    def exec_worker(label: str, argv: List[str]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        if cancel.is_set():
            raise RuntimeError("proving cancelled before launch")
        with proc_lock:
            seq[0] += 1
            tag = f"{label}-{seq[0]:04d}"
        out_p = run_dir / "logs" / f"{tag}.out"
        err_p = run_dir / "logs" / f"{tag}.err"
        try:
            pres = run_bounded_worker(
                prover_bin,
                argv,
                cwd=run_dir,
                owned_root=run_dir,
                stdout_path=out_p,
                stderr_path=err_p,
                memory_mib=plan.memory_mib,
                wall_seconds=args.wall_seconds,
                threads=plan.threads,
                cancel_event=cancel,
            )
            with proc_lock:
                process_records.append({"label": label, **pres})
            if not pres["succeeded"]:
                raise RuntimeError(f"bounded phase '{label}' failed: {pres['termination_reason']}")
            parsed = read_json_strict(out_p)
            return parsed, pres
        except BaseException:
            cancel.set()
            raise

    try:
        # 1. Pre-warm key cache once per unique k (sequentially, prevents duplicate concurrent setup)
        #    and prove journal anchor (memoized!)
        anchor_dir = run_dir / "anchor"
        anchor_mkey = _memo_key(
            run_digest,
            "journal_anchor",
            {"journal_sha256_hex": batch["journal_sha256_hex"], "rows": batch["rows"]},
        )
        anchor_memo_path = memo_dir / f"{anchor_mkey}.json"
        if anchor_memo_path.is_file() and (anchor_dir / "spark_proof.bin").is_file():
            anchor_rec = read_json_strict(anchor_memo_path)
            anchor_replayed = True
            log_progress({"task": "journal_anchor", "status": "replayed", "memo_key": anchor_mkey})
        else:
            anchor_rec, anchor_pres = exec_worker(
                "journal-anchor-prove",
                [
                    "prove-anchor",
                    "--batch",
                    str(batch_path),
                    "--out-dir",
                    str(anchor_dir),
                    *(["--gc-tuned"] if plan.gc_tuned else []),
                    "--key-cache",
                    str(key_cache_dir),
                ],
            )
            anchor_replayed = False
            _atomic_write_json(anchor_memo_path, anchor_rec)
            log_progress(
                {
                    "task": "journal_anchor",
                    "status": "proved",
                    "memo_key": anchor_mkey,
                    "prove_seconds": anchor_rec["timing_seconds"]["prove"],
                    "peak_rss_mib": round(
                        max(anchor_rec.get("peak_rss_bytes", 0), anchor_pres.get("peak_process_working_set_bytes", 0))
                        / (1 << 20),
                        1,
                    ),
                }
            )

        # 2. Prove shards with bounded concurrency & content-addressed disk memoization!
        #    If parallel > 1 and key cache for k is cold, prove shard 0 first so shards 1..S-1 hit cache!
        def prove_one_shard(spec: WhirShardSpec) -> Tuple[Dict[str, Any], bool]:
            s_dir = run_dir / f"shard-{spec.index:03d}"
            mkey = _memo_key(
                run_digest,
                "row_shard",
                {
                    "index": spec.index,
                    "start_row": spec.start_row,
                    "end_row": spec.end_row,
                    "start_chain": batch["row_boundaries"][spec.start_row]["chain_before_hex"],
                    "end_chain": batch["row_boundaries"][spec.end_row - 1]["chain_after_hex"],
                },
            )
            mpath = memo_dir / f"{mkey}.json"
            if mpath.is_file() and (s_dir / "spark_proof.bin").is_file():
                rec = read_json_strict(mpath)
                log_progress(
                    {"task": f"shard-{spec.index:03d}", "status": "replayed", "memo_key": mkey, "k": spec.k}
                )
                return rec, True
            rec, pres = exec_worker(
                f"shard-{spec.index:03d}-prove",
                [
                    "prove-shard",
                    "--batch",
                    str(batch_path),
                    "--start",
                    str(spec.start_row),
                    "--end",
                    str(spec.end_row),
                    "--out-dir",
                    str(s_dir),
                    *(["--gc-tuned"] if plan.gc_tuned else []),
                    "--key-cache",
                    str(key_cache_dir),
                ],
            )
            _atomic_write_json(mpath, rec)
            log_progress(
                {
                    "task": f"shard-{spec.index:03d}",
                    "status": "proved",
                    "memo_key": mkey,
                    "k": spec.k,
                    "key_cache_hit": rec.get("key_cache_hit", False),
                    "prove_seconds": rec["timing_seconds"]["prove"],
                    "peak_rss_mib": round(
                        max(rec.get("peak_rss_bytes", 0), pres.get("peak_process_working_set_bytes", 0)) / (1 << 20),
                        1,
                    ),
                }
            )
            return rec, False

        shard_recs: List[Optional[Dict[str, Any]]] = [None] * len(plan.shards)
        shard_replayed_flags: List[bool] = [False] * len(plan.shards)
        shards_replayed = 0
        remaining_specs = list(plan.shards)

        # Warm first shard of each unique k if parallel > 1 and its cached PK is missing
        if plan.parallel > 1:
            warm_specs: List[WhirShardSpec] = []
            seen_k: set[int] = set()
            rest: List[WhirShardSpec] = []
            for sp in remaining_specs:
                pk_cache = key_cache_dir / f"shard_k{sp.k}_gc{int(plan.gc_tuned)}.pk.bin"
                if sp.k not in seen_k and not pk_cache.is_file():
                    warm_specs.append(sp)
                    seen_k.add(sp.k)
                else:
                    rest.append(sp)
            for sp in warm_specs:
                rec, rep = prove_one_shard(sp)
                shard_recs[sp.index] = rec
                shard_replayed_flags[sp.index] = rep
                shards_replayed += int(rep)
            remaining_specs = rest

        if remaining_specs:
            with ThreadPoolExecutor(max_workers=plan.parallel) as pool:
                for sp, (rec, rep) in zip(remaining_specs, pool.map(prove_one_shard, remaining_specs), strict=True):
                    shard_recs[sp.index] = rec
                    shard_replayed_flags[sp.index] = rep
                    shards_replayed += int(rep)

        # 3. Independent cold verification on anchor + EVERY shard!
        def cold_verify(kind: str, label: str, art_dir: Path, vk_bin_str: str) -> Dict[str, Any]:
            rec, _ = exec_worker(
                f"{label}-cold-verify",
                [
                    "cold-verify",
                    "--kind",
                    kind,
                    "--artifact-dir",
                    str(art_dir),
                    "--vk-bin",
                    vk_bin_str,
                ],
            )
            _atomic_write_json(art_dir / "cold_verify.json", rec)
            return rec

        anchor_cold = cold_verify("journal_anchor", "journal-anchor", anchor_dir, anchor_rec["vk_bin_path"])
        with ThreadPoolExecutor(max_workers=plan.verify_parallel) as pool:
            shard_colds = list(
                pool.map(
                    lambda pair: cold_verify(
                        "row_shard",
                        f"shard-{pair[0].index:03d}",
                        run_dir / f"shard-{pair[0].index:03d}",
                        pair[1]["vk_bin_path"],
                    ),
                    zip(plan.shards, shard_recs, strict=True),
                )
            )

        # 4. Strict cryptographic continuity verification across anchor + all shards!
        continuity = validate_whir_shard_continuity(
            plan=plan,
            batch=batch,
            anchor_cold=anchor_cold,
            shard_colds=shard_colds,
        )

        # Confirm prover binary and batch input did not change during execution
        if file_sha256(prover_bin) != bin_sha:
            raise RuntimeError("prover binary changed during proving run")
        if file_sha256(batch_path) != batch_sha:
            raise RuntimeError("batch input file changed during proving run")

        peak_worker_rss_mib = round(
            max(
                [p.get("peak_process_working_set_bytes") or 0 for p in process_records]
                + [anchor_rec.get("peak_rss_bytes", 0)]
                + [r.get("peak_rss_bytes", 0) for r in shard_recs if r],
                default=0,
            )
            / (1 << 20),
            1,
        )

        per_shard_summary = [
            {
                "index": sp.index,
                "start_row": sp.start_row,
                "end_row": sp.end_row,
                "k": sp.k,
                "replayed_from_memo": shard_replayed_flags[sp.index],
                "key_cache_hit": bool(rec.get("key_cache_hit", False)) if rec else False,
                "setup_seconds": round(rec["timing_seconds"]["setup"], 3) if rec else 0.0,
                "prove_seconds": round(rec["timing_seconds"]["prove"], 3) if rec else 0.0,
                "peak_rss_mib": round((rec.get("peak_rss_bytes", 0) if rec else 0) / (1 << 20), 1),
                "proof_bytes": rec.get("proof_bytes", 0) if rec else 0,
            }
            for sp, rec in zip(plan.shards, shard_recs, strict=True)
        ]

        report = {
            "schema": "whir-bitvm-sharded-proving-verified/v1",
            "passed": True,
            "resumed_run": resumed,
            "batch_label": batch["label"],
            "batch_sha256": batch_sha,
            "prover_binary_sha256": bin_sha,
            "run_digest": run_digest,
            "plan": plan.summary(),
            "memory_budget": budget,
            "initial_total_ram_mib": total_ram >> 20,
            "initial_available_ram_mib": free_ram >> 20,
            "observed_peak_worker_rss_mib": peak_worker_rss_mib,
            "anchor_replayed": anchor_replayed,
            "anchor_key_cache_hit": bool(anchor_rec.get("key_cache_hit", False)),
            "anchor_peak_rss_mib": round(anchor_rec.get("peak_rss_bytes", 0) / (1 << 20), 1),
            "anchor_prove_seconds": round(anchor_rec["timing_seconds"]["prove"], 3),
            "shards_proved_fresh": len(plan.shards) - shards_replayed,
            "shards_replayed_from_memo": shards_replayed,
            "key_cache_hits": sum(1 for s in per_shard_summary if s["key_cache_hit"]),
            "total_constraints_proved": anchor_rec["constraints"]
            + sum(r["constraints"] for r in shard_recs if r),
            "total_nonzeros_proved": anchor_rec["nonzero_matrix_entries"]
            + sum(r["nonzero_matrix_entries"] for r in shard_recs if r),
            "total_proof_bytes": anchor_rec["proof_bytes"]
            + sum(r["proof_bytes"] for r in shard_recs if r),
            "per_shard_summary": per_shard_summary,
            "continuity": continuity,
            "anchor_cold_verify": anchor_cold,
            "shard_cold_verifies": shard_colds,
            "capabilities": {
                "native_shards_verified": True,
                "continuity_verified": True,
                "recursively_merged_snark": False,
                "circuit_verification": False,
                "garbled_verification": False,
                "bitcoin_enforcement": False,
            },
            "wall_seconds": round(time.perf_counter() - started, 3),
        }
        _atomic_write_json(run_dir / "verified.json", report)
        if args.summary_out:
            _atomic_write_json(Path(args.summary_out).resolve(), report)
        print(
            json.dumps(
                {
                    "passed": True,
                    "batch_label": batch["label"],
                    "rows": plan.total_rows,
                    "k": plan.k,
                    "shards": len(plan.shards),
                    "proved_fresh": len(plan.shards) - shards_replayed,
                    "replayed_from_memo": shards_replayed,
                    "peak_worker_rss_mib": peak_worker_rss_mib,
                    "total_constraints_proved": report["total_constraints_proved"],
                    "wall_seconds": report["wall_seconds"],
                },
                indent=2,
            )
        )
        return report
    except BaseException as err:
        cancel.set()
        _atomic_write_json(
            run_dir / "failed.json",
            {
                "schema": "whir-bitvm-sharded-proving-failed/v1",
                "passed": False,
                "error_type": type(err).__name__,
                "error": str(err),
                "wall_seconds": round(time.perf_counter() - started, 3),
            },
        )
        raise


# ---------------------------------------------------------------------------
# Subcommand 3: `status` — Summarize a Resumable Run Directory
# ---------------------------------------------------------------------------


def cmd_status(args: argparse.Namespace) -> Dict[str, Any]:
    run_dir = Path(args.run_dir).resolve()
    cfg = read_json_strict(run_dir / "run.json") if (run_dir / "run.json").is_file() else None
    verified = (run_dir / "verified.json").is_file()
    memo_count = len(list((run_dir / "memo").glob("*.json"))) if (run_dir / "memo").is_dir() else 0
    progress_lines = 0
    if (run_dir / "progress.jsonl").is_file():
        progress_lines = sum(1 for _ in (run_dir / "progress.jsonl").open("r", encoding="utf-8"))
    out = {
        "run_config": cfg,
        "verified": verified,
        "memo_entries": memo_count,
        "progress_events": progress_lines,
    }
    print(json.dumps(out, indent=2))
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_cal = sub.add_parser("calibrate", help="Empirically calibrate k, concurrency, RAM, and VRAM")
    p_cal.add_argument("--prover-bin", required=True)
    p_cal.add_argument("--out", required=True)
    p_cal.add_argument("--candidates", default="1,2,3,4")
    p_cal.add_argument("--memory-mib", type=int, default=6144)
    p_cal.add_argument("--total-memory-mib", type=int, default=16384)
    p_cal.add_argument("--reserve-memory-mib", type=int, default=2048)
    p_cal.add_argument("--threads", type=int, default=4)
    p_cal.add_argument("--max-parallel", type=int, default=3)
    p_cal.add_argument("--vram-mib", type=int, default=12288)
    p_cal.add_argument("--reserve-vram-mib", type=int, default=1024)
    p_cal.add_argument("--gpu-bench-receipt", default=None)
    p_cal.add_argument("--gc-tuned", action="store_true", default=True)
    p_cal.add_argument("--wall-seconds", type=float, default=600)

    p_prv = sub.add_parser("prove", help="Execute resumable, bounded, cold-verified sharded proving")
    p_prv.add_argument("--prover-bin", required=True)
    p_prv.add_argument("--run-dir", required=True)
    p_prv.add_argument("--scenario", default=None)
    p_prv.add_argument("--batch", default=None)
    p_prv.add_argument("--calibration", default=None)
    p_prv.add_argument("--strict-6gib", action="store_true")
    p_prv.add_argument("--key-cache", default=None)
    p_prv.add_argument("--k", type=int, default=None)
    p_prv.add_argument("--parallel", type=int, default=None)
    p_prv.add_argument("--verify-parallel", type=int, default=None)
    p_prv.add_argument("--threads", type=int, default=None)
    p_prv.add_argument("--memory-mib", type=int, default=None)
    p_prv.add_argument("--total-memory-mib", type=int, default=16384)
    p_prv.add_argument("--reserve-memory-mib", type=int, default=2048)
    p_prv.add_argument("--gc-tuned", action="store_true", default=True)
    p_prv.add_argument("--plan-only", action="store_true")
    p_prv.add_argument("--summary-out", default=None)
    p_prv.add_argument("--wall-seconds", type=float, default=900)

    p_st = sub.add_parser("status", help="Inspect a sharded proving run directory")
    p_st.add_argument("--run-dir", required=True)

    ns = parser.parse_args(argv)
    if ns.cmd == "calibrate":
        cmd_calibrate(ns)
    elif ns.cmd == "prove":
        cmd_prove(ns)
    elif ns.cmd == "status":
        cmd_status(ns)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
