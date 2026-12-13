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
import queue
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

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
    for attempt in range(3):
        try:
            out = subprocess.check_output(
                [
                    smi,
                    "--query-gpu=name,memory.total,memory.used,memory.free,utilization.gpu",
                    "--format=csv,noheader,nounits",
                ],
                stderr=subprocess.DEVNULL,
                timeout=10,
                text=True,
            ).strip()
            if not out:
                time.sleep(0.5)
                continue
            first = [p.strip() for p in out.splitlines()[0].split(",")]
            util_raw = first[4] if len(first) > 4 else "0"
            try:
                util_pct = int(float(util_raw))
            except ValueError:
                util_pct = 0
            return {
                "available": True,
                "name": first[0],
                "total_vram_mib": int(float(first[1])),
                "used_vram_mib": int(float(first[2])),
                "free_vram_mib": int(float(first[3])),
                "utilization_pct": util_pct,
            }
        except Exception:
            if attempt < 2:
                time.sleep(0.5)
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
# Bounded Process-Tree Memory Measurement & Enforcer (Windows Job / Linux /proc)
# ---------------------------------------------------------------------------


def _read_proc_rss_bytes(pid: int) -> Tuple[int, int]:
    """Read `(VmRSS_bytes, VmHWM_bytes)` for a single Linux process."""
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


def _collect_process_tree_pids(root_pid: int) -> Set[int]:
    """Return `root_pid`, all descendants, and all members of `root_pid`'s process group on Linux."""
    if os.name == "nt":
        return {root_pid}
    try:
        root_pgid = os.getpgid(root_pid)
    except OSError:
        root_pgid = root_pid

    children_by_ppid: Dict[int, List[int]] = {}
    pgid_members: Set[int] = set()
    try:
        entries = os.listdir("/proc")
    except OSError:
        return {root_pid}

    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
                raw = f.read()
            rparen = raw.rfind(")")
            if rparen < 0:
                continue
            fields = raw[rparen + 2 :].split()
            ppid = int(fields[1])
            pgrp = int(fields[2])
            children_by_ppid.setdefault(ppid, []).append(pid)
            if pgrp == root_pgid:
                pgid_members.add(pid)
        except (OSError, ValueError, IndexError):
            continue

    tree: Set[int] = set(pgid_members)
    stack = [root_pid]
    while stack:
        cur = stack.pop()
        if cur in tree and cur != root_pid:
            continue
        tree.add(cur)
        for ch in children_by_ppid.get(cur, ()):
            if ch not in tree:
                stack.append(ch)
    return tree


def _read_process_tree_rss_bytes(root_pid: int) -> Tuple[int, int, int]:
    """Return `(live_tree_rss_bytes, sum_tree_hwm_bytes, tree_pid_count)` across the entire process tree."""
    if os.name == "nt":
        return 0, 0, 1
    pids = _collect_process_tree_pids(root_pid)
    total_rss = 0
    total_hwm = 0
    for pid in pids:
        rss, hwm = _read_proc_rss_bytes(pid)
        total_rss += rss
        total_hwm += hwm
    return total_rss, total_hwm, len(pids)


def _kill_process_tree(proc: subprocess.Popen[Any]) -> None:
    """Terminate an entire process group / tree immediately."""
    try:
        if os.name != "nt":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:
            proc.kill()
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass


class ProcessTreeMemoryEnforcer:
    """Coordinator-wide watchdog enforcing per-worker and aggregate process-tree RSS budgets."""

    def __init__(
        self,
        *,
        total_memory_mib: int,
        cancel_event: threading.Event,
        poll_interval_seconds: float = 0.05,
        track_gpu_vram: bool = False,
        vram_cap_mib: Optional[int] = None,
    ) -> None:
        self.total_limit_bytes = total_memory_mib * (1 << 20)
        self.cancel_event = cancel_event
        self.poll_interval = poll_interval_seconds
        self.track_gpu_vram = track_gpu_vram
        self.vram_cap_mib = vram_cap_mib
        self._lock = threading.Lock()
        # pid -> (proc, limit_bytes, label)
        self._tracked: Dict[int, Tuple[subprocess.Popen[Any], int, str]] = {}
        self.peak_worker_tree_rss_bytes = 0
        self.peak_worker_tree_hwm_bytes = 0
        self.peak_aggregate_tree_rss_bytes = 0
        self.max_concurrent_tree_pids = 0
        self.baseline_gpu_vram_used_mib: Optional[int] = None
        self.peak_gpu_vram_used_mib: int = 0
        self.peak_gpu_vram_delta_mib: int = 0
        self.gpu_vram_samples: int = 0
        self._last_gpu_poll: float = 0.0
        if track_gpu_vram:
            g0 = probe_gpu_telemetry()
            if g0:
                self.baseline_gpu_vram_used_mib = int(g0["used_vram_mib"])
                self.peak_gpu_vram_used_mib = int(g0["used_vram_mib"])
        self.samples = 0
        self.breach_reason: Optional[str] = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="whir-proc-tree-mem", daemon=True)
        self._thread.start()

    def register(self, proc: subprocess.Popen[Any], *, memory_mib: int, label: str) -> None:
        with self._lock:
            self._tracked[proc.pid] = (proc, memory_mib * (1 << 20), label)

    def unregister(self, pid: int) -> None:
        with self._lock:
            self._tracked.pop(pid, None)

    def _loop(self) -> None:
        while not self._stop.is_set():
            with self._lock:
                snapshot = list(self._tracked.items())
            if snapshot and os.name != "nt":
                agg_rss = 0
                total_pids = 0
                breached_procs: List[Tuple[subprocess.Popen[Any], str]] = []
                for pid, (proc, limit_bytes, label) in snapshot:
                    if proc.poll() is not None:
                        continue
                    tree_rss, tree_hwm, n_pids = _read_process_tree_rss_bytes(pid)
                    agg_rss += tree_rss
                    total_pids += n_pids
                    with self._lock:
                        self.peak_worker_tree_rss_bytes = max(self.peak_worker_tree_rss_bytes, tree_rss)
                        self.peak_worker_tree_hwm_bytes = max(self.peak_worker_tree_hwm_bytes, tree_hwm)
                    if tree_rss > limit_bytes or tree_hwm > limit_bytes:
                        breached_procs.append(
                            (
                                proc,
                                f"worker '{label}' process-tree RSS ({max(tree_rss, tree_hwm) >> 20} MiB) "
                                f"exceeded cap ({limit_bytes >> 20} MiB)",
                            )
                        )
                with self._lock:
                    self.samples += 1
                    self.peak_aggregate_tree_rss_bytes = max(self.peak_aggregate_tree_rss_bytes, agg_rss)
                    self.max_concurrent_tree_pids = max(self.max_concurrent_tree_pids, total_pids)
                if agg_rss > self.total_limit_bytes:
                    msg = (
                        f"aggregate process-tree RSS ({agg_rss >> 20} MiB) exceeded "
                        f"total_memory_mib ({self.total_limit_bytes >> 20} MiB)"
                    )
                    with self._lock:
                        self.breach_reason = self.breach_reason or msg
                    self.cancel_event.set()
                    for _, (proc, _, _) in snapshot:
                        _kill_process_tree(proc)
                elif breached_procs:
                    with self._lock:
                        self.breach_reason = self.breach_reason or breached_procs[0][1]
                    self.cancel_event.set()
                    for proc, _ in breached_procs:
                        _kill_process_tree(proc)
                if self.track_gpu_vram and (time.monotonic() - self._last_gpu_poll) >= 0.25:
                    self._last_gpu_poll = time.monotonic()
                    g = probe_gpu_telemetry()
                    if g:
                        used_mib = int(g["used_vram_mib"])
                        base_mib = (
                            self.baseline_gpu_vram_used_mib
                            if self.baseline_gpu_vram_used_mib is not None
                            else used_mib
                        )
                        delta_mib = max(0, used_mib - base_mib)
                        with self._lock:
                            self.gpu_vram_samples += 1
                            self.peak_gpu_vram_used_mib = max(self.peak_gpu_vram_used_mib, used_mib)
                            self.peak_gpu_vram_delta_mib = max(self.peak_gpu_vram_delta_mib, delta_mib)
                        total_mib = int(g.get("total_vram_mib", 0))
                        ext_vram_lease = bool(os.environ.get("VRAMORAMA_LEASE"))
                        spill_breach = total_mib > 0 and used_mib > (total_mib - 256)
                        if ext_vram_lease:
                            # Under a host-level vramorama lease, nvidia-smi reports card-wide usage across
                            # co-scheduled Windows leases while the Rust prover still enforces --vram-cap-mib
                            # per-process; guard against card-wide spill without false aborts from peers.
                            breached = spill_breach
                        else:
                            breached = (
                                self.vram_cap_mib is not None
                                and (delta_mib > self.vram_cap_mib or used_mib > self.vram_cap_mib)
                            )
                        if breached:
                            msg = (
                                f"GPU VRAM usage (used={used_mib} MiB, delta={delta_mib} MiB) exceeded hard cap "
                                f"({self.vram_cap_mib} MiB)"
                            )
                            with self._lock:
                                self.breach_reason = self.breach_reason or msg
                            self.cancel_event.set()
                            for _, (proc, _, _) in snapshot:
                                _kill_process_tree(proc)
            self._stop.wait(self.poll_interval)

    def stop(self) -> Dict[str, Any]:
        self._stop.set()
        self._thread.join(timeout=2.0)
        with self._lock:
            out: Dict[str, Any] = {
                "enforcer": "linux-proc-tree-aggregate-watchdog" if os.name != "nt" else "windows-job-object",
                "total_memory_limit_mib": self.total_limit_bytes >> 20,
                "peak_worker_tree_rss_mib": round(self.peak_worker_tree_rss_bytes / (1 << 20), 1),
                "peak_worker_tree_hwm_mib": round(self.peak_worker_tree_hwm_bytes / (1 << 20), 1),
                "peak_aggregate_tree_rss_mib": round(self.peak_aggregate_tree_rss_bytes / (1 << 20), 1),
                "max_concurrent_tree_pids": self.max_concurrent_tree_pids,
                "samples": self.samples,
                "breach_reason": self.breach_reason,
            }
            if self.track_gpu_vram:
                out["gpu_vram_cap_mib"] = self.vram_cap_mib
                out["baseline_gpu_vram_used_mib"] = self.baseline_gpu_vram_used_mib
                out["peak_gpu_vram_used_mib"] = self.peak_gpu_vram_used_mib
                out["peak_gpu_vram_delta_mib"] = self.peak_gpu_vram_delta_mib
                out["gpu_vram_samples"] = self.gpu_vram_samples
            return out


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
    enforcer: Optional[ProcessTreeMemoryEnforcer] = None,
    worker_label: str = "cold-worker",
) -> Dict[str, Any]:
    """Execute one trusted cold subprocess worker under hard process-tree RAM, wall-time, thread, and output caps."""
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

    # Linux / WSL2 complete process-tree + aggregate RSS watchdog enforcement
    env = dict(os.environ)
    env["RAYON_NUM_THREADS"] = str(threads)
    if not allow_gpu:
        env["CUDA_VISIBLE_DEVICES"] = ""

    mem_limit_bytes = memory_mib * (1 << 20)
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    stderr_path.parent.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()
    peak_rss = 0
    max_tree_pids = 1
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
        if enforcer is not None:
            enforcer.register(proc, memory_mib=memory_mib, label=worker_label)
        try:
            while True:
                rc = proc.poll()
                if os.name != "nt":
                    tree_rss, tree_hwm, n_pids = _read_process_tree_rss_bytes(proc.pid)
                    peak_rss = max(peak_rss, tree_rss, tree_hwm)
                    max_tree_pids = max(max_tree_pids, n_pids)
                    if tree_rss > mem_limit_bytes or tree_hwm > mem_limit_bytes:
                        reason = "memory_limit"
                if cancel_event is not None and cancel_event.is_set():
                    reason = reason or ("memory_limit" if (enforcer and enforcer.breach_reason) else "cancelled")
                if time.monotonic() - t0 >= wall_seconds:
                    reason = reason or "timeout"
                out_size = stdout_path.stat().st_size + stderr_path.stat().st_size
                if out_size > output_limit_bytes:
                    reason = reason or "output_limit"
                if reason is not None:
                    _kill_process_tree(proc)
                    proc.wait(timeout=5)
                    exit_code = proc.returncode
                    break
                if rc is not None:
                    exit_code = rc
                    break
                time.sleep(0.05)
        finally:
            if enforcer is not None:
                enforcer.unregister(proc.pid)
            if proc.poll() is None:
                _kill_process_tree(proc)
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
        "max_tree_pids": max_tree_pids,
        "thread_environment_limit": threads,
        "platform": "linux-proc-tree-rss-watchdog" if os.name != "nt" else "windows-subprocess",
    }


class WarmWorkerHandle:
    """One persistent `whir_shard_prover warm-worker` process monitored across its full process tree."""

    def __init__(
        self,
        *,
        executable: Path,
        role: str,
        worker_id: str,
        cwd: Path,
        stderr_path: Path,
        memory_mib: int,
        threads: int,
        enforcer: ProcessTreeMemoryEnforcer,
        cancel_event: threading.Event,
        backend: str = "cpu",
        vram_cap_mib: int = 12288,
    ) -> None:
        if role == "verifier" and backend != "cpu":
            raise ValueError("verifier warm worker is strictly CPU-only")
        self.role = role
        self.worker_id = worker_id
        self.memory_mib = memory_mib
        self.backend = backend
        self.vram_cap_mib = vram_cap_mib
        self.enforcer = enforcer
        self.cancel_event = cancel_event
        self.tasks_served = 0
        self.peak_tree_rss_bytes = 0
        self._lock = threading.Lock()
        self._closed = False

        env = dict(os.environ)
        env["RAYON_NUM_THREADS"] = str(threads)
        if backend != "gpu" or role == "verifier":
            env["CUDA_VISIBLE_DEVICES"] = ""
        stderr_path.parent.mkdir(parents=True, exist_ok=True)
        self._err_f = stderr_path.open("wb")
        popen_kwargs: Dict[str, Any] = {
            "cwd": str(cwd),
            "env": env,
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": self._err_f,
            "bufsize": 0,
        }
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True
        cmd = [str(executable), "warm-worker", "--role", role]
        if role == "prover" and backend == "gpu":
            cmd.extend(["--backend", "gpu", "--vram-cap-mib", str(vram_cap_mib)])
        self.proc = subprocess.Popen(cmd, **popen_kwargs)
        self.enforcer.register(self.proc, memory_mib=memory_mib, label=worker_id)

    def request(self, payload: Dict[str, Any], *, wall_seconds: float) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        with self._lock:
            if self._closed or self.proc.poll() is not None:
                raise RuntimeError(f"warm worker '{self.worker_id}' is not alive")
            if self.cancel_event.is_set():
                raise RuntimeError(f"warm worker '{self.worker_id}' cancelled before request")
            assert self.proc.stdin is not None and self.proc.stdout is not None
            t0 = time.monotonic()
            wire = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
            self.proc.stdin.write(wire)
            self.proc.stdin.flush()

            result_box: List[Optional[bytes]] = [None]
            err_box: List[Optional[BaseException]] = [None]

            def _reader() -> None:
                try:
                    assert self.proc.stdout is not None
                    result_box[0] = self.proc.stdout.readline()
                except BaseException as exc:
                    err_box[0] = exc

            rt = threading.Thread(target=_reader, daemon=True)
            rt.start()
            while rt.is_alive():
                rt.join(timeout=0.05)
                if os.name != "nt" and self.proc.poll() is None:
                    tr, th, _ = _read_process_tree_rss_bytes(self.proc.pid)
                    self.peak_tree_rss_bytes = max(self.peak_tree_rss_bytes, tr, th)
                if self.cancel_event.is_set():
                    _kill_process_tree(self.proc)
                    rt.join(timeout=1.0)
                    reason = self.enforcer.breach_reason or "cancelled"
                    raise RuntimeError(f"warm worker '{self.worker_id}' aborted: {reason}")
                if time.monotonic() - t0 >= wall_seconds:
                    _kill_process_tree(self.proc)
                    rt.join(timeout=1.0)
                    raise RuntimeError(f"warm worker '{self.worker_id}' timed out after {wall_seconds}s")

            if err_box[0] is not None:
                raise RuntimeError(f"warm worker '{self.worker_id}' read error: {err_box[0]}")
            raw = result_box[0]
            if not raw:
                rc = self.proc.poll()
                reason = self.enforcer.breach_reason or f"unexpected_eof(rc={rc})"
                raise RuntimeError(f"warm worker '{self.worker_id}' exited unexpectedly: {reason}")
            parsed = json.loads(raw.decode("utf-8"))
            elapsed = round(time.monotonic() - t0, 3)
            self.tasks_served += 1
            peak = max(
                self.peak_tree_rss_bytes,
                int(parsed.get("peak_rss_bytes", 0) or 0),
                int(parsed.get("current_rss_bytes", 0) or 0),
            )
            self.peak_tree_rss_bytes = peak
            meta = {
                "succeeded": bool(parsed.get("ok", parsed.get("verified", False))),
                "worker_id": self.worker_id,
                "role": self.role,
                "elapsed_seconds": elapsed,
                "peak_process_working_set_bytes": peak,
                "memory_limit_bytes": self.memory_mib * (1 << 20),
                "platform": "warm-worker-proc-tree",
            }
            if not meta["succeeded"]:
                raise RuntimeError(
                    f"warm worker '{self.worker_id}' failed: {parsed.get('error', 'unknown error')}"
                )
            return parsed, meta

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if self.proc.poll() is None and self.proc.stdin is not None:
                try:
                    self.proc.stdin.write(b'{"op":"shutdown"}\n')
                    self.proc.stdin.flush()
                    self.proc.stdin.close()
                    self.proc.wait(timeout=3.0)
                except Exception:
                    _kill_process_tree(self.proc)
                    self.proc.wait(timeout=3.0)
        finally:
            self.enforcer.unregister(self.proc.pid)
            try:
                self._err_f.close()
            except OSError:
                pass


class WarmWorkerPool:
    """Bounded pool of persistent warm worker processes (`prover` or isolated `verifier`)."""

    def __init__(
        self,
        *,
        executable: Path,
        role: str,
        size: int,
        cwd: Path,
        logs_dir: Path,
        memory_mib: int,
        threads: int,
        enforcer: ProcessTreeMemoryEnforcer,
        cancel_event: threading.Event,
        backend: str = "cpu",
        vram_cap_mib: int = 12288,
    ) -> None:
        self.workers: List[WarmWorkerHandle] = []
        self._avail: "queue.Queue[WarmWorkerHandle]" = queue.Queue()
        for i in range(size):
            wid = f"warm-{role}-{i:02d}"
            w = WarmWorkerHandle(
                executable=executable,
                role=role,
                worker_id=wid,
                cwd=cwd,
                stderr_path=logs_dir / f"{wid}.err",
                memory_mib=memory_mib,
                threads=threads,
                enforcer=enforcer,
                cancel_event=cancel_event,
                backend=backend,
                vram_cap_mib=vram_cap_mib,
            )
            self.workers.append(w)
            self._avail.put(w)

    def submit(self, payload: Dict[str, Any], *, wall_seconds: float) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        w = self._avail.get()
        try:
            return w.request(payload, wall_seconds=wall_seconds)
        finally:
            self._avail.put(w)

    def close(self) -> None:
        for w in self.workers:
            w.close()


# ---------------------------------------------------------------------------
# Versioned Ordered Commitment (`whir-bitvm-batch-commitment/v1`)
# ---------------------------------------------------------------------------

BATCH_COMMITMENT_VERSION = 1


def _merkle_node(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right).digest()


def merkle_root_from_leaves(leaves: Sequence[bytes]) -> bytes:
    """Binary SHA-256 Merkle root matching `whir-bitvm/src/bitvm3.rs::merkle_root_from_leaves`."""
    if not leaves:
        return sha256(b"WHIR-BITVM3-EMPTY-TREE").digest()
    level = list(leaves)
    while len(level) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(level), 2):
            l = level[i]
            r = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(_merkle_node(l, r))
        level = nxt
    return level[0]


def merkle_prove_from_leaves(leaves: Sequence[bytes], leaf_idx: int) -> List[bytes]:
    """Generate binary SHA-256 Merkle inclusion path matching `bitvm3.rs`."""
    if not 0 <= leaf_idx < len(leaves):
        raise ValueError("leaf_idx out of range")
    path: List[bytes] = []
    level = list(leaves)
    idx = leaf_idx
    while len(level) > 1:
        if idx % 2 == 0:
            sib = idx + 1 if idx + 1 < len(level) else idx
        else:
            sib = idx - 1
        path.append(level[sib])
        nxt: List[bytes] = []
        for i in range(0, len(level), 2):
            l = level[i]
            r = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(_merkle_node(l, r))
        level = nxt
        idx //= 2
    return path


def verify_merkle_inclusion(leaf: bytes, leaf_idx: int, path: Sequence[bytes], expected_root: bytes) -> bool:
    cur = leaf
    idx = leaf_idx
    for sib in path:
        if idx % 2 == 0:
            cur = _merkle_node(cur, sib)
        else:
            cur = _merkle_node(sib, cur)
        idx //= 2
    return compare_digest(cur, expected_root)


def compute_batch_commitment_v1(
    *,
    plan: WhirProvingPlan,
    batch: Dict[str, Any],
    anchor_cold: Dict[str, Any],
    shard_colds: Sequence[Dict[str, Any]],
    security_bits: int = 116,
) -> Dict[str, Any]:
    """Compute bit-exact `whir-bitvm-batch-commitment/v1` over anchor, ordered shards, and continuity edges."""
    if len(shard_colds) != len(plan.shards):
        raise ValueError("shard_colds length differs from plan.shards")

    journal_sha = bytes.fromhex(batch["journal_sha256_hex"])
    initial_chain = bytes.fromhex(batch["initial_chain_hex"])
    final_chain = bytes.fromhex(batch["final_chain_hex"])
    total_rows = int(batch["rows"])
    final_totals = [int(x) for x in batch["final_totals"]]

    batch_id = sha256(
        b"WHIR-SHARD-02/batch-id/v1"
        + journal_sha
        + initial_chain
        + final_chain
        + struct.pack("<I3Q", total_rows, *final_totals)
    ).digest()

    anchor_vk = bytes.fromhex(anchor_cold["vk_sha256"])
    vk_by_k: Dict[int, bytes] = {}
    for sp, cold in zip(plan.shards, shard_colds, strict=True):
        vk_b = bytes.fromhex(cold["vk_sha256"])
        if sp.k in vk_by_k and not compare_digest(vk_by_k[sp.k], vk_b):
            raise ValueError(f"inconsistent vk_sha256 for k={sp.k}")
        vk_by_k[sp.k] = vk_b
    sorted_vks = sorted(vk_by_k.items())

    vp_buf = bytearray(b"WHIR-SHARD-02/verifier-profile/v1")
    vp_buf += struct.pack("<BI", int(plan.gc_tuned), int(security_bits))
    vp_buf += anchor_vk
    vp_buf += struct.pack("<I", len(sorted_vks))
    for k_val, vk_b in sorted_vks:
        vp_buf += struct.pack("<I", k_val) + vk_b
    verifier_profile_hash = sha256(bytes(vp_buf)).digest()

    a_st = anchor_cold["decoded_public_state"]
    anchor_leaf = sha256(
        b"WHIR-SHARD-02/anchor-leaf/v1"
        + batch_id
        + verifier_profile_hash
        + anchor_vk
        + bytes.fromhex(anchor_cold["proof_sha256"])
        + bytes.fromhex(anchor_cold["public_inputs_sha256"])
        + bytes.fromhex(a_st["journal_sha256_hex"])
        + bytes.fromhex(a_st["initial_chain_hex"])
        + struct.pack("<I3Q", int(a_st["total_rows"]), *[int(x) for x in a_st["final_totals"]])
    ).digest()

    shard_leaves: List[bytes] = []
    for sp, cold in zip(plan.shards, shard_colds, strict=True):
        st = cold["decoded_public_state"]
        tx_leaves = [
            sha256(b"\x03" + struct.pack("<I", off) + bytes.fromhex(h)).digest()
            for off, h in enumerate(st["transcript_shas_hex"])
        ]
        tx_root = merkle_root_from_leaves(tx_leaves)
        leaf = sha256(
            b"WHIR-SHARD-02/shard-leaf/v1"
            + batch_id
            + struct.pack("<IIII", sp.index, sp.start_row, sp.end_row, sp.k)
            + verifier_profile_hash
            + bytes.fromhex(cold["vk_sha256"])
            + bytes.fromhex(cold["proof_sha256"])
            + bytes.fromhex(cold["public_inputs_sha256"])
            + bytes.fromhex(st["start_chain_hex"])
            + bytes.fromhex(st["end_chain_hex"])
            + struct.pack("<3Q3Q", *[int(x) for x in st["start_totals"]], *[int(x) for x in st["end_totals"]])
            + tx_root
        ).digest()
        shard_leaves.append(leaf)

    # Ordered continuity-edge leaves (0 = entry, 1..S-1 = internal, S = exit)
    edge_leaves: List[bytes] = []
    s_count = len(plan.shards)
    for e_idx in range(s_count + 1):
        if e_idx == 0:
            kind = 0
            l_chain = bytes.fromhex(a_st["initial_chain_hex"])
            r_chain = bytes.fromhex(shard_colds[0]["decoded_public_state"]["start_chain_hex"])
            l_tot = [0, 0, 0]
            r_tot = [int(x) for x in shard_colds[0]["decoded_public_state"]["start_totals"]]
        elif e_idx < s_count:
            kind = 1
            prev_st = shard_colds[e_idx - 1]["decoded_public_state"]
            cur_st = shard_colds[e_idx]["decoded_public_state"]
            l_chain = bytes.fromhex(prev_st["end_chain_hex"])
            r_chain = bytes.fromhex(cur_st["start_chain_hex"])
            l_tot = [int(x) for x in prev_st["end_totals"]]
            r_tot = [int(x) for x in cur_st["start_totals"]]
        else:
            kind = 2
            last_st = shard_colds[-1]["decoded_public_state"]
            l_chain = bytes.fromhex(last_st["end_chain_hex"])
            r_chain = final_chain
            l_tot = [int(x) for x in last_st["end_totals"]]
            r_tot = [int(x) for x in a_st["final_totals"]]
        e_leaf = sha256(
            b"WHIR-SHARD-02/edge-leaf/v1"
            + batch_id
            + struct.pack("<IB", e_idx, kind)
            + l_chain
            + r_chain
            + struct.pack("<3Q3Q", *l_tot, *r_tot)
        ).digest()
        edge_leaves.append(e_leaf)

    shard_merkle_root = merkle_root_from_leaves(shard_leaves)
    edge_merkle_root = merkle_root_from_leaves(edge_leaves)
    batch_root = sha256(
        b"WHIR-SHARD-02/batch-root/v1"
        + struct.pack("<I", BATCH_COMMITMENT_VERSION)
        + batch_id
        + verifier_profile_hash
        + struct.pack("<III", total_rows, plan.k, s_count)
        + anchor_leaf
        + shard_merkle_root
        + edge_merkle_root
    ).digest()

    return {
        "schema": "whir-bitvm-batch-commitment/v1",
        "version": BATCH_COMMITMENT_VERSION,
        "security_bits": security_bits,
        "batch_id_hex": batch_id.hex(),
        "verifier_profile_hash_hex": verifier_profile_hash.hex(),
        "anchor_leaf_hex": anchor_leaf.hex(),
        "shard_merkle_root_hex": shard_merkle_root.hex(),
        "edge_merkle_root_hex": edge_merkle_root.hex(),
        "batch_commitment_root_hex": batch_root.hex(),
        "shard_count": s_count,
        "edge_count": len(edge_leaves),
        "shard_leaf_hashes_hex": [x.hex() for x in shard_leaves],
        "edge_leaf_hashes_hex": [x.hex() for x in edge_leaves],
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
    verifier_bin = Path(args.prover_bin).resolve(strict=True)
    prover_backend = getattr(args, "prover_backend", "cpu") or "cpu"
    vram_cap_mib = int(getattr(args, "vram_cap_mib", 12288))
    reserve_vram_mib = int(getattr(args, "reserve_vram_mib", 1024))
    gpu_prover_bin_arg = getattr(args, "gpu_prover_bin", None)
    prover_bin = (
        Path(gpu_prover_bin_arg).resolve(strict=True)
        if (prover_backend == "gpu" and gpu_prover_bin_arg)
        else verifier_bin
    )
    bin_sha = file_sha256(prover_bin)
    verifier_bin_sha = file_sha256(verifier_bin)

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
    gpu_info = probe_gpu_telemetry() if prover_backend == "gpu" else None
    if prover_backend == "gpu":
        if not gpu_info or not gpu_info.get("available"):
            raise ValueError("GPU prover backend requested, but nvidia-smi GPU telemetry is unavailable")
        if vram_cap_mib <= 0:
            raise ValueError("positive --vram-cap-mib required for GPU backend")
    per_worker_vram_est = min(vram_cap_mib, 2048) if prover_backend == "gpu" else 0
    if prover_backend == "gpu" and gpu_info is not None:
        projected_total_vram = int(gpu_info["used_vram_mib"]) + per_worker_vram_est * max(1, plan.parallel)
        if projected_total_vram > vram_cap_mib:
            raise ValueError(
                f"projected total GPU VRAM ({projected_total_vram} MiB = used {gpu_info['used_vram_mib']} + "
                f"{plan.parallel}*{per_worker_vram_est}) exceeds hard cap ({vram_cap_mib} MiB)"
            )
    budget = admit_whir_budget(
        memory_mib=plan.memory_mib,
        parallel=plan.parallel,
        verify_parallel=plan.verify_parallel,
        total_memory_mib=args.total_memory_mib,
        reserve_memory_mib=args.reserve_memory_mib,
        available_bytes=free_ram,
        gpu_vram_mib=per_worker_vram_est if prover_backend == "gpu" else 0,
        gpu_parallel=plan.parallel if prover_backend == "gpu" else 0,
        reserve_vram_mib=reserve_vram_mib,
        free_vram_mib=int(gpu_info["free_vram_mib"]) if gpu_info else None,
    )
    if args.plan_only:
        out = {
            "schema": "whir-bitvm-sharded-plan-only/v1",
            "prover_backend": prover_backend,
            "vram_cap_mib": vram_cap_mib if prover_backend == "gpu" else None,
            "batch_label": batch["label"],
            "batch_sha256": batch_sha,
            "plan": plan.summary(),
            "memory_budget": budget,
            "real_proving_executed": False,
        }
        print(json.dumps(out, indent=2))
        return out

    run_cfg: Dict[str, Any] = {
        "schema": "whir-bitvm-run-config/v1",
        "batch_label": batch["label"],
        "batch_sha256": batch_sha,
        "prover_binary_sha256": bin_sha,
        "total_rows": plan.total_rows,
        "k": plan.k,
        "gc_tuned": plan.gc_tuned,
    }
    whir_profile = getattr(args, "whir_profile", None)
    if whir_profile:
        run_cfg["whir_profile"] = whir_profile
    if prover_backend == "gpu":
        run_cfg["prover_backend"] = "gpu"
        run_cfg["vram_cap_mib"] = vram_cap_mib
        run_cfg["verifier_binary_sha256"] = verifier_bin_sha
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
    enforcer = ProcessTreeMemoryEnforcer(
        total_memory_mib=args.total_memory_mib,
        cancel_event=cancel,
        track_gpu_vram=(prover_backend == "gpu"),
        vram_cap_mib=vram_cap_mib if prover_backend == "gpu" else None,
    )
    seq = [0]
    worker_mode = args.worker_mode

    def log_progress(entry: Dict[str, Any]) -> None:
        with progress_lock:
            with progress_log.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, sort_keys=True) + "\n")

    def exec_worker(
        label: str,
        argv: List[str],
        *,
        executable: Path = prover_bin,
        allow_gpu: bool = False,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        if cancel.is_set():
            raise RuntimeError(enforcer.breach_reason or "proving cancelled before launch")
        with proc_lock:
            seq[0] += 1
            tag = f"{label}-{seq[0]:04d}"
        out_p = run_dir / "logs" / f"{tag}.out"
        err_p = run_dir / "logs" / f"{tag}.err"
        try:
            pres = run_bounded_worker(
                executable,
                argv,
                cwd=run_dir,
                owned_root=run_dir,
                stdout_path=out_p,
                stderr_path=err_p,
                memory_mib=plan.memory_mib,
                wall_seconds=args.wall_seconds,
                threads=plan.threads,
                allow_gpu=allow_gpu,
                cancel_event=cancel,
                enforcer=enforcer,
                worker_label=label,
            )
            with proc_lock:
                process_records.append({"label": label, **pres})
            if not pres["succeeded"]:
                raise RuntimeError(
                    f"bounded phase '{label}' failed: {enforcer.breach_reason or pres['termination_reason']}"
                )
            parsed = read_json_strict(out_p)
            return parsed, pres
        except BaseException:
            cancel.set()
            raise

    prover_backend_flags: List[str] = (
        ["--backend", "gpu", "--vram-cap-mib", str(vram_cap_mib)] if prover_backend == "gpu" else []
    )
    whir_profile_flags: List[str] = ["--whir-profile", whir_profile] if whir_profile else []
    use_gpu_for_prover = prover_backend == "gpu"

    prover_pool: Optional[WarmWorkerPool] = None
    verifier_pool: Optional[WarmWorkerPool] = None
    try:
        # 1. Journal anchor (memoized; finishes & releases RAM before shard worker pool launches)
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
                    *whir_profile_flags,
                    "--key-cache",
                    str(key_cache_dir),
                    *prover_backend_flags,
                ],
                executable=prover_bin,
                allow_gpu=use_gpu_for_prover,
            )
            anchor_replayed = False
            _atomic_write_json(anchor_memo_path, anchor_rec)
            log_progress(
                {
                    "task": "journal_anchor",
                    "status": "proved",
                    "worker_mode": worker_mode,
                    "memo_key": anchor_mkey,
                    "prove_seconds": anchor_rec["timing_seconds"]["prove"],
                    "peak_rss_mib": round(
                        max(anchor_rec.get("peak_rss_bytes", 0), anchor_pres.get("peak_process_working_set_bytes", 0))
                        / (1 << 20),
                        1,
                    ),
                }
            )

        # 2. Prove shards with bounded concurrency, persistent warm or cold workers, & disk memoization
        def shard_memo_info(spec: WhirShardSpec) -> Tuple[Path, str, Path]:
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
            return s_dir, mkey, memo_dir / f"{mkey}.json"

        def prove_one_shard_cold(spec: WhirShardSpec) -> Tuple[Dict[str, Any], bool]:
            s_dir, mkey, mpath = shard_memo_info(spec)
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
                    *whir_profile_flags,
                    "--key-cache",
                    str(key_cache_dir),
                    *prover_backend_flags,
                ],
                executable=prover_bin,
                allow_gpu=use_gpu_for_prover,
            )
            _atomic_write_json(mpath, rec)
            log_progress(
                {
                    "task": f"shard-{spec.index:03d}",
                    "status": "proved",
                    "worker_mode": "cold",
                    "memo_key": mkey,
                    "k": spec.k,
                    "key_cache_hit": rec.get("key_cache_hit", False),
                    "key_in_memory_hit": False,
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

        # Replay any already-memoized shards first (avoids spawning warm workers when fully cached!)
        fresh_specs: List[WhirShardSpec] = []
        for sp in plan.shards:
            s_dir, mkey, mpath = shard_memo_info(sp)
            if mpath.is_file() and (s_dir / "spark_proof.bin").is_file():
                shard_recs[sp.index] = read_json_strict(mpath)
                shard_replayed_flags[sp.index] = True
                shards_replayed += 1
                log_progress({"task": f"shard-{sp.index:03d}", "status": "replayed", "memo_key": mkey, "k": sp.k})
            else:
                fresh_specs.append(sp)

        # Warm first shard of each unique k if parallel > 1 and its cached PK is missing on disk
        if fresh_specs and plan.parallel > 1:
            warm_disk_specs: List[WhirShardSpec] = []
            seen_k: Set[int] = set()
            rest: List[WhirShardSpec] = []
            for sp in fresh_specs:
                pk_cache = key_cache_dir / f"shard_k{sp.k}_gc{int(plan.gc_tuned)}.pk.bin"
                if sp.k not in seen_k and not pk_cache.is_file():
                    warm_disk_specs.append(sp)
                    seen_k.add(sp.k)
                else:
                    rest.append(sp)
            for sp in warm_disk_specs:
                rec, rep = prove_one_shard_cold(sp)
                shard_recs[sp.index] = rec
                shard_replayed_flags[sp.index] = rep
                shards_replayed += int(rep)
            fresh_specs = rest

        if fresh_specs:
            if worker_mode == "warm":
                pool_size = min(plan.parallel, len(fresh_specs))
                prover_pool = WarmWorkerPool(
                    executable=prover_bin,
                    role="prover",
                    size=pool_size,
                    cwd=run_dir,
                    logs_dir=run_dir / "logs",
                    memory_mib=plan.memory_mib,
                    threads=plan.threads,
                    enforcer=enforcer,
                    cancel_event=cancel,
                    backend=prover_backend,
                    vram_cap_mib=vram_cap_mib,
                )

                def prove_one_shard_warm(spec: WhirShardSpec) -> Tuple[Dict[str, Any], bool]:
                    assert prover_pool is not None
                    s_dir, mkey, mpath = shard_memo_info(spec)
                    try:
                        req_payload: Dict[str, Any] = {
                            "op": "prove_shard",
                            "batch": str(batch_path),
                            "start": spec.start_row,
                            "end": spec.end_row,
                            "out_dir": str(s_dir),
                            "gc_tuned": plan.gc_tuned,
                            "key_cache": str(key_cache_dir),
                        }
                        if whir_profile:
                            req_payload["whir_profile"] = whir_profile
                        rec, pres = prover_pool.submit(
                            req_payload,
                            wall_seconds=args.wall_seconds,
                        )
                    except BaseException:
                        cancel.set()
                        raise
                    with proc_lock:
                        process_records.append({"label": f"shard-{spec.index:03d}-prove-warm", **pres})
                    _atomic_write_json(mpath, rec)
                    log_progress(
                        {
                            "task": f"shard-{spec.index:03d}",
                            "status": "proved",
                            "worker_mode": "warm",
                            "memo_key": mkey,
                            "k": spec.k,
                            "key_cache_hit": rec.get("key_cache_hit", False),
                            "key_in_memory_hit": rec.get("key_in_memory_hit", False),
                            "prove_seconds": rec["timing_seconds"]["prove"],
                            "setup_seconds": rec["timing_seconds"]["setup"],
                            "peak_rss_mib": round(
                                max(rec.get("peak_rss_bytes", 0), pres.get("peak_process_working_set_bytes", 0))
                                / (1 << 20),
                                1,
                            ),
                        }
                    )
                    return rec, False

                with ThreadPoolExecutor(max_workers=pool_size) as pool:
                    for sp, (rec, rep) in zip(fresh_specs, pool.map(prove_one_shard_warm, fresh_specs), strict=True):
                        shard_recs[sp.index] = rec
                        shard_replayed_flags[sp.index] = rep
                # Shut down prover pool BEFORE isolated verification so RAM never overlaps
                prover_pool.close()
                prover_pool = None
            else:
                with ThreadPoolExecutor(max_workers=plan.parallel) as pool:
                    for sp, (rec, rep) in zip(fresh_specs, pool.map(prove_one_shard_cold, fresh_specs), strict=True):
                        shard_recs[sp.index] = rec
                        shard_replayed_flags[sp.index] = rep
                        shards_replayed += int(rep)

        # 3. Independent CPU verification on anchor + EVERY shard (strictly isolated pure-CPU verifier!)
        if worker_mode == "warm":
            v_pool_size = min(plan.verify_parallel, max(1, len(plan.shards)))
            verifier_pool = WarmWorkerPool(
                executable=verifier_bin,
                role="verifier",
                size=v_pool_size,
                cwd=run_dir,
                logs_dir=run_dir / "logs",
                memory_mib=plan.memory_mib,
                threads=plan.threads,
                enforcer=enforcer,
                cancel_event=cancel,
                backend="cpu",
            )

            def verify_one_warm(kind: str, label: str, art_dir: Path, vk_bin_str: str) -> Dict[str, Any]:
                assert verifier_pool is not None
                try:
                    rec, pres = verifier_pool.submit(
                        {
                            "op": "cold_verify",
                            "kind": kind,
                            "artifact_dir": str(art_dir),
                            "vk_bin": vk_bin_str,
                        },
                        wall_seconds=args.wall_seconds,
                    )
                except BaseException:
                    cancel.set()
                    raise
                with proc_lock:
                    process_records.append({"label": f"{label}-isolated-verify", **pres})
                _atomic_write_json(art_dir / "cold_verify.json", rec)
                return rec

            anchor_cold = verify_one_warm("journal_anchor", "journal-anchor", anchor_dir, anchor_rec["vk_bin_path"])
            with ThreadPoolExecutor(max_workers=v_pool_size) as pool:
                shard_colds = list(
                    pool.map(
                        lambda pair: verify_one_warm(
                            "row_shard",
                            f"shard-{pair[0].index:03d}",
                            run_dir / f"shard-{pair[0].index:03d}",
                            pair[1]["vk_bin_path"],
                        ),
                        zip(plan.shards, shard_recs, strict=True),
                    )
                )
            verifier_pool.close()
            verifier_pool = None
        else:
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
                    executable=verifier_bin,
                    allow_gpu=False,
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

        # 4. Strict cryptographic continuity + versioned ordered batch commitment!
        continuity = validate_whir_shard_continuity(
            plan=plan,
            batch=batch,
            anchor_cold=anchor_cold,
            shard_colds=shard_colds,
        )
        batch_commitment = compute_batch_commitment_v1(
            plan=plan,
            batch=batch,
            anchor_cold=anchor_cold,
            shard_colds=shard_colds,
            security_bits=116,
        )

        # Confirm prover/verifier binaries and batch input did not change during execution
        if file_sha256(prover_bin) != bin_sha:
            raise RuntimeError("prover binary changed during proving run")
        if file_sha256(verifier_bin) != verifier_bin_sha:
            raise RuntimeError("verifier binary changed during proving run")
        if file_sha256(batch_path) != batch_sha:
            raise RuntimeError("batch input file changed during proving run")

        proc_tree_stats = enforcer.stop()
        if proc_tree_stats.get("breach_reason"):
            raise RuntimeError(f"process-tree memory breach: {proc_tree_stats['breach_reason']}")

        peak_worker_rss_mib = round(
            max(
                [p.get("peak_process_working_set_bytes") or 0 for p in process_records]
                + [anchor_rec.get("peak_rss_bytes", 0)]
                + [r.get("peak_rss_bytes", 0) for r in shard_recs if r]
                + [int(proc_tree_stats["peak_worker_tree_hwm_mib"] * (1 << 20))],
                default=0,
            )
            / (1 << 20),
            1,
        )

        # Aggregate GPU telemetry if prover_backend == "gpu"
        gpu_summary: Optional[Dict[str, Any]] = None
        if prover_backend == "gpu":
            all_tels = []
            if isinstance(anchor_rec.get("gpu_telemetry"), dict):
                all_tels.append(anchor_rec["gpu_telemetry"])
            shard_tels = [
                r["gpu_telemetry"]
                for r in shard_recs
                if r and isinstance(r.get("gpu_telemetry"), dict)
            ]
            all_tels.extend(shard_tels)
            peak_pool_bytes = max((int(t.get("peak_vram_bytes", 0)) for t in all_tels), default=0)
            phase_means: Dict[str, float] = {}
            if shard_tels:
                keys = list((shard_tels[0].get("phase_timings_ms") or {}).keys())
                for k_name in keys:
                    vals = [float((t.get("phase_timings_ms") or {}).get(k_name, 0.0)) for t in shard_tels]
                    phase_means[k_name] = round(sum(vals) / len(vals), 2)
            gpu_summary = {
                "backend": "gpu",
                "vram_cap_mib": vram_cap_mib,
                "peak_worker_vram_pool_mib": round(peak_pool_bytes / (1 << 20), 1),
                "nvidia_smi_baseline_used_mib": proc_tree_stats.get("baseline_gpu_vram_used_mib"),
                "nvidia_smi_peak_used_mib": proc_tree_stats.get("peak_gpu_vram_used_mib"),
                "nvidia_smi_peak_delta_mib": proc_tree_stats.get("peak_gpu_vram_delta_mib"),
                "total_gpu_kernel_ms": round(sum(float(t.get("gpu_kernel_ms", 0.0)) for t in all_tels), 2),
                "total_gpu_h2d_ms": round(sum(float(t.get("gpu_h2d_ms", 0.0)) for t in all_tels), 2),
                "total_gpu_d2h_ms": round(sum(float(t.get("gpu_d2h_ms", 0.0)) for t in all_tels), 2),
                "total_gpu_h2d_mib": round(
                    sum(int(t.get("gpu_h2d_bytes", 0)) for t in all_tels) / (1 << 20), 2
                ),
                "total_gpu_d2h_mib": round(
                    sum(int(t.get("gpu_d2h_bytes", 0)) for t in all_tels) / (1 << 20), 2
                ),
                "total_resident_handoff_hits": sum(int(t.get("resident_handoff_hits", 0)) for t in all_tels),
                "mean_shard_phase_timings_ms": phase_means,
                "anchor_gpu_telemetry": anchor_rec.get("gpu_telemetry"),
            }

        per_shard_summary = [
            {
                "index": sp.index,
                "start_row": sp.start_row,
                "end_row": sp.end_row,
                "k": sp.k,
                "replayed_from_memo": shard_replayed_flags[sp.index],
                "key_cache_hit": bool(rec.get("key_cache_hit", False)) if rec else False,
                "key_in_memory_hit": bool(rec.get("key_in_memory_hit", False)) if rec else False,
                "setup_seconds": round(rec["timing_seconds"]["setup"], 3) if rec else 0.0,
                "prove_seconds": round(rec["timing_seconds"]["prove"], 3) if rec else 0.0,
                "peak_rss_mib": round((rec.get("peak_rss_bytes", 0) if rec else 0) / (1 << 20), 1),
                "proof_bytes": rec.get("proof_bytes", 0) if rec else 0,
                **({"gpu_telemetry": rec["gpu_telemetry"]} if (rec and rec.get("gpu_telemetry")) else {}),
            }
            for sp, rec in zip(plan.shards, shard_recs, strict=True)
        ]

        report = {
            "schema": "whir-bitvm-sharded-proving-verified/v1",
            "passed": True,
            "prover_backend": prover_backend,
            "verifier_backend": "cpu-strictly-isolated",
            "worker_mode": worker_mode,
            "resumed_run": resumed,
            "batch_label": batch["label"],
            "batch_sha256": batch_sha,
            "prover_binary_sha256": bin_sha,
            "verifier_binary_sha256": verifier_bin_sha,
            "run_digest": run_digest,
            "plan": plan.summary(),
            "memory_budget": budget,
            "process_tree_memory": proc_tree_stats,
            "gpu_summary": gpu_summary,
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
            "key_in_memory_hits": sum(1 for s in per_shard_summary if s["key_in_memory_hit"]),
            "vk_in_memory_hits": sum(1 for c in shard_colds if c.get("vk_in_memory_hit", False)),
            "total_constraints_proved": anchor_rec["constraints"]
            + sum(r["constraints"] for r in shard_recs if r),
            "total_nonzeros_proved": anchor_rec["nonzero_matrix_entries"]
            + sum(r["nonzero_matrix_entries"] for r in shard_recs if r),
            "total_proof_bytes": anchor_rec["proof_bytes"]
            + sum(r["proof_bytes"] for r in shard_recs if r),
            "per_shard_summary": per_shard_summary,
            "continuity": continuity,
            "batch_commitment": batch_commitment,
            "anchor_cold_verify": anchor_cold,
            "shard_cold_verifies": shard_colds,
            "capabilities": {
                "native_shards_verified": True,
                "independent_cpu_verifier_verified": True,
                "continuity_verified": True,
                "ordered_commitment_verified": True,
                "experimental_gpu_prover": prover_backend == "gpu",
                "recursively_merged_snark": False,
                "circuit_verification": False,
                "garbled_verification": False,
                "bitcoin_enforcement": False,
                "production_ready": False,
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
                    "worker_mode": worker_mode,
                    "batch_label": batch["label"],
                    "rows": plan.total_rows,
                    "k": plan.k,
                    "shards": len(plan.shards),
                    "proved_fresh": len(plan.shards) - shards_replayed,
                    "replayed_from_memo": shards_replayed,
                    "key_in_memory_hits": report["key_in_memory_hits"],
                    "vk_in_memory_hits": report["vk_in_memory_hits"],
                    "peak_worker_rss_mib": peak_worker_rss_mib,
                    "peak_aggregate_tree_rss_mib": proc_tree_stats["peak_aggregate_tree_rss_mib"],
                    "total_constraints_proved": report["total_constraints_proved"],
                    "batch_commitment_root_hex": batch_commitment["batch_commitment_root_hex"],
                    "wall_seconds": report["wall_seconds"],
                },
                indent=2,
            )
        )
        return report
    except BaseException as err:
        cancel.set()
        if prover_pool is not None:
            prover_pool.close()
        if verifier_pool is not None:
            verifier_pool.close()
        enforcer.stop()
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
    finally:
        if prover_pool is not None:
            prover_pool.close()
        if verifier_pool is not None:
            verifier_pool.close()
        enforcer.stop()


def _whir_profile_cache_suffix(whir_profile: Optional[str], gc_tuned: bool) -> str:
    mapping = {
        "gc-tuned": "gc1",
        "r1_f6_4_p16": "gc1",
        "r1-f6-4-p16": "gc1",
        "r2_f6_4_p24": "r2_f6_4_p24",
        "r2-f6-4-p24": "r2_f6_4_p24",
        "r6_f7_4_p24": "r6_f7_4_p24",
        "r6-f7-4-p24": "r6_f7_4_p24",
        "r1_f6_4_p16_unique": "r1_f6_4_p16_unique",
        "r1-f6-4-p16-unique": "r1_f6_4_p16_unique",
        "r2_f6_4_p24_unique": "r2_f6_4_p24_unique",
        "r2-f6-4-p24-unique": "r2_f6_4_p24_unique",
        "r3_f6_4_p24": "r3_f6_4_p24",
        "r3-f6-4-p24": "r3_f6_4_p24",
        "r4_f6_4_p24": "r4_f6_4_p24",
        "r4-f6-4-p24": "r4_f6_4_p24",
        "r4_f6_4_p26": "r4_f6_4_p26",
        "r4-f6-4-p26": "r4_f6_4_p26",
        "r3_f6_4_p24_unique": "r3_f6_4_p24_unique",
        "r3-f6-4-p24-unique": "r3_f6_4_p24_unique",
        "recommended": "gc0",
    }
    if whir_profile:
        if whir_profile not in mapping:
            raise ValueError(f"unsupported whir_profile '{whir_profile}'")
        return mapping[whir_profile]
    return "gc1" if gc_tuned else "gc0"


def _expected_auction_oracle_header_sha(maturity: Dict[str, Any]) -> str:
    h = sha256()
    h.update(b"SHZ-AUCTION-01/shared-oracle-header/v1\0")
    h.update(bytes(maturity["oracle_event_id"]))
    h.update(bytes(maturity["oracle_pubkey"]))
    h.update(struct.pack("<I", int(maturity["maturity_id"])))
    h.update(struct.pack("<Q", int(maturity["settlement_price_usd"])))
    return h.hexdigest()


def validate_auction_shard_continuity(
    *,
    relation: str,
    workload: Dict[str, Any],
    chunk_size: int,
    shard_colds: Sequence[Dict[str, Any]],
    epoch_cold: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Fail-closed cryptographic continuity verifier for SHZ-AUCTION-01 Relations 2, 3, and 4."""
    expected_oracle_hdr = _expected_auction_oracle_header_sha(workload["maturity"])
    total_fills = int(workload["total_fills"])
    if total_fills <= 0 or total_fills % chunk_size != 0:
        raise ValueError(f"total_fills ({total_fills}) must be a positive multiple of chunk_size ({chunk_size})")
    expected_shards = total_fills // chunk_size
    if len(shard_colds) != expected_shards:
        raise ValueError(f"expected {expected_shards} shard cold verifies, got {len(shard_colds)}")

    expected_vk: Optional[str] = None
    expected_totals = [
        int(workload["total_collateral_sats"]),
        int(workload["total_payout_sats"]),
        int(workload["total_fee_sats"]),
    ]

    if relation in ("rel2_shared_oracle", "rel3_account_accum"):
        cur_chain = expected_oracle_hdr
        cur_totals = [0, 0, 0]
        for idx, cold in enumerate(shard_colds):
            if not cold.get("verified"):
                raise ValueError(f"auction shard {idx} failed cold verification")
            if cold.get("kind") != relation:
                raise ValueError(f"auction shard {idx} kind mismatch: {cold.get('kind')} != {relation}")
            vk = str(cold.get("vk_sha256", ""))
            if expected_vk is None:
                expected_vk = vk
            elif not compare_digest(vk, expected_vk):
                raise ValueError(f"auction shard {idx} vk_sha256 differs from shard 0")
            st = cold["decoded_public_state"]
            if not compare_digest(str(st["oracle_header_sha_hex"]), expected_oracle_hdr):
                raise ValueError(f"auction shard {idx} oracle_header_sha mismatch")
            if int(st["fill_count"]) != chunk_size:
                raise ValueError(f"auction shard {idx} fill_count {st['fill_count']} != {chunk_size}")
            if not compare_digest(str(st["start_chain_hex"]), cur_chain):
                raise ValueError(f"auction shard {idx} start_chain discontinuity")
            if [int(x) for x in st["start_totals"]] != cur_totals:
                raise ValueError(f"auction shard {idx} start_totals discontinuity")
            cur_chain = str(st["end_chain_hex"])
            cur_totals = [int(x) for x in st["end_totals"]]
        if cur_totals != expected_totals:
            raise ValueError(f"final auction totals {cur_totals} != expected {expected_totals}")
        return {
            "continuity_verified": True,
            "relation": relation,
            "oracle_header_sha_hex": expected_oracle_hdr,
            "shared_vk_sha256": expected_vk,
            "shards_verified": expected_shards,
            "total_fills_verified": total_fills,
            "final_chain_hex": cur_chain,
            "final_totals": cur_totals,
            "recursively_merged_snark": False,
        }

    if relation == "rel4_hierarchical":
        if epoch_cold is None or not epoch_cold.get("verified"):
            raise ValueError("rel4_hierarchical requires verified Tier-2 epoch_cold proof")
        if epoch_cold.get("kind") != "rel4_epoch":
            raise ValueError(f"unexpected epoch kind: {epoch_cold.get('kind')}")
        acc_totals = [0, 0, 0]
        leaf_tuples: List[Tuple[int, int, int, int, int, bytes]] = []
        for idx, cold in enumerate(shard_colds):
            if not cold.get("verified") or cold.get("kind") != "rel4_leaf":
                raise ValueError(f"rel4 leaf {idx} failed cold verification")
            vk = str(cold.get("vk_sha256", ""))
            if expected_vk is None:
                expected_vk = vk
            elif not compare_digest(vk, expected_vk):
                raise ValueError(f"rel4 leaf {idx} vk_sha256 differs from leaf 0")
            st = cold["decoded_public_state"]
            if not compare_digest(str(st["oracle_header_sha_hex"]), expected_oracle_hdr):
                raise ValueError(f"rel4 leaf {idx} oracle_header_sha mismatch")
            if int(st["leaf_index"]) != idx or int(st["fill_count"]) != chunk_size:
                raise ValueError(f"rel4 leaf {idx} index/count mismatch")
            t0, t1, t2 = (int(st["totals"][0]), int(st["totals"][1]), int(st["totals"][2]))
            acc_totals[0] += t0
            acc_totals[1] += t1
            acc_totals[2] += t2
            leaf_tuples.append((idx, chunk_size, t0, t1, t2, bytes.fromhex(str(st["leaf_digest_hex"]))))

        group_size = 1 if expected_shards <= 32 else (expected_shards + 15) // 16
        h_root = sha256(b"SHZ-AUCTION-01/rel4-epoch-leaves-v2\0")
        if group_size == 1:
            for idx, cnt, t0, t1, t2, ld in leaf_tuples:
                h_root.update(struct.pack("<IIQQQ", idx, cnt, t0, t1, t2))
                h_root.update(ld)
        else:
            for g_idx in range(0, len(leaf_tuples), group_size):
                chunk = leaf_tuples[g_idx : g_idx + group_size]
                hg = sha256(b"SHZ-AUCTION-01/rel4-subepoch/v1\0")
                gc = gp = gf = g_fills = 0
                for idx, cnt, t0, t1, t2, ld in chunk:
                    hg.update(struct.pack("<IIQQQ", idx, cnt, t0, t1, t2))
                    hg.update(ld)
                    g_fills += cnt
                    gc += t0
                    gp += t1
                    gf += t2
                gd = hg.digest()
                h_root.update(struct.pack("<IIQQQ", g_idx // group_size, g_fills, gc, gp, gf))
                h_root.update(gd)
        leaves_root = h_root.digest()

        est = epoch_cold["decoded_public_state"]
        if not compare_digest(str(est["oracle_header_sha_hex"]), expected_oracle_hdr):
            raise ValueError("rel4 epoch oracle_header_sha mismatch")
        if not compare_digest(str(est["epoch_leaves_root_hex"]), leaves_root.hex()):
            raise ValueError("rel4 epoch_leaves_root does not match hashed Tier-1 leaf digests")
        if not compare_digest(str(est["epoch_settlement_root_hex"]), str(workload["epoch_settlement_root_hex"])):
            raise ValueError("rel4 epoch_settlement_root mismatch")
        if [int(x) for x in est["epoch_totals"]] != expected_totals or acc_totals != expected_totals:
            raise ValueError("rel4 epoch totals conservation mismatch")
        if int(est["leaf_count"]) != expected_shards or int(est["total_fills"]) != total_fills:
            raise ValueError("rel4 epoch leaf_count/total_fills mismatch")
        return {
            "continuity_verified": True,
            "relation": relation,
            "oracle_header_sha_hex": expected_oracle_hdr,
            "shared_leaf_vk_sha256": expected_vk,
            "epoch_vk_sha256": str(epoch_cold.get("vk_sha256", "")),
            "leaves_verified": expected_shards,
            "total_fills_verified": total_fills,
            "epoch_leaves_root_hex": leaves_root.hex(),
            "epoch_commitment_digest_hex": str(est["epoch_commitment_digest_hex"]),
            "epoch_totals": acc_totals,
            "recursively_merged_snark": False,
            "non_recursive_tier2_obligation": True,
        }

    raise ValueError(f"unsupported auction relation '{relation}'")


def cmd_prove_auction(args: argparse.Namespace) -> Dict[str, Any]:
    """Execute resumable, bounded, GPU-accelerated & pure-CPU cold-verified SHZ-AUCTION-01 proving."""
    started = time.perf_counter()
    verifier_bin = Path(args.prover_bin).resolve(strict=True)
    prover_backend = getattr(args, "prover_backend", "gpu") or "gpu"
    vram_cap_mib = int(getattr(args, "vram_cap_mib", 12288))
    reserve_vram_mib = int(getattr(args, "reserve_vram_mib", 1024))
    gpu_prover_bin_arg = getattr(args, "gpu_prover_bin", None)
    prover_bin = (
        Path(gpu_prover_bin_arg).resolve(strict=True)
        if (prover_backend == "gpu" and gpu_prover_bin_arg)
        else verifier_bin
    )
    bin_sha = file_sha256(prover_bin)
    verifier_bin_sha = file_sha256(verifier_bin)

    wl_path = Path(args.workload).resolve(strict=True)
    workload = read_json_strict(wl_path, limit=64 << 20)
    wl_sha = file_sha256(wl_path)
    total_fills = int(workload["total_fills"])
    chunk_size = int(args.chunk_size)
    if total_fills <= 0 or total_fills % chunk_size != 0:
        raise ValueError(f"workload fills ({total_fills}) must be divisible by --chunk-size ({chunk_size})")
    num_shards = total_fills // chunk_size
    relation = str(args.relation)
    whir_profile = str(args.whir_profile)
    parallel = min(int(args.parallel), num_shards)
    verify_parallel = min(int(args.verify_parallel or parallel), parallel)
    threads = int(args.threads)
    memory_mib = int(args.memory_mib)

    total_ram, free_ram = probe_host_memory()
    gpu_info = probe_gpu_telemetry() if prover_backend == "gpu" else None
    if prover_backend == "gpu" and (not gpu_info or not gpu_info.get("available")):
        raise ValueError("GPU prover requested but nvidia-smi unavailable")
    per_worker_vram_est = min(vram_cap_mib, 2048) if prover_backend == "gpu" else 0
    budget = admit_whir_budget(
        memory_mib=memory_mib,
        parallel=parallel,
        verify_parallel=verify_parallel,
        total_memory_mib=int(args.total_memory_mib),
        reserve_memory_mib=int(args.reserve_memory_mib),
        available_bytes=free_ram,
        gpu_vram_mib=per_worker_vram_est if prover_backend == "gpu" else 0,
        gpu_parallel=parallel if prover_backend == "gpu" else 0,
        reserve_vram_mib=reserve_vram_mib,
        free_vram_mib=int(gpu_info["free_vram_mib"]) if gpu_info else None,
    )

    run_dir = Path(args.run_dir).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "logs").mkdir(exist_ok=True)
    memo_dir = run_dir / "memo"
    key_cache_dir = Path(args.key_cache).resolve() if args.key_cache else (run_dir / "key_cache")
    key_cache_dir.mkdir(parents=True, exist_ok=True)

    run_cfg = {
        "schema": "shz-auction-01/shard-run-config/v1",
        "workload_id": workload["workload_id"],
        "workload_sha256": wl_sha,
        "relation": relation,
        "whir_profile": whir_profile,
        "chunk_size": chunk_size,
        "total_fills": total_fills,
        "prover_backend": prover_backend,
        "prover_binary_sha256": bin_sha,
        "verifier_binary_sha256": verifier_bin_sha,
    }
    _, resumed = _load_or_init_run_config(run_dir, run_cfg)
    run_digest = _run_config_digest(run_cfg)

    cancel = threading.Event()
    enforcer = ProcessTreeMemoryEnforcer(
        total_memory_mib=int(args.total_memory_mib),
        cancel_event=cancel,
        track_gpu_vram=(prover_backend == "gpu"),
        vram_cap_mib=vram_cap_mib if prover_backend == "gpu" else None,
    )
    prover_pool: Optional[WarmWorkerPool] = None
    verifier_pool: Optional[WarmWorkerPool] = None
    shard_rel = "rel4_leaf" if relation == "rel4_hierarchical" else relation
    suffix = _whir_profile_cache_suffix(whir_profile, True)

    try:
        shard_recs: List[Optional[Dict[str, Any]]] = [None] * num_shards
        fresh_indices: List[int] = []
        for idx in range(num_shards):
            s_dir = run_dir / f"shard-{idx:04d}"
            mkey = _memo_key(run_digest, shard_rel, {"idx": idx, "start": idx * chunk_size, "end": (idx + 1) * chunk_size})
            mpath = memo_dir / f"{mkey}.json"
            if mpath.is_file() and (s_dir / "spark_proof.bin").is_file():
                shard_recs[idx] = read_json_strict(mpath)
            else:
                fresh_indices.append(idx)

        # Warm first shard single-threaded if its disk PK cache isn't yet materialized
        cache_prefix = (
            f"rel2_v2_m{chunk_size}" if shard_rel == "rel2_shared_oracle"
            else f"rel3_v2_m{chunk_size}" if shard_rel == "rel3_account_accum"
            else f"rel4_leaf_v2_m{chunk_size}"
        )
        first_pk = key_cache_dir / f"{cache_prefix}_{suffix}.pk.bin"
        if fresh_indices and parallel > 1 and not first_pk.is_file():
            warm_idx = fresh_indices.pop(0)
            s_dir = run_dir / f"shard-{warm_idx:04d}"
            mkey = _memo_key(run_digest, shard_rel, {"idx": warm_idx, "start": warm_idx * chunk_size, "end": (warm_idx + 1) * chunk_size})
            mpath = memo_dir / f"{mkey}.json"
            out_p = run_dir / "logs" / f"warm-setup-{warm_idx:04d}.out"
            err_p = run_dir / "logs" / f"warm-setup-{warm_idx:04d}.err"
            pres = run_bounded_worker(
                prover_bin,
                [
                    "prove-auction-rel",
                    "--relation", shard_rel,
                    "--workload", str(wl_path),
                    "--start", str(warm_idx * chunk_size),
                    "--end", str((warm_idx + 1) * chunk_size),
                    "--leaf-index", str(warm_idx),
                    "--out-dir", str(s_dir),
                    "--whir-profile", whir_profile,
                    "--key-cache", str(key_cache_dir),
                    *(["--backend", "gpu", "--vram-cap-mib", str(vram_cap_mib)] if prover_backend == "gpu" else []),
                ],
                cwd=run_dir,
                owned_root=run_dir,
                stdout_path=out_p,
                stderr_path=err_p,
                memory_mib=memory_mib,
                wall_seconds=float(args.wall_seconds),
                threads=threads,
                allow_gpu=(prover_backend == "gpu"),
                cancel_event=cancel,
                enforcer=enforcer,
                worker_label=f"auction-warm-setup-{warm_idx}",
            )
            if not pres["succeeded"]:
                raise RuntimeError(f"warm setup failed: {pres}")
            rec = read_json_strict(out_p)
            _atomic_write_json(mpath, rec)
            shard_recs[warm_idx] = rec

        if fresh_indices:
            pool_size = min(parallel, len(fresh_indices))
            prover_pool = WarmWorkerPool(
                executable=prover_bin,
                role="prover",
                size=pool_size,
                cwd=run_dir,
                logs_dir=run_dir / "logs",
                memory_mib=memory_mib,
                threads=threads,
                enforcer=enforcer,
                cancel_event=cancel,
                backend=prover_backend,
                vram_cap_mib=vram_cap_mib,
            )

            def prove_idx(idx: int) -> Tuple[int, Dict[str, Any]]:
                assert prover_pool is not None
                s_dir = run_dir / f"shard-{idx:04d}"
                mkey = _memo_key(run_digest, shard_rel, {"idx": idx, "start": idx * chunk_size, "end": (idx + 1) * chunk_size})
                mpath = memo_dir / f"{mkey}.json"
                rec, _ = prover_pool.submit(
                    {
                        "op": "prove_auction_rel",
                        "relation": shard_rel,
                        "workload": str(wl_path),
                        "start": idx * chunk_size,
                        "end": (idx + 1) * chunk_size,
                        "leaf_index": idx,
                        "leaf_size": chunk_size,
                        "out_dir": str(s_dir),
                        "whir_profile": whir_profile,
                        "key_cache": str(key_cache_dir),
                    },
                    wall_seconds=float(args.wall_seconds),
                )
                _atomic_write_json(mpath, rec)
                return idx, rec

            with ThreadPoolExecutor(max_workers=pool_size) as pool:
                for idx, rec in pool.map(prove_idx, fresh_indices):
                    shard_recs[idx] = rec

            prover_pool.close()
            prover_pool = None

        # Optional Tier-2 Epoch aggregation proof for rel4_hierarchical (after leaf pool releases RAM!)
        epoch_rec: Optional[Dict[str, Any]] = None
        epoch_dir = run_dir / "epoch-agg"
        if relation == "rel4_hierarchical":
            emkey = _memo_key(run_digest, "rel4_epoch", {"leaf_size": chunk_size, "total_fills": total_fills})
            empath = memo_dir / f"{emkey}.json"
            if empath.is_file() and (epoch_dir / "spark_proof.bin").is_file():
                epoch_rec = read_json_strict(empath)
            else:
                out_p = run_dir / "logs" / "rel4-epoch-prove.out"
                err_p = run_dir / "logs" / "rel4-epoch-prove.err"
                epoch_mem_mib = min(max(memory_mib, 4800), max(memory_mib, int(args.total_memory_mib) - 512))
                pres = run_bounded_worker(
                    prover_bin,
                    [
                        "prove-auction-rel",
                        "--relation", "rel4_epoch",
                        "--workload", str(wl_path),
                        "--leaf-size", str(chunk_size),
                        "--out-dir", str(epoch_dir),
                        "--whir-profile", whir_profile,
                        "--key-cache", str(key_cache_dir),
                        *(["--backend", "gpu", "--vram-cap-mib", str(vram_cap_mib)] if prover_backend == "gpu" else []),
                    ],
                    cwd=run_dir,
                    owned_root=run_dir,
                    stdout_path=out_p,
                    stderr_path=err_p,
                    memory_mib=epoch_mem_mib,
                    wall_seconds=float(args.wall_seconds),
                    threads=threads,
                    allow_gpu=(prover_backend == "gpu"),
                    cancel_event=cancel,
                    enforcer=enforcer,
                    worker_label="rel4-epoch-prove",
                )
                if not pres["succeeded"]:
                    raise RuntimeError(f"rel4_epoch prove failed: {pres}")
                epoch_rec = read_json_strict(out_p)
                _atomic_write_json(empath, epoch_rec)

        # Isolated pure-CPU cold verification on EVERY shard + optional Tier-2 epoch proof!
        verifier_pool = WarmWorkerPool(
            executable=verifier_bin,
            role="verifier",
            size=verify_parallel,
            cwd=run_dir,
            logs_dir=run_dir / "logs",
            memory_mib=memory_mib,
            threads=threads,
            enforcer=enforcer,
            cancel_event=cancel,
            backend="cpu",
        )

        def verify_shard(idx: int) -> Dict[str, Any]:
            assert verifier_pool is not None
            rec = shard_recs[idx]
            assert rec is not None
            s_dir = run_dir / f"shard-{idx:04d}"
            cold, _ = verifier_pool.submit(
                {
                    "op": "cold_verify",
                    "kind": shard_rel,
                    "artifact_dir": str(s_dir),
                    "vk_bin": rec["vk_bin_path"],
                },
                wall_seconds=float(args.wall_seconds),
            )
            _atomic_write_json(s_dir / "cold_verify.json", cold)
            return cold

        with ThreadPoolExecutor(max_workers=verify_parallel) as pool:
            shard_colds = list(pool.map(verify_shard, range(num_shards)))

        epoch_cold: Optional[Dict[str, Any]] = None
        if epoch_rec is not None:
            epoch_cold, _ = verifier_pool.submit(
                {
                    "op": "cold_verify",
                    "kind": "rel4_epoch",
                    "artifact_dir": str(epoch_dir),
                    "vk_bin": epoch_rec["vk_bin_path"],
                },
                wall_seconds=float(args.wall_seconds),
            )
            _atomic_write_json(epoch_dir / "cold_verify.json", epoch_cold)

        verifier_pool.close()
        verifier_pool = None

        continuity = validate_auction_shard_continuity(
            relation=relation,
            workload=workload,
            chunk_size=chunk_size,
            shard_colds=shard_colds,
            epoch_cold=epoch_cold,
        )
        proc_tree_stats = enforcer.stop()
        if proc_tree_stats.get("breach_reason"):
            raise RuntimeError(f"process-tree memory breach: {proc_tree_stats['breach_reason']}")

        wall_s = round(time.perf_counter() - started, 3)
        total_prove_s = round(
            sum(float(r["timing_seconds"]["prove"]) for r in shard_recs if r)
            + (float(epoch_rec["timing_seconds"]["prove"]) if epoch_rec else 0.0),
            3,
        )
        total_proof_bytes = sum(int(r["proof_bytes"]) for r in shard_recs if r) + (
            int(epoch_rec["proof_bytes"]) if epoch_rec else 0
        )
        total_cons = sum(int(r["constraints"]) for r in shard_recs if r) + (
            int(epoch_rec["constraints"]) if epoch_rec else 0
        )
        mean_verify_ms = round(
            1000.0 * sum(float(c["verify_seconds"]) for c in shard_colds) / max(1, len(shard_colds)),
            2,
        )
        report = {
            "schema": "shz-auction-01/sharded-proving-verified/v1",
            "passed": True,
            "resumed_run": resumed,
            "workload_id": workload["workload_id"],
            "workload_sha256": wl_sha,
            "relation": relation,
            "whir_profile": whir_profile,
            "prover_backend": prover_backend,
            "verifier_backend": "cpu-strictly-isolated",
            "chunk_size": chunk_size,
            "total_fills": total_fills,
            "num_shards": num_shards,
            "parallel": parallel,
            "threads": threads,
            "memory_budget": budget,
            "process_tree_memory": proc_tree_stats,
            "total_constraints_proved": total_cons,
            "constraints_per_fill": round(total_cons / total_fills, 2),
            "total_proof_bytes": total_proof_bytes,
            "proof_bytes_per_fill": round(total_proof_bytes / total_fills, 2),
            "single_shard_proof_bytes": int(shard_recs[0]["proof_bytes"]) if shard_recs[0] else 0,
            "epoch_proof_bytes": int(epoch_rec["proof_bytes"]) if epoch_rec else None,
            "total_gpu_prove_seconds_sum": total_prove_s,
            "wall_seconds": wall_s,
            "effective_trades_per_sec": round(total_fills / max(wall_s, 1e-6), 3),
            "mean_shard_cold_verify_ms": mean_verify_ms,
            "epoch_cold_verify_ms": round(1000.0 * float(epoch_cold["verify_seconds"]), 2) if epoch_cold else None,
            "all_shards_pure_cpu_cold_verified": all(bool(c.get("verified")) for c in shard_colds)
            and (epoch_cold is None or bool(epoch_cold.get("verified"))),
            "continuity": continuity,
            "capabilities": {
                "production_ready": False,
                "funded_verdict_binding": False,
                "recursively_merged_snark": False,
            },
        }
        _atomic_write_json(run_dir / "verified.json", report)
        if args.summary_out:
            _atomic_write_json(Path(args.summary_out).resolve(), report)
        print(json.dumps(report, indent=2))
        return report
    finally:
        cancel.set()
        if prover_pool is not None:
            prover_pool.close()
        if verifier_pool is not None:
            verifier_pool.close()
        enforcer.stop()


# ---------------------------------------------------------------------------
# Subcommand 2c: `prove-ledger-v2` — SHZ-AUCTION-02 Field-Native Clearing Ledger
# ---------------------------------------------------------------------------

LEDGER_V2_VARIANTS = (
    "v1_sha256_repaired",
    "v2_p2fills_shastate",
    "v3_p2state_direct",
    "v4_p2_sorted",
    "v5_p2_sorted_btc",
    "v5_p2_sorted_btc_v3",
    "v6_p2_sorted_btc_bip340",
    "v5_lnmjnl01_bridge",
)


def validate_ledger_v2_continuity(
    *,
    variant: str,
    workload: Dict[str, Any],
    total_fills: int,
    chunk_size: int,
    epoch_id: int,
    shard_colds: Sequence[Dict[str, Any]],
    require_chained_state: bool = True,
) -> Dict[str, Any]:
    """Fail-closed continuity check across SHZ-AUCTION-02 clearing-ledger-v2 shards."""
    if variant not in LEDGER_V2_VARIANTS:
        raise ValueError(f"unknown ledger-v2 variant '{variant}'")
    if total_fills <= 0 or total_fills % chunk_size != 0:
        raise ValueError(f"total_fills ({total_fills}) must be divisible by chunk_size ({chunk_size})")
    expected_shards = total_fills // chunk_size
    if len(shard_colds) != expected_shards:
        raise ValueError(f"expected {expected_shards} shard cold verdicts, got {len(shard_colds)}")
    fills = workload["fills"][:total_fills]
    if len(fills) != total_fills:
        raise ValueError(f"workload only has {len(fills)} fills, requested {total_fills}")

    expected_coll = sum(int(f["long_margin_sats"]) + int(f["short_margin_sats"]) for f in fills)
    expected_pay = sum(int(f["long_payout_sats"]) + int(f["short_payout_sats"]) for f in fills)
    expected_fee = sum(int(f["fee_sats"]) for f in fills)
    if expected_coll != expected_pay + expected_fee:
        raise ValueError("workload itself violates collateral == payout + fee conservation")

    expected_vk: Optional[str] = None
    expected_oracle_hdr: Optional[List[int]] = None
    expected_fee_acct: Optional[int] = None
    prev_post_root: Optional[List[int]] = None
    initial_pre_root: Optional[List[int]] = None
    terminal_post_root: Optional[List[int]] = None
    terminal_btc_commit: Optional[str] = None
    acc_coll = acc_pay = acc_fee = 0
    chained_links_verified = 0

    for idx, cold in enumerate(shard_colds):
        if not cold.get("verified"):
            raise ValueError(f"ledger-v2 shard {idx} failed pure-CPU cold verification")
        vk_sha = str(cold.get("vk_sha256", ""))
        if not vk_sha:
            raise ValueError(f"ledger-v2 shard {idx} missing vk_sha256")
        if expected_vk is None:
            expected_vk = vk_sha
        elif not compare_digest(vk_sha, expected_vk):
            raise ValueError(f"ledger-v2 shard {idx} VK mismatch: {vk_sha} != {expected_vk}")

        st = cold.get("decoded_public_state")
        if not isinstance(st, dict):
            raise ValueError(f"ledger-v2 shard {idx} missing decoded_public_state")
        if int(st["epoch_id"]) != epoch_id:
            raise ValueError(f"ledger-v2 shard {idx} epoch_id {st['epoch_id']} != {epoch_id}")
        if int(st["shard_index"]) != idx:
            raise ValueError(f"ledger-v2 shard {idx} shard_index {st['shard_index']} != {idx}")

        exp_start_fid = int(fills[idx * chunk_size]["fill_id"])
        exp_end_fid = int(fills[(idx + 1) * chunk_size - 1]["fill_id"])
        if int(st["start_fill_id"]) != exp_start_fid or int(st["end_fill_id"]) != exp_end_fid:
            raise ValueError(
                f"ledger-v2 shard {idx} fill_id span [{st['start_fill_id']}..{st['end_fill_id']}] "
                f"!= expected [{exp_start_fid}..{exp_end_fid}]"
            )

        hdr = [int(x) for x in st["oracle_hdr_felts"]]
        if expected_oracle_hdr is None:
            expected_oracle_hdr = hdr
            expected_fee_acct = int(st["fee_account_id"])
        else:
            if hdr != expected_oracle_hdr:
                raise ValueError(f"ledger-v2 shard {idx} oracle_hdr_felts diverged across epoch")
            if int(st["fee_account_id"]) != expected_fee_acct:
                raise ValueError(f"ledger-v2 shard {idx} fee_account_id diverged across epoch")

        pre_r = [int(x) for x in st["pre_acct_root_felts"]]
        post_r = [int(x) for x in st["post_acct_root_felts"]]
        if idx == 0:
            initial_pre_root = pre_r
        if prev_post_root is not None:
            if require_chained_state and pre_r != prev_post_root:
                raise ValueError(
                    f"ledger-v2 shard {idx} account-state continuity break: pre_acct_root != prev post_acct_root"
                )
            if pre_r == prev_post_root:
                chained_links_verified += 1
        prev_post_root = post_r
        terminal_post_root = post_r

        t_coll, t_pay, t_fee = [int(x) for x in st["totals_sats"]]
        if t_coll != t_pay + t_fee:
            raise ValueError(f"ledger-v2 shard {idx} violates collateral == payout + fee")
        acc_coll += t_coll
        acc_pay += t_pay
        acc_fee += t_fee

        btc_hex = st.get("btc_sha256_settlement_commit_hex")
        if variant in ("v1_sha256_repaired", "v2_p2fills_shastate", "v5_p2_sorted_btc", "v5_p2_sorted_btc_v3", "v6_p2_sorted_btc_bip340", "v5_lnmjnl01_bridge"):
            if not isinstance(btc_hex, str) or len(btc_hex) != 64:
                raise ValueError(f"ledger-v2 shard {idx} missing 32-byte btc_sha256_settlement_commit_hex")
            terminal_btc_commit = btc_hex

    if [acc_coll, acc_pay, acc_fee] != [expected_coll, expected_pay, expected_fee]:
        raise ValueError(
            f"ledger-v2 global totals {[acc_coll, acc_pay, acc_fee]} != expected {[expected_coll, expected_pay, expected_fee]}"
        )

    return {
        "continuity_verified": True,
        "variant": variant,
        "epoch_id": epoch_id,
        "shared_vk_sha256": expected_vk,
        "oracle_hdr_felts": expected_oracle_hdr,
        "fee_account_id": expected_fee_acct,
        "shards_verified": expected_shards,
        "total_fills_verified": total_fills,
        "chained_state_links_verified": chained_links_verified,
        "all_state_links_chained": chained_links_verified == max(0, expected_shards - 1),
        "initial_pre_acct_root_felts": initial_pre_root,
        "terminal_post_acct_root_felts": terminal_post_root,
        "terminal_btc_sha256_settlement_commit_hex": terminal_btc_commit,
        "epoch_totals_sats": [acc_coll, acc_pay, acc_fee],
        "recursively_merged_snark": False,
    }


def cmd_prove_ledger_v2(args: argparse.Namespace) -> Dict[str, Any]:
    """Execute resumable, bounded, GPU-accelerated & pure-CPU cold-verified SHZ-AUCTION-02 proving."""
    started = time.perf_counter()
    verifier_bin = Path(args.prover_bin).resolve(strict=True)
    prover_backend = getattr(args, "prover_backend", "gpu") or "gpu"
    vram_cap_mib = int(getattr(args, "vram_cap_mib", 12288))
    reserve_vram_mib = int(getattr(args, "reserve_vram_mib", 1024))
    gpu_prover_bin_arg = getattr(args, "gpu_prover_bin", None)
    prover_bin = (
        Path(gpu_prover_bin_arg).resolve(strict=True)
        if (prover_backend == "gpu" and gpu_prover_bin_arg)
        else verifier_bin
    )
    bin_sha = file_sha256(prover_bin)
    verifier_bin_sha = file_sha256(verifier_bin)

    wl_path = Path(args.workload).resolve(strict=True)
    workload = read_json_strict(wl_path, limit=128 << 20)
    wl_sha = file_sha256(wl_path)
    total_fills = int(args.total_fills or workload["total_fills"])
    chunk_size = int(args.chunk_size)
    epoch_id = int(args.epoch_id)
    acct_slots = int(args.acct_slots) if args.acct_slots is not None else None
    chained = not bool(args.unchained)
    if total_fills <= 0 or total_fills % chunk_size != 0:
        raise ValueError(f"total_fills ({total_fills}) must be divisible by --chunk-size ({chunk_size})")
    num_shards = total_fills // chunk_size
    variant = str(args.variant)
    whir_profile = str(args.whir_profile)
    parallel = min(int(args.parallel), num_shards)
    verify_parallel = min(int(args.verify_parallel or parallel), parallel)
    threads = int(args.threads)
    memory_mib = int(args.memory_mib)

    _, free_ram = probe_host_memory()
    gpu_info = probe_gpu_telemetry() if prover_backend == "gpu" else None
    if prover_backend == "gpu" and (not gpu_info or not gpu_info.get("available")):
        raise ValueError("GPU prover requested but nvidia-smi unavailable")
    per_worker_vram_est = min(vram_cap_mib, 2400) if prover_backend == "gpu" else 0
    budget = admit_whir_budget(
        memory_mib=memory_mib,
        parallel=parallel,
        verify_parallel=verify_parallel,
        total_memory_mib=int(args.total_memory_mib),
        reserve_memory_mib=int(args.reserve_memory_mib),
        available_bytes=free_ram,
        gpu_vram_mib=per_worker_vram_est if prover_backend == "gpu" else 0,
        gpu_parallel=parallel if prover_backend == "gpu" else 0,
        reserve_vram_mib=reserve_vram_mib,
        free_vram_mib=int(gpu_info["free_vram_mib"]) if gpu_info else None,
    )

    run_dir = Path(args.run_dir).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "logs").mkdir(exist_ok=True)
    memo_dir = run_dir / "memo"
    key_cache_dir = Path(args.key_cache).resolve() if args.key_cache else (run_dir / "key_cache")
    key_cache_dir.mkdir(parents=True, exist_ok=True)

    run_cfg = {
        "schema": "shz-auction-02/shard-run-config/v1",
        "workload_id": workload["workload_id"],
        "workload_sha256": wl_sha,
        "variant": variant,
        "whir_profile": whir_profile,
        "chunk_size": chunk_size,
        "total_fills": total_fills,
        "epoch_id": epoch_id,
        "acct_slots": acct_slots,
        "chained": chained,
        "prover_backend": prover_backend,
        "prover_binary_sha256": bin_sha,
        "verifier_binary_sha256": verifier_bin_sha,
    }
    _, resumed = _load_or_init_run_config(run_dir, run_cfg)
    run_digest = _run_config_digest(run_cfg)

    cancel = threading.Event()
    enforcer = ProcessTreeMemoryEnforcer(
        total_memory_mib=int(args.total_memory_mib),
        cancel_event=cancel,
        track_gpu_vram=(prover_backend == "gpu"),
        vram_cap_mib=vram_cap_mib if prover_backend == "gpu" else None,
    )
    prover_pool: Optional[WarmWorkerPool] = None
    verifier_pool: Optional[WarmWorkerPool] = None

    try:
        shard_recs: List[Optional[Dict[str, Any]]] = [None] * num_shards
        fresh_indices: List[int] = []
        for idx in range(num_shards):
            s_dir = run_dir / f"shard-{idx:04d}"
            mkey = _memo_key(run_digest, variant, {"idx": idx, "start": idx * chunk_size, "end": (idx + 1) * chunk_size})
            mpath = memo_dir / f"{mkey}.json"
            if mpath.is_file() and (s_dir / "spark_proof.bin").is_file():
                shard_recs[idx] = read_json_strict(mpath)
            else:
                fresh_indices.append(idx)

        # If parallel > 1 and shard 0 isn't cached yet, warm-setup shard 0 single-worker so PK cache
        # is atomically published on disk before spinning up 2 concurrent workers (strict <= 6 GiB RSS!).
        if fresh_indices and parallel > 1:
            warm_idx = fresh_indices.pop(0)
            s_dir = run_dir / f"shard-{warm_idx:04d}"
            mkey = _memo_key(run_digest, variant, {"idx": warm_idx, "start": warm_idx * chunk_size, "end": (warm_idx + 1) * chunk_size})
            mpath = memo_dir / f"{mkey}.json"
            out_p = run_dir / "logs" / f"warm-setup-{warm_idx:04d}.out"
            err_p = run_dir / "logs" / f"warm-setup-{warm_idx:04d}.err"
            cmd_args = [
                "prove-ledger-v2",
                "--variant", variant,
                "--workload", str(wl_path),
                "--start", str(warm_idx * chunk_size),
                "--end", str((warm_idx + 1) * chunk_size),
                "--epoch-id", str(epoch_id),
                "--shard-index", str(warm_idx),
                "--out-dir", str(s_dir),
                "--whir-profile", whir_profile,
                "--key-cache", str(key_cache_dir),
            ]
            if chained:
                cmd_args += ["--chained-total-fills", str(total_fills)]
            if acct_slots is not None:
                cmd_args += ["--acct-slots", str(acct_slots)]
            if prover_backend == "gpu":
                cmd_args += ["--backend", "gpu", "--vram-cap-mib", str(vram_cap_mib)]
            pres = run_bounded_worker(
                prover_bin,
                cmd_args,
                cwd=run_dir,
                owned_root=run_dir,
                stdout_path=out_p,
                stderr_path=err_p,
                memory_mib=min(max(memory_mib, 4800), int(args.total_memory_mib) - 256),
                wall_seconds=float(args.wall_seconds),
                threads=threads,
                allow_gpu=(prover_backend == "gpu"),
                cancel_event=cancel,
                enforcer=enforcer,
                worker_label=f"ledger-v2-warm-setup-{warm_idx}",
            )
            if not pres["succeeded"]:
                raise RuntimeError(f"ledger-v2 warm setup failed: {pres}")
            rec = read_json_strict(out_p)
            _atomic_write_json(mpath, rec)
            shard_recs[warm_idx] = rec

        t_warm_phase_start = time.perf_counter()
        if fresh_indices:
            pool_size = min(parallel, len(fresh_indices))
            prover_pool = WarmWorkerPool(
                executable=prover_bin,
                role="prover",
                size=pool_size,
                cwd=run_dir,
                logs_dir=run_dir / "logs",
                memory_mib=memory_mib,
                threads=threads,
                enforcer=enforcer,
                cancel_event=cancel,
                backend=prover_backend,
                vram_cap_mib=vram_cap_mib,
            )

            def prove_idx(idx: int) -> Tuple[int, Dict[str, Any]]:
                assert prover_pool is not None
                s_dir = run_dir / f"shard-{idx:04d}"
                mkey = _memo_key(run_digest, variant, {"idx": idx, "start": idx * chunk_size, "end": (idx + 1) * chunk_size})
                mpath = memo_dir / f"{mkey}.json"
                req: Dict[str, Any] = {
                    "op": "prove_ledger_v2",
                    "variant": variant,
                    "workload": str(wl_path),
                    "start": idx * chunk_size,
                    "end": (idx + 1) * chunk_size,
                    "epoch_id": epoch_id,
                    "shard_index": idx,
                    "sparse_poseidon": True,
                    "out_dir": str(s_dir),
                    "whir_profile": whir_profile,
                    "key_cache": str(key_cache_dir),
                }
                if chained:
                    req["chained_total_fills"] = total_fills
                if acct_slots is not None:
                    req["acct_slots"] = acct_slots
                rec, _ = prover_pool.submit(req, wall_seconds=float(args.wall_seconds))
                _atomic_write_json(mpath, rec)
                return idx, rec

            with ThreadPoolExecutor(max_workers=pool_size) as pool:
                for idx, rec in pool.map(prove_idx, fresh_indices):
                    shard_recs[idx] = rec

            prover_pool.close()
            prover_pool = None
        warm_phase_wall_s = round(time.perf_counter() - t_warm_phase_start, 3)

        # Isolated pure-CPU cold verification on EVERY shard
        verifier_pool = WarmWorkerPool(
            executable=verifier_bin,
            role="verifier",
            size=verify_parallel,
            cwd=run_dir,
            logs_dir=run_dir / "logs",
            memory_mib=min(memory_mib, 2048),
            threads=threads,
            enforcer=enforcer,
            cancel_event=cancel,
            backend="cpu",
        )

        def verify_shard(idx: int) -> Dict[str, Any]:
            assert verifier_pool is not None
            rec = shard_recs[idx]
            assert rec is not None
            s_dir = run_dir / f"shard-{idx:04d}"
            cold, _ = verifier_pool.submit(
                {
                    "op": "cold_verify",
                    "kind": variant,
                    "artifact_dir": str(s_dir),
                    "vk_bin": rec["vk_bin_path"],
                },
                wall_seconds=float(args.wall_seconds),
            )
            _atomic_write_json(s_dir / "cold_verify.json", cold)
            return cold

        with ThreadPoolExecutor(max_workers=verify_parallel) as pool:
            shard_colds = list(pool.map(verify_shard, range(num_shards)))

        verifier_pool.close()
        verifier_pool = None

        continuity = validate_ledger_v2_continuity(
            variant=variant,
            workload=workload,
            total_fills=total_fills,
            chunk_size=chunk_size,
            epoch_id=epoch_id,
            shard_colds=shard_colds,
            require_chained_state=chained,
        )
        proc_tree_stats = enforcer.stop()
        if proc_tree_stats.get("breach_reason"):
            raise RuntimeError(f"process-tree memory breach: {proc_tree_stats['breach_reason']}")

        wall_s = round(time.perf_counter() - started, 3)
        recs_ok = [r for r in shard_recs if r is not None]
        setup_s_sum = round(sum(float(r["timing_seconds"]["setup"]) for r in recs_ok), 3)
        synth_s_sum = round(sum(float(r["timing_seconds"]["synthesis"]) for r in recs_ok), 3)
        prove_s_sum = round(sum(float(r["timing_seconds"]["prove"]) for r in recs_ok), 3)
        warm_recs = [r for r in recs_ok if r.get("key_in_memory_hit")]
        warm_prove_mean_s = (
            round(sum(float(r["timing_seconds"]["prove"]) for r in warm_recs) / len(warm_recs), 3)
            if warm_recs
            else round(prove_s_sum / max(1, len(recs_ok)), 3)
        )
        total_proof_bytes = sum(int(r["proof_bytes"]) for r in recs_ok)
        total_cons = sum(int(r["component_breakdown"]["total_constraints"]) for r in recs_ok)
        mean_verify_ms = round(
            1000.0 * sum(float(c["verify_seconds"]) for c in shard_colds) / max(1, len(shard_colds)),
            2,
        )
        if parallel == 1:
            warm_fills_per_sec = round(chunk_size / max(warm_prove_mean_s, 1e-6), 3)
        elif fresh_indices:
            warm_fills_per_sec = round((len(fresh_indices) * chunk_size) / max(warm_phase_wall_s, 1e-6), 3)
        else:
            warm_fills_per_sec = round(total_fills / max(prove_s_sum, 1e-6), 3)

        report = {
            "schema": "shz-auction-02/sharded-ledger-verified/v1",
            "passed": True,
            "resumed_run": resumed,
            "workload_id": workload["workload_id"],
            "workload_sha256": wl_sha,
            "variant": variant,
            "relation_id": recs_ok[0]["relation_id"] if recs_ok else "",
            "whir_profile": whir_profile,
            "prover_backend": prover_backend,
            "verifier_backend": "cpu-strictly-isolated",
            "chunk_size": chunk_size,
            "total_fills": total_fills,
            "num_shards": num_shards,
            "parallel": parallel,
            "threads": threads,
            "chained_state_mode": chained,
            "memory_budget": budget,
            "process_tree_memory": proc_tree_stats,
            "component_breakdown_shard0": recs_ok[0]["component_breakdown"] if recs_ok else None,
            "total_constraints_proved": total_cons,
            "constraints_per_fill": round(total_cons / total_fills, 2),
            "total_proof_bytes": total_proof_bytes,
            "proof_bytes_per_fill": round(total_proof_bytes / total_fills, 2),
            "single_shard_proof_bytes": int(recs_ok[0]["proof_bytes"]) if recs_ok else 0,
            "timing_breakdown_seconds": {
                "cold_or_disk_setup_sum": setup_s_sum,
                "synthesis_sum": synth_s_sum,
                "prove_sum": prove_s_sum,
                "warm_phase_wall": warm_phase_wall_s,
                "warm_mean_shard_prove": warm_prove_mean_s,
                "total_wall": wall_s,
            },
            "warm_key_in_memory_hits": len(warm_recs),
            "disk_key_cache_hits": sum(1 for r in recs_ok if r.get("key_cache_hit")),
            "effective_end_to_end_fills_per_sec": round(total_fills / max(wall_s, 1e-6), 3),
            "warm_steady_state_fills_per_sec": warm_fills_per_sec,
            "mean_shard_cold_verify_ms": mean_verify_ms,
            "all_shards_pure_cpu_cold_verified": all(bool(c.get("verified")) for c in shard_colds),
            "continuity": continuity,
            "capabilities": {
                "production_ready": False,
                "funded_verdict_binding": False,
                "recursively_merged_snark": False,
                "equivalent_to_shz_v2_600b_transcript": False,
            },
        }
        _atomic_write_json(run_dir / "verified.json", report)
        if args.summary_out:
            _atomic_write_json(Path(args.summary_out).resolve(), report)
        print(json.dumps(report, indent=2))
        return report
    finally:
        cancel.set()
        if prover_pool is not None:
            prover_pool.close()
        if verifier_pool is not None:
            verifier_pool.close()
        enforcer.stop()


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
    p_prv.add_argument("--whir-profile", default=None)
    p_prv.add_argument("--worker-mode", choices=["warm", "cold"], default="warm")
    p_prv.add_argument("--prover-backend", choices=["cpu", "gpu"], default="cpu")
    p_prv.add_argument("--gpu-prover-bin", default=None)
    p_prv.add_argument("--vram-cap-mib", type=int, default=12288)
    p_prv.add_argument("--reserve-vram-mib", type=int, default=1024)
    p_prv.add_argument("--plan-only", action="store_true")
    p_prv.add_argument("--summary-out", default=None)
    p_prv.add_argument("--wall-seconds", type=float, default=900)

    p_auc = sub.add_parser("prove-auction", help="Execute GPU-sharded SHZ-AUCTION-01 workload proving (Relations 2/3/4)")
    p_auc.add_argument("--prover-bin", required=True, help="Pure-CPU verifier/fallback binary")
    p_auc.add_argument("--gpu-prover-bin", default=None, help="RTX 5080 CUDA prover binary")
    p_auc.add_argument("--workload", required=True, help="Path to shz-auction-proof-workload/v1 JSON")
    p_auc.add_argument("--relation", choices=["rel2_shared_oracle", "rel3_account_accum", "rel4_hierarchical"], required=True)
    p_auc.add_argument("--chunk-size", type=int, default=8)
    p_auc.add_argument("--whir-profile", default="r1_f6_4_p16")
    p_auc.add_argument("--run-dir", required=True)
    p_auc.add_argument("--key-cache", default=None)
    p_auc.add_argument("--prover-backend", choices=["cpu", "gpu"], default="gpu")
    p_auc.add_argument("--parallel", type=int, default=1)
    p_auc.add_argument("--verify-parallel", type=int, default=None)
    p_auc.add_argument("--threads", type=int, default=4)
    p_auc.add_argument("--memory-mib", type=int, default=3072)
    p_auc.add_argument("--total-memory-mib", type=int, default=6144)
    p_auc.add_argument("--reserve-memory-mib", type=int, default=512)
    p_auc.add_argument("--vram-cap-mib", type=int, default=12288)
    p_auc.add_argument("--reserve-vram-mib", type=int, default=1024)
    p_auc.add_argument("--summary-out", default=None)
    p_auc.add_argument("--wall-seconds", type=float, default=900)

    p_lv2 = sub.add_parser("prove-ledger-v2", help="Execute GPU-sharded SHZ-AUCTION-02 field-native clearing ledger proving")
    p_lv2.add_argument("--prover-bin", required=True, help="Pure-CPU verifier binary")
    p_lv2.add_argument("--gpu-prover-bin", default=None, help="RTX 5080 CUDA prover binary")
    p_lv2.add_argument("--workload", required=True, help="Path to shz-auction-proof-workload/v1 JSON")
    p_lv2.add_argument("--variant", choices=list(LEDGER_V2_VARIANTS), default="v5_p2_sorted_btc")
    p_lv2.add_argument("--chunk-size", type=int, default=512)
    p_lv2.add_argument("--total-fills", type=int, default=None)
    p_lv2.add_argument("--epoch-id", type=int, default=1)
    p_lv2.add_argument("--acct-slots", type=int, default=None)
    p_lv2.add_argument("--unchained", action="store_true", help="Disable cross-shard account-state chaining")
    p_lv2.add_argument("--whir-profile", default="r2_f6_4_p24")
    p_lv2.add_argument("--run-dir", required=True)
    p_lv2.add_argument("--key-cache", default=None)
    p_lv2.add_argument("--prover-backend", choices=["cpu", "gpu"], default="gpu")
    p_lv2.add_argument("--parallel", type=int, default=1)
    p_lv2.add_argument("--verify-parallel", type=int, default=None)
    p_lv2.add_argument("--threads", type=int, default=4)
    p_lv2.add_argument("--memory-mib", type=int, default=4096)
    p_lv2.add_argument("--total-memory-mib", type=int, default=6144)
    p_lv2.add_argument("--reserve-memory-mib", type=int, default=512)
    p_lv2.add_argument("--vram-cap-mib", type=int, default=12288)
    p_lv2.add_argument("--reserve-vram-mib", type=int, default=1024)
    p_lv2.add_argument("--summary-out", default=None)
    p_lv2.add_argument("--wall-seconds", type=float, default=900)

    p_st = sub.add_parser("status", help="Inspect a sharded proving run directory")
    p_st.add_argument("--run-dir", required=True)

    ns = parser.parse_args(argv)
    if ns.cmd == "calibrate":
        cmd_calibrate(ns)
    elif ns.cmd == "prove":
        cmd_prove(ns)
    elif ns.cmd == "prove-auction":
        cmd_prove_auction(ns)
    elif ns.cmd == "prove-ledger-v2":
        cmd_prove_ledger_v2(ns)
    elif ns.cmd == "status":
        cmd_status(ns)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
