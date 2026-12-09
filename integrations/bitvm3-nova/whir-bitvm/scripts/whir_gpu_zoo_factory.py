#!/usr/bin/env python3
"""WHIR-GPU-ZOO-01: Reproducible, Resumable GPU-Accelerated Fresh Proof Factory.

Built directly on `whir_proving_shards.py` (`ProcessTreeMemoryEnforcer`, `WarmWorkerPool`,
`admit_whir_budget`, `validate_whir_shard_continuity`, `compute_batch_commitment_v1`) and
SatsHedgeZero's hardened key-cache v3 `whir_shard_prover` (distinct GPU prover and pure-CPU
verifier binaries).

Design invariants:
- Pure-CPU verifier binary has ZERO CUDA linkage (verified via `ldd`) and runs with
  `CUDA_VISIBLE_DEVICES=""` in a strictly separate process from proving.
- GPU failures fail closed without silent CPU fallback; every GPU proof receipt is checked
  for real GPU kernel participation (`gpu_dft_calls > 0`, `gpu_mmcs_calls > 0`,
  `gpu_kernel_ms > 0`, `cpu_fallback_dft_calls == 0`).
- Explicit GPU admission reduces effective VRAM budget if other workloads occupy the GPU
  (`<= 12,288 MiB` hard cap), and aggregate host RSS is enforced `<= 6,144 MiB`.
- Key-cache v3 hits (disk vs warm in-memory) are recorded separately from actual proving.
- Independent statement roots are tracked strictly separately from repeated proving observations.
- Separate experimental micro relation (`experimental/sha256-conservation-micro/v1`) keeps
  its relation ID, profile ID, VK identity, and security config separate from SHZ settlement.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import whir_proving_shards as wps  # noqa: E402

PINNED_ANCHOR_GC1_VK_SHA256 = "718d6ab098baf799f4978e296baff501283592cae2b2a9d9fba936eafa8abdce"
PINNED_SHARD_K1_GC1_VK_SHA256 = "2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271"
SHZ_RELATION_ID = "lnmarkets/sha256-transcript-accounting/v2"
SHZ_K1_RELATION_ID_V2 = "shz-k1-clearing-spark-r1cs/v1"
SHZ_PROFILE_ID = "r1_f6_4_p16-116b-johnson/v1"
EXP_MICRO_RELATION_ID = "experimental/sha256-conservation-micro/v1"
EXP_MICRO_PROFILE_ID = "exp_micro_r1_f6_4_p16-116b-johnson/v1"

FAMILIES: List[Tuple[str, str, str]] = [
    ("F01_balanced_par", "calibration", "Balanced 1x/2x collateral (350k-1.5M sats), 3 outcomes, CSV=144"),
    ("F02_asymmetric_skew", "calibration", "Strongly skewed payouts (95%+ winner / near-dust loser), 5 outcomes"),
    ("F03_dust_boundary_min_fee", "calibration", "Dust-adjacent payouts near 330 sats, fees 1-500 sats, nonzero vout"),
    ("F04_high_value_multi_btc", "calibration", "Multi-BTC (1-15 BTC) settlements exercising upper 32..51-bit columns"),
    ("F05_deep_outcome_tree", "calibration", "Deep outcome Merkle trees (8-64 outcomes), varied CSV/epochs"),
    ("F06_heldout_stress_fees", "held_out", "Held-out high-fee boundary (50k-1M sats), varied oracle quorums"),
    ("F07_heldout_multi_outcome_skew", "held_out", "Held-out deep outcome trees (16-128) + multi-BTC skewed payouts"),
    ("F08_heldout_mixed_batch", "held_out", "Held-out heterogeneous mixed-regime multi-row & single-row batches"),
]


def build_frozen_generation_manifest() -> Dict[str, Any]:
    """Deterministic, frozen fixture-generation plan before any proving starts."""
    stage_a_1row: List[Dict[str, Any]] = []
    stage_b_1row: List[Dict[str, Any]] = []
    # 4 independent 1-row batches per family (32 total): round 0 = Stage A (8), rounds 1..3 = Stage B (24)
    idx = 0
    for round_idx in range(4):
        for fam_idx, (fam_name, split, _) in enumerate(FAMILIES):
            fid = f"zoo_1r_{idx:02d}"
            seed = 100_001 + idx
            entry = {
                "fixture_id": fid,
                "stage": "A" if round_idx == 0 else "B",
                "semantic_family": fam_name,
                "split": split,
                "seed": seed,
                "rows": 1,
                "k": 1,
                "observation_kind": "independent_statement",
                "cpu_parity_control": fid in ("zoo_1r_00", "zoo_1r_05"),
            }
            if round_idx == 0:
                stage_a_1row.append(entry)
            else:
                stage_b_1row.append(entry)
            idx += 1

    stage_b_8row = [
        {
            "fixture_id": "zoo_8r_00",
            "stage": "B",
            "semantic_family": "F01_balanced_par",
            "split": "calibration",
            "seed": 200_001,
            "rows": 8,
            "k": 1,
            "observation_kind": "independent_statement",
            "cpu_parity_control": False,
        },
        {
            "fixture_id": "zoo_8r_01",
            "stage": "B",
            "semantic_family": "F04_high_value_multi_btc",
            "split": "calibration",
            "seed": 200_002,
            "rows": 8,
            "k": 1,
            "observation_kind": "independent_statement",
            "cpu_parity_control": False,
        },
        {
            "fixture_id": "zoo_8r_02",
            "stage": "B",
            "semantic_family": "F06_heldout_stress_fees",
            "split": "held_out",
            "seed": 200_003,
            "rows": 8,
            "k": 1,
            "observation_kind": "independent_statement",
            "cpu_parity_control": False,
        },
        {
            "fixture_id": "zoo_8r_03",
            "stage": "B",
            "semantic_family": "F08_heldout_mixed_batch",
            "split": "held_out",
            "seed": 200_004,
            "rows": 8,
            "k": 1,
            "observation_kind": "independent_statement",
            "cpu_parity_control": False,
        },
    ]

    repeated_observations = [
        {
            "observation_id": "zoo_1r_00_rep_gpu_01",
            "base_fixture_id": "zoo_1r_00",
            "stage": "B",
            "semantic_family": "F01_balanced_par",
            "split": "calibration",
            "seed": 100_001,
            "rows": 1,
            "k": 1,
            "observation_kind": "repeated_proving_observation",
        },
        {
            "observation_id": "zoo_1r_05_rep_gpu_01",
            "base_fixture_id": "zoo_1r_05",
            "stage": "B",
            "semantic_family": "F06_heldout_stress_fees",
            "split": "held_out",
            "seed": 100_006,
            "rows": 1,
            "k": 1,
            "observation_kind": "repeated_proving_observation",
        },
    ]

    experimental_micro = [
        {
            "fixture_id": f"exp_micro_{i:02d}",
            "relation_id": EXP_MICRO_RELATION_ID,
            "profile_id": EXP_MICRO_PROFILE_ID,
            "seed": 900_001 + i,
            "split": "calibration" if i < 2 else "held_out",
            "cpu_parity_control": i == 0,
        }
        for i in range(4)
    ]

    manifest = {
        "schema": "whir-gpu-zoo-01/generation-manifest/v1",
        "shz_settlement": {
            "native_relation_id": SHZ_RELATION_ID,
            "trace_vm_relation_id": SHZ_K1_RELATION_ID_V2,
            "profile_id": SHZ_PROFILE_ID,
            "whir_profile": "r1_f6_4_p16",
            "security_bits": 116,
            "soundness_assumption": "JohnsonBound",
            "pinned_anchor_vk_sha256": PINNED_ANCHOR_GC1_VK_SHA256,
            "pinned_shard_k1_vk_sha256": PINNED_SHARD_K1_GC1_VK_SHA256,
        },
        "families": [
            {"family": name, "split": split, "description": desc}
            for name, split, desc in FAMILIES
        ],
        "held_out_families": [name for name, split, _ in FAMILIES if split == "held_out"],
        "calibration_families": [name for name, split, _ in FAMILIES if split == "calibration"],
        "stage_a_batches": stage_a_1row,
        "stage_b_1row_batches": stage_b_1row,
        "stage_b_8row_batches": stage_b_8row,
        "repeated_proving_observations": repeated_observations,
        "experimental_micro_profile": {
            "relation_id": EXP_MICRO_RELATION_ID,
            "profile_id": EXP_MICRO_PROFILE_ID,
            "security_bits": 116,
            "soundness_assumption": "JohnsonBound",
            "shz_settlement_relation": False,
            "fixtures": experimental_micro,
        },
    }
    return manifest


def verify_cpu_binary_no_cuda(cpu_bin: Path) -> Dict[str, Any]:
    out = subprocess.check_output(["ldd", str(cpu_bin)], text=True)
    libs = [line.strip() for line in out.splitlines() if line.strip()]
    for line in libs:
        low = line.lower()
        if any(tok in low for tok in ("cuda", "cublas", "nvrtc", "nvidia")):
            raise RuntimeError(f"CPU verifier binary links CUDA/NVIDIA library: {line}")
    return {"cpu_bin": str(cpu_bin), "cuda_linkage_detected": False, "ldd_lines": libs}


def effective_vram_cap(requested_cap_mib: int, reserve_vram_mib: int) -> Tuple[int, Dict[str, Any]]:
    gpu = wps.probe_gpu_telemetry()
    if not gpu or not gpu.get("available"):
        raise RuntimeError("GPU telemetry unavailable via nvidia-smi; failing closed")
    used = int(gpu["used_vram_mib"])
    free = int(gpu["free_vram_mib"])
    # Reduce cap further if other workloads already occupy the device!
    available_for_us = max(0, free - reserve_vram_mib)
    eff_cap = min(requested_cap_mib, max(0, requested_cap_mib - used), available_for_us)
    if eff_cap < 1024:
        raise RuntimeError(
            f"Insufficient free GPU VRAM for safe admission: free={free} MiB, used={used} MiB, eff_cap={eff_cap} MiB"
        )
    return eff_cap, gpu


def assert_real_gpu_participation(rec: Dict[str, Any], label: str) -> None:
    if rec.get("backend") != "gpu":
        raise RuntimeError(f"{label}: expected backend='gpu', got {rec.get('backend')!r}")
    tel = rec.get("gpu_telemetry")
    if not isinstance(tel, dict):
        raise RuntimeError(f"{label}: missing gpu_telemetry (possible silent CPU fallback)")
    if int(tel.get("gpu_dft_calls", 0)) <= 0:
        raise RuntimeError(f"{label}: gpu_dft_calls == 0")
    if int(tel.get("gpu_mmcs_calls", 0)) <= 0:
        raise RuntimeError(f"{label}: gpu_mmcs_calls == 0")
    if float(tel.get("gpu_kernel_ms", 0.0)) <= 0.0:
        raise RuntimeError(f"{label}: gpu_kernel_ms <= 0")
    if int(tel.get("cpu_fallback_dft_calls", 0)) != 0:
        raise RuntimeError(f"{label}: unexpected cpu_fallback_dft_calls={tel.get('cpu_fallback_dft_calls')}")


def prepare_synthetic_batch(
    cpu_bin: Path,
    entry: Dict[str, Any],
    batch_path: Path,
    logs_dir: Path,
    threads: int = 4,
) -> Dict[str, Any]:
    if batch_path.is_file():
        return wps.read_json_strict(batch_path)
    fid = entry["fixture_id"]
    pres = wps.run_bounded_worker(
        cpu_bin,
        [
            "prepare-synthetic",
            "--fixture-id",
            fid,
            "--family",
            entry["semantic_family"],
            "--split",
            entry["split"],
            "--seed",
            str(entry["seed"]),
            "--rows",
            str(entry["rows"]),
            "--out",
            str(batch_path),
        ],
        cwd=batch_path.parent,
        owned_root=batch_path.parent,
        stdout_path=logs_dir / f"prep-{fid}.out",
        stderr_path=logs_dir / f"prep-{fid}.err",
        memory_mib=2048,
        wall_seconds=120,
        threads=threads,
        allow_gpu=False,
    )
    if not pres["succeeded"]:
        raise RuntimeError(f"prepare-synthetic failed for {fid}: {pres}")
    return wps.read_json_strict(batch_path)


def verify_batch_independent_cpu(
    *,
    verifier_bin: Path,
    batch_path: Path,
    batch_dir: Path,
    plan: wps.WhirProvingPlan,
    anchor_vk_path: Path,
    shard_vk_path: Path,
    enforcer: wps.ProcessTreeMemoryEnforcer,
    cancel: threading.Event,
    logs_dir: Path,
    threads: int = 4,
    memory_mib: int = 2048,
) -> Dict[str, Any]:
    """Verify anchor + every shard in strictly separate pure-CPU cold-verify subprocesses."""
    batch = wps.read_json_strict(batch_path)
    anchor_dir = batch_dir / "anchor"

    def run_cold(kind: str, label: str, art_dir: Path, vk_path: Path) -> Dict[str, Any]:
        out_p = logs_dir / f"verify-{batch_dir.name}-{label}.out"
        err_p = logs_dir / f"verify-{batch_dir.name}-{label}.err"
        pres = wps.run_bounded_worker(
            verifier_bin,
            [
                "cold-verify",
                "--kind",
                kind,
                "--artifact-dir",
                str(art_dir),
                "--vk-bin",
                str(vk_path),
            ],
            cwd=batch_dir,
            owned_root=batch_dir,
            stdout_path=out_p,
            stderr_path=err_p,
            memory_mib=memory_mib,
            wall_seconds=180,
            threads=threads,
            allow_gpu=False,
            cancel_event=cancel,
            enforcer=enforcer,
            worker_label=f"cpu-cold-verify-{label}",
        )
        if not pres["succeeded"]:
            raise RuntimeError(f"independent pure-CPU cold-verify failed for {batch_dir.name}/{label}: {pres}")
        rec = wps.read_json_strict(out_p)
        if rec.get("verified") is not True:
            raise RuntimeError(f"cold-verify returned verified != true for {batch_dir.name}/{label}")
        wps._atomic_write_json(art_dir / "cold_verify.json", rec)
        return rec

    anchor_cold = run_cold("journal_anchor", "anchor", anchor_dir, anchor_vk_path)
    if anchor_cold["vk_sha256"] != PINNED_ANCHOR_GC1_VK_SHA256:
        raise RuntimeError(f"anchor VK mismatch: {anchor_cold['vk_sha256']} != {PINNED_ANCHOR_GC1_VK_SHA256}")

    shard_colds: List[Dict[str, Any]] = []
    for sp in plan.shards:
        sc = run_cold("row_shard", f"shard-{sp.index:03d}", batch_dir / f"shard-{sp.index:03d}", shard_vk_path)
        if sc["vk_sha256"] != PINNED_SHARD_K1_GC1_VK_SHA256:
            raise RuntimeError(f"shard VK mismatch: {sc['vk_sha256']} != {PINNED_SHARD_K1_GC1_VK_SHA256}")
        shard_colds.append(sc)

    # Validate cryptographic chain continuity, shard range/order, conservation, and VK identity
    continuity = wps.validate_whir_shard_continuity(
        plan=plan, batch=batch, anchor_cold=anchor_cold, shard_colds=shard_colds
    )
    ft = batch["final_totals"]
    if int(ft[0]) != int(ft[1]) + int(ft[2]):
        raise RuntimeError(f"conservation violation in {batch_dir.name}: {ft}")
    commitment = wps.compute_batch_commitment_v1(
        plan=plan, batch=batch, anchor_cold=anchor_cold, shard_colds=shard_colds, security_bits=116
    )
    return {
        "anchor_cold_verify": anchor_cold,
        "shard_cold_verifies": shard_colds,
        "continuity": continuity,
        "batch_commitment": commitment,
    }


def prove_batches_warm(
    *,
    entries: Sequence[Dict[str, Any]],
    backend: str,
    prover_bin: Path,
    verifier_bin: Path,
    work_root: Path,
    key_cache_dir: Path,
    parallel: int,
    threads: int,
    per_worker_mem_mib: int,
    total_mem_mib: int,
    requested_vram_cap_mib: int,
    reserve_vram_mib: int,
    progress_log: Path,
    dir_suffix: str = "",
) -> Dict[str, Any]:
    """Prove a list of batches using persistent warm worker pools (anchors phase, then shards phase),
    followed by strictly separate pure-CPU cold verification of EVERY generated proof."""
    t_all = time.perf_counter()
    logs_dir = work_root / "logs"
    batches_dir = work_root / "batches"
    logs_dir.mkdir(parents=True, exist_ok=True)
    batches_dir.mkdir(parents=True, exist_ok=True)
    key_cache_dir.mkdir(parents=True, exist_ok=True)

    cpu_linkage = verify_cpu_binary_no_cuda(verifier_bin)
    prover_sha = wps.file_sha256(prover_bin)
    verifier_sha = wps.file_sha256(verifier_bin)

    total_ram, free_ram = wps.probe_host_memory()
    progress_lock = threading.Lock()

    def log_prog(ev: Dict[str, Any]) -> None:
        ev_out = {"ts": round(time.time(), 3), **ev}
        with progress_lock:
            with progress_log.open("a", encoding="utf-8") as f:
                f.write(json.dumps(ev_out, sort_keys=True) + "\n")

    # 1. Prepare all synthetic batch inputs via pure-CPU binary (runs native accounting checks!)
    prepared_items: List[Tuple[Dict[str, Any], Path, Path, wps.WhirProvingPlan]] = []
    for entry in entries:
        run_name = (entry.get("observation_id") or entry["fixture_id"]) + dir_suffix
        base_fid = entry.get("base_fixture_id") or entry["fixture_id"]
        batch_path = work_root / "inputs" / f"{base_fid}.batch.json"
        batch_path.parent.mkdir(parents=True, exist_ok=True)
        prep_entry = {**entry, "fixture_id": base_fid}
        batch_data = prepare_synthetic_batch(verifier_bin, prep_entry, batch_path, logs_dir, threads=threads)
        plan = wps.plan_whir_shards(
            total_rows=int(batch_data["rows"]),
            k=int(entry.get("k", 1)),
            parallel=parallel,
            verify_parallel=1,
            threads=threads,
            memory_mib=per_worker_mem_mib,
            gc_tuned=True,
        )
        b_dir = batches_dir / run_name
        b_dir.mkdir(parents=True, exist_ok=True)
        prepared_items.append((entry, batch_path, b_dir, plan))

    # Determine which anchor and shard tasks are still pending (resumable!)
    pending_anchors: List[Tuple[str, Path, Path]] = []
    pending_shards: List[Tuple[str, Path, int, int, Path]] = []
    anchor_resumed = 0
    shard_resumed = 0

    for entry, batch_path, b_dir, plan in prepared_items:
        run_name = b_dir.name
        a_dir = b_dir / "anchor"
        if (a_dir / "spark_proof.bin").is_file() and (a_dir / "receipt.json").is_file():
            a_rec = wps.read_json_strict(a_dir / "receipt.json")
            if a_rec.get("ok") is True and a_rec.get("backend") == backend:
                anchor_resumed += 1
            else:
                pending_anchors.append((run_name, batch_path, a_dir))
        else:
            pending_anchors.append((run_name, batch_path, a_dir))

        for sp in plan.shards:
            s_dir = b_dir / f"shard-{sp.index:03d}"
            if (s_dir / "spark_proof.bin").is_file() and (s_dir / "receipt.json").is_file():
                s_rec = wps.read_json_strict(s_dir / "receipt.json")
                if s_rec.get("ok") is True and s_rec.get("backend") == backend:
                    shard_resumed += 1
                    continue
            pending_shards.append((run_name, batch_path, sp.start_row, sp.end_row, s_dir))

    need_gpu = backend == "gpu" and (bool(pending_anchors) or bool(pending_shards))
    eff_vram_cap = None
    gpu_info = None
    if need_gpu:
        eff_vram_cap, gpu_info = effective_vram_cap(requested_vram_cap_mib, reserve_vram_mib)

    per_worker_vram_est = 1024 if need_gpu else 0
    budget = wps.admit_whir_budget(
        memory_mib=per_worker_mem_mib,
        parallel=parallel if (pending_anchors or pending_shards) else 1,
        verify_parallel=1,
        total_memory_mib=total_mem_mib,
        reserve_memory_mib=1024,
        available_bytes=free_ram,
        gpu_vram_mib=per_worker_vram_est,
        gpu_parallel=parallel if need_gpu else 0,
        reserve_vram_mib=reserve_vram_mib,
        free_vram_mib=int(gpu_info["free_vram_mib"]) if gpu_info else None,
    )

    cancel = threading.Event()
    # Prover enforcer tracks host aggregate RSS (<= total_mem_mib) and device-wide VRAM (<= requested_vram_cap_mib),
    # while each GPU worker's CUDA pool is additionally capped at eff_vram_cap (reduced when other workloads occupy the GPU).
    enforcer = wps.ProcessTreeMemoryEnforcer(
        total_memory_mib=total_mem_mib,
        cancel_event=cancel,
        track_gpu_vram=(backend == "gpu" and (bool(pending_anchors) or bool(pending_shards))),
        vram_cap_mib=requested_vram_cap_mib if backend == "gpu" else None,
    )

    prover_pool: Optional[wps.WarmWorkerPool] = None
    try:
        # Warm key-cache v3 on disk cleanly with 1 worker if cache files are missing and parallel > 1
        if pending_anchors and parallel > 1 and not (key_cache_dir / "anchor_gc1.meta.json").is_file():
            first_a = pending_anchors.pop(0)
            p1 = wps.WarmWorkerPool(
                executable=prover_bin,
                role="prover",
                size=1,
                cwd=work_root,
                logs_dir=logs_dir,
                memory_mib=per_worker_mem_mib,
                threads=threads,
                enforcer=enforcer,
                cancel_event=cancel,
                backend=backend,
                vram_cap_mib=eff_vram_cap or 12288,
            )
            try:
                rec, _ = p1.submit(
                    {
                        "op": "prove_anchor",
                        "batch": str(first_a[1]),
                        "out_dir": str(first_a[2]),
                        "gc_tuned": True,
                        "key_cache": str(key_cache_dir),
                    },
                    wall_seconds=600,
                )
                if backend == "gpu":
                    assert_real_gpu_participation(rec, f"{first_a[0]}/anchor")
                log_prog({"task": f"{first_a[0]}/anchor", "status": "proved", "backend": backend,
                          "key_cache_hit": rec.get("key_cache_hit"), "key_in_memory_hit": rec.get("key_in_memory_hit"),
                          "prove_seconds": rec["timing_seconds"]["prove"]})
            finally:
                p1.close()

        if pending_shards and parallel > 1 and not (key_cache_dir / "shard_k1_gc1.meta.json").is_file():
            first_s = pending_shards.pop(0)
            p1 = wps.WarmWorkerPool(
                executable=prover_bin,
                role="prover",
                size=1,
                cwd=work_root,
                logs_dir=logs_dir,
                memory_mib=per_worker_mem_mib,
                threads=threads,
                enforcer=enforcer,
                cancel_event=cancel,
                backend=backend,
                vram_cap_mib=eff_vram_cap or 12288,
            )
            try:
                rec, _ = p1.submit(
                    {
                        "op": "prove_shard",
                        "batch": str(first_s[1]),
                        "start": first_s[2],
                        "end": first_s[3],
                        "out_dir": str(first_s[4]),
                        "gc_tuned": True,
                        "key_cache": str(key_cache_dir),
                    },
                    wall_seconds=600,
                )
                if backend == "gpu":
                    assert_real_gpu_participation(rec, f"{first_s[0]}/shard-{first_s[2]}")
                log_prog({"task": f"{first_s[0]}/shard-{first_s[2]}", "status": "proved", "backend": backend,
                          "key_cache_hit": rec.get("key_cache_hit"), "key_in_memory_hit": rec.get("key_in_memory_hit"),
                          "prove_seconds": rec["timing_seconds"]["prove"]})
            finally:
                p1.close()

        # 2. Persistent warm prover pool: anchors phase, then shards phase (minimizes key swaps!)
        if pending_anchors or pending_shards:
            pool_size = min(parallel, max(len(pending_anchors), len(pending_shards), 1))
            prover_pool = wps.WarmWorkerPool(
                executable=prover_bin,
                role="prover",
                size=pool_size,
                cwd=work_root,
                logs_dir=logs_dir,
                memory_mib=per_worker_mem_mib,
                threads=threads,
                enforcer=enforcer,
                cancel_event=cancel,
                backend=backend,
                vram_cap_mib=eff_vram_cap or 12288,
            )

            if pending_anchors:
                def _do_anchor(item: Tuple[str, Path, Path]) -> Dict[str, Any]:
                    assert prover_pool is not None
                    rname, bpath, adir = item
                    rec, pres = prover_pool.submit(
                        {
                            "op": "prove_anchor",
                            "batch": str(bpath),
                            "out_dir": str(adir),
                            "gc_tuned": True,
                            "key_cache": str(key_cache_dir),
                        },
                        wall_seconds=600,
                    )
                    if backend == "gpu":
                        assert_real_gpu_participation(rec, f"{rname}/anchor")
                    log_prog({
                        "task": f"{rname}/anchor",
                        "status": "proved",
                        "backend": backend,
                        "worker_id": pres["worker_id"],
                        "key_cache_hit": rec.get("key_cache_hit"),
                        "key_in_memory_hit": rec.get("key_in_memory_hit"),
                        "setup_seconds": round(rec["timing_seconds"]["setup"], 3),
                        "prove_seconds": round(rec["timing_seconds"]["prove"], 3),
                        "peak_rss_mib": round(max(rec.get("peak_rss_bytes", 0), pres["peak_process_working_set_bytes"]) / (1 << 20), 1),
                    })
                    return rec

                with ThreadPoolExecutor(max_workers=pool_size) as ex:
                    list(ex.map(_do_anchor, pending_anchors))

            if pending_shards:
                def _do_shard(item: Tuple[str, Path, int, int, Path]) -> Dict[str, Any]:
                    assert prover_pool is not None
                    rname, bpath, s0, s1, sdir = item
                    rec, pres = prover_pool.submit(
                        {
                            "op": "prove_shard",
                            "batch": str(bpath),
                            "start": s0,
                            "end": s1,
                            "out_dir": str(sdir),
                            "gc_tuned": True,
                            "key_cache": str(key_cache_dir),
                        },
                        wall_seconds=600,
                    )
                    if backend == "gpu":
                        assert_real_gpu_participation(rec, f"{rname}/shard-{s0:03d}")
                    log_prog({
                        "task": f"{rname}/shard-{s0:03d}",
                        "status": "proved",
                        "backend": backend,
                        "worker_id": pres["worker_id"],
                        "key_cache_hit": rec.get("key_cache_hit"),
                        "key_in_memory_hit": rec.get("key_in_memory_hit"),
                        "setup_seconds": round(rec["timing_seconds"]["setup"], 3),
                        "prove_seconds": round(rec["timing_seconds"]["prove"], 3),
                        "peak_rss_mib": round(max(rec.get("peak_rss_bytes", 0), pres["peak_process_working_set_bytes"]) / (1 << 20), 1),
                    })
                    return rec

                with ThreadPoolExecutor(max_workers=pool_size) as ex:
                    list(ex.map(_do_shard, pending_shards))

            # Shut down prover pool BEFORE independent pure-CPU verification!
            prover_pool.close()
            prover_pool = None

        # Stop prover enforcer BEFORE pure-CPU verification so GPU-prover and CPU-verifier
        # resource envelopes are measured cleanly and unrelated host GPU activity cannot abort pure-CPU verify.
        prover_tree_stats = enforcer.stop()
        if prover_tree_stats.get("breach_reason"):
            raise RuntimeError(f"Prover resource cap breached: {prover_tree_stats['breach_reason']}")

        verify_cancel = threading.Event()
        verify_enforcer = wps.ProcessTreeMemoryEnforcer(
            total_memory_mib=total_mem_mib,
            cancel_event=verify_cancel,
            track_gpu_vram=False,
        )

        # 3. Independent pure-CPU cold verification for EVERY anchor & shard of EVERY batch
        anchor_vk_path = key_cache_dir / "anchor_gc1.vk.bin"
        shard_vk_path = key_cache_dir / "shard_k1_gc1.vk.bin"
        batch_summaries: List[Dict[str, Any]] = []

        try:
            for entry, batch_path, b_dir, plan in prepared_items:
                batch_data = wps.read_json_strict(batch_path)
                a_rec = wps.read_json_strict(b_dir / "anchor" / "receipt.json")
                s_recs = [wps.read_json_strict(b_dir / f"shard-{sp.index:03d}" / "receipt.json") for sp in plan.shards]
                if backend == "gpu":
                    assert_real_gpu_participation(a_rec, f"{b_dir.name}/anchor")
                    for sp, sr in zip(plan.shards, s_recs, strict=True):
                        assert_real_gpu_participation(sr, f"{b_dir.name}/shard-{sp.index:03d}")

                existing_ver_path = b_dir / "verified.json"
                if existing_ver_path.is_file():
                    existing_ver = wps.read_json_strict(existing_ver_path)
                    if (
                        existing_ver.get("batch_sha256") == wps.file_sha256(batch_path)
                        and existing_ver.get("anchor_cold_verify", {}).get("proof_sha256") == a_rec["proof_sha256"]
                        and existing_ver.get("anchor_cold_verify", {}).get("verified") is True
                        and len(existing_ver.get("shard_cold_verifies", [])) == len(s_recs)
                        and all(
                            c.get("verified") is True and c.get("proof_sha256") == sr["proof_sha256"]
                            for c, sr in zip(existing_ver["shard_cold_verifies"], s_recs, strict=True)
                        )
                    ):
                        batch_summaries.append(existing_ver)
                        continue

                ver = verify_batch_independent_cpu(
                    verifier_bin=verifier_bin,
                    batch_path=batch_path,
                    batch_dir=b_dir,
                    plan=plan,
                    anchor_vk_path=anchor_vk_path,
                    shard_vk_path=shard_vk_path,
                    enforcer=verify_enforcer,
                    cancel=verify_cancel,
                    logs_dir=logs_dir,
                    threads=threads,
                    memory_mib=min(2048, total_mem_mib),
                )
                summary = {
                    "run_name": b_dir.name,
                    "fixture_id": entry.get("observation_id") or entry["fixture_id"],
                    "base_fixture_id": entry.get("base_fixture_id") or entry["fixture_id"],
                    "stage": entry["stage"],
                    "semantic_family": entry["semantic_family"],
                    "split": entry["split"],
                    "seed": entry["seed"],
                    "rows": batch_data["rows"],
                    "k": plan.k,
                    "observation_kind": entry["observation_kind"],
                    "prover_backend": backend,
                    "verifier_backend": "cpu-strictly-isolated",
                    "batch_sha256": wps.file_sha256(batch_path),
                    "journal_sha256_hex": batch_data["journal_sha256_hex"],
                    "initial_chain_hex": batch_data["initial_chain_hex"],
                    "final_chain_hex": batch_data["final_chain_hex"],
                    "final_totals": batch_data["final_totals"],
                    "anchor_receipt": a_rec,
                    "shard_receipts": s_recs,
                    **ver,
                }
                wps._atomic_write_json(b_dir / "verified.json", summary)
                batch_summaries.append(summary)
        finally:
            verify_tree_stats = verify_enforcer.stop()
        if verify_tree_stats.get("breach_reason"):
            raise RuntimeError(f"Verifier resource cap breached: {verify_tree_stats['breach_reason']}")
        proc_tree_stats = {
            **prover_tree_stats,
            "verifier_peak_rss_mib": verify_tree_stats["peak_worker_tree_hwm_mib"],
        }

        # Aggregate cache-hit vs actual prove stats
        all_proof_recs = [b["anchor_receipt"] for b in batch_summaries] + [
            sr for b in batch_summaries for sr in b["shard_receipts"]
        ]
        shard_recs_all = [sr for b in batch_summaries for sr in b["shard_receipts"]]
        anchor_recs_all = [b["anchor_receipt"] for b in batch_summaries]

        return {
            "passed": True,
            "prover_backend": backend,
            "verifier_backend": "cpu-strictly-isolated",
            "prover_binary_sha256": prover_sha,
            "verifier_binary_sha256": verifier_sha,
            "cpu_linkage_check": cpu_linkage,
            "parallel": parallel,
            "threads": threads,
            "per_worker_memory_mib": per_worker_mem_mib,
            "total_memory_cap_mib": total_mem_mib,
            "effective_vram_cap_mib": eff_vram_cap,
            "memory_budget": budget,
            "process_tree_memory": proc_tree_stats,
            "batches_count": len(batch_summaries),
            "anchors_resumed": anchor_resumed,
            "shards_resumed": shard_resumed,
            "total_proofs": len(all_proof_recs),
            "key_cache_disk_hits": sum(1 for r in all_proof_recs if r.get("key_cache_hit")),
            "key_cache_setup_misses": sum(1 for r in all_proof_recs if not r.get("key_cache_hit")),
            "key_in_memory_hits": sum(1 for r in all_proof_recs if r.get("key_in_memory_hit")),
            "mean_anchor_prove_seconds": round(
                sum(r["timing_seconds"]["prove"] for r in anchor_recs_all) / max(1, len(anchor_recs_all)), 4
            ),
            "mean_shard_prove_seconds": round(
                sum(r["timing_seconds"]["prove"] for r in shard_recs_all) / max(1, len(shard_recs_all)), 4
            ),
            "mean_shard_cold_verify_seconds": round(
                sum(c["verify_seconds"] for b in batch_summaries for c in b["shard_cold_verifies"])
                / max(1, len(shard_recs_all)),
                5,
            ),
            "wall_seconds": round(time.perf_counter() - t_all, 3),
            "batches": batch_summaries,
        }
    except BaseException:
        cancel.set()
        if prover_pool is not None:
            prover_pool.close()
        enforcer.stop()
        raise


def check_cpu_gpu_parity(gpu_batch: Dict[str, Any], cpu_batch: Dict[str, Any]) -> Dict[str, Any]:
    """Verify strict statement, VK, public-input, and commitment-profile parity between CPU and GPU."""
    checks = {
        "base_fixture_id_match": gpu_batch["base_fixture_id"] == cpu_batch["base_fixture_id"],
        "journal_sha256_match": gpu_batch["journal_sha256_hex"] == cpu_batch["journal_sha256_hex"],
        "initial_chain_match": gpu_batch["initial_chain_hex"] == cpu_batch["initial_chain_hex"],
        "final_chain_match": gpu_batch["final_chain_hex"] == cpu_batch["final_chain_hex"],
        "final_totals_match": gpu_batch["final_totals"] == cpu_batch["final_totals"],
        "anchor_vk_match": gpu_batch["anchor_cold_verify"]["vk_sha256"] == cpu_batch["anchor_cold_verify"]["vk_sha256"],
        "anchor_public_inputs_match": (
            gpu_batch["anchor_cold_verify"]["public_inputs_sha256"]
            == cpu_batch["anchor_cold_verify"]["public_inputs_sha256"]
        ),
        "anchor_decoded_state_match": (
            gpu_batch["anchor_cold_verify"]["decoded_public_state"]
            == cpu_batch["anchor_cold_verify"]["decoded_public_state"]
        ),
        "shard0_vk_match": (
            gpu_batch["shard_cold_verifies"][0]["vk_sha256"]
            == cpu_batch["shard_cold_verifies"][0]["vk_sha256"]
        ),
        "shard0_public_inputs_match": (
            gpu_batch["shard_cold_verifies"][0]["public_inputs_sha256"]
            == cpu_batch["shard_cold_verifies"][0]["public_inputs_sha256"]
        ),
        "shard0_decoded_state_match": (
            gpu_batch["shard_cold_verifies"][0]["decoded_public_state"]
            == cpu_batch["shard_cold_verifies"][0]["decoded_public_state"]
        ),
        "verifier_profile_hash_match": (
            gpu_batch["batch_commitment"]["verifier_profile_hash_hex"]
            == cpu_batch["batch_commitment"]["verifier_profile_hash_hex"]
        ),
        "batch_id_match": (
            gpu_batch["batch_commitment"]["batch_id_hex"]
            == cpu_batch["batch_commitment"]["batch_id_hex"]
        ),
        "gpu_cold_verified": (
            gpu_batch["anchor_cold_verify"]["verified"] is True
            and all(c["verified"] is True for c in gpu_batch["shard_cold_verifies"])
        ),
        "cpu_cold_verified": (
            cpu_batch["anchor_cold_verify"]["verified"] is True
            and all(c["verified"] is True for c in cpu_batch["shard_cold_verifies"])
        ),
    }
    if not all(checks.values()):
        raise RuntimeError(f"CPU-vs-GPU parity check failed for {gpu_batch['base_fixture_id']}: {checks}")
    return {
        "fixture_id": gpu_batch["base_fixture_id"],
        "semantic_family": gpu_batch["semantic_family"],
        "split": gpu_batch["split"],
        "all_parity_checks_passed": True,
        "checks": checks,
        "gpu_anchor_prove_seconds": round(gpu_batch["anchor_receipt"]["timing_seconds"]["prove"], 4),
        "cpu_anchor_prove_seconds": round(cpu_batch["anchor_receipt"]["timing_seconds"]["prove"], 4),
        "gpu_shard0_prove_seconds": round(gpu_batch["shard_receipts"][0]["timing_seconds"]["prove"], 4),
        "cpu_shard0_prove_seconds": round(cpu_batch["shard_receipts"][0]["timing_seconds"]["prove"], 4),
        "shard0_speedup": round(
            cpu_batch["shard_receipts"][0]["timing_seconds"]["prove"]
            / max(1e-6, gpu_batch["shard_receipts"][0]["timing_seconds"]["prove"]),
            3,
        ),
        "gpu_shard0_proof_sha256": gpu_batch["shard_cold_verifies"][0]["proof_sha256"],
        "cpu_shard0_proof_sha256": cpu_batch["shard_cold_verifies"][0]["proof_sha256"],
    }


def cmd_init_manifest(args: argparse.Namespace) -> int:
    out = Path(args.out).resolve()
    manifest = build_frozen_generation_manifest()
    if out.is_file():
        existing = wps.read_json_strict(out)
        if existing != manifest:
            raise RuntimeError(f"Existing frozen manifest {out} differs from generated manifest!")
        print(json.dumps({"status": "verified_existing", "path": str(out), "sha256": wps.file_sha256(out)}, indent=2))
        return 0
    wps._atomic_write_json(out, manifest)
    print(json.dumps({"status": "created_frozen_manifest", "path": str(out), "sha256": wps.file_sha256(out)}, indent=2))
    return 0


def cmd_run_stage_a(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest).resolve(strict=True)
    manifest = wps.read_json_strict(manifest_path)
    manifest_sha = wps.file_sha256(manifest_path)
    work_root = Path(args.work_root).resolve()
    key_cache = Path(args.key_cache).resolve()
    cpu_bin = Path(args.cpu_bin).resolve(strict=True)
    gpu_bin = Path(args.gpu_bin).resolve(strict=True)
    progress_log = work_root / "progress.jsonl"

    stage_a_entries = manifest["stage_a_batches"]
    parity_entries = [e for e in stage_a_entries if e.get("cpu_parity_control")]

    gpu_res = prove_batches_warm(
        entries=stage_a_entries,
        backend="gpu",
        prover_bin=gpu_bin,
        verifier_bin=cpu_bin,
        work_root=work_root,
        key_cache_dir=key_cache,
        parallel=1,
        threads=args.threads,
        per_worker_mem_mib=args.per_worker_memory_mib,
        total_mem_mib=args.total_memory_mib,
        requested_vram_cap_mib=args.vram_cap_mib,
        reserve_vram_mib=args.reserve_vram_mib,
        progress_log=progress_log,
        dir_suffix="",
    )

    cpu_res = prove_batches_warm(
        entries=parity_entries,
        backend="cpu",
        prover_bin=cpu_bin,
        verifier_bin=cpu_bin,
        work_root=work_root,
        key_cache_dir=key_cache,
        parallel=1,
        threads=args.threads,
        per_worker_mem_mib=args.per_worker_memory_mib,
        total_mem_mib=args.total_memory_mib,
        requested_vram_cap_mib=args.vram_cap_mib,
        reserve_vram_mib=args.reserve_vram_mib,
        progress_log=progress_log,
        dir_suffix="_cpu_parity",
    )

    gpu_by_id = {b["base_fixture_id"]: b for b in gpu_res["batches"]}
    cpu_by_id = {b["base_fixture_id"]: b for b in cpu_res["batches"]}
    parity_reports = [check_cpu_gpu_parity(gpu_by_id[fid], cpu_by_id[fid]) for fid in sorted(cpu_by_id)]

    # Verify all 8 Stage A batches have strictly distinct independent statement roots!
    journals = [b["journal_sha256_hex"] for b in gpu_res["batches"]]
    final_chains = [b["final_chain_hex"] for b in gpu_res["batches"]]
    if len(set(journals)) != len(stage_a_entries) or len(set(final_chains)) != len(stage_a_entries):
        raise RuntimeError("Stage A batches failed statement-root independence check!")

    report = {
        "schema": "whir-gpu-zoo-01/stage-a-receipt/v1",
        "passed": True,
        "generation_manifest_sha256": manifest_sha,
        "independent_statement_roots": len(set(journals)),
        "gpu_run": gpu_res,
        "cpu_parity_run": cpu_res,
        "backend_parity_controls": parity_reports,
    }
    out_path = work_root / "stage_a_receipt.json"
    wps._atomic_write_json(out_path, report)
    print(
        json.dumps(
            {
                "stage": "A",
                "passed": True,
                "independent_batches": len(journals),
                "gpu_proofs": gpu_res["total_proofs"],
                "cpu_parity_proofs": cpu_res["total_proofs"],
                "gpu_mean_anchor_s": gpu_res["mean_anchor_prove_seconds"],
                "gpu_mean_shard_s": gpu_res["mean_shard_prove_seconds"],
                "cpu_mean_shard_s": cpu_res["mean_shard_prove_seconds"],
                "gpu_peak_agg_rss_mib": gpu_res["process_tree_memory"]["peak_aggregate_tree_rss_mib"],
                "gpu_peak_vram_delta_mib": gpu_res["process_tree_memory"].get("peak_gpu_vram_delta_mib"),
                "parity_controls": parity_reports,
                "receipt": str(out_path),
            },
            indent=2,
        )
    )
    return 0


def cmd_calibrate_concurrency(args: argparse.Namespace) -> int:
    """Empirical warm-worker GPU concurrency sweep within <=6 GiB host RSS & <=12 GiB VRAM."""
    work_root = Path(args.work_root).resolve()
    key_cache = Path(args.key_cache).resolve()
    cpu_bin = Path(args.cpu_bin).resolve(strict=True)
    gpu_bin = Path(args.gpu_bin).resolve(strict=True)
    cal_dir = work_root / "concurrency_calibration"
    cal_dir.mkdir(parents=True, exist_ok=True)
    logs_dir = cal_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    # Prepare one 6-row synthetic calibration batch (reused across p=1/2/3 probes on temp dirs)
    cal_batch = cal_dir / "cal_6rows.batch.json"
    prepare_synthetic_batch(
        cpu_bin,
        {
            "fixture_id": "cal_probe_6rows",
            "semantic_family": "F01_balanced_par",
            "split": "calibration",
            "seed": 888_001,
            "rows": 6,
        },
        cal_batch,
        logs_dir,
        threads=4,
    )

    eff_vram_cap, gpu_info = effective_vram_cap(args.vram_cap_mib, args.reserve_vram_mib)
    _, free_ram = wps.probe_host_memory()
    candidates = [(1, 4, 2048), (2, 2, 2048), (3, 2, 2048)]
    sweeps: List[Dict[str, Any]] = []

    for par, thr, worker_mem in candidates:
        entry: Dict[str, Any] = {
            "parallel": par,
            "threads_per_worker": thr,
            "per_worker_memory_mib": worker_mem,
            "total_memory_cap_mib": args.total_memory_mib,
            "effective_vram_cap_mib": eff_vram_cap,
        }
        try:
            wps.admit_whir_budget(
                memory_mib=worker_mem,
                parallel=par,
                verify_parallel=1,
                total_memory_mib=args.total_memory_mib,
                reserve_memory_mib=1024,
                available_bytes=free_ram,
                gpu_vram_mib=1024,
                gpu_parallel=par,
                reserve_vram_mib=args.reserve_vram_mib,
                free_vram_mib=int(gpu_info["free_vram_mib"]),
            )
            cancel = threading.Event()
            enforcer = wps.ProcessTreeMemoryEnforcer(
                total_memory_mib=args.total_memory_mib,
                cancel_event=cancel,
                track_gpu_vram=True,
                vram_cap_mib=eff_vram_cap,
            )
            pool = wps.WarmWorkerPool(
                executable=gpu_bin,
                role="prover",
                size=par,
                cwd=cal_dir,
                logs_dir=logs_dir,
                memory_mib=worker_mem,
                threads=thr,
                enforcer=enforcer,
                cancel_event=cancel,
                backend="gpu",
                vram_cap_mib=eff_vram_cap,
            )
            t0 = time.perf_counter()
            try:
                def _run(i: int) -> Dict[str, Any]:
                    out_d = cal_dir / f"p{par}_t{thr}_s{i}"
                    rec, _ = pool.submit(
                        {
                            "op": "prove_shard",
                            "batch": str(cal_batch),
                            "start": i,
                            "end": i + 1,
                            "out_dir": str(out_d),
                            "gc_tuned": True,
                            "key_cache": str(key_cache),
                        },
                        wall_seconds=300,
                    )
                    assert_real_gpu_participation(rec, f"cal_p{par}_s{i}")
                    return rec

                with ThreadPoolExecutor(max_workers=par) as ex:
                    recs = list(ex.map(_run, range(6)))
            finally:
                pool.close()
            wall_s = time.perf_counter() - t0
            stats = enforcer.stop()
            # Clean temp proof files after measuring
            for i in range(6):
                shutil.rmtree(cal_dir / f"p{par}_t{thr}_s{i}", ignore_errors=True)
            warm_recs = [r for r in recs if r.get("key_in_memory_hit")]
            entry.update({
                "admitted": True,
                "succeeded": stats.get("breach_reason") is None,
                "breach_reason": stats.get("breach_reason"),
                "shards_proved": len(recs),
                "wall_seconds": round(wall_s, 3),
                "throughput_shards_per_min": round(6.0 * 60.0 / wall_s, 2),
                "mean_all_shard_prove_seconds": round(
                    sum(r["timing_seconds"]["prove"] for r in recs) / len(recs), 3
                ),
                "mean_warm_shard_prove_seconds": round(
                    sum(r["timing_seconds"]["prove"] for r in warm_recs) / max(1, len(warm_recs)), 3
                ),
                "in_memory_hits": len(warm_recs),
                "peak_worker_rss_mib": stats["peak_worker_tree_hwm_mib"],
                "peak_aggregate_rss_mib": stats["peak_aggregate_tree_rss_mib"],
                "peak_gpu_vram_used_mib": stats.get("peak_gpu_vram_used_mib"),
                "peak_gpu_vram_delta_mib": stats.get("peak_gpu_vram_delta_mib"),
                "host_rss_headroom_mib": round(args.total_memory_mib - stats["peak_aggregate_tree_rss_mib"], 1),
            })
        except Exception as exc:
            entry.update({"admitted": False, "succeeded": False, "error": str(exc)})
        sweeps.append(entry)

    # Pick fastest config that succeeded with >= 512 MiB host RSS headroom and <= eff_vram_cap!
    safe = [
        s for s in sweeps
        if s.get("succeeded")
        and float(s.get("peak_aggregate_rss_mib", 99999)) <= args.total_memory_mib - 512
        and int(s.get("peak_gpu_vram_used_mib", 99999)) <= eff_vram_cap
    ]
    if not safe:
        raise RuntimeError(f"No safe GPU concurrency level found: {sweeps}")
    best = max(safe, key=lambda s: float(s["throughput_shards_per_min"]))
    report = {
        "schema": "whir-gpu-zoo-01/concurrency-calibration/v1",
        "gpu_telemetry": gpu_info,
        "effective_vram_cap_mib": eff_vram_cap,
        "total_memory_cap_mib": args.total_memory_mib,
        "sweeps": sweeps,
        "recommended": {
            "parallel": best["parallel"],
            "threads": best["threads_per_worker"],
            "per_worker_memory_mib": best["per_worker_memory_mib"],
            "throughput_shards_per_min": best["throughput_shards_per_min"],
            "peak_aggregate_rss_mib": best["peak_aggregate_rss_mib"],
            "peak_gpu_vram_delta_mib": best["peak_gpu_vram_delta_mib"],
        },
    }
    out_path = work_root / "concurrency_calibration.json"
    wps._atomic_write_json(out_path, report)
    print(json.dumps(report, indent=2))
    return 0


def cmd_run_stage_b(args: argparse.Namespace) -> int:
    work_root = Path(args.work_root).resolve()
    stage_a_path = work_root / "stage_a_receipt.json"
    if not stage_a_path.is_file():
        raise RuntimeError("Stage B is conditional on Stage A; stage_a_receipt.json not found")
    stage_a = wps.read_json_strict(stage_a_path)
    if stage_a.get("passed") is not True:
        raise RuntimeError("Stage B refused: Stage A did not pass")

    manifest_path = Path(args.manifest).resolve(strict=True)
    manifest = wps.read_json_strict(manifest_path)
    key_cache = Path(args.key_cache).resolve()
    cpu_bin = Path(args.cpu_bin).resolve(strict=True)
    gpu_bin = Path(args.gpu_bin).resolve(strict=True)
    progress_log = work_root / "progress.jsonl"

    parallel = args.parallel
    threads = args.threads
    per_worker_mem = args.per_worker_memory_mib
    cal_path = work_root / "concurrency_calibration.json"
    if parallel is None and cal_path.is_file():
        cal = wps.read_json_strict(cal_path)
        rec = cal["recommended"]
        parallel = int(rec["parallel"])
        threads = int(rec["threads"])
        per_worker_mem = int(rec["per_worker_memory_mib"])
    parallel = parallel or 1
    threads = threads or 4
    per_worker_mem = per_worker_mem or 2048

    # 1. Remaining 24 one-row batches -> brings total to 32 independent 1-row batches
    b1_res = prove_batches_warm(
        entries=manifest["stage_b_1row_batches"],
        backend="gpu",
        prover_bin=gpu_bin,
        verifier_bin=cpu_bin,
        work_root=work_root,
        key_cache_dir=key_cache,
        parallel=parallel,
        threads=threads,
        per_worker_mem_mib=per_worker_mem,
        total_mem_mib=args.total_memory_mib,
        requested_vram_cap_mib=args.vram_cap_mib,
        reserve_vram_mib=args.reserve_vram_mib,
        progress_log=progress_log,
    )

    # 2. Four additional 8-row batches with k=1 sharding (4 anchors + 32 k=1 shards)
    b8_res = prove_batches_warm(
        entries=manifest["stage_b_8row_batches"],
        backend="gpu",
        prover_bin=gpu_bin,
        verifier_bin=cpu_bin,
        work_root=work_root,
        key_cache_dir=key_cache,
        parallel=parallel,
        threads=threads,
        per_worker_mem_mib=per_worker_mem,
        total_mem_mib=args.total_memory_mib,
        requested_vram_cap_mib=args.vram_cap_mib,
        reserve_vram_mib=args.reserve_vram_mib,
        progress_log=progress_log,
    )

    # 3. Repeated proving observations (strictly tracked separately from independent statement roots)
    rep_res = prove_batches_warm(
        entries=manifest["repeated_proving_observations"],
        backend="gpu",
        prover_bin=gpu_bin,
        verifier_bin=cpu_bin,
        work_root=work_root,
        key_cache_dir=key_cache,
        parallel=1,
        threads=4,
        per_worker_mem_mib=per_worker_mem,
        total_mem_mib=args.total_memory_mib,
        requested_vram_cap_mib=args.vram_cap_mib,
        reserve_vram_mib=args.reserve_vram_mib,
        progress_log=progress_log,
    )

    all_indep = stage_a["gpu_run"]["batches"] + b1_res["batches"] + b8_res["batches"]
    indep_journals = {b["journal_sha256_hex"] for b in all_indep}
    indep_chains = {b["final_chain_hex"] for b in all_indep}
    if len(indep_journals) != 36 or len(indep_chains) != 36:
        raise RuntimeError(
            f"Expected 36 distinct independent statement roots, got journals={len(indep_journals)}, chains={len(indep_chains)}"
        )

    report = {
        "schema": "whir-gpu-zoo-01/stage-b-receipt/v1",
        "passed": True,
        "generation_manifest_sha256": wps.file_sha256(manifest_path),
        "calibrated_concurrency": {
            "parallel": parallel,
            "threads": threads,
            "per_worker_memory_mib": per_worker_mem,
        },
        "total_independent_statement_roots": len(indep_journals),
        "independent_1row_batches": len(stage_a["gpu_run"]["batches"]) + len(b1_res["batches"]),
        "independent_8row_batches": len(b8_res["batches"]),
        "repeated_proving_observation_batches": len(rep_res["batches"]),
        "stage_b_1row_run": b1_res,
        "stage_b_8row_run": b8_res,
        "repeated_observations_run": rep_res,
    }
    out_path = work_root / "stage_b_receipt.json"
    wps._atomic_write_json(out_path, report)
    print(
        json.dumps(
            {
                "stage": "B",
                "passed": True,
                "independent_1row_batches": report["independent_1row_batches"],
                "independent_8row_batches": report["independent_8row_batches"],
                "total_independent_statement_roots": report["total_independent_statement_roots"],
                "repeated_observations": report["repeated_proving_observation_batches"],
                "b1_wall_s": b1_res["wall_seconds"],
                "b1_mean_shard_s": b1_res["mean_shard_prove_seconds"],
                "b1_peak_agg_rss_mib": b1_res["process_tree_memory"]["peak_aggregate_tree_rss_mib"],
                "b8_wall_s": b8_res["wall_seconds"],
                "b8_mean_shard_s": b8_res["mean_shard_prove_seconds"],
                "b8_peak_agg_rss_mib": b8_res["process_tree_memory"]["peak_aggregate_tree_rss_mib"],
                "b8_peak_vram_delta_mib": b8_res["process_tree_memory"].get("peak_gpu_vram_delta_mib"),
                "receipt": str(out_path),
            },
            indent=2,
        )
    )
    return 0


def cmd_run_experimental_micro(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest).resolve(strict=True)
    manifest = wps.read_json_strict(manifest_path)
    work_root = Path(args.work_root).resolve()
    key_cache = Path(args.key_cache).resolve()
    cpu_bin = Path(args.cpu_bin).resolve(strict=True)
    gpu_bin = Path(args.gpu_bin).resolve(strict=True)
    micro_root = work_root / "experimental_micro"
    logs_dir = micro_root / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    verify_cpu_binary_no_cuda(cpu_bin)
    eff_vram_cap, _ = effective_vram_cap(args.vram_cap_mib, args.reserve_vram_mib)

    fixtures = manifest["experimental_micro_profile"]["fixtures"]
    results: List[Dict[str, Any]] = []
    cpu_controls: List[Dict[str, Any]] = []

    for fx in fixtures:
        fid = fx["fixture_id"]
        out_dir = micro_root / fid
        pres = wps.run_bounded_worker(
            gpu_bin,
            [
                "prove-micro",
                "--seed",
                str(fx["seed"]),
                "--out-dir",
                str(out_dir),
                "--key-cache",
                str(key_cache),
                "--backend",
                "gpu",
                "--vram-cap-mib",
                str(eff_vram_cap),
            ],
            cwd=micro_root,
            owned_root=micro_root,
            stdout_path=logs_dir / f"{fid}-gpu.out",
            stderr_path=logs_dir / f"{fid}-gpu.err",
            memory_mib=2048,
            wall_seconds=180,
            threads=4,
            allow_gpu=True,
        )
        if not pres["succeeded"]:
            raise RuntimeError(f"prove-micro GPU failed for {fid}: {pres}")
        rec = wps.read_json_strict(logs_dir / f"{fid}-gpu.out")
        assert_real_gpu_participation(rec, f"micro/{fid}")
        if rec["vk_sha256"] in (PINNED_ANCHOR_GC1_VK_SHA256, PINNED_SHARD_K1_GC1_VK_SHA256):
            raise RuntimeError("experimental_micro VK unexpectedly collided with SHZ VK!")

        vk_bin = Path(rec["vk_bin_path"])
        cpres = wps.run_bounded_worker(
            cpu_bin,
            [
                "cold-verify",
                "--kind",
                "experimental_micro",
                "--artifact-dir",
                str(out_dir),
                "--vk-bin",
                str(vk_bin),
            ],
            cwd=micro_root,
            owned_root=micro_root,
            stdout_path=logs_dir / f"{fid}-verify.out",
            stderr_path=logs_dir / f"{fid}-verify.err",
            memory_mib=1024,
            wall_seconds=60,
            threads=4,
            allow_gpu=False,
        )
        if not cpres["succeeded"]:
            raise RuntimeError(f"cold-verify micro failed for {fid}: {cpres}")
        cold = wps.read_json_strict(logs_dir / f"{fid}-verify.out")
        if cold.get("verified") is not True or cold["vk_sha256"] != rec["vk_sha256"]:
            raise RuntimeError(f"cold-verify micro mismatch for {fid}")
        wps._atomic_write_json(out_dir / "cold_verify.json", cold)
        results.append({"fixture": fx, "prove_receipt": rec, "cold_verify": cold})

        if fx.get("cpu_parity_control"):
            cpu_dir = micro_root / f"{fid}_cpu"
            ppres = wps.run_bounded_worker(
                cpu_bin,
                [
                    "prove-micro",
                    "--seed",
                    str(fx["seed"]),
                    "--out-dir",
                    str(cpu_dir),
                    "--key-cache",
                    str(key_cache),
                    "--backend",
                    "cpu",
                ],
                cwd=micro_root,
                owned_root=micro_root,
                stdout_path=logs_dir / f"{fid}-cpu.out",
                stderr_path=logs_dir / f"{fid}-cpu.err",
                memory_mib=2048,
                wall_seconds=180,
                threads=4,
                allow_gpu=False,
            )
            if not ppres["succeeded"]:
                raise RuntimeError(f"prove-micro CPU failed for {fid}: {ppres}")
            crec = wps.read_json_strict(logs_dir / f"{fid}-cpu.out")
            vcpres = wps.run_bounded_worker(
                cpu_bin,
                [
                    "cold-verify",
                    "--kind",
                    "experimental_micro",
                    "--artifact-dir",
                    str(cpu_dir),
                    "--vk-bin",
                    str(Path(crec["vk_bin_path"])),
                ],
                cwd=micro_root,
                owned_root=micro_root,
                stdout_path=logs_dir / f"{fid}-cpu-verify.out",
                stderr_path=logs_dir / f"{fid}-cpu-verify.err",
                memory_mib=1024,
                wall_seconds=60,
                threads=4,
                allow_gpu=False,
            )
            if not vcpres["succeeded"]:
                raise RuntimeError(f"cold-verify micro CPU failed for {fid}")
            ccold = wps.read_json_strict(logs_dir / f"{fid}-cpu-verify.out")
            if ccold["vk_sha256"] != cold["vk_sha256"] or ccold["public_inputs_sha256"] != cold["public_inputs_sha256"]:
                raise RuntimeError("micro CPU/GPU parity mismatch!")
            cpu_controls.append({"fixture": fx, "prove_receipt": crec, "cold_verify": ccold})

    report = {
        "schema": "whir-gpu-zoo-01/experimental-micro-summary/v1",
        "passed": True,
        "relation_id": EXP_MICRO_RELATION_ID,
        "profile_id": EXP_MICRO_PROFILE_ID,
        "shz_settlement_relation": False,
        "vk_sha256": results[0]["prove_receipt"]["vk_sha256"],
        "constraints": results[0]["prove_receipt"]["constraints"],
        "nonzero_matrix_entries": results[0]["prove_receipt"]["nonzero_matrix_entries"],
        "proof_bytes_mean": round(sum(r["prove_receipt"]["proof_bytes"] for r in results) / len(results), 1),
        "gpu_prove_seconds_mean": round(
            sum(r["prove_receipt"]["timing_seconds"]["prove"] for r in results) / len(results), 4
        ),
        "cpu_cold_verify_seconds_mean": round(
            sum(r["cold_verify"]["verify_seconds"] for r in results) / len(results), 5
        ),
        "gpu_results": results,
        "cpu_parity_controls": cpu_controls,
    }
    out_path = work_root / "experimental_micro_receipt.json"
    wps._atomic_write_json(out_path, report)
    print(
        json.dumps(
            {
                "passed": True,
                "relation_id": EXP_MICRO_RELATION_ID,
                "constraints": report["constraints"],
                "vk_sha256": report["vk_sha256"],
                "proof_bytes_mean": report["proof_bytes_mean"],
                "gpu_prove_seconds_mean": report["gpu_prove_seconds_mean"],
                "cpu_prove_seconds": round(cpu_controls[0]["prove_receipt"]["timing_seconds"]["prove"], 4),
                "cpu_cold_verify_seconds_mean": report["cpu_cold_verify_seconds_mean"],
                "receipt": str(out_path),
            },
            indent=2,
        )
    )
    return 0


def cmd_run_negative_suite(args: argparse.Namespace) -> int:
    """Execute live fail-closed negative & boundary tests on fresh generated public artifacts."""
    work_root = Path(args.work_root).resolve()
    key_cache = Path(args.key_cache).resolve()
    cpu_bin = Path(args.cpu_bin).resolve(strict=True)
    gpu_bin = Path(args.gpu_bin).resolve(strict=True)

    anchor_vk = key_cache / "anchor_gc1.vk.bin"
    shard_vk = key_cache / "shard_k1_gc1.vk.bin"
    b0_dir = work_root / "batches" / "zoo_1r_00"
    b8_dir = work_root / "batches" / "zoo_8r_00"
    micro_dir = work_root / "experimental_micro" / "exp_micro_00"

    cases: List[Dict[str, Any]] = []

    def expect_cmd_fail(name: str, argv: List[str], env_extra: Optional[Dict[str, str]] = None) -> None:
        env = dict(os.environ)
        env["RAYON_NUM_THREADS"] = "4"
        if env_extra:
            env.update(env_extra)
        p = subprocess.run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)
        rejected = p.returncode != 0
        if not rejected:
            raise RuntimeError(f"Negative test '{name}' unexpectedly SUCCEEDED!")
        cases.append({
            "case": name,
            "rejected": True,
            "exit_code": p.returncode,
            "error_excerpt": p.stdout.strip().splitlines()[-1][:240] if p.stdout.strip() else "",
        })

    with tempfile.TemporaryDirectory(prefix="whir_zoo_neg_") as tmp_s:
        tmp = Path(tmp_s)

        # 1. Altered public input byte on k=1 shard proof
        d1 = tmp / "mut_pub_shard"
        shutil.copytree(b0_dir / "shard-000", d1)
        pb = bytearray((d1 / "public_inputs.bin").read_bytes())
        pb[-1] ^= 0x01
        (d1 / "public_inputs.bin").write_bytes(bytes(pb))
        expect_cmd_fail(
            "altered_public_input_k1_shard",
            [str(cpu_bin), "cold-verify", "--kind", "row_shard", "--artifact-dir", str(d1), "--vk-bin", str(shard_vk)],
            {"CUDA_VISIBLE_DEVICES": ""},
        )

        # 2. Altered public input byte on journal anchor proof
        d2 = tmp / "mut_pub_anchor"
        shutil.copytree(b0_dir / "anchor", d2)
        pb2 = bytearray((d2 / "public_inputs.bin").read_bytes())
        pb2[-1] ^= 0x01
        (d2 / "public_inputs.bin").write_bytes(bytes(pb2))
        expect_cmd_fail(
            "altered_public_input_journal_anchor",
            [str(cpu_bin), "cold-verify", "--kind", "journal_anchor", "--artifact-dir", str(d2), "--vk-bin", str(anchor_vk)],
            {"CUDA_VISIBLE_DEVICES": ""},
        )

        # 3. Truncated / malformed proof encoding
        d3 = tmp / "trunc_proof"
        shutil.copytree(b0_dir / "shard-000", d3)
        pr = (d3 / "spark_proof.bin").read_bytes()
        (d3 / "spark_proof.bin").write_bytes(pr[: len(pr) // 2])
        expect_cmd_fail(
            "truncated_proof_encoding",
            [str(cpu_bin), "cold-verify", "--kind", "row_shard", "--artifact-dir", str(d3), "--vk-bin", str(shard_vk)],
            {"CUDA_VISIBLE_DEVICES": ""},
        )

        # 4. Corrupted byte inside valid-length proof
        d4 = tmp / "corrupt_proof_byte"
        shutil.copytree(b0_dir / "shard-000", d4)
        pr4 = bytearray((d4 / "spark_proof.bin").read_bytes())
        pr4[len(pr4) // 2] ^= 0x40
        (d4 / "spark_proof.bin").write_bytes(bytes(pr4))
        expect_cmd_fail(
            "corrupted_proof_byte",
            [str(cpu_bin), "cold-verify", "--kind", "row_shard", "--artifact-dir", str(d4), "--vk-bin", str(shard_vk)],
            {"CUDA_VISIBLE_DEVICES": ""},
        )

        # 5. Mismatched VK (shard proof verified against anchor VK)
        expect_cmd_fail(
            "mismatched_vk_shard_against_anchor",
            [str(cpu_bin), "cold-verify", "--kind", "row_shard", "--artifact-dir", str(b0_dir / "shard-000"), "--vk-bin", str(anchor_vk)],
            {"CUDA_VISIBLE_DEVICES": ""},
        )

        # 6. Mismatched relation VK (experimental micro proof verified against SHZ shard VK)
        if micro_dir.is_dir():
            expect_cmd_fail(
                "mismatched_relation_micro_against_shz_vk",
                [str(cpu_bin), "cold-verify", "--kind", "experimental_micro", "--artifact-dir", str(micro_dir), "--vk-bin", str(shard_vk)],
                {"CUDA_VISIBLE_DEVICES": ""},
            )

        # 7. Hard VRAM cap overflow (64 MiB) fails closed without silent CPU fallback
        expect_cmd_fail(
            "gpu_vram_cap_64mib_fail_closed",
            [
                str(gpu_bin),
                "prove-anchor",
                "--batch",
                str(work_root / "inputs" / "zoo_1r_00.batch.json"),
                "--out-dir",
                str(tmp / "oom_anchor"),
                "--gc-tuned",
                "--vram-cap-mib",
                "64",
                "--backend",
                "gpu",
            ],
        )

        # 8. Pure-CPU binary refuses --backend gpu
        expect_cmd_fail(
            "cpu_binary_refuses_gpu_backend",
            [str(cpu_bin), "warm-worker", "--role", "prover", "--backend", "gpu"],
            {"CUDA_VISIBLE_DEVICES": ""},
        )

        # 9. Verifier role refuses GPU backend even on GPU binary
        expect_cmd_fail(
            "verifier_role_refuses_gpu_backend",
            [str(gpu_bin), "warm-worker", "--role", "verifier", "--backend", "gpu"],
        )

        # 10. Key-cache v3 missing atomic commit meta.json fails closed
        bad_cache = tmp / "bad_cache_missing_meta"
        bad_cache.mkdir()
        shutil.copy2(anchor_vk, bad_cache / "anchor_gc1.vk.bin")
        expect_cmd_fail(
            "key_cache_v3_missing_meta_fail_closed",
            [
                str(gpu_bin),
                "prove-anchor",
                "--batch",
                str(work_root / "inputs" / "zoo_1r_00.batch.json"),
                "--out-dir",
                str(tmp / "bad_cache_out"),
                "--gc-tuned",
                "--key-cache",
                str(bad_cache),
                "--backend",
                "gpu",
            ],
        )

        # 11. Continuity & batch identity tampering on real verified 8-row batch (if Stage B ran)
        if (b8_dir / "verified.json").is_file():
            b8_ver = wps.read_json_strict(b8_dir / "verified.json")
            b8_input = wps.read_json_strict(work_root / "inputs" / "zoo_8r_00.batch.json")
            b0_ver = wps.read_json_strict(b0_dir / "verified.json")
            plan8 = wps.plan_whir_shards(total_rows=8, k=1, parallel=1, verify_parallel=1, threads=4, memory_mib=2048)

            # 11a. Swapped shard order (shard 0 <-> shard 1)
            swapped = copy.deepcopy(b8_ver["shard_cold_verifies"])
            swapped[0], swapped[1] = swapped[1], swapped[0]
            try:
                wps.validate_whir_shard_continuity(
                    plan=plan8, batch=b8_input, anchor_cold=b8_ver["anchor_cold_verify"], shard_colds=swapped
                )
                raise RuntimeError("swapped shards unexpectedly passed continuity!")
            except ValueError as e:
                cases.append({"case": "swapped_shard_order_8row", "rejected": True, "error_excerpt": str(e)})

            # 11b. Cross-batch shard substitution (shard from zoo_1r_00 substituted into zoo_8r_00)
            subst = copy.deepcopy(b8_ver["shard_cold_verifies"])
            subst[0] = copy.deepcopy(b0_ver["shard_cold_verifies"][0])
            try:
                wps.validate_whir_shard_continuity(
                    plan=plan8, batch=b8_input, anchor_cold=b8_ver["anchor_cold_verify"], shard_colds=subst
                )
                raise RuntimeError("cross-batch shard substitution unexpectedly passed continuity!")
            except ValueError as e:
                cases.append({"case": "cross_batch_shard_substitution", "rejected": True, "error_excerpt": str(e)})

            # 11c. Tampered batch anchor totals conservation
            bad_anchor = copy.deepcopy(b8_ver["anchor_cold_verify"])
            bad_anchor["decoded_public_state"]["final_totals"][1] += 1
            try:
                wps.validate_whir_shard_continuity(
                    plan=plan8, batch=b8_input, anchor_cold=bad_anchor, shard_colds=b8_ver["shard_cold_verifies"]
                )
                raise RuntimeError("tampered anchor totals unexpectedly passed continuity!")
            except ValueError as e:
                cases.append({"case": "tampered_anchor_totals", "rejected": True, "error_excerpt": str(e)})

        # 12. Over-budget admission check (>6 GiB host RAM / >12 GiB VRAM) fails closed
        for label, kwargs in [
            (
                "admission_exceeds_6gib_host_ram",
                dict(memory_mib=2048, parallel=4, verify_parallel=1, total_memory_mib=6144, reserve_memory_mib=1024, available_bytes=16 << 30),
            ),
            (
                "admission_exceeds_vram_budget",
                dict(memory_mib=2048, parallel=1, verify_parallel=1, total_memory_mib=6144, reserve_memory_mib=1024, available_bytes=16 << 30, gpu_vram_mib=12288, gpu_parallel=1, reserve_vram_mib=1024, free_vram_mib=12000),
            ),
        ]:
            try:
                wps.admit_whir_budget(**kwargs)
                raise RuntimeError(f"{label} unexpectedly admitted!")
            except ValueError as e:
                cases.append({"case": label, "rejected": True, "error_excerpt": str(e)})

    report = {
        "schema": "whir-gpu-zoo-01/negative-and-failure-receipts/v1",
        "all_negative_controls_rejected": all(c["rejected"] for c in cases),
        "total_negative_controls": len(cases),
        "cases": cases,
    }
    out_path = work_root / "negative_suite_receipt.json"
    wps._atomic_write_json(out_path, report)
    print(json.dumps(report, indent=2))
    return 0 if report["all_negative_controls_rejected"] else 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-manifest")
    p_init.add_argument("--out", required=True)

    def add_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--manifest", required=True)
        sp.add_argument("--work-root", required=True)
        sp.add_argument("--key-cache", required=True)
        sp.add_argument("--cpu-bin", required=True)
        sp.add_argument("--gpu-bin", required=True)
        sp.add_argument("--total-memory-mib", type=int, default=6144)
        sp.add_argument("--per-worker-memory-mib", type=int, default=2048)
        sp.add_argument("--vram-cap-mib", type=int, default=12288)
        sp.add_argument("--reserve-vram-mib", type=int, default=1024)

    p_a = sub.add_parser("run-stage-a")
    add_common(p_a)
    p_a.add_argument("--threads", type=int, default=4)

    p_cal = sub.add_parser("calibrate-concurrency")
    p_cal.add_argument("--work-root", required=True)
    p_cal.add_argument("--key-cache", required=True)
    p_cal.add_argument("--cpu-bin", required=True)
    p_cal.add_argument("--gpu-bin", required=True)
    p_cal.add_argument("--total-memory-mib", type=int, default=6144)
    p_cal.add_argument("--vram-cap-mib", type=int, default=12288)
    p_cal.add_argument("--reserve-vram-mib", type=int, default=1024)

    p_b = sub.add_parser("run-stage-b")
    add_common(p_b)
    p_b.add_argument("--parallel", type=int, default=None)
    p_b.add_argument("--threads", type=int, default=None)

    p_m = sub.add_parser("run-experimental-micro")
    add_common(p_m)

    p_n = sub.add_parser("run-negative-suite")
    p_n.add_argument("--work-root", required=True)
    p_n.add_argument("--key-cache", required=True)
    p_n.add_argument("--cpu-bin", required=True)
    p_n.add_argument("--gpu-bin", required=True)

    ns = p.parse_args(argv)
    if ns.cmd == "init-manifest":
        return cmd_init_manifest(ns)
    if ns.cmd == "run-stage-a":
        return cmd_run_stage_a(ns)
    if ns.cmd == "calibrate-concurrency":
        return cmd_calibrate_concurrency(ns)
    if ns.cmd == "run-stage-b":
        return cmd_run_stage_b(ns)
    if ns.cmd == "run-experimental-micro":
        return cmd_run_experimental_micro(ns)
    if ns.cmd == "run-negative-suite":
        return cmd_run_negative_suite(ns)
    raise ValueError(ns.cmd)


if __name__ == "__main__":
    raise SystemExit(main())
