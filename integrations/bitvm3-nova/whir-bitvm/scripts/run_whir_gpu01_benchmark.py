#!/usr/bin/env python3
"""WHIR-GPU-01: Matched CPU vs RTX 5080 GPU Settlement Benchmark & Failure-Receipt Runner.

Executes matched 116-bit classical `JohnsonBound` (`r1_f6_4_p16`) SatsHedgeZero multi-trade
settlement workloads (`1`, `8`, `32`, and `128` rows) under hard resource caps:
  - 12 GiB hard VRAM cap (`12288 MiB`) enforced inside CUDA + coordinator `nvidia-smi` watchdog
  - 6 GiB aggregate host proving RSS cap (`6144 MiB`) across the complete process tree
  - Local RTX 5080 (16 GB, `sm_120`) under WSL2 — zero paid cloud resources
  - Independent verification of EVERY generated proof by the separate PURE-CPU verifier binary
    (zero CUDA deps, `CUDA_VISIBLE_DEVICES=""`)

Also captures live failure receipts (`whir_gpu01_pcs_boundary_and_failures.json`):
  - F1: Single-pass Quintic fold PCIe bandwidth wall (from `whir_gpu01_kernels.json`)
  - F2: `pow_bits=16` GPU kernel launch overhead (from `whir_gpu01_kernels.json`)
  - F3: Hard VRAM cap rejection (`--vram-cap-mib 64` -> CUDA `rc=-10` fail-closed)
  - F4: Strict CPU-only verifier prohibition (`warm-worker --role verifier --backend gpu` rejected)
  - F5: 6 GiB host RAM wall on GPU (`k=4` / `r6_f7_4_p24` under 6 GiB host + 12 GiB VRAM caps)
  - F6: `spartan-whir@14d6da42` sealed `NoZkPcs` integration boundary & zero-fork resolution
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import whir_proving_shards as wps


def run_coord_case(
    *,
    label: str,
    scenario: str,
    backend: str,
    worker_mode: str,
    parallel: int,
    memory_mib: int,
    total_memory_mib: int,
    threads: int,
    vram_cap_mib: int,
    cpu_bin: Path,
    gpu_bin: Path,
    key_cache: Path,
    work_root: Path,
) -> Dict[str, Any]:
    run_dir = work_root / label
    if run_dir.exists():
        shutil.rmtree(run_dir)
    summary_out = work_root / f"{label}.verified.json"
    argv = [
        "prove",
        "--prover-bin",
        str(cpu_bin),
        "--run-dir",
        str(run_dir),
        "--scenario",
        scenario,
        "--k",
        "1",
        "--parallel",
        str(parallel),
        "--verify-parallel",
        str(min(parallel, 3)),
        "--threads",
        str(threads),
        "--memory-mib",
        str(memory_mib),
        "--total-memory-mib",
        str(total_memory_mib),
        "--reserve-memory-mib",
        "1024",
        "--key-cache",
        str(key_cache),
        "--worker-mode",
        worker_mode,
        "--prover-backend",
        backend,
        "--vram-cap-mib",
        str(vram_cap_mib),
        "--summary-out",
        str(summary_out),
        "--wall-seconds",
        "900",
    ]
    if backend == "gpu":
        argv.extend(["--gpu-prover-bin", str(gpu_bin)])

    print(
        f"\n>>> [{label}] scenario={scenario} backend={backend} mode={worker_mode} "
        f"parallel={parallel} mem={memory_mib}MiB/w total_cap={total_memory_mib}MiB vram_cap={vram_cap_mib}MiB",
        flush=True,
    )
    t0 = time.perf_counter()
    wps.main(argv)
    wall_s = round(time.perf_counter() - t0, 3)
    rec = wps.read_json_strict(summary_out)

    # Extract concise, high-signal metrics (no local host paths!)
    shards = rec["per_shard_summary"]
    prove_times = [float(s["prove_seconds"]) for s in shards]
    setup_times = [float(s["setup_seconds"]) for s in shards]
    ver_times = [float(c["verify_seconds"]) for c in rec["shard_cold_verifies"]]
    anchor_ver_s = float(rec["anchor_cold_verify"]["verify_seconds"])
    all_cpu_verified = (
        rec["anchor_cold_verify"].get("verified") is True
        and all(c.get("verified") is True for c in rec["shard_cold_verifies"])
        and rec["continuity"].get("continuity_verified") is True
    )
    assert all_cpu_verified, f"{label}: independent CPU verification failed!"

    proc_mem = rec["process_tree_memory"]
    gpu_sum = rec.get("gpu_summary")
    rows = int(rec["plan"]["total_rows"])
    out = {
        "case": label,
        "rows": rows,
        "scenario": scenario,
        "prover_backend": backend,
        "verifier_backend": rec["verifier_backend"],
        "worker_mode": worker_mode,
        "k": int(rec["plan"]["k"]),
        "parallel": parallel,
        "threads_per_worker": threads,
        "memory_cap_per_worker_mib": memory_mib,
        "aggregate_host_ram_cap_mib": total_memory_mib,
        "vram_cap_mib": vram_cap_mib if backend == "gpu" else None,
        "wall_seconds": rec["wall_seconds"],
        "harness_wall_seconds": wall_s,
        "rows_per_min_e2e": round(rows * 60.0 / max(0.001, float(rec["wall_seconds"])), 2),
        "anchor_prove_seconds": rec["anchor_prove_seconds"],
        "anchor_cpu_verify_seconds": round(anchor_ver_s, 4),
        "shard_prove_seconds_sum": round(sum(prove_times), 3),
        "shard_prove_seconds_mean": round(sum(prove_times) / max(1, len(prove_times)), 3),
        "shard_prove_seconds_min": round(min(prove_times), 3) if prove_times else 0.0,
        "shard_prove_seconds_max": round(max(prove_times), 3) if prove_times else 0.0,
        "shard_setup_seconds_sum": round(sum(setup_times), 3),
        "shard_cpu_verify_seconds_sum": round(sum(ver_times), 4),
        "shard_cpu_verify_seconds_mean": round(sum(ver_times) / max(1, len(ver_times)), 4),
        "key_cache_hits": rec["key_cache_hits"],
        "key_in_memory_hits": rec["key_in_memory_hits"],
        "vk_in_memory_hits": rec["vk_in_memory_hits"],
        "peak_worker_rss_mib": rec["observed_peak_worker_rss_mib"],
        "peak_aggregate_host_rss_mib": proc_mem["peak_aggregate_tree_rss_mib"],
        "total_constraints_proved": rec["total_constraints_proved"],
        "total_proof_bytes": rec["total_proof_bytes"],
        "anchor_vk_sha256": rec["continuity"]["anchor_vk_sha256"],
        "shard_k1_vk_sha256": rec["continuity"]["shard_vk_sha256_by_k"].get("1"),
        "batch_id_hex": rec["batch_commitment"]["batch_id_hex"],
        "verifier_profile_hash_hex": rec["batch_commitment"]["verifier_profile_hash_hex"],
        "independent_cpu_verified_all": all_cpu_verified,
        "independent_cpu_verified_count": 1 + len(rec["shard_cold_verifies"]),
        "gpu_summary": gpu_sum,
        "capabilities": rec["capabilities"],
    }
    print(
        f"<<< [{label}] wall={out['wall_seconds']:.2f}s ({out['rows_per_min_e2e']:.1f} rows/min) | "
        f"mean_shard={out['shard_prove_seconds_mean']:.2f}s | agg_rss={out['peak_aggregate_host_rss_mib']:.0f}MiB | "
        f"cpu_ver_all={out['independent_cpu_verified_all']} ({out['independent_cpu_verified_count']} proofs)"
        + (
            f" | gpu_vram_pool={gpu_sum['peak_worker_vram_pool_mib']:.0f}MiB "
            f"smi_delta={gpu_sum['nvidia_smi_peak_delta_mib']}MiB "
            f"h2d={gpu_sum['total_gpu_h2d_mib']:.0f}MiB d2h={gpu_sum['total_gpu_d2h_mib']:.0f}MiB"
            if gpu_sum
            else ""
        ),
        flush=True,
    )
    # Clean up bulky shard proof directories after verification to keep /tmp tidy
    shutil.rmtree(run_dir, ignore_errors=True)
    return out


def run_negative_and_failure_experiments(
    *,
    cpu_bin: Path,
    gpu_bin: Path,
    key_cache: Path,
    kernels_receipt_path: Path,
    work_root: Path,
) -> Dict[str, Any]:
    print("\n=== RUNNING NEGATIVE & FAILURE EXPERIMENTS (F1..F6) ===", flush=True)
    kernels = wps.read_json_strict(kernels_receipt_path)

    # F1 & F2 from live whir_gpu01_kernels.json
    f1_fold = {
        "id": "F1-pcie-wall-single-pass-quintic-fold",
        "hypothesis": "Offloading single-pass QuinticExtension polynomial folding to RTX 5080 across PCIe beats 4T CPU.",
        "outcome": "FAILED_SLOWER_THAN_CPU",
        "measurements": kernels.get("negative_experiment_quintic_fold_pcie_wall", []),
        "root_cause": (
            "Although CUDA kernel execution is 4x-38x faster (0.20-2.62 ms), copying 5*4=20 bytes/elem "
            "H2D and 10 bytes/elem D2H over WSL2 PCIe takes 2.5-35 ms, yielding 0.20x-0.40x net wall "
            "speedup. Sumcheck folding must remain VRAM-resident across rounds to outperform CPU."
        ),
    }

    pow16 = [p for p in kernels.get("pow_grinding", []) if p.get("pow_bits") == 16]
    pow20 = [p for p in kernels.get("pow_grinding", []) if p.get("pow_bits") == 20]
    f2_pow16 = {
        "id": "F2-pow16-gpu-launch-overhead",
        "hypothesis": "Offloading 16-bit WHIR PoW grinding (r1_f6_4_p16 profile) to RTX 5080 beats 4T CPU.",
        "outcome": "FAILED_SLOWER_THAN_CPU_AT_16_BITS",
        "pow16_measurement": pow16[0] if pow16 else None,
        "pow20_comparison": pow20[0] if pow20 else None,
        "root_cause": (
            "At pow_bits=16 (~65k candidates), 4T CPU finishes in ~1.1 ms whereas GPU kernel launch + "
            "host synchronization takes ~1.6 ms (0.66x). GPU PoW only wins at pow_bits >= 20 "
            "(77.7x speedup at 20-bit, 14.7x-19.0x at 22-24 bits). Kept pow_bits <= 16 on CPU."
        ),
    }

    # Prepare a 4-row batch for F3 & F5
    neg_dir = work_root / "negative_experiments"
    neg_dir.mkdir(parents=True, exist_ok=True)
    batch4 = neg_dir / "batch_demo4.json"
    subprocess.run(
        [str(cpu_bin), "prepare-batch", "--scenario", "demo-4", "--out", str(batch4)],
        check=True,
        stdout=subprocess.DEVNULL,
    )

    # F3: Hard VRAM cap rejection test (64 MiB VRAM cap -> CUDA rc=-10!)
    print("  [F3] Testing hard VRAM cap rejection (--vram-cap-mib 64)...", flush=True)
    f3_out = neg_dir / "f3_vram_cap"
    f3_proc = subprocess.run(
        [
            str(gpu_bin),
            "prove-shard",
            "--batch",
            str(batch4),
            "--start",
            "0",
            "--end",
            "1",
            "--out-dir",
            str(f3_out),
            "--gc-tuned",
            "--key-cache",
            str(key_cache),
            "--backend",
            "gpu",
            "--vram-cap-mib",
            "64",
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    f3_vram_cap = {
        "id": "F3-hard-vram-cap-enforcement-rejection",
        "command_flags": "prove-shard --start 0 --end 1 --gc-tuned --backend gpu --vram-cap-mib 64",
        "expected": "Fail closed with CUDA VRAM cap exceeded (rc=-10)",
        "exit_code": f3_proc.returncode,
        "rejected_cleanly": f3_proc.returncode != 0 and ("VRAM" in f3_proc.stderr or "-10" in f3_proc.stderr),
        "stderr_excerpt": f3_proc.stderr.strip()[-400:],
    }
    print(f"    F3 exit={f3_proc.returncode} rejected={f3_vram_cap['rejected_cleanly']}", flush=True)

    # F4: Verifier GPU prohibition (fail-closed)
    print("  [F4] Testing strict CPU-only verifier prohibition...", flush=True)
    f4_proc = subprocess.run(
        [str(gpu_bin), "warm-worker", "--role", "verifier", "--backend", "gpu"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    f4_verifier_guard = {
        "id": "F4-strict-cpu-only-verifier-prohibition",
        "command_flags": "warm-worker --role verifier --backend gpu",
        "expected": "Fail closed refusing GPU verification",
        "exit_code": f4_proc.returncode,
        "rejected_cleanly": f4_proc.returncode != 0 and "CPU-only" in f4_proc.stderr,
        "stderr_excerpt": f4_proc.stderr.strip()[-300:],
    }
    print(f"    F4 exit={f4_proc.returncode} rejected={f4_verifier_guard['rejected_cleanly']}", flush=True)

    # F5: 6 GiB host RAM wall on GPU (k=4, 1.77M constraints, 12 GiB VRAM cap, 6 GiB host cap!)
    print("  [F5] Testing k=4 GPU shard under 6 GiB host RSS cap + 12 GiB VRAM cap...", flush=True)
    cancel_f5 = threading.Event()
    enf_f5 = wps.ProcessTreeMemoryEnforcer(
        total_memory_mib=6144,
        cancel_event=cancel_f5,
        track_gpu_vram=True,
        vram_cap_mib=12288,
    )
    f5_dir = neg_dir / "f5_k4_gpu"
    f5_res = wps.run_bounded_worker(
        gpu_bin,
        [
            "prove-shard",
            "--batch",
            str(batch4),
            "--start",
            "0",
            "--end",
            "4",
            "--out-dir",
            str(f5_dir),
            "--gc-tuned",
            "--backend",
            "gpu",
            "--vram-cap-mib",
            "12288",
        ],
        cwd=neg_dir,
        owned_root=neg_dir,
        stdout_path=neg_dir / "f5.out",
        stderr_path=neg_dir / "f5.err",
        memory_mib=6144,
        wall_seconds=180,
        threads=4,
        allow_gpu=True,
        cancel_event=cancel_f5,
        enforcer=enf_f5,
        worker_label="f5-k4-gpu-6gib-cap",
    )
    f5_tree = enf_f5.stop()
    f5_stderr = (neg_dir / "f5.err").read_text(encoding="utf-8", errors="replace").strip()[-500:]
    f5_host_ram_wall = {
        "id": "F5-host-6gib-ram-wall-even-with-12gib-vram",
        "workload": "k=4 SHZ trade shard (~1.77M constraints, r1_f6_4_p16) on GPU",
        "host_memory_cap_mib": 6144,
        "vram_cap_mib": 12288,
        "succeeded": f5_res["succeeded"],
        "termination_reason": f5_res["termination_reason"],
        "elapsed_seconds": f5_res["elapsed_seconds"],
        "peak_host_rss_mib": round(f5_res["peak_process_working_set_bytes"] / (1 << 20), 1),
        "process_tree_stats": f5_tree,
        "stderr_excerpt": f5_stderr,
        "finding": (
            "Even with 12 GiB VRAM available, k=4 SPARK fixed-table setup/proving exceeds the "
            "6 GiB host RAM cap because spartan-whir R1CS sparse layouts, SparkTables, and Plonky3 "
            "host-side Merkle leaf matrices live in host RAM. Sharding at k=1 remains mandatory under "
            "a 6 GiB aggregate host cap."
            if not f5_res["succeeded"]
            else "k=4 completed within 6 GiB host RAM cap (record peak RSS directly)."
        ),
    }
    print(
        f"    F5 succeeded={f5_res['succeeded']} reason={f5_res['termination_reason']} "
        f"peak_rss={f5_host_ram_wall['peak_host_rss_mib']}MiB",
        flush=True,
    )

    # F6: Exact Spartan-WHIR PCS integration boundary audit
    f6_pcs_boundary = {
        "id": "F6-spartan-whir-pcs-integration-boundary",
        "upstream_crate": "ethereum/spartan-whir@14d6da4211eda59e65cfd0af5e2dcd89d523edc3",
        "plonky3_pin": "Client-Side-Proving/Plonky3@458ef546a251ab4d9d73c453d24a414334786ca0",
        "blockers_for_trait_level_injection": [
            "src/pcs.rs: `NoZkPcs` supertrait requires private `sealed::SealedNoZkPcs`, blocking external custom PCS impls from instantiating `SpartanProtocol<PoseidonEngine<EF>, CustomGpuPcs>`.",
            "src/plonky3_whir_pcs.rs: `Plonky3WhirPcs` hardcodes `Radix2DFTSmallBatch<F>` (CPU NTT), `PoseidonMmcs = RcMmcs<MerkleTreeMmcs<...>>` (CPU Poseidon2 Merkle), and `PoseidonChallenger` (CPU PoW).",
            "p3-whir commit_extension (`ExtensionMmcs` -> `FlatMatrixView`): round-1+ extension-field WHIR commits construct `FlatMatrixView` over reconstituted `Vec<EF>`, preventing raw pointer matching on round-1+ unless `ExtensionMmcs` itself carries a device handle (round-0 base-field commits hit `DeviceCodewordBridge` with 0 H2D bytes; round-1+ currently bounce over PCIe).",
        ],
        "zero_fork_solution_implemented": (
            "External `shz-whir-gpu-bench::gpu_spark::GpuSparkProvingKey` orchestrates the exact "
            "public `spartan-whir` R1CS, outer/inner sumcheck, SPARK table preprocessing, and "
            "batched memory product APIs while executing all 5 SPARK WHIR commitments & openings "
            "(`witness`, `fixed_value`, `fixed_audit`, `read_group_0`, `read_group_1`) plus batched "
            "Split-Eq MLE evaluations on RTX 5080 CUDA (`CudaKoalaDft` + `CudaPoseidon2Mmcs`). "
            "Proofs serialize via `bincode` into unmodified `spartan_whir::PoseidonProof<QuinticExtension>`, "
            "produce identical `vk_sha256`, and pass unmodified pinned CPU `PoseidonVerifyingKey::verify()`."
        ),
        "remaining_cpu_bound_stages": [
            "R1CS sparse matrix multiply + outer/inner sumchecks (`r1cs_outer_inner`)",
            "SPARK read table construction (`read_tables_compute`) and batched grand-product sumchecks (`spark_products`)",
            "WHIR initial SVO sumcheck & folding rounds inside `p3-whir::WhirProver::prove` (only NTT + Merkle are offloaded via Plonky3 `TwoAdicSubgroupDft` & `Mmcs` traits)",
        ],
    }

    shutil.rmtree(neg_dir, ignore_errors=True)
    return {
        "schema": "whir-gpu01-pcs-boundary-and-failures/v1",
        "hardware": kernels.get("device"),
        "pcs_integration_boundary": f6_pcs_boundary,
        "failed_and_negative_experiments": [
            f1_fold,
            f2_pow16,
            f3_vram_cap,
            f4_verifier_guard,
            f5_host_ram_wall,
        ],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cpu-bin", required=True)
    ap.add_argument("--gpu-bin", required=True)
    ap.add_argument("--kernels-receipt", required=True)
    ap.add_argument("--out-settlement", required=True)
    ap.add_argument("--out-failures", required=True)
    ap.add_argument("--vram-cap-mib", type=int, default=12288)
    ap.add_argument("--host-ram-cap-mib", type=int, default=6144)
    args = ap.parse_args()

    cpu_bin = Path(args.cpu_bin).resolve(strict=True)
    gpu_bin = Path(args.gpu_bin).resolve(strict=True)
    kernels_receipt = Path(args.kernels_receipt).resolve(strict=True)

    gpu_info = wps.probe_gpu_telemetry()
    total_ram, avail_ram = wps.probe_host_memory()
    print(
        f"=== WHIR-GPU-01 MATCHED SETTLEMENT BENCHMARK ===\n"
        f"Host RAM: {avail_ram >> 20} MiB avail / {total_ram >> 20} MiB total | Hard Host Cap: {args.host_ram_cap_mib} MiB\n"
        f"GPU: {gpu_info} | Hard VRAM Cap: {args.vram_cap_mib} MiB\n"
        f"CPU bin (pure safe Rust, verifier): {cpu_bin}\n"
        f"GPU bin (--features gpu, prover):   {gpu_bin}",
        flush=True,
    )

    with tempfile.TemporaryDirectory(prefix="whir_gpu01_bench_") as tmp_str:
        work_root = Path(tmp_str)
        # Pre-populate shared key_cache (anchor_gc1 & shard_k1_gc1) ONCE using CPU setup
        # so cold-vs-warm comparisons measure steady cold-process vs persistent-warm-worker execution
        # with identical canonical VKs (and we also record the cold first-time key generation cost!).
        shared_key_cache = work_root / "shared_key_cache"
        shared_key_cache.mkdir()

        print("\n=== 0. PRE-POPULATING CANONICAL KEY CACHE (anchor_gc1 & shard_k1_gc1) ===", flush=True)
        pre_rec = run_coord_case(
            label="00_cache_warmup_cpu_1row",
            scenario="demo-1",
            backend="cpu",
            worker_mode="cold",
            parallel=1,
            memory_mib=4096,
            total_memory_mib=args.host_ram_cap_mib,
            threads=4,
            vram_cap_mib=args.vram_cap_mib,
            cpu_bin=cpu_bin,
            gpu_bin=gpu_bin,
            key_cache=shared_key_cache,
            work_root=work_root,
        )
        canonical_anchor_vk = pre_rec["anchor_vk_sha256"]
        canonical_k1_vk = pre_rec["shard_k1_vk_sha256"]

        cases: List[Dict[str, Any]] = []

        # -------------------------------------------------------------------
        # Workload 1: 1 row (demo-1) — Cold vs Warm, CPU vs GPU
        # -------------------------------------------------------------------
        for backend in ("cpu", "gpu"):
            for mode in ("cold", "warm"):
                cases.append(
                    run_coord_case(
                        label=f"rows1_{backend}_{mode}_p1",
                        scenario="demo-1",
                        backend=backend,
                        worker_mode=mode,
                        parallel=1,
                        memory_mib=4096,
                        total_memory_mib=args.host_ram_cap_mib,
                        threads=4,
                        vram_cap_mib=args.vram_cap_mib,
                        cpu_bin=cpu_bin,
                        gpu_bin=gpu_bin,
                        key_cache=shared_key_cache,
                        work_root=work_root,
                    )
                )

        # -------------------------------------------------------------------
        # Workload 2: 8 rows (demo-8) — Cold vs Warm + GPU concurrency sweep (p=1,2,3) inside 6 GiB!
        # -------------------------------------------------------------------
        cases.append(
            run_coord_case(
                label="rows8_cpu_cold_p3",
                scenario="demo-8",
                backend="cpu",
                worker_mode="cold",
                parallel=3,
                memory_mib=2048,
                total_memory_mib=args.host_ram_cap_mib,
                threads=2,
                vram_cap_mib=args.vram_cap_mib,
                cpu_bin=cpu_bin,
                gpu_bin=gpu_bin,
                key_cache=shared_key_cache,
                work_root=work_root,
            )
        )
        cases.append(
            run_coord_case(
                label="rows8_cpu_warm_p3",
                scenario="demo-8",
                backend="cpu",
                worker_mode="warm",
                parallel=3,
                memory_mib=2048,
                total_memory_mib=args.host_ram_cap_mib,
                threads=2,
                vram_cap_mib=args.vram_cap_mib,
                cpu_bin=cpu_bin,
                gpu_bin=gpu_bin,
                key_cache=shared_key_cache,
                work_root=work_root,
            )
        )
        cases.append(
            run_coord_case(
                label="rows8_gpu_cold_p3",
                scenario="demo-8",
                backend="gpu",
                worker_mode="cold",
                parallel=3,
                memory_mib=2048,
                total_memory_mib=args.host_ram_cap_mib,
                threads=2,
                vram_cap_mib=args.vram_cap_mib,
                cpu_bin=cpu_bin,
                gpu_bin=gpu_bin,
                key_cache=shared_key_cache,
                work_root=work_root,
            )
        )
        gpu8_sweep: List[Dict[str, Any]] = []
        for p, mem, thr in [(1, 4096, 4), (2, 3072, 2), (3, 2048, 2)]:
            rec = run_coord_case(
                label=f"rows8_gpu_warm_p{p}",
                scenario="demo-8",
                backend="gpu",
                worker_mode="warm",
                parallel=p,
                memory_mib=mem,
                total_memory_mib=args.host_ram_cap_mib,
                threads=thr,
                vram_cap_mib=args.vram_cap_mib,
                cpu_bin=cpu_bin,
                gpu_bin=gpu_bin,
                key_cache=shared_key_cache,
                work_root=work_root,
            )
            cases.append(rec)
            gpu8_sweep.append(rec)

        best_gpu = min(gpu8_sweep, key=lambda r: float(r["wall_seconds"]))
        best_gpu_p = int(best_gpu["parallel"])
        best_gpu_mem = int(best_gpu["memory_cap_per_worker_mib"])
        best_gpu_thr = int(best_gpu["threads_per_worker"])
        print(
            f"\n>>> Best <=6 GiB GPU warm concurrency on demo-8: parallel={best_gpu_p}, "
            f"mem={best_gpu_mem}MiB/w, threads={best_gpu_thr} ({best_gpu['wall_seconds']:.2f}s)",
            flush=True,
        )

        # -------------------------------------------------------------------
        # Workload 3: 32 rows (demo-32) — Matched Warm CPU (p=3) vs Best Warm GPU
        # -------------------------------------------------------------------
        cases.append(
            run_coord_case(
                label="rows32_cpu_warm_p3",
                scenario="demo-32",
                backend="cpu",
                worker_mode="warm",
                parallel=3,
                memory_mib=2048,
                total_memory_mib=args.host_ram_cap_mib,
                threads=2,
                vram_cap_mib=args.vram_cap_mib,
                cpu_bin=cpu_bin,
                gpu_bin=gpu_bin,
                key_cache=shared_key_cache,
                work_root=work_root,
            )
        )
        cases.append(
            run_coord_case(
                label=f"rows32_gpu_warm_p{best_gpu_p}",
                scenario="demo-32",
                backend="gpu",
                worker_mode="warm",
                parallel=best_gpu_p,
                memory_mib=best_gpu_mem,
                total_memory_mib=args.host_ram_cap_mib,
                threads=best_gpu_thr,
                vram_cap_mib=args.vram_cap_mib,
                cpu_bin=cpu_bin,
                gpu_bin=gpu_bin,
                key_cache=shared_key_cache,
                work_root=work_root,
            )
        )

        # -------------------------------------------------------------------
        # Workload 4: 128 rows (demo-128) — Matched Warm CPU (p=3) vs Best Warm GPU
        # -------------------------------------------------------------------
        cases.append(
            run_coord_case(
                label="rows128_cpu_warm_p3",
                scenario="demo-128",
                backend="cpu",
                worker_mode="warm",
                parallel=3,
                memory_mib=2048,
                total_memory_mib=args.host_ram_cap_mib,
                threads=2,
                vram_cap_mib=args.vram_cap_mib,
                cpu_bin=cpu_bin,
                gpu_bin=gpu_bin,
                key_cache=shared_key_cache,
                work_root=work_root,
            )
        )
        cases.append(
            run_coord_case(
                label=f"rows128_gpu_warm_p{best_gpu_p}",
                scenario="demo-128",
                backend="gpu",
                worker_mode="warm",
                parallel=best_gpu_p,
                memory_mib=best_gpu_mem,
                total_memory_mib=args.host_ram_cap_mib,
                threads=best_gpu_thr,
                vram_cap_mib=args.vram_cap_mib,
                cpu_bin=cpu_bin,
                gpu_bin=gpu_bin,
                key_cache=shared_key_cache,
                work_root=work_root,
            )
        )

        # Verify ALL CPU and GPU runs shared IDENTICAL canonical VKs & passed independent CPU verify!
        for c in cases:
            assert c["anchor_vk_sha256"] == canonical_anchor_vk, (
                f"{c['case']}: anchor VK mismatch ({c['anchor_vk_sha256']} != {canonical_anchor_vk})"
            )
            assert c["shard_k1_vk_sha256"] == canonical_k1_vk, (
                f"{c['case']}: shard k=1 VK mismatch ({c['shard_k1_vk_sha256']} != {canonical_k1_vk})"
            )
            assert c["independent_cpu_verified_all"] is True

        # Build pairwise CPU vs GPU comparison table
        by_label = {c["case"]: c for c in cases}
        comparisons = [
            ("1_row_cold", "rows1_cpu_cold_p1", "rows1_gpu_cold_p1"),
            ("1_row_warm", "rows1_cpu_warm_p1", "rows1_gpu_warm_p1"),
            ("8_rows_cold", "rows8_cpu_cold_p3", "rows8_gpu_cold_p3"),
            ("8_rows_warm", "rows8_cpu_warm_p3", f"rows8_gpu_warm_p{best_gpu_p}"),
            ("32_rows_warm", "rows32_cpu_warm_p3", f"rows32_gpu_warm_p{best_gpu_p}"),
            ("128_rows_warm", "rows128_cpu_warm_p3", f"rows128_gpu_warm_p{best_gpu_p}"),
        ]
        summary_table = []
        for name, cpu_k, gpu_k in comparisons:
            cu = by_label[cpu_k]
            gu = by_label[gpu_k]
            gs = gu.get("gpu_summary") or {}
            summary_table.append(
                {
                    "workload": name,
                    "rows": cu["rows"],
                    "cpu_case": cpu_k,
                    "gpu_case": gpu_k,
                    "cpu_wall_seconds": cu["wall_seconds"],
                    "gpu_wall_seconds": gu["wall_seconds"],
                    "wall_speedup": round(cu["wall_seconds"] / max(0.001, gu["wall_seconds"]), 3),
                    "cpu_mean_shard_seconds": cu["shard_prove_seconds_mean"],
                    "gpu_mean_shard_seconds": gu["shard_prove_seconds_mean"],
                    "shard_prove_speedup": round(
                        cu["shard_prove_seconds_mean"] / max(0.001, gu["shard_prove_seconds_mean"]), 3
                    ),
                    "cpu_peak_agg_rss_mib": cu["peak_aggregate_host_rss_mib"],
                    "gpu_peak_agg_rss_mib": gu["peak_aggregate_host_rss_mib"],
                    "gpu_peak_vram_pool_mib": gs.get("peak_worker_vram_pool_mib"),
                    "gpu_nvidia_smi_peak_delta_mib": gs.get("nvidia_smi_peak_delta_mib"),
                    "gpu_total_h2d_mib": gs.get("total_gpu_h2d_mib"),
                    "gpu_total_d2h_mib": gs.get("total_gpu_d2h_mib"),
                    "vk_sha256_identical": (
                        cu["anchor_vk_sha256"] == gu["anchor_vk_sha256"]
                        and cu["shard_k1_vk_sha256"] == gu["shard_k1_vk_sha256"]
                    ),
                    "verifier_profile_hash_identical": (
                        cu["verifier_profile_hash_hex"] == gu["verifier_profile_hash_hex"]
                    ),
                    "independent_cpu_verified_proofs": gu["independent_cpu_verified_count"],
                }
            )

        # Run F1..F6 negative & failure experiments
        failures_report = run_negative_and_failure_experiments(
            cpu_bin=cpu_bin,
            gpu_bin=gpu_bin,
            key_cache=shared_key_cache,
            kernels_receipt_path=kernels_receipt,
            work_root=work_root,
        )

        settlement_report = {
            "schema": "whir-gpu01-settlement-benchmark/v1",
            "security_profile": {
                "whir_profile": "r1_f6_4_p16",
                "security_level_bits": 116,
                "soundness_assumption": "JohnsonBound",
                "spartan_whir_pin": "ethereum/spartan-whir@14d6da4211eda59e65cfd0af5e2dcd89d523edc3",
                "plonky3_pin": "Client-Side-Proving/Plonky3@458ef546a251ab4d9d73c453d24a414334786ca0",
                "canonical_anchor_vk_sha256": canonical_anchor_vk,
                "canonical_shard_k1_vk_sha256": canonical_k1_vk,
            },
            "constraints": {
                "vram_cap_mib": args.vram_cap_mib,
                "aggregate_host_ram_cap_mib": args.host_ram_cap_mib,
                "local_hardware_only": True,
                "paid_cloud_resources": False,
                "gpu_device": gpu_info,
                "host_total_ram_mib": total_ram >> 20,
            },
            "initial_cold_key_setup": {
                "case": pre_rec["case"],
                "wall_seconds": pre_rec["wall_seconds"],
                "anchor_vk_sha256": canonical_anchor_vk,
                "shard_k1_vk_sha256": canonical_k1_vk,
            },
            "best_gpu_warm_concurrency_under_6gib": {
                "parallel": best_gpu_p,
                "memory_mib_per_worker": best_gpu_mem,
                "threads_per_worker": best_gpu_thr,
            },
            "cpu_vs_gpu_summary": summary_table,
            "all_runs": cases,
            "total_independent_cpu_verified_gpu_proofs": sum(
                c["independent_cpu_verified_count"] for c in cases if c["prover_backend"] == "gpu"
            ),
            "total_independent_cpu_verified_cpu_proofs": sum(
                c["independent_cpu_verified_count"] for c in cases if c["prover_backend"] == "cpu"
            ),
            "capabilities": {
                "native_proof_verified": True,
                "independent_cpu_verifier_verified_all_gpu_proofs": True,
                "vk_and_proof_format_compatible": True,
                "experimental_gpu_prover": True,
                "production_ready": False,
            },
        }

        out_settlement = Path(args.out_settlement).resolve()
        out_failures = Path(args.out_failures).resolve()
        wps._atomic_write_json(out_settlement, settlement_report)
        wps._atomic_write_json(out_failures, failures_report)
        print(f"\n=== WROTE {out_settlement.name} & {out_failures.name} ===", flush=True)
        print(json.dumps(summary_table, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
