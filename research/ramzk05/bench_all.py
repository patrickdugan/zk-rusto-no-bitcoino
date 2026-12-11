#!/usr/bin/env python3
"""Orchestrate reproducible RAMZK-05 CPU and RTX 5080 CUDA GPU benchmark sweeps."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
WORKLOAD = ROOT / "fixtures" / "regtest_batch_workload.json"
RESULTS = ROOT / "results"


def run_cmd(cmd: list[str], extra_env: dict[str, str] | None = None):
    env = {**os.environ, "RAYON_NUM_THREADS": os.environ.get("RAYON_NUM_THREADS", "4")}
    if extra_env:
        env.update(extra_env)
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, env=env, check=True)


def run_zeta_sweep(cpu_bin: Path, gpu_bin: Path, vram_cap_mib: int):
    out_dir = RESULTS / "zeta_koalabear"
    out_dir.mkdir(parents=True, exist_ok=True)
    art_base = Path("/tmp/ramzk05-artifacts/zeta")
    art_base.mkdir(parents=True, exist_ok=True)

    # Dimensions 4, 8, 16, 32, 64: full paired matrix across full-zk-cpu, spark-cpu, spark-gpu (3 reps each!).
    for n in (4, 8, 16, 32, 64):
        reps_zk = 3
        reps_sp = 3
        for mode in ("direct", "field", "crt"):
            art = art_base / f"n{n}_{mode}"
            run_cmd([
                str(cpu_bin), "zeta-koalabear",
                "--dimension", str(n), "--mode", mode, "--backend", "full-zk-cpu",
                "--reps", str(reps_zk), "--spc2",
                "--output", str(out_dir / f"zeta_n{n}_{mode}_full_zk_cpu.json"),
            ])
            run_cmd([
                str(cpu_bin), "zeta-koalabear",
                "--dimension", str(n), "--mode", mode, "--backend", "spark-cpu",
                "--reps", str(reps_sp), "--artifact-dir", str(art),
                "--output", str(out_dir / f"zeta_n{n}_{mode}_spark_cpu.json"),
            ])
            run_cmd([
                str(gpu_bin), "zeta-koalabear",
                "--dimension", str(n), "--mode", mode, "--backend", "spark-gpu",
                "--reps", str(reps_sp), "--vk", str(art / "spark_vk.bin"),
                "--artifact-dir", str(art), "--vram-cap-mib", str(vram_cap_mib),
                "--output", str(out_dir / f"zeta_n{n}_{mode}_spark_gpu.json"),
            ])
            if n == 64:
                run_cmd([
                    str(cpu_bin), "verify-cold-cpu",
                    "--vk", str(art / "spark_vk.bin"),
                    "--proof", str(art / "spark_gpu_proof.bin"),
                    "--public-inputs", str(art / "spark_public_inputs.bin"),
                    "--output", str(out_dir / f"zeta_n{n}_{mode}_cold_cpu_verify_gpu.json"),
                ], extra_env={"CUDA_VISIBLE_DEVICES": ""})

    # Dimension 128: crt (~2.1M cons, 2^22) and field (~2.95M cons, 2^22) proved live on Full-ZK CPU + SPARK CPU/GPU;
    # direct (~8.65M cons, 2^24) checked for exact R1CS accounting & satisfaction (avoids OOM on 19 GiB host).
    for mode in ("crt", "field"):
        art = art_base / f"n128_{mode}"
        run_cmd([
            str(cpu_bin), "zeta-koalabear",
            "--dimension", "128", "--mode", mode, "--backend", "full-zk-cpu",
            "--reps", "1", "--spc2",
            "--output", str(out_dir / f"zeta_n128_{mode}_full_zk_cpu.json"),
        ])
        run_cmd([
            str(cpu_bin), "zeta-koalabear",
            "--dimension", "128", "--mode", mode, "--backend", "spark-cpu",
            "--reps", "1", "--artifact-dir", str(art),
            "--output", str(out_dir / f"zeta_n128_{mode}_spark_cpu.json"),
        ])
        run_cmd([
            str(gpu_bin), "zeta-koalabear",
            "--dimension", "128", "--mode", mode, "--backend", "spark-gpu",
            "--reps", "3", "--vk", str(art / "spark_vk.bin"),
            "--artifact-dir", str(art), "--vram-cap-mib", str(vram_cap_mib),
            "--output", str(out_dir / f"zeta_n128_{mode}_spark_gpu.json"),
        ])
        run_cmd([
            str(cpu_bin), "verify-cold-cpu",
            "--vk", str(art / "spark_vk.bin"),
            "--proof", str(art / "spark_gpu_proof.bin"),
            "--public-inputs", str(art / "spark_public_inputs.bin"),
            "--output", str(out_dir / f"zeta_n128_{mode}_cold_cpu_verify_gpu.json"),
        ], extra_env={"CUDA_VISIBLE_DEVICES": ""})

    run_cmd([
        str(cpu_bin), "zeta-koalabear",
        "--dimension", "128", "--mode", "direct", "--backend", "accounting-only",
        "--output", str(out_dir / "zeta_n128_direct_accounting.json"),
    ])


def run_batch_payment_sweep(cpu_bin: Path, gpu_bin: Path, vram_cap_mib: int, phase: str):
    out_dir = RESULTS / "batch_payments"
    out_dir.mkdir(parents=True, exist_ok=True)
    art_base = Path("/tmp/ramzk05-artifacts/payments")
    art_base.mkdir(parents=True, exist_ok=True)

    def run_case(topo: str, b: int, strat: str, reps_zk: int, reps_cpu: int, reps_gpu: int, do_cold: bool):
        tag = f"{topo}_b{b}_{strat}"
        art = art_base / tag
        if reps_zk > 0:
            run_cmd([
                str(cpu_bin), "batch-payment",
                "--workload", str(WORKLOAD), "--topology", topo,
                "--batch-size", str(b), "--strategy", strat, "--mode", "full-zk-cpu",
                "--reps", str(reps_zk), "--spc2",
                "--output", str(out_dir / f"{tag}_full_zk_cpu.json"),
            ])
        if reps_cpu > 0:
            run_cmd([
                str(cpu_bin), "batch-payment",
                "--workload", str(WORKLOAD), "--topology", topo,
                "--batch-size", str(b), "--strategy", strat, "--mode", "spark-cpu",
                "--reps", str(reps_cpu), "--artifact-dir", str(art),
                "--output", str(out_dir / f"{tag}_spark_cpu.json"),
            ])
        if reps_gpu > 0:
            vk_args = ["--vk", str(art / "spark_vk.bin")] if reps_cpu > 0 else []
            run_cmd([
                str(gpu_bin), "batch-payment",
                "--workload", str(WORKLOAD), "--topology", topo,
                "--batch-size", str(b), "--strategy", strat, "--mode", "spark-gpu",
                "--reps", str(reps_gpu), *vk_args,
                "--artifact-dir", str(art), "--vram-cap-mib", str(vram_cap_mib),
                "--output", str(out_dir / f"{tag}_spark_gpu.json"),
            ])
        if do_cold:
            run_cmd([
                str(cpu_bin), "verify-cold-cpu",
                "--vk", str(art / "spark_vk.bin"),
                "--proof", str(art / "spark_gpu_proof.bin"),
                "--public-inputs", str(art / "spark_public_inputs.bin"),
                "--output", str(out_dir / f"{tag}_cold_cpu_verify_gpu.json"),
            ], extra_env={"CUDA_VISIBLE_DEVICES": ""})

    if phase in ("small", "all"):
        # 1. Exact RAMZK-04 depth-4 baseline (multi_block B=1 single -> 604,530 cons) + same_block B=1 (depth 6)
        run_case("multi_block", 1, "single", 3, 3, 3, True)
        run_case("same_block", 1, "single", 3, 3, 3, False)

        # 2. Same-block B=2 and B=4 (all 3 strategies on identical B=4 workload!)
        run_case("same_block", 2, "shared_merkle_multiproof", 3, 3, 3, False)
        run_case("same_block", 4, "shared_merkle_multiproof", 3, 3, 3, True)
        run_case("same_block", 4, "shared_header", 1, 1, 3, False)
        run_case("same_block", 4, "combined_naive", 1, 1, 3, False)

        # 3. Same-block B=8 multiproof
        run_case("same_block", 8, "shared_merkle_multiproof", 1, 1, 3, True)

        # 4. Multi-block B=2, 4, 8 multiproof (plus B=8 shared_header comparison)
        run_case("multi_block", 2, "shared_merkle_multiproof", 3, 3, 3, False)
        run_case("multi_block", 4, "shared_merkle_multiproof", 1, 1, 3, False)
        run_case("multi_block", 8, "shared_merkle_multiproof", 1, 1, 3, True)
        run_case("multi_block", 8, "shared_header", 1, 1, 1, False)

    if phase in ("large", "all"):
        # 5. Large batches B=16 and B=32 (Full-ZK CPU + SPARK GPU + cold pure-CPU verify!)
        run_case("same_block", 16, "shared_merkle_multiproof", 1, 1, 3, True)
        run_case("multi_block", 16, "shared_merkle_multiproof", 1, 0, 1, True)
        run_case("same_block", 32, "shared_merkle_multiproof", 1, 0, 1, True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cpu-bin", type=Path, default=Path("/tmp/ramzk05-cpu-target/release/ramzk05-whir-batch"))
    parser.add_argument("--gpu-bin", type=Path, default=Path("/tmp/ramzk05-gpu-target/release/ramzk05-whir-batch"))
    parser.add_argument("--vram-cap-mib", type=int, default=8192)
    parser.add_argument("--suite", choices=("zeta", "payments-small", "payments-large", "all"), required=True)
    args = parser.parse_args()

    if args.suite in ("zeta", "all"):
        run_zeta_sweep(args.cpu_bin, args.gpu_bin, args.vram_cap_mib)
    if args.suite in ("payments-small", "all"):
        run_batch_payment_sweep(args.cpu_bin, args.gpu_bin, args.vram_cap_mib, "small")
    if args.suite in ("payments-large", "all"):
        run_batch_payment_sweep(args.cpu_bin, args.gpu_bin, args.vram_cap_mib, "large")


if __name__ == "__main__":
    main()
