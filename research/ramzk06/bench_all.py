#!/usr/bin/env python3
"""RAMZK-06 WSL2 + RTX 5080 benchmark runner covering Objectives A, B, C, and D."""

import argparse
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKLOAD = REPO_ROOT / "research" / "ramzk05" / "fixtures" / "regtest_batch_workload.json"
OUT_ROOT = REPO_ROOT / "research" / "ramzk06" / "results"
STAGE_ROOT = Path(os.environ.get("RAMZK06_STAGE_ROOT", str(Path.home() / ".cache" / "ramzk06-out")))
CPU_BIN = Path(
    os.environ.get(
        "RAMZK06_CPU_BIN",
        str(Path.home() / ".cache" / "ramzk06-cpu-target" / "release" / "ramzk06-whir"),
    )
)
GPU_BIN = Path(
    os.environ.get(
        "RAMZK06_GPU_BIN",
        str(Path.home() / ".cache" / "ramzk06-gpu-target" / "release" / "ramzk06-whir"),
    )
)

SKIP_EXISTING = False
DEFER_COLD_VERIFY = False


def base_env(disable_cuda: bool = False) -> dict:
    env = os.environ.copy()
    env["RAYON_NUM_THREADS"] = env.get("RAYON_NUM_THREADS", "4")
    if disable_cuda:
        env["CUDA_VISIBLE_DEVICES"] = ""
    return env


def want(kind: str, only: str) -> bool:
    return only == "all" or only == kind


def run_step(
    cmd: list[str],
    stage_out: Path,
    final_out: Path,
    disable_cuda: bool = False,
    timeout_s: int = 1800,
) -> dict:
    if SKIP_EXISTING and final_out.exists():
        print(f"=== SKIP existing {final_out.relative_to(REPO_ROOT)}", flush=True)
        return json.loads(final_out.read_text(encoding="utf-8"))
    stage_out.parent.mkdir(parents=True, exist_ok=True)
    final_out.parent.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()
    print(f"\n>>> RUN ({'CPU-COLD' if disable_cuda else 'EXEC'}): {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd, env=base_env(disable_cuda=disable_cuda), timeout=timeout_s)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed rc={proc.returncode}: {' '.join(cmd)}")
    shutil.copy2(stage_out, final_out)
    elapsed = time.monotonic() - t0
    data = json.loads(final_out.read_text(encoding="utf-8"))
    print(f"<<< OK in {elapsed:.1f}s -> {final_out.relative_to(REPO_ROOT)}", flush=True)
    return data


def run_cold_verify(proof_dir: Path, name: str) -> dict | None:
    if DEFER_COLD_VERIFY:
        print(f"=== DEFER cold verify for {name}", flush=True)
        return None
    stage_out = STAGE_ROOT / "cold_verify" / f"{name}.json"
    final_out = OUT_ROOT / "cold_verify" / f"{name}.json"
    cmd = [
        str(CPU_BIN),
        "verify-upstream-cold-cpu",
        "--proof-dir",
        str(proof_dir),
        "--output",
        str(stage_out),
    ]
    return run_step(cmd, stage_out, final_out, disable_cuda=True)


def run_all_pending_cold_verifies():
    p_root = STAGE_ROOT / "proofs"
    if not p_root.exists():
        return
    for pdir in sorted(p_root.iterdir(), key=lambda p: p.name):
        if pdir.is_dir() and (pdir / "proof.bin").exists():
            run_cold_verify(pdir, pdir.name)


def run_suite_memory(vram_cap: int, only: str):
    d = "memory_profile"

    # 1. Paired A/B memory profiles (baseline unstaged vs compact staged) — CPU
    if want("cpu", only):
        for tag, mode, cflag in [
            ("zeta_n64_crt_baseline_unstaged", "full-zk-cpu-baseline", "--baseline-circuit"),
            ("zeta_n64_crt_compact_staged", "full-zk-cpu-staged", "--compact"),
        ]:
            stage_out = STAGE_ROOT / d / f"{tag}.json"
            final_out = OUT_ROOT / d / f"{tag}.json"
            cmd = [
                str(CPU_BIN), "zeta-koalabear",
                "--dim", "64", "--zeta-mode", "crt",
                "--mode", mode, cflag, "--reps", "1",
                "--output", str(stage_out),
            ]
            run_step(cmd, stage_out, final_out, disable_cuda=True)

        for tag, mode, cflag in [
            ("multi_block_b8_baseline_unstaged", "full-zk-cpu-baseline", "--baseline-circuit"),
            ("multi_block_b8_compact_staged", "full-zk-cpu-staged", "--compact"),
        ]:
            stage_out = STAGE_ROOT / d / f"{tag}.json"
            final_out = OUT_ROOT / d / f"{tag}.json"
            cmd = [
                str(CPU_BIN), "batch-payment",
                "--workload", str(WORKLOAD), "--topology", "multi_block", "--batch-size", "8",
                "--strategy", "shared_merkle_multiproof",
                "--mode", mode, cflag, "--reps", "1",
                "--output", str(stage_out),
            ]
            run_step(cmd, stage_out, final_out, disable_cuda=True)

    # 2. Target 1: ZetaProofs CRT n=128
    if want("cpu", only):
        stage_out = STAGE_ROOT / d / "zeta_n128_crt_baseline_accounting.json"
        run_step(
            [str(CPU_BIN), "zeta-koalabear", "--dim", "128", "--zeta-mode", "crt",
             "--baseline-circuit", "--accounting-only", "--output", str(stage_out)],
            stage_out, OUT_ROOT / d / "zeta_n128_crt_baseline_accounting.json",
            disable_cuda=True,
        )

        pdir_z128_cpu = STAGE_ROOT / "proofs" / "zeta_n128_crt_cpu"
        stage_out = STAGE_ROOT / d / "zeta_n128_crt_compact_staged_cpu.json"
        run_step(
            [str(CPU_BIN), "zeta-koalabear", "--dim", "128", "--zeta-mode", "crt",
             "--compact", "--mode", "full-zk-cpu-staged", "--reps", "1",
             "--dump-proof-dir", str(pdir_z128_cpu), "--output", str(stage_out)],
            stage_out, OUT_ROOT / d / "zeta_n128_crt_compact_staged_cpu.json",
            disable_cuda=True,
        )
        run_cold_verify(pdir_z128_cpu, "zeta_n128_crt_cpu")

    if want("gpu", only):
        pdir_z128_gpu = STAGE_ROOT / "proofs" / "zeta_n128_crt_gpu"
        stage_out = STAGE_ROOT / d / "zeta_n128_crt_compact_staged_gpu.json"
        run_step(
            [str(GPU_BIN), "zeta-koalabear", "--dim", "128", "--zeta-mode", "crt",
             "--compact", "--mode", "full-zk-gpu-staged", "--reps", "1",
             "--vram-cap-mib", str(vram_cap),
             "--dump-proof-dir", str(pdir_z128_gpu), "--output", str(stage_out)],
            stage_out, OUT_ROOT / d / "zeta_n128_crt_compact_staged_gpu.json",
        )
        run_cold_verify(pdir_z128_gpu, "zeta_n128_crt_gpu")

        stage_out = STAGE_ROOT / d / "zeta_n128_crt_spark_gpu_control.json"
        run_step(
            [str(GPU_BIN), "zeta-koalabear", "--dim", "128", "--zeta-mode", "crt",
             "--compact", "--mode", "spark-gpu-control", "--reps", "1",
             "--vram-cap-mib", str(vram_cap), "--output", str(stage_out)],
            stage_out, OUT_ROOT / d / "zeta_n128_crt_spark_gpu_control.json",
        )

    # 3. Target 2: same_block B=32
    if want("cpu", only):
        stage_out = STAGE_ROOT / d / "same_block_b32_baseline_accounting.json"
        run_step(
            [str(CPU_BIN), "batch-payment", "--workload", str(WORKLOAD),
             "--topology", "same_block", "--batch-size", "32", "--strategy", "shared_merkle_multiproof",
             "--baseline-circuit", "--accounting-only", "--output", str(stage_out)],
            stage_out, OUT_ROOT / d / "same_block_b32_baseline_accounting.json",
            disable_cuda=True,
        )

        pdir_sb32_cpu = STAGE_ROOT / "proofs" / "same_block_b32_cpu"
        stage_out = STAGE_ROOT / d / "same_block_b32_compact_staged_cpu.json"
        run_step(
            [str(CPU_BIN), "batch-payment", "--workload", str(WORKLOAD),
             "--topology", "same_block", "--batch-size", "32", "--strategy", "shared_merkle_multiproof",
             "--compact", "--mode", "full-zk-cpu-staged", "--reps", "1",
             "--dump-proof-dir", str(pdir_sb32_cpu), "--output", str(stage_out)],
            stage_out, OUT_ROOT / d / "same_block_b32_compact_staged_cpu.json",
            disable_cuda=True,
        )
        run_cold_verify(pdir_sb32_cpu, "same_block_b32_cpu")

    if want("gpu", only):
        pdir_sb32_gpu = STAGE_ROOT / "proofs" / "same_block_b32_gpu"
        stage_out = STAGE_ROOT / d / "same_block_b32_compact_staged_gpu.json"
        run_step(
            [str(GPU_BIN), "batch-payment", "--workload", str(WORKLOAD),
             "--topology", "same_block", "--batch-size", "32", "--strategy", "shared_merkle_multiproof",
             "--compact", "--mode", "full-zk-gpu-staged", "--reps", "1",
             "--vram-cap-mib", str(vram_cap),
             "--dump-proof-dir", str(pdir_sb32_gpu), "--output", str(stage_out)],
            stage_out, OUT_ROOT / d / "same_block_b32_compact_staged_gpu.json",
        )
        run_cold_verify(pdir_sb32_gpu, "same_block_b32_gpu")

    # 4. Target 3: multi_block B=16
    if want("cpu", only):
        stage_out = STAGE_ROOT / d / "multi_block_b16_baseline_accounting.json"
        run_step(
            [str(CPU_BIN), "batch-payment", "--workload", str(WORKLOAD),
             "--topology", "multi_block", "--batch-size", "16", "--strategy", "shared_merkle_multiproof",
             "--baseline-circuit", "--accounting-only", "--output", str(stage_out)],
            stage_out, OUT_ROOT / d / "multi_block_b16_baseline_accounting.json",
            disable_cuda=True,
        )

        pdir_mb16_cpu = STAGE_ROOT / "proofs" / "multi_block_b16_cpu"
        stage_out = STAGE_ROOT / d / "multi_block_b16_compact_staged_cpu.json"
        run_step(
            [str(CPU_BIN), "batch-payment", "--workload", str(WORKLOAD),
             "--topology", "multi_block", "--batch-size", "16", "--strategy", "shared_merkle_multiproof",
             "--compact", "--mode", "full-zk-cpu-staged", "--reps", "1",
             "--dump-proof-dir", str(pdir_mb16_cpu), "--output", str(stage_out)],
            stage_out, OUT_ROOT / d / "multi_block_b16_compact_staged_cpu.json",
            disable_cuda=True,
        )
        run_cold_verify(pdir_mb16_cpu, "multi_block_b16_cpu")

    if want("gpu", only):
        pdir_mb16_gpu = STAGE_ROOT / "proofs" / "multi_block_b16_gpu"
        stage_out = STAGE_ROOT / d / "multi_block_b16_compact_staged_gpu.json"
        run_step(
            [str(GPU_BIN), "batch-payment", "--workload", str(WORKLOAD),
             "--topology", "multi_block", "--batch-size", "16", "--strategy", "shared_merkle_multiproof",
             "--compact", "--mode", "full-zk-gpu-staged", "--reps", "1",
             "--vram-cap-mib", str(vram_cap),
             "--dump-proof-dir", str(pdir_mb16_gpu), "--output", str(stage_out)],
            stage_out, OUT_ROOT / d / "multi_block_b16_compact_staged_gpu.json",
        )
        run_cold_verify(pdir_mb16_gpu, "multi_block_b16_gpu")

    # 5. Target 4: multi_block B=32 (baseline + compact accounting + careful staged attempt)
    if want("cpu", only):
        stage_out = STAGE_ROOT / d / "multi_block_b32_baseline_accounting.json"
        run_step(
            [str(CPU_BIN), "batch-payment", "--workload", str(WORKLOAD),
             "--topology", "multi_block", "--batch-size", "32", "--strategy", "shared_merkle_multiproof",
             "--baseline-circuit", "--accounting-only", "--output", str(stage_out)],
            stage_out, OUT_ROOT / d / "multi_block_b32_baseline_accounting.json",
            disable_cuda=True,
        )

        stage_out = STAGE_ROOT / d / "multi_block_b32_compact_accounting.json"
        mb32_acc = run_step(
            [str(CPU_BIN), "batch-payment", "--workload", str(WORKLOAD),
             "--topology", "multi_block", "--batch-size", "32", "--strategy", "shared_merkle_multiproof",
             "--compact", "--accounting-only", "--output", str(stage_out)],
            stage_out, OUT_ROOT / d / "multi_block_b32_compact_accounting.json",
            disable_cuda=True,
        )
        sm = mb32_acc.get("spark_metadata") or mb32_acc["security_budget"]["spark_metadata"]
        val_dom = sm["value_domain_size"]
        print(f"[multi_block B=32] compact accounting val_dom={val_dom} (2^{val_dom.bit_length()-1})", flush=True)
        if val_dom <= (1 << 26):
            pdir_mb32_cpu = STAGE_ROOT / "proofs" / "multi_block_b32_cpu"
            stage_out = STAGE_ROOT / d / "multi_block_b32_compact_staged_cpu.json"
            try:
                run_step(
                    [str(CPU_BIN), "batch-payment", "--workload", str(WORKLOAD),
                     "--topology", "multi_block", "--batch-size", "32", "--strategy", "shared_merkle_multiproof",
                     "--compact", "--mode", "full-zk-cpu-staged", "--reps", "1",
                     "--dump-proof-dir", str(pdir_mb32_cpu), "--output", str(stage_out)],
                    stage_out, OUT_ROOT / d / "multi_block_b32_compact_staged_cpu.json",
                    disable_cuda=True,
                    timeout_s=2400,
                )
                run_cold_verify(pdir_mb32_cpu, "multi_block_b32_cpu")
            except Exception as exc:
                partial = {
                    "schema": "ramzk06.memory_ceiling_partial.v1",
                    "target": "multi_block_b32_compact_staged_cpu",
                    "val_dom": val_dom,
                    "status": "exceeded_host_budget_or_failed",
                    "error": str(exc),
                    "accounting": mb32_acc["circuit_accounting"],
                    "security_budget": mb32_acc["security_budget"],
                }
                out_p = OUT_ROOT / d / "multi_block_b32_compact_staged_cpu_partial.json"
                out_p.write_text(json.dumps(partial, indent=2) + "\n", encoding="utf-8")
                print(f"[multi_block B=32] recorded partial result: {exc}", flush=True)


def run_suite_gpu_full_zk(vram_cap: int, only: str):
    d = "gpu_full_zk"
    payment_cases = [
        ("multi_block", 1, "single", 3),
        ("same_block", 4, "shared_merkle_multiproof", 3),
        ("same_block", 8, "shared_merkle_multiproof", 3),
        ("same_block", 16, "shared_merkle_multiproof", 1),
    ]
    for topo, bsz, strat, reps in payment_cases:
        for mode, bin_path, do_dump, kind in [
            ("full-zk-cpu-staged", CPU_BIN, False, "cpu"),
            ("full-zk-gpu-staged", GPU_BIN, True, "gpu"),
            ("spark-gpu-control", GPU_BIN, False, "gpu"),
        ]:
            if not want(kind, only):
                continue
            tag = f"{topo}_b{bsz}_{mode.replace('-', '_')}"
            stage_out = STAGE_ROOT / d / f"{tag}.json"
            final_out = OUT_ROOT / d / f"{tag}.json"
            cmd = [
                str(bin_path), "batch-payment",
                "--workload", str(WORKLOAD),
                "--topology", topo, "--batch-size", str(bsz),
                "--strategy", strat, "--compact",
                "--mode", mode, "--reps", str(reps),
                "--vram-cap-mib", str(vram_cap),
                "--output", str(stage_out),
            ]
            pdir = STAGE_ROOT / "proofs" / tag
            if do_dump:
                cmd += ["--dump-proof-dir", str(pdir)]
            try:
                run_step(cmd, stage_out, final_out, disable_cuda=(kind == "cpu"))
                if do_dump:
                    run_cold_verify(pdir, tag)
            except Exception as exc:
                if mode == "spark-gpu-control":
                    print(f"[WARN] transparent GPU control failed on {tag}: {exc}", flush=True)
                    note = {"schema": "ramzk06.control_error.v1", "case": tag, "error": str(exc)}
                    final_out.parent.mkdir(parents=True, exist_ok=True)
                    final_out.write_text(json.dumps(note, indent=2) + "\n", encoding="utf-8")
                else:
                    raise

    for dim, reps in [(32, 3), (64, 1)]:
        for mode, bin_path, do_dump, kind in [
            ("full-zk-cpu-staged", CPU_BIN, False, "cpu"),
            ("full-zk-gpu-staged", GPU_BIN, True, "gpu"),
            ("spark-gpu-control", GPU_BIN, False, "gpu"),
        ]:
            if not want(kind, only):
                continue
            tag = f"zeta_n{dim}_crt_{mode.replace('-', '_')}"
            stage_out = STAGE_ROOT / d / f"{tag}.json"
            final_out = OUT_ROOT / d / f"{tag}.json"
            cmd = [
                str(bin_path), "zeta-koalabear",
                "--dim", str(dim), "--zeta-mode", "crt",
                "--compact", "--mode", mode, "--reps", str(reps),
                "--vram-cap-mib", str(vram_cap),
                "--output", str(stage_out),
            ]
            pdir = STAGE_ROOT / "proofs" / tag
            if do_dump:
                cmd += ["--dump-proof-dir", str(pdir)]
            run_step(cmd, stage_out, final_out, disable_cuda=(kind == "cpu"))
            if do_dump:
                run_cold_verify(pdir, tag)


def run_suite_security(vram_cap: int, only: str):
    if not want("cpu", only):
        return
    d = "security_128"
    configs = [
        ("116bit_johnson", "full-zk-cpu-staged", 116, "johnson"),
        ("116bit_unique", "full-zk-cpu-staged", 116, "unique"),
        ("128bit_johnson", "full-zk-cpu-128", 128, "johnson"),
        ("128bit_unique", "full-zk-cpu-128", 128, "unique"),
    ]
    for label, mode, sec, snd in configs:
        tag = f"payment_b1_{label}"
        stage_out = STAGE_ROOT / d / f"{tag}.json"
        cmd = [
            str(CPU_BIN), "batch-payment",
            "--workload", str(WORKLOAD), "--topology", "multi_block", "--batch-size", "1",
            "--strategy", "single", "--compact",
            "--mode", mode, "--security-bits", str(sec), "--soundness", snd,
            "--reps", "1", "--output", str(stage_out),
        ]
        run_step(cmd, stage_out, OUT_ROOT / d / f"{tag}.json", disable_cuda=True)

    for label, mode, sec, snd in configs:
        tag = f"zeta_n32_crt_{label}"
        stage_out = STAGE_ROOT / d / f"{tag}.json"
        cmd = [
            str(CPU_BIN), "zeta-koalabear",
            "--dim", "32", "--zeta-mode", "crt", "--compact",
            "--mode", mode, "--security-bits", str(sec), "--soundness", snd,
            "--reps", "1", "--output", str(stage_out),
        ]
        run_step(cmd, stage_out, OUT_ROOT / d / f"{tag}.json", disable_cuda=True)

    for label, mode, sec, snd in configs:
        tag = f"clearing_n16_field_{label}"
        stage_out = STAGE_ROOT / d / f"{tag}.json"
        cmd = [
            str(CPU_BIN), "batch-clearing",
            "--dim", "16", "--zeta-mode", "field",
            "--mode", mode, "--security-bits", str(sec), "--soundness", snd,
            "--reps", "1", "--output", str(stage_out),
        ]
        run_step(cmd, stage_out, OUT_ROOT / d / f"{tag}.json", disable_cuda=True)


def run_suite_clearing(vram_cap: int, only: str):
    d = "batch_clearing"
    for dim, reps in [(8, 3), (16, 3), (32, 1), (64, 1)]:
        for zmode in ["direct", "field", "crt"]:
            for pmode, bin_path, do_dump, kind in [
                ("full-zk-cpu-staged", CPU_BIN, False, "cpu"),
                ("full-zk-gpu-staged", GPU_BIN, dim in (32, 64), "gpu"),
            ]:
                if not want(kind, only):
                    continue
                tag = f"clearing_n{dim}_{zmode}_{pmode.replace('-', '_')}"
                stage_out = STAGE_ROOT / d / f"{tag}.json"
                final_out = OUT_ROOT / d / f"{tag}.json"
                cmd = [
                    str(bin_path), "batch-clearing",
                    "--dim", str(dim), "--zeta-mode", zmode,
                    "--mode", pmode, "--reps", str(reps),
                    "--vram-cap-mib", str(vram_cap),
                    "--output", str(stage_out),
                ]
                pdir = STAGE_ROOT / "proofs" / tag
                if do_dump:
                    cmd += ["--dump-proof-dir", str(pdir)]
                run_step(cmd, stage_out, final_out, disable_cuda=(kind == "cpu"))
                if do_dump:
                    run_cold_verify(pdir, tag)


def main():
    global SKIP_EXISTING, DEFER_COLD_VERIFY
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", choices=["memory", "gpu-full-zk", "security", "clearing", "all"], required=True)
    ap.add_argument("--only", choices=["all", "cpu", "gpu", "cold-verify"], default="all")
    ap.add_argument("--vram-cap-mib", type=int, default=4096)
    ap.add_argument("--skip-existing", action="store_true")
    ap.add_argument("--defer-cold-verify", action="store_true")
    args = ap.parse_args()
    SKIP_EXISTING = args.skip_existing
    DEFER_COLD_VERIFY = args.defer_cold_verify

    if args.only == "cold-verify":
        run_all_pending_cold_verifies()
        return

    if args.suite in ("memory", "all"):
        run_suite_memory(args.vram_cap_mib, args.only)
    if args.suite in ("gpu-full-zk", "all"):
        run_suite_gpu_full_zk(args.vram_cap_mib, args.only)
    if args.suite in ("security", "all"):
        run_suite_security(args.vram_cap_mib, args.only)
    if args.suite in ("clearing", "all"):
        run_suite_clearing(args.vram_cap_mib, args.only)


if __name__ == "__main__":
    main()
