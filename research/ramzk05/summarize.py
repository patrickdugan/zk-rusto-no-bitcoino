#!/usr/bin/env python3
"""Aggregate, cross-check, and manifest all RAMZK-05 primary receipts.

Modes:
  --write   Build canonical `results/summary.json` and `results/manifest.json`.
  --check   Verify frozen RAMZK-01/02/04 dependencies, manifest SHA-256s,
            deterministic RamFRI structural replay, cross-receipt invariants,
            and exact `summary.json` equality.
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
RESULTS = HERE / "results"
FIXTURES = HERE / "fixtures"

for _sub in ("ramzk01", "ramzk02", "ramzk05"):
    _p = str(RESEARCH / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ramzk05 import ramfri_study  # noqa: E402

VOLATILE_RAMFRI_KEYS = {
    "elapsed_ms",
    "total_elapsed_ms",
    "encode_median_ms",
    "encode_samples_ms",
    "matrix_build_and_echelon_ms",
    "peak_rss_bytes",
    "peak_rss_mib",
}

RAMZK04_BASELINE = {
    "source_commit_zk_rusto": "9befa8e90c8f7c49d858bf10ff6ffd951aa00262",
    "source_commit_bitvm_arena": "a1226ca4918189bba395d77bc95952bd4b9d7a66",
    "constraints_per_payment": 604_530,
    "full_zk_proof_bytes": 2_223_011,
    "full_zk_cpu_prove_s": 41.47,
    "full_zk_verify_ms": 150.18,
    "transparent_spark_gpu_prove_s": 21.78,
    "ristretto255_n4_crt_vs_field_proof_ratio": 7.13,
}


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n"


def strip_volatile(obj):
    if isinstance(obj, dict):
        return {k: strip_volatile(v) for k, v in obj.items() if k not in VOLATILE_RAMFRI_KEYS}
    if isinstance(obj, list):
        return [strip_volatile(x) for x in obj]
    return obj


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def verify_frozen_dependencies() -> dict:
    deps = {}
    for stage, pinned_commit in (
        ("ramzk01", "94be68da3cd901d0ba77fb6eb2e71e4948e70c2c"),
        ("ramzk02", "988e8f964984f9709a384ff2831b4d0cff499519"),
        ("ramzk04", "9befa8e90c8f7c49d858bf10ff6ffd951aa00262"),
    ):
        stage_dir = RESEARCH / stage
        manifest_path = stage_dir / "results" / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for rel, expected_hash in manifest["source_sha256"].items():
            actual = sha256((stage_dir / rel).read_bytes()).hexdigest()
            if actual != expected_hash:
                raise ValueError(f"frozen dependency {stage}/{rel} modified")
        deps[stage] = {
            "commit": pinned_commit,
            "manifest_sha256": sha256(manifest_path.read_bytes()).hexdigest(),
            "checked_files": len(manifest["source_sha256"]),
        }
    return deps


def source_hashes() -> dict[str, str]:
    out: dict[str, str] = {}
    for path in sorted(HERE.rglob("*"), key=lambda p: p.relative_to(HERE).as_posix()):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(HERE).parts
        if any(p in ("__pycache__", "target", "bundle", "results") for p in rel_parts):
            continue
        if path.suffix in (".py", ".rs", ".toml", ".lock", ".json", ".md") or path.name == ".gitignore":
            out[path.relative_to(HERE).as_posix()] = sha256(path.read_bytes()).hexdigest()
    return out


def receipt_hashes(results_dir: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for path in sorted(results_dir.rglob("*.json"), key=lambda p: p.relative_to(results_dir).as_posix()):
        rel = path.relative_to(results_dir).as_posix()
        if rel == "manifest.json":
            continue
        out[rel] = sha256(path.read_bytes()).hexdigest()
    return out


def _summarize_payment_receipt(rec: dict, rel_path: str) -> dict:
    require(rec["schema"] == "ramzk05.whir_batch_payment_proof.v1", f"{rel_path}: schema mismatch")
    acc = rec["circuit_accounting"]
    wr = rec.get("whir_run")
    row = {
        "file": rel_path,
        "topology": rec["topology"],
        "strategy": rec["strategy"],
        "batch_size": rec["batch_size"],
        "unique_blocks": acc["unique_blocks"],
        "max_merkle_depth": acc["max_merkle_depth"],
        "num_cons": acc["num_cons"],
        "num_vars": acc["num_vars"],
        "num_io": acc["num_io"],
        "padded_cons": acc["padded_cons"],
        "padded_vars": acc["padded_vars"],
        "sha256_compression_blocks": acc["sha256_compression_blocks"],
        "header_sha256_blocks": acc["header_sha256_blocks"],
        "tx_sha256_blocks": acc["tx_sha256_blocks"],
        "merkle_sha256_blocks": acc["merkle_sha256_blocks"],
        "merkle_internal_nodes": acc["merkle_internal_nodes"],
        "merkle_external_siblings": acc["merkle_external_siblings"],
        "r1cs_muls": acc["r1cs_muls"],
        "r1cs_linear_entries": acc["r1cs_linear_entries"],
        "measured_proof": wr is not None,
    }
    if wr is not None:
        require(wr["verified"] is True, f"{rel_path}: proof unverified")
        require(
            len(wr["tamper_checks"]) >= 4 and all(c["rejected"] is True for c in wr["tamper_checks"]),
            f"{rel_path}: tamper checks incomplete or accepted",
        )
        mode_tag = (
            "full_zk_cpu"
            if wr["zero_knowledge"]
            else ("spark_gpu" if wr["backend"] == "gpu_cuda_rtx5080" else "spark_cpu")
        )
        row.update(
            {
                "mode": mode_tag,
                "execution_layer": wr["execution_layer"],
                "zero_knowledge": wr["zero_knowledge"],
                "backend": wr["backend"],
                "security_profile": wr["security_profile"],
                "relation_digest_hex": wr["relation_digest_hex"],
                "vk_sha256": wr["vk_sha256"],
                "vk_bytes": wr["vk_bytes"],
                "proof_sha256": wr["proof_sha256"],
                "proof_bytes": wr["proof_bytes"],
                "bytes_per_payment": round(rec["amortized_bytes_per_payment"], 2),
                "spc2_proof_bytes": wr["compressed_spc2_proof_bytes"],
                "spc2_bytes_per_payment": (
                    round(rec["amortized_spc2_bytes_per_payment"], 2)
                    if rec["amortized_spc2_bytes_per_payment"] is not None
                    else None
                ),
                "spc2_verify_ms": wr["compressed_spc2_verify_ms"],
                "spc2_verified": wr["compressed_spc2_verified"],
                "setup_ms": round(wr["setup_ms"], 3),
                "hydration_ms": round(wr["hydration_ms"], 3) if wr["hydration_ms"] is not None else None,
                "prove_reps": len(wr["prove_stats"]["samples_ms"]),
                "prove_median_ms": round(wr["prove_stats"]["median_ms"], 3),
                "prove_min_ms": round(wr["prove_stats"]["min_ms"], 3),
                "prove_max_ms": round(wr["prove_stats"]["max_ms"], 3),
                "prove_median_ms_per_payment": round(rec["amortized_prove_median_ms_per_payment"], 3),
                "verify_median_ms": round(wr["verify_stats"]["median_ms"], 3),
                "verify_median_ms_per_payment": round(rec["amortized_verify_median_ms_per_payment"], 3),
                "peak_rss_mib": round(wr["peak_rss_mib"], 2),
                "peak_vram_mib": round(wr["peak_vram_mib"], 2) if wr["peak_vram_mib"] is not None else None,
                "spark_union_nnz": wr["spark_verifier_ops"]["union_nnz"],
                "spark_value_domain_size": wr["spark_verifier_ops"]["padded_value_domain_size"],
                "spark_total_product_sumcheck_rounds": wr["spark_verifier_ops"]["total_product_sumcheck_rounds"],
                "tamper_checks_rejected": len(wr["tamper_checks"]),
            }
        )
        if wr["gpu_prove_telemetry"] is not None:
            tel = wr["gpu_prove_telemetry"]
            hyd = wr["gpu_hydration_telemetry"]
            require(
                isinstance(hyd, dict) and hyd.get("vk_fixed_commitments_matched") is True,
                f"{rel_path}: GPU fixed commitment match missing",
            )
            require(
                tel.get("gpu_kernel_ms", 0) > 0 and tel.get("resident_handoff_hits", 0) > 0,
                f"{rel_path}: GPU telemetry incomplete",
            )
            row["gpu_kernel_ms"] = round(tel["gpu_kernel_ms"], 3)
            row["gpu_h2d_ms"] = round(tel["gpu_h2d_ms"], 3)
            row["gpu_d2h_ms"] = round(tel["gpu_d2h_ms"], 3)
            row["resident_handoff_hits"] = tel["resident_handoff_hits"]
    else:
        row["mode"] = "accounting_only"
    return row


def _summarize_zeta_receipt(rec: dict, rel_path: str) -> dict:
    require(rec["schema"] == "ramzk05.zetaproofs_koalabear.v1", f"{rel_path}: schema mismatch")
    require(rec["separate_from_payment_circuit"] is True, f"{rel_path}: must be separate from payment circuit")
    acc = rec["circuit_accounting"]
    require(acc["zero_wrap_certified"] is True, f"{rel_path}: zero_wrap_certified must be true")
    require(
        acc["max_equation_abs_bound"] < acc["koalabear_half_modulus"],
        f"{rel_path}: max_equation_abs_bound exceeds P_KB/2",
    )
    wr = rec.get("whir_run")
    row = {
        "file": rel_path,
        "dimension": acc["dimension"],
        "mode": acc["mode"],
        "num_cons": acc["num_cons"],
        "num_vars": acc["num_vars"],
        "num_io": acc["num_io"],
        "padded_cons": acc["padded_cons"],
        "padded_vars": acc["padded_vars"],
        "poseidon2_permutations": acc["poseidon2_permutations"],
        "shared_input_range_cons": acc["shared_input_range_cons"],
        "poseidon2_commit_cons": acc["poseidon2_commit_cons"],
        "core_arithmetic_cons": acc["core_arithmetic_cons"],
        "residue_and_quotient_linkage_cons": acc["residue_and_quotient_linkage_cons"],
        "carry_and_output_binding_cons": acc["carry_and_output_binding_cons"],
        "integer_residual_bound_h": acc["integer_residual_bound_h"],
        "max_equation_abs_bound": acc["max_equation_abs_bound"],
        "koalabear_half_modulus": acc["koalabear_half_modulus"],
        "zero_wrap_certified": acc["zero_wrap_certified"],
        "algebraic_soundness_bits": (
            None if acc["algebraic_soundness_bits"] is None else round(acc["algebraic_soundness_bits"], 2)
        ),
        "r1cs_muls": acc["r1cs_muls"],
        "r1cs_linear_entries": acc["r1cs_linear_entries"],
        "measured_proof": wr is not None,
    }
    if wr is not None:
        require(wr["verified"] is True, f"{rel_path}: zeta proof unverified")
        require(
            len(wr["tamper_checks"]) >= 4 and all(c["rejected"] is True for c in wr["tamper_checks"]),
            f"{rel_path}: zeta tamper checks failed",
        )
        backend_tag = (
            "full_zk_cpu"
            if wr["zero_knowledge"]
            else ("spark_gpu" if wr["backend"] == "gpu_cuda_rtx5080" else "spark_cpu")
        )
        row.update(
            {
                "backend_mode": backend_tag,
                "zero_knowledge": wr["zero_knowledge"],
                "security_profile": wr["security_profile"],
                "relation_digest_hex": wr["relation_digest_hex"],
                "vk_sha256": wr["vk_sha256"],
                "proof_sha256": wr["proof_sha256"],
                "proof_bytes": wr["proof_bytes"],
                "spc2_proof_bytes": wr["compressed_spc2_proof_bytes"],
                "spc2_verify_ms": wr["compressed_spc2_verify_ms"],
                "setup_ms": round(wr["setup_ms"], 3),
                "hydration_ms": round(wr["hydration_ms"], 3) if wr["hydration_ms"] is not None else None,
                "prove_reps": len(wr["prove_stats"]["samples_ms"]),
                "prove_median_ms": round(wr["prove_stats"]["median_ms"], 3),
                "verify_median_ms": round(wr["verify_stats"]["median_ms"], 3),
                "peak_rss_mib": round(wr["peak_rss_mib"], 2),
                "peak_vram_mib": round(wr["peak_vram_mib"], 2) if wr["peak_vram_mib"] is not None else None,
                "spark_union_nnz": wr["spark_verifier_ops"]["union_nnz"],
                "spark_value_domain_size": wr["spark_verifier_ops"]["padded_value_domain_size"],
            }
        )
    else:
        row["backend_mode"] = "accounting_only"
    return row


def build_summary(results_dir: Path) -> dict:
    workload = json.loads((FIXTURES / "regtest_batch_workload.json").read_text(encoding="utf-8"))
    require(workload["schema"] == "ramzk05.regtest_batch_workload.v1", "workload schema mismatch")
    require(workload["synthetic_funds_only"] is True, "workload must use synthetic funds only")
    require(workload["zk_proof_executed_by_core"] is False, "Core must not claim ZK proof")
    core_obs = workload["core_observation"]
    require(core_obs["core_version"] == 310100, "Core version must be 31.1 (310100)")
    require(len(workload["same_block"]["payments"]) == 32, "expected 32 same_block payments")
    require(len(workload["multi_block"]["payments"]) == 32, "expected 32 multi_block payments")
    require(
        all(p["confirmations"] >= 6 and p["core_verifytxoutproof_ok"] for p in workload["same_block"]["payments"]),
        "same_block confirmation or verifytxoutproof gate failed",
    )
    require(
        all(p["confirmations"] >= 6 and p["core_verifytxoutproof_ok"] for p in workload["multi_block"]["payments"]),
        "multi_block confirmation or verifytxoutproof gate failed",
    )

    # 1. Batched WHIR payment proofs + cold CPU verifications.
    pay_dir = results_dir / "batch_payments"
    payment_rows = []
    payment_cold_verifies = {}
    for p in sorted(pay_dir.glob("*.json"), key=lambda x: x.name):
        rec = json.loads(p.read_text(encoding="utf-8"))
        rel = p.relative_to(results_dir).as_posix()
        if rec.get("schema") == "ramzk05.independent_cpu_verify.v1":
            require(rec["verified"] is True and rec["tamper_rejected"] is True, f"{rel}: cold verify failed")
            key = p.stem.replace("_cold_cpu_verify_gpu", "")
            payment_cold_verifies[key] = {
                "file": rel,
                "vk_sha256": rec["vk_sha256"],
                "proof_sha256": rec["proof_sha256"],
                "proof_bytes": rec["proof_bytes"],
                "public_inputs_count": rec["public_inputs_count"],
                "vk_authenticate_ms": round(rec["vk_authenticate_ms"], 3),
                "verify_ms": round(rec["verify_ms"], 3),
                "peak_rss_mib": round(rec["peak_rss_mib"], 2),
                "verified": rec["verified"],
                "tamper_rejected": rec["tamper_rejected"],
            }
        else:
            payment_rows.append(_summarize_payment_receipt(rec, rel))

    # Cross-check VK/proof hashes across modes for every (topology, batch_size, strategy).
    by_case: dict[tuple[str, int, str], dict[str, dict]] = {}
    for r in payment_rows:
        by_case.setdefault((r["topology"], r["batch_size"], r["strategy"]), {})[r["mode"]] = r

    for (topo, b, strat), modes in sorted(by_case.items()):
        digests = {m["relation_digest_hex"] for m in modes.values() if "relation_digest_hex" in m}
        require(len(digests) <= 1, f"{topo} B={b} {strat}: relation_digest mismatch across modes")
        if "spark_cpu" in modes and "spark_gpu" in modes:
            require(
                modes["spark_cpu"]["vk_sha256"] == modes["spark_gpu"]["vk_sha256"],
                f"{topo} B={b} {strat}: SPARK CPU/GPU VK hash mismatch",
            )
        tag = f"{topo}_b{b}_{strat}"
        if tag in payment_cold_verifies and "spark_gpu" in modes:
            cold = payment_cold_verifies[tag]
            gpu = modes["spark_gpu"]
            require(cold["vk_sha256"] == gpu["vk_sha256"], f"{tag}: cold verify VK hash mismatch")
            require(cold["proof_sha256"] == gpu["proof_sha256"], f"{tag}: cold verify proof hash mismatch")

    # Verify exact RAMZK-04 single-payment parity (multi_block B=1 depth=4 -> 604,530 cons).
    mb1 = by_case[("multi_block", 1, "single")]["full_zk_cpu"]
    require(mb1["num_cons"] == 604_530, f"multi_block B=1 constraints {mb1['num_cons']} != 604530")
    require(mb1["sha256_compression_blocks"] == 19, "multi_block B=1 SHA-256 blocks != 19")

    # Build primary amortization highlight table for full_zk_cpu shared_merkle_multiproof vs B=1.
    sb1_zk = by_case[("same_block", 1, "single")]["full_zk_cpu"]
    amortization_highlights = []
    for topo, base_zk in (("same_block", sb1_zk), ("multi_block", mb1)):
        for b in (1, 2, 4, 8, 16, 32):
            strat = "single" if b == 1 else "shared_merkle_multiproof"
            case = by_case.get((topo, b, strat), {})
            zk = case.get("full_zk_cpu")
            gpu = case.get("spark_gpu")
            cpu = case.get("spark_cpu")
            acc_row = zk or gpu or cpu or case.get("accounting_only")
            if acc_row is None:
                continue
            entry = {
                "topology": topo,
                "batch_size": b,
                "strategy": strat,
                "num_cons": acc_row["num_cons"],
                "cons_per_payment": round(acc_row["num_cons"] / b, 1),
                "sha256_blocks": acc_row["sha256_compression_blocks"],
                "sha256_blocks_vs_independent_reduction_pct": round(
                    100.0 * (1.0 - acc_row["sha256_compression_blocks"] / (b * base_zk["sha256_compression_blocks"])),
                    2,
                ),
                "full_zk_measured": zk is not None,
                "spark_gpu_measured": gpu is not None,
            }
            if zk is not None:
                entry.update(
                    {
                        "full_zk_proof_bytes": zk["proof_bytes"],
                        "full_zk_bytes_per_payment": zk["bytes_per_payment"],
                        "full_zk_bytes_per_payment_reduction_vs_b1_x": round(
                            base_zk["proof_bytes"] / zk["bytes_per_payment"], 2
                        ),
                        "full_zk_spc2_bytes_per_payment": zk["spc2_bytes_per_payment"],
                        "full_zk_prove_median_ms": zk["prove_median_ms"],
                        "full_zk_prove_ms_per_payment": zk["prove_median_ms_per_payment"],
                        "full_zk_prove_per_payment_speedup_vs_b1_x": round(
                            base_zk["prove_median_ms"] / zk["prove_median_ms_per_payment"], 2
                        ),
                        "full_zk_verify_ms_per_payment": zk["verify_median_ms_per_payment"],
                        "full_zk_peak_rss_mib": zk["peak_rss_mib"],
                    }
                )
            if gpu is not None:
                entry.update(
                    {
                        "spark_gpu_proof_bytes": gpu["proof_bytes"],
                        "spark_gpu_bytes_per_payment": gpu["bytes_per_payment"],
                        "spark_gpu_prove_median_ms": gpu["prove_median_ms"],
                        "spark_gpu_prove_ms_per_payment": gpu["prove_median_ms_per_payment"],
                        "spark_gpu_peak_vram_mib": gpu["peak_vram_mib"],
                        "spark_gpu_speedup_vs_spark_cpu": (
                            round(cpu["prove_median_ms"] / gpu["prove_median_ms"], 2) if cpu else None
                        ),
                    }
                )
            amortization_highlights.append(entry)

    # 2. GPU Full-ZK Hiding-WHIR probe.
    gpu_probe = json.loads((results_dir / "gpu_hiding_probe.json").read_text(encoding="utf-8"))
    require(gpu_probe["schema"] == "ramzk05.gpu_hiding_whir_probe.v1", "gpu_hiding_probe schema mismatch")
    require(gpu_probe["hybrid_pcs_gpu_hiding_supported"] is True, "hybrid GPU hiding probe must succeed")
    require(
        gpu_probe["end_to_end_spartan_full_zk_gpu_supported_zero_fork"] is False,
        "zero-fork end-to-end Spartan Full-ZK GPU scope must remain honestly false",
    )
    for row in gpu_probe["rows"]:
        require(row["gpu_proof_verified_by_unmodified_cpu"] is True, "GPU hiding proof must verify on CPU")
        require(row["gpu_tampered_claim_rejected_by_cpu"] is True, "GPU hiding tamper check must reject")
        require(row["commitment_bit_exact_with_cpu_same_seed"] is True, "GPU/CPU hiding commitments must match bit-for-bit")

    # 3. Field-native KoalaBear ZetaProofs sweep.
    zeta_dir = results_dir / "zeta_koalabear"
    zeta_rows = []
    zeta_cold_verifies = {}
    for p in sorted(zeta_dir.glob("*.json"), key=lambda x: x.name):
        rec = json.loads(p.read_text(encoding="utf-8"))
        rel = p.relative_to(results_dir).as_posix()
        if rec.get("schema") == "ramzk05.independent_cpu_verify.v1":
            require(rec["verified"] is True and rec["tamper_rejected"] is True, f"{rel}: zeta cold verify failed")
            key = p.stem.replace("_cold_cpu_verify_gpu", "")
            zeta_cold_verifies[key] = {
                "file": rel,
                "vk_sha256": rec["vk_sha256"],
                "proof_sha256": rec["proof_sha256"],
                "verify_ms": round(rec["verify_ms"], 3),
                "verified": rec["verified"],
                "tamper_rejected": rec["tamper_rejected"],
            }
        else:
            zeta_rows.append(_summarize_zeta_receipt(rec, rel))

    zeta_by_dim: dict[int, dict[str, dict[str, dict]]] = {}
    for r in zeta_rows:
        zeta_by_dim.setdefault(r["dimension"], {}).setdefault(r["mode"], {})[r["backend_mode"]] = r

    zeta_crossover = {}
    for n in sorted(zeta_by_dim):
        modes = zeta_by_dim[n]
        require(set(modes.keys()) == {"direct", "field", "crt"}, f"zeta n={n}: missing modes")
        # Check CPU/GPU VK parity and cold verify parity where present.
        for m in ("direct", "field", "crt"):
            bm = modes[m]
            if "spark_cpu" in bm and "spark_gpu" in bm:
                require(bm["spark_cpu"]["vk_sha256"] == bm["spark_gpu"]["vk_sha256"], f"zeta n={n} {m} VK mismatch")
            ckey = f"zeta_n{n}_{m}"
            if ckey in zeta_cold_verifies and "spark_gpu" in bm:
                require(
                    zeta_cold_verifies[ckey]["vk_sha256"] == bm["spark_gpu"]["vk_sha256"]
                    and zeta_cold_verifies[ckey]["proof_sha256"] == bm["spark_gpu"]["proof_sha256"],
                    f"zeta {ckey} cold verify mismatch",
                )
        d_acc = modes["direct"].get("full_zk_cpu") or modes["direct"]["accounting_only"]
        f_acc = modes["field"].get("full_zk_cpu") or modes["field"]["accounting_only"]
        c_acc = modes["crt"].get("full_zk_cpu") or modes["crt"]["accounting_only"]
        dim_entry = {
            "direct_cons": d_acc["num_cons"],
            "field_cons": f_acc["num_cons"],
            "crt_cons": c_acc["num_cons"],
            "crt_vs_field_cons_ratio": round(c_acc["num_cons"] / f_acc["num_cons"], 3),
            "crt_vs_direct_cons_ratio": round(c_acc["num_cons"] / d_acc["num_cons"], 3),
            "full_zk_measured": all("full_zk_cpu" in modes[m] for m in ("direct", "field", "crt")),
        }
        if dim_entry["full_zk_measured"]:
            dz = modes["direct"]["full_zk_cpu"]
            fz = modes["field"]["full_zk_cpu"]
            cz = modes["crt"]["full_zk_cpu"]
            dim_entry.update(
                {
                    "direct_full_zk_bytes": dz["proof_bytes"],
                    "field_full_zk_bytes": fz["proof_bytes"],
                    "crt_full_zk_bytes": cz["proof_bytes"],
                    "crt_vs_field_full_zk_bytes_ratio": round(cz["proof_bytes"] / fz["proof_bytes"], 3),
                    "crt_vs_field_spc2_bytes_ratio": (
                        round(cz["spc2_proof_bytes"] / fz["spc2_proof_bytes"], 3)
                        if cz["spc2_proof_bytes"] and fz["spc2_proof_bytes"]
                        else None
                    ),
                    "direct_full_zk_prove_ms": dz["prove_median_ms"],
                    "field_full_zk_prove_ms": fz["prove_median_ms"],
                    "crt_full_zk_prove_ms": cz["prove_median_ms"],
                    "crt_vs_field_prove_ratio": round(cz["prove_median_ms"] / fz["prove_median_ms"], 3),
                    "crt_vs_direct_prove_ratio": round(cz["prove_median_ms"] / dz["prove_median_ms"], 3),
                }
            )
        else:
            dim_entry["note"] = (
                "Exact R1CS accounting and validate_satisfaction executed for all 3 modes; "
                "live Full-ZK WHIR proving skipped at n=128 because SPARK value_domain_size=2^26 "
                "requires ~48 GiB working set (>19 GiB physical RAM)."
            )
        zeta_crossover[f"n{n}"] = dim_entry

    # 4. RamFRI research arm.
    ramfri = json.loads((results_dir / "ramfri_study.json").read_text(encoding="utf-8"))
    require(ramfri["schema"] == "ramzk05.ramfri_research_arm.v1", "ramfri schema mismatch")
    require(ramfri["separate_from_payment_proof_backend"] is True, "RamFRI must remain separate")
    require(ramfri["replaces_whir"] is False, "RamFRI must not claim to replace WHIR")
    require(
        ramfri["decision"] == "KEEP_SEPARATE_CODING_RESEARCH_ARM_RETAIN_WHIR_OPERATIONAL",
        "RamFRI decision mismatch",
    )

    return {
        "schema": "ramzk05.summary.v1",
        "date": "2026-12-11",
        "pinned_revisions": {
            "zk_rusto_base": "9befa8e90c8f7c49d858bf10ff6ffd951aa00262",
            "bitvm_arena_base": "a1226ca4918189bba395d77bc95952bd4b9d7a66",
            "spartan_whir": "14d6da4211eda59e65cfd0af5e2dcd89d523edc3",
            "plonky3": "458ef546a251ab4d9d73c453d24a414334786ca0",
            "shz_whir_gpu_bench": "139334fc4d3c3c3cdb1200e24ebabc79b9f915e1",
        },
        "ramzk04_baseline": RAMZK04_BASELINE,
        "bitcoin_core_regtest_workload": {
            "execution_layer": workload["execution_layer"],
            "core_version": core_obs["core_version"],
            "subversion": core_obs["subversion"],
            "tarball_sha256": core_obs["tarball_sha256"],
            "bitcoind_sha256": core_obs["bitcoind_sha256"],
            "bitcoin_cli_sha256": core_obs["bitcoin_cli_sha256"],
            "chain": core_obs["chain"],
            "blocks": core_obs["blocks"],
            "same_block_payment_count": len(workload["same_block"]["payments"]),
            "same_block_merkle_depth": 6,
            "same_block_confirmations": workload["same_block"]["payments"][0]["confirmations"],
            "multi_block_payment_count": len(workload["multi_block"]["payments"]),
            "multi_block_block_count": len(workload["multi_block"]["blocks"]),
            "multi_block_merkle_depth": 4,
            "multi_block_min_confirmations": min(
                p["confirmations"] for p in workload["multi_block"]["payments"]
            ),
            "synthetic_funds_only": True,
            "zk_proof_executed_by_core": False,
            "claim_separation_note": core_obs["claim_separation_note"],
        },
        "batched_whir_payments": {
            "primary_success_criterion_met": any(
                h["full_zk_measured"]
                and h["batch_size"] >= 8
                and h["full_zk_bytes_per_payment_reduction_vs_b1_x"] > 5.0
                and h["full_zk_prove_per_payment_speedup_vs_b1_x"] > 1.5
                for h in amortization_highlights
            ),
            "recursive_aggregation_supported_by_existing_backend": False,
            "recursive_aggregation_note": (
                "Pinned spartan-whir@14d6da42 contains no in-circuit Poseidon2+WHIR+SPARK verifier gadget "
                "(leanvm_full_zk.rs is a guest-input codec, not recursive IVC/folding); "
                "all batching is executed via native single-proof R1CS circuits."
            ),
            "amortization_highlights": amortization_highlights,
            "measured_and_accounted_rows": payment_rows,
            "cold_pure_cpu_gpu_verifications": payment_cold_verifies,
        },
        "gpu_full_zk_investigation": {
            "execution_layer": gpu_probe["execution_layer"],
            "hybrid_pcs_gpu_hiding_supported": gpu_probe["hybrid_pcs_gpu_hiding_supported"],
            "end_to_end_spartan_full_zk_gpu_supported_zero_fork": gpu_probe[
                "end_to_end_spartan_full_zk_gpu_supported_zero_fork"
            ],
            "raw_shz_mmcs_hiding_blocker": gpu_probe["raw_shz_mmcs_hiding_blocker"],
            "end_to_end_spartan_visibility_blockers": gpu_probe["end_to_end_spartan_visibility_blockers"],
            "pcs_rows": [
                {
                    "num_variables": r["num_variables"],
                    "ell_zk": r["ell_zk"],
                    "mask_log_inv_rate": r["mask_log_inv_rate"],
                    "security_bits": r["security_bits"],
                    "cpu_commit_median_ms": round(r["cpu_commit_stats"]["median_ms"], 3),
                    "gpu_commit_median_ms": round(r["gpu_commit_stats"]["median_ms"], 3),
                    "gpu_commit_speedup": round(r["gpu_commit_speedup"], 3),
                    "cpu_total_prove_median_ms": round(r["cpu_total_prove_stats"]["median_ms"], 3),
                    "gpu_total_prove_median_ms": round(r["gpu_total_prove_stats"]["median_ms"], 3),
                    "gpu_total_speedup": round(r["gpu_total_speedup"], 3),
                    "proof_bytes": r["proof_bytes"],
                    "peak_vram_mib": round(r["peak_vram_mib"], 2),
                    "gpu_proof_verified_by_unmodified_cpu": r["gpu_proof_verified_by_unmodified_cpu"],
                    "commitment_bit_exact_with_cpu_same_seed": r["commitment_bit_exact_with_cpu_same_seed"],
                }
                for r in gpu_probe["rows"]
            ],
        },
        "zetaproofs_koalabear": {
            "separate_from_payment_circuit": True,
            "ristretto255_ramzk04_n4_crt_vs_field_bytes_ratio": 7.13,
            "koalabear_n4_crt_vs_field_bytes_ratio": zeta_crossover["n4"][
                "crt_vs_field_full_zk_bytes_ratio"
            ],
            "measured_crossover_dimension_constraints_and_full_zk": 32,
            "measured_crossover_dimension_prove_time_vs_field": 16,
            "crossover_by_dimension": zeta_crossover,
            "rows": zeta_rows,
            "cold_pure_cpu_gpu_verifications": zeta_cold_verifies,
        },
        "ramfri_research_arm": {
            "execution_layer": ramfri["execution_layer"],
            "separate_from_payment_proof_backend": True,
            "replaces_whir": False,
            "decision": ramfri["decision"],
            "instance_count": len(ramfri["larger_graphs_and_local_codes"]["instances"]),
            "max_rate_achieved": max(
                inst["rate"] for inst in ramfri["larger_graphs_and_local_codes"]["instances"]
            ),
            "max_certified_d_ss": max(
                inst["certified_sipser_spielman_dist_floor"]
                for inst in ramfri["larger_graphs_and_local_codes"]["instances"]
            ),
            "all_local_testers_saturate_100pct": all(
                all(t["opened_fraction"] == 1.0 and not t["sublinear_opening_achieved"] for t in inst["testers"])
                for inst in ramfri["larger_graphs_and_local_codes"]["instances"]
                if inst["dimension_k"] > 0
            ),
            "evaluation_binding_techniques": {
                "tensor_ligero_pg24_k0_3": {
                    "forged_disagreement_fraction": ramfri["evaluation_binding_techniques"][
                        "tensor_ligero_pg24_k0_3"
                    ]["forged_disagreement_fraction"],
                    "asymptotic_proof_size": "O(sqrt(M))",
                },
                "tensor_ligero_pg25_k0_4": {
                    "forged_disagreement_fraction": ramfri["evaluation_binding_techniques"][
                        "tensor_ligero_pg25_k0_4"
                    ]["forged_disagreement_fraction"],
                    "asymptotic_proof_size": "O(sqrt(M))",
                },
                "sumcheck_rs_quotient_m4_n64": {
                    "forged_quotient_rel_distance": ramfri["evaluation_binding_techniques"][
                        "sumcheck_rs_quotient_m4_n64"
                    ]["forged_quotient_rel_distance"],
                    "queries_128bit_iid_unique_decoding_spot": ramfri["evaluation_binding_techniques"][
                        "sumcheck_rs_quotient_m4_n64"
                    ]["queries_128bit_iid_unique_decoding_spot"],
                    "asymptotic_proof_size": "O(log^2 M)",
                },
                "sumcheck_rs_quotient_m5_n128": {
                    "forged_quotient_rel_distance": ramfri["evaluation_binding_techniques"][
                        "sumcheck_rs_quotient_m5_n128"
                    ]["forged_quotient_rel_distance"],
                    "queries_128bit_iid_unique_decoding_spot": ramfri["evaluation_binding_techniques"][
                        "sumcheck_rs_quotient_m5_n128"
                    ]["queries_128bit_iid_unique_decoding_spot"],
                    "asymptotic_proof_size": "O(log^2 M)",
                },
            },
        },
        "scope_exclusions": {
            "public_network_broadcast_executed": False,
            "settlement_execution_executed": False,
            "red_team_executed": False,
            "default_root_rust_crate_modified": False,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    parser.add_argument("--results-dir", type=Path, default=RESULTS)
    args = parser.parse_args()

    deps = verify_frozen_dependencies()
    summary = build_summary(args.results_dir)

    if args.write:
        (args.results_dir / "summary.json").write_text(
            canonical_json(summary), encoding="utf-8", newline="\n"
        )
        manifest = {
            "schema": "ramzk05.manifest.v1",
            "date": "2026-12-11",
            "base_commit_zk_rusto": "9befa8e90c8f7c49d858bf10ff6ffd951aa00262",
            "base_commit_bitvm_arena": "a1226ca4918189bba395d77bc95952bd4b9d7a66",
            "frozen_dependencies": deps,
            "source_sha256": source_hashes(),
            "receipt_sha256": receipt_hashes(args.results_dir),
        }
        (args.results_dir / "manifest.json").write_text(
            canonical_json(manifest), encoding="utf-8", newline="\n"
        )
        print(
            f"wrote RAMZK-05 summary.json and manifest.json "
            f"({len(manifest['source_sha256'])} sources, {len(manifest['receipt_sha256'])} receipts)"
        )
    else:
        manifest = json.loads((args.results_dir / "manifest.json").read_text(encoding="utf-8"))
        actual_sources = source_hashes()
        if manifest["source_sha256"] != actual_sources:
            missing = set(manifest["source_sha256"]) - set(actual_sources)
            extra = set(actual_sources) - set(manifest["source_sha256"])
            changed = [k for k in actual_sources if manifest["source_sha256"].get(k) != actual_sources[k]]
            raise SystemExit(
                f"RAMZK-05 source_sha256 manifest mismatch: missing={sorted(missing)} extra={sorted(extra)} changed={sorted(changed)}"
            )
        actual_receipts = receipt_hashes(args.results_dir)
        if manifest["receipt_sha256"] != actual_receipts:
            raise SystemExit("RAMZK-05 receipt_sha256 manifest mismatch")
        saved_summary = json.loads((args.results_dir / "summary.json").read_text(encoding="utf-8"))
        if saved_summary != summary:
            raise SystemExit("RAMZK-05 summary.json mismatch")
        # Replay RamFRI deterministic algebraic/binding study and verify structural parity.
        saved_ramfri = json.loads((args.results_dir / "ramfri_study.json").read_text(encoding="utf-8"))
        replayed_ramfri = ramfri_study.run_ramfri_study()
        if strip_volatile(saved_ramfri) != strip_volatile(replayed_ramfri):
            raise SystemExit("RAMZK-05 RamFRI deterministic structural replay mismatch")
        print(
            f"verified RAMZK-05 frozen deps, {len(actual_sources)} sources, "
            f"{len(actual_receipts)} receipts, summary.json, and RamFRI deterministic replay"
        )


if __name__ == "__main__":
    main()
