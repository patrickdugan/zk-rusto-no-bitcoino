#!/usr/bin/env python3
"""Aggregate and verify all RAMZK-06 receipts into benchmark_summary.json."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
SUMMARY_PATH = RESULTS / "benchmark_summary.json"
MANIFEST_PATH = RESULTS / "manifest.json"


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def rel(path: Path) -> str:
    return path.relative_to(HERE).as_posix()


def summarize_proof_run(pr: dict) -> dict:
    return {
        "mode": pr["mode"],
        "engine": pr["engine"],
        "security_bits_requested": pr["security_bits_requested"],
        "soundness_assumption": pr["soundness_assumption"],
        "witness_hiding": pr["witness_hiding"],
        "compact_circuit": pr["compact_circuit"],
        "setup_ms": round(pr["setup_ms"], 3),
        "prove_median_ms": round(pr["prove_stats"]["median_ms"], 3),
        "prove_mean_ms": round(pr["prove_stats"]["mean_ms"], 3),
        "prove_min_ms": round(pr["prove_stats"]["min_ms"], 3),
        "prove_max_ms": round(pr["prove_stats"]["max_ms"], 3),
        "prove_reps": pr["prove_stats"]["reps"],
        "verify_median_ms": round(pr["verify_stats"]["median_ms"], 3),
        "proof_bytes": pr["proof_bytes"],
        "vk_bytes": pr["vk_bytes"],
        "verified_in_process": pr["verified_in_process"],
        "tamper_rejected_in_process": pr["tamper_rejected_in_process"],
        "peak_rss_mib": round(pr["peak_rss_mib"], 2) if pr.get("peak_rss_mib") is not None else None,
        "peak_hwm_mib": round(pr["peak_hwm_mib"], 2) if pr.get("peak_hwm_mib") is not None else None,
        "peak_swap_mib": round(pr["peak_swap_mib"], 2) if pr.get("peak_swap_mib") is not None else None,
        "gpu_device_name": pr.get("gpu_device_name"),
        "gpu_vram_cap_mib": pr.get("gpu_vram_cap_mib"),
        "gpu_peak_vram_mib": round(pr["gpu_peak_vram_mib"], 2) if pr.get("gpu_peak_vram_mib") is not None else None,
        "gpu_mmcs_commits": pr.get("gpu_mmcs_commits"),
        "gpu_cpu_mask_fallbacks": pr.get("gpu_cpu_mask_fallbacks"),
        "gpu_cpu_vram_fallbacks": pr.get("gpu_cpu_vram_fallbacks"),
        "gpu_dft_cpu_fallbacks": pr.get("gpu_dft_cpu_fallbacks"),
        "gpu_resident_handoff_hits": pr.get("gpu_resident_handoff_hits"),
    }


def extract_spark_meta(doc: dict) -> dict | None:
    if doc.get("spark_metadata"):
        return doc["spark_metadata"]
    sb = doc.get("security_budget")
    if sb and sb.get("spark_metadata"):
        return sb["spark_metadata"]
    pr = doc.get("proof_run")
    if pr and pr.get("security_budget") and pr["security_budget"].get("spark_metadata"):
        return pr["security_budget"]["spark_metadata"]
    return None


def assert_verified_proof(name: str, pr: dict):
    if not pr.get("verified_in_process"):
        raise AssertionError(f"{name}: verified_in_process is not True")
    if not pr.get("tamper_rejected_in_process"):
        raise AssertionError(f"{name}: tamper_rejected_in_process is not True")


def build_summary() -> dict:
    # 1. Cold upstream pure-CPU verification receipts
    cold_verify: dict[str, dict] = {}
    cv_dir = RESULTS / "cold_verify"
    if cv_dir.exists():
        for p in sorted(cv_dir.glob("*.json"), key=lambda x: x.name):
            d = load_json(p)
            if d.get("schema") != "ramzk06.upstream_cold_cpu_verify.v1":
                raise AssertionError(f"unexpected cold_verify schema in {p.name}")
            if not d.get("vk_authenticated_on_pure_cpu"):
                raise AssertionError(f"{p.name}: vk_authenticated_on_pure_cpu must be True")
            if not d.get("tamper_rejected"):
                raise AssertionError(f"{p.name}: tamper_rejected must be True")
            if d.get("cuda_visible_devices") != "":
                raise AssertionError(f"{p.name}: cold verify must disable CUDA (CUDA_VISIBLE_DEVICES='')")
            cold_verify[p.stem] = {
                "file": rel(p),
                "upstream_crate": d["upstream_crate"],
                "vk_bytes": d["vk_bytes"],
                "proof_bytes": d["proof_bytes"],
                "num_public_inputs": d["num_public_inputs"],
                "authenticate_ms": round(d["authenticate_ms"], 3),
                "verify_ms": round(d["verify_ms"], 3),
                "tamper_rejected": d["tamper_rejected"],
                "peak_hwm_mib": round(d["peak_hwm_mib"], 2) if d.get("peak_hwm_mib") is not None else None,
            }

    # 2. Objective A: Memory ceiling profiles & targets
    memory_profile: dict[str, dict] = {}
    mp_dir = RESULTS / "memory_profile"
    for p in sorted(mp_dir.glob("*.json"), key=lambda x: x.name):
        d = load_json(p)
        if d.get("schema") == "ramzk06.memory_ceiling_partial.v1":
            memory_profile[p.stem] = {"file": rel(p), "partial": True, **d}
            continue
        acc = d["circuit_accounting"]
        sm = extract_spark_meta(d)
        entry = {
            "file": rel(p),
            "schema": d["schema"],
            "compact_circuit": d["compact_circuit"],
            "num_cons": acc["num_cons"],
            "padded_cons": acc["padded_cons"],
            "num_vars": acc["num_vars"],
            "r1cs_linear_entries": acc["r1cs_linear_entries"],
            "value_domain_size": sm["value_domain_size"] if sm else None,
            "row_memory_size": sm["row_memory_size"] if sm else None,
            "col_memory_size": sm["col_memory_size"] if sm else None,
            "security_budget_error": d.get("security_budget_error"),
            "accounting_only": d.get("proof_run") is None,
        }
        if "batch_size" in acc:
            entry["topology"] = acc["topology"]
            entry["batch_size"] = acc["batch_size"]
            entry["sha256_compression_blocks"] = acc["sha256_compression_blocks"]
        if "dimension" in acc:
            entry["dimension"] = acc["dimension"]
            entry["zeta_mode"] = acc["mode"]
            entry["poseidon2_permutations"] = acc["poseidon2_permutations"]
        if d.get("proof_run"):
            assert_verified_proof(p.name, d["proof_run"])
            entry["proof_run"] = summarize_proof_run(d["proof_run"])
            if "batch_size" in acc:
                entry["bytes_per_payment"] = round(d["proof_run"]["proof_bytes"] / acc["batch_size"], 2)
                entry["prove_ms_per_payment"] = round(
                    d["proof_run"]["prove_stats"]["median_ms"] / acc["batch_size"], 2
                )
        memory_profile[p.stem] = entry

    # Verify all 4 Objective A targets succeeded live with Full-ZK CPU + cold upstream verification
    for req_target, req_cv in [
        ("zeta_n128_crt_compact_staged_cpu", "zeta_n128_crt_cpu"),
        ("same_block_b32_compact_staged_cpu", "same_block_b32_cpu"),
        ("multi_block_b16_compact_staged_cpu", "multi_block_b16_cpu"),
        ("multi_block_b32_compact_staged_cpu", "multi_block_b32_cpu"),
    ]:
        if req_target not in memory_profile or memory_profile[req_target].get("accounting_only"):
            raise AssertionError(f"Objective A target missing live proof: {req_target}")
        if req_cv not in cold_verify:
            raise AssertionError(f"Objective A target missing cold upstream verify: {req_cv}")

    # 3. Objective B: End-to-end GPU Full-ZK vs CPU Full-ZK vs Transparent SPARK GPU controls
    gpu_full_zk: dict[str, dict] = {}
    gz_dir = RESULTS / "gpu_full_zk"
    if gz_dir.exists():
        for p in sorted(gz_dir.glob("*.json"), key=lambda x: x.name):
            d = load_json(p)
            if d.get("schema") == "ramzk06.control_error.v1":
                gpu_full_zk[p.stem] = {"file": rel(p), "control_error": d["error"]}
                continue
            acc = d["circuit_accounting"]
            pr = d["proof_run"]
            assert_verified_proof(p.name, pr)
            sm = extract_spark_meta(d)
            entry = {
                "file": rel(p),
                "schema": d["schema"],
                "num_cons": acc["num_cons"],
                "r1cs_linear_entries": acc["r1cs_linear_entries"],
                "value_domain_size": sm["value_domain_size"] if sm else None,
                "proof_run": summarize_proof_run(pr),
            }
            if pr["mode"] == "full_zk_gpu_staged":
                if not pr.get("witness_hiding"):
                    raise AssertionError(f"{p.name}: GPU Full-ZK must have witness_hiding=True")
                if (pr.get("gpu_mmcs_commits") or 0) <= 0:
                    raise AssertionError(f"{p.name}: GPU Full-ZK must execute >0 GPU MMCS commits")
                if p.stem not in cold_verify:
                    raise AssertionError(f"{p.name}: GPU Full-ZK missing cold upstream CPU verify")
                entry["cold_verify_ms"] = cold_verify[p.stem]["verify_ms"]
            gpu_full_zk[p.stem] = entry

    # 4. Objective C: 116-bit vs 128-bit classical security comparison
    security_128: dict[str, dict] = {}
    s_dir = RESULTS / "security_128"
    if s_dir.exists():
        for p in sorted(s_dir.glob("*.json"), key=lambda x: x.name):
            d = load_json(p)
            pr = d["proof_run"]
            assert_verified_proof(p.name, pr)
            sb = pr["security_budget"]
            cb = sb["composed_budget"]
            if pr["security_bits_requested"] >= 128:
                if sb["engine_digest_elems"] != 12 or sb["extension_degree"] != 8:
                    raise AssertionError(f"{p.name}: 128-bit proof must use 12-elem Octic engine")
                if cb["attainable_bits"] < 128:
                    raise AssertionError(f"{p.name}: 128-bit proof attainable_bits < 128")
            security_128[p.stem] = {
                "file": rel(p),
                "engine": pr["engine"],
                "engine_digest_elems": sb["engine_digest_elems"],
                "extension_degree": sb["extension_degree"],
                "extension_field_bits": sb["extension_field_bits"],
                "digest_total_bits": round(sb["digest_total_bits"], 2),
                "classical_collision_bits": round(sb["classical_collision_bits"], 2),
                "quantum_bht_collision_bits": round(sb["quantum_bht_collision_bits"], 2),
                "requested_security_bits": sb["requested_security_bits"],
                "attainable_security_bits": cb["attainable_bits"],
                "dominant_component": cb["dominant_component"],
                "soundness_assumption": sb["soundness_assumption"],
                "derived_component_security_bits": sb["derived_component_security_bits"],
                "commitment_binding_events": cb["commitment_binding_events"],
                "whir_slack_bits": cb["whir_slack_bits"],
                "merkle_slack_bits": cb["merkle_slack_bits"],
                "witness_starting_pow_bits": sb["witness_starting_pow_bits"],
                "witness_final_pow_bits": sb["witness_final_pow_bits"],
                "witness_final_queries": sb["witness_final_queries"],
                "witness_mask_queries": sb["witness_mask_queries"],
                "fixed_value_queries_round0": sb["fixed_value_queries_round0"],
                "fixed_value_pow_bits": sb["fixed_value_pow_bits"],
                "setup_ms": round(pr["setup_ms"], 3),
                "prove_median_ms": round(pr["prove_stats"]["median_ms"], 3),
                "verify_median_ms": round(pr["verify_stats"]["median_ms"], 3),
                "proof_bytes": pr["proof_bytes"],
                "peak_hwm_mib": round(pr["peak_hwm_mib"], 2) if pr.get("peak_hwm_mib") is not None else None,
            }

    # 5. Objective D: Application arithmetic (batch clearing)
    batch_clearing: dict[str, dict] = {}
    bc_dir = RESULTS / "batch_clearing"
    commitments_by_dim: dict[int, tuple[str, str, str]] = {}
    if bc_dir.exists():
        for p in sorted(bc_dir.glob("*.json"), key=lambda x: x.name):
            d = load_json(p)
            acc = d["circuit_accounting"]
            pr = d["proof_run"]
            assert_verified_proof(p.name, pr)
            if not acc.get("zero_wrap_certified"):
                raise AssertionError(f"{p.name}: clearing circuit must certify zero_wrap_certified=True")
            dim = acc["dimension"]
            triple = (acc["com_pre_hex"], acc["com_e_hex"], acc["com_post_hex"])
            if dim in commitments_by_dim:
                if commitments_by_dim[dim] != triple:
                    raise AssertionError(f"{p.name}: commitment mismatch across modes at n={dim}")
            else:
                commitments_by_dim[dim] = triple
            sm = extract_spark_meta(d)
            batch_clearing[p.stem] = {
                "file": rel(p),
                "dimension": dim,
                "zeta_mode": acc["mode"],
                "num_cons": acc["num_cons"],
                "padded_cons": acc["padded_cons"],
                "r1cs_linear_entries": acc["r1cs_linear_entries"],
                "value_domain_size": sm["value_domain_size"] if sm else None,
                "poseidon2_permutations": acc["poseidon2_permutations"],
                "input_qp_range_cons": acc["input_qp_range_cons"],
                "settlement_e_range_cons": acc["settlement_e_range_cons"],
                "balance_and_solvency_cons": acc["balance_and_solvency_cons"],
                "conservation_cons": acc["conservation_cons"],
                "commitment_linkage_cons": acc["commitment_linkage_cons"],
                "matrix_core_cons": acc["matrix_core_cons"],
                "matrix_linkage_and_carry_cons": acc["matrix_linkage_and_carry_cons"],
                "matrix_benefiting_fraction": round(acc["matrix_benefiting_fraction"], 4),
                "max_equation_abs_bound": acc["max_equation_abs_bound"],
                "zero_wrap_certified": acc["zero_wrap_certified"],
                "algebraic_soundness_bits": round(acc["algebraic_soundness_bits"], 2)
                if acc.get("algebraic_soundness_bits") is not None
                else None,
                "com_pre_hex": acc["com_pre_hex"],
                "com_e_hex": acc["com_e_hex"],
                "com_post_hex": acc["com_post_hex"],
                "proof_run": summarize_proof_run(pr),
            }

    # Derived paired A/B memory reduction ratios
    ab_deltas = {}
    if "zeta_n64_crt_baseline_unstaged" in memory_profile and "zeta_n64_crt_compact_staged" in memory_profile:
        b = memory_profile["zeta_n64_crt_baseline_unstaged"]
        c = memory_profile["zeta_n64_crt_compact_staged"]
        ab_deltas["zeta_n64_crt"] = {
            "baseline_hwm_mib": b["proof_run"]["peak_hwm_mib"],
            "compact_staged_hwm_mib": c["proof_run"]["peak_hwm_mib"],
            "hwm_reduction_factor": round(b["proof_run"]["peak_hwm_mib"] / c["proof_run"]["peak_hwm_mib"], 2),
            "nnz_reduction_factor": round(b["r1cs_linear_entries"] / c["r1cs_linear_entries"], 2),
            "val_dom_reduction_factor": round(b["value_domain_size"] / c["value_domain_size"], 2),
            "prove_speedup": round(
                b["proof_run"]["prove_median_ms"] / c["proof_run"]["prove_median_ms"], 2
            ),
        }
    if "multi_block_b8_baseline_unstaged" in memory_profile and "multi_block_b8_compact_staged" in memory_profile:
        b = memory_profile["multi_block_b8_baseline_unstaged"]
        c = memory_profile["multi_block_b8_compact_staged"]
        ab_deltas["multi_block_b8"] = {
            "baseline_hwm_mib": b["proof_run"]["peak_hwm_mib"],
            "compact_staged_hwm_mib": c["proof_run"]["peak_hwm_mib"],
            "hwm_reduction_factor": round(b["proof_run"]["peak_hwm_mib"] / c["proof_run"]["peak_hwm_mib"], 2),
            "hwm_saved_mib": round(b["proof_run"]["peak_hwm_mib"] - c["proof_run"]["peak_hwm_mib"], 2),
            "cons_reduction_pct": round(100.0 * (1.0 - c["num_cons"] / b["num_cons"]), 2),
        }

    return {
        "schema": "ramzk06.benchmark_summary.v1",
        "scope_exclusions": {
            "public_network_broadcast_executed": False,
            "settlement_execution_executed": False,
            "red_team_executed": False,
            "default_root_rust_crate_modified": False,
            "honest_synthetic_and_regtest_only": True,
        },
        "counts": {
            "memory_profile_receipts": len(memory_profile),
            "gpu_full_zk_receipts": len(gpu_full_zk),
            "security_128_receipts": len(security_128),
            "batch_clearing_receipts": len(batch_clearing),
            "cold_verify_receipts": len(cold_verify),
        },
        "ab_memory_deltas": ab_deltas,
        "memory_profile": memory_profile,
        "gpu_full_zk": gpu_full_zk,
        "security_128": security_128,
        "batch_clearing": batch_clearing,
        "cold_verify": cold_verify,
    }


def build_manifest() -> dict:
    source_sha256: dict[str, str] = {}
    receipt_sha256: dict[str, str] = {}
    for p in sorted(HERE.rglob("*"), key=lambda x: x.relative_to(HERE).as_posix()):
        if not p.is_file():
            continue
        parts = p.relative_to(HERE).parts
        if "__pycache__" in parts or "bundle" in parts or "target" in parts:
            continue
        rel_posix = p.relative_to(HERE).as_posix()
        if parts[0] == "results":
            if p == MANIFEST_PATH:
                continue
            if p.suffix == ".json":
                receipt_sha256[p.relative_to(RESULTS).as_posix()] = sha256(p.read_bytes()).hexdigest()
        elif p.suffix in (".py", ".rs", ".toml", ".lock", ".md", ".json"):
            source_sha256[rel_posix] = sha256(p.read_bytes()).hexdigest()
    return {
        "schema": "ramzk06.manifest.v1",
        "source_sha256": source_sha256,
        "receipt_sha256": receipt_sha256,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = ap.parse_args()

    summary = build_summary()
    rendered = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    if args.write:
        SUMMARY_PATH.parent.mkdir(parents=True, exist_ok=True)
        SUMMARY_PATH.write_text(rendered, encoding="utf-8", newline="\n")
        manifest = build_manifest()
        MANIFEST_PATH.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        print(f"Wrote {SUMMARY_PATH} & {MANIFEST_PATH} ({summary['counts']})")
    else:
        existing = SUMMARY_PATH.read_text(encoding="utf-8")
        if existing != rendered:
            raise SystemExit("RAMZK-06 benchmark_summary.json mismatch (run summarize.py --write)")
        expected_manifest = json.dumps(build_manifest(), indent=2, sort_keys=True) + "\n"
        if MANIFEST_PATH.read_text(encoding="utf-8") != expected_manifest:
            raise SystemExit("RAMZK-06 manifest.json mismatch (run summarize.py --write)")
        print(f"Verified {SUMMARY_PATH} & {MANIFEST_PATH} ({summary['counts']})")


if __name__ == "__main__":
    main()
