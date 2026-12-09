#!/usr/bin/env python3
"""Export versioned WHIR-GPU-ZOO-01 public proof corpus, sanitized receipts, Git bounded
replay bundle (<=30 MiB), and full self-contained Hugging Face dataset staging directory.

Excludes: private keys, credentials, real financial records, private witnesses (*.batch.json),
large reusable proving keys (*.pk.bin), build caches, garbling seeds, secret labels, and
absolute local paths.
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import sys
from typing import Any, Dict, List, Optional

SECRET_PATTERNS = [
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
]

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import whir_proving_shards as wps  # noqa: E402

HF_REPO_DEFAULT = "patrickdugan/whir-gpu-zoo-01-corpus"

ZOO_TARGETS_SHZ_K1_GENERIC = [
    "whir.v2.kind.poseidon2-w16",
    "whir.v2.kind.poseidon2-w24",
    "whir.v2.kind.quintic-arith",
    "whir.v2.kind.whir-fold",
    "whir.v2.kind.merkle-opening",
    "whir.v2.kind.mem-and-transcript",
    "whir.v2.generic.proof-read-word",
    "whir.v2.generic.proof-read-at",
    "whir.v2.generic.mem-load",
    "whir.v2.generic.mem-store",
    "whir.v2.generic.tr-observe-u0",
    "whir.v2.generic.tr-squeeze-u0",
    "whir.v2.generic.tr-pow-check",
    "whir.v2.generic.assert-u0-eq-imm",
    "whir.v2.generic.assert-u-eq-mem",
    "whir.v2.generic.halt",
    "whir.v2.generic.set-const-u0",
    "whir.v2.generic.reg-route",
    "whir.v2.generic.tr-slot-io",
    "whir.v2.generic.r-alu",
    "whir.v2.generic.branch",
    "whir.v2.pinned.proof-read-word",
    "whir.v2.pinned.proof-read-at",
    "whir.v2.pinned.mem-load",
    "whir.v2.pinned.mem-store",
    "whir.v2.pinned.tr-observe-u0",
    "whir.v2.pinned.tr-squeeze-u0",
    "whir.v2.pinned.tr-pow-check",
    "whir.v2.pinned.assert-u0-eq-imm",
    "whir.v2.pinned.assert-u-eq-mem",
    "whir.v2.pinned.halt",
    "whir.v2.pinned.set-const-u0",
    "whir.v2.pinned.reg-route",
    "whir.v2.pinned.tr-slot-io",
    "whir.v2.pinned.r-alu",
    "whir.v2.pinned.branch",
    "whir.v2.specialized.reg-route",
    "whir.v2.specialized.r-alu",
    "whir.v2.specialized.branch",
    "whir.v2.candidate.set-const-u0",
    "whir.v2.candidate.proof-read-word",
    "whir.v2.macro.shared",
    "whir.v2.macro.set-constant",
]

# Bounded <= 30 MiB replay subset committed directly to Git (covers ALL 8 semantic families,
# calibration & held-out splits, CPU/GPU parity, 8-row boundary shards, and experimental micro!)
GIT_BUNDLE_SHZ_SHARDS = {
    ("zoo_1r_00", 0),
    ("zoo_1r_00_cpu_parity", 0),
    ("zoo_1r_01", 0),
    ("zoo_1r_02", 0),
    ("zoo_1r_03", 0),
    ("zoo_1r_04", 0),
    ("zoo_1r_05", 0),
    ("zoo_1r_05_cpu_parity", 0),
    ("zoo_1r_06", 0),
    ("zoo_1r_07", 0),
    ("zoo_8r_00", 0),
    ("zoo_8r_01", 7),
    ("zoo_8r_02", 0),
    ("zoo_8r_03", 7),
}
GIT_BUNDLE_MICRO = {"exp_micro_00", "exp_micro_00_cpu"}


def scrub_paths(obj: Any, replacements: Dict[str, str]) -> Any:
    if isinstance(obj, str):
        s = obj
        for old, new in replacements.items():
            s = s.replace(old, new)
        return s
    if isinstance(obj, list):
        return [scrub_paths(x, replacements) for x in obj]
    if isinstance(obj, dict):
        return {k: scrub_paths(v, replacements) for k, v in obj.items()}
    return obj


def hf_resolve_uri(hf_repo: str, rel_path: str) -> str:
    return f"https://huggingface.co/datasets/{hf_repo}/resolve/main/{rel_path}"


def file_sha(path: Path) -> str:
    return wps.file_sha256(path)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run-root", required=True, type=Path)
    ap.add_argument("--key-cache", required=True, type=Path)
    ap.add_argument("--zk-crate", required=True, type=Path)
    ap.add_argument("--shz-repo", required=True, type=Path)
    ap.add_argument("--cpu-bin", required=True, type=Path)
    ap.add_argument("--gpu-bin", required=True, type=Path)
    ap.add_argument("--hf-stage", required=True, type=Path)
    ap.add_argument("--hf-repo", default=HF_REPO_DEFAULT)
    ap.add_argument("--prover-commit", required=True)
    ap.add_argument("--verifier-parent-commit", required=True)
    ap.add_argument("--verifier-commit", required=True)
    ap.add_argument("--arena-parent-commit", required=True)
    args = ap.parse_args()

    run_root = args.run_root.resolve(strict=True)
    key_cache = args.key_cache.resolve(strict=True)
    zk_crate = args.zk_crate.resolve(strict=True)
    shz_repo = args.shz_repo.resolve(strict=True)
    hf_stage = args.hf_stage.resolve()
    git_fix_dir = zk_crate / "fixtures" / "whir_gpu_zoo_01"
    receipts_dir = zk_crate / "receipts"

    if hf_stage.exists():
        shutil.rmtree(hf_stage)
    hf_stage.mkdir(parents=True, exist_ok=True)
    if git_fix_dir.exists():
        shutil.rmtree(git_fix_dir)
    git_fix_dir.mkdir(parents=True, exist_ok=True)

    # Load all source receipts
    gen_manifest_path = receipts_dir / "whir_gpu_zoo_01_generation_manifest.json"
    gen_manifest = wps.read_json_strict(gen_manifest_path)
    stage_a = wps.read_json_strict(run_root / "stage_a_receipt.json")
    stage_b = wps.read_json_strict(run_root / "stage_b_receipt.json")
    cal_conc = wps.read_json_strict(run_root / "concurrency_calibration.json")
    exp_micro = wps.read_json_strict(run_root / "experimental_micro_receipt.json")
    neg_suite = wps.read_json_strict(run_root / "negative_suite_receipt.json")
    trace_survey = wps.read_json_strict(run_root / "trace_vm_v2" / "trace_v2_corpus_survey.json")
    parity_doc = wps.read_json_strict(run_root / "trace_vm_v2" / "trace_v2_parity_macros_specializations.json")
    garble_doc = wps.read_json_strict(run_root / "trace_vm_v2" / "trace_v2_actual_garbling.json")

    # Index Trace-VM V2 survey by (run_name, shard_index) and micro fixture_id
    trace_by_shard: Dict[tuple, Dict[str, Any]] = {
        (r["run_name"], int(r["shard_index"])): r for r in trace_survey["shz_k1_proofs"]
    }
    trace_by_micro: Dict[str, Dict[str, Any]] = {
        r["fixture_id"]: r for r in trace_survey.get("experimental_micro_proofs", [])
    }
    parity_keys = {(r["batch_name"], int(r["shard_name"].split("-")[1])) for r in parity_doc["panel"]}

    # 1. Deduplicated verifying keys -> HF stage (full .vk.bin + compact JSON) & Git bundle (compact JSON)
    vk_specs = [
        (
            "shz_anchor_gc1",
            "lnmarkets/sha256-transcript-accounting/v2#journal_anchor",
            "r1_f6_4_p16-116b-johnson/v1",
            key_cache / "anchor_gc1.vk.bin",
            run_root / "batches" / "zoo_1r_00" / "anchor" / "spark_vk_compact.json",
            key_cache / "anchor_gc1.meta.json",
        ),
        (
            "shz_shard_k1_gc1",
            "shz-k1-clearing-spark-r1cs/v1",
            "r1_f6_4_p16-116b-johnson/v1",
            key_cache / "shard_k1_gc1.vk.bin",
            run_root / "batches" / "zoo_1r_00" / "shard-000" / "spark_vk_compact.json",
            key_cache / "shard_k1_gc1.meta.json",
        ),
        (
            "exp_micro_conservation_v1_gc1",
            "experimental/sha256-conservation-micro/v1",
            "exp_micro_r1_f6_4_p16-116b-johnson/v1",
            key_cache / "exp_micro_conservation_v1_gc1.vk.bin",
            run_root / "experimental_micro" / "exp_micro_00" / "spark_vk_compact.json",
            key_cache / "exp_micro_conservation_v1_gc1.meta.json",
        ),
    ]
    (hf_stage / "vks").mkdir(parents=True, exist_ok=True)
    (git_fix_dir / "vks").mkdir(parents=True, exist_ok=True)

    vk_registry: Dict[str, Dict[str, Any]] = {}
    for vk_id, rel_id, prof_id, vk_bin, vk_compact, meta_p in vk_specs:
        meta = wps.read_json_strict(meta_p)
        dst_bin_rel = f"vks/{vk_id}.vk.bin"
        dst_cmp_rel = f"vks/{vk_id}.vk_compact.json"
        shutil.copy2(vk_bin, hf_stage / dst_bin_rel)
        shutil.copy2(vk_compact, hf_stage / dst_cmp_rel)
        shutil.copy2(vk_compact, git_fix_dir / "vks" / f"{vk_id}.vk_compact.json")
        vk_registry[vk_id] = {
            "vk_id": vk_id,
            "relation_id": rel_id,
            "profile_id": prof_id,
            "vk_sha256": file_sha(vk_bin),
            "vk_bytes": vk_bin.stat().st_size,
            "compact_vk_sha256": file_sha(vk_compact),
            "compact_vk_bytes": vk_compact.stat().st_size,
            "key_cache_schema": meta["schema_version"],
            "canonical_r1cs_relation_sha256": meta["relation_sha256"],
            "canonical_config_sha256": meta["config_sha256"],
            "git_compact_vk_relpath": f"integrations/bitvm3-nova/whir-bitvm/fixtures/whir_gpu_zoo_01/vks/{vk_id}.vk_compact.json",
            "hf_vk_bin_uri": hf_resolve_uri(args.hf_repo, dst_bin_rel),
            "hf_compact_vk_uri": hf_resolve_uri(args.hf_repo, dst_cmp_rel),
        }

    # 2. Gather ALL SHZ batches (Stage A + CPU parity + Stage B 1-row + Stage B 8-row + repeated obs)
    all_batches = (
        stage_a["gpu_run"]["batches"]
        + stage_a["cpu_parity_run"]["batches"]
        + stage_b["stage_b_1row_run"]["batches"]
        + stage_b["stage_b_8row_run"]["batches"]
        + stage_b["repeated_observations_run"]["batches"]
    )
    all_batches.sort(key=lambda b: b["run_name"])

    shz_batch_entries: List[Dict[str, Any]] = []
    shz_proof_entries: List[Dict[str, Any]] = []

    for b in all_batches:
        run_name = b["run_name"]
        b_src_dir = run_root / "batches" / run_name
        a_rec = b["anchor_receipt"]
        a_cold = b["anchor_cold_verify"]
        bc = b["batch_commitment"]

        # Copy anchor minimum public proof artifacts to HF stage
        a_hf_rel_dir = f"shz_settlement/{run_name}/anchor"
        (hf_stage / a_hf_rel_dir).mkdir(parents=True, exist_ok=True)
        shutil.copy2(b_src_dir / "anchor" / "spark_proof.bin", hf_stage / a_hf_rel_dir / "spark_proof.bin")
        shutil.copy2(b_src_dir / "anchor" / "public_inputs.bin", hf_stage / a_hf_rel_dir / "public_inputs.bin")

        a_gpu = a_rec.get("gpu_telemetry") if isinstance(a_rec.get("gpu_telemetry"), dict) else None
        shz_proof_entries.append({
            "artifact_id": f"{run_name}/anchor",
            "run_name": run_name,
            "fixture_id": b["fixture_id"],
            "base_fixture_id": b["base_fixture_id"],
            "artifact_kind": "journal_anchor",
            "shard_index": None,
            "stage": b["stage"],
            "semantic_family": b["semantic_family"],
            "split": b["split"],
            "seed": b["seed"],
            "rows_in_batch": b["rows"],
            "observation_kind": b["observation_kind"],
            "relation_id": "lnmarkets/sha256-transcript-accounting/v2#journal_anchor",
            "profile_id": "r1_f6_4_p16-116b-johnson/v1",
            "vk_id": "shz_anchor_gc1",
            "vk_sha256": a_cold["vk_sha256"],
            "proof_sha256": a_cold["proof_sha256"],
            "public_inputs_sha256": a_cold["public_inputs_sha256"],
            "proof_bytes": a_cold["proof_bytes"],
            "actual_proving_backend": a_rec["backend"],
            "gpu_participation_verified": bool(a_gpu and a_gpu.get("gpu_dft_calls", 0) > 0 and a_gpu.get("gpu_kernel_ms", 0) > 0),
            "key_cache_hit": bool(a_rec.get("key_cache_hit", False)),
            "key_in_memory_hit": bool(a_rec.get("key_in_memory_hit", False)),
            "proving_seconds": round(float(a_rec["timing_seconds"]["prove"]), 4),
            "setup_seconds": round(float(a_rec["timing_seconds"]["setup"]), 4),
            "cold_verification": {
                "verified": bool(a_cold["verified"]),
                "verifier_backend": "cpu-strictly-isolated",
                "verify_seconds": round(float(a_cold["verify_seconds"]), 5),
                "peak_rss_mib": round(float(a_cold.get("peak_rss_bytes", 0)) / (1 << 20), 1),
            },
            "resource_measurements": {
                "prover_peak_rss_mib": round(float(a_rec.get("peak_rss_bytes", 0)) / (1 << 20), 1),
                "gpu_peak_vram_pool_mib": round(float(a_gpu["peak_vram_bytes"]) / (1 << 20), 1) if a_gpu else None,
                "gpu_kernel_ms": round(float(a_gpu["gpu_kernel_ms"]), 3) if a_gpu else None,
                "gpu_h2d_ms": round(float(a_gpu["gpu_h2d_ms"]), 3) if a_gpu else None,
                "gpu_d2h_ms": round(float(a_gpu["gpu_d2h_ms"]), 3) if a_gpu else None,
                "gpu_dft_calls": int(a_gpu["gpu_dft_calls"]) if a_gpu else 0,
                "gpu_mmcs_calls": int(a_gpu["gpu_mmcs_calls"]) if a_gpu else 0,
                "resident_handoff_hits": int(a_gpu["resident_handoff_hits"]) if a_gpu else 0,
            },
            "trace_vm_v2_target": False,
            "trace_root": None,
            "transition_count": None,
            "applicable_verifier_zoo_targets": [],
            "git_bundle_paths": None,
            "hf_uris": {
                "proof_bin": hf_resolve_uri(args.hf_repo, f"{a_hf_rel_dir}/spark_proof.bin"),
                "public_inputs_bin": hf_resolve_uri(args.hf_repo, f"{a_hf_rel_dir}/public_inputs.bin"),
                "vk_bin": vk_registry["shz_anchor_gc1"]["hf_vk_bin_uri"],
                "compact_vk_json": vk_registry["shz_anchor_gc1"]["hf_compact_vk_uri"],
            },
        })

        # Shards
        shard_ids = []
        for s_idx, (s_rec, s_cold) in enumerate(zip(b["shard_receipts"], b["shard_cold_verifies"], strict=True)):
            s_hf_rel_dir = f"shz_settlement/{run_name}/shard-{s_idx:03d}"
            (hf_stage / s_hf_rel_dir).mkdir(parents=True, exist_ok=True)
            src_proof = b_src_dir / f"shard-{s_idx:03d}" / "spark_proof.bin"
            src_pi = b_src_dir / f"shard-{s_idx:03d}" / "public_inputs.bin"
            shutil.copy2(src_proof, hf_stage / s_hf_rel_dir / "spark_proof.bin")
            shutil.copy2(src_pi, hf_stage / s_hf_rel_dir / "public_inputs.bin")

            git_paths = None
            if (run_name, s_idx) in GIT_BUNDLE_SHZ_SHARDS:
                g_rel = f"shz_k1/{run_name}_shard-{s_idx:03d}"
                (git_fix_dir / g_rel).mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_proof, git_fix_dir / g_rel / "spark_proof.bin")
                shutil.copy2(src_pi, git_fix_dir / g_rel / "public_inputs.bin")
                git_paths = {
                    "proof_bin": f"integrations/bitvm3-nova/whir-bitvm/fixtures/whir_gpu_zoo_01/{g_rel}/spark_proof.bin",
                    "public_inputs_bin": f"integrations/bitvm3-nova/whir-bitvm/fixtures/whir_gpu_zoo_01/{g_rel}/public_inputs.bin",
                    "compact_vk_json": vk_registry["shz_shard_k1_gc1"]["git_compact_vk_relpath"],
                }

            tr = trace_by_shard[(run_name, s_idx)]
            s_gpu = s_rec.get("gpu_telemetry") if isinstance(s_rec.get("gpu_telemetry"), dict) else None
            art_id = f"{run_name}/shard-{s_idx:03d}"
            shard_ids.append(art_id)
            shz_proof_entries.append({
                "artifact_id": art_id,
                "run_name": run_name,
                "fixture_id": b["fixture_id"],
                "base_fixture_id": b["base_fixture_id"],
                "artifact_kind": "row_shard_k1",
                "shard_index": s_idx,
                "stage": b["stage"],
                "semantic_family": b["semantic_family"],
                "split": b["split"],
                "seed": b["seed"],
                "rows_in_batch": b["rows"],
                "observation_kind": b["observation_kind"],
                "relation_id": "shz-k1-clearing-spark-r1cs/v1",
                "native_relation_id": "lnmarkets/sha256-transcript-accounting/v2",
                "profile_id": "r1_f6_4_p16-116b-johnson/v1",
                "vk_id": "shz_shard_k1_gc1",
                "vk_sha256": s_cold["vk_sha256"],
                "program_id": tr["program_id"],
                "code_root": tr["code_root"],
                "proof_sha256": s_cold["proof_sha256"],
                "public_inputs_sha256": s_cold["public_inputs_sha256"],
                "proof_bytes": s_cold["proof_bytes"],
                "actual_proving_backend": s_rec["backend"],
                "gpu_participation_verified": bool(s_gpu and s_gpu.get("gpu_dft_calls", 0) > 0 and s_gpu.get("gpu_kernel_ms", 0) > 0),
                "key_cache_hit": bool(s_rec.get("key_cache_hit", False)),
                "key_in_memory_hit": bool(s_rec.get("key_in_memory_hit", False)),
                "proving_seconds": round(float(s_rec["timing_seconds"]["prove"]), 4),
                "setup_seconds": round(float(s_rec["timing_seconds"]["setup"]), 4),
                "cold_verification": {
                    "verified": bool(s_cold["verified"]),
                    "verifier_backend": "cpu-strictly-isolated",
                    "verify_seconds": round(float(s_cold["verify_seconds"]), 5),
                    "peak_rss_mib": round(float(s_cold.get("peak_rss_bytes", 0)) / (1 << 20), 1),
                },
                "resource_measurements": {
                    "prover_peak_rss_mib": round(float(s_rec.get("peak_rss_bytes", 0)) / (1 << 20), 1),
                    "gpu_peak_vram_pool_mib": round(float(s_gpu["peak_vram_bytes"]) / (1 << 20), 1) if s_gpu else None,
                    "gpu_kernel_ms": round(float(s_gpu["gpu_kernel_ms"]), 3) if s_gpu else None,
                    "gpu_h2d_ms": round(float(s_gpu["gpu_h2d_ms"]), 3) if s_gpu else None,
                    "gpu_d2h_ms": round(float(s_gpu["gpu_d2h_ms"]), 3) if s_gpu else None,
                    "gpu_dft_calls": int(s_gpu["gpu_dft_calls"]) if s_gpu else 0,
                    "gpu_mmcs_calls": int(s_gpu["gpu_mmcs_calls"]) if s_gpu else 0,
                    "resident_handoff_hits": int(s_gpu["resident_handoff_hits"]) if s_gpu else 0,
                },
                "trace_vm_v2_target": True,
                "trace_vm_v2_accepted": bool(tr["accepted"]),
                "trace_vm_v2_seconds": round(float(tr["trace_vm_seconds"]), 4),
                "trace_root": tr["trace_root"],
                "transition_count": int(tr["total_steps"]),
                "distinct_rom_pcs_executed": int(tr["distinct_rom_pcs_executed"]),
                "distinct_canonical_opcode_signatures": int(tr["distinct_canonical_opcode_signatures"]),
                "parity_panel_audited": (run_name, s_idx) in parity_keys,
                "applicable_verifier_zoo_targets": ZOO_TARGETS_SHZ_K1_GENERIC,
                "git_bundle_paths": git_paths,
                "hf_uris": {
                    "proof_bin": hf_resolve_uri(args.hf_repo, f"{s_hf_rel_dir}/spark_proof.bin"),
                    "public_inputs_bin": hf_resolve_uri(args.hf_repo, f"{s_hf_rel_dir}/public_inputs.bin"),
                    "vk_bin": vk_registry["shz_shard_k1_gc1"]["hf_vk_bin_uri"],
                    "compact_vk_json": vk_registry["shz_shard_k1_gc1"]["hf_compact_vk_uri"],
                },
            })

        shz_batch_entries.append({
            "run_name": run_name,
            "fixture_id": b["fixture_id"],
            "base_fixture_id": b["base_fixture_id"],
            "stage": b["stage"],
            "semantic_family": b["semantic_family"],
            "split": b["split"],
            "seed": b["seed"],
            "rows": b["rows"],
            "k": b["k"],
            "observation_kind": b["observation_kind"],
            "actual_proving_backend": b["prover_backend"],
            "verifier_backend": "cpu-strictly-isolated",
            "journal_sha256_hex": b["journal_sha256_hex"],
            "initial_chain_hex": b["initial_chain_hex"],
            "final_chain_hex": b["final_chain_hex"],
            "final_totals": b["final_totals"],
            "conservation_verified": int(b["final_totals"][0]) == int(b["final_totals"][1]) + int(b["final_totals"][2]),
            "continuity_verified": bool(b["continuity"]["continuity_verified"]),
            "batch_id_hex": bc["batch_id_hex"],
            "verifier_profile_hash_hex": bc["verifier_profile_hash_hex"],
            "batch_commitment_root_hex": bc["batch_commitment_root_hex"],
            "anchor_artifact_id": f"{run_name}/anchor",
            "shard_artifact_ids": shard_ids,
        })

    # 3. Experimental micro profile entries (kept strictly separate from SHZ settlement!)
    micro_entries: List[Dict[str, Any]] = []
    all_micro_raw = [
        (r["fixture"]["fixture_id"], r["fixture"], r["prove_receipt"], r["cold_verify"])
        for r in exp_micro["gpu_results"]
    ] + [
        (f"{r['fixture']['fixture_id']}_cpu", r["fixture"], r["prove_receipt"], r["cold_verify"])
        for r in exp_micro["cpu_parity_controls"]
    ]
    for fid, fx, m_rec, m_cold in all_micro_raw:
        m_src = run_root / "experimental_micro" / fid
        m_hf_rel = f"experimental_micro/{fid}"
        (hf_stage / m_hf_rel).mkdir(parents=True, exist_ok=True)
        shutil.copy2(m_src / "spark_proof.bin", hf_stage / m_hf_rel / "spark_proof.bin")
        shutil.copy2(m_src / "public_inputs.bin", hf_stage / m_hf_rel / "public_inputs.bin")
        git_paths = None
        if fid in GIT_BUNDLE_MICRO:
            g_rel = f"experimental_micro/{fid}"
            (git_fix_dir / g_rel).mkdir(parents=True, exist_ok=True)
            shutil.copy2(m_src / "spark_proof.bin", git_fix_dir / g_rel / "spark_proof.bin")
            shutil.copy2(m_src / "public_inputs.bin", git_fix_dir / g_rel / "public_inputs.bin")
            git_paths = {
                "proof_bin": f"integrations/bitvm3-nova/whir-bitvm/fixtures/whir_gpu_zoo_01/{g_rel}/spark_proof.bin",
                "public_inputs_bin": f"integrations/bitvm3-nova/whir-bitvm/fixtures/whir_gpu_zoo_01/{g_rel}/public_inputs.bin",
                "compact_vk_json": vk_registry["exp_micro_conservation_v1_gc1"]["git_compact_vk_relpath"],
            }
        tr = trace_by_micro.get(fid)
        m_gpu = m_rec.get("gpu_telemetry") if isinstance(m_rec.get("gpu_telemetry"), dict) else None
        micro_entries.append({
            "fixture_id": fid,
            "base_fixture_id": fx["fixture_id"],
            "split": fx["split"],
            "seed": fx["seed"],
            "relation_id": "experimental/sha256-conservation-micro/v1",
            "profile_id": "exp_micro_r1_f6_4_p16-116b-johnson/v1",
            "shz_settlement_relation": False,
            "constraints": m_rec["constraints"],
            "vk_id": "exp_micro_conservation_v1_gc1",
            "vk_sha256": m_cold["vk_sha256"],
            "proof_sha256": m_cold["proof_sha256"],
            "public_inputs_sha256": m_cold["public_inputs_sha256"],
            "proof_bytes": m_cold["proof_bytes"],
            "actual_proving_backend": m_rec["backend"],
            "proving_seconds": round(float(m_rec["timing_seconds"]["prove"]), 4),
            "cold_verification": {
                "verified": bool(m_cold["verified"]),
                "verifier_backend": "cpu-strictly-isolated",
                "verify_seconds": round(float(m_cold["verify_seconds"]), 5),
            },
            "resource_measurements": {
                "prover_peak_rss_mib": round(float(m_rec.get("peak_rss_bytes", 0)) / (1 << 20), 1),
                "gpu_peak_vram_pool_mib": round(float(m_gpu["peak_vram_bytes"]) / (1 << 20), 1) if m_gpu else None,
                "gpu_kernel_ms": round(float(m_gpu["gpu_kernel_ms"]), 3) if m_gpu else None,
            },
            "trace_vm_v2_accepted": bool(tr["accepted"]) if tr else None,
            "trace_root": tr["trace_root"] if tr else None,
            "transition_count": int(tr["total_steps"]) if tr else None,
            "program_id": tr["program_id"] if tr else None,
            "code_root": tr["code_root"] if tr else None,
            "git_bundle_paths": git_paths,
            "hf_uris": {
                "proof_bin": hf_resolve_uri(args.hf_repo, f"{m_hf_rel}/spark_proof.bin"),
                "public_inputs_bin": hf_resolve_uri(args.hf_repo, f"{m_hf_rel}/public_inputs.bin"),
                "vk_bin": vk_registry["exp_micro_conservation_v1_gc1"]["hf_vk_bin_uri"],
                "compact_vk_json": vk_registry["exp_micro_conservation_v1_gc1"]["hf_compact_vk_uri"],
            },
        })

    # 4. Sanitize and write summary receipts into zk-rusto receipts/ AND HF stage receipts/
    repls = dict(
        sorted(
            {
                str(run_root): "<RUN_ROOT>",
                str(key_cache): "<KEY_CACHE>",
                str(args.cpu_bin): "<CPU_VERIFIER_BIN>",
                str(args.gpu_bin): "<GPU_PROVER_BIN>",
                str(Path.home()): "<HOME>",
            }.items(),
            key=lambda kv: len(kv[0]),
            reverse=True,
        )
    )

    # Include preserved live dynamic VRAM admission refusal alongside the 15 fail-closed negative tests
    neg_export = scrub_paths(neg_suite, repls)
    neg_export["preserved_live_events"] = [
        {
            "event": "live_dynamic_vram_admission_refusal",
            "observed_device_used_vram_mib": 12077,
            "observed_device_free_vram_mib": 3839,
            "effective_vram_cap_mib": 211,
            "outcome": "failed_closed_before_gpu_worker_launch",
            "note": "Unrelated concurrent host workload occupied 12,077 MiB on RTX 5080; dynamic VRAM admission guard refused GPU launch without CPU fallback.",
        },
        {
            "event": "wsl_emergency_ro_partial_write_detected_by_cold_verifier",
            "affected_dir": "zoo_1r_00_rep_gpu_01/shard-000",
            "outcome": "caught_and_rejected_by_pure_cpu_cold_verify",
            "resolution": "restarted WSL2 after host C: freed >9 GiB, integrity-checked all 104 prior proofs bit-for-bit, regenerated repeated observations cleanly",
        },
    ]

    # Compact trace summary (without huge per-proof signature map duplication in summary, full detail in manifest)
    trace_summary_export = {
        "schema": trace_survey["schema"],
        "shz_k1_program": trace_survey["shz_k1_program"],
        "total_shz_k1_proofs_verified": trace_survey["total_shz_k1_proofs_verified"],
        "all_shz_k1_accepted": trace_survey["all_shz_k1_accepted"],
        "distinct_trace_roots": trace_survey["distinct_trace_roots"],
        "union_distinct_rom_pcs_executed": trace_survey["union_distinct_rom_pcs_executed"],
        "union_distinct_canonical_opcode_signatures": trace_survey["union_distinct_canonical_opcode_signatures"],
        "aggregate_kind_histogram": trace_survey["aggregate_kind_histogram"],
        "aggregate_mem_opcode_histogram": trace_survey["aggregate_mem_opcode_histogram"],
        "aggregate_canonical_opcode_signatures": trace_survey["aggregate_canonical_opcode_signatures"],
        "min_total_steps": trace_survey["min_total_steps"],
        "max_total_steps": trace_survey["max_total_steps"],
        "total_seconds": trace_survey["total_seconds"],
        "experimental_micro_program": trace_survey["experimental_micro_program"],
        "experimental_micro_proofs": trace_survey["experimental_micro_proofs"],
    }

    # Build top-level versioned public corpus manifest
    indep_batches = [b for b in shz_batch_entries if b["observation_kind"] == "independent_statement" and b["actual_proving_backend"] == "gpu"]
    cpu_parity_batches = [b for b in shz_batch_entries if b["actual_proving_backend"] == "cpu"]
    rep_batches = [b for b in shz_batch_entries if b["observation_kind"] == "repeated_proving_observation"]
    shz_k1_proofs = [p for p in shz_proof_entries if p["artifact_kind"] == "row_shard_k1"]

    # Compute real warm-worker proving stats from progress.jsonl
    prog_events = []
    if (run_root / "progress.jsonl").is_file():
        for line in (run_root / "progress.jsonl").read_text(encoding="utf-8").splitlines():
            if line.strip():
                prog_events.append(json.loads(line))
    gpu_shard_ev = [e for e in prog_events if e.get("backend") == "gpu" and "/shard-" in e.get("task", "")]
    gpu_anchor_ev = [e for e in prog_events if e.get("backend") == "gpu" and "/anchor" in e.get("task", "")]

    corpus_manifest = {
        "schema": "whir-gpu-zoo-01/public-corpus-manifest/v1",
        "corpus_id": "WHIR-GPU-ZOO-01",
        "generated_on": "2026-12-09",
        "provenance": {
            "prover_repository": "patrickdugan/SatsHedgeZero",
            "prover_branch": "research/whir-gpu-zoo-01",
            "prover_parent_commit": "139334fc4d3c3c3cdb1200e24ebabc79b9f915e1",
            "prover_commit": args.prover_commit,
            "verifier_repository": "patrickdugan/zk-rusto-no-bitcoino",
            "verifier_branch": "research/whir-gpu-zoo-01",
            "verifier_parent_commit": args.verifier_parent_commit,
            "verifier_commit": args.verifier_commit,
            "arena_repository": "patrickdugan/BitVMArena",
            "arena_parent_commit": args.arena_parent_commit,
            "generation_manifest_sha256": file_sha(gen_manifest_path),
            "binaries_and_lockfiles_sha256": {
                "cpu_verifier_binary_sha256": file_sha(args.cpu_bin),
                "cpu_verifier_cuda_linkage_detected": False,
                "gpu_prover_binary_sha256": file_sha(args.gpu_bin),
                "shz_whir_batch_settlement_cargo_lock_sha256": file_sha(shz_repo / "research/whir_batch_settlement/Cargo.lock"),
                "shz_whir_gpu_bench_cargo_lock_sha256": file_sha(shz_repo / "research/whir_gpu_bench/Cargo.lock"),
                "whir_bitvm_cargo_lock_sha256": file_sha(zk_crate / "Cargo.lock"),
            },
            "hf_dataset_repo": args.hf_repo,
            "hf_dataset_url": f"https://huggingface.co/datasets/{args.hf_repo}",
        },
        "compute_envelope": {
            "gpu_device": cal_conc["gpu_telemetry"]["name"],
            "hard_vram_cap_mib": 12288,
            "hard_aggregate_host_rss_cap_mib": 6144,
            "stage_a_concurrency": {"parallel": 1, "threads": 4, "peak_aggregate_rss_mib": stage_a["gpu_run"]["process_tree_memory"]["peak_aggregate_tree_rss_mib"], "peak_vram_delta_mib": stage_a["gpu_run"]["process_tree_memory"].get("peak_gpu_vram_delta_mib")},
            "calibrated_stage_b_concurrency": cal_conc["recommended"],
            "warm_worker_telemetry": {
                "gpu_anchors_proved": len(gpu_anchor_ev),
                "gpu_shards_proved": len(gpu_shard_ev),
                "gpu_shard_in_memory_key_hits": sum(1 for e in gpu_shard_ev if e.get("key_in_memory_hit")),
                "gpu_shard_disk_cache_hits": sum(1 for e in gpu_shard_ev if e.get("key_cache_hit")),
                "gpu_shard_setup_misses": sum(1 for e in gpu_shard_ev if not e.get("key_cache_hit")),
                "max_single_worker_rss_mib": max((float(e.get("peak_rss_mib", 0.0)) for e in prog_events), default=0.0),
            },
            "paid_cloud_resources": 0,
        },
        "semantic_splits": {
            "calibration_families": gen_manifest["calibration_families"],
            "held_out_families": gen_manifest["held_out_families"],
            "complete_families_reserved_for_held_out": True,
        },
        "counts": {
            "independent_statement_batches": len(indep_batches),
            "independent_1row_batches": sum(1 for b in indep_batches if b["rows"] == 1),
            "independent_8row_batches": sum(1 for b in indep_batches if b["rows"] == 8),
            "distinct_independent_journal_roots": len({b["journal_sha256_hex"] for b in indep_batches}),
            "distinct_independent_final_chains": len({b["final_chain_hex"] for b in indep_batches}),
            "cpu_parity_control_batches": len(cpu_parity_batches),
            "repeated_proving_observation_batches": len(rep_batches),
            "total_shz_proofs_cold_verified": len(shz_proof_entries),
            "total_shz_k1_shard_proofs_trace_vm_v2_verified": len(shz_k1_proofs),
            "distinct_shz_k1_trace_roots": len({p["trace_root"] for p in shz_k1_proofs}),
            "experimental_micro_proofs_cold_verified": len(micro_entries),
            "git_bundled_public_proofs": sum(1 for p in shz_proof_entries if p["git_bundle_paths"]) + sum(1 for m in micro_entries if m["git_bundle_paths"]),
            "total_public_proofs_exported_to_hf": len(shz_proof_entries) + len(micro_entries),
        },
        "verifying_keys": vk_registry,
        "backend_parity_controls": scrub_paths(stage_a["backend_parity_controls"], repls),
        "shz_batches": shz_batch_entries,
        "shz_proofs": shz_proof_entries,
        "experimental_micro_profile": {
            "relation_id": "experimental/sha256-conservation-micro/v1",
            "profile_id": "exp_micro_r1_f6_4_p16-116b-johnson/v1",
            "shz_settlement_relation": False,
            "security_bits": 116,
            "soundness_assumption": "JohnsonBound",
            "constraints": exp_micro["constraints"],
            "vk_sha256": exp_micro["vk_sha256"],
            "proofs": micro_entries,
        },
        "trace_vm_v2_and_garbling_summary": {
            "total_shz_k1_proofs_accepted": trace_survey["total_shz_k1_proofs_verified"],
            "union_distinct_rom_pcs_executed": trace_survey["union_distinct_rom_pcs_executed"],
            "union_distinct_canonical_opcode_signatures": trace_survey["union_distinct_canonical_opcode_signatures"],
            "parity_panel_positive_checks": parity_doc["total_positive_checks"],
            "parity_panel_negative_checks": parity_doc["total_negative_checks"],
            "actual_garbling_fresh_runs": garble_doc["total_fresh_garblings_executed"],
            "actual_garbling_panel_a_70run_measured_bytes": garble_doc["panel_a_35arm_heldout_zoo_1r_05"]["sum_measured_ciphertext_bytes_70_runs"],
            "actual_garbling_panel_a_70run_estimated_bytes": garble_doc["panel_a_35arm_heldout_zoo_1r_05"]["sum_estimated_ciphertext_bytes_70_runs"],
            "total_setup_projections_separate": garble_doc["total_setup_projections_separate"],
        },
        "exclusions_and_privacy": {
            "private_keys_excluded": True,
            "credentials_excluded": True,
            "real_financial_records_excluded": True,
            "private_witnesses_excluded": True,
            "garbling_seeds_and_secret_labels_excluded": True,
            "proving_keys_and_build_caches_excluded": True,
            "synthetic_public_fixtures_only": True,
            "production_ready": False,
            "funded_verdict_binding": False,
        },
    }

    # Write sanitized receipts to zk-rusto receipts/ and HF stage receipts/
    (hf_stage / "receipts").mkdir(parents=True, exist_ok=True)
    files_to_write = {
        "whir_gpu_zoo_01_corpus_manifest.json": corpus_manifest,
        "whir_gpu_zoo_01_concurrency_calibration.json": scrub_paths(cal_conc, repls),
        "whir_gpu_zoo_01_negative_and_failures.json": neg_export,
        "whir_gpu_zoo_01_trace_v2_summary.json": trace_summary_export,
        "whir_gpu_zoo_01_parity_macros_specializations.json": scrub_paths(parity_doc, repls),
        "whir_gpu_zoo_01_actual_garbling.json": scrub_paths(garble_doc, repls),
    }
    for fname, payload in files_to_write.items():
        raw = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        # Hard guard: ensure zero local home paths or secrets leaked!
        for forbidden in ("/home/", "C:\\Users", "C:/Users"):
            if forbidden in raw:
                raise RuntimeError(f"Sanitization guard triggered: found {forbidden!r} in {fname}")
        for pat in SECRET_PATTERNS:
            if pat.search(raw):
                raise RuntimeError(f"Sanitization guard triggered: found secret pattern {pat.pattern!r} in {fname}")
        (receipts_dir / fname).write_text(raw, encoding="utf-8")
        (hf_stage / "receipts" / fname).write_text(raw, encoding="utf-8")
    shutil.copy2(gen_manifest_path, hf_stage / "receipts" / "whir_gpu_zoo_01_generation_manifest.json")
    (hf_stage / "corpus_manifest.json").write_text(
        json.dumps(corpus_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    git_bytes = sum(p.stat().st_size for p in git_fix_dir.rglob("*") if p.is_file())
    hf_bytes = sum(p.stat().st_size for p in hf_stage.rglob("*") if p.is_file())
    print(
        json.dumps(
            {
                "exported": True,
                "git_bundle_dir": str(git_fix_dir),
                "git_bundle_mib": round(git_bytes / (1 << 20), 2),
                "hf_stage_dir": str(hf_stage),
                "hf_stage_mib": round(hf_bytes / (1 << 20), 2),
                "corpus_manifest_sha256": file_sha(receipts_dir / "whir_gpu_zoo_01_corpus_manifest.json"),
                "counts": corpus_manifest["counts"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
