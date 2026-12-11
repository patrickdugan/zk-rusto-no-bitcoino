#!/usr/bin/env python3
"""RAMZK-04 experiment runner and deterministic verifier.

Generates or verifies:
- `zetaproofs_payment.json`: native libsodium Ristretto255 bounded arithmetic
  payment subrelation (n=2, n=4; direct, field, crt) + commitment/residue linkage ledger.
- `ramfri_arm.json`: separate RamFRI coding research arm (exact finite tester redesign,
  folding/correlated agreement, evaluation-binding attack & RS quotient control).
- `summary.json`: consolidated table across Bitcoin Core 31.1 regtest, WHIR Full-ZK CPU,
  WHIR SPARK CPU, WHIR SPARK RTX 5080 GPU (independently pure-CPU verified), ZetaProofs,
  and RamFRI.
- `manifest.json`: SHA-256 manifest of all RAMZK-04 source files, fixtures, and receipts,
  plus frozen RAMZK-01/RAMZK-02 dependency verification.
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for _sub in ("ramzk01", "ramzk02", "ramzk04"):
    _p = str(RESEARCH / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ramzk04 import ramfri_arm, zeta_payment  # noqa: E402

VOLATILE_KEYS = {
    "prover_ms",
    "verifier_ms",
    "elapsed_ms",
    "total_elapsed_ms",
    "peak_rss_bytes",
    "peak_rss_mib",
}


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n"


def strip_volatile(obj):
    if isinstance(obj, dict):
        return {k: strip_volatile(v) for k, v in obj.items() if k not in VOLATILE_KEYS}
    if isinstance(obj, list):
        return [strip_volatile(x) for x in obj]
    return obj


def verify_frozen_dependencies() -> dict:
    dep_info = {}
    for stage, pinned_commit in (
        ("ramzk01", "94be68da3cd901d0ba77fb6eb2e71e4948e70c2c"),
        ("ramzk02", "988e8f964984f9709a384ff2831b4d0cff499519"),
    ):
        stage_dir = RESEARCH / stage
        manifest_path = stage_dir / "results" / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for rel, expected_hash in manifest["source_sha256"].items():
            actual = sha256((stage_dir / rel).read_bytes()).hexdigest()
            if actual != expected_hash:
                raise ValueError(f"frozen dependency {stage}/{rel} modified")
        dep_info[stage] = {
            "commit": pinned_commit,
            "manifest_sha256": sha256(manifest_path.read_bytes()).hexdigest(),
            "checked_files": len(manifest["source_sha256"]),
        }
    return dep_info


def source_hashes() -> dict[str, str]:
    out: dict[str, str] = {}
    for path in sorted(HERE.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(HERE).parts
        if any(p in ("__pycache__", "target", "bundle", "results") for p in rel_parts):
            continue
        if path.suffix in (".py", ".rs", ".toml", ".lock", ".json", ".md") or path.name == ".gitignore":
            out[path.relative_to(HERE).as_posix()] = sha256(path.read_bytes()).hexdigest()
    return out


def build_summary(results_dir: Path, payment_receipt: dict, zeta_res: dict, ramfri_res: dict) -> dict:
    whir_full_zk = json.loads((results_dir / "whir_full_zk_cpu.json").read_text(encoding="utf-8"))
    whir_spark_cpu = json.loads((results_dir / "whir_spark_cpu.json").read_text(encoding="utf-8"))
    whir_spark_gpu = json.loads((results_dir / "whir_spark_gpu.json").read_text(encoding="utf-8"))
    cold_cpu_of_cpu = json.loads(
        (results_dir / "whir_cold_cpu_verify_of_cpu_proof.json").read_text(encoding="utf-8")
    )
    cold_cpu_of_gpu = json.loads(
        (results_dir / "whir_cold_cpu_verify_of_gpu_proof.json").read_text(encoding="utf-8")
    )

    # Mandatory cross-receipt invariants.
    assert whir_full_zk["verified"] and whir_full_zk["zero_knowledge"]
    assert whir_spark_cpu["verified"] and not whir_spark_cpu["zero_knowledge"]
    assert whir_spark_gpu["verified"] and not whir_spark_gpu["zero_knowledge"]
    assert whir_spark_cpu["vk_sha256"] == whir_spark_gpu["vk_sha256"] == cold_cpu_of_gpu["vk_sha256"]
    assert whir_full_zk["relation_digest_hex"] == whir_spark_cpu["relation_digest_hex"] == whir_spark_gpu["relation_digest_hex"]
    assert cold_cpu_of_cpu["verified"] and cold_cpu_of_gpu["verified"]
    assert cold_cpu_of_gpu["proof_sha256"] == whir_spark_gpu["proof_sha256"]
    assert cold_cpu_of_cpu["proof_sha256"] == whir_spark_cpu["proof_sha256"]
    assert all(c["rejected"] for c in whir_full_zk["tamper_checks"])
    assert all(c["rejected"] for c in whir_spark_cpu["tamper_checks"])
    assert all(c["rejected"] for c in whir_spark_gpu["tamper_checks"])
    assert all(c["rejected"] for c in cold_cpu_of_gpu["tamper_checks"])

    gpu_prove_speedup = round(whir_spark_cpu["prove_ms"] / whir_spark_gpu["prove_ms"], 3)
    gpu_tel = whir_spark_gpu["gpu_prove_telemetry"]

    return {
        "schema": "ramzk04.summary.v1",
        "date": "2026-12-11",
        "pinned_revisions": {
            "bitvm_arena_base": "a12ac407b268fc09ef9f2f197823b1a0ae9ee379",
            "zk_rusto_base": "988e8f964984f9709a384ff2831b4d0cff499519",
            "spartan_whir": "14d6da4211eda59e65cfd0af5e2dcd89d523edc3",
            "plonky3": "458ef546a251ab4d9d73c453d24a414334786ca0",
            "shz_whir_gpu_bench": "139334fc4d3c3c3cdb1200e24ebabc79b9f915e1",
        },
        "bitcoin_core_regtest_receipt": {
            "execution_layer": payment_receipt["execution_layer"],
            "core_version": payment_receipt["core_version"],
            "binary_sha256": payment_receipt["binary_sha256"],
            "blockhash": payment_receipt["blockhash"],
            "height": payment_receipt["height"],
            "confirmations": payment_receipt["confirmations"],
            "txid": payment_receipt["txid"],
            "vout": payment_receipt["vout"],
            "amount_sat": payment_receipt["amount_sat"],
            "invoice_script_hex": payment_receipt["invoice_script_hex"],
            "core_txoutproof_bytes": payment_receipt["core_txoutproof_bytes"],
            "zk_proof_executed_by_core": False,
        },
        "whir_payment_proofs": {
            "statement_schema": whir_full_zk["statement_schema"],
            "relation_digest_hex": whir_full_zk["relation_digest_hex"],
            "circuit_accounting": whir_full_zk["circuit_accounting"],
            "spark_verifier_ops": whir_full_zk["spark_verifier_ops"],
            "full_zk_spark_cpu": {
                "zero_knowledge": True,
                "vk_sha256": whir_full_zk["vk_sha256"],
                "vk_bytes": whir_full_zk["vk_bytes"],
                "proof_sha256": whir_full_zk["proof_sha256"],
                "proof_bytes": whir_full_zk["proof_bytes"],
                "setup_ms": whir_full_zk["setup_ms"],
                "prove_ms": whir_full_zk["prove_ms"],
                "verify_ms": whir_full_zk["verify_ms"],
                "peak_rss_mib": whir_full_zk["peak_rss_mib"],
                "verified": whir_full_zk["verified"],
                "tamper_checks_rejected": len(whir_full_zk["tamper_checks"]),
            },
            "transparent_spark_cpu": {
                "zero_knowledge": False,
                "vk_sha256": whir_spark_cpu["vk_sha256"],
                "vk_bytes": whir_spark_cpu["vk_bytes"],
                "proof_sha256": whir_spark_cpu["proof_sha256"],
                "proof_bytes": whir_spark_cpu["proof_bytes"],
                "setup_ms": whir_spark_cpu["setup_ms"],
                "prove_ms": whir_spark_cpu["prove_ms"],
                "verify_ms": whir_spark_cpu["verify_ms"],
                "cold_cpu_verify_ms": cold_cpu_of_cpu["verify_ms"],
                "peak_rss_mib": whir_spark_cpu["peak_rss_mib"],
                "verified": whir_spark_cpu["verified"] and cold_cpu_of_cpu["verified"],
            },
            "transparent_spark_gpu_rtx5080": {
                "zero_knowledge": False,
                "vk_sha256": whir_spark_gpu["vk_sha256"],
                "vk_matches_cpu": whir_spark_cpu["vk_sha256"] == whir_spark_gpu["vk_sha256"],
                "proof_sha256": whir_spark_gpu["proof_sha256"],
                "proof_bytes": whir_spark_gpu["proof_bytes"],
                "hydration_ms": whir_spark_gpu["hydration_ms"],
                "prove_ms": whir_spark_gpu["prove_ms"],
                "prove_speedup_vs_cpu": gpu_prove_speedup,
                "verify_ms_in_process_cpu": whir_spark_gpu["verify_ms"],
                "cold_pure_cpu_verify_ms": cold_cpu_of_gpu["verify_ms"],
                "cold_pure_cpu_verified": cold_cpu_of_gpu["verified"],
                "peak_host_rss_mib": whir_spark_gpu["peak_rss_mib"],
                "peak_vram_mib": round(gpu_tel["peak_vram_bytes"] / (1024.0 * 1024.0), 2),
                "gpu_kernel_ms": gpu_tel["gpu_kernel_ms"],
                "gpu_h2d_ms": gpu_tel["gpu_h2d_ms"],
                "gpu_d2h_ms": gpu_tel["gpu_d2h_ms"],
                "gpu_h2d_bytes": gpu_tel["gpu_h2d_bytes"],
                "gpu_d2h_bytes": gpu_tel["gpu_d2h_bytes"],
                "resident_handoff_hits": gpu_tel["resident_handoff_hits"],
                "gpu_full_zk_supported": False,
                "gpu_full_zk_note": (
                    "shz-whir-gpu-bench accelerates non-ZK Spartan-WHIR SPARK commitments/openings; "
                    "hiding mask-polynomial Full-ZK WHIR currently executes on CPU."
                ),
            },
        },
        "zetaproofs_payment_subrelation": {
            "execution_layer": zeta_res["execution_layer"],
            "payment_anchor_digest": zeta_res["payment_anchor_digest"],
            "all_honest_accepted": zeta_res["all_honest_accepted"],
            "shared_input_commitments_verified": zeta_res["shared_input_commitments_verified"],
            "tamper_controls_passed": all(zeta_res["tamper_controls"].values()),
            "intra_linkage_deltas": zeta_res["intra_zetaproofs_linkage_deltas"],
            "cross_backend_linkage": zeta_res["cross_backend_linkage_ledger"],
            "post_quantum": False,
        },
        "ramfri_coding_research_arm": {
            "execution_layer": ramfri_res["execution_layer"],
            "separate_from_payment_proof_backend": True,
            "replaces_whir": False,
            "decision": ramfri_res["decision"],
            "tester_summary": [
                {
                    "tester": t["tester"],
                    "exact_alpha": t["exact_alpha"],
                    "min_queries_128bit": t["min_queries_128bit_with_replacement"],
                    "opened_symbols": t["opened_symbols"],
                    "total_symbols": t["total_symbols"],
                    "merkle_payload_bytes": t["merkle_payload_bytes"],
                }
                for t in ramfri_res["tester_redesign"]["testers"]
            ],
            "rs_quotient_control_exact_mds_gap": ramfri_res["evaluation_binding"][
                "rs_quotient_control_F257"
            ]["exact_mds_gap_verified"],
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--check", type=Path)
    mode.add_argument("--refresh-manifest", type=Path)
    args = parser.parse_args()

    deps = verify_frozen_dependencies()
    fixture_path = HERE / "fixtures" / "ramzk03_honest_payment.json"
    payment_receipt = json.loads(fixture_path.read_text(encoding="utf-8"))
    directory = args.output or args.check or args.refresh_manifest
    if args.refresh_manifest:
        receipt_files = sorted(
            p.name for p in directory.glob("*.json") if p.name != "manifest.json"
        )
        manifest = {
            "schema": "ramzk04.manifest.v1",
            "date": "2026-12-11",
            "base_commit_zk_rusto": "988e8f964984f9709a384ff2831b4d0cff499519",
            "base_commit_bitvm_arena": "a12ac407b268fc09ef9f2f197823b1a0ae9ee379",
            "frozen_dependencies": deps,
            "source_sha256": source_hashes(),
            "receipt_sha256": {
                name: sha256((directory / name).read_bytes()).hexdigest()
                for name in receipt_files
            },
        }
        (directory / "manifest.json").write_text(canonical_json(manifest), encoding="utf-8")
        print(f"refreshed manifest.json ({len(manifest['source_sha256'])} sources, {len(receipt_files)} receipts)")
        return
    whir_full_zk_path = directory / "whir_full_zk_cpu.json"
    whir_full_zk = (
        json.loads(whir_full_zk_path.read_text(encoding="utf-8"))
        if whir_full_zk_path.is_file()
        else None
    )

    zeta_res = zeta_payment.run_zeta_payment_experiment(payment_receipt, whir_full_zk)
    ramfri_res = ramfri_arm.run_ramfri_arm()

    if args.output:
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "zetaproofs_payment.json").write_text(
            canonical_json(zeta_res), encoding="utf-8"
        )
        (directory / "ramfri_arm.json").write_text(canonical_json(ramfri_res), encoding="utf-8")
        summary = build_summary(directory, payment_receipt, zeta_res, ramfri_res)
        (directory / "summary.json").write_text(canonical_json(summary), encoding="utf-8")

        receipt_files = sorted(
            p.name for p in directory.glob("*.json") if p.name != "manifest.json"
        )
        manifest = {
            "schema": "ramzk04.manifest.v1",
            "date": "2026-12-11",
            "base_commit_zk_rusto": "988e8f964984f9709a384ff2831b4d0cff499519",
            "base_commit_bitvm_arena": "a12ac407b268fc09ef9f2f197823b1a0ae9ee379",
            "frozen_dependencies": deps,
            "source_sha256": source_hashes(),
            "receipt_sha256": {
                name: sha256((directory / name).read_bytes()).hexdigest()
                for name in receipt_files
            },
        }
        (directory / "manifest.json").write_text(canonical_json(manifest), encoding="utf-8")
        print(f"wrote RAMZK-04 Python arm receipts, summary, and manifest ({len(receipt_files)} receipts)")
    else:
        manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
        actual_sources = source_hashes()
        if manifest["source_sha256"] != actual_sources:
            raise SystemExit("RAMZK-04 source_sha256 manifest mismatch")
        for name, expected_hash in manifest["receipt_sha256"].items():
            actual_hash = sha256((directory / name).read_bytes()).hexdigest()
            if actual_hash != expected_hash:
                raise SystemExit(f"RAMZK-04 receipt hash mismatch: {name}")

        saved_zeta = json.loads((directory / "zetaproofs_payment.json").read_text(encoding="utf-8"))
        saved_ramfri = json.loads((directory / "ramfri_arm.json").read_text(encoding="utf-8"))
        if strip_volatile(saved_zeta) != strip_volatile(zeta_res):
            raise SystemExit("RAMZK-04 ZetaProofs deterministic structural replay mismatch")
        if strip_volatile(saved_ramfri) != strip_volatile(ramfri_res):
            raise SystemExit("RAMZK-04 RamFRI deterministic structural replay mismatch")

        # Validate summary invariants against saved WHIR receipts.
        rebuilt_summary = build_summary(directory, payment_receipt, saved_zeta, saved_ramfri)
        saved_summary = json.loads((directory / "summary.json").read_text(encoding="utf-8"))
        if saved_summary != rebuilt_summary:
            raise SystemExit("RAMZK-04 summary.json mismatch")
        print("all RAMZK-04 receipts, deterministic replays, and manifest hashes verified")


if __name__ == "__main__":
    main()
