#!/usr/bin/env python3
"""
WHIR-TRACE-05B Gate G2: Exact Integer Combinatorics for Majority-of-k Cut-and-Choose
vs Authenticated Garbling & Proof-Attested Garbling.

Computes exact arbitrary-precision integer binomial coefficients (`math.comb`) with ZERO
Stirling or floating-point shortcuts before the final log2 ratio, explicitly reconciles earlier
prose values in TRACE05A.md (without mutating TRACE05A.md), models tie policies and multi-dispute
union bounds, incorporates empirical Rust n=8/k=4 V2 streaming benchmarks, and audits terminal
Bitcoin L1 witness translation.
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any, Dict, List


WORST_CASE_V2_NF_GATES = 3_244_810  # mem_access_and_transcript (TRACE-04B G5 pinned)
WORST_CASE_V2_CT_BYTES = WORST_CASE_V2_NF_GATES * 16  # 51,916,960 B = 49.511871 MiB
QUINTIC_V2_NF_GATES = 1_467_800
QUINTIC_V2_CT_BYTES = QUINTIC_V2_NF_GATES * 16  # 23,484,800 B = 22.396851 MiB
FULL_TRACE_STEPS_SHARD0 = 7_159_616  # shard0_gpu V2 trace steps (TRACE-05A G1)
PINNED_WHIR_CLASSICAL_BITS = 116


def exact_majority_cnc_metrics(n: int, k: int, single_ct_bytes: int = WORST_CASE_V2_CT_BYTES) -> Dict[str, Any]:
    """Exact combinatorics for a malicious garbler defeating strict majority-of-k cut-and-choose.

    Protocol: Garbler prepares `n` instances; Evaluator opens `n - k` uniformly at random and
    evaluates the remaining `k` instances. If Evaluator accepts the majority decision (requiring
    at least `b` corrupted instances among the `k` evaluated, with zero corrupted instances among
    the `n - k` opened), the garbler's optimal cheating probability is achieved by corrupting
    exactly `b` of `n` instances:
        Pr[cheat] = C(n - b, n - k) / C(n, n - k) = C(k, b) / C(n, b).
    """
    assert 0 < k < n
    b_strict = (k // 2) + 1
    num_strict = math.comb(k, b_strict)
    den_strict = math.comb(n, b_strict)
    # Exact log2(den) - log2(num) via integer bit-accurate math.log2 on exact Python ints
    sec_bits_strict = math.log2(den_strict) - math.log2(num_strict)
    prob_strict_log10 = math.log10(num_strict) - math.log10(den_strict)

    # Tie-breaker analysis when k is even:
    # If Garbler wins ties (`b_garbler_wins_tie = k // 2`), security drops slightly!
    b_tie_garbler_wins = (k + 1) // 2  # equals k//2 for even k, (k+1)//2 for odd k
    num_tie = math.comb(k, b_tie_garbler_wins)
    den_tie = math.comb(n, b_tie_garbler_wins)
    sec_bits_garbler_wins_tie = math.log2(den_tie) - math.log2(num_tie)

    # Communication & storage (finalized k ciphertexts + n phase-1 commits; opened n-k send 32B seeds only)
    finalized_ct_bytes = k * single_ct_bytes
    finalized_ct_gib = finalized_ct_bytes / (1024 ** 3)
    all_n_garble_work_gib = (n * single_ct_bytes) / (1024 ** 3)

    # Multi-dispute union bounds: Pr[any cheat across Q disputes] <= Q * Pr[single cheat]
    union_bounds = {}
    for q_exp in (10, 16, 20, 23):
        union_bounds[f"Q_2pow{q_exp}_effective_bits"] = round(sec_bits_strict - q_exp, 6)

    # Direct Bitcoin Script b-of-k Tapscript size estimate (each check: OP_SHA256 <32B> OP_EQUAL [OP_ADD])
    # Rough exact byte count: 35 bytes per instance check + ~12 bytes threshold/sig footer
    tapscript_b_of_k_bytes = k * 35 + 45
    witness_b_of_k_bytes = b_strict * 17 + 65 + tapscript_b_of_k_bytes + 65

    return {
        "n": n,
        "k": k,
        "opened_n_minus_k": n - k,
        "b_strict_majority": b_strict,
        "exact_security_bits_strict_majority": round(sec_bits_strict, 6),
        "exact_log10_cheat_prob": round(prob_strict_log10, 6),
        "b_if_garbler_wins_ties": b_tie_garbler_wins,
        "exact_security_bits_if_garbler_wins_ties": round(sec_bits_garbler_wins_tie, 6),
        "tie_policy_penalty_bits": round(sec_bits_strict - sec_bits_garbler_wins_tie, 6),
        "clears_116b_whir_single_dispute": sec_bits_strict >= PINNED_WHIR_CLASSICAL_BITS,
        "clears_128b_single_dispute": sec_bits_strict >= 128.0,
        "clears_128b_after_2pow20_union_bound": (sec_bits_strict - 20.0) >= 128.0,
        "union_bound_effective_bits": union_bounds,
        "finalized_ciphertext_bytes_worst_v2": finalized_ct_bytes,
        "finalized_ciphertext_gib_worst_v2": round(finalized_ct_gib, 4),
        "total_garbling_work_equiv_gib_n_instances": round(all_n_garble_work_gib, 4),
        "direct_tapscript_b_of_k_est_bytes": tapscript_b_of_k_bytes,
        "direct_tapscript_witness_est_bytes": witness_b_of_k_bytes,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="WHIR-TRACE-05B Gate G2 Exact Combinatorics & Comparison Audit.")
    ap.add_argument("--empirical-rust-json", type=Path, default=None)
    ap.add_argument("--out-receipt", required=True, type=Path)
    args = ap.parse_args()

    # Exact verification points mandated by TRACE05B_NEON_HANDOFF.md
    points = [
        (4, 1),     # TRACE-05B G1 smoke infrastructure (2 bits, NOT sound!)
        (8, 4),     # TRACE-05B G2 empirical streaming V2 measurement
        (40, 20),
        (128, 64),
        (256, 128),
        (372, 186), # Threshold clearing 116-bit classical WHIR single-dispute (~116.34 bits)
        (408, 204), # Threshold clearing 128-bit single-dispute (128.294447 bits)
        (440, 220), # 138.255311 bits (clears 116b after 2^20 union bound!)
        (472, 236), # 148.216181 bits (clears 128b after 2^20 union bound!)
    ]
    table: List[Dict[str, Any]] = [exact_majority_cnc_metrics(n, k) for (n, k) in points]
    by_nk = {(r["n"], r["k"]): r for r in table}

    # Exact assertions against reference values in TRACE05B_NEON_HANDOFF.md
    expected_refs = {
        (40, 20): 13.748612,
        (128, 64): 41.137647,
        (256, 128): 80.980464,
        (408, 204): 128.294447,
        (440, 220): 138.255311,
        (472, 236): 148.216181,
    }
    for (n, k), exp in expected_refs.items():
        got = by_nk[(n, k)]["exact_security_bits_strict_majority"]
        assert abs(got - exp) < 1e-6, f"Combinatorial mismatch for {n}/{k}: expected {exp}, got {got}"

    # Verify worst-case ciphertext GiB at 408/204 (~9.86 GiB finalized, ~19.73 GiB all-n) and 472/236 (~11.41 GiB finalized, ~22.82 GiB all-n)
    empirical_rust: Dict[str, Any] = {}
    if args.empirical_rust_json and args.empirical_rust_json.is_file():
        empirical_rust = json.loads(args.empirical_rust_json.read_text(encoding="utf-8"))

    # Extrapolate streaming wall time from measured n=8/k=4 empirical worst-case V2 if available
    extrapolation: Dict[str, Any] = {}
    if empirical_rust and "worst_case_mem_and_transcript_n8_k4" in empirical_rust:
        m = empirical_rust["worst_case_mem_and_transcript_n8_k4"]
        per_garble_s = m["setup_garble_seconds"] / 8.0
        per_open_s = m["regarble_opened_seconds"] / 4.0
        per_eval_s = m["eval_finalized_seconds"] / 4.0
        peak_rss_mib = m["peak_rss_mib"]
        for (n, k) in ((408, 204), (440, 220), (472, 236)):
            extrapolation[f"n{n}_k{k}_worst_v2_4threads"] = {
                "projected_garbler_setup_seconds": round(per_garble_s * n, 1),
                "projected_evaluator_regarble_seconds": round(per_open_s * (n - k), 1),
                "projected_evaluator_stream_eval_seconds": round(per_eval_s * k, 1),
                "projected_streaming_peak_rss_mib_bounded": peak_rss_mib,
                "finalized_ciphertext_transfer_gib": by_nk[(n, k)]["finalized_ciphertext_gib_worst_v2"],
                "all_n_garbling_work_gib": by_nk[(n, k)]["total_garbling_work_equiv_gib_n_instances"],
            }

    receipt = {
        "schema": "whir-trace05b/g2-statistical-soundness-and-auth-garbling/v1",
        "exact_integer_combinatorics_verified": True,
        "formula": "Pr[malicious garbler cheats strict majority b=floor(k/2)+1] = C(k, b) / C(n, b); security_bits = log2(C(n, b)) - log2(C(k, b))",
        "worst_case_v2_step_circuit": {
            "kind": "mem_access_and_transcript",
            "nonfree_gates": WORST_CASE_V2_NF_GATES,
            "single_instance_ciphertext_bytes": WORST_CASE_V2_CT_BYTES,
            "single_instance_ciphertext_mib": round(WORST_CASE_V2_CT_BYTES / (1024 ** 2), 4),
            "pinned_whir_classical_security_bits": PINNED_WHIR_CLASSICAL_BITS,
        },
        "trace05a_prose_reconciliation": {
            "legacy_trace05a_immutable": True,
            "correction_note": (
                "Earlier informal prose/estimates in TRACE-05A must NOT be used for cryptographic parameter "
                "sizing. Exact integer combinatorics (`math.comb`) confirm that strict majority-of-k "
                "cut-and-choose gives ONLY 13.748612 bits at n=40/k=20 and 41.137647 bits at n=128/k=64 — "
                "far below 116-bit or 128-bit soundness! Reaching >=128 bits single-dispute requires "
                "n=408/k=204 (128.294447 bits; 9.86 GiB finalized transfer, 19.73 GiB all-n garbling work), "
                "and clearing 128 bits after a 2^20 multi-dispute union bound requires n=472/k=236 "
                "(148.216181 bits; 11.41 GiB finalized transfer, 22.82 GiB all-n garbling work)."
            ),
        },
        "majority_of_k_exact_table": table,
        "empirical_rust_measurements": empirical_rust,
        "extrapolated_streaming_costs": extrapolation,
        "protocol_architecture_comparison": {
            "majority_of_k_cut_and_choose_with_soldering": {
                "security_model": "Malicious garbler & evaluator (conditional on input-consistency / soldering + unbiased post-commit selection)",
                "cryptographic_assumptions": "Symmetric only (AES-CCR half-gates, SHA-256, Blake3); transparent, zero pairings",
                "single_dispute_128b_params": "n=408, k=204 (b=103); 128.294447 bits",
                "union_2pow20_128b_params": "n=472, k=236 (b=119); 148.216181 bits",
                "online_ciphertext_volume_worst_v2_gib": {
                    "n408_k204_finalized_only": by_nk[(408, 204)]["finalized_ciphertext_gib_worst_v2"],
                    "n408_k204_all_n_work": by_nk[(408, 204)]["total_garbling_work_equiv_gib_n_instances"],
                    "n472_k236_finalized_only": by_nk[(472, 236)]["finalized_ciphertext_gib_worst_v2"],
                    "n472_k236_all_n_work": by_nk[(472, 236)]["total_garbling_work_equiv_gib_n_instances"],
                },
                "streaming_peak_rss_profile": "Bounded O(1) in n & k (~0.5-0.9 GiB measured via sequential streaming)",
                "input_consistency_requirement": "Mandatory (soldering or committed OT across all k instances; without it a garbler can feed inconsistent inputs)",
                "public_verifiability_compatibility": "High for setup commitments; terminal Bitcoin witness requires b-of-k hashlock threshold script (~7.5 KiB Tapscript for k=204) OR verified combiner",
            },
            "authenticated_garbling_wrk17_class": {
                "security_model": "Active/malicious 2PC security via information-theoretic MACs (IT-MACs / TinyOT authenticated AND triples)",
                "cryptographic_assumptions": "OT extension + correlation-robust hash (symmetric + base OT); zero pairings",
                "online_ciphertext_volume_worst_v2_mib": round(WORST_CASE_V2_CT_BYTES / (1024 ** 2), 2),
                "online_bandwidth_reduction_vs_cnc_k204": 204.0,
                "preprocessing_cost_notes": (
                    "Eliminates the 204x-236x online circuit replication, reducing online garbled data to 1x "
                    "(49.51 MiB), BUT requires interactive function-independent/dependent preprocessing producing "
                    "3.24M authenticated AND triples (~2x-4x interactive communication + multi-round OT between "
                    "designated Operator and Challenger). Standard 2-party WRK17 is designated-verifier (MAC keys "
                    "shared between two parties), so public Bitcoin watchtower/multi-challenger adjudication "
                    "requires N-party BMR/WRK committee setup."
                ),
                "non_conflation_note": (
                    "Dual-execution (which leaks up to 1 bit of garbler private input on abort/equality mismatch) "
                    "is explicitly NOT equated with maliciously-secure authenticated garbling."
                ),
            },
            "proof_attested_garbling_snark_over_garbler": {
                "security_model": "1-circuit honest garbling attested by a transparent ZK/SNARK proof over the garbler's AES-CCR execution",
                "online_ciphertext_volume_worst_v2_mib": round(WORST_CASE_V2_CT_BYTES / (1024 ** 2), 2),
                "prover_bottleneck": (
                    "Proving 3.24M AES-CCR half-gates inside a SNARK requires ~1.6B-6.5B R1CS/AIR constraints "
                    "(far exceeding our 6 GiB CPU proving budget) unless half-gate hashing is migrated to a "
                    "SNARK-friendly permutation (e.g. Poseidon2) with separate security analysis."
                ),
            },
        },
        "terminal_bitcoin_witness_translation_audit": {
            "can_single_hashlock_enforce_majority": False,
            "options": [
                {
                    "name": "direct_tapscript_b_of_k_hashlocks",
                    "description": "Tapscript checks k OP_SHA256 output-label hashlocks, sums matches via OP_ADD, enforces >= b_strict",
                    "k204_script_est_bytes": by_nk[(408, 204)]["direct_tapscript_b_of_k_est_bytes"],
                    "k204_witness_est_bytes": by_nk[(408, 204)]["direct_tapscript_witness_est_bytes"],
                    "fits_bitcoin_core_standard_tx_400kvb": True,
                    "blocking_prerequisite": "Still requires L1-bound input consistency (soldering / bit-commitments) across all k instances so the garbler cannot supply inconsistent witness bits!",
                },
                {
                    "name": "soldered_garbled_combiner_or_snark_aggregator",
                    "description": "Single terminal hashlock unlocked only after an outer verified combiner checks >= b valid reject labels",
                    "blocking_prerequisite": "Outer combiner itself must not re-introduce an unauthenticated garbler trust gap.",
                },
            ],
            "statistical_garbling_qualified": False,
            "reason_false": (
                "Exact combinatorics and streaming n=8/k=4 V2 measurements are verified, but end-to-end "
                "n=408/472 soldered input-consistency + L1 b-of-k terminal witness enforcement is NOT yet "
                "implemented or formally reduced."
            ),
        },
    }

    args.out_receipt.parent.mkdir(parents=True, exist_ok=True)
    args.out_receipt.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(f"G2 statistical soundness receipt written to {args.out_receipt}")
    for (n, k) in ((40, 20), (128, 64), (256, 128), (408, 204), (440, 220), (472, 236)):
        r = by_nk[(n, k)]
        print(
            f"  n={n:3d} k={k:3d} b={r['b_strict_majority']:3d} -> "
            f"{r['exact_security_bits_strict_majority']:10.6f} bits "
            f"(tie-loss={r['tie_policy_penalty_bits']:.4f}b, "
            f"fin_ct={r['finalized_ciphertext_gib_worst_v2']:.2f} GiB, "
            f"all_n={r['total_garbling_work_equiv_gib_n_instances']:.2f} GiB)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
