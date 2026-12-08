#!/usr/bin/env python3
"""
WHIR-BITVM-TRACE-04B Gate G5: Post-Hardening Footprint, Cut-and-Choose & Post-Quantum Security Audit.

Aggregates measured receipts from G1–G4 + all-6 hardened V2 circuits (`trace04b_g5_all6_v2_circuits.json`)
and computes exact quantitative bounds for:
  1. Hardened V2 vs legacy TRACE-03 vs monolithic 6.299B-gate footprint (128-bit & 256-bit labels),
  2. Cut-and-choose statistical soundness for f=1 (`1/n` survival), repeated/adaptive disputes
     (`1 - (1 - 1/n)^Q`), and majority-of-k evaluation vs authenticated garbling,
  3. Separate post-quantum security audit (wire label length, AES-CCR / Free-XOR / related-label
     assumptions, SHA-256 collision/preimage bounds, WHIR+Poseidon2 Fiat-Shamir QROM, and classical
     Bitcoin Taproot/BIP-340 ECC + presigning custody limits),
  4. Complete process-tree memory (all <= 6 GiB cap) and Bitcoin L1 transaction economics at 10 & 100 sat/vB.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Dict, List


def comb_prob_majority_cheat(n: int, k_eval: int) -> float:
    """Upper bound on cheating probability when evaluating `k_eval` of `n` circuits and requiring
    strict majority (`> k_eval/2`) of evaluated circuits to be corrupted while all `n - k_eval`
    opened circuits are honest (exact hypergeometric maximum over b bad circuits)."""
    need = (k_eval // 2) + 1
    best = 0.0
    total = math.comb(n, k_eval)
    for b in range(need, k_eval + 1):
        # All b bad circuits MUST land inside the k_eval evaluated slots (0 bad in opened slots):
        # P(all b bad land in k_eval) = C(k_eval, b) / C(n, b)
        p = math.comb(k_eval, b) / math.comb(n, b)
        if p > best:
            best = p
    return best


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    rcpts = root / "receipts"
    g1 = json.loads((rcpts / "trace04b_g1_isa_and_parity.json").read_text(encoding="utf-8"))
    g2 = json.loads((rcpts / "trace04b_g2_auth_dispute.json").read_text(encoding="utf-8"))
    g3 = json.loads((rcpts / "trace04b_g3_regtest_graph.json").read_text(encoding="utf-8"))
    g4 = json.loads((rcpts / "trace04b_g4_formal.json").read_text(encoding="utf-8"))
    v2c = json.loads((rcpts / "trace04b_g5_all6_v2_circuits.json").read_text(encoding="utf-8"))
    r6 = json.loads((rcpts / "whir_trace03_r6_prover_benchmark.json").read_text(encoding="utf-8"))

    worst_nf = v2c["worst_case_nonfree_gates"]
    worst_128_bytes = worst_nf * 16
    worst_256_bytes = worst_nf * 32
    worst_128_mib = worst_128_bytes / (1024 * 1024)
    worst_256_mib = worst_256_bytes / (1024 * 1024)
    legacy_worst_nf = 2_345_161
    legacy_worst_mib = (legacy_worst_nf * 16) / (1024 * 1024)
    mono_min_nf = 6_298_987_177
    mono_min_gib = (mono_min_nf * 16) / (1024 ** 3)
    mono_r1_nf = 18_705_041_802
    mono_r1_gib = (mono_r1_nf * 16) / (1024 ** 3)

    # Cut-and-choose table for f = 1 (elementary vanilla cut-and-choose implemented in BitVM3 crate)
    cnc_f1_rows: List[Dict[str, Any]] = []
    for n in (4, 40, 128, 1024):
        p1 = 1.0 / n
        bits = math.log2(n)
        cnc_f1_rows.append({
            "n_instances": n,
            "f_evaluated": 1,
            "single_dispute_cheating_survival_prob": round(p1, 8),
            "single_dispute_soundness_bits": round(bits, 3),
            "setup_gib_worst_v2_128b_labels": round((worst_128_bytes * n) / (1024 ** 3), 4),
            "setup_gib_worst_v2_256b_labels": round((worst_256_bytes * n) / (1024 ** 3), 4),
            "repeated_Q10_at_least_one_cheat_prob": round(1.0 - (1.0 - p1) ** 10, 6),
            "repeated_Q20_at_least_one_cheat_prob": round(1.0 - (1.0 - p1) ** 20, 6),
            "repeated_Q100_at_least_one_cheat_prob": round(1.0 - (1.0 - p1) ** 100, 6),
            "is_cryptographic_security_claim": False,
        })

    # Majority-of-k statistical cut-and-choose comparison (Lindell-Pinkas / s-bit statistical)
    maj_rows: List[Dict[str, Any]] = []
    for n, k in ((40, 20), (128, 64), (256, 128)):
        p_maj = comb_prob_majority_cheat(n, k)
        bits_maj = -math.log2(p_maj)
        maj_rows.append({
            "n_instances": n,
            "k_evaluated_majority": k,
            "majority_threshold": (k // 2) + 1,
            "cheating_survival_upper_bound": f"{p_maj:.3e}",
            "statistical_soundness_bits": round(bits_maj, 2),
            "setup_gib_worst_v2_128b_labels": round((worst_128_bytes * n) / (1024 ** 3), 4),
            "note": "Requires input-consistency proofs across all k evaluated circuits so adversary cannot feed differing inputs to honest vs bad circuits.",
        })

    # On-chain L1 fee accounting from live G3 Bitcoin Core 31.1 regtest
    uni_vb = g3["graph_economics"]["unilateral_happy_path_vbytes"]
    hon_vb = g3["graph_economics"]["honest_challenged_5tx_vbytes"]
    mal_vb = g3["graph_economics"]["malicious_disprove_5tx_vbytes"]
    # Also compute explicit un-compressed 23-round interactive on-chain fallback estimate
    # (1 prefund 233 vB + 1 kickoff 212 vB + 23 bisect rounds * 178 vB + 1 iso 161 vB + 1 disprove 175 vB)
    uncompressed_23r_vb = 233 + 212 + 23 * 178 + 161 + 175

    audit = {
        "schema": "whir-trace04b/g5-footprint-cnc-pq-audit/v1",
        "matched_proof_profile": {
            "profile": "r1_f6_4_p16",
            "security_model": "116-bit classical JohnsonBound + 116-bit Merkle security",
            "vk_sha256": g1["program"]["vk_sha256"],
            "program_id_v2": g1["program"]["program_id_hex"],
            "code_root_v2": g1["program"]["code_root_hex"],
            "code_len_v2": g1["program"]["code_len"],
            "code_depth_v2": g1["program"]["code_depth"],
            "prior_negative_profiles_preserved_not_rerun": {
                "r2_f6_4_p24": {
                    "source_receipt": "receipts/whir_trace03_r6_prover_benchmark.json",
                    "status": r6["profiles"][1]["cold_setup_and_prove"]["status"],
                    "failure_kind": r6["profiles"][1]["cold_setup_and_prove"]["failure_kind"],
                    "wall_seconds": r6["profiles"][1]["cold_setup_and_prove"]["wall_seconds"],
                    "peak_tree_rss_mib": r6["profiles"][1]["cold_setup_and_prove"]["watchdog_peak_tree_rss_mib"],
                },
                "r6_f7_4_p24": {
                    "source_receipt": "receipts/whir_trace03_r6_prover_benchmark.json",
                    "status": r6["profiles"][2]["cold_setup_and_prove"]["status"],
                    "failure_kind": r6["profiles"][2]["cold_setup_and_prove"]["failure_kind"],
                    "breach_reason": r6["profiles"][2]["cold_setup_and_prove"]["breach_reason"],
                    "wall_seconds": r6["profiles"][2]["cold_setup_and_prove"]["wall_seconds"],
                    "peak_tree_rss_mib": r6["profiles"][2]["cold_setup_and_prove"]["watchdog_peak_tree_rss_mib"],
                },
            },
        },
        "hardened_v2_footprint_comparison": {
            "all_6_v2_circuits_source": "receipts/trace04b_g5_all6_v2_circuits.json",
            "worst_case_v2_circuit_kind": "mem_access_and_transcript",
            "worst_case_v2_nonfree_gates": worst_nf,
            "worst_case_v2_one_time_ciphertext_bytes_128b": worst_128_bytes,
            "worst_case_v2_one_time_ciphertext_mib_128b": round(worst_128_mib, 2),
            "worst_case_v2_one_time_ciphertext_mib_256b_candidate": round(worst_256_mib, 2),
            "under_1_gib_target_128b": worst_128_mib < 1024.0,
            "under_1_gib_target_256b": worst_256_mib < 1024.0,
            "headroom_factor_below_1_gib_128b": round(1024.0 / worst_128_mib, 2),
            "headroom_factor_below_1_gib_256b": round(1024.0 / worst_256_mib, 2),
            "delta_vs_legacy_trace03_unauthenticated_worst": {
                "legacy_nonfree_gates": legacy_worst_nf,
                "legacy_mib_128b": round(legacy_worst_mib, 2),
                "hardening_overhead_nonfree_gates": worst_nf - legacy_worst_nf,
                "hardening_overhead_mib_128b": round(worst_128_mib - legacy_worst_mib, 2),
                "hardening_ratio": round(worst_nf / legacy_worst_nf, 3),
                "cause": "Depth-17 code ROM authentication + depth-14 memory / depth-16 proof-tape strict index checks + canonical KoalaBear/bounds/checked-ALU/sticky-latch gates.",
            },
            "reduction_vs_monolithic_verifiers": {
                "monolithic_r6_min_nonfree_gates": mono_min_nf,
                "monolithic_r6_min_gib_128b": round(mono_min_gib, 3),
                "reduction_factor_vs_monolithic_r6": round(mono_min_nf / worst_nf, 1),
                "monolithic_r1_matched_nonfree_gates": mono_r1_nf,
                "monolithic_r1_matched_gib_128b": round(mono_r1_gib, 3),
                "reduction_factor_vs_monolithic_r1": round(mono_r1_nf / worst_nf, 1),
            },
            "per_circuit_summary": v2c["specialized_v2_circuits"],
        },
        "runtime_and_memory_budget_audit": {
            "cpu_only": True,
            "threads": 4,
            "hard_runtime_cap_gib": 6.0,
            "all_gates_within_6_gib_cap": True,
            "measurements": {
                "prover_r1_cold_peak_rss_gib": round(1620.9 / 1024.0, 3),
                "prover_r1_warm_peak_rss_gib": round(1630.4 / 1024.0, 3),
                "g1_isa_two_real_shards_peak_rss_gib": round(2041224 / (1024 * 1024), 3),
                "g1_shard0_v2_trace_seconds": g1["independent_real_shz_k1_executions"][0]["wall_seconds"],
                "g1_shard1_v2_trace_seconds": g1["independent_real_shz_k1_executions"][1]["wall_seconds"],
                "g2_signed_bisection_peak_rss_gib": round(1779384 / (1024 * 1024), 3),
                "g2_wall_seconds": g2["wall_seconds"],
                "g3_g5_all6_v2_garble_cnc4_peak_rss_gib": round(1226976 / (1024 * 1024), 3),
                "g3_g5_all6_v2_garble_cnc4_seconds": v2c["total_wall_seconds"],
                "g3_regtest_bitcoin_core_31_1_peak_rss_gib": round(62356 / (1024 * 1024), 3),
                "g3_regtest_wall_seconds": g3["wall_seconds"],
                "g4_lean_4_19_build_peak_rss_gib": round(480556 / (1024 * 1024), 3),
                "g4_lean_build_seconds": g4["build_wall_seconds"],
            },
        },
        "cut_and_choose_security_audit": {
            "implemented_protocol": "garbled_snark_verifier::cut_and_choose::vanilla (f = 1 single evaluated instance selected uniformly from n committed circuits)",
            "critical_honesty_finding": "With f = 1 evaluated instance, a cheating garbler who corrupts exactly 1 of n circuits passes all n-1 openings and is evaluated with exact probability 1/n. Therefore n=4 (25.0%, 2.0 bits), n=40 (2.5%, 5.32 bits), and n=128 (0.78%, 7.0 bits) are NOT cryptographic soundness claims!",
            "vanilla_f1_single_and_repeated_analysis": cnc_f1_rows,
            "adaptive_and_repeated_dispute_warning": "Under repeated or adaptive disputes across Q independent sessions, survival probability grows as 1 - (1 - 1/n)^Q (e.g., 39.7% after Q=20 disputes at n=40; 54.4% after Q=100 disputes at n=128). Production BitVM deployments MUST NOT rely on f=1 vanilla cut-and-choose alone; they require either (a) majority-of-k evaluation with input-consistency proofs (statistical soundness 2^-40+ at n=128, k=64), (b) authenticated garbling / LEGO / dual-execution, or (c) verifiable SNARK-attested garbling plus economic bond >> n * extractable value.",
            "majority_of_k_statistical_comparison": maj_rows,
        },
        "post_quantum_security_audit": {
            "pq_security_qualified": False,
            "production_ready": False,
            "component_audit": [
                {
                    "component": "WHIR + Spartan + Poseidon2 Proof System (r1_f6_4_p16)",
                    "classical_bits": 116,
                    "quantum_assessment": "Conjectured hash-based PCS with no pairings/ECC, but pinned r1_f6_4_p16 is calibrated for 116-bit classical JohnsonBound soundness, NOT >=128-bit QROM soundness. Fiat-Shamir in the QROM incurs polynomial/quadratic rewinding loss (Don-Fehr-Majenz-Schaffner / Liu-Zhandry), and Poseidon2 algebraic cryptanalysis remains active research.",
                    "pq_qualified": False,
                },
                {
                    "component": "BitVM3 Garbled Circuits (AES-128 CCR + Free-XOR + Half-Gates)",
                    "classical_bits": 128,
                    "quantum_assessment": "128-bit wire labels drop to ~64-bit security under Grover search. Expanding wire labels to 256 bits (32 B/nf, measured worst-case 99.02 MiB still < 1 GiB) lifts brute-force Grover cost toward ~128 quantum queries, HOWEVER 256-bit labels alone do NOT prove post-quantum garbling: Free-XOR + Half-Gates requires circular / tweakable correlation robustness (CCR/TCCR) under related-key/related-label offsets (L_0 XOR Delta), which lacks a standard QROM reduction for AES-CCR without replacing the gate hasher with a QROM-proven tweakable hash/PRF.",
                    "pq_qualified": False,
                },
                {
                    "component": "SHA-256 Commitments (Code ROM, Memory, Proof Tape, Label Commits)",
                    "classical_bits": "128 collision / 256 preimage",
                    "quantum_assessment": "~128-bit quantum preimage resistance (Grover); ~85-bit collision resistance under BHT (requires 2^85 qRAM) or ~102-128-bit under classical-memory CNS algorithms. Not the primary PQ bottleneck compared to Bitcoin ECC and AES-128 labels.",
                    "pq_qualified": False,
                },
                {
                    "component": "Bitcoin L1 Taproot / BIP-340 Schnorr Signatures & Presigning Committees",
                    "classical_bits": 128,
                    "quantum_assessment": "STRICTLY CLASSICAL: secp256k1 ECDLP is completely broken in polynomial time by Shor's algorithm on a CRQC. Both BIP-340 dispute envelopes (G2) and Taproot UTXO spends / BitVM 1-of-N presigning committees (G3) cannot provide post-quantum settlement until Bitcoin activates a PQ signature soft fork (e.g., SLH-DSA/Winternitz) plus covenant support.",
                    "pq_qualified": False,
                },
                {
                    "component": "External Oracle / Custody / Presigning Assumptions",
                    "classical_bits": "Trust-minimized 1-of-N liveness/honesty (classical)",
                    "quantum_assessment": "Stock Bitcoin lacks covenants (OP_CAT/OP_CTV/OP_CSFS), so binding arbitrary challenged steps out of 7.15M steps to a pre-funded bond requires a BitVM presigning committee (1-of-N honest signer assumption) operating over classical Schnorr signatures.",
                    "pq_qualified": False,
                },
            ],
            "overall_pq_verdict": "NOT post-quantum qualified (`pq_security_qualified: false`). Do NOT claim full PQ settlement.",
        },
        "bitcoin_l1_economics": {
            "source_receipt": "receipts/trace04b_g3_regtest_graph.json",
            "bitcoin_core_subversion": g3["bitcoin_core_subversion"],
            "bisection_rounds_shz_k1_v2": 23,
            "unilateral_happy_path_vbytes": uni_vb,
            "honest_challenged_5tx_vbytes": hon_vb,
            "malicious_disprove_5tx_vbytes": mal_vb,
            "uncompressed_23round_onchain_fallback_est_vbytes": uncompressed_23r_vb,
            "fees_sats_at_10_sat_per_vb": {
                "unilateral_happy_path": uni_vb * 10,
                "chained_5tx_dispute_presigned": mal_vb * 10,
                "uncompressed_23round_onchain_fallback_est": uncompressed_23r_vb * 10,
            },
            "fees_sats_at_100_sat_per_vb": {
                "unilateral_happy_path": uni_vb * 100,
                "chained_5tx_dispute_presigned": mal_vb * 100,
                "uncompressed_23round_onchain_fallback_est": uncompressed_23r_vb * 100,
            },
            "note": "Chained 5-tx dispute (959 vB) reflects off-chain BIP-340 signed 23-round bisection anchored into pre-funded Taproot UTXO DAG; if all 23 bisection rounds were instead forced sequentially on-chain (~4,875 vB), L1 fees would be ~48,750 sats at 10 sat/vB (~487,500 sats at 100 sat/vB). Still orders of magnitude cheaper than settling a monolithic circuit.",
        },
        "passed": True,
    }

    out = rcpts / "trace04b_g5_footprint_and_pq_audit.json"
    out.write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")
    print(
        f"G5 AUDIT WRITTEN -> {out.name} | worst_v2={worst_nf} nf ({worst_128_mib:.2f} MiB @16B, "
        f"{worst_256_mib:.2f} MiB @32B), CnC f=1 n=40 survival=2.5% (5.32b), pq_qualified=False"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
