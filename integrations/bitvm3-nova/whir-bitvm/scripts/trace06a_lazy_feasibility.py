#!/usr/bin/env python3
"""Finite lazy-adjudication policy and conditional terminal garbling budget.

This is an abstract policy audit. Authenticated verdict, duty and attributable
nonresponse are assumptions, not cryptographic primitives supplied by this file.
"""
import argparse
import itertools
import json
import math
from dataclasses import dataclass
from enum import Enum
from fractions import Fraction
from pathlib import Path


class Award(str, Enum):
    RECLAIM = "reclaim"
    INVALID = "slash_invalid_transition"
    WITHHOLDING = "slash_withholding_duty"
    PENDING = "pending"
    REJECT = "reject_challenge"


@dataclass(frozen=True)
class Observation:
    scope_ok: bool
    verdict_authenticated: bool
    transition_valid: bool
    duty_established: bool
    deadline_confirmed: bool
    nonresponse_authenticated: bool


def decide(o):
    if not o.scope_ok:
        return Award.REJECT
    if o.verdict_authenticated:
        return Award.RECLAIM if o.transition_valid else Award.INVALID
    if o.duty_established and o.deadline_confirmed and o.nonresponse_authenticated:
        return Award.WITHHOLDING
    return Award.PENDING


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def audit_policy():
    observations = [Observation(*v) for v in itertools.product((False, True), repeat=6)]
    counts = {a.value: 0 for a in Award}
    admissible_worlds = same_observation_pairs = 0
    for o in observations:
        award = decide(o)
        counts[award.value] += 1
        require((award == Award.INVALID) == (o.scope_ok and o.verdict_authenticated and not o.transition_valid), "invalid-verdict gate")
        require((award == Award.RECLAIM) == (o.scope_ok and o.verdict_authenticated and o.transition_valid), "reclaim gate")
        require((award == Award.WITHHOLDING) == (o.scope_ok and not o.verdict_authenticated and o.duty_established and o.deadline_confirmed and o.nonresponse_authenticated), "withholding gate")
        require((award == Award.REJECT) == (not o.scope_ok), "scope gate")
        for truth in (False, True):
            # Soundness of an authenticated in-scope verdict is an assumption.
            if o.scope_ok and o.verdict_authenticated and truth != o.transition_valid:
                continue
            admissible_worlds += 1
            require(not (truth and award == Award.INVALID), "false fraud award")
            require(not (not truth and award == Award.RECLAIM), "false reclaim")
        if o.scope_ok and not o.verdict_authenticated:
            same_observation_pairs += 1
            # Two truth values are compatible with the same public view.
            for choice in Award:
                require(not (choice == Award.RECLAIM and choice == Award.INVALID), "indistinguishability")
    finite_seed_lists = 0
    minimum_error_sum = None
    for length in range(1, 5):
        for outputs in itertools.product(Award, repeat=length):
            valid_errors = sum(a != Award.RECLAIM for a in outputs)
            invalid_errors = sum(a != Award.INVALID for a in outputs)
            ratio = Fraction(valid_errors + invalid_errors, length)
            require(ratio >= 1, "common-observation error bound")
            minimum_error_sum = ratio if minimum_error_sum is None else min(minimum_error_sum, ratio)
            finite_seed_lists += 1
    return {"observations": len(observations), "admissible_truth_worlds": admissible_worlds,
            "same_observation_in_scope_pairs": same_observation_pairs,
            "award_counts": counts, "finite_uniform_seed_lists": finite_seed_lists,
            "minimum_sum_of_error_rates": str(minimum_error_sum),
            "assumption": "An authenticated in-scope verdict is sound; duty/deadline/nonresponse flags are independently authenticated."}


# Necessary conditions only. Passing them is not a cryptographic reduction.
@dataclass(frozen=True)
class Conditions:
    independent_scope: bool
    committed_operator_input: bool
    funded_verdict_binding: bool
    active_security: bool
    available_without_operator: bool
    inactive_labels_hidden: bool


def missing(c):
    return [name for name, value in vars(c).items() if not value]


def architecture_matrix():
    rows = {
        # These are the isolated architectural blockers, granting other
        # conditions hypothetically to avoid attributing unrelated failures.
        "operator_only_late_release": Conditions(True, True, True, True, False, True),
        "publish_finalized_garbling_seed": Conditions(True, True, True, True, True, False),
        "fresh_unbound_output_hash": Conditions(True, True, False, True, True, True),
        "claimant_selected_witness": Conditions(True, False, True, True, True, True),
        "fixture_smoke_cut_and_choose": Conditions(True, True, True, False, True, True),
        # Explicit hypothetical ideal primitive. No implementation is claimed.
        "ideal_authenticated_terminal_release": Conditions(True, True, True, True, True, True),
    }
    result = {name: {"assumptions": vars(c), "missing_necessary_conditions": missing(c),
                     "passes_necessary_conditions_only": not missing(c),
                     "implemented_secure_protocol": False} for name, c in rows.items()}
    require(sum(v["passes_necessary_conditions_only"] for v in result.values()) == 1, "architecture matrix")
    for field in Conditions.__dataclass_fields__:
        fields = {k: True for k in Conditions.__dataclass_fields__}
        fields[field] = False
        require(missing(Conditions(**fields)) == [field], "necessary-condition canary")
    return result


def cnc(n, k, b):
    require(0 < b <= k < n, "cut-and-choose parameters")
    return Fraction(math.comb(k, b), math.comb(n, b))


def bits(p):
    return math.log2(p.denominator) - math.log2(p.numerator)


def budget(artifact):
    if artifact["schema"] == "whir-trace05c/composition-ledger-compact/v1":
        ledger, fixtures = artifact["ledger"], artifact["fixture_runs"]
    else:
        ledger, fixtures = artifact, artifact["fixture_runs"]
    require(ledger["schema"] == "whir-trace05c/compositional-cost-ledger/v1", "ledger schema")
    require(ledger["width"] == 8 and len(fixtures) == 4, "ledger scope")
    require(sum(f["shared_path_nonfree"] for f in fixtures) == ledger["aggregate_shared_nonfree"], "ledger aggregate")
    require(sum(f["leaves"] for f in fixtures) == ledger["aggregate_leaves"], "leaf aggregate")
    # F measured +512 nf for a selected memory macro, applied conditionally
    # to each memory leaf. One-instance ciphertext convention: 16 B/nf.
    total_gates = ledger["aggregate_shared_nonfree"] + 512 * sum(f["memory_leaves"] for f in fixtures)
    average_bytes = Fraction(total_gates * 16, len(fixtures))
    peak_bytes = max(f["max_projected_leaf_ciphertext_bytes"] + 512 * 16 for f in fixtures)
    rows = []
    for n, k in ((4, 1), (40, 20), (128, 64), (408, 204), (472, 236)):
        b = k // 2 + 1
        strict = cnc(n, k, b)
        tie = cnc(n, k, max(1, (k + 1) // 2))
        union = strict * (2**20)
        rows.append({"n": n, "k": k, "strict_majority": b,
                     "conditional_strict_bits": bits(strict), "conditional_tie_favors_garbler_bits": bits(tie),
                     "conditional_strict_bits_after_2pow20_union": bits(union),
                     "strict_meets_128_single": strict <= Fraction(1, 2**128),
                     "strict_meets_128_after_2pow20": union <= Fraction(1, 2**128),
                     "terminal_all_n_ciphertext_work_equiv_gib": n * peak_bytes / 2**30,
                     "terminal_k_finalized_ciphertext_gib": k * peak_bytes / 2**30,
                     "average_all_trace_all_n_ciphertext_work_equiv_pib": float(n * average_bytes / 2**50)})
    return {"average_one_instance_full_trace_ciphertext_bytes": int(average_bytes),
            "average_one_instance_full_trace_ciphertext_tib": float(average_bytes / 2**40),
            "modeled_peak_one_instance_bound_leaf_bytes": peak_bytes,
            "modeled_peak_one_instance_bound_leaf_mib": peak_bytes / 2**20,
            "rows": rows,
            "scope": "G measured-template projection plus F overhead. Work-equivalent ciphertext volume, not resident memory or a required stored volume. Cut-and-choose assumes fixed corrupt set, unbiased post-commit choice, consistent authenticated inputs, correct opening and strict-majority enforcement; no active-security or PQ claim."}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("ledger", type=Path)
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    artifact = json.loads(a.ledger.read_text())
    result = {"schema": "whir-trace06a/lazy-feasibility/v1", "policy": audit_policy(),
              "architectures": architecture_matrix(), "conditional_budget": budget(artifact),
              "label_acquisition_qualified": False, "statistical_garbling_qualified": False,
              "full_bitcoin_macro_enforced": False, "production_ready": False}
    output = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if a.out:
        a.out.write_text(output)
    else:
        print(output, end="")


if __name__ == "__main__":
    main()
