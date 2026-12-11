"""Exact bounded allocation search for the ZetaProofs prime-shard kernel.

This planner permits a different repetition count at each prime, including
zero.  It does not change the uniform-round verifier in zetaproofs.py.  Its
probabilities assume fixed integer residuals and fresh independent uniform
challenges.  See SOUNDNESS.md section 6 for the exact worst-case theorem.
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from itertools import product
from math import prod

from .zetaproofs import MAX_PRIME, _integer, _primes, _largest_divisor_at_most

MAX_ALLOCATIONS = 2_000_000
MAX_PLANNER_REPETITIONS = 32


def _inputs(H, primes):
    _integer(H, "residual bound", 0)
    primes = _primes(primes)
    if prod(primes) <= H:
        raise ValueError("CRT product must strictly exceed the residual bound")
    return primes


def largest_invisible_divisor(H, primes):
    """Largest divisor of the squarefree prime product <=H, or zero if H=0."""
    primes = _inputs(H, primes)
    return _largest_divisor_at_most(primes, H)


def _feasible_subsets(H, primes):
    if H == 0:
        return ()
    subsets = [(0, 1)]
    for i, p in enumerate(primes):
        subsets += [(mask | (1 << i), divisor * p)
                    for mask, divisor in tuple(subsets) if divisor * p <= H]
    return tuple(subsets)


def _repetitions(repetitions, count):
    if not isinstance(repetitions, (tuple, list)) or len(repetitions) != count:
        raise ValueError("one repetition count is required per prime")
    return tuple(_integer(t, "repetitions", 0, MAX_PLANNER_REPETITIONS)
                 for t in repetitions)


def _worst(primes, repetitions, subsets):
    if not subsets:
        return Fraction(0), 0
    powers = [p ** t for p, t in zip(primes, repetitions)]
    denominator, negative_witness = min(
        (prod(powers[i] for i in range(len(primes)) if not mask & (1 << i)),
         -divisor) for mask, divisor in subsets)
    return Fraction(1, denominator), -negative_witness


def allocation_error(H, primes, repetitions):
    """Exact supremum over nonzero integer residuals bounded by H.

    A single nonzero entry attains the result whenever H>=1.  A zero count
    skips that prime.  H=0 gives zero because no false residual is feasible.
    """
    primes = _inputs(H, primes)
    repetitions = _repetitions(repetitions, len(primes))
    return _worst(primes, repetitions, _feasible_subsets(H, primes))[0]


@dataclass(frozen=True)
class Allocation:
    repetitions: tuple[int, ...]
    weighted_cost: int
    error: Fraction
    rank_one_residual: int
    enumerated_allocations: int
    checked_allocations: int

    def to_dict(self):
        return {
            "repetitions": list(self.repetitions),
            "weighted_cost": self.weighted_cost,
            "exact_worst_case_error": {
                "numerator": str(self.error.numerator),
                "denominator": str(self.error.denominator),
            },
            "rank_one_residual_attaining_error": self.rank_one_residual,
            "enumerated_allocations": self.enumerated_allocations,
            "checked_allocations_after_cost_pruning": self.checked_allocations,
        }


def _search_inputs(H, primes, target_error, max_repetitions, weights):
    primes = _inputs(H, primes)
    if type(target_error) is not Fraction or not 0 < target_error < 1:
        raise ValueError("target_error must be an exact Fraction strictly between 0 and 1")
    _integer(max_repetitions, "maximum repetitions", 1, MAX_PLANNER_REPETITIONS)
    if weights is None:
        weights = (1,) * len(primes)
    if not isinstance(weights, (tuple, list)) or len(weights) != len(primes):
        raise ValueError("one operation weight is required per prime")
    weights = tuple(_integer(w, "operation weight", 1) for w in weights)
    return primes, weights


def optimize_allocation(H, primes, target_error, max_repetitions=10, weights=None):
    """Find a minimum-weight allocation in the explicitly bounded search box.

    The deterministic objective is (weighted cost, total rounds, count tuple).
    Runtime is bounded by MAX_ALLOCATIONS candidate vectors.  Positive integer
    weights count caller-selected operations per round, not wall-clock time.
    Returns None if the requested box contains no feasible allocation.
    """
    primes, weights = _search_inputs(H, primes, target_error, max_repetitions, weights)
    if len(primes) > 5:
        raise ValueError("allocation search is limited to five primes; validate larger fixed portfolios separately")
    candidate_count = (max_repetitions + 1) ** len(primes)
    if candidate_count > MAX_ALLOCATIONS:
        raise ValueError("allocation search exceeds the explicit enumeration cap")
    subsets = _feasible_subsets(H, primes)
    required_denominator = ((target_error.denominator + target_error.numerator - 1)
                            // target_error.numerator)
    powers = [[p ** t for t in range(max_repetitions + 1)] for p in primes]
    active_indices = [tuple(i for i in range(len(primes)) if not mask & (1 << i))
                      for mask, _ in subsets]
    best_score = None
    best = None
    checked = 0
    for counts in product(range(max_repetitions + 1), repeat=len(primes)):
        cost = sum(w * t for w, t in zip(weights, counts))
        score = (cost, sum(counts), counts)
        if best_score is not None and score >= best_score:
            continue
        checked += 1
        if any(prod(powers[i][counts[i]] for i in active) < required_denominator
               for active in active_indices):
            continue
        error, witness = _worst(primes, counts, subsets)
        if error > target_error:
            raise AssertionError("integer feasibility check disagrees with exact probability")
        best_score = score
        best = (counts, cost, error, witness)
    if best is None:
        return None
    return Allocation(*best, candidate_count, checked)


def best_uniform_allocation(H, primes, target_error, max_repetitions=10, weights=None):
    """Lowest feasible uniform count within the same bounded cost model."""
    primes, weights = _search_inputs(H, primes, target_error, max_repetitions, weights)
    subsets = _feasible_subsets(H, primes)
    for t in range(max_repetitions + 1):
        counts = (t,) * len(primes)
        error, witness = _worst(primes, counts, subsets)
        if error <= target_error:
            return Allocation(counts, t * sum(weights), error, witness, t + 1, t + 1)
    return None


def run_experiment():
    """Reproducible tiny-prime planning cases with exact error fractions."""
    cases = []
    fixtures = [
        ("equal_round_cost", 15, (3, 5, 7), Fraction(1, 1_000_000), 10, (1, 1, 1)),
        ("weighted_round_cost", 15, (3, 5, 7), Fraction(1, 1_000_000), 10, (1, 2, 4)),
        ("four_prime_shards", 105, (3, 5, 7, 11), Fraction(1, 1_000_000), 10, (1, 1, 1, 1)),
    ]
    large_primes = (65521, 65519, 65497, 65479, 65449, 65447,
                    65437, 65423, 65419, 65413, 65407)
    # A,B entries have magnitude<=32767; C entries have magnitude<=128*32767^2.
    # A verifier enforcing those ranges obtains this residual bound directly.
    worst_bound_128 = 256 * 32767 ** 2
    for count in (3, 4, 5):
        fixtures.append((f"128bit_target_{count}_shards", worst_bound_128,
                         large_primes[:count], Fraction(1, 2 ** 128), 10,
                         (3 * 128 ** 2,) * count))
    for name, H, primes, target, cap, weights in fixtures:
        mixed = optimize_allocation(H, primes, target, cap, weights)
        uniform = best_uniform_allocation(H, primes, target, cap, weights)
        if mixed is None or uniform is None:
            raise AssertionError("fixture has no feasible allocation")
        cases.append({
            "name": name, "residual_bound": H, "primes": list(primes),
            "operation_weights_per_round": list(weights), "max_repetitions": cap,
            "target_error": {"numerator": str(target.numerator),
                             "denominator": str(target.denominator)},
            "uniform": uniform.to_dict(), "mixed": mixed.to_dict(),
            "saved_weighted_operations": uniform.weighted_cost - mixed.weighted_cost,
            "cost_unit": ("field multiplications for square dimension128"
                          if name.startswith("128bit") else "abstract weighted rounds"),
            "cost_excludes": ["input reduction", "authentication", "range proof", "zero knowledge"],
        })
    validated = []
    for count in (10, 11):
        primes = _inputs(worst_bound_128, large_primes[:count])
        repetitions = (1,) * count
        error, witness = _worst(primes, repetitions,
                                _feasible_subsets(worst_bound_128, primes))
        validated.append({
            "name": f"single_round_{count}_shards",
            "residual_bound": worst_bound_128, "primes": list(primes),
            "repetitions": list(repetitions), "total_field_rounds": count,
            "field_multiplications_at_dimension128": count * 3 * 128 ** 2,
            "exact_worst_case_error": {"numerator": str(error.numerator),
                                       "denominator": str(error.denominator)},
            "rank_one_residual_attaining_error": witness,
            "meets_128bit_algebraic_target": error <= Fraction(1, 2 ** 128),
            "search_scope": "fixed candidate validated by exhaustive feasible-prime subsets",
        })
    return {
        "schema": "ramzk01.parameter_search.v1",
        "scope": "Exact finite allocation search; mixed-count verifier integration is pending",
        "security_scope": "Fixed residuals and fresh independent uniform field vectors",
        "novelty": "Unassessed; elementary composition and bounded optimization",
        "cases": cases,
        "validated_portfolios": validated,
        "round_count_lower_bound": {
            "minimum_total_field_rounds": 11,
            "hypotheses_checked": (worst_bound_128 >= MAX_PRIME ** 2
                                   and MAX_PRIME < 2 ** 16),
            "proof": ("A bounded rank-one residual can hide the two most-repeated active primes. "
                      "With at most 10 total rounds, at most 8 visible rounds remain. "
                      "Every prime is less than 2^16, so their denominator is less than 2^128. "
                      "One active prime is hidden entirely. The 11-prime candidate meets the target."),
            "cost_scope": "field-round count only; input reduction and proof-backend costs excluded",
        },
    }
