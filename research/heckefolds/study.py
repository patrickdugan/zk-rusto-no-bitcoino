"""Reproduce HF-01 exact algebra and challenge-enumeration receipts."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from research.heckefolds.hecke import build_fixture, verify_quotient_words
from research.heckefolds.recurrence import (
    Recurrence, accepting_challenges, fast_terminal, polynomial_with_roots,
)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def run():
    hecke = build_fixture()
    t2 = hecke["s24"]["matrices"]["2"]
    t3 = hecke["s24"]["matrices"]["3"]
    cases = [("hecke_T2", t2, 2 ** 23),
             ("hecke_T3", t3, 3 ** 23),
             ("generic_matrix", ((2, 3), (5, 7)), 11)]
    completeness = []
    for name, matrix, b in cases:
        for field in (101, 257):
            f = Recurrence(tuple(tuple(row) for row in matrix), b, field)
            for n in (1, 2, 8, 16, 64):
                v0 = (1, 2)
                v1 = f.action(v0)
                trace = f.trace(v0, v1, n)
                roots = accepting_challenges(f, trace)
                assert len(roots) == field
                for rho in range(field):
                    assert f.batched_residual(trace, rho) == (0, 0)
                    assert f.endpoint_lhs(trace, rho) == (0, 0)
                endpoint, products = fast_terminal(f, v0, v1, n)
                assert endpoint == trace[-1]
                completeness.append({"operator": name, "field": field, "steps": n,
                                     "accepting_challenges": len(roots),
                                     "fast_terminal_matches": True,
                                     "fast_dense_matrix_products": products})

    f = Recurrence(tuple(tuple(row) for row in t2), 2 ** 23, 101)
    zero = (0, 0)
    coeffs = polynomial_with_roots(range(15), f.field)
    tight_trace = f.trace_from_errors(zero, zero, [(c, 0) for c in coeffs])
    tight_roots = accepting_challenges(f, tight_trace)
    assert tight_roots == list(range(15))
    coeffs_nonzero = polynomial_with_roots(range(1, 16), f.field)
    tight_nonzero = f.trace_from_errors(zero, zero, [(c, 0) for c in coeffs_nonzero])
    assert accepting_challenges(f, tight_nonzero) == list(range(1, 16))

    valid = f.trace((1, 2), f.action((1, 2)), 16)
    mutation_counts = Counter()
    mutation_hashes = []
    for position in range(2, 18):
        for coordinate in range(2):
            for increment in (1, 2, 3):
                changed = [list(v) for v in valid]
                changed[position][coordinate] = (changed[position][coordinate] + increment) % f.field
                assert any(any(e) for e in f.errors(changed))
                roots = accepting_challenges(f, changed)
                assert len(roots) <= 15
                mutation_counts[len(roots)] += 1
                mutation_hashes.append(sha256(canonical(changed)).hexdigest())

    left = f.trace_from_errors(zero, zero, [(0, 0), (1, 0)])
    right = f.trace_from_errors(zero, zero, [(-1, 0), (0, 0)])
    reused_accepts = 0
    independent_accepts = 0
    for rho in range(f.field):
        reused_accepts += f.residual(f.fold(left, right, rho), rho) == zero
        er_left, er_right = f.residual(left, rho), f.residual(right, rho)
        for alpha in range(f.field):
            independent_accepts += all((a + alpha * b) % f.field == 0
                                       for a, b in zip(er_left, er_right))
    assert reused_accepts == 101
    assert independent_accepts == 101

    adaptive_accepts = 0
    for rho in range(f.field):
        adaptive = f.trace_from_errors(zero, zero, [(-rho, 0), (1, 0)])
        assert any(any(e) for e in f.errors(adaptive))
        adaptive_accepts += f.residual(adaptive, rho) == zero
    assert adaptive_accepts == 101

    trap = f.trace_from_errors(zero, zero, [(1, 0), (0, 0)])
    assert f.residual(trap, 0) != zero and f.endpoint_lhs(trap, 0) == zero

    small = Recurrence(((3,),), 2, 17)
    high = [0] * 18
    high[1], high[17] = -1, 1
    high_trace = small.trace_from_errors((0,), (0,), [(c,) for c in high])
    assert any(any(e) for e in small.errors(high_trace))
    high_roots = accepting_challenges(small, high_trace)
    assert high_roots == list(range(17))

    large_n = 2 ** 20
    fast_end, fast_products = fast_terminal(f, (1, 2), f.action((1, 2)), large_n)
    return {
        "experiment": "HF-01",
        "date": "2026-12-11",
        "base_commit": "b1eeb8ccb397d8f50518ea4acbd85ce1badbce56",
        "scope": "Exact algebra with visible witnesses; commitment authentication and zero knowledge remain unimplemented",
        "hecke": hecke,
        "quotient_words": {"field_101": verify_quotient_words(101),
                           "characteristic_three": verify_quotient_words(3)},
        "completeness": {"cases": completeness, "trace_count": len(completeness),
                         "challenge_checks": sum(c["field"] for c in completeness)},
        "tight_degree_bound": {"field": 101, "steps": 16, "degree": 15,
                               "accepting_challenges": tight_roots, "accept_count": 15,
                               "challenge_count": 101,
                               "nonzero_domain_accept_count": 15,
                               "nonzero_domain_challenge_count": 100},
        "mutations": {"trace_count": sum(mutation_counts.values()),
                      "challenge_checks": sum(mutation_counts.values()) * 101,
                      "accepting_root_count_histogram": dict(sorted(mutation_counts.items())),
                      "maximum_accepting_root_count": max(mutation_counts),
                      "trace_hashes_sha256": sha256(canonical(mutation_hashes)).hexdigest()},
        "challenge_reuse": {"field": 101, "steps": 2, "left_trace": left,
                            "right_trace": right,
                            "left_errors": f.errors(left), "right_errors": f.errors(right),
                            "fixed_input_sha256_for_reproduction": sha256(canonical([left, right])).hexdigest(),
                            "same_challenge_accept_count": reused_accepts,
                            "same_challenge_pair_count": 101,
                            "independent_accept_count": independent_accepts,
                            "independent_pair_count": 10201},
        "adaptive_trace": {"accept_count": adaptive_accepts, "challenge_count": 101},
        "zero_challenge_endpoint_trap": {"residual": f.residual(trap, 0),
                                         "multiplied_identity": f.endpoint_lhs(trap, 0)},
        "field_size_trap": {"field": 17, "degree": 17, "nonzero_polynomial": "X^17-X",
                            "accept_count": len(high_roots), "challenge_count": 17},
        "operator_application_accounting": {
            "same_for_hecke_and_generic_fixed_A": True, "steps": 64,
            "direct_A_applications": 64, "batched_A_applications": 1,
            "batched_trace_field_words": 132,
            "accounting_scope": "A applications only; whole trace remains available and weighted sums must be computed or authenticated"},
        "public_terminal_baseline": {"steps": large_n, "terminal": fast_end,
                                     "transfer_dimension": 4, "dense_matrix_products": fast_products,
                                     "dense_scalar_multiplications_in_matrix_products": fast_products * 4 ** 3,
                                     "final_top_half_matvec_scalar_multiplications": 8,
                                     "scope": "Public fixed recurrence endpoint only; no submitted trace authentication"},
        "status": "ALGEBRA_VERIFIED_PROTOCOL_OPEN",
    }


def main():
    parser = argparse.ArgumentParser()
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--output", type=Path)
    target.add_argument("--check", type=Path)
    args = parser.parse_args()
    result = run()
    if args.check:
        expected = json.loads(args.check.read_text())
        # Normalize tuples and integer dictionary keys to their JSON form.
        if json.loads(json.dumps(result)) != expected:
            raise SystemExit("Receipt mismatch")
        print("HF-01: deterministic receipt matches")
    elif args.output:
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print("HF-01: receipt written")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
