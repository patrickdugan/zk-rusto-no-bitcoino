"""Deterministic HF-02 algebra, query, and challenge-reuse evidence."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from research.heckefolds.hf02.algebra import build_module, generic_commuting_module
from research.heckefolds.hf02.prepare_requests import GOLDILOCKS, make_request
from research.heckefolds.hf02.queries import Problem, projection_reuse_fixture


def digest(value):
    return sha256(json.dumps(value, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


def run():
    modules = []
    characteristic_three = None
    for field in (3, 65537, GOLDILOCKS):
        for d in (2, 4, 8, 16):
            hecke = build_module(d, field)
            generic = generic_commuting_module(d, field)
            modules.append({
                "field": str(field), "state_dimension": d, "weight": 12 * d,
                "hecke_operator_algebra_dimension": hecke["algebra"]["dimension"],
                "hecke_T2_minimal_polynomial": hecke["minimal_polynomial_T2"],
                "generic_operator_algebra_dimension": generic["algebra"]["dimension"],
                "generic_T2_minimal_polynomial_degree": generic["minimal_polynomial_T2"]["degree"],
                "coefficient_identities": hecke["coefficient_identities"],
                "nonpivot_coefficient_identities": hecke["nonpivot_coefficient_identities"],
                "exact_commutation": hecke["commute_exactly"],
                "exact_matrices_sha256": digest(hecke["matrices_exact"]),
                "operator_basis_sha256": digest(hecke["algebra"]["basis_matrices"]),
                "operator_basis_closure_checks": hecke["algebra"]["generator_closure_checks"],
            })
            if field == 3 and d == 16:
                characteristic_three = {
                    "matrices_mod_field": hecke["matrices_mod_field"],
                    "basis_words": hecke["algebra"]["basis_words"],
                    "generator_coordinates": hecke["algebra"]["generator_coordinates"],
                    "operator_algebra_dimension": 11, "state_dimension": 16,
                    "T2_minimal_polynomial_degree": 6,
                    "independent_rank_check": "test_weight192_characteristic_three_rank_by_bulk_monomial_elimination enumerates 256 monomials",
                }

    requests = []
    query_checks = 0
    for family in ("hecke", "generic_commuting", "generic_noncommuting"):
        for d in (2, 8):
            for n in (16, 128):
                request = make_request(family, d, n)
                statement = request["statement"]
                operators = tuple(tuple(tuple(map(int, row)) for row in matrix)
                                  for matrix in statement["operators"])
                p = Problem(operators, tuple(statement["schedule"]), tuple(map(int, statement["b"])), GOLDILOCKS)
                flat = tuple(map(int, request["witness"]))
                trace = tuple(flat[i:i + d] for i in range(0, len(flat), d))
                assert all(not any(error) for error in p.errors(trace))
                errors = tuple(tuple((r + 1) * (j + 2) for j in range(d)) for r in range(n))
                arbitrary = p.trace(trace[0], trace[1], errors)
                projection = tuple(j * 3 + 1 for j in range(d))
                for rho in (0, 1, 17, GOLDILOCKS - 1):
                    assert p.dot(p.weights(rho, projection), arbitrary) == p.residual_projection(arbitrary, rho, projection)
                    query_checks += 1
                beta = tuple(j * 7 + 3 for j in range(3 * d))
                boundary, target = p.endpoint_weights(beta, trace[0], trace[1], trace[-1])
                assert p.dot(boundary, trace) == target
                used_operators = len(set(p.schedule))
                requests.append({
                    "label": statement["label"], "request_sha256": digest(request),
                    "public_statement_sha256": digest(statement), "family": family,
                    "dimension": d, "transitions": n, "trace_words": (n + 2) * d,
                    "padded_words": 1 << (((n + 2) * d - 1).bit_length()),
                    "residual_linear_claims": 1, "boundary_linear_claims": 1,
                    "distinct_scheduled_operators": used_operators,
                    "cached_adjoint_dense_scalar_multiplications": used_operators * d * d,
                    "uncached_adjoint_dense_scalar_multiplications": n * d * d,
                    "baseline_scope": "operator-adjoint arithmetic only; covector construction, transcript hashing and PCS work remain",
                })

    attack = projection_reuse_fixture()
    assert attack["same_rho_projection"]["accepted"] == 17
    assert attack["independent_eta_projection"]["accepted"] == 17
    assert attack["full_uniform_projection"]["accepted"] == 289
    return {
        "schema": "heckefolds.hf02.algebra-receipt.v1",
        "base_HF01_commit": "208c9ceec742af043fb05525a2b72b6fd40d14fd",
        "module_summaries": modules,
        "characteristic_three_weight192": characteristic_three,
        "query_identity_checks_on_actual_operator_families": query_checks,
        "boundary_identity_checks": len(requests),
        "requests": requests,
        "projection_reuse_attack": attack,
        "semantics": "mixed words use b_r=0; prime-power second-order recurrence uses a fixed prime",
        "proof_interface": "two linear claims for every operator family, one residual and one public boundary",
        "interactive_algebra_bound": {
            "challenge_field_size": str(GOLDILOCKS ** 3),
            "delta": "min(1,(n-1)/q)",
            "false_statement_bound": "delta+(1-delta)/q",
            "assumptions": "fixed committed trace; independent uniform full-extension challenges; correct joint PCS authentication",
            "fiat_shamir_composition": "separate proof obligation",
        },
        "scope": "exact Python arithmetic; real WHIR run receipts and saved proof bytes are separate artifacts",
    }


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--output", type=Path)
    group.add_argument("--check", type=Path)
    args = parser.parse_args()
    result = json.loads(json.dumps(run()))
    if args.check:
        if json.loads(args.check.read_text()) != result:
            raise SystemExit("HF-02 algebra receipt mismatch")
        print("HF-02: exact algebra receipt matches")
    else:
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print("HF-02: exact algebra receipt written")


if __name__ == "__main__":
    main()
