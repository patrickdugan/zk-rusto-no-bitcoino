"""Canonical CRT constraint compiler and exact private-proof cost ledger.

plan_crt uses only public data. compile_crt adds a synthetic prover witness;
its value dictionaries must remain on the prover side of a private protocol.
The group backend must reconstruct the public plan independently.
"""

from __future__ import annotations

from math import isqrt, prod
import random

GROUP_ORDER = 2 ** 252 + 27742317777372353535851937790883648493
PRIMES_11 = (65521, 65519, 65497, 65479, 65449, 65447,
             65437, 65423, 65419, 65413, 65407)
MAX_EXECUTED_DIMENSION = 8


def _integer(x, name, lo, hi):
    if type(x) is not int or not lo <= x <= hi:
        raise ValueError(f"invalid {name}")
    return x


def _primes(primes):
    if not isinstance(primes, (list, tuple)) or not 1 <= len(primes) <= 16:
        raise ValueError("expected one to sixteen primes")
    for p in primes:
        _integer(p, "prime", 2, 65535)
        if any(p % d == 0 for d in range(2, isqrt(p) + 1)):
            raise ValueError("composite modulus")
    if len(set(primes)) != len(primes):
        raise ValueError("duplicate prime")
    return tuple(primes)


def _matrix(matrix, name, n=None):
    if not isinstance(matrix, (list, tuple)) or not 1 <= len(matrix) <= MAX_EXECUTED_DIMENSION:
        raise ValueError(f"invalid {name} shape")
    if n is None:
        n = len(matrix)
    if len(matrix) != n:
        raise ValueError(f"invalid {name} shape")
    for row in matrix:
        if not isinstance(row, (list, tuple)) or len(row) != n:
            raise ValueError(f"invalid {name} shape")
        for x in row:
            _integer(x, f"{name} entry", -(1 << 80), (1 << 80))
    return n


def _name(prefix, *indices):
    return prefix + "_" + "_".join(str(x) for x in indices)


def _signed(bits):
    return {"kind": "signed", "bits": bits}


def _range_contains(x, spec):
    if type(x) is not int:
        return False
    if spec["kind"] == "signed":
        M = 1 << (spec["bits"] - 1)
        return -M <= x < M
    if spec["kind"] == "canonical":
        return 0 <= x < spec["upper_exclusive"]
    return 0 <= x < 1 << spec["bits"]


def plan_crt(C, primes, challenges, input_bits):
    """Build a public relation for one independent challenge at each prime.

Canonical V ranges require unsigned proofs for V and the *derived* commitment
to p-1-V. Its complement is not an independently trusted prover commitment.
All linear constraints have the convention sum(coeff*value) == target.
"""
    n = _matrix(C, "C")
    _integer(input_bits, "input bits", 1, 32)
    primes = _primes(primes)
    if not isinstance(challenges, (list, tuple)) or len(challenges) != len(primes):
        raise ValueError("challenge shard count mismatch")
    for p, r in zip(primes, challenges):
        if not isinstance(r, (list, tuple)) or len(r) != n:
            raise ValueError("challenge dimension mismatch")
        for x in r:
            _integer(x, "challenge coordinate", 0, p - 1)
    M = 1 << (input_bits - 1)
    H = n * M * M + max(abs(x) for row in C for x in row)
    P = prod(primes)
    if P <= H:
        raise ValueError("prime product must exceed the public integer residual bound")
    if H >= GROUP_ORDER:
        raise ValueError("integer residual bound must be below the group order")
    # This power-of-two signed interval contains every honest quotient,
    # including a conservative unit of slack at either endpoint.
    quotient_bits = 1 + (n * M + 1).bit_length()
    K = 1 << (quotient_bits - 1)
    inputs = [_name(prefix, i, j) for prefix in ("A", "B")
              for i in range(n) for j in range(n)]
    auxiliaries, products, linear = [], [], []
    ranges = {name: _signed(input_bits) for name in inputs}
    bounds = []
    for s, (p, r) in enumerate(zip(primes, challenges)):
        k = (p - 1).bit_length()
        linear_bound = n * M * (p - 1) + (p - 1) + p * K
        complement_bound = 2 * ((1 << k) - 1) + (p - 1)
        if max(linear_bound, complement_bound) >= GROUP_ORDER:
            raise ValueError("a linkage equation can wrap modulo the group order")
        bounds.append({"prime": p, "linear_residual_abs_upper_bound": linear_bound,
                       "canonical_complement_abs_upper_bound": complement_bound,
                       "quotient_signed_bits": quotient_bits,
                       "quotient_magnitude_bound": K})
        for j in range(n):
            v, qb = _name("V", s, j), _name("QB", s, j)
            auxiliaries.extend((v, qb))
            ranges[v] = {"kind": "canonical", "bits": k, "upper_exclusive": p}
            ranges[qb] = _signed(quotient_bits)
            terms = {_name("B", j, k): r[k] for k in range(n)}
            terms.update({v: -1, qb: -p})
            linear.append({"name": _name("B_link", s, j), "terms": terms, "target": 0})
        for i in range(n):
            qa = _name("QA", s, i)
            auxiliaries.append(qa)
            ranges[qa] = _signed(quotient_bits)
            terms = {qa: -p}
            for j in range(n):
                z = _name("Z", s, i, j)
                auxiliaries.append(z)
                products.append((_name("A", i, j), _name("V", s, j), z))
                terms[z] = 1
            target = sum(C[i][k] * r[k] for k in range(n)) % p
            linear.append({"name": _name("A_link", s, i), "terms": terms, "target": target})
    return {"schema": "ramzk02.crt_relation.v1", "dimension": n,
            "input_bits": input_bits, "primes": list(primes),
            "challenges": [list(r) for r in challenges],
            "C": [list(row) for row in C], "input_names": inputs,
            "auxiliary_names": auxiliaries, "products": products,
            "linear": linear, "ranges": ranges,
            "public_no_wrap_bounds": {"group_order": GROUP_ORDER,
                "integer_residual_bound": H, "prime_product": P,
                "input_magnitude_bound": M, "shards": bounds},
            "range_proof_convention": "canonical requires unsigned V and derived p-1-V proofs",
            "provenance": "Verifier reconstructs this relation from public data"}


def evaluate_constraints(plan, values):
    """Exact integer diagnostics, independent of a cryptographic proof backend."""
    expected = set(plan["input_names"] + plan["auxiliary_names"])
    if not isinstance(values, dict) or set(values) != expected:
        raise ValueError("witness names differ from the canonical public plan")
    if any(type(x) is not int for x in values.values()):
        raise ValueError("witness values must be integers")
    product_residuals = [values[a] * values[b] - values[z] for a, b, z in plan["products"]]
    linear_residuals = [sum(coef * values[name] for name, coef in row["terms"].items()) - row["target"]
                        for row in plan["linear"]]
    range_ok = all(_range_contains(values[name], spec) for name, spec in plan["ranges"].items())
    return {"product_residuals": product_residuals, "linear_residuals": linear_residuals,
            "range_ok": range_ok,
            "all_relations_hold": range_ok and not any(product_residuals) and not any(linear_residuals)}


def compile_crt(A, B, C, primes, challenges, input_bits):
    """Add a prover witness; false products retain nonzero linear residuals."""
    plan = plan_crt(C, primes, challenges, input_bits)
    n = plan["dimension"]
    _matrix(A, "A", n)
    _matrix(B, "B", n)
    inputs = {_name(prefix, i, j): matrix[i][j]
              for prefix, matrix in (("A", A), ("B", B))
              for i in range(n) for j in range(n)}
    if any(not _range_contains(value, plan["ranges"][name]) for name, value in inputs.items()):
        raise ValueError("private matrix entry violates declared signed range")
    auxiliaries = {}
    for s, (p, r) in enumerate(zip(plan["primes"], plan["challenges"])):
        for j in range(n):
            quotient, residue = divmod(sum(B[j][k] * r[k] for k in range(n)), p)
            auxiliaries[_name("V", s, j)] = residue
            auxiliaries[_name("QB", s, j)] = quotient
        for i in range(n):
            total = 0
            for j in range(n):
                value = A[i][j] * auxiliaries[_name("V", s, j)]
                auxiliaries[_name("Z", s, i, j)] = value
                total += value
            target = sum(C[i][k] * r[k] for k in range(n)) % p
            auxiliaries[_name("QA", s, i)] = (total - target) // p
    values = {**inputs, **auxiliaries}
    return {**plan, "inputs": inputs, "auxiliaries": auxiliaries,
            "diagnostics": evaluate_constraints(plan, values)}


def constraint_counts(n, input_bits, primes):
    """Constraint counts for each stated backend architecture; excludes timings."""
    _integer(n, "planned dimension", 1, 128)
    _integer(input_bits, "input bits", 1, 32)
    primes = _primes(primes)
    s, M = len(primes), 1 << (input_bits - 1)
    quotient_bits = 1 + (n * M + 1).bit_length()
    base_bits = 2 * n * n * input_bits
    extra_bits = sum(n * (2 * (p - 1).bit_length() + 2 * quotient_bits) for p in primes)
    return {"dimension": n, "input_bits": input_bits, "shards": s,
            "direct": {"input_commitments": 2 * n * n, "auxiliary_commitments": n ** 3,
                       "multiplication_proofs": n ** 3, "linear_proofs": n * n,
                       "bit_or_proofs": base_bits},
            "large_field_freivalds": {"input_commitments": 2 * n * n,
                       "auxiliary_commitments": n * n, "multiplication_proofs": n * n,
                       "linear_proofs": n, "bit_or_proofs": base_bits,
                       "V_commitment": "homomorphic combination of fixed B commitments"},
            "small_prime_crt": {"input_commitments": 2 * n * n,
                       "auxiliary_commitments": s * (n * n + 3 * n),
                       "multiplication_proofs": s * n * n, "linear_proofs": 2 * s * n,
                       "bit_or_proofs": base_bits + extra_bits,
                       "additional_bit_or_proofs": extra_bits,
                       "quotient_signed_bits": quotient_bits},
            "cost_scope": "proof component counts under the documented constructions; no time or total security estimate"}


def _matmul(A, B):
    n = len(A)
    return [[sum(A[i][j] * B[j][k] for j in range(n)) for k in range(n)] for i in range(n)]


def run_experiment():
    fixtures = []
    for n in (2, 3, 4):
        rng = random.Random(2026121102 + n)
        A = [[rng.randrange(-8, 8) for _ in range(n)] for _ in range(n)]
        B = [[rng.randrange(-8, 8) for _ in range(n)] for _ in range(n)]
        C = _matmul(A, B)
        r = [[rng.randrange(p) for _ in range(n)] for p in PRIMES_11]
        compiled = compile_crt(A, B, C, PRIMES_11, r, 4)
        assert compiled["diagnostics"]["all_relations_hold"]
        bad = [row[:] for row in C]
        bad[0][0] += 1
        rejected = compile_crt(A, B, bad, PRIMES_11, r, 4)
        assert not rejected["diagnostics"]["all_relations_hold"]
        counts = constraint_counts(n, 4, PRIMES_11)
        assert len(compiled["products"]) == counts["small_prime_crt"]["multiplication_proofs"]
        assert len(compiled["linear"]) == counts["small_prime_crt"]["linear_proofs"]
        fixtures.append({"dimension": n, "input_bits": 4,
                         "honest_constraints_hold": True,
                         "one_cell_corruption_has_nonzero_constraint": True,
                         "no_wrap_bounds": compiled["public_no_wrap_bounds"],
                         "counts": counts})
    return {"schema": "ramzk02.crt_constraint_compiler.v1",
            "execution_layer": "exact_integer_witness_and_constraint_compiler",
            "group_proofs_executed_by_this_module": False,
            "public_plan_independent_of_private_inputs": True,
            "fixtures": fixtures,
            "planned_dimension128": constraint_counts(128, 16, PRIMES_11),
            "security_scope": "Requires a binding group backend, verified ranges, fresh verifier challenges, and protocol composition"}
