"""ZetaProofs: bounded integer CRT/Freivalds reference oracle.

The public matrices are inputs to this native verifier. This module supplies
neither witness hiding nor a succinct argument. Its algebraic error theorem
assumes fixed matrices and fresh, independent, uniform verifier challenges.
"""

from __future__ import annotations

from fractions import Fraction
from functools import lru_cache
from itertools import product
from math import isqrt, log2, prod
import random
import secrets

MAX_DIMENSION = 128
MAX_ENTRY_BITS = 64
MAX_PRIME = 65535
MAX_PRIMES = 16
MAX_REPETITIONS = 256
BENCH_PRIMES = (65521, 65519, 65497, 65479)


def _integer(value, name, minimum=None, maximum=None):
    if type(value) is not int:
        raise ValueError(f"{name} must be an integer, excluding booleans")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} is below its minimum")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} exceeds its maximum")
    return value


def _matrix(matrix, name):
    if not isinstance(matrix, (list, tuple)) or not 1 <= len(matrix) <= MAX_DIMENSION:
        raise ValueError(f"{name} has invalid row count")
    width = None
    for row in matrix:
        if not isinstance(row, (list, tuple)) or not 1 <= len(row) <= MAX_DIMENSION:
            raise ValueError(f"{name} has invalid column count")
        if width is None:
            width = len(row)
        if len(row) != width:
            raise ValueError(f"{name} must be rectangular")
        for entry in row:
            _integer(entry, f"{name} entry")
            if abs(entry).bit_length() > MAX_ENTRY_BITS:
                raise ValueError(f"{name} entry exceeds {MAX_ENTRY_BITS} bits")
    return len(matrix), width


def _dimensions(A, B, C=None):
    m, n = _matrix(A, "A")
    b_rows, k = _matrix(B, "B")
    if b_rows != n:
        raise ValueError("A and B dimensions disagree")
    if C is not None and _matrix(C, "C") != (m, k):
        raise ValueError("C dimensions disagree")
    return m, n, k


@lru_cache(maxsize=128)
def _is_prime(number):
    # Exhaustive trial division is a certificate-sized check for this bounded
    # 16-bit setting. No probabilistic primality result enters the theorem.
    return number >= 2 and all(number % d for d in range(2, isqrt(number) + 1))


def _primes(primes):
    if not isinstance(primes, (list, tuple)) or not 1 <= len(primes) <= MAX_PRIMES:
        raise ValueError("invalid prime count")
    for p in primes:
        _integer(p, "prime", 2, MAX_PRIME)
        if not _is_prime(p):
            raise ValueError("moduli must be certified primes")
    if len(set(primes)) != len(primes):
        raise ValueError("moduli must be distinct")
    return tuple(primes)


def matmul(A, B):
    """Exact signed integer multiplication, used as the fixture oracle."""
    m, n, k = _dimensions(A, B)
    return [[sum(A[i][h] * B[h][j] for h in range(n))
             for j in range(k)] for i in range(m)]


def residual_bound(A, B, C):
    """Public, recomputed bound on every entry of AB-C."""
    _, n, _ = _dimensions(A, B, C)
    a = max(abs(x) for row in A for x in row)
    b = max(abs(x) for row in B for x in row)
    c = max(abs(x) for row in C for x in row)
    return n * a * b + c


def validate_statement(A, B, C, primes, claimed_bound=None):
    m, n, k = _dimensions(A, B, C)
    primes = _primes(primes)
    public_bound = residual_bound(A, B, C)
    H = public_bound
    if claimed_bound is not None:
        H = _integer(claimed_bound, "claimed bound", 0)
        if H < public_bound:
            raise ValueError("claimed bound understates the recomputed public bound")
    P = prod(primes)
    if P <= H:
        raise ValueError("CRT product must strictly exceed the residual bound")
    return {"rows": m, "inner": n, "columns": k, "public_bound": public_bound,
            "bound": H, "prime_product": P, "primes": list(primes)}


def _mod(matrix, p):
    return [[x % p for x in row] for row in matrix]


def _modular_identity(A, B, C, p):
    n = len(B)
    return all(sum(A[i][h] * B[h][j] for h in range(n)) % p == C[i][j] % p
               for i in range(len(A)) for j in range(len(B[0])))


def verify_exact(A, B, C, primes, claimed_bound=None):
    """Deterministic CRT verification, with cubic modular recomputation."""
    statement = validate_statement(A, B, C, primes, claimed_bound)
    return all(_modular_identity(A, B, C, p) for p in statement["primes"])


def make_residue_bundle(A, B, C, primes):
    """Full public debug bundle. This reveals every input and output residue."""
    validate_statement(A, B, C, primes)
    return [{"prime": p, "A": _mod(A, p), "B": _mod(B, p), "C": _mod(C, p)}
            for p in primes]


def verify_residue_bundle(A, B, C, primes, shards, claimed_bound=None):
    """Require every shard in declared order, linked to the same public integers."""
    statement = validate_statement(A, B, C, primes, claimed_bound)
    if not isinstance(shards, (list, tuple)) or len(shards) != len(primes):
        raise ValueError("one residue shard is required for every declared prime")
    for p, shard in zip(statement["primes"], shards):
        if not isinstance(shard, dict) or set(shard) != {"prime", "A", "B", "C"}:
            raise ValueError("invalid residue shard schema")
        _integer(shard["prime"], "shard prime")
        if shard["prime"] != p:
            return False
        for name, matrix in (("A", A), ("B", B), ("C", C)):
            _matrix(shard[name], f"shard {name}")
            if shard[name] != _mod(matrix, p):
                return False
        if not _modular_identity(shard["A"], shard["B"], shard["C"], p):
            return False
    return True


def _matvec(matrix, vector, p):
    return [sum(a * b for a, b in zip(row, vector)) % p for row in matrix]


def _challenges(challenges, primes, width):
    if not isinstance(challenges, (list, tuple)) or len(challenges) != len(primes):
        raise ValueError("challenge shards disagree with declared primes")
    repetitions = None
    for p, rounds in zip(primes, challenges):
        if not isinstance(rounds, (list, tuple)) or not 1 <= len(rounds) <= MAX_REPETITIONS:
            raise ValueError("invalid repetition count")
        if repetitions is None:
            repetitions = len(rounds)
        if len(rounds) != repetitions:
            raise ValueError("every shard must use the same repetition count")
        for vector in rounds:
            if not isinstance(vector, (list, tuple)) or len(vector) != width:
                raise ValueError("challenge vector has invalid width")
            for x in vector:
                _integer(x, "challenge coordinate", 0, p - 1)
    return repetitions


def freivalds_check(A, B, C, primes, challenges, claimed_bound=None):
    """Public-input check using verifier-provided vectors.

    The API does not authenticate timing or provenance of the vectors. A real
    protocol must bind the statement before sampling them. Inputs supplied by
    the prover as challenges invalidate the stated soundness theorem.
    """
    statement = validate_statement(A, B, C, primes, claimed_bound)
    _challenges(challenges, statement["primes"], statement["columns"])
    for p, rounds in zip(statement["primes"], challenges):
        a, b, c = _mod(A, p), _mod(B, p), _mod(C, p)
        for r in rounds:
            if _matvec(a, _matvec(b, r, p), p) != _matvec(c, r, p):
                return False
    return True


def sample_verifier_challenges(primes, repetitions, width):
    """Sample with OS randomness after the caller has fixed the statement."""
    primes = _primes(primes)
    _integer(repetitions, "repetitions", 1, MAX_REPETITIONS)
    _integer(width, "width", 1, MAX_DIMENSION)
    return [[[secrets.randbelow(p) for _ in range(width)]
             for _ in range(repetitions)] for p in primes]


def _fixture_challenges(primes, repetitions, width, seed):
    # Reproducible test data only. A public seed is adversary-predictable.
    rng = random.Random(seed)
    return [[[rng.randrange(p) for _ in range(width)]
             for _ in range(repetitions)] for p in primes]


def _largest_divisor_at_most(primes, H):
    # At most 2**16 divisors; the bound is an API resource limit.
    divisors = [1]
    for p in primes:
        divisors.extend(d * p for d in tuple(divisors) if d * p <= H)
    return max((d for d in divisors if d <= H), default=0)


def soundness_bound(H, primes, repetitions):
    """Exact rational worst-case bound for bounded nonzero integer residuals.

    For each active prime, a nonzero residual matrix has rank at least one.
    With independent challenges, miss <= (Rmax/P)**repetitions, where Rmax is
    the largest divisor of squarefree P at most H. A one-entry residual Rmax
    realizes the bound over the class of residuals bounded by H.
    """
    _integer(H, "residual bound", 0)
    primes = _primes(primes)
    _integer(repetitions, "repetitions", 1, MAX_REPETITIONS)
    P = prod(primes)
    if P <= H:
        raise ValueError("CRT product must strictly exceed the residual bound")
    Rmax = _largest_divisor_at_most(primes, H)
    return Fraction(Rmax, P) ** repetitions


def repetitions_for_target(H, primes, target_bits=128):
    _integer(target_bits, "target bits", 1, 512)
    target = Fraction(1, 2 ** target_bits)
    for t in range(1, MAX_REPETITIONS + 1):
        if soundness_bound(H, primes, t) <= target:
            return t
    raise ValueError("target exceeds the configured repetition budget")


def _fraction(value):
    return {"numerator": str(value.numerator), "denominator": str(value.denominator)}


def _costs(m, n, k, prime_count, repetitions):
    per_round_muls = n * k + m * n + m * k
    per_round_adds = n * (k - 1) + m * (n - 1) + m * (k - 1)
    return {
        "count_model": "algebraic data-flow counts, excluding zero accumulator initialization; not traced Python operations",
        "integer_reference_multiplications": m * n * k,
        "integer_reference_additions": m * k * (n - 1),
        "exact_crt_multiplications": prime_count * m * n * k,
        "freivalds_field_multiplications": prime_count * repetitions * per_round_muls,
        "freivalds_integer_accumulator_additions": prime_count * repetitions * per_round_adds,
        "freivalds_row_reductions": prime_count * repetitions * (n + 2 * m),
        "input_residue_reductions": prime_count * (m * n + n * k + m * k),
        "public_matrix_entries": m * n + n * k + m * k,
        "challenge_field_elements": prime_count * repetitions * k,
        "includes_commitment_hashes": False,
        "includes_zero_knowledge_overhead": False,
        "bitvm_and_gates_measured": False,
    }


def _portfolio_primes():
    """The eleven largest certified primes at most 65521, in descending order."""
    selected = []
    for candidate in range(65521, 1, -1):
        if _is_prime(candidate):
            selected.append(candidate)
            if len(selected) == 11:
                return _primes(selected)
    raise AssertionError("the fixed small-prime search interval was exhausted")


def _expect_exception(fn):
    try:
        fn()
    except ValueError:
        return True
    return False


def _attack_receipt():
    A, B = [[-2, 3], [4, -5]], [[7, -11], [-13, 17]]
    C = matmul(A, B)
    primes = [101, 103]
    bundle = make_residue_bundle(A, B, C, primes)
    bad_link = [dict(shard) for shard in bundle]
    bad_link[0]["C"] = [row[:] for row in bad_link[0]["C"]]
    bad_link[0]["C"][0][0] = (bad_link[0]["C"][0][0] + 1) % primes[0]
    zero = [[0, 0], [0, 0]]
    altered = [row[:] for row in C]
    altered[0][0] += 1
    # With r=(1,2), (-C)r=0 for C=(-2,1). This adapts the statement to r.
    kernel_C = [[-2, 1], [0, 0]]
    cases = [
        {"case": "honest_signed_matrices", "kind": "honest", "accepted": verify_exact(A, B, C, primes), "expected": True},
        {"case": "wrong_integer_product", "kind": "guarded_attack", "rejected": not verify_exact(A, B, altered, primes), "expected": True},
        {"case": "understated_public_range", "kind": "guarded_attack", "rejected": _expect_exception(lambda: verify_exact(A, B, C, primes, 1)), "expected": True},
        {"case": "duplicate_primes", "kind": "guarded_attack", "rejected": _expect_exception(lambda: verify_exact(A, B, C, [101, 101])), "expected": True},
        {"case": "composite_modulus", "kind": "guarded_attack", "rejected": _expect_exception(lambda: verify_exact(A, B, C, [101, 105])), "expected": True},
        {"case": "missing_residue_shard", "kind": "guarded_attack", "rejected": _expect_exception(lambda: verify_residue_bundle(A, B, C, primes, bundle[:-1])), "expected": True},
        {"case": "unlinked_residue_matrix", "kind": "guarded_attack", "rejected": not verify_residue_bundle(A, B, C, primes, bad_link), "expected": True},
        {"case": "reordered_prime_shards", "kind": "guarded_attack", "rejected": not verify_residue_bundle(A, B, C, primes, bundle[::-1]), "expected": True},
        {"case": "missing_challenge_shard", "kind": "guarded_attack", "rejected": _expect_exception(lambda: freivalds_check(A, B, C, primes, [[[1, 1]]])), "expected": True},
        {"case": "ragged_matrix", "kind": "guarded_attack", "rejected": _expect_exception(lambda: verify_exact([[1], [1, 2]], B, C, primes)), "expected": True},
        {"case": "boolean_matrix_entry", "kind": "guarded_attack", "rejected": _expect_exception(lambda: verify_exact([[True]], [[1]], [[1]], [3])), "expected": True},
        {"case": "fixed_challenge_kernel_forgery", "kind": "violated_challenge_timing", "accepted": freivalds_check(zero, zero, kernel_C, [5, 7], [[[1, 2]], [[1, 2]]]), "expected": True},
        {"case": "chosen_all_zero_challenge", "kind": "violated_challenge_ownership", "accepted": freivalds_check(zero, zero, kernel_C, [5, 7], [[[0, 0]], [[0, 0]]]), "expected": True},
    ]
    for sign in (-1, 1):
        C_boundary = [[sign * 15]]
        cases.append({"case": f"strict_product_boundary_{sign:+d}", "kind": "guarded_attack",
                      "naive_residue_only_accepts": all(_modular_identity([[0]], [[0]], C_boundary, p) for p in [3, 5]),
                      "rejected": _expect_exception(lambda c=C_boundary: verify_exact([[0]], [[0]], c, [3, 5])), "expected": True})
    cases.append({"case": "crt_alias_plus_full_modulus", "kind": "guarded_attack",
                  "naive_residue_only_accepts": all(_modular_identity([[1]], [[1]], [[16]], p) for p in [3, 5]),
                  "rejected": _expect_exception(lambda: verify_exact([[1]], [[1]], [[16]], [3, 5], 1)), "expected": True})
    cases.append({"case": "selective_shard_failure", "kind": "guarded_attack",
                  "per_prime_acceptance": {str(p): _modular_identity([[0]], [[0]], [[15]], p) for p in [3, 5, 7]},
                  "rejected": not verify_exact([[0]], [[0]], [[15]], [3, 5, 7]), "expected": True})
    for case in cases:
        key = "rejected" if "rejected" in case else "accepted"
        case["expectation_met"] = case[key] is case["expected"]
    return cases


def _exhaustive_receipt():
    rows = []
    zero = [[0, 0], [0, 0]]
    for p in [3, 5, 7, 11]:
        for rank, C in [(1, [[1, 0], [0, 0]]), (2, [[1, 0], [0, 1]])]:
            accepted = sum(freivalds_check(zero, zero, C, [p], [[list(r)]])
                           for r in product(range(p), repeat=2))
            total = p * p
            rows.append({"prime": p, "residual_rank": rank, "accepted": accepted,
                         "total_challenges": total, "observed_exact_probability": _fraction(Fraction(accepted, total)),
                         "theorem_probability": _fraction(Fraction(1, p ** rank)),
                         "passed": Fraction(accepted, total) == Fraction(1, p ** rank)})
    primes, H = [3, 5, 7], 15
    accepted = sum(freivalds_check([[0]], [[0]], [[15]], primes, [[[a]], [[b]], [[c]]])
                   for a, b, c in product(range(3), range(5), range(7)))
    return {"rank_checks": rows,
            "cross_shard_counterexample": {"primes": primes, "bound": H, "residual": 15,
                "accepted": accepted, "total_challenges": 105,
                "exact_probability": _fraction(Fraction(accepted, 105)),
                "correct_bound": _fraction(soundness_bound(H, primes, 1)),
                "invalid_product_bound": _fraction(Fraction(1, 105)),
                "correct_bound_is_tight": Fraction(accepted, 105) == soundness_bound(H, primes, 1)}}


def run_experiment():
    """Deterministic, public synthetic CPU evidence; excludes timings."""
    benchmarks = []
    portfolio_benchmarks = []
    for n in [4, 8, 16, 32, 64, 128]:
        rng = random.Random(2026121100 + n)
        A = [[rng.randrange(-32767, 32768) for _ in range(n)] for _ in range(n)]
        B = [[rng.randrange(-32767, 32768) for _ in range(n)] for _ in range(n)]
        C = matmul(A, B)
        H = residual_bound(A, B, C)
        primes = []
        for p in BENCH_PRIMES:
            primes.append(p)
            if prod(primes) > H:
                break
        t = repetitions_for_target(H, primes, 128)
        bound = soundness_bound(H, primes, t)
        challenges = _fixture_challenges(primes, t, n, 72000 + n)
        good = freivalds_check(A, B, C, primes, challenges)
        corrupted = [row[:] for row in C]
        corrupted[n // 2][n // 3] += 1
        bad = freivalds_check(A, B, corrupted, primes, challenges)
        cost = _costs(n, n, n, len(primes), t)
        benchmarks.append({"dimension": n, "input_signed_magnitude_bits": 15,
            "public_bound": H, "prime_product": prod(primes), "primes": primes,
            "largest_inactive_prime_product": _largest_divisor_at_most(primes, H),
            "repetitions_per_prime": t, "algebraic_target_bits": 128,
            "oracle_error_bound": _fraction(bound),
            "oracle_bound_bits_approx": round(log2(bound.denominator) - log2(bound.numerator), 6) if bound else None,
            "challenge_mode": "public seeded fixture; theorem assumes fresh private verifier coins",
            "honest_accepted": good, "one_cell_corruption_rejected": not bad,
            "exact_crt_agrees": verify_exact(A, B, C, primes),
            "operation_counts": cost,
            "multiplication_count_ratio_reference_over_freivalds": _fraction(Fraction(cost["integer_reference_multiplications"], cost["freivalds_field_multiplications"]))})
        if n in (64, 128):
            portfolio_primes = _portfolio_primes()
            portfolio_t = 1
            portfolio_bound = soundness_bound(H, portfolio_primes, portfolio_t)
            portfolio_vectors = _fixture_challenges(portfolio_primes, portfolio_t, n, 110000 + n)
            portfolio_good = freivalds_check(A, B, C, portfolio_primes, portfolio_vectors)
            portfolio_bad = freivalds_check(A, B, corrupted, portfolio_primes, portfolio_vectors)
            portfolio_cost = _costs(n, n, n, len(portfolio_primes), portfolio_t)
            portfolio_benchmarks.append({
                "schedule": "eleven_prime_one_round", "dimension": n,
                "uses_same_matrices_as_baseline": True, "public_bound": H,
                "primes": list(portfolio_primes), "prime_product": prod(portfolio_primes),
                "prime_selection": "eleven largest primes <=65521, certified by exhaustive trial division",
                "largest_inactive_prime_product": _largest_divisor_at_most(portfolio_primes, H),
                "repetitions_per_prime": portfolio_t, "algebraic_target_bits": 128,
                "oracle_error_bound": _fraction(portfolio_bound),
                "oracle_bound_bits_approx": round(log2(portfolio_bound.denominator) - log2(portfolio_bound.numerator), 6),
                "oracle_target_met": portfolio_bound <= Fraction(1, 2 ** 128),
                "challenge_mode": "public seeded fixture; theorem assumes fresh private verifier coins",
                "honest_accepted": portfolio_good, "one_cell_corruption_rejected": not portfolio_bad,
                "exact_crt_agrees": verify_exact(A, B, C, portfolio_primes),
                "operation_counts": portfolio_cost,
                "multiplication_count_ratio_reference_over_freivalds": _fraction(Fraction(
                    portfolio_cost["integer_reference_multiplications"], portfolio_cost["freivalds_field_multiplications"])),
                "multiplication_count_ratio_baseline_over_portfolio": _fraction(Fraction(
                    cost["freivalds_field_multiplications"], portfolio_cost["freivalds_field_multiplications"])),
            })
    attacks, exhaustive = _attack_receipt(), _exhaustive_receipt()
    return {"experiment": "RAMZK-01/ZetaProofs", "execution_layer": "native_public_input_reference_oracle",
        "statement": "Exact signed integer matrix identity AB=C with dimensions and public residual range checked",
        "mathematical_dependency": "Elementary CRT divisibility and finite-field linear algebra; RH is unused",
        "theorem": {"range": "Every residual entry has absolute value <=H; distinct prime product P>H",
            "challenge_timing": "Matrices fixed before independent uniform challenge vectors",
            "bound": "Pr[false acceptance] <= (Rmax/P)^t; Rmax=max{d | d divides P and d<=H}",
            "zero_bound": "H=0 implies the residual is zero before probabilistic testing"},
        "security_status": {"zero_knowledge": False, "succinct_argument": False,
            "post_quantum_protocol_proven": False, "formal_lean_proof_compiled": False,
            "information_theoretic_oracle_bound": True, "fiat_shamir_used": False,
            "commitment_security_included": False},
        "benchmarks": benchmarks, "portfolio_benchmarks": portfolio_benchmarks,
        "attack_cases": attacks, "exhaustive_checks": exhaustive,
        "all_checks_passed": all(x["honest_accepted"] and x["one_cell_corruption_rejected"] and x["exact_crt_agrees"] for x in benchmarks)
            and all(x["honest_accepted"] and x["one_cell_corruption_rejected"] and x["exact_crt_agrees"] and x["oracle_target_met"] for x in portfolio_benchmarks)
            and all(x["expectation_met"] for x in attacks)
            and all(x["passed"] for x in exhaustive["rank_checks"])
            and exhaustive["cross_shard_counterexample"]["correct_bound_is_tight"],
        "verdict": "PROCEED_AS_BOUNDED_INTEGER_VERIFIER_KERNEL",
        "remaining_gates": ["Bind public ranges and every residue shard to one committed integer witness",
            "Add a zero-knowledge proof backend and quantify its overhead",
            "Prove challenge compilation and commitment security in the desired adversary model",
            "Compile and measure full authenticated verifier before any WHIR/BitVM advantage claim"]}
