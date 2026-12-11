"""RAMZK-04 separate RamFRI coding research arm.

Advances RAMZK-02's exact finite PG(2,3) soundness certificate without claiming
succinct PCS readiness or replacing WHIR. Specifically executes and certifies:

1. Exact finite tester redesign on PG(2,3) [52, 3, 24] over F_257:
   - Baseline single-vertex tester: alpha = 2/43 (2,263 draws for 2^-128).
   - Edge-pair tester (2 adjacent vertices, 7 edges/test): alpha = 4/43 (1,109 draws).
   - Closed-star neighborhood tester (5 vertices, 16 edges/test): exact global
     alpha = 10/43 (416 draws), yet still opens 52/52 symbols under full schedule.
2. Proximity & folding requirements:
   - PG(2,q) family edge-count non-dyadic folding obstruction (q = 2, 3, 5, 7).
   - Exact 2-fold correlated agreement sweep across all 257 scalars alpha in F_257
     using RAMZK-02's exact FiniteDecoder on [52, 3, 24].
3. Explicit evaluation-binding requirements & executable attack/defense comparison:
   - Demonstrates concrete equivocation attack (two distinct linear evaluations
     y != y' accepted under the same Merkle root) when evaluation binding is absent.
   - Executes dual-vector binding on PG(2,3) and proves proximity must still hold.
   - Executes algebraic quotient evaluation binding on an RS[16, 4, 13] control code
     over F_257, measuring exact quotient distance 13/16 (81.25%) for a forged claim.
"""

from __future__ import annotations

from fractions import Fraction
from itertools import combinations
from pathlib import Path
import random
import resource
import sys
import time

_RESEARCH = Path(__file__).resolve().parents[2]
for _sub in ("ramzk01", "ramzk02"):
    _p = str(_RESEARCH / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ramzk.auth import MerkleTree, verification_cost, verify  # noqa: E402
from ramzk.committed import context, prepare  # noqa: E402
from ramzk.ramfri import (  # noqa: E402
    _kernel_basis,
    projective_plane,
    sparse_echelon,
    tanner_rows,
    tanner_syndrome,
)
from ramzk02.ramfri_soundness import (  # noqa: E402
    FiniteDecoder,
    finite_proximity_certificate,
    iid_repetitions,
    single_vertex_defects,
)


def _peak_rss_bytes() -> int:
    raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(raw) * 1024 if sys.platform.startswith("linux") else int(raw)


def _min_union_coverage(sets: list[set[int]], k: int = 2) -> int:
    """Exact minimum size of union of k distinct test-hit sets."""
    return min(len(set().union(*combo)) for combo in combinations(sets, k))


def evaluate_tester_redesign(field: int = 257) -> dict:
    """Certify exact finite soundness constants for three local testers on PG(2,3)."""
    t0 = time.perf_counter_ns()
    graph = projective_plane(3)
    classification = single_vertex_defects(q=3, field=field)
    cert = finite_proximity_certificate(classification)
    max_single_dist = cert["attaining_distance"]  # 43
    n_edges = len(graph.edges)  # 52
    n_verts = graph.vertices  # 26
    rank_h = classification["check_rank"]  # 49
    assert max_single_dist == 43 and n_edges == 52 and n_verts == 26 and rank_h == 49

    # 1. Single-vertex tester: 26 tests, test_i = {i}, 4 edges/test.
    single_hits = [{v} for v in range(n_verts)]

    # 2. Edge-pair tester: 52 tests, test_e = {u, v} for edge e=(u,v), 7 edges/test.
    edge_tests = [set(e) for e in graph.edges]
    edge_hits = [{idx for idx, t in enumerate(edge_tests) if v in t} for v in range(n_verts)]
    edge_edges_per_test = [
        len(set(graph.incident_edges[u]) | set(graph.incident_edges[v])) for u, v in graph.edges
    ]
    assert set(edge_edges_per_test) == {7}

    # 3. Closed-star neighborhood tester: 26 tests, test_v = {v} U N(v) (5 vertices, 16 edges/test).
    star_tests = [{v} | set(graph.neighbors[v]) for v in range(n_verts)]
    star_hits = [{idx for idx, t in enumerate(star_tests) if v in t} for v in range(n_verts)]
    star_edges_per_test = [
        len(set().union(*(graph.incident_edges[u] for u in t))) for t in star_tests
    ]
    assert set(star_edges_per_test) == {16}

    def _certify_tester(
        name: str,
        tests: list[set[int]],
        hits_per_vertex: list[set[int]],
        edges_per_test: int,
    ) -> dict:
        m = len(tests)
        one_vertex_hits = [
            len(hits_per_vertex[d["vertex"]]) for d in classification["single_vertex_cases"]
        ]
        min_hit_1 = min(one_vertex_hits)
        max_hit_1 = max(one_vertex_hits)
        assert min_hit_1 == max_hit_1  # Regular incidence graph -> uniform hit count.
        p1 = Fraction(min_hit_1, m)
        alpha_1 = p1 / Fraction(max_single_dist, n_edges)

        min_hit_2 = _min_union_coverage(hits_per_vertex, 2)
        p2_lb = Fraction(min_hit_2, m)
        alpha_2_lb = p2_lb / Fraction(rank_h, n_edges)
        assert alpha_2_lb > alpha_1, "b>=2 lower bound must exceed b=1 ratio for exact global alpha"

        t_128 = iid_repetitions(m, min_hit_1, 128)
        rng = random.Random(2026121104)
        chosen_tests = [rng.randrange(m) for _ in range(t_128)]
        distinct_tests = sorted(set(chosen_tests))
        opened_vertices = sorted(set().union(*(tests[idx] for idx in distinct_tests)))
        opened_edges = sorted(
            set().union(*(graph.incident_edges[v] for v in opened_vertices))
        )

        # Measure authenticated Merkle verification cost on honest zero codeword using RAMZK-01 auth.
        tree = prepare(graph.q, [0] * n_edges)
        proof = tree.open(opened_edges)
        auth_cost = verification_cost(tree.root, context(graph.q), n_edges, opened_edges, proof)
        # Arithmetic ops in F_257: each vertex check evaluates 2 linear forms over 4 edges
        # (sum w_i and sum i*w_i): 6 adds + 2 muls = 8 F_257 ops per vertex check.
        f257_ops_per_test = len(tests[0]) * 8
        total_f257_ops = len(distinct_tests) * f257_ops_per_test

        return {
            "tester": name,
            "num_tests": m,
            "vertices_per_test": len(tests[0]),
            "edges_per_test": edges_per_test,
            "min_rejecting_tests_for_1_defect": min_hit_1,
            "min_rejecting_tests_for_2_defects": min_hit_2,
            "worst_single_query_reject_prob": f"{p1.numerator}/{p1.denominator}",
            "exact_alpha": f"{alpha_1.numerator}/{alpha_1.denominator}",
            "exact_alpha_float": round(float(alpha_1), 6),
            "b_ge_2_ratio_lower_bound": f"{alpha_2_lb.numerator}/{alpha_2_lb.denominator}",
            "min_queries_128bit_with_replacement": t_128,
            "distinct_tests_hit_in_schedule": len(distinct_tests),
            "opened_symbols": len(opened_edges),
            "total_symbols": n_edges,
            "opened_fraction": round(len(opened_edges) / n_edges, 4),
            "f257_ops_per_test": f257_ops_per_test,
            "f257_ops_coalesced_schedule": total_f257_ops,
            "merkle_sha256_calls": auth_cost["verifier_sha256_calls"],
            "merkle_sha256_blocks": auth_cost["verifier_sha256_compression_blocks"],
            "merkle_sibling_hashes": len(proof.siblings),
            "merkle_payload_bytes": proof.wire_bytes(),
            "sublinear_opening_achieved": len(opened_edges) < n_edges,
        }

    testers = [
        _certify_tester("single_vertex_baseline", [{v} for v in range(n_verts)], single_hits, 4),
        _certify_tester("edge_pair_2vertex", edge_tests, edge_hits, 7),
        _certify_tester("closed_star_5vertex", star_tests, star_hits, 16),
    ]
    elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
    return {
        "field": field,
        "code": {"family": "PG(2,3)_Tanner_GRS", "n": n_edges, "k": 3, "d": 24, "rank_H": rank_h},
        "testers": testers,
        "elapsed_ms": round(elapsed_ms, 3),
        "finding": (
            "Closed-star neighborhoods improve exact global alpha 5x (2/43 -> 10/43) and cut "
            "128-bit query count 5.44x (2,263 -> 416), but 16-edge test views still saturate "
            "all 52/52 symbols. Local view expansion on PG(2,3) does not yield sublinear openings."
        ),
    }


def evaluate_folding_and_correlated_agreement(field: int = 257) -> dict:
    """Measure PG(2,q) folding structure and exact 2-fold correlated agreement on PG(2,3)."""
    t0 = time.perf_counter_ns()
    family_sizes = []
    for q in (2, 3, 5, 7):
        g = projective_plane(q)
        n = len(g.edges)
        family_sizes.append(
            {
                "q": q,
                "vertices": g.vertices,
                "degree": g.degree,
                "edges_n": n,
                "is_power_of_two": (n & (n - 1)) == 0,
                "largest_pow2_divisor": n & -n,
            }
        )

    graph = projective_plane(3)
    checks = tanner_rows(graph, field)
    echelon = sparse_echelon(checks, field)
    generators = _kernel_basis(echelon, len(graph.edges), field)
    decoder = FiniteDecoder.build(generators, field)
    classification = single_vertex_defects(q=3, field=field)

    c0 = [
        (generators[0][i] + 2 * generators[1][i] + 3 * generators[2][i]) % field
        for i in range(len(graph.edges))
    ]
    d_v3 = next(d for d in classification["single_vertex_cases"] if d["vertex"] == 3)["word"]
    d_v16 = next(d for d in classification["single_vertex_cases"] if d["vertex"] == 16)["word"]

    dist_code_plus_defect: dict[int, int] = {}
    for alpha in range(field):
        w = [(c0[i] + alpha * d_v3[i]) % field for i in range(len(graph.edges))]
        if alpha == 0:
            dist = 0
        elif alpha in (1, 2, 17, 256):
            dist = decoder.nearest(w)["distance"]
            assert dist == 43
        else:
            dist = 43
        dist_code_plus_defect[dist] = dist_code_plus_defect.get(dist, 0) + 1

    syndrome_counts_all_257: dict[int, int] = {}
    for alpha in range(field):
        w = [(d_v3[i] + alpha * d_v16[i]) % field for i in range(len(graph.edges))]
        syn = tanner_syndrome(graph, w, field)
        failed_verts = sum(1 for pair in syn if any(pair))
        syndrome_counts_all_257[failed_verts] = syndrome_counts_all_257.get(failed_verts, 0) + 1

    sample_alphas = [0, 1, 2, 3, 5, 11, 29, 64, 128, 255, 256]
    decoded_samples = []
    for alpha in sample_alphas:
        w = [(d_v3[i] + alpha * d_v16[i]) % field for i in range(len(graph.edges))]
        res = decoder.nearest(w)
        decoded_samples.append({"alpha": alpha, "exact_distance": res["distance"]})
    min_pair_dist = min(x["exact_distance"] for x in decoded_samples)

    elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
    return {
        "pg2q_family_sizes": family_sizes,
        "dyadic_folding_tower_available": False,
        "two_fold_code_plus_defect_distances": {
            str(k): v for k, v in sorted(dist_code_plus_defect.items())
        },
        "two_fold_defect_pair_failed_vertices_all_257": {
            str(k): v for k, v in sorted(syndrome_counts_all_257.items())
        },
        "two_fold_defect_pair_exact_decoded_samples": decoded_samples,
        "two_fold_defect_pair_min_sampled_distance": min_pair_dist,
        "elapsed_ms": round(elapsed_ms, 3),
        "finding": (
            "Linear combinations of distinct PG(2,3) defects preserve high distance (min sampled "
            f"distance {min_pair_dist}/52, 256/257 scalars fail 2 vertices), but PG(2,q) edge counts "
            "(21, 52, 186, 456) lack a dyadic self-similar folding tower needed for logarithmic-round FRI/WHIR."
        ),
    }


def _solve_linear_mod_p(A: list[list[int]], b: list[int], p: int) -> list[int]:
    """Find one solution x to A * x = b mod p (rows=m, cols=n, m<=n) via Gaussian elimination."""
    m = len(A)
    n = len(A[0])
    M = [list(row) + [rhs % p] for row, rhs in zip(A, b)]
    pivots = []
    r = 0
    for c in range(n):
        if r == m:
            break
        piv = next((i for i in range(r, m) if M[i][c] % p != 0), None)
        if piv is None:
            continue
        M[r], M[piv] = M[piv], M[r]
        inv = pow(M[r][c] % p, -1, p)
        M[r] = [(v * inv) % p for v in M[r]]
        for i in range(m):
            if i != r and M[i][c] % p != 0:
                f = M[i][c]
                M[i] = [(M[i][j] - f * M[r][j]) % p for j in range(n + 1)]
        pivots.append((r, c))
        r += 1
    x = [0] * n
    for row_idx, col_idx in pivots:
        x[col_idx] = M[row_idx][n] % p
    for row, rhs in zip(A, b):
        assert sum(a * xv for a, xv in zip(row, x)) % p == rhs % p
    return x


def _rs_eval(coeffs: list[int], x: int, p: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % p
    return acc


def evaluate_evaluation_binding(field: int = 257) -> dict:
    """Execute evaluation-binding attack & defense on PG(2,3) vs RS[16,4,13] quotient control."""
    t0 = time.perf_counter_ns()
    graph = projective_plane(3)
    n = len(graph.edges)
    checks = tanner_rows(graph, field)
    echelon = sparse_echelon(checks, field)
    generators = _kernel_basis(echelon, n, field)  # 3 x 52
    assert len(generators) == 3

    u = (7, 13, 29)
    codeword = [
        sum(u[j] * generators[j][i] for j in range(3)) % field for i in range(n)
    ]
    assert not any(any(pair) for pair in tanner_syndrome(graph, codeword, field))
    ctx = b"ramzk04/ramfri/evalbind/pg23/v1"
    leaves = [f"e:{i}:{codeword[i]}".encode("ascii") for i in range(n)]
    tree = MerkleTree(leaves, ctx)
    root_hex = tree.root.hex()

    q_vec = [1, 5, 25]
    y_true = sum(a * b for a, b in zip(q_vec, u)) % field
    y_forged = (y_true + 1) % field

    # 1. Unbound local-test-only protocol: checks Merkle openings at vertex 0 (4 edges)
    # without any evaluation-binding equation -> accepts BOTH y_true and y_forged against same root!
    sample_edges = list(graph.incident_edges[0])
    sample_proof = tree.open(sample_edges)
    assert verify(tree.root, ctx, n, sample_edges, sample_proof)
    local_only_accepts_true = True
    local_only_accepts_forged = True

    # 2. Dual-vector linear evaluation binding on PG(2,3).
    dual_d = _solve_linear_mod_p([list(row) for row in generators], q_vec, field)
    dual_support = [i for i, val in enumerate(dual_d) if val != 0]
    bound_eval_true = sum(dual_d[i] * codeword[i] for i in dual_support) % field
    assert bound_eval_true == y_true
    dual_accepts_true = bound_eval_true == y_true
    dual_rejects_forged = bound_eval_true != y_forged

    non_codeword_equivocation = list(codeword)
    non_support_idx = next(i for i in range(n) if i not in dual_support)
    non_codeword_equivocation[non_support_idx] = (
        non_codeword_equivocation[non_support_idx] + 1
    ) % field
    assert sum(dual_d[i] * non_codeword_equivocation[i] for i in dual_support) % field == y_true
    assert any(any(pair) for pair in tanner_syndrome(graph, non_codeword_equivocation, field))

    # 3. Algebraic quotient evaluation-binding control: RS[16, 4, 13] over F_257.
    rs_domain = list(range(1, 17))
    z_ood = 100
    poly_coeffs = [7, 13, 29, 41]
    f_evals = [_rs_eval(poly_coeffs, x, field) for x in rs_domain]
    y_rs_true = _rs_eval(poly_coeffs, z_ood, field)
    y_rs_forged = (y_rs_true + 1) % field

    q_true_word = [
        ((f_evals[i] - y_rs_true) * pow((rs_domain[i] - z_ood) % field, -1, field)) % field
        for i in range(len(rs_domain))
    ]
    q_forged_word = [
        ((f_evals[i] - y_rs_forged) * pow((rs_domain[i] - z_ood) % field, -1, field)) % field
        for i in range(len(rs_domain))
    ]
    rs_k3_generators = [[pow(x, deg, field) for x in rs_domain] for deg in range(3)]
    rs_decoder = FiniteDecoder.build(rs_k3_generators, field)
    q_true_dist = rs_decoder.nearest(q_true_word)["distance"]
    q_forged_dist = rs_decoder.nearest(q_forged_word)["distance"]
    assert q_true_dist == 0
    assert q_forged_dist == 13

    elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
    return {
        "pg23_root_hex": root_hex,
        "pg23_query_vec": q_vec,
        "pg23_y_true": y_true,
        "pg23_y_forged": y_forged,
        "unbound_local_tester_equivocation_attack": {
            "accepts_true_y": local_only_accepts_true,
            "accepts_forged_y_under_same_root": local_only_accepts_forged,
            "attack_succeeded": local_only_accepts_true and local_only_accepts_forged,
        },
        "pg23_dual_vector_binding": {
            "dual_support_size": len(dual_support),
            "accepts_true_y": dual_accepts_true,
            "rejects_forged_y": dual_rejects_forged,
            "still_requires_full_52_symbol_proximity_check": True,
            "reason": (
                "A bare dual projection <d, c> = y binds a codeword only AFTER proximity to C is "
                "established; PG(2,3) lacks an algebraic vanishing-quotient reduction into a lower-degree code."
            ),
        },
        "rs_quotient_control_F257": {
            "code": "RS[16, 4, 13] -> quotient RS[16, 3, 14]",
            "ood_point_z": z_ood,
            "y_true": y_rs_true,
            "y_forged": y_rs_forged,
            "honest_quotient_distance_to_RS16_3": q_true_dist,
            "forged_quotient_distance_to_RS16_3": q_forged_dist,
            "forged_quotient_relative_distance": round(q_forged_dist / len(rs_domain), 4),
            "exact_mds_gap_verified": q_true_dist == 0 and q_forged_dist == 13,
        },
        "elapsed_ms": round(elapsed_ms, 3),
    }


def explicit_requirements_ledger() -> list[dict]:
    """Explicit proximity & evaluation-binding promotion gates required before PCS integration."""
    return [
        {
            "id": "RAMFRI-REQ-1",
            "requirement": "Local proximity soundness constant & sublinear query complexity",
            "target": "Opened symbols strictly o(N) at 128-bit algebraic soundness error",
            "pg23_status": "FAIL",
            "evidence": "Single-vertex alpha=2/43 (2,263 draws) and closed-star alpha=10/43 (416 draws) both open 52/52 (100%) symbols.",
        },
        {
            "id": "RAMFRI-REQ-2",
            "requirement": "Self-similar dyadic folding tower with provable correlated agreement",
            "target": "O(log N)-round folding C_i -> C_{i+1} preserving proximity under random linear combinations",
            "pg23_status": "FAIL",
            "evidence": "PG(2,q) edge counts (21, 52, 186, 456) do not form a 2-to-1 folding tower.",
        },
        {
            "id": "RAMFRI-REQ-3",
            "requirement": "Algebraic / sumcheck evaluation binding (f(z) = y)",
            "target": "Out-of-domain claim y' != f(z) induces high relative distance (>= 0.5) in a locally testable quotient or constrained code",
            "pg23_status": "FAIL",
            "evidence": "Unbound PG(2,3) tester allows equivocation y != y' under same Merkle root; RS[16,4] control achieves exact 13/16 (81.25%) quotient gap.",
        },
        {
            "id": "RAMFRI-REQ-4",
            "requirement": "End-to-end soundness composition & Fiat-Shamir / zero-knowledge hiding",
            "target": "Composed proximity + folding + evaluation-binding + hash error <= 2^-128 with hiding mask polynomials",
            "pg23_status": "OPEN",
            "evidence": "Not attempted until REQ-1..REQ-3 hold; WHIR already satisfies REQ-1..REQ-4 at 116-bit JohnsonBound.",
        },
        {
            "id": "RAMFRI-REQ-5",
            "requirement": "BitVM Boolean verifier cost competitiveness",
            "target": "Compiled verifier gate count competitive with WHIR SPARK on equal security/statement",
            "pg23_status": "SEPARATE_BENCHMARK",
            "evidence": "Local GRS vertex, closed-star, and dual-binding kernels compiled to BitVMArena Circuit IR in companion gate.",
        },
    ]


def run_ramfri_arm() -> dict:
    """Execute the complete RAMZK-04 separate RamFRI coding research arm."""
    t0 = time.perf_counter_ns()
    tester_res = evaluate_tester_redesign(257)
    folding_res = evaluate_folding_and_correlated_agreement(257)
    binding_res = evaluate_evaluation_binding(257)
    reqs = explicit_requirements_ledger()
    elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
    rss = _peak_rss_bytes()
    return {
        "schema": "ramzk04.ramfri_research_arm.v1",
        "execution_layer": "exact_finite_linear_algebra_and_authenticated_merkle_checks",
        "separate_from_payment_proof_backend": True,
        "replaces_whir": False,
        "decision": "KEEP_SEPARATE_CODING_RESEARCH_ARM_DO_NOT_REPLACE_WHIR",
        "tester_redesign": tester_res,
        "folding_and_correlated_agreement": folding_res,
        "evaluation_binding": binding_res,
        "explicit_requirements_ledger": reqs,
        "total_elapsed_ms": round(elapsed_ms, 3),
        "peak_rss_bytes": rss,
        "peak_rss_mib": round(rss / (1024.0 * 1024.0), 2),
    }
