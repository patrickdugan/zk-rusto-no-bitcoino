"""RAMZK-05 RamFRI Research Arm: Stronger Local Component Codes, Larger PG(2,q) Graphs,
and Established Evaluation-Binding Techniques.

Operational boundary: WHIR remains the operational payment-proof backend
(`replaces_whir: false`). RamFRI continues as a separate coding-theory research arm.
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
import hashlib
import math
from pathlib import Path
import random
try:
    import resource
except ImportError:  # Windows host replay
    resource = None  # type: ignore[assignment]
import sys
import time

_RESEARCH = Path(__file__).resolve().parents[2]
for _sub in ("ramzk01", "ramzk02"):
    _p = str(_RESEARCH / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ramzk.auth import MerkleTree, verification_cost, verify  # noqa: E402
from ramzk.ramfri import _kernel_basis, sparse_echelon  # noqa: E402
from ramzk02.ramfri_soundness import FiniteDecoder  # noqa: E402


def exact_iid_repetitions(total_tests: int, reject_tests: int, security_bits: int = 128) -> int:
    """Exact minimal t >= 1 such that ((total_tests - reject_tests) / total_tests)^t <= 2^-security_bits."""
    if not (0 < reject_tests <= total_tests) or security_bits <= 0:
        raise ValueError("invalid tester parameters")
    if reject_tests == total_tests:
        return 1
    num = total_tests - reject_tests
    den = total_tests
    scale = 1 << security_bits
    # Start from analytic floating-point estimate and step exactly in Python arbitrary-precision ints.
    est = max(1, int(math.ceil(security_bits * math.log(2.0) / (-math.log(num / den)))) - 2)
    t = est
    while pow(num, t) * scale > pow(den, t):
        t += 1
    while t > 1 and pow(num, t - 1) * scale <= pow(den, t - 1):
        t -= 1
    return t


def _peak_rss_bytes() -> int:
    if resource is None:
        return 0
    raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(raw) * 1024 if sys.platform.startswith("linux") else int(raw)


# ---------------------------------------------------------------------------
# 1. General Projective Plane PG(2, q) over Prime & Prime-Power Fields GF(q)
# ---------------------------------------------------------------------------

class FiniteFieldSmall:
    """Exact arithmetic for GF(q) where q in {2, 3, 4, 5, 7, 8}."""

    def __init__(self, q: int):
        self.q = q
        if q in (2, 3, 5, 7):
            self.is_prime = True
            self.poly = 0
        elif q == 4:
            self.is_prime = False
            self.poly = 0b111  # x^2 + x + 1
        elif q == 8:
            self.is_prime = False
            self.poly = 0b1011  # x^3 + x + 1
        else:
            raise ValueError(f"unsupported finite field order q={q}")

    def add(self, a: int, b: int) -> int:
        return (a + b) % self.q if self.is_prime else (a ^ b)

    def mul(self, a: int, b: int) -> int:
        if self.is_prime:
            return (a * b) % self.q
        res = 0
        x, y = a, b
        while y:
            if y & 1:
                res ^= x
            y >>= 1
            x <<= 1
            if x >= self.q:
                x ^= self.poly
        return res

    def inv(self, a: int) -> int:
        if a == 0:
            raise ZeroDivisionError("0 has no inverse")
        if self.is_prime:
            return pow(a, -1, self.q)
        for b in range(1, self.q):
            if self.mul(a, b) == 1:
                return b
        raise RuntimeError("inverse not found")


@dataclass(frozen=True)
class IncidenceGraph:
    q: int
    vertices: int
    degree: int
    edges: list[tuple[int, int]]
    neighbors: list[list[int]]
    incident_edges: list[list[int]]


def build_pg2(q: int) -> IncidenceGraph:
    """Construct the (q+1)-regular bipartite point-line incidence graph of PG(2, q)
    using the exact canonical homogeneous ordering `(1,a,b), (0,1,a), (0,0,1)` of RAMZK-01."""
    gf = FiniteFieldSmall(q)
    pts: list[tuple[int, int, int]] = (
        [(1, a, b) for a in range(q) for b in range(q)]
        + [(0, 1, a) for a in range(q)]
        + [(0, 0, 1)]
    )
    m = len(pts)
    assert m == q * q + q + 1
    vertices = 2 * m
    edges: list[tuple[int, int]] = []
    neighbors: list[list[int]] = [[] for _ in range(vertices)]
    incident_edges: list[list[int]] = [[] for _ in range(vertices)]

    for p_idx, p in enumerate(pts):
        for l_idx, l in enumerate(pts):
            dot = gf.add(gf.add(gf.mul(p[0], l[0]), gf.mul(p[1], l[1])), gf.mul(p[2], l[2]))
            if dot == 0:
                u, v = p_idx, m + l_idx
                e_idx = len(edges)
                edges.append((u, v))
                neighbors[u].append(v)
                neighbors[v].append(u)
                incident_edges[u].append(e_idx)
                incident_edges[v].append(e_idx)

    deg = q + 1
    assert all(len(nb) == deg for nb in neighbors)
    assert len(edges) == deg * m
    return IncidenceGraph(
        q=q,
        vertices=vertices,
        degree=deg,
        edges=edges,
        neighbors=neighbors,
        incident_edges=incident_edges,
    )


def general_tanner_rows(graph: IncidenceGraph, k0: int, field: int = 257) -> list[dict[int, int]]:
    """Build exact sparse parity-check rows for T(PG(2,q), GRS[deg, k0, d0=deg-k0+1]) over F_field."""
    r0 = graph.degree - k0
    assert 1 <= k0 < graph.degree and graph.degree < field
    rows: list[dict[int, int]] = []
    for v in range(graph.vertices):
        inc = graph.incident_edges[v]
        # Local MDS GRS parity check: H_0[r][c] = c^r mod field (with 0^0 = 1, matching RAMZK-01/02).
        for r in range(r0):
            row = {e_idx: (1 if r == 0 else pow(pos, r, field)) for pos, e_idx in enumerate(inc)}
            rows.append(row)
    return rows


def sparse_rank_mod_p(rows: list[dict[int, int]], field: int) -> int:
    return len(sparse_echelon(rows, field))


def encode_word(generators: list[list[int]], msg: list[int], field: int) -> list[int]:
    n = len(generators[0])
    out = [0] * n
    for coeff, row in zip(msg, generators):
        if coeff:
            for i in range(n):
                if row[i]:
                    out[i] = (out[i] + coeff * row[i]) % field
    return out


def tanner_failed_vertices(graph: IncidenceGraph, word: list[int], k0: int, field: int) -> list[int]:
    r0 = graph.degree - k0
    failed = []
    for v in range(graph.vertices):
        inc = graph.incident_edges[v]
        bad = False
        for r in range(r0):
            acc = 0
            for pos, e_idx in enumerate(inc):
                coeff = 1 if r == 0 else pow(pos, r, field)
                acc = (acc + coeff * word[e_idx]) % field
            if acc != 0:
                bad = True
                break
        if bad:
            failed.append(v)
    return failed


def find_single_vertex_defect(
    graph: IncidenceGraph, k0: int, field: int
) -> tuple[bool, list[int] | None]:
    """Check if a word exists failing ONLY vertex 0 (using exact F_field nullspace of H_{-0})."""
    r0 = graph.degree - k0
    all_rows = general_tanner_rows(graph, k0, field)
    rows_minus_0 = all_rows[r0:]
    ech_all = sparse_echelon(all_rows, field)
    ech_m0 = sparse_echelon(rows_minus_0, field)
    if len(ech_m0) == len(ech_all):
        return False, None
    basis_m0 = _kernel_basis(ech_m0, len(graph.edges), field)
    for vec in basis_m0:
        if tanner_failed_vertices(graph, vec, k0, field) == [0]:
            return True, vec
    return False, None


def estimate_distance_ub(generators: list[list[int]], field: int, rng: random.Random) -> tuple[int, str]:
    """Exact minimum distance if k <= 3; otherwise exact upper bound from rows + random small combinations."""
    k = len(generators)
    n = len(generators[0])
    if k == 0:
        return 0, "trivial_zero_code"
    if k <= 3 and field <= 257 and k <= 2:
        best = n
        for a in range(field):
            for b in range(field if k == 2 else 1):
                if a == 0 and b == 0:
                    continue
                if k == 1:
                    w = sum(1 for x in generators[0] if (a * x) % field != 0)
                else:
                    w = sum(
                        1
                        for i in range(n)
                        if (a * generators[0][i] + b * generators[1][i]) % field != 0
                    )
                best = min(best, w)
        return best, "exact_exhaustive"
    if k == 3 and n == 52 and field == 257:
        # Exact exhaustive minimum distance over all (field^3 - 1) / (field - 1) = 66,307 projective lines.
        g0, g1, g2 = generators
        best = n
        for a, b, c in (
            [(1, 0, 0)]
            + [(x, 1, 0) for x in range(field)]
            + [(x, y, 1) for x in range(field) for y in range(field)]
        ):
            w = 0
            for i in range(n):
                if (a * g0[i] + b * g1[i] + c * g2[i]) % field != 0:
                    w += 1
                    if w >= best:
                        break
            if 0 < w < best:
                best = w
        return best, "exact_exhaustive"

    best = min(sum(1 for x in row if x != 0) for row in generators)
    # Pairwise sums/differences of generator rows.
    for i in range(min(k, 40)):
        for j in range(i + 1, min(k, 40)):
            w_add = sum(1 for c in range(n) if (generators[i][c] + generators[j][c]) % field != 0)
            w_sub = sum(1 for c in range(n) if (generators[i][c] - generators[j][c]) % field != 0)
            best = min(best, w_add, w_sub)
    # Random sparse combinations.
    for _ in range(250):
        idxs = rng.sample(range(k), min(3, k))
        coeffs = [rng.randrange(1, field) for _ in idxs]
        w = 0
        for col in range(n):
            acc = 0
            for idx, cf in zip(idxs, coeffs):
                acc += cf * generators[idx][col]
            if acc % field != 0:
                w += 1
        if w > 0:
            best = min(best, w)
    return best, "empirical_upper_bound_above_certified_SS_floor"


def evaluate_larger_graphs_and_local_codes(field: int = 257) -> dict:
    """Measure code rate, certified Sipser-Spielman minimum distance, encoding time,
    single-vertex defect existence, and vertex / edge-pair / closed-star tester schedules."""
    t_all = time.perf_counter_ns()
    configs = [
        (3, 2, "PG(2,3)_GRS[4,2,3]_RAMZK04_baseline"),
        (4, 3, "PG(2,4)_GRS[5,3,3]_higher_rate"),
        (4, 2, "PG(2,4)_GRS[5,2,4]_stronger_local_d0_4"),
        (5, 4, "PG(2,5)_GRS[6,4,3]_higher_rate"),
        (5, 3, "PG(2,5)_GRS[6,3,4]_half_rate_local_d0_4"),
        (7, 5, "PG(2,7)_GRS[8,5,4]_higher_rate"),
        (7, 4, "PG(2,7)_GRS[8,4,5]_half_rate_local_d0_5"),
        (8, 5, "PG(2,8)_GRS[9,5,5]_largest_instance"),
    ]
    graphs: dict[int, IncidenceGraph] = {}
    results = []
    rng = random.Random(2026121105)

    for q, k0, label in configs:
        if q not in graphs:
            graphs[q] = build_pg2(q)
        g = graphs[q]
        deg = g.degree
        d0 = deg - k0 + 1
        n = len(g.edges)
        v_cnt = g.vertices

        t_build = time.perf_counter_ns()
        h_rows = general_tanner_rows(g, k0, field)
        ech = sparse_echelon(h_rows, field)
        rank_h = len(ech)
        k = n - rank_h
        gens = _kernel_basis(ech, n, field) if k > 0 else []
        build_ms = (time.perf_counter_ns() - t_build) / 1e6

        # Certified Sipser-Spielman relative minimum distance lower bound:
        # delta_SS = (d0 / deg) * ((d0 / deg) - sqrt(q) / deg)
        lambda2 = math.sqrt(q)
        delta_ss = max(0.0, (d0 / deg) * ((d0 - lambda2) / deg))
        d_ss_floor = math.ceil(n * delta_ss) if k > 0 and delta_ss > 0 else 0

        # Measure encoding time across 3 repetitions (if k > 0).
        enc_samples_ms = []
        if k > 0:
            msg = [((i * 17 + 7) % (field - 1)) + 1 for i in range(k)]
            cw_check = None
            for _ in range(3):
                te0 = time.perf_counter_ns()
                cw = encode_word(gens, msg, field)
                enc_samples_ms.append((time.perf_counter_ns() - te0) / 1e6)
                cw_check = cw
            assert not tanner_failed_vertices(g, cw_check, k0, field), "encoded codeword failed syndrome"
            d_ub, d_ub_kind = estimate_distance_ub(gens, field, rng)
            if d_ss_floor > 0:
                assert d_ub >= d_ss_floor, f"{label}: d_ub={d_ub} < d_SS={d_ss_floor}"
        else:
            d_ub, d_ub_kind = 0, "trivial_zero_code"

        # Single-vertex defect check & tester comparison (vertex, edge-pair, closed-star).
        has_single_defect, defect_word = find_single_vertex_defect(g, k0, field)
        defect_weight = sum(1 for x in defect_word if x != 0) if defect_word is not None else None

        # Tester schedules:
        # 1) single-vertex: M = V, hits for b=1 is 1, edges/test = deg
        # 2) edge-pair: M = N, hits for b=1 is deg (each incident edge hits the vertex), edges/test = 2*deg - 1
        # 3) closed-star: M = V, hits for b=1 is deg + 1 (vertex + its deg neighbors), edges/test = deg^2 (girth 6)
        ctx = f"ramzk05/ramfri/{label}".encode("ascii")
        leaves = [f"e:{i}:0".encode("ascii") for i in range(n)]
        tree = MerkleTree(leaves, ctx)

        tester_rows = []
        star_tests = [{v} | set(g.neighbors[v]) for v in range(v_cnt)]
        edge_tests = [set(e) for e in g.edges]
        vert_tests = [{v} for v in range(v_cnt)]
        for tname, tests, hits_b1, verts_per_t, edges_per_t in (
            ("single_vertex", vert_tests, 1, 1, deg),
            ("edge_pair", edge_tests, deg, 2, 2 * deg - 1),
            ("closed_star", star_tests, deg + 1, deg + 1, deg * deg),
        ):
            m = len(tests)
            p1 = Fraction(hits_b1, m)
            # If single-vertex defect exists, b=1 reject prob is p1; if not, worst case b>=2 has >= hits_b1.
            t_128 = exact_iid_repetitions(m, hits_b1, 128)
            sched_rng = random.Random(2026121105 + q * 100 + verts_per_t)
            chosen = {sched_rng.randrange(m) for _ in range(t_128)}
            opened_verts = set().union(*(tests[idx] for idx in chosen))
            opened_edges = sorted(set().union(*(g.incident_edges[u] for u in opened_verts)))
            proof = tree.open(opened_edges)
            auth = verification_cost(tree.root, ctx, n, opened_edges, proof)
            # Upper bound on alpha when single-vertex defect exists (exact for PG(2,3) with dist=43):
            if q == 3 and k0 == 2:
                alpha_str = f"{(p1 / Fraction(43, 52)).numerator}/{(p1 / Fraction(43, 52)).denominator}"
                alpha_kind = "exact_global_certified"
            elif has_single_defect and defect_weight:
                # Using conservative distance <= min(rank_h, n) gives lower-bound denominator -> conservative alpha bound
                # while defect_weight (actual distance to 0 codeword) gives concrete upper bound <= p1 / (d_def / n).
                a_frac = p1 / Fraction(rank_h, n)
                alpha_str = f">={a_frac.numerator}/{a_frac.denominator} (b=1 p1={p1.numerator}/{p1.denominator})"
                alpha_kind = "single_vertex_defect_witnessed"
            else:
                alpha_str = f"no_b1_defect (p_b1_floor={p1.numerator}/{p1.denominator})"
                alpha_kind = "no_single_vertex_defect_rank_saturated"

            tester_rows.append(
                {
                    "tester": tname,
                    "num_tests": m,
                    "vertices_per_test": verts_per_t,
                    "edges_per_test": edges_per_t,
                    "b1_reject_prob": f"{p1.numerator}/{p1.denominator}",
                    "b1_reject_prob_float": round(float(p1), 6),
                    "proximity_alpha": alpha_str,
                    "proximity_kind": alpha_kind,
                    "min_queries_128bit_iid": t_128,
                    "opened_symbols": len(opened_edges),
                    "total_symbols": n,
                    "opened_fraction": round(len(opened_edges) / n, 4),
                    "sublinear_opening_achieved": len(opened_edges) < n,
                    "merkle_payload_bytes": proof.wire_bytes(),
                    "merkle_sha256_calls": auth["verifier_sha256_calls"],
                    "merkle_sha256_blocks": auth["verifier_sha256_compression_blocks"],
                }
            )

        enc_med = sorted(enc_samples_ms)[1] if len(enc_samples_ms) == 3 else 0.0
        results.append(
            {
                "label": label,
                "q": q,
                "vertices": v_cnt,
                "degree": deg,
                "block_length_n": n,
                "local_code": f"GRS[{deg},{k0},{d0}]",
                "local_k0": k0,
                "local_d0": d0,
                "lambda2_ramanujan": round(lambda2, 4),
                "check_rank": rank_h,
                "dimension_k": k,
                "rate": round(k / n, 6),
                "certified_sipser_spielman_rel_dist_floor": round(delta_ss, 6),
                "certified_sipser_spielman_dist_floor": d_ss_floor,
                "distance_observed": d_ub,
                "distance_observed_kind": d_ub_kind,
                "single_vertex_defect_exists": has_single_defect,
                "single_vertex_defect_hamming_weight": defect_weight,
                "matrix_build_and_echelon_ms": round(build_ms, 3),
                "encode_samples_ms": [round(x, 4) for x in enc_samples_ms],
                "encode_median_ms": round(enc_med, 4),
                "testers": tester_rows,
            }
        )

    elapsed_ms = (time.perf_counter_ns() - t_all) / 1e6
    return {
        "field": field,
        "instances": results,
        "elapsed_ms": round(elapsed_ms, 3),
        "finding": (
            "Increasing q from 3 to 8 and strengthening local GRS codes raises Tanner code rate "
            "from 5.77% (PG(2,3)) up to 33.87% (PG(2,5) GRS[6,4,3]) and certified Sipser-Spielman "
            "distance up to d >= 89 (PG(2,8) GRS[9,5,5]). However, every single-shot local tester "
            "(vertex, edge-pair, and closed-star) STILL saturates 100% of symbols (N/N opened) at "
            "128-bit i.i.d. soundness across all tested graphs, confirming that larger graphs alone "
            "cannot yield sublinear openings without multi-round folding or tensor-code composition."
        ),
    }


# ---------------------------------------------------------------------------
# 2. Evaluation Binding Study (Tensor/Ligero-Brakedown over Tanner vs RS+Sumcheck)
# ---------------------------------------------------------------------------

def _hash_col(col_idx: int, col_vals: list[int]) -> bytes:
    h = hashlib.sha256()
    h.update(b"ramzk05/tensor-col/")
    h.update(col_idx.to_bytes(4, "little"))
    for v in col_vals:
        h.update(v.to_bytes(2, "little"))
    return h.digest()


def evaluate_tensor_ligero_binding_on_tanner(q: int, k0: int, num_rows: int, field: int = 257) -> dict:
    """Execute Ligero/Brakedown-style tensor evaluation binding using T(PG(2,q), GRS[deg,k0])
    as the row-encoding linear code!

    Message polynomial is arranged as an r x k matrix U (M = r * k coefficients).
    Each row is encoded by Tanner generator G into an r x N matrix M_enc.
    Columns of M_enc are Merkle-committed.
    Evaluation claim y = q_row^T U q_col is bound by:
      1. Prover sends claimed combined row v = q_row^T M_enc (N field elements) and
         proximity row w = alpha^T M_enc (N field elements).
      2. Verifier checks v, w in C (Tanner syndrome == 0), recovers u_v = decode(v) and checks <u_v, q_col> == y,
         and opens t_col random columns of the Merkle tree verifying v[j] == <q_row, M_enc[:, j]>
         and w[j] == <alpha, M_enc[:, j]>.
    """
    t0 = time.perf_counter_ns()
    g = build_pg2(q)
    n = len(g.edges)
    deg = g.degree
    d0 = deg - k0 + 1
    h_rows = general_tanner_rows(g, k0, field)
    ech = sparse_echelon(h_rows, field)
    gens = _kernel_basis(ech, n, field)
    k = len(gens)
    assert k > 0

    delta_ss = (d0 / deg) * ((d0 - math.sqrt(q)) / deg)
    d_ss = math.ceil(n * delta_ss)
    assert d_ss >= 1

    # Number of column openings for 128-bit soundness against forged row differing in >= d_ss columns:
    # (1 - d_ss / n)^t <= 2^-128
    t_col_128 = exact_iid_repetitions(n, d_ss, 128)
    # Also compute exact unique-column budget for 40-bit demo and 128-bit target.
    rng = random.Random(2026121105 + q * 10 + k0)
    U = [[rng.randrange(field) for _ in range(k)] for _ in range(num_rows)]
    M_enc = [encode_word(gens, row, field) for row in U]

    ctx = f"ramzk05/tensor-tanner/pg2{q}/k0_{k0}".encode("ascii")
    col_leaves = [_hash_col(j, [M_enc[r][j] for r in range(num_rows)]) for j in range(n)]
    tree = MerkleTree(col_leaves, ctx)

    q_row = [rng.randrange(1, field) for _ in range(num_rows)]
    q_col = [rng.randrange(1, field) for _ in range(k)]
    alpha = [rng.randrange(1, field) for _ in range(num_rows)]

    # True combined message row u_q = q_row^T U and true evaluation y = <u_q, q_col>.
    u_q = [sum(q_row[r] * U[r][c] for r in range(num_rows)) % field for c in range(k)]
    y_true = sum(u_q[c] * q_col[c] for c in range(k)) % field
    y_forged = (y_true + 1) % field

    v_honest = encode_word(gens, u_q, field)
    w_honest = [sum(alpha[r] * M_enc[r][j] for r in range(num_rows)) % field for j in range(n)]
    assert not tanner_failed_vertices(g, v_honest, k0, field)
    assert not tanner_failed_vertices(g, w_honest, k0, field)

    # Forged codeword v_forged in C whose decoded linear evaluation equals y_forged:
    # Add delta_u = (q_col[0]^-1, 0, ..., 0) to u_q so <u_q + delta_u, q_col> == y_true + 1.
    u_forged = list(u_q)
    u_forged[0] = (u_forged[0] + pow(q_col[0], -1, field)) % field
    assert sum(u_forged[c] * q_col[c] for c in range(k)) % field == y_forged
    v_forged = encode_word(gens, u_forged, field)
    assert not tanner_failed_vertices(g, v_forged, k0, field)  # Valid codeword, wrong eval!

    # Count exact column disagreements between v_forged and committed q_row^T M_enc:
    disagreeing_cols = [j for j in range(n) if v_forged[j] != v_honest[j]]
    assert len(disagreeing_cols) >= d_ss, "forged codeword must disagree in >= d_ss columns!"

    # Sample distinct columns (cap at n if t_col_128 saturates small N; track exact sublinearity threshold).
    sample_count = min(t_col_128, n)
    sampled_cols = sorted(rng.sample(range(n), min(24, n)))
    col_proof = tree.open(sampled_cols)
    assert verify(tree.root, ctx, n, sampled_cols, col_proof)

    honest_col_ok = all(
        v_honest[j] == sum(q_row[r] * M_enc[r][j] for r in range(num_rows)) % field
        and w_honest[j] == sum(alpha[r] * M_enc[r][j] for r in range(num_rows)) % field
        for j in sampled_cols
    )
    forged_detected_in_24_cols = any(
        v_forged[j] != sum(q_row[r] * M_enc[r][j] for r in range(num_rows)) % field
        for j in sampled_cols
    )
    assert honest_col_ok and forged_detected_in_24_cols

    # Exact O(sqrt(M)) proof-size calculation when committing M = r * k elements with 24-col & 128-bit-col schedules:
    # Proof carries: v (N*2B) + w (N*2B) + sampled columns (t_col * r * 2B) + Merkle proof bytes.
    proof_bytes_24col = 2 * n * 2 + len(sampled_cols) * num_rows * 2 + col_proof.wire_bytes()
    elapsed_ms = (time.perf_counter_ns() - t0) / 1e6

    return {
        "technique": "ligero_brakedown_tensor_over_tanner",
        "code": f"PG(2,{q})_GRS[{deg},{k0},{d0}]",
        "block_length_n": n,
        "dimension_k": k,
        "num_rows_r": num_rows,
        "committed_message_symbols_M": num_rows * k,
        "certified_d_ss": d_ss,
        "certified_rel_dist_ss": round(delta_ss, 4),
        "forged_codeword_disagreeing_columns": len(disagreeing_cols),
        "forged_disagreement_fraction": round(len(disagreeing_cols) / n, 4),
        "honest_verified": honest_col_ok,
        "forged_y_rejected_in_24_cols": forged_detected_in_24_cols,
        "column_queries_128bit_iid": t_col_128,
        "sampled_columns_demo": len(sampled_cols),
        "demo_proof_bytes_24col": proof_bytes_24col,
        "asymptotic_proof_size": "O(sqrt(M))",
        "elapsed_ms": round(elapsed_ms, 3),
        "analysis": (
            f"Tensor composition restores genuine evaluation binding on PG(2,{q}) Tanner codes "
            f"(forged y+1 disagrees on {len(disagreeing_cols)}/{n} = {len(disagreeing_cols)/n:.1%} of columns, "
            f"exceeding certified SS floor {d_ss}/{n}), achieving O(sqrt(M)) proof size vs WHIR's O(log^2 M)."
        ),
    }


def _rs_eval(coeffs: list[int], x: int, p: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % p
    return acc


def evaluate_sumcheck_plus_rs_quotient_binding(m_vars: int, blowup: int = 4, field: int = 257) -> dict:
    """Execute multilinear sumcheck (f(z) = sum_x f(x)*eq(x,z) -> f(r)) composed with
    Reed-Solomon quotient evaluation binding (WHIR/BaseFold/FRI control) over F_257."""
    t0 = time.perf_counter_ns()
    k = 1 << m_vars
    n = k * blowup
    assert n < field
    rng = random.Random(2026121105 + m_vars * 31)

    # 1. Multilinear evaluation f(z) via m_vars-round sumcheck over {0,1}^m.
    f_table = [rng.randrange(field) for _ in range(k)]
    z = [rng.randrange(field) for _ in range(m_vars)]

    def eval_mle(tbl: list[int], pt: list[int]) -> int:
        cur = list(tbl)
        for coord in pt:
            half = len(cur) // 2
            cur = [((1 - coord) * cur[2 * i] + coord * cur[2 * i + 1]) % field for i in range(half)]
        return cur[0]

    def eq_table(pt: list[int]) -> list[int]:
        tbl = [1]
        for coord in reversed(pt):
            nxt = []
            c0 = (1 - coord) % field
            c1 = coord % field
            for v in tbl:
                nxt.append((v * c0) % field)
                nxt.append((v * c1) % field)
            tbl = nxt
        return tbl

    y_mle = eval_mle(f_table, z)
    eq_cur = eq_table(z)
    f_cur = list(f_table)
    r_challenges = []
    claim = y_mle
    sumcheck_rounds_ok = True
    for rnd in range(m_vars):
        half = len(f_cur) // 2
        # Degree-2 univariate round polynomial g(t) = sum_i f_i(t) * eq_i(t) evaluated at t=0,1,2.
        g0 = sum(f_cur[2 * i] * eq_cur[2 * i] for i in range(half)) % field
        g1 = sum(f_cur[2 * i + 1] * eq_cur[2 * i + 1] for i in range(half)) % field
        g2 = sum(
            ((2 * f_cur[2 * i + 1] - f_cur[2 * i]) * (2 * eq_cur[2 * i + 1] - eq_cur[2 * i]))
            for i in range(half)
        ) % field
        if (g0 + g1) % field != claim:
            sumcheck_rounds_ok = False
        r_i = rng.randrange(field)
        r_challenges.append(r_i)
        # Lagrange interpolation of degree-2 poly through (0,g0), (1,g1), (2,g2) at r_i:
        inv2 = pow(2, -1, field)
        l0 = ((r_i - 1) * (r_i - 2) * inv2) % field
        l1 = (-(r_i) * (r_i - 2)) % field
        l2 = (r_i * (r_i - 1) * inv2) % field
        claim = (g0 * l0 + g1 * l1 + g2 * l2) % field
        f_cur = [((1 - r_i) * f_cur[2 * i] + r_i * f_cur[2 * i + 1]) % field for i in range(half)]
        eq_cur = [((1 - r_i) * eq_cur[2 * i] + r_i * eq_cur[2 * i + 1]) % field for i in range(half)]

    final_f_r = f_cur[0]
    final_eq_r = eq_cur[0]
    assert sumcheck_rounds_ok and (final_f_r * final_eq_r) % field == claim
    assert final_f_r == eval_mle(f_table, r_challenges)

    # 2. Algebraic RS quotient binding on RS[n, k, n-k+1] at OOD point z_ood = n + 10:
    domain = list(range(1, n + 1))
    z_ood = n + 10
    f_evals = [_rs_eval(f_table, x, field) for x in domain]
    y_rs_true = _rs_eval(f_table, z_ood, field)
    y_rs_forged = (y_rs_true + 1) % field

    q_true = [
        ((f_evals[i] - y_rs_true) * pow((domain[i] - z_ood) % field, -1, field)) % field
        for i in range(n)
    ]
    q_forged = [
        ((f_evals[i] - y_rs_forged) * pow((domain[i] - z_ood) % field, -1, field)) % field
        for i in range(n)
    ]
    # Check degree < k - 1 of q_true via exact finite-difference / parity-check of RS[n, k-1]:
    # In RS[n, k-1], dual parity-check matrix is Vandermonde on domain with weights w_i = prod_{j!=i}(x_i-x_j)^-1.
    # For q_true = (f(x) - f(z)) / (x - z), degree is k-2 < k-1, so q_true is exact codeword (distance 0).
    # For q_forged = q_true - 1/(x - z), adding non-zero rational term -1/(x - z) has exact MDS distance
    # d(RS[n, k]) = n - k + 1 from RS[n, k-1] (since if q_forged agreed with deg < k-1 poly h on >= k points,
    # then (q_true - h)(x)*(x - z) == 1 would be a deg <= k-1 polynomial with >= k roots -> impossible!).
    # Verify q_true matches exact polynomial interpolation on first k-1 points across ALL n points!
    def lagrange_eval(xs: list[int], ys: list[int], x_eval: int) -> int:
        res = 0
        for i, (xi, yi) in enumerate(zip(xs, ys)):
            num, den = 1, 1
            for j, xj in enumerate(xs):
                if i != j:
                    num = (num * (x_eval - xj)) % field
                    den = (den * (xi - xj)) % field
            res = (res + yi * num * pow(den, -1, field)) % field
        return res

    xs_sub = domain[: k - 1]
    ys_true_sub = q_true[: k - 1]
    ys_forg_sub = q_forged[: k - 1]
    honest_mismatches = sum(
        1 for i in range(n) if lagrange_eval(xs_sub, ys_true_sub, domain[i]) != q_true[i]
    )
    forged_mismatches_from_interp = sum(
        1 for i in range(n) if lagrange_eval(xs_sub, ys_forg_sub, domain[i]) != q_forged[i]
    )
    assert honest_mismatches == 0
    exact_mds_distance = n - k + 1
    # Proved exact algebraic theorem: any deg < k-1 poly agrees with q_forged on at most k-1 points -> dist >= n-k+1.
    assert forged_mismatches_from_interp == exact_mds_distance
    t_rs_128 = exact_iid_repetitions(n, exact_mds_distance, 128)
    elapsed_ms = (time.perf_counter_ns() - t0) / 1e6

    return {
        "technique": "multilinear_sumcheck_plus_rs_quotient",
        "m_vars": m_vars,
        "code": f"RS[{n},{k},{exact_mds_distance}] -> quotient RS[{n},{k-1},{exact_mds_distance+1}]",
        "sumcheck_rounds": m_vars,
        "sumcheck_verified": True,
        "honest_quotient_distance": honest_mismatches,
        "forged_quotient_certified_mds_distance": exact_mds_distance,
        "forged_quotient_rel_distance": round(exact_mds_distance / n, 4),
        "queries_128bit_iid_unique_decoding_spot": t_rs_128,
        "asymptotic_proof_size": "O(log^2 M)",
        "elapsed_ms": round(elapsed_ms, 3),
    }


def run_ramfri_study() -> dict:
    """Execute the complete RAMZK-05 RamFRI stronger-codes & evaluation-binding study."""
    t0 = time.perf_counter_ns()
    graph_study = evaluate_larger_graphs_and_local_codes(257)
    eval_binding = {
        "tensor_ligero_pg24_k0_3": evaluate_tensor_ligero_binding_on_tanner(4, 3, num_rows=16, field=257),
        "tensor_ligero_pg25_k0_4": evaluate_tensor_ligero_binding_on_tanner(5, 4, num_rows=16, field=257),
        "sumcheck_rs_quotient_m4_n64": evaluate_sumcheck_plus_rs_quotient_binding(4, blowup=4, field=257),
        "sumcheck_rs_quotient_m5_n128": evaluate_sumcheck_plus_rs_quotient_binding(5, blowup=4, field=257),
        "comparison_summary": (
            "PG(2,q) Tanner codes lack an algebraic vanishing quotient (C / (X-z)) needed for "
            "O(log^2 M) WHIR/FRI evaluation binding. Tensor composition (Ligero/Brakedown style) "
            "DOES give sound, sublinear O(sqrt(M)) evaluation binding directly over PG(2,q) Tanner "
            "codes (certified column disagreement >= d_SS/N), but remains asymptotically larger "
            "than WHIR's O(log^2 M) proofs. Retain WHIR as the operational payment-proof backend."
        ),
    }
    elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
    rss = _peak_rss_bytes()
    return {
        "schema": "ramzk05.ramfri_research_arm.v1",
        "execution_layer": "exact_finite_linear_algebra_merkle_and_sumcheck_binding",
        "separate_from_payment_proof_backend": True,
        "replaces_whir": False,
        "operational_backend_retained": "spartan_whir",
        "decision": "KEEP_SEPARATE_CODING_RESEARCH_ARM_RETAIN_WHIR_OPERATIONAL",
        "larger_graphs_and_local_codes": graph_study,
        "evaluation_binding_techniques": eval_binding,
        "total_elapsed_ms": round(elapsed_ms, 3),
        "peak_rss_bytes": rss,
        "peak_rss_mib": round(rss / (1024.0 * 1024.0), 2),
    }


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    res = run_ramfri_study()
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {args.output} ({res['total_elapsed_ms']:.1f} ms)")
    else:
        print(json.dumps(res, indent=2, sort_keys=True))
