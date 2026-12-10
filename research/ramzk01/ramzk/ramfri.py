"""Exact, small Ramanujan-graph code experiments.

This module exposes deterministic reference-oracle measurements.  It does not
implement FRI, a polynomial commitment, a zero-knowledge protocol, or a
Fiat--Shamir transformation.  Arithmetic and all probability receipts are exact.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from fractions import Fraction
from functools import lru_cache
from hashlib import sha256
from itertools import product
import json
from math import isqrt
import random


def is_prime(n: int) -> bool:
    return type(n) is int and n >= 2 and all(n % p for p in range(2, isqrt(n) + 1))


@dataclass(frozen=True)
class IncidenceGraph:
    q: int
    points: tuple[tuple[int, int, int], ...]
    lines: tuple[tuple[int, int, int], ...]
    edges: tuple[tuple[int, int], ...]
    neighbors: tuple[tuple[int, ...], ...]
    incident_edges: tuple[tuple[int, ...], ...]

    @property
    def vertices(self) -> int:
        return len(self.neighbors)

    @property
    def degree(self) -> int:
        return self.q + 1

    @property
    def side_size(self) -> int:
        return self.q * self.q + self.q + 1


def projective_plane(q: int) -> IncidenceGraph:
    """PG(2,q), for bounded prime q; canonical homogeneous representatives.

    Both points and line coefficients have their first nonzero coordinate 1.
    A point x lies on a line a exactly when a dot x is zero modulo q.
    """
    if type(q) is not int or not 2 <= q <= 31 or not is_prime(q):
        raise ValueError("q must be a prime at most 31")
    representatives = tuple(
        (1, a, b) for a in range(q) for b in range(q)
    ) + tuple((0, 1, a) for a in range(q)) + ((0, 0, 1),)
    m = len(representatives)
    neighbors: list[list[int]] = [[] for _ in range(2 * m)]
    incident: list[list[int]] = [[] for _ in range(2 * m)]
    edges: list[tuple[int, int]] = []
    for i, point in enumerate(representatives):
        for j, line in enumerate(representatives):
            if sum(x * a for x, a in zip(point, line)) % q == 0:
                k = len(edges)
                edges.append((i, m + j))
                neighbors[i].append(m + j)
                neighbors[m + j].append(i)
                incident[i].append(k)
                incident[m + j].append(k)
    return IncidenceGraph(q, representatives, representatives, tuple(edges),
                          tuple(map(tuple, neighbors)), tuple(map(tuple, incident)))


def check_geometry(graph: IncidenceGraph) -> dict:
    """Check MM^T=qI+J in integers, regularity, and connectivity."""
    m = graph.side_size
    sets = [set(graph.neighbors[v]) for v in range(m)]
    regular = all(len(row) == graph.degree for row in graph.neighbors)
    gram = all(len(sets[i] & sets[j]) == (graph.q + 1 if i == j else 1)
               for i in range(m) for j in range(m))
    reached = {0}
    queue = deque([0])
    while queue:
        for nxt in graph.neighbors[queue.popleft()]:
            if nxt not in reached:
                reached.add(nxt)
                queue.append(nxt)
    return {
        "regular": regular,
        "connected": len(reached) == graph.vertices,
        "gram_identity_exact": gram,
        "gram_entries_checked": m * m,
        "nontrivial_squared_eigenvalue": graph.q,
        "ramanujan_squared_bound": 4 * (graph.degree - 1),
        "ramanujan_bound_verified": gram and graph.q <= 4 * (graph.degree - 1),
        "trivial_eigenvalues": [graph.degree, -graph.degree],
        "spectral_derivation": "MM^T=qI+J; adjacency eigenvalues are ±(q+1), ±sqrt(q)",
    }


def _check_word(graph: IncidenceGraph, word: list[int] | tuple[int, ...], field: int) -> None:
    if len(word) != len(graph.edges):
        raise ValueError("word length differs from edge count")
    if any(type(x) is not int or x < 0 or x >= field for x in word):
        raise ValueError("word symbols must be canonical field elements")


def cycle_syndrome(graph: IncidenceGraph, word: list[int] | tuple[int, ...]) -> tuple[int, ...]:
    _check_word(graph, word, 2)
    return tuple(sum(word[e] for e in incident) % 2 for incident in graph.incident_edges)


def six_cycle_edges(graph: IncidenceGraph) -> tuple[int, ...]:
    """The triangle of coordinate points lifts to a six-cycle in the graph."""
    indices = {p: i for i, p in enumerate(graph.points)}
    a, b, c = (indices[x] for x in ((1, 0, 0), (0, 1, 0), (0, 0, 1)))
    ab = min(set(graph.neighbors[a]) & set(graph.neighbors[b]))
    bc = min(set(graph.neighbors[b]) & set(graph.neighbors[c]))
    ca = min(set(graph.neighbors[c]) & set(graph.neighbors[a]))
    lookup = {frozenset(edge): i for i, edge in enumerate(graph.edges)}
    vertices = (a, ab, b, bc, c, ca, a)
    return tuple(lookup[frozenset((u, v))] for u, v in zip(vertices, vertices[1:]))


def _spanning_tree(graph: IncidenceGraph) -> tuple[list[int], list[int], list[int]]:
    parent = [-1] * graph.vertices
    parent_edge = [-1] * graph.vertices
    parent[0] = 0
    order = [0]
    for u in order:
        for e in graph.incident_edges[u]:
            a, b = graph.edges[e]
            v = b if a == u else a
            if parent[v] == -1:
                parent[v], parent_edge[v] = u, e
                order.append(v)
    if len(order) != graph.vertices:
        raise ValueError("graph must be connected")
    return parent, parent_edge, order


def word_with_cycle_syndrome(graph: IncidenceGraph, bad_vertices: set[int]) -> list[int]:
    """Construct a binary edge word for any even-size syndrome set."""
    if any(type(v) is not int or not 0 <= v < graph.vertices for v in bad_vertices):
        raise ValueError("invalid syndrome vertex")
    if len(bad_vertices) % 2:
        raise ValueError("binary incidence syndromes have even weight")
    parent, parent_edge, order = _spanning_tree(graph)
    remaining = [int(v in bad_vertices) for v in range(graph.vertices)]
    word = [0] * len(graph.edges)
    for v in reversed(order[1:]):
        word[parent_edge[v]] = remaining[v]
        remaining[parent[v]] ^= remaining[v]
    assert remaining[0] == 0
    return word


def cycle_basis(graph: IncidenceGraph) -> tuple[int, ...]:
    """Fundamental binary cycles, encoded as bit masks."""
    parent, parent_edge, _ = _spanning_tree(graph)
    tree_edges = set(parent_edge[1:])
    basis = []
    for e, (u, v) in enumerate(graph.edges):
        if e in tree_edges:
            continue
        mask = 1 << e
        for endpoint in (u, v):
            while endpoint:
                mask ^= 1 << parent_edge[endpoint]
                endpoint = parent[endpoint]
        basis.append(mask)
    return tuple(basis)


def cycle_distance_for_syndrome(graph: IncidenceGraph, bad_vertices: set[int]) -> int:
    """Exact distance to the binary cycle code for at most 16 terminals.

    A minimum edge correction is a minimum T-join. Decomposing a correction
    into paths pairs its odd-degree endpoints. Minimizing pairings of graph
    shortest-path lengths therefore gives the exact Hamming distance.
    """
    if (len(bad_vertices) > 16 or len(bad_vertices) % 2
            or any(type(v) is not int or not 0 <= v < graph.vertices for v in bad_vertices)):
        raise ValueError("need an even syndrome of at most 16 valid vertices")
    terminals = sorted(bad_vertices)
    distances = []
    for start in terminals:
        distance = [-1] * graph.vertices
        distance[start] = 0
        queue = deque([start])
        while queue:
            vertex = queue.popleft()
            for nxt in graph.neighbors[vertex]:
                if distance[nxt] == -1:
                    distance[nxt] = distance[vertex] + 1
                    queue.append(nxt)
        distances.append([distance[v] for v in terminals])

    @lru_cache(maxsize=None)
    def match(mask: int) -> int:
        if not mask:
            return 0
        low = mask & -mask
        i = low.bit_length() - 1
        rest = mask ^ low
        return min(distances[i][j] + match(rest ^ (1 << j))
                   for j in range(len(terminals)) if rest & (1 << j))

    return match((1 << len(terminals)) - 1)


def exhaustive_small_cycle_code(graph: IncidenceGraph) -> dict:
    basis = cycle_basis(graph)
    if len(basis) > 12:
        raise ValueError("exhaustive check limited to dimension 12")
    words = [0]
    for b in basis:
        words += [w ^ b for w in words]
    minimum = min(w.bit_count() for w in words if w)
    checked = all(not any(cycle_syndrome(graph, [(w >> e) & 1 for e in range(len(graph.edges))]))
                  for w in words)
    return {"dimension": len(basis), "codewords": len(words),
            "all_syndromes_zero": checked, "minimum_nonzero_weight": minimum}


def tanner_rows(graph: IncidenceGraph, field: int = 257) -> tuple[dict[int, int], ...]:
    """Two dual GRS checks per vertex: sum(w_i)=sum(i*w_i)=0.

    Distinct nonzero port labels i=1,...,d give an MDS local [d,d-2,3]
    code. The incidence-edge order is fixed by the canonical graph.
    """
    if type(field) is not int or not graph.degree < field <= 65537 or not is_prime(field):
        raise ValueError("field must be a prime larger than the degree and at most 65537")
    rows = []
    for incident in graph.incident_edges:
        rows.append({e: 1 for e in incident})
        rows.append({e: i for i, e in enumerate(incident, start=1)})
    return tuple(rows)


def tanner_syndrome(graph: IncidenceGraph, word: list[int] | tuple[int, ...],
                    field: int = 257) -> tuple[tuple[int, int], ...]:
    rows = tanner_rows(graph, field)
    _check_word(graph, word, field)
    flat = [sum(c * word[e] for e, c in row.items()) % field for row in rows]
    return tuple(zip(flat[::2], flat[1::2]))


def sparse_echelon(rows: tuple[dict[int, int], ...], field: int) -> dict[int, dict[int, int]]:
    """Deterministic Gaussian elimination over a checked prime field."""
    if type(field) is not int or not 2 <= field <= 65537 or not is_prime(field):
        raise ValueError("field must be a bounded prime")
    basis: dict[int, dict[int, int]] = {}
    for source in rows:
        row = {k: v % field for k, v in source.items() if v % field}
        while row:
            pivot = min(row)
            if pivot not in basis:
                inverse = pow(row[pivot], -1, field)
                basis[pivot] = {k: v * inverse % field for k, v in row.items()}
                break
            coefficient = row[pivot]
            for k, value in basis[pivot].items():
                updated = (row.get(k, 0) - coefficient * value) % field
                if updated:
                    row[k] = updated
                else:
                    row.pop(k, None)
    return basis


def _kernel_witness(basis: dict[int, dict[int, int]], n: int, field: int) -> list[int] | None:
    free = next((i for i in range(n) if i not in basis), None)
    if free is None:
        return None
    word = [0] * n
    word[free] = 1
    for pivot in sorted(basis, reverse=True):
        word[pivot] = -sum(coef * word[k] for k, coef in basis[pivot].items() if k != pivot) % field
    return word


def _kernel_basis(basis: dict[int, dict[int, int]], n: int, field: int) -> list[list[int]]:
    generators = []
    for free in (i for i in range(n) if i not in basis):
        word = [0] * n
        word[free] = 1
        for pivot in sorted(basis, reverse=True):
            word[pivot] = -sum(coef * word[k] for k, coef in basis[pivot].items() if k != pivot) % field
        generators.append(word)
    return generators


def exhaustive_projective_distance(graph: IncidenceGraph, field: int = 257) -> dict:
    """Exact minimum distance for a bounded code of dimension at most three.

    Scalar multiplication preserves Hamming support. Normalize the first
    nonzero free coordinate to one, then enumerate every projective ray.
    """
    if type(field) is not int or not 2 <= field <= 257:
        raise ValueError("projective enumeration field must be at most 257")
    echelon = sparse_echelon(tanner_rows(graph, field), field)
    n = len(graph.edges)
    dimension = n - len(echelon)
    if not 1 <= dimension <= 3 or n > 128:
        raise ValueError("projective enumeration requires dimension 1..3 and length at most 128")
    basis = _kernel_basis(echelon, n, field)
    assert all(not any(any(s) for s in tanner_syndrome(graph, word, field)) for word in basis)
    minimum = n + 1
    minimum_word = None
    minimum_coefficients = None
    histogram: dict[int, int] = {}
    for pivot in range(dimension):
        for suffix in product(range(field), repeat=dimension - pivot - 1):
            coefficients = [0] * pivot + [1] + list(suffix)
            word = [sum(coefficients[j] * basis[j][e] for j in range(dimension)) % field
                    for e in range(n)]
            weight = sum(value != 0 for value in word)
            histogram[weight] = histogram.get(weight, 0) + 1
            if weight < minimum:
                minimum, minimum_word, minimum_coefficients = weight, word, coefficients
    rays = sum(histogram.values())
    expected_rays = (field**dimension - 1) // (field - 1)
    assert rays == expected_rays and minimum_word is not None
    assert not any(any(s) for s in tanner_syndrome(graph, minimum_word, field))
    encoded = b"".join(value.to_bytes(2, "big") for value in minimum_word)
    return {
        "field": field, "length": n, "dimension": dimension,
        "projective_rays_enumerated": rays, "expected_projective_rays": expected_rays,
        "nonzero_codewords_covered": rays * (field - 1),
        "coverage_rule": "first nonzero free coordinate equals one; support invariant under nonzero scalar multiplication",
        "minimum_distance": minimum, "minimum_coefficients": minimum_coefficients,
        "minimum_word": minimum_word, "minimum_word_sha256_u16be": sha256(encoded).hexdigest(),
        "minimum_word_syndrome_zero": True,
        "projective_weight_histogram": {str(k): histogram[k] for k in sorted(histogram)},
    }


def spectral_distance_lower_bound(graph: IncidenceGraph) -> int:
    """Integer certificate for W >= 3*m*(3-sqrt(q))/d, if positive.

    A nonzero local word uses at least three edges. Expander mixing bounds
    edges between its active left and right vertex sets.  Integer squaring
    certifies the strict inequality used to exclude each candidate W.
    """
    m, d, q = graph.side_size, graph.degree, graph.q
    excluded = 0
    for w in range(len(graph.edges) + 1):
        delta = 9 * m - d * w
        if delta > 0 and delta * delta > 9 * m * m * q:
            excluded = w
        else:
            break
    return max(3, excluded + 1)


def tanner_distance_lower_bound(graph: IncidenceGraph) -> int:
    """Combine expander mixing with the bipartite girth-six Moore bound.

    A nonzero support has degree at least three at every active vertex.
    From one active left vertex, three neighbors expose six distinct other
    left vertices because the incidence graph has no four-cycle. Thus there
    are at least seven active left vertices, and at least 21 support edges.
    """
    return max(21, spectral_distance_lower_bound(graph))


def independent_pass_probability(vertex_count: int, bad_count: int, queries: int) -> Fraction:
    if any(type(x) is not int for x in (vertex_count, bad_count, queries)):
        raise ValueError("counts must be integers")
    if vertex_count < 1 or not 0 <= bad_count <= vertex_count or not 1 <= queries <= 128:
        raise ValueError("invalid sample counts")
    return Fraction(vertex_count - bad_count, vertex_count) ** queries


def walk_pass_probability(graph: IncidenceGraph, bad_vertices: set[int], queries: int) -> Fraction:
    """Exact stationary, non-lazy walk pass probability, counting the start.

    Bipartite periodicity is retained. There is no independence assumption.
    """
    if type(queries) is not int or not 1 <= queries <= 128:
        raise ValueError("queries must be between 1 and 128")
    if any(type(v) is not int or not 0 <= v < graph.vertices for v in bad_vertices):
        raise ValueError("invalid bad vertex")
    allowed = [int(v not in bad_vertices) for v in range(graph.vertices)]
    counts = allowed[:]
    for _ in range(queries - 1):
        counts = [allowed[v] * sum(counts[u] for u in graph.neighbors[v])
                  for v in range(graph.vertices)]
    return Fraction(sum(counts), graph.vertices * graph.degree ** (queries - 1))


def _fraction_record(value: Fraction) -> dict:
    return {"numerator": value.numerator, "denominator": value.denominator,
            "decimal": float(value)}


def sampled_work(graph: IncidenceGraph, vertices: list[int], component: str) -> dict:
    """Abstract field/leaf work, before a particular authentication backend."""
    if component not in ("binary_parity", "grs_two_checks"):
        raise ValueError("unknown component code")
    if not vertices or any(type(v) is not int or not 0 <= v < graph.vertices for v in vertices):
        raise ValueError("invalid query vertices")
    checks = sorted(set(vertices))
    cells = sorted({e for v in checks for e in graph.incident_edges[v]})
    d, n = graph.degree, len(checks)
    weighted = component == "grs_two_checks"
    return {
        "queries_with_repetition": len(vertices), "distinct_checks": n,
        "touched_cells": len(cells), "authenticated_leaf_openings": len(cells),
        "component_constraints": n * (2 if weighted else 1),
        "field_additions": 2 * n * (d - 1) if weighted else 0,
        "constant_field_multiplications": n * (d - 1) if weighted else 0,
        "binary_xors": n * (d - 1) if not weighted else 0,
        "leaf_indices": cells,
        "authentication_status": "raw touched-leaf count; Merkle paths and hashes charged separately",
    }


def _sampling_rows(graph: IncidenceGraph) -> list[dict]:
    word = [0] * len(graph.edges)
    word[0] = 1
    cases = {"one_edge": word}
    cycle = [0] * len(graph.edges)
    for e in six_cycle_edges(graph):
        cycle[e] = 1
    cases["valid_six_cycle_codeword"] = cycle
    cases["all_but_one_left_syndrome"] = word_with_cycle_syndrome(
        graph, set(range(graph.side_size - 1)))
    for seed in (0, 17, 20261211):
        rng = random.Random(seed)
        error = [0] * len(graph.edges)
        for e in rng.sample(range(len(graph.edges)), min(8, len(graph.edges))):
            error[e] = 1
        cases[f"seed_{seed}_eight_edges"] = error
    result = []
    for name, error in cases.items():
        bad = {v for v, syndrome in enumerate(cycle_syndrome(graph, error)) if syndrome}
        distance = cycle_distance_for_syndrome(graph, bad) if len(bad) <= 16 else None
        comparisons = []
        for queries in (1, 2, 4, 8, 16, 32):
            independent = independent_pass_probability(graph.vertices, len(bad), queries)
            walk = walk_pass_probability(graph, bad, queries)
            comparisons.append({"queries": queries, "iid_pass": _fraction_record(independent),
                                "walk_pass": _fraction_record(walk),
                                "walk_minus_iid": _fraction_record(walk - independent)})
        result.append({"name": name, "error_weight": sum(error),
                       "bad_vertices": sorted(bad), "comparisons": comparisons,
                       "distance_to_code": distance,
                       "distance_method": "exact minimum T-join" if distance is not None else "terminal cap exceeded",
                       "interpretation": ("another valid codeword; accepted membership, not a forgery"
                                          if not bad else "fixed-word rejection probability only")})
    return result


def run_experiment() -> dict:
    graphs = []
    for q in (2, 3, 5, 7, 11):
        graph = projective_plane(q)
        geometry = check_geometry(graph)
        assert all(geometry[k] for k in ("regular", "connected", "gram_identity_exact", "ramanujan_bound_verified"))
        cycle = six_cycle_edges(graph)
        binary_word = [0] * len(graph.edges)
        signed_word = [0] * len(graph.edges)
        for i, e in enumerate(cycle):
            binary_word[e] = 1
            signed_word[e] = 1 if i % 2 == 0 else 256
        assert not any(cycle_syndrome(graph, binary_word))
        weighted_bad = [v for v, s in enumerate(tanner_syndrome(graph, signed_word)) if any(s)]
        basis = sparse_echelon(tanner_rows(graph), 257)
        witness = _kernel_witness(basis, len(graph.edges), 257)
        witness_valid = witness is None or not any(any(s) for s in tanner_syndrome(graph, witness))
        assert witness_valid and len(weighted_bad) == 6
        item = {
            "q": q, "vertices": graph.vertices, "edges": len(graph.edges), "degree": graph.degree,
            "geometry": geometry,
            "binary_cycle_code": {
                "dimension": len(graph.edges) - graph.vertices + 1,
                "minimum_distance": 6,
                "minimum_distance_reason": "bipartite, no four-cycle by Gram identity; explicit six-cycle",
                "relative_distance": _fraction_record(Fraction(6, len(graph.edges))),
                "six_cycle_edge_indices": list(cycle),
                "six_cycle_syndrome_weight": sum(cycle_syndrome(graph, binary_word)),
                "membership_accepts_another_valid_codeword": True,
            },
            "grs_tanner_candidate": {
                "field": 257, "symbol_bits": 9, "local_length": graph.degree,
                "local_dimension": graph.degree - 2, "local_distance": 3,
                "check_rows": 2 * graph.vertices, "rank": len(basis),
                "dimension": len(graph.edges) - len(basis),
                "rate": _fraction_record(Fraction(len(graph.edges) - len(basis), len(graph.edges))),
                "distance_lower_bound": tanner_distance_lower_bound(graph),
                "spectral_distance_lower_bound": spectral_distance_lower_bound(graph),
                "girth_distance_lower_bound": 21,
                "distance_lower_bound_source": "max of girth-six support-degree bound and exact expander mixing",
                "witness_exists": witness is not None, "witness_valid": witness_valid,
                "witness_weight": sum(x != 0 for x in witness) if witness else None,
                "signed_six_cycle_failed_vertices": weighted_bad,
                "proximity_soundness": "unproved",
            },
        }
        if q == 2:
            item["binary_cycle_code"]["exhaustive"] = exhaustive_small_cycle_code(graph)
        if q == 3:
            item["grs_tanner_candidate"]["exhaustive_projective"] = exhaustive_projective_distance(graph)
        graphs.append(item)
    graph = projective_plane(7)
    rng = random.Random(20261211)
    queries = [rng.randrange(graph.vertices) for _ in range(16)]
    return {
        "schema": "ramzk01.ramfri.v1", "execution_layer": "python_exact_reference_oracle",
        "security_status": "code-feasibility experiment; ZK, PQ and FRI replacement unproved",
        "graphs": graphs, "sampling_graph_q": 7, "sampling": _sampling_rows(graph),
        "work_fixture": {"seed": 20261211, "query_vertices": queries,
                         "binary": sampled_work(graph, queries, "binary_parity"),
                         "grs": sampled_work(graph, queries, "grs_two_checks")},
        "verdicts": {
            "spectral_geometry": "exact identity verified",
            "binary_cycle_code": "reject as asymptotically good commitment code: relative distance tends to zero",
            "grs_tanner_candidate": "finite code candidate measured; prove proximity and evaluation binding before protocol integration",
            "walk_sampler": "correlated sampler measured exactly; retain iid baseline",
            "family_degree": "q+1 grows; no constant-query asymptotic claim",
        },
    }


if __name__ == "__main__":
    print(json.dumps(run_experiment(), indent=2, sort_keys=True))
