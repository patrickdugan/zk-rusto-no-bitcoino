"""Exact finite local-test soundness certificates for RAMZK-01's Tanner code.

Requires the frozen sibling package research/ramzk01 on PYTHONPATH.  This arm
computes distance from the entire code and supplies an explicit finite bound;
it makes no asymptotic locality or complete proof-system claim.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
from itertools import combinations, product
from math import comb
import random

from ramzk.ramfri import (
    _kernel_basis, is_prime, projective_plane, sparse_echelon,
    tanner_rows, tanner_syndrome,
)
from ramzk.auth import verification_cost
from ramzk.committed import check, context, prepare, required_cells


def _field(field):
    if type(field) is not int or not 2 <= field <= 257 or not is_prime(field):
        raise ValueError("field must be a prime at most 257")
    return field


def _inverse(matrix, field):
    """Small matrix inverse; None denotes linearly dependent rows."""
    size = len(matrix)
    rows = [list(row) + [int(i == j) for j in range(size)]
            for i, row in enumerate(matrix)]
    for column in range(size):
        pivot = next((i for i in range(column, size) if rows[i][column] % field), None)
        if pivot is None:
            return None
        rows[column], rows[pivot] = rows[pivot], rows[column]
        factor = pow(rows[column][column] % field, -1, field)
        rows[column] = [v * factor % field for v in rows[column]]
        for i in range(size):
            if i == column:
                continue
            factor = rows[i][column]
            if factor:
                rows[i] = [(a - factor * b) % field
                           for a, b in zip(rows[i], rows[column])]
    return tuple(tuple(row[size:]) for row in rows)


@dataclass(frozen=True)
class FiniteDecoder:
    """Exact nearest-word decoder for bounded dimension at most three.

    At a maximum-agreement message, the matched generator columns span the
    message space. Otherwise an independent coordinate constraint can be added
    while retaining every existing match. Thus enumerating intersections of
    all independent k-tuples of coordinate hyperplanes covers an optimum.
    """
    generators: tuple[tuple[int, ...], ...]
    field: int
    length: int
    directions: tuple[tuple[int, ...], ...]
    # Per coordinate: normalized direction index and inverse normalizing scale.
    ports: tuple[tuple[int, int] | None, ...]
    intersections: tuple[tuple[tuple[int, ...], tuple[tuple[int, ...], ...]], ...]

    @classmethod
    def build(cls, generators, field):
        field = _field(field)
        if not isinstance(generators, (list, tuple)) or not 1 <= len(generators) <= 3:
            raise ValueError("need one to three generators")
        if any(not isinstance(row, (list, tuple)) for row in generators):
            raise ValueError("generator rows must be explicit sequences")
        length = len(generators[0])
        if not 1 <= length <= 128 or any(len(row) != length for row in generators):
            raise ValueError("invalid generator dimensions")
        if any(type(v) is not int or not 0 <= v < field for row in generators for v in row):
            raise ValueError("generator symbols must be canonical")
        rank = len(sparse_echelon(tuple({i: v for i, v in enumerate(row) if v}
                                       for row in generators), field))
        if rank != len(generators):
            raise ValueError("generators must be linearly independent")
        directions = []
        lookup = {}
        ports = []
        for column in zip(*generators):
            scale = next((v for v in column if v), None)
            if scale is None:
                ports.append(None)
                continue
            inverse = pow(scale, -1, field)
            direction = tuple(v * inverse % field for v in column)
            if direction not in lookup:
                lookup[direction] = len(directions)
                directions.append(direction)
            ports.append((lookup[direction], inverse))
        intersections = []
        for indices in combinations(range(len(directions)), len(generators)):
            inverse = _inverse(tuple(directions[i] for i in indices), field)
            if inverse is not None:
                intersections.append((indices, inverse))
        if not intersections:
            raise AssertionError("full generator rank must supply an independent column set")
        return cls(tuple(map(tuple, generators)), field, length, tuple(directions),
                   tuple(ports), tuple(intersections))

    def nearest(self, word):
        if not isinstance(word, (list, tuple)) or len(word) != self.length:
            raise ValueError("word must match decoder length")
        if any(type(v) is not int or not 0 <= v < self.field for v in word):
            raise ValueError("word symbols must be canonical")
        histograms = [Counter() for _ in self.directions]
        fixed_matches = 0
        for value, port in zip(word, self.ports):
            if port is None:
                fixed_matches += value == 0
            else:
                direction, inverse = port
                histograms[direction][value * inverse % self.field] += 1
        candidates = set()
        affine_intersections = 0
        for directions, inverse in self.intersections:
            for target in product(*(histograms[i] for i in directions)):
                candidates.add(tuple(sum(a * b for a, b in zip(row, target)) % self.field
                                     for row in inverse))
                affine_intersections += 1
        maximum, best = -1, None
        for coefficients in sorted(candidates):
            matches = fixed_matches + sum(
                histogram[sum(a * b for a, b in zip(direction, coefficients)) % self.field]
                for direction, histogram in zip(self.directions, histograms))
            if matches > maximum:
                maximum, best = matches, coefficients
        if best is None:
            raise AssertionError("exact decoder failed to examine a message")
        codeword = [sum(a * row[i] for a, row in zip(best, self.generators)) % self.field
                    for i in range(self.length)]
        distance = sum(a != b for a, b in zip(word, codeword))
        assert distance == self.length - maximum
        return {"distance": distance, "nearest_coefficients": list(best),
                "nearest_codeword": codeword, "coefficient_candidates": len(candidates),
                "independent_direction_sets": len(self.intersections),
                "affine_intersections_checked": affine_intersections,
                "max_agreements": maximum,
                "coverage_proof": "an optimal agreement set spans the message dimension"}


def _hash_word(word):
    return sha256(b"".join(v.to_bytes(2, "big") for v in word)).hexdigest()


def single_vertex_defects(q=3, field=257):
    """Classify every syndrome supported on one vertex for the finite graph."""
    field = _field(field)
    graph = projective_plane(q)
    if len(graph.edges) > 128:
        raise ValueError("single-vertex exact scan limited to at most 128 edges")
    checks = tanner_rows(graph, field)
    echelon = sparse_echelon(checks, field)
    generators = _kernel_basis(echelon, len(graph.edges), field)
    decoder = FiniteDecoder.build(generators, field)
    cases = []
    records = []
    for vertex in range(graph.vertices):
        retained = tuple(row for index, row in enumerate(checks) if index // 2 != vertex)
        relaxed = sparse_echelon(retained, field)
        quotient_dimension = len(echelon) - len(relaxed)
        records.append({"vertex": vertex, "relaxed_rank": len(relaxed),
                        "single_vertex_syndrome_dimension": quotient_dimension})
        if quotient_dimension == 0:
            continue
        if quotient_dimension != 1:
            raise ValueError("single-defect scan requires a one-dimensional syndrome quotient")
        relaxed_basis = _kernel_basis(relaxed, len(graph.edges), field)
        word = next(w for w in relaxed_basis if any(any(s) for s in tanner_syndrome(graph, w, field)))
        syndrome = tanner_syndrome(graph, word, field)
        assert [i for i, value in enumerate(syndrome) if any(value)] == [vertex]
        scalar = next(v for v in syndrome[vertex] if v)
        inverse = pow(scalar, -1, field)
        word = [v * inverse % field for v in word]
        nearest = decoder.nearest(word)
        assert not any(any(s) for s in tanner_syndrome(graph, nearest["nearest_codeword"], field))
        cases.append({"vertex": vertex, "syndrome": list(tanner_syndrome(graph, word, field)[vertex]),
                      "word": word, "word_sha256_u16be": _hash_word(word),
                      "injected_weight": sum(v != 0 for v in word),
                      "nonzero_syndromes_covered": field - 1, **nearest})
    return {"q": q, "field": field, "length": len(graph.edges),
            "vertices": graph.vertices, "check_rank": len(echelon),
            "code_dimension": len(generators), "vertex_rank_records": records,
            "single_vertex_cases": cases}


def canonical_repair(graph, word, field=257):
    """A codeword agreeing on every free coordinate, proving distance<=rank(H)."""
    field = _field(field)
    if not isinstance(word, (list, tuple)) or len(word) != len(graph.edges):
        raise ValueError("word has wrong length")
    if any(type(v) is not int or not 0 <= v < field for v in word):
        raise ValueError("word symbols must be canonical")
    echelon = sparse_echelon(tanner_rows(graph, field), field)
    repaired = list(word)
    for pivot in sorted(echelon, reverse=True):
        repaired[pivot] = -sum(value * repaired[i] for i, value in echelon[pivot].items()
                               if i != pivot) % field
    assert not any(any(s) for s in tanner_syndrome(graph, repaired, field))
    changes = sum(a != b for a, b in zip(word, repaired))
    assert changes <= len(echelon)
    return {"codeword": repaired, "changed_coordinates": changes,
            "covering_radius_upper_bound": len(echelon)}


def finite_proximity_certificate(classification):
    """Obtain a universal finite bound from all one-vertex syndrome classes.

    Other words violate at least two vertices and have distance at most rank(H).
    If the single-defect ratio is lower than that bound, its largest-distance
    witness attains the global minimum tester ratio exactly.
    """
    length, vertices, rank = (classification[k] for k in ("length", "vertices", "check_rank"))
    cases = classification["single_vertex_cases"]
    if not cases:
        raise ValueError("certificate requires a classified nonzero single-vertex syndrome")
    worst = max(cases, key=lambda row: (row["distance"], -row["vertex"]))
    single_ratio = Fraction(length, vertices * worst["distance"])
    multiple_ratio_floor = Fraction(2 * length, vertices * rank)
    lower = min(single_ratio, multiple_ratio_floor)
    return {
        "inequality": "Pr[uniform vertex rejects w] >= alpha * dist_Hamming(w,C)/length",
        "alpha_lower_bound": _fraction(lower),
        "alpha_upper_bound_from_witness": _fraction(single_ratio),
        "alpha_is_exact": single_ratio <= multiple_ratio_floor,
        "at_least_two_bad_vertices_ratio_lower_bound": _fraction(multiple_ratio_floor),
        "covering_radius_upper_bound": rank,
        "attaining_vertex": worst["vertex"],
        "attaining_distance": worst["distance"],
        "attaining_relative_distance": _fraction(Fraction(worst["distance"], length)),
        "attaining_rejection_probability": _fraction(Fraction(1, vertices)),
        "finite_scope": {"q": classification["q"], "field": classification["field"],
                         "length": length, "vertices": vertices},
        "single_syndrome_coverage": "all nonzero single-vertex cosets classified by rank and scaling",
    }


def _fraction(value):
    return {"numerator": value.numerator, "denominator": value.denominator}


def iid_repetitions(vertices, bad_vertices, target_bits=128):
    """Smallest independent-query count attaining the exact target bound."""
    if (type(vertices) is not int or not 1 <= vertices <= 512
            or type(bad_vertices) is not int or not 1 <= bad_vertices <= vertices
            or type(target_bits) is not int or not 1 <= target_bits <= 256):
        raise ValueError("invalid bounded tester parameters")
    numerator, denominator = vertices - bad_vertices, vertices
    def sufficient(count):
        return pow(numerator, count) * (1 << target_bits) <= pow(denominator, count)
    low, high = 0, 1
    while not sufficient(high):
        high *= 2
    while high - low > 1:
        middle = (high + low) // 2
        if sufficient(middle):
            high = middle
        else:
            low = middle
    return high


def without_replacement_pass(vertices, bad_vertices, queries):
    if (type(vertices) is not int or not 1 <= vertices <= 512
            or type(bad_vertices) is not int or not 0 <= bad_vertices <= vertices
            or type(queries) is not int or not 0 <= queries <= vertices):
        raise ValueError("invalid sampling parameters")
    return Fraction(comb(vertices - bad_vertices, queries), comb(vertices, queries))


def _query_and_authentication_receipt(classification):
    graph = projective_plane(classification["q"])
    vertices = graph.vertices
    rounds = iid_repetitions(vertices, 1, 128)
    target = Fraction(1, 1 << 128)
    wo_rounds = next(t for t in range(vertices + 1)
                     if without_replacement_pass(vertices, 1, t) <= target)
    rng = random.Random(2026121202)
    draws = [rng.randrange(vertices) for _ in range(rounds)]
    distinct = sorted(set(draws))
    cells = required_cells(graph, distinct)
    tree = prepare(graph.q, [0] * len(graph.edges))
    proof = tree.open(cells)
    assert check(tree.root, graph.q, distinct, proof)
    cost = verification_cost(tree.root, context(graph.q), len(graph.edges), cells, proof)
    bad_word = max(classification["single_vertex_cases"], key=lambda row: row["distance"])["word"]
    bad_tree = prepare(graph.q, bad_word)
    bad_proof = bad_tree.open(cells)
    assert not check(bad_tree.root, graph.q, distinct, bad_proof)
    return {
        "target_algebraic_bits": 128,
        "worst_case_failed_vertices": 1,
        "iid_queries_needed": rounds,
        "iid_error_base": _fraction(Fraction(vertices - 1, vertices)),
        "iid_error_exponent": rounds,
        "exact_threshold_verified": ((vertices - 1) ** rounds * (1 << 128) <= vertices ** rounds
                                     and (vertices - 1) ** (rounds - 1) * (1 << 128) > vertices ** (rounds - 1)),
        "without_replacement_queries_needed": wo_rounds,
        "without_replacement_miss_at_one_fewer": _fraction(without_replacement_pass(vertices, 1, wo_rounds - 1)),
        "query_fixture_seed": 2026121202,
        "query_fixture_sha256_u16be": _hash_word(draws),
        "distinct_vertices_in_fixture": len(distinct),
        "distinct_vertex_indices": distinct,
        "opened_edge_symbols": len(cells),
        "total_edge_symbols": len(graph.edges),
        "all_symbols_opened": len(cells) == len(graph.edges),
        "merkle_payload_bytes": proof.wire_bytes(),
        "authentication_sibling_hashes": len(proof.siblings),
        **cost,
        "honest_membership_accepted": True,
        "far_single_defect_word_rejected": True,
        "cost_scope": "full scheduled honest workload with duplicate queries coalesced",
        "randomness_scope": "seeded fixture for cost replay; error theorem uses fresh uniform verifier queries",
    }


def run_experiment():
    classification = single_vertex_defects()
    certificate = finite_proximity_certificate(classification)
    assert certificate["alpha_is_exact"]
    return {
        "schema": "ramzk02.ramfri_soundness.v1",
        "execution_layer": "exact_finite_linear_algebra_and_authenticated_native_checks",
        "classification": classification,
        "proximity_certificate": certificate,
        "query_and_authentication": _query_and_authentication_receipt(classification),
        "security_scope": {
            "global_finite_proximity_inequality": True,
            "asymptotic_locally_testable_family_proved": False,
            "zero_knowledge": False,
            "complete_fri_protocol": False,
            "cryptographic_hash_binding_error_included": False,
        },
        "verdict": "REDESIGN_LOCAL_TESTER_BEFORE_SUCCINCT_PROTOCOL_INTEGRATION",
    }
