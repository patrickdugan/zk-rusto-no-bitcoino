"""Composed authenticated local membership checks, with public openings.

The local query stage has no global proximity theorem. A prover may commit any
word before the verifier chooses the queries. Alternate valid codewords satisfy
membership; application input/output binding must be provided elsewhere.
"""

from __future__ import annotations

from dataclasses import replace
import json
import random

from .auth import MerkleTree, verification_cost, verify
from .ramfri import projective_plane, sampled_work, sparse_echelon, tanner_rows, _kernel_witness


def context(q):
    return json.dumps({"protocol": "ramzk01-tanner-membership-v1", "graph": "PG(2,q)",
                       "q": q, "field": 257, "ports": "canonical-edge-order-1..d",
                       "component": "sum=weighted_sum=0", "encoding": "u16be"},
                      sort_keys=True, separators=(",", ":")).encode()


def required_cells(graph, vertices):
    if not isinstance(vertices, (list, tuple)) or not 1 <= len(vertices) <= 128:
        raise ValueError("expected 1..128 verifier queries")
    if any(type(v) is not int or not 0 <= v < graph.vertices for v in vertices):
        raise ValueError("invalid vertex query")
    return sorted({e for v in vertices for e in graph.incident_edges[v]})


def prepare(q, word):
    graph = projective_plane(q)
    if not isinstance(word, (tuple, list)) or len(word) != len(graph.edges):
        raise ValueError("invalid word length")
    if any(type(value) is not int or not 0 <= value < 257 for value in word):
        raise ValueError("invalid field value")
    return MerkleTree([value.to_bytes(2, "big") for value in word], context(q))


def check(root, q, vertices, proof):
    try:
        graph = projective_plane(q)
        cells = required_cells(graph, vertices)
        if not verify(root, context(q), len(graph.edges), cells, proof):
            return False
        values = {}
        for i, data in proof.values:
            if len(data) != 2:
                return False
            values[i] = int.from_bytes(data, "big")
            if values[i] >= 257:
                return False
        for vertex in set(vertices):
            local = [values[e] for e in graph.incident_edges[vertex]]
            if sum(local) % 257 or sum(i * v for i, v in enumerate(local, 1)) % 257:
                return False
        return True
    except (ValueError, TypeError, AttributeError, OverflowError):
        return False


def run_experiment():
    q = 7
    graph = projective_plane(q)
    word = _kernel_witness(sparse_echelon(tanner_rows(graph), 257), len(graph.edges), 257)
    assert word is not None and any(word)
    tree = prepare(q, word)
    # This public seed is only for reproducibility. It is not a secure transcript.
    rng = random.Random(20261211)
    vertices = [rng.randrange(graph.vertices) for _ in range(16)]
    cells = required_cells(graph, vertices)
    proof = tree.open(cells)
    honest = check(tree.root, q, vertices, proof)
    assert honest

    first, old = proof.values[0]
    altered_value = ((int.from_bytes(old, "big") + 1) % 257).to_bytes(2, "big")
    tampered = replace(proof, values=((first, altered_value),) + proof.values[1:])
    changed_word = word[:]
    changed_word[first] = (changed_word[first] + 1) % 257
    changed_tree = prepare(q, changed_word)
    changed_proof = changed_tree.open(cells)
    # Authenticating this new root succeeds, while checking a touched local
    # constraint rejects. This distinguishes the two actual predicates.
    changed_auth = verify(changed_tree.root, context(q), len(graph.edges), cells, changed_proof)
    changed_membership = check(changed_tree.root, q, vertices, changed_proof)
    zero_tree = prepare(q, [0] * len(graph.edges))
    zero_membership = check(zero_tree.root, q, vertices, zero_tree.open(cells))
    attacks = {
        "changed_opening_same_root_rejected": not check(tree.root, q, vertices, tampered),
        "changed_graph_rejected": not check(tree.root, 5, vertices, proof),
        "changed_codeword_root_authenticates": changed_auth,
        "changed_touched_symbol_rejected_by_local_constraint": not changed_membership,
        "alternate_zero_codeword_accepted_as_membership": zero_membership,
    }
    assert all(attacks.values())
    return {"schema": "ramzk01.committed_membership.v1",
            "execution_layer": "native_authenticated_local_membership",
            "q": q, "field": 257, "root_hex": tree.root.hex(),
            "word_weight": sum(v != 0 for v in word), "query_vertices": vertices,
            "sampled_work": sampled_work(graph, vertices, "grs_two_checks"),
            "opened_cells": len(cells), "sibling_hashes": len(proof.siblings),
            "proof_payload_bytes": proof.wire_bytes(),
            **verification_cost(tree.root, context(q), len(graph.edges), cells, proof),
            "honest_accepted": honest, "attack_expectations": attacks,
            "zero_knowledge": False, "proximity_theorem": False,
            "application_statement_binding": False, "fiat_shamir": False,
            "pq_security_proved": False}
