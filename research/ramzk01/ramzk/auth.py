"""Bounded SHA-256 Merkle multiproofs for public research fixtures.

These authenticate disclosed bytes against a supplied root. They provide neither
witness hiding nor an argument that the root encodes a valid computation.
All transcript randomness in run_experiment is reproducible fixture randomness.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from hashlib import sha256
import json
import random

DOMAIN = b"ramzk01/merkle/v1/"
MAX_LEAVES = 1 << 20
MAX_VALUE_BYTES = 4096


def _integer(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("invalid bounded integer")
    return value


def _context(context: bytes, count: int):
    if type(context) is not bytes or not 1 <= len(context) <= 4096:
        raise ValueError("context must be 1..4096 bytes")
    _integer(count, 1, MAX_LEAVES)
    return sha256(DOMAIN + b"context\x00" + len(context).to_bytes(4, "big")
                  + context + count.to_bytes(8, "big")).digest()


def _leaf(context_hash, index, value, padding=False):
    if type(value) is not bytes or len(value) > MAX_VALUE_BYTES:
        raise ValueError("invalid leaf bytes")
    return sha256(DOMAIN + (b"padding\x00" if padding else b"leaf\x00")
                  + context_hash + index.to_bytes(8, "big")
                  + len(value).to_bytes(4, "big") + value).digest()


def _node(context_hash, level, left, right):
    return sha256(DOMAIN + b"node\x00" + context_hash
                  + level.to_bytes(4, "big") + left + right).digest()


@dataclass(frozen=True)
class MultiProof:
    count: int
    # Tuples retain duplicate entries so the verifier can explicitly reject them.
    values: tuple[tuple[int, bytes], ...]
    siblings: tuple[tuple[int, int, bytes], ...]

    def wire_bytes(self):
        # Defined compact payload: count:u64, two lengths:u32, then entries.
        return 16 + sum(12 + len(v) for _, v in self.values) + 44 * len(self.siblings)


class MerkleTree:
    def __init__(self, values, context: bytes):
        if not isinstance(values, (list, tuple)):
            raise ValueError("values must be an explicit bounded sequence")
        self.count = len(values)
        self.context = context
        self.context_hash = _context(context, self.count)
        self.values = tuple(values)
        padded = 1 << (self.count - 1).bit_length()
        bottom = [_leaf(self.context_hash, i, value) for i, value in enumerate(values)]
        bottom.extend(_leaf(self.context_hash, i, b"", True)
                      for i in range(self.count, padded))
        self.levels = [tuple(bottom)]
        level = 0
        while len(self.levels[-1]) > 1:
            row = self.levels[-1]
            self.levels.append(tuple(_node(self.context_hash, level, row[i], row[i + 1])
                                     for i in range(0, len(row), 2)))
            level += 1
        self.root = self.levels[-1][0]

    def open(self, indices):
        if not isinstance(indices, (list, tuple)):
            raise ValueError("queries must be an explicit bounded sequence")
        indices = tuple(indices)
        if not indices or len(indices) > self.count:
            raise ValueError("invalid query count")
        for i in indices:
            _integer(i, 0, self.count - 1)
        if len(set(indices)) != len(indices):
            raise ValueError("duplicate query")
        selected = sorted(indices)
        active = set(selected)
        siblings = []
        for level, row in enumerate(self.levels[:-1]):
            for i in sorted(active):
                if (i ^ 1) not in active:
                    siblings.append((level, i ^ 1, row[i ^ 1]))
            active = {i // 2 for i in active}
        return MultiProof(self.count, tuple((i, self.values[i]) for i in selected),
                          tuple(siblings))


def verify(root: bytes, context: bytes, count: int, expected_indices, proof: MultiProof):
    """Fail closed; bind the complete externally chosen query set and count."""
    try:
        return _verify(root, context, count, expected_indices, proof)[0]
    except (ValueError, TypeError, AttributeError, OverflowError):
        return False


def _verify(root, context, count, expected_indices, proof):
    context_hash = _context(context, count)
    if type(root) is not bytes or len(root) != 32 or not isinstance(proof, MultiProof):
        raise ValueError("invalid root or proof")
    if type(proof.count) is not int or proof.count != count:
        raise ValueError("leaf count mismatch")
    if not isinstance(expected_indices, (list, tuple)):
        raise ValueError("expected queries must be an explicit bounded sequence")
    queries = tuple(expected_indices)
    if not queries or len(queries) > count or len(set(queries)) != len(queries):
        raise ValueError("invalid expected query set")
    for i in queries:
        _integer(i, 0, count - 1)
    if type(proof.values) is not tuple or type(proof.siblings) is not tuple:
        raise ValueError("invalid proof containers")
    height = (count - 1).bit_length()
    if len(proof.values) != len(queries) or len(proof.siblings) > len(queries) * height:
        raise ValueError("proof exceeds query bound")
    active = {}
    value_order = []
    for i, value in proof.values:
        _integer(i, 0, count - 1)
        if i in active:
            raise ValueError("duplicate leaf")
        active[i] = _leaf(context_hash, i, value)
        value_order.append(i)
    if value_order != sorted(queries):
        raise ValueError("wrong queries or noncanonical order")
    siblings = {}
    ordered_keys = []
    for level, i, digest in proof.siblings:
        _integer(level, 0, height - 1)
        _integer(i, 0, (1 << (height - level)) - 1)
        if type(digest) is not bytes or len(digest) != 32:
            raise ValueError("invalid digest")
        key = (level, i)
        if key in siblings:
            raise ValueError("duplicate sibling")
        ordered_keys.append(key)
        siblings[key] = digest
    if ordered_keys != sorted(ordered_keys):
        raise ValueError("noncanonical sibling order")
    hashes = 1 + len(active)  # context hash + leaf hashes
    for level in range(height):
        parents = {}
        for parent in sorted({i // 2 for i in active}):
            children = []
            for i in (2 * parent, 2 * parent + 1):
                if i in active:
                    children.append(active[i])
                else:
                    key = (level, i)
                    if key not in siblings:
                        raise ValueError("missing sibling")
                    children.append(siblings.pop(key))
            parents[parent] = _node(context_hash, level, *children)
            hashes += 1
        active = parents
    if siblings or set(active) != {0}:
        raise ValueError("unused sibling or incomplete root")
    return active[0] == root, hashes


def verification_cost(root, context, count, indices, proof):
    """Exact SHA calls and compression-block counts for an accepted proof."""
    accepted, hashes = _verify(root, context, count, indices, proof)
    if not accepted:
        raise ValueError("cost receipt requires accepted authentication")
    blocks = lambda length: (length + 9 + 63) // 64
    context_bytes = len(DOMAIN) + len(b"context\x00") + 4 + len(context) + 8
    leaf_overhead = len(DOMAIN) + len(b"leaf\x00") + 32 + 8 + 4
    node_bytes = len(DOMAIN) + len(b"node\x00") + 32 + 4 + 64
    internal_hashes = hashes - 1 - len(proof.values)
    return {"verifier_sha256_calls": hashes,
            "verifier_sha256_compression_blocks": blocks(context_bytes)
                + sum(blocks(leaf_overhead + len(value)) for _, value in proof.values)
                + internal_hashes * blocks(node_bytes)}


def run_experiment():
    """Measured opening payloads; SHA calls exclude any Boolean compilation."""
    rows = []
    for count in (21, 52, 186, 456, 1596):
        values = [i.to_bytes(4, "big") for i in range(count)]
        context = json.dumps({"experiment": "ramzk01-public-fixture", "count": count},
                             sort_keys=True, separators=(",", ":")).encode()
        tree = MerkleTree(values, context)
        for query_count in (min(8, count), min(32, count)):
            queries = sorted(random.Random(20261211 + count + query_count).sample(
                range(count), query_count))
            proof = tree.open(queries)
            accepted, hashes = _verify(tree.root, context, count, queries, proof)
            assert accepted
            rows.append({"leaves": count, "opened": query_count,
                         "root_hex": tree.root.hex(),
                         "multiproof_payload_bytes": proof.wire_bytes(),
                         "sibling_hashes": len(proof.siblings),
                         **verification_cost(tree.root, context, count, queries, proof),
                         "individual_path_sibling_hashes": query_count * (count - 1).bit_length(),
                         "all_authenticated": accepted})
    tree = MerkleTree([b"a", b"b", b"c", b"d", b"e"], b"fixed-statement")
    proof = tree.open([0, 2])
    attacks = {
        "altered_value": replace(proof, values=((0, b"forged"), (2, b"c"))),
        "missing_query": replace(proof, values=((0, b"a"),)),
        "duplicate_query": replace(proof, values=((0, b"a"), (0, b"a"))),
        "changed_leaf_count": replace(proof, count=6),
        "missing_sibling": replace(proof, siblings=proof.siblings[:-1]),
        "extra_sibling": replace(proof, siblings=proof.siblings + ((0, 0, b"x" * 32),)),
    }
    results = {name: not verify(tree.root, tree.context, tree.count, [0, 2], altered)
               for name, altered in attacks.items()}
    results["changed_context"] = not verify(tree.root, b"different-statement", 5, [0, 2], proof)
    results["changed_expected_queries"] = not verify(tree.root, tree.context, 5, [0, 3], proof)
    results["changed_root"] = not verify(b"x" * 32, tree.context, 5, [0, 2], proof)
    assert all(results.values())
    return {"schema": "ramzk01.auth.v1", "execution_layer": "native_public_byte_authentication",
            "hash": "SHA-256", "zero_knowledge": False,
            "pq_security_proved": False,
            "payload_excludes": ["root", "verifier_query_indices", "statement_context", "challenge_generation"],
            "rows": rows, "tamper_cases_rejected": results,
            "sha_call_note": "calls to hashlib.sha256; variable length inputs can require multiple compression blocks"}
