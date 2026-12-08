#!/usr/bin/env python3
"""TRACE-05C: canonical touched-address multiproof + chronological RAM overlay.

Reference model for the V2 memory hash encoding, not a fused VM/circuit.
The access log must be independently derived from authenticated instructions.
Only macro entry/exit memory roots are authenticated; fall back if an interior
root is observable by another operation. Counts charge SHA-256 compression blocks.
"""
from dataclasses import dataclass, replace
from hashlib import sha256
import argparse
import itertools
import json
import random
import struct
from pathlib import Path

ZERO = (0,) * 8


def require(ok, message):
    if not ok:
        raise ValueError(message)


def words(v):
    require(isinstance(v, tuple) and len(v) == 8 and all(
        type(w) is int and 0 <= w < 2**32 for w in v), "bad slot word encoding")
    return v


def leaf(addr, v):
    return sha256(b"\x00" + struct.pack("<I8I", addr, *words(v))).digest()


def parent(left, right):
    return sha256(b"\x01" + left + right).digest()


@dataclass(frozen=True)
class Access:
    addr: int
    old: tuple
    new: tuple | None = None  # None is a read; writes authenticate the old value.


@dataclass(frozen=True)
class Proof:
    openings: tuple
    frontier: tuple


def plan(depth, ops):
    require(type(depth) is int and 1 <= depth <= 17, "bad tree depth")
    require(0 < len(ops) <= 128, "empty or overbound macro")
    for op in ops:
        require(type(op.addr) is int and 0 <= op.addr < 2**depth, "address alias")
        words(op.old)
        if op.new is not None:
            words(op.new)
    return sorted({op.addr for op in ops})


def frontier_positions(depth, addresses):
    level = {2**depth + a for a in addresses}
    result = []
    while level != {1}:
        result.extend(sorted(i ^ 1 for i in level if i ^ 1 not in level))
        level = {i // 2 for i in level}
    return tuple(result)


def full_tree(depth, values):
    """Independent complete-tree oracle; values is a dense array of slots."""
    require(len(values) == 2**depth, "wrong dense size")
    n = len(values)
    nodes = [b""] * (2 * n)
    for i, v in enumerate(values):
        nodes[n + i] = leaf(i, v)
    for i in range(n - 1, 0, -1):
        nodes[i] = parent(nodes[2*i], nodes[2*i + 1])
    return nodes


def make_proof(depth, values, ops, nodes):
    addresses = plan(depth, ops)
    return Proof(tuple((a, values[a]) for a in addresses),
                 tuple((i, nodes[i]) for i in frontier_positions(depth, addresses)))


def fold_nodes(nodes, active):
    """Materialize touched ancestors, reusing authenticated frontier nodes."""
    active = set(active)
    count = 0
    while active != {1}:
        parents = {i // 2 for i in active}
        for p in parents:
            nodes[p] = parent(nodes[2*p], nodes[2*p + 1])
        count += len(parents)
        active = parents
    return count


def verify(depth, root, expected_end, ops, proof):
    addresses = plan(depth, ops)
    require(type(root) is bytes and len(root) == 32 and
            type(expected_end) is bytes and len(expected_end) == 32, "bad root")
    require(tuple(a for a, _ in proof.openings) == tuple(addresses), "opening set/order")
    require(tuple(i for i, _ in proof.frontier) == frontier_positions(depth, addresses),
            "frontier set/order")
    for _, digest in proof.frontier:
        require(type(digest) is bytes and len(digest) == 32, "bad frontier digest")
    n = 2**depth
    before = {a: words(v) for a, v in proof.openings}
    current = before.copy()
    nodes = dict(proof.frontier)
    for a, v in before.items():
        nodes[n+a] = leaf(a, v)
    initial_parents = fold_nodes(nodes, [n+a for a in addresses])
    require(nodes[1] == root, "initial root mismatch")
    writes = 0
    for op in ops:
        require(current[op.addr] == op.old, "chronological old-value mismatch")
        if op.new is not None:
            current[op.addr] = op.new
            writes += 1
    dirty = [a for a in addresses if before[a] != current[a]]
    for a in dirty:
        nodes[n+a] = leaf(a, current[a])
    final_parents = fold_nodes(nodes, [n+a for a in dirty]) if dirty else 0
    require(nodes[1] == expected_end, "final root mismatch")
    # V2 leaf input 37 B -> one SHA-256 block; parent input 65 B -> two.
    baseline = (len(ops) + writes) * (1 + 2*depth)
    amortized = len(addresses) + len(dirty) + 2*(initial_parents + final_parents)
    return {"accesses": len(ops), "writes": writes, "unique": len(addresses),
            "dirty": len(dirty), "frontier_nodes": len(proof.frontier),
            "initial_parent_hashes": initial_parents, "final_parent_hashes": final_parents,
            "baseline_sha256_blocks": baseline, "frontier_sha256_blocks": amortized}


def oracle_after(values, ops):
    """Apply chronological log to dense values, then use a full rebuild."""
    current = list(values)
    for op in ops:
        require(current[op.addr] == op.old, "oracle old-value mismatch")
        if op.new is not None:
            current[op.addr] = op.new
    return current


def slot(i):
    return (i,) + ZERO[1:]


def check_case(depth, values, ops, nodes):
    end = full_tree(depth, oracle_after(values, ops))[1]
    proof = make_proof(depth, values, ops, nodes)
    return verify(depth, nodes[1], end, ops, proof), proof, end


def expect_reject(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("malformed macro accepted")


def suite():
    exhaustive = 0
    values = [ZERO] * 4
    nodes = full_tree(2, values)
    # All 8 possible address/read-or-write choices in sequences of length 1..4.
    # Writes use deterministic distinct values, reads must observe the latest value.
    for k in range(1, 5):
        for choices in itertools.product(range(8), repeat=k):
            current = values.copy()
            ops = []
            for i, choice in enumerate(choices):
                addr = choice // 2
                new = slot(i+1) if choice % 2 else None
                ops.append(Access(addr, current[addr], new))
                if new is not None:
                    current[addr] = new
            check_case(2, values, ops, nodes)
            exhaustive += 1
    rng = random.Random(20261208)
    random_cases = 0
    for depth in (3, 4, 6, 8):
        values = [slot(rng.randrange(1000)) for _ in range(2**depth)]
        nodes = full_tree(depth, values)
        for _ in range(100):
            current = values.copy()
            ops = []
            for _ in range(rng.randrange(1, 33)):
                a = rng.randrange(len(values))
                new = slot(rng.randrange(1000)) if rng.randrange(2) else None
                ops.append(Access(a, current[a], new))
                if new is not None:
                    current[a] = new
            check_case(depth, values, ops, nodes)
            random_cases += 1
    # Both roots can match even when a false intermediate read is hidden by a write.
    values = [ZERO] * 16
    nodes = full_tree(4, values)
    ops = [Access(3, ZERO, slot(1)), Access(3, slot(1)), Access(4, ZERO, slot(2)),
           Access(3, slot(1), ZERO)]
    _, proof, end = check_case(4, values, ops, nodes)
    a, v = proof.openings[0]
    i, d = proof.frontier[0]
    def flip(d): return bytes([d[0] ^ 1]) + d[1:]
    mutations = {
        "wrong_start": (flip(nodes[1]), end, ops, proof),
        "wrong_end": (nodes[1], flip(end), ops, proof),
        "omitted_opening": (nodes[1], end, ops, replace(proof, openings=proof.openings[1:])),
        "duplicate_opening": (nodes[1], end, ops, replace(proof, openings=proof.openings+(proof.openings[0],))),
        "reordered_openings": (nodes[1], end, ops, replace(proof, openings=proof.openings[::-1])),
        "forged_opening": (nodes[1], end, ops, replace(proof, openings=((a, slot(7)),)+proof.openings[1:])),
        "omitted_frontier": (nodes[1], end, ops, replace(proof, frontier=proof.frontier[1:])),
        "extra_frontier": (nodes[1], end, ops, replace(proof, frontier=proof.frontier+(proof.frontier[0],))),
        "reordered_frontier": (nodes[1], end, ops, replace(proof, frontier=proof.frontier[::-1])),
        "forged_frontier": (nodes[1], end, ops, replace(proof, frontier=((i, flip(d)),)+proof.frontier[1:])),
        "wrong_intermediate_read": (nodes[1], end, [ops[0], Access(3, ZERO), *ops[2:]], proof),
        "reordered_read": (nodes[1], end, [ops[1], ops[0], *ops[2:]], proof),
        "alias": (nodes[1], end, [replace(ops[0], addr=19), *ops[1:]], proof),
        "non_u32": (nodes[1], end, [replace(ops[0], new=slot(2**32)), *ops[1:]], proof),
        "empty": (nodes[1], nodes[1], [], proof),
        "overbound": (nodes[1], end, ops*33, proof),
    }
    for root, target, log, pr in mutations.values():
        expect_reject(lambda: verify(4, root, target, log, pr))
    return {"exhaustive_sequences": exhaustive, "random_sequences": random_cases,
            "negative_families": sorted(mutations)}


def benchmark():
    depth = 14
    values = [ZERO] * (2**depth)
    nodes = full_tree(depth, values)
    rng = random.Random(20261208)
    results = []
    for k in (2, 4, 8, 16, 32, 64, 128):
        for pattern in ("same", "contiguous", "random"):
            for mode in ("read", "write", "mixed"):
                addrs = ([31]*k if pattern == "same" else list(range(64, 64+k))
                         if pattern == "contiguous" else rng.sample(range(len(values)), k))
                current = values.copy()
                ops = []
                for j, a in enumerate(addrs):
                    new = slot(j+1) if mode == "write" or (mode == "mixed" and j % 2 == 0) else None
                    ops.append(Access(a, current[a], new))
                    if new is not None:
                        current[a] = new
                m, _, _ = check_case(depth, values, ops, nodes)
                m.update(width=k, pattern=pattern, mode=mode)
                results.append(m)
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    receipt = {"schema": "whir-trace05c/ram-frontier-reference/v1", "tests": suite(),
               "benchmark": benchmark(), "scope": "synthetic exact V2 RAM hash encoding; full tree oracle; no fused circuit or real trace cost claim",
               "formal_implementation_refinement": False, "production_ready": False}
    data = json.dumps(receipt, sort_keys=True, indent=2) + "\n"
    if args.out:
        args.out.write_text(data, encoding="utf-8")
    else:
        print(data, end="")


if __name__ == "__main__":
    main()
