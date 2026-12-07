#!/usr/bin/env python3
"""Independent diagnostic for indexed Merkle openings; not a Rust/Bitcoin execution receipt."""
from hashlib import sha256
import json

def leaf(x):
    return sha256(x.to_bytes(4, "little")).digest()

def node(a, b):
    return sha256(b"\x01" + a + b).digest()

def tree(xs):
    levels = [xs]
    while len(levels[-1]) > 1:
        a = levels[-1]
        levels.append([node(a[i], a[i+1] if i+1 < len(a) else a[i])
                       for i in range(0, len(a), 2)])
    return levels

def path(levels, i):
    p = []
    for a in levels[:-1]:
        p.append(a[i ^ 1] if (i ^ 1) < len(a) else a[i])
        i //= 2
    return p

def verify(x, i, n, p, root):
    if n == 0 or not 0 <= i < n:
        return False
    it = iter(p)
    while n > 1:
        s = next(it, None)
        if s is None:
            return False
        if i % 2 == 0:
            if i == n-1 and s != x:
                return False
            x = node(x, s)
        else:
            x = node(s, x)
        i //= 2
        n = (n+1)//2
    return next(it, None) is None and x == root

def main():
    positive = negative = 0
    for n in range(1, 65):
        a = [leaf(i) for i in range(n)]
        t = tree(a)
        r = t[-1][0]
        for i, x in enumerate(a):
            p = path(t, i)
            assert verify(x, i, n, p, r)
            positive += 1
            cases = [(x, i, n, p+[leaf(100)], r), (x, n, n, p, r),
                     (leaf(999), i, n, p, r)]
            if p:
                cases.append((x, i, n, p[:-1], r))
            for args in cases:
                assert not verify(*args)
                negative += 1
    return {"valid_indexed_openings": positive, "rejected_invalid_openings": negative,
            "method": "independent Python reference; not Rust CI"}
if __name__ == "__main__":
    print(json.dumps(main(), indent=2))
