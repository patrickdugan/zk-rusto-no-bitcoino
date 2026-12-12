import itertools
import random
import secrets
import subprocess
import sys

if not __debug__:
    raise RuntimeError("requires assertions")


def reference(a, b, n):
    # Independent carryless convolution and polynomial long division.
    p = 0
    for i in range(n):
        if b & (1 << i):
            p ^= a << i
    modulus = (1 << n) | {2: 3, 128: 135}[n]
    while p.bit_length() > n:
        p ^= modulus << (p.bit_length() - n - 1)
    return p


def suite(n, pairs):
    stats = set()
    answers = []
    for a, b in pairs:
        bits = bytes((v >> i) & 1 for v in (a, b) for i in range(n))
        p = subprocess.run([sys.argv[1], "produce", str(n)], capture_output=True,
                           input=secrets.token_bytes(32) + bits, check=True, timeout=15)
        stats.add(p.stderr.decode().strip())
        assert len(p.stdout) == 48 + 96*n + 16*3**(n.bit_length()-1)
        cmd = [sys.argv[1], "eval", str(n)]
        req = p.stdout + bits
        out = subprocess.check_output(cmd, input=req, timeout=15)
        assert len(out) == 16 and int.from_bytes(out, 'little') == reference(a, b, n)
        if not answers:
            for bad in (req[:-1], req+b'x', req[:-1]+bytes([2])):
                r = subprocess.run(cmd, input=bad, capture_output=True, timeout=15)
                assert r.returncode and not r.stdout
        answers.append(int.from_bytes(out, 'little'))
    assert len(stats) == 1
    print(stats.pop(), "passed", len(answers), "malformed", 3, "packet", len(p.stdout),
          "truth", answers if n == 2 else "sampled")


suite(2, itertools.product(range(4), repeat=2))
rng = random.Random(6)
suite(128, [(0, 0), (1, 7), (1 << 127, 2), (2**128-1, 2**128-1)] +
      [(rng.getrandbits(128), rng.getrandbits(128)) for _ in range(12)])
