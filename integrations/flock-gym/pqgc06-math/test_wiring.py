# Private pipes only. The native harness supplies synthetic, checked vectors.
from pathlib import Path
import secrets
import subprocess
import sys
import time

if not __debug__:
    raise RuntimeError("requires assertions")


def run(name, data, expected):
    assert len(data) == 8192 + 521*16
    inputs = data[:8192] + bytes((b >> i) & 1 for b in data[8192:] for i in range(8))
    start = time.monotonic()
    p = subprocess.run([sys.argv[1], "garble"], input=inputs + secrets.token_bytes(32),
                       capture_output=True, timeout=90)
    if p.returncode:
        raise RuntimeError(p.stderr.decode()[-500:])
    middle = time.monotonic()
    blocks = int.from_bytes(p.stdout[112:120], 'little')
    assert len(p.stdout) == 120 + blocks*16 + 521*128*16
    answer = subprocess.check_output([sys.argv[1], "evaluate"], input=inputs+p.stdout, timeout=90)
    assert answer == bytes([expected]), name
    print(name, p.stderr.decode().strip(), "packet", len(p.stdout), "result", expected,
          "garble_s", round(middle-start, 3), "eval_s", round(time.monotonic()-middle, 3))


if len(sys.argv) == 2:
    run("zero_product", bytes(8192 + 521*16), 0)
else:
    for i in range(4):
        data = (Path(sys.argv[2]) / f"valid{i}.math").read_bytes()
        run(f"valid{i}", data, 1)
        # top product, auxiliary g0, first gather and last public word
        word = [92, 100, 342, 518][i]
        bad = bytearray(data)
        bad[8192 + word*16] ^= 1
        run(f"changed_word_{word}", bytes(bad), 0)

    # Hold every arithmetic input fixed and change only the expected digest.
    for word in [519, 520]:
        bad = bytearray(data)
        bad[8192 + word*16] ^= 1
        run(f"changed_digest_{word}", bytes(bad), 0)
