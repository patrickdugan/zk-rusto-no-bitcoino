# Private, disposable inputs from the checked Fast verifier. No paths logged.
from pathlib import Path
import re
from secrets import token_bytes
import subprocess
import sys
import time

if not __debug__:
    raise RuntimeError("requires assertions")


def evaluate(header, payload, index, expected):
    words, depth, selectors = header
    bits = bytes((x >> i) & 1 for x in payload for i in range(8))
    width = depth + selectors
    assert 0 <= index < 1 << width
    bits += bytes((index >> i) & 1 for i in range(width))
    request = header + bits
    start = time.monotonic()
    p = subprocess.run([sys.argv[1], "path-produce"], input=request + token_bytes(32),
                       timeout=30, capture_output=True, check=True)
    mid = time.monotonic()
    blocks = int.from_bytes(p.stdout[112:120], 'little')
    assert len(p.stdout) == 120 + 16*(blocks+len(bits))
    match = re.search(rb"logical=(\d+) nonfree=(\d+) physical=(\d+)", p.stderr)
    logical, nonfree, count = map(int, match.groups())
    assert blocks == count and blocks <= nonfree
    answer = subprocess.check_output([sys.argv[1], "path-eval"],
                                     input=request+p.stdout, timeout=30)
    assert answer == bytes([expected])
    return (logical, nonfree, blocks, len(bits)*16, len(p.stdout),
            mid-start, time.monotonic()-mid)


if len(sys.argv)==2:
    # Artificial failing cap for a one-word leaf with one sibling and selector.
    evaluate(bytes([1,1,1]), bytes(16+32+64), 3, 0)
    print("GSV synthetic path rejected")
else:
    path = Path(sys.argv[2])
    assert path.stat().st_size < 4*1024*1024
    totals = [0]*7
    seen = set()
    count = negatives = 0
    with path.open("rb") as src:
        while header := src.read(3):
            words, depth, selectors = header
            assert 1 <= words <= 64 and depth <= 15 and selectors <= 7
            index = int.from_bytes(src.read(2), 'little')
            n = 16*words + 32*(depth + (1<<selectors))
            payload = src.read(n)
            assert len(payload) == n
            result = evaluate(header, payload, index, 1)
            totals = [a+b for a,b in zip(totals,result)]
            count += 1
            if header in seen:
                continue
            seen.add(header)
            # Change the leaf, selected cap, first sibling and low query bit.
            offsets = [0, 16*words + 32*(depth+(index>>depth))]
            if depth:
                offsets.append(16*words)
            for offset in offsets:
                bad = bytearray(payload)
                bad[offset] ^= 1
                evaluate(header, bytes(bad), index, 0)
                negatives += 1
            if depth+selectors:
                evaluate(header, payload, index^1, 0)
                negatives += 1
    assert count == 244 + 119 + 60
    logical, nonfree, blocks, selected, packet, garble, ev = totals
    print(f"GSV paths={count} shapes={len(seen)} rejected={negatives} "
          f"logical={logical} nonfree={nonfree} physical={blocks} bytes={16*blocks} "
          f"selected={selected} setup={120*count} packets={packet} "
          f"garble_s={garble:.3f} evaluate_s={ev:.3f}")
