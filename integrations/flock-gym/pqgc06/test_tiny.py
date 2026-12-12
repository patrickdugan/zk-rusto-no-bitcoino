"""Run with a compiled example. Keep the private pipe contents out of logs."""
import secrets
import subprocess
import sys

if not __debug__:
    raise RuntimeError("requires assertions")
for mode in ("and", "or", "swap"):
    for n in range(4):
        bits = bytes([n >> 1, n & 1])
        packet = subprocess.check_output([sys.argv[1], mode],
            input=secrets.token_bytes(32) + b"\1" + bits, timeout=10)
        assert len(packet) == 352
        request = packet[:256] + bits + packet[320:]
        cmd = [sys.argv[1], "eval-or" if mode == "or" else "eval"]
        result = subprocess.check_output(cmd, input=request, timeout=10)
        assert len(result) == 17
        assert result[0] == ((any(bits) if mode == "or" else all(bits)) ^ (mode == "swap"))
        for bad in (request[:-1], request+b"\0", request[:256]+bytes([bits[0]^1])+request[257:]):
            failed = subprocess.run(cmd, input=bad, capture_output=True, timeout=10)
            assert failed.returncode != 0 and not failed.stdout
print("tiny roundtrips=12 malformed=36 security=UNVERIFIED settlement_authorized=false")
