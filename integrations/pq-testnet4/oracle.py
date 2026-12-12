"""Independent known answers for the two tiny, fixed historical windows."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def sha(x):
    return sha256(x).digest()


def block_hash(x):
    return sha(sha(x))


def le(x, n=4):
    return x.to_bytes(n, "little")


def fixture(name):
    return bytes.fromhex((HERE / "fixtures" / (name + ".hex")).read_text())


def check(headers, bits, offset):
    target = (bits & 0x7fffff) << (8 * (bits >> 24) - 24)
    for i, h in enumerate(headers):
        assert int.from_bytes(h[72:76], "little") == bits
        assert int.from_bytes(block_hash(h), "little") <= target
        if i:
            assert h[4:36] == block_hash(headers[i-1])
            if offset:
                assert int.from_bytes(h[68:72], "little") <= int.from_bytes(headers[i-1][68:72], "little") + 1200
        if i and (offset == 0 or i >= 11):
            times = sorted(int.from_bytes(a[68:72], "little") for a in headers[max(0, i-11):i])
            assert int.from_bytes(h[68:72], "little") > times[len(times)//2]
    work = (1 << 256) // (target + 1) * (2 if offset else len(headers))
    return le(offset) + block_hash(headers[0]) + le(offset+len(headers)-1) + block_hash(headers[-1]) + le(work, 8)


def cases():
    genesis = bytes.fromhex("00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043")[::-1]
    start = (HERE.parent / "bitvm3-nova/m12/fixtures/testnet4-headers-0-80.bin").read_bytes()[:400]
    assert block_hash(start[:80]) == genesis
    cb = fixture("coinbases")
    assert len(cb) == 564
    headers = [start[i:i+80] for i in range(0, 400, 80)]
    coins = bytearray(b"T4UTXO1")
    for i in range(4):
        tx = cb[i*141:(i+1)*141]
        txid = block_hash(tx)
        assert txid == headers[i+1][36:68]
        assert tx[42] == 0x51+i and tx[55:64] == b"\x02" + le(5000000000, 8)
        assert tx[64] == 25 and tx[90:100] == bytes(8) + b"\x26\x6a"
        coins.extend(txid + le(0) + le(i+1) + b"\x01" + tx[56:90])
    state = b"T4ZK\x01\x00" + genesis + check(headers, 0x1d00ffff, 0)
    yield "state", b"\x00"+start+cb, state + le(4) + le(20_000_000_000, 8) + sha(coins)

    window, data = fixture("window"), fixture("payment")
    assert len(window) == 1040 and len(data) == 145
    headers = [window[i:i+80] for i in range(0, len(window), 80)]
    payment = b"T4ZK\x01\x01" + genesis + check(headers, 0x1c3fffc0, 3980)
    txid = block_hash(data[:113])
    assert txid[::-1].hex() == "2064dea73e5c94407ec53be8fa6c93bf3a4958ccd6efc4c53e7a6a557c13caed"
    assert block_hash(data[113:]+txid) == headers[11][36:68]
    assert data[78:109] == le(6102, 8) + bytes.fromhex("160014693ae286bae3d1301ff222e2f3074099748ba105")
    yield "payment", b"\x01"+window+data, payment + le(3991) + block_hash(headers[11]) + txid + le(1) + data[78:109]


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    for name, witness, claim in cases():
        (Path(sys.argv[1]) / name).write_bytes(witness)
        print(name, claim.hex())
