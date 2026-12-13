"""Read-only Bitcoin Signet (BIP-325) header-checkpoint & coinbase commitment oracle.

Implements official default Bitcoin Signet header consensus rules:
- Genesis: 00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6
- powLimit compact bits: 0x1e0377ae (NO Testnet4 20-minute minimum-difficulty rule)
- Standard 2016-block difficulty retarget clamped to [TIMESPAN/4, TIMESPAN*4]
- Median-Time-Past (MTP) over last 11 blocks, version >= 4, 256-bit cumulative chainwork
- Fixed 161-byte `SGHDRCP1` checkpoint encoding (strictly domain-separated from `T4HDRCP1`)
- BIP-325 Signet coinbase commitment extractor (`0xecc7daa2`) & Merkle inclusion verifier

Scope boundary:
- Header-checkpoint + BIP-325 commitment presence oracle ONLY.
- Does NOT perform full canonical-chain selection, full script/signature execution,
  UTXO set transition validation, or custody authorization (`UNVERIFIED`).
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import struct

SIGNET_GENESIS_DISPLAY = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
SIGNET_GENESIS = bytes.fromhex(SIGNET_GENESIS_DISPLAY)[::-1]
SIGNET_LIMIT_BITS = 0x1E0377AE
SIGNET_BIP325_MAGIC = bytes.fromhex("ecc7daa2")
WITNESS_COMMIT_MAGIC = bytes.fromhex("aa21a9ed")
PERIOD = 2016
TIMESPAN = 14 * 24 * 60 * 60
MAX_BATCH = 4096
MAX_U32 = (1 << 32) - 1
MAX_U256 = (1 << 256) - 1


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def hash256(raw: bytes) -> bytes:
    return sha256(sha256(raw).digest()).digest()


def target(bits: int) -> int:
    require(type(bits) is int and 0 <= bits <= MAX_U32, "compact width")
    size, mantissa = bits >> 24, bits & 0x007FFFFF
    require(not (bits & 0x00800000) and mantissa > 0, "compact sign/zero")
    n = mantissa >> (8 * (3 - size)) if size <= 3 else mantissa << (8 * (size - 3))
    require(0 < n <= MAX_U256, "compact range")
    return n


SIGNET_LIMIT = target(SIGNET_LIMIT_BITS)


def compact(n: int) -> int:
    require(type(n) is int and 0 < n <= MAX_U256, "target range")
    size = (n.bit_length() + 7) // 8
    m = n << (8 * (3 - size)) if size <= 3 else n >> (8 * (size - 3))
    if m & 0x00800000:
        m >>= 8
        size += 1
    return (size << 24) | m


def work(bits: int) -> int:
    t = target(bits)
    require(t <= SIGNET_LIMIT, "signet pow limit exceeded")
    return (1 << 256) // (t + 1)


@dataclass(frozen=True)
class SignetHeader:
    raw: bytes

    def __post_init__(self) -> None:
        require(type(self.raw) is bytes and len(self.raw) == 80, "header width")

    @property
    def version(self) -> int:
        return struct.unpack_from("<i", self.raw)[0]

    @property
    def parent(self) -> bytes:
        return self.raw[4:36]

    @property
    def merkle_root(self) -> bytes:
        return self.raw[36:68]

    @property
    def timestamp(self) -> int:
        return struct.unpack_from("<I", self.raw, 68)[0]

    @property
    def bits(self) -> int:
        return struct.unpack_from("<I", self.raw, 72)[0]

    @property
    def digest(self) -> bytes:
        return hash256(self.raw)

    def check_pow(self) -> None:
        t = target(self.bits)
        require(t <= SIGNET_LIMIT and int.from_bytes(self.digest, "little") <= t, "signet proof of work")


@dataclass(frozen=True)
class SignetCheckpoint:
    height: int
    tip: bytes
    chainwork: int
    period_time: int
    period_bits: int
    times: tuple[int, ...]

    def validate(self) -> None:
        require(type(self.height) is int and 0 <= self.height <= MAX_U32, "height")
        require(type(self.tip) is bytes and len(self.tip) == 32, "tip")
        require(type(self.chainwork) is int and 0 < self.chainwork <= MAX_U256, "chainwork")
        require(type(self.period_time) is int and 0 <= self.period_time <= MAX_U32, "period time")
        require(
            target(self.period_bits) <= SIGNET_LIMIT
            and compact(target(self.period_bits)) == self.period_bits,
            "signet period bits",
        )
        require(type(self.times) is tuple and len(self.times) == min(11, self.height + 1), "time count")
        require(all(type(t) is int and 0 <= t <= MAX_U32 for t in self.times), "timestamp range")

    def encode(self) -> bytes:
        self.validate()
        return (
            b"SGHDRCP1"
            + SIGNET_GENESIS
            + struct.pack("<I", self.height)
            + self.tip
            + self.chainwork.to_bytes(32, "little")
            + struct.pack("<IIB", self.period_time, self.period_bits, len(self.times))
            + struct.pack("<11I", *(self.times + (0,) * (11 - len(self.times))))
        )

    @property
    def commitment(self) -> str:
        return sha256(self.encode()).hexdigest()


def expected_signet_bits(s: SignetCheckpoint) -> int:
    """Official Signet difficulty transition: NO 20-minute minimum-difficulty exception."""
    s.validate()
    if (s.height + 1) % PERIOD == 0:
        span = max(TIMESPAN // 4, min(TIMESPAN * 4, s.times[-1] - s.period_time))
        return compact(min(SIGNET_LIMIT, target(s.period_bits) * span // TIMESPAN))
    return s.period_bits


def genesis(raw: bytes) -> SignetCheckpoint:
    h = SignetHeader(raw)
    require(h.digest == SIGNET_GENESIS and h.bits == SIGNET_LIMIT_BITS, "signet genesis identity")
    h.check_pow()
    return SignetCheckpoint(0, h.digest, work(h.bits), h.timestamp, h.bits, (h.timestamp,))


def step(s: SignetCheckpoint, raw: bytes, *, as_of: int | None = None) -> SignetCheckpoint:
    s.validate()
    h = SignetHeader(raw)
    height = s.height + 1
    require(height <= MAX_U32, "height overflow")
    require(h.parent == s.tip, "parent link")
    require(h.version >= 4, "version")
    require(h.timestamp > sorted(s.times)[len(s.times) // 2], "median time past")
    if as_of is not None:
        require(type(as_of) is int and 0 <= as_of <= MAX_U32, "as_of")
        require(h.timestamp <= as_of + 7200, "future time")
    require(h.bits == expected_signet_bits(s), "signet required difficulty")
    h.check_pow()
    boundary = height % PERIOD == 0
    nxt = SignetCheckpoint(
        height,
        h.digest,
        s.chainwork + work(h.bits),
        h.timestamp if boundary else s.period_time,
        h.bits if boundary else s.period_bits,
        (s.times + (h.timestamp,))[-11:],
    )
    nxt.validate()
    return nxt


def advance(s: SignetCheckpoint, raw: bytes, *, as_of: int | None = None) -> SignetCheckpoint:
    require(type(raw) is bytes and 0 < len(raw) <= 80 * MAX_BATCH and len(raw) % 80 == 0, "batch framing")
    for i in range(0, len(raw), 80):
        s = step(s, raw[i : i + 80], as_of=as_of)
    return s


def replay(raw: bytes, batch: int = 64) -> SignetCheckpoint:
    require(type(raw) is bytes and len(raw) >= 80 and len(raw) % 80 == 0, "prefix framing")
    require(type(batch) is int and 1 <= batch <= MAX_BATCH, "batch size")
    s = genesis(raw[:80])
    for i in range(80, len(raw), 80 * batch):
        s = advance(s, raw[i : i + 80 * batch])
    return s


def verify_merkle_inclusion(txid_le: bytes, pos: int, siblings_le: list[bytes], expected_root_le: bytes) -> None:
    require(len(txid_le) == 32 and len(expected_root_le) == 32, "merkle hash len")
    cur = txid_le
    idx = pos
    for sib in siblings_le:
        require(len(sib) == 32 and sib != cur, "merkle sibling")
        cur = hash256(cur + sib) if (idx & 1) == 0 else hash256(sib + cur)
        idx >>= 1
    require(cur == expected_root_le, "merkle root mismatch")


def extract_bip325_commitment(stripped_coinbase: bytes) -> bytes:
    """Locate and return the BIP-325 Signet commitment payload (starting with `ecc7daa2`)."""
    wit_idx = stripped_coinbase.find(b"\x6a\x24" + WITNESS_COMMIT_MAGIC)
    require(wit_idx >= 0, "missing segwit witness commitment OP_RETURN")
    pos = wit_idx + 2 + 36  # right after 0x6a 0x24 <4B magic + 32B witness root>
    require(pos + 2 <= len(stripped_coinbase), "truncated bip325 commitment push")
    op = stripped_coinbase[pos]
    if op == 0x4C:  # OP_PUSHDATA1
        plen = stripped_coinbase[pos + 1]
        start = pos + 2
    elif 1 <= op <= 75:
        plen = op
        start = pos + 1
    else:
        raise ValueError(f"unsupported bip325 push opcode 0x{op:02x}")
    payload = stripped_coinbase[start : start + plen]
    require(len(payload) == plen and payload.startswith(SIGNET_BIP325_MAGIC), "missing bip325 ecc7daa2 magic")
    return payload
