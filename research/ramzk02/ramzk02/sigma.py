"""Experimental classical HVZK primitives over libsodium's Ristretto255.

Group operations come from the installed libsodium C library. Python performs
scalar arithmetic and protocol orchestration, which are not constant time.
The verifier must choose a fresh uniform challenge after receiving every first
message. There is no Fiat-Shamir transform or post-quantum claim here.
"""

from __future__ import annotations

import ctypes
import ctypes.util
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256, sha512
import json
import random
import secrets

L = 2**252 + 27742317777372353535851937790883648493
IDENTITY = bytes(32)
MAX_RANGE_BITS = 64
DOMAIN = b"ramzk02/Pedersen/H/v1"
_COUNTS = Counter()

_library = ctypes.util.find_library("sodium")
if _library is None:
    raise ImportError("RAMZK-02 sigma backend requires libsodium >=1.0.18")
_sodium = ctypes.CDLL(_library)
_sodium.sodium_init.argtypes = []
_sodium.sodium_init.restype = ctypes.c_int
if _sodium.sodium_init() < 0:
    raise RuntimeError("libsodium initialization failed")
_sodium.sodium_version_string.argtypes = []
_sodium.sodium_version_string.restype = ctypes.c_char_p
SODIUM_VERSION = _sodium.sodium_version_string().decode("ascii")

_U8 = ctypes.c_ubyte
_PTR = ctypes.POINTER(_U8)
for _name, _count in (("crypto_core_ristretto255_is_valid_point", 1),
                       ("crypto_core_ristretto255_from_hash", 2),
                       ("crypto_core_ristretto255_add", 3),
                       ("crypto_core_ristretto255_sub", 3),
                       ("crypto_scalarmult_ristretto255", 3),
                       ("crypto_scalarmult_ristretto255_base", 2)):
    if not hasattr(_sodium, _name):
        raise ImportError("libsodium lacks required Ristretto255 API: " + _name)
    _function = getattr(_sodium, _name)
    _function.argtypes = [_PTR] * _count
    _function.restype = ctypes.c_int


def _buffer(value):
    return (_U8 * len(value)).from_buffer_copy(value)


def _point(value):
    if type(value) is not bytes or len(value) != 32:
        raise ValueError("point must be 32 canonical Ristretto bytes")
    _COUNTS["native_point_validation"] += 1
    if _sodium.crypto_core_ristretto255_is_valid_point(_buffer(value)) != 1:
        raise ValueError("invalid Ristretto encoding")
    return value


def _scalar(value):
    if type(value) is not int or not 0 <= value < L:
        raise ValueError("scalar must be a canonical integer in [0,L)")
    return value


def _coefficient(value):
    if type(value) is not int or abs(value).bit_length() > 512:
        raise ValueError("coefficient must be an integer of at most 512 magnitude bits")
    return value % L


def _call(name, *arguments):
    result = (_U8 * 32)()
    buffers = [_buffer(value) for value in arguments]
    _COUNTS[name] += 1
    if getattr(_sodium, name)(result, *buffers) != 0:
        raise ValueError("libsodium rejected a group operation")
    return bytes(result)


def scalar(rng=None):
    """Uniform scalar including zero. A supplied RNG is a fixture-only option."""
    _COUNTS["sampled_scalars"] += 1
    return secrets.randbelow(L) if rng is None else _scalar(rng.randrange(L))


def canonical_scalar(value):
    return _scalar(value)


def canonical_point(value):
    return _point(value)


def reset_counts():
    """Reset process-local instrumentation; this backend is single-threaded."""
    _COUNTS.clear()


def counts():
    return dict(sorted(_COUNTS.items()))


def backend_info():
    return {"library": "libsodium", "version": SODIUM_VERSION,
            "group": "Ristretto255", "ffi": "ctypes"}


def add(left, right):
    return _call("crypto_core_ristretto255_add", _point(left), _point(right))


def sub(left, right):
    return _call("crypto_core_ristretto255_sub", _point(left), _point(right))


def scale(coefficient, point):
    point = _point(point)
    coefficient = _coefficient(coefficient)
    if coefficient == 0 or point == IDENTITY:
        return IDENTITY
    return _call("crypto_scalarmult_ristretto255", coefficient.to_bytes(32, "little"), point)


def _base(coefficient):
    coefficient = _coefficient(coefficient)
    if coefficient == 0:
        return IDENTITY
    return _call("crypto_scalarmult_ristretto255_base", coefficient.to_bytes(32, "little"))


G = _base(1)
H = _call("crypto_core_ristretto255_from_hash", sha512(DOMAIN).digest())
if H in (G, IDENTITY):
    raise RuntimeError("invalid fixed Pedersen generator")


def commit(value, blinding):
    return add(_base(_coefficient(value)), scale(_scalar(blinding), H))


def linear_combination(points, coefficients, target=0):
    if not isinstance(points, (tuple, list)) or not 1 <= len(points) <= 4096:
        raise ValueError("point list must have length 1..4096")
    if not isinstance(coefficients, (tuple, list)) or len(points) != len(coefficients):
        raise ValueError("linear coefficient count mismatch")
    result = sub(IDENTITY, _base(_coefficient(target)))
    for point, coefficient in zip(points, coefficients):
        result = add(result, scale(coefficient, point))
    return result


def _schema(value, keys):
    if type(value) is not dict or len(value) != len(keys) or set(value) != set(keys):
        raise ValueError("invalid proof object schema")
    return value


def _verify(call):
    try:
        return bool(call())
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return False


@dataclass
class MulState:
    a: int
    ra: int
    correction: int
    d: int
    s1: int
    s2: int
    used: bool = False


def mul_first(a, ra, Cb, rb, rz, rng=None):
    """First message for Ca=[a]G+[ra]H and Cz=[a*b]G+[rz]H."""
    a, ra, rb, rz = _coefficient(a), _scalar(ra), _scalar(rb), _scalar(rz)
    Cb = _point(Cb)
    d, s1, s2 = scalar(rng), scalar(rng), scalar(rng)
    first = {"T1": commit(d, s1), "T2": add(scale(d, Cb), scale(s2, H))}
    return first, MulState(a, ra, (rz - a * rb) % L, d, s1, s2)


def mul_respond(state, challenge):
    challenge = _scalar(challenge)
    if not isinstance(state, MulState) or state.used:
        raise ValueError("multiplication state is invalid or already consumed")
    state.used = True
    return {"u": (state.d + challenge * state.a) % L,
            "v": (state.s1 + challenge * state.ra) % L,
            "w": (state.s2 + challenge * state.correction) % L}


def mul_verify(Ca, Cb, Cz, first, challenge, response):
    def check():
        ca, cb, cz = _point(Ca), _point(Cb), _point(Cz)
        e = _scalar(challenge)
        _schema(first, ("T1", "T2"))
        _schema(response, ("u", "v", "w"))
        t1, t2 = _point(first["T1"]), _point(first["T2"])
        u, v, w = (_scalar(response[k]) for k in ("u", "v", "w"))
        return (commit(u, v) == add(t1, scale(e, ca))
                and add(scale(u, cb), scale(w, H)) == add(t2, scale(e, cz)))
    return _verify(check)


def mul_simulate(Ca, Cb, Cz, challenge, rng=None):
    """Exact special-HVZK simulator with a prescribed public challenge."""
    ca, cb, cz, e = _point(Ca), _point(Cb), _point(Cz), _scalar(challenge)
    u, v, w = scalar(rng), scalar(rng), scalar(rng)
    first = {"T1": sub(commit(u, v), scale(e, ca)),
             "T2": sub(add(scale(u, cb), scale(w, H)), scale(e, cz))}
    return first, {"u": u, "v": v, "w": w}


@dataclass
class LinearState:
    blinding: int
    nonce: int
    used: bool = False


def linear_first(blinding, rng=None):
    blinding, nonce = _scalar(blinding), scalar(rng)
    return {"T": scale(nonce, H)}, LinearState(blinding, nonce)


def linear_respond(state, challenge):
    e = _scalar(challenge)
    if not isinstance(state, LinearState) or state.used:
        raise ValueError("linear state is invalid or already consumed")
    state.used = True
    return {"s": (state.nonce + e * state.blinding) % L}


def linear_verify(public_zero_commitment, first, challenge, response):
    def check():
        point, e = _point(public_zero_commitment), _scalar(challenge)
        _schema(first, ("T",))
        _schema(response, ("s",))
        return scale(_scalar(response["s"]), H) == add(_point(first["T"]), scale(e, point))
    return _verify(check)


def linear_simulate(public_zero_commitment, challenge, rng=None):
    point, e, s = _point(public_zero_commitment), _scalar(challenge), scalar(rng)
    return {"T": sub(scale(s, H), scale(e, point))}, {"s": s}


@dataclass
class BitState:
    bit: int
    blinding: int
    nonce: int
    fake_challenge: int
    fake_response: int
    used: bool = False


def bit_first(bit, blinding, rng=None):
    if type(bit) is not int or bit not in (0, 1):
        raise ValueError("bit witness must be zero or one")
    blinding = _scalar(blinding)
    nonce, cf, sf = scalar(rng), scalar(rng), scalar(rng)
    B = commit(bit, blinding)
    public = (B, sub(B, G))
    real = scale(nonce, H)
    fake = sub(scale(sf, H), scale(cf, public[1 - bit]))
    values = (real, fake) if bit == 0 else (fake, real)
    return {"T0": values[0], "T1": values[1]}, BitState(bit, blinding, nonce, cf, sf)


def bit_respond(state, challenge):
    e = _scalar(challenge)
    if not isinstance(state, BitState) or state.used:
        raise ValueError("bit state is invalid or already consumed")
    state.used = True
    cr = (e - state.fake_challenge) % L
    sr = (state.nonce + cr * state.blinding) % L
    cs = (cr, state.fake_challenge) if state.bit == 0 else (state.fake_challenge, cr)
    ss = (sr, state.fake_response) if state.bit == 0 else (state.fake_response, sr)
    return {"c0": cs[0], "c1": cs[1], "s0": ss[0], "s1": ss[1]}


def bit_verify(B, first, challenge, response):
    def check():
        point, e = _point(B), _scalar(challenge)
        _schema(first, ("T0", "T1"))
        _schema(response, ("c0", "c1", "s0", "s1"))
        c0, c1, s0, s1 = (_scalar(response[k]) for k in ("c0", "c1", "s0", "s1"))
        return ((c0 + c1) % L == e
                and scale(s0, H) == add(_point(first["T0"]), scale(c0, point))
                and scale(s1, H) == add(_point(first["T1"]), scale(c1, sub(point, G))))
    return _verify(check)


def bit_simulate(B, challenge, rng=None):
    point, e = _point(B), _scalar(challenge)
    c0, s0, s1 = scalar(rng), scalar(rng), scalar(rng)
    c1 = (e - c0) % L
    first = {"T0": sub(scale(s0, H), scale(c0, point)),
             "T1": sub(scale(s1, H), scale(c1, sub(point, G)))}
    return first, {"c0": c0, "c1": c1, "s0": s0, "s1": s1}


@dataclass
class RangeState:
    bits: tuple[int, ...]
    blindings: tuple[int, ...]
    bit_states: tuple[BitState, ...]
    used: bool = False


def _bits(bits):
    if type(bits) is not int or not 1 <= bits <= MAX_RANGE_BITS:
        raise ValueError("signed range bits must be between 1 and 64")
    return bits


def range_first(value, blinding, bits, rng=None):
    bits, blinding = _bits(bits), _scalar(blinding)
    shift = 1 << (bits - 1)
    if type(value) is not int or not -shift <= value < shift:
        raise ValueError("value lies outside the declared signed range")
    shifted = value + shift
    binary = tuple((shifted >> i) & 1 for i in range(bits))
    blindings = [scalar(rng) for _ in range(bits - 1)]
    remainder = (blinding - sum((1 << i) * r for i, r in enumerate(blindings))) % L
    blindings.append(remainder * pow(1 << (bits - 1), -1, L) % L)
    pairs = [bit_first(bit, r, rng) for bit, r in zip(binary, blindings)]
    first = {"bits": tuple(commit(bit, r) for bit, r in zip(binary, blindings)),
             "or": tuple(pair[0] for pair in pairs)}
    return first, RangeState(binary, tuple(blindings), tuple(pair[1] for pair in pairs))


def range_respond(state, challenge):
    e = _scalar(challenge)
    if not isinstance(state, RangeState) or state.used:
        raise ValueError("range state is invalid or already consumed")
    state.used = True
    return {"or": tuple(bit_respond(item, e) for item in state.bit_states)}


def range_verify(C, bits, first, challenge, response):
    def check():
        point, count, e = _point(C), _bits(bits), _scalar(challenge)
        _schema(first, ("bits", "or"))
        _schema(response, ("or",))
        for values in (first["bits"], first["or"], response["or"]):
            if not isinstance(values, (tuple, list)) or len(values) != count:
                raise ValueError("range proof length mismatch")
        combined = linear_combination(first["bits"], [1 << i for i in range(count)])
        if combined != add(point, _base(1 << (count - 1))):
            return False
        return all(bit_verify(B, f, e, r) for B, f, r
                   in zip(first["bits"], first["or"], response["or"]))
    return _verify(check)


def range_simulate(C, bits, challenge, rng=None):
    """Exact simulator for the linked range transcript at a fixed challenge."""
    point, count, e = _point(C), _bits(bits), _scalar(challenge)
    bit_points = [scale(scalar(rng), H) for _ in range(count - 1)]
    residual = add(point, _base(1 << (count - 1)))
    for i, B in enumerate(bit_points):
        residual = sub(residual, scale(1 << i, B))
    bit_points.append(scale(pow(1 << (count - 1), -1, L), residual))
    pairs = [bit_simulate(B, e, rng) for B in bit_points]
    return {"bits": tuple(bit_points), "or": tuple(p[0] for p in pairs)}, {
        "or": tuple(p[1] for p in pairs)}


def encode_public(value):
    """Injective tagged JSON encoding; private prover-state objects are rejected."""
    visits = 0
    def convert(item, depth=0):
        nonlocal visits
        visits += 1
        if depth > 32 or visits > 100000:
            raise ValueError("public transcript exceeds encoding limits")
        if item is None:
            return ["null"]
        if type(item) is bool:
            return ["bool", item]
        if type(item) is int:
            if abs(item).bit_length() > 512:
                raise ValueError("oversized public integer")
            return ["int", str(item)]
        if type(item) is bytes:
            if len(item) > 4096:
                raise ValueError("oversized public byte string")
            return ["bytes", item.hex()]
        if type(item) is str:
            if len(item) > 4096:
                raise ValueError("oversized public string")
            return ["str", item]
        if type(item) in (list, tuple):
            if len(item) > 16384:
                raise ValueError("oversized public list")
            return ["list", [convert(x, depth + 1) for x in item]]
        if type(item) is dict:
            if len(item) > 2048 or any(type(k) is not str or len(k) > 256 for k in item):
                raise ValueError("invalid public dictionary keys")
            return ["dict", [[k, convert(item[k], depth + 1)] for k in sorted(item)]]
        raise TypeError("unsupported or private object in public transcript")
    return json.dumps(convert(value), separators=(",", ":"), ensure_ascii=True).encode("ascii")


def run_experiment():
    rng = random.Random(2026121102)
    a, b = -123, 71
    ra, rb, rz = scalar(rng), scalar(rng), scalar(rng)
    Ca, Cb, Cz = commit(a, ra), commit(b, rb), commit(a * b, rz)
    mf, ms = mul_first(a, ra, Cb, rb, rz, rng)
    af, ast = range_first(a, ra, 16, rng)
    bf, bst = range_first(b, rb, 16, rng)
    # All first messages above precede this challenge in the fixture schedule.
    e = scalar(rng)
    mr, ar, br = mul_respond(ms, e), range_respond(ast, e), range_respond(bst, e)
    honest = mul_verify(Ca, Cb, Cz, mf, e, mr) and range_verify(Ca, 16, af, e, ar) and range_verify(Cb, 16, bf, e, br)
    mutations = {"changed_product_commitment": not mul_verify(Ca, Cb, add(Cz, G), mf, e, mr),
                 "changed_range_statement": not range_verify(add(Ca, G), 16, af, e, ar),
                 "changed_challenge": not mul_verify(Ca, Cb, Cz, mf, (e + 1) % L, mr),
                 "noncanonical_scalar": not mul_verify(Ca, Cb, Cz, mf, e, {**mr, "u": mr["u"] + L})}
    smf, smr = mul_simulate(Ca, Cb, Cz, e, rng)
    srf, srr = range_simulate(Ca, 16, e, rng)
    simulators = {"multiplication": mul_verify(Ca, Cb, Cz, smf, e, smr),
                  "linked_signed_range": range_verify(Ca, 16, srf, e, srr)}
    transcript = {"Ca": Ca, "Cb": Cb, "Cz": Cz, "multiplication": [mf, mr],
                  "range_a": [af, ar], "range_b": [bf, br], "challenge": e}
    assert honest and all(mutations.values()) and all(simulators.values())
    return {"schema": "ramzk02.sigma.v1", "group": "libsodium Ristretto255",
            "group_order": str(L), "generator_g_hex": G.hex(), "generator_h_hex": H.hex(),
            "generator_h_derivation": "RistrettoFromHash(SHA-512(ramzk02/Pedersen/H/v1))",
            "honest_accepted": honest, "mutation_rejections": mutations,
            "simulator_acceptances": simulators,
            "public_transcript_json_bytes": len(encode_public(transcript)),
            "public_transcript_sha256": sha256(encode_public(transcript)).hexdigest(),
            "range_bits_per_input": 16,
            "primitive_security": "interactive special honest-verifier zero knowledge; computational binding under discrete log",
            "zero_knowledge_scope": "atomic protocols and linked signed range, with externally fresh challenge",
            "post_quantum": False, "fiat_shamir": False, "malicious_verifier_zk_proved": False,
            "constant_time_python": False, "fixture_randomness": "seeded synthetic data only"}
