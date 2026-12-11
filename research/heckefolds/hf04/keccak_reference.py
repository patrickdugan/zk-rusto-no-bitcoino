"""Integer-lane TurboSHAKE oracle, separate from the Boolean gadget code.

The 12-round permutation uses the final twelve Keccak-f round constants.
Tests anchor this implementation to RFC 9861 and hashlib's 24-round SHA3.
"""

MASK = (1 << 64) - 1
RATE = 168
ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
ROTATIONS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def rotate(value, bits):
    return ((value << bits) | (value >> ((64 - bits) % 64))) & MASK


def permute(state, rounds=12):
    if len(state) != 25 or not 1 <= rounds <= 24:
        raise ValueError("invalid Keccak state or round count")
    state = list(state)
    for rc in ROUND_CONSTANTS[24-rounds:]:
        columns = [state[x] ^ state[x+5] ^ state[x+10] ^ state[x+15] ^ state[x+20]
                   for x in range(5)]
        differences = [columns[(x-1) % 5] ^ rotate(columns[(x+1) % 5], 1) for x in range(5)]
        moved = [0] * 25
        for x in range(5):
            for y in range(5):
                moved[y + 5*((2*x + 3*y) % 5)] = rotate(state[x+5*y] ^ differences[x], ROTATIONS[x][y])
        state = [moved[x+5*y] ^ ((~moved[(x+1) % 5+5*y]) & moved[(x+2) % 5+5*y])
                 for y in range(5) for x in range(5)]
        state[0] ^= rc
    return state


def absorb(state, cursor, message, rate=RATE, rounds=12):
    if not 0 <= cursor < rate or len(state) != 25:
        raise ValueError("invalid retained state or rate cursor")
    state = list(state)
    for value in message:
        state[cursor // 8] ^= value << (8 * (cursor % 8))
        cursor += 1
        if cursor == rate:
            state = permute(state, rounds)
            cursor = 0
    return state, cursor


def squeeze(state, cursor, length, rate=RATE, rounds=12, delimiter=0x1f):
    if not 0 <= cursor < rate or length < 0 or not 1 <= delimiter < 128:
        raise ValueError("invalid squeeze parameters")
    state = list(state)
    state[cursor // 8] ^= delimiter << (8 * (cursor % 8))
    state[(rate - 1) // 8] ^= 0x80 << (8 * ((rate - 1) % 8))
    output = bytearray()
    while len(output) < length:
        state = permute(state, rounds)
        block = b"".join(word.to_bytes(8, "little") for word in state)[:rate]
        output.extend(block[:length-len(output)])
    return bytes(output)


def turbo(message, length=120):
    state, cursor = absorb([0] * 25, 0, message)
    return squeeze(state, cursor, length)


def transition(state_hex, cursor, claims, length=120):
    raw = bytes.fromhex(state_hex)
    if len(raw) != 200:
        raise ValueError("incoming state must encode 200 bytes")
    state = [int.from_bytes(raw[i:i+8], "little") for i in range(0, 200, 8)]
    state, cursor = absorb(state, cursor, claims)
    return squeeze(state, cursor, length)


def permutation_count(cursor, length, output_bytes=120):
    if not 0 <= cursor < RATE or length < 0 or output_bytes <= 0:
        raise ValueError("invalid component lengths")
    return (cursor + length) // RATE + (output_bytes + RATE - 1) // RATE
