//! TurboSHAKE128 absorption from the retained Spongefish absorbing state.
//!
//! Spongefish 0.9.0 finalizes a clone when it first squeezes. A subsequent
//! nonempty absorb discards that reader and extends the original hasher. The
//! state supplied here is that retained hasher state, before its final padding;
//! it is not the reader state after the outer challenges were squeezed.
//!
//! The incoming state and message are Boolean wires. The cursor and byte
//! lengths are public compilation parameters. This component outputs raw XOF
//! bytes; the surrounding protocol must establish the state and message and
//! perform the three 40-byte reductions for a WHIR extension-field challenge.

use garbled_snark_verifier::CircuitContext;

use crate::gates::{self as g, W};

pub const STATE_BITS: usize = 1600;
pub const RATE_BYTES: usize = 168;
pub const CHALLENGE_BYTES: usize = 120;
pub const DOMAIN: u8 = 0x1f;

// Indexed by x + 5*y. State bytes and bits are little-endian within each lane.
const ROTATION: [usize; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

// Keccak-p[1600,12] uses the last twelve rounds of Keccak-f[1600].
const ROUND_CONSTANTS: [u64; 12] = [
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

fn lane_bit(x: usize, y: usize, bit: usize) -> usize {
    64 * (x + 5 * y) + bit
}

fn permutation_body<C: CircuitContext>(c: &mut C, input: &[W]) -> Vec<W> {
    assert_eq!(input.len(), STATE_BITS);
    let mut state = input.to_vec();
    for &constant in &ROUND_CONSTANTS {
        let mut parity = Vec::with_capacity(5 * 64);
        for x in 0..5 {
            for bit in 0..64 {
                let mut value = state[lane_bit(x, 0, bit)];
                for y in 1..5 {
                    value = g::xor(c, value, state[lane_bit(x, y, bit)]);
                }
                parity.push(value);
            }
        }
        let mut delta = Vec::with_capacity(5 * 64);
        for x in 0..5 {
            for bit in 0..64 {
                delta.push(g::xor(c,
                    parity[64 * ((x + 4) % 5) + bit],
                    parity[64 * ((x + 1) % 5) + (bit + 63) % 64],
                ));
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                for bit in 0..64 {
                    let i = lane_bit(x, y, bit);
                    state[i] = g::xor(c, state[i], delta[64 * x + bit]);
                }
            }
        }

        // Rho and Pi only change wire positions.
        let mut routed = state.clone();
        for y in 0..5 {
            for x in 0..5 {
                let rotation = ROTATION[x + 5 * y];
                for bit in 0..64 {
                    routed[lane_bit(y, (2 * x + 3 * y) % 5, bit)] =
                        state[lane_bit(x, y, (bit + 64 - rotation) % 64)];
                }
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                for bit in 0..64 {
                    let left = g::not(c, routed[lane_bit((x + 1) % 5, y, bit)]);
                    let nonlinear = g::and(c, left, routed[lane_bit((x + 2) % 5, y, bit)]);
                    state[lane_bit(x, y, bit)] =
                        g::xor(c, routed[lane_bit(x, y, bit)], nonlinear);
                }
            }
        }
        for bit in 0..64 {
            if (constant >> bit) & 1 != 0 {
                state[bit] = g::not(c, state[bit]);
            }
        }
    }
    state
}

/// Emit one exact Keccak-p[1600,12] component. Its inputs remain dynamic unless
/// the caller explicitly supplies constant wires. The component wrapper binds
/// any constant or alias specialization into the compiler's cache key.
pub fn keccak_p1600_12<C: CircuitContext>(c: &mut C, state: &[W]) -> Vec<W> {
    assert_eq!(state.len(), STATE_BITS);
    g::component(c, *b"hf04kp12", state, STATE_BITS, permutation_body)
}

/// Number of permutations for a fresh nonempty squeeze after this absorption.
pub fn permutation_count(cursor: usize, message_bytes: usize, out_bytes: usize) -> usize {
    assert!(cursor < RATE_BYTES, "absorbing cursor must be in 0..168");
    assert!(out_bytes > 0, "this component requires a nonempty squeeze");
    cursor.checked_add(message_bytes).expect("message length overflow") / RATE_BYTES
        + out_bytes.div_ceil(RATE_BYTES)
}

/// Absorb message bits into a retained absorbing state and return XOF bits.
///
/// Every byte is represented by eight least-significant-bit-first wires.
/// The 25 lanes use x+5*y order, with 64 little-endian bits per lane. `cursor`
/// identifies the next byte in the 168-byte rate and is a public compilation
/// parameter. The usual WHIR call uses `out_bytes == CHALLENGE_BYTES`.
pub fn absorb_and_squeeze<C: CircuitContext>(
    c: &mut C,
    state: &[W],
    cursor: usize,
    message: &[W],
    out_bytes: usize,
) -> Vec<W> {
    assert_eq!(state.len(), STATE_BITS);
    assert_eq!(message.len() % 8, 0, "message must contain whole bytes");
    let _ = permutation_count(cursor, message.len() / 8, out_bytes);
    let output_bits = out_bytes.checked_mul(8).expect("output length overflow");
    let mut state = state.to_vec();
    let mut position = cursor;
    for byte in message.chunks_exact(8) {
        for (bit, &wire) in byte.iter().enumerate() {
            let index = position * 8 + bit;
            state[index] = g::xor(c, state[index], wire);
        }
        position += 1;
        if position == RATE_BYTES {
            state = keccak_p1600_12(c, &state);
            position = 0;
        }
    }

    // TurboSHAKE's suffix and final rate bit can occupy the same byte.
    for bit in 0..8 {
        if (DOMAIN >> bit) & 1 != 0 {
            let index = position * 8 + bit;
            state[index] = g::not(c, state[index]);
        }
    }
    let last = RATE_BYTES * 8 - 1;
    state[last] = g::not(c, state[last]);

    let mut output = Vec::with_capacity(output_bits);
    while output.len() < output_bits {
        state = keccak_p1600_12(c, &state);
        let take = (output_bits - output.len()).min(RATE_BYTES * 8);
        output.extend_from_slice(&state[..take]);
    }
    output
}

/// Native reference using the exact pinned RustCrypto permutation and cursor.
/// This exposes the retained absorbing state for prefix conformance fixtures.
pub fn native_absorbing_state(prefix: &[u8]) -> ([u8; 200], usize) {
    let mut state = [0u64; 25];
    let mut cursor = sponge_cursor::SpongeCursor::<RATE_BYTES>::default();
    keccak::Keccak::new().with_p1600::<12>(|permutation| {
        cursor.absorb_u64_le(&mut state, permutation, prefix);
    });
    let bytes = std::array::from_fn(|i| (state[i / 8] >> (8 * (i % 8))) as u8);
    (bytes, cursor.pos())
}

/// Independent native absorption/squeeze for arbitrary incoming state/cursor.
/// Padding follows turboshake 0.7.1; block handling follows sponge-cursor 0.1.0.
pub fn native_absorb_and_squeeze(
    incoming: &[u8],
    cursor: usize,
    message: &[u8],
    out_bytes: usize,
) -> Vec<u8> {
    assert_eq!(incoming.len(), STATE_BITS / 8, "state must contain 200 bytes");
    let _ = permutation_count(cursor, message.len(), out_bytes);
    let mut state: [u64; 25] = std::array::from_fn(|i| {
        u64::from_le_bytes(incoming[8 * i..8 * (i + 1)].try_into().unwrap())
    });
    let mut position = sponge_cursor::SpongeCursor::<RATE_BYTES>::new(cursor as u8)
        .expect("validated absorbing cursor");
    let mut output = vec![0u8; out_bytes];
    keccak::Keccak::new().with_p1600::<12>(|permutation| {
        position.absorb_u64_le(&mut state, permutation, message);
        let offset = position.pos();
        state[offset / 8] ^= u64::from(DOMAIN) << (8 * (offset % 8));
        state[RATE_BYTES / 8 - 1] ^= 1u64 << 63;
        let mut reader = sponge_cursor::SpongeCursor::<RATE_BYTES>::default();
        reader.squeeze_read_u64_le(&mut state, permutation, &mut output);
    });
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::{bits_le, bytes_le, execute, Counter};

    fn arbitrary_state() -> [u8; 200] {
        let lanes: [u64; 25] = std::array::from_fn(|i| {
            (i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left((7 * i) as u32)
        });
        std::array::from_fn(|i| (lanes[i / 8] >> (8 * (i % 8))) as u8)
    }

    fn check_circuit(state: &[u8], cursor: usize, message: &[u8], output_bytes: usize) {
        let expected = native_absorb_and_squeeze(state, cursor, message, output_bytes);
        let mut inputs = bits_le(state);
        inputs.extend(bits_le(message));
        let (actual, emitted) = execute(inputs.clone(), |ctx, wires| {
            absorb_and_squeeze(ctx, &wires[..STATE_BITS], cursor, &wires[STATE_BITS..], output_bytes)
        });
        assert_eq!(bytes_le(&actual), expected);
        let mut counter = Counter::new();
        let wires = counter.inputs(inputs.len());
        let _ = absorb_and_squeeze(&mut counter, &wires[..STATE_BITS], cursor,
            &wires[STATE_BITS..], output_bytes);
        assert_eq!(counter.counts(), emitted);
        assert_eq!(emitted.nonfree,
            19_200 * permutation_count(cursor, message.len(), output_bytes) as u64);
    }

    #[test]
    fn circuit_matches_pinned_permutation_at_rate_boundaries() {
        let state = arbitrary_state();
        for (cursor, length, output) in [
            (0, 0, 120), (0, 167, 120), (0, 168, 120),
            (1, 167, 120), (167, 0, 120), (167, 1, 120),
            (167, 2, 120), (47, 121, 120), (47, 122, 120), (47, 169, 200),
        ] {
            let message: Vec<u8> = (0..length).map(|i| (i * 37 + 11) as u8).collect();
            check_circuit(&state, cursor, &message, output);
        }
    }

    fn tiny_dense_claims() -> Vec<u8> {
        // Two actual Covector encodings of dimension four, followed by two
        // extension-field targets. This is the complete upstream Claims frame.
        let mut form = 13u64.to_le_bytes().to_vec();
        form.extend_from_slice(b"whir/covector");
        form.extend_from_slice(&4u64.to_le_bytes());
        form.extend_from_slice(&[0; 4 * 24]);
        let mut claims = 2u64.to_le_bytes().to_vec();
        for _ in 0..2 {
            claims.extend_from_slice(&(form.len() as u64).to_le_bytes());
            claims.extend_from_slice(&form);
        }
        claims.extend_from_slice(&2u64.to_le_bytes());
        claims.extend_from_slice(&[0; 2 * 24]);
        assert_eq!(claims.len(), 138 + 48 * 4);
        claims
    }

    #[test]
    fn retained_state_matches_pinned_spongefish_after_outer_squeeze() {
        use spongefish::{DefaultHash, DuplexSpongeInit, DuplexSpongeInterface};
        use turboshake::digest::{ExtendableOutput, Update, XofReader};

        let session_id = [0x35u8; 32];
        let claims = tiny_dense_claims();
        for prefix_length in [0, 1, 47, 167, 168, 169] {
            let prefix: Vec<u8> = (0..prefix_length).map(|i| (29 * i + 7) as u8).collect();
            let mut sponge = DefaultHash::init(&session_id);
            sponge.absorb(&prefix);
            // Match the longest HF03 outer stream at d=16. This reader state
            // is discarded by the following nonempty Claims absorption.
            let mut outer = [0u8; 7_800];
            sponge.squeeze(&mut outer);
            sponge.absorb(&claims);
            let mut expected = [0u8; CHALLENGE_BYTES];
            sponge.squeeze(&mut expected);

            let mut full_prefix = session_id.to_vec();
            full_prefix.resize(RATE_BYTES, 0);
            full_prefix.extend_from_slice(&prefix);
            let (state, cursor) = native_absorbing_state(&full_prefix);
            assert_eq!(native_absorb_and_squeeze(&state, cursor, &claims, CHALLENGE_BYTES), expected);

            let mut native = turboshake::TurboShake128::default();
            native.update(&full_prefix);
            native.update(&claims);
            let mut raw = [0u8; CHALLENGE_BYTES];
            native.finalize_xof().read(&mut raw);
            assert_eq!(raw, expected);
        }
    }

    #[test]
    fn dynamic_framing_state_and_cursor_mutations_change_the_output() {
        let state = arbitrary_state();
        let claims = tiny_dense_claims();
        let expected = native_absorb_and_squeeze(&state, 47, &claims, CHALLENGE_BYTES);
        // Count, per-form length, tag, field coefficient, and final target.
        for index in [0, 8, 24, 45, claims.len() - 1] {
            let mut changed = claims.clone();
            changed[index] ^= 1;
            let actual = native_absorb_and_squeeze(&state, 47, &changed, CHALLENGE_BYTES);
            assert_ne!(actual, expected);
            check_circuit(&state, 47, &changed, CHALLENGE_BYTES);
        }
        let mut changed_state = state;
        changed_state[24 * 8] ^= 1;
        assert_ne!(native_absorb_and_squeeze(&changed_state, 47, &claims, CHALLENGE_BYTES), expected);
        check_circuit(&changed_state, 47, &claims, CHALLENGE_BYTES);
        assert_ne!(native_absorb_and_squeeze(&state, 48, &claims, CHALLENGE_BYTES), expected);
        check_circuit(&state, 48, &claims, CHALLENGE_BYTES);
    }

    #[test]
    fn constant_bytes_follow_the_same_folding_policy() {
        let state = arbitrary_state();
        let claims = tiny_dense_claims();
        let inputs = bits_le(&state);
        let (output, emitted) = execute(inputs.clone(), |ctx, wires| {
            absorb_and_squeeze(ctx, wires, 47, &g::const_bytes(&claims), CHALLENGE_BYTES)
        });
        assert_eq!(bytes_le(&output), native_absorb_and_squeeze(&state, 47, &claims, CHALLENGE_BYTES));
        let mut counter = Counter::new();
        let wires = counter.inputs(inputs.len());
        let _ = absorb_and_squeeze(&mut counter, &wires, 47, &g::const_bytes(&claims), CHALLENGE_BYTES);
        assert_eq!(counter.counts(), emitted);
        assert_eq!(emitted.nonfree, 19_200 * permutation_count(47, claims.len(), CHALLENGE_BYTES) as u64);
    }

    #[test]
    fn rejects_invalid_cursor_and_partial_bytes() {
        assert!(std::panic::catch_unwind(|| permutation_count(168, 1, 120)).is_err());
        assert!(std::panic::catch_unwind(|| permutation_count(0, 1, 0)).is_err());
        let mut counter = Counter::new();
        let state = counter.inputs(STATE_BITS);
        let partial = counter.inputs(7);
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            absorb_and_squeeze(&mut counter, &state, 0, &partial, 120)
        })).is_err());
    }
}
