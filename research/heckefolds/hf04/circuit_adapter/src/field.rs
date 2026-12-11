//! Canonical Goldilocks arithmetic and the pinned WHIR cubic extension.
//!
//! `F` contains 64 little-endian bit wires representing an integer below
//! `P = 2^64 - 2^32 + 1`. Public inputs must pass `canonical_check`; arithmetic
//! returns canonical values when its operands satisfy that precondition.
//! `E = F[u]/(u^3 - 2)` stores coefficients in the order (1, u, u^2).
//!
//! Integer products use a carry-save bit heap followed by one ripple addition.
//! Reduction follows WHIR's pinned Goldilocks `reduce_direct` identities
//! `2^64 = 2^32 - 1` and `2^96 = -1` modulo P, then canonicalizes. These are
//! emitted Boolean gates, shared by both form representations. Named component
//! memoization preserves constants and input aliases through `gates::component`.

use garbled_snark_verifier::{CircuitContext, circuit::{FALSE_WIRE, TRUE_WIRE}};

use crate::gates::{self as g, W};

pub const P: u64 = 0xffff_ffff_0000_0001;
pub const EPSILON: u64 = 0xffff_ffff;
pub const BITS: usize = 64;
pub type F = [W; BITS];
pub type E = [F; 3];

/// A canonical compile-time constant; accidental noncanonical statements fail.
pub fn constant(value: u64) -> F {
    assert!(value < P, "Goldilocks constant must be canonical");
    g::const_bits(value as u128, BITS).try_into().unwrap()
}

/// Wiring only. The caller must check canonicality for incoming dynamic limbs.
pub fn from_bits(bits: &[W]) -> F {
    bits.try_into().expect("a Goldilocks limb has 64 bits")
}

pub fn as_constant(value: &F) -> Option<u64> {
    value.iter().enumerate().try_fold(0u64, |out, (i, &bit)| {
        if bit == FALSE_WIRE { Some(out) }
        else if bit == TRUE_WIRE { Some(out | (1u64 << i)) }
        else { None }
    })
}

fn joined(a: &F, b: &F) -> Vec<W> {
    a.iter().chain(b).copied().collect()
}

fn and_all<C: CircuitContext>(c: &mut C, bits: &[W]) -> W {
    bits.iter().fold(TRUE_WIRE, |acc, &bit| g::and(c, acc, bit))
}

fn or_all<C: CircuitContext>(c: &mut C, bits: &[W]) -> W {
    bits.iter().fold(FALSE_WIRE, |acc, &bit| g::or(c, acc, bit))
}

/// One iff the raw limb is below P. Since P = 0xffffffff00000001, failure
/// means that every high-half bit is one and at least one low-half bit is one.
pub fn canonical_check<C: CircuitContext>(c: &mut C, bits: &[W]) -> W {
    assert_eq!(bits.len(), BITS);
    g::component(c, *b"g64chk01", bits, 1, |ctx, w| {
        let top = and_all(ctx, &w[32..]);
        let bottom = or_all(ctx, &w[..32]);
        let ge = g::and(ctx, top, bottom);
        vec![g::not(ctx, ge)]
    })[0]
}

/// Reduce any raw 64-bit integer modulo P. At most one subtraction is needed.
/// This does not replace canonical input validation at an authenticated boundary.
pub fn canonicalize<C: CircuitContext>(c: &mut C, bits: &[W]) -> F {
    let raw = from_bits(bits);
    if let Some(value) = as_constant(&raw) { return constant(value % P); }
    from_bits(&g::component(c, *b"g64can01", bits, BITS, |ctx, w| {
        g::cond_sub_const(ctx, w, P as u128, BITS)
    }))
}

pub fn add<C: CircuitContext>(c: &mut C, a: &F, b: &F) -> F {
    match (as_constant(a), as_constant(b)) {
        (Some(x), Some(y)) => return constant(addp(x, y)),
        (Some(0), _) => return *b,
        (_, Some(0)) => return *a,
        _ => {}
    }
    if a == b { return double(c, a); }
    from_bits(&g::component(c, *b"g64add01", &joined(a, b), BITS, |ctx, w| {
        let (mut sum, carry) = g::add_c(ctx, &w[..BITS], &w[BITS..], FALSE_WIRE, BITS, true);
        sum.push(carry);
        // Canonical inputs give sum < 2P.
        g::cond_sub_const(ctx, &sum, P as u128, BITS + 1)[..BITS].to_vec()
    }))
}

pub fn double<C: CircuitContext>(c: &mut C, a: &F) -> F {
    if let Some(value) = as_constant(a) { return constant(addp(value, value)); }
    from_bits(&g::component(c, *b"g64dbl01", a, BITS, |ctx, w| {
        let shifted: Vec<W> = std::iter::once(FALSE_WIRE).chain(w.iter().copied()).collect();
        g::cond_sub_const(ctx, &shifted, P as u128, BITS + 1)[..BITS].to_vec()
    }))
}

pub fn sub<C: CircuitContext>(c: &mut C, a: &F, b: &F) -> F {
    if a == b { return constant(0); }
    match (as_constant(a), as_constant(b)) {
        (Some(x), Some(y)) => return constant(subp(x, y)),
        (_, Some(0)) => return *a,
        _ => {}
    }
    from_bits(&g::component(c, *b"g64sub01", &joined(a, b), BITS, |ctx, w| {
        let (difference, ge) = g::sub(ctx, &w[..BITS], &w[BITS..], BITS);
        let corrected = g::add(ctx, &difference, &g::const_bits(P as u128, BITS), BITS);
        (0..BITS).map(|i| g::mux(ctx, ge, corrected[i], difference[i])).collect()
    }))
}

pub fn neg<C: CircuitContext>(c: &mut C, a: &F) -> F { sub(c, &constant(0), a) }

fn push_nonzero(column: &mut Vec<W>, bit: W) {
    if bit != FALSE_WIRE { column.push(bit); }
}

/// Reduce a bit heap modulo 2^128. Every caller supplies an ordinary integer
/// product that fits in 128 bits, so discarding carry position 128 is exact.
fn compress_columns<C: CircuitContext>(c: &mut C, mut columns: Vec<Vec<W>>) -> Vec<W> {
    assert_eq!(columns.len(), 128);
    while columns.iter().any(|column| column.len() > 2) {
        let mut next = vec![Vec::new(); 128];
        for (i, column) in columns.iter().enumerate() {
            let mut chunks = column.chunks_exact(3);
            for triple in &mut chunks {
                let (sum, carry) = g::full_adder(c, triple[0], triple[1], triple[2]);
                push_nonzero(&mut next[i], sum);
                if i + 1 < 128 { push_nonzero(&mut next[i + 1], carry); }
            }
            for &bit in chunks.remainder() { push_nonzero(&mut next[i], bit); }
        }
        columns = next;
    }
    let low: Vec<W> = columns.iter().map(|v| v.first().copied().unwrap_or(FALSE_WIRE)).collect();
    let high: Vec<W> = columns.iter().map(|v| v.get(1).copied().unwrap_or(FALSE_WIRE)).collect();
    g::add(c, &low, &high, 128)
}

fn raw_product<C: CircuitContext>(c: &mut C, a: &F, b: &F) -> Vec<W> {
    let mut columns = vec![Vec::new(); 128];
    for (i, &left) in a.iter().enumerate() {
        for (j, &right) in b.iter().enumerate() {
            let bit = g::and(c, left, right);
            push_nonzero(&mut columns[i + j], bit);
        }
    }
    compress_columns(c, columns)
}

fn raw_square<C: CircuitContext>(c: &mut C, a: &F) -> Vec<W> {
    let mut columns = vec![Vec::new(); 128];
    for (i, &bit) in a.iter().enumerate() {
        // a_i^2 = a_i; each off-diagonal product appears twice.
        push_nonzero(&mut columns[2 * i], bit);
        for (j, &other) in a.iter().enumerate().skip(i + 1) {
            let product = g::and(c, bit, other);
            push_nonzero(&mut columns[i + j + 1], product);
        }
    }
    compress_columns(c, columns)
}

fn raw_constant_product<C: CircuitContext>(c: &mut C, a: &F, value: u64) -> Vec<W> {
    let mut columns = vec![Vec::new(); 128];
    for j in 0..BITS {
        if value >> j & 1 != 0 {
            for (i, &bit) in a.iter().enumerate() { push_nonzero(&mut columns[i + j], bit); }
        }
    }
    compress_columns(c, columns)
}

/// Canonical reduction of any 128-bit unsigned integer, including values beyond
/// the product range of canonical limbs.
pub fn reduce128<C: CircuitContext>(c: &mut C, bits: &[W]) -> F {
    assert_eq!(bits.len(), 128);
    from_bits(&g::component(c, *b"g64red01", bits, BITS, |ctx, w| {
        let hi_hi: Vec<W> = w[96..].iter().copied().chain(std::iter::repeat_n(FALSE_WIRE, 32)).collect();
        let (t0, no_borrow) = g::sub(ctx, &w[..64], &hi_hi, 64);
        let epsilon = g::const_bits(EPSILON as u128, 64);
        let (borrow_corrected, _) = g::sub(ctx, &t0, &epsilon, 64);
        // Borrow implies wrapped t0 >= P, making t0 - EPSILON safe.
        let t0: Vec<W> = (0..64).map(|i| g::mux(ctx, no_borrow, borrow_corrected[i], t0[i])).collect();
        let hi_lo: Vec<W> = w[64..96].iter().copied().chain(std::iter::repeat_n(FALSE_WIRE, 32)).collect();
        let hi_lo_shifted: Vec<W> = std::iter::repeat_n(FALSE_WIRE, 32).chain(w[64..96].iter().copied()).collect();
        let (t1, _) = g::sub(ctx, &hi_lo_shifted, &hi_lo, 64);
        let (sum, carry) = g::add_c(ctx, &t0, &t1, FALSE_WIRE, 64, true);
        let corrected = g::add(ctx, &sum, &epsilon, 64);
        // On carry, sum <= 2^64 - 2^33, so sum + EPSILON < P.
        let reduced: Vec<W> = (0..64).map(|i| g::mux(ctx, carry, sum[i], corrected[i])).collect();
        canonicalize(ctx, &reduced).to_vec()
    }))
}

pub fn mul<C: CircuitContext>(c: &mut C, a: &F, b: &F) -> F {
    match (as_constant(a), as_constant(b)) {
        (Some(x), Some(y)) => return constant(mulp(x, y)),
        (Some(k), _) => return mul_const(c, b, k),
        (_, Some(k)) => return mul_const(c, a, k),
        _ => {}
    }
    if a == b { return square(c, a); }
    from_bits(&g::component(c, *b"g64mul01", &joined(a, b), BITS, |ctx, w| {
        let raw = raw_product(ctx, &from_bits(&w[..64]), &from_bits(&w[64..]));
        reduce128(ctx, &raw).to_vec()
    }))
}

pub fn square<C: CircuitContext>(c: &mut C, a: &F) -> F {
    if let Some(value) = as_constant(a) { return constant(mulp(value, value)); }
    from_bits(&g::component(c, *b"g64sqr01", a, BITS, |ctx, w| {
        let raw = raw_square(ctx, &from_bits(w));
        reduce128(ctx, &raw).to_vec()
    }))
}

/// Constant multiplication uses the smaller Hamming-weight choice of k and P-k.
/// The same policy applies to every public matrix and every form representation.
pub fn mul_const<C: CircuitContext>(c: &mut C, a: &F, value: u64) -> F {
    assert!(value < P, "scalar must be canonical");
    if let Some(x) = as_constant(a) { return constant(mulp(x, value)); }
    match value {
        0 => return constant(0),
        1 => return *a,
        2 => return double(c, a),
        _ if value == P - 1 => return neg(c, a),
        _ if value == P - 2 => { let doubled = double(c, a); return neg(c, &doubled); }
        _ => {}
    }
    from_bits(&g::component(c, *b"g64con01", &joined(a, &constant(value)), BITS, |ctx, w| {
        let value = as_constant(&from_bits(&w[64..])).expect("component preserves scalar constants");
        let complement = P - value;
        let (scalar, negate) = if complement.count_ones() < value.count_ones() {
            (complement, true)
        } else { (value, false) };
        let raw = raw_constant_product(ctx, &from_bits(&w[..64]), scalar);
        let reduced = reduce128(ctx, &raw);
        if negate { neg(ctx, &reduced).to_vec() } else { reduced.to_vec() }
    }))
}

pub fn ext_const(value: [u64; 3]) -> E { value.map(constant) }

pub fn ext_from_bits(bits: &[W]) -> E {
    assert_eq!(bits.len(), 3 * BITS);
    std::array::from_fn(|i| from_bits(&bits[i * BITS..(i + 1) * BITS]))
}

pub fn ext_as_constant(value: &E) -> Option<[u64; 3]> {
    Some([as_constant(&value[0])?, as_constant(&value[1])?, as_constant(&value[2])?])
}

/// Canonical c0, c1, c2 as 24 little-endian bytes (LSB of each byte first).
/// This is wiring because every arithmetic output is already canonical.
pub fn ext_le_bits(value: &E) -> Vec<W> { value.iter().flatten().copied().collect() }

pub fn ext_add<C: CircuitContext>(c: &mut C, a: &E, b: &E) -> E {
    std::array::from_fn(|i| add(c, &a[i], &b[i]))
}

pub fn ext_sub<C: CircuitContext>(c: &mut C, a: &E, b: &E) -> E {
    std::array::from_fn(|i| sub(c, &a[i], &b[i]))
}

pub fn ext_neg<C: CircuitContext>(c: &mut C, a: &E) -> E {
    std::array::from_fn(|i| neg(c, &a[i]))
}

pub fn ext_scale<C: CircuitContext>(c: &mut C, a: &E, b: &F) -> E {
    std::array::from_fn(|i| mul(c, &a[i], b))
}

pub fn ext_scale_const<C: CircuitContext>(c: &mut C, a: &E, b: u64) -> E {
    std::array::from_fn(|i| mul_const(c, &a[i], b))
}

/// Six-product cubic multiplication. Multiplication by the nonresidue 2 uses
/// doubling. Embedded base-field operands take the three-coordinate scale path.
pub fn ext_mul<C: CircuitContext>(c: &mut C, a: &E, b: &E) -> E {
    if as_constant(&b[1]) == Some(0) && as_constant(&b[2]) == Some(0) {
        return ext_scale(c, a, &b[0]);
    }
    if as_constant(&a[1]) == Some(0) && as_constant(&a[2]) == Some(0) {
        return ext_scale(c, b, &a[0]);
    }
    let v0 = mul(c, &a[0], &b[0]);
    let v1 = mul(c, &a[1], &b[1]);
    let v2 = mul(c, &a[2], &b[2]);
    let a12 = add(c, &a[1], &a[2]);
    let b12 = add(c, &b[1], &b[2]);
    let m12 = mul(c, &a12, &b12);
    let t12 = sub(c, &m12, &v1);
    let t12 = sub(c, &t12, &v2);
    let twice_t12 = double(c, &t12);
    let c0 = add(c, &v0, &twice_t12);
    let a01 = add(c, &a[0], &a[1]);
    let b01 = add(c, &b[0], &b[1]);
    let m01 = mul(c, &a01, &b01);
    let t01 = sub(c, &m01, &v0);
    let t01 = sub(c, &t01, &v1);
    let twice_v2 = double(c, &v2);
    let c1 = add(c, &t01, &twice_v2);
    let a02 = add(c, &a[0], &a[2]);
    let b02 = add(c, &b[0], &b[2]);
    let m02 = mul(c, &a02, &b02);
    let t02 = sub(c, &m02, &v0);
    let t02 = sub(c, &t02, &v2);
    let c2 = add(c, &t02, &v1);
    [c0, c1, c2]
}

// Native references use u128 modular arithmetic and direct polynomial products.
// Their reduction and cubic algorithms are independent of the Boolean gadgets.
pub fn addp(a: u64, b: u64) -> u64 { ((a as u128 + b as u128) % P as u128) as u64 }
pub fn subp(a: u64, b: u64) -> u64 { (((a % P) as u128 + P as u128 - (b % P) as u128) % P as u128) as u64 }
pub fn mulp(a: u64, b: u64) -> u64 { ((a as u128 * b as u128) % P as u128) as u64 }
pub fn eadd(a: [u64; 3], b: [u64; 3]) -> [u64; 3] { std::array::from_fn(|i| addp(a[i], b[i])) }
pub fn esub(a: [u64; 3], b: [u64; 3]) -> [u64; 3] { std::array::from_fn(|i| subp(a[i], b[i])) }
pub fn escale(a: [u64; 3], b: u64) -> [u64; 3] { a.map(|x| mulp(x, b)) }
pub fn emul(a: [u64; 3], b: [u64; 3]) -> [u64; 3] {
    let mut coefficients = [0; 5];
    for i in 0..3 {
        for j in 0..3 { coefficients[i + j] = addp(coefficients[i + j], mulp(a[i], b[j])); }
    }
    [addp(coefficients[0], mulp(2, coefficients[3])),
     addp(coefficients[1], mulp(2, coefficients[4])), coefficients[2]]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::{bits_le, bytes_le, execute, Counter, GateCounts};

    fn input(values: &[u64]) -> Vec<bool> {
        bits_le(&values.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>())
    }

    fn decode(bits: &[bool]) -> Vec<u64> {
        assert_eq!(bits.len() % 64, 0);
        bytes_le(bits).chunks_exact(8).map(|b| u64::from_le_bytes(b.try_into().unwrap())).collect()
    }

    fn next(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    #[test]
    fn canonical_boundaries_and_serialization() {
        for value in [0, 1, EPSILON, P - 1, P, P + 1, u64::MAX] {
            let (out, _) = execute(input(&[value]), |c, w| {
                let value = canonicalize(c, w);
                let mut out = value.to_vec();
                out.push(canonical_check(c, w));
                out
            });
            assert_eq!(decode(&out[..64]), [value % P]);
            assert_eq!(out[64], value < P);
        }
        let value = [0x0102_0304_0506_0708, P - 1, 7];
        let (out, count) = execute(input(&value), |_, w| ext_le_bits(&ext_from_bits(w)));
        assert_eq!(bytes_le(&out), value.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>());
        assert_eq!(count, GateCounts::default());
    }

    #[test]
    fn base_arithmetic_boundary_cross_product() {
        let values = [0, 1, 2, EPSILON - 1, EPSILON, 1 << 32, 1 << 63, P - 2, P - 1];
        for &a in &values {
            for &b in &values {
                let (out, _) = execute(input(&[a, b]), |c, w| {
                    let a = from_bits(&w[..64]);
                    let b = from_bits(&w[64..]);
                    [add(c, &a, &b), sub(c, &a, &b), mul(c, &a, &b)]
                        .into_iter().flatten().collect()
                });
                assert_eq!(decode(&out), [addp(a, b), subp(a, b), mulp(a, b)], "a={a}, b={b}");
            }
        }
    }

    #[test]
    fn base_random_and_specialized_squares() {
        let mut seed = 0x6a09_e667_f3bc_c909;
        for _ in 0..32 {
            let a = next(&mut seed) % P;
            let b = next(&mut seed) % P;
            let (out, _) = execute(input(&[a, b]), |c, w| {
                let a = from_bits(&w[..64]);
                let b = from_bits(&w[64..]);
                [add(c, &a, &b), sub(c, &a, &b), mul(c, &a, &b), square(c, &a), double(c, &a)]
                    .into_iter().flatten().collect()
            });
            assert_eq!(decode(&out), [addp(a, b), subp(a, b), mulp(a, b), mulp(a, a), addp(a, a)]);
        }
    }

    #[test]
    fn reduction_handles_all_unsigned_128_bit_inputs() {
        let mut values = vec![0, 1, P as u128 - 1, P as u128, (P as u128).pow(2) - 1,
                              1u128 << 64, 1u128 << 96, u128::MAX];
        for lo in [0, 1, EPSILON as u128, P as u128, u64::MAX as u128] {
            for hi in [0, 1, EPSILON as u128, 1u128 << 32, u64::MAX as u128] {
                values.push(lo | (hi << 64));
            }
        }
        let mut seed = 0xbb67_ae85_84ca_a73b;
        for _ in 0..32 { values.push(next(&mut seed) as u128 | ((next(&mut seed) as u128) << 64)); }
        for value in values {
            let (out, _) = execute(bits_le(&value.to_le_bytes()), |c, w| reduce128(c, w).to_vec());
            assert_eq!(decode(&out), [(value % P as u128) as u64], "value={value}");
        }
    }

    #[test]
    fn constants_and_aliases_are_folded() {
        let value = P - 37;
        let (out, count) = execute(input(&[value]), |c, w| {
            let a = from_bits(w);
            [add(c, &a, &constant(0)), mul(c, &a, &constant(0)),
             mul(c, &a, &constant(1)), sub(c, &a, &a)]
                .into_iter().flatten().collect()
        });
        assert_eq!(decode(&out), [value, 0, value, 0]);
        assert_eq!(count, GateCounts::default());
        let constants = [0, 1, 2, 3, 7, EPSILON, 1 << 32, 0xdead_beef_0123_4567, P - 2, P - 1];
        for a in [0, 1, P / 2, P - 1] {
            for k in constants {
                let (out, _) = execute(input(&[a]), |c, w| mul_const(c, &from_bits(w), k).to_vec());
                assert_eq!(decode(&out), [mulp(a, k)], "a={a}, k={k}");
            }
        }
    }

    #[test]
    fn cubic_products_match_polynomial_reference() {
        let mut cases = vec![([0; 3], [0; 3]), ([1, 0, 0], [P - 1; 3]),
            ([0, 1, 0], [0, 0, 1]), ([P - 1; 3], [P - 1; 3]),
            ([EPSILON, P - 2, 1 << 32], [P - 1, 1 << 63, 2])];
        let mut seed = 0x3c6e_f372_fe94_f82b;
        for _ in 0..16 {
            cases.push((std::array::from_fn(|_| next(&mut seed) % P),
                        std::array::from_fn(|_| next(&mut seed) % P)));
        }
        for (a, b) in cases {
            let values: Vec<_> = a.into_iter().chain(b).collect();
            let (out, _) = execute(input(&values), |c, w| {
                let a = ext_from_bits(&w[..192]);
                let b = ext_from_bits(&w[192..]);
                [ext_add(c, &a, &b), ext_sub(c, &a, &b), ext_mul(c, &a, &b)]
                    .into_iter().flat_map(|value| ext_le_bits(&value)).collect()
            });
            let expected: Vec<_> = eadd(a, b).into_iter().chain(esub(a, b)).chain(emul(a, b)).collect();
            assert_eq!(decode(&out), expected);
        }
        assert_eq!(emul([0, 1, 0], [0, 0, 1]), [2, 0, 0]);
    }

    #[test]
    fn embedded_base_scaling_and_constant_cubic_values() {
        let a = [P - 1, 0x0123_4567_89ab_cdef, EPSILON];
        for k in [0, 1, 2, 7, P - 1] {
            let (out, _) = execute(input(&a), |c, w| {
                let value = ext_mul(c, &ext_from_bits(w), &ext_const([k, 0, 0]));
                ext_le_bits(&value)
            });
            assert_eq!(decode(&out), escale(a, k));
        }
        let a = ext_const([P - 1, 17, EPSILON]);
        let b = ext_const([3, P - 2, 9]);
        let (out, count) = execute(Vec::new(), |c, _| ext_le_bits(&ext_mul(c, &a, &b)));
        assert_eq!(decode(&out), emul([P - 1, 17, EPSILON], [3, P - 2, 9]));
        assert_eq!(count, GateCounts::default());
    }

    #[test]
    fn counted_components_match_emitted_execution() {
        let build = |c: &mut Counter, w: &[W]| {
            let a = from_bits(&w[..64]);
            let b = from_bits(&w[64..]);
            let repeated = [mul(c, &a, &b), mul(c, &a, &b), square(c, &a),
                mul_const(c, &a, 0x1234_5678), mul_const(c, &b, 0x1234_5678)];
            repeated.into_iter().flatten().collect::<Vec<_>>()
        };
        let mut counter = Counter::new();
        let inputs = counter.inputs(128);
        let _ = build(&mut counter, &inputs);
        let (_, actual) = execute(input(&[P - 3, EPSILON]), |c, w| {
            let a = from_bits(&w[..64]);
            let b = from_bits(&w[64..]);
            [mul(c, &a, &b), mul(c, &a, &b), square(c, &a),
                mul_const(c, &a, 0x1234_5678), mul_const(c, &b, 0x1234_5678)]
                .into_iter().flatten().collect()
        });
        assert_eq!(counter.counts(), actual);
        assert!(actual.nonfree > 0);
        assert!(counter.calls > counter.template_count() as u64);
    }
}
