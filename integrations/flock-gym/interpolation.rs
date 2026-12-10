// PQGC-01B: exact recursive interpolation on the pinned additive phi8 domains.
// Runtime multiplication by variable field elements occurs only at internal
// nodes. Linear maps are fixed XOR networks in the circuit model. This Rust
// reference applies those maps by iterating set bits (not a Boolean netlist).
pub static PQGC_INTERPOLATION: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn pqgc_vanish(mut z: F128, den: &[F128]) -> F128 {
    for &d in den {
        z = z * z + d * z;
    }
    z
}
fn pqgc_maps() -> &'static [[F128; 128]; 8] {
    static MAPS: OnceLock<[[F128; 128]; 8]> = OnceLock::new();
    MAPS.get_or_init(|| {
        let mut den = [F128::ZERO; 8];
        let mut columns = [[F128::ZERO; 128]; 8];
        for j in 0..8 {
            den[j] = pqgc_vanish(PHI_8_TABLE[1 << j], &den[..j]);
            assert!(!den[j].is_zero());
            let recip = den[j].inv();
            for i in 0..128 {
                let bit = if i < 64 { F128::new(1u64 << i, 0) }
                    else { F128::new(0, 1u64 << (i - 64)) };
                columns[j][i] = pqgc_vanish(bit, &den[..j]) * recip;
            }
        }
        columns
    })
}
pub fn pqgc_warm_interpolation() {
    let _ = pqgc_maps();
}
fn pqgc_linear(j: usize, z: F128) -> F128 {
    let cols = &pqgc_maps()[j];
    let mut result = F128::ZERO;
    for (offset, mut bits) in [(0usize, z.lo), (64usize, z.hi)] {
        while bits != 0 {
            result += cols[offset + bits.trailing_zeros() as usize];
            bits &= bits - 1;
        }
    }
    result
}
fn pqgc_fill(d: usize, a: F128, z: F128, w: F128, root: bool, out: &mut [F128]) {
    if d == 0 {
        out[0] = w;
        return;
    }
    let t = pqgc_linear(d - 1, z + a);
    let hi = if root { t } else { w * t };
    let (lo_out, hi_out) = out.split_at_mut(1 << (d - 1));
    pqgc_fill(d - 1, a, z, w + hi, false, lo_out);
    pqgc_fill(d - 1, a + PHI_8_TABLE[1 << (d - 1)], z, hi, false, hi_out);
}
fn pqgc_weights(d: usize, a: F128, z: F128) -> Vec<F128> {
    let mut out = vec![F128::ZERO; 1 << d];
    pqgc_fill(d, a, z, F128::ONE, true, &mut out);
    out
}
fn pqgc_eval(d: usize, a: F128, z: F128, values: &[F128]) -> F128 {
    if d == 0 { return values[0]; }
    let (lo, hi) = values.split_at(1 << (d - 1));
    let p0 = pqgc_eval(d - 1, a, z, lo);
    let p1 = pqgc_eval(d - 1, a + PHI_8_TABLE[1 << (d - 1)], z, hi);
    p0 + pqgc_linear(d - 1, z + a) * (p0 + p1)
}
fn pqgc_enabled() -> bool {
    PQGC_INTERPOLATION.load(std::sync::atomic::Ordering::Relaxed)
}
