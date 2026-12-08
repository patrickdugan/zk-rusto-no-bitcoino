#!/usr/bin/env python3
"""Guarded characteristic-two butterfly experiment and explicit linear-op tags."""
from pathlib import Path
from instrument import once, UPSTREAM
import sys, subprocess

root = Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip() == UPSTREAM

p = root / "crates/flock-multilinear/src/lib.rs"
s = p.read_text()
s = once(s, "/// Maps point coordinates", """pub static PQGC_EQ_BUTTERFLY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
pub fn pqgc_eq_enabled() -> bool {
    PQGC_EQ_BUTTERFLY.load(std::sync::atomic::Ordering::Relaxed)
}

/// Maps point coordinates""")
s = once(s, "    let mut yielded = 0usize;", """    let mut yielded = 0usize;
    let butterfly = pqgc_eq_enabled();""")
old = """                high.write(value * coordinate);
                low.write(value * zero_weight);"""
new = """                let hi = value * coordinate;
                high.write(hi);
                low.write(if butterfly { value + hi } else { value * zero_weight });"""
assert s.count(old) == 2
p.write_text(s.replace(old,new))

p = root / "crates/flock-core/src/lincheck.rs"
s = p.read_text()
s = once(s, "    let eq_rest = build_eq_table(x_inner_rest);\n    let total = skip_weights.len() * eq_rest.len();", """    if flock_multilinear::pqgc_eq_enabled() {
        let mut out = skip_weights.to_vec();
        for &r in x_inner_rest {
            let n = out.len();
            out.reserve(n);
            for i in 0..n {
                let hi = out[i] * r;
                out[i] += hi;
                out.push(hi);
            }
        }
        return out;
    }
    let eq_rest = build_eq_table(x_inner_rest);
    let total = skip_weights.len() * eq_rest.len();""")
p.write_text(s)
p = root / "crates/flock-core/src/lincheck/union.rs"
s = p.read_text()
s = once(s, "    let eq = build_eq_table(rr);\n    let mut out = Vec::with_capacity(n_skip * eq.len());", """    if flock_multilinear::pqgc_eq_enabled() {
        return build_quirky_eq_table_from_weights(z_partial, rr);
    }
    let eq = build_eq_table(rr);
    let mut out = Vec::with_capacity(n_skip * eq.len());""")
s = once(s, "            let s = p_t * e;\n            let block", """            let s = if flock_multilinear::pqgc_eq_enabled() && rr.len() == inner { e } else { p_t * e };
            let block""")
p.write_text(s)

p = root / "crates/flock-field/src/gf2_128.rs"
s = p.read_text()
s = once(s, "pub mod op_count {\n", """pub mod op_count {
    pub static PQGC_FIXED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_SQUARE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_PIOP_END: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_MATRIX_END: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_COEFF_START: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_COEFF_END: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_ASSIST_END: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
""")
p.write_text(s)
p = root / "crates/flock-core/src/pcs/ring_switch.rs"
s = p.read_text()
s = once(s, "    let eq_lo = F128::ONE + x_outer_0; // eq(x_outer_0, 0)", """    if flock_multilinear::pqgc_eq_enabled() {
        return crate::lincheck::build_quirky_eq_table_from_weights(skip_weights, &[x_outer_0]);
    }
    let eq_lo = F128::ONE + x_outer_0; // eq(x_outer_0, 0)""")
s = once(s, "                acc += minv[j * 128 + t] * p;", """                // minv is the universal field-basis inverse, independent of the proof.
                #[cfg(feature = "mul-count")]
                crate::field::gf2_128::op_count::PQGC_FIXED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                acc += minv[j * 128 + t] * p;""")
p.write_text(s)

p = root / "crates/flock-core/src/pcs/jagged.rs"
s = p.read_text()
helper = """fn pqgc_marked_square(x: F128) -> F128 {
    #[cfg(feature = "mul-count")]
    crate::field::gf2_128::op_count::PQGC_SQUARE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    x * x
}

"""
s = once(s, "fn frobenius_statements(", helper+"fn frobenius_statements(")
assert s.count("*x = *x * *x;") == 2
s = s.replace("*x = *x * *x;", "*x = pqgc_marked_square(*x);")
s = once(s, "            let mut x = v;\n            for _ in 0..j {\n                x = x * x;", """            let mut x = v;
            for _ in 0..j {
                x = pqgc_marked_square(x);""")
s = once(s, "    g0 + (g_one + g0 + g_inf) * r + g_inf * (r * r)", "    g0 + (g_one + g0 + g_inf) * r + g_inf * pqgc_marked_square(r)")
p.write_text(s)

def stage(name):
    return f'''    #[cfg(feature = "mul-count")]
    crate::field::gf2_128::op_count::{name}.store(
        crate::field::gf2_128::op_count::snapshot().native_muls,
        std::sync::atomic::Ordering::Relaxed);
'''
p = root / "crates/flock-core/src/verifier.rs"
s = p.read_text()
a = s.index("pub fn verify_ligerito_union_mixed_class<")
b = s.index("/// [`verify_ligerito_union_mixed_class`] with",a)
segment = s[a:b]
segment = once(segment, "    // Both classes' matrix work comes back", stage("PQGC_PIOP_END")+"    // Both classes' matrix work comes back")
segment = once(segment, "    // Same construction as the boolean-only merged verifier", stage("PQGC_MATRIX_END")+"    // Same construction as the boolean-only merged verifier")
p.write_text(s[:a]+segment+s[b:])
p = root / "crates/flock-core/src/pcs.rs"
s = p.read_text()
a=s.index("fn verify_batch_merged_core<")
b=s.index("/// The affine inner open",a)
segment=s[a:b]
segment=once(segment,"    let coeffs: Vec<Vec<F128>> = rs_outputs",stage("PQGC_COEFF_START")+"    let coeffs: Vec<Vec<F128>> = rs_outputs")
segment=once(segment,"    let fclaims: Vec<FrobeniusClaim<'_>> = x_outers",stage("PQGC_COEFF_END")+"    let fclaims: Vec<FrobeniusClaim<'_>> = x_outers")
segment=once(segment,"    let t = Instant::now();\n    match (&proof.inner",stage("PQGC_ASSIST_END")+"    let t = Instant::now();\n    match (&proof.inner")
p.write_text(s[:a]+segment+s[b:])
p=root/"crates/flock-prover/benches/verifier_hash_count.rs"
p.write_text(Path(__file__).with_name("native_profile_v4.rs").read_text())
print("v4 guarded butterfly and stage instrumentation installed")
