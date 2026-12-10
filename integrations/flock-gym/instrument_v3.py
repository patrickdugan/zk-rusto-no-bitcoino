#!/usr/bin/env python3
"""Apply the interpolation experiment after the v2 counter patch."""
from pathlib import Path
import sys
from instrument import once, UPSTREAM
import subprocess

root = Path(sys.argv[1])
assert subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip() == UPSTREAM
target = root / "crates/flock-core/src/zerocheck/multilinear.rs"
s = target.read_text()
assert "PQGC_INTERPOLATION" not in s
s = once(s, '    lagrange_weights_on_coset(&PHI_8_TABLE[..ell], k_skip, z)', '''    if pqgc_enabled() { return pqgc_weights(k_skip, F128::ZERO, z); }
    lagrange_weights_on_coset(&PHI_8_TABLE[..ell], k_skip, z)''')
s = once(s, '    lagrange_weights_on_coset(&PHI_8_TABLE[ell..2 * ell], k_skip, z)', '''    if pqgc_enabled() { return pqgc_weights(k_skip, PHI_8_TABLE[ell], z); }
    lagrange_weights_on_coset(&PHI_8_TABLE[ell..2 * ell], k_skip, z)''')
s = once(s, '    let weights = lagrange_weights_lambda_naive(k_skip, z);\n    let mut acc = F128::ZERO;', '''    if pqgc_enabled() {
        assert!(2 * ell <= 256);
        return pqgc_eval(k_skip, PHI_8_TABLE[ell], z, values);
    }
    let weights = lagrange_weights_lambda_naive(k_skip, z);
    let mut acc = F128::ZERO;''')
s = once(s, '    match coset_weight_scale(nodes, k_skip + 1, z) {', '''    if pqgc_enabled() {
        return pqgc_linear(k_skip, z) * pqgc_eval(k_skip, PHI_8_TABLE[ell], z, values_on_lambda);
    }
    match coset_weight_scale(nodes, k_skip + 1, z) {''')
s += "\n" + Path(__file__).with_name("interpolation.rs").read_text()
target.write_text(s)
target = root / "crates/flock-prover/benches/verifier_hash_count.rs"
target.write_text(Path(__file__).with_name("native_profile_v3.rs").read_text())
print("four interpolation function hooks installed; default mode is baseline")
