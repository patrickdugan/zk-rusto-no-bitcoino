#!/usr/bin/env python3
"""Install Stage 1 (V45) read-only ring-switch capture on top of V44."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
UPSTREAM = "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
assert len(sys.argv) in (2, 3), "usage: instrument_v45_reference.py FLOCK_CHECKOUT [--after-v44]"
root = Path(sys.argv[1])
assert subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip() == UPSTREAM
if len(sys.argv) == 2:
    subprocess.run([sys.executable, str(HERE / "instrument_v44_reference.py"), str(root)], check=True)
else:
    assert sys.argv[2] == "--after-v44"


def once(text, old, new):
    assert text.count(old) == 1, (old, text.count(old))
    return text.replace(old, new)


p = root / "crates/flock-core/src/pcs/ring_switch.rs"
s = p.read_text()
assert "PQGC_V45_RING_ENABLE" not in s
a = s.index("pub fn verify_succinct_with_grinding<")
b = s.index("pub fn eval_rs_eq(", a)
seg = s[a:b]
seg = once(
    seg,
    """    let weights = build_claim_weights_from_skip(skip_weights, x_outer[0]);
    if claim_check(&weights, &proof.s_hat_v) != claim {
        return Err(RingSwitchError::ClaimMismatch);
    }""",
    """    let weights = build_claim_weights_from_skip(skip_weights, x_outer[0]);
    let pqgc_v45_claim_rhs = claim_check(&weights, &proof.s_hat_v);
    if pqgc_v45_claim_rhs != claim {
        #[cfg(feature = "hash-count")]
        if PQGC_V45_RING_ENABLE.load(std::sync::atomic::Ordering::Relaxed) {
            PQGC_V45_RING_SITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            PQGC_V45_RING_RECORDS.lock().unwrap().push(PqgcV45RingRecord {
                claim,
                skip_weights: skip_weights.to_vec(),
                x_outer_0: x_outer[0],
                s_hat_v: proof.s_hat_v.clone(),
                grinding_nonce: proof.grinding_nonce,
                weights,
                claim_rhs: pqgc_v45_claim_rhs,
                claim_ok: false,
                r_dprime: Vec::new(),
                eq_r_dprime: Vec::new(),
                s_hat_u: Vec::new(),
                sumcheck_claim: F128::ZERO,
            });
        }
        return Err(RingSwitchError::ClaimMismatch);
    }""",
)
seg = once(
    seg,
    """    Ok(RingSwitchVerifierOutput {
        sumcheck_claim,
        eq_r_dprime,
    })""",
    """    #[cfg(feature = "hash-count")]
    if PQGC_V45_RING_ENABLE.load(std::sync::atomic::Ordering::Relaxed) {
        PQGC_V45_RING_SITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        PQGC_V45_RING_RECORDS.lock().unwrap().push(PqgcV45RingRecord {
            claim,
            skip_weights: skip_weights.to_vec(),
            x_outer_0: x_outer[0],
            s_hat_v: proof.s_hat_v.clone(),
            grinding_nonce: proof.grinding_nonce,
            weights,
            claim_rhs: pqgc_v45_claim_rhs,
            claim_ok: true,
            r_dprime,
            eq_r_dprime: eq_r_dprime.clone(),
            s_hat_u,
            sumcheck_claim,
        });
    }
    Ok(RingSwitchVerifierOutput {
        sumcheck_claim,
        eq_r_dprime,
    })""",
)
p.write_text(s[:a] + seg + s[b:] + "\n" + (HERE / "ring_switch_capture_v45.rs").read_text())

bench_path = root / "crates/flock-prover/benches/verifier_hash_count.rs"
bench = bench_path.read_text()
bench = once(
    bench,
    "    pqgc_v44_matrix_cases(&setup, &dir);",
    """    pqgc_v44_matrix_cases(&setup, &dir);
    pqgc_v45_ring_switch_cases(&setup, &commitment, &proof, domain, &dir);""",
)
bench += "\n" + (HERE / "native_ring_switch_v45.rs").read_text()
bench_path.write_text(bench)
print("V45 Stage 1 read-only ring-switch capture and native harness installed")
