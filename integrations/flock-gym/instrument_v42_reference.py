#!/usr/bin/env python3
"""Capture the pinned Phi8 zerocheck arithmetic alongside V41 transcript aliases."""
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1])
assert subprocess.check_output(
    ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
).strip() == "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
subprocess.run(
    [sys.executable, str(Path(__file__).with_name("instrument_v41_reference.py")), str(root)],
    check=True,
)


def once(s, old, new):
    assert s.count(old) == 1, (old, s.count(old))
    return s.replace(old, new)


p = root / "crates/flock-core/src/zerocheck.rs"
s = p.read_text()
a = s.index("pub fn verify_with_grinding<C: Challenger>(")
b = s.index("\n#[cfg(test)]", a)
seg = s[a:b]
seg = once(seg, '    challenger.observe_label(b"flock-zerocheck-v0");', '''    #[cfg(feature="hash-count")]
    let mut pqgc_v42 = if PQGC_V42_ENABLE.load(std::sync::atomic::Ordering::Relaxed) {
        assert_eq!((m, k_skip, N_INNER, n_mlv), (22, 6, 7, 16));
        assert_eq!(PQGC_V42_SITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed), 0);
        assert!(PQGC_V42_RECORD.lock().unwrap().is_none());
        Some(PqgcV42Capture::new(proof))
    } else { None };
    challenger.observe_label(b"flock-zerocheck-v0");''')
seg = once(seg, "    r[k_skip + N_INNER..].copy_from_slice(&r_outer);", '''    r[k_skip + N_INNER..].copy_from_slice(&r_outer);
    #[cfg(feature="hash-count")]
    if let Some(record) = &mut pqgc_v42 {
        record.r_skip = r_skip.clone();
        record.r_outer = r_outer.clone();
        record.r_all = r.clone();
    }''')
seg = once(seg, "    let computed_c_eval = interpolate_at_z_on_lambda(&proof.round1_c, k_skip, z);", '''    let computed_c_eval = interpolate_at_z_on_lambda(&proof.round1_c, k_skip, z);
    #[cfg(feature="hash-count")]
    if let Some(record) = &mut pqgc_v42 {
        record.z = z;
        record.computed_c = computed_c_eval;
    }''')
seg = once(seg, "    let mut c_running = combined_at_z + computed_c_eval;", '''    let mut c_running = combined_at_z + computed_c_eval;
    #[cfg(feature="hash-count")]
    if let Some(record) = &mut pqgc_v42 {
        record.combined_at_z = combined_at_z;
        record.running_claims.push(c_running);
    }''')
seg = once(seg, "        let g0 = (c_running + r_eq * g1) * one_plus_r_eq.inv();", '''        let pqgc_v42_numerator = c_running + r_eq * g1;
        let pqgc_v42_inverse = one_plus_r_eq.inv();
        let g0 = pqgc_v42_numerator * pqgc_v42_inverse;''')
seg = once(seg, "        c_running = g0 * one_plus_rho + g1 * rho + g_inf * rho * one_plus_rho;", '''        c_running = g0 * one_plus_rho + g1 * rho + g_inf * rho * one_plus_rho;
        #[cfg(feature="hash-count")]
        if let Some(record) = &mut pqgc_v42 {
            assert!(record.g0s.len() < 16);
            record.g0s.push(g0);
            record.round_inverses.push(pqgc_v42_inverse);
            record.round_rhos.push(rho);
            record.running_claims.push(c_running);
        }''')
seg = once(seg, "    let expected_final = proof.final_a_eval * proof.final_b_eval;", '''    let expected_final = proof.final_a_eval * proof.final_b_eval;
    #[cfg(feature="hash-count")]
    if let Some(record) = &mut pqgc_v42 { record.final_product = expected_final; }''')
seg = once(seg, '''    Ok(ZerocheckClaim {
        z,
        mlv_challenges: mlv_rhos,
        r_rest,
        a_eval: proof.final_a_eval,
        b_eval: proof.final_b_eval,
        c_eval: proof.final_c_eval,
    })''', '''    let pqgc_v42_claim = ZerocheckClaim {
        z,
        mlv_challenges: mlv_rhos,
        r_rest,
        a_eval: proof.final_a_eval,
        b_eval: proof.final_b_eval,
        c_eval: proof.final_c_eval,
    };
    #[cfg(feature="hash-count")]
    if let Some(mut record) = pqgc_v42 {
        record.claim = Some(pqgc_v42_claim.clone());
        let mut captured = PQGC_V42_RECORD.lock().unwrap();
        assert!(captured.is_none());
        *captured = Some(record);
    }
    Ok(pqgc_v42_claim)''')
p.write_text(s[:a] + seg + s[b:] + "\n" + Path(__file__).with_name("zerocheck_capture_v42.rs").read_text())
(root / "crates/flock-prover/benches/verifier_hash_count.rs").write_text(
    Path(__file__).with_name("native_zerocheck_v42.rs").read_text()
)
print("V42 pinned Phi8 zerocheck arithmetic capture installed")
