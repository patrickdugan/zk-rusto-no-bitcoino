#!/usr/bin/env python3
"""Capture the pinned union lincheck and its real matrix discharge after V42."""
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1])
assert subprocess.check_output(
    ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
).strip() == "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
subprocess.run(
    [sys.executable, str(Path(__file__).with_name("instrument_v42_reference.py")), str(root)],
    check=True,
)


def once(s, old, new):
    assert s.count(old) == 1, (old, s.count(old))
    return s.replace(old, new)


p = root / "crates/flock-core/src/lincheck/union.rs"
s = p.read_text()
a = s.index("pub fn verify_union_deferred_with_grinding<Ch: Challenger>(")
b = s.index("\n#[cfg(test)]", a)
seg = s[a:b]
seg = once(seg, '    challenger.observe_label(b"flock-lincheck-v0");', '''    #[cfg(feature="hash-count")]
    let mut pqgc_v43 = if crate::lincheck::PQGC_V43_ENABLE.load(std::sync::atomic::Ordering::Relaxed) {
        assert_eq!((union.m_bool(), nu, col_vars, k_skip, inner_rest_len, n_skip), (22, 8, 14, 6, 8, 64));
        assert_eq!(crate::lincheck::PQGC_V43_SITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed), 0);
        assert!(crate::lincheck::PQGC_V43_RECORD.lock().unwrap().is_none());
        Some(crate::lincheck::PqgcV43Capture::new(union, circuits, x_ab, v_a, v_b, proof))
    } else { None };
    challenger.observe_label(b"flock-lincheck-v0");''')
seg = once(seg, "    let mut target = alpha * v_a + v_b;", '''    let mut target = alpha * v_a + v_b;
    #[cfg(feature="hash-count")]
    if let Some(record) = &mut pqgc_v43 {
        assert!(eta.is_none());
        record.alpha = alpha;
        record.unpin_target = target;
    }''')
seg = once(seg, "    let mut running = target;", '''    let mut running = target;
    #[cfg(feature="hash-count")]
    if let Some(record) = &mut pqgc_v43 {
        assert_eq!((betas.len(), pin_evals.len()), (1, 1));
        record.beta = betas[0].expect("fixed constant pin beta");
        record.pin_eval = pin_evals[0].expect("fixed count prefix");
        assert_eq!(record.pin_eval, F128::ONE);
        record.target = target;
        record.running_claims.push(running);
    }''')
seg = once(seg, "        running = einf * r * r + c1 * r + e0;", '''        running = einf * r * r + c1 * r + e0;
        #[cfg(feature="hash-count")]
        if let Some(record) = &mut pqgc_v43 {
            assert!(record.round_rhos.len() < 8);
            record.round_e0s.push(e0);
            record.round_c1s.push(c1);
            record.round_rhos.push(r);
            record.running_claims.push(running);
        }''')
seg = once(seg, '''    Ok((
        LincheckClaim {
            r_inner_skip,
            r_inner_rest: rr,
            w,
        },
        assertion,
    ))''', '''    let pqgc_v43_claim = LincheckClaim {
        r_inner_skip,
        r_inner_rest: rr,
        w,
    };
    #[cfg(feature="hash-count")]
    if let Some(mut record) = pqgc_v43 {
        record.lambda = lambda;
        record.claim = Some(pqgc_v43_claim.clone());
        record.assertion = Some(assertion.clone());
        let mut captured = crate::lincheck::PQGC_V43_RECORD.lock().unwrap();
        assert!(captured.is_none());
        *captured = Some(record);
    }
    Ok((pqgc_v43_claim, assertion))''')
s = s[:a] + seg + s[b:]
s = once(s, '''        let comb_partial = union_comb_partial(registry, &combs, &self.rr, k_skip);
        if self.target != inner_product(&comb_partial, &self.z_partial) {''', '''        let comb_partial = union_comb_partial(registry, &combs, &self.rr, k_skip);
        let pqgc_v43_rhs = inner_product(&comb_partial, &self.z_partial);
        #[cfg(feature="hash-count")]
        if crate::lincheck::PQGC_V43_ENABLE.load(std::sync::atomic::Ordering::Relaxed) {
            assert_eq!(crate::lincheck::PQGC_V43_MATRIX_SITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed), 0);
            let mut captured = crate::lincheck::PQGC_V43_RECORD.lock().unwrap();
            let record = captured.as_mut().expect("lincheck precedes real matrix check");
            assert_eq!(record.assertion.as_ref().unwrap(), self);
            assert_eq!(comb_partial.len(), 64);
            record.matrix_comb_partial = comb_partial.clone();
            record.matrix_rhs = pqgc_v43_rhs;
            record.matrix_check = Some(self.target == pqgc_v43_rhs);
        }
        if self.target != pqgc_v43_rhs {''')
p.write_text(s)

p = root / "crates/flock-core/src/lincheck.rs"
p.write_text(p.read_text() + "\n" + Path(__file__).with_name("lincheck_capture_v43.rs").read_text())

p = root / "crates/flock-core/src/verifier.rs"
s = p.read_text()
s = once(s, '''                Some(R1csClaim {
                    ab: ZClaim {
                        point: union.ab_claim_point(
                            lc_claim.r_inner_skip,
                            &lc_claim.r_inner_rest,
                            &x_ab.x_outer,
                        ),
                        value: lc_claim.w,
                    },
                    c: ZClaim {
                        point: union.c_claim_point(z_skip, &r_rest),
                        value: c_eval,
                    },
                })''', '''                let pqgc_v43_outgoing = R1csClaim {
                    ab: ZClaim {
                        point: union.ab_claim_point(
                            lc_claim.r_inner_skip,
                            &lc_claim.r_inner_rest,
                            &x_ab.x_outer,
                        ),
                        value: lc_claim.w,
                    },
                    c: ZClaim {
                        point: union.c_claim_point(z_skip, &r_rest),
                        value: c_eval,
                    },
                };
                #[cfg(feature="hash-count")]
                crate::lincheck::pqgc_v43_outgoing(&pqgc_v43_outgoing);
                Some(pqgc_v43_outgoing)''')
p.write_text(s)

p = root / "crates/flock-core/src/pcs.rs"
s = p.read_text()
a = s.index("fn verify_batch_merged_core<")
b = s.index("/// The affine inner open's verifier:", a)
seg = s[a:b]
seg = once(seg, '    challenger.observe_label(b"flock-merged-open-v1");', '''    #[cfg(feature="hash-count")]
    crate::lincheck::pqgc_v43_ring_intake(claims, z_skips, x_outers, zeroed_cols, n_pd, n_log);
    challenger.observe_label(b"flock-merged-open-v1");''')
p.write_text(s[:a] + seg + s[b:])
(root / "crates/flock-prover/benches/verifier_hash_count.rs").write_text(
    Path(__file__).with_name("native_lincheck_v43.rs").read_text()
)
print("V43 pinned union lincheck and real matrix endpoint capture installed")
