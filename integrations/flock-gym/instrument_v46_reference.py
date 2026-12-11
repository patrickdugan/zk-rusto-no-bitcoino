#!/usr/bin/env python3
"""Install Stage 2 (V46) read-only merged/multipoint/anchor capture on top of V45."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
UPSTREAM = "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
assert len(sys.argv) in (2, 3), "usage: instrument_v46_reference.py FLOCK_CHECKOUT [--after-v45]"
root = Path(sys.argv[1])
assert subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip() == UPSTREAM
if len(sys.argv) == 2:
    subprocess.run([sys.executable, str(HERE / "instrument_v45_reference.py"), str(root)], check=True)
else:
    assert sys.argv[2] == "--after-v45"


def once(text, old, new):
    assert text.count(old) == 1, (old, text.count(old))
    return text.replace(old, new)


# 1. Instrument jagged.rs (verify_frobenius_assist_core & verify_multipoint_twisted_core)
p = root / "crates/flock-core/src/pcs/jagged.rs"
s = p.read_text()
assert "PQGC_V46_MA_ENABLE" not in s

a = s.index("fn verify_frobenius_assist_core<")
b = s.index("pub fn prove_with_assist<", a)
seg = s[a:b]
seg = once(
    seg,
    "    let expect = parts.iter().fold(F128::ZERO, |a, &(c, _)| a + c);",
    """    let expect = parts.iter().fold(F128::ZERO, |a, &(c, _)| a + c);
    #[cfg(feature = "hash-count")]
    if PQGC_V46_MA_ENABLE.load(std::sync::atomic::Ordering::Relaxed) {
        PQGC_V46_ANCHOR_SITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *PQGC_V46_ANCHOR_RECORD.lock().unwrap() = Some(PqgcV46AnchorRecord {
            anchor_v: proof.v,
            anchor_running: claim,
            sigma: sigma.clone(),
            eq_cols: eq_cols.clone(),
            anchor_expect: expect,
            anchor_ok: claim == expect,
            statement_count: sts.len(),
        });
    }""",
)
s = s[:a] + seg + s[b:]

a = s.index("fn verify_multipoint_twisted_core<")
b = s.index("pub(crate) fn fold_round_claim(", a)
seg = s[a:b]
seg = once(
    seg,
    "    let mut point = Vec::with_capacity(m);",
    """    #[cfg(feature = "hash-count")]
    let pqgc_v46_mp_target = running;
    let mut point = Vec::with_capacity(m);""",
)
seg = once(
    seg,
    """    let s_at = verify_frobenius_assist_core(
        params,
        &anchor_claims,
        &anchor_groups,
        &point,
        &proof.anchor,
        grinding.anchor_round_bits,
        challenger,
        defer.is_some().then_some(&mut assist_out),
    )?;
    if running != s_at {
        return None;
    }""",
    """    let s_at_opt = verify_frobenius_assist_core(
        params,
        &anchor_claims,
        &anchor_groups,
        &point,
        &proof.anchor,
        grinding.anchor_round_bits,
        challenger,
        defer.is_some().then_some(&mut assist_out),
    );
    #[cfg(feature = "hash-count")]
    if PQGC_V46_MA_ENABLE.load(std::sync::atomic::Ordering::Relaxed) {
        PQGC_V46_MP_SITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *PQGC_V46_MP_RECORD.lock().unwrap() = Some(PqgcV46MpRecord {
            assist_gamma: gamma,
            mp_target: pqgc_v46_mp_target,
            mp_running: running,
            point: point.clone(),
            g_at,
            anchor_c: anchor_coeffs.iter().map(|c| c[0]).collect(),
            s_at: s_at_opt,
            multipoint_ok: s_at_opt == Some(running),
            recombined_v: None,
        });
    }
    let s_at = s_at_opt?;
    if running != s_at {
        return None;
    }""",
)
seg = once(
    seg,
    "    Some(total)",
    """    #[cfg(feature = "hash-count")]
    if PQGC_V46_MA_ENABLE.load(std::sync::atomic::Ordering::Relaxed) {
        if let Some(rec) = PQGC_V46_MP_RECORD.lock().unwrap().as_mut() {
            rec.recombined_v = Some(total);
        }
    }
    Some(total)""",
)
s = s[:a] + seg + s[b:]
p.write_text(s + "\n" + (HERE / "merged_assist_capture_v46.rs").read_text())

# 2. Instrument pcs.rs (verify_batch_merged_core)
p = root / "crates/flock-core/src/pcs.rs"
s = p.read_text()
assert "PQGC_V46_MERGED_SITES" not in s
a = s.index("fn verify_batch_merged_core<")
b = s.index("fn verify_inner_affine<", a)
seg = s[a:b]
seg = once(
    seg,
    """    if running != proof.q_eval * v {
        return Err(PcsOpenError::VirtualOpen);
    }""",
    """    let pqgc_v46_merged_rhs = proof.q_eval * v;
    #[cfg(feature = "hash-count")]
    if jagged::PQGC_V46_MA_ENABLE.load(std::sync::atomic::Ordering::Relaxed) {
        jagged::PQGC_V46_MERGED_SITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *jagged::PQGC_V46_MERGED_RECORD.lock().unwrap() = Some(jagged::PqgcV46MergedRecord {
            merged_gammas: gammas.to_vec(),
            merged_target: target,
            merged_running: running,
            rho: rho.clone(),
            coeffs: coeffs.clone(),
            assist_v: v,
            q_eval: proof.q_eval,
            merged_rhs: pqgc_v46_merged_rhs,
            merged_ok: running == pqgc_v46_merged_rhs,
        });
    }
    if running != pqgc_v46_merged_rhs {
        return Err(PcsOpenError::VirtualOpen);
    }""",
)
p.write_text(s[:a] + seg + s[b:])

# 3. Append Stage 2 native cases to verifier_hash_count.rs
bench_path = root / "crates/flock-prover/benches/verifier_hash_count.rs"
bench = bench_path.read_text()
bench = once(
    bench,
    "    pqgc_v45_ring_switch_cases(&setup, &commitment, &proof, domain, &dir);",
    """    pqgc_v45_ring_switch_cases(&setup, &commitment, &proof, domain, &dir);
    pqgc_v46_merged_assist_cases(&setup, &commitment, &proof, domain, &dir);""",
)
bench += "\n" + (HERE / "native_merged_assist_v46.rs").read_text()
bench_path.write_text(bench)
print("V46 Stage 2 read-only merged/multipoint/anchor capture installed")
