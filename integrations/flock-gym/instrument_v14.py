#!/usr/bin/env python3
"""Guarded exact Frobenius assist reductions after V13."""
from pathlib import Path
from instrument import once, UPSTREAM
import subprocess,sys
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==UPSTREAM
p=root/"crates/flock-field/src/gf2_128.rs"
s=p.read_text()
s=once(s,"pub mod op_count {\n","""pub mod op_count {
    pub static PQGC_ASSIST_MODE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
    pub static PQGC_ASSIST_MEASURE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    pub static PQGC_ASSIST_EQ_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_ASSIST_EQ_FACTORS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_ASSIST_EQ_MULS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_ASSIST_DP_LAYERS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_ASSIST_DP_MULS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_ASSIST_DP_DOT_MULS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
""")
p.write_text(s)
p=root/"crates/flock-core/src/pcs/jagged.rs"
s=p.read_text()
a=s.index("fn verify_multipoint_twisted_core<")
b=s.index("/// Reduce the running sumcheck claim",a)
seg=s[a:b]
seg=once(seg,"        twisted_eq_at(&gpow, &rho_inverse_powers(rho), &point)","        pqgc_twisted_eq_at(&gpow, &rho_inverse_powers(rho), &point)")
seg=once(seg,"        eq_at(rho, &point)","        pqgc_eq_at(rho, &point)")
s=s[:a]+seg+s[b:]
a=s.index("fn verify_frobenius_assist_core<")
b=s.index("/// [`prove`] followed by the assist",a)
seg=s[a:b]
seg=once(seg,"    let parts: Vec<(F128, F128)> = sts","""    let pqgc_mode=pqgc_assist_mode();
    #[cfg(feature="mul-count")]
    let pqgc_dp_start=crate::field::gf2_128::op_count::snapshot().native_muls;
    let parts: Vec<(F128, F128)> = sts""")
start=seg.index("                let e = [\n                    (F128::ONE + rc)")
end=seg.index("                g = prev;",start)+len("                g = prev;")
old=seg[start:end]
assert "sparse[cd][s]" in old and "*slot += ecd" in old
seg=seg[:start]+"""                g=if pqgc_mode>=2{pqgc_boundary_factored(eq4,&g,rc,rd)}
                  else{pqgc_boundary_reference(eq4,&g,rc,rd,&sparse)};"""+seg[end:]
seg=once(seg,"    let expect = parts.iter().fold", """    #[cfg(feature="mul-count")]
    {
        use crate::field::gf2_128::op_count::*;
        use std::sync::atomic::Ordering::Relaxed;
        if PQGC_ASSIST_MEASURE.load(Relaxed){
            let layers=(sts.len()*(m+1)) as u64;
            let dot=sts.iter().map(|st|st.cols.len().min(eq_cols.len()) as u64+1).sum::<u64>();
            let want=layers*if pqgc_mode>=2{18}else{52};
            assert_eq!(snapshot().native_muls-pqgc_dp_start,want+dot,"boundary and dot ledger");
            PQGC_ASSIST_DP_LAYERS.fetch_add(layers,Relaxed);
            PQGC_ASSIST_DP_MULS.fetch_add(want,Relaxed);
            PQGC_ASSIST_DP_DOT_MULS.fetch_add(dot,Relaxed);
        }
    }
    let expect = parts.iter().fold""")
s=s[:a]+seg+s[b:]
s+="\n"+Path(__file__).with_name("frobenius_contract.rs").read_text()
p.write_text(s)
p=root/"crates/flock-prover/benches/verifier_hash_count.rs"
p.write_text(Path(__file__).with_name("native_profile_v14.rs").read_text())
print("V14 exact equality factors and boundary transition installed")
