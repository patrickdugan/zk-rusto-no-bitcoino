#!/usr/bin/env python3
"""V35: exact source-site counts, fixture wrapper extracted from original PD body."""
from pathlib import Path
import subprocess,sys
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()=="d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
def once(s,a,b):
    assert s.count(a)==1,a
    return s.replace(a,b)
subprocess.run([sys.executable,str(Path(__file__).with_name("instrument_v33_reference.py")),str(root)],check=True)
p=root/"crates/flock-field/src/gf2_128.rs"
s=p.read_text()
s=once(s,"pub mod op_count {\n","""pub mod op_count {
    pub static PQGC_V35_FULL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_V35_SCALAR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
""")
p.write_text(s)
p=root/"crates/flock-field/src/gf2_256.rs"
s=p.read_text()
s=once(s,"        // Karatsuba with u^2 = u + x^-1:","""        #[cfg(feature="mul-count")]
        crate::gf2_128::op_count::PQGC_V35_FULL.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
        // Karatsuba with u^2 = u + x^-1:""")
s=once(s,"    fn mul(self, rhs: F128) -> Self {\n        Self {","""    fn mul(self, rhs: F128) -> Self {
        #[cfg(feature="mul-count")]
        crate::gf2_128::op_count::PQGC_V35_SCALAR.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
        Self {""")
s=once(s,"    fn mul_assign(&mut self, rhs: F128) {\n        self.c0 *= rhs;","""    fn mul_assign(&mut self, rhs: F128) {
        #[cfg(feature="mul-count")]
        crate::gf2_128::op_count::PQGC_V35_SCALAR.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
        self.c0 *= rhs;""")
p.write_text(s)
p=root/"crates/flock-core/src/pcs.rs"
s=p.read_text()
a=s.index("    let eval_b_residual = |ris: &[F256], yr_log_n: usize| -> Vec<F256> {")
b=s.index("    // 5. Drive ligerito SUCCINCT verifier",a)
body=s[a:b]
prefix=body[body.index("        let pd_points_rot:"):body.index("        debug_assert!(yr_log_n")]
prefix=once(prefix,"lig_config.initial_k","6")
suffix=body[body.index("                for ((pt, g), prefix_scalar)"):body.index("                sum\n            })")]
wrapper="""
#[cfg(all(feature="hash-count",feature="mul-count"))]
pub static PQGC_V35_CAPTURE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(all(feature="hash-count",feature="mul-count"))]
pub static PQGC_V35_SITES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(all(feature="hash-count",feature="mul-count"))]
pub fn pqgc_v35_snapshot()->(u64,u64,u64,u64){
    use crate::field::gf2_128::op_count::*;
    use std::sync::atomic::Ordering::Relaxed;
    let s=snapshot();(s.native_muls,s.invs,PQGC_V35_FULL.load(Relaxed),PQGC_V35_SCALAR.load(Relaxed))
}
#[cfg(all(feature="hash-count",feature="mul-count"))]
pub fn pqgc_v35_count(before:(u64,u64,u64,u64),after:(u64,u64,u64,u64)){
    assert_eq!((after.0-before.0,after.1-before.1,after.2-before.2,after.3-before.3),(84,0,12,8));
}
#[cfg(all(feature="hash-count",feature="mul-count"))]
pub fn pqgc_v35_basis(point:&[F128],gamma:F128,ris:&[F256],lane_major:bool)->Vec<F256>{
    assert_eq!((point.len(),ris.len()),(15,12));
    let packed_direct=[PackedDirectClaimRef{point,value:F128::ZERO}];
    let gammas_pd=[gamma];
    let prefix_len=ris.len();
"""+prefix+"""
    (0..8usize).into_par_iter().map(|y|{
        let y_bits=y as u32;
        let mut sum=F256::ZERO;
"""+suffix+"""
        sum
    }).collect()
}
#[cfg(all(feature="hash-count",feature="mul-count"))]
fn pqgc_v35_butterfly(point:&[F128],gamma:F128,ris:&[F256],lane_major:bool)->Vec<F256>{
    let pt=if lane_major{rotate_lane_point(point,9)}else{point.to_vec()};
    let factors:Vec<_>=pt[..12].iter().zip(ris).map(|(&p,&r)|F256::ONE+F256::from(p)+r).collect();
    let seed=factors[1..].iter().fold(factors[0],|a,&r|a*r)*gamma;
    let mut out=vec![seed];
    for &p in &pt[12..]{
        let hi:Vec<_>=out.iter().map(|&v|v*p).collect();
        for (lo,&h) in out.iter_mut().zip(&hi){*lo+=h;}
        out.extend(hi);
    }
    out
}
"""
body=once(body,"        let prefix_len = ris.len();","""        let prefix_len = ris.len();
        #[cfg(all(feature="hash-count",feature="mul-count"))]
        let pqgc_before=if PQGC_V35_CAPTURE.load(std::sync::atomic::Ordering::Relaxed){Some(pqgc_v35_snapshot())}else{None};""")
body=once(body,"        (0..yr_len)\n","        let pqgc_values:Vec<F256> = (0..yr_len)\n")
body=once(body,"            .collect()\n    };","""            .collect();
        #[cfg(all(feature="hash-count",feature="mul-count"))]
        if let Some(before)=pqgc_before{
            let after=pqgc_v35_snapshot();
            assert_eq!((n_rs,n_pd,log_n,lig_config.initial_k,prefix_len,yr_log_n),(0,1,15,6,12,3));
            assert!(lane_major,"registered merged lane-major shape");
            pqgc_v35_count(before,after);
            let pd=&packed_direct[0];
            assert_eq!(pd.point.len(),15);
            assert_eq!(pqgc_values,pqgc_v35_butterfly(pd.point,gammas_pd[0],ris,lane_major));
            PQGC_V35_SITES.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
            println!("PQGC_V35_SITE lane 0 1 15 6 12 3 84 12 8 32");
        }
        pqgc_values
    };""")
p.write_text(s[:a]+body+s[b:]+"\n"+wrapper)
(root/"crates/flock-prover/benches/verifier_hash_count.rs").write_text(Path(__file__).with_name("native_basis_v35.rs").read_text())
print("V35 original PD source extraction and exact callback instrumentation installed")
