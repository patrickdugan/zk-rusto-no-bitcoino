#!/usr/bin/env python3
"""V20 source-tag F256 products and capture synthetic verifier inverses."""
from pathlib import Path
from instrument import once, UPSTREAM
import subprocess,sys
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==UPSTREAM
p=root/"crates/flock-field/src/gf2_128.rs"
s=p.read_text()
s=once(s,"pub mod op_count {\n","""pub mod op_count {
    pub static PQGC_EXT_FULL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_EXT_SCALAR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_EXT_SQUARE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_EXT_FIXED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_EXT_FULL_BEFORE_TAIL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_EXT_SCALAR_BEFORE_TAIL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_INV_CAPTURE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    pub static PQGC_INV_PAIRS: std::sync::Mutex<Vec<(super::F128,super::F128)>> = std::sync::Mutex::new(Vec::new());
""")
s=once(s,"            cur = cur * cur;\n        }\n        r\n    }","""            cur = cur * cur;
        }
        #[cfg(feature="mul-count")]
        if op_count::PQGC_INV_CAPTURE.load(std::sync::atomic::Ordering::Relaxed){
            let mut pairs=op_count::PQGC_INV_PAIRS.lock().unwrap();
            assert!(pairs.len()<1024,"bounded diagnostic inversion capture");
            pairs.push((self,r));
        }
        r
    }""")
p.write_text(s)
p=root/"crates/flock-field/src/gf2_256.rs"
s=p.read_text()
s=once(s,"        // Karatsuba with u^2 = u + x^-1:","""        #[cfg(feature="mul-count")]
        crate::gf2_128::op_count::PQGC_EXT_FULL.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
        // Karatsuba with u^2 = u + x^-1:""")
s=once(s,"    fn mul(self, rhs: F128) -> Self {\n        Self {","""    fn mul(self, rhs: F128) -> Self {
        #[cfg(feature="mul-count")]
        crate::gf2_128::op_count::PQGC_EXT_SCALAR.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
        Self {""")
s=once(s,"    fn mul_assign(&mut self, rhs: F128) {\n        self.c0 *= rhs;","""    fn mul_assign(&mut self, rhs: F128) {
        #[cfg(feature="mul-count")]
        crate::gf2_128::op_count::PQGC_EXT_SCALAR.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
        self.c0 *= rhs;""")
p.write_text(s)
p=root/"crates/flock-core/src/pcs/ligerito/extension.rs"
s=p.read_text()
s=once(s,"self.c + r * self.b + (r * r) * self.a","self.c + r * self.b + pqgc_ext_square(r) * self.a")
assert s.count("let r2 = r * r;")==2
s=s.replace("let r2 = r * r;","let r2 = pqgc_ext_square(r);")
s=once(s,"out[1] = F256::U * value;","out[1] = pqgc_ext_fixed(value,F256::U);")
s=once(s,"pair[1] = F256::U * v;","pair[1] = pqgc_ext_fixed(v,F256::U);")
s=once(s,"F256::ONE + challenge * (F256::ONE + F256::U)","F256::ONE + pqgc_ext_fixed(challenge,F256::ONE + F256::U)")
s+="\n"+Path(__file__).with_name("extension_ledger.rs").read_text()
p.write_text(s)
p=root/"crates/flock-core/src/pcs.rs"
s=p.read_text()
a=s.index("fn verify_batch_merged_core<")
b=s.index("/// The affine inner open",a)
segment=s[a:b]
segment=once(segment,"    let t = Instant::now();\n    match (&proof.inner","""    #[cfg(feature="mul-count")]
    {
        use crate::field::gf2_128::op_count::*;
        use std::sync::atomic::Ordering::Relaxed;
        PQGC_EXT_FULL_BEFORE_TAIL.store(PQGC_EXT_FULL.load(Relaxed),Relaxed);
        PQGC_EXT_SCALAR_BEFORE_TAIL.store(PQGC_EXT_SCALAR.load(Relaxed),Relaxed);
    }
    let t = Instant::now();
    match (&proof.inner""")
p.write_text(s[:a]+segment+s[b:])
p=root/"crates/flock-prover/benches/verifier_hash_count.rs"
p.write_text(Path(__file__).with_name("native_profile_v20.rs").read_text())
print("V20 extension categories and bounded reciprocal capture installed")
