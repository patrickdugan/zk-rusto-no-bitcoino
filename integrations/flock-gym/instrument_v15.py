#!/usr/bin/env python3
"""V15 joint A/B slice-rank plans, certified on immutable CSC."""
from pathlib import Path
from instrument import once,UPSTREAM
import subprocess,sys
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==UPSTREAM
p=root/"crates/flock-core/src/lincheck.rs"
s=p.read_text()
s=once(s,"    pqgc_support_plan: std::sync::OnceLock<PqgcSupportPlan>,","""    pqgc_support_plan: std::sync::OnceLock<PqgcSupportPlan>,
    pqgc_rank64: std::sync::OnceLock<PqgcRankPlan>,
    pqgc_rank256: std::sync::OnceLock<PqgcRankPlan>,""")
s=once(s,"            pqgc_support_plan: std::sync::OnceLock::new(),","""            pqgc_support_plan: std::sync::OnceLock::new(),
            pqgc_rank64: std::sync::OnceLock::new(),
            pqgc_rank256: std::sync::OnceLock::new(),""")
s=once(s,"        let ah:Vec<F128>=av.iter().map(|&v|alpha*v).collect();","""        if let Some(v)=self.pqgc_rank_contract(alpha,z,col,pin,beta,ai,bi,&av,&bv){
            PQGC_MATRIX_PAIR_GROUPS.store(0,Relaxed);
            return v;
        }
        #[cfg(feature="mul-count")]
        let rank_baseline_start=crate::field::gf2_128::op_count::snapshot().native_muls;
        let ah:Vec<F128>=av.iter().map(|&v|alpha*v).collect();""")
s=once(s,"        inner_product(&partial,z)\n    }\n}","""        let result=inner_product(&partial,z);
        #[cfg(feature="mul-count")]
        PQGC_RANK_PRODUCTS.store(crate::field::gf2_128::op_count::snapshot().native_muls-rank_baseline_start,Relaxed);
        result
    }
}""")
s+="\n"+Path(__file__).with_name("rank_contract.rs").read_text()
p.write_text(s)
p=root/"crates/flock-prover/benches/verifier_hash_count.rs"
p.write_text(Path(__file__).with_name("native_profile_v15.rs").read_text())
print("V15 exact owning-CSC joint slice-rank schedules installed")
