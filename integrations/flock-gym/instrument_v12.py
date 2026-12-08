#!/usr/bin/env python3
"""Integrate individually certified fixed transpose schedules after V9."""
from pathlib import Path
from instrument import once, UPSTREAM
import subprocess,sys
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==UPSTREAM
p=root/"crates/flock-core/src/lincheck.rs"
s=p.read_text()
s=once(s,"    pqgc_support_plan: std::sync::OnceLock<PqgcSupportPlan>,","""    pqgc_support_plan: std::sync::OnceLock<PqgcSupportPlan>,
    pqgc_sequential_dag: std::sync::OnceLock<PqgcDag>,
    pqgc_balanced_dag: std::sync::OnceLock<PqgcDag>,""")
s=once(s,"            pqgc_support_plan: std::sync::OnceLock::new(),","""            pqgc_support_plan: std::sync::OnceLock::new(),
            pqgc_sequential_dag: std::sync::OnceLock::new(),
            pqgc_balanced_dag: std::sync::OnceLock::new(),""")
s=once(s,"        assert!(mode==1||mode==2);","        assert!((1..=4).contains(&mode));")
s=once(s,'''        let av:Vec<F128>=ag.iter().map(|&(lo,hi)|gather_sum(&self.a_rows[lo..hi],&u)).collect();
        let bv:Vec<F128>=bg.iter().map(|&(lo,hi)|gather_sum(&self.b_rows[lo..hi],&u)).collect();''','''        let (av,bv)=self.pqgc_group_marginals(mode,&u,self.pqgc_plan());''')
s+="\n"+Path(__file__).with_name("dag_contract.rs").read_text()
p.write_text(s)
p=root/"crates/flock-prover/benches/verifier_hash_count.rs"
p.write_text(Path(__file__).with_name("native_profile_v12.rs").read_text())
print("V12 individually certified CSC transpose programs installed")
