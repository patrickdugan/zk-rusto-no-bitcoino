#!/usr/bin/env python3
"""Install exact static shared-prefix tensor plans after V12."""
from pathlib import Path
from instrument import once, UPSTREAM
import subprocess,sys
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==UPSTREAM
p=root/"crates/flock-core/src/lincheck.rs"
s=p.read_text()
s=once(s,"    pqgc_support_plan: std::sync::OnceLock<PqgcSupportPlan>,","""    pqgc_support_plan: std::sync::OnceLock<PqgcSupportPlan>,
    pqgc_tensor_plans: std::sync::OnceLock<(PqgcTensorPlan,PqgcTensorPlan)>,""")
s=once(s,"            pqgc_support_plan: std::sync::OnceLock::new(),","""            pqgc_support_plan: std::sync::OnceLock::new(),
            pqgc_tensor_plans: std::sync::OnceLock::new(),""")
s=once(s,"        let u=pqgc_sparse_weights(seed,row,live);","        let u=self.pqgc_row_weights(seed,row,live);")
s+="\n"+Path(__file__).with_name("tensor_contract.rs").read_text()
p.write_text(s)
p=root/"crates/flock-prover/benches/verifier_hash_count.rs"
p.write_text(Path(__file__).with_name("native_profile_v13.rs").read_text())
print("V13 static shared-prefix tensor schedules installed")
