#!/usr/bin/env python3
"""Guarded single-slot CSC optimization, after V4 instrumentation."""
from pathlib import Path
from instrument import once, UPSTREAM
import subprocess,sys
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==UPSTREAM
p=root/"crates/flock-core/src/lincheck.rs"
s=p.read_text()
s=once(s,"pub trait LincheckCircuit: Sync {","""pub trait LincheckCircuit: Sync {
    fn pqgc_supports_contract(&self)->bool{false}
    fn pqgc_contract_plain(&self,_mode:u8,_alpha:F128,_seed:&[F128],_row:&[F128],_z:&[F128],_col:&[F128],_beta:Option<F128>)->Option<F128>{None}
""")
s=once(s,"impl LincheckCircuit for CscCircuit {","""impl LincheckCircuit for CscCircuit {
    fn pqgc_supports_contract(&self)->bool{true}
    fn pqgc_contract_plain(&self,mode:u8,alpha:F128,seed:&[F128],row:&[F128],z:&[F128],col:&[F128],beta:Option<F128>)->Option<F128>{
        Some(self.pqgc_contract(mode,alpha,seed,row,z,col,beta))
    }
""")
s+="\n"+Path(__file__).with_name("matrix_contract.rs").read_text()
p.write_text(s)
p=root/"crates/flock-core/src/lincheck/union.rs"
s=p.read_text()
anchor="        let (pair_of, marginals) = slot_marginals(\n            union,\n            circuits,\n            Some(self.alpha),"
s=once(s,anchor,"""        let mode=crate::lincheck::PQGC_MATRIX_MODE.load(std::sync::atomic::Ordering::Relaxed);
        if mode!=0 && registry.num_boolean()==1 && !union.has_element()
            && registry.slots()[0].prefix_bits==0
            && union.zeroed_word_cols(0).is_empty() && self.eta.is_none()
            && self.betas.len()==1 && circuits[0].pqgc_supports_contract()
        {
            let inner=registry.boolean_types()[0].k_log-k_skip;
            if self.x_inner_rest.len()==inner && self.rr.len()==inner
                && self.z_partial.len()==1usize<<k_skip
                && circuits[0].n_cols()==1usize<<registry.boolean_types()[0].k_log
            {
                let value=circuits[0].pqgc_contract_plain(mode,self.alpha,
                    &self.z_skip.weights(k_skip),&self.x_inner_rest,&self.z_partial,
                    &self.rr,self.betas[0]).expect("supported CSC path");
                return if self.target==value{Ok(())}else{Err(LincheckError::ConsistencyFailed{which:"sumcheck-final"})};
            }
        }
"""+anchor)
p.write_text(s)
p=root/"crates/flock-prover/benches/verifier_hash_count.rs"
p.write_text(Path(__file__).with_name("native_profile_v7.rs").read_text())
print("guarded single-slot matrix hook installed; eta/dropped/multi-slot fallback intact")
