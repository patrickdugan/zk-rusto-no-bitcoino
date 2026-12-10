#!/usr/bin/env python3
"""Expose the pristine pinned final arithmetic and induced routine for fixture-only comparison."""
from pathlib import Path
import subprocess,sys,tomllib
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()=="d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
with (root/"crates/flock-core/configs/ligerito/m22_slim.toml").open("rb") as f:
    cfg=tomllib.load(f)
assert cfg["log_n"]==15 and cfg["initial_k"]==6
assert [r["queries"] for r in cfg["levels"]]==[119,60,41]
assert [r["k_recursive"] for r in cfg["levels"]]==[6,4,4]
assert [r["log_msg_cols"] for r in cfg["levels"]]==[9,6,3]
assert [r["ood_samples"] for r in cfg["levels"]]==[1,2,2]
assert cfg["final_block"]["yr_log_n"]==3
def replace(p,a,b):
    s=p.read_text()
    assert s.count(a)==1,(p,a)
    p.write_text(s.replace(a,b))
p=root/"crates/flock-core/src/pcs/ligerito/extension.rs"
replace(p,"\nfn induced_basis_at_residual(","\npub(super) fn induced_basis_at_residual(")
p.write_text(p.read_text()+"\n"+Path(__file__).with_name("tail_reference_v33.rs").read_text())
replace(root/"crates/flock-core/src/pcs/ligerito.rs","pub(crate) mod extension;",'''pub(crate) mod extension;
#[cfg(feature="hash-count")]
pub fn pqgc_v33_tail(words:&[F128])->(F256,bool){extension::pqgc_v33_tail(words)}
#[cfg(feature="hash-count")]
pub fn pqgc_v33_induced(queries:&[usize],alpha:&[F128],fixed:&[F256])->Vec<F256>{
    extension::induced_basis_at_residual(fixed.len()+3,queries,alpha,fixed,3)
}''')
(root/"crates/flock-prover/benches/verifier_hash_count.rs").write_text(Path(__file__).with_name("native_tail_v33.rs").read_text())
print("V33 original arithmetic wrappers and m22 Slim geometry checked")
