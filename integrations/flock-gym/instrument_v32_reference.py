#!/usr/bin/env python3
"""Expose the pinned pristine residual function to a fixture-only benchmark."""
from pathlib import Path
import subprocess,sys
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()=="d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
def replace(p,a,b):
    s=p.read_text()
    assert s.count(a)==1,(p,a)
    p.write_text(s.replace(a,b))
replace(root/"crates/flock-core/src/pcs/ligerito/extension.rs","\nfn induced_basis_at_residual(","\npub(super) fn induced_basis_at_residual(")
replace(root/"crates/flock-core/src/pcs/ligerito.rs","pub(crate) mod extension;",'''pub(crate) mod extension;
#[cfg(feature="hash-count")]
pub fn pqgc_v32_residual(queries:&[usize],alpha:&[F128],fixed:&[F256])->Vec<F256>{
    extension::induced_basis_at_residual(fixed.len()+3,queries,alpha,fixed,3)
}''')
(root/"crates/flock-prover/benches/verifier_hash_count.rs").write_text(Path(__file__).with_name("native_residual_v32.rs").read_text())
print("V32 pristine residual diagnostic wrapper installed")
