#!/usr/bin/env python3
"""Exact fixed novel-basis maps and seeded residual expansion after repaired V8."""
from pathlib import Path
from instrument import once, UPSTREAM
import subprocess,sys
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==UPSTREAM
p=root/"crates/flock-field/src/gf2_128.rs"
s=p.read_text()
s=once(s,"pub mod op_count {\n","""pub mod op_count {
    pub static PQGC_NOVEL_MODE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
    pub static PQGC_NOVEL_MEASURE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    pub static PQGC_NOVEL_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_NOVEL_QUERIES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_NOVEL_MAP_MULS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_NOVEL_MAP_INVS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_NOVEL_TAIL_MULS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_NOVEL_TOTAL_MULS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_NOVEL_TOTAL_INVS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
""")
p.write_text(s)
p=root/"crates/flock-core/src/pcs/ligerito/extension.rs"
s=p.read_text()
start=s.index("fn induced_basis_at_residual(")
end=s.index("\n#[derive(Clone)]\nstruct OodResidualContext",start)
old=s[start:end]
assert "let sks_vks = eval_sk_at_vks(log_msg_cols);" in old and "prefix * tail * weight" in old
s=s[:start]+Path(__file__).with_name("novel_contract.rs").read_text()+s[end:]
p.write_text(s)
p=root/"crates/flock-core/src/pcs/ligerito.rs"
s=p.read_text()
s=once(s,"pub(crate) mod extension;","""pub(crate) mod extension;
#[cfg(feature="mul-count")]
pub fn pqgc_warm_novel(){extension::pqgc_warm_novel_map();}
#[cfg(feature="mul-count")]
pub fn pqgc_novel_test(n:usize,queries:&[usize],alpha:&[F128],fixed:&[crate::field::F256],r:usize)->Vec<crate::field::F256>{
    extension::induced_basis_at_residual(n,queries,alpha,fixed,r)
}""")
p.write_text(s)
p=root/"crates/flock-prover/benches/verifier_hash_count.rs"
p.write_text(Path(__file__).with_name("native_profile_v9.rs").read_text())
print("V9 exact fixed-query map and seeded residual expansion installed")
