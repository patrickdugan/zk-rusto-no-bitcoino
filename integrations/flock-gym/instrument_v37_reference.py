#!/usr/bin/env python3
"""V37 retains the original enforced sum and checks a separate factored reference."""
from pathlib import Path
import subprocess,sys
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()=="d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
subprocess.run([sys.executable,str(Path(__file__).with_name("instrument_v36_reference.py")),str(root)],check=True)
def once(s,a,b):
    assert s.count(a)==1,(a,s.count(a))
    return s.replace(a,b)
p=root/"crates/flock-core/src/pcs/ligerito/extension.rs"
s=p.read_text()
a=s.index("pub(super) fn induce_enforced_sum(")
b=s.index("\n#[cfg(test)]",a)
body=s[a:b]
body=once(body,"    let lane_weights = build_eq_table256(lane_challenges);","""    #[cfg(all(feature="hash-count",feature="mul-count"))]
    let before=if crate::pcs::PQGC_V35_CAPTURE.load(Ordering::Relaxed){Some(crate::pcs::pqgc_v35_snapshot())}else{None};
    let lane_weights = build_eq_table256(lane_challenges);""")
body=once(body,"    opened_rows\n        .par_iter()","    let result=opened_rows\n        .par_iter()")
body=once(body,"        .reduce(|| F256::ZERO, |a, b| a + b)\n}","""        .reduce(|| F256::ZERO, |a, b| a + b);
    #[cfg(all(feature="hash-count",feature="mul-count"))]
    if let Some(before)=before{
        let after=crate::pcs::pqgc_v35_snapshot();
        let q=opened_rows.len();let l=opened_rows[0].len();let k=lane_challenges.len();let a=alpha.len();
        assert!(opened_rows.iter().all(|r|r.len()==l));
        let site=PQGC_V37_SITES.fetch_add(1,Ordering::Relaxed);
        assert_eq!((q,l,k,a),[(119,46,6,7),(60,16,4,6),(41,16,4,6)][site]);
        assert_eq!(after.2-before.2,2*((1u64<<k)-1));
        assert_eq!(after.3-before.3,(q*l+q)as u64);
        assert_eq!(after.1,before.1);
        let opt=pqgc_v37_factored(opened_rows,lane_challenges,alpha);
        assert_eq!(result,opt,"actual source-site parity");
        println!("PQGC_V37_SITE {site} {q} {l} {k} {a} {} {} {}",after.0-before.0,after.2-before.2,after.3-before.3);
    }
    result
}""")
p.write_text(s[:a]+body+s[b:]+"\n"+Path(__file__).with_name("enforced_reference_v37.rs").read_text())
p=root/"crates/flock-core/src/pcs/ligerito.rs"
s=p.read_text()
s=once(s,"pub(crate) mod extension;","""pub(crate) mod extension;
#[cfg(all(feature="hash-count",feature="mul-count"))]
pub use extension::PQGC_V37_SITES;
#[cfg(all(feature="hash-count",feature="mul-count"))]
pub fn pqgc_v37_enforced(rows:&[Vec<F128>],rs:&[F256],alpha:&[F128])->F256{extension::pqgc_v37_enforced(rows,rs,alpha)}""")
p.write_text(s)
(root/"crates/flock-prover/benches/verifier_hash_count.rs").write_text(Path(__file__).with_name("native_enforced_v37.rs").read_text())
print("V37 exact original lane source-site and reference wrapper installed")
