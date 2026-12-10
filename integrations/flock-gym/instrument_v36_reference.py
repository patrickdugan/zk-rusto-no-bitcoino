#!/usr/bin/env python3
"""V36 exposes original RoundQuad256 arithmetic and checks the actual final running claim."""
from pathlib import Path
import subprocess,sys
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()=="d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
subprocess.run([sys.executable,str(Path(__file__).with_name("instrument_v35_reference.py")),str(root)],check=True)
def once(s,a,b):
    assert s.count(a)==1,(a,s.count(a))
    return s.replace(a,b)
p=root/"crates/flock-core/src/pcs/ligerito/extension.rs"
s=p.read_text()
a=s.index("pub(crate) fn recursive_verifier_with_basis_succinct<")
b=s.index("pub(super) fn induce_enforced_sum(",a)
body=s[a:b]
body=once(body,"    let mut claim = F256::from(target);","""    let mut claim = F256::from(target);
    #[cfg(all(feature="hash-count",feature="mul-count"))]
    let mut pqgc_v36_enforced:Vec<F256>=Vec::new();""")
body=once(body,"    let intro = RoundQuad256::from_msg(msg, enforced_0);","""    #[cfg(all(feature="hash-count",feature="mul-count"))]
    if crate::pcs::PQGC_V35_CAPTURE.load(Ordering::Relaxed){pqgc_v36_enforced.push(enforced_0);}
    let intro = RoundQuad256::from_msg(msg, enforced_0);""")
body=once(body,"            claim += enforced * beta;","""            claim += enforced * beta;
            #[cfg(all(feature="hash-count",feature="mul-count"))]
            if crate::pcs::PQGC_V35_CAPTURE.load(Ordering::Relaxed){pqgc_v36_enforced.push(enforced);}""")
body=once(body,"        let intro = RoundQuad256::from_msg(msg, enforced);","""        #[cfg(all(feature="hash-count",feature="mul-count"))]
        if crate::pcs::PQGC_V35_CAPTURE.load(Ordering::Relaxed){pqgc_v36_enforced.push(enforced);}
        let intro = RoundQuad256::from_msg(msg, enforced);""")
body=once(body,"            let original_challenges =","""            #[cfg(all(feature="hash-count",feature="mul-count"))]
            if crate::pcs::PQGC_V35_CAPTURE.load(Ordering::Relaxed){
                let betas:Vec<_>=ood_contexts.iter().map(|c|c.beta).collect();
                let bs:Vec<_>=consistency_contexts.iter().map(|c|c.beta).collect();
                let rs:Vec<_>=initial_challenges.iter().chain(level_challenges.iter().flatten()).copied().collect();
                assert_eq!((log_n,initial_k,rounds),(15,6,2));
                let before=crate::pcs::pqgc_v35_snapshot();
                let replay=pqgc_v36_replay(target,&proof.ood_values,&betas,&pqgc_v36_enforced,&bs,&rs,&proof.sumcheck_transcript_f256);
                pqgc_v36_check(before,crate::pcs::pqgc_v35_snapshot(),173);
                assert_eq!(replay,claim,"actual running claim source-site parity");
                println!("PQGC_V36_SITE 14 21 6 173 42 21");
            }
            let original_challenges =""")
p.write_text(s[:a]+body+s[b:]+"\n"+Path(__file__).with_name("claim_reference_v36.rs").read_text())
p=root/"crates/flock-core/src/pcs/ligerito.rs"
s=p.read_text()
s=once(s,"pub(crate) mod extension;","""pub(crate) mod extension;
#[cfg(all(feature="hash-count",feature="mul-count"))]
pub fn pqgc_v36_claim(w:&[F128])->F256{extension::pqgc_v36_claim(w)}""")
p.write_text(s)
(root/"crates/flock-prover/benches/verifier_hash_count.rs").write_text(Path(__file__).with_name("native_claim_v36.rs").read_text())
print("V36 original running-claim helpers and actual source-site comparison installed")
