#!/usr/bin/env python3
"""V38 exposes original capped opening verification and checks actual proof sites."""
from pathlib import Path
import subprocess,sys
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()=="d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
subprocess.run([sys.executable,str(Path(__file__).with_name("instrument_v37_reference.py")),str(root)],check=True)
p=root/"crates/flock-core/src/pcs/ligerito.rs"
s=p.read_text()
a=s.index("fn verify_level_opens(")
b=s.index("/// Verifier counterpart",a)
seg=s[a:b]
old="    true\n}\n"
assert seg.count(old)==1
seg=seg.replace(old,"""    #[cfg(all(feature="hash-count",feature="mul-count"))]
    if crate::pcs::PQGC_V35_CAPTURE.load(std::sync::atomic::Ordering::Relaxed){
        let site=PQGC_V38_SITES.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
        assert_eq!((queries.len(),expected_num_interleaved,d,cap.len(),path_len),[(119,46,11,64,5),(60,16,10,32,5),(41,16,9,32,4)][site]);
        assert_eq!(kind,HashKind::Blake3);
        let (_,shared)=pqgc_v38_pairs(cap,queries,opened_rows,paths,d);
        assert!(shared,"native shared top parity");
        println!("PQGC_V38_SITE {site} {} {} {d} {} {path_len}",queries.len(),expected_num_interleaved,cap.len());
    }
    true
}
""")
p.write_text(s[:a]+seg+s[b:]+"\n"+Path(__file__).with_name("merkle_reference_v38.rs").read_text())
(root/"crates/flock-prover/benches/verifier_hash_count.rs").write_text(Path(__file__).with_name("native_merkle_v38.rs").read_text())
print("V38 pinned original capped opening wrappers installed")
