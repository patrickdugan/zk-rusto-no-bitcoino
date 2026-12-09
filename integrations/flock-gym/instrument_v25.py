#!/usr/bin/env python3
"""Capture aggregate authenticated path geometry, with no proof values in receipts."""
from pathlib import Path
from instrument import once,UPSTREAM
import sys,subprocess
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==UPSTREAM
p=root/"crates/flock-core/src/pcs/ligerito.rs"
s=p.read_text()
anchor="fn verify_level_opens("
pos=s.index(anchor)
s=s[:pos]+"""// Diagnostic only: count verified paths by source-defined schedule.
#[cfg(feature="hash-count")]
pub static PQGC_CAP_CAPTURE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
#[cfg(feature="hash-count")]
pub static PQGC_CAP_LEVELS: std::sync::Mutex<Vec<String>> =
    std::sync::Mutex::new(Vec::new());

"""+s[pos:]
a=s.index(anchor)
b=s.index("/// Verifier counterpart",a)
seg=s[a:b]
seg=once(seg,"    true\n}", """    #[cfg(feature="hash-count")]
    if PQGC_CAP_CAPTURE.load(std::sync::atomic::Ordering::Relaxed) {
        use std::collections::BTreeSet;
        assert_eq!(off,paths.len());
        assert!(d<=20 && queries.len()<=1024);
        let strata:Vec<_>=s.query_strata().collect();
        assert_eq!(strata.len(),queries.len());
        for (&q,&(c,j)) in queries.iter().zip(&strata){
            assert_eq!(q>>(d-c),j,"query must remain in its configured stratum");
        }
        let unique_leaves=queries.iter().copied().collect::<BTreeSet<_>>().len();
        let unique_nodes:Vec<usize>=(1..=path_len).map(|j|{
            queries.iter().map(|q|q>>j).collect::<BTreeSet<_>>().len()
        }).collect();
        let used_cap=queries.iter().map(|q|q>>path_len).collect::<BTreeSet<_>>().len();
        let mut levels=PQGC_CAP_LEVELS.lock().unwrap();
        assert!(levels.len()<16);
        levels.push(format!("{{{{}}}}", [
            format!("\\\"d\\\":{}",d),
            format!("\\\"q\\\":{}",queries.len()),
            format!("\\\"cap_depth\\\":{}",c1),
            format!("\\\"cap_nodes\\\":{}",cap.len()),
            format!("\\\"summand_depths\\\":{:?}",s.summand_depths),
            format!("\\\"leaf_bytes\\\":{}",expected_num_interleaved*size_of::<F128>()),
            format!("\\\"path_siblings\\\":{}",paths.len()),
            format!("\\\"unique_leaves\\\":{}",unique_leaves),
            format!("\\\"unique_parent_nodes_by_height\\\":{:?}",unique_nodes),
            format!("\\\"used_cap_nodes\\\":{}",used_cap),
        ].join(",")));
    }
    true
}""".replace('format!("{{{{}}}}"','format!("{{{}}}"'))
s=s[:a]+seg+s[b:]
p.write_text(s)
p=root/"crates/flock-prover/benches/verifier_hash_count.rs"
p.write_text(Path(__file__).with_name("native_profile_v25.rs").read_text())
print("V25 native authenticated cap/path geometry capture installed")
