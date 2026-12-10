#!/usr/bin/env python3
"""V26 replay the ordered final-child relation on captured valid native paths."""
from pathlib import Path
from instrument import once, UPSTREAM
import sys, subprocess
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==UPSTREAM
p=root/"crates/flock-core/src/pcs/ligerito.rs"
s=p.read_text()
anchor="fn verify_level_opens("
i=s.index(anchor)
s=s[:i]+r"""// Diagnostic compression bypasses the historical scalar hash counters.
// It is used only in the primary synthetic replay, never as a replacement
// for the original Merkle verification.
#[cfg(feature="hash-count")]
fn pqgc_raw_parent_pair(pair:&[u8;64])->Hash {
    let m:[u32;16]=std::array::from_fn(|i|u32::from_le_bytes(pair[4*i..4*i+4].try_into().unwrap()));
    let v=flock_hash::blake3_compress(&flock_hash::BLAKE3_IV,&m,0,64,4);
    let mut out=[0u8;32];
    for i in 0..8{out[4*i..4*i+4].copy_from_slice(&v[i].to_le_bytes());}
    out
}
"""+s[i:]
a=s.index(anchor)
b=s.index("/// Verifier counterpart",a)
seg=s[a:b]
seg=once(seg,"    let mut off = 0usize;\n    for (&q, row)",r"""    let mut off = 0usize;
    #[cfg(feature="hash-count")]
    let capture_top=PQGC_CAP_CAPTURE.load(std::sync::atomic::Ordering::Relaxed);
    #[cfg(feature="hash-count")]
    let mut top_pairs:Vec<(usize,[u8;64])>=Vec::new();
    for (&q, row)""")
seg=once(seg,"        off += path_len;",r"""        #[cfg(feature="hash-count")]
        if capture_top {
            assert_eq!(kind,HashKind::Blake3);
            assert!(path_len>0&&top_pairs.len()<1024);
            let mut value=leaf;
            let mut idx=q;
            for (h,sibling) in paths[off..off+path_len].iter().enumerate(){
                let (left,right)=if idx&1==0{(value,*sibling)}else{(*sibling,value)};
                let mut pair=[0u8;64];
                pair[..32].copy_from_slice(&left);
                pair[32..].copy_from_slice(&right);
                idx>>=1;
                if h+1==path_len{
                    top_pairs.push((idx,pair));
                }else{
                    value=pqgc_raw_parent_pair(&pair);
                }
            }
            assert_eq!(idx,q>>path_len);
        }
        off += path_len;""")
seg=once(seg,"        let mut levels=PQGC_CAP_LEVELS.lock().unwrap();",r"""        assert_eq!(top_pairs.len(),queries.len());
        let k=cap.len();
        assert!(k<=top_pairs.len());
        let mut anchor_matches=0usize;
        for (j,(idx,pair)) in top_pairs[..k].iter().enumerate(){
            assert_eq!(*idx,j,"top stratum must provide canonical representatives");
            if pqgc_raw_parent_pair(pair)==cap[j]{anchor_matches+=1;}
        }
        let mut secondary_matches=0usize;
        for (idx,pair) in &top_pairs[k..]{
            assert!(*idx<k);
            if *pair==top_pairs[*idx].1{secondary_matches+=1;}
        }
        let top_conflicts=queries.len()-k-secondary_matches;
        let candidate_accepts=anchor_matches==k&&top_conflicts==0;
        // Only aggregate counts leave this function; discard actual pairs.
        drop(top_pairs);
        let mut levels=PQGC_CAP_LEVELS.lock().unwrap();""")
seg=once(seg,'            format!("\\\"used_cap_nodes\\\":{}",used_cap),',r"""            format!("\"used_cap_nodes\":{}",used_cap),
            format!("\"top_anchor_hash_matches\":{}",anchor_matches),
            format!("\"top_secondary_pair_matches\":{}",secondary_matches),
            format!("\"top_secondary_conflicts\":{}",top_conflicts),
            format!("\"top_candidate_accepts\":{}",candidate_accepts),
            format!("\"top_raw_replay_parent_hashes\":{}",queries.len()*(path_len-1)+k),""")
s=s[:a]+seg+s[b:]
p.write_text(s)
p=root/"crates/flock-prover/benches/verifier_hash_count.rs"
s=p.read_text()
s=once(s,'"pqgc01b-native-cap-shapes/v25"','"pqgc01b-native-cap-top-sharing/v26"')
p.write_text(s)
print("V26 diagnostic ordered-child pair sharing capture installed")
