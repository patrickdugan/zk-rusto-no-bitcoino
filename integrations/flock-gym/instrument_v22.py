#!/usr/bin/env python3
"""V22 capture only protocol shape metadata, never hash values or proof payload."""
from pathlib import Path
from instrument import once, UPSTREAM
import subprocess,sys
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==UPSTREAM
p=root/"crates/flock-transcript/src/challenger.rs"
s=p.read_text()
s=once(s,"pub mod fs_count {\n","""pub mod fs_count {
    pub static PQGC_HASH_SHAPE_CAPTURE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    pub static PQGC_CHAIN_SHAPES: std::sync::Mutex<std::collections::BTreeMap<(u64,u32,u32),u64>> = std::sync::Mutex::new(std::collections::BTreeMap::new());
""")
s=once(s,"    fs_count::PQGC_CHAIN_ROWS.fetch_add(1, Ordering::Relaxed);","""    fs_count::PQGC_CHAIN_ROWS.fetch_add(1, Ordering::Relaxed);
    #[cfg(feature="hash-count")]
    if fs_count::PQGC_HASH_SHAPE_CAPTURE.load(Ordering::Relaxed){
        let mut h=fs_count::PQGC_CHAIN_SHAPES.lock().unwrap();
        assert!(h.len()<4096||h.contains_key(&(counter,len,flags)));
        *h.entry((counter,len,flags)).or_default()+=1;
    }""")
p.write_text(s)
p=root/"crates/flock-merkle/src/hashing.rs"
s=p.read_text()
s=once(s,"pub mod hash_count {\n","""pub mod hash_count {
    pub static PQGC_HASH_SHAPE_CAPTURE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    pub static PQGC_LEAF_SHAPES: std::sync::Mutex<std::collections::BTreeMap<usize,u64>> = std::sync::Mutex::new(std::collections::BTreeMap::new());
""")
s=once(s,"        hash_count::PQGC_B3_LEAF_CALLS.fetch_add(1, Relaxed);","""        hash_count::PQGC_B3_LEAF_CALLS.fetch_add(1, Relaxed);
        if hash_count::PQGC_HASH_SHAPE_CAPTURE.load(Relaxed){
            let mut h=hash_count::PQGC_LEAF_SHAPES.lock().unwrap();
            assert!(data.len()<=1048576&& (h.len()<4096||h.contains_key(&data.len())));
            *h.entry(data.len()).or_default()+=1;
        }""")
p.write_text(s)
p=root/"crates/flock-prover/benches/verifier_hash_count.rs"
p.write_text(Path(__file__).with_name("native_profile_v22.rs").read_text())
print("V22 bounded hash shape capture installed")
