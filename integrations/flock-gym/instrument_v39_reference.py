#!/usr/bin/env python3
"""V39 captures one synthetic proof's exact inner transcript and source inputs."""
from pathlib import Path
import subprocess,sys
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()=="d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
subprocess.run([sys.executable,str(Path(__file__).with_name("instrument_v38_reference.py")),str(root)],check=True)
def once(s,a,b):
    assert s.count(a)==1,(a,s.count(a))
    return s.replace(a,b)
p=root/"crates/flock-transcript/src/challenger.rs"
s=p.read_text()
a=s.index("impl Challenger for FsChallenger {")
b=s.index("fn f128s_from_le_bytes",a)
seg=s[a:b]
seg=once(seg,"    fn observe_label(&mut self, label: &[u8]) {","""    fn observe_label(&mut self, label: &[u8]) {
        #[cfg(feature="hash-count")]
        {
            use std::sync::atomic::Ordering::Relaxed;
            if PQGC_V39_ENABLE.load(Relaxed)&&label==b"flock-pcs-open-batch-v0" {
                let FsState::Blake3Chain(c)=&self.state else{panic!("V39 chain")};
                assert!(c.buf.is_empty()&&self.run.is_empty(),"exact V39 start boundary");
                assert!(PQGC_V39_TRACE.lock().unwrap().is_empty()&&!pqgc_v39_active());
                PQGC_V39_ACTIVE.store(true,Relaxed);
                pqgc_v39_record(format!("start\\t{}",pqgc_v39_hex(&pqgc_v39_cv(&c.cv))));
            }
            if pqgc_v39_active(){pqgc_v39_record(format!("label\\t{}",std::str::from_utf8(label).unwrap()));}
        }""")
seg=once(seg,"    fn observe_f128(&mut self, value: F128) {","""    fn observe_f128(&mut self, value: F128) {
        #[cfg(feature="hash-count")]
        if pqgc_v39_active(){pqgc_v39_record(format!("scalar\\t{}",pqgc_v39_hex(&pqgc_v39_words(&[value]))));}""")
seg=once(seg,"    fn observe_f128_slice(&mut self, values: &[F128]) {","""    fn observe_f128_slice(&mut self, values: &[F128]) {
        #[cfg(feature="hash-count")]
        if pqgc_v39_active(){pqgc_v39_record(format!("slice\\t{}",pqgc_v39_hex(&pqgc_v39_words(values))));}""")
seg=once(seg,"    fn observe_bytes(&mut self, bytes: &[u8]) {","""    fn observe_bytes(&mut self, bytes: &[u8]) {
        #[cfg(feature="hash-count")]
        if pqgc_v39_active(){pqgc_v39_record(format!("bytes\\t{}",pqgc_v39_hex(bytes)));}""")
seg=once(seg,"        self.squeeze_into(&mut buf);\n        let lo =", """        self.squeeze_into(&mut buf);
        #[cfg(feature="hash-count")]
        if pqgc_v39_active(){pqgc_v39_record(format!("sample\\t1\\t{}",pqgc_v39_hex(&buf)));}
        let lo =""")
seg=once(seg,"        self.squeeze_into(&mut buf);\n        buf.as_chunks::<16>()","""        self.squeeze_into(&mut buf);
        #[cfg(feature="hash-count")]
        if pqgc_v39_active(){pqgc_v39_record(format!("sample\\t{n}\\t{}",pqgc_v39_hex(&buf)));}
        buf.as_chunks::<16>()""")
seg=once(seg,"            return Some(F128 {\n                lo: u64::from_le_bytes(bytes[..8].try_into().unwrap()),","""            #[cfg(feature="hash-count")]
            pqgc_v39_pow(nonce,bits,&bytes,&c.cv);
            return Some(F128 {
                lo: u64::from_le_bytes(bytes[..8].try_into().unwrap()),""")
seg=once(seg,"            return Some(f128s_from_le_bytes(&bytes));","""            #[cfg(feature="hash-count")]
            pqgc_v39_pow(nonce,bits,&bytes,&c.cv);
            return Some(f128s_from_le_bytes(&bytes));""")
p.write_text(s[:a]+seg+s[b:]+"\n"+Path(__file__).with_name("transcript_capture_v39.rs").read_text())
p=root/"crates/flock-core/src/pcs.rs"
s=p.read_text()
a=s.index("pub fn verify_opening_batch_ligerito_mixed_with_grinding<")
b=s.index("// ---------------------------------------------------------------------------",a)
seg=s[a:b]
seg=once(seg,'    challenger.observe_label(b"flock-pcs-open-batch-v0");',"""    #[cfg(all(feature="hash-count",feature="mul-count"))]
    if PQGC_V35_CAPTURE.load(std::sync::atomic::Ordering::Relaxed){
        assert_eq!((n_rs,n_pd,batch_bits),(0,1,0));
        let point=packed_direct[0].point;
        assert_eq!(point.len(),15);
        let raw:Vec<u8>=point.iter().flat_map(|v|[v.lo.to_le_bytes(),v.hi.to_le_bytes()].concat()).collect();
        let dir=std::path::PathBuf::from(std::env::var_os("PQGC_V39_DIR").unwrap());
        std::fs::write(dir.join("rho.bin"),raw).unwrap();
    }
    challenger.observe_label(b"flock-pcs-open-batch-v0");""")
p.write_text(s[:a]+seg+s[b:])
p=root/"crates/flock-core/src/pcs/ligerito.rs"
s=p.read_text()
s=once(s,'        println!("PQGC_V38_SITE {site} {} {} {d} {} {path_len}",queries.len(),expected_num_interleaved,cap.len());',"""        let mut raw=Vec::<u8>::new();
        for &q in queries{raw.extend(u16::try_from(q).unwrap().to_le_bytes());}
        for h in cap{raw.extend(h);}
        for h in paths{raw.extend(h);}
        for row in opened_rows{for v in row{raw.extend(v.lo.to_le_bytes());raw.extend(v.hi.to_le_bytes());}}
        let dir=std::path::PathBuf::from(std::env::var_os("PQGC_V39_DIR").unwrap());
        std::fs::write(dir.join(format!("open-{site}.bin")),raw).unwrap();
        println!("PQGC_V38_SITE {site} {} {} {d} {} {path_len}",queries.len(),expected_num_interleaved,cap.len());""")
p.write_text(s)
p=root/"crates/flock-core/src/pcs/ligerito/extension.rs"
s=p.read_text()
a=s.index("pub(crate) fn recursive_verifier_with_basis_succinct<")
b=s.index("pub(super) fn induce_enforced_sum(",a)
seg=s[a:b]
seg=once(seg,"            let residual_claim = split_inner_product(&proof.final_proof.yr, &final_basis);","""            let residual_claim = split_inner_product(&proof.final_proof.yr, &final_basis);
            #[cfg(all(feature="hash-count",feature="mul-count"))]
            if crate::pcs::PQGC_V35_CAPTURE.load(Ordering::Relaxed){
                assert_eq!(residual_claim,claim);
                let raw:Vec<u8>=[claim.c0,claim.c1].iter().flat_map(|v|[v.lo.to_le_bytes(),v.hi.to_le_bytes()].concat()).collect();
                let dir=std::path::PathBuf::from(std::env::var_os("PQGC_V39_DIR").unwrap());
                std::fs::write(dir.join("claim.bin"),raw).unwrap();
            }""")
p.write_text(s[:a]+seg+s[b:])
(root/"crates/flock-prover/benches/verifier_hash_count.rs").write_text(Path(__file__).with_name("native_transcript_v39.rs").read_text())
print("V39 bounded synthetic transcript/source capture installed")
