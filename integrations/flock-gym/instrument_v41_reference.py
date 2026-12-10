#!/usr/bin/env python3
"""Capture the fixed native statement/PIOP transcript before the V40 boundary."""
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1])
assert subprocess.check_output(
    ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
).strip() == "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
subprocess.run(
    [sys.executable, str(Path(__file__).with_name("instrument_v40_reference.py")), str(root)],
    check=True,
)


def once(s, old, new):
    assert s.count(old) == 1, (old, s.count(old))
    return s.replace(old, new)


p = root / "crates/flock-transcript/src/challenger.rs"
s = p.read_text()
a = s.index("    pub fn with_chained_blake3(domain: &[u8]) -> Self {")
b = s.index("    /// Which hash backs this transcript.", a)
seg = s[a:b]
seg = once(seg, "        c.absorb_header(OP_DOMAIN, 0, domain.len() as u64);", """        #[cfg(feature="hash-count")]
        {
            use std::sync::atomic::Ordering::Relaxed;
            if PQGC_V41_ENABLE.load(Relaxed) && domain == b"pqgc01b/native-profile/v2" {
                assert!(!pqgc_v41_active() && PQGC_V41_TRACE.lock().unwrap().is_empty());
                assert!(PQGC_V41_HASHES.lock().unwrap().is_empty());
                let FsState::Blake3Chain(st) = &c.state else { panic!("V41 constructor") };
                assert_eq!(st.cv, BLAKE3_IV);
                assert!(st.buf.is_empty() && c.run.is_empty());
                PQGC_V41_ACTIVE.store(true, Relaxed);
                c.pqgc_v41_snapshot("start");
                pqgc_v41_record(format!("domain\\t{}", std::str::from_utf8(domain).unwrap()));
            }
        }
        c.absorb_header(OP_DOMAIN, 0, domain.len() as u64);""")
s = s[:a] + seg + s[b:]

# These are the four native compression sites used by B3Chain. The active
# interval is verifier-only, so failed prover grind attempts are excluded.
s = once(s, "            let out = blake3_compress(&self.cv, &m, 0, 64, CHAIN_ABSORB);", """            #[cfg(feature="hash-count")]
            pqgc_v41_hash(0, 64, CHAIN_ABSORB);
            let out = blake3_compress(&self.cv, &m, 0, 64, CHAIN_ABSORB);""")
s = once(s, "            let ob = blake3_compress(&self.cv, &m, 0, blen, CHAIN_SQUEEZE);", """            #[cfg(feature="hash-count")]
            pqgc_v41_hash(0, blen, CHAIN_SQUEEZE);
            let ob = blake3_compress(&self.cv, &m, 0, blen, CHAIN_SQUEEZE);""")
s = once(s, "        let m = Self::block_words(&block);\n        blake3_compress(", """        let m = Self::block_words(&block);
        #[cfg(feature="hash-count")]
        pqgc_v41_hash(pow_squeeze_counter(bits, self.buf.len() + 16), 64, CHAIN_SQUEEZE);
        blake3_compress(""")
s = once(s, "            let ob = blake3_compress(&self.cv, &[0u32; 16], 0, 0, CHAIN_SQUEEZE);", """            #[cfg(feature="hash-count")]
            pqgc_v41_hash(0, 0, CHAIN_SQUEEZE);
            let ob = blake3_compress(&self.cv, &[0u32; 16], 0, 0, CHAIN_SQUEEZE);""")

a = s.index("impl Challenger for FsChallenger {")
b = s.index("fn f128s_from_le_bytes", a)
seg = s[a:b]
seg = once(seg, "    fn observe_label(&mut self, label: &[u8]) {", """    fn observe_label(&mut self, label: &[u8]) {
        #[cfg(feature="hash-count")]
        if pqgc_v41_active() {
            if label == b"flock-merged-open-v1" {
                let FsState::Blake3Chain(st) = &self.state else { panic!("V41 end") };
                assert!(st.buf.is_empty() && self.run.is_empty());
                self.pqgc_v41_snapshot("end");
                PQGC_V41_ACTIVE.store(false, std::sync::atomic::Ordering::Relaxed);
            } else {
                pqgc_v41_record(format!("label\\t{}", std::str::from_utf8(label).unwrap()));
            }
        }""")
seg = once(seg, "    fn observe_f128(&mut self, value: F128) {", """    fn observe_f128(&mut self, value: F128) {
        #[cfg(feature="hash-count")]
        if pqgc_v41_active() { pqgc_v41_record(format!("scalar\\t{}", pqgc_v39_hex(&pqgc_v39_words(&[value])))); }""")
seg = once(seg, "    fn observe_f128_slice(&mut self, values: &[F128]) {", """    fn observe_f128_slice(&mut self, values: &[F128]) {
        #[cfg(feature="hash-count")]
        if pqgc_v41_active() { pqgc_v41_record(format!("slice\\t{}", pqgc_v39_hex(&pqgc_v39_words(values)))); }""")
seg = once(seg, "    fn observe_bytes(&mut self, bytes: &[u8]) {", """    fn observe_bytes(&mut self, bytes: &[u8]) {
        #[cfg(feature="hash-count")]
        if pqgc_v41_active() { pqgc_v41_record(format!("bytes\\t{}", pqgc_v39_hex(bytes))); }""")
old = "        self.squeeze_into(&mut buf);\n        #[cfg(feature=\"hash-count\")]\n        if pqgc_v40_active() { pqgc_v40_record(format!(\"sample\\t1\\t{}\", pqgc_v39_hex(&buf))); }"
seg = once(seg, old, """        self.squeeze_into(&mut buf);
        #[cfg(feature="hash-count")]
        if pqgc_v41_active() { pqgc_v41_record(format!("sample\\t1\\t{}", pqgc_v39_hex(&buf))); }
        #[cfg(feature="hash-count")]
        if pqgc_v40_active() { pqgc_v40_record(format!("sample\\t1\\t{}", pqgc_v39_hex(&buf))); }""")
old = "        self.squeeze_into(&mut buf);\n        #[cfg(feature=\"hash-count\")]\n        if pqgc_v40_active() { pqgc_v40_record(format!(\"sample\\t{n}\\t{}\", pqgc_v39_hex(&buf))); }"
seg = once(seg, old, """        self.squeeze_into(&mut buf);
        #[cfg(feature="hash-count")]
        if pqgc_v41_active() { pqgc_v41_record(format!("sample\\t{n}\\t{}", pqgc_v39_hex(&buf))); }
        #[cfg(feature="hash-count")]
        if pqgc_v40_active() { pqgc_v40_record(format!("sample\\t{n}\\t{}", pqgc_v39_hex(&buf))); }""")
old = "            #[cfg(feature=\"hash-count\")]\n            pqgc_v40_pow(nonce, bits, &bytes);"
assert seg.count(old) == 2
seg = seg.replace(old, """            #[cfg(feature="hash-count")]
            pqgc_v41_pow(nonce, bits, &bytes);
""" + old)
# The fixed Mixed route has no fork before the merged opening.
seg = once(seg, "    fn fork(&mut self, label: &'static [u8]) -> Self {", """    fn fork(&mut self, label: &'static [u8]) -> Self {
        #[cfg(feature="hash-count")]
        assert!(!pqgc_v41_active(), "V41 prefix fork is outside the fixed Mixed route");""")
p.write_text(s[:a] + seg + s[b:] + "\n" + Path(__file__).with_name("transcript_capture_v41.rs").read_text())
(root / "crates/flock-prover/benches/verifier_hash_count.rs").write_text(
    Path(__file__).with_name("native_transcript_v41.rs").read_text()
)
print("V41 constant-IV statement/PIOP prefix capture installed")
