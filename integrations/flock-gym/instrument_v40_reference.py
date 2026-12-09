#!/usr/bin/env python3
"""Capture the pinned merged opening and assist fork without changing protocol calls."""
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1])
assert subprocess.check_output(
    ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
).strip() == "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
subprocess.run(
    [sys.executable, str(Path(__file__).with_name("instrument_v39_reference.py")), str(root)],
    check=True,
)


def once(s, old, new):
    assert s.count(old) == 1, (old, s.count(old))
    return s.replace(old, new)


p = root / "crates/flock-transcript/src/challenger.rs"
s = p.read_text()
a = s.index("impl Challenger for FsChallenger {")
b = s.index("fn f128s_from_le_bytes", a)
seg = s[a:b]
seg = once(seg, "    fn observe_label(&mut self, label: &[u8]) {", """    fn observe_label(&mut self, label: &[u8]) {
        #[cfg(feature="hash-count")]
        {
            use std::sync::atomic::Ordering::Relaxed;
            if PQGC_V40_ENABLE.load(Relaxed) && label == b"flock-merged-open-v1" {
                assert!(!pqgc_v40_active() && PQGC_V40_TRACE.lock().unwrap().is_empty());
                let FsState::Blake3Chain(c) = &self.state else { panic!("V40 chain") };
                assert!(c.buf.is_empty() && self.run.is_empty(), "exact merged start boundary");
                PQGC_V40_ACTIVE.store(true, Relaxed);
                self.pqgc_v40_snapshot("start");
            }
            if pqgc_v40_active() {
                if label == b"flock-pcs-open-batch-v0" {
                    assert_eq!(PQGC_V40_RESUMES.fetch_add(1, Relaxed), 0);
                    self.pqgc_v40_snapshot("parent_resume");
                }
                pqgc_v40_record(format!("label\\t{}", std::str::from_utf8(label).unwrap()));
            }
        }""")
seg = once(seg, "    fn observe_f128(&mut self, value: F128) {", """    fn observe_f128(&mut self, value: F128) {
        #[cfg(feature="hash-count")]
        if pqgc_v40_active() { pqgc_v40_record(format!("scalar\\t{}", pqgc_v39_hex(&pqgc_v39_words(&[value])))); }""")
seg = once(seg, "    fn observe_f128_slice(&mut self, values: &[F128]) {", """    fn observe_f128_slice(&mut self, values: &[F128]) {
        #[cfg(feature="hash-count")]
        if pqgc_v40_active() { pqgc_v40_record(format!("slice\\t{}", pqgc_v39_hex(&pqgc_v39_words(values)))); }""")
seg = once(seg, "    fn observe_bytes(&mut self, bytes: &[u8]) {", """    fn observe_bytes(&mut self, bytes: &[u8]) {
        #[cfg(feature="hash-count")]
        if pqgc_v40_active() { pqgc_v40_record(format!("bytes\\t{}", pqgc_v39_hex(bytes))); }""")
seg = once(seg, "        self.squeeze_into(&mut buf);\n        #[cfg(feature=\"hash-count\")]\n        if pqgc_v39_active(){pqgc_v39_record(format!(\"sample\\t1\\t{}\",pqgc_v39_hex(&buf)));}", """        self.squeeze_into(&mut buf);
        #[cfg(feature="hash-count")]
        if pqgc_v40_active() { pqgc_v40_record(format!("sample\\t1\\t{}", pqgc_v39_hex(&buf))); }
        #[cfg(feature="hash-count")]
        if pqgc_v39_active(){pqgc_v39_record(format!("sample\\t1\\t{}",pqgc_v39_hex(&buf)));}""")
seg = once(seg, "        self.squeeze_into(&mut buf);\n        #[cfg(feature=\"hash-count\")]\n        if pqgc_v39_active(){pqgc_v39_record(format!(\"sample\\t{n}\\t{}\",pqgc_v39_hex(&buf)));}", """        self.squeeze_into(&mut buf);
        #[cfg(feature="hash-count")]
        if pqgc_v40_active() { pqgc_v40_record(format!("sample\\t{n}\\t{}", pqgc_v39_hex(&buf))); }
        #[cfg(feature="hash-count")]
        if pqgc_v39_active(){pqgc_v39_record(format!("sample\\t{n}\\t{}",pqgc_v39_hex(&buf)));}""")
old = "            #[cfg(feature=\"hash-count\")]\n            pqgc_v39_pow(nonce,bits,&bytes,&c.cv);"
assert seg.count(old) == 2
seg = seg.replace(old, """            #[cfg(feature="hash-count")]
            pqgc_v40_pow(nonce, bits, &bytes);
""" + old)
seg = once(seg, "        child.observe_f128(seed[0]);", """        #[cfg(feature="hash-count")]
        if pqgc_v40_active() { child.pqgc_v40_snapshot("child_init"); }
        child.observe_f128(seed[0]);""")
seg = once(seg, "    fn fork_from_seed(&self, seed: [F128; 2], label: &'static [u8]) -> Self {", """    // These bodies mirror the trait defaults, adding capture around the same calls.
    fn fork(&mut self, label: &'static [u8]) -> Self {
        #[cfg(feature="hash-count")]
        if pqgc_v40_active() {
            assert_eq!(label, b"flock-par-assist-v1");
            assert_eq!(PQGC_V40_FORKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed), 0);
            pqgc_v40_record(format!("fork\\t{}", std::str::from_utf8(label).unwrap()));
        }
        let seed = [self.sample_f128(), self.sample_f128()];
        self.fork_from_seed(seed, label)
    }

    fn merge_child(&mut self, mut child: Self) {
        #[cfg(feature="hash-count")]
        if pqgc_v40_active() { pqgc_v40_record("join".to_owned()); }
        let d0 = child.sample_f128();
        let d1 = child.sample_f128();
        #[cfg(feature="hash-count")]
        if pqgc_v40_active() { self.pqgc_v40_snapshot("parent_join"); }
        self.observe_f128(d0);
        self.observe_f128(d1);
        #[cfg(feature="hash-count")]
        if pqgc_v40_active() {
            self.pqgc_v40_snapshot("end");
            PQGC_V40_ACTIVE.store(false, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn fork_from_seed(&self, seed: [F128; 2], label: &'static [u8]) -> Self {""")
p.write_text(s[:a] + seg + s[b:] + "\n" + Path(__file__).with_name("transcript_capture_v40.rs").read_text())

p = root / "crates/flock-core/src/pcs.rs"
s = p.read_text()
a = s.index("fn verify_batch_merged_core<")
b = s.index("/// The affine inner open's verifier:", a)
seg = s[a:b]
seg = once(seg, '    let mut ch_a = challenger.fork(b"flock-par-assist-v1");', """    #[cfg(all(feature="hash-count", feature="mul-count"))]
    if PQGC_V35_CAPTURE.load(std::sync::atomic::Ordering::Relaxed) {
        assert_eq!((n_rs, n_pd, dense_log, n_log, k_cols, gclaims.len()), (2, 0, 15, 8, 7, 0));
        let rotation = if jagged::full_height_columns(heights, n_log, dense_log).is_some() {
            dense_log - n_log - 1
        } else { 0 };
        assert_eq!(rotation, 6);
        let metadata = format!(
            "{{\\"n_rs\\":{n_rs},\\"n_pd\\":{n_pd},\\"dense_log\\":{dense_log},\\"n_log\\":{n_log},\\"k_cols\\":{k_cols},\\"rho_rotation\\":{rotation},\\"scalar_groups\\":{},\\"ring_switch_bits\\":{},\\"batch_bits\\":{batch_bits},\\"merged_round_bits\\":{},\\"multipoint_gamma_bits\\":{},\\"multipoint_round_bits\\":{},\\"anchor_round_bits\\":{}}}\\n",
            gclaims.len(), grinding.ring_switch_bits, grinding.merged_round_bits,
            grinding.multipoint.gamma_bits_for(n_rs, gclaims.len()),
            grinding.multipoint.round_bits, grinding.multipoint.anchor_round_bits
        );
        let dir = std::path::PathBuf::from(std::env::var_os("PQGC_V39_DIR").unwrap());
        std::fs::write(dir.join("merged-shape.json"), metadata).unwrap();
    }
    let mut ch_a = challenger.fork(b"flock-par-assist-v1");""")
p.write_text(s[:a] + seg + s[b:])
(root / "crates/flock-prover/benches/verifier_hash_count.rs").write_text(
    Path(__file__).with_name("native_transcript_v40.rs").read_text()
)
print("V40 bounded merged/assist transcript capture installed")
