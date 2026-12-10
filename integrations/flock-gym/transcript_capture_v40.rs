// Diagnostic-only capture. The native verifier remains the acceptance oracle.
#[cfg(feature = "hash-count")]
pub static PQGC_V40_ENABLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "hash-count")]
pub static PQGC_V40_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "hash-count")]
pub static PQGC_V40_POWS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "hash-count")]
pub static PQGC_V40_FORKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "hash-count")]
pub static PQGC_V40_RESUMES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "hash-count")]
pub static PQGC_V40_TRACE: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[cfg(feature = "hash-count")]
fn pqgc_v40_active() -> bool {
    PQGC_V40_ACTIVE.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(feature = "hash-count")]
fn pqgc_v40_record(s: String) {
    if pqgc_v40_active() {
        let mut v = PQGC_V40_TRACE.lock().unwrap();
        assert!(v.len() < 1024 && s.len() < 16384, "bounded V40 transcript");
        v.push(s);
    }
}

#[cfg(feature = "hash-count")]
fn pqgc_v40_pow(nonce: u64, bits: u32, bytes: &[u8]) {
    if pqgc_v40_active() {
        assert!((1..=128).contains(&bits) && !bytes.is_empty() && bytes.len() <= 4096);
        PQGC_V40_POWS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        pqgc_v40_record(format!(
            "pow\t{bits}\t{}\t{}\t{}",
            bytes.len() / 16,
            pqgc_v39_hex(&nonce.to_le_bytes()),
            pqgc_v39_hex(bytes)
        ));
    }
}

#[cfg(feature = "hash-count")]
impl FsChallenger {
    fn pqgc_v40_snapshot(&self, tag: &str) {
        if pqgc_v40_active() {
            let FsState::Blake3Chain(c) = &self.state else { panic!("V40 chain") };
            assert!(c.buf.len() < 64 && self.run.len() <= 512);
            pqgc_v40_record(format!(
                "{tag}\t{}\t{}\t{}",
                pqgc_v39_hex(&pqgc_v39_cv(&c.cv)),
                pqgc_v39_hex(&c.buf),
                pqgc_v39_hex(&pqgc_v39_words(&self.run))
            ));
        }
    }
}
