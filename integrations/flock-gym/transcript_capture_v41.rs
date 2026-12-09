// Diagnostic prefix capture for one fixed synthetic native proof.
#[cfg(feature = "hash-count")]
pub static PQGC_V41_ENABLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "hash-count")]
pub static PQGC_V41_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "hash-count")]
pub static PQGC_V41_POWS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "hash-count")]
pub static PQGC_V41_HASHES: std::sync::Mutex<Vec<(u64, u32, u32)>> = std::sync::Mutex::new(Vec::new());
#[cfg(feature = "hash-count")]
pub static PQGC_V41_TRACE: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[cfg(feature = "hash-count")]
fn pqgc_v41_active() -> bool {
    PQGC_V41_ACTIVE.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(feature = "hash-count")]
fn pqgc_v41_record(s: String) {
    if pqgc_v41_active() {
        let mut rows = PQGC_V41_TRACE.lock().unwrap();
        assert!(rows.len() < 256 && s.len() < 16384, "bounded V41 trace");
        rows.push(s);
    }
}

#[cfg(feature = "hash-count")]
fn pqgc_v41_hash(counter: u64, len: u32, flags: u32) {
    if pqgc_v41_active() {
        let mut rows = PQGC_V41_HASHES.lock().unwrap();
        assert!(rows.len() < 256 && len <= 64 && (flags == CHAIN_ABSORB || flags == CHAIN_SQUEEZE));
        rows.push((counter, len, flags));
    }
}

#[cfg(feature = "hash-count")]
fn pqgc_v41_pow(nonce: u64, bits: u32, bytes: &[u8]) {
    if pqgc_v41_active() {
        assert!((1..=128).contains(&bits) && !bytes.is_empty() && bytes.len() <= 4096);
        PQGC_V41_POWS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        pqgc_v41_record(format!(
            "pow\t{bits}\t{}\t{}\t{}",
            bytes.len() / 16,
            pqgc_v39_hex(&nonce.to_le_bytes()),
            pqgc_v39_hex(bytes)
        ));
    }
}

#[cfg(feature = "hash-count")]
impl FsChallenger {
    fn pqgc_v41_snapshot(&self, tag: &str) {
        if pqgc_v41_active() {
            let FsState::Blake3Chain(c) = &self.state else { panic!("V41 chain") };
            assert!(c.buf.len() < 64 && self.run.len() <= 512);
            pqgc_v41_record(format!(
                "{tag}\t{}\t{}\t{}",
                pqgc_v39_hex(&pqgc_v39_cv(&c.cv)),
                pqgc_v39_hex(&c.buf),
                pqgc_v39_hex(&pqgc_v39_words(&self.run))
            ));
        }
    }
}
