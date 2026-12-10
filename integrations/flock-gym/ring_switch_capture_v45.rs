// Read-only Stage 1 ring-switch capture appended to crates/flock-core/src/pcs/ring_switch.rs.
// Preserves ordinary verify_succinct_with_grinding semantics verbatim.
#[cfg(feature = "hash-count")]
pub static PQGC_V45_RING_ENABLE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "hash-count")]
pub static PQGC_V45_RING_SITES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "hash-count")]
pub static PQGC_V45_RING_RECORDS: std::sync::Mutex<Vec<PqgcV45RingRecord>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(feature = "hash-count")]
#[derive(Clone, Debug)]
pub struct PqgcV45RingRecord {
    pub claim: F128,
    pub skip_weights: Vec<F128>,
    pub x_outer_0: F128,
    pub s_hat_v: Vec<F128>,
    pub grinding_nonce: u64,
    pub weights: Vec<F128>,
    pub claim_rhs: F128,
    pub claim_ok: bool,
    pub r_dprime: Vec<F128>,
    pub eq_r_dprime: Vec<F128>,
    pub s_hat_u: Vec<F128>,
    pub sumcheck_claim: F128,
}
