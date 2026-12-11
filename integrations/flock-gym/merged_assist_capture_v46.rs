// Read-only Stage 2 (merged_assist) capture appended to crates/flock-core/src/pcs/jagged.rs.
// Preserves ordinary verify_batch_merged_core, verify_multipoint_twisted_core, and
// verify_frobenius_assist_core semantics verbatim.
#[cfg(feature = "hash-count")]
pub static PQGC_V46_MA_ENABLE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "hash-count")]
pub static PQGC_V46_ANCHOR_SITES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "hash-count")]
pub static PQGC_V46_MP_SITES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "hash-count")]
pub static PQGC_V46_MERGED_SITES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "hash-count")]
pub static PQGC_V46_ANCHOR_RECORD: std::sync::Mutex<Option<PqgcV46AnchorRecord>> =
    std::sync::Mutex::new(None);
#[cfg(feature = "hash-count")]
pub static PQGC_V46_MP_RECORD: std::sync::Mutex<Option<PqgcV46MpRecord>> =
    std::sync::Mutex::new(None);
#[cfg(feature = "hash-count")]
pub static PQGC_V46_MERGED_RECORD: std::sync::Mutex<Option<PqgcV46MergedRecord>> =
    std::sync::Mutex::new(None);

#[cfg(feature = "hash-count")]
#[derive(Clone, Debug)]
pub struct PqgcV46AnchorRecord {
    pub anchor_v: F128,
    pub anchor_running: F128,
    pub sigma: Vec<F128>,
    pub eq_cols: Vec<F128>,
    pub anchor_expect: F128,
    pub anchor_ok: bool,
    pub statement_count: usize,
}

#[cfg(feature = "hash-count")]
#[derive(Clone, Debug)]
pub struct PqgcV46MpRecord {
    pub assist_gamma: F128,
    pub mp_target: F128,
    pub mp_running: F128,
    pub point: Vec<F128>,
    pub g_at: F128,
    pub anchor_c: Vec<F128>,
    pub s_at: Option<F128>,
    pub multipoint_ok: bool,
    pub recombined_v: Option<F128>,
}

#[cfg(feature = "hash-count")]
#[derive(Clone, Debug)]
pub struct PqgcV46MergedRecord {
    pub merged_gammas: Vec<F128>,
    pub merged_target: F128,
    pub merged_running: F128,
    pub rho: Vec<F128>,
    pub coeffs: Vec<Vec<F128>>,
    pub assist_v: F128,
    pub q_eval: F128,
    pub merged_rhs: F128,
    pub merged_ok: bool,
}
