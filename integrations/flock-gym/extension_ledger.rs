// V20: source-defined extension categories; native semantics unchanged.
// Generic full products include the marked fixed and square subsets.
fn pqgc_ext_square(x:F256)->F256 {
    #[cfg(feature="mul-count")]
    crate::field::gf2_128::op_count::PQGC_EXT_SQUARE.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
    x*x
}
fn pqgc_ext_fixed(x:F256,c:F256)->F256 {
    #[cfg(feature="mul-count")]
    crate::field::gf2_128::op_count::PQGC_EXT_FIXED.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
    x*c
}
