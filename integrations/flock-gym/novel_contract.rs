// Normalized LCH subspace evaluations are fixed linear maps of all 64
// bits of the query index. This is the pinned standard basis, NOT phi8.
// The native set-bit loop is a reference implementation of a fixed XOR map.
const PQGC_NOVEL_MAX: usize = 15;
fn pqgc_novel_columns() -> &'static [[F128;64]] {
    static COLS: std::sync::OnceLock<Vec<[F128;64]>> = std::sync::OnceLock::new();
    COLS.get_or_init(|| {
        let roots=eval_sk_at_vks(PQGC_NOVEL_MAX);
        let inv:Vec<F128>=roots.iter().map(|&v|{
            assert!(!v.is_zero(),"standard-basis denominator");
            v.inv()
        }).collect();
        let mut columns=vec![[F128::ZERO;64];PQGC_NOVEL_MAX];
        for i in 0..64 {
            let mut w=F128::new(1u64<<i,0);
            for k in 0..PQGC_NOVEL_MAX {
                columns[k][i]=w*inv[k];
                w=next_s(w,roots[k]);
            }
        }
        columns
    })
}
pub(super) fn pqgc_warm_novel_map(){let _=pqgc_novel_columns();}
fn pqgc_normalized_query(query:usize, n:usize)->Vec<F128>{
    assert!(n<=PQGC_NOVEL_MAX);
    let cols=pqgc_novel_columns();
    let mut out=vec![F128::ZERO;n];
    let mut bits=query as u64;
    while bits!=0 {
        let i=bits.trailing_zeros() as usize;
        for k in 0..n{out[k]+=cols[k][i];}
        bits &= bits-1;
    }
    out
}

pub(super) fn induced_basis_at_residual(
    log_msg_cols: usize,
    queries: &[usize],
    alpha: &[F128],
    fixed: &[F256],
    residual_log: usize,
) -> Vec<F256> {
    assert_eq!(fixed.len() + residual_log, log_msg_cols);
    #[cfg(feature="mul-count")]
    use crate::field::gf2_128::op_count::*;
    #[cfg(feature="mul-count")]
    let mode=if log_msg_cols<=PQGC_NOVEL_MAX{PQGC_NOVEL_MODE.load(Ordering::Relaxed)}else{0};
    #[cfg(not(feature="mul-count"))]
    let mode=0u8;
    #[cfg(feature="mul-count")]
    let measure=PQGC_NOVEL_MEASURE.load(Ordering::Relaxed);
    #[cfg(feature="mul-count")]
    let total_start=snapshot();
    let (sks_vks,inv)=if mode!=0{(Vec::new(),Vec::new())}else{
        let roots=eval_sk_at_vks(log_msg_cols);
        let inv=roots.iter().map(|&v|if v.is_zero(){F128::ZERO}else{v.inv()}).collect();
        (roots,inv)
    };
    #[cfg(feature="mul-count")]
    let setup_end=snapshot();
    #[cfg(feature="mul-count")]
    let mut map_muls=setup_end.native_muls-total_start.native_muls;
    let weights=build_eq_table(alpha);
    let mut per_query=Vec::with_capacity(queries.len());
    for (&query,&weight) in queries.iter().zip(&weights) {
        #[cfg(feature="mul-count")]
        let start=snapshot().native_muls;
        let w=if mode!=0{pqgc_normalized_query(query,log_msg_cols)}else{
            let mut w=vec![F128::ZERO;log_msg_cols];
            if log_msg_cols>0{
                w[0]=F128::new(query as u64,0);
                for k in 1..log_msg_cols{w[k]=next_s(w[k-1],sks_vks[k-1]);}
                for k in 0..log_msg_cols{w[k]*=inv[k];}
            }
            w
        };
        #[cfg(feature="mul-count")]
        {map_muls+=snapshot().native_muls-start;}
        let prefix=fixed.iter().zip(&w).fold(F256::ONE,|acc,(&p,&wk)|acc*(F256::ONE+p*(F128::ONE+wk)));
        per_query.push((weight,prefix,w[fixed.len()..].to_vec()));
    }
    #[cfg(feature="mul-count")]
    let tail_start=snapshot().native_muls;
    let result=if mode==2{
        let mut out=vec![F256::ZERO;1usize<<residual_log];
        for (weight,prefix,suffix) in &per_query{
            let mut terms=Vec::with_capacity(out.len());
            terms.push(*prefix * *weight);
            for &w in suffix{
                let n=terms.len();
                for i in 0..n{terms.push(terms[i]*w);}
            }
            for (dst,v) in out.iter_mut().zip(terms){*dst+=v;}
        }
        out
    }else{
        (0..1usize<<residual_log).map(|y|{
            per_query.iter().map(|&(weight,prefix,ref suffix)|{
                let tail=suffix.iter().enumerate().fold(F256::ONE,|acc,(j,&wk)|{
                    if (y>>j)&1==0{acc}else{acc*F256::from(wk)}
                });
                prefix*tail*weight
            }).fold(F256::ZERO,|a,b|a+b)
        }).collect()
    };
    #[cfg(feature="mul-count")]
    if measure{
        let end=snapshot();
        let tail=end.native_muls-tail_start;
        let q=per_query.len() as u64;
        let r=residual_log as u32;
        let n=1u64<<r;
        let old_tail=q*(5*n+if r==0{0}else{3*u64::from(r)*(n/2)});
        let want=if mode==2{2*q*n}else{old_tail};
        assert_eq!(tail,want,"novel residual tail count");
        if mode!=0{assert_eq!(map_muls,0,"warm linear map must use zero field products");}
        PQGC_NOVEL_CALLS.fetch_add(1,Ordering::Relaxed);
        PQGC_NOVEL_QUERIES.fetch_add(q,Ordering::Relaxed);
        PQGC_NOVEL_MAP_MULS.fetch_add(map_muls,Ordering::Relaxed);
        PQGC_NOVEL_MAP_INVS.fetch_add(setup_end.invs-total_start.invs,Ordering::Relaxed);
        PQGC_NOVEL_TAIL_MULS.fetch_add(tail,Ordering::Relaxed);
        PQGC_NOVEL_TOTAL_MULS.fetch_add(end.native_muls-total_start.native_muls,Ordering::Relaxed);
        PQGC_NOVEL_TOTAL_INVS.fetch_add(end.invs-total_start.invs,Ordering::Relaxed);
    }
    result
}
