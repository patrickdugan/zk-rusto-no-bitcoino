// V14: exact characteristic-two equality and factored four-state boundary.
fn pqgc_assist_mode()->u8 {
    #[cfg(feature="mul-count")]
    { return crate::field::gf2_128::op_count::PQGC_ASSIST_MODE.load(std::sync::atomic::Ordering::Relaxed); }
    #[cfg(not(feature="mul-count"))]
    { 0 }
}
fn pqgc_eq_linear(x:F128,y:F128)->F128 { F128::ONE+x+y }
fn pqgc_twisted_eq_at(gpow:&[F128],rho_pows:&[Vec<F128>],x:&[F128])->F128{
    #[cfg(feature="mul-count")]
    let start=crate::field::gf2_128::op_count::snapshot().native_muls;
    let mode=pqgc_assist_mode();
    let result=if mode>=1{
        rho_pows.iter().enumerate().map(|(j,rj)|{
            x.iter().enumerate().fold(gpow[j],|p,(i,&xi)|p*pqgc_eq_linear(xi,rj[i]))
        }).fold(F128::ZERO,|a,b|a+b)
    }else{twisted_eq_at(gpow,rho_pows,x)};
    #[cfg(feature="mul-count")]
    pqgc_record_eq(start,(rho_pows.len()*x.len()) as u64,mode);
    result
}
fn pqgc_eq_at(a:&[F128],b:&[F128])->F128{
    #[cfg(feature="mul-count")]
    let start=crate::field::gf2_128::op_count::snapshot().native_muls;
    let mode=pqgc_assist_mode();
    let result=if mode>=1{
        assert_eq!(a.len(),b.len());
        a.iter().zip(b).fold(F128::ONE,|p,(&x,&y)|p*pqgc_eq_linear(x,y))
    }else{eq_at(a,b)};
    #[cfg(feature="mul-count")]
    pqgc_record_eq(start,a.len().min(b.len()) as u64,mode);
    result
}
#[cfg(feature="mul-count")]
fn pqgc_record_eq(start:u64,factors:u64,mode:u8){
    use crate::field::gf2_128::op_count::*;
    use std::sync::atomic::Ordering::Relaxed;
    if PQGC_ASSIST_MEASURE.load(Relaxed){
        let muls=snapshot().native_muls-start;
        assert_eq!(muls,if mode>=1{factors}else{3*factors},"endpoint eq count");
        PQGC_ASSIST_EQ_CALLS.fetch_add(1,Relaxed);
        PQGC_ASSIST_EQ_FACTORS.fetch_add(factors,Relaxed);
        PQGC_ASSIST_EQ_MULS.fetch_add(muls,Relaxed);
    }
}
fn pqgc_boundary_reference(eq4:&[F128;4],g:&[F128;4],rc:F128,rd:F128,
    sparse:&[[[(usize,usize);2];4];4])->[F128;4]{
    let e=[(F128::ONE+rc)*(F128::ONE+rd),rc*(F128::ONE+rd),(F128::ONE+rc)*rd,rc*rd];
    let mut prev=[F128::ZERO;4];
    for (cd,&ecd) in e.iter().enumerate(){
        for (s,slot) in prev.iter_mut().enumerate(){
            let (i0,o0)=sparse[cd][s][0];let (i1,o1)=sparse[cd][s][1];
            *slot+=ecd*(eq4[i0]*g[o0]+eq4[i1]*g[o1]);
        }
    }
    prev
}
fn pqgc_boundary_factored(eq4:&[F128;4],g:&[F128;4],rc:F128,rd:F128)->[F128;4]{
    // h[i]=eq4[i]*rc, l[i]=eq4[i]*(1+rc). 4 products.
    let h:[F128;4]=std::array::from_fn(|i|eq4[i]*rc);
    let l:[F128;4]=std::array::from_fn(|i|eq4[i]+h[i]);
    let (u,v,w,x,y,z)=(l[0],l[3]+h[2],h[1],l[2],l[1]+h[0],h[3]);
    // Interpolation of the next comparison bit for each next carry. 2 products.
    let m0=g[0]+rd*(g[0]+g[2]);
    let m1=g[1]+rd*(g[1]+g[3]);
    // Three terms per input carry/comparison state. 12 products.
    [
        u*m0+v*g[0]+w*m1,
        x*g[0]+y*m1+z*g[1],
        u*g[2]+v*m0+w*g[3],
        x*m0+y*g[3]+z*m1,
    ]
}
#[cfg(feature="mul-count")]
pub fn pqgc_boundary_test(eq4:&[F128;4],g:&[F128;4],rc:F128,rd:F128)->([F128;4],[F128;4]){
    let sparse=assist_sparse_transitions();
    let start=crate::field::gf2_128::op_count::snapshot().native_muls;
    let a=pqgc_boundary_reference(eq4,g,rc,rd,&sparse);
    let mid=crate::field::gf2_128::op_count::snapshot().native_muls;
    let b=pqgc_boundary_factored(eq4,g,rc,rd);
    let end=crate::field::gf2_128::op_count::snapshot().native_muls;
    assert_eq!((mid-start,end-mid),(52,18));
    (a,b)
}
#[cfg(feature="mul-count")]
pub fn pqgc_eq_test(a:&[F128],b:&[F128])->(F128,F128){
    let old=eq_at(a,b);
    let new=a.iter().zip(b).fold(F128::ONE,|p,(&x,&y)|p*pqgc_eq_linear(x,y));
    (old,new)
}
