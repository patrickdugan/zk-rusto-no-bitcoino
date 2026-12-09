
#[cfg(all(feature="hash-count",feature="mul-count"))]
pub static PQGC_V37_SITES:std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
#[cfg(all(feature="hash-count",feature="mul-count"))]
fn pqgc_v37_factored(rows:&[Vec<F128>],rs:&[F256],alpha:&[F128])->F256{
    let q=rows.len();let l=rows[0].len();
    assert!(q>0&&l>0&&rows.iter().all(|r|r.len()==l));
    let (k,a)=(rs.len(),alpha.len());
    let expected=match(q,l,k,a){(119,46,6,7)=>(119,23,24),(60,16,4,6)=>(59,8,7),(41,16,4,6)=>(43,8,7),_=>panic!("registered V37 shape")};
    let before=crate::pcs::pqgc_v35_snapshot();
    fn visit(w:F128,d:usize,start:usize,root:bool,alpha:&[F128],out:&mut[F128]){
        if d==0{out[start]=w;return;}
        let h=1<<(d-1);let r=alpha[d-1];let both=start+h<out.len();
        if root{visit(F128::ONE+r,d-1,start,false,alpha,out);if both{visit(r,d-1,start+h,false,alpha,out);}}
        else if both{let hi=w*r;visit(w+hi,d-1,start,false,alpha,out);visit(hi,d-1,start+h,false,alpha,out);}
        else{visit(w*(F128::ONE+r),d-1,start,false,alpha,out);}
    }
    let mut weights=vec![F128::ZERO;q];visit(F128::ONE,a,0,true,alpha,&mut weights);
    let mut sums=vec![F128::ZERO;l];
    for (row,&w) in rows.iter().zip(&weights){for (s,&x) in sums.iter_mut().zip(row){*s+=x*w;}}
    let mut lane:Vec<F256>=sums.chunks(2).map(|pair|{
        let lo=pair[0];let hi=pair.get(1).copied().unwrap_or(F128::ZERO);
        F256::from(lo)+rs[0]*(lo+hi)
    }).collect();
    for &r in &rs[1..]{
        lane=lane.chunks(2).map(|pair|{
            let lo=pair[0];let hi=pair.get(1).copied().unwrap_or(F256::ZERO);lo+r*(lo+hi)
        }).collect();
    }
    assert_eq!(lane.len(),1);
    let after=crate::pcs::pqgc_v35_snapshot();
    let (rw,sc,fu)=expected;
    assert_eq!((after.0-before.0,after.1-before.1,after.2-before.2,after.3-before.3),((q*l)as u64+rw+2*sc+3*fu,0,fu,sc));
    lane[0]
}
#[cfg(all(feature="hash-count",feature="mul-count"))]
pub(super) fn pqgc_v37_enforced(rows:&[Vec<F128>],rs:&[F256],alpha:&[F128])->F256{
    let orig=induce_enforced_sum(rows,rs,alpha);
    let opt=pqgc_v37_factored(rows,rs,alpha);assert_eq!(orig,opt,"V37 native formula");orig
}
