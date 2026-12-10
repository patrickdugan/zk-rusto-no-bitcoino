
#[cfg(all(feature="hash-count",feature="mul-count"))]
fn pqgc_v36_replay(target:F128,ys:&[F128],betas:&[F128],enforced:&[F256],bs:&[F128],rs:&[F256],msgs:&[SumcheckMessage256])->F256{
    assert_eq!((ys.len(),betas.len(),enforced.len(),bs.len(),rs.len(),msgs.len()),(5,5,3,3,14,21));
    let mut claim=F256::from(target)+F256::from(betas[0]*ys[0]);
    let mut tx=1;let mut quad=RoundQuad256::from_msg(msgs[0],claim);
    for i in 0..14{
        if i==6||i==10{
            let k=if i==6{1}else{3};
            for j in k..k+2{
                let intro=RoundQuad256::from_msg(msgs[tx],F256::from(ys[j]));tx+=1;
                quad=quad.fold(intro,betas[j]);claim+=F256::from(betas[j]*ys[j]);
            }
            let k=if i==6{0}else{1};
            let intro=RoundQuad256::from_msg(msgs[tx],enforced[k]);tx+=1;
            quad=quad.fold(intro,bs[k]);claim+=enforced[k]*bs[k];
        }
        claim=quad.eval(rs[i]);
        quad=RoundQuad256::from_msg(msgs[tx],claim);tx+=1;
    }
    claim+=enforced[2]*bs[2];assert_eq!(tx,21);claim
}
#[cfg(all(feature="hash-count",feature="mul-count"))]
fn pqgc_v36_check(before:(u64,u64,u64,u64),after:(u64,u64,u64,u64),base:u64){
    assert_eq!((after.0-before.0,after.1-before.1,after.2-before.2,after.3-before.3),(base,0,42,21));
}
#[cfg(all(feature="hash-count",feature="mul-count"))]
pub(super) fn pqgc_v36_claim(w:&[F128])->F256{
    assert_eq!(w.len(),133);
    let ext=|i:usize|F256::new(w[i],w[i+1]);
    let e:Vec<_>=(0..3).map(|i|ext(12+2*i)).collect();
    let r:Vec<_>=(0..14).map(|i|ext(21+2*i)).collect();
    let m:Vec<_>=(0..21).map(|i|SumcheckMessage256{u_0:ext(49+4*i),u_2:ext(51+4*i)}).collect();
    let before=crate::pcs::pqgc_v35_snapshot();
    let result=pqgc_v36_replay(w[0]*w[1],&w[2..7],&w[7..12],&e,&w[18..21],&r,&m);
    pqgc_v36_check(before,crate::pcs::pqgc_v35_snapshot(),174);result
}
