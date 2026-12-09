// Fixture-only entry into the pinned original final residual arithmetic.
// All supplied values use canonical F128 low/high coordinate order.
#[cfg(feature="hash-count")]
pub(super) fn pqgc_v33_tail(words:&[F128])->(F256,bool){
    assert_eq!(words.len(),159);
    fn ext_vec(words:&[F128])->Vec<F256>{assert_eq!(words.len()%2,0);words.chunks_exact(2).map(|p|F256::new(p[0],p[1])).collect()}
    let mut residual=ext_vec(&words[..16]);
    let induced=[ext_vec(&words[16..32]),ext_vec(&words[32..48]),words[48..56].iter().copied().map(F256::from).collect::<Vec<_>>()];
    let initial=ext_vec(&words[56..68]);let levels=vec![ext_vec(&words[68..76]),ext_vec(&words[76..84])];
    let original=residual_original_challenges(&initial,&levels,0);
    assert_eq!(original.len(),12);
    let scale=coordinate_factor_product(&levels,0);
    for value in &mut residual{*value*=scale;}
    let mut at=84;
    for (j,(len,split)) in [(15,None),(10,Some(0usize)),(10,Some(0)),(7,Some(1)),(7,Some(1))].into_iter().enumerate(){
        let point=&words[at..at+len];at+=len;
        let (fixed,coordinate_scale)=match split{
            None=>(original.clone(),coordinate_factor_product(&levels,0)),
            Some(split_level)=>{
                let mut fixed=levels[split_level].clone();
                for later in &levels[split_level+1..]{fixed.extend_from_slice(&later[1..]);}
                (fixed,coordinate_factor_product(&levels,split_level+1))
            }
        };
        assert_eq!(fixed.len()+3,point.len());
        let values=eq_residual(point,&fixed,3,coordinate_scale*words[133+j]);
        for (dst,v) in residual.iter_mut().zip(values){*dst+=v;}
    }
    assert_eq!(at,133);
    for g in 0..3{
        let scale=coordinate_factor_product(&levels,g)*words[138+g];
        for (dst,v) in residual.iter_mut().zip(&induced[g]){*dst+=*v*scale;}
    }
    let claim=F256::new(words[157],words[158]);
    let value=split_inner_product(&words[141..157],&split_basis(&residual));
    (value,value==claim)
}
