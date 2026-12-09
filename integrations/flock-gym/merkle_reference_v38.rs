
#[cfg(all(feature="hash-count",feature="mul-count"))]
pub static PQGC_V38_SITES:std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
#[cfg(all(feature="hash-count",feature="mul-count"))]
fn pqgc_v38_pairs(cap:&[Hash],queries:&[usize],rows:&[Vec<F128>],paths:&[Hash],d:usize)->(Vec<[u8;64]>,bool){
    let sched=LevelSchedule::decompose(queries.len(),d);let p=d-sched.cap_depth();let k=cap.len();
    assert!(p>0&&rows.len()==queries.len()&&paths.len()==queries.len()*p&&k==1usize<<sched.cap_depth());
    for (&q,(c,j)) in queries.iter().zip(sched.query_strata()){assert!(q<(1usize<<d)&&q>>(d-c)==j);}
    let mut pairs=Vec::<[u8;64]>::with_capacity(queries.len());let mut ok=true;
    for (i,(&q,row)) in queries.iter().zip(rows).enumerate(){
        let data:Vec<u8>=row.iter().flat_map(|w|[w.lo.to_le_bytes(),w.hi.to_le_bytes()].concat()).collect();
        let mut cv=hash_leaf(&data,HashKind::Blake3);let mut idx=q;let mut pair=[0u8;64];
        for (h,sib) in paths[i*p..(i+1)*p].iter().enumerate(){
            let (left,right)=if idx&1==0{(cv,*sib)}else{(*sib,cv)};
            pair[..32].copy_from_slice(&left);pair[32..].copy_from_slice(&right);idx>>=1;
            if h+1<p{cv=merkle::hash_pair(&left,&right,HashKind::Blake3);}
        }
        if i<k{assert_eq!(idx,i);let a:Hash=pair[..32].try_into().unwrap();let b:Hash=pair[32..].try_into().unwrap();ok&=merkle::hash_pair(&a,&b,HashKind::Blake3)==cap[i];}
        else{ok&=pair==pairs[idx];}
        pairs.push(pair);
    }
    (pairs,ok)
}
#[cfg(all(feature="hash-count",feature="mul-count"))]
pub fn pqgc_v38_fixture(cap:&[Hash],queries:&[usize],rows:&[Vec<F128>],paths:&[Hash],d:usize,width:usize)->(bool,bool,Vec<[u8;64]>){
    let sched=LevelSchedule::decompose(queries.len(),d);
    let ok=verify_level_opens(cap,1usize<<d,queries,rows,width,paths,HashKind::Blake3,&sched);
    let (pairs,shared)=pqgc_v38_pairs(cap,queries,rows,paths,d);
    (ok,shared,pairs)
}
