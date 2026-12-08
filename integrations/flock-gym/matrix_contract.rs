// PQGC-01B V7: one-slot CSC matrix contraction with fixed support.
pub static PQGC_MATRIX_MODE: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(0);
pub static PQGC_MATRIX_USED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
pub static PQGC_MATRIX_ROWS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
pub static PQGC_MATRIX_COLS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
pub static PQGC_MATRIX_A_GROUPS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
pub static PQGC_MATRIX_B_GROUPS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
pub static PQGC_MATRIX_PAIR_GROUPS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Full-size output, with structurally unused entries zeroed. A fixed
/// support tree determines every multiplication; no challenge-value pruning.
pub fn pqgc_sparse_weights(seed: &[F128], point: &[F128], live: &[bool]) -> Vec<F128> {
    assert!(seed.len().is_power_of_two());
    assert_eq!(live.len(), seed.len() << point.len());
    let mut levels = vec![live.to_vec()];
    for _ in point {
        let prev = levels.last().unwrap();
        let n = prev.len()/2;
        levels.push((0..n).map(|i|prev[i]||prev[i+n]).collect());
    }
    levels.reverse();
    let mut v: Vec<F128> = seed.iter().zip(&levels[0]).map(|(&x,&used)|if used{x}else{F128::ZERO}).collect();
    for (k,&r) in point.iter().enumerate() {
        let n=v.len();
        let mut next=vec![F128::ZERO;2*n];
        for i in 0..n {
            let low=levels[k+1][i];let high=levels[k+1][i+n];
            if high {
                next[i+n]=v[i]*r;
                if low {next[i]=v[i]+next[i+n];}
            } else if low {next[i]=v[i]*(F128::ONE+r);}
        }
        v=next;
    }
    v
}
fn pqgc_supports<'a>(ptr:&[u32], rows:&'a [u32]) -> (Vec<Option<usize>>,Vec<&'a [u32]>) {
    use std::collections::HashMap;
    let mut dict:HashMap<&[u32],usize>=HashMap::new();
    let mut ids=Vec::with_capacity(ptr.len()-1);
    let mut groups=Vec::new();
    for c in 0..ptr.len()-1 {
        let s=&rows[ptr[c] as usize..ptr[c+1] as usize];
        if s.is_empty(){ids.push(None);continue;}
        let id=*dict.entry(s).or_insert_with(||{let i=groups.len();groups.push(s);i});
        ids.push(Some(id));
    }
    (ids,groups)
}
impl CscCircuit {
    pub fn pqgc_contract(&self, mode:u8, alpha:F128, seed:&[F128], row:&[F128],
        z:&[F128], col:&[F128], beta:Option<F128>) -> F128 {
        use std::{collections::HashMap,sync::atomic::Ordering::Relaxed};
        assert!(mode==1||mode==2);
        let n=self.n_cols;let l=seed.len();
        assert_eq!(l,z.len());assert_eq!(n,l<<row.len());assert_eq!(row.len(),col.len());
        let pin=if beta.is_some(){self.const_pin}else{None};
        let (ai,ag)=pqgc_supports(&self.a_col_ptr,&self.a_rows);
        let (bi,bg)=pqgc_supports(&self.b_col_ptr,&self.b_rows);
        let mut live=vec![false;n];
        for &i in self.a_rows.iter().chain(&self.b_rows){live[i as usize]=true;}
        let cols:Vec<bool>=(0..n).map(|i|ai[i].is_some()||bi[i].is_some()||pin==Some(i)).collect();
        let u=pqgc_sparse_weights(seed,row,&live);
        let av:Vec<F128>=ag.iter().map(|s|gather_sum(s,&u)).collect();
        let bv:Vec<F128>=bg.iter().map(|s|gather_sum(s,&u)).collect();
        PQGC_MATRIX_USED.fetch_add(1,Relaxed);
        PQGC_MATRIX_ROWS.store(live.iter().filter(|&&x|x).count() as u64,Relaxed);
        PQGC_MATRIX_COLS.store(cols.iter().filter(|&&x|x).count() as u64,Relaxed);
        PQGC_MATRIX_A_GROUPS.store(ag.len() as u64,Relaxed);
        PQGC_MATRIX_B_GROUPS.store(bg.len() as u64,Relaxed);
        let bval=|id:Option<usize>|id.map_or(F128::ZERO,|i|bv[i]);
        if mode==2 {
            let v=pqgc_sparse_weights(z,col,&cols);
            let mut aa=vec![F128::ZERO;av.len()];let mut bb=vec![F128::ZERO;bv.len()];
            for i in 0..n {
                if let Some(j)=ai[i]{aa[j]+=v[i];}
                if let Some(j)=bi[i]{bb[j]+=v[i];}
            }
            let a=inner_product(&av,&aa);let b=inner_product(&bv,&bb);
            let mut result=alpha*a+b;
            if let (Some(p),Some(b))=(pin,beta){result+=b*v[p];}
            return result;
        }
        let ah:Vec<F128>=av.iter().map(|&v|alpha*v).collect();
        let aval=|id:Option<usize>|id.map_or(F128::ZERO,|i|ah[i]);
        let high=pqgc_sparse_weights(&[F128::ONE],col,&vec![true;n/l]);
        let mut partial=vec![F128::ZERO;l];
        // First appearance ordering keeps the execution plan deterministic.
        let mut map:HashMap<(usize,Option<usize>,Option<usize>),usize>=HashMap::new();
        let mut groups:Vec<((usize,Option<usize>,Option<usize>),F128)>=Vec::new();
        for i in 0..n {
            if !cols[i]{continue;}
            let key=(i%l,ai[i],bi[i]);
            if pin==Some(i) {
                partial[i%l]+=(aval(ai[i])+bval(bi[i])+beta.unwrap())*high[i/l];
                continue;
            }
            let id=*map.entry(key).or_insert_with(||{let j=groups.len();groups.push((key,F128::ZERO));j});
            groups[id].1+=high[i/l];
        }
        PQGC_MATRIX_PAIR_GROUPS.store(groups.len() as u64,Relaxed);
        for ((s,a,b),w) in groups {partial[s]+=(aval(a)+bval(b))*w;}
        inner_product(&partial,z)
    }
}
