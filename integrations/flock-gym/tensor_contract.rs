// V13: static shared-prefix tensor schedules. All decisions depend only on
// CSC row support and public dimensions. The dynamic field values never
// influence the multiplication schedule.
pub static PQGC_TENSOR_MODE:std::sync::atomic::AtomicU8=std::sync::atomic::AtomicU8::new(0);
pub static PQGC_TENSOR_CALLS:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
pub static PQGC_TENSOR_MULS:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
pub static PQGC_TENSOR_PREDICTED:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
pub static PQGC_TENSOR_PREFIX:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
pub static PQGC_TENSOR_ORDER:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);

#[derive(Clone)]
struct PqgcTensorStep {
    bit:usize,
    // Each parent index is in the original (unpermuted) coordinate order.
    parents:Vec<(usize,bool,bool)>,
}
#[derive(Clone)]
struct PqgcTensorPlan {
    l:usize,d:usize,n:usize,
    prefix:usize,initial:Vec<usize>,steps:Vec<PqgcTensorStep>,
    cost:u64,baseline:u64,
}
fn pqgc_project(l:usize,live:&[bool],mask:usize)->Vec<bool>{
    let mut v=vec![false;live.len()];
    for (i,&used) in live.iter().enumerate(){
        if used{v[i%l+l*((i/l)&mask)]=true;}
    }
    v
}
impl PqgcTensorPlan {
    fn build(l:usize,d:usize,live:&[bool],mode:u8)->Self{
        assert!(l.is_power_of_two()&&d<=10&&live.len()<=65536);
        let size=1usize<<d;let n=l*size;
        assert_eq!(live.len(),n);assert!(mode<=2);
        let full=size-1;
        let counts:Vec<u64>=(0..size).map(|s|pqgc_project(l,live,s).iter().filter(|&&v|v).count() as u64).collect();
        // The cost of adding a coordinate to a projected mask is exactly the
        // number of live parents. Its low+high child pair costs one product.
        let mut rem=vec![0u64;size];let mut next=vec![usize::MAX;size];
        for s in (0..full).rev(){
            let mut best=u64::MAX;
            for bit in 0..d{if s&(1<<bit)==0{
                let v=counts[s]+rem[s|(1<<bit)];
                if v<best{best=v;next[s]=bit;}
            }}
            rem[s]=best;
        }
        let baseline=(0..d).map(|k|counts[(1<<k)-1]).sum::<u64>();
        let shared_cost=|s:usize| -> u64 {((1u64<<s.count_ones())-2)+counts[s]};
        let (prefix,cost)=match mode{
            0=>(0,baseline),
            1=>if d==0{(0,0)}else{(full,shared_cost(full))},
            _=>{
                let mut best=(0usize,rem[0]);
                for s in 1..size{
                    let v=shared_cost(s)+rem[s];
                    if v<best.1{best=(s,v);}
                }
                best
            },
        };
        let mut mask=prefix;let mut proj=pqgc_project(l,live,mask);
        let initial=proj.iter().enumerate().filter_map(|(i,&v)|v.then_some(i)).collect();
        let mut steps=Vec::new();
        while mask!=full{
            let bit=if mode==0{mask.count_ones() as usize}else{next[mask]};
            let after=pqgc_project(l,live,mask|(1<<bit));
            let parents=proj.iter().enumerate().filter_map(|(i,&v)|{
                if !v{return None;}
                let lo=after[i];let hi=after[i+l*(1<<bit)];assert!(lo||hi);
                Some((i,lo,hi))
            }).collect();
            steps.push(PqgcTensorStep{bit,parents});
            mask|=1<<bit;proj=after;
        }
        assert_eq!(proj,live);
        let realized=if prefix==0{0}else{(1u64<<prefix.count_ones())-2+counts[prefix]}+
            steps.iter().map(|s|s.parents.len() as u64).sum::<u64>();
        assert_eq!(cost,realized);
        Self{l,d,n,prefix,initial,steps,cost,baseline}
    }
    fn order_code(&self)->u64{
        // Nibble sequence, least significant first, bit indices + 1.
        self.steps.iter().enumerate().fold(0,|v,(i,s)|v|(((s.bit+1) as u64)<<(4*i)))
    }
    fn evaluate(&self,seed:&[F128],point:&[F128])->Vec<F128>{
        assert_eq!(seed.len(),self.l);assert_eq!(point.len(),self.d);
        let mut v=vec![F128::ZERO;self.n];
        if self.prefix==0{
            for &i in &self.initial{v[i]=seed[i];}
        }else{
            let size=1usize<<self.d;
            let mut high=vec![F128::ZERO;size];
            let mut done=0usize;
            for (b,&r) in point.iter().enumerate(){
                let bit=1usize<<b;
                if self.prefix&bit==0{continue;}
                if done==0{
                    high[0]=F128::ONE+r;high[bit]=r;
                }else{
                    for i in 0..size{if i&done==i{
                        let h=high[i]*r;
                        high[i]+=h;high[i|bit]=h;
                    }}
                }
                done|=bit;
            }
            for &i in &self.initial{v[i]=seed[i%self.l]*high[i/self.l];}
        }
        for step in &self.steps{
            let r=point[step.bit];let shift=self.l*(1<<step.bit);
            for &(i,lo,hi) in &step.parents{
                let w=v[i];
                if hi{
                    let h=w*r;v[i+shift]=h;v[i]=if lo{w+h}else{F128::ZERO};
                }else{assert!(lo);v[i]=w*(F128::ONE+r);}
            }
        }
        v
    }
}
impl CscCircuit {
    pub fn pqgc_warm_tensor(&self,l:usize,d:usize){
        let live=&self.pqgc_plan().live;
        self.pqgc_tensor_plans.get_or_init(||(
            PqgcTensorPlan::build(l,d,live,1),
            PqgcTensorPlan::build(l,d,live,2),
        ));
    }
    fn pqgc_row_weights(&self,seed:&[F128],row:&[F128],live:&[bool])->Vec<F128>{
        use std::sync::atomic::Ordering::Relaxed;
        let mode=PQGC_TENSOR_MODE.load(Relaxed);
        let selected=self.pqgc_tensor_plans.get().and_then(|(a,b)|{
            let p=match mode{1=>a,2=>b,_=>return None};
            (p.l==seed.len()&&p.d==row.len()&&p.n==live.len()).then_some(p)
        });
        #[cfg(feature="mul-count")]
        let start=crate::field::gf2_128::op_count::snapshot().native_muls;
        let result=if let Some(p)=selected{
            PQGC_TENSOR_CALLS.fetch_add(1,Relaxed);
            PQGC_TENSOR_PREFIX.store(p.prefix as u64,Relaxed);
            PQGC_TENSOR_ORDER.store(p.order_code(),Relaxed);
            PQGC_TENSOR_PREDICTED.store(p.cost,Relaxed);
            p.evaluate(seed,row)
        }else{pqgc_sparse_weights(seed,row,live)};
        #[cfg(feature="mul-count")]
        {
            let used=crate::field::gf2_128::op_count::snapshot().native_muls-start;
            if let Some(p)=selected{assert_eq!(used,p.cost,"fixed tensor plan cost");}
            PQGC_TENSOR_MULS.fetch_add(used,Relaxed);
        }
        result
    }
}
#[cfg(feature="mul-count")]
pub fn pqgc_tensor_test(l:usize,row:&[F128],live:&[bool],seed:&[F128],mode:u8)->(Vec<F128>,u64,u64,u64,u64){
    let p=PqgcTensorPlan::build(l,row.len(),live,mode);
    let start=crate::field::gf2_128::op_count::snapshot().native_muls;
    let v=p.evaluate(seed,row);
    assert_eq!(crate::field::gf2_128::op_count::snapshot().native_muls-start,p.cost);
    (v,p.cost,p.baseline,p.prefix as u64,p.order_code())
}
