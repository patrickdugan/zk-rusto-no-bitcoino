// PQGC-01B V12: certified fixed transposes, attached to the owning CSC.
// The source-generated plans are checked against every column before use.
pub static PQGC_DAG_CALLS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
pub static PQGC_DAG_WORD_XORS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
const PQGC_DAG_ZERO:u32=u32::MAX;
const PQGC_DAG_N:usize=16384;
const PQGC_DAG_MAX_GATES:usize=150_000;
#[derive(Clone)]
struct PqgcDag {
    gates:Vec<(u32,u32)>,
    a:Vec<u32>,
    b:Vec<u32>,
}
impl PqgcDag {
    fn parse(data:&[u8])->Result<Self,String>{
        if data.len()<40||data.len()>4*1024*1024||&data[..8]!=b"PQGCDAG1"{
            return Err("invalid DAG header/size".into());
        }
        let get64=|i:usize|u64::from_le_bytes(data[i..i+8].try_into().unwrap());
        let n=get64(8);let g=get64(16);let a=get64(24);let b=get64(32);
        if n!=PQGC_DAG_N as u64||a!=n||b!=n||g>PQGC_DAG_MAX_GATES as u64{
            return Err("unsupported DAG dimensions".into());
        }
        let n=n as usize;let g=g as usize;
        if data.len()!=40+8*g+8*n{return Err("DAG length".into());}
        let mut pos=40usize;
        let mut get32=||{let x=u32::from_le_bytes(data[pos..pos+4].try_into().unwrap());pos+=4;x};
        let mut gates=Vec::with_capacity(g);
        for i in 0..g{
            let a=get32();let b=get32();
            if a as usize>=n+i||b as usize>=n+i||a==b{return Err("DAG topology".into());}
            gates.push((a,b));
        }
        let mut outputs=Vec::with_capacity(2*n);
        for _ in 0..2*n{
            let id=get32();
            if id!=PQGC_DAG_ZERO&&id as usize>=n+g{return Err("DAG output index".into());}
            outputs.push(id);
        }
        let b=outputs.split_off(n);
        Ok(Self{gates,a:outputs,b})
    }
    fn certify(&self,c:&CscCircuit)->Result<(),String>{
        if c.n_cols!=PQGC_DAG_N{return Err("matrix width".into());}
        let n=c.n_cols;let words=n/64;
        let mut symbols=vec![0u64;(n+self.gates.len())*words];
        for i in 0..n{symbols[i*words+i/64]=1u64<<(i%64);}
        for (i,&(a,b)) in self.gates.iter().enumerate(){
            let dst=(n+i)*words;let a=a as usize*words;let b=b as usize*words;
            for k in 0..words{symbols[dst+k]=symbols[a+k]^symbols[b+k];}
        }
        let mut expected=vec![0u64;words];
        for (ptr,rows,outputs) in [
            (&c.a_col_ptr,&c.a_rows,&self.a),(&c.b_col_ptr,&c.b_rows,&self.b)
        ]{
            if ptr.len()!=n+1||outputs.len()!=n{return Err("CSC width".into());}
            for (i,&id) in outputs.iter().enumerate(){
                expected.fill(0);
                for &r in &rows[ptr[i] as usize..ptr[i+1] as usize]{
                    let r=r as usize;if r>=n{return Err("CSC row index".into());}
                    expected[r/64]^=1u64<<(r%64);
                }
                let ok=if id==PQGC_DAG_ZERO{expected.iter().all(|&x|x==0)}else{
                    let start=id as usize*words;symbols[start..start+words]==expected[..]
                };
                if !ok{return Err(format!("DAG symbolic column mismatch {i}"));}
            }
        }
        Ok(())
    }
    fn evaluate(&self,u:&[F128])->(Vec<F128>,Vec<F128>){
        assert_eq!(u.len(),PQGC_DAG_N);
        let mut v=u.to_vec();v.reserve(self.gates.len());
        for &(a,b) in &self.gates{let x=v[a as usize]+v[b as usize];v.push(x);}
        let read=|ids:&[u32]|ids.iter().map(|&w|if w==PQGC_DAG_ZERO{F128::ZERO}else{v[w as usize]}).collect();
        (read(&self.a),read(&self.b))
    }
}
impl CscCircuit{
    /// OnceLock belongs to this immutable CSC. A plan may be installed only
    /// after exact symbolic equality to both actual matrices is established.
    pub fn pqgc_install_dag(&self,mode:u8,bytes:&[u8])->Result<(),String>{
        let slot=match mode{3=>&self.pqgc_sequential_dag,4=>&self.pqgc_balanced_dag,_=>return Err("invalid DAG mode".into())};
        let plan=PqgcDag::parse(bytes)?;
        plan.certify(self)?;
        slot.set(plan).map_err(|_|"DAG slot already installed".to_string())
    }
    pub fn pqgc_check_dag(&self,bytes:&[u8])->Result<(),String>{PqgcDag::parse(bytes)?.certify(self)}
    fn pqgc_dag(&self,mode:u8)->Option<&PqgcDag>{
        match mode{3=>self.pqgc_sequential_dag.get(),4=>self.pqgc_balanced_dag.get(),_=>None}
    }
    fn pqgc_group_marginals(&self,mode:u8,u:&[F128],plan:&PqgcSupportPlan)->(Vec<F128>,Vec<F128>){
        use std::sync::atomic::Ordering::Relaxed;
        if let Some(dag)=self.pqgc_dag(mode){
            let (a,b)=dag.evaluate(u);
            let mut av=vec![F128::ZERO;plan.ag.len()];let mut bv=vec![F128::ZERO;plan.bg.len()];
            for i in 0..self.n_cols{
                if let Some(j)=plan.ai[i]{av[j]=a[i];}
                if let Some(j)=plan.bi[i]{bv[j]=b[i];}
            }
            PQGC_DAG_CALLS.fetch_add(1,Relaxed);
            PQGC_DAG_WORD_XORS.fetch_add(dag.gates.len() as u64,Relaxed);
            (av,bv)
        }else{
            // An unavailable or inapplicable plan leaves the exact CSC path.
            let av=plan.ag.iter().map(|&(lo,hi)|gather_sum(&self.a_rows[lo..hi],u)).collect();
            let bv=plan.bg.iter().map(|&(lo,hi)|gather_sum(&self.b_rows[lo..hi],u)).collect();
            (av,bv)
        }
    }
}
