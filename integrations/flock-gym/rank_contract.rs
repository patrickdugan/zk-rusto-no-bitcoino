// V15: joint A/B column-slice bases certified against the owning CSC.
// Each basis element is an original column; its coefficient is a fixed XOR
// of interleaved alpha-scaled/unscaled inner tensor entries.
pub static PQGC_RANK_MODE:std::sync::atomic::AtomicU8=std::sync::atomic::AtomicU8::new(0);
pub static PQGC_RANK_CALLS:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
pub static PQGC_RANK_PRODUCTS:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
pub static PQGC_RANK_BASIS:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
pub static PQGC_RANK_COEFF_XORS:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
const PQGC_RANK_N:usize=16384;
const PQGC_RANK_WORDS:usize=PQGC_RANK_N/64;

#[derive(Clone)]
struct PqgcRankTerm{id:usize,refs:Vec<usize>}
#[derive(Clone)]
struct PqgcRankPlan{width:usize,blocks:Vec<Vec<PqgcRankTerm>>,basis:u64,refs:u64}
impl PqgcRankPlan{
    fn parse(bytes:&[u8])->Result<Self,String>{
        if bytes.len()<24||bytes.len()>2*1024*1024||&bytes[..8]!=b"PQGCRNK1"{return Err("rank header/size".into());}
        let w=u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let count=u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        if !matches!(w,64|256)||count!=PQGC_RANK_N as u64/w{return Err("rank dimensions".into());}
        let w=w as usize;let mut off=24usize;
        let mut read=||->Result<usize,String>{
            let raw=bytes.get(off..off+4).ok_or("truncated rank plan")?;
            off+=4;Ok(u32::from_le_bytes(raw.try_into().unwrap()) as usize)
        };
        let mut blocks=Vec::with_capacity(count as usize);let mut basis=0u64;let mut refs=0u64;
        for h in 0..count as usize{
            let r=read()?;if r>2*w{return Err("slice rank bound".into());}
            let mut terms=Vec::with_capacity(r);let mut used=vec![false;2*w];
            for _ in 0..r{
                let id=read()?;let n=read()?;
                if id<2*h*w||id>=2*(h+1)*w||n==0||n>2*w{return Err("basis/reference range".into());}
                if used[id-2*h*w]{return Err("duplicate basis".into());}
                used[id-2*h*w]=true;
                let mut rr=Vec::with_capacity(n);
                for _ in 0..n{let v=read()?;if v>=2*w||rr.last().is_some_and(|&x|x>=v){return Err("coefficient reference order/range".into());}rr.push(v);}
                refs+=n as u64;if refs>150000{return Err("rank reference cap".into());}
                terms.push(PqgcRankTerm{id,refs:rr});
            }
            basis+=r as u64;blocks.push(terms);
        }
        if off!=bytes.len(){return Err("rank trailing bytes".into());}
        Ok(Self{width:w,blocks,basis,refs})
    }
    fn symbol(c:&CscCircuit,id:usize,dst:&mut[u64])->Result<(),String>{
        let (ptr,rows)=if id&1==0{(&c.a_col_ptr,&c.a_rows)}else{(&c.b_col_ptr,&c.b_rows)};
        let i=id>>1;
        if i>=PQGC_RANK_N||dst.len()!=PQGC_RANK_WORDS{return Err("rank symbolic shape".into());}
        dst.fill(0);
        for &r in &rows[ptr[i] as usize..ptr[i+1] as usize]{let r=r as usize;if r>=PQGC_RANK_N{return Err("rank row index".into());}dst[r/64]^=1u64<<(r%64);}
        Ok(())
    }
    fn certify(&self,c:&CscCircuit)->Result<(),String>{
        if c.n_cols!=PQGC_RANK_N||c.a_col_ptr.len()!=PQGC_RANK_N+1||c.b_col_ptr.len()!=PQGC_RANK_N+1{return Err("rank CSC shape".into());}
        let mut actual=vec![0u64;PQGC_RANK_WORDS];
        for (h,terms) in self.blocks.iter().enumerate(){
            let mut recon=vec![0u64;2*self.width*PQGC_RANK_WORDS];
            for t in terms{
                Self::symbol(c,t.id,&mut actual)?;
                if actual.iter().all(|&w|w==0){return Err("zero basis column".into());}
                for &j in &t.refs{
                    let start=j*PQGC_RANK_WORDS;
                    for k in 0..PQGC_RANK_WORDS{recon[start+k]^=actual[k];}
                }
            }
            for j in 0..2*self.width{
                Self::symbol(c,2*h*self.width+j,&mut actual)?;
                let start=j*PQGC_RANK_WORDS;
                if recon[start..start+PQGC_RANK_WORDS]!=actual[..]{return Err(format!("rank symbolic mismatch slice={h} form={j}"));}
            }
        }
        Ok(())
    }
    fn marginal(id:usize,ai:&[Option<usize>],bi:&[Option<usize>],av:&[F128],bv:&[F128])->F128{
        if id&1==0{ai[id>>1].map_or(F128::ZERO,|i|av[i])}else{bi[id>>1].map_or(F128::ZERO,|i|bv[i])}
    }
    fn evaluate(&self,alpha:F128,z:&[F128],col:&[F128],pin:Option<usize>,beta:Option<F128>,
        ai:&[Option<usize>],bi:&[Option<usize>],av:&[F128],bv:&[F128])->F128{
        assert_eq!(z.len(),64);assert_eq!(col.len(),8);
        let k=(self.width/64).trailing_zeros() as usize;
        // Apply alpha to the low seed once, before expanding the inner
        // high-coordinate tensor. No test of field values controls the work.
        let mut weights=Vec::with_capacity(2*self.width);
        for &v in z{weights.extend([alpha*v,v]);}
        for &r in &col[..k]{
            let n=weights.len();
            for i in 0..n{let h=weights[i]*r;weights[i]+=h;weights.push(h);}
        }
        let mut outer=vec![F128::ONE+col[k],col[k]];
        for &r in &col[k+1..]{
            let n=outer.len();for i in 0..n{let h=outer[i]*r;outer[i]+=h;outer.push(h);}
        }
        assert_eq!(outer.len(),self.blocks.len());
        let mut result=F128::ZERO;
        for (h,terms) in self.blocks.iter().enumerate(){
            let p=pin.filter(|p|p/self.width==h);
            if terms.is_empty()&&p.is_none(){continue;}
            let mut value=F128::ZERO;
            for t in terms{
                let coefficient=t.refs.iter().fold(F128::ZERO,|v,&i|v+weights[i]);
                value+=Self::marginal(t.id,ai,bi,av,bv)*coefficient;
            }
            if let (Some(p),Some(b))=(p,beta){value+=b*weights[2*(p%self.width)+1];}
            result+=value*outer[h];
        }
        result
    }
}
impl CscCircuit{
    pub fn pqgc_install_rank(&self,width:usize,bytes:&[u8])->Result<(),String>{
        let plan=PqgcRankPlan::parse(bytes)?;
        if plan.width!=width{return Err("wrong rank width".into());}
        plan.certify(self)?;
        let slot=match width{64=>&self.pqgc_rank64,256=>&self.pqgc_rank256,_=>return Err("rank width".into())};
        slot.set(plan).map_err(|_|"rank plan already installed".to_string())
    }
    pub fn pqgc_check_rank(&self,bytes:&[u8])->Result<(),String>{PqgcRankPlan::parse(bytes)?.certify(self)}
    fn pqgc_rank_contract(&self,alpha:F128,z:&[F128],col:&[F128],pin:Option<usize>,beta:Option<F128>,
        ai:&[Option<usize>],bi:&[Option<usize>],av:&[F128],bv:&[F128])->Option<F128>{
        use std::sync::atomic::Ordering::Relaxed;
        if self.n_cols!=PQGC_RANK_N||z.len()!=64||col.len()!=8{return None;}
        let plan=match PQGC_RANK_MODE.load(Relaxed){1=>self.pqgc_rank64.get()?,2=>self.pqgc_rank256.get()?,_=>return None};
        #[cfg(feature="mul-count")]
        let start=crate::field::gf2_128::op_count::snapshot().native_muls;
        let v=plan.evaluate(alpha,z,col,pin,beta,ai,bi,av,bv);
        PQGC_RANK_CALLS.fetch_add(1,Relaxed);
        PQGC_RANK_BASIS.store(plan.basis,Relaxed);
        PQGC_RANK_COEFF_XORS.store(plan.refs-plan.basis,Relaxed);
        #[cfg(feature="mul-count")]
        {
            let actual=crate::field::gf2_128::op_count::snapshot().native_muls-start;
            let k=(plan.width/64).trailing_zeros();
            let blocks=plan.blocks.iter().enumerate().filter(|(h,t)|!t.is_empty()||pin.is_some_and(|p|p/plan.width==*h)).count() as u64;
            let expected=plan.basis+64+128*((1u64<<k)-1)+((1u64<<(8-k))-2)+blocks+u64::from(pin.is_some()&&beta.is_some());
            assert_eq!(actual,expected,"rank contraction count");
            PQGC_RANK_PRODUCTS.store(actual,Relaxed);
        }
        Some(v)
    }
    pub fn pqgc_rank_numeric_test(&self,u:&[F128],z:&[F128],col:&[F128],alpha:F128,beta:Option<F128>){
        let p=self.pqgc_plan();
        let (av,bv)=self.pqgc_group_marginals(4,u,p);
        let pin=if beta.is_some(){self.const_pin}else{None};
        let high=pqgc_sparse_weights(&[F128::ONE],col,&vec![true;256]);
        let mut reference=F128::ZERO;
        for i in 0..PQGC_RANK_N{
            let mut a=alpha*PqgcRankPlan::marginal(2*i,&p.ai,&p.bi,&av,&bv)+PqgcRankPlan::marginal(2*i+1,&p.ai,&p.bi,&av,&bv);
            if pin==Some(i){a+=beta.unwrap();}
            reference+=a*z[i%64]*high[i/64];
        }
        for plan in [self.pqgc_rank64.get().unwrap(),self.pqgc_rank256.get().unwrap()]{
            assert_eq!(plan.evaluate(alpha,z,col,pin,beta,&p.ai,&p.bi,&av,&bv),reference);
        }
    }
}
