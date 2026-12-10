// PQGC-01B V10: fixed XOR schedule for CSC support sums.
// Standalone, pinned upstream matrix experiment. No verifier protocol changes.
use std::{collections::HashMap,env,fs,io::{BufWriter,Write},path::{Path,PathBuf},time::Instant};
use flock_core::{field::F128,r1cs::SparseBinaryMatrix,test_rng::Rng};
use flock_prover::r1cs_hashes::blake3::build_matrices;
const NONE:u32=u32::MAX;
const WIDTHS:[usize;3]=[4,8,12];
const MAX_CHAIN:usize=16;
const MAX_REFS:usize=60_000_000;
fn csc(m:&SparseBinaryMatrix,n:usize)->Vec<Vec<u16>>{
    assert!(n<=u16::MAX as usize);
    assert_eq!(m.rows.len(),n);
    let mut counts=vec![0usize;n];
    for row in m.rows.iter(){for &c in row{counts[c]+=1;}}
    let mut cols:Vec<Vec<u16>>=counts.into_iter().map(Vec::with_capacity).collect();
    for (r,row) in m.rows.iter().enumerate(){for &c in row{cols[c].push(r as u16);}}
    cols
}
fn group<'a>(cols:&'a [Vec<u16>],offset:usize)->(Vec<u32>,Vec<&'a [u16]>){
    let mut dict:HashMap<&[u16],u32>=HashMap::new();
    let mut ids=Vec::with_capacity(cols.len());
    let mut supports=Vec::new();
    for c in cols{
        if c.is_empty(){ids.push(NONE);continue;}
        let s=c.as_slice();
        let id=*dict.entry(s).or_insert_with(||{
            let i=(offset+supports.len()) as u32;
            supports.push(s);i
        });
        ids.push(id);
    }
    (ids,supports)
}
fn mask_for(s:&[u16],n:usize,width:usize,buf:&mut[u16]){
    buf.fill(0);
    for &r in s{
        let r=r as usize;assert!(r<n);
        buf[r/width]^=1u16<<(r%width);
    }
}
fn local(n:usize,width:usize,b:usize,m:u16,table:&mut[u32],gates:&mut Vec<(u32,u32)>)->u32{
    assert_ne!(m,0);
    if m.is_power_of_two(){let w=b*width+m.trailing_zeros() as usize;assert!(w<n);return w as u32;}
    let k=(b<<width)+m as usize;
    if table[k]!=NONE{return table[k];}
    let bit=m& m.wrapping_neg();
    let a=local(n,width,b,m^bit,table,gates);
    let c=local(n,width,b,bit,table,gates);
    let id=u32::try_from(n+gates.len()).unwrap();
    assert!(a<id&&c<id);
    gates.push((a,c));table[k]=id;id
}
struct Plan{
    n:usize,width:usize,neighbor:bool,
    gates:Vec<(u32,u32)>,refs:Vec<u32>,offsets:Vec<usize>,delta:Vec<bool>,
}
impl Plan{
    fn build(n:usize,supports:&[&[u16]],width:usize,neighbor:bool)->Self{
        assert!(n>0&&n<=u16::MAX as usize&&width<=12&&width>0);
        let blocks=n.div_ceil(width);
        let mut cache=vec![NONE;blocks*(1usize<<width)];
        let mut p=Self{n,width,neighbor,gates:Vec::new(),refs:Vec::new(),offsets:vec![0],delta:Vec::new()};
        let mut prev=vec![0u16;blocks];let mut cur=prev.clone();let mut chain=0usize;
        for &s in supports{
            mask_for(s,n,width,&mut cur);
            let direct=cur.iter().filter(|&&m|m!=0).count();
            let diff=cur.iter().zip(&prev).filter(|(a,b)|a!=b).count();
            let use_delta=neighbor&&!p.delta.is_empty()&&chain<MAX_CHAIN&&diff<direct.saturating_sub(1);
            for b in 0..blocks{
                let m=if use_delta{cur[b]^prev[b]}else{cur[b]};
                if m!=0{p.refs.push(local(n,width,b,m,&mut cache,&mut p.gates));}
            }
            assert!(p.refs.len()<=MAX_REFS,"bounded plan reference count");
            p.offsets.push(p.refs.len());p.delta.push(use_delta);
            chain=if use_delta{chain+1}else{0};std::mem::swap(&mut cur,&mut prev);
        }
        p
    }
    fn output_xors(&self)->u64{
        self.offsets.windows(2).zip(&self.delta).map(|(w,&d)|{
            let k=w[1]-w[0];if d{k as u64}else{k.saturating_sub(1) as u64}
        }).sum()
    }
    fn word_xors(&self)->u64{self.gates.len() as u64+self.output_xors()}
    fn verify(&self,supports:&[&[u16]])->(usize,u64){
        // Independently reconstruct every local wire's symbolic block mask,
        // then verify every full output against its raw matrix row indices.
        let blocks=self.n.div_ceil(self.width);
        let mut sym:Vec<(usize,u16)>=(0..self.n).map(|i|(i/self.width,1u16<<(i%self.width))).collect();
        let mut depths=vec![0u32;self.n];
        for &(a,b) in &self.gates{
            let a=a as usize;let b=b as usize;
            assert!(a<sym.len()&&b<sym.len());
            assert_eq!(sym[a].0,sym[b].0);
            let m=sym[a].1^sym[b].1;assert_ne!(m,0);
            sym.push((sym[a].0,m));depths.push(1+depths[a].max(depths[b]));
        }
        assert_eq!(self.delta.len(),supports.len());assert_eq!(self.offsets.len(),supports.len()+1);
        assert_eq!(self.offsets[0],0);assert_eq!(*self.offsets.last().unwrap(),self.refs.len());
        let mut expected=vec![0u16;blocks];let mut got=expected.clone();
        let mut out_depth=0u32;let mut max_depth=0u32;let mut chain=0usize;let mut max_chain=0usize;
        for (i,s) in supports.iter().enumerate(){
            let d=self.delta[i];
            if d{assert!(i>0&&self.neighbor);chain+=1;}else{got.fill(0);chain=0;}
            assert!(chain<=MAX_CHAIN);max_chain=max_chain.max(chain);
            let r=&self.refs[self.offsets[i]..self.offsets[i+1]];
            let mut top=if d{out_depth}else{0};
            for &wire in r{
                let (b,m)=sym[wire as usize];got[b]^=m;top=top.max(depths[wire as usize]);
            }
            // Reference independently toggles each raw index, including duplicates.
            expected.fill(0);
            for &row in *s{
                let row=row as usize;assert!(row<self.n);
                expected[row/self.width]^=1u16<<(row%self.width);
            }
            assert_eq!(got,expected,"symbolic support mismatch at {i}");
            let terms=r.len()+usize::from(d);
            // Balanced fan-in-two reduction: count unchanged, depth bounded.
            out_depth=top+if terms<=1{0}else{usize::BITS-(terms-1).leading_zeros()};
            max_depth=max_depth.max(out_depth);
        }
        (max_chain,u64::from(max_depth))
    }
    fn evaluate(&self,u:&[F128])->Vec<F128>{
        assert_eq!(u.len(),self.n);
        let mut w=u.to_vec();w.reserve(self.gates.len());
        for &(a,b) in &self.gates{let v=w[a as usize]+w[b as usize];w.push(v);}
        let mut out:Vec<F128>=Vec::with_capacity(self.delta.len());
        for (i,&d) in self.delta.iter().enumerate(){
            let refs=&self.refs[self.offsets[i]..self.offsets[i+1]];
            let mut it=refs.iter().map(|&j|w[j as usize]);
            let mut v=if d{out[i-1]}else{it.next().unwrap_or(F128::ZERO)};
            for x in it{v+=x;}
            out.push(v);
        }
        out
    }
    fn write(&self,path:&Path,aid:&[u32],bid:&[u32]){
        // Compact deterministic word-XOR program. Local gate wires are n+i;
        // each output folds referenced wires and optional preceding output.
        let mut f=BufWriter::new(fs::File::create(path).unwrap());
        f.write_all(b"PQGCXOR1").unwrap();
        fn num(f:&mut impl Write,x:usize){f.write_all(&u64::try_from(x).unwrap().to_le_bytes()).unwrap();}
        for x in [self.n,self.width,self.neighbor as usize,self.gates.len(),self.refs.len(),self.delta.len(),aid.len(),bid.len()]{num(&mut f,x);}
        for &(a,b) in &self.gates{f.write_all(&a.to_le_bytes()).unwrap();f.write_all(&b.to_le_bytes()).unwrap();}
        for &v in &self.refs{f.write_all(&v.to_le_bytes()).unwrap();}
        for &o in &self.offsets{num(&mut f,o);}
        for &d in &self.delta{f.write_all(&[d as u8]).unwrap();}
        for &v in aid.iter().chain(bid){f.write_all(&v.to_le_bytes()).unwrap();}
        f.flush().unwrap();
    }
}
fn direct(supports:&[&[u16]],u:&[F128])->Vec<F128>{
    supports.iter().map(|s|s.iter().fold(F128::ZERO,|v,&r|v+u[r as usize])).collect()
}
fn scatter(m:&SparseBinaryMatrix,u:&[F128],n:usize)->Vec<F128>{
    let mut out=vec![F128::ZERO;n];
    for (r,row) in m.rows.iter().enumerate(){for &c in row{out[c]+=u[r];}}
    out
}
fn mapped(ids:&[u32],g:&[F128])->Vec<F128>{ids.iter().map(|&i|if i==NONE{F128::ZERO}else{g[i as usize]}).collect()}
fn micro(){
    let mut rng=Rng::new(0xc0de_010b);let mut cases=0;let mut plans=0;
    for n in [1usize,3,8,15,16,17,32,63,64,65,127,129]{
        for t in 0..6{
            let mut s:Vec<Vec<u16>>=Vec::new();
            for i in 0..24{
                let mut v=if i%6==0{Vec::new()}else if i%6==1||(t%2==0&&i%6>=3){s[i-1].clone()}else{(0..(rng.next_u32() as usize%(2*n+1))).map(|_|(rng.next_u32() as usize%n) as u16).collect()};
                if i%6>=3&&t%2==0{v.extend([ (rng.next_u32() as usize%n) as u16,(rng.next_u32() as usize%n) as u16]);}
                s.push(v);
            }
            let supports:Vec<&[u16]>=s.iter().map(Vec::as_slice).collect();
            let u:Vec<F128>=(0..n).map(|_|rng.f128()).collect();let reference=direct(&supports,&u);
            for width in WIDTHS{for neighbor in [false,true]{
                let plan=Plan::build(n,&supports,width,neighbor);plan.verify(&supports);
                assert_eq!(plan.evaluate(&u),reference);plans+=1;
            }}
            cases+=1;
        }
    }
    println!("PQGC_MATRIX_XOR_MICRO cases={cases} plans={plans}");
}
fn main(){
    assert_eq!(usize::BITS,64);
    micro();
    let dir=PathBuf::from(env::var_os("PQGC_RECEIPT_DIR").expect("absolute receipt directory"));assert!(dir.is_absolute());fs::create_dir_all(&dir).unwrap();
    let t=Instant::now();
    let (a,b)=build_matrices();
    let matrix_build_us=t.elapsed().as_micros();
    let n=a.rows.len();assert_eq!(n,16384);assert_eq!(b.rows.len(),n);
    let t=Instant::now();
    let ac=csc(&a,n);let bc=csc(&b,n);
    let (aid,mut supports)=group(&ac,0);let na=supports.len();
    let (bid,bs)=group(&bc,na);let nb=bs.len();supports.extend(bs);
    assert_eq!((na,nb),(11083,11075),"exact V9 support groups");
    let group_build_us=t.elapsed().as_micros();
    let raw_terms:u64=supports.iter().map(|s|s.len() as u64).sum();
    let raw_xors:u64=supports.iter().map(|s|s.len().saturating_sub(1) as u64).sum();
    let nnz:u64=a.rows.iter().chain(b.rows.iter()).map(|r|r.len() as u64).sum();
    let mut rng=Rng::new(0xc0de_010a);
    let values=[(0..n).map(|_|rng.f128()).collect::<Vec<_>>(),(0..n).map(|i|if i%7==0{F128::ZERO}else if i%3==0{F128::ONE}else{rng.f128()}).collect::<Vec<_>>()];
    let t=Instant::now();let refs:Vec<_>=values.iter().map(|v|direct(&supports,v)).collect();let direct_eval_us=t.elapsed().as_micros();
    for (u,g) in values.iter().zip(&refs){
        assert_eq!(mapped(&aid,g),scatter(&a,u,n));assert_eq!(mapped(&bid,g),scatter(&b,u,n));
    }
    let mut best=u64::MAX;let mut best_arm=(0usize,false);
    for width in WIDTHS{for neighbor in [false,true]{
        let t=Instant::now();let p=Plan::build(n,&supports,width,neighbor);let build_us=t.elapsed().as_micros();
        let t=Instant::now();let (max_chain,max_depth)=p.verify(&supports);let verify_us=t.elapsed().as_micros();
        let t=Instant::now();
        for (u,g) in values.iter().zip(&refs){assert_eq!(&p.evaluate(u),g);}
        let eval_us=t.elapsed().as_micros();
        let xors=p.word_xors();let delta_count=p.delta.iter().filter(|&&d|d).count();
        if xors<best{
            best=xors;best_arm=(width,neighbor);p.write(&dir.join("matrix_xor_plan.bin"),&aid,&bid);
        }
        let row=format!("{{{}}}",[
            format!("\"schema\":\"pqgc01b-native-matrix-xor/v10\""),
            format!("\"width\":{width}"),format!("\"neighbor_delta\":{neighbor}"),
            format!("\"input_words\":{n}"),format!("\"a_groups\":{na}"),format!("\"b_groups\":{nb}"),
            format!("\"matrix_nnz\":{nnz}"),format!("\"group_raw_terms\":{raw_terms}"),format!("\"baseline_word_xors\":{raw_xors}"),
            format!("\"shared_subset_word_xors\":{}",p.gates.len()),format!("\"output_word_xors\":{}",p.output_xors()),
            format!("\"total_word_xors\":{xors}"),format!("\"total_bit_xors\":{}",128*xors),
            format!("\"nonfree_gates\":0"),format!("\"ref_count\":{}",p.refs.len()),format!("\"delta_outputs\":{delta_count}"),
            format!("\"max_delta_chain\":{max_chain}"),format!("\"balanced_depth_upper\":{max_depth}"),
            format!("\"verified_symbolic_groups\":{}",supports.len()),format!("\"numeric_cases\":2"),
            format!("\"full_scatter_parity\":true"),format!("\"matrix_build_us\":{matrix_build_us}"),format!("\"support_group_build_us\":{group_build_us}"),
            format!("\"plan_build_us\":{build_us}"),format!("\"symbolic_verify_us\":{verify_us}"),format!("\"plan_eval_us_two_cases\":{eval_us}"),
            format!("\"direct_eval_us_two_cases\":{direct_eval_us}"),format!("\"complete_verifier_garbled\":false")
        ].join(","));
        println!("PQGC_MATRIX_XOR {row}");
        fs::write(dir.join(format!("xor-{width}-{neighbor}.json")),row).unwrap();
    }}
    println!("PQGC_MATRIX_XOR_BEST width={} neighbor={} word_xors={} baseline={raw_xors}",best_arm.0,best_arm.1,best);
}
