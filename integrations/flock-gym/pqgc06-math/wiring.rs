//! Fixed 12-layer Product GKR with externally supplied Fiat-Shamir words.
//! All choices of gates depend only on the public geometry.
use super::*;
use garbled_snark_verifier::circuit::{TRUE_WIRE as T, FALSE_WIRE as F};

const WORDS:usize=92+2+66*3+48+2+19+158+2;
const LIVE:usize=262144;
type Word=[WireId;128];
const ZERO:Word=[F;128];

struct Circuit<'a,C>(&'a mut C,WireId);
impl<C:CircuitContext> Circuit<'_,C>{
    fn plus(&mut self,a:Word,b:Word)->Word{
        std::array::from_fn(|i|xor(self.0,a[i],b[i]))
    }
    fn toggle(&mut self,mut a:Word)->Word{
        a[0]=xor(self.0,a[0],T);
        a
    }
    fn times(&mut self,a:Word,b:Word)->Word{
        field(self.0,&[a,b].concat()).try_into().unwrap()
    }
    fn line(&mut self,a:Word,b:Word,r:Word)->Word{
        let delta=self.plus(a,b);
        let d=self.times(delta,r);
        self.plus(a,d)
    }
    fn require(&mut self,a:Word,zero:bool){
        let mut any=a[0];
        for bit in &a[1..]{
            let out=self.0.issue_wire();
            self.0.add_gate(Gate::or(any,*bit,out));
            any=out;
        }
        let bit=if zero {xor(self.0,T,any)} else {any};
        let out=self.0.issue_wire();
        self.0.add_gate(Gate::and(self.1,bit,out));
        self.1=out;
    }
    fn same(&mut self,a:Word,b:Word){
        let delta=self.plus(a,b);
        self.require(delta,true);
    }
    fn eq(&mut self,r:&[Word])->Vec<Word>{
        let first=self.toggle(r[0]);
        let mut e=vec![first,r[0]];
        for &x in &r[1..]{
            for i in 0..e.len(){
                let t=self.times(e[i],x);
                e[i]=self.plus(e[i],t);
                e.push(t);
            }
        }
        e
    }
    // Horner in the field generator. One shift and four reductions per bit.
    fn linear(&mut self,rows:&[Word],coeff:&[u16])->Word{
        let mut sum=ZERO;
        for bit in (0..12).rev(){
            sum.rotate_right(1);
            for j in [1,2,7]{sum[j]=xor(self.0,sum[j],sum[0]);}
            for (&r,&k) in rows.iter().zip(coeff){
                if k>>bit&1==1 {sum=self.plus(sum,r);}
            }
        }
        sum
    }
    fn compile(&mut self,w:&[WireId],table:&[u16]){
        let words:Vec<Word>=w.chunks_exact(128).map(|x|x.try_into().unwrap()).collect();
        assert_eq!(words.len(),WORDS);
        let mut challenge=words[..92].iter().copied();
        let mut data=words[92..].iter().copied();
        let mut next=||data.next().unwrap();
        let (alpha,beta)=(challenge.next().unwrap(),challenge.next().unwrap());
        let (mut l,mut r)=(next(),next());
        self.same(l,r);
        self.require(l,false);
        let mut point=Vec::new();
        for _ in 0..12 {
            let lambda=challenge.next().unwrap();
            let lr=self.times(lambda,r);
            let mut claim=self.plus(l,lr);
            for old in &mut point {
                let (one,inf,zero)=(next(),next(),next());
                // Check g0 as an auxiliary input, avoiding exponentiation.
                let denom=self.toggle(*old);
                self.require(denom,false);
                let bound=self.line(zero,one,*old);
                self.same(claim,bound);
                let x=challenge.next().unwrap();
                *old=x;
                let linear=self.line(zero,one,x);
                let y=self.toggle(x);
                let curve=self.times(x,y);
                let term=self.times(inf,curve);
                claim=self.plus(linear,term);
            }
            let (a,b,d,e)=(next(),next(),next(),next());
            let ab=self.times(a,b);
            let de=self.times(d,e);
            let weighted=self.times(lambda,de);
            let gate=self.plus(ab,weighted);
            self.same(claim,gate);
            let close=challenge.next().unwrap();
            l=self.line(a,b,close);
            r=self.line(d,e,close);
            point.push(close);
        }
        assert!(challenge.next().is_none());
        let (f,g)=(next(),next());
        self.same(f,g);
        let rows=self.eq(&point[..7]);
        let slots=self.eq(&point[7..]);
        let (mut live,mut id,mut sigma)=(ZERO,ZERO,ZERO);
        for (i,col) in table.chunks_exact(128).enumerate(){
            if col.iter().all(|&v|v==65535){continue}
            let mut m=ZERO;
            let mut ids=[0;128];
            let mut sig=[0;128];
            for (j,&v) in col.iter().enumerate(){
                if v!=65535 {
                    assert!(v<4096);
                    m=self.plus(m,rows[j]);
                    ids[j]=(i*128+j) as u16;
                    sig[j]=v;
                }
            }
            let a=self.linear(&rows,&ids);
            let b=self.linear(&rows,&sig);
            for (sum,part) in [(&mut live,m),(&mut id,a),(&mut sigma,b)]{
                let t=self.times(slots[i],part);
                *sum=self.plus(*sum,t);
            }
        }
        let beta1=self.toggle(beta);
        let masked=self.times(beta1,live);
        let tail=self.toggle(masked);
        let base=self.plus(f,tail);
        for (value,expected) in [(id,l),(sigma,r)]{
            let term=self.times(alpha,value);
            let value=self.plus(base,term);
            self.same(value,expected);
        }
        let mut acc=ZERO;
        for &slot in &slots[..19]{
            let v=self.times(slot,next());
            acc=self.plus(acc,v);
        }
        for (i,count) in [128,30].into_iter().enumerate(){
            let mut col=ZERO;
            for &row in &rows[..count]{
                let t=self.times(row,next());
                col=self.plus(col,t);
            }
            let t=self.times(slots[19+i],col);
            acc=self.plus(acc,t);
        }
        self.same(f,acc);
        let digest=self.public_digest(&w[361*128..519*128]);
        for half in digest.as_flattened().chunks_exact(128){
            self.same(half.try_into().unwrap(),next());
        }
        assert!(data.next().is_none());
    }
}

enum Shape {
    Wiring(Vec<u16>),
    Path { words:usize, depth:usize, selectors:usize },
}

impl Shape {
    fn size(&self)->usize{
        match *self {
            Self::Wiring(_)=>WORDS*128,
            Self::Path{words,depth,selectors}=>
                words*128 + 256*(depth+(1usize<<selectors)) + depth + selectors,
        }
    }
}

fn build(c:&mut impl CircuitContext,w:&[WireId],shape:&Shape)->Vec<WireId>{
    let mut circuit=Circuit(c,T);
    match shape {
        Shape::Wiring(table)=>circuit.compile(w,table),
        Shape::Path{words,depth,selectors}=>circuit.path(w,*words,*depth,*selectors),
    }
    vec![circuit.1]
}

pub(super) fn run(mode:&str){
    let produce=matches!(mode,"garble"|"path-produce");
    let shape=if mode.starts_with("path-"){
        let [words,depth,selectors]=take::<3>().map(usize::from);
        assert!((1..=64).contains(&words) && depth<=15 && selectors<=7);
        Shape::Path{words,depth,selectors}
    } else {
        Shape::Wiring((0..4096).map(|_|u16::from_le_bytes(take())).collect())
    };
    let bits:Vec<_>=(0..shape.size()).map(|_|{
        let b=take::<1>()[0];
        assert!(b<2);
        b==1
    }).collect();
    if produce {
        let mode=G::new_with_seed(LIVE,take(),Table::default());
        let salt=*mode.gate_hasher_seed();
        let g:StreamingResult<G,_,Vec<GarbledWire>>=CircuitBuilder::run_streaming(
            Inputs(bits.len(),vec![]),mode,|c,w|build(c,w,&shape));
        let blocks=g.ciphertext_handler_result;
        eprintln!("{} logical={} nonfree={} physical={} bytes={} selected={} setup=120",
            if matches!(shape, Shape::Wiring(_)) {"wiring"} else {"path"},
            g.gate_count.total_gate_count(),g.gate_count.nonfree_gate_count(),
            blocks.len(),16*blocks.len(),bits.len()*16);
        for v in [salt,g.true_wire_constant.select(true),g.false_wire_constant.select(false)]{
            send(&v.to_le_bytes());
        }
        for b in [false,true]{send(&hash(salt,0,b,g.output_value[0].select(b)));}
        send(&(blocks.len() as u64).to_le_bytes());
        let mut buf=std::io::BufWriter::new(stdout().lock());
        for block in blocks {buf.write_all(&block.to_le_bytes()).unwrap();}
        for (w,b) in g.input_wire_values.iter().zip(bits){
            buf.write_all(&w.select(b).to_le_bytes()).unwrap();
        }
        buf.flush().unwrap();
    } else {
        let salt=S::from_le_bytes(take());
        let t=u128::from_le_bytes(take());
        let f=u128::from_le_bytes(take());
        let hashes:[[u8;32];2]=[take(),take()];
        let n=u64::from_le_bytes(take());
        assert!(n<=3000000);
        let mut blocks:Vec<_>=(0..n).map(|_|S::from_le_bytes(take())).collect();
        blocks.reverse();
        let active=bits.iter().map(|&b|EvaluatedWire::new(S::from_le_bytes(take()),b)).collect();
        assert_eq!(stdin().read(&mut [0]).unwrap(),0);
        let e:StreamingResult<E,_,Vec<EvaluatedWire>>=CircuitBuilder::streaming_evaluation(
            Inputs(bits.len(),active),LIVE,t,f,AesCcrGateHasher::new(salt),Table(blocks),|c,w|build(c,w,&shape));
        let [a,b]=[false,true].map(|x|hash(salt,0,x,e.output_value[0].active_label)==hashes[x as usize]);
        assert!(a^b);
        send(&[b as u8]);
    }
}

type U32=[WireId;32];
type Cv=[U32;8];
const IV:[u32;8]=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                  0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
fn constant(x:u32)->U32{std::array::from_fn(|i|if x>>i&1==1{T}else{F})}

impl<C:CircuitContext> Circuit<'_,C>{
    fn xor32(&mut self,a:U32,b:U32)->U32{
        std::array::from_fn(|i|xor(self.0,a[i],b[i]))
    }
    // Ripple carry: majority(a,b,k) = k XOR ((a XOR k) AND (b XOR k)).
    fn add32(&mut self,a:U32,b:U32)->U32{
        let mut k=F;
        std::array::from_fn(|i|{
            let ak=xor(self.0,a[i],k);
            let sum=xor(self.0,ak,b[i]);
            if i<31 {
                let bk=xor(self.0,b[i],k);
                let t=self.0.issue_wire();
                self.0.add_gate(Gate::and(ak,bk,t));
                k=xor(self.0,k,t);
            }
            sum
        })
    }
    fn compress(&mut self,cv:Cv,mut m:[U32;16],len:u32,flags:u32)->Cv{
        let mut v=[[F;32];16];
        v[..8].copy_from_slice(&cv);
        v[8..12].copy_from_slice(&IV.map(constant)[..4]);
        v[14]=constant(len);
        v[15]=constant(flags);
        for _ in 0..7{
            for (i,[a,b,c,d]) in [[0,4,8,12],[1,5,9,13],[2,6,10,14],[3,7,11,15],
                [0,5,10,15],[1,6,11,12],[2,7,8,13],[3,4,9,14]].into_iter().enumerate(){
                for (msg,s,t) in [(m[2*i],16,12),(m[2*i+1],8,7)]{
                    let x=self.add32(v[a],v[b]);
                    v[a]=self.add32(x,msg);
                    v[d]=self.xor32(v[d],v[a]);
                    v[d].rotate_left(s); // Little-endian bit array, integer ROTR.
                    v[c]=self.add32(v[c],v[d]);
                    v[b]=self.xor32(v[b],v[c]);
                    v[b].rotate_left(t);
                }
            }
            m=[2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8].map(|i|m[i]);
        }
        std::array::from_fn(|i|self.xor32(v[i],v[i+8]))
    }
    fn public_digest(&mut self,public:&[WireId])->Cv{
        assert!(!public.is_empty() && public.len()<=158*128);
        let iv=IV.map(constant);
        let mut parent:Option<Cv>=None;
        for chunk in public.chunks(8192){
            let mut cv=iv;
            for (i,b) in chunk.chunks(512).enumerate(){
                let mut m=[[F;32];16];
                m.as_flattened_mut()[..b.len()].copy_from_slice(b);
                let flags=(i==0) as u32 + 2*((i+1)*512>=chunk.len()) as u32;
                cv=self.compress(cv,m,(b.len()/8) as u32,flags);
            }
            parent=Some(match parent {
                None=>cv,
                Some(left)=>{
                    let m=[left,cv];
                    self.compress(iv,m.as_flattened().try_into().unwrap(),64,4)
                }
            });
        }
        parent.unwrap()
    }
}

impl<C:CircuitContext> Circuit<'_,C> {
    fn select_delta(&mut self, a:WireId, b:WireId, bit:WireId)->WireId {
        let x=xor(self.0,a,b);
        let out=self.0.issue_wire();
        self.0.add_gate(Gate::and(x,bit,out));
        out
    }

    // Sibling directions and cap selection are wires. Only the public
    // stratum prefix (constant for this slot) is removed by the adapter.
    fn path(&mut self, w:&[WireId], words:usize, depth:usize, selectors:usize) {
        let (row,rest)=w.split_at(words*128);
        let (siblings,rest)=rest.split_at(depth*256);
        let (cap,bits)=rest.split_at(256<<selectors);
        assert_eq!(bits.len(),depth+selectors);
        let mut h=self.public_digest(row); // one non-root chunk, counter 0
        for (i,other) in siblings.chunks_exact(256).enumerate(){
            let mut m=[[F;32];16];
            let flat=m.as_flattened_mut();
            for j in 0..256 {
                let a=h.as_flattened()[j];
                let swap=self.select_delta(a,other[j],bits[i]);
                flat[j]=xor(self.0,a,swap);
                flat[256+j]=xor(self.0,other[j],swap);
            }
            h=self.compress(IV.map(constant),m,64,4);
        }
        let mut layer=cap.to_vec();
        for &bit in &bits[depth..] {
            let mut next=Vec::with_capacity(layer.len()/2);
            for pair in layer.chunks_exact(512) {
                for j in 0..256 {
                    let delta=self.select_delta(pair[j],pair[256+j],bit);
                    next.push(xor(self.0,pair[j],delta));
                }
            }
            layer=next;
        }
        assert_eq!(layer.len(),256);
        for (a,b) in h.as_flattened().chunks_exact(128).zip(layer.chunks_exact(128)){
            self.same(a.try_into().unwrap(),b.try_into().unwrap());
        }
    }
}
