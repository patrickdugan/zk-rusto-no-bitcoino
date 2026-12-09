//! Synthetic fixture parity against pinned Flock, with the original helpers.
use flock_core::{field::{F128,F256},pcs::ligerito::{pqgc_v33_tail,pqgc_v33_induced}};
use std::{env,fs,path::Path};
use sha2::{Sha256,Digest};
fn decode(s:&str,n:usize)->Vec<u8>{assert_eq!(s.len(),2*n);(0..n).map(|i|u8::from_str_radix(&s[2*i..2*i+2],16).unwrap()).collect()}
fn bit(b:&[u8],i:usize)->usize{usize::from(b[i/8]>>(i%8)&1)}
fn word(b:&[u8],i:usize)->F128{let x=(0..128).fold(0u128,|v,j|v|((bit(b,i+j)as u128)<<j));F128::new(x as u64,(x>>64)as u64)}
fn words(b:&[u8],i:usize,n:usize)->Vec<F128>{(0..n).map(|j|word(b,i+128*j)).collect()}
fn ext_words(w:&[F128])->Vec<F256>{assert_eq!(w.len()%2,0);w.chunks_exact(2).map(|x|F256::new(x[0],x[1])).collect()}
fn connected(b:&[u8])->Vec<F128>{
    assert_eq!(b.len(),18884usize.div_ceil(8));assert_eq!(b[b.len()-1]>>4,0);
    let outer=words(b,0,119);let mut induced=Vec::new();let mut at=15232;
    let levels=ext_words(&outer[28..44]);
    for (l,d,f,depths) in [(0usize,11usize,6usize,&[6usize,5,4,2,1,0][..]),(1,10,3,&[5,4,3,2][..]),(2,9,0,&[5,3,0][..])]{
        let slots:Vec<_>=depths.iter().flat_map(|&c|(0..1usize<<c).map(move|j|(d-c,j))).collect();
        let a=slots.len().next_power_of_two().trailing_zeros()as usize;
        let alpha=words(b,at,a);at+=128*a;
        let fixed=if l==0{levels[1..4].iter().chain(&levels[5..8]).copied().collect::<Vec<_>>()}else if l==1{levels[5..8].to_vec()}else{Vec::new()};
        assert_eq!(fixed.len(),f);
        let queries=slots.iter().map(|&(lo,j)|{let x=(0..lo).fold(0,|v,k|v|(bit(b,at+k)<<k));at+=lo;(j<<lo)|x}).collect::<Vec<_>>();
        let out=pqgc_v33_induced(&queries,&alpha,&fixed);assert_eq!(out.len(),8);
        for x in out{induced.push(x.c0);if l<2{induced.push(x.c1);}else{assert_eq!(x.c1,F128::ZERO);}}
    }
    assert_eq!(at,18884);assert_eq!(induced.len(),40);
    [outer[..16].to_vec(),induced,outer[16..].to_vec()].concat()
}
fn output(v:F256,accept:bool)->Vec<u8>{
    let mut out=vec![0u8;33];out[0]=u8::from(accept);
    for (c,x) in [v.c0,v.c1].into_iter().enumerate(){
        let n=u128::from(x.lo)|(u128::from(x.hi)<<64);
        for j in 0..128{let i=1+128*c+j;out[i/8]|=((n>>j&1)as u8)<<(i%8);}
    }
    out
}
fn sha(b:&[u8])->String{Sha256::digest(b).iter().map(|x|format!("{x:02x}")).collect()}
fn main(){
    let dir=env::var_os("PQGC_V33_FIXTURES").expect("fixture directory");
    let dir=Path::new(&dir);
    let mut checked=0;
    for mode in ["direct","grouped","dot-first","connected"]{
        let path=dir.join(format!("{mode}.tsv"));assert!(fs::metadata(&path).unwrap().len()<=256*1024);
        let s=fs::read_to_string(path).unwrap();let mut count=0;
        for (i,line) in s.lines().enumerate(){
            let f:Vec<_>=line.split('\t').collect();assert_eq!(f.len(),4);assert_eq!(f[0].parse::<usize>().unwrap(),i);
            let accept=f[1]=="1";assert!(matches!(f[1],"0"|"1"));assert_eq!(accept,i%2==0);
            let input=decode(f[2],if mode=="connected"{18884usize.div_ceil(8)}else{20352/8});
            let expected=decode(f[3],33);
            let w=if mode=="connected"{connected(&input)}else{words(&input,0,159)};
            assert_eq!(w.len(),159);
            let before=flock_core::field::gf2_128::op_count::snapshot();
            let (v,ok)=pqgc_v33_tail(&w);
            let after=flock_core::field::gf2_128::op_count::snapshot();
            assert_eq!(after.native_muls-before.native_muls,564,"original final-tail multiplication count");
            assert_eq!(after.invs,before.invs);
            assert_eq!(ok,accept);assert_eq!(output(v,ok),expected);
            println!("PQGC_V33_NATIVE {mode} {i} {} {} 564",sha(&input),sha(&expected));checked+=1;count+=1;
        }
        assert_eq!(count,16);
    }
    assert_eq!(checked,64);println!("PQGC_V33_NATIVE_DONE {checked}");
}
