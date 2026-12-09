//! Synthetic fixture parity against pinned Flock, with the original helpers.
use flock_core::{field::{F128,F256},pcs::ligerito::{pqgc_v33_tail,pqgc_v33_induced,pqgc_v36_claim,pqgc_v37_enforced,PQGC_V37_SITES}};
use std::{env,fs,path::Path,array::from_fn,sync::atomic::Ordering::Relaxed};
use flock_core::{pcs::{pqgc_v35_basis,pqgc_v35_count,pqgc_v35_snapshot,PQGC_V35_CAPTURE,PQGC_V35_SITES},test_rng::Rng};
use flock_prover::{challenger::FsChallenger,init_perf_thread_pool,pcs::ligerito::LigeritoProfile,r1cs_hashes::blake3::{Blake3Setup,Compression}};
use sha2::{Sha256,Digest};
fn decode(s:&str,n:usize)->Vec<u8>{assert_eq!(s.len(),2*n);(0..n).map(|i|u8::from_str_radix(&s[2*i..2*i+2],16).unwrap()).collect()}
fn bit(b:&[u8],i:usize)->usize{usize::from(b[i/8]>>(i%8)&1)}
fn word(b:&[u8],i:usize)->F128{let x=(0..128).fold(0u128,|v,j|v|((bit(b,i+j)as u128)<<j));F128::new(x as u64,(x>>64)as u64)}
fn words(b:&[u8],i:usize,n:usize)->Vec<F128>{(0..n).map(|j|word(b,i+128*j)).collect()}
fn ext_words(w:&[F128])->Vec<F256>{assert_eq!(w.len()%2,0);w.chunks_exact(2).map(|x|F256::new(x[0],x[1])).collect()}
fn connected(b:&[u8])->Vec<F128>{
    assert_eq!(b.len(),18884usize.div_ceil(8));assert_eq!(b[b.len()-1]>>4,0);
    let mut outer=words(b,0,119);let mut induced=Vec::new();let mut at=15232;
    let levels=ext_words(&outer[28..44]);
    let fixed:Vec<_>=ext_words(&outer[16..28]).into_iter().chain(levels[1..4].iter().copied()).chain(levels[5..8].iter().copied()).collect();
    let before=pqgc_v35_snapshot();let basis=pqgc_v35_basis(&outer[..15],outer[15],&fixed,true);pqgc_v35_count(before,pqgc_v35_snapshot());
    assert_eq!(basis.len(),8);
    for (i,x) in basis.into_iter().enumerate(){outer[2*i]=x.c0;outer[2*i+1]=x.c1;}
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
fn basis_bytes(v:&[F256])->Vec<u8>{
    let mut out=Vec::with_capacity(256);
    for x in v{for w in [x.c0,x.c1]{out.extend(w.lo.to_le_bytes());out.extend(w.hi.to_le_bytes());}}
    out
}
fn v36_words(b:&[u8])->Vec<F128>{
    let mut w=Vec::with_capacity(133);
    for (start,n) in [(15*128,1),(14976,2),(18884,4),(93*128,5),(18884+4*128,6),(98*128,3),(16*128,28),(18884+10*128,84)]{
        w.extend(words(b,start,n));
    }
    assert_eq!(w.len(),133);w
}
fn main(){
    assert!(env::var_os("FLOCK_NO_GRIND").is_none());init_perf_thread_pool();
    let dir=env::var_os("PQGC_V37_FIXTURES").expect("fixture directory");let dir=Path::new(&dir);
    for (l,q,w,k,a) in [(0usize,119usize,46usize,6usize,7usize),(1,60,16,4,6),(2,41,16,4,6)]{
        let path=dir.join(format!("enforced-l{l}.tsv"));assert!(fs::metadata(&path).unwrap().len()<=4*1024*1024);
        let s=fs::read_to_string(path).unwrap();let mut count=0;
        for (i,line) in s.lines().enumerate(){
            let f:Vec<_>=line.split('\t').collect();assert_eq!(f.len(),3);assert_eq!(f[0].parse::<usize>().unwrap(),i);
            let input=decode(f[1],16*(2*k+a+q*w));let expected=decode(f[2],32);
            let data=words(&input,0,2*k+a+q*w);let rs=ext_words(&data[..2*k]);
            let rows:Vec<Vec<F128>>=data[2*k+a..].chunks_exact(w).map(|r|r.to_vec()).collect();assert_eq!(rows.len(),q);
            let actual=pqgc_v37_enforced(&rows,&rs,&data[2*k..2*k+a]);assert_eq!(basis_bytes(&[actual]),expected);
            println!("PQGC_V37_FIXTURE enforced-l{l} {i} {} {}",sha(&input),sha(&expected));count+=1;
        }
        assert_eq!(count,16);
    }
    let path=dir.join("connected.tsv");assert!(fs::metadata(&path).unwrap().len()<=256*1024);
    let s=fs::read_to_string(path).unwrap();let mut count=0;
    for (i,line) in s.lines().enumerate(){
        let f:Vec<_>=line.split('\t').collect();assert_eq!(f.len(),4);assert_eq!(f[0].parse::<usize>().unwrap(),i);
        let accept=f[1]=="1";assert_eq!(accept,i%2==0);let input=decode(f[2],3865);let expected=decode(f[3],33);
        assert_eq!(input[input.len()-1]>>4,0);let claim=pqgc_v36_claim(&v36_words(&input));
        let mut old=input[..18884usize.div_ceil(8)].to_vec();let last=old.len()-1;old[last]&=15;
        old[14976/8..15232/8].copy_from_slice(&basis_bytes(&[claim]));let w=connected(&old);
        let before=flock_core::field::gf2_128::op_count::snapshot();let (v,ok)=pqgc_v33_tail(&w);let after=flock_core::field::gf2_128::op_count::snapshot();
        assert_eq!(after.native_muls-before.native_muls,564);assert_eq!(after.invs,before.invs);assert_eq!(ok,accept);assert_eq!(output(v,ok),expected);
        println!("PQGC_V37_FIXTURE connected {i} {} {}",sha(&input),sha(&expected));count+=1;
    }
    assert_eq!(count,16);
    let mut rng=Rng::new(0xC0DE_001B);
    let blocks:Vec<Compression>=(0..256).map(|_|{
        let cv:[u32;8]=from_fn(|_|rng.next_u32());let m:[u32;16]=from_fn(|_|rng.next_u32());
        (cv,m,rng.next_u32()as u64,64u32,11u32)
    }).collect();
    let setup=Blake3Setup::with_profile(blocks.len(),LigeritoProfile::Slim);
    assert_eq!(setup.pcs_params.m,22);assert!(setup.pcs_params.lane_major());
    let domain=b"pqgc01b/native-profile/v2";let mut ch=FsChallenger::with_chained_blake3(domain);
    let (proof,commitment,_)=setup.prove_fast(&blocks,&mut ch);let mut ch=FsChallenger::with_chained_blake3(domain);
    PQGC_V35_CAPTURE.store(true,Relaxed);setup.verify(&commitment,&proof,&mut ch).expect("honest merged proof");PQGC_V35_CAPTURE.store(false,Relaxed);
    assert_eq!(PQGC_V35_SITES.load(Relaxed),1);
    let mut wrong=FsChallenger::with_chained_blake3(b"pqgc01b/wrong-domain");assert!(setup.verify(&commitment,&proof,&mut wrong).is_err());

    assert_eq!(PQGC_V37_SITES.load(Relaxed),3);
    println!("PQGC_V37_NATIVE_DONE 64 3");
}
