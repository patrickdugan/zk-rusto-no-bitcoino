//! V38 native capped Merkle opening fixture and actual proof site audit.
use flock_core::{field::F128,pcs::ligerito::{pqgc_v38_fixture,PQGC_V38_SITES,PQGC_V37_SITES},pcs::{PQGC_V35_CAPTURE,PQGC_V35_SITES},test_rng::Rng};
use flock_prover::{challenger::FsChallenger,init_perf_thread_pool,pcs::ligerito::LigeritoProfile,r1cs_hashes::blake3::{Blake3Setup,Compression}};
use std::{env,fs,path::Path,array::from_fn,sync::atomic::Ordering::Relaxed};
use sha2::{Digest,Sha256};
fn decode(s:&str,n:usize)->Vec<u8>{assert_eq!(s.len(),2*n);assert!(s.bytes().all(|b|b.is_ascii_hexdigit()));(0..n).map(|i|u8::from_str_radix(&s[2*i..2*i+2],16).unwrap()).collect()}
fn sha(b:&[u8])->String{Sha256::digest(b).iter().map(|x|format!("{x:02x}")).collect()}
fn hashes(b:&[u8])->Vec<[u8;32]>{b.chunks_exact(32).map(|x|x.try_into().unwrap()).collect()}
fn main(){
    assert!(env::var_os("FLOCK_NO_GRIND").is_none());init_perf_thread_pool();
    let dir=env::var_os("PQGC_V38_FIXTURES").expect("fixtures");let dir=Path::new(&dir);
    let mut total=0;
    for (l,q,w,d,k,p) in [(0usize,119usize,46usize,11usize,64usize,5usize),(1,60,16,10,32,5),(2,41,16,9,32,4)]{
        let path=dir.join(format!("merkle-l{l}.tsv"));assert!(fs::metadata(&path).unwrap().len()<=8*1024*1024);
        let s=fs::read_to_string(path).unwrap();let mut count=0;
        for (i,line) in s.lines().enumerate(){
            let f:Vec<_>=line.split('\t').collect();assert_eq!(f.len(),7);assert_eq!(f[0].parse::<usize>().unwrap(),i);
            let accept=f[1]=="1";assert_eq!(accept,i%2==0);
            let queries:Vec<usize>=f[2].split(',').map(|v|v.parse().unwrap()).collect();assert_eq!(queries.len(),q);assert!(queries.iter().all(|&v|v<1usize<<d));
            let cap=decode(f[3],32*k);let path=decode(f[4],32*q*p);let raw=decode(f[5],16*q*w);let want=decode(f[6],64*q);
            let rows:Vec<Vec<F128>>=raw.chunks_exact(16*w).map(|r|r.chunks_exact(16).map(|x|F128::new(u64::from_le_bytes(x[..8].try_into().unwrap()),u64::from_le_bytes(x[8..].try_into().unwrap()))).collect()).collect();
            let (ok,shared,pairs)=pqgc_v38_fixture(&hashes(&cap),&queries,&rows,&hashes(&path),d,w);
            assert_eq!((ok,shared),(accept,accept));let actual:Vec<u8>=pairs.iter().flatten().copied().collect();assert_eq!(actual,want);
            let mut compact=Vec::new();for v in queries{compact.extend((v as u16).to_le_bytes());}compact.extend(&cap);compact.extend(&path);compact.extend(&raw);
            println!("PQGC_V38_FIXTURE {l} {i} {} {} {}",u8::from(ok),sha(&compact),sha(&actual));
            count+=1;total+=1;
        }
        assert_eq!(count,16);
    }
    assert_eq!(total,48);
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

    assert_eq!(PQGC_V38_SITES.load(Relaxed),3);
    println!("PQGC_V38_NATIVE_DONE 48 3");
}
