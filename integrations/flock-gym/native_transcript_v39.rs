//! V39 deterministic synthetic proof; capture only in disposable fixture dir.
use flock_core::{pcs::ligerito::{PQGC_V38_SITES,PQGC_V37_SITES},pcs::{PQGC_V35_CAPTURE,PQGC_V35_SITES},test_rng::Rng};
use flock_prover::{challenger::FsChallenger,init_perf_thread_pool,pcs::ligerito::LigeritoProfile,r1cs_hashes::blake3::{Blake3Setup,Compression}};
use flock_transcript::challenger::{PQGC_V39_ENABLE,PQGC_V39_ACTIVE,PQGC_V39_POWS,PQGC_V39_TRACE};
use std::{env,fs,path::PathBuf,array::from_fn,sync::atomic::Ordering::Relaxed};
fn main(){
    assert!(env::var_os("FLOCK_NO_GRIND").is_none());init_perf_thread_pool();
    let dir=PathBuf::from(env::var_os("PQGC_V39_DIR").expect("synthetic fixture directory"));fs::create_dir_all(&dir).unwrap();
    let mut rng=Rng::new(0xC0DE_001B);
    let blocks:Vec<Compression>=(0..256).map(|_|{
        let cv:[u32;8]=from_fn(|_|rng.next_u32());let m:[u32;16]=from_fn(|_|rng.next_u32());
        (cv,m,rng.next_u32()as u64,64u32,11u32)
    }).collect();
    let setup=Blake3Setup::with_profile(blocks.len(),LigeritoProfile::Slim);
    assert_eq!(setup.pcs_params.m,22);assert!(setup.pcs_params.lane_major());
    let domain=b"pqgc01b/native-profile/v2";let mut ch=FsChallenger::with_chained_blake3(domain);
    let (proof,commitment,_)=setup.prove_fast(&blocks,&mut ch);let mut ch=FsChallenger::with_chained_blake3(domain);
    PQGC_V35_CAPTURE.store(true,Relaxed);PQGC_V39_ENABLE.store(true,Relaxed);
    setup.verify(&commitment,&proof,&mut ch).expect("honest merged proof");
    PQGC_V39_ENABLE.store(false,Relaxed);PQGC_V35_CAPTURE.store(false,Relaxed);
    assert!(!PQGC_V39_ACTIVE.load(Relaxed));assert_eq!(PQGC_V39_POWS.load(Relaxed),14);
    assert_eq!(PQGC_V35_SITES.load(Relaxed),1);assert_eq!(PQGC_V37_SITES.load(Relaxed),3);assert_eq!(PQGC_V38_SITES.load(Relaxed),3);
    let trace=PQGC_V39_TRACE.lock().unwrap();assert_eq!(trace.len(),107);
    fs::write(dir.join("trace.tsv"),trace.join("\n")+"\n").unwrap();drop(trace);
    let mut wrong=FsChallenger::with_chained_blake3(b"pqgc01b/wrong-domain");assert!(setup.verify(&commitment,&proof,&mut wrong).is_err());
    println!("PQGC_V39_NATIVE_DONE 105 14 3");
}
