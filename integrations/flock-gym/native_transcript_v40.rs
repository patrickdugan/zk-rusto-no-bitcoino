//! V40 deterministic synthetic proof. Raw capture stays in a disposable directory.
use flock_core::{pcs::ligerito::{PQGC_V38_SITES, PQGC_V37_SITES}, pcs::{PQGC_V35_CAPTURE, PQGC_V35_SITES}, test_rng::Rng};
use flock_prover::{challenger::FsChallenger, init_perf_thread_pool, pcs::ligerito::LigeritoProfile, r1cs_hashes::blake3::{Blake3Setup, Compression}};
use flock_transcript::challenger::{PQGC_V39_ENABLE, PQGC_V39_ACTIVE, PQGC_V39_POWS, PQGC_V39_TRACE,
    PQGC_V40_ENABLE, PQGC_V40_ACTIVE, PQGC_V40_POWS, PQGC_V40_FORKS, PQGC_V40_RESUMES, PQGC_V40_TRACE};
use std::{env, fs, path::PathBuf, array::from_fn, sync::atomic::Ordering::Relaxed};

fn main() {
    assert!(env::var_os("FLOCK_NO_GRIND").is_none());
    init_perf_thread_pool();
    let dir = PathBuf::from(env::var_os("PQGC_V39_DIR").expect("synthetic fixture directory"));
    fs::create_dir_all(&dir).unwrap();
    let mut rng = Rng::new(0xC0DE_001B);
    let blocks: Vec<Compression> = (0..256).map(|_| {
        let cv: [u32; 8] = from_fn(|_| rng.next_u32());
        let m: [u32; 16] = from_fn(|_| rng.next_u32());
        (cv, m, rng.next_u32() as u64, 64u32, 11u32)
    }).collect();
    let setup = Blake3Setup::with_profile(blocks.len(), LigeritoProfile::Slim);
    assert_eq!(setup.pcs_params.m, 22);
    assert!(setup.pcs_params.lane_major());
    let domain = b"pqgc01b/native-profile/v2";
    let mut ch = FsChallenger::with_chained_blake3(domain);
    let (proof, commitment, _) = setup.prove_fast(&blocks, &mut ch);
    let mut ch = FsChallenger::with_chained_blake3(domain);
    PQGC_V35_CAPTURE.store(true, Relaxed);
    PQGC_V39_ENABLE.store(true, Relaxed);
    PQGC_V40_ENABLE.store(true, Relaxed);
    setup.verify(&commitment, &proof, &mut ch).expect("honest merged proof");
    PQGC_V40_ENABLE.store(false, Relaxed);
    PQGC_V39_ENABLE.store(false, Relaxed);
    PQGC_V35_CAPTURE.store(false, Relaxed);
    assert!(!PQGC_V39_ACTIVE.load(Relaxed));
    assert!(!PQGC_V40_ACTIVE.load(Relaxed));
    assert_eq!(PQGC_V39_POWS.load(Relaxed), 14);
    assert_eq!(PQGC_V40_POWS.load(Relaxed), 80);
    assert_eq!(PQGC_V40_FORKS.load(Relaxed), 1);
    assert_eq!(PQGC_V40_RESUMES.load(Relaxed), 1);
    assert_eq!(PQGC_V35_SITES.load(Relaxed), 1);
    assert_eq!(PQGC_V37_SITES.load(Relaxed), 3);
    assert_eq!(PQGC_V38_SITES.load(Relaxed), 3);
    let trace = PQGC_V39_TRACE.lock().unwrap();
    assert_eq!(trace.len(), 107);
    fs::write(dir.join("trace.tsv"), trace.join("\n") + "\n").unwrap();
    let inner = trace.clone();
    drop(trace);
    let trace = PQGC_V40_TRACE.lock().unwrap();
    assert_eq!(trace.len(), 574);
    assert!(trace[0].starts_with("start\t"));
    assert!(trace.last().unwrap().starts_with("end\t"));
    let resume = trace.iter().position(|x| x.starts_with("parent_resume\t")).unwrap();
    let join = trace.iter().position(|x| x == "join").unwrap();
    assert_eq!(&trace[resume + 1..join], &inner[1..106]);
    let resume_state: Vec<_> = trace[resume].split('\t').collect();
    assert_eq!(resume_state.len(), 4);
    assert_eq!(resume_state[1], inner[0].split('\t').nth(1).unwrap());
    assert_eq!(&resume_state[2..], &["", ""]);
    let joined_state: Vec<_> = trace[join + 3].split('\t').collect();
    assert_eq!(joined_state.len(), 4);
    assert_eq!(joined_state[0], "parent_join");
    assert_eq!(joined_state[1], inner[106].split('\t').nth(1).unwrap());
    assert_eq!(&joined_state[2..], &["", ""]);
    let end: Vec<_> = trace.last().unwrap().split('\t').collect();
    assert_eq!(end.len(), 4);
    assert_eq!(end[1], joined_state[1]);
    assert_eq!(end[2], "");
    assert_eq!(end[3].len(), 64);
    let lines = trace.len();
    fs::write(dir.join("trace40.tsv"), trace.join("\n") + "\n").unwrap();
    drop(trace);
    let mut wrong = FsChallenger::with_chained_blake3(b"pqgc01b/wrong-domain");
    assert!(setup.verify(&commitment, &proof, &mut wrong).is_err());
    println!("PQGC_V39_NATIVE_DONE 105 14 3");
    println!("PQGC_V40_NATIVE_DONE {lines} 80 1 1");
}
