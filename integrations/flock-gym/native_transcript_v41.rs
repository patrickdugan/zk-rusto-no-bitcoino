//! V41 deterministic synthetic proof; prefix starts at the fixed chain IV.
use flock_core::{pcs::ligerito::{PQGC_V38_SITES, PQGC_V37_SITES}, pcs::{PQGC_V35_CAPTURE, PQGC_V35_SITES}, test_rng::Rng};
use flock_prover::{challenger::FsChallenger, init_perf_thread_pool, pcs::ligerito::LigeritoProfile, r1cs_hashes::blake3::{Blake3Setup, Compression}};
use flock_transcript::challenger::{PQGC_V39_ENABLE, PQGC_V39_ACTIVE, PQGC_V39_POWS, PQGC_V39_TRACE,
    PQGC_V40_ENABLE, PQGC_V40_ACTIVE, PQGC_V40_POWS, PQGC_V40_FORKS, PQGC_V40_RESUMES, PQGC_V40_TRACE,
    PQGC_V41_ENABLE, PQGC_V41_ACTIVE, PQGC_V41_POWS, PQGC_V41_HASHES, PQGC_V41_TRACE};
use std::{env, fs, path::PathBuf, array::from_fn, sync::atomic::Ordering::Relaxed, collections::BTreeMap};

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
    assert_eq!(setup.m(), 22);
    assert_eq!(setup.n_blocks_log(), 8);
    assert_eq!(flock_core::zerocheck::K_SKIP, 6);
    assert_eq!((setup.registry.num_boolean(), setup.registry.num_element()), (1, 0));
    assert_eq!(setup.registry.m_bool(), 22);
    assert!(setup.registry.boolean_types()[0].zeroed_word_cols.is_empty());
    let domain = b"pqgc01b/native-profile/v2";
    let mut ch = FsChallenger::with_chained_blake3(domain);
    let (proof, commitment, _) = setup.prove_fast(&blocks, &mut ch);
    let digest: String = setup.registry.digest().iter().map(|v| format!("{v:02x}")).collect();
    let counts: String = (setup.n_blocks as u64).to_le_bytes().iter().map(|v| format!("{v:02x}")).collect();
    assert_eq!(commitment.cap.len(), 64);
    let metadata = format!(
        "{{\"schema\":\"pqgc01b-native-prefix-shape/v41\",\"m\":22,\"n_log\":8,\"k_skip\":6,\"boolean_types\":1,\"element_types\":0,\"zeroed_word_cols\":0,\"count\":256,\"cap_hashes\":64,\"registry_digest\":\"{digest}\",\"counts_hex\":\"{counts}\"}}\n"
    );
    fs::write(dir.join("prefix-shape.json"), metadata).unwrap();
    PQGC_V41_ENABLE.store(true, Relaxed);
    let mut ch = FsChallenger::with_chained_blake3(domain);
    PQGC_V35_CAPTURE.store(true, Relaxed);
    PQGC_V39_ENABLE.store(true, Relaxed);
    PQGC_V40_ENABLE.store(true, Relaxed);
    setup.verify(&commitment, &proof, &mut ch).expect("honest merged proof");
    PQGC_V41_ENABLE.store(false, Relaxed);
    PQGC_V40_ENABLE.store(false, Relaxed);
    PQGC_V39_ENABLE.store(false, Relaxed);
    PQGC_V35_CAPTURE.store(false, Relaxed);
    assert!(!PQGC_V39_ACTIVE.load(Relaxed));
    assert!(!PQGC_V40_ACTIVE.load(Relaxed));
    assert!(!PQGC_V41_ACTIVE.load(Relaxed));
    assert_eq!(PQGC_V41_POWS.load(Relaxed), 29);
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
    let prefix = PQGC_V41_TRACE.lock().unwrap();
    assert_eq!(prefix.len(), 92);
    assert!(prefix[0].starts_with("start\t"));
    assert_eq!(prefix[1], "domain\tpqgc01b/native-profile/v2");
    assert!(prefix.last().unwrap().starts_with("end\t"));
    let initial: Vec<_> = prefix[0].split('\t').collect();
    assert_eq!(initial.len(), 4);
    assert_eq!(initial[1], "67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b");
    assert_eq!(&initial[2..], &["", ""]);
    let prefix_end = prefix.last().unwrap().split('\t').skip(1).collect::<Vec<_>>().join("\t");
    fs::write(dir.join("trace41-prefix.tsv"), prefix.join("\n") + "\n").unwrap();
    drop(prefix);
    let hashes = PQGC_V41_HASHES.lock().unwrap();
    assert_eq!(hashes.len(), 117);
    let mut histogram = BTreeMap::new();
    for &key in hashes.iter() { *histogram.entry(key).or_insert(0usize) += 1; }
    let rows: Vec<_> = histogram.iter().map(|(&(counter,len,flags),count)| {
        format!("{{\"counter\":\"{counter:016x}\",\"len\":{len},\"flags\":{flags},\"count\":{count}}}")
    }).collect();
    fs::write(dir.join("prefix-hash-shapes.json"), format!("[{}]\n", rows.join(","))).unwrap();
    drop(hashes);
    let trace = PQGC_V40_TRACE.lock().unwrap();
    assert_eq!(trace[0].split('\t').skip(1).collect::<Vec<_>>().join("\t"), prefix_end);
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
    println!("PQGC_V41_NATIVE_DONE 92 90 29 117");
}
