//! V43 native union lincheck capture, with the full V42 capture unchanged.
use flock_core::{pcs::ligerito::{PQGC_V38_SITES, PQGC_V37_SITES}, pcs::{PQGC_V35_CAPTURE, PQGC_V35_SITES}, test_rng::Rng};
use flock_prover::{challenger::FsChallenger, init_perf_thread_pool, pcs::ligerito::LigeritoProfile, r1cs_hashes::blake3::{Blake3Setup, Compression}};
use flock_transcript::challenger::{PQGC_V39_ENABLE, PQGC_V39_ACTIVE, PQGC_V39_POWS, PQGC_V39_TRACE,
    PQGC_V40_ENABLE, PQGC_V40_ACTIVE, PQGC_V40_POWS, PQGC_V40_FORKS, PQGC_V40_RESUMES, PQGC_V40_TRACE,
    PQGC_V41_ENABLE, PQGC_V41_ACTIVE, PQGC_V41_POWS, PQGC_V41_HASHES, PQGC_V41_TRACE};
use std::{env, fs, path::PathBuf, array::from_fn, sync::atomic::Ordering::Relaxed, collections::BTreeMap};
use flock_core::zerocheck::{PQGC_V42_ENABLE, PQGC_V42_SITES, PQGC_V42_RECORD, pqgc_v42_words, pqgc_v42_nonce, pqgc_v42_public_json};

use flock_core::lincheck::{PQGC_V43_ENABLE, PQGC_V43_SITES, PQGC_V43_MATRIX_SITES,
    PQGC_V43_OUTGOING_SITES, PQGC_V43_RING_SITES, PQGC_V43_RECORD, pqgc_v43_skip,
    pqgc_v43_zc_words};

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
    PQGC_V43_ENABLE.store(true, Relaxed);
    PQGC_V42_ENABLE.store(true, Relaxed);
    PQGC_V41_ENABLE.store(true, Relaxed);
    let mut ch = FsChallenger::with_chained_blake3(domain);
    PQGC_V35_CAPTURE.store(true, Relaxed);
    PQGC_V39_ENABLE.store(true, Relaxed);
    PQGC_V40_ENABLE.store(true, Relaxed);
    let honest_claims = setup.verify(&commitment, &proof, &mut ch).expect("honest merged proof");
    PQGC_V43_ENABLE.store(false, Relaxed);
    PQGC_V42_ENABLE.store(false, Relaxed);
    PQGC_V41_ENABLE.store(false, Relaxed);
    PQGC_V40_ENABLE.store(false, Relaxed);
    PQGC_V39_ENABLE.store(false, Relaxed);
    PQGC_V35_CAPTURE.store(false, Relaxed);
    assert_eq!(PQGC_V42_SITES.load(Relaxed), 1);
    assert_eq!(PQGC_V43_SITES.load(Relaxed), 1);
    assert_eq!(PQGC_V43_MATRIX_SITES.load(Relaxed), 1);
    assert_eq!(PQGC_V43_OUTGOING_SITES.load(Relaxed), 1);
    assert_eq!(PQGC_V43_RING_SITES.load(Relaxed), 1);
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
    save_lincheck_capture(&dir, &proof.lincheck);
    save_zerocheck_capture(&dir, &proof.zerocheck);
    let mut ignored_pair = proof.clone();
    ignored_pair.lincheck.matrix_evals[0].0.lo ^= 1;
    let mut ch_pair = FsChallenger::with_chained_blake3(domain);
    let pair_claims = setup.verify(&commitment, &ignored_pair, &mut ch_pair)
        .expect("ordinary native verifier ignores reported matrix pair values");
    assert_eq!(pair_claims, honest_claims);
    let mut bad_pair_shape = proof.clone();
    bad_pair_shape.lincheck.matrix_evals.clear();
    let mut ch_pair_shape = FsChallenger::with_chained_blake3(domain);
    assert!(matches!(setup.verify(&commitment, &bad_pair_shape, &mut ch_pair_shape),
        Err(flock_core::verifier::FlockVerifyError::Lincheck(flock_core::lincheck::LincheckError::BadVectorLength {
            which: "matrix_evals", expected: 1, got: 0,
        }))));
    fs::write(dir.join("lincheck43-native-controls.json"),
        "{\"schema\":\"pqgc01b-native-lincheck-controls/v43\",\"reported_pair_mutation_bit\":0,\"reported_pair_mutation_accepted\":true,\"outgoing_claims_unchanged\":true,\"reported_pair_length_rejected\":true,\"capture_sites\":1,\"matrix_sites\":1,\"outgoing_sites\":1,\"ring_sites\":1}\n").unwrap();
    let mut bad_c = proof.clone();
    bad_c.zerocheck.final_c_eval.lo ^= 1;
    let mut ch_bad_c = FsChallenger::with_chained_blake3(domain);
    assert!(matches!(setup.verify(&commitment, &bad_c, &mut ch_bad_c),
        Err(flock_core::verifier::FlockVerifyError::Zerocheck(flock_core::zerocheck::ZerocheckError::CEvalMismatch))));
    let mut bad_a = proof.clone();
    bad_a.zerocheck.final_a_eval.lo ^= 1;
    let mut ch_bad_a = FsChallenger::with_chained_blake3(domain);
    assert!(matches!(setup.verify(&commitment, &bad_a, &mut ch_bad_a),
        Err(flock_core::verifier::FlockVerifyError::Zerocheck(flock_core::zerocheck::ZerocheckError::SumcheckFinalFailed))));
    let mut wrong = FsChallenger::with_chained_blake3(b"pqgc01b/wrong-domain");
    assert!(setup.verify(&commitment, &proof, &mut wrong).is_err());
    println!("PQGC_V39_NATIVE_DONE 105 14 3");
    println!("PQGC_V40_NATIVE_DONE {lines} 80 1 1");
    println!("PQGC_V41_NATIVE_DONE 92 90 29 117");
    println!("PQGC_V42_NATIVE_DONE 1 64 16 18 2736 512 128 6 2");
    println!("PQGC_V43_NATIVE_DONE 1 8 64 11 1368 176 127 163 93 36 64 6 1 1");
}


fn save_zerocheck_capture(dir: &std::path::Path, proof: &flock_core::zerocheck::ZerocheckProof) {
    let record = PQGC_V42_RECORD.lock().unwrap().take().expect("native V42 record");
    assert_eq!(&record.proof, proof);
    let text = fs::read_to_string(dir.join("trace41-prefix.tsv")).unwrap();
    let rows: Vec<Vec<&str>> = text.lines().map(|line| line.split('\t').collect()).collect();
    assert_eq!(rows.len(), 92);
    assert_eq!(rows[6], ["label", "flock-zerocheck-v0"]);
    assert_eq!(rows[62], ["label", "flock-lincheck-v0"]);
    let observation = |at: usize, op: &str, values: &[flock_core::field::F128]| {
        assert_eq!(rows[at].len(), 2);
        assert_eq!(rows[at][0], op);
        assert_eq!(rows[at][1], pqgc_v42_words(values));
        values.len() * 16
    };
    let pow = |at: usize, bits: u32, nonce: u64, values: &[flock_core::field::F128]| {
        assert_eq!(rows[at].len(), 5);
        assert_eq!(rows[at][0], "pow");
        assert_eq!(rows[at][1], bits.to_string());
        assert_eq!(rows[at][2], values.len().to_string());
        assert_eq!(rows[at][3], pqgc_v42_nonce(nonce));
        assert_eq!(rows[at][4], pqgc_v42_words(values));
        (8, values.len() * 16)
    };
    let mut source_bytes = observation(9, "slice", &proof.round1_ab)
        + observation(10, "slice", &proof.round1_c)
        + observation(60, "scalar", &[proof.final_a_eval])
        + observation(61, "scalar", &[proof.final_b_eval]);
    let (n, mut sampled_bytes) = pow(7, 5, proof.grinding_nonces[0], &record.r_skip);
    source_bytes += n;
    assert_eq!(rows[8].len(), 3);
    assert_eq!(rows[8][0], "sample");
    assert_eq!(rows[8][1], "9");
    assert_eq!(rows[8][2], pqgc_v42_words(&record.r_outer));
    sampled_bytes += record.r_outer.len() * 16;
    let (n, sampled) = pow(11, 7, proof.grinding_nonces[1], &[record.z]);
    source_bytes += n;
    sampled_bytes += sampled;
    for (i, &(g1, ginf)) in proof.multilinear_rounds.iter().enumerate() {
        source_bytes += observation(12+3*i, "scalar", &[g1]);
        source_bytes += observation(13+3*i, "scalar", &[ginf]);
        let (n, sampled) = pow(14+3*i, 2, proof.grinding_nonces[2+i], &[record.round_rhos[i]]);
        source_bytes += n;
        sampled_bytes += sampled;
    }
    assert_eq!((source_bytes, sampled_bytes), (2736, 512));
    assert_eq!(record.computed_c, proof.final_c_eval);
    assert_eq!(record.running_claims[16], record.final_product);
    let claim = record.claim.as_ref().unwrap();
    assert_eq!(claim.z, record.z);
    assert_eq!(claim.mlv_challenges, record.round_rhos);
    assert_eq!(claim.r_rest, record.r_all[6..]);
    assert_eq!((claim.a_eval, claim.b_eval, claim.c_eval), (proof.final_a_eval, proof.final_b_eval, proof.final_c_eval));
    let json = record.json();
    assert!(json.len() < 32768);
    fs::write(dir.join("zerocheck42.json"), json).unwrap();
    fs::write(dir.join("zerocheck42-public.json"), pqgc_v42_public_json()).unwrap();
}


fn save_lincheck_capture(dir: &std::path::Path, proof: &flock_core::lincheck::LincheckProof) {
    let record = PQGC_V43_RECORD.lock().unwrap().take().expect("native V43 record");
    assert_eq!(&record.proof, proof);
    let zc = PQGC_V42_RECORD.lock().unwrap();
    assert_eq!(pqgc_v43_zc_words(&record.input_claim), pqgc_v43_zc_words(zc.as_ref().unwrap().claim.as_ref().unwrap()));
    drop(zc);
    let text = fs::read_to_string(dir.join("trace41-prefix.tsv")).unwrap();
    let rows: Vec<Vec<&str>> = text.lines().map(|line| line.split('\t').collect()).collect();
    assert_eq!(rows.len(), 92);
    assert_eq!(rows[62], ["label", "flock-lincheck-v0"]);
    let observation = |at: usize, op: &str, values: &[flock_core::field::F128]| {
        assert_eq!(rows[at].len(), 2);
        assert_eq!(rows[at][0], op);
        assert_eq!(rows[at][1], pqgc_v42_words(values));
        values.len() * 16
    };
    let pow = |at: usize, bits: u32, nonce: u64, value: flock_core::field::F128| {
        assert_eq!(rows[at].len(), 5);
        assert_eq!(rows[at][0], "pow");
        assert_eq!(rows[at][1], bits.to_string());
        assert_eq!(rows[at][2], "1");
        assert_eq!(rows[at][3], pqgc_v42_nonce(nonce));
        assert_eq!(rows[at][4], pqgc_v42_words(&[value]));
        (8, 16)
    };
    let (mut source_bytes, mut sampled_bytes) = pow(63, 1, proof.grinding_nonces[0], record.alpha);
    let (n, c) = pow(64, 1, proof.grinding_nonces[1], record.beta);
    source_bytes += n;
    sampled_bytes += c;
    for (i, &(one, inf)) in proof.rounds.iter().enumerate() {
        source_bytes += observation(65+3*i, "scalar", &[one]);
        source_bytes += observation(66+3*i, "scalar", &[inf]);
        let (n, c) = pow(67+3*i, 2, proof.grinding_nonces[2+i], record.round_rhos[i]);
        source_bytes += n;
        sampled_bytes += c;
    }
    source_bytes += observation(89, "slice", &proof.z_partial);
    let (n, c) = pow(90, 6, proof.grinding_nonces[10], pqgc_v43_skip(record.claim.as_ref().unwrap().r_inner_skip));
    source_bytes += n;
    sampled_bytes += c;
    assert_eq!((source_bytes, sampled_bytes), (1368, 176));
    assert_eq!((record.input_words().len(), record.output_words().len(), record.matrix_words().len()), (127, 163, 93));
    let json = record.json();
    assert!(json.len() < 65536);
    fs::write(dir.join("lincheck43.json"), json).unwrap();
}
