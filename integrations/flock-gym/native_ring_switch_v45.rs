// Appended to the V44 bench. Captures both ordinary native ring-switch calls on
// the honest proof, runs standalone ring-switch edge/basis controls, and executes
// all 5 connected Stage 1 cases (including regrinded claim mismatches) through
// ordinary setup.verify().

fn pqgc_push_f128(out: &mut Vec<u8>, w: flock_core::field::F128) {
    out.extend_from_slice(&w.lo.to_le_bytes());
    out.extend_from_slice(&w.hi.to_le_bytes());
}

fn pqgc_push_f256(out: &mut Vec<u8>, w: flock_core::field::F256) {
    pqgc_push_f128(out, w.c0);
    pqgc_push_f128(out, w.c1);
}

fn pqgc_push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn pqgc_hex_bytes(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}

fn pqgc_serialize_v44_input(
    commitment: &flock_core::pcs::Commitment,
    proof: &flock_core::proof::R1csProofMergedLigerito,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(20_744);
    let zc = &proof.zerocheck;
    assert_eq!((zc.round1_ab.len(), zc.round1_c.len(), zc.multilinear_rounds.len(), zc.grinding_nonces.len()), (64, 64, 16, 18));
    pqgc_push_u64(&mut out, zc.grinding_nonces[0]);
    for &w in &zc.round1_ab { pqgc_push_f128(&mut out, w); }
    for &w in &zc.round1_c { pqgc_push_f128(&mut out, w); }
    pqgc_push_u64(&mut out, zc.grinding_nonces[1]);
    for i in 0..16 {
        pqgc_push_f128(&mut out, zc.multilinear_rounds[i].0);
        pqgc_push_f128(&mut out, zc.multilinear_rounds[i].1);
        pqgc_push_u64(&mut out, zc.grinding_nonces[2 + i]);
    }
    pqgc_push_f128(&mut out, zc.final_a_eval);
    pqgc_push_f128(&mut out, zc.final_b_eval);
    assert_eq!(out.len(), 2736);

    let lc = &proof.lincheck;
    assert_eq!((lc.rounds.len(), lc.z_partial.len(), lc.grinding_nonces.len()), (8, 64, 11));
    pqgc_push_u64(&mut out, lc.grinding_nonces[0]);
    pqgc_push_u64(&mut out, lc.grinding_nonces[1]);
    for i in 0..8 {
        pqgc_push_f128(&mut out, lc.rounds[i].0);
        pqgc_push_f128(&mut out, lc.rounds[i].1);
        pqgc_push_u64(&mut out, lc.grinding_nonces[2 + i]);
    }
    for &w in &lc.z_partial { pqgc_push_f128(&mut out, w); }
    pqgc_push_u64(&mut out, lc.grinding_nonces[10]);
    assert_eq!(out.len(), 4104);

    let pcs = &proof.pcs_open;
    assert_eq!((pcs.ring_switches.len(), pcs.batching_nonces.len(), pcs.merged_rounds.len(), pcs.merged_round_nonces.len()), (2, 1, 15, 15));
    for rs in &pcs.ring_switches {
        assert_eq!(rs.s_hat_v.len(), 128);
        for &w in &rs.s_hat_v { pqgc_push_f128(&mut out, w); }
        pqgc_push_u64(&mut out, rs.grinding_nonce);
    }
    assert_eq!(out.len(), 8216);
    pqgc_push_u64(&mut out, pcs.batching_nonces[0]);
    for i in 0..15 {
        pqgc_push_f128(&mut out, pcs.merged_rounds[i].0);
        pqgc_push_f128(&mut out, pcs.merged_rounds[i].1);
        pqgc_push_u64(&mut out, pcs.merged_round_nonces[i]);
    }
    assert_eq!(out.len(), 8824);

    let fr = &pcs.frobenius;
    assert_eq!((fr.values.len(), fr.values[0].len(), fr.values[1].len(), fr.rounds.len(), fr.round_grinding_nonces.len()), (2, 128, 128, 15, 15));
    for vs in &fr.values {
        for &w in vs { pqgc_push_f128(&mut out, w); }
    }
    pqgc_push_u64(&mut out, fr.gamma_grinding_nonce);
    for i in 0..15 {
        pqgc_push_f128(&mut out, fr.rounds[i].0);
        pqgc_push_f128(&mut out, fr.rounds[i].1);
        pqgc_push_u64(&mut out, fr.round_grinding_nonces[i]);
    }
    assert_eq!(out.len(), 13528);

    let anc = &fr.anchor;
    assert_eq!((anc.rounds.len(), anc.grinding_nonces.len()), (32, 32));
    pqgc_push_f128(&mut out, anc.v);
    for i in 0..32 {
        pqgc_push_f128(&mut out, anc.rounds[i].0);
        pqgc_push_f128(&mut out, anc.rounds[i].1);
        pqgc_push_u64(&mut out, anc.grinding_nonces[i]);
    }
    assert_eq!(out.len(), 14824);

    pqgc_push_f128(&mut out, pcs.q_eval);
    assert_eq!(commitment.cap.len(), 64);
    out.extend_from_slice(commitment.cap.as_flattened());
    assert_eq!(out.len(), 16888);

    let lig = &pcs.inner.split().ligerito;
    assert_eq!(
        (lig.ood_values.len(), lig.sumcheck_transcript_f256.len(), lig.recursive_caps.len(),
         lig.grinding_nonces.len(), lig.claim_batch_grinding_nonces.len(),
         lig.consistency_batch_grinding_nonces.len(), lig.final_proof.yr.len()),
        (5, 21, 2, 3, 8, 3, 16)
    );
    let push_msg = |out: &mut Vec<u8>, idx: usize| {
        pqgc_push_f256(out, lig.sumcheck_transcript_f256[idx].u_0);
        pqgc_push_f256(out, lig.sumcheck_transcript_f256[idx].u_2);
    };
    pqgc_push_f128(&mut out, lig.ood_values[0]);
    pqgc_push_u64(&mut out, lig.claim_batch_grinding_nonces[0]);
    for i in 0..7 { push_msg(&mut out, i); }
    assert_eq!(lig.recursive_caps[0].len(), 32);
    out.extend_from_slice(lig.recursive_caps[0].as_flattened());
    pqgc_push_f128(&mut out, lig.ood_values[1]);
    push_msg(&mut out, 7);
    pqgc_push_u64(&mut out, lig.claim_batch_grinding_nonces[1]);
    pqgc_push_f128(&mut out, lig.ood_values[2]);
    push_msg(&mut out, 8);
    pqgc_push_u64(&mut out, lig.claim_batch_grinding_nonces[2]);
    pqgc_push_u64(&mut out, lig.grinding_nonces[0]);
    pqgc_push_u64(&mut out, lig.consistency_batch_grinding_nonces[0]);
    push_msg(&mut out, 9);
    pqgc_push_u64(&mut out, lig.claim_batch_grinding_nonces[3]);
    for i in 10..14 { push_msg(&mut out, i); }
    assert_eq!(lig.recursive_caps[1].len(), 32);
    out.extend_from_slice(lig.recursive_caps[1].as_flattened());
    pqgc_push_f128(&mut out, lig.ood_values[3]);
    push_msg(&mut out, 14);
    pqgc_push_u64(&mut out, lig.claim_batch_grinding_nonces[4]);
    pqgc_push_f128(&mut out, lig.ood_values[4]);
    push_msg(&mut out, 15);
    pqgc_push_u64(&mut out, lig.claim_batch_grinding_nonces[5]);
    pqgc_push_u64(&mut out, lig.grinding_nonces[1]);
    pqgc_push_u64(&mut out, lig.consistency_batch_grinding_nonces[1]);
    push_msg(&mut out, 16);
    pqgc_push_u64(&mut out, lig.claim_batch_grinding_nonces[6]);
    for i in 17..21 { push_msg(&mut out, i); }
    for &w in &lig.final_proof.yr { pqgc_push_f128(&mut out, w); }
    pqgc_push_u64(&mut out, lig.grinding_nonces[2]);
    pqgc_push_u64(&mut out, lig.consistency_batch_grinding_nonces[2]);
    pqgc_push_u64(&mut out, lig.claim_batch_grinding_nonces[7]);
    assert_eq!(out.len(), 20728);
    pqgc_push_f128(&mut out, zc.final_c_eval);
    assert_eq!(out.len(), 20744);
    out
}

/// Replay the complete registered Slim/chain transcript on `proof`, regrinding every PoW
/// nonce in `[regrind_from_pow_idx, regrind_end_pow_idx)` (pass 999..999 to verify all read-only).
fn pqgc_regrind_transcript_range(
    setup: &Blake3Setup,
    commitment: &flock_core::pcs::Commitment,
    proof: &mut flock_core::proof::R1csProofMergedLigerito,
    domain: &[u8],
    regrind_from_pow_idx: usize,
    regrind_end_pow_idx: usize,
) {
    use flock_core::challenger::Challenger;
    use flock_core::union::UnionInstance;
    let union = UnionInstance::new(&setup.registry, vec![setup.n_blocks]);
    let mut ch = FsChallenger::with_chained_blake3(domain);
    union.bind_statement(&mut ch, commitment);
    let idx = std::cell::Cell::new(0usize);
    let pow_vec = |c: &mut FsChallenger, slot: &mut u64, bits: u32, n: usize| {
        let cur = idx.get();
        idx.set(cur + 1);
        if cur >= regrind_from_pow_idx && cur < regrind_end_pow_idx {
            let (nonce, vals) = c.grind_pow_and_sample_f128_vec(bits, n);
            *slot = nonce;
            vals
        } else {
            c.verify_pow_and_sample_f128_vec(*slot, bits, n)
                .unwrap_or_else(|| panic!("existing PoW failed at idx {cur}"))
        }
    };
    let pow_one = |c: &mut FsChallenger, slot: &mut u64, bits: u32| {
        let cur = idx.get();
        idx.set(cur + 1);
        if cur >= regrind_from_pow_idx && cur < regrind_end_pow_idx {
            let (nonce, v) = c.grind_pow_and_sample_f128(bits);
            *slot = nonce;
            v
        } else {
            c.verify_pow_and_sample_f128(*slot, bits)
                .unwrap_or_else(|| panic!("existing PoW failed at idx {cur}"))
        }
    };

    // Zerocheck (18 PoWs: 0..18)
    let zc = &mut proof.zerocheck;
    ch.observe_label(b"flock-zerocheck-v0");
    let _ = pow_vec(&mut ch, &mut zc.grinding_nonces[0], 5, 6);
    let _ = ch.sample_f128_vec(9);
    ch.observe_f128_slice(&zc.round1_ab);
    ch.observe_f128_slice(&zc.round1_c);
    let _ = pow_one(&mut ch, &mut zc.grinding_nonces[1], 7);
    for i in 0..16 {
        ch.observe_f128(zc.multilinear_rounds[i].0);
        ch.observe_f128(zc.multilinear_rounds[i].1);
        let _ = pow_one(&mut ch, &mut zc.grinding_nonces[2 + i], 2);
    }
    ch.observe_f128(zc.final_a_eval);
    ch.observe_f128(zc.final_b_eval);

    // Lincheck (11 PoWs: 18..29)
    let lc = &mut proof.lincheck;
    ch.observe_label(b"flock-lincheck-v0");
    let _ = pow_one(&mut ch, &mut lc.grinding_nonces[0], 1);
    let _ = pow_one(&mut ch, &mut lc.grinding_nonces[1], 1);
    for i in 0..8 {
        ch.observe_f128(lc.rounds[i].0);
        ch.observe_f128(lc.rounds[i].1);
        let _ = pow_one(&mut ch, &mut lc.grinding_nonces[2 + i], 2);
    }
    ch.observe_f128_slice(&lc.z_partial);
    let _ = pow_one(&mut ch, &mut lc.grinding_nonces[10], 6);
    assert_eq!(idx.get(), 29);

    // Merged prefix (18 PoWs: 29..47)
    let pcs = &mut proof.pcs_open;
    ch.observe_label(b"flock-merged-open-v1");
    for rs in &mut pcs.ring_switches {
        ch.observe_label(b"flock-ring-switch-v0");
        ch.observe_f128_slice(&rs.s_hat_v);
        let _ = pow_vec(&mut ch, &mut rs.grinding_nonce, 3, 7);
    }
    let _ = pow_vec(&mut ch, &mut pcs.batching_nonces[0], 6, 2);
    for i in 0..15 {
        ch.observe_f128(pcs.merged_rounds[i].0);
        ch.observe_f128(pcs.merged_rounds[i].1);
        let _ = pow_one(&mut ch, &mut pcs.merged_round_nonces[i], 2);
    }
    assert_eq!(idx.get(), 47);

    // Fork assist child (48 PoWs: 47..95)
    let mut ch_a = ch.fork(b"flock-par-assist-v1");
    let fr = &mut pcs.frobenius;
    ch_a.observe_label(b"flock-multipoint-twisted-v1");
    for vs in &fr.values {
        for &v in vs { ch_a.observe_f128(v); }
    }
    let _ = pow_one(&mut ch_a, &mut fr.gamma_grinding_nonce, 8);
    for i in 0..15 {
        ch_a.observe_f128(fr.rounds[i].0);
        ch_a.observe_f128(fr.rounds[i].1);
        let _ = pow_one(&mut ch_a, &mut fr.round_grinding_nonces[i], 2);
    }
    ch_a.observe_label(b"flock-frobenius-assist-v0");
    ch_a.observe_f128(fr.anchor.v);
    for i in 0..32 {
        ch_a.observe_f128(fr.anchor.rounds[i].0);
        ch_a.observe_f128(fr.anchor.rounds[i].1);
        let _ = pow_one(&mut ch_a, &mut fr.anchor.grinding_nonces[i], 2);
    }
    assert_eq!(idx.get(), 95);

    // Parent inner Ligerito (14 PoWs: 95..109)
    ch.observe_label(b"flock-pcs-open-batch-v0");
    ch.observe_label(b"flock-pcs-packed-direct-v0");
    ch.observe_f128(pcs.q_eval);
    let inner_gamma = ch.sample_f128();
    let inner_target = inner_gamma * pcs.q_eval;
    ch.observe_label(b"flock-ligerito-basis-f256-split-v0");
    ch.observe_f128(inner_target);
    ch.observe_bytes(commitment.cap.as_flattened());
    let lig = &mut pcs.inner.split_mut().ligerito;
    let obs_msg = |c: &mut FsChallenger, m: flock_core::pcs::ligerito::SumcheckMessage256| {
        c.observe_f256(m.u_0);
        c.observe_f256(m.u_2);
    };
    let _ = ch.sample_f128_vec(15);
    ch.observe_f128(lig.ood_values[0]);
    let _ = pow_one(&mut ch, &mut lig.claim_batch_grinding_nonces[0], 6);
    obs_msg(&mut ch, lig.sumcheck_transcript_f256[0]);
    for r in 0..6 {
        let _ = ch.sample_f256();
        obs_msg(&mut ch, lig.sumcheck_transcript_f256[1 + r]);
    }
    ch.observe_bytes(lig.recursive_caps[0].as_flattened());
    for k in 0..2 {
        let _ = ch.sample_f128_vec(10);
        ch.observe_f128(lig.ood_values[1 + k]);
        obs_msg(&mut ch, lig.sumcheck_transcript_f256[7 + k]);
        let _ = pow_one(&mut ch, &mut lig.claim_batch_grinding_nonces[1 + k], 7);
    }
    let _ = pow_vec(&mut ch, &mut lig.grinding_nonces[0], 16, 119);
    let _ = pow_vec(&mut ch, &mut lig.consistency_batch_grinding_nonces[0], 9, 7);
    obs_msg(&mut ch, lig.sumcheck_transcript_f256[9]);
    let _ = pow_one(&mut ch, &mut lig.claim_batch_grinding_nonces[3], 7);
    for r in 0..4 {
        let _ = ch.sample_f256();
        obs_msg(&mut ch, lig.sumcheck_transcript_f256[10 + r]);
    }
    ch.observe_bytes(lig.recursive_caps[1].as_flattened());
    for k in 0..2 {
        let _ = ch.sample_f128_vec(7);
        ch.observe_f128(lig.ood_values[3 + k]);
        obs_msg(&mut ch, lig.sumcheck_transcript_f256[14 + k]);
        let _ = pow_one(&mut ch, &mut lig.claim_batch_grinding_nonces[4 + k], 8);
    }
    let _ = pow_vec(&mut ch, &mut lig.grinding_nonces[1], 16, 60);
    let _ = pow_vec(&mut ch, &mut lig.consistency_batch_grinding_nonces[1], 10, 6);
    obs_msg(&mut ch, lig.sumcheck_transcript_f256[16]);
    let _ = pow_one(&mut ch, &mut lig.claim_batch_grinding_nonces[6], 8);
    for r in 0..4 {
        let _ = ch.sample_f256();
        obs_msg(&mut ch, lig.sumcheck_transcript_f256[17 + r]);
    }
    for &y in &lig.final_proof.yr { ch.observe_f128(y); }
    let _ = pow_vec(&mut ch, &mut lig.grinding_nonces[2], 16, 41);
    let _ = pow_vec(&mut ch, &mut lig.consistency_batch_grinding_nonces[2], 11, 6);
    let _ = pow_one(&mut ch, &mut lig.claim_batch_grinding_nonces[7], 8);
    assert_eq!(idx.get(), 109);
    ch.merge_child(ch_a);
}

fn pqgc_regrind_transcript(
    setup: &Blake3Setup,
    commitment: &flock_core::pcs::Commitment,
    proof: &mut flock_core::proof::R1csProofMergedLigerito,
    domain: &[u8],
    regrind_from_pow_idx: usize,
) {
    pqgc_regrind_transcript_range(setup, commitment, proof, domain, regrind_from_pow_idx, 109);
}

fn pqgc_v45_ring_switch_cases(
    setup: &Blake3Setup,
    commitment: &flock_core::pcs::Commitment,
    proof: &flock_core::proof::R1csProofMergedLigerito,
    domain: &[u8],
    dir: &std::path::Path,
) {
    use flock_core::challenger::Challenger;
    use flock_core::field::{F128, PHI_8_TABLE};
    use flock_core::pcs::ring_switch::{
        build_claim_weights, claim_check, verify_succinct_with_grinding,
        PQGC_V45_RING_ENABLE, PQGC_V45_RING_RECORDS, PQGC_V45_RING_SITES,
        RingSwitchError, RingSwitchProof,
    };
    use flock_core::pcs::PcsOpenError;
    use flock_core::verifier::FlockVerifyError;
    use flock_core::zerocheck::{ZerocheckError, multilinear::lagrange_weights_naive};

    // 0. Sanity: verify regrind helper in read-only mode on honest proof passes all 109 PoWs.
    let mut verify_only = proof.clone();
    pqgc_regrind_transcript(setup, commitment, &mut verify_only, domain, 999);
    assert_eq!(&verify_only, proof);

    // 1. Capture both ordinary native ring-switch calls during honest setup.verify().
    assert!(!PQGC_V45_RING_ENABLE.load(Relaxed));
    PQGC_V45_RING_RECORDS.lock().unwrap().clear();
    PQGC_V45_RING_SITES.store(0, Relaxed);
    PQGC_V45_RING_ENABLE.store(true, Relaxed);
    let mut ch = FsChallenger::with_chained_blake3(domain);
    setup.verify(commitment, proof, &mut ch).expect("honest verify for Stage 1 capture");
    PQGC_V45_RING_ENABLE.store(false, Relaxed);
    let records = std::mem::take(&mut *PQGC_V45_RING_RECORDS.lock().unwrap());
    assert_eq!(PQGC_V45_RING_SITES.load(Relaxed), 2);
    assert_eq!(records.len(), 2);

    // Cross-check against captured V43 ring intake claims.
    let v43 = PQGC_V43_RECORD.lock().unwrap().as_ref().unwrap().clone();
    let z_skips = [v43.ring_claims[0][0], v43.ring_claims[1][0]];
    let x_outer_0s = [v43.ring_claims[0][1], v43.ring_claims[1][1]];
    for i in 0..2 {
        assert!(records[i].claim_ok);
        assert_eq!(records[i].claim, v43.ring_claims[i][17]);
        assert_eq!(records[i].x_outer_0, x_outer_0s[i]);
        assert_eq!(records[i].s_hat_v, proof.pcs_open.ring_switches[i].s_hat_v);
        assert_eq!(records[i].grinding_nonce, proof.pcs_open.ring_switches[i].grinding_nonce);
    }

    let rec_json = |r: &flock_core::pcs::ring_switch::PqgcV45RingRecord, z_skip: F128| -> String {
        format!(
            "{{\"z_skip\":\"{}\",\"x_outer_0\":\"{}\",\"claim\":\"{}\",\"s_hat_v\":\"{}\",\"grinding_nonce\":\"{}\",\"skip_weights\":\"{}\",\"weights\":\"{}\",\"claim_rhs\":\"{}\",\"claim_ok\":{},\"r_dprime\":\"{}\",\"eq_r_dprime\":\"{}\",\"s_hat_u\":\"{}\",\"sumcheck_claim\":\"{}\"}}",
            pqgc_v42_words(&[z_skip]),
            pqgc_v42_words(&[r.x_outer_0]),
            pqgc_v42_words(&[r.claim]),
            pqgc_v42_words(&r.s_hat_v),
            pqgc_v42_nonce(r.grinding_nonce),
            pqgc_v42_words(&r.skip_weights),
            pqgc_v42_words(&r.weights),
            pqgc_v42_words(&[r.claim_rhs]),
            r.claim_ok,
            pqgc_v42_words(&r.r_dprime),
            pqgc_v42_words(&r.eq_r_dprime),
            pqgc_v42_words(&r.s_hat_u),
            pqgc_v42_words(&[r.sumcheck_claim]),
        )
    };
    let honest_claims_json = format!("[{},{}]", rec_json(&records[0], z_skips[0]), rec_json(&records[1], z_skips[1]));

    // 2. Standalone native verify_succinct_with_grinding controls (Phi8 nodes, generic, zero/one/high-bit, transpose basis, rejections).
    let mut standalone_rows = Vec::new();
    let run_standalone = |kind: &str, z_skip: F128, x0: F128, s_hat_v: Vec<F128>, corrupt_claim: bool, corrupt_grind: bool| -> String {
        let skip_w = lagrange_weights_naive(6, z_skip);
        let weights = build_claim_weights(z_skip, x0);
        let rhs = claim_check(&weights, &s_hat_v);
        let claim = if corrupt_claim { F128::new(rhs.lo ^ 1, rhs.hi) } else { rhs };
        let mut ch_g = FsChallenger::with_chained_blake3(b"pqgc01b/v45-standalone");
        ch_g.observe_label(b"flock-ring-switch-v0");
        ch_g.observe_f128_slice(&s_hat_v);
        let (mut nonce, expected_r) = ch_g.grind_pow_and_sample_f128_vec(3, 7);
        if corrupt_grind {
            for delta in 1u64..1024 {
                let cand = nonce ^ delta;
                let mut ch_t = FsChallenger::with_chained_blake3(b"pqgc01b/v45-standalone");
                ch_t.observe_label(b"flock-ring-switch-v0");
                ch_t.observe_f128_slice(&s_hat_v);
                if ch_t.verify_pow_and_sample_f128_vec(cand, 3, 7).is_none() {
                    nonce = cand;
                    break;
                }
            }
        }
        let rs_proof = RingSwitchProof { s_hat_v: s_hat_v.clone(), grinding_nonce: nonce };
        let mut ch_v = FsChallenger::with_chained_blake3(b"pqgc01b/v45-standalone");
        PQGC_V45_RING_RECORDS.lock().unwrap().clear();
        PQGC_V45_RING_ENABLE.store(true, Relaxed);
        let res = verify_succinct_with_grinding(claim, &skip_w, &[x0], &rs_proof, 3, &mut ch_v);
        PQGC_V45_RING_ENABLE.store(false, Relaxed);
        let rec = PQGC_V45_RING_RECORDS.lock().unwrap().pop();
        match (corrupt_claim, corrupt_grind) {
            (true, false) => assert!(matches!(res, Err(RingSwitchError::ClaimMismatch)), "{kind}"),
            (false, true) => assert!(matches!(res, Err(RingSwitchError::InvalidGrinding)), "{kind}"),
            (false, false) => {
                let out = res.as_ref().expect(kind);
                let r = rec.as_ref().unwrap();
                assert_eq!(r.r_dprime, expected_r);
                assert_eq!(out.sumcheck_claim, r.sumcheck_claim);
                assert_eq!(out.eq_r_dprime, r.eq_r_dprime);
            }
            _ => unreachable!(),
        }
        let (ok, err_str, eq_hex, u_hex, sc_hex) = match (&res, &rec) {
            (Ok(out), Some(r)) => (true, "none", pqgc_v42_words(&out.eq_r_dprime), pqgc_v42_words(&r.s_hat_u), pqgc_v42_words(&[out.sumcheck_claim])),
            (Err(RingSwitchError::ClaimMismatch), _) => (false, "ClaimMismatch", String::new(), String::new(), String::new()),
            (Err(RingSwitchError::InvalidGrinding), _) => (false, "InvalidGrinding", String::new(), String::new(), String::new()),
            _ => unreachable!(),
        };
        format!(
            "{{\"kind\":\"{kind}\",\"z_skip\":\"{}\",\"x_outer_0\":\"{}\",\"claim\":\"{}\",\"s_hat_v\":\"{}\",\"ring_r\":\"{}\",\"expected_rhs\":\"{}\",\"accept\":{ok},\"error\":\"{err_str}\",\"eq_r_dprime\":\"{eq_hex}\",\"s_hat_u\":\"{u_hex}\",\"sumcheck_claim\":\"{sc_hex}\"}}",
            pqgc_v42_words(&[z_skip]),
            pqgc_v42_words(&[x0]),
            pqgc_v42_words(&[claim]),
            pqgc_v42_words(&s_hat_v),
            pqgc_v42_words(&expected_r),
            pqgc_v42_words(&[rhs]),
        )
    };

    let base_v = proof.pcs_open.ring_switches[0].s_hat_v.clone();
    for (name, node) in [("phi8_node_0", 0usize), ("phi8_node_1", 1), ("phi8_node_31", 31), ("phi8_node_63", 63)] {
        standalone_rows.push(run_standalone(name, PHI_8_TABLE[node], x_outer_0s[0], base_v.clone(), false, false));
    }
    standalone_rows.push(run_standalone("generic_skip_phi128", PHI_8_TABLE[128], x_outer_0s[0], base_v.clone(), false, false));
    standalone_rows.push(run_standalone("all_zeros", F128::ZERO, F128::ZERO, vec![F128::ZERO; 128], false, false));
    standalone_rows.push(run_standalone("all_ones", F128::new(u64::MAX, u64::MAX), F128::ONE, vec![F128::new(u64::MAX, u64::MAX); 128], false, false));
    let mut hi_v = vec![F128::ZERO; 128];
    hi_v[0] = F128::new(0, 1u64 << 63);
    hi_v[127] = F128::ONE;
    standalone_rows.push(run_standalone("high_bit_single", F128::new(0, 1u64 << 63), F128::new(0, 1u64 << 63), hi_v, false, false));
    let mut tb0 = vec![F128::ZERO; 128];
    tb0[0] = F128::new(1, 0);
    tb0[63] = F128::new(0, 1);
    standalone_rows.push(run_standalone("transpose_basis_0_63", z_skips[0], x_outer_0s[0], tb0, false, false));
    let mut tb1 = vec![F128::ZERO; 128];
    tb1[64] = F128::new(1u64 << 63, 0);
    tb1[127] = F128::new(0, 1u64 << 63);
    standalone_rows.push(run_standalone("transpose_basis_64_127", z_skips[1], x_outer_0s[1], tb1, false, false));
    standalone_rows.push(run_standalone("standalone_claim_mismatch", z_skips[0], x_outer_0s[0], base_v.clone(), true, false));
    standalone_rows.push(run_standalone("standalone_invalid_grinding", z_skips[0], x_outer_0s[0], base_v.clone(), false, true));
    assert_eq!(standalone_rows.len(), 12);

    // 3. Connected Stage 1 cases on the real native proof (all verified via ordinary setup.verify).
    let mut connected_rows = Vec::new();
    let mut push_conn = |id: &str, category: &str, repaired: bool, p: &flock_core::proof::R1csProofMergedLigerito,
                         expected_err: &str, exp_prior: bool, exp_tx: bool, exp_rs: bool, exp_acc: bool| {
        let mut ch_c = FsChallenger::with_chained_blake3(domain);
        let res = setup.verify(commitment, p, &mut ch_c);
        match expected_err {
            "ok" => { assert!(res.is_ok(), "{id}: expected ok, got {res:?}"); }
            "Zerocheck::CEvalMismatch" => assert!(matches!(res, Err(FlockVerifyError::Zerocheck(ZerocheckError::CEvalMismatch))), "{id}: got {res:?}"),
            "RingSwitch::ClaimMismatch" => assert!(matches!(res, Err(FlockVerifyError::PcsOpen(PcsOpenError::RingSwitch(RingSwitchError::ClaimMismatch)))), "{id}: got {res:?}"),
            "RingSwitch::InvalidGrinding" => assert!(matches!(res, Err(FlockVerifyError::PcsOpen(PcsOpenError::RingSwitch(RingSwitchError::InvalidGrinding)))), "{id}: got {res:?}"),
            other => panic!("unexpected expected_err {other}"),
        }
        let raw = pqgc_serialize_v44_input(commitment, p);
        assert_eq!(raw.len(), 20_744);
        connected_rows.push(format!(
            "{{\"id\":\"{id}\",\"category\":\"{category}\",\"repaired\":{repaired},\"native_error\":\"{expected_err}\",\"native_accept\":{},\"prior_acceptance\":{exp_prior},\"transcript_acceptance\":{exp_tx},\"ring_switch\":{exp_rs},\"acceptance\":{exp_acc},\"input_hex\":\"{}\"}}",
            res.is_ok(),
            pqgc_hex_bytes(&raw),
        ));
    };

    // Case 0: honest
    push_conn("honest", "honest", false, proof, "ok", true, true, true, true);

    // Case 1: inherited_reject (flip final_c_eval -> V42 c_equal fails, V43/V44/ring_switch stay true!)
    let mut p_inh = proof.clone();
    p_inh.zerocheck.final_c_eval.lo ^= 1;
    push_conn("inherited_reject_final_c", "inherited_reject", false, &p_inh, "Zerocheck::CEvalMismatch", false, true, true, false);

    // Case 2: claim_mismatch_ab (repaired grinding from ring_switch 0 onward)
    let mut p_ab = proof.clone();
    p_ab.pcs_open.ring_switches[0].s_hat_v[0].lo ^= 1;
    pqgc_regrind_transcript(setup, commitment, &mut p_ab, domain, 29);
    push_conn("claim_mismatch_ab", "claim_mismatch", true, &p_ab, "RingSwitch::ClaimMismatch", true, true, false, false);

    // Case 3: claim_mismatch_c (repaired grinding from ring_switch 1 onward)
    let mut p_c = proof.clone();
    p_c.pcs_open.ring_switches[1].s_hat_v[0].lo ^= 1;
    pqgc_regrind_transcript(setup, commitment, &mut p_c, domain, 30);
    push_conn("claim_mismatch_c", "claim_mismatch", true, &p_c, "RingSwitch::ClaimMismatch", true, true, false, false);

    // Case 4: invalid_grinding_ring0 (corrupt ring_switches[0].grinding_nonce without regrinding)
    let mut p_gr = proof.clone();
    let orig_nonce = p_gr.pcs_open.ring_switches[0].grinding_nonce;
    let mut found_bad = false;
    for delta in 1u64..1024 {
        p_gr.pcs_open.ring_switches[0].grinding_nonce = orig_nonce ^ delta;
        let mut ch_t = FsChallenger::with_chained_blake3(domain);
        if matches!(setup.verify(commitment, &p_gr, &mut ch_t),
            Err(FlockVerifyError::PcsOpen(PcsOpenError::RingSwitch(RingSwitchError::InvalidGrinding))))
        {
            found_bad = true;
            break;
        }
    }
    assert!(found_bad, "could not trigger RingSwitch::InvalidGrinding");
    push_conn("invalid_grinding_ring0", "invalid_grinding", false, &p_gr, "RingSwitch::InvalidGrinding", false, false, true, false);

    let out_json = format!(
        "{{\"schema\":\"pqgc01b-native-ring-switch/v45\",\"capture_sites\":2,\"ordinary_verify_preserved\":true,\"honest_claims\":{honest_claims_json},\"standalone_cases\":[{}],\"connected_cases\":[{}]}}\n",
        standalone_rows.join(","),
        connected_rows.join(","),
    );
    fs::write(dir.join("ring_switch45.json"), out_json).unwrap();
    println!("PQGC_V45_RING_SWITCH_DONE 2 12 5");
}
