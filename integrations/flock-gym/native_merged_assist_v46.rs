// Appended to the V45 bench. Captures honest native merged, multipoint, and
// Frobenius anchor endpoints, runs standalone edge controls (zero anchor coeff,
// coinciding z_rows, zero/one/high-bit), and runs all 6 connected Stage 2 cases.

fn pqgc_v46_frob_inv(mut x: flock_core::field::F128) -> flock_core::field::F128 {
    for _ in 0..127 {
        x = x * x;
    }
    x
}

fn pqgc_v46_twisted_eq_at(
    gpow: &[flock_core::field::F128],
    rho: &[flock_core::field::F128],
    point: &[flock_core::field::F128],
) -> flock_core::field::F128 {
    use flock_core::field::F128;
    let mut cur = rho.to_vec();
    let mut acc = F128::ZERO;
    for j in 0..128 {
        if j > 0 {
            for v in &mut cur {
                *v = pqgc_v46_frob_inv(*v);
            }
        }
        let mut prod = gpow[j];
        for (&r, &x) in cur.iter().zip(point.iter()) {
            prod = prod * (F128::ONE + r + x);
        }
        acc = acc + prod;
    }
    acc
}

fn pqgc_v46_build_multipoint_case(
    setup: &Blake3Setup,
    commitment: &flock_core::pcs::Commitment,
    proof: &flock_core::proof::R1csProofMergedLigerito,
    domain: &[u8],
    z_rows: &[Vec<flock_core::field::F128>; 2],
    z_cols: &[Vec<flock_core::field::F128>; 2],
    rho: &[flock_core::field::F128],
) -> flock_core::proof::R1csProofMergedLigerito {
    use flock_core::challenger::Challenger;
    use flock_core::field::F128;
    use flock_core::pcs::jagged::{FrobeniusClaim, JaggedParams, prove_frobenius_assist_with_grinding};
    use flock_core::union::UnionInstance;

    let mut p = proof.clone();
    // Corrupt last multipoint round's g_one, then regrind ONLY round 14 nonce and
    // re-prove a 100% valid anchor at the new point! Parent inner Ligerito stays untouched.
    p.pcs_open.frobenius.rounds[14].0.lo ^= 1;

    let union = UnionInstance::new(&setup.registry, vec![setup.n_blocks]);
    let mut ch = FsChallenger::with_chained_blake3(domain);
    union.bind_statement(&mut ch, commitment);
    // Replay prefix (zerocheck + lincheck + merged prefix) identically
    let zc = &p.zerocheck;
    ch.observe_label(b"flock-zerocheck-v0");
    let _ = ch.verify_pow_and_sample_f128_vec(zc.grinding_nonces[0], 5, 6).unwrap();
    let _ = ch.sample_f128_vec(9);
    ch.observe_f128_slice(&zc.round1_ab);
    ch.observe_f128_slice(&zc.round1_c);
    let _ = ch.verify_pow_and_sample_f128(zc.grinding_nonces[1], 7).unwrap();
    for i in 0..16 {
        ch.observe_f128(zc.multilinear_rounds[i].0);
        ch.observe_f128(zc.multilinear_rounds[i].1);
        let _ = ch.verify_pow_and_sample_f128(zc.grinding_nonces[2 + i], 2).unwrap();
    }
    ch.observe_f128(zc.final_a_eval);
    ch.observe_f128(zc.final_b_eval);

    let lc = &p.lincheck;
    ch.observe_label(b"flock-lincheck-v0");
    let _ = ch.verify_pow_and_sample_f128(lc.grinding_nonces[0], 1).unwrap();
    let _ = ch.verify_pow_and_sample_f128(lc.grinding_nonces[1], 1).unwrap();
    for i in 0..8 {
        ch.observe_f128(lc.rounds[i].0);
        ch.observe_f128(lc.rounds[i].1);
        let _ = ch.verify_pow_and_sample_f128(lc.grinding_nonces[2 + i], 2).unwrap();
    }
    ch.observe_f128_slice(&lc.z_partial);
    let _ = ch.verify_pow_and_sample_f128(lc.grinding_nonces[10], 6).unwrap();

    let pcs = &p.pcs_open;
    ch.observe_label(b"flock-merged-open-v1");
    for rs in &pcs.ring_switches {
        ch.observe_label(b"flock-ring-switch-v0");
        ch.observe_f128_slice(&rs.s_hat_v);
        let _ = ch.verify_pow_and_sample_f128_vec(rs.grinding_nonce, 3, 7).unwrap();
    }
    let _ = ch.verify_pow_and_sample_f128_vec(pcs.batching_nonces[0], 6, 2).unwrap();
    for i in 0..15 {
        ch.observe_f128(pcs.merged_rounds[i].0);
        ch.observe_f128(pcs.merged_rounds[i].1);
        let _ = ch.verify_pow_and_sample_f128(pcs.merged_round_nonces[i], 2).unwrap();
    }

    let mut ch_a = ch.fork(b"flock-par-assist-v1");
    let fr = &mut p.pcs_open.frobenius;
    ch_a.observe_label(b"flock-multipoint-twisted-v1");
    for vs in &fr.values {
        for &v in vs { ch_a.observe_f128(v); }
    }
    let gamma = ch_a.verify_pow_and_sample_f128(fr.gamma_grinding_nonce, 8).unwrap();
    let mut gpow = Vec::with_capacity(256);
    let mut gp = F128::ONE;
    for _ in 0..256 {
        gpow.push(gp);
        gp = gp * gamma;
    }
    let mut point = Vec::with_capacity(15);
    for i in 0..14 {
        ch_a.observe_f128(fr.rounds[i].0);
        ch_a.observe_f128(fr.rounds[i].1);
        point.push(ch_a.verify_pow_and_sample_f128(fr.round_grinding_nonces[i], 2).unwrap());
    }
    ch_a.observe_f128(fr.rounds[14].0);
    ch_a.observe_f128(fr.rounds[14].1);
    let (nonce14, r14) = ch_a.grind_pow_and_sample_f128(2);
    fr.round_grinding_nonces[14] = nonce14;
    point.push(r14);

    let g_at = pqgc_v46_twisted_eq_at(&gpow, rho, &point);
    let mut c0 = vec![F128::ZERO; 128];
    let mut c1 = vec![F128::ZERO; 128];
    c0[0] = gpow[0] * g_at;
    c1[0] = gpow[128] * g_at;
    let anchor_claims = vec![
        FrobeniusClaim { z_row: &z_rows[0], z_col: &z_cols[0], coeffs: &c0, zeroed_cols: &[] },
        FrobeniusClaim { z_row: &z_rows[1], z_col: &z_cols[1], coeffs: &c1, zeroed_cols: &[] },
    ];
    let params = JaggedParams::from_heights(&union.jagged_heights(), union.n_log(), 15);
    fr.anchor = prove_frobenius_assist_with_grinding(&params, &anchor_claims, &[], &point, 2, &mut ch_a);
    p
}

fn pqgc_v46_merged_assist_cases(
    setup: &Blake3Setup,
    commitment: &flock_core::pcs::Commitment,
    proof: &flock_core::proof::R1csProofMergedLigerito,
    domain: &[u8],
    dir: &std::path::Path,
) {
    use flock_core::field::F128;
    use flock_core::pcs::jagged::{
        FrobeniusClaim, JaggedParams,
        prove_frobenius_assist_with_grinding, verify_frobenius_assist_with_grinding,
        PQGC_V46_MA_ENABLE, PQGC_V46_ANCHOR_SITES, PQGC_V46_MP_SITES, PQGC_V46_MERGED_SITES,
        PQGC_V46_ANCHOR_RECORD, PQGC_V46_MP_RECORD, PQGC_V46_MERGED_RECORD,
    };
    use flock_core::pcs::PcsOpenError;
    use flock_core::union::UnionInstance;
    use flock_core::verifier::FlockVerifyError;
    use flock_core::zerocheck::ZerocheckError;

    let union = UnionInstance::new(&setup.registry, vec![setup.n_blocks]);
    let v43 = PQGC_V43_RECORD.lock().unwrap().as_ref().unwrap().clone();
    let z_rows = [v43.ring_claims[0][2..10].to_vec(), v43.ring_claims[1][2..10].to_vec()];
    let z_cols = [v43.ring_claims[0][10..17].to_vec(), v43.ring_claims[1][10..17].to_vec()];

    // 1. Honest native capture at all three endpoints (anchor, multipoint, merged).
    *PQGC_V46_ANCHOR_RECORD.lock().unwrap() = None;
    *PQGC_V46_MP_RECORD.lock().unwrap() = None;
    *PQGC_V46_MERGED_RECORD.lock().unwrap() = None;
    PQGC_V46_ANCHOR_SITES.store(0, Relaxed);
    PQGC_V46_MP_SITES.store(0, Relaxed);
    PQGC_V46_MERGED_SITES.store(0, Relaxed);
    PQGC_V46_MA_ENABLE.store(true, Relaxed);
    let mut ch = FsChallenger::with_chained_blake3(domain);
    setup.verify(commitment, proof, &mut ch).expect("honest verify for Stage 2 capture");
    PQGC_V46_MA_ENABLE.store(false, Relaxed);
    assert_eq!(PQGC_V46_ANCHOR_SITES.load(Relaxed), 1);
    assert_eq!(PQGC_V46_MP_SITES.load(Relaxed), 1);
    assert_eq!(PQGC_V46_MERGED_SITES.load(Relaxed), 1);
    let h_anc = PQGC_V46_ANCHOR_RECORD.lock().unwrap().take().unwrap();
    let h_mp = PQGC_V46_MP_RECORD.lock().unwrap().take().unwrap();
    let h_mg = PQGC_V46_MERGED_RECORD.lock().unwrap().take().unwrap();
    assert!(h_anc.anchor_ok && h_mp.multipoint_ok && h_mg.merged_ok);
    assert_eq!(h_mp.recombined_v, Some(h_mg.assist_v));

    let honest_json = format!(
        "{{\"merged_gammas\":\"{}\",\"merged_target\":\"{}\",\"merged_running\":\"{}\",\"rho\":\"{}\",\"coeffs_0\":\"{}\",\"coeffs_1\":\"{}\",\"assist_gamma\":\"{}\",\"mp_target\":\"{}\",\"mp_running\":\"{}\",\"assist_r\":\"{}\",\"g_at\":\"{}\",\"anchor_c\":\"{}\",\"anchor_v\":\"{}\",\"anchor_running\":\"{}\",\"anchor_r\":\"{}\",\"eq_cols\":\"{}\",\"anchor_expect\":\"{}\",\"assist_v\":\"{}\",\"q_eval\":\"{}\",\"merged_rhs\":\"{}\",\"statement_count\":{}}}",
        pqgc_v42_words(&h_mg.merged_gammas),
        pqgc_v42_words(&[h_mg.merged_target]),
        pqgc_v42_words(&[h_mg.merged_running]),
        pqgc_v42_words(&h_mg.rho),
        pqgc_v42_words(&h_mg.coeffs[0]),
        pqgc_v42_words(&h_mg.coeffs[1]),
        pqgc_v42_words(&[h_mp.assist_gamma]),
        pqgc_v42_words(&[h_mp.mp_target]),
        pqgc_v42_words(&[h_mp.mp_running]),
        pqgc_v42_words(&h_mp.point),
        pqgc_v42_words(&[h_mp.g_at]),
        pqgc_v42_words(&h_mp.anchor_c),
        pqgc_v42_words(&[h_anc.anchor_v]),
        pqgc_v42_words(&[h_anc.anchor_running]),
        pqgc_v42_words(&h_anc.sigma),
        pqgc_v42_words(&h_anc.eq_cols),
        pqgc_v42_words(&[h_anc.anchor_expect]),
        pqgc_v42_words(&[h_mg.assist_v]),
        pqgc_v42_words(&[h_mg.q_eval]),
        pqgc_v42_words(&[h_mg.merged_rhs]),
        h_anc.statement_count,
    );

    // 2. Standalone anchor edge controls through native prove/verify_frobenius_assist_with_grinding
    let params = JaggedParams::from_heights(&union.jagged_heights(), union.n_log(), 15);
    let mut edge_rows = Vec::new();
    let mut run_anchor_edge = |kind: &str, zr0: &[F128], zc0: &[F128], zr1: &[F128], zc1: &[F128], ac0: F128, ac1: F128, pt: &[F128]| {
        let mut c0 = vec![F128::ZERO; 128];
        let mut c1 = vec![F128::ZERO; 128];
        c0[0] = ac0;
        c1[0] = ac1;
        let claims = vec![
            FrobeniusClaim { z_row: zr0, z_col: zc0, coeffs: &c0, zeroed_cols: &[] },
            FrobeniusClaim { z_row: zr1, z_col: zc1, coeffs: &c1, zeroed_cols: &[] },
        ];
        let mut ch_p = FsChallenger::with_chained_blake3(b"pqgc01b/v46-anchor-edge");
        let anc_proof = prove_frobenius_assist_with_grinding(&params, &claims, &[], pt, 2, &mut ch_p);
        *PQGC_V46_ANCHOR_RECORD.lock().unwrap() = None;
        PQGC_V46_MA_ENABLE.store(true, Relaxed);
        let mut ch_v = FsChallenger::with_chained_blake3(b"pqgc01b/v46-anchor-edge");
        let got = verify_frobenius_assist_with_grinding(&params, &claims, &[], pt, &anc_proof, 2, &mut ch_v);
        PQGC_V46_MA_ENABLE.store(false, Relaxed);
        let rec = PQGC_V46_ANCHOR_RECORD.lock().unwrap().take().unwrap();
        assert_eq!(got, Some(anc_proof.v), "anchor edge {kind}");
        assert!(rec.anchor_ok);
        edge_rows.push(format!(
            "{{\"kind\":\"{kind}\",\"z_row_0\":\"{}\",\"z_col_0\":\"{}\",\"z_row_1\":\"{}\",\"z_col_1\":\"{}\",\"anchor_c\":\"{}\",\"point\":\"{}\",\"anchor_v\":\"{}\",\"sigma\":\"{}\",\"anchor_running\":\"{}\",\"anchor_expect\":\"{}\",\"statement_count\":{}}}",
            pqgc_v42_words(zr0),
            pqgc_v42_words(zc0),
            pqgc_v42_words(zr1),
            pqgc_v42_words(zc1),
            pqgc_v42_words(&[ac0, ac1]),
            pqgc_v42_words(pt),
            pqgc_v42_words(&[anc_proof.v]),
            pqgc_v42_words(&rec.sigma),
            pqgc_v42_words(&[rec.anchor_running]),
            pqgc_v42_words(&[rec.anchor_expect]),
            rec.statement_count,
        ));
    };
    run_anchor_edge("zero_anchor_coeff_0", &z_rows[0], &z_cols[0], &z_rows[1], &z_cols[1], F128::ZERO, h_mp.anchor_c[1], &h_mp.point);
    run_anchor_edge("both_anchor_coeffs_zero", &z_rows[0], &z_cols[0], &z_rows[1], &z_cols[1], F128::ZERO, F128::ZERO, &h_mp.point);
    run_anchor_edge("coinciding_z_rows", &z_rows[0], &z_cols[0], &z_rows[0], &z_cols[1], h_mp.anchor_c[0], h_mp.anchor_c[1], &h_mp.point);
    run_anchor_edge("all_zeros_coords", &vec![F128::ZERO; 8], &vec![F128::ZERO; 7], &vec![F128::ZERO; 8], &vec![F128::ZERO; 7], F128::ONE, F128::new(2, 0), &vec![F128::ZERO; 15]);
    run_anchor_edge("ones_and_high_bit", &vec![F128::ONE; 8], &vec![F128::new(0, 1u64 << 63); 7], &vec![F128::new(0, 1u64 << 63); 8], &vec![F128::ONE; 7], F128::new(0, 1u64 << 63), F128::ONE, &vec![F128::ONE; 15]);
    assert_eq!(edge_rows.len(), 5);

    // 3. Connected Stage 2 cases (6 cases) verified via ordinary setup.verify() + endpoint records
    let mut conn_rows = Vec::new();
    let mut push_conn = |id: &str, category: &str, repaired: bool, p: &flock_core::proof::R1csProofMergedLigerito,
                         expected_err: &str, exp_prior: bool, exp_tx: bool, exp_mg: bool, exp_as: bool, exp_acc: bool| {
        *PQGC_V46_ANCHOR_RECORD.lock().unwrap() = None;
        *PQGC_V46_MP_RECORD.lock().unwrap() = None;
        *PQGC_V46_MERGED_RECORD.lock().unwrap() = None;
        PQGC_V46_MA_ENABLE.store(true, Relaxed);
        let mut ch_c = FsChallenger::with_chained_blake3(domain);
        let res = setup.verify(commitment, p, &mut ch_c);
        PQGC_V46_MA_ENABLE.store(false, Relaxed);
        let anc_rec = PQGC_V46_ANCHOR_RECORD.lock().unwrap().take();
        let mp_rec = PQGC_V46_MP_RECORD.lock().unwrap().take();
        match expected_err {
            "ok" => assert!(res.is_ok(), "{id}: got {res:?}"),
            "Zerocheck::CEvalMismatch" => assert!(matches!(res, Err(FlockVerifyError::Zerocheck(ZerocheckError::CEvalMismatch))), "{id}: got {res:?}"),
            "PcsOpen::Ligerito_and_VirtualOpen" => {
                // q_eval mutation fails inner Ligerito check in setup.verify BEFORE line 3186,
                // AND we verify assist passed (mp_rec.multipoint_ok && anc_rec.anchor_ok) and
                // merged endpoint running != q_eval * v!
                assert!(matches!(res, Err(FlockVerifyError::PcsOpen(PcsOpenError::Ligerito))), "{id}: got {res:?}");
                assert!(anc_rec.as_ref().unwrap().anchor_ok);
                assert!(mp_rec.as_ref().unwrap().multipoint_ok);
                let v = mp_rec.as_ref().unwrap().recombined_v.unwrap();
                assert_ne!(h_mg.merged_running, p.pcs_open.q_eval * v);
            }
            "PcsOpen::Assist_multipoint" => {
                assert!(matches!(res, Err(FlockVerifyError::PcsOpen(PcsOpenError::Assist))), "{id}: got {res:?}");
                assert!(anc_rec.as_ref().unwrap().anchor_ok, "{id}: anchor must pass");
                assert!(!mp_rec.as_ref().unwrap().multipoint_ok, "{id}: multipoint must reject");
            }
            "PcsOpen::Assist_anchor" => {
                assert!(matches!(res, Err(FlockVerifyError::PcsOpen(PcsOpenError::Assist))), "{id}: got {res:?}");
                assert!(!anc_rec.as_ref().unwrap().anchor_ok, "{id}: anchor must reject");
                assert!(!mp_rec.as_ref().unwrap().multipoint_ok);
            }
            "PcsOpen::VirtualOpen_grinding" => {
                assert!(matches!(res, Err(FlockVerifyError::PcsOpen(PcsOpenError::VirtualOpen))), "{id}: got {res:?}");
            }
            other => panic!("unknown expected_err {other}"),
        }
        let raw = pqgc_serialize_v44_input(commitment, p);
        assert_eq!(raw.len(), 20_744);
        conn_rows.push(format!(
            "{{\"id\":\"{id}\",\"category\":\"{category}\",\"repaired\":{repaired},\"native_error\":\"{expected_err}\",\"native_accept\":{},\"prior_acceptance\":{exp_prior},\"transcript_acceptance\":{exp_tx},\"merged\":{exp_mg},\"assist\":{exp_as},\"acceptance\":{exp_acc},\"input_hex\":\"{}\"}}",
            res.is_ok(),
            pqgc_hex_bytes(&raw),
        ));
    };

    // 0. honest
    push_conn("honest", "honest", false, proof, "ok", true, true, true, true, true);

    // 1. inherited_reject (final_c flip -> prior=false, merged=true, assist=true)
    let mut p_inh = proof.clone();
    p_inh.zerocheck.final_c_eval.lo ^= 1;
    push_conn("inherited_reject_final_c", "inherited_reject", false, &p_inh, "Zerocheck::CEvalMismatch", false, true, true, true, false);

    // 2. merged_endpoint (flip q_eval, regrind inner Ligerito PoWs 95..109 -> prior=true, assist=true, merged=false!)
    let mut p_mg = proof.clone();
    p_mg.pcs_open.q_eval.lo ^= 1;
    pqgc_regrind_transcript_range(setup, commitment, &mut p_mg, domain, 95, 109);
    push_conn("merged_endpoint_q_eval", "merged_endpoint", true, &p_mg, "PcsOpen::Ligerito_and_VirtualOpen", true, true, false, true, false);

    // 3. multipoint_endpoint (flip assist_one_14, regrind round 14, re-prove valid anchor -> anchor=true, multipoint=false, merged=true!)
    let p_mp = pqgc_v46_build_multipoint_case(setup, commitment, proof, domain, &z_rows, &z_cols, &h_mg.rho);
    push_conn("multipoint_endpoint_reproved_anchor", "multipoint_endpoint", true, &p_mp, "PcsOpen::Assist_multipoint", true, true, true, false, false);

    // 4. frobenius_endpoint (flip anchor_one_31, regrind ONLY PoW 94 -> anchor=false, multipoint=true, merged=true!)
    let mut p_fr = proof.clone();
    p_fr.pcs_open.frobenius.anchor.rounds[31].0.lo ^= 1;
    pqgc_regrind_transcript_range(setup, commitment, &mut p_fr, domain, 94, 95);
    push_conn("frobenius_endpoint_anchor_round", "frobenius_endpoint", true, &p_fr, "PcsOpen::Assist_anchor", true, true, true, false, false);

    // 5. invalid_grinding (corrupt merged_round_nonces[0] without regrinding)
    let mut p_gr = proof.clone();
    let orig = p_gr.pcs_open.merged_round_nonces[0];
    let mut found = false;
    for delta in 1u64..1024 {
        p_gr.pcs_open.merged_round_nonces[0] = orig ^ delta;
        let mut ch_t = FsChallenger::with_chained_blake3(domain);
        if matches!(setup.verify(commitment, &p_gr, &mut ch_t),
            Err(FlockVerifyError::PcsOpen(PcsOpenError::VirtualOpen)))
        {
            found = true;
            break;
        }
    }
    assert!(found, "could not trigger VirtualOpen invalid grinding");
    push_conn("invalid_grinding_merged0", "invalid_grinding", false, &p_gr, "PcsOpen::VirtualOpen_grinding", false, false, false, false, false);

    let out = format!(
        "{{\"schema\":\"pqgc01b-native-merged-assist/v46\",\"ordinary_verify_preserved\":true,\"honest\":{honest_json},\"anchor_edge_cases\":[{}],\"connected_cases\":[{}]}}\n",
        edge_rows.join(","),
        conn_rows.join(","),
    );
    fs::write(dir.join("merged_assist46.json"), out).unwrap();
    println!("PQGC_V46_MERGED_ASSIST_DONE 1 5 6");
}
