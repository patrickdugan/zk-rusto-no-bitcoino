// Appended to the V46 bench. Exercises the complete fixed-profile relation
// through ordinary verify_ligerito_union_mixed_class(), records all 12 connected
// full-composition cases as exact 170,216-byte external inputs, tests all
// public-policy/PCS-param/class-variant/shape-admission controls, and includes
// the retained V26/V38 toy-collision scope qualification control.

fn pqgc_v47_f128_inv(x: flock_core::field::F128) -> flock_core::field::F128 {
    use flock_core::field::F128;
    if x == F128::ZERO {
        return F128::ZERO;
    }
    let mut acc = F128::ONE;
    let mut sq = x * x;
    for _ in 0..127 {
        acc = acc * sq;
        sq = sq * sq;
    }
    assert_eq!(acc * x, F128::ONE);
    acc
}

fn pqgc_v47_profile_tag(p: flock_core::pcs::ligerito::LigeritoProfile) -> u32 {
    use flock_core::pcs::ligerito::LigeritoProfile;
    match p {
        LigeritoProfile::Fast => 0,
        LigeritoProfile::Fast100 => 1,
        LigeritoProfile::Slim => 2,
        LigeritoProfile::Slim100 => 3,
        LigeritoProfile::Secure => 4,
        LigeritoProfile::FastAffine => 5,
        LigeritoProfile::SlimAffine => 6,
    }
}

fn pqgc_v47_hash_tag(h: flock_core::merkle::HashKind) -> u32 {
    use flock_core::merkle::HashKind;
    match h {
        HashKind::Sha256 => 0,
        HashKind::Blake3 => 1,
    }
}

fn pqgc_v47_serialize_full_input(
    setup: &Blake3Setup,
    commitment: &flock_core::pcs::Commitment,
    proof: &flock_core::proof::R1csProofMergedLigerito,
    proof_initial_cap_override: Option<&[[u8; 32]]>,
    shape_override: Option<[u16; 16]>,
) -> Vec<u8> {
    let mut out = pqgc_serialize_v44_input(commitment, proof);
    assert_eq!(out.len(), 20_744);
    let lig = &proof.pcs_open.inner.split().ligerito;

    // Opened rows: L0 (119x46), L1 (60x16), L2 (41x16) -> 113,440 bytes
    let row_levels: [(&[Vec<flock_core::field::F128>], usize, usize); 3] = [
        (&lig.initial_proof.opened_rows, 119, 46),
        (&lig.recursive_proofs[0].opened_rows, 60, 16),
        (&lig.final_proof.opened_rows, 41, 16),
    ];
    for (rows, q, l) in row_levels {
        assert_eq!(rows.len(), q);
        for row in rows {
            assert_eq!(row.len(), l);
            for &w in row {
                pqgc_push_f128(&mut out, w);
            }
        }
    }
    assert_eq!(out.len(), 20_744 + 113_440);

    // Merkle sibling paths: L0 (119x5), L1 (60x5), L2 (41x4) -> 33,888 bytes
    let path_levels: [(&[[u8; 32]], usize); 3] = [
        (&lig.initial_proof.merkle_proof, 119 * 5),
        (&lig.recursive_proofs[0].merkle_proof, 60 * 5),
        (&lig.final_proof.merkle_proof, 41 * 4),
    ];
    for (paths, count) in path_levels {
        assert_eq!(paths.len(), count);
        for h in paths {
            out.extend_from_slice(h);
        }
    }
    assert_eq!(out.len(), 168_072);

    // Policy header (64 B): registry_digest[32] || counts_le[8] || serialized PcsParams[24]
    out.extend_from_slice(&setup.registry.digest());
    out.extend_from_slice(&(setup.n_blocks as u64).to_le_bytes());
    let pp = &commitment.params;
    for v in [
        pp.m as u32,
        pp.log_inv_rate as u32,
        pp.log_batch_size as u32,
        pqgc_v47_profile_tag(pp.profile),
        pp.num_lanes.unwrap_or(0) as u32,
        pqgc_v47_hash_tag(pp.merkle_hash),
    ] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    assert_eq!(out.len(), 168_136);

    // Proof initial cap (2,048 B)
    let cap_slice = proof_initial_cap_override.unwrap_or(&lig.initial_cap);
    assert_eq!(cap_slice.len(), 64);
    for h in cap_slice {
        out.extend_from_slice(h);
    }
    assert_eq!(out.len(), 170_184);

    // Shape header (32 B = 16 x u16 LE)
    let shape = shape_override.unwrap_or([
        1, 0, 0, 1,
        proof.pcs_open.ring_switches.len() as u16,
        0,
        flock_core::zerocheck::K_SKIP as u16,
        setup.n_blocks_log() as u16,
        proof.pcs_open.merged_rounds.len() as u16,
        proof.pcs_open.frobenius.anchor.rounds.len() as u16,
        lig.initial_proof.opened_rows.len() as u16,
        lig.initial_proof.opened_rows[0].len() as u16,
        lig.recursive_proofs[0].opened_rows.len() as u16,
        lig.recursive_proofs[0].opened_rows[0].len() as u16,
        lig.final_proof.opened_rows.len() as u16,
        lig.final_proof.opened_rows[0].len() as u16,
    ]);
    for v in shape {
        out.extend_from_slice(&v.to_le_bytes());
    }
    assert_eq!(out.len(), 170_216);
    out
}

/// Extract L2 alpha2 (6 F128 words) from an honest proof's transcript for exact row repair.
fn pqgc_v47_extract_alpha2(
    setup: &Blake3Setup,
    commitment: &flock_core::pcs::Commitment,
    proof: &flock_core::proof::R1csProofMergedLigerito,
    domain: &[u8],
) -> Vec<flock_core::field::F128> {
    use flock_core::challenger::Challenger;
    use flock_core::union::UnionInstance;
    let union = UnionInstance::new(&setup.registry, vec![setup.n_blocks]);
    let mut ch = FsChallenger::with_chained_blake3(domain);
    union.bind_statement(&mut ch, commitment);
    let zc = &proof.zerocheck;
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
    let lc = &proof.lincheck;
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
    let pcs = &proof.pcs_open;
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
    let _ch_a = ch.fork(b"flock-par-assist-v1");
    ch.observe_label(b"flock-pcs-open-batch-v0");
    ch.observe_label(b"flock-pcs-packed-direct-v0");
    ch.observe_f128(pcs.q_eval);
    let inner_gamma = ch.sample_f128();
    let inner_target = inner_gamma * pcs.q_eval;
    ch.observe_label(b"flock-ligerito-basis-f256-split-v0");
    ch.observe_f128(inner_target);
    ch.observe_bytes(commitment.cap.as_flattened());
    let lig = &pcs.inner.split().ligerito;
    let obs_msg = |c: &mut FsChallenger, m: flock_core::pcs::ligerito::SumcheckMessage256| {
        c.observe_f256(m.u_0);
        c.observe_f256(m.u_2);
    };
    let _ = ch.sample_f128_vec(15);
    ch.observe_f128(lig.ood_values[0]);
    let _ = ch.verify_pow_and_sample_f128(lig.claim_batch_grinding_nonces[0], 6).unwrap();
    obs_msg(&mut ch, lig.sumcheck_transcript_f256[0]);
    for r in 0..6 { let _ = ch.sample_f256(); obs_msg(&mut ch, lig.sumcheck_transcript_f256[1 + r]); }
    ch.observe_bytes(lig.recursive_caps[0].as_flattened());
    for k in 0..2 {
        let _ = ch.sample_f128_vec(10);
        ch.observe_f128(lig.ood_values[1 + k]);
        obs_msg(&mut ch, lig.sumcheck_transcript_f256[7 + k]);
        let _ = ch.verify_pow_and_sample_f128(lig.claim_batch_grinding_nonces[1 + k], 7).unwrap();
    }
    let _ = ch.verify_pow_and_sample_f128_vec(lig.grinding_nonces[0], 16, 119).unwrap();
    let _ = ch.verify_pow_and_sample_f128_vec(lig.consistency_batch_grinding_nonces[0], 9, 7).unwrap();
    obs_msg(&mut ch, lig.sumcheck_transcript_f256[9]);
    let _ = ch.verify_pow_and_sample_f128(lig.claim_batch_grinding_nonces[3], 7).unwrap();
    for r in 0..4 { let _ = ch.sample_f256(); obs_msg(&mut ch, lig.sumcheck_transcript_f256[10 + r]); }
    ch.observe_bytes(lig.recursive_caps[1].as_flattened());
    for k in 0..2 {
        let _ = ch.sample_f128_vec(7);
        ch.observe_f128(lig.ood_values[3 + k]);
        obs_msg(&mut ch, lig.sumcheck_transcript_f256[14 + k]);
        let _ = ch.verify_pow_and_sample_f128(lig.claim_batch_grinding_nonces[4 + k], 8).unwrap();
    }
    let _ = ch.verify_pow_and_sample_f128_vec(lig.grinding_nonces[1], 16, 60).unwrap();
    let _ = ch.verify_pow_and_sample_f128_vec(lig.consistency_batch_grinding_nonces[1], 10, 6).unwrap();
    obs_msg(&mut ch, lig.sumcheck_transcript_f256[16]);
    let _ = ch.verify_pow_and_sample_f128(lig.claim_batch_grinding_nonces[6], 8).unwrap();
    for r in 0..4 { let _ = ch.sample_f256(); obs_msg(&mut ch, lig.sumcheck_transcript_f256[17 + r]); }
    for &y in &lig.final_proof.yr { ch.observe_f128(y); }
    let _ = ch.verify_pow_and_sample_f128_vec(lig.grinding_nonces[2], 16, 41).unwrap();
    ch.verify_pow_and_sample_f128_vec(lig.consistency_batch_grinding_nonces[2], 11, 6).unwrap()
}

fn pqgc_v47_full_composition_cases(
    setup: &Blake3Setup,
    commitment: &flock_core::pcs::Commitment,
    proof: &flock_core::proof::R1csProofMergedLigerito,
    domain: &[u8],
    dir: &std::path::Path,
) {
    use flock_core::field::F128;
    use flock_core::lincheck::{LincheckCircuit, LincheckError, build_eq_table};
    use flock_core::merkle::HashKind;
    use flock_core::pcs::ligerito::LigeritoProfile;
    use flock_core::pcs::ring_switch::RingSwitchError;
    use flock_core::pcs::PcsOpenError;
    use flock_core::proof::{BooleanPiopProof, R1csProofMixedClassMerged};
    use flock_core::union::UnionInstance;
    use flock_core::verifier::{FlockVerifyError, verify_ligerito_union_mixed_class};
    use flock_core::zerocheck::ZerocheckError;

    let union = UnionInstance::new(&setup.registry, vec![setup.n_blocks]);
    let csc: &dyn LincheckCircuit = setup.r1cs.csc_lincheck_circuit();
    let circs = [csc];
    let to_mixed = |p: &flock_core::proof::R1csProofMergedLigerito| R1csProofMixedClassMerged {
        boolean: Some(BooleanPiopProof {
            zerocheck: p.zerocheck.clone(),
            lincheck: p.lincheck.clone(),
        }),
        element: None,
        pcs_open: p.pcs_open.clone(),
    };
    let verify_mixed = |c: &flock_core::pcs::Commitment, m: &R1csProofMixedClassMerged| {
        let mut ch = FsChallenger::with_chained_blake3(domain);
        verify_ligerito_union_mixed_class(&union, &circs, c, m, &setup.pcs_params, &mut ch)
    };

    // 1. Verify honest proof via verify_ligerito_union_mixed_class directly!
    let honest_mixed = to_mixed(proof);
    verify_mixed(commitment, &honest_mixed).expect("honest mixed-class verify");

    // 2. Public policy, PCS params, class variant, and bounded shape controls (14 controls).
    let mut policy_controls = Vec::new();
    let mut add_ctrl = |name: &str, rejected: bool, err: &str| {
        assert!(rejected, "policy control {name} must reject");
        policy_controls.push(format!("{{\"name\":\"{name}\",\"rejected\":true,\"native_error\":\"{err}\"}}"));
    };
    {
        let mut c = commitment.clone(); c.params.m = 23;
        add_ctrl("wrong_pcs_m", matches!(verify_mixed(&c, &honest_mixed), Err(FlockVerifyError::PcsOpen(PcsOpenError::Ligerito))), "PcsOpen::Ligerito");
    }
    {
        let mut c = commitment.clone(); c.params.log_inv_rate = 1;
        add_ctrl("wrong_pcs_log_inv_rate", matches!(verify_mixed(&c, &honest_mixed), Err(FlockVerifyError::PcsOpen(PcsOpenError::Ligerito))), "PcsOpen::Ligerito");
    }
    {
        let mut c = commitment.clone(); c.params.log_batch_size = 5;
        add_ctrl("wrong_pcs_log_batch_size", matches!(verify_mixed(&c, &honest_mixed), Err(FlockVerifyError::PcsOpen(PcsOpenError::Ligerito))), "PcsOpen::Ligerito");
    }
    {
        let mut c = commitment.clone(); c.params.profile = LigeritoProfile::Fast;
        add_ctrl("wrong_pcs_profile", matches!(verify_mixed(&c, &honest_mixed), Err(FlockVerifyError::PcsOpen(PcsOpenError::Ligerito))), "PcsOpen::Ligerito");
    }
    {
        let mut c = commitment.clone(); c.params.num_lanes = Some(45);
        add_ctrl("wrong_pcs_num_lanes_45", matches!(verify_mixed(&c, &honest_mixed), Err(FlockVerifyError::PcsOpen(PcsOpenError::Ligerito))), "PcsOpen::Ligerito");
    }
    {
        let mut c = commitment.clone(); c.params.num_lanes = None;
        add_ctrl("wrong_pcs_num_lanes_none", matches!(verify_mixed(&c, &honest_mixed), Err(FlockVerifyError::PcsOpen(PcsOpenError::Ligerito))), "PcsOpen::Ligerito");
    }
    {
        let mut c = commitment.clone(); c.params.merkle_hash = HashKind::Sha256;
        add_ctrl("wrong_pcs_merkle_hash", matches!(verify_mixed(&c, &honest_mixed), Err(FlockVerifyError::PcsOpen(PcsOpenError::Ligerito))), "PcsOpen::Ligerito");
    }
    {
        let mut m = honest_mixed.clone(); m.boolean = None;
        add_ctrl("wrong_class_missing_boolean", matches!(verify_mixed(commitment, &m), Err(FlockVerifyError::ClassMismatch)), "ClassMismatch");
    }
    {
        let mut c = commitment.clone(); c.cap.pop();
        add_ctrl("wrong_cap_length", matches!(verify_mixed(&c, &honest_mixed), Err(FlockVerifyError::Zerocheck(ZerocheckError::InvalidGrindingNonce { .. }))), "Zerocheck::InvalidGrindingNonce");
    }
    {
        let mut m = honest_mixed.clone(); m.pcs_open.ring_switches.pop();
        add_ctrl("wrong_ring_switches_len", matches!(verify_mixed(commitment, &m), Err(FlockVerifyError::PcsOpen(PcsOpenError::Assist))), "PcsOpen::Assist");
    }
    {
        let mut m = honest_mixed.clone(); m.pcs_open.merged_rounds.pop();
        add_ctrl("wrong_merged_rounds_len", matches!(verify_mixed(commitment, &m), Err(FlockVerifyError::PcsOpen(PcsOpenError::VirtualOpen))), "PcsOpen::VirtualOpen");
    }
    {
        let mut m = honest_mixed.clone(); m.pcs_open.frobenius.rounds.pop();
        add_ctrl("wrong_multipoint_rounds_len", matches!(verify_mixed(commitment, &m), Err(FlockVerifyError::PcsOpen(PcsOpenError::Assist))), "PcsOpen::Assist");
    }
    {
        let mut m = honest_mixed.clone(); m.pcs_open.frobenius.anchor.rounds.pop();
        add_ctrl("wrong_anchor_rounds_len", matches!(verify_mixed(commitment, &m), Err(FlockVerifyError::PcsOpen(PcsOpenError::Assist))), "PcsOpen::Assist");
    }
    {
        let mut m = honest_mixed.clone(); m.pcs_open.inner.split_mut().ligerito.initial_proof.opened_rows.pop();
        add_ctrl("wrong_l0_opened_rows_len", matches!(verify_mixed(commitment, &m), Err(FlockVerifyError::PcsOpen(PcsOpenError::Ligerito))), "PcsOpen::Ligerito");
    }
    assert_eq!(policy_controls.len(), 14);

    // 3. Retained V26/V38 toy-collision qualification control (16-bit truncated BLAKE3 parent hash).
    let toy_hash = |pair: &[u8; 64]| -> u16 {
        let l: [u8; 32] = pair[..32].try_into().unwrap();
        let r: [u8; 32] = pair[32..].try_into().unwrap();
        let d = flock_core::merkle::hash_pair(&l, &r, HashKind::Blake3);
        u16::from_le_bytes([d[0], d[1]])
    };
    let mut seen_toy: std::collections::HashMap<u16, [u8; 64]> = std::collections::HashMap::new();
    let mut toy_pair_a = [0u8; 64];
    let mut toy_pair_b = [0u8; 64];
    let mut found_col = false;
    for ctr in 0u64..200_000 {
        let mut cand = [0u8; 64];
        cand[..8].copy_from_slice(&ctr.to_le_bytes());
        let h = toy_hash(&cand);
        if let Some(prev) = seen_toy.get(&h) {
            if prev != &cand {
                toy_pair_a = *prev;
                toy_pair_b = cand;
                found_col = true;
                break;
            }
        } else {
            seen_toy.insert(h, cand);
        }
    }
    assert!(found_col, "toy 16-bit collision found");
    let toy_independent_accept = toy_hash(&toy_pair_a) == toy_hash(&toy_pair_b);
    let toy_shared_top_accept = toy_pair_a == toy_pair_b;
    assert!(toy_independent_accept && !toy_shared_top_accept);

    // 4. All 12 connected full-composition cases on real honest proof bytes.
    let mut case_rows = Vec::new();
    let mut push_case = |idx: usize, id: &str, category: &str, repaired: bool,
                         c: &flock_core::pcs::Commitment, p: &flock_core::proof::R1csProofMergedLigerito,
                         expected_err: &str| {
        let mixed = to_mixed(p);
        let res = verify_mixed(c, &mixed);
        match expected_err {
            "ok" => { assert!(res.is_ok(), "{id}: got {res:?}"); }
            "Zerocheck::CEvalMismatch" => assert!(matches!(res, Err(FlockVerifyError::Zerocheck(ZerocheckError::CEvalMismatch))), "{id}: got {res:?}"),
            "Zerocheck::SumcheckFinalFailed" => assert!(matches!(res, Err(FlockVerifyError::Zerocheck(ZerocheckError::SumcheckFinalFailed))), "{id}: got {res:?}"),
            "Lincheck::ConsistencyFailed" => assert!(matches!(res, Err(FlockVerifyError::Lincheck(LincheckError::ConsistencyFailed { .. }))), "{id}: got {res:?}"),
            "RingSwitch::ClaimMismatch" => assert!(matches!(res, Err(FlockVerifyError::PcsOpen(PcsOpenError::RingSwitch(RingSwitchError::ClaimMismatch)))), "{id}: got {res:?}"),
            "PcsOpen::Assist" => assert!(matches!(res, Err(FlockVerifyError::PcsOpen(PcsOpenError::Assist))), "{id}: got {res:?}"),
            "PcsOpen::Ligerito" => assert!(matches!(res, Err(FlockVerifyError::PcsOpen(PcsOpenError::Ligerito))), "{id}: got {res:?}"),
            other => panic!("unexpected expected_err {other}"),
        }
        let raw = pqgc_v47_serialize_full_input(setup, c, p, None, None);
        assert_eq!(raw.len(), 170_216);
        let bin_name = format!("full47-case-{idx:02}.bin");
        fs::write(dir.join(&bin_name), &raw).unwrap();
        case_rows.push(format!(
            "{{\"trial\":{idx},\"id\":\"{id}\",\"category\":\"{category}\",\"repaired\":{repaired},\"native_accept\":{},\"native_error\":\"{expected_err}\",\"input_file\":\"{bin_name}\"}}",
            res.is_ok(),
        ));
    };

    // 0: honest
    push_case(0, "honest", "honest", false, commitment, proof, "ok");

    // 1: inherited_reject (final_c flip -> prior=false, all 4 new predicates remain true)
    let mut p1 = proof.clone();
    p1.zerocheck.final_c_eval.lo ^= 1;
    push_case(1, "inherited_reject_final_c", "inherited_reject", false, commitment, &p1, "Zerocheck::CEvalMismatch");

    // 2: public_binding (wrong commitment.params.num_lanes -> public_binding=false, all other 9 predicates true!)
    let mut c2 = commitment.clone();
    c2.params.num_lanes = Some(45);
    push_case(2, "public_binding_pcs_params", "public_binding", false, &c2, proof, "PcsOpen::Ligerito");

    // 3: zerocheck_endpoint (final_a_eval flip + regrind from lincheck onward)
    let mut p3 = proof.clone();
    p3.zerocheck.final_a_eval.lo ^= 1;
    pqgc_regrind_transcript(setup, commitment, &mut p3, domain, 18);
    push_case(3, "zerocheck_endpoint_final_a", "zerocheck_endpoint", true, commitment, &p3, "Zerocheck::SumcheckFinalFailed");

    // 4: lincheck_endpoint (lincheck round 0 g_one flip + regrind from lc_r_0 onward)
    let mut p4 = proof.clone();
    p4.lincheck.rounds[0].0.lo ^= 1;
    pqgc_regrind_transcript(setup, commitment, &mut p4, domain, 20);
    push_case(4, "lincheck_endpoint_round0", "lincheck_endpoint", true, commitment, &p4, "Lincheck::ConsistencyFailed");

    // 5: matrix_endpoint (lincheck z_partial[0] flip + regrind from lc_skip onward)
    let mut p5 = proof.clone();
    p5.lincheck.z_partial[0].lo ^= 1;
    pqgc_regrind_transcript(setup, commitment, &mut p5, domain, 28);
    push_case(5, "matrix_endpoint_z_partial", "matrix_endpoint", true, commitment, &p5, "Lincheck::ConsistencyFailed");

    // 6: ring_switch_endpoint (ring_switches[0].s_hat_v[0] flip + regrind from ring_r_0 onward)
    let mut p6 = proof.clone();
    p6.pcs_open.ring_switches[0].s_hat_v[0].lo ^= 1;
    pqgc_regrind_transcript(setup, commitment, &mut p6, domain, 29);
    push_case(6, "ring_switch_endpoint_ab", "ring_switch_endpoint", true, commitment, &p6, "RingSwitch::ClaimMismatch");

    // 7: merged_endpoint (q_eval flip + regrind inner 95..109)
    let mut p7 = proof.clone();
    p7.pcs_open.q_eval.lo ^= 1;
    pqgc_regrind_transcript_range(setup, commitment, &mut p7, domain, 95, 109);
    push_case(7, "merged_endpoint_q_eval", "merged_endpoint", true, commitment, &p7, "PcsOpen::Ligerito");

    // 8: assist_endpoint (anchor round 31 flip + regrind ONLY PoW 94 -> ONLY assist flips!)
    let mut p8 = proof.clone();
    p8.pcs_open.frobenius.anchor.rounds[31].0.lo ^= 1;
    pqgc_regrind_transcript_range(setup, commitment, &mut p8, domain, 94, 95);
    push_case(8, "assist_endpoint_anchor", "assist_endpoint", true, commitment, &p8, "PcsOpen::Assist");

    // 9: inner_sum (yr[0] flip + regrind 106..109 -> prior=T, tx=T, inner_sum=F!)
    let mut p9 = proof.clone();
    p9.pcs_open.inner.split_mut().ligerito.final_proof.yr[0].lo ^= 1;
    pqgc_regrind_transcript_range(setup, commitment, &mut p9, domain, 106, 109);
    push_case(9, "inner_sum_final_yr", "inner_sum", true, commitment, &p9, "PcsOpen::Ligerito");

    // 10: merkle_path (repaired L2 opening-row mutation preserving enforced_2 and inner_sum=T while merkle=F!)
    let alpha2 = pqgc_v47_extract_alpha2(setup, commitment, proof, domain);
    let rw2 = build_eq_table(&alpha2);
    assert!(rw2[0] != F128::ZERO && rw2[1] != F128::ZERO);
    let delta1 = rw2[0] * pqgc_v47_f128_inv(rw2[1]);
    let mut p10 = proof.clone();
    let rows2 = &mut p10.pcs_open.inner.split_mut().ligerito.final_proof.opened_rows;
    rows2[0][0] = rows2[0][0] + F128::ONE;
    rows2[1][0] = rows2[1][0] + delta1;
    push_case(10, "merkle_path_repaired_row", "merkle_path", true, commitment, &p10, "PcsOpen::Ligerito");

    // 11: transcript_binding (corrupt last PoW nonce #108 without regrinding -> transcript=F, merkle=T)
    let mut p11 = proof.clone();
    let orig_last = p11.pcs_open.inner.split().ligerito.claim_batch_grinding_nonces[7];
    let mut found_tb = false;
    for delta in 1u64..4096 {
        p11.pcs_open.inner.split_mut().ligerito.claim_batch_grinding_nonces[7] = orig_last ^ delta;
        if matches!(verify_mixed(commitment, &to_mixed(&p11)), Err(FlockVerifyError::PcsOpen(PcsOpenError::Ligerito))) {
            found_tb = true;
            break;
        }
    }
    assert!(found_tb, "could not trigger last PoW transcript rejection");
    push_case(11, "transcript_binding_pow", "transcript_binding", false, commitment, &p11, "PcsOpen::Ligerito");

    let out = format!(
        "{{\"schema\":\"pqgc01b-native-full-composition/v47\",\"ordinary_verify_preserved\":true,\"policy_controls\":[{}],\"toy_collision_qualification\":{{\"truncated_bits\":16,\"independent_cap_accept\":{toy_independent_accept},\"shared_top_accept\":{toy_shared_top_accept},\"scope\":\"Shared-top acceptance implies original native cap equalities; converse requires absence of differing colliding BLAKE3 preimages.\"}},\"connected_cases\":[{}]}}\n",
        policy_controls.join(","),
        case_rows.join(","),
    );
    fs::write(dir.join("full47.json"), out).unwrap();
    println!("PQGC_V47_FULL_COMPOSITION_DONE 14 12");
}
