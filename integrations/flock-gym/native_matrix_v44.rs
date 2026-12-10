// Appended to the unchanged V43 bench. New calls exercise the ordinary native
// matrix equality on registered packets and certify both public programs.
fn pqgc_v44_matrix_cases(setup: &Blake3Setup, dir: &std::path::Path) {
    use flock_core::field::{F128, PHI_8_TABLE};
    use flock_core::lincheck::{MatrixAssertion, SkipPoint, PQGC_V44_MATRIX_ENABLE, PQGC_V44_MATRIX_RECORD};
    use flock_core::union::UnionInstance;
    use std::time::Instant;

    fn words(assertion: &MatrixAssertion) -> Vec<F128> {
        [assertion.alpha, assertion.betas[0].unwrap(), pqgc_v43_skip(assertion.z_skip)]
            .into_iter().chain(assertion.x_inner_rest.iter().copied())
            .chain(assertion.rr.iter().copied()).chain(assertion.z_partial.iter().copied())
            .chain(assertion.pin_point.iter().copied())
            .chain([assertion.pin_evals[0].unwrap(), assertion.target]).collect()
    }
    fn set_words(assertion: &mut MatrixAssertion, input: &[F128]) {
        assert_eq!(input.len(), 93);
        assertion.alpha = input[0];
        assertion.betas = vec![Some(input[1])];
        assertion.z_skip = SkipPoint::Phi8(input[2]);
        assertion.x_inner_rest = input[3..11].to_vec();
        assertion.rr = input[11..19].to_vec();
        assertion.z_partial = input[19..83].to_vec();
        assertion.pin_point = input[83..91].to_vec();
        assertion.pin_evals = vec![Some(input[91])];
        assertion.target = input[92];
    }
    fn evaluate(
        assertion: &MatrixAssertion, union: &UnionInstance<'_>,
        circuit: &dyn flock_core::lincheck::LincheckCircuit,
    ) -> (bool, Vec<F128>, F128) {
        assert!(!PQGC_V43_ENABLE.load(Relaxed));
        assert!(PQGC_V44_MATRIX_RECORD.lock().unwrap().is_none());
        PQGC_V44_MATRIX_ENABLE.store(true, Relaxed);
        let result = assertion.check(union, &[circuit]);
        PQGC_V44_MATRIX_ENABLE.store(false, Relaxed);
        if result.is_err() {
            assert!(matches!(result, Err(flock_core::lincheck::LincheckError::ConsistencyFailed {
                which: "sumcheck-final"
            })));
        }
        let (comb, rhs) = PQGC_V44_MATRIX_RECORD.lock().unwrap().take().expect("native matrix endpoint");
        assert_eq!(result.is_ok(), rhs == assertion.target);
        (result.is_ok(), comb, rhs)
    }

    let plans = PathBuf::from(env::var_os("PQGC_V44_PLAN_DIR").expect("V44 public plan directory"));
    assert!(plans.is_absolute());
    let csc = setup.r1cs.csc_lincheck_circuit();
    let forward = fs::read(plans.join("matrix_forward_dag.bin")).unwrap();
    let dag = fs::read(plans.join("matrix_balanced_dag.bin")).unwrap();
    let rank = fs::read(plans.join("matrix_rank_256.bin")).unwrap();
    let start = Instant::now();
    assert_eq!(csc.pqgc_v44_check_forward(&forward).expect("forward owning-CSC certificate"), 58810);
    let forward_us = start.elapsed().as_micros();
    let start = Instant::now();
    assert_eq!(csc.pqgc_v44_check_dag(&dag).expect("balanced owning-CSC certificate"), 88095);
    let dag_us = start.elapsed().as_micros();
    let start = Instant::now();
    assert_eq!(csc.pqgc_v44_check_rank(&rank).expect("rank256 owning-CSC certificate"), (256, 19156, 70946));
    let rank_us = start.elapsed().as_micros();
    let mut malformed = dag.clone(); malformed[0] ^= 1;
    assert!(csc.pqgc_v44_check_dag(&malformed).is_err());
    let mut malformed = dag.clone(); malformed[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(csc.pqgc_v44_check_dag(&malformed).is_err());
    let mut malformed = dag.clone(); malformed.push(0);
    assert!(csc.pqgc_v44_check_dag(&malformed).is_err());
    let mut wrong = dag.clone();
    let first_output = wrong.len() - 2 * 16384 * 4;
    wrong[first_output..first_output+4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(csc.pqgc_v44_check_dag(&wrong).is_err());
    let mut malformed = rank.clone(); malformed[0] ^= 1;
    assert!(csc.pqgc_v44_check_rank(&malformed).is_err());
    let mut malformed = rank.clone(); malformed[36..40].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(csc.pqgc_v44_check_rank(&malformed).is_err());
    let mut malformed = rank.clone(); malformed.push(0);
    assert!(csc.pqgc_v44_check_rank(&malformed).is_err());
    let first_rank = u32::from_le_bytes(rank[24..28].try_into().unwrap());
    let first_refs = u32::from_le_bytes(rank[32..36].try_into().unwrap()) as usize;
    assert!(first_rank > 0 && first_refs > 0);
    let mut wrong = rank.clone(); wrong.drain(28..36+4*first_refs);
    wrong[24..28].copy_from_slice(&(first_rank-1).to_le_bytes());
    assert!(csc.pqgc_v44_check_rank(&wrong).is_err());
    let mut wrong = forward.clone();
    let first_output = wrong.len() - 2 * 16384 * 4;
    wrong[first_output..first_output+4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(csc.pqgc_v44_check_forward(&wrong).is_err());

    let captured = PQGC_V43_RECORD.lock().unwrap().as_ref().unwrap().clone();
    let base = captured.assertion.as_ref().unwrap().clone();
    let native_words = words(&base);
    assert_eq!(native_words, captured.matrix_words());
    assert_eq!(native_words.len(), 93);
    let union = UnionInstance::new(&setup.registry, vec![256]);
    let mut cases: Vec<(String, Vec<F128>, bool, bool)> = Vec::new();
    cases.push(("honest".into(), native_words.clone(), false, true));
    for (kind, index) in [("target_low_bit", 92usize), ("partial_0_low_bit", 19), ("alpha_low_bit", 0), ("beta_low_bit", 1)] {
        let mut input = native_words.clone(); input[index].lo ^= 1;
        cases.push((kind.into(), input, false, false));
    }
    for (kind, index, value) in [
        ("skip_phi8_first", 2usize, PHI_8_TABLE[0]),
        ("skip_phi8_last", 2, PHI_8_TABLE[63]),
        ("alpha_zero", 0, F128::ZERO),
        ("beta_zero", 1, F128::ZERO),
    ] {
        let mut input = native_words.clone(); input[index] = value;
        cases.push((kind.into(), input, true, true));
    }
    let mut input = native_words.clone(); input[11] = F128::ZERO; input[18] = F128::ONE;
    cases.push(("column_coordinates_zero_one".into(), input, true, true));
    let mut input = native_words.clone(); input[3] = F128::ZERO; input[10] = F128::ONE;
    cases.push(("row_coordinates_zero_one".into(), input, true, true));
    let mut input = native_words.clone(); input[19..83].fill(F128::ZERO); input[92] = F128::ZERO;
    cases.push(("zero_partial_zero_target".into(), input, false, true));
    for index in 83..92 {
        let mut input = native_words.clone(); input[index].lo ^= 1;
        cases.push((format!("ignored_packet_word_{index}"), input, false, true));
    }
    assert_eq!(cases.len(), 21);
    let mut rows = Vec::new();
    let mut calls = 0usize;
    let mut accepted = 0usize;
    let mut invariance = 0usize;
    for (kind, mut input, correct_target, expected_accept) in cases {
        let mut assertion = base.clone(); set_words(&mut assertion, &input);
        if correct_target {
            let (_, _, rhs) = evaluate(&assertion, &union, csc); calls += 1;
            input[92] = rhs; assertion.target = rhs;
        }
        let (accept, comb, rhs) = evaluate(&assertion, &union, csc); calls += 1;
        assert_eq!(accept, expected_accept, "native matrix case {kind}");
        if kind == "honest" || kind.starts_with("ignored_packet_word_") {
            assert_eq!(comb, captured.matrix_comb_partial);
            assert_eq!(rhs, captured.matrix_rhs);
            if kind != "honest" { invariance += 1; }
        }
        accepted += usize::from(accept);
        rows.push(format!("{{\"kind\":\"{kind}\",\"input_words\":\"{}\",\"comb_partial\":\"{}\",\"rhs\":\"{}\",\"target\":\"{}\",\"accept\":{accept},\"target_recomputed\":{correct_target}}}",
            pqgc_v42_words(&input), pqgc_v42_words(&comb), pqgc_v42_words(&[rhs]), pqgc_v42_words(&[assertion.target])));
    }
    assert_eq!((calls, accepted, invariance), (27, 17, 9));
    let raw = format!("{{\"schema\":\"pqgc01b-native-matrix-cases/v44\",\"packet_words\":93,\"native_read_words\":84,\"ignored_packet_words\":[83,84,85,86,87,88,89,90,91],\"native_calls\":{calls},\"cases\":[{}]}}\n", rows.join(","));
    assert!(raw.len() < 262144);
    fs::write(dir.join("matrix44-cases.json"), raw).unwrap();
    let certificate = format!("{{\"schema\":\"pqgc01b-native-matrix-certification/v44\",\"width\":16384,\"forward_word_xors\":58810,\"forward_symbolic_rows\":32768,\"balanced_word_xors\":88095,\"balanced_symbolic_columns\":32768,\"rank_width\":256,\"rank_basis\":19156,\"rank_refs\":70946,\"rank_symbolic_forms\":32768,\"malformed_plan_controls\":9,\"matrix_cases\":21,\"native_calls\":27,\"accepted_cases\":17,\"rejected_cases\":4,\"ignored_word_invariance_cases\":9,\"forward_certificate_us\":{forward_us},\"dag_certificate_us\":{dag_us},\"rank_certificate_us\":{rank_us},\"ordinary_matrix_check_preserved\":true}}\n");
    fs::write(dir.join("matrix44-certification.json"), certificate).unwrap();
    println!("PQGC_V44_MATRIX_DONE 21 27 32768 32768 32768 9 84 9");
}
