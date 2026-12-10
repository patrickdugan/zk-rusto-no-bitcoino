// Native diagnostics from the pinned union lincheck. Every proof field and
// challenge aliases an existing V42 source or output. Matrix values are
// recorded from MatrixAssertion::check and remain expected diagnostic data.
#[cfg(feature = "hash-count")]
pub static PQGC_V43_ENABLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "hash-count")]
pub static PQGC_V43_SITES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "hash-count")]
pub static PQGC_V43_MATRIX_SITES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "hash-count")]
pub static PQGC_V43_OUTGOING_SITES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "hash-count")]
pub static PQGC_V43_RING_SITES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "hash-count")]
pub static PQGC_V43_RECORD: std::sync::Mutex<Option<PqgcV43Capture>> = std::sync::Mutex::new(None);

#[cfg(feature = "hash-count")]
#[derive(Clone, Debug)]
pub struct PqgcV43Capture {
    pub proof: LincheckProof,
    pub input_claim: crate::zerocheck::ZerocheckClaim,
    pub x_ab: QuirkyPoint,
    pub v_a: F128,
    pub v_b: F128,
    pub alpha: F128,
    pub beta: F128,
    pub pin_eval: F128,
    pub unpin_target: F128,
    pub target: F128,
    pub running_claims: Vec<F128>,
    pub round_e0s: Vec<F128>,
    pub round_c1s: Vec<F128>,
    pub round_rhos: Vec<F128>,
    pub lambda: Vec<F128>,
    pub claim: Option<LincheckClaim>,
    pub assertion: Option<MatrixAssertion>,
    pub outgoing: Option<crate::proof::R1csClaim>,
    pub ring_claims: Vec<Vec<F128>>,
    pub matrix_comb_partial: Vec<F128>,
    pub matrix_rhs: F128,
    pub matrix_check: Option<bool>,
    pub matrix_nnz: [usize; 3],
}

#[cfg(feature = "hash-count")]
impl PqgcV43Capture {
    pub(super) fn new(
        union: &crate::union::UnionInstance<'_>, circuits: &[&dyn LincheckCircuit],
        x_ab: &QuirkyPoint, v_a: F128, v_b: F128, proof: &LincheckProof,
    ) -> Self {
        let registry = union.registry();
        assert_eq!((registry.num_boolean(), registry.num_element()), (1, 0));
        assert_eq!(union.counts(), &[256]);
        assert!(!union.checks_linear_rows());
        assert!(union.zeroed_word_cols(0).is_empty());
        let ty = &registry.boolean_types()[0];
        let slot = &registry.slots()[0];
        assert_eq!((ty.k_log, ty.useful_bits, ty.const_pin), (14, 11707, Some(11706)));
        assert_eq!((slot.m_slot, slot.offset, slot.prefix, slot.prefix_bits), (22, 0, 0, 0));
        assert_eq!(circuits.len(), 1);
        assert_eq!((circuits[0].n_cols(), circuits[0].const_pin_col()), (16384, Some(11706)));
        let matrices = [&ty.a_0, &ty.b_0, &ty.c_0];
        for matrix in &matrices { assert_eq!((matrix.num_rows, matrix.num_cols, matrix.rows.len()), (16384, 16384, 16384)); }
        let matrix_nnz = std::array::from_fn(|i| matrices[i].rows.iter().map(Vec::len).sum());
        assert_eq!((proof.rounds.len(), proof.z_partial.len(), proof.matrix_evals.len(), proof.grinding_nonces.len()), (8, 64, 1, 11));
        let input_claim = crate::zerocheck::PQGC_V42_RECORD.lock().unwrap()
            .as_ref().expect("zerocheck captured first").claim.as_ref().unwrap().clone();
        assert_eq!((input_claim.mlv_challenges.len(), input_claim.r_rest.len()), (16, 16));
        assert_eq!(x_ab.z_skip, SkipPoint::Phi8(input_claim.z));
        let expected_inner: Vec<_> = std::iter::once(input_claim.mlv_challenges[0])
            .chain(input_claim.mlv_challenges[9..].iter().copied()).collect();
        assert_eq!(x_ab.x_inner_rest, expected_inner);
        assert_eq!(x_ab.x_outer, input_claim.mlv_challenges[1..9]);
        assert_eq!((v_a, v_b), (input_claim.a_eval, input_claim.b_eval));
        Self {
            proof: proof.clone(), input_claim, x_ab: x_ab.clone(), v_a, v_b,
            alpha: F128::ZERO, beta: F128::ZERO, pin_eval: F128::ZERO,
            unpin_target: F128::ZERO, target: F128::ZERO,
            running_claims: Vec::new(), round_e0s: Vec::new(), round_c1s: Vec::new(),
            round_rhos: Vec::new(), lambda: Vec::new(), claim: None, assertion: None,
            outgoing: None, ring_claims: Vec::new(), matrix_comb_partial: Vec::new(),
            matrix_rhs: F128::ZERO, matrix_check: None, matrix_nnz,
        }
    }

    pub fn input_words(&self) -> Vec<F128> {
        let claim = self.claim.as_ref().expect("completed lincheck");
        self.proof.rounds.iter().flat_map(|&(a,b)| [a,b])
            .chain(self.proof.z_partial.iter().copied())
            .chain(pqgc_v43_zc_words(&self.input_claim))
            .chain([self.alpha, self.beta])
            .chain(self.round_rhos.iter().copied())
            .chain([pqgc_v43_skip(claim.r_inner_skip)]).collect()
    }

    pub fn output_words(&self) -> Vec<F128> {
        let claim = self.claim.as_ref().expect("completed lincheck");
        let outgoing = self.outgoing.as_ref().expect("outgoing claims captured");
        self.running_claims.iter().copied().chain([claim.w])
            .chain(claim.r_inner_rest.iter().copied())
            .chain(self.x_ab.x_inner_rest.iter().copied())
            .chain(self.x_ab.x_outer.iter().copied())
            .chain(pqgc_v43_z_words(&outgoing.ab))
            .chain(pqgc_v43_z_words(&outgoing.c))
            .chain(self.matrix_words()).collect()
    }

    pub fn matrix_words(&self) -> Vec<F128> {
        let a = self.assertion.as_ref().expect("native matrix assertion");
        [a.alpha, a.betas[0].unwrap(), pqgc_v43_skip(a.z_skip)].into_iter()
            .chain(a.x_inner_rest.iter().copied()).chain(a.rr.iter().copied())
            .chain(a.z_partial.iter().copied()).chain(a.pin_point.iter().copied())
            .chain([a.pin_evals[0].unwrap(), a.target]).collect()
    }

    pub fn json(&self) -> String {
        use crate::field::PHI_8_TABLE;
        use crate::zerocheck::{pqgc_v42_words, pqgc_v42_nonce};
        assert_eq!((self.running_claims.len(), self.round_e0s.len(), self.round_c1s.len(), self.round_rhos.len()), (9, 8, 8, 8));
        assert_eq!((self.lambda.len(), self.matrix_comb_partial.len(), self.ring_claims.len()), (64, 64, 2));
        assert_eq!(self.matrix_check, Some(true));
        let claim = self.claim.as_ref().expect("completed native lincheck");
        let assertion = self.assertion.as_ref().expect("native matrix assertion");
        let outgoing = self.outgoing.as_ref().expect("native outgoing claims");
        assert!(assertion.eta.is_none());
        assert_eq!(assertion.zeroed, vec![Vec::<usize>::new()]);
        assert_eq!(assertion.linear_evals, vec![None]);
        assert_eq!(assertion.betas, vec![Some(self.beta)]);
        assert_eq!(assertion.pin_evals, vec![Some(F128::ONE)]);
        assert_eq!(assertion.target, self.running_claims[8]);
        assert_eq!(self.matrix_rhs, assertion.target);
        assert_eq!(assertion.rr, claim.r_inner_rest);
        assert_eq!(assertion.z_partial, self.proof.z_partial);
        assert_eq!(self.ring_claims[0], pqgc_v43_z_words(&outgoing.ab));
        assert_eq!(self.ring_claims[1], pqgc_v43_z_words(&outgoing.c));
        let mut fields = vec![
            "\"schema\":\"pqgc01b-native-lincheck/v43\"".to_owned(),
            "\"m\":22,\"k_skip\":6,\"n_log\":8,\"col_vars\":14,\"rounds\":8,\"n_skip\":64,\"boolean_types\":1,\"element_types\":0,\"counts\":[256],\"circuit_cols\":[16384],\"const_pin_cols\":[11706],\"matrix_rows\":[16384,16384,16384],\"matrix_cols\":[16384,16384,16384],\"useful_bits\":11707,\"slot_offset\":0,\"slot_prefix\":0,\"slot_prefix_bits\":0,\"checks_linear_rows\":false,\"zeroed_word_cols\":[],\"n_linear\":0,\"nonce_count\":11,\"eta\":null,\"matrix_check\":true".to_owned(),
            format!("\"matrix_nnz\":[{},{},{}]", self.matrix_nnz[0], self.matrix_nnz[1], self.matrix_nnz[2]),
        ];
        let field = |name: &str, values: &[F128]| format!("\"{name}\":\"{}\"", pqgc_v42_words(values));
        let pairs: Vec<_> = self.proof.rounds.iter().flat_map(|&(a,b)| [a,b]).collect();
        let evals: Vec<_> = self.proof.matrix_evals.iter().flat_map(|&(a,b)| [a,b]).collect();
        let assertion_evals: Vec<_> = assertion.evals.iter().flat_map(|&(a,b)| [a,b]).collect();
        let input = self.input_words();
        let output = self.output_words();
        assert_eq!((input.len(), output.len(), self.matrix_words().len()), (127, 163, 93));
        fields.push(field("input_words", &input));
        fields.push(field("output_words", &output));
        fields.push(field("matrix_words", &self.matrix_words()));
        fields.push(field("round_pairs", &pairs));
        fields.push(field("z_partial", &self.proof.z_partial));
        fields.push(field("matrix_evals", &evals));
        let nonces: String = self.proof.grinding_nonces.iter().map(|&n| pqgc_v42_nonce(n)).collect();
        fields.push(format!("\"grinding_nonces\":\"{nonces}\""));
        fields.push(field("input_claim", &pqgc_v43_zc_words(&self.input_claim)));
        fields.push(field("x_ab_z", &[pqgc_v43_skip(self.x_ab.z_skip)]));
        fields.push(field("x_inner_rest", &self.x_ab.x_inner_rest));
        fields.push(field("x_outer", &self.x_ab.x_outer));
        fields.push(field("v_a", &[self.v_a]));
        fields.push(field("v_b", &[self.v_b]));
        fields.push(field("alpha", &[self.alpha]));
        fields.push(field("beta", &[self.beta]));
        fields.push(field("pin_eval", &[self.pin_eval]));
        fields.push(field("unpin_target", &[self.unpin_target]));
        fields.push(field("target", &[self.target]));
        fields.push(field("running_claims", &self.running_claims));
        fields.push(field("round_e0s", &self.round_e0s));
        fields.push(field("round_c1s", &self.round_c1s));
        fields.push(field("round_rhos", &self.round_rhos));
        fields.push(field("rr", &claim.r_inner_rest));
        fields.push(field("lambda", &self.lambda));
        fields.push(field("claim_skip", &[pqgc_v43_skip(claim.r_inner_skip)]));
        fields.push(field("claim_rr", &claim.r_inner_rest));
        fields.push(field("claim_w", &[claim.w]));
        fields.push(field("assertion_target", &[assertion.target]));
        fields.push(field("assertion_z", &[pqgc_v43_skip(assertion.z_skip)]));
        fields.push(field("assertion_x_inner", &assertion.x_inner_rest));
        fields.push(field("assertion_rr", &assertion.rr));
        fields.push(field("assertion_z_partial", &assertion.z_partial));
        fields.push(field("assertion_alpha", &[assertion.alpha]));
        fields.push(field("assertion_beta", &[assertion.betas[0].unwrap()]));
        fields.push(field("assertion_pin_point", &assertion.pin_point));
        fields.push(field("assertion_pin_eval", &[assertion.pin_evals[0].unwrap()]));
        fields.push(field("assertion_matrix_evals", &assertion_evals));
        fields.push(field("matrix_comb_partial", &self.matrix_comb_partial));
        fields.push(field("matrix_rhs", &[self.matrix_rhs]));
        fields.push(field("outgoing_ab", &pqgc_v43_z_words(&outgoing.ab)));
        fields.push(field("outgoing_c", &pqgc_v43_z_words(&outgoing.c)));
        fields.push(field("ring_ab", &self.ring_claims[0]));
        fields.push(field("ring_c", &self.ring_claims[1]));
        let skip = pqgc_v43_skip(claim.r_inner_skip);
        let node_index = PHI_8_TABLE[..64].iter().position(|&x| x == skip).map_or(-1, |i| i as i32);
        fields.push(format!("\"node_index\":{node_index}"));
        let nodes = &PHI_8_TABLE[..64];
        let evaluate = |z: F128| inner_product(&SkipPoint::Phi8(z).weights(6), &self.proof.z_partial);
        let node_w: Vec<_> = nodes.iter().map(|&z| evaluate(z)).collect();
        assert_eq!(node_w, self.proof.z_partial);
        fields.push(field("node_points", nodes));
        fields.push(field("node_w", &node_w));
        let extra = [skip, F128 { lo: 2, hi: 0 }, F128 { lo: 3, hi: 0 }, F128 { lo: 0, hi: 1u64<<63 }, F128 { lo: u64::MAX, hi: u64::MAX }, PHI_8_TABLE[128]];
        let extra_w: Vec<_> = extra.iter().map(|&z| evaluate(z)).collect();
        assert_eq!(extra_w[0], claim.w);
        fields.push("\"extra_probe_names\":[\"actual_skip\",\"ghash_2\",\"ghash_3\",\"ghash_top_bit\",\"ghash_all_ones\",\"phi8_128\"]".to_owned());
        fields.push(field("extra_probe_points", &extra));
        fields.push(field("extra_probe_w", &extra_w));
        format!("{{{}}}\n", fields.join(","))
    }
}

#[cfg(feature = "hash-count")]
pub fn pqgc_v43_skip(point: SkipPoint) -> F128 {
    match point { SkipPoint::Phi8(z) => z, SkipPoint::Ag(_) => panic!("fixed Phi8 fixture") }
}

#[cfg(feature = "hash-count")]
pub fn pqgc_v43_zc_words(claim: &crate::zerocheck::ZerocheckClaim) -> Vec<F128> {
    std::iter::once(claim.z).chain(claim.mlv_challenges.iter().copied())
        .chain(claim.r_rest.iter().copied())
        .chain([claim.a_eval, claim.b_eval, claim.c_eval]).collect()
}

#[cfg(feature = "hash-count")]
pub fn pqgc_v43_z_words(claim: &crate::proof::ZClaim) -> Vec<F128> {
    assert_eq!((claim.point.x_inner_rest.len(), claim.point.x_outer.len()), (1, 15));
    std::iter::once(pqgc_v43_skip(claim.point.z_skip))
        .chain(claim.point.x_inner_rest.iter().copied())
        .chain(claim.point.x_outer.iter().copied()).chain([claim.value]).collect()
}

#[cfg(feature = "hash-count")]
pub fn pqgc_v43_outgoing(claim: &crate::proof::R1csClaim) {
    if !PQGC_V43_ENABLE.load(std::sync::atomic::Ordering::Relaxed) { return; }
    assert_eq!(PQGC_V43_OUTGOING_SITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed), 0);
    let mut captured = PQGC_V43_RECORD.lock().unwrap();
    let record = captured.as_mut().expect("native lincheck precedes outgoing claims");
    assert!(record.outgoing.is_none());
    record.outgoing = Some(claim.clone());
}

#[cfg(feature = "hash-count")]
pub fn pqgc_v43_ring_intake(
    values: &[F128], skips: &[SkipPoint], points: &[&[F128]], zeroed: &[&[usize]],
    n_pd: usize, n_log: usize,
) {
    if !PQGC_V43_ENABLE.load(std::sync::atomic::Ordering::Relaxed) { return; }
    assert_eq!(PQGC_V43_RING_SITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed), 0);
    assert_eq!((values.len(), skips.len(), points.len(), zeroed.len(), n_pd, n_log), (2, 2, 2, 2, 0, 8));
    assert!(zeroed.iter().all(|v| v.is_empty()));
    let mut captured = PQGC_V43_RECORD.lock().unwrap();
    let record = captured.as_mut().expect("lincheck precedes ring intake");
    assert_eq!(record.matrix_check, Some(true));
    assert!(record.ring_claims.is_empty());
    for i in 0..2 {
        assert_eq!(points[i].len(), 16);
        record.ring_claims.push(std::iter::once(pqgc_v43_skip(skips[i]))
            .chain(points[i].iter().copied()).chain([values[i]]).collect());
    }
    let outgoing = record.outgoing.as_ref().unwrap();
    assert_eq!(record.ring_claims[0], pqgc_v43_z_words(&outgoing.ab));
    assert_eq!(record.ring_claims[1], pqgc_v43_z_words(&outgoing.c));
}
