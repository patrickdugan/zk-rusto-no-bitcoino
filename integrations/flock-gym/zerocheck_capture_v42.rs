// Diagnostic values from the pinned verifier. These are expected outputs and
// aliases for the synthetic fixture; only final_c adds a proof input to V41.
#[cfg(feature = "hash-count")]
pub static PQGC_V42_ENABLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "hash-count")]
pub static PQGC_V42_SITES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "hash-count")]
pub static PQGC_V42_RECORD: std::sync::Mutex<Option<PqgcV42Capture>> = std::sync::Mutex::new(None);

#[cfg(feature = "hash-count")]
#[derive(Clone, Debug)]
pub struct PqgcV42Capture {
    pub proof: ZerocheckProof,
    pub r_skip: Vec<F128>,
    pub r_outer: Vec<F128>,
    pub r_all: Vec<F128>,
    pub z: F128,
    pub computed_c: F128,
    pub combined_at_z: F128,
    pub running_claims: Vec<F128>,
    pub g0s: Vec<F128>,
    pub round_inverses: Vec<F128>,
    pub round_rhos: Vec<F128>,
    pub final_product: F128,
    pub claim: Option<ZerocheckClaim>,
}

#[cfg(feature = "hash-count")]
impl PqgcV42Capture {
    fn new(proof: &ZerocheckProof) -> Self {
        assert_eq!(proof.round1_ab.len(), 64);
        assert_eq!(proof.round1_c.len(), 64);
        assert_eq!(proof.multilinear_rounds.len(), 16);
        assert_eq!(proof.grinding_nonces.len(), 18);
        Self {
            proof: proof.clone(), r_skip: Vec::new(), r_outer: Vec::new(), r_all: Vec::new(),
            z: F128::ZERO, computed_c: F128::ZERO, combined_at_z: F128::ZERO,
            running_claims: Vec::new(), g0s: Vec::new(), round_inverses: Vec::new(),
            round_rhos: Vec::new(), final_product: F128::ZERO, claim: None,
        }
    }

    pub fn json(&self) -> String {
        use crate::field::PHI_8_TABLE;
        assert_eq!((self.r_skip.len(), self.r_outer.len(), self.r_all.len()), (6, 9, 22));
        assert_eq!((self.running_claims.len(), self.g0s.len(), self.round_inverses.len(), self.round_rhos.len()), (17, 16, 16, 16));
        let claim = self.claim.as_ref().expect("completed native zerocheck");
        assert_eq!((claim.mlv_challenges.len(), claim.r_rest.len()), (16, 16));
        let mut fields = vec![
            "\"schema\":\"pqgc01b-native-zerocheck/v42\"".to_owned(),
            "\"m\":22,\"k_skip\":6,\"n_inner\":7,\"rounds\":16".to_owned(),
        ];
        let field = |name: &str, values: &[F128]| format!("\"{name}\":\"{}\"", pqgc_v42_words(values));
        let pairs: Vec<F128> = self.proof.multilinear_rounds.iter().flat_map(|&(a,b)| [a,b]).collect();
        fields.push(field("round1_ab", &self.proof.round1_ab));
        fields.push(field("round1_c", &self.proof.round1_c));
        fields.push(field("round_pairs", &pairs));
        fields.push(field("final_a", &[self.proof.final_a_eval]));
        fields.push(field("final_b", &[self.proof.final_b_eval]));
        fields.push(field("final_c", &[self.proof.final_c_eval]));
        let nonces: String = self.proof.grinding_nonces.iter().map(|&n| pqgc_v42_nonce(n)).collect();
        fields.push(format!("\"grinding_nonces\":\"{nonces}\""));
        fields.push(field("r_skip", &self.r_skip));
        fields.push(field("r_outer", &self.r_outer));
        fields.push(field("r_all", &self.r_all));
        fields.push(field("z", &[self.z]));
        fields.push(field("computed_c", &[self.computed_c]));
        fields.push(field("combined_at_z", &[self.combined_at_z]));
        fields.push(field("running_claims", &self.running_claims));
        fields.push(field("g0s", &self.g0s));
        fields.push(field("round_inverses", &self.round_inverses));
        fields.push(field("round_rhos", &self.round_rhos));
        fields.push(field("final_product", &[self.final_product]));
        fields.push(field("claim_z", &[claim.z]));
        fields.push(field("claim_mlv", &claim.mlv_challenges));
        fields.push(field("claim_r_rest", &claim.r_rest));
        fields.push(field("claim_a", &[claim.a_eval]));
        fields.push(field("claim_b", &[claim.b_eval]));
        fields.push(field("claim_c", &[claim.c_eval]));
        let lambda_node = PHI_8_TABLE[64..128].iter().position(|&x| x == self.z).map_or(-1, |i| i as i32);
        let combined_node = PHI_8_TABLE[..128].iter().position(|&x| x == self.z).map_or(-1, |i| i as i32);
        fields.push(format!("\"lambda_node_index\":{lambda_node},\"combined_node_index\":{combined_node}"));
        let mut zero_mask = 0u16;
        for i in 0..16 {
            let zero = (F128::ONE + self.r_all[6+i]).is_zero();
            assert_eq!(self.round_inverses[i].is_zero(), zero);
            zero_mask |= (zero as u16) << i;
        }
        fields.push(format!("\"zero_denominator_mask\":{zero_mask}"));

        // Export the original interpolation routines at every node, including
        // their indicator branches, and at generic points used by the audit.
        let combined: Vec<F128> = self.proof.round1_ab.iter().zip(&self.proof.round1_c).map(|(&a,&c)| a+c).collect();
        let nodes = &PHI_8_TABLE[..128];
        let node_c: Vec<F128> = nodes.iter().map(|&z| interpolate_at_z_on_lambda(&self.proof.round1_c, 6, z)).collect();
        let node_combined: Vec<F128> = nodes.iter().map(|&z| interpolate_at_z_combined(&combined, 6, z)).collect();
        for i in 0..128 {
            if i < 64 { assert_eq!(node_combined[i], F128::ZERO); }
            else {
                assert_eq!(node_c[i], self.proof.round1_c[i-64]);
                assert_eq!(node_combined[i], combined[i-64]);
            }
        }
        fields.push(field("node_points", nodes));
        fields.push(field("node_c", &node_c));
        fields.push(field("node_combined", &node_combined));
        let extra = [self.z, F128 { lo: 2, hi: 0 }, F128 { lo: 3, hi: 0 }, F128 { lo: 0, hi: 1u64<<63 }, F128 { lo: u64::MAX, hi: u64::MAX }, PHI_8_TABLE[128]];
        let extra_c: Vec<F128> = extra.iter().map(|&z| interpolate_at_z_on_lambda(&self.proof.round1_c, 6, z)).collect();
        let extra_combined: Vec<F128> = extra.iter().map(|&z| interpolate_at_z_combined(&combined, 6, z)).collect();
        assert_eq!(extra_c[0], self.computed_c);
        assert_eq!(extra_combined[0], self.combined_at_z);
        fields.push("\"extra_probe_names\":[\"actual_z\",\"ghash_2\",\"ghash_3\",\"ghash_top_bit\",\"ghash_all_ones\",\"phi8_128\"]".to_owned());
        fields.push(field("extra_probe_points", &extra));
        fields.push(field("extra_probe_c", &extra_c));
        fields.push(field("extra_probe_combined", &extra_combined));
        let zero_inverse = F128::ZERO.inv();
        let eq_one_g0 = (self.running_claims[0] + F128::ONE * self.proof.multilinear_rounds[0].0) * (F128::ONE + F128::ONE).inv();
        assert_eq!(zero_inverse, F128::ZERO);
        assert_eq!(eq_one_g0, F128::ZERO);
        fields.push(field("zero_inverse", &[zero_inverse]));
        fields.push(field("eq_one_g0", &[eq_one_g0]));
        format!("{{{}}}\n", fields.join(","))
    }
}

#[cfg(feature = "hash-count")]
pub fn pqgc_v42_words(values: &[F128]) -> String {
    values.iter().flat_map(|v| [v.lo.to_le_bytes(), v.hi.to_le_bytes()].concat()).map(|b| format!("{b:02x}")).collect()
}

#[cfg(feature = "hash-count")]
pub fn pqgc_v42_nonce(nonce: u64) -> String {
    nonce.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(feature = "hash-count")]
pub fn pqgc_v42_public_json() -> String {
    use crate::field::PHI_8_TABLE;
    let basis: Vec<F128> = (0..8).map(|i| PHI_8_TABLE[1<<i]).collect();
    let friendly: Vec<F128> = small_challenges_ghash().into_iter().chain(medium_challenges_ghash()).collect();
    let d6 = multilinear::subspace_denominator_pair(6);
    let d7 = multilinear::subspace_denominator_pair(7);
    format!("{{\"schema\":\"pqgc01b-zerocheck-public/v42\",\"phi8_basis\":\"{}\",\"friendly\":\"{}\",\"denominator_pairs\":\"{}\"}}\n", pqgc_v42_words(&basis), pqgc_v42_words(&friendly), pqgc_v42_words(&[d6.0,d6.1,d7.0,d7.1]))
}
