//! Transparent Spartan-over-Keccak-WHIR verifier for `TL-USDC-STF-V1`.
//!
//! Uses **unmodified** `whir-verifier-core` (`worldfnd/whir @ 933192ec`) with unchanged
//! transparent security parameters (`Keccak`, `Johnson`, `128-bit`, `pow_bits = 20`,
//! `starting_rate = 4`, `folds = [4, 4]`, `RateSchedule::Stepping`, Goldilocks `Field64 -> Field64_3`,
//! `size = 4,096`, both `Mode::Standard` and `Mode::ZeroKnowledge`).
//!
//! Proof envelope (`TLW2`):
//! `b"TLW2" || version(0x02) || mode_byte(0=Standard,1=ZK) || narg_len(u32 BE) || narg_string || hints_len(u32 BE) || hints`

use ark_ff::{AdditiveGroup, Field};
use serde::{Deserialize, Serialize};
use whir_verifier_core::{
    algebra::{
        embedding::Basefield,
        eq_weights,
        fields::{Field64, Field64_3},
        linear_form::{LinearForm, MultilinearExtension},
    },
    hash::{native_keccak256, Keccak256Fn, KECCAK},
    transcript::{DomainSeparator, Encoding, Proof, VerifierMessage, VerifierState},
    whir::params::DerivedConfigAudit,
    DecodingRegime, Mode, Params, ProtocolConfig, RateSchedule,
};

use crate::{
    poseidon::PoseidonParams,
    r1cs::{
        StreamingVerifierEval, LOG_R1CS_PRIV_VARS, LOG_R1CS_ROWS, R1CS_NUM_PRIV_VARS,
        TL_USDC_STF_V1_CIRCUIT_DIGEST,
    },
    state_machine::{TlUsdcError, TlUsdcTransitionStatement},
};

pub const TLW2_MAGIC: [u8; 4] = *b"TLW2";
pub const TLW2_VERSION: u8 = 0x02;
pub const TLW2_SESSION_TAG: &str = "tradelayer/near-whir-02/tl-usdc-stf/v1";

pub const PINNED_SECURITY_BITS: u32 = 128;
pub const PINNED_POW_BITS: u32 = 20;
pub const PINNED_STARTING_RATE: u32 = 4;
pub const PINNED_FOLDS: [usize; 2] = [4, 4];

pub type TlUsdcWhirConfig = ProtocolConfig<Basefield<Field64_3>>;

/// Derives the exact pinned WHIR configuration (`N = 4,096`, `Keccak`, `Johnson`, `128-bit`,
/// `pow = 20`, `rate = 4`, `folds = [4, 4]`, `Stepping`). Unchanged from NEAR-WHIR-01.
pub fn derive_pinned_whir_config(zk: bool) -> Result<TlUsdcWhirConfig, TlUsdcError> {
    let params = Params {
        mode: if zk {
            Mode::ZeroKnowledge
        } else {
            Mode::Standard
        },
        regime: DecodingRegime::Johnson,
        bits: PINNED_SECURITY_BITS,
        pow: PINNED_POW_BITS,
        hash: KECCAK,
        size: R1CS_NUM_PRIV_VARS,
        rate: PINNED_STARTING_RATE,
        folds: PINNED_FOLDS,
        schedule: RateSchedule::Stepping,
    };
    TlUsdcWhirConfig::derive(params)
        .map_err(|_| TlUsdcError::ProofVerificationFailed("WHIR config derivation failed"))
}

pub fn encode_tlw2_proof(zk: bool, proof: &Proof) -> Result<Vec<u8>, TlUsdcError> {
    let narg_len = u32::try_from(proof.narg_string.len())
        .map_err(|_| TlUsdcError::MalformedProof("narg_string exceeds u32::MAX"))?;
    let hints_len = u32::try_from(proof.hints.len())
        .map_err(|_| TlUsdcError::MalformedProof("hints exceeds u32::MAX"))?;
    let mut out = Vec::with_capacity(14 + proof.narg_string.len() + proof.hints.len());
    out.extend_from_slice(&TLW2_MAGIC);
    out.push(TLW2_VERSION);
    out.push(u8::from(zk));
    out.extend_from_slice(&narg_len.to_be_bytes());
    out.extend_from_slice(&proof.narg_string);
    out.extend_from_slice(&hints_len.to_be_bytes());
    out.extend_from_slice(&proof.hints);
    Ok(out)
}

pub fn decode_tlw2_proof(raw: &[u8]) -> Result<(bool, Proof), TlUsdcError> {
    if raw.len() < 14 {
        return Err(TlUsdcError::MalformedProof("proof shorter than 14-byte header"));
    }
    if raw[0..4] != TLW2_MAGIC {
        return Err(TlUsdcError::MalformedProof("invalid magic (expected TLW2)"));
    }
    if raw[4] != TLW2_VERSION {
        return Err(TlUsdcError::MalformedProof("invalid TLW2 version"));
    }
    let zk = match raw[5] {
        0 => false,
        1 => true,
        _ => return Err(TlUsdcError::MalformedProof("invalid mode byte")),
    };
    let narg_len = u32::from_be_bytes(raw[6..10].try_into().unwrap()) as usize;
    let narg_end = 10usize
        .checked_add(narg_len)
        .ok_or(TlUsdcError::MalformedProof("narg_len overflow"))?;
    let hints_len_end = narg_end
        .checked_add(4)
        .ok_or(TlUsdcError::MalformedProof("hints header overflow"))?;
    if hints_len_end > raw.len() {
        return Err(TlUsdcError::MalformedProof("truncated narg_string"));
    }
    let hints_len = u32::from_be_bytes(raw[narg_end..hints_len_end].try_into().unwrap()) as usize;
    let hints_end = hints_len_end
        .checked_add(hints_len)
        .ok_or(TlUsdcError::MalformedProof("hints_len overflow"))?;
    if hints_end > raw.len() {
        return Err(TlUsdcError::MalformedProof("truncated hints"));
    }
    if hints_end < raw.len() {
        return Err(TlUsdcError::TrailingProofBytes);
    }
    Ok((
        zk,
        Proof {
            narg_string: raw[10..narg_end].to_vec(),
            hints: raw[hints_len_end..hints_end].to_vec(),
        },
    ))
}

/// Evaluates degree-2 polynomial `h(X)` at `r` from `(h(0), h(1), h(2))`.
#[inline]
pub fn eval_deg2_at(h0: Field64_3, h1: Field64_3, h2: Field64_3, r: Field64_3) -> Field64_3 {
    let one = Field64_3::ONE;
    let two = Field64_3::from_base_prime_field(Field64::new(2));
    let inv2 = Field64::new(2).inverse().unwrap();
    let r_m1 = r - one;
    let r_m2 = r - two;
    let l0 = (r_m1 * r_m2).mul_by_base_prime_field(&inv2);
    let l1 = -(r * r_m2);
    let l2 = (r * r_m1).mul_by_base_prime_field(&inv2);
    h0 * l0 + h1 * l1 + h2 * l2
}

/// Evaluates degree-3 polynomial `g(X)` at `r` from `(g(0), g(1), g(2), g(3))`.
#[inline]
pub fn eval_deg3_at(
    g0: Field64_3,
    g1: Field64_3,
    g2: Field64_3,
    g3: Field64_3,
    r: Field64_3,
) -> Field64_3 {
    let one = Field64_3::ONE;
    let two = Field64_3::from_base_prime_field(Field64::new(2));
    let three = Field64_3::from_base_prime_field(Field64::new(3));
    let inv2 = Field64::new(2).inverse().unwrap();
    let inv6 = Field64::new(6).inverse().unwrap();
    let r_m1 = r - one;
    let r_m2 = r - two;
    let r_m3 = r - three;
    let l0 = -(r_m1 * r_m2 * r_m3).mul_by_base_prime_field(&inv6);
    let l1 = (r * r_m2 * r_m3).mul_by_base_prime_field(&inv2);
    let l2 = -(r * r_m1 * r_m3).mul_by_base_prime_field(&inv2);
    let l3 = (r * r_m1 * r_m2).mul_by_base_prime_field(&inv6);
    g0 * l0 + g1 * l1 + g2 * l2 + g3 * l3
}

/// Evaluates `eq(a, b) = prod_i (a_i * b_i + (1 - a_i) * (1 - b_i))`.
#[inline]
pub fn eq_eval(a: &[Field64_3], b: &[Field64_3]) -> Field64_3 {
    let mut acc = Field64_3::ONE;
    for (&ai, &bi) in a.iter().zip(b.iter()) {
        acc *= ai * bi + (Field64_3::ONE - ai) * (Field64_3::ONE - bi);
    }
    acc
}

struct StatementInstanceBytes(Vec<u8>);

impl Encoding for StatementInstanceBytes {
    type Encoded = Vec<u8>;
    fn encode(&self) -> Self::Encoded {
        self.0.clone()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTlUsdcTransitionReceipt {
    pub statement_kind: String,
    pub mode: String,
    pub whir_witness_size: usize,
    pub circuit_digest_hex: String,
    pub prev_state_root_hex: String,
    pub next_state_root_hex: String,
    pub total_collateral: u64,
    pub prev_nonce: u32,
    pub next_nonce: u32,
    pub withdraw_sender_idx: u8,
    pub withdraw_amount: u64,
    pub recipient: String,
    pub btc_block_hash_hex: String,
    pub btc_anchor_height: u64,
    pub btc_tip_height: u64,
    pub global_nullifier_hex: String,
    pub proof_hash_hex: String,
    pub narg_bytes_len: usize,
    pub hints_bytes_len: usize,
    pub derived_config_audit: DerivedConfigAudit,
}

/// Verifies a complete `TL-USDC-STF-V1` Spartan-over-Keccak-WHIR proof using caller-supplied
/// `circuit_digest` (precomputed once for the fixed circuit) and `keccak` (e.g. NEAR `env::keccak256_array`).
pub fn verify_tl_usdc_transition_with_keccak(
    params: &PoseidonParams,
    circuit_digest: &[u8; 32],
    statement: &TlUsdcTransitionStatement,
    proof_bytes: &[u8],
    keccak: Keccak256Fn,
) -> Result<VerifiedTlUsdcTransitionReceipt, TlUsdcError> {
    let proof_hash = keccak(proof_bytes);
    let pub_vec = statement.to_r1cs_public_inputs(keccak)?;
    let instance_bytes = statement.canonical_transcript_bytes(keccak)?;
    let global_nullifier = statement.compute_global_nullifier(keccak)?;

    let (zk, proof) = decode_tlw2_proof(proof_bytes)?;
    let narg_bytes_len = proof.narg_string.len();
    let hints_bytes_len = proof.hints.len();

    let whir_cfg = derive_pinned_whir_config(zk)?;
    let session = (TLW2_SESSION_TAG, *circuit_digest);
    let instance = StatementInstanceBytes(instance_bytes);
    let ds = DomainSeparator::protocol(&whir_cfg)
        .session(&session)
        .instance(&instance);

    let mut vs = VerifierState::new_std(&ds, &proof);

    // 1. Receive WHIR witness commitment C(w_priv)
    let commitment = whir_cfg
        .receive_commitment(&mut vs)
        .map_err(|_| TlUsdcError::ProofVerificationFailed("WHIR receive_commitment failed"))?;

    // 2. Phase 1 — Outer R1CS Zerocheck (12 rounds, degree-3):
    //    sum_{x in {0,1}^12} eq(tau, x) * (Az(x) * Bz(x) - Cz(x)) == 0
    let tau: Vec<Field64_3> = vs.verifier_message_vec(LOG_R1CS_ROWS);
    let mut claim_1 = Field64_3::ZERO;
    let mut r_x = Vec::with_capacity(LOG_R1CS_ROWS);
    for _ in 0..LOG_R1CS_ROWS {
        let g0: Field64_3 = vs
            .prover_message()
            .map_err(|_| TlUsdcError::ProofVerificationFailed("phase1 missing g0"))?;
        let g2: Field64_3 = vs
            .prover_message()
            .map_err(|_| TlUsdcError::ProofVerificationFailed("phase1 missing g2"))?;
        let g3: Field64_3 = vs
            .prover_message()
            .map_err(|_| TlUsdcError::ProofVerificationFailed("phase1 missing g3"))?;
        let g1 = claim_1 - g0;
        let r_j: Field64_3 = vs.verifier_message();
        claim_1 = eval_deg3_at(g0, g1, g2, g3, r_j);
        r_x.push(r_j);
    }
    let v_a: Field64_3 = vs
        .prover_message()
        .map_err(|_| TlUsdcError::ProofVerificationFailed("phase1 missing v_a"))?;
    let v_b: Field64_3 = vs
        .prover_message()
        .map_err(|_| TlUsdcError::ProofVerificationFailed("phase1 missing v_b"))?;
    let v_c: Field64_3 = vs
        .prover_message()
        .map_err(|_| TlUsdcError::ProofVerificationFailed("phase1 missing v_c"))?;
    if eq_eval(&tau, &r_x) * (v_a * v_b - v_c) != claim_1 {
        return Err(TlUsdcError::ProofVerificationFailed(
            "phase1 outer R1CS zerocheck final identity failed",
        ));
    }

    // 3. Phase 2 — Inner Linear Sumcheck (12 rounds, degree-2):
    //    sum_{y in {0,1}^12} L_priv(y) * w_priv(y) == r_a*(v_a - pub_a) + r_b*(v_b - pub_b) + r_c*(v_c - pub_c)
    let r_a: Field64_3 = vs.verifier_message();
    let r_b: Field64_3 = vs.verifier_message();
    let r_c: Field64_3 = vs.verifier_message();

    // Round 0 sends explicit (h0, h1, h2) so we check h0 + h1 == target after ONE streaming R1CS pass
    let h0_round0: Field64_3 = vs
        .prover_message()
        .map_err(|_| TlUsdcError::ProofVerificationFailed("phase2 r0 missing h0"))?;
    let h1_round0: Field64_3 = vs
        .prover_message()
        .map_err(|_| TlUsdcError::ProofVerificationFailed("phase2 r0 missing h1"))?;
    let h2_round0: Field64_3 = vs
        .prover_message()
        .map_err(|_| TlUsdcError::ProofVerificationFailed("phase2 r0 missing h2"))?;
    let r_y0: Field64_3 = vs.verifier_message();
    let mut claim_2 = eval_deg2_at(h0_round0, h1_round0, h2_round0, r_y0);
    let mut r_y = Vec::with_capacity(LOG_R1CS_PRIV_VARS);
    r_y.push(r_y0);

    for _ in 1..LOG_R1CS_PRIV_VARS {
        let h0: Field64_3 = vs
            .prover_message()
            .map_err(|_| TlUsdcError::ProofVerificationFailed("phase2 missing h0"))?;
        let h2: Field64_3 = vs
            .prover_message()
            .map_err(|_| TlUsdcError::ProofVerificationFailed("phase2 missing h2"))?;
        let h1 = claim_2 - h0;
        let r_j: Field64_3 = vs.verifier_message();
        claim_2 = eval_deg2_at(h0, h1, h2, r_j);
        r_y.push(r_j);
    }
    let v_w: Field64_3 = vs
        .prover_message()
        .map_err(|_| TlUsdcError::ProofVerificationFailed("phase2 missing v_w"))?;

    // Single zero-allocation streaming R1CS pass computing (pub_a, pub_b, pub_c, L_priv(r_y))
    let eq_rx = eq_weights(&r_x);
    let eq_ry = eq_weights(&r_y);
    let (pub_a, pub_b, pub_c, l_priv_ry) =
        StreamingVerifierEval::evaluate(params, &pub_vec, &eq_rx, &eq_ry, r_a, r_b, r_c);

    let expected_target = r_a * (v_a - pub_a) + r_b * (v_b - pub_b) + r_c * (v_c - pub_c);
    if h0_round0 + h1_round0 != expected_target {
        return Err(TlUsdcError::ProofVerificationFailed(
            "phase2 inner sumcheck initial target mismatch (public inputs or R1CS linear binding invalid)",
        ));
    }
    if l_priv_ry * v_w != claim_2 {
        return Err(TlUsdcError::ProofVerificationFailed(
            "phase2 inner sumcheck final linear evaluation failed",
        ));
    }

    // 4. Phase 3 — Unmodified Keccak-WHIR Succinct Multilinear Opening: w_priv(r_y) == v_w
    let mle = MultilinearExtension::new(r_y);
    let forms: [&dyn LinearForm<Field64_3>; 1] = [&mle];
    let evals = [v_w];
    whir_cfg
        .verify_with_keccak(&mut vs, commitment, &forms, &evals, keccak)
        .map_err(|_| TlUsdcError::ProofVerificationFailed("WHIR multilinear opening failed"))?;
    vs.check_eof()
        .map_err(|_| TlUsdcError::TrailingProofBytes)?;

    Ok(VerifiedTlUsdcTransitionReceipt {
        statement_kind: statement.statement_kind.clone(),
        mode: if zk {
            "ZeroKnowledge".to_owned()
        } else {
            "Standard".to_owned()
        },
        whir_witness_size: R1CS_NUM_PRIV_VARS,
        circuit_digest_hex: hex::encode(circuit_digest),
        prev_state_root_hex: statement.prev_state_root_hex.clone(),
        next_state_root_hex: statement.next_state_root_hex.clone(),
        total_collateral: statement.total_collateral,
        prev_nonce: statement.prev_nonce,
        next_nonce: statement.next_nonce,
        withdraw_sender_idx: statement.withdraw_sender_idx,
        withdraw_amount: statement.withdraw_amount,
        recipient: statement.recipient.clone(),
        btc_block_hash_hex: statement.btc_block_hash_hex.clone(),
        btc_anchor_height: statement.btc_anchor_height,
        btc_tip_height: statement.btc_tip_height,
        global_nullifier_hex: hex::encode(global_nullifier),
        proof_hash_hex: hex::encode(proof_hash),
        narg_bytes_len,
        hints_bytes_len,
        derived_config_audit: whir_cfg.audit_snapshot(),
    })
}

pub fn verify_tl_usdc_transition_native(
    statement: &TlUsdcTransitionStatement,
    proof_bytes: &[u8],
) -> Result<VerifiedTlUsdcTransitionReceipt, TlUsdcError> {
    let params = PoseidonParams::precomputed();
    verify_tl_usdc_transition_with_keccak(
        &params,
        &TL_USDC_STF_V1_CIRCUIT_DIGEST,
        statement,
        proof_bytes,
        native_keccak256,
    )
}
