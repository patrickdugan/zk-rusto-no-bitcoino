//! Off-chain transparent Spartan-over-Keccak-WHIR prover for `TL-USDC-STF-V1`.
//!
//! Commits to the 4,096-element Goldilocks private R1CS witness using unmodified
//! `worldfnd/whir @ 933192ec` (`Keccak`, `Johnson`, `128-bit`, `pow_bits = 20`,
//! `starting_rate = 4`, `folds = [4, 4]`, `RateSchedule::Stepping`), runs Phase 1
//! (12-round degree-3 outer R1CS zerocheck) and Phase 2 (12-round degree-2 inner
//! linear consistency sumcheck) over the exact same `spongefish` `TurboShake128`
//! transcript, and closes with a single succinct WHIR multilinear evaluation opening.

#![forbid(unsafe_code)]

use ark_ff::{AdditiveGroup, Field, PrimeField};
use ed25519_dalek::{Signature, VerifyingKey};
use tl_usdc_circuit::{
    compute_circuit_digest_and_metrics, encode_tlw2_proof,
    r1cs::{Var, WitnessSynthesizer, LOG_R1CS_PRIV_VARS, LOG_R1CS_ROWS, R1CS_NUM_PRIV_VARS, R1CS_NUM_ROWS},
    spartan_whir::{PINNED_FOLDS, PINNED_POW_BITS, PINNED_SECURITY_BITS, PINNED_STARTING_RATE, TLW2_SESSION_TAG},
    PoseidonParams, TlUsdcError, TlUsdcState, TlUsdcTransitionBatch, TlUsdcTransitionStatement,
};
use whir::{
    algebra::{
        embedding::Basefield,
        eq_weights as whir_eq_weights,
        fields::{Field64 as WField64, Field64_3 as WField64_3},
        linear_form::{LinearForm as WLinearForm, MultilinearExtension as WMultilinearExtension},
    },
    hash::KECCAK as W_KECCAK,
    transcript::{DomainSeparator as WDomainSeparator, Encoding as WEncoding, ProverState, VerifierMessage as WVerifierMessage},
    buffer::Buffer,
    DecodingRegime as WDecodingRegime, Mode as WMode, Params as WParams,
    ProtocolConfig as WProtocolConfig, RateSchedule as WRateSchedule,
};
use whir_verifier_core::{
    algebra::fields::Field64 as VField64,
    hash::native_keccak256,
    transcript::Proof as VProof,
};

#[inline]
fn to_w_base(v: VField64) -> WField64 {
    WField64::new(v.into_bigint().0[0])
}

#[inline]
fn w_base_to_ext(v: WField64) -> WField64_3 {
    WField64_3::from_base_prime_field(v)
}

struct WInstanceBytes(Vec<u8>);

impl WEncoding for WInstanceBytes {
    type Encoded = Vec<u8>;
    fn encode(&self) -> Self::Encoded {
        self.0.clone()
    }
}

pub fn ed25519_verify_native(sig64: &[u8; 64], msg: &[u8], pk32: &[u8; 32]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pk32) else {
        return false;
    };
    let sig = Signature::from_bytes(sig64);
    vk.verify_strict(msg, &sig).is_ok()
}

pub struct ProvedTransition {
    pub proof_bytes: Vec<u8>,
    pub narg_bytes_len: usize,
    pub hints_bytes_len: usize,
    pub circuit_digest_hex: String,
    pub active_constraints: usize,
    pub active_priv_vars: usize,
    pub total_nnz: usize,
}

/// Proves a complete `TL-USDC-STF-V1` TradeLayer USDC state transition using unmodified
/// `worldfnd/whir @ 933192ec` in either `Mode::Standard` (`zk = false`) or `Mode::ZeroKnowledge`
/// (`zk = true`). Keeps all transparent WHIR security parameters unchanged.
pub fn prove_tl_usdc_transition(
    params: &PoseidonParams,
    prev_state: &TlUsdcState,
    batch: &TlUsdcTransitionBatch,
    statement: &TlUsdcTransitionStatement,
    zk: bool,
) -> Result<ProvedTransition, TlUsdcError> {
    let (circuit_digest, metrics) = compute_circuit_digest_and_metrics(params, native_keccak256);
    let synth = WitnessSynthesizer::build(params, prev_state, batch, statement, native_keccak256)?;
    let (az_v, bz_v, cz_v) = synth.compute_and_check_abc().map_err(|row| {
        TlUsdcError::CollateralConservationViolation(format!(
            "R1CS constraint row {row} unsatisfied"
        ))
    })?;
    let w_priv_v = synth.padded_priv_witness();
    let w_priv: Vec<WField64> = w_priv_v.into_iter().map(to_w_base).collect();

    let instance_bytes = statement.canonical_transcript_bytes(native_keccak256)?;
    let whir_params = WParams {
        mode: if zk {
            WMode::ZeroKnowledge
        } else {
            WMode::Standard
        },
        regime: WDecodingRegime::Johnson,
        bits: PINNED_SECURITY_BITS,
        pow: PINNED_POW_BITS,
        hash: W_KECCAK,
        size: R1CS_NUM_PRIV_VARS,
        rate: PINNED_STARTING_RATE,
        folds: PINNED_FOLDS,
        schedule: WRateSchedule::Stepping,
    };
    let whir_cfg = WProtocolConfig::<Basefield<WField64_3>>::derive(whir_params)
        .map_err(|_| TlUsdcError::ProofVerificationFailed("upstream WHIR derive failed"))?;

    let session = (TLW2_SESSION_TAG, circuit_digest);
    let instance = WInstanceBytes(instance_bytes);
    let ds = WDomainSeparator::protocol(&whir_cfg)
        .session(&session)
        .instance(&instance);

    let mut ps = ProverState::new_std(&ds);

    // 1. Commit to 4,096-element Goldilocks private R1CS witness via unmodified WHIR
    let committed = whir_cfg.commit(&mut ps, Buffer::from(w_priv.clone()));

    // 2. Phase 1 — Outer R1CS Zerocheck (12 rounds, degree-3):
    //    sum_{x in {0,1}^12} eq(tau, x) * (Az(x) * Bz(x) - Cz(x)) == 0
    let tau: Vec<WField64_3> = ps.verifier_message_vec(LOG_R1CS_ROWS);
    let mut e_tab = whir_eq_weights(&tau);
    let mut a_tab: Vec<WField64_3> = az_v.into_iter().map(|x| w_base_to_ext(to_w_base(x))).collect();
    let mut b_tab: Vec<WField64_3> = bz_v.into_iter().map(|x| w_base_to_ext(to_w_base(x))).collect();
    let mut c_tab: Vec<WField64_3> = cz_v.into_iter().map(|x| w_base_to_ext(to_w_base(x))).collect();

    let mut r_x = Vec::with_capacity(LOG_R1CS_ROWS);
    for _ in 0..LOG_R1CS_ROWS {
        let half = e_tab.len() / 2;
        let mut g0 = WField64_3::ZERO;
        let mut g2 = WField64_3::ZERO;
        let mut g3 = WField64_3::ZERO;
        for i in 0..half {
            let e0 = e_tab[i];
            let e1 = e_tab[i + half];
            let a0 = a_tab[i];
            let a1 = a_tab[i + half];
            let b0 = b_tab[i];
            let b1 = b_tab[i + half];
            let c0 = c_tab[i];
            let c1 = c_tab[i + half];

            g0 += e0 * (a0 * b0 - c0);

            let de = e1 - e0;
            let da = a1 - a0;
            let db = b1 - b0;
            let dc = c1 - c0;

            let e2 = e1 + de;
            let a2 = a1 + da;
            let b2 = b1 + db;
            let c2 = c1 + dc;
            g2 += e2 * (a2 * b2 - c2);

            let e3 = e2 + de;
            let a3 = a2 + da;
            let b3 = b2 + db;
            let c3 = c2 + dc;
            g3 += e3 * (a3 * b3 - c3);
        }
        ps.prover_message(&g0);
        ps.prover_message(&g2);
        ps.prover_message(&g3);
        let r_j: WField64_3 = ps.verifier_message();
        r_x.push(r_j);

        // MSB fold: next[i] = low[i] + r_j * (high[i] - low[i])
        for i in 0..half {
            let e0 = e_tab[i];
            let e1 = e_tab[i + half];
            e_tab[i] = e0 + r_j * (e1 - e0);
            let a0 = a_tab[i];
            let a1 = a_tab[i + half];
            a_tab[i] = a0 + r_j * (a1 - a0);
            let b0 = b_tab[i];
            let b1 = b_tab[i + half];
            b_tab[i] = b0 + r_j * (b1 - b0);
            let c0 = c_tab[i];
            let c1 = c_tab[i + half];
            c_tab[i] = c0 + r_j * (c1 - c0);
        }
        e_tab.truncate(half);
        a_tab.truncate(half);
        b_tab.truncate(half);
        c_tab.truncate(half);
    }
    let v_a = a_tab[0];
    let v_b = b_tab[0];
    let v_c = c_tab[0];
    ps.prover_message(&v_a);
    ps.prover_message(&v_b);
    ps.prover_message(&v_c);

    // 3. Phase 2 — Inner Linear Sumcheck (12 rounds, degree-2):
    //    sum_{y in {0,1}^12} L_priv(y) * w_priv(y) == target
    let r_a: WField64_3 = ps.verifier_message();
    let r_b: WField64_3 = ps.verifier_message();
    let r_c: WField64_3 = ps.verifier_message();

    let eq_rx = whir_eq_weights(&r_x);
    debug_assert_eq!(eq_rx.len(), R1CS_NUM_ROWS);
    let mut l_tab = vec![WField64_3::ZERO; R1CS_NUM_PRIV_VARS];
    for (row_idx, row) in synth.rows.iter().enumerate() {
        let w = eq_rx[row_idx];
        let wa = w * r_a;
        let wb = w * r_b;
        let wc = w * r_c;
        for &(var, coeff) in &row.a {
            if let Var::Priv(col) = var {
                l_tab[col] += wa.mul_by_base_prime_field(&to_w_base(coeff));
            }
        }
        for &(var, coeff) in &row.b {
            if let Var::Priv(col) = var {
                l_tab[col] += wb.mul_by_base_prime_field(&to_w_base(coeff));
            }
        }
        for &(var, coeff) in &row.c {
            if let Var::Priv(col) = var {
                l_tab[col] += wc.mul_by_base_prime_field(&to_w_base(coeff));
            }
        }
    }
    let mut w_tab: Vec<WField64_3> = w_priv.iter().copied().map(w_base_to_ext).collect();

    let mut r_y = Vec::with_capacity(LOG_R1CS_PRIV_VARS);
    for round in 0..LOG_R1CS_PRIV_VARS {
        let half = l_tab.len() / 2;
        let mut h0 = WField64_3::ZERO;
        let mut h1 = WField64_3::ZERO;
        let mut h2 = WField64_3::ZERO;
        for i in 0..half {
            let l0 = l_tab[i];
            let l1 = l_tab[i + half];
            let w0 = w_tab[i];
            let w1 = w_tab[i + half];
            h0 += l0 * w0;
            if round == 0 {
                h1 += l1 * w1;
            }
            let l2 = l1 + (l1 - l0);
            let w2 = w1 + (w1 - w0);
            h2 += l2 * w2;
        }
        ps.prover_message(&h0);
        if round == 0 {
            ps.prover_message(&h1);
        }
        ps.prover_message(&h2);
        let r_j: WField64_3 = ps.verifier_message();
        r_y.push(r_j);

        for i in 0..half {
            let l0 = l_tab[i];
            let l1 = l_tab[i + half];
            l_tab[i] = l0 + r_j * (l1 - l0);
            let w0 = w_tab[i];
            let w1 = w_tab[i + half];
            w_tab[i] = w0 + r_j * (w1 - w0);
        }
        l_tab.truncate(half);
        w_tab.truncate(half);
    }
    let v_w = w_tab[0];
    ps.prover_message(&v_w);

    // 4. Phase 3 — Unmodified Keccak-WHIR Succinct Multilinear Evaluation Opening: w_priv(r_y) == v_w
    let mle = WMultilinearExtension::new(r_y);
    let forms: [&dyn WLinearForm<WField64_3>; 1] = [&mle];
    let evals = [v_w];
    whir_cfg.prove(&mut ps, committed, &forms, &evals);

    let up_proof = ps.proof();
    let v_proof = VProof {
        narg_string: up_proof.narg_string,
        hints: up_proof.hints,
    };
    let narg_bytes_len = v_proof.narg_string.len();
    let hints_bytes_len = v_proof.hints.len();
    let proof_bytes = encode_tlw2_proof(zk, &v_proof)?;

    Ok(ProvedTransition {
        proof_bytes,
        narg_bytes_len,
        hints_bytes_len,
        circuit_digest_hex: metrics.circuit_digest_hex,
        active_constraints: metrics.active_constraints,
        active_priv_vars: metrics.active_priv_vars,
        total_nnz: metrics.total_nnz,
    })
}
