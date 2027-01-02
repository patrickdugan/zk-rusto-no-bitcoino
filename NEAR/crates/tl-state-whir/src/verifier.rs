//! Verifier-only `ZTB-W11` bounded executable TradeLayer state-transition verifier.
//!
//! Combines:
//! 1. HyperPlonk Gate Zerocheck (`m = 8` rounds, degree `D = 9`, `Field64_3`)
//! 2. Column-batching + Cyclic Shift Sumcheck (`m = 8` rounds, degree `2`, `Field64_3`)
//! 3. **100% UNCHANGED `whir-verifier-core` (`#96` @ `3c6898b7`)** batch-opening 2 succinct
//!    `MultilinearExtension` forms (`[r_col, r_row]` and `[r_col, r_shift]`) at 128-bit
//!    Keccak-WHIR Johnson security (`pow_bits = 20`, `starting_rate = 4`, `folds = [4, 4]`,
//!    `RateSchedule::Stepping`, Goldilocks `Field64 -> Field64_3`, Standard & ZeroKnowledge).

#![forbid(unsafe_code)]

use ark_ff::Field;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use whir_verifier_core::{
    algebra::{
        embedding::Basefield,
        eq_weights,
        fields::Field64_3,
        linear_form::{LinearForm, MultilinearExtension},
        multilinear_extend,
    },
    hash::{native_keccak256, Keccak256Fn, KECCAK},
    transcript::{DomainSeparator, Encoding, Proof, VerifierMessage, VerifierState},
    whir::params::{DerivedConfigAudit, ProtocolSpec},
    DecodingRegime, Mode, Params, ProtocolConfig, RateSchedule,
};

use crate::{
    air::{
        eval_combined_gates, eval_eq_shift, PreprocessedCols, NUM_GATES, TRACE_COLS,
        TRACE_LOG_COLS, TRACE_LOG_ROWS, WITNESS_SIZE, ZEROCHECK_ROUND_DEGREE,
    },
    poseidon2::GoldilocksLift,
    state::{StateTransitionError, TlStatePublicInputs},
};

pub const W11_CIRCUIT_ID: &str = "TLSTATE_W11_K2_A4_P2_V1";
pub const W11_PROOF_MAGIC: [u8; 4] = *b"TLW2";
pub const W11_PROOF_VERSION: u8 = 0x01;
pub const W11_SECURITY_BITS: u32 = 128;
pub const W11_DEFAULT_POW_BITS: u32 = 20;
pub const W11_DEFAULT_RATE: u32 = 4;
pub const W11_FOLDS: [usize; 2] = [4, 4];

const VK_HASH_DOMAIN: &[u8] = b"TLSTATE_W11_CIRCUIT_VK_V1\0";
const TRANSCRIPT_SESSION_TAG: &str = "tradelayer/w11-tlstate/keccak-whir-johnson/v1";

pub type ExtField = Field64_3;
pub type W11Embedding = Basefield<ExtField>;
pub type W11WhirConfig = ProtocolConfig<W11Embedding>;

#[derive(Debug, Error)]
pub enum VerifyW11Error {
    #[error("invalid circuit policy: {0}")]
    InvalidPolicy(String),
    #[error("vk_hash mismatch: expected {expected}, computed {computed}")]
    VkHashMismatch { expected: String, computed: String },
    #[error("public inputs error: {0}")]
    PublicInputs(#[from] StateTransitionError),
    #[error("malformed proof envelope: {0}")]
    MalformedProof(&'static str),
    #[error("WHIR commitment reception failed")]
    CommitmentFailed,
    #[error("Gate Zerocheck round {0} sum check failed")]
    ZerocheckRoundFailed(usize),
    #[error("Gate Zerocheck final constraint check failed")]
    ZerocheckFinalCheckFailed,
    #[error("Shift Sumcheck round {0} sum check failed")]
    ShiftSumcheckRoundFailed(usize),
    #[error("Shift Sumcheck degenerate eq_shift == 0")]
    ShiftDegenerate,
    #[error("unchanged whir-verifier-core PCS verification failed")]
    WhirVerifyFailed,
    #[error("trailing unconsumed proof bytes")]
    TrailingProofBytes,
}

/// Circuit-level immutable verification key policy for `ZTB-W11`.
/// Unlike Slot 0x01, there is NO static `pinned_commitment_root` — each transition commits
/// dynamically to its own execution trace and proves full AIR + Zerocheck + WHIR satisfaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlStateCircuitPolicy {
    pub policy_version: u8,
    pub circuit_id: String,
    pub mode: String,
    pub hash_primitive: String,
    pub decoding_regime: String,
    pub security_bits: u32,
    pub witness_size: usize,
    pub pow_bits: u32,
    pub starting_rate: u32,
    pub folds: [usize; 2],
    pub whir_config_cbor_hex: String,
    pub vk_hash: String,
}

impl TlStateCircuitPolicy {
    pub fn derive_whir_config(zk: bool) -> Result<(W11WhirConfig, Vec<u8>), VerifyW11Error> {
        let params = Params {
            mode: if zk {
                Mode::ZeroKnowledge
            } else {
                Mode::Standard
            },
            regime: DecodingRegime::Johnson,
            bits: W11_SECURITY_BITS,
            pow: W11_DEFAULT_POW_BITS,
            hash: KECCAK,
            size: WITNESS_SIZE,
            rate: W11_DEFAULT_RATE,
            folds: W11_FOLDS,
            schedule: RateSchedule::Stepping,
        };
        let cfg = W11WhirConfig::derive(params)
            .map_err(|e| VerifyW11Error::InvalidPolicy(format!("whir derive: {e}")))?;
        let mut cbor = Vec::new();
        ciborium::into_writer(&cfg, &mut cbor)
            .map_err(|e| VerifyW11Error::InvalidPolicy(format!("cbor encode: {e}")))?;
        Ok((cfg, cbor))
    }

    pub fn build(zk: bool, keccak: Keccak256Fn) -> Result<Self, VerifyW11Error> {
        let (_, cbor) = Self::derive_whir_config(zk)?;
        let vk_hash = compute_circuit_vk_hash(W11_PROOF_VERSION, W11_CIRCUIT_ID, &cbor, keccak);
        Ok(Self {
            policy_version: W11_PROOF_VERSION,
            circuit_id: W11_CIRCUIT_ID.to_owned(),
            mode: if zk {
                "ZeroKnowledge".to_owned()
            } else {
                "Standard".to_owned()
            },
            hash_primitive: "Keccak".to_owned(),
            decoding_regime: "Johnson".to_owned(),
            security_bits: W11_SECURITY_BITS,
            witness_size: WITNESS_SIZE,
            pow_bits: W11_DEFAULT_POW_BITS,
            starting_rate: W11_DEFAULT_RATE,
            folds: W11_FOLDS,
            whir_config_cbor_hex: hex::encode(&cbor),
            vk_hash: hex::encode(vk_hash),
        })
    }

    pub fn validate_and_resolve(
        &self,
        keccak: Keccak256Fn,
    ) -> Result<(W11WhirConfig, [u8; 32], bool), VerifyW11Error> {
        if self.policy_version != W11_PROOF_VERSION {
            return Err(VerifyW11Error::InvalidPolicy("policy_version must be 1".into()));
        }
        if self.circuit_id != W11_CIRCUIT_ID {
            return Err(VerifyW11Error::InvalidPolicy("unknown circuit_id".into()));
        }
        if self.hash_primitive != "Keccak" {
            return Err(VerifyW11Error::InvalidPolicy("hash_primitive must be Keccak".into()));
        }
        if self.decoding_regime != "Johnson" {
            return Err(VerifyW11Error::InvalidPolicy("decoding_regime must be Johnson".into()));
        }
        if self.security_bits != W11_SECURITY_BITS {
            return Err(VerifyW11Error::InvalidPolicy("security_bits must be 128".into()));
        }
        if self.witness_size != WITNESS_SIZE {
            return Err(VerifyW11Error::InvalidPolicy("witness_size must be 8192".into()));
        }
        if self.pow_bits < W11_DEFAULT_POW_BITS {
            return Err(VerifyW11Error::InvalidPolicy("pow_bits must be >= 20".into()));
        }
        if self.starting_rate < W11_DEFAULT_RATE {
            return Err(VerifyW11Error::InvalidPolicy("starting_rate must be >= 4".into()));
        }
        if self.folds != W11_FOLDS {
            return Err(VerifyW11Error::InvalidPolicy("folds must be [4, 4]".into()));
        }
        let zk = match self.mode.as_str() {
            "Standard" => false,
            "ZeroKnowledge" => true,
            _ => return Err(VerifyW11Error::InvalidPolicy("mode must be Standard or ZeroKnowledge".into())),
        };
        let cbor_bytes = hex::decode(self.whir_config_cbor_hex.trim())
            .map_err(|e| VerifyW11Error::InvalidPolicy(format!("invalid cbor hex: {e}")))?;
        let spec: ProtocolSpec<W11Embedding> = ciborium::from_reader(cbor_bytes.as_slice())
            .map_err(|e| VerifyW11Error::InvalidPolicy(format!("invalid ProtocolSpec CBOR: {e}")))?;
        let p = spec.params;
        if p.hash != KECCAK
            || p.regime != DecodingRegime::Johnson
            || p.bits != W11_SECURITY_BITS
            || p.pow != self.pow_bits
            || p.rate != self.starting_rate
            || p.folds != W11_FOLDS
            || p.schedule != RateSchedule::Stepping
            || p.size != WITNESS_SIZE
            || p.mode.is_zk() != zk
        {
            return Err(VerifyW11Error::InvalidPolicy(
                "CBOR ProtocolSpec disagrees with hardened W11 policy invariants".into(),
            ));
        }
        let (canonical_cfg, canonical_cbor) = Self::derive_whir_config(zk)?;
        if cbor_bytes != canonical_cbor {
            return Err(VerifyW11Error::InvalidPolicy(
                "non-canonical WHIR ProtocolConfig CBOR".into(),
            ));
        }
        let computed_vk =
            compute_circuit_vk_hash(self.policy_version, &self.circuit_id, &cbor_bytes, keccak);
        let claimed_vk_vec = hex::decode(self.vk_hash.trim())
            .map_err(|e| VerifyW11Error::InvalidPolicy(format!("invalid vk_hash hex: {e}")))?;
        if claimed_vk_vec.len() != 32 {
            return Err(VerifyW11Error::InvalidPolicy("vk_hash must be 32 bytes".into()));
        }
        let mut claimed_vk = [0u8; 32];
        claimed_vk.copy_from_slice(&claimed_vk_vec);
        if computed_vk != claimed_vk {
            return Err(VerifyW11Error::VkHashMismatch {
                expected: hex::encode(claimed_vk),
                computed: hex::encode(computed_vk),
            });
        }
        Ok((canonical_cfg, computed_vk, zk))
    }
}

pub fn compute_circuit_vk_hash(
    policy_version: u8,
    circuit_id: &str,
    cbor_bytes: &[u8],
    keccak: Keccak256Fn,
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(VK_HASH_DOMAIN.len() + 1 + 4 + circuit_id.len() + 4 + cbor_bytes.len());
    pre.extend_from_slice(VK_HASH_DOMAIN);
    pre.push(policy_version);
    pre.extend_from_slice(&(circuit_id.len() as u32).to_be_bytes());
    pre.extend_from_slice(circuit_id.as_bytes());
    pre.extend_from_slice(&(cbor_bytes.len() as u32).to_be_bytes());
    pre.extend_from_slice(cbor_bytes);
    keccak(&pre)
}

/// Encodes a `TLW2` proof envelope (`magic[4] || version[1] || narg_len[4be] || narg || hints_len[4be] || hints`).
pub fn encode_w11_proof(narg_string: &[u8], hints: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(13 + narg_string.len() + hints.len());
    out.extend_from_slice(&W11_PROOF_MAGIC);
    out.push(W11_PROOF_VERSION);
    out.extend_from_slice(&(narg_string.len() as u32).to_be_bytes());
    out.extend_from_slice(narg_string);
    out.extend_from_slice(&(hints.len() as u32).to_be_bytes());
    out.extend_from_slice(hints);
    out
}

pub fn decode_w11_proof(raw: &[u8]) -> Result<Proof, VerifyW11Error> {
    if raw.len() < 13 {
        return Err(VerifyW11Error::MalformedProof("proof shorter than 13B header"));
    }
    if raw[0..4] != W11_PROOF_MAGIC {
        return Err(VerifyW11Error::MalformedProof("invalid magic (expected TLW2)"));
    }
    if raw[4] != W11_PROOF_VERSION {
        return Err(VerifyW11Error::MalformedProof("invalid proof version"));
    }
    let narg_len = u32::from_be_bytes(raw[5..9].try_into().unwrap()) as usize;
    let narg_end = 9usize
        .checked_add(narg_len)
        .ok_or(VerifyW11Error::MalformedProof("narg_len overflow"))?;
    let hints_len_end = narg_end
        .checked_add(4)
        .ok_or(VerifyW11Error::MalformedProof("hints header overflow"))?;
    if hints_len_end > raw.len() {
        return Err(VerifyW11Error::MalformedProof("truncated narg_string"));
    }
    let hints_len = u32::from_be_bytes(raw[narg_end..hints_len_end].try_into().unwrap()) as usize;
    let hints_end = hints_len_end
        .checked_add(hints_len)
        .ok_or(VerifyW11Error::MalformedProof("hints_len overflow"))?;
    if hints_end > raw.len() {
        return Err(VerifyW11Error::MalformedProof("truncated hints"));
    }
    if hints_end < raw.len() {
        return Err(VerifyW11Error::TrailingProofBytes);
    }
    Ok(Proof {
        narg_string: raw[9..narg_end].to_vec(),
        hints: raw[hints_len_end..hints_end].to_vec(),
    })
}

struct CanonicalW11Instance(Vec<u8>);

impl Encoding for CanonicalW11Instance {
    type Encoded = Vec<u8>;
    fn encode(&self) -> Self::Encoded {
        self.0.clone()
    }
}

/// Evaluates univariate polynomial `c_0 + c_1*x + ... + c_d*x^d` via Horner's method.
#[inline]
pub fn eval_univariate(coeffs: &[ExtField], x: ExtField) -> ExtField {
    let mut acc = ExtField::from_gl_u64(0);
    for &c in coeffs.iter().rev() {
        acc = acc * x + c;
    }
    acc
}

/// Verified cryptographic receipt emitted by `verify_tl_state_proof_with_keccak`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTlStateReceipt {
    pub circuit_id: String,
    pub mode: String,
    pub witness_size: usize,
    pub vk_hash_hex: String,
    pub witness_commitment_root_hex: String,
    pub proof_hash_hex: String,
    pub statement_hash_hex: String,
    pub prev_state_root_hex: String,
    pub next_state_root_hex: String,
    pub nullifier_root_in_hex: String,
    pub nullifier_root_out_hex: String,
    pub exit_acc_in_hex: String,
    pub exit_acc_out_hex: String,
    pub tx_order_root_hex: String,
    pub authorized_exit_id_hex: String,
    pub authorized_near_dest_hash_hex: String,
    pub authorized_exit_amount: u64,
    pub next_epoch: u64,
    pub statement_scope: String,
    pub full_tl_consensus_verified: bool,
    pub derived_config_audit: DerivedConfigAudit,
}

/// Verifies a full `ZTB-W11` bounded executable TradeLayer state-transition proof using
/// HyperPlonk Gate Zerocheck + Shift Sumcheck + **unchanged `whir-verifier-core` (`3c6898b7`)**.
pub fn verify_tl_state_proof_with_keccak(
    policy: &TlStateCircuitPolicy,
    expected_vk_hash: &[u8; 32],
    public_inputs: &TlStatePublicInputs,
    proof_bytes: &[u8],
    keccak: Keccak256Fn,
) -> Result<VerifiedTlStateReceipt, VerifyW11Error> {
    let proof_hash = keccak(proof_bytes);
    let (whir_cfg, computed_vk, zk) = policy.validate_and_resolve(keccak)?;
    if &computed_vk != expected_vk_hash {
        return Err(VerifyW11Error::VkHashMismatch {
            expected: hex::encode(expected_vk_hash),
            computed: hex::encode(computed_vk),
        });
    }

    let pi_parsed = public_inputs.parse_and_validate()?;
    let instance_bytes = public_inputs.to_canonical_bytes()?;
    let proof = decode_w11_proof(proof_bytes)?;

    // Unified Fiat-Shamir transcript (`spongefish` `TurboShake128`)
    let session = (TRANSCRIPT_SESSION_TAG, computed_vk);
    let canonical_inst = CanonicalW11Instance(instance_bytes);
    let ds = DomainSeparator::protocol(&whir_cfg)
        .session(&session)
        .instance(&canonical_inst);

    let mut vs = VerifierState::new_std(&ds, &proof);

    // ------------------------------------------------------------------
    // Phase 0: Receive dynamic WHIR witness commitment via UNCHANGED whir-verifier-core
    // ------------------------------------------------------------------
    let commitment = whir_cfg
        .receive_commitment(&mut vs)
        .map_err(|_| VerifyW11Error::CommitmentFailed)?;
    let witness_commitment_root = commitment.witness_root_bytes();

    // ------------------------------------------------------------------
    // Phase 1: Gate Zerocheck Sumcheck (`m = 8` rounds, degree `D = 9`)
    // ------------------------------------------------------------------
    let tau: Vec<ExtField> = vs.verifier_message_vec(TRACE_LOG_ROWS);
    let alpha: ExtField = vs.verifier_message();
    let mut alpha_pows = [ExtField::from_gl_u64(1); NUM_GATES];
    for i in 1..NUM_GATES {
        alpha_pows[i] = alpha_pows[i - 1] * alpha;
    }

    let mut claimed_sum = ExtField::from_gl_u64(0);
    let mut r_row = Vec::with_capacity(TRACE_LOG_ROWS);
    for round in 0..TRACE_LOG_ROWS {
        let coeffs: Vec<ExtField> = vs
            .prover_messages_vec(ZEROCHECK_ROUND_DEGREE + 1)
            .map_err(|_| VerifyW11Error::MalformedProof("truncated zerocheck round"))?;
        let g0 = coeffs[0];
        let g1: ExtField = coeffs.iter().copied().sum();
        if g0 + g1 != claimed_sum {
            return Err(VerifyW11Error::ZerocheckRoundFailed(round));
        }
        let r_i: ExtField = vs.verifier_message();
        r_row.push(r_i);
        claimed_sum = eval_univariate(&coeffs, r_i);
    }

    // Receive `2 * C = 64` claimed column evaluations at `r_row`: `v_cur[0..32]` and `v_nxt[0..32]`
    let v_cur_vec: Vec<ExtField> = vs
        .prover_messages_vec(TRACE_COLS)
        .map_err(|_| VerifyW11Error::MalformedProof("truncated v_cur evals"))?;
    let v_nxt_vec: Vec<ExtField> = vs
        .prover_messages_vec(TRACE_COLS)
        .map_err(|_| VerifyW11Error::MalformedProof("truncated v_nxt evals"))?;
    let v_cur: [ExtField; TRACE_COLS] = v_cur_vec.as_slice().try_into().unwrap();
    let v_nxt: [ExtField; TRACE_COLS] = v_nxt_vec.as_slice().try_into().unwrap();

    // Check `eq(tau, r_row) * combined_gates(v_cur, v_nxt, Q(r_row), PI) == claimed_sum`
    let one = ExtField::from_gl_u64(1);
    let eq_tau_r = tau.iter().zip(&r_row).fold(one, |acc, (&t, &r)| {
        acc * (t * r + (one - t) * (one - r))
    });
    let eq_r_table = eq_weights(&r_row);
    let prep = PreprocessedCols::build();
    let q_at_r = prep.eval_at_ext(&eq_r_table);
    let gate_val = eval_combined_gates(&v_cur, &v_nxt, &q_at_r, &pi_parsed, &alpha_pows);
    if eq_tau_r * gate_val != claimed_sum {
        return Err(VerifyW11Error::ZerocheckFinalCheckFailed);
    }

    // ------------------------------------------------------------------
    // Phase 2: Column Batching + Cyclic Shift Sumcheck (`m = 8` rounds, degree `2`)
    // ------------------------------------------------------------------
    let r_col: Vec<ExtField> = vs.verifier_message_vec(TRACE_LOG_COLS);
    let eval_cur = multilinear_extend(&v_cur, &r_col);
    let mut shift_sum = multilinear_extend(&v_nxt, &r_col);

    let mut r_shift = Vec::with_capacity(TRACE_LOG_ROWS);
    for round in 0..TRACE_LOG_ROWS {
        let coeffs: Vec<ExtField> = vs
            .prover_messages_vec(3) // degree 2 polynomial: c0 + c1*X + c2*X^2
            .map_err(|_| VerifyW11Error::MalformedProof("truncated shift sumcheck round"))?;
        let g0 = coeffs[0];
        let g1 = coeffs[0] + coeffs[1] + coeffs[2];
        if g0 + g1 != shift_sum {
            return Err(VerifyW11Error::ShiftSumcheckRoundFailed(round));
        }
        let r_i: ExtField = vs.verifier_message();
        r_shift.push(r_i);
        shift_sum = eval_univariate(&coeffs, r_i);
    }

    let eq_s = eval_eq_shift(&r_row, &r_shift);
    let eq_s_inv = eq_s.inverse().ok_or(VerifyW11Error::ShiftDegenerate)?;
    let eval_shift = shift_sum * eq_s_inv;

    // ------------------------------------------------------------------
    // Phase 3: Batch-Open `[r_col, r_row]` and `[r_col, r_shift]` via UNCHANGED whir-verifier-core
    // ------------------------------------------------------------------
    let mut pt_cur = Vec::with_capacity(TRACE_LOG_COLS + TRACE_LOG_ROWS);
    pt_cur.extend_from_slice(&r_col);
    pt_cur.extend_from_slice(&r_row);

    let mut pt_shift = Vec::with_capacity(TRACE_LOG_COLS + TRACE_LOG_ROWS);
    pt_shift.extend_from_slice(&r_col);
    pt_shift.extend_from_slice(&r_shift);

    let mle_cur = MultilinearExtension::new(pt_cur);
    let mle_shift = MultilinearExtension::new(pt_shift);
    let forms: [&dyn LinearForm<ExtField>; 2] = [&mle_cur, &mle_shift];
    let evals = [eval_cur, eval_shift];

    whir_cfg
        .verify_with_keccak(&mut vs, commitment, &forms, &evals, keccak)
        .map_err(|_| VerifyW11Error::WhirVerifyFailed)?;
    vs.check_eof()
        .map_err(|_| VerifyW11Error::TrailingProofBytes)?;

    Ok(VerifiedTlStateReceipt {
        circuit_id: W11_CIRCUIT_ID.to_owned(),
        mode: if zk {
            "ZeroKnowledge".to_owned()
        } else {
            "Standard".to_owned()
        },
        witness_size: WITNESS_SIZE,
        vk_hash_hex: hex::encode(computed_vk),
        witness_commitment_root_hex: hex::encode(witness_commitment_root),
        proof_hash_hex: hex::encode(proof_hash),
        statement_hash_hex: public_inputs.statement_hash_hex.clone(),
        prev_state_root_hex: public_inputs.prev_state_root_hex.clone(),
        next_state_root_hex: public_inputs.next_state_root_hex.clone(),
        nullifier_root_in_hex: public_inputs.nullifier_root_in_hex.clone(),
        nullifier_root_out_hex: public_inputs.nullifier_root_out_hex.clone(),
        exit_acc_in_hex: public_inputs.exit_acc_in_hex.clone(),
        exit_acc_out_hex: public_inputs.exit_acc_out_hex.clone(),
        tx_order_root_hex: public_inputs.tx_order_root_hex.clone(),
        authorized_exit_id_hex: public_inputs.authorized_exit_id_hex.clone(),
        authorized_near_dest_hash_hex: public_inputs.authorized_near_dest_hash_hex.clone(),
        authorized_exit_amount: public_inputs.authorized_exit_amount,
        next_epoch: public_inputs.next_epoch,
        statement_scope: "bounded_tl_state_transition_k2_a4_poseidon2_v1_not_full_tl_consensus"
            .to_owned(),
        full_tl_consensus_verified: false,
        derived_config_audit: whir_cfg.audit_snapshot(),
    })
}

pub fn verify_tl_state_proof(
    policy: &TlStateCircuitPolicy,
    expected_vk_hash: &[u8; 32],
    public_inputs: &TlStatePublicInputs,
    proof_bytes: &[u8],
) -> Result<VerifiedTlStateReceipt, VerifyW11Error> {
    verify_tl_state_proof_with_keccak(
        policy,
        expected_vk_hash,
        public_inputs,
        proof_bytes,
        native_keccak256,
    )
}
