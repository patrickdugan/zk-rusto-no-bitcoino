//! Verifier-only TradeLayer Slot 0x01 Keccak-WHIR library (`Johnson`, 128-bit, Goldilocks
//! `Field64` embedded in `Field64_3`, `Mode::Standard` and `Mode::ZeroKnowledge`).
//!
//! Pinned to `QproofVM SAD-04 @ 57277c397c2ad71971cdeac9e190f804ff9812f3` and
//! `worldfnd/whir @ 933192ec2f24bff41a6fd7712e367e98137c324a`.
//!
//! Zero prover code, zero CLI, zero threading, zero RNG, zero panics on untrusted proof bytes,
//! and pluggable `Keccak256Fn` / `Sha256Fn` host hooks for native NEAR WASM precompiles.

#![forbid(unsafe_code)]
#![allow(clippy::manual_is_multiple_of, clippy::chunks_exact_to_as_chunks)]

pub mod btc_light_client;
pub mod withdrawal;

use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use whir_verifier_core::{
    algebra::{
        embedding::Basefield,
        fields::{Field64, Field64_3, GOLDILOCKS_MODULUS},
        linear_form::{Covector, LinearForm, MultilinearExtension},
    },
    hash::{native_keccak256, Keccak256Fn, KECCAK},
    transcript::{DomainSeparator, Encoding, Proof, VerifierState},
    whir::params::DerivedConfigAudit,
    DecodingRegime, Mode, Params, ProtocolConfig, RateSchedule,
};

pub const SLOT01_VERSION: u8 = 0x01;
pub const SLOT01_ID: u8 = 0x01;
pub const SLOT01_POLICY_VERSION: u8 = 0x01;
pub const SLOT01_SECURITY_BITS: u32 = 128;
pub const SLOT01_DEFAULT_POW_BITS: u32 = 20;
pub const SLOT01_DEFAULT_RATE: u32 = 4;
pub const SLOT01_FOLDS: [usize; 2] = [4, 4];
pub const SLOT01_PROOF_MAGIC: [u8; 4] = *b"TLW1";
pub const SLOT01_CANONICAL_PUBLIC_INPUTS_LEN: usize = 134;
pub const SLOT01_FIELD_BYTES: usize = 24;
pub const GOLDILOCKS_HALF_MODULUS: u64 = (GOLDILOCKS_MODULUS - 1) / 2;

pub const STANDARD_COMMITMENT_ROOT_OFFSET: usize = 0;
pub const ZK_COMMITMENT_ROOT_OFFSET: usize = 80;

const POLICY_VK_HASH_DOMAIN: &[u8] = b"TL_SLOT01_POLICY_V1";
const LINEAR_FORM_HASH_DOMAIN: &[u8] = b"TL_SLOT01_LINEAR_FORM_V1";
const PAYOUT_COMMIT_DOMAIN: &[u8] = b"TL-SLOT01-PAYOUTS-V1\0";
const SEEDED_COVECTOR_DOMAIN: &[u8] = b"TL-SLOT01-COVECTOR-V1\0";
const TRANSCRIPT_SESSION_TAG: &str = "tradelayer/slot01/keccak-whir-johnson/v1";

pub type BaseField = Field64;
pub type ExtField = Field64_3;
pub type Slot01Embedding = Basefield<ExtField>;
pub type Slot01WhirConfig = ProtocolConfig<Slot01Embedding>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Slot01Error {
    #[error("invalid protocol version: expected 0x01, got 0x{0:02x}")]
    InvalidVersion(u8),

    #[error("invalid slot_id: expected 0x01, got 0x{0:02x}")]
    InvalidSlotId(u8),

    #[error("invalid policy version: expected 0x01, got 0x{0:02x}")]
    InvalidPolicyVersion(u8),

    #[error("invalid chain_id: must be exactly 4 ASCII graphic bytes")]
    InvalidChainId,

    #[error("invalid hex for {field}: {reason}")]
    InvalidHex { field: &'static str, reason: String },

    #[error("invalid witness size {0}: must be a power of two >= 16")]
    InvalidWitnessSize(usize),

    #[error("non-canonical Goldilocks field element: {0} >= modulus")]
    NonCanonicalFieldElement(u64),

    #[error("invalid serialized Field64_3 element")]
    InvalidFieldElementEncoding,

    #[error("linear form dimension mismatch: expected {expected}, got {got}")]
    LinearFormDimensionMismatch { expected: usize, got: usize },

    #[error("linear_form_hash mismatch: expected {expected}, computed {computed}")]
    LinearFormHashMismatch { expected: String, computed: String },

    #[error("pinned_commitment_root mismatch: expected {expected}, got {got}")]
    CommitmentRootMismatch { expected: String, got: String },

    #[error("invalid predicate configuration: {0}")]
    InvalidPredicate(String),

    #[error("predicate check failed: {0}")]
    PredicateViolation(String),

    #[error("policy invariant violation: {0}")]
    InvalidPolicy(String),

    #[error("invalid payout entry: {0}")]
    InvalidPayout(&'static str),

    #[error("payout commitment mismatch: computed {computed}, provided {provided}")]
    PayoutCommitmentMismatch { computed: String, provided: String },

    #[error("vk_hash mismatch: expected {expected}, computed {computed}")]
    VkHashMismatch { expected: String, computed: String },

    #[error("proof hash mismatch: expected {expected}, computed {computed}")]
    ProofHashMismatch { expected: String, computed: String },

    #[error("missing required field: {0}")]
    MissingField(&'static str),

    #[error("WHIR parameter derivation failed: {0}")]
    WhirDerive(String),

    #[error("malformed proof envelope: {0}")]
    MalformedProof(&'static str),

    #[error("trailing unconsumed proof bytes")]
    TrailingProofBytes,

    #[error("WHIR verification failed")]
    VerificationFailed,

    #[error("serialization error: {0}")]
    Serialization(String),
}

pub fn u64_to_base_field(v: u64) -> Result<BaseField, Slot01Error> {
    if v >= GOLDILOCKS_MODULUS {
        return Err(Slot01Error::NonCanonicalFieldElement(v));
    }
    Ok(BaseField::new(v))
}

pub fn limbs_to_ext_field(limbs: [u64; 3]) -> Result<ExtField, Slot01Error> {
    let f0 = u64_to_base_field(limbs[0])?;
    let f1 = u64_to_base_field(limbs[1])?;
    let f2 = u64_to_base_field(limbs[2])?;
    ExtField::from_base_prime_field_elems([f0, f1, f2])
        .ok_or(Slot01Error::InvalidFieldElementEncoding)
}

pub fn ext_field_to_limbs(value: &ExtField) -> [u64; 3] {
    let mut out = [0u64; 3];
    for (dst, base) in out.iter_mut().zip(value.to_base_prime_field_elements()) {
        *dst = base.into_bigint().0[0];
    }
    out
}

pub fn encode_ext_field(value: &ExtField) -> [u8; SLOT01_FIELD_BYTES] {
    let mut buf = Vec::with_capacity(SLOT01_FIELD_BYTES);
    value
        .serialize_compressed(&mut buf)
        .expect("writing 24 bytes to Vec cannot fail");
    let mut out = [0u8; SLOT01_FIELD_BYTES];
    out.copy_from_slice(&buf);
    out
}

pub fn decode_ext_field(bytes: &[u8]) -> Result<ExtField, Slot01Error> {
    if bytes.len() != SLOT01_FIELD_BYTES {
        return Err(Slot01Error::InvalidFieldElementEncoding);
    }
    ExtField::deserialize_compressed(bytes).map_err(|_| Slot01Error::InvalidFieldElementEncoding)
}

pub fn goldilocks_to_signed_i64(c0: u64) -> Result<i64, Slot01Error> {
    if c0 >= GOLDILOCKS_MODULUS {
        return Err(Slot01Error::NonCanonicalFieldElement(c0));
    }
    if c0 <= GOLDILOCKS_HALF_MODULUS {
        Ok(c0 as i64)
    } else {
        let neg_mag = GOLDILOCKS_MODULUS - c0;
        Ok(-(neg_mag as i64))
    }
}

pub fn decode_hex_32(field: &'static str, s: &str) -> Result<[u8; 32], Slot01Error> {
    let trimmed = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    let raw = hex::decode(trimmed).map_err(|e| Slot01Error::InvalidHex {
        field,
        reason: e.to_string(),
    })?;
    if raw.len() != 32 {
        return Err(Slot01Error::InvalidHex {
            field,
            reason: format!("expected 32 bytes (64 hex chars), got {} bytes", raw.len()),
        });
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

pub fn decode_hex_24(field: &'static str, s: &str) -> Result<[u8; 24], Slot01Error> {
    let trimmed = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    let raw = hex::decode(trimmed).map_err(|e| Slot01Error::InvalidHex {
        field,
        reason: e.to_string(),
    })?;
    if raw.len() != 24 {
        return Err(Slot01Error::InvalidHex {
            field,
            reason: format!("expected 24 bytes (48 hex chars), got {} bytes", raw.len()),
        });
    }
    let mut arr = [0u8; 24];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Slot01Predicate {
    ExactBaseField { target: u64 },
    SignedBaseFieldRange { min_i64: i64, max_i64: i64 },
}

impl Slot01Predicate {
    pub fn validate(&self) -> Result<(), Slot01Error> {
        match *self {
            Self::ExactBaseField { target } => {
                if target >= GOLDILOCKS_MODULUS {
                    return Err(Slot01Error::InvalidPredicate(format!(
                        "ExactBaseField target {target} >= Goldilocks modulus"
                    )));
                }
                Ok(())
            }
            Self::SignedBaseFieldRange { min_i64, max_i64 } => {
                if min_i64 > max_i64 {
                    return Err(Slot01Error::InvalidPredicate(format!(
                        "SignedBaseFieldRange min_i64 ({min_i64}) > max_i64 ({max_i64})"
                    )));
                }
                Ok(())
            }
        }
    }

    pub fn canonical_encode(&self, out: &mut Vec<u8>) -> Result<(), Slot01Error> {
        self.validate()?;
        match *self {
            Self::ExactBaseField { target } => {
                out.push(0x01);
                out.extend_from_slice(&target.to_be_bytes());
            }
            Self::SignedBaseFieldRange { min_i64, max_i64 } => {
                out.push(0x02);
                out.extend_from_slice(&min_i64.to_be_bytes());
                out.extend_from_slice(&max_i64.to_be_bytes());
            }
        }
        Ok(())
    }

    pub fn check(&self, claimed_eval: &ExtField) -> Result<(), Slot01Error> {
        self.validate()?;
        let [c0, c1, c2] = ext_field_to_limbs(claimed_eval);
        if c1 != 0 || c2 != 0 {
            return Err(Slot01Error::PredicateViolation(format!(
                "claimed_eval is not in base field: non-zero extension limbs c1={c1}, c2={c2}"
            )));
        }
        match *self {
            Self::ExactBaseField { target } => {
                if c0 != target {
                    return Err(Slot01Error::PredicateViolation(format!(
                        "ExactBaseField mismatch: expected {target}, got {c0}"
                    )));
                }
                Ok(())
            }
            Self::SignedBaseFieldRange { min_i64, max_i64 } => {
                let signed = goldilocks_to_signed_i64(c0)?;
                if signed < min_i64 || signed > max_i64 {
                    return Err(Slot01Error::PredicateViolation(format!(
                        "SignedBaseFieldRange violation: signed value {signed} outside [{min_i64}, {max_i64}]"
                    )));
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Slot01Config {
    pub witness_size: usize,
    #[serde(default = "default_pow_bits")]
    pub pow_bits: u32,
    #[serde(default = "default_rate")]
    pub starting_rate: u32,
    #[serde(default)]
    pub zk: bool,
}

const fn default_pow_bits() -> u32 {
    SLOT01_DEFAULT_POW_BITS
}

const fn default_rate() -> u32 {
    SLOT01_DEFAULT_RATE
}

impl Slot01Config {
    pub fn new(witness_size: usize, zk: bool) -> Self {
        Self {
            witness_size,
            pow_bits: SLOT01_DEFAULT_POW_BITS,
            starting_rate: SLOT01_DEFAULT_RATE,
            zk,
        }
    }

    pub fn mode(&self) -> Mode {
        if self.zk {
            Mode::ZeroKnowledge
        } else {
            Mode::Standard
        }
    }

    pub fn derive_whir_config(&self) -> Result<Slot01WhirConfig, Slot01Error> {
        if !self.witness_size.is_power_of_two() || self.witness_size < 16 {
            return Err(Slot01Error::InvalidWitnessSize(self.witness_size));
        }
        if self.starting_rate == 0 {
            return Err(Slot01Error::WhirDerive("starting_rate must be >= 1".into()));
        }
        let params = Params {
            mode: self.mode(),
            regime: DecodingRegime::Johnson,
            bits: SLOT01_SECURITY_BITS,
            pow: self.pow_bits,
            hash: KECCAK,
            size: self.witness_size,
            rate: self.starting_rate,
            folds: SLOT01_FOLDS,
            schedule: RateSchedule::Stepping,
        };
        Slot01WhirConfig::derive(params).map_err(|e| Slot01Error::WhirDerive(e.to_string()))
    }
}

pub fn encode_whir_config_cbor(whir_config: &Slot01WhirConfig) -> Result<Vec<u8>, Slot01Error> {
    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(whir_config, &mut cbor_bytes)
        .map_err(|e| Slot01Error::Serialization(e.to_string()))?;
    Ok(cbor_bytes)
}

pub fn decode_and_validate_whir_config(
    whir_config_bytes: &[u8],
) -> Result<(Slot01Config, Slot01WhirConfig), Slot01Error> {
    let whir_cfg: Slot01WhirConfig = ciborium::from_reader(whir_config_bytes)
        .map_err(|e| Slot01Error::InvalidPolicy(format!("invalid whir_config CBOR: {e}")))?;
    let p = whir_cfg.params();
    if p.hash != KECCAK {
        return Err(Slot01Error::InvalidPolicy(
            "WHIR hash primitive must be Keccak".into(),
        ));
    }
    if p.regime != DecodingRegime::Johnson {
        return Err(Slot01Error::InvalidPolicy(
            "WHIR decoding regime must be Johnson".into(),
        ));
    }
    if p.bits != SLOT01_SECURITY_BITS {
        return Err(Slot01Error::InvalidPolicy(format!(
            "WHIR security bits must be {}, got {}",
            SLOT01_SECURITY_BITS, p.bits
        )));
    }
    if p.folds != SLOT01_FOLDS {
        return Err(Slot01Error::InvalidPolicy(format!(
            "WHIR folds must be {:?}, got {:?}",
            SLOT01_FOLDS, p.folds
        )));
    }
    if p.schedule != RateSchedule::Stepping {
        return Err(Slot01Error::InvalidPolicy(
            "WHIR rate schedule must be Stepping".into(),
        ));
    }
    if !p.size.is_power_of_two() || p.size < 16 {
        return Err(Slot01Error::InvalidWitnessSize(p.size));
    }
    if p.rate == 0 {
        return Err(Slot01Error::InvalidPolicy(
            "WHIR starting rate must be >= 1".into(),
        ));
    }
    let canonical = encode_whir_config_cbor(&whir_cfg)?;
    if canonical != whir_config_bytes {
        return Err(Slot01Error::InvalidPolicy(
            "non-canonical whir_config_bytes encoding".into(),
        ));
    }
    let cfg = Slot01Config {
        witness_size: p.size,
        pow_bits: p.pow,
        starting_rate: p.rate,
        zk: p.mode.is_zk(),
    };
    Ok((cfg, whir_cfg))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot01Policy {
    pub policy_version: u8,
    pub whir_config_bytes: Vec<u8>,
    pub pinned_commitment_root: [u8; 32],
    pub linear_form_hash: [u8; 32],
    pub predicate: Slot01Predicate,
}

impl Slot01Policy {
    pub fn canonical_encode(&self) -> Result<Vec<u8>, Slot01Error> {
        if self.policy_version != SLOT01_POLICY_VERSION {
            return Err(Slot01Error::InvalidPolicyVersion(self.policy_version));
        }
        let _ = decode_and_validate_whir_config(&self.whir_config_bytes)?;
        let cfg_len = u32::try_from(self.whir_config_bytes.len())
            .map_err(|_| Slot01Error::InvalidPolicy("whir_config_bytes exceeds u32::MAX".into()))?;
        let mut out = Vec::with_capacity(1 + 4 + self.whir_config_bytes.len() + 32 + 32 + 17);
        out.push(self.policy_version);
        out.extend_from_slice(&cfg_len.to_be_bytes());
        out.extend_from_slice(&self.whir_config_bytes);
        out.extend_from_slice(&self.pinned_commitment_root);
        out.extend_from_slice(&self.linear_form_hash);
        self.predicate.canonical_encode(&mut out)?;
        Ok(out)
    }

    pub fn compute_vk_hash_with_keccak(&self, keccak: Keccak256Fn) -> Result<[u8; 32], Slot01Error> {
        let encoded = self.canonical_encode()?;
        let mut pre = Vec::with_capacity(POLICY_VK_HASH_DOMAIN.len() + encoded.len());
        pre.extend_from_slice(POLICY_VK_HASH_DOMAIN);
        pre.extend_from_slice(&encoded);
        Ok(keccak(&pre))
    }

    pub fn compute_vk_hash(&self) -> Result<[u8; 32], Slot01Error> {
        self.compute_vk_hash_with_keccak(native_keccak256)
    }

    pub fn resolve_whir_config(&self) -> Result<(Slot01Config, Slot01WhirConfig), Slot01Error> {
        if self.policy_version != SLOT01_POLICY_VERSION {
            return Err(Slot01Error::InvalidPolicyVersion(self.policy_version));
        }
        self.predicate.validate()?;
        decode_and_validate_whir_config(&self.whir_config_bytes)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyJson {
    pub policy_version: u8,
    pub mode: String,
    pub hash_primitive: String,
    pub decoding_regime: String,
    pub security_bits: u32,
    pub witness_size: usize,
    pub pow_bits: u32,
    pub starting_rate: u32,
    pub folds: [usize; 2],
    pub whir_config_cbor_hex: String,
    pub pinned_commitment_root: String,
    pub linear_form_hash: String,
    pub predicate: Slot01Predicate,
    pub vk_hash: String,
}

impl PolicyJson {
    pub fn to_policy_with_keccak(
        &self,
        keccak: Keccak256Fn,
    ) -> Result<(Slot01Policy, [u8; 32]), Slot01Error> {
        if self.policy_version != SLOT01_POLICY_VERSION {
            return Err(Slot01Error::InvalidPolicyVersion(self.policy_version));
        }
        let whir_config_bytes = hex::decode(
            self.whir_config_cbor_hex
                .trim()
                .strip_prefix("0x")
                .unwrap_or(self.whir_config_cbor_hex.trim()),
        )
        .map_err(|e| Slot01Error::InvalidHex {
            field: "whir_config_cbor_hex",
            reason: e.to_string(),
        })?;
        let (cfg, _) = decode_and_validate_whir_config(&whir_config_bytes)?;
        let expected_mode = if cfg.zk { "ZeroKnowledge" } else { "Standard" };
        if self.mode != expected_mode {
            return Err(Slot01Error::InvalidPolicy(format!(
                "policy mode mismatch: json={}, config={expected_mode}",
                self.mode
            )));
        }
        if self.hash_primitive != "Keccak" {
            return Err(Slot01Error::InvalidPolicy(
                "policy hash_primitive must be Keccak".into(),
            ));
        }
        if self.decoding_regime != "Johnson" {
            return Err(Slot01Error::InvalidPolicy(
                "policy decoding_regime must be Johnson".into(),
            ));
        }
        if self.security_bits != SLOT01_SECURITY_BITS {
            return Err(Slot01Error::InvalidPolicy(
                "policy security_bits must be 128".into(),
            ));
        }
        if self.witness_size != cfg.witness_size
            || self.pow_bits != cfg.pow_bits
            || self.starting_rate != cfg.starting_rate
            || self.folds != SLOT01_FOLDS
        {
            return Err(Slot01Error::InvalidPolicy(
                "policy summary fields disagree with whir_config_cbor_hex".into(),
            ));
        }
        let pinned_commitment_root =
            decode_hex_32("pinned_commitment_root", &self.pinned_commitment_root)?;
        let linear_form_hash = decode_hex_32("linear_form_hash", &self.linear_form_hash)?;
        self.predicate.validate()?;

        let policy = Slot01Policy {
            policy_version: self.policy_version,
            whir_config_bytes,
            pinned_commitment_root,
            linear_form_hash,
            predicate: self.predicate.clone(),
        };
        let computed_vk = policy.compute_vk_hash_with_keccak(keccak)?;
        let claimed_vk = decode_hex_32("policy.vk_hash", &self.vk_hash)?;
        if computed_vk != claimed_vk {
            return Err(Slot01Error::VkHashMismatch {
                expected: hex::encode(claimed_vk),
                computed: hex::encode(computed_vk),
            });
        }
        Ok((policy, computed_vk))
    }

    pub fn to_policy(&self) -> Result<(Slot01Policy, [u8; 32]), Slot01Error> {
        self.to_policy_with_keccak(native_keccak256)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutEntry {
    pub address: String,
    pub property_id: u32,
    pub amount: u64,
}

pub fn compute_payout_commitment_with_keccak(
    payouts: &[PayoutEntry],
    keccak: Keccak256Fn,
) -> Result<[u8; 32], Slot01Error> {
    if payouts.is_empty() {
        return Err(Slot01Error::InvalidPayout("payout list must not be empty"));
    }
    let mut sorted: Vec<&PayoutEntry> = payouts.iter().collect();
    for p in &sorted {
        if p.address.is_empty() {
            return Err(Slot01Error::InvalidPayout("empty recipient address"));
        }
        if p.amount == 0 {
            return Err(Slot01Error::InvalidPayout("payout amount must be > 0"));
        }
    }
    sorted.sort_by(|a, b| {
        a.address
            .as_bytes()
            .cmp(b.address.as_bytes())
            .then_with(|| a.property_id.cmp(&b.property_id))
            .then_with(|| a.amount.cmp(&b.amount))
    });

    let mut buf = Vec::with_capacity(PAYOUT_COMMIT_DOMAIN.len() + 4 + sorted.len() * 64);
    buf.extend_from_slice(PAYOUT_COMMIT_DOMAIN);
    buf.extend_from_slice(&(sorted.len() as u32).to_be_bytes());
    for p in sorted {
        let addr_bytes = p.address.as_bytes();
        buf.extend_from_slice(&(addr_bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(addr_bytes);
        buf.extend_from_slice(&p.property_id.to_be_bytes());
        buf.extend_from_slice(&p.amount.to_be_bytes());
    }
    Ok(keccak(&buf))
}

pub fn compute_payout_commitment(payouts: &[PayoutEntry]) -> Result<[u8; 32], Slot01Error> {
    compute_payout_commitment_with_keccak(payouts, native_keccak256)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot01PublicInputs {
    pub version: u8,
    pub slot_id: u8,
    pub chain_id: [u8; 4],
    pub vault_id: [u8; 32],
    pub nonce: u64,
    pub vk_hash: [u8; 32],
    pub payout_commitment: [u8; 32],
    pub claimed_eval: ExtField,
}

impl Slot01PublicInputs {
    pub fn to_canonical_bytes(
        &self,
    ) -> Result<[u8; SLOT01_CANONICAL_PUBLIC_INPUTS_LEN], Slot01Error> {
        if self.version != SLOT01_VERSION {
            return Err(Slot01Error::InvalidVersion(self.version));
        }
        if self.slot_id != SLOT01_ID {
            return Err(Slot01Error::InvalidSlotId(self.slot_id));
        }
        let mut out = [0u8; SLOT01_CANONICAL_PUBLIC_INPUTS_LEN];
        out[0] = self.version;
        out[1] = self.slot_id;
        out[2..6].copy_from_slice(&self.chain_id);
        out[6..38].copy_from_slice(&self.vault_id);
        out[38..46].copy_from_slice(&self.nonce.to_be_bytes());
        out[46..78].copy_from_slice(&self.vk_hash);
        out[78..110].copy_from_slice(&self.payout_commitment);
        out[110..134].copy_from_slice(&encode_ext_field(&self.claimed_eval));
        Ok(out)
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Slot01Error> {
        if bytes.len() != SLOT01_CANONICAL_PUBLIC_INPUTS_LEN {
            return Err(Slot01Error::MalformedProof(
                "public inputs canonical byte length must be 134",
            ));
        }
        let version = bytes[0];
        if version != SLOT01_VERSION {
            return Err(Slot01Error::InvalidVersion(version));
        }
        let slot_id = bytes[1];
        if slot_id != SLOT01_ID {
            return Err(Slot01Error::InvalidSlotId(slot_id));
        }
        let mut chain_id = [0u8; 4];
        chain_id.copy_from_slice(&bytes[2..6]);
        let mut vault_id = [0u8; 32];
        vault_id.copy_from_slice(&bytes[6..38]);
        let nonce = u64::from_be_bytes(bytes[38..46].try_into().unwrap());
        let mut vk_hash = [0u8; 32];
        vk_hash.copy_from_slice(&bytes[46..78]);
        let mut payout_commitment = [0u8; 32];
        payout_commitment.copy_from_slice(&bytes[78..110]);
        let claimed_eval = decode_ext_field(&bytes[110..134])?;
        Ok(Self {
            version,
            slot_id,
            chain_id,
            vault_id,
            nonce,
            vk_hash,
            payout_commitment,
            claimed_eval,
        })
    }
}

struct CanonicalPublicInputsInstance([u8; SLOT01_CANONICAL_PUBLIC_INPUTS_LEN]);

impl Encoding for CanonicalPublicInputsInstance {
    type Encoded = [u8; SLOT01_CANONICAL_PUBLIC_INPUTS_LEN];
    fn encode(&self) -> Self::Encoded {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FieldElemJson {
    Base(u64),
    Limbs([u64; 3]),
    Hex(String),
}

impl FieldElemJson {
    pub fn to_ext_field(&self) -> Result<ExtField, Slot01Error> {
        match self {
            Self::Base(v) => limbs_to_ext_field([*v, 0, 0]),
            Self::Limbs(limbs) => limbs_to_ext_field(*limbs),
            Self::Hex(s) => {
                let bytes = decode_hex_24("field_element", s)?;
                decode_ext_field(&bytes)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LinearFormSpec {
    Covector {
        weights: Vec<FieldElemJson>,
    },
    Multilinear {
        point: Vec<FieldElemJson>,
    },
    SeededCovector {
        seed_hex: String,
        size: usize,
        #[serde(default)]
        base_field_only: bool,
    },
}

pub enum CompiledLinearForm {
    Covector(Covector<ExtField>),
    Multilinear(MultilinearExtension<ExtField>),
}

impl CompiledLinearForm {
    pub fn as_linear_form(&self) -> &dyn LinearForm<ExtField> {
        match self {
            Self::Covector(c) => c,
            Self::Multilinear(m) => m,
        }
    }
}

impl LinearFormSpec {
    pub fn to_query_vector_with_keccak(
        &self,
        witness_size: usize,
        keccak: Keccak256Fn,
    ) -> Result<Vec<ExtField>, Slot01Error> {
        if !witness_size.is_power_of_two() || witness_size < 16 {
            return Err(Slot01Error::InvalidWitnessSize(witness_size));
        }
        let num_vars = witness_size.trailing_zeros() as usize;
        match self {
            Self::Covector { weights } => {
                if weights.len() != witness_size {
                    return Err(Slot01Error::LinearFormDimensionMismatch {
                        expected: witness_size,
                        got: weights.len(),
                    });
                }
                let mut vec = Vec::with_capacity(witness_size);
                for w in weights {
                    vec.push(w.to_ext_field()?);
                }
                Ok(vec)
            }
            Self::Multilinear { point } => {
                if point.len() != num_vars {
                    return Err(Slot01Error::LinearFormDimensionMismatch {
                        expected: num_vars,
                        got: point.len(),
                    });
                }
                let mut pts = Vec::with_capacity(num_vars);
                for p in point {
                    pts.push(p.to_ext_field()?);
                }
                let mle = MultilinearExtension::new(pts);
                let mut weights = vec![ExtField::ZERO; witness_size];
                mle.accumulate(&mut weights, ExtField::ONE);
                Ok(weights)
            }
            Self::SeededCovector {
                seed_hex,
                size,
                base_field_only,
            } => {
                if *size != witness_size {
                    return Err(Slot01Error::LinearFormDimensionMismatch {
                        expected: witness_size,
                        got: *size,
                    });
                }
                let seed = decode_hex_32("linear_form.seed_hex", seed_hex)?;
                let mut vec = Vec::with_capacity(witness_size);
                let mut pre = [0u8; SEEDED_COVECTOR_DOMAIN.len() + 32 + 8];
                pre[..SEEDED_COVECTOR_DOMAIN.len()].copy_from_slice(SEEDED_COVECTOR_DOMAIN);
                pre[SEEDED_COVECTOR_DOMAIN.len()..SEEDED_COVECTOR_DOMAIN.len() + 32]
                    .copy_from_slice(&seed);
                for idx in 0..witness_size {
                    pre[SEEDED_COVECTOR_DOMAIN.len() + 32..]
                        .copy_from_slice(&(idx as u64).to_be_bytes());
                    let digest = keccak(&pre);
                    let c0 = u64::from_le_bytes(digest[0..8].try_into().unwrap())
                        % GOLDILOCKS_MODULUS;
                    let (c1, c2) = if *base_field_only {
                        (0u64, 0u64)
                    } else {
                        (
                            u64::from_le_bytes(digest[8..16].try_into().unwrap())
                                % GOLDILOCKS_MODULUS,
                            u64::from_le_bytes(digest[16..24].try_into().unwrap())
                                % GOLDILOCKS_MODULUS,
                        )
                    };
                    vec.push(limbs_to_ext_field([c0, c1, c2])?);
                }
                Ok(vec)
            }
        }
    }

    pub fn compute_linear_form_hash_with_keccak(
        &self,
        witness_size: usize,
        keccak: Keccak256Fn,
    ) -> Result<[u8; 32], Slot01Error> {
        let vec = self.to_query_vector_with_keccak(witness_size, keccak)?;
        Ok(hash_query_vector_with_keccak(&vec, keccak))
    }

    pub fn compile_with_keccak(
        &self,
        witness_size: usize,
        keccak: Keccak256Fn,
    ) -> Result<CompiledLinearForm, Slot01Error> {
        if !witness_size.is_power_of_two() || witness_size < 16 {
            return Err(Slot01Error::InvalidWitnessSize(witness_size));
        }
        let num_vars = witness_size.trailing_zeros() as usize;
        match self {
            Self::Multilinear { point } => {
                if point.len() != num_vars {
                    return Err(Slot01Error::LinearFormDimensionMismatch {
                        expected: num_vars,
                        got: point.len(),
                    });
                }
                let mut pts = Vec::with_capacity(num_vars);
                for p in point {
                    pts.push(p.to_ext_field()?);
                }
                Ok(CompiledLinearForm::Multilinear(MultilinearExtension::new(
                    pts,
                )))
            }
            _ => Ok(CompiledLinearForm::Covector(Covector::new(
                self.to_query_vector_with_keccak(witness_size, keccak)?,
            ))),
        }
    }
}

/// Compact binary representation of a Slot 0x01 linear form (for low-gas NEAR on-chain calls):
/// - Tag `0x01`: Base-field covector (`u32 BE count || count * 8B LE u64 limbs`)
/// - Tag `0x02`: Full extension covector (`u32 BE count || count * 24B canonical Field64_3`)
/// - Tag `0x03`: Succinct multilinear evaluation point (`u32 BE num_vars || num_vars * 24B Field64_3`)
pub fn encode_compact_linear_form(
    spec: &LinearFormSpec,
    witness_size: usize,
    keccak: Keccak256Fn,
) -> Result<Vec<u8>, Slot01Error> {
    match spec {
        LinearFormSpec::Multilinear { point } => {
            let num_vars = witness_size.trailing_zeros() as usize;
            if point.len() != num_vars {
                return Err(Slot01Error::LinearFormDimensionMismatch {
                    expected: num_vars,
                    got: point.len(),
                });
            }
            let mut out = Vec::with_capacity(1 + 4 + num_vars * 24);
            out.push(0x03);
            out.extend_from_slice(&(num_vars as u32).to_be_bytes());
            for p in point {
                let fe = p.to_ext_field()?;
                out.extend_from_slice(&encode_ext_field(&fe));
            }
            Ok(out)
        }
        _ => {
            let vec = spec.to_query_vector_with_keccak(witness_size, keccak)?;
            let all_base = vec.iter().all(|e| {
                let [_, c1, c2] = ext_field_to_limbs(e);
                c1 == 0 && c2 == 0
            });
            if all_base {
                let mut out = Vec::with_capacity(1 + 4 + vec.len() * 8);
                out.push(0x01);
                out.extend_from_slice(&(vec.len() as u32).to_be_bytes());
                for e in &vec {
                    let [c0, _, _] = ext_field_to_limbs(e);
                    out.extend_from_slice(&c0.to_le_bytes());
                }
                Ok(out)
            } else {
                let mut out = Vec::with_capacity(1 + 4 + vec.len() * 24);
                out.push(0x02);
                out.extend_from_slice(&(vec.len() as u32).to_be_bytes());
                for e in &vec {
                    out.extend_from_slice(&encode_ext_field(e));
                }
                Ok(out)
            }
        }
    }
}

pub fn decode_compact_linear_form(
    raw: &[u8],
    witness_size: usize,
) -> Result<(CompiledLinearForm, Vec<ExtField>), Slot01Error> {
    if !witness_size.is_power_of_two() || witness_size < 16 {
        return Err(Slot01Error::InvalidWitnessSize(witness_size));
    }
    if raw.len() < 5 {
        return Err(Slot01Error::MalformedProof("compact linear form < 5 bytes"));
    }
    let tag = raw[0];
    let count = u32::from_be_bytes(raw[1..5].try_into().unwrap()) as usize;
    let body = &raw[5..];
    match tag {
        0x01 => {
            if count != witness_size || body.len() != count.saturating_mul(8) {
                return Err(Slot01Error::LinearFormDimensionMismatch {
                    expected: witness_size,
                    got: count,
                });
            }
            let mut vec = Vec::with_capacity(count);
            for chunk in body.chunks_exact(8) {
                let c0 = u64::from_le_bytes(chunk.try_into().unwrap());
                vec.push(limbs_to_ext_field([c0, 0, 0])?);
            }
            Ok((CompiledLinearForm::Covector(Covector::new(vec.clone())), vec))
        }
        0x02 => {
            if count != witness_size || body.len() != count.saturating_mul(24) {
                return Err(Slot01Error::LinearFormDimensionMismatch {
                    expected: witness_size,
                    got: count,
                });
            }
            let mut vec = Vec::with_capacity(count);
            for chunk in body.chunks_exact(24) {
                vec.push(decode_ext_field(chunk)?);
            }
            Ok((CompiledLinearForm::Covector(Covector::new(vec.clone())), vec))
        }
        0x03 => {
            let num_vars = witness_size.trailing_zeros() as usize;
            if count != num_vars || body.len() != count.saturating_mul(24) {
                return Err(Slot01Error::LinearFormDimensionMismatch {
                    expected: num_vars,
                    got: count,
                });
            }
            let mut pts = Vec::with_capacity(count);
            for chunk in body.chunks_exact(24) {
                pts.push(decode_ext_field(chunk)?);
            }
            let mle = MultilinearExtension::new(pts);
            let mut query_vec = vec![ExtField::ZERO; witness_size];
            mle.accumulate(&mut query_vec, ExtField::ONE);
            Ok((CompiledLinearForm::Multilinear(mle), query_vec))
        }
        _ => Err(Slot01Error::MalformedProof("unknown compact linear form tag")),
    }
}

/// Decodes a previously-pinned compact linear form directly into `CompiledLinearForm` without
/// materializing the dense `witness_size` query vector for succinct `Multilinear` forms.
pub fn decode_compact_linear_form_compiled_only(
    raw: &[u8],
    witness_size: usize,
) -> Result<CompiledLinearForm, Slot01Error> {
    if !witness_size.is_power_of_two() || witness_size < 16 {
        return Err(Slot01Error::InvalidWitnessSize(witness_size));
    }
    if raw.len() < 5 {
        return Err(Slot01Error::MalformedProof("compact linear form < 5 bytes"));
    }
    let tag = raw[0];
    let count = u32::from_be_bytes(raw[1..5].try_into().unwrap()) as usize;
    let body = &raw[5..];
    match tag {
        0x01 => {
            if count != witness_size || body.len() != count.saturating_mul(8) {
                return Err(Slot01Error::LinearFormDimensionMismatch {
                    expected: witness_size,
                    got: count,
                });
            }
            let mut vec = Vec::with_capacity(count);
            for chunk in body.chunks_exact(8) {
                let c0 = u64::from_le_bytes(chunk.try_into().unwrap());
                vec.push(limbs_to_ext_field([c0, 0, 0])?);
            }
            Ok(CompiledLinearForm::Covector(Covector::new(vec)))
        }
        0x02 => {
            if count != witness_size || body.len() != count.saturating_mul(24) {
                return Err(Slot01Error::LinearFormDimensionMismatch {
                    expected: witness_size,
                    got: count,
                });
            }
            let mut vec = Vec::with_capacity(count);
            for chunk in body.chunks_exact(24) {
                vec.push(decode_ext_field(chunk)?);
            }
            Ok(CompiledLinearForm::Covector(Covector::new(vec)))
        }
        0x03 => {
            let num_vars = witness_size.trailing_zeros() as usize;
            if count != num_vars || body.len() != count.saturating_mul(24) {
                return Err(Slot01Error::LinearFormDimensionMismatch {
                    expected: num_vars,
                    got: count,
                });
            }
            let mut pts = Vec::with_capacity(count);
            for chunk in body.chunks_exact(24) {
                pts.push(decode_ext_field(chunk)?);
            }
            Ok(CompiledLinearForm::Multilinear(MultilinearExtension::new(
                pts,
            )))
        }
        _ => Err(Slot01Error::MalformedProof("unknown compact linear form tag")),
    }
}

pub fn hash_query_vector_with_keccak(query: &[ExtField], keccak: Keccak256Fn) -> [u8; 32] {
    let mut buf = Vec::with_capacity(LINEAR_FORM_HASH_DOMAIN.len() + 4 + query.len() * 24);
    buf.extend_from_slice(LINEAR_FORM_HASH_DOMAIN);
    buf.extend_from_slice(&(query.len() as u32).to_be_bytes());
    for elem in query {
        let [c0, c1, c2] = ext_field_to_limbs(elem);
        buf.extend_from_slice(&c0.to_be_bytes());
        buf.extend_from_slice(&c1.to_be_bytes());
        buf.extend_from_slice(&c2.to_be_bytes());
    }
    keccak(&buf)
}

pub fn hash_query_vector(query: &[ExtField]) -> [u8; 32] {
    hash_query_vector_with_keccak(query, native_keccak256)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicInputsJson {
    #[serde(default = "default_version")]
    pub version: u8,
    #[serde(default = "default_slot_id")]
    pub slot_id: u8,
    pub chain_id: String,
    pub vault_id: String,
    pub nonce: u64,
    #[serde(default)]
    pub vk_hash: Option<String>,
    #[serde(default)]
    pub payouts: Option<Vec<PayoutEntry>>,
    #[serde(default)]
    pub payout_commitment: Option<String>,
    #[serde(default)]
    pub claimed_eval: Option<FieldElemJson>,
}

const fn default_version() -> u8 {
    SLOT01_VERSION
}
const fn default_slot_id() -> u8 {
    SLOT01_ID
}

impl PublicInputsJson {
    pub fn parse_chain_id(&self) -> Result<[u8; 4], Slot01Error> {
        let bytes = self.chain_id.as_bytes();
        if bytes.len() != 4 || !bytes.iter().all(|b| b.is_ascii_graphic()) {
            return Err(Slot01Error::InvalidChainId);
        }
        let mut out = [0u8; 4];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    pub fn resolve_payout_commitment_with_keccak(
        &self,
        keccak: Keccak256Fn,
    ) -> Result<[u8; 32], Slot01Error> {
        match (&self.payouts, &self.payout_commitment) {
            (Some(payouts), Some(provided_hex)) => {
                let computed = compute_payout_commitment_with_keccak(payouts, keccak)?;
                let provided = decode_hex_32("payout_commitment", provided_hex)?;
                if computed != provided {
                    return Err(Slot01Error::PayoutCommitmentMismatch {
                        computed: hex::encode(computed),
                        provided: hex::encode(provided),
                    });
                }
                Ok(computed)
            }
            (Some(payouts), None) => compute_payout_commitment_with_keccak(payouts, keccak),
            (None, Some(provided_hex)) => decode_hex_32("payout_commitment", provided_hex),
            (None, None) => Err(Slot01Error::MissingField("payouts or payout_commitment")),
        }
    }

    pub fn to_public_inputs_with_keccak(
        &self,
        expected_vk: [u8; 32],
        keccak: Keccak256Fn,
    ) -> Result<Slot01PublicInputs, Slot01Error> {
        if self.version != SLOT01_VERSION {
            return Err(Slot01Error::InvalidVersion(self.version));
        }
        if self.slot_id != SLOT01_ID {
            return Err(Slot01Error::InvalidSlotId(self.slot_id));
        }
        let chain_id = self.parse_chain_id()?;
        let vault_id = decode_hex_32("vault_id", &self.vault_id)?;
        let payout_commitment = self.resolve_payout_commitment_with_keccak(keccak)?;
        let claimed_eval = self
            .claimed_eval
            .as_ref()
            .ok_or(Slot01Error::MissingField("claimed_eval"))?
            .to_ext_field()?;
        let pi_vk = match &self.vk_hash {
            Some(h) => decode_hex_32("public_inputs.vk_hash", h)?,
            None => expected_vk,
        };
        Ok(Slot01PublicInputs {
            version: self.version,
            slot_id: self.slot_id,
            chain_id,
            vault_id,
            nonce: self.nonce,
            vk_hash: pi_vk,
            payout_commitment,
            claimed_eval,
        })
    }
}

pub fn extract_commitment_root_from_narg(
    narg_string: &[u8],
    zk: bool,
) -> Result<[u8; 32], Slot01Error> {
    let offset = if zk {
        ZK_COMMITMENT_ROOT_OFFSET
    } else {
        STANDARD_COMMITMENT_ROOT_OFFSET
    };
    let end = offset + 32;
    if narg_string.len() < end {
        return Err(Slot01Error::MalformedProof(
            "narg_string too short to contain witness commitment root",
        ));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&narg_string[offset..end]);
    Ok(root)
}

pub fn decode_proof_bytes(raw: &[u8]) -> Result<Proof, Slot01Error> {
    if raw.len() < 14 {
        return Err(Slot01Error::MalformedProof(
            "proof shorter than 14-byte header",
        ));
    }
    if raw[0..4] != SLOT01_PROOF_MAGIC {
        return Err(Slot01Error::MalformedProof("invalid magic (expected TLW1)"));
    }
    if raw[4] != SLOT01_VERSION {
        return Err(Slot01Error::InvalidVersion(raw[4]));
    }
    if raw[5] != SLOT01_ID {
        return Err(Slot01Error::InvalidSlotId(raw[5]));
    }
    let narg_len = u32::from_be_bytes(raw[6..10].try_into().unwrap()) as usize;
    let narg_end = 10usize
        .checked_add(narg_len)
        .ok_or(Slot01Error::MalformedProof("narg_len overflow"))?;
    let hints_len_end = narg_end
        .checked_add(4)
        .ok_or(Slot01Error::MalformedProof("hints header overflow"))?;
    if hints_len_end > raw.len() {
        return Err(Slot01Error::MalformedProof("truncated narg_string"));
    }
    let hints_len = u32::from_be_bytes(raw[narg_end..hints_len_end].try_into().unwrap()) as usize;
    let hints_end = hints_len_end
        .checked_add(hints_len)
        .ok_or(Slot01Error::MalformedProof("hints_len overflow"))?;
    if hints_end > raw.len() {
        return Err(Slot01Error::MalformedProof("truncated hints"));
    }
    if hints_end < raw.len() {
        return Err(Slot01Error::TrailingProofBytes);
    }
    Ok(Proof {
        narg_string: raw[10..narg_end].to_vec(),
        hints: raw[hints_len_end..hints_end].to_vec(),
    })
}

/// Verified cryptographic receipt returned upon successful Slot 0x01 proof verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSlot01Receipt {
    pub mode: String,
    pub witness_size: usize,
    pub vk_hash_hex: String,
    pub pinned_commitment_root_hex: String,
    pub linear_form_hash_hex: String,
    pub proof_hash_hex: String,
    pub payout_commitment_hex: String,
    pub nonce: u64,
    pub narg_bytes_len: usize,
    pub hints_bytes_len: usize,
    pub derived_config_audit: DerivedConfigAudit,
}

/// Verifies a Slot 0x01 proof using an already-compiled linear form and explicit `Keccak256Fn`
/// (used by both native verification and NEAR WASM contracts with `near_sdk::env::keccak256`).
#[allow(clippy::too_many_arguments)]
pub fn verify_slot01_compiled_with_keccak(
    policy: &Slot01Policy,
    expected_vk_hash: &[u8; 32],
    compiled_form: &CompiledLinearForm,
    computed_lf_hash: &[u8; 32],
    public_inputs: &Slot01PublicInputs,
    proof_bytes: &[u8],
    expected_proof_hash: Option<&[u8; 32]>,
    keccak: Keccak256Fn,
) -> Result<VerifiedSlot01Receipt, Slot01Error> {
    let actual_ph = keccak(proof_bytes);
    if let Some(exp_ph) = expected_proof_hash {
        if &actual_ph != exp_ph {
            return Err(Slot01Error::ProofHashMismatch {
                expected: hex::encode(exp_ph),
                computed: hex::encode(actual_ph),
            });
        }
    }

    // 1. Validate policy invariants & recompute hardened vk_hash
    let (config, whir_cfg) = policy.resolve_whir_config()?;
    let computed_vk = policy.compute_vk_hash_with_keccak(keccak)?;
    if &computed_vk != expected_vk_hash {
        return Err(Slot01Error::VkHashMismatch {
            expected: hex::encode(expected_vk_hash),
            computed: hex::encode(computed_vk),
        });
    }
    if &public_inputs.vk_hash != expected_vk_hash {
        return Err(Slot01Error::VkHashMismatch {
            expected: hex::encode(expected_vk_hash),
            computed: hex::encode(public_inputs.vk_hash),
        });
    }

    // 2. Enforce pinned linear_form_hash
    if computed_lf_hash != &policy.linear_form_hash {
        return Err(Slot01Error::LinearFormHashMismatch {
            expected: hex::encode(policy.linear_form_hash),
            computed: hex::encode(computed_lf_hash),
        });
    }

    // 3. Enforce policy predicate on public_inputs.claimed_eval (rejects non-zero c1/c2)
    policy.predicate.check(&public_inputs.claimed_eval)?;

    // 4. Decode proof envelope & pin witness Merkle root
    let canonical_pi = CanonicalPublicInputsInstance(public_inputs.to_canonical_bytes()?);
    let proof = decode_proof_bytes(proof_bytes)?;
    let narg_bytes_len = proof.narg_string.len();
    let hints_bytes_len = proof.hints.len();

    let received_root = extract_commitment_root_from_narg(&proof.narg_string, config.zk)?;
    if received_root != policy.pinned_commitment_root {
        return Err(Slot01Error::CommitmentRootMismatch {
            expected: hex::encode(policy.pinned_commitment_root),
            got: hex::encode(received_root),
        });
    }

    // 5. Reconstruct exact DomainSeparator & run Keccak-WHIR verifier + check_eof
    let session = (TRANSCRIPT_SESSION_TAG, computed_vk);
    let ds = DomainSeparator::protocol(&whir_cfg)
        .session(&session)
        .instance(&canonical_pi);

    let forms: [&dyn LinearForm<ExtField>; 1] = [compiled_form.as_linear_form()];
    let evals = [public_inputs.claimed_eval];

    let mut vs = VerifierState::new_std(&ds, &proof);
    let commitment = whir_cfg
        .receive_commitment(&mut vs)
        .map_err(|_| Slot01Error::VerificationFailed)?;
    if commitment.witness_root_bytes() != policy.pinned_commitment_root {
        return Err(Slot01Error::CommitmentRootMismatch {
            expected: hex::encode(policy.pinned_commitment_root),
            got: hex::encode(commitment.witness_root_bytes()),
        });
    }
    whir_cfg
        .verify_with_keccak(&mut vs, commitment, &forms, &evals, keccak)
        .map_err(|_| Slot01Error::VerificationFailed)?;
    vs.check_eof()
        .map_err(|_| Slot01Error::TrailingProofBytes)?;

    Ok(VerifiedSlot01Receipt {
        mode: if config.zk {
            "ZeroKnowledge".to_owned()
        } else {
            "Standard".to_owned()
        },
        witness_size: config.witness_size,
        vk_hash_hex: hex::encode(computed_vk),
        pinned_commitment_root_hex: hex::encode(policy.pinned_commitment_root),
        linear_form_hash_hex: hex::encode(policy.linear_form_hash),
        proof_hash_hex: hex::encode(actual_ph),
        payout_commitment_hex: hex::encode(public_inputs.payout_commitment),
        nonce: public_inputs.nonce,
        narg_bytes_len,
        hints_bytes_len,
        derived_config_audit: whir_cfg.audit_snapshot(),
    })
}

/// Convenience verifier entry point accepting `LinearFormSpec` and explicit `Keccak256Fn`.
pub fn verify_slot01_with_keccak(
    policy: &Slot01Policy,
    expected_vk_hash: &[u8; 32],
    linear_form_spec: &LinearFormSpec,
    public_inputs: &Slot01PublicInputs,
    proof_bytes: &[u8],
    expected_proof_hash: Option<&[u8; 32]>,
    keccak: Keccak256Fn,
) -> Result<VerifiedSlot01Receipt, Slot01Error> {
    let (config, _) = policy.resolve_whir_config()?;
    let computed_lf_hash =
        linear_form_spec.compute_linear_form_hash_with_keccak(config.witness_size, keccak)?;
    let compiled_form = linear_form_spec.compile_with_keccak(config.witness_size, keccak)?;
    verify_slot01_compiled_with_keccak(
        policy,
        expected_vk_hash,
        &compiled_form,
        &computed_lf_hash,
        public_inputs,
        proof_bytes,
        expected_proof_hash,
        keccak,
    )
}

/// Pure-Rust native convenience entry point (uses `sha3::Keccak256`).
pub fn verify_slot01(
    policy: &Slot01Policy,
    expected_vk_hash: &[u8; 32],
    linear_form_spec: &LinearFormSpec,
    public_inputs: &Slot01PublicInputs,
    proof_bytes: &[u8],
    expected_proof_hash: Option<&[u8; 32]>,
) -> Result<VerifiedSlot01Receipt, Slot01Error> {
    verify_slot01_with_keccak(
        policy,
        expected_vk_hash,
        linear_form_spec,
        public_inputs,
        proof_bytes,
        expected_proof_hash,
        native_keccak256,
    )
}
