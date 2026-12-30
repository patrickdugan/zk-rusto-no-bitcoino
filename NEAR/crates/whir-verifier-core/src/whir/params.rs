//! WHIR parameter derivation and exact CBOR serialization matching `worldfnd/whir@933192ec`.

use std::{
    collections::BTreeMap,
    f64::consts::LN_2,
    fmt::{self, Display, Formatter},
    ops::Range,
};

use ark_ff::{FftField, Field};
use ordered_float::OrderedFloat;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::{
    algebra::{
        embedding::{Embedding, Identity},
        fields::FieldWithSize,
    },
    bits::Bits,
    decoding::{decoding_distance, rate, DecodingRegime},
    engines::EngineId,
    protocols::{
        basecase::{BasecaseMode, Config as BasecaseConfig},
        code_switch::{CodeSwitchMode, Config as CodeSwitchConfig},
        irs_commit::{num_in_domain_queries, Config as IrsConfig, IrsMode, IrsParams},
        proof_of_work::Config as Pow,
        sumcheck::{Config as SumcheckConfig, SumcheckMaskLen, SumcheckMode},
    },
    type_info::Typed,
};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct DeriveError(pub &'static str);

type Result<T> = std::result::Result<T, DeriveError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    Standard,
    ZeroKnowledge,
}

impl Mode {
    pub const fn is_zk(self) -> bool {
        matches!(self, Self::ZeroKnowledge)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Params {
    pub mode: Mode,
    pub regime: DecodingRegime,
    pub bits: u32,
    pub pow: u32,
    pub hash: EngineId,
    pub size: usize,
    pub rate: u32,
    pub folds: [usize; 2],
    pub schedule: RateSchedule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RateSchedule {
    Stepping,
    Capped(u32),
    Adaptive(KneeWeight),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KneeWeight(pub(super) OrderedFloat<f64>);

impl From<f64> for KneeWeight {
    fn from(value: f64) -> Self {
        Self(OrderedFloat(if value.is_nan() {
            0.5
        } else {
            value.clamp(0.0, 1.0)
        }))
    }
}

impl RateSchedule {
    fn step(self, rate: u32, folds: u32) -> u32 {
        let rate = rate.saturating_add(folds.saturating_sub(1));
        match self {
            Self::Capped(cap) => rate.min(cap),
            _ => rate,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, bound = "")]
pub struct ProtocolSpec<M: Embedding> {
    pub embedding: Typed<M>,
    pub params: Params,
}

#[derive(Debug, Clone, Copy)]
struct RoundContext {
    size: usize,
    rate: u32,
    folds: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WitnessMaskConfig {
    pub num_polynomials: usize,
    pub coefficients_per_polynomial: usize,
}

impl WitnessMaskConfig {
    pub(crate) fn for_code<M: Embedding>(code: &IrsConfig<M>, incoming: usize) -> Result<Self> {
        let length = code
            .in_domain_samples()
            .checked_add(incoming)
            .ok_or(DeriveError("dimension overflow"))?;
        if code.num_vectors() != 1 || code.mask_length() != 0 {
            return Err(DeriveError("invalid witness mask"));
        }
        if length > code.message_length() {
            return Err(DeriveError("mask does not fit"));
        }
        Ok(Self {
            num_polynomials: code.interleaving_depth(),
            coefficients_per_polynomial: length,
        })
    }

    pub fn num_coefficients(self) -> Result<usize> {
        self.num_polynomials
            .checked_mul(self.coefficients_per_polynomial)
            .ok_or(DeriveError("dimension overflow"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JointMaskConfig<F: Field> {
    pub commit: IrsConfig<Identity<F>>,
    pub sumcheck_masks: Vec<Range<usize>>,
    pub witness_masks: Vec<Range<usize>>,
    pub blinder: Range<usize>,
    pub basefield_blinder: Range<usize>,
}

/// Deterministic cross-platform audit snapshot of all derived WHIR parameters (used to verify
/// `x86_64` vs `wasm32` derivation equivalence with zero ULP/integer-width drift).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedRoundAudit {
    pub vector_size: usize,
    pub interleaving_depth: usize,
    pub codeword_length: usize,
    pub in_domain_samples: usize,
    pub sumcheck_rounds: usize,
    pub sumcheck_pow_threshold: u64,
    pub ood_samples: usize,
    pub switch_pow_threshold: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedConfigAudit {
    pub num_rounds: usize,
    pub padded_vector_size: usize,
    pub rounds: Vec<DerivedRoundAudit>,
    pub final_vector_size: usize,
    pub final_codeword_length: usize,
    pub final_in_domain_samples: usize,
    pub final_sumcheck_rounds: usize,
    pub final_sumcheck_pow_threshold: u64,
    pub final_query_pow_threshold: u64,
    pub joint_mask_vector_size: Option<usize>,
    pub joint_mask_codeword_length: Option<usize>,
    pub joint_mask_in_domain_samples: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolConfig<M: Embedding> {
    request: ProtocolSpec<M>,
    first: Option<IrsConfig<M>>,
    targets: Vec<IrsConfig<Identity<M::Target>>>,
    joint_masks: Option<JointMaskConfig<M::Target>>,
}

impl<M: Embedding> Serialize for ProtocolConfig<M> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.request.serialize(serializer)
    }
}

impl<'de, M: Embedding + Default> Deserialize<'de> for ProtocolConfig<M>
where
    M::Source: FftField,
    M::Target: FftField,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let request = ProtocolSpec::<M>::deserialize(deserializer)?;
        if request.embedding.0 != M::default() {
            return Err(serde::de::Error::custom(
                "configuration requires the default embedding",
            ));
        }
        Self::derive(request.params).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoundConfig<'a, M: Embedding> {
    pub index: usize,
    pub sumcheck: SumcheckConfig<M::Target>,
    pub code_switch: CodeSwitchConfig<'a, M>,
    pub masks: Option<WitnessMaskConfig>,
}

impl<M: Embedding + Default> ProtocolConfig<M>
where
    M::Source: FftField,
    M::Target: FftField,
{
    pub fn derive(spec: Params) -> Result<Self> {
        require(
            !spec.mode.is_zk() || spec.regime == DecodingRegime::Johnson,
            "zero-knowledge mode requires Johnson decoding",
        )?;
        let layout = round_layout::<M>(&spec)?;
        Self::build(&spec, &layout)
    }

    fn build(spec: &Params, layout: &[RoundContext]) -> Result<Self> {
        let has_rounds = layout.len() > 1;
        let targets = layout
            .iter()
            .skip(usize::from(has_rounds))
            .map(|ctx| solve_irs(spec, ctx))
            .collect::<Result<Vec<_>>>()?;
        let first = has_rounds
            .then(|| solve_irs::<M>(spec, &layout[0]))
            .transpose()?;
        let mut config = Self {
            request: ProtocolSpec {
                embedding: Typed::new(M::default()),
                params: *spec,
            },
            first,
            targets,
            joint_masks: None,
        };
        if let Some(first) = &config.first {
            derive_round(spec, first, &config.targets[0], 0)?;
        }
        for (index, codes) in config.targets.windows(2).enumerate() {
            derive_round(spec, &codes[0], &codes[1], index + 1)?;
        }
        let _ = derive_terminal(spec, config.final_commit(), usize::from(has_rounds))?;
        if spec.mode.is_zk() {
            let sumchecks: Vec<_> = layout[..layout.len() - 1]
                .iter()
                .map(|ctx| 2 * ctx.folds as usize + 1)
                .collect();
            let witnesses = (0..=config.num_rounds())
                .map(|i| config.witness_mask(i).unwrap().num_coefficients())
                .collect::<Result<Vec<_>>>()?;
            let degree = if has_rounds {
                embedding_degree::<M>()?
            } else {
                1
            };
            config.joint_masks = Some(joint_code(
                spec,
                &sumchecks,
                &witnesses,
                config.final_commit(),
                degree,
            )?);
        }
        Ok(config)
    }

    pub fn audit_snapshot(&self) -> DerivedConfigAudit {
        let mut rounds = Vec::new();
        if let Some(r) = self.first_round() {
            rounds.push(DerivedRoundAudit {
                vector_size: r.code_switch.source().vector_size(),
                interleaving_depth: r.code_switch.source().interleaving_depth(),
                codeword_length: r.code_switch.source().codeword_length(),
                in_domain_samples: r.code_switch.source().in_domain_samples(),
                sumcheck_rounds: r.sumcheck.num_rounds(),
                sumcheck_pow_threshold: r.sumcheck.round_pow().threshold,
                ood_samples: r.code_switch.out_domain_samples(),
                switch_pow_threshold: r.code_switch.pow().threshold,
            });
        }
        for r in self.tail_rounds() {
            rounds.push(DerivedRoundAudit {
                vector_size: r.code_switch.source().vector_size(),
                interleaving_depth: r.code_switch.source().interleaving_depth(),
                codeword_length: r.code_switch.source().codeword_length(),
                in_domain_samples: r.code_switch.source().in_domain_samples(),
                sumcheck_rounds: r.sumcheck.num_rounds(),
                sumcheck_pow_threshold: r.sumcheck.round_pow().threshold,
                ood_samples: r.code_switch.out_domain_samples(),
                switch_pow_threshold: r.code_switch.pow().threshold,
            });
        }
        let bc = self.basecase();
        let fc = self.final_commit();
        let jm = self.joint_masks();
        DerivedConfigAudit {
            num_rounds: self.num_rounds(),
            padded_vector_size: self.padded_vector_size(),
            rounds,
            final_vector_size: fc.vector_size(),
            final_codeword_length: fc.codeword_length(),
            final_in_domain_samples: fc.in_domain_samples(),
            final_sumcheck_rounds: bc.sumcheck().num_rounds(),
            final_sumcheck_pow_threshold: bc.sumcheck().round_pow().threshold,
            final_query_pow_threshold: bc.pow().threshold,
            joint_mask_vector_size: jm.map(|m| m.commit.vector_size()),
            joint_mask_codeword_length: jm.map(|m| m.commit.codeword_length()),
            joint_mask_in_domain_samples: jm.map(|m| m.commit.in_domain_samples()),
        }
    }
}

impl<M: Embedding> ProtocolConfig<M> {
    pub const fn params(&self) -> &Params {
        &self.request.params
    }

    pub fn padded_vector_size(&self) -> usize {
        self.first.as_ref().map_or_else(
            || self.final_commit().vector_size(),
            |code| code.vector_size(),
        )
    }

    pub(crate) fn first_round(&self) -> Option<RoundConfig<'_, M>> {
        self.first
            .as_ref()
            .map(|source| derive_round(self.params(), source, &self.targets[0], 0).unwrap())
    }

    pub(crate) fn tail_rounds(
        &self,
    ) -> impl ExactSizeIterator<Item = RoundConfig<'_, Identity<M::Target>>> {
        self.targets
            .windows(2)
            .enumerate()
            .map(|(i, pair)| derive_round(self.params(), &pair[0], &pair[1], i + 1).unwrap())
    }

    pub const fn has_rounds(&self) -> bool {
        self.first.is_some()
    }

    pub fn num_rounds(&self) -> usize {
        self.targets.len() - 1 + usize::from(self.has_rounds())
    }

    pub fn final_commit(&self) -> &IrsConfig<Identity<M::Target>> {
        self.targets.last().expect("final commitment")
    }

    pub(crate) fn basecase(&self) -> BasecaseConfig<'_, M::Target> {
        derive_terminal(
            self.params(),
            self.final_commit(),
            usize::from(self.has_rounds()),
        )
        .unwrap()
    }

    pub(crate) const fn joint_masks(&self) -> Option<&JointMaskConfig<M::Target>> {
        self.joint_masks.as_ref()
    }

    pub(crate) fn witness_mask(&self, index: usize) -> Option<WitnessMaskConfig> {
        assert!(index <= self.num_rounds());
        if !self.params().mode.is_zk() {
            return None;
        }
        let mask = if index == 0 && self.has_rounds() {
            WitnessMaskConfig::for_code(self.first.as_ref().unwrap(), 0)
        } else {
            let node = &self.targets[index - usize::from(self.has_rounds())];
            WitnessMaskConfig::for_code(node, usize::from(index != 0))
        };
        Some(mask.expect("construction checked witness mask dimensions"))
    }
}

impl<M: Embedding> Display for ProtocolConfig<M> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let params = self.params();
        writeln!(
            f,
            "{:?} mode, {} decoding, {} bits, {:.0}-bit target field",
            params.mode,
            params.regime,
            params.bits,
            M::Target::field_size_bits()
        )?;
        if let Some(round) = self.first_round() {
            write_round(f, &round)?;
        }
        for round in self.tail_rounds() {
            write_round(f, &round)?;
        }
        let basecase = self.basecase();
        writeln!(f, "Final:")?;
        writeln!(f, "  commit   {}", self.final_commit())?;
        writeln!(f, "  sumcheck {}", basecase.sumcheck())?;
        if let Some(masks) = self.joint_masks() {
            writeln!(f, "Masks:")?;
            writeln!(f, "  commit   {}", masks.commit)?;
        }
        Ok(())
    }
}

fn write_round<M: Embedding>(f: &mut Formatter<'_>, round: &RoundConfig<'_, M>) -> fmt::Result {
    writeln!(f, "Round {}:", round.index)?;
    writeln!(f, "  commit   {}", round.code_switch.source())?;
    writeln!(f, "  sumcheck {}", round.sumcheck)?;
    writeln!(
        f,
        "  switch   ood {} pow {:.2}",
        round.code_switch.out_domain_samples(),
        round.code_switch.pow().difficulty()
    )
}

fn embedding_degree<M: Embedding>() -> Result<usize> {
    let source = M::Source::extension_degree();
    let target = M::Target::extension_degree();
    if source == 0 || target % source != 0 {
        return Err(DeriveError("invalid embedding degree"));
    }
    usize::try_from(target / source).map_err(|_| DeriveError("dimension overflow"))
}

fn require(condition: bool, message: &'static str) -> Result<()> {
    condition.then_some(()).ok_or(DeriveError(message))
}

// ── Security bounds (pinned verbatim to worldfnd/whir@933192ec) ──────────────

type TargetIrs<M> = IrsConfig<Identity<<M as Embedding>::Target>>;

fn bits(error: f64) -> Bits {
    Bits::new((-error).max(0.0))
}

fn log2_sum(a: f64, b: f64) -> f64 {
    if a == f64::NEG_INFINITY {
        return b;
    }
    if b == f64::NEG_INFINITY {
        return a;
    }
    let larger = a.max(b);
    larger + 2_f64.powf(a.min(b) - larger).ln_1p() / LN_2
}

fn out_of_domain_bits(field: f64, n: usize) -> Result<f64> {
    let fraction = 2_f64.powf((n as f64).log2() - field);
    let exhausts = fraction >= 1.0;
    require(!exhausts, "code domain exhausts the challenge field")?;
    Ok(field + (-fraction).ln_1p() / LN_2)
}

fn validate_zk_code<M: Embedding>(code: &IrsConfig<M>, columns: Option<usize>) -> Result<()> {
    require(
        matches!(code.mode(), IrsMode::Standard) && code.regime() == DecodingRegime::Johnson,
        "zero-knowledge mode requires standard IRS encoding and Johnson decoding",
    )?;
    let rho = code.rate();
    let theta = 1.0 - 2_f64.powf(decoding_distance(code.regime(), rho));
    let distance = 1.0 - rho + 1.0 / code.codeword_length() as f64;
    require(
        !(theta < distance / 2.0 || theta >= 1.0 - (1.0 - distance).sqrt()),
        "invalid zero-knowledge proximity",
    )?;
    require(
        columns.is_none_or(|n| code.num_vectors() == n && code.interleaving_depth() == 1),
        "invalid zero-knowledge columns",
    )
}

fn agreement<M: Embedding>(code: &IrsConfig<M>) -> Bits {
    let list = code.list_size().log2();
    let factor = (2.0_f64 / 3.0).log2() + 4.0 * list + code.rate().log2();
    bits(
        list + log2_sum(factor, 0.0) + (code.codeword_length() as f64).log2()
            - M::Target::field_size_bits(),
    )
}

fn zk_query_error_bits<M: Embedding>(
    source: &IrsConfig<M>,
    target: &TargetIrs<M>,
) -> Result<(Bits, Bits)> {
    validate_zk_code(source, None)?;
    validate_zk_code(target, None)?;
    require(
        source.num_vectors() == 1
            && target.num_vectors() == 1
            && source.message_length() == target.vector_size(),
        "invalid round dimensions",
    )?;
    let field = M::Target::field_size_bits();
    let list = target.list_size().log2();
    let outside = out_of_domain_bits(field, target.codeword_length())?;
    let deep = 2.0 * list - 1.0 + (target.vector_size() as f64).log2() - outside;
    Ok((
        bits(log2_sum(deep, -source.rbr_queries())),
        bits(list + (source.in_domain_samples() as f64).log2() - field),
    ))
}

fn standard_ood_bits<M: Embedding>(source: &IrsConfig<M>, target: &TargetIrs<M>, t: usize) -> f64 {
    let field = M::Target::field_size_bits();
    let list = target.list_size();
    t as f64 * (field - (source.message_length().saturating_sub(1) as f64).log2())
        - (list * (list - 1.0) / 2.0).log2()
}

fn round_bits<M: Embedding>(
    source: &IrsConfig<M>,
    target: Option<&TargetIrs<M>>,
    t: usize,
    mode: Mode,
) -> Result<(Bits, Option<Bits>)> {
    let field = M::Target::field_size_bits();
    let sumcheck = if mode.is_zk() {
        validate_zk_code(source, target.is_none().then_some(1))?;
        if target.is_some() {
            agreement(source)
        } else {
            Bits::new((field - 1.0).max(0.0))
        }
    } else {
        let identity = field - source.list_size().log2() - 1.0;
        Bits::new(source.rbr_soundness_fold_prox_gaps().min(identity).max(0.0))
    };
    let Some(target) = target else {
        return Ok((sumcheck, None));
    };
    let switch = if mode.is_zk() {
        let (queries, aggregation) = zk_query_error_bits(source, target)?;
        queries.min(aggregation)
    } else {
        let list = target.list_size();
        let count = source
            .in_domain_samples()
            .checked_mul(source.interleaving_depth())
            .and_then(|n| n.checked_add(t))
            .ok_or(DeriveError("query count overflow"))?;
        let combination = field - (count as f64).log2() - list.log2();
        Bits::new(source.rbr_queries().min(combination).max(0.0))
    };
    Ok((sumcheck, Some(switch)))
}

fn final_bits<F: Field>(
    witness: &IrsConfig<Identity<F>>,
    masks: &IrsConfig<Identity<F>>,
) -> Result<(Bits, Bits, Bits)> {
    validate_zk_code(witness, Some(1))?;
    validate_zk_code(masks, Some(2))?;
    let list = masks.list_size();
    let binding = bits(
        list.log2() + (list + 1.0).log2() - 1.0 + (masks.message_length() as f64).log2()
            - out_of_domain_bits(F::field_size_bits(), 1)?,
    );
    Ok((
        binding,
        agreement(witness).min(agreement(masks)),
        bits(log2_sum(-witness.rbr_queries(), -masks.rbr_queries())),
    ))
}

fn grind_to_at(spec: &Params, analytic: Bits, label: &'static str) -> Result<Pow> {
    let target = Bits::new(f64::from(spec.bits));
    if spec.mode.is_zk() {
        require(analytic >= target, label)?;
        return Ok(Pow::none());
    }
    let mut pow = Pow::grind_to(target, analytic, spec.hash).map_err(|_| DeriveError(label))?;
    if analytic + pow.difficulty() < target {
        pow.threshold = pow.threshold.saturating_sub(1);
    }
    require(pow.difficulty() <= Bits::new(f64::from(spec.pow)), label)?;
    Ok(pow)
}

// ── Derivation helpers ───────────────────────────────────────────────────────

fn derive_round<'a, M: Embedding>(
    spec: &Params,
    source: &'a IrsConfig<M>,
    target: &'a IrsConfig<Identity<M::Target>>,
    index: usize,
) -> Result<RoundConfig<'a, M>> {
    let zk = spec.mode.is_zk();
    let masks = zk
        .then(|| WitnessMaskConfig::for_code(source, usize::from(index != 0)))
        .transpose()?;
    if zk {
        WitnessMaskConfig::for_code(target, 1)?;
    }
    let ood = if zk {
        1
    } else {
        solve_t_ood(spec, source, target)?
    };
    let (sumcheck, switch) = round_bits(source, Some(target), ood, spec.mode)?;
    let mode = if zk {
        SumcheckMode::ZeroKnowledge {
            mask_length: SumcheckMaskLen::new(3),
        }
    } else {
        SumcheckMode::Standard
    };
    Ok(RoundConfig {
        index,
        masks,
        sumcheck: SumcheckConfig::new(
            source.vector_size(),
            grind_to_at(spec, sumcheck, "sumcheck")?,
            source.interleaving_depth().ilog2() as usize,
            mode,
        ),
        code_switch: CodeSwitchConfig::new(
            source,
            target,
            ood,
            CodeSwitchMode::Standard,
            grind_to_at(spec, switch.unwrap(), "code switch")?,
        ),
    })
}

fn derive_terminal<'a, F: Field>(
    spec: &Params,
    code: &'a IrsConfig<Identity<F>>,
    incoming: usize,
) -> Result<BasecaseConfig<'a, F>> {
    if spec.mode.is_zk() {
        WitnessMaskConfig::for_code(code, incoming)?;
    }
    let (bits, _) = round_bits(code, None, 1, spec.mode)?;
    let sumcheck = SumcheckConfig::new(
        code.vector_size(),
        grind_to_at(spec, bits, "final sumcheck")?,
        code.vector_size().ilog2() as usize,
        SumcheckMode::Standard,
    );
    let pow = grind_to_at(spec, Bits::new(code.rbr_queries()), "final queries")?;
    Ok(BasecaseConfig::new(
        code,
        sumcheck,
        BasecaseMode::Standard,
        pow,
    ))
}

fn round_layout<M: Embedding + Default>(spec: &Params) -> Result<Vec<RoundContext>>
where
    M::Source: FftField,
    M::Target: FftField,
{
    if !spec.size.is_power_of_two() {
        return Err(DeriveError("vector length must be a power of two"));
    }
    if spec.folds.contains(&0) {
        return Err(DeriveError("folding factors must be positive"));
    }
    if spec.rate == 0 || matches!(spec.schedule, RateSchedule::Capped(0)) {
        return Err(DeriveError("inverse rates must be positive"));
    }
    let mut source = RoundContext {
        size: spec.size,
        rate: spec.rate,
        folds: 0,
    };
    if spec.mode.is_zk() {
        while !mask_fits::<Identity<M::Target>>(spec, &source, 0)? {
            source.size = source
                .size
                .checked_mul(2)
                .ok_or(DeriveError("dimension overflow"))?;
        }
    }
    source.folds = u32::try_from(spec.folds[0]).unwrap_or(u32::MAX);
    let mut layout = Vec::new();
    while let Some(remaining) = (source.size.ilog2() as usize).checked_sub(source.folds as usize) {
        let next_folding = spec.folds[1];
        if !spec.mode.is_zk() && remaining < next_folding {
            break;
        }
        let mut target = RoundContext {
            size: 1usize << remaining,
            rate: spec.schedule.step(source.rate, source.folds),
            folds: u32::try_from(next_folding).map_err(|_| DeriveError("dimension overflow"))?,
        };
        if spec.mode.is_zk() {
            let fits = if layout.is_empty() {
                mask_fits::<M>(spec, &source, 0)?
            } else {
                mask_fits::<Identity<M::Target>>(spec, &source, 1)?
            };
            let final_code = RoundContext { folds: 0, ..target };
            if !fits || !mask_fits::<Identity<M::Target>>(spec, &final_code, 1)? {
                break;
            }
            if remaining < next_folding || !mask_fits::<Identity<M::Target>>(spec, &target, 1)? {
                target.folds = 0;
            }
        }
        layout.push(source);
        source = target;
        if source.folds == 0 {
            break;
        }
    }
    source.folds = 0;
    layout.push(source);
    if let RateSchedule::Adaptive(knee_weight) = spec.schedule {
        if layout.len() > 1 {
            let rates = plan_adaptive_rates::<M>(spec, knee_weight.0.into_inner(), &layout)?;
            for (context, rate) in layout.iter_mut().skip(1).zip(rates) {
                context.rate = rate;
            }
        }
    }
    Ok(layout)
}

fn mask_fits<M: Embedding + Default>(
    spec: &Params,
    context: &RoundContext,
    incoming: usize,
) -> Result<bool>
where
    M::Source: FftField,
{
    match WitnessMaskConfig::for_code(&solve_irs::<M>(spec, context)?, incoming) {
        Ok(_) => Ok(true),
        Err(DeriveError("mask does not fit")) => Ok(false),
        Err(error) => Err(error),
    }
}

fn solve_t_ood<M: Embedding>(
    spec: &Params,
    source: &IrsConfig<M>,
    target: &IrsConfig<Identity<M::Target>>,
) -> Result<usize> {
    (1..=32)
        .find(|&t| standard_ood_bits(source, target, t) >= f64::from(spec.bits))
        .ok_or(DeriveError("OOD sample bound exceeds 32"))
}

fn solve_irs<M: Embedding + Default>(spec: &Params, ctx: &RoundContext) -> Result<IrsConfig<M>>
where
    M::Source: FftField,
{
    solve_with_num_vectors(spec, ctx, 1)
}

fn solve_with_num_vectors<M: Embedding + Default>(
    spec: &Params,
    ctx: &RoundContext,
    num_vectors: usize,
) -> Result<IrsConfig<M>>
where
    M::Source: FftField,
{
    let depth = 1_usize
        .checked_shl(ctx.folds)
        .ok_or(DeriveError("dimension overflow"))?;
    if ctx.size == 0 || ctx.size % depth != 0 {
        return Err(DeriveError("invalid code dimensions"));
    }
    let rate = rate(f64::from(ctx.rate));
    if rate == 0.0 {
        return Err(DeriveError("dimension overflow"));
    }
    let security_target = if spec.mode.is_zk() {
        f64::from(spec.bits) + 1.0
    } else {
        f64::from(spec.bits.saturating_sub(spec.pow))
    };
    IrsConfig::try_new(IrsParams {
        security_target,
        decoding_regime: spec.regime,
        hash_id: spec.hash,
        num_vectors,
        vector_size: ctx.size,
        interleaving_depth: depth,
        rate,
        mode: IrsMode::Standard,
    })
    .map_err(|_| DeriveError("codeword exceeds NTT order"))
}

fn joint_code<F: FftField>(
    spec: &Params,
    sumchecks: &[usize],
    witnesses: &[usize],
    final_commit: &IrsConfig<Identity<F>>,
    degree: usize,
) -> Result<JointMaskConfig<F>> {
    let mut end = 0usize;
    let mut allocate = |length: usize| {
        let start = end;
        end = end
            .checked_add(length)
            .ok_or(DeriveError("dimension overflow"))?;
        Ok(start..end)
    };
    let sumcheck_masks = sumchecks
        .iter()
        .map(|&n| allocate(n))
        .collect::<Result<Vec<_>>>()?;
    let witness_masks = witnesses
        .iter()
        .map(|&n| allocate(n))
        .collect::<Result<Vec<_>>>()?;
    let payload = witness_masks
        .last()
        .or_else(|| sumcheck_masks.last())
        .map_or(0, |range| range.end);
    let commit = checked_code(spec, payload, degree, final_commit)?;
    let blinder = allocate(
        commit
            .in_domain_samples()
            .checked_add(1)
            .ok_or(DeriveError("dimension overflow"))?,
    )?;
    let basefield_blinder = allocate(degree)?;
    if end > commit.vector_size() {
        return Err(DeriveError("mask does not fit"));
    }
    Ok(JointMaskConfig {
        commit,
        sumcheck_masks,
        witness_masks,
        blinder,
        basefield_blinder,
    })
}

fn checked_code<F: FftField>(
    spec: &Params,
    payload: usize,
    degree: usize,
    final_commit: &IrsConfig<Identity<F>>,
) -> Result<IrsConfig<Identity<F>>> {
    let queries = num_in_domain_queries(spec.regime, f64::from(spec.bits) + 1.0, 0.0625).get();
    let vector_size = payload
        .checked_add(queries)
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_add(degree))
        .ok_or(DeriveError("dimension overflow"))?;
    let commit = solve_with_num_vectors(
        spec,
        &RoundContext {
            size: vector_size,
            rate: 4,
            folds: 0,
        },
        2,
    )?;
    let (binding, combination, queries) = final_bits(final_commit, &commit)?;
    for (bits, event) in [
        (binding, "mask binding"),
        (combination, "final combination"),
        (queries, "final queries"),
    ] {
        grind_to_at(spec, bits, event)?;
    }
    Ok(commit)
}

// ── Adaptive rate planner (kept for completeness of RateSchedule enum) ───────

const ENCODE_FIXED_OVERHEAD: f64 = 4096.0;
type Cost = [f64; 2];
type FinalCosts = (Cost, Option<Cost>);

fn code_cost<M: Embedding>(code: &IrsConfig<M>) -> Cost {
    let n = code.codeword_length() as f64;
    let columns = code.num_messages() as f64;
    let log_n = n.log2().max(1.0);
    [
        ENCODE_FIXED_OVERHEAD + n * log_n * columns,
        code.in_domain_samples() as f64
            * (columns * (M::Target::field_size_bits() / 8.0) + log_n * 32.0),
    ]
}

fn plan_adaptive_rates<M: Embedding + Default>(
    spec: &Params,
    weight: f64,
    layout: &[RoundContext],
) -> Result<Vec<u32>>
where
    M::Source: FftField,
    M::Target: FftField,
{
    let mut planner = Planner {
        spec,
        layout,
        rounds: BTreeMap::new(),
        finals: BTreeMap::new(),
        path: Vec::new(),
        frontier: Vec::new(),
    };
    planner.visit::<M>(spec.rate, [0.0; 2], 0);
    pick_knee(planner.frontier, weight)
        .ok_or(DeriveError("adaptive rate planner found no feasible schedule"))
}

struct Planner<'a> {
    spec: &'a Params,
    layout: &'a [RoundContext],
    rounds: BTreeMap<(usize, u32, u32), Option<(Cost, usize)>>,
    finals: BTreeMap<(u32, usize), Option<FinalCosts>>,
    path: Vec<u32>,
    frontier: Vec<(Vec<u32>, Cost)>,
}

impl Planner<'_> {
    fn visit<M: Embedding + Default>(&mut self, rate: u32, cost: Cost, masks: usize)
    where
        M::Source: FftField,
        M::Target: FftField,
    {
        let add = |a: Cost, b: Cost| [a[0] + b[0], a[1] + b[1]];
        let index = self.path.len();
        let source = RoundContext {
            rate,
            ..self.layout[index]
        };
        if index + 1 == self.layout.len() {
            let final_cost = *self.finals.entry((rate, masks)).or_insert_with(|| {
                terminal_cost::<M>(self.spec, &source, usize::from(index != 0), masks)
            });
            if let Some((basecase, masks)) = final_cost {
                let cost = add(cost, basecase);
                let cost = masks.map_or(cost, |mask| add(cost, mask));
                let dominates =
                    |a: Cost, b: Cost| a[0] <= b[0] && a[1] <= b[1] && (a[0] < b[0] || a[1] < b[1]);
                if !self
                    .frontier
                    .iter()
                    .any(|(_, other)| dominates(*other, cost))
                {
                    self.frontier.retain(|(_, other)| !dominates(cost, *other));
                    self.frontier.push((self.path.clone(), cost));
                }
            }
            return;
        }
        let end = rate.saturating_add(source.folds.saturating_sub(1).saturating_mul(2));
        for next in rate..=end.min(20) {
            let target = RoundContext {
                rate: next,
                ..self.layout[index + 1]
            };
            let round = *self.rounds.entry((index, rate, next)).or_insert_with(|| {
                if index == 0 {
                    round_cost::<M>(self.spec, &source, &target, index)
                } else {
                    round_cost::<Identity<M::Target>>(self.spec, &source, &target, index)
                }
            });
            let Some((round, extra)) = round else {
                continue;
            };
            let Some(masks) = masks.checked_add(extra) else {
                continue;
            };
            self.path.push(next);
            self.visit::<M>(next, add(cost, round), masks);
            self.path.pop();
        }
    }
}

fn round_cost<M: Embedding + Default>(
    spec: &Params,
    source: &RoundContext,
    target: &RoundContext,
    index: usize,
) -> Option<(Cost, usize)>
where
    M::Source: FftField,
    M::Target: FftField,
{
    let source = solve_irs::<M>(spec, source).ok()?;
    let target = solve_irs(spec, target).ok()?;
    let round = derive_round(spec, &source, &target, index).ok()?;
    let masks = round.masks.map_or(Some(0), |mask| {
        mask.num_coefficients()
            .ok()?
            .checked_add(2 * round.sumcheck.num_rounds() + 1)
    })?;
    Some((code_cost(&target), masks))
}

fn terminal_cost<M: Embedding + Default>(
    spec: &Params,
    context: &RoundContext,
    incoming: usize,
    masks: usize,
) -> Option<FinalCosts>
where
    M::Target: FftField,
{
    let code = solve_irs::<Identity<M::Target>>(spec, context).ok()?;
    let _ = derive_terminal(spec, &code, incoming).ok()?;
    let cost = code_cost(&code);
    if !spec.mode.is_zk() {
        return Some((cost, None));
    }
    let payload = masks.checked_add(
        WitnessMaskConfig::for_code(&code, incoming)
            .and_then(WitnessMaskConfig::num_coefficients)
            .ok()?,
    )?;
    let degree = if incoming == 0 {
        1
    } else {
        embedding_degree::<M>().ok()?
    };
    let masks = checked_code(spec, payload, degree, &code).ok()?;
    let mut mask_cost = code_cost(&masks);
    mask_cost[1] += masks.vector_size() as f64 * (M::Target::field_size_bits() / 8.0);
    Some((cost, Some(mask_cost)))
}

fn pick_knee(frontier: Vec<(Vec<u32>, Cost)>, weight: f64) -> Option<Vec<u32>> {
    let logs: Vec<_> = frontier
        .into_iter()
        .map(|(rates, [encode, proof])| (rates, encode.max(1.0).log2(), proof.max(1.0).log2()))
        .collect();
    let min_e = logs.iter().map(|f| f.1).fold(f64::INFINITY, f64::min);
    let min_p = logs.iter().map(|f| f.2).fold(f64::INFINITY, f64::min);
    let score =
        |e: f64, p: f64| weight * (e - min_e).powi(2) + (1.0 - weight) * (p - min_p).powi(2);
    logs.into_iter()
        .min_by(|a, b| {
            score(a.1, a.2)
                .partial_cmp(&score(b.1, b.2))
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .map(|candidate| candidate.0)
}
