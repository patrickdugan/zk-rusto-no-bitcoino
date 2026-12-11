//! RAMZK-06 staged low-memory Full-ZK SPARK setup/prover, generic `(Dft, Mmcs)`
//! backend hooks (for CPU and RTX 5080 CUDA Full-ZK proving with unmodified
//! upstream CPU verifier compatibility), per-phase Linux RSS/VmHWM profiling,
//! and composed security budget inspection (`116`-bit vs `128`-bit).

use alloc::{string::String, vec, vec::Vec};
use core::marker::PhantomData;
use std::time::Instant;

use p3_challenger::{CanObserve, CanSampleUniformBits, FieldChallenger, GrindingChallenger};
use p3_commit::{ExtensionMmcs, Mmcs, MultilinearPcs};
use p3_dft::TwoAdicSubgroupDft;
use p3_field::{BasedVectorSpace, Field, PackedValue, PrimeCharacteristicRing, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use p3_multilinear_util::{point::Point, poly::Poly};
use p3_sumcheck::{
    commit::commit_base,
    layout::{Layout, PrefixProver, Table},
    product_polynomial::ProductPolynomial,
    strategy::{SumcheckProver, VariableOrder},
    zk::{mask_residual_covectors_from_shape, ZkSumcheckData},
    PrescribedPointPcs,
};
use p3_whir::{
    parameters::ProtocolParameters,
    pcs::{
        prover::WhirProver,
        zk::{
            CommittedMaskGroupProverData, CommittedRelation, HidingWhirProver, MaskGroupProverData,
            MaskGroupShape, ZkParameters, ZkWhirConfig,
        },
    },
};
use rand::{
    distr::{Distribution, StandardUniform},
    CryptoRng, Rng,
};
use serde::{Deserialize, Serialize};

use crate::{
    engine::{ExtField, Plonky3PoseidonEngine, F},
    plonky3_whir_pcs::{
        apply_hiding_terminal_budget, map_poseidon_folding_schedule, map_soundness_assumption,
        map_zk_config_error, observe_statement_point_claims, poseidon_round_log_inv_rates,
        shared_poseidon_dft, spark_read_opening_protocol, statement_point_claims,
        validate_full_zk_security, validate_spark_read_batch_config, FullZkPoseidonEngine,
        FullZkPoseidonPcs, PoseidonZkCommitmentFor, PoseidonZkRelationProofFor, SpartanEqLayout,
        FULL_ZK_SECURITY_SLACK_BITS,
    },
    poseidon::{
        full_zk_protocol_id_for, PoseidonZkProofFor, PoseidonZkSetupConfig,
        PoseidonZkVerifyingKeyFor,
    },
    protocol::{
        application_relation, begin_spark_opening_branches, build_z_full,
        combine_application_mask_vectors, combined_application_mask_shape,
        embedded_fixed_audit_opening_claims_from_prover_data, evaluate_public_half,
        fixed_audit_bundle, fixed_audit_column_bits, fixed_audit_opening_claims_from_prover_data,
        fixed_value_bundle, fixed_value_column_bits, fixed_value_opening_claims_from_prover_data,
        matrix_eval_rlc, matrix_z_slice, merge_spark_opening_branches, observe_poseidon_zk_context,
        pack_mask_vectors, point_eval_statement, read_coordinate_groups, read_opening_points,
        sample_inner_masks, sample_outer_masks, scale_covectors, seal_spark_opening_branch,
        spark_opening_branch, spark_pcs_configs_for_tables, spark_read_group_opening_requests,
        spark_read_table_opening_evals, unpacked_inner_product,
        validate_spark_read_opening_product_claims, SparkOpeningBranch, SparkReadCoordinateGroup,
        ZkMatrixClosingProofFor, ZkSparkClosingProofFor, ZkSpartanProofFor,
    },
    security::{
        derive_direct_component_security_for_max, derive_spark_component_security_for_max,
        ComposedSecurityBudget, SpartanSoundnessMode,
    },
    sumcheck::prove_outer_zk_base_first_unchecked,
    CommittedPolynomialView, DomainSeparator, EqPolynomial, MatrixClosingMode, Plonky3WhirPcs, R1csInstance, R1csShape, R1csWitness, SecurityConfig, SparkFixedCommitments,
    SparkFixedOpeningProof, SparkFixedTableOpeningEvals, SparkPcsConfigs,
    SparkReadGroupOpeningProof, SparkReadOpeningProof, SparkTableMetadata, SparkTables,
    SpartanWhirError, WhirParams, WhirPcsConfig, ZkWhirPcsConfig,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryPhaseSample {
    pub phase: String,
    pub elapsed_ms: f64,
    pub vm_rss_mib: Option<f64>,
    pub vm_hwm_mib: Option<f64>,
    pub vm_swap_mib: Option<f64>,
}

/// Read current Linux `/proc/self/status` memory counters in MiB.
pub fn read_proc_status_mib() -> (Option<f64>, Option<f64>, Option<f64>) {
    #[cfg(target_os = "linux")]
    {
        let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
            return (None, None, None);
        };
        let mut rss = None;
        let mut hwm = None;
        let mut swap = None;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss = parse_kib_to_mib(rest);
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                hwm = parse_kib_to_mib(rest);
            } else if let Some(rest) = line.strip_prefix("VmSwap:") {
                swap = parse_kib_to_mib(rest);
            }
        }
        (rss, hwm, swap)
    }
    #[cfg(not(target_os = "linux"))]
    {
        (None, None, None)
    }
}

#[cfg(target_os = "linux")]
fn parse_kib_to_mib(rest: &str) -> Option<f64> {
    let kib: f64 = rest.split_whitespace().next()?.parse().ok()?;
    Some(kib / 1024.0)
}

fn push_phase_sample(samples: &mut Vec<MemoryPhaseSample>, phase: &str, t0: Instant) {
    let (vm_rss_mib, vm_hwm_mib, vm_swap_mib) = read_proc_status_mib();
    samples.push(MemoryPhaseSample {
        phase: String::from(phase),
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        vm_rss_mib,
        vm_hwm_mib,
        vm_swap_mib,
    });
}

/// Evaluate a base-field multilinear table at an extension-field point in
/// big-endian variable order using `O(sqrt(N))` scratch memory (`<= 320 KB`
/// even at `N = 2^26`), matching `Poly::new(table.to_vec()).eval_base(&point)`
/// bit-for-bit without cloning `table`.
pub fn eval_base_slice_streamed<EF: ExtField>(
    table: &[F],
    point: &[EF],
) -> Result<EF, SpartanWhirError> {
    if table.is_empty() || !table.len().is_power_of_two() {
        return Err(SpartanWhirError::InvalidPolynomialLength);
    }
    let expected_len = 1usize
        .checked_shl(point.len() as u32)
        .ok_or(SpartanWhirError::InvalidNumVariables)?;
    if table.len() != expected_len {
        return Err(SpartanWhirError::InvalidNumVariables);
    }
    if point.is_empty() {
        return Ok(EF::from(table[0]));
    }
    if point.len() <= 10 {
        let eq = EqPolynomial::evals_from_point(point);
        let mut acc = EF::ZERO;
        for (&w, &v) in eq.iter().zip(table.iter()) {
            acc += w * v;
        }
        return Ok(acc);
    }
    let mid = point.len() / 2;
    let eq_hi = EqPolynomial::evals_from_point(&point[..mid]);
    let eq_lo = EqPolynomial::evals_from_point(&point[mid..]);
    let lo_len = eq_lo.len();

    #[cfg(feature = "parallel")]
    let total = {
        eq_hi
            .par_iter()
            .enumerate()
            .map(|(hi_idx, &w_hi)| {
                let chunk = &table[hi_idx * lo_len..(hi_idx + 1) * lo_len];
                let mut inner = EF::ZERO;
                for (&w_lo, &v) in eq_lo.iter().zip(chunk.iter()) {
                    inner += w_lo * v;
                }
                w_hi * inner
            })
            .reduce(|| EF::ZERO, |a, b| a + b)
    };
    #[cfg(not(feature = "parallel"))]
    let total = {
        let mut acc = EF::ZERO;
        for (hi_idx, &w_hi) in eq_hi.iter().enumerate() {
            let chunk = &table[hi_idx * lo_len..(hi_idx + 1) * lo_len];
            let mut inner = EF::ZERO;
            for (&w_lo, &v) in eq_lo.iter().zip(chunk.iter()) {
                inner += w_lo * v;
            }
            acc += w_hi * inner;
        }
        acc
    };
    Ok(total)
}

/// Evaluate `fixed_value_bundle(tables, config)` at `point` directly from
/// `SparkTables` without materializing the 8-column flat bundle.
pub fn eval_fixed_value_bundle_streamed<EF: ExtField>(
    tables: &SparkTables,
    point: &[EF],
) -> Result<EF, SpartanWhirError> {
    let domain_size = tables.value_domain_size;
    if domain_size == 0 || !domain_size.is_power_of_two() {
        return Err(SpartanWhirError::invalid_config());
    }
    let value_bits = domain_size.ilog2() as usize;
    let col_bits = fixed_value_column_bits();
    if point.len() != value_bits + col_bits {
        return Err(SpartanWhirError::InvalidNumVariables);
    }
    let col_eq = EqPolynomial::evals_from_point(&point[..col_bits]);
    let base_pt = &point[col_bits..];

    let cols: [&[F]; 7] = [
        &tables.rows,
        &tables.cols,
        &tables.val_a,
        &tables.val_b,
        &tables.val_c,
        &tables.read_ts_row,
        &tables.read_ts_col,
    ];
    let mut acc = EF::ZERO;
    for (c, slice) in cols.iter().enumerate() {
        acc += col_eq[c] * eval_base_slice_streamed(slice, base_pt)?;
    }

    if crate::spark_fixed_audit_is_embedded(
        tables.value_domain_size,
        tables.row_memory_size,
        tables.col_memory_size,
    ) {
        let mem_dom = tables.row_memory_size.max(tables.col_memory_size);
        let mem_bits = mem_dom.ilog2() as usize;
        let row_bits = tables.audit_ts_row.len().ilog2() as usize;
        let col_audit_bits = tables.audit_ts_col.len().ilog2() as usize;

        // audit_ts_row sits at [0 .. row_memory_size] inside column 7.
        let mut row_prefix = EF::ONE;
        for &coord in &base_pt[..(value_bits - row_bits)] {
            row_prefix *= EF::ONE - coord;
        }
        let row_eval = eval_base_slice_streamed(
            &tables.audit_ts_row,
            &base_pt[(value_bits - row_bits)..],
        )?;

        // audit_ts_col sits at [mem_dom .. mem_dom + col_memory_size] inside column 7.
        let axis_pos = value_bits - mem_bits - 1;
        let mut col_prefix = EF::ONE;
        for &coord in &base_pt[..axis_pos] {
            col_prefix *= EF::ONE - coord;
        }
        col_prefix *= base_pt[axis_pos];
        for &coord in &base_pt[(axis_pos + 1)..(value_bits - col_audit_bits)] {
            col_prefix *= EF::ONE - coord;
        }
        let col_eval = eval_base_slice_streamed(
            &tables.audit_ts_col,
            &base_pt[(value_bits - col_audit_bits)..],
        )?;

        acc += col_eq[7] * (row_prefix * row_eval + col_prefix * col_eval);
    }

    Ok(acc)
}

/// Evaluate `fixed_audit_bundle(tables, audit_config)` at `point` without
/// materializing the 2-column audit bundle.
pub fn eval_fixed_audit_bundle_streamed<EF: ExtField>(
    tables: &SparkTables,
    audit_num_variables: usize,
    point: &[EF],
) -> Result<EF, SpartanWhirError> {
    let col_bits = fixed_audit_column_bits();
    if point.len() != audit_num_variables || audit_num_variables < col_bits {
        return Err(SpartanWhirError::InvalidNumVariables);
    }
    let audit_mem_bits = audit_num_variables - col_bits;
    let base_pt = &point[col_bits..];

    let row_bits = tables.audit_ts_row.len().ilog2() as usize;
    let col_bits_len = tables.audit_ts_col.len().ilog2() as usize;

    let mut row_prefix = EF::ONE;
    for &coord in &base_pt[..(audit_mem_bits - row_bits)] {
        row_prefix *= EF::ONE - coord;
    }
    let row_eval = eval_base_slice_streamed(
        &tables.audit_ts_row,
        &base_pt[(audit_mem_bits - row_bits)..],
    )?;

    let mut col_prefix = EF::ONE;
    for &coord in &base_pt[..(audit_mem_bits - col_bits_len)] {
        col_prefix *= EF::ONE - coord;
    }
    let col_eval = eval_base_slice_streamed(
        &tables.audit_ts_col,
        &base_pt[(audit_mem_bits - col_bits_len)..],
    )?;

    Ok((EF::ONE - point[0]) * row_prefix * row_eval + point[0] * col_prefix * col_eval)
}

struct SliceCommittedView<'a> {
    num_variables: usize,
    poly: &'a [F],
}

impl<EF: ExtField> CommittedPolynomialView<EF> for SliceCommittedView<'_> {
    fn num_variables(&self) -> usize {
        self.num_variables
    }

    fn polynomial(&self) -> &[F] {
        self.poly
    }
}

/// Extract ONLY the base columns belonging to a single `SparkReadCoordinateGroup`
/// directly from `(&erow, &ecol)`, eliminating the full 10-column allocation and
/// per-group `.to_vec()` copy.
fn extract_read_group_columns<EF: ExtField>(
    erow: &[EF],
    ecol: &[EF],
    group: SparkReadCoordinateGroup,
) -> Result<Vec<F>, SpartanWhirError> {
    let domain_size = erow.len();
    if domain_size == 0 || !domain_size.is_power_of_two() || ecol.len() != domain_size {
        return Err(SpartanWhirError::InvalidPolynomialLength);
    }
    let dim = EF::DIMENSION;
    let total_len = domain_size
        .checked_mul(group.column_count)
        .ok_or_else(SpartanWhirError::invalid_config)?;
    let mut out = vec![F::ZERO; total_len];
    for local_col in 0..group.column_count {
        let global_col = group.column_start + local_col;
        let dst = &mut out[local_col * domain_size..(local_col + 1) * domain_size];
        if global_col < dim {
            for (d, val) in dst.iter_mut().zip(erow.iter()) {
                *d = val.as_basis_coefficients_slice()[global_col];
            }
        } else {
            let coord = global_col - dim;
            if coord >= dim {
                return Err(SpartanWhirError::invalid_config());
            }
            for (d, val) in dst.iter_mut().zip(ecol.iter()) {
                *d = val.as_basis_coefficients_slice()[coord];
            }
        }
    }
    Ok(out)
}

fn build_zk_whir_config_for<E>(
    config: &ZkWhirPcsConfig,
    num_outer_rounds: usize,
    num_inner_rounds: usize,
    requested_security_bits: u32,
) -> Result<(ZkWhirConfig<E::EF, F, E::Challenger>, [MaskGroupShape; 3]), SpartanWhirError>
where
    E: FullZkPoseidonEngine,
    E::EF: ExtField,
    E::Challenger: FieldChallenger<F> + GrindingChallenger<Witness = F>,
    StandardUniform: Distribution<E::EF>,
{
    config.validate()?;
    validate_full_zk_security::<E::EF>(
        config,
        num_outer_rounds,
        num_inner_rounds,
        requested_security_bits,
    )?;
    let relation_security_level = config
        .base
        .security
        .security_level_bits
        .checked_add(FULL_ZK_SECURITY_SLACK_BITS)
        .ok_or_else(SpartanWhirError::invalid_config)?;
    let base = &config.base;
    let protocol_params = ProtocolParameters {
        starting_log_inv_rate: base.whir.starting_log_inv_rate,
        round_log_inv_rates: poseidon_round_log_inv_rates(
            base.num_variables,
            &base.whir.effective_folding_schedule(),
            base.whir.starting_log_inv_rate,
            base.whir.rs_domain_initial_reduction_factor,
            &base.whir.round_log_inv_rates,
        )?,
        folding_factor: map_poseidon_folding_schedule(&base.whir.effective_folding_schedule()),
        soundness_type: map_soundness_assumption(base.security.soundness_assumption),
        security_level: relation_security_level as usize,
        pow_bits: base.whir.pow_bits as usize,
    };
    let mut whir_config = ZkWhirConfig::<E::EF, F, E::Challenger>::new(
        base.num_variables,
        protocol_params,
        ZkParameters {
            ell_zk: config.ell_zk,
            mask_log_inv_rate: config.mask_log_inv_rate,
        },
    )
    .map_err(map_zk_config_error)?;
    whir_config = whir_config
        .with_fresh_mask_batching(config.fresh_mask_batching)
        .with_sumcheck_mask_packing(config.mask_packing.sumchecks())
        .map_err(map_zk_config_error)?;
    apply_hiding_terminal_budget(&mut whir_config)?;

    let randomness_len = whir_config.mask_queries;
    let log_inv_rate = whir_config.zk.mask_log_inv_rate;
    let inner_width = num_outer_rounds
        .checked_mul(3)
        .ok_or_else(SpartanWhirError::invalid_config)?;
    let checked_shape = |message_len: usize| -> Result<p3_whir::pcs::zk::MaskCodeShape, SpartanWhirError> {
        let unencoded = message_len
            .checked_add(randomness_len)
            .ok_or_else(SpartanWhirError::invalid_config)?;
        let log_dom = p3_util::log2_ceil_usize(unencoded)
            .checked_add(log_inv_rate)
            .ok_or_else(SpartanWhirError::invalid_config)?;
        if log_dom > E::EF::TWO_ADICITY || log_dom >= usize::BITS as usize {
            return Err(SpartanWhirError::invalid_config());
        }
        Ok(p3_whir::pcs::zk::MaskCodeShape {
            message_len,
            randomness_len,
            domain_size: 1usize << log_dom,
        })
    };
    let shapes = [
        MaskGroupShape {
            shape: checked_shape(4)?,
            width: inner_width,
        },
        MaskGroupShape {
            shape: checked_shape(8)?,
            width: num_outer_rounds,
        },
        whir_config.sumcheck_mask_group(num_inner_rounds),
    ];
    let application = combined_application_mask_shape(shapes[0], shapes[1], config.mask_packing)?;
    for group in whir_config
        .mask_groups()
        .into_iter()
        .chain([application, shapes[2]])
    {
        if group.shape.domain_size.ilog2() as usize > E::EF::TWO_ADICITY {
            return Err(SpartanWhirError::invalid_config());
        }
    }
    Ok((whir_config, shapes))
}

/// Compact Full-ZK proving key that drops `spark_fixed_prover_data`,
/// `direct_multiply_layout`, and `direct_bind_layout` after setup.
pub struct StagedPoseidonZkProvingKey<E>
where
    E: FullZkPoseidonEngine,
    E::EF: ExtField,
    E::Challenger: FieldChallenger<F> + GrindingChallenger<Witness = F>,
    Plonky3WhirPcs: FullZkPoseidonPcs<E>,
{
    pub matrix_closing: MatrixClosingMode,
    pub shape_canonical: R1csShape<F>,
    pub num_cons_unpadded: usize,
    pub num_vars_unpadded: usize,
    pub num_io: usize,
    pub security: SecurityConfig,
    pub whir_params: WhirParams,
    pub pcs_config: ZkWhirPcsConfig,
    pub spark_fixed_commitments: Option<SparkFixedCommitments<PoseidonZkCommitmentFor<E>>>,
    pub spark_pcs_configs: Option<SparkPcsConfigs>,
    pub spark_tables: Option<SparkTables>,
    pub domain_separator: DomainSeparator,
    marker: PhantomData<E>,
}

pub struct StagedSetupOutput<E>
where
    E: FullZkPoseidonEngine,
    E::EF: ExtField,
    E::Challenger: FieldChallenger<F> + GrindingChallenger<Witness = F>,
    Plonky3WhirPcs: FullZkPoseidonPcs<E>,
{
    pub pk: StagedPoseidonZkProvingKey<E>,
    pub vk: PoseidonZkVerifyingKeyFor<E>,
    pub setup_ms: f64,
    pub phase_samples: Vec<MemoryPhaseSample>,
}

pub struct StagedProveOutput<E>
where
    E: FullZkPoseidonEngine,
    E::EF: ExtField,
    E::Challenger: FieldChallenger<F> + GrindingChallenger<Witness = F>,
    StandardUniform: Distribution<E::EF>,
    Plonky3WhirPcs: FullZkPoseidonPcs<E>,
{
    pub proof: PoseidonZkProofFor<E>,
    pub prove_ms: f64,
    pub phase_samples: Vec<MemoryPhaseSample>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityBudgetReport {
    pub engine_digest_elems: usize,
    pub extension_degree: usize,
    pub extension_field_bits: usize,
    pub max_merkle_security_bits: u32,
    pub digest_total_bits: f64,
    pub classical_collision_bits: f64,
    pub quantum_bht_collision_bits: f64,
    pub requested_security_bits: u32,
    pub requested_merkle_security_bits: u32,
    pub soundness_assumption: String,
    pub derived_component_security_bits: u32,
    pub composed_budget: ComposedSecurityBudget,
    pub witness_num_vars: usize,
    pub witness_whir_rounds: usize,
    pub witness_final_queries: usize,
    pub witness_final_pow_bits: usize,
    pub witness_mask_queries: usize,
    pub witness_starting_pow_bits: u32,
    pub fixed_value_num_vars: Option<usize>,
    pub fixed_value_queries_round0: Option<usize>,
    pub fixed_value_final_queries: Option<usize>,
    pub fixed_value_pow_bits: Option<usize>,
    pub read_group_num_vars: Vec<usize>,
    pub read_group_final_queries: Vec<usize>,
    pub spark_metadata: Option<SparkTableMetadata>,
}

/// Inspect complete composed security budget, component security lift, WHIR
/// query counts, grinding bits, and collision bounds for any engine (`PoseidonEngine`,
/// `Poseidon1Engine`, `Poseidon12Engine`) without running setup commitments.
pub fn inspect_spark_security_budget<E>(
    shape: &R1csShape<F>,
    config: &PoseidonZkSetupConfig,
) -> Result<SecurityBudgetReport, SpartanWhirError>
where
    E: FullZkPoseidonEngine,
    E::EF: ExtField,
    E::Challenger: CanObserve<PoseidonZkCommitmentFor<E>>
        + FieldChallenger<F>
        + GrindingChallenger<Witness = F>,
    StandardUniform: Distribution<E::EF>,
    Plonky3WhirPcs: FullZkPoseidonPcs<E>,
{
    config
        .security
        .validate_for_max(E::MAX_MERKLE_SECURITY_BITS)?;
    shape.validate()?;
    let shape_canonical = shape.pad_regular()?;
    let num_variables = shape_canonical.num_vars.ilog2() as usize;
    let num_outer_rounds = shape_canonical.num_cons.ilog2() as usize;
    let num_inner_rounds = num_variables + 1;
    let provisional_base = WhirPcsConfig {
        num_variables,
        security: config.security,
        whir: config.whir_params.clone(),
    };
    provisional_base.validate()?;

    let spark_tables = match config.matrix_closing {
        MatrixClosingMode::DirectSparse => None,
        MatrixClosingMode::Spark => Some(crate::preprocess_spark_tables(&shape_canonical)?),
    };
    let (component_security, composed_budget, spark_pcs_configs) = match spark_tables.as_ref() {
        None => {
            let (sec, budget) = derive_direct_component_security_for_max::<E::EF>(
                &config.security,
                &provisional_base,
                num_outer_rounds,
                num_inner_rounds,
                SpartanSoundnessMode::FullZk {
                    inner_degree: config.ell_zk.saturating_sub(1).max(2),
                },
                E::MAX_MERKLE_SECURITY_BITS,
            )?;
            (sec, budget, None)
        }
        Some(tables) => {
            let prov_spark = spark_pcs_configs_for_tables::<E::EF>(
                &provisional_base,
                tables,
                config.spark_whir_params.as_ref(),
            )?;
            let (sec, budget) = derive_spark_component_security_for_max::<E::EF>(
                &config.security,
                &tables.metadata(),
                &provisional_base,
                &prov_spark,
                num_outer_rounds,
                num_inner_rounds,
                SpartanSoundnessMode::FullZk {
                    inner_degree: config.ell_zk.saturating_sub(1).max(2),
                },
                E::MAX_MERKLE_SECURITY_BITS,
            )?;
            let final_base = WhirPcsConfig {
                security: sec,
                ..provisional_base.clone()
            };
            let final_spark = spark_pcs_configs_for_tables::<E::EF>(
                &final_base,
                tables,
                config.spark_whir_params.as_ref(),
            )?;
            (sec, budget, Some(final_spark))
        }
    };

    let pcs_config = ZkWhirPcsConfig {
        base: WhirPcsConfig {
            security: component_security,
            ..provisional_base
        },
        ell_zk: config.ell_zk,
        mask_log_inv_rate: config.mask_log_inv_rate,
        fresh_mask_batching: crate::pcs_config::FreshMaskBatching::Separate,
        mask_packing: crate::pcs_config::MaskPacking::Off,
    };
    let (whir_config, _) = build_zk_whir_config_for::<E>(
        &pcs_config,
        num_outer_rounds,
        num_inner_rounds,
        config.security.effective_security_bits(),
    )?;

    let (
        fixed_value_num_vars,
        fixed_value_queries_round0,
        fixed_value_final_queries,
        fixed_value_pow_bits,
        read_group_num_vars,
        read_group_final_queries,
    ) = if let Some(ref sc) = spark_pcs_configs {
        let fv_cfg = E::build_plain_whir_config(&sc.fixed_value)?;
        let r0 = fv_cfg.round_parameters.first().map(|r| r.num_queries);
        let mut r_vars = Vec::new();
        let mut r_fq = Vec::new();
        for rc in &sc.read {
            let cfg = E::build_plain_whir_config(rc)?;
            r_vars.push(rc.num_variables);
            r_fq.push(cfg.final_queries);
        }
        (
            Some(sc.fixed_value.num_variables),
            r0,
            Some(fv_cfg.final_queries),
            Some(fv_cfg.final_pow_bits),
            r_vars,
            r_fq,
        )
    } else {
        (None, None, None, None, Vec::new(), Vec::new())
    };

    let field_bits = (2130706433.0_f64).log2();
    let digest_elems = <E as crate::SpartanWhirEngine>::DIGEST_ELEMS;
    let digest_total_bits = (digest_elems as f64) * field_bits;
    Ok(SecurityBudgetReport {
        engine_digest_elems: digest_elems,
        extension_degree: <E::EF as BasedVectorSpace<F>>::DIMENSION,
        extension_field_bits: E::EF::bits(),
        max_merkle_security_bits: E::MAX_MERKLE_SECURITY_BITS,
        digest_total_bits,
        classical_collision_bits: digest_total_bits / 2.0,
        quantum_bht_collision_bits: digest_total_bits / 3.0,
        requested_security_bits: config.security.security_level_bits,
        requested_merkle_security_bits: config.security.merkle_security_bits,
        soundness_assumption: alloc::format!("{:?}", config.security.soundness_assumption),
        derived_component_security_bits: component_security.security_level_bits,
        composed_budget,
        witness_num_vars: num_variables,
        witness_whir_rounds: whir_config.n_rounds(),
        witness_final_queries: whir_config.inner.final_queries,
        witness_final_pow_bits: whir_config.inner.final_pow_bits,
        witness_mask_queries: whir_config.mask_queries,
        witness_starting_pow_bits: config.whir_params.pow_bits,
        fixed_value_num_vars,
        fixed_value_queries_round0,
        fixed_value_final_queries,
        fixed_value_pow_bits,
        read_group_num_vars,
        read_group_final_queries,
        spark_metadata: spark_tables.as_ref().map(SparkTables::metadata),
    })
}

/// CPU convenience staged setup.
pub fn setup_poseidon_zk_staged<E>(
    shape: R1csShape<F>,
    config: PoseidonZkSetupConfig,
) -> Result<StagedSetupOutput<E>, SpartanWhirError>
where
    E: FullZkPoseidonEngine,
    E::EF: ExtField,
    E::Challenger: CanObserve<PoseidonZkCommitmentFor<E>>
        + CanSampleUniformBits<F>
        + FieldChallenger<F>
        + GrindingChallenger<Witness = F>
        + Clone
        + Send,
    StandardUniform: Distribution<E::EF>,
    Plonky3WhirPcs: FullZkPoseidonPcs<E>,
{
    setup_poseidon_zk_staged_with_backend(shape, config, shared_poseidon_dft(), E::full_zk_mmcs())
}

/// Staged low-memory Full-ZK setup generic over `(Dft, M)` (CPU or RTX 5080 GPU).
/// Drops `fixed_value_bundle` and its Merkle tree immediately after computing
/// the verifying-key commitment root.
pub fn setup_poseidon_zk_staged_with_backend<E, Dft, M>(
    shape: R1csShape<F>,
    config: PoseidonZkSetupConfig,
    dft: Dft,
    mmcs: M,
) -> Result<StagedSetupOutput<E>, SpartanWhirError>
where
    E: FullZkPoseidonEngine,
    E::EF: ExtField,
    E::Challenger: CanObserve<PoseidonZkCommitmentFor<E>>
        + CanSampleUniformBits<F>
        + FieldChallenger<F>
        + GrindingChallenger<Witness = F>
        + Clone
        + Send,
    StandardUniform: Distribution<E::EF>,
    Plonky3WhirPcs: FullZkPoseidonPcs<E>,
    Dft: TwoAdicSubgroupDft<F> + Clone + Send + Sync,
    M: Mmcs<F, Commitment = E::Commitment, MultiProof = <E::ZkMmcs as Mmcs<F>>::MultiProof>
        + Clone
        + Send
        + Sync,
{
    let t0 = Instant::now();
    let mut phase_samples = Vec::new();
    push_phase_sample(&mut phase_samples, "setup_start", t0);

    config
        .security
        .validate_for_max(E::MAX_MERKLE_SECURITY_BITS)?;
    shape.validate()?;

    let shape_canonical = shape.pad_regular()?;
    let num_variables = shape_canonical.num_vars.ilog2() as usize;
    let num_outer_rounds = shape_canonical.num_cons.ilog2() as usize;
    if num_outer_rounds == 0 {
        return Err(SpartanWhirError::invalid_config());
    }
    let provisional_base = WhirPcsConfig {
        num_variables,
        security: config.security,
        whir: config.whir_params.clone(),
    };
    provisional_base.validate()?;

    let spark_tables = match config.matrix_closing {
        MatrixClosingMode::DirectSparse => None,
        MatrixClosingMode::Spark => Some(crate::preprocess_spark_tables(&shape_canonical)?),
    };
    push_phase_sample(&mut phase_samples, "setup_spark_preprocessed", t0);

    let component_security = match spark_tables.as_ref() {
        None => {
            derive_direct_component_security_for_max::<E::EF>(
                &config.security,
                &provisional_base,
                num_outer_rounds,
                num_variables + 1,
                SpartanSoundnessMode::FullZk {
                    inner_degree: config.ell_zk.saturating_sub(1).max(2),
                },
                E::MAX_MERKLE_SECURITY_BITS,
            )?
            .0
        }
        Some(tables) => {
            let provisional_spark_configs = spark_pcs_configs_for_tables::<E::EF>(
                &provisional_base,
                tables,
                config.spark_whir_params.as_ref(),
            )?;
            derive_spark_component_security_for_max::<E::EF>(
                &config.security,
                &tables.metadata(),
                &provisional_base,
                &provisional_spark_configs,
                num_outer_rounds,
                num_variables + 1,
                SpartanSoundnessMode::FullZk {
                    inner_degree: config.ell_zk.saturating_sub(1).max(2),
                },
                E::MAX_MERKLE_SECURITY_BITS,
            )?
            .0
        }
    };

    let fresh_mask_batching = crate::pcs_config::FreshMaskBatching::Separate;
    let mask_packing = crate::pcs_config::MaskPacking::Off;
    let pcs_config = ZkWhirPcsConfig {
        base: WhirPcsConfig {
            security: component_security,
            ..provisional_base
        },
        ell_zk: config.ell_zk,
        mask_log_inv_rate: config.mask_log_inv_rate,
        fresh_mask_batching,
        mask_packing,
    };
    let (_, [inner_shape, outer_shape, _]) = build_zk_whir_config_for::<E>(
        &pcs_config,
        num_outer_rounds,
        num_variables + 1,
        config.security.effective_security_bits(),
    )?;
    combined_application_mask_shape(inner_shape, outer_shape, mask_packing)?;

    let transcript_spark_whir_params = match config.matrix_closing {
        MatrixClosingMode::DirectSparse => None,
        MatrixClosingMode::Spark => config.spark_whir_params.clone(),
    };
    let domain_separator = DomainSeparator::new_with_protocol_id(
        &full_zk_protocol_id_for::<E>(fresh_mask_batching, mask_packing),
        &shape_canonical,
        shape.num_cons,
        shape.num_vars,
        shape.num_io,
        &config.security,
        &config.whir_params,
        config.matrix_closing,
        transcript_spark_whir_params,
    )?;

    let (spark_pcs_configs, spark_fixed_commitments) = match config.matrix_closing {
        MatrixClosingMode::DirectSparse => (None, None),
        MatrixClosingMode::Spark => {
            let tables = spark_tables
                .as_ref()
                .ok_or_else(SpartanWhirError::invalid_config)?;
            let sc = spark_pcs_configs_for_tables::<E::EF>(
                &pcs_config.base,
                tables,
                config.spark_whir_params.as_ref(),
            )?;
            let mut setup_ch = <E as Plonky3PoseidonEngine>::challenger();

            // Commit fixed_value, extract ONLY root, and drop polynomial + tree immediately!
            let value_commitment = {
                let fv_whir = E::build_plain_whir_config(&sc.fixed_value)?;
                E::observe_plain_domain_separator(&fv_whir, &mut setup_ch);
                let value_bundle = fixed_value_bundle(tables, &sc.fixed_value)?;
                let poly = Poly::new(value_bundle);
                let (comm, _tree) = commit_base(
                    VariableOrder::Prefix,
                    &dft,
                    &mmcs,
                    &mut setup_ch,
                    &poly,
                    sc.fixed_value.whir.first_folding_factor(),
                    sc.fixed_value.whir.starting_log_inv_rate,
                );
                push_phase_sample(&mut phase_samples, "setup_fixed_value_committed", t0);
                comm
            };
            push_phase_sample(&mut phase_samples, "setup_fixed_value_dropped", t0);

            let audit_commitment = if crate::spark_fixed_audit_is_embedded(
                tables.value_domain_size,
                tables.row_memory_size,
                tables.col_memory_size,
            ) {
                None
            } else {
                let fa_whir = E::build_plain_whir_config(&sc.fixed_audit)?;
                E::observe_plain_domain_separator(&fa_whir, &mut setup_ch);
                let audit_bundle = fixed_audit_bundle(tables, &sc.fixed_audit)?;
                let poly = Poly::new(audit_bundle);
                let (comm, _tree) = commit_base(
                    VariableOrder::Prefix,
                    &dft,
                    &mmcs,
                    &mut setup_ch,
                    &poly,
                    sc.fixed_audit.whir.first_folding_factor(),
                    sc.fixed_audit.whir.starting_log_inv_rate,
                );
                Some(comm)
            };

            (
                Some(sc),
                Some(SparkFixedCommitments {
                    value: value_commitment,
                    audit: audit_commitment,
                }),
            )
        }
    };

    let spark_table_metadata = spark_tables.as_ref().map(SparkTables::metadata);
    let pk = StagedPoseidonZkProvingKey {
        matrix_closing: config.matrix_closing,
        shape_canonical: shape_canonical.clone(),
        num_cons_unpadded: shape.num_cons,
        num_vars_unpadded: shape.num_vars,
        num_io: shape.num_io,
        security: config.security,
        whir_params: config.whir_params.clone(),
        pcs_config: pcs_config.clone(),
        spark_fixed_commitments: spark_fixed_commitments.clone(),
        spark_pcs_configs: spark_pcs_configs.clone(),
        spark_tables,
        domain_separator: domain_separator.clone(),
        marker: PhantomData,
    };
    let vk = PoseidonZkVerifyingKeyFor::from_staged_parts(
        config.matrix_closing,
        shape_canonical,
        shape.num_cons,
        shape.num_vars,
        shape.num_io,
        config.security,
        config.whir_params,
        pcs_config,
        spark_fixed_commitments,
        spark_pcs_configs,
        spark_table_metadata,
        domain_separator,
    );
    push_phase_sample(&mut phase_samples, "setup_done", t0);
    Ok(StagedSetupOutput {
        pk,
        vk,
        setup_ms: t0.elapsed().as_secs_f64() * 1000.0,
        phase_samples,
    })
}

/// CPU convenience staged prover.
pub fn prove_poseidon_zk_staged<E, R>(
    pk: &StagedPoseidonZkProvingKey<E>,
    witness: &R1csWitness<F>,
    public_inputs: &[F],
    rng: &mut R,
) -> Result<StagedProveOutput<E>, SpartanWhirError>
where
    E: FullZkPoseidonEngine,
    E::EF: ExtField + Serialize + for<'de> Deserialize<'de>,
    E::Challenger: CanObserve<PoseidonZkCommitmentFor<E>>
        + CanSampleUniformBits<F>
        + FieldChallenger<F>
        + GrindingChallenger<Witness = F>
        + Clone
        + Send,
    StandardUniform: Distribution<E::EF> + Distribution<F>,
    Plonky3WhirPcs: FullZkPoseidonPcs<E>,
    <E::ZkMmcs as Mmcs<F>>::MultiProof: Serialize + for<'de> Deserialize<'de>,
    MaskGroupProverData<F, E::EF, E::ZkMmcs>: Send,
    R: Rng + CryptoRng,
{
    prove_poseidon_zk_staged_with_backend(
        pk,
        witness,
        public_inputs,
        shared_poseidon_dft(),
        E::full_zk_mmcs(),
        rng,
    )
}

/// Staged low-memory Full-ZK prover generic over `(Dft, M)` (CPU or RTX 5080 GPU).
///
/// Memory optimizations preserving 100% bit-exact transcript compatibility with
/// unmodified upstream `spartan-whir@14d6da42`:
/// 1. Builds & immediately drops `direct_multiply_layout` and `direct_bind_layout`.
/// 2. Evaluates SPARK fixed-table OOD points directly from `SparkTables` (`0 B` LDE).
/// 3. Streams SPARK read-table base columns one coordinate group at a time.
/// 4. Drops `read_tables` right after `prove_spark_batched_memory_products`.
/// 5. Opens SPARK `read` branch FIRST and drops all read Merkle trees BEFORE
///    hydrating `fixed_value` (verifying its root == `vk`), opening `fixed_value`,
///    and dropping `fixed_value` immediately.
pub fn prove_poseidon_zk_staged_with_backend<E, Dft, M, R>(
    pk: &StagedPoseidonZkProvingKey<E>,
    witness: &R1csWitness<F>,
    public_inputs: &[F],
    dft: Dft,
    mmcs: M,
    rng: &mut R,
) -> Result<StagedProveOutput<E>, SpartanWhirError>
where
    E: FullZkPoseidonEngine,
    E::EF: ExtField + Serialize + for<'de> Deserialize<'de>,
    E::Challenger: CanObserve<PoseidonZkCommitmentFor<E>>
        + CanSampleUniformBits<F>
        + FieldChallenger<F>
        + GrindingChallenger<Witness = F>
        + Clone
        + Send,
    StandardUniform: Distribution<E::EF> + Distribution<F>,
    Plonky3WhirPcs: FullZkPoseidonPcs<E>,
    Dft: TwoAdicSubgroupDft<F> + Clone + Send + Sync,
    M: Mmcs<F, Commitment = E::Commitment, MultiProof = <E::ZkMmcs as Mmcs<F>>::MultiProof>
        + Clone
        + Send
        + Sync,
    <E::ZkMmcs as Mmcs<F>>::MultiProof: Serialize + for<'de> Deserialize<'de>,
    MaskGroupProverData<F, E::EF, M>: Send,
    R: Rng + CryptoRng,
{
    let t0 = Instant::now();
    let mut phase_samples = Vec::new();
    push_phase_sample(&mut phase_samples, "prove_start", t0);

    if public_inputs.len() != pk.num_io {
        return Err(SpartanWhirError::InvalidPublicInputLength);
    }
    if witness.w.len() != pk.num_vars_unpadded {
        return Err(SpartanWhirError::InvalidWitnessLength);
    }

    let pcs_config = &pk.pcs_config;
    let num_outer_rounds = pk.shape_canonical.num_cons.ilog2() as usize;
    let num_inner_rounds = pk.shape_canonical.num_vars.ilog2() as usize + 1;
    if num_outer_rounds == 0 {
        return Err(SpartanWhirError::invalid_config());
    }

    let mut challenger = <E as Plonky3PoseidonEngine>::challenger();
    observe_poseidon_zk_context::<E>(
        &mut challenger,
        &pk.domain_separator,
        &pk.pcs_config,
        num_outer_rounds,
        num_inner_rounds,
        public_inputs,
    );

    let (whir_config, [inner_shape, outer_shape, inner_sumcheck_shape]) =
        build_zk_whir_config_for::<E>(
            &pk.pcs_config,
            num_outer_rounds,
            num_inner_rounds,
            pk.security.effective_security_bits(),
        )?;
    let application_shape =
        combined_application_mask_shape(inner_shape, outer_shape, pcs_config.mask_packing)?;
    let relation_shapes = [application_shape, inner_sumcheck_shape];
    let whir_prover = HidingWhirProver::new(&whir_config, &dft, &mmcs);

    let inner_messages = sample_inner_masks::<E::EF, _>(num_outer_rounds, rng);
    let outer_messages = sample_outer_masks::<E::EF, _>(num_outer_rounds, rng);
    let application_messages = combine_application_mask_vectors(
        inner_messages.clone(),
        outer_messages.clone(),
        outer_shape.shape.message_len,
        pcs_config.mask_packing,
        false,
    )?;
    let mut application_group = whir_prover
        .commit_mask_group(application_shape, application_messages, &mut challenger, rng)
        .map_err(|_| SpartanWhirError::WhirCommitFailed)?;
    let application_mask_commitment = application_group.commitment.clone();

    E::observe_relation_domain_separator(&whir_config, &relation_shapes, &mut challenger);
    let mut witness_padded = witness.w.clone();
    witness_padded.resize(pk.shape_canonical.num_vars, F::ZERO);
    let (witness_commitment, witness_prover_data) =
        whir_prover.commit(Poly::new(witness_padded.clone()), &mut challenger, rng);
    let instance = R1csInstance {
        public_inputs: public_inputs.to_vec(),
        witness_commitment,
    };
    push_phase_sample(&mut phase_samples, "witness_committed", t0);

    let z_full = build_z_full(witness_padded, pk.shape_canonical.num_vars, public_inputs);
    let (az, bz, cz) = {
        let z_short = matrix_z_slice(&z_full, pk.shape_canonical.num_vars, public_inputs.len())?;
        let mul_layout = pk.shape_canonical.direct_multiply_layout()?;
        pk.shape_canonical
            .multiply_vec_parallel_with_layout_unchecked(&mul_layout, z_short)?
    };
    let outer = prove_outer_zk_base_first_unchecked::<F, E::EF, _>(
        &pk.shape_canonical,
        az,
        bz,
        cz,
        &inner_messages,
        &outer_messages,
        &mut challenger,
    )?;
    challenger.observe_algebra_slice(&outer.outer_mask_evals);
    challenger.observe_algebra_slice(&[
        outer.masked_claims.0,
        outer.masked_claims.1,
        outer.masked_claims.2,
    ]);
    let rho = challenger.sample_algebra_element::<E::EF>();
    let batching = challenger.sample_algebra_element::<E::EF>();
    push_phase_sample(&mut phase_samples, "outer_sumcheck_done", t0);

    let product = {
        let t_x = EqPolynomial::evals_from_point_with_base::<F>(&outer.point.0);
        let bind_layout = pk.shape_canonical.direct_bind_layout()?;
        if z_full.len() > <F as Field>::Packing::WIDTH {
            let packed_weights = pk
                .shape_canonical
                .bind_row_vars_joint_packed_with_layout_unchecked::<E::EF>(
                    &bind_layout,
                    &t_x,
                    rho,
                )?;
            ProductPolynomial::new_base_packed(Poly::new(z_full), Poly::new(packed_weights))
        } else {
            let weights = pk
                .shape_canonical
                .bind_row_vars_joint_with_layout_unchecked::<E::EF>(&bind_layout, &t_x, rho)?;
            unpacked_inner_product::<E::EF>(z_full, weights)?
        }
    };

    let (inner_covectors, outer_covectors, joint_target) = application_relation(
        num_outer_rounds,
        &outer.point.0,
        outer.masked_claims,
        &outer.outer_mask_evals,
        rho,
        batching,
    );
    application_group.covectors = combine_application_mask_vectors(
        inner_covectors,
        outer_covectors,
        outer_shape.shape.message_len,
        pcs_config.mask_packing,
        true,
    )?;
    let application_aux = application_group.claim();
    let source_claim = joint_target - application_aux;
    let sumcheck_prover = SumcheckProver::new(product, source_claim);
    let extension_mmcs = ExtensionMmcs::new(mmcs.clone());
    let encoding = whir_config.sumcheck_mask.encoding::<E::EF>();
    let mut inner_sumcheck = ZkSumcheckData::default();
    let handoff = sumcheck_prover.into_zk_sumcheck_with_mask_packing(
        &mut inner_sumcheck,
        &encoding,
        &inner_sumcheck_shape.shape.encoding::<E::EF>(),
        pcs_config.mask_packing.sumchecks(),
        &extension_mmcs,
        num_inner_rounds,
        0,
        application_aux,
        &mut challenger,
        rng,
    );
    let inner_sumcheck_mask_commitment = handoff.mask_oracle.0.clone();
    let r_y = handoff.randomness.clone();
    let inner_epsilon = handoff.eps;
    let source_residual = handoff.residual_prover.claimed_sum();
    let residual_weights = handoff.residual_prover.weights();
    let [weighted_matrix_eval] = residual_weights.as_slice() else {
        return Err(SpartanWhirError::InvalidRoundCount);
    };
    let weighted_matrix_eval = *weighted_matrix_eval;

    let carry_scale = inner_epsilon * E::EF::TWO.exp_u64(num_inner_rounds as u64).inverse();
    scale_covectors(&mut application_group.covectors, carry_scale);
    let sumcheck_covectors = mask_residual_covectors_from_shape(
        num_inner_rounds,
        whir_config.sumcheck_mask.message_len,
        r_y.as_slice(),
    );
    let sumcheck_group = CommittedMaskGroupProverData {
        shape: inner_sumcheck_shape,
        commitment: inner_sumcheck_mask_commitment.clone(),
        messages: pack_mask_vectors(handoff.mask_messages, pcs_config.mask_packing.sumchecks()),
        randomness: handoff.mask_randomness,
        covectors: pack_mask_vectors(sumcheck_covectors, pcs_config.mask_packing.sumchecks()),
        prover_data: handoff.mask_oracle.1,
    };
    let joint_residual = source_residual + application_group.claim() + sumcheck_group.claim();
    push_phase_sample(&mut phase_samples, "inner_sumcheck_done", t0);

    let matrix_closing = match pk.matrix_closing {
        MatrixClosingMode::DirectSparse => ZkMatrixClosingProofFor::DirectSparse,
        MatrixClosingMode::Spark => {
            let spark_tables = pk
                .spark_tables
                .as_ref()
                .ok_or_else(SpartanWhirError::invalid_config)?;
            let spark_pcs_configs = pk
                .spark_pcs_configs
                .as_ref()
                .ok_or_else(SpartanWhirError::invalid_config)?;
            let expected_fixed_commitments = pk
                .spark_fixed_commitments
                .clone()
                .ok_or_else(SpartanWhirError::invalid_config)?;
            let audit_embedded = crate::spark_fixed_audit_is_embedded(
                spark_tables.value_domain_size,
                spark_tables.row_memory_size,
                spark_tables.col_memory_size,
            );

            // 1. Streamed Fixed OOD preparation (0 B LDE / bundle allocation!)
            let fv_whir_cfg = E::build_plain_whir_config(&spark_pcs_configs.fixed_value)?;
            E::observe_plain_domain_separator(&fv_whir_cfg, &mut challenger);
            challenger.observe(expected_fixed_commitments.value.clone());
            let mut fv_ood_answers = Vec::with_capacity(fv_whir_cfg.commitment_ood_samples);
            let mut fv_ood_pairs = Vec::with_capacity(fv_whir_cfg.commitment_ood_samples);
            for _ in 0..fv_whir_cfg.commitment_ood_samples {
                let pt = Point::expand_from_univariate(
                    challenger.sample_algebra_element(),
                    spark_pcs_configs.fixed_value.num_variables,
                );
                let eval = eval_fixed_value_bundle_streamed::<E::EF>(spark_tables, pt.as_slice())?;
                challenger.observe_algebra_element(eval);
                fv_ood_answers.push(eval);
                fv_ood_pairs.push((pt.as_slice().to_vec(), eval));
            }

            let mut fa_ood_answers = Vec::new();
            let mut fa_ood_pairs = Vec::new();
            if !audit_embedded {
                let fa_whir_cfg = E::build_plain_whir_config(&spark_pcs_configs.fixed_audit)?;
                let audit_comm = expected_fixed_commitments
                    .audit
                    .clone()
                    .ok_or_else(SpartanWhirError::invalid_config)?;
                E::observe_plain_domain_separator(&fa_whir_cfg, &mut challenger);
                challenger.observe(audit_comm);
                for _ in 0..fa_whir_cfg.commitment_ood_samples {
                    let pt = Point::expand_from_univariate(
                        challenger.sample_algebra_element(),
                        spark_pcs_configs.fixed_audit.num_variables,
                    );
                    let eval = eval_fixed_audit_bundle_streamed::<E::EF>(
                        spark_tables,
                        spark_pcs_configs.fixed_audit.num_variables,
                        pt.as_slice(),
                    )?;
                    challenger.observe_algebra_element(eval);
                    fa_ood_answers.push(eval);
                    fa_ood_pairs.push((pt.as_slice().to_vec(), eval));
                }
            }
            push_phase_sample(&mut phase_samples, "spark_fixed_ood_streamed", t0);

            // 2. Compute read tables and stream-commit one group at a time
            let r_y_mp = crate::MultilinearPoint(r_y.as_slice().to_vec());
            let read_tables =
                crate::compute_spark_read_tables(spark_tables, &outer.point, &r_y_mp)?;
            push_phase_sample(&mut phase_samples, "spark_read_tables_computed", t0);

            let domain_size = read_tables.erow.len();
            let groups = read_coordinate_groups::<E::EF>()?;
            if spark_pcs_configs.read.len() != groups.len() {
                return Err(SpartanWhirError::invalid_config());
            }
            // On large SPARK domains (>= 2^24), dropping read Merkle trees before
            // `prove_spark_batched_memory_products` avoids overlapping 2.7–5.3 GiB of
            // read trees with 3.2–7.5 GiB of ops/mem product sumcheck trees, and avoids
            // holding both read groups' trees in RAM at once.
            let stage_read_rehydrate = domain_size >= (1 << 24);
            let mut read_commitments = Vec::with_capacity(groups.len());
            let mut read_prover_data = Vec::with_capacity(groups.len());
            let mut read_commit_challengers = Vec::with_capacity(groups.len());
            for (cfg, &group) in spark_pcs_configs.read.iter().zip(&groups) {
                validate_spark_read_batch_config(
                    cfg,
                    domain_size.ilog2() as usize,
                    group.column_count,
                )?;
                let cols =
                    extract_read_group_columns(&read_tables.erow, &read_tables.ecol, group)?;
                let table = Table::new(RowMajorMatrix::new(cols, domain_size));
                let r_whir_cfg = E::build_plain_whir_config(cfg)?;
                E::observe_plain_domain_separator(&r_whir_cfg, &mut challenger);
                let challenger_before = if stage_read_rehydrate {
                    Some(challenger.clone())
                } else {
                    None
                };
                let read_pcs = WhirProver::<
                    E::EF,
                    F,
                    Dft,
                    M,
                    E::Challenger,
                    PrefixProver<F, E::EF>,
                >::new(r_whir_cfg, dft.clone(), mmcs.clone());
                let witness_tbl = <PrefixProver<F, E::EF> as Layout<F, E::EF>>::new_witness(
                    vec![table],
                    cfg.whir.first_folding_factor(),
                );
                let (comm, data) =
                    <WhirProver<_, _, _, _, _, _> as MultilinearPcs<E::EF, E::Challenger>>::commit(
                        &read_pcs,
                        witness_tbl,
                        &mut challenger,
                    );
                read_commitments.push(comm);
                read_commit_challengers.push(challenger_before);
                if stage_read_rehydrate {
                    drop(data);
                    read_prover_data.push(None);
                } else {
                    read_prover_data.push(Some(data));
                }
            }
            push_phase_sample(&mut phase_samples, "spark_read_committed", t0);

            // 3. Batched memory products sumcheck; drop read_tables now if read trees were kept.
            let (spark_products, product_claims) =
                crate::prove_spark_batched_memory_products_with_read_tables_and_leaf_claims(
                    spark_tables,
                    &outer.point,
                    &r_y_mp,
                    &read_tables,
                    &mut challenger,
                )?;
            let mut read_tables_opt = if stage_read_rehydrate {
                Some(read_tables)
            } else {
                drop(read_tables);
                None
            };
            push_phase_sample(
                &mut phase_samples,
                "spark_memory_products_done_read_tables_dropped",
                t0,
            );

            // 4. Independent transcript branches: open READ first & drop trees BEFORE hydrating FIXED!
            begin_spark_opening_branches(&mut challenger);
            let mut fixed_challenger =
                spark_opening_branch(&challenger, SparkOpeningBranch::Fixed);
            let mut read_challenger = spark_opening_branch(&challenger, SparkOpeningBranch::Read);

            // 4a. Open READ groups sequentially, rehydrating and dropping each group tree in turn
            let pts = read_opening_points(&product_claims)?;
            let pts_arr = [
                pts.erow_low,
                pts.erow_high,
                pts.erow_ops,
                pts.ecol_low,
                pts.ecol_high,
                pts.ecol_ops,
            ];
            let mut opening_groups = Vec::with_capacity(groups.len());
            for ((((cfg, &group), maybe_data), commitment), maybe_ch_before) in spark_pcs_configs
                .read
                .iter()
                .zip(&groups)
                .zip(read_prover_data.into_iter())
                .zip(read_commitments.into_iter())
                .zip(read_commit_challengers.into_iter())
            {
                let requests = spark_read_group_opening_requests::<E::EF>(group)?;
                let opening_columns = requests
                    .iter()
                    .map(|req| req.columns.clone())
                    .collect::<Vec<_>>();
                let opening_points = requests
                    .iter()
                    .map(|req| Point::new(pts_arr[req.logical_opening].0.clone()))
                    .collect::<Vec<_>>();
                let protocol =
                    spark_read_opening_protocol(cfg, group.column_count, &opening_columns)?;
                let r_whir_cfg = E::build_plain_whir_config(cfg)?;
                let read_pcs = WhirProver::<
                    E::EF,
                    F,
                    Dft,
                    M,
                    E::Challenger,
                    PrefixProver<F, E::EF>,
                >::new(r_whir_cfg, dft.clone(), mmcs.clone());
                let data = match maybe_data {
                    Some(d) => d,
                    None => {
                        let rt = read_tables_opt
                            .as_ref()
                            .ok_or_else(SpartanWhirError::invalid_config)?;
                        let mut ch_replay = maybe_ch_before
                            .ok_or_else(SpartanWhirError::invalid_config)?;
                        let cols = extract_read_group_columns(&rt.erow, &rt.ecol, group)?;
                        let table = Table::new(RowMajorMatrix::new(cols, domain_size));
                        let witness_tbl =
                            <PrefixProver<F, E::EF> as Layout<F, E::EF>>::new_witness(
                                vec![table],
                                cfg.whir.first_folding_factor(),
                            );
                        let (re_comm, re_data) =
                            <WhirProver<_, _, _, _, _, _> as MultilinearPcs<
                                E::EF,
                                E::Challenger,
                            >>::commit(&read_pcs, witness_tbl, &mut ch_replay);
                        if re_comm != commitment {
                            return Err(SpartanWhirError::WhirOpenFailed);
                        }
                        re_data
                    }
                };
                let pcs_proof = <WhirProver<_, _, _, _, _, _> as PrescribedPointPcs<
                    E::EF,
                    E::Challenger,
                >>::open_at(
                    &read_pcs,
                    data,
                    &protocol,
                    &opening_points,
                    &mut read_challenger,
                );
                let evals = pcs_proof
                    .evals
                    .iter()
                    .map(|batch| {
                        if !batch.next().is_empty() {
                            return Err(SpartanWhirError::invalid_config());
                        }
                        Ok(batch.current().to_vec())
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let plain_whir_proof: E::PlainProof = bincode::deserialize(
                    &bincode::serialize(&pcs_proof.whir)
                        .map_err(|_| SpartanWhirError::WhirOpenFailed)?,
                )
                .map_err(|_| SpartanWhirError::WhirOpenFailed)?;
                opening_groups.push(SparkReadGroupOpeningProof::from_parts(
                    cfg.num_variables,
                    group.column_start,
                    group.column_count,
                    commitment,
                    evals,
                    plain_whir_proof,
                ));
            }
            drop(read_tables_opt.take());
            let spark_read_openings = SparkReadOpeningProof {
                groups: opening_groups,
            };
            let read_evals =
                spark_read_table_opening_evals::<E, E::EF, Plonky3WhirPcs>(&spark_read_openings)?;
            validate_spark_read_opening_product_claims(&product_claims, &read_evals)?;
            let read_seal = seal_spark_opening_branch(&mut read_challenger);
            push_phase_sample(&mut phase_samples, "spark_read_opened_and_dropped", t0);

            // 4b. NOW hydrate fixed_value (0 overlap with read trees!), verify root, open, and DROP!
            let (value_evals, embedded_audit_evals, value_proof) = {
                let value_bundle = fixed_value_bundle(spark_tables, &spark_pcs_configs.fixed_value)?;
                let view = SliceCommittedView {
                    num_variables: spark_pcs_configs.fixed_value.num_variables,
                    poly: &value_bundle,
                };
                let (mut value_claims, value_evals) = fixed_value_opening_claims_from_prover_data(
                    &spark_pcs_configs.fixed_value,
                    &view,
                    &product_claims,
                )?;
                let expected_weights = [
                    value_evals.val_a_low,
                    value_evals.val_a_high,
                    value_evals.val_b_low,
                    value_evals.val_b_high,
                    value_evals.val_c_low,
                    value_evals.val_c_high,
                ];
                if product_claims.ops.dotproduct_weight_evals.as_slice() != expected_weights {
                    return Err(SpartanWhirError::SumcheckFailed);
                }
                let embedded_audit_evals = if audit_embedded {
                    let (claims, evals) = embedded_fixed_audit_opening_claims_from_prover_data(
                        &spark_pcs_configs.fixed_value,
                        &view,
                        spark_tables.row_memory_size,
                        spark_tables.col_memory_size,
                        &product_claims,
                    )?;
                    value_claims.extend(claims);
                    Some(evals)
                } else {
                    None
                };
                let value_statement = point_eval_statement::<E, E::EF>(&value_claims)?;
                let mut claims = statement_point_claims(
                    &value_statement,
                    spark_pcs_configs.fixed_value.num_variables,
                )?;
                observe_statement_point_claims(&claims, &mut fixed_challenger);
                claims.extend(
                    fv_ood_pairs
                        .into_iter()
                        .map(|(pt, ev)| (Point::new(pt), ev)),
                );
                let poly = Poly::new(value_bundle);
                let mut dummy_ch = <E as Plonky3PoseidonEngine>::challenger();
                let (hydrated_comm, merkle_tree) = commit_base(
                    VariableOrder::Prefix,
                    &dft,
                    &mmcs,
                    &mut dummy_ch,
                    &poly,
                    spark_pcs_configs.fixed_value.whir.first_folding_factor(),
                    spark_pcs_configs.fixed_value.whir.starting_log_inv_rate,
                );
                if hydrated_comm != expected_fixed_commitments.value {
                    return Err(SpartanWhirError::CommitmentMismatch);
                }
                push_phase_sample(&mut phase_samples, "spark_fixed_value_hydrated", t0);
                let layout = SpartanEqLayout {
                    polynomial: poly,
                    claims,
                    folding: spark_pcs_configs.fixed_value.whir.first_folding_factor(),
                    num_variables: spark_pcs_configs.fixed_value.num_variables,
                };
                let plain_pcs = WhirProver::new(fv_whir_cfg, dft.clone(), mmcs.clone());
                let raw_proof =
                    plain_pcs.prove(fv_ood_answers, &mut fixed_challenger, layout, merkle_tree);
                let value_proof: E::PlainProof = bincode::deserialize(
                    &bincode::serialize(&raw_proof)
                        .map_err(|_| SpartanWhirError::WhirOpenFailed)?,
                )
                .map_err(|_| SpartanWhirError::WhirOpenFailed)?;
                (value_evals, embedded_audit_evals, value_proof)
            };
            push_phase_sample(&mut phase_samples, "spark_fixed_value_opened_and_dropped", t0);

            let (audit_evals, audit_proof) = if audit_embedded {
                (
                    embedded_audit_evals.ok_or_else(SpartanWhirError::invalid_config)?,
                    None,
                )
            } else {
                let audit_bundle = fixed_audit_bundle(spark_tables, &spark_pcs_configs.fixed_audit)?;
                let view = SliceCommittedView {
                    num_variables: spark_pcs_configs.fixed_audit.num_variables,
                    poly: &audit_bundle,
                };
                let (audit_claims, audit_evals) = fixed_audit_opening_claims_from_prover_data(
                    &spark_pcs_configs.fixed_audit,
                    &view,
                    spark_tables.row_memory_size,
                    spark_tables.col_memory_size,
                    &product_claims,
                )?;
                let audit_statement = point_eval_statement::<E, E::EF>(&audit_claims)?;
                let mut claims = statement_point_claims(
                    &audit_statement,
                    spark_pcs_configs.fixed_audit.num_variables,
                )?;
                observe_statement_point_claims(&claims, &mut fixed_challenger);
                claims.extend(
                    fa_ood_pairs
                        .into_iter()
                        .map(|(pt, ev)| (Point::new(pt), ev)),
                );
                let poly = Poly::new(audit_bundle);
                let mut dummy_ch = <E as Plonky3PoseidonEngine>::challenger();
                let (hydrated_comm, merkle_tree) = commit_base(
                    VariableOrder::Prefix,
                    &dft,
                    &mmcs,
                    &mut dummy_ch,
                    &poly,
                    spark_pcs_configs.fixed_audit.whir.first_folding_factor(),
                    spark_pcs_configs.fixed_audit.whir.starting_log_inv_rate,
                );
                if Some(hydrated_comm) != expected_fixed_commitments.audit {
                    return Err(SpartanWhirError::CommitmentMismatch);
                }
                let fa_whir_cfg = E::build_plain_whir_config(&spark_pcs_configs.fixed_audit)?;
                let layout = SpartanEqLayout {
                    polynomial: poly,
                    claims,
                    folding: spark_pcs_configs.fixed_audit.whir.first_folding_factor(),
                    num_variables: spark_pcs_configs.fixed_audit.num_variables,
                };
                let plain_pcs = WhirProver::new(fa_whir_cfg, dft.clone(), mmcs.clone());
                let raw_proof =
                    plain_pcs.prove(fa_ood_answers, &mut fixed_challenger, layout, merkle_tree);
                let audit_proof: E::PlainProof = bincode::deserialize(
                    &bincode::serialize(&raw_proof)
                        .map_err(|_| SpartanWhirError::WhirOpenFailed)?,
                )
                .map_err(|_| SpartanWhirError::WhirOpenFailed)?;
                (audit_evals, Some(audit_proof))
            };

            let spark_fixed_openings = SparkFixedOpeningProof::from_parts(
                spark_pcs_configs.fixed_value.num_variables,
                fixed_value_column_bits(),
                spark_pcs_configs.fixed_audit.num_variables,
                fixed_audit_column_bits(),
                expected_fixed_commitments.value,
                expected_fixed_commitments.audit,
                SparkFixedTableOpeningEvals {
                    val_a_low: value_evals.val_a_low,
                    val_a_high: value_evals.val_a_high,
                    val_b_low: value_evals.val_b_low,
                    val_b_high: value_evals.val_b_high,
                    val_c_low: value_evals.val_c_low,
                    val_c_high: value_evals.val_c_high,
                    row_addr: value_evals.row_addr,
                    col_addr: value_evals.col_addr,
                    row_read_ts: value_evals.row_read_ts,
                    col_read_ts: value_evals.col_read_ts,
                    row_audit_ts: audit_evals.row_audit_ts,
                    col_audit_ts: audit_evals.col_audit_ts,
                },
                value_proof,
                audit_proof,
            );
            let fixed_seal = seal_spark_opening_branch(&mut fixed_challenger);
            merge_spark_opening_branches(&mut challenger, fixed_seal, read_seal);

            let spark_matrix_eval = matrix_eval_rlc(product_claims.matrix_evals, rho);
            if weighted_matrix_eval != inner_epsilon * spark_matrix_eval {
                return Err(SpartanWhirError::SparkMatrixEvaluationMismatch);
            }

            ZkMatrixClosingProofFor::Spark(ZkSparkClosingProofFor {
                spark_products,
                spark_fixed_openings,
                spark_read_openings,
            })
        }
    };

    let selector = r_y.as_slice()[0];
    let eval_public = evaluate_public_half(
        pk.shape_canonical.num_vars,
        public_inputs,
        &r_y.as_slice()[1..],
    )?;
    let public_term = weighted_matrix_eval * selector * eval_public;
    let mut relation = CommittedRelation::empty();
    relation.source.push_eq(
        Point::new(r_y.as_slice()[1..].to_vec()),
        weighted_matrix_eval * (E::EF::ONE - selector),
    );
    relation.target = joint_residual - public_term;
    let raw_pcs_proof = whir_prover
        .prove_relation(
            witness_prover_data,
            &relation,
            vec![application_group, sumcheck_group],
            &mut challenger,
            rng,
        )
        .map_err(|_| SpartanWhirError::WhirOpenFailed)?;
    let pcs_proof: PoseidonZkRelationProofFor<E> = bincode::deserialize(
        &bincode::serialize(&raw_pcs_proof).map_err(|_| SpartanWhirError::WhirOpenFailed)?,
    )
    .map_err(|_| SpartanWhirError::WhirOpenFailed)?;
    push_phase_sample(&mut phase_samples, "witness_relation_opened", t0);

    let proof = PoseidonZkProofFor {
        instance,
        proof: ZkSpartanProofFor {
            application_mask_commitment,
            outer_sumcheck: outer.proof,
            outer_claims: outer.masked_claims,
            outer_mask_evals: outer.outer_mask_evals,
            inner_sumcheck,
            inner_sumcheck_mask_commitment,
            matrix_closing,
            pcs_proof,
        },
    };
    Ok(StagedProveOutput {
        proof,
        prove_ms: t0.elapsed().as_secs_f64() * 1000.0,
        phase_samples,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        generate_satisfiable_fixture, recommended_octic_spark_fixed_whir_params,
        recommended_octic_spark_read_whir_params, recommended_octic_zk_whir_params,
        recommended_quintic_spark_fixed_whir_params, recommended_quintic_spark_read_whir_params,
        recommended_quintic_spark_zk_whir_params, Poseidon12OcticEngine, PoseidonQuinticEngine,
        QuinticExtension, SoundnessAssumption, SparkWhirParams, SyntheticR1csConfig,
        DEFAULT_ZK_ELL, DEFAULT_ZK_MASK_LOG_INV_RATE,
    };
    use rand::{RngExt, SeedableRng};

    #[test]
    fn streamed_fixed_value_and_audit_evals_match_dense_bundle() {
        for (num_constraints, log_vars) in [(16, 4), (32, 3), (8, 5), (64, 4)] {
            let fix = generate_satisfiable_fixture(&SyntheticR1csConfig {
                target_log2_witness_poly: log_vars,
                num_constraints,
                num_io: 2,
                a_terms_per_constraint: 2,
                b_terms_per_constraint: 2,
                seed: (num_constraints * 100 + log_vars) as u64,
            })
            .unwrap();
            let shape = fix.shape.pad_regular().unwrap();
            let tables = crate::preprocess_spark_tables(&shape).unwrap();
            let base = WhirPcsConfig {
                num_variables: shape.num_vars.ilog2() as usize,
                security: SecurityConfig {
                    security_level_bits: 100,
                    merkle_security_bits: 100,
                    soundness_assumption: SoundnessAssumption::JohnsonBound,
                },
                whir: recommended_quintic_spark_zk_whir_params(shape.num_vars.ilog2() as usize),
            };
            let sc = spark_pcs_configs_for_tables::<QuinticExtension>(&base, &tables, None).unwrap();
            let dense_val = fixed_value_bundle(&tables, &sc.fixed_value).unwrap();
            let poly_val = Poly::new(dense_val);
            let mut rng = rand::rngs::StdRng::seed_from_u64(42 + num_constraints as u64);
            let pt_val: Vec<QuinticExtension> = (0..sc.fixed_value.num_variables)
                .map(|_| rng.random())
                .collect();
            let expected = poly_val.eval_base(&Point::new(pt_val.clone()));
            let got = eval_fixed_value_bundle_streamed(&tables, &pt_val).unwrap();
            assert_eq!(
                got, expected,
                "fixed_value mismatch for ({num_constraints}, 2^{log_vars})"
            );

            let dense_aud = fixed_audit_bundle(&tables, &sc.fixed_audit).unwrap();
            let poly_aud = Poly::new(dense_aud);
            let pt_aud: Vec<QuinticExtension> = (0..sc.fixed_audit.num_variables)
                .map(|_| rng.random())
                .collect();
            let expected_aud = poly_aud.eval_base(&Point::new(pt_aud.clone()));
            let got_aud = eval_fixed_audit_bundle_streamed(
                &tables,
                sc.fixed_audit.num_variables,
                &pt_aud,
            )
            .unwrap();
            assert_eq!(
                got_aud, expected_aud,
                "fixed_audit mismatch for ({num_constraints}, 2^{log_vars})"
            );
        }
    }

    #[test]
    fn staged_quintic_116bit_proof_verifies_via_standard_vk() {
        let fix = generate_satisfiable_fixture(&SyntheticR1csConfig {
            target_log2_witness_poly: 7,
            num_constraints: 128,
            num_io: 2,
            a_terms_per_constraint: 2,
            b_terms_per_constraint: 2,
            seed: 777,
        })
        .unwrap();
        let num_vars = fix.shape.pad_regular().unwrap().num_vars.ilog2() as usize;
        let tables = crate::preprocess_spark_tables(&fix.shape.pad_regular().unwrap()).unwrap();
        let val_bits = tables.value_domain_size.ilog2() as usize;
        let aud_bits = tables.row_memory_size.max(tables.col_memory_size).ilog2() as usize;
        let cfg = PoseidonZkSetupConfig {
            matrix_closing: MatrixClosingMode::Spark,
            security: SecurityConfig {
                security_level_bits: 116,
                merkle_security_bits: 116,
                soundness_assumption: SoundnessAssumption::JohnsonBound,
            },
            whir_params: recommended_quintic_spark_zk_whir_params(num_vars),
            spark_whir_params: Some(SparkWhirParams {
                fixed_value: recommended_quintic_spark_fixed_whir_params(val_bits + 3),
                fixed_audit: recommended_quintic_spark_fixed_whir_params(aud_bits + 1),
                read: recommended_quintic_spark_read_whir_params(val_bits + 3),
            }),
            ell_zk: DEFAULT_ZK_ELL,
            mask_log_inv_rate: DEFAULT_ZK_MASK_LOG_INV_RATE,
        };
        let setup = setup_poseidon_zk_staged::<PoseidonQuinticEngine>(fix.shape.clone(), cfg).unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(999);
        let prove =
            prove_poseidon_zk_staged(&setup.pk, &fix.witness, &fix.public_inputs, &mut rng).unwrap();
        setup
            .vk
            .verify(&fix.public_inputs, &prove.proof)
            .expect("staged 116-bit Full-ZK proof must verify");
        let mut bad_pub = fix.public_inputs.clone();
        bad_pub[0] += F::ONE;
        assert!(setup.vk.verify(&bad_pub, &prove.proof).is_err());
    }

    #[test]
    fn staged_poseidon12_octic_128bit_proof_verifies_and_rejects_tamper() {
        let fix = generate_satisfiable_fixture(&SyntheticR1csConfig {
            target_log2_witness_poly: 7,
            num_constraints: 128,
            num_io: 2,
            a_terms_per_constraint: 2,
            b_terms_per_constraint: 2,
            seed: 1280,
        })
        .unwrap();
        let num_vars = fix.shape.pad_regular().unwrap().num_vars.ilog2() as usize;
        let tables = crate::preprocess_spark_tables(&fix.shape.pad_regular().unwrap()).unwrap();
        let val_bits = tables.value_domain_size.ilog2() as usize;
        let aud_bits = tables.row_memory_size.max(tables.col_memory_size).ilog2() as usize;
        let cfg = PoseidonZkSetupConfig {
            matrix_closing: MatrixClosingMode::Spark,
            security: SecurityConfig {
                security_level_bits: 128,
                merkle_security_bits: 128,
                soundness_assumption: SoundnessAssumption::JohnsonBound,
            },
            whir_params: recommended_octic_zk_whir_params(num_vars),
            spark_whir_params: Some(SparkWhirParams {
                fixed_value: recommended_octic_spark_fixed_whir_params(val_bits + 3),
                fixed_audit: recommended_octic_spark_fixed_whir_params(aud_bits + 1),
                read: recommended_octic_spark_read_whir_params(val_bits + 4),
            }),
            ell_zk: DEFAULT_ZK_ELL,
            mask_log_inv_rate: DEFAULT_ZK_MASK_LOG_INV_RATE,
        };
        let budget = inspect_spark_security_budget::<Poseidon12OcticEngine>(&fix.shape, &cfg).unwrap();
        assert_eq!(budget.engine_digest_elems, 12);
        assert_eq!(budget.extension_degree, 8);
        assert!(budget.composed_budget.attainable_bits >= 128);

        let setup = setup_poseidon_zk_staged::<Poseidon12OcticEngine>(fix.shape.clone(), cfg).unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(1281);
        let prove =
            prove_poseidon_zk_staged(&setup.pk, &fix.witness, &fix.public_inputs, &mut rng).unwrap();
        setup
            .vk
            .verify(&fix.public_inputs, &prove.proof)
            .expect("128-bit composed Poseidon12OcticEngine proof must verify");

        let mut bad_pub = fix.public_inputs.clone();
        bad_pub[0] += F::ONE;
        assert!(setup.vk.verify(&bad_pub, &prove.proof).is_err());

        // Also ensure 8-elem PoseidonEngine STILL rejects 128-bit security!
        let bad_8 = inspect_spark_security_budget::<PoseidonQuinticEngine>(
            &fix.shape,
            &PoseidonZkSetupConfig {
                matrix_closing: MatrixClosingMode::Spark,
                security: SecurityConfig {
                    security_level_bits: 128,
                    merkle_security_bits: 128,
                    soundness_assumption: SoundnessAssumption::JohnsonBound,
                },
                whir_params: recommended_quintic_spark_zk_whir_params(num_vars),
                spark_whir_params: None,
                ell_zk: DEFAULT_ZK_ELL,
                mask_log_inv_rate: DEFAULT_ZK_MASK_LOG_INV_RATE,
            },
        );
        assert!(
            bad_8.is_err(),
            "8-elem PoseidonEngine must enforce 123-bit Merkle ceiling"
        );
    }
}
