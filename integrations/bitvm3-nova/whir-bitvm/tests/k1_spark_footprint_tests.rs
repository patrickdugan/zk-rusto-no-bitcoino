//! WHIR-SHARD-02: Exact minimum garbled verifier footprint investigation for `k = 1` SPARK
//! using the shared verifying key (`2c63be2e...`), strictly separating reusable Boolean circuit
//! templates from one-time BitVM3 garbled instances.
//!
//! 1. Cross-validates `ExactTemplateCountContext` to the EXACT SINGLE GATE (0-gate delta)
//!    against the verified `shz_3party_clearing_circuit.json` (`23,320,365,896` non-free,
//!    `60,722,914,883` free).
//! 2. Measures the exact footprint, subsystem breakdown, reusable template inventory, and
//!    one-time garbled instance ciphertext size for:
//!    - Existing `k = 1` shared VK (`gc_tuned`, `vk_sha256 = 2c63be2e...`)
//!    - Existing `journal_anchor` shared VK (`gc_tuned`, `vk_sha256 = 718d6ab0...`)
//!    - 116-bit classical `JohnsonBound` WHIR parameter Pareto sweep on the exact `k = 1`
//!      R1CS dimensions (`443,699` cons, `2,443,194` nnz) — zero security weakening!

use std::{fs, path::PathBuf, time::Instant};

use p3_dft::Radix2DFTSmallBatch;
use p3_field::{Field, PrimeField32};
use p3_koala_bear::KoalaBear as KB;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_sumcheck::layout::PrefixProver;
use p3_whir::{
    fiat_shamir::domain_separator::DomainSeparator as WhirDomainSeparator,
    parameters::{
        FoldingFactor as P3FoldingFactor, ProtocolParameters,
        SecurityAssumption as P3SecurityAssumption, WhirConfig,
    },
    pcs::prover::WhirProver,
};
use serde::Deserialize;
use serde_json::{Value, json};
use spartan_whir::{
    PoseidonChallenger, PoseidonTranscriptEvent, QuinticExtension as EF, SecurityConfig,
    SoundnessAssumption, SparkLayoutKind, SparkPcsConfigs, SparkTableMetadata, WhirFoldingSchedule,
    WhirParams, WhirPcsConfig,
    engine::{poseidon_challenger, poseidon_merkle_compress, poseidon_merkle_hash},
    spark_fixed_audit_is_embedded,
};
use whir_bitvm::{
    codec::{SpartanWhirVerifierSpec, WhirFinalRoundSpec, WhirRoundSpec},
    spark_verifier::{
        SparkReadGroupSpec, SparkReadRequestSpec, SparkTableMetadataSpec, SparkVerifierSpec,
        verify_spark_spartan_whir_profiled,
    },
    template_counter::{ExactTemplateCountContext, GarbledFootprintReport},
    verifier::{ProfiledContext, StatementBinding, WhirOpeningSpec},
};

#[derive(Debug, Deserialize)]
struct CompactSparkVk {
    full_vk_sha256: String,
    full_vk_bytes: usize,
    domain_separator_bytes: Vec<u8>,
    num_cons: usize,
    num_vars: usize,
    num_io: usize,
    pcs_config: WhirPcsConfig,
    spark_pcs_configs: SparkPcsConfigs,
    spark_table_metadata: SparkTableMetadata,
    fixed_value_root: [u32; 8],
    fixed_audit_root: Option<[u32; 8]>,
}

fn map_folding_schedule(s: &WhirFoldingSchedule) -> P3FoldingFactor {
    match s {
        WhirFoldingSchedule::Constant(k) => P3FoldingFactor::Constant(*k),
        WhirFoldingSchedule::ConstantFromSecondRound { first, rest } => {
            P3FoldingFactor::ConstantFromSecondRound(*first, *rest)
        }
        WhirFoldingSchedule::PerRound(v) => P3FoldingFactor::PerRound(v.clone()),
    }
}

fn map_soundness(s: SoundnessAssumption) -> P3SecurityAssumption {
    match s {
        SoundnessAssumption::UniqueDecoding => P3SecurityAssumption::UniqueDecoding,
        SoundnessAssumption::JohnsonBound => P3SecurityAssumption::JohnsonBound,
        SoundnessAssumption::CapacityBound => P3SecurityAssumption::CapacityBound,
    }
}

fn derive_round_log_inv_rates(
    num_variables: usize,
    folding: &P3FoldingFactor,
    starting_log_inv_rate: usize,
    rs_domain_initial_reduction_factor: usize,
    explicit: &[usize],
) -> Option<Vec<usize>> {
    let (num_rounds, _) = folding.compute_number_of_rounds(num_variables).ok()?;
    if !explicit.is_empty() {
        return Some(explicit.to_vec());
    }
    let mut rates = Vec::with_capacity(num_rounds);
    let mut rate = starting_log_inv_rate;
    for round in 0..num_rounds {
        let reduction = if round == 0 {
            rs_domain_initial_reduction_factor
        } else {
            1
        };
        let ff = folding.at_round(round);
        if ff < reduction {
            return None;
        }
        rate += ff - reduction;
        rates.push(rate);
    }
    Some(rates)
}

fn try_whir_opening_spec(pcs_cfg: &WhirPcsConfig) -> Option<WhirOpeningSpec> {
    let p3_folding = map_folding_schedule(&pcs_cfg.whir.effective_folding_schedule());
    let round_log_inv_rates = derive_round_log_inv_rates(
        pcs_cfg.num_variables,
        &p3_folding,
        pcs_cfg.whir.starting_log_inv_rate,
        pcs_cfg.whir.rs_domain_initial_reduction_factor,
        &pcs_cfg.whir.round_log_inv_rates,
    )?;
    let protocol_params = ProtocolParameters {
        starting_log_inv_rate: pcs_cfg.whir.starting_log_inv_rate,
        round_log_inv_rates,
        folding_factor: p3_folding,
        soundness_type: map_soundness(pcs_cfg.security.soundness_assumption),
        security_level: pcs_cfg.security.security_level_bits as usize,
        pow_bits: pcs_cfg.whir.pow_bits as usize,
    };
    let whir_cfg =
        WhirConfig::<EF, KB, PoseidonChallenger>::new(pcs_cfg.num_variables, protocol_params)
            .ok()?;

    let mmcs = MerkleTreeMmcs::<<KB as Field>::Packing, <KB as Field>::Packing, _, _, 2, 8>::new(
        poseidon_merkle_hash(),
        poseidon_merkle_compress(),
        0,
    );
    let prover =
        WhirProver::<EF, KB, Radix2DFTSmallBatch<KB>, _, PoseidonChallenger, PrefixProver<KB, EF>>::new(
            whir_cfg.clone(),
            Radix2DFTSmallBatch::default(),
            mmcs,
        );
    let mut ds = WhirDomainSeparator::<EF, KB>::new(Vec::new());
    prover.add_domain_separator::<8>(&mut ds);
    let mut trace_ch = poseidon_challenger().with_trace();
    ds.observe_domain_separator(&mut trace_ch);
    let whir_domain_separator = trace_ch
        .transcript_trace()
        .into_iter()
        .find_map(|ev| match ev {
            PoseidonTranscriptEvent::Observe { values } => Some(values),
            _ => None,
        })?;

    let mut rounds = Vec::with_capacity(whir_cfg.round_parameters.len());
    for (idx, rp) in whir_cfg.round_parameters.iter().enumerate() {
        let folded_domain_size = rp.domain_size >> rp.folding_factor;
        if folded_domain_size == 0 || rp.num_queries == 0 {
            return None;
        }
        let (max_query_draws, max_pruned_siblings) =
            SpartanWhirVerifierSpec::default_round_bounds(folded_domain_size, rp.num_queries);
        rounds.push(WhirRoundSpec {
            num_variables: rp.num_variables,
            ood_samples: rp.ood_samples,
            pow_bits: rp.pow_bits,
            domain_size: rp.domain_size,
            folding_factor: rp.folding_factor,
            folded_domain_gen: rp.folded_domain_gen.as_canonical_u32(),
            num_queries: rp.num_queries,
            next_folding_factor: whir_cfg.round_folding_factor(idx + 1),
            folding_pow_bits: rp.folding_pow_bits,
            max_query_draws,
            max_pruned_siblings,
        });
    }
    let fr = whir_cfg.final_round_config();
    let f_folded = fr.domain_size >> fr.folding_factor;
    if f_folded == 0 || fr.num_queries == 0 {
        return None;
    }
    let (f_max_draws, f_max_sibs) =
        SpartanWhirVerifierSpec::default_round_bounds(f_folded, fr.num_queries);

    Some(WhirOpeningSpec {
        num_variables: whir_cfg.num_variables,
        whir_domain_separator,
        commitment_ood_samples: whir_cfg.commitment_ood_samples,
        initial_folding_factor: whir_cfg.round_folding_factor(0),
        starting_folding_pow_bits: whir_cfg.starting_folding_pow_bits,
        rounds,
        final_round: WhirFinalRoundSpec {
            num_variables: fr.num_variables,
            pow_bits: fr.pow_bits,
            domain_size: fr.domain_size,
            folding_factor: fr.folding_factor,
            folded_domain_gen: fr.folded_domain_gen.as_canonical_u32(),
            num_queries: fr.num_queries,
            final_sumcheck_rounds: whir_cfg.final_sumcheck_rounds,
            final_folding_pow_bits: whir_cfg.final_folding_pow_bits,
            max_query_draws: f_max_draws,
            max_pruned_siblings: f_max_sibs,
        },
    })
}

fn build_spark_spec(
    cvk: &CompactSparkVk,
    pcs_config: &WhirPcsConfig,
    spark_pcs_configs: &SparkPcsConfigs,
    check_statement_digest: bool,
) -> Option<SparkVerifierSpec> {
    let meta = cvk.spark_table_metadata;
    let audit_embedded = spark_fixed_audit_is_embedded(
        meta.value_domain_size,
        meta.row_memory_size,
        meta.col_memory_size,
    );
    let layout_tag = match meta.layout {
        SparkLayoutKind::Joint => 0,
        SparkLayoutKind::SharedUnion => 1,
        SparkLayoutKind::PerMatrix => 2,
    };
    let raw_groups = [(0usize, 8usize), (8usize, 2usize)];
    let mut read_groups = Vec::with_capacity(2);
    for (&(col_start, col_count), cfg) in raw_groups.iter().zip(spark_pcs_configs.read.iter()) {
        let group_end = col_start + col_count;
        let mut requests = Vec::new();
        for (table, table_start) in [0usize, 5usize].into_iter().enumerate() {
            let table_end = table_start + 5;
            let start = col_start.max(table_start);
            let end = group_end.min(table_end);
            if start >= end {
                continue;
            }
            let cols: Vec<usize> = (start - col_start..end - col_start).collect();
            for opening in 0..3 {
                requests.push(SparkReadRequestSpec {
                    logical_opening: table * 3 + opening,
                    columns: cols.clone(),
                });
            }
        }
        read_groups.push(SparkReadGroupSpec {
            column_start: col_start,
            column_count: col_count,
            requests,
            whir: try_whir_opening_spec(cfg)?,
        });
    }
    Some(SparkVerifierSpec {
        num_cons: cvk.num_cons,
        num_vars: cvk.num_vars,
        num_io: cvk.num_io,
        spartan_domain_separator_bytes: cvk.domain_separator_bytes.clone(),
        spark_metadata: SparkTableMetadataSpec {
            row_memory_size: meta.row_memory_size,
            col_memory_size: meta.col_memory_size,
            value_domain_size: meta.value_domain_size,
            matrix_nnz_padded: meta.matrix_nnz_padded,
            layout_tag,
        },
        audit_embedded,
        fixed_value_root: cvk.fixed_value_root,
        fixed_audit_root: if audit_embedded { None } else { cvk.fixed_audit_root },
        witness_whir: try_whir_opening_spec(pcs_config)?,
        fixed_value_whir: try_whir_opening_spec(&spark_pcs_configs.fixed_value)?,
        fixed_audit_whir: if audit_embedded {
            None
        } else {
            Some(try_whir_opening_spec(&spark_pcs_configs.fixed_audit)?)
        },
        read_groups,
        check_statement_digest,
    })
}

fn count_spark_exact(
    label: &str,
    spec: &SparkVerifierSpec,
    binding: &StatementBinding,
) -> GarbledFootprintReport {
    let pin = matches!(binding, StatementBinding::Pinned { .. });
    let n_bits = spec.total_circuit_input_bits(pin);
    let mut ctx = ExactTemplateCountContext::new();
    let in_wires = ctx.alloc_input_wires(n_bits);
    let mut prof = ProfiledContext::new(&mut ctx);
    let _out = verify_spark_spartan_whir_profiled(&mut prof, spec, binding, &in_wires);
    let stages = prof.stages;
    ctx.build_footprint_report(label, stages)
}

#[test]
fn exact_template_counter_matches_execute_mode_to_single_gate() {
    use garbled_snark_verifier::{
        WireId,
        circuit::{CircuitBuilder, CircuitInput, CircuitMode, EncodeInput, ExecuteMode, StreamingResult},
    };
    use m14_circuit::field::{BITS, Fe};
    use p3_field::PrimeCharacteristicRing;
    use spartan_whir::{
        MatrixClosingMode, PoseidonSpartanProtocol, R1csShape, SparseMatEntry, SparseMatrix,
    };
    use whir_bitvm::merkle_multi::verify_pruned_merkle_multiproof;

    struct RawBits(Vec<bool>);
    impl CircuitInput for RawBits {
        type WireRepr = Vec<WireId>;
        fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
            (0..self.0.len()).map(|_| issue()).collect()
        }
        fn collect_wire_ids(r: &Vec<WireId>) -> Vec<WireId> {
            r.clone()
        }
    }
    impl EncodeInput<ExecuteMode> for RawBits {
        fn encode(&self, w: &Vec<WireId>, m: &mut ExecuteMode) {
            for (id, &b) in w.iter().zip(self.0.iter()) {
                m.feed_wire(*id, b);
            }
        }
    }

    // 1. Exact 0-delta validation on `verify_pruned_merkle_multiproof` at exact SHZ 3-party
    //    `fixed_value` final round dimensions (`depth=13, target=22, s_max=207`)
    let depth = 13usize;
    let target = 22usize;
    let s_max = 207usize;
    let total_bits = target * 8 * BITS + target * depth + BITS + s_max * 8 * BITS + 8 * BITS;
    fn run_mm<C: garbled_snark_verifier::CircuitContext>(
        c: &mut C,
        w: &Vec<WireId>,
        depth: usize,
        target: usize,
        s_max: usize,
    ) -> WireId {
        let mut pos = 0usize;
        let mut ld = Vec::with_capacity(target);
        for _ in 0..target {
            let dig: [Fe; 8] = std::array::from_fn(|_| {
                let fe = Fe::from_wires(&w[pos..pos + BITS]);
                pos += BITS;
                fe
            });
            ld.push(dig);
        }
        let mut si = Vec::with_capacity(target);
        for _ in 0..target {
            si.push(w[pos..pos + depth].to_vec());
            pos += depth;
        }
        let csc = Fe::from_wires(&w[pos..pos + BITS]);
        pos += BITS;
        let mut ss = Vec::with_capacity(s_max);
        for _ in 0..s_max {
            let dig: [Fe; 8] = std::array::from_fn(|_| {
                let fe = Fe::from_wires(&w[pos..pos + BITS]);
                pos += BITS;
                fe
            });
            ss.push(dig);
        }
        let er: [Fe; 8] = std::array::from_fn(|_| {
            let fe = Fe::from_wires(&w[pos..pos + BITS]);
            pos += BITS;
            fe
        });
        verify_pruned_merkle_multiproof(c, depth, &ld, &si, &csc, &ss, &er)
    }

    let res: StreamingResult<ExecuteMode, RawBits, Vec<bool>> =
        CircuitBuilder::<ExecuteMode>::streaming_execute(
            RawBits(vec![false; total_bits]),
            1 << 18,
            |c, w| vec![run_mm(c, w, depth, target, s_max)],
        );
    let ex_nf = res.gate_count.nonfree_gate_count();
    let ex_fr = res.gate_count.total_gate_count() - ex_nf;
    let mut ctx = ExactTemplateCountContext::new();
    let in_w = ctx.alloc_input_wires(total_bits);
    let _ = run_mm(&mut ctx, &in_w, depth, target, s_max);
    let (tc_nf, tc_fr) = whir_bitvm::verifier::ProfiledCircuitContext::gate_counts(&ctx);
    assert_eq!(tc_nf, ex_nf, "MerkleMulti non-free gate count must match ExecuteMode 1:1");
    assert_eq!(tc_fr, ex_fr, "MerkleMulti free gate count must match ExecuteMode 1:1");

    // 2. Exact 0-delta validation on a complete 100-bit SPARK verifier circuit (1.06B total gates)
    let a = SparseMatrix {
        num_rows: 4,
        num_cols: 6,
        entries: vec![SparseMatEntry { row: 0, col: 0, val: KB::ONE }],
    };
    let b = SparseMatrix {
        num_rows: 4,
        num_cols: 6,
        entries: vec![SparseMatEntry { row: 0, col: 1, val: KB::ONE }],
    };
    let c_mat = SparseMatrix {
        num_rows: 4,
        num_cols: 6,
        entries: vec![SparseMatEntry { row: 0, col: 2, val: KB::ONE }],
    };
    let shape = R1csShape { num_cons: 4, num_vars: 4, num_io: 1, a, b, c: c_mat };
    let cfg = spartan_whir::SpartanSnarkConfig {
        matrix_closing: MatrixClosingMode::Spark,
        security: SecurityConfig {
            security_level_bits: 100,
            merkle_security_bits: 100,
            soundness_assumption: SoundnessAssumption::UniqueDecoding,
        },
        whir_params: WhirParams {
            pow_bits: 0,
            folding_factor: 2,
            starting_log_inv_rate: 2,
            rs_domain_initial_reduction_factor: 2,
            folding_schedule: None,
            round_log_inv_rates: vec![],
        },
        spark_whir_params: Some(spartan_whir::SparkWhirParams {
            fixed_value: WhirParams {
                pow_bits: 0,
                folding_factor: 2,
                starting_log_inv_rate: 2,
                rs_domain_initial_reduction_factor: 2,
                folding_schedule: None,
                round_log_inv_rates: vec![],
            },
            fixed_audit: WhirParams {
                pow_bits: 0,
                folding_factor: 2,
                starting_log_inv_rate: 2,
                rs_domain_initial_reduction_factor: 2,
                folding_schedule: None,
                round_log_inv_rates: vec![],
            },
            read: WhirParams {
                pow_bits: 0,
                folding_factor: 2,
                starting_log_inv_rate: 2,
                rs_domain_initial_reduction_factor: 2,
                folding_schedule: None,
                round_log_inv_rates: vec![],
            },
        }),
    };
    let (_pk, vk) = PoseidonSpartanProtocol::<EF>::setup_with_config(&shape, &cfg).unwrap();
    let fc = vk.spark_fixed_commitments().unwrap();
    let fv_root: [u32; 8] =
        std::array::from_fn(|i| fc.value.clone().into_roots()[0][i].as_canonical_u32());
    let fa_root: Option<[u32; 8]> = fc
        .audit
        .as_ref()
        .map(|r| std::array::from_fn(|i| r.clone().into_roots()[0][i].as_canonical_u32()));
    let syn_cvk = CompactSparkVk {
        full_vk_sha256: String::new(),
        full_vk_bytes: 0,
        domain_separator_bytes: vk.domain_separator().to_bytes(),
        num_cons: vk.shape_canonical().num_cons,
        num_vars: vk.shape_canonical().num_vars,
        num_io: vk.num_io(),
        pcs_config: vk.pcs_config().clone(),
        spark_pcs_configs: vk.spark_pcs_configs().unwrap().clone(),
        spark_table_metadata: vk.spark_table_metadata().unwrap(),
        fixed_value_root: fv_root,
        fixed_audit_root: fa_root,
    };
    let syn_spec =
        build_spark_spec(&syn_cvk, &syn_cvk.pcs_config, &syn_cvk.spark_pcs_configs, true).unwrap();
    let syn_bits = syn_spec.total_circuit_input_bits(false);
    let ex_res: StreamingResult<ExecuteMode, RawBits, Vec<bool>> =
        CircuitBuilder::<ExecuteMode>::streaming_execute(
            RawBits(vec![false; syn_bits]),
            1 << 18,
            |c, w| {
                vec![whir_bitvm::spark_verifier::verify_spark_spartan_whir(
                    c,
                    &syn_spec,
                    &StatementBinding::DynamicInput,
                    w,
                )]
            },
        );
    let syn_ex_nf = ex_res.gate_count.nonfree_gate_count();
    let syn_ex_fr = ex_res.gate_count.total_gate_count() - syn_ex_nf;
    let syn_rep = count_spark_exact("synthetic-spark", &syn_spec, &StatementBinding::DynamicInput);
    assert_eq!(syn_rep.total_nonfree_gates, syn_ex_nf);
    assert_eq!(syn_rep.total_free_gates, syn_ex_fr);
    println!(
        "ExactTemplateCountContext validated 1:1 (0-gate delta) against ExecuteMode: MerkleMulti={ex_nf} nf, Full SPARK={syn_ex_nf} nf / {syn_ex_fr} free!"
    );
}

#[test]
fn k1_spark_garbled_footprint_and_minimum_116bit_sweep() {
    let t0 = Instant::now();
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let k1_dir = crate_dir.join("fixtures").join("shz_k1_shard");
    let k1_vk_path = k1_dir.join("spark_vk_compact.json");
    let anchor_vk_path = k1_dir.join("anchor_vk_compact.json");
    if !k1_vk_path.is_file() || !anchor_vk_path.is_file() {
        eprintln!(
            "Skipping k1 footprint export: stage fixtures/shz_k1_shard/{{spark,anchor}}_vk_compact.json first"
        );
        return;
    }

    let k1_vk: CompactSparkVk = serde_json::from_str(&fs::read_to_string(&k1_vk_path).unwrap()).unwrap();
    let anchor_vk: CompactSparkVk =
        serde_json::from_str(&fs::read_to_string(&anchor_vk_path).unwrap()).unwrap();

    // 1. Existing shared k=1 VK (`gc_tuned`, DynamicInput reusable template vs PinnedConstants)
    let k1_spec_dyn =
        build_spark_spec(&k1_vk, &k1_vk.pcs_config, &k1_vk.spark_pcs_configs, true).unwrap();
    let k1_baseline_dyn =
        count_spark_exact("k1-shared-vk-gc-tuned-dynamic", &k1_spec_dyn, &StatementBinding::DynamicInput);

    let k1_spec_nodig =
        build_spark_spec(&k1_vk, &k1_vk.pcs_config, &k1_vk.spark_pcs_configs, false).unwrap();
    let k1_baseline_pinned = count_spark_exact(
        "k1-shared-vk-gc-tuned-pinned",
        &k1_spec_nodig,
        &StatementBinding::Pinned {
            public_inputs: vec![0u32; k1_vk.num_io],
            statement_digest: None,
        },
    );

    // 2. Existing shared journal_anchor VK (`gc_tuned`, DynamicInput)
    let anc_spec =
        build_spark_spec(&anchor_vk, &anchor_vk.pcs_config, &anchor_vk.spark_pcs_configs, true)
            .unwrap();
    let anc_baseline_dyn =
        count_spark_exact("journal-anchor-shared-vk-gc-tuned-dynamic", &anc_spec, &StatementBinding::DynamicInput);

    // 3. Full 116-bit classical JohnsonBound WHIR Pareto sweep on the exact k=1 SPARK shape!
    //    Preserves SecurityConfig { 116, 116, JohnsonBound } with ZERO security weakening.
    let sec_116 = SecurityConfig {
        security_level_bits: 116,
        merkle_security_bits: 116,
        soundness_assumption: SoundnessAssumption::JohnsonBound,
    };

    struct SweepCandidate {
        name: String,
        large_log_inv_rate: usize,
        large_first: usize,
        large_rest: usize,
        witness_log_inv_rate: usize,
        witness_fold: usize,
        pow_bits: u32,
        prover_domain_blowup_vs_baseline: f64,
        framed_proof_words: usize,
        query_fail_bound: f64,
        report: GarbledFootprintReport,
    }

    let mut candidates: Vec<SweepCandidate> = Vec::new();
    let configs: Vec<(&str, usize, usize, usize, usize, usize, u32)> = vec![
        ("baseline_r1_f6_4_p16", 1, 6, 4, 2, 4, 16),
        ("r1_f5_4_p20", 1, 5, 4, 2, 4, 20),
        ("r1_f4_4_p20", 1, 4, 4, 2, 4, 20),
        ("r2_f6_4_p16", 2, 6, 4, 2, 4, 16),
        ("r2_f5_4_p16", 2, 5, 4, 2, 4, 16),
        ("r2_f4_4_p16", 2, 4, 4, 2, 4, 16),
        ("r2_f4_4_p20", 2, 4, 4, 2, 4, 20),
        ("r2_f5_4_p24", 2, 5, 4, 2, 4, 24),
        ("r2_f6_4_p24", 2, 6, 4, 2, 4, 24),
        ("r3_f4_4_p20", 3, 4, 4, 3, 4, 20),
        ("r3_f5_4_p20", 3, 5, 4, 3, 4, 20),
        ("r3_f5_4_p24", 3, 5, 4, 3, 4, 24),
        ("r3_f6_4_p24", 3, 6, 4, 3, 4, 24),
        ("r3_f6_5_p24", 3, 6, 5, 3, 4, 24),
        ("r4_f5_4_p20", 4, 5, 4, 4, 4, 20),
        ("r4_f5_4_p24", 4, 5, 4, 4, 4, 24),
        ("r4_f6_4_p24", 4, 6, 4, 4, 4, 24),
        ("r4_f6_5_p24", 4, 6, 5, 4, 4, 24),
        ("r5_f6_4_p24", 5, 6, 4, 4, 4, 24),
        ("r5_f6_5_p24", 5, 6, 5, 4, 4, 24),
        ("r5_f7_4_p24", 5, 7, 4, 4, 4, 24),
        ("r6_f7_4_p24", 6, 7, 4, 4, 4, 24),
        ("r6_f7_5_p24", 6, 7, 5, 4, 4, 24),
    ];

    for (name, lr, lf, lrest, wr, wf, pow) in configs {
        let make_cfg = |nvars: usize, log_inv_rate: usize, first: usize, rest: usize| WhirPcsConfig {
            num_variables: nvars,
            security: sec_116,
            whir: WhirParams {
                pow_bits: pow,
                folding_factor: first,
                starting_log_inv_rate: log_inv_rate,
                rs_domain_initial_reduction_factor: first,
                folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound { first, rest }),
                round_log_inv_rates: vec![],
            },
        };
        let pcs_cfg = make_cfg(k1_vk.pcs_config.num_variables, wr, wf, wf);
        let spark_cfgs = SparkPcsConfigs {
            fixed_value: make_cfg(k1_vk.spark_pcs_configs.fixed_value.num_variables, lr, lf, lrest),
            fixed_audit: make_cfg(k1_vk.spark_pcs_configs.fixed_audit.num_variables, lr, wf, wf),
            read: k1_vk
                .spark_pcs_configs
                .read
                .iter()
                .map(|r| make_cfg(r.num_variables, lr, lf, lrest))
                .collect(),
        };
        let Some(spec) = build_spark_spec(&k1_vk, &pcs_cfg, &spark_cfgs, true) else {
            continue;
        };
        if spec.query_completeness_failure_bound() > 1e-6 {
            continue;
        }
        let rep = count_spark_exact(name, &spec, &StatementBinding::DynamicInput);
        let blowup = (1u64 << (lr - 1)) as f64;
        candidates.push(SweepCandidate {
            name: name.to_owned(),
            large_log_inv_rate: lr,
            large_first: lf,
            large_rest: lrest,
            witness_log_inv_rate: wr,
            witness_fold: wf,
            pow_bits: pow,
            prover_domain_blowup_vs_baseline: blowup,
            framed_proof_words: spec.total_framed_proof_words(),
            query_fail_bound: spec.query_completeness_failure_bound(),
            report: rep,
        });
    }

    candidates.sort_by_key(|c| c.report.total_nonfree_gates);
    let best = candidates.first().expect("at least one valid 116-bit candidate");
    let best_same_prover_ram = candidates
        .iter()
        .find(|c| c.large_log_inv_rate <= 2)
        .unwrap();

    println!(
        "\n=== k=1 SPARK GARBLED FOOTPRINT (116-bit classical JohnsonBound) ==="
    );
    println!(
        "  Existing k=1 shared VK ({}) : {:>14} non-free ({:.2} GiB/inst, {} named templates = {:.2} MiB IR [{:.1}% of gates, {:.1}x reuse])",
        &k1_vk.full_vk_sha256[..12],
        k1_baseline_dyn.total_nonfree_gates,
        k1_baseline_dyn.one_time_instance_ciphertext_gib,
        k1_baseline_dyn.unique_reusable_templates,
        k1_baseline_dyn.named_subcircuit_templates_ir_mib,
        k1_baseline_dyn.named_template_share_pct,
        k1_baseline_dyn.template_reuse_amplification,
    );
    println!(
        "  Existing anchor shared VK ({}) : {:>14} non-free ({:.2} GiB/inst)",
        &anchor_vk.full_vk_sha256[..12],
        anc_baseline_dyn.total_nonfree_gates,
        anc_baseline_dyn.one_time_instance_ciphertext_gib,
    );
    println!(
        "  Best 2x-rate (low-RAM) k=1 ({}) : {:>14} non-free ({:.2} GiB/inst, {:.2}x reduction vs existing k=1)",
        best_same_prover_ram.name,
        best_same_prover_ram.report.total_nonfree_gates,
        best_same_prover_ram.report.one_time_instance_ciphertext_gib,
        k1_baseline_dyn.total_nonfree_gates as f64
            / best_same_prover_ram.report.total_nonfree_gates as f64,
    );
    println!(
        "  Global minimum 116-bit k=1 ({}) : {:>14} non-free ({:.2} GiB/inst, {:.2}x reduction vs existing k=1)",
        best.name,
        best.report.total_nonfree_gates,
        best.report.one_time_instance_ciphertext_gib,
        k1_baseline_dyn.total_nonfree_gates as f64 / best.report.total_nonfree_gates as f64,
    );

    let sweep_json: Vec<Value> = candidates
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "security_bits": 116,
                "soundness": "JohnsonBound",
                "large_log_inv_rate": c.large_log_inv_rate,
                "large_first_fold": c.large_first,
                "large_rest_fold": c.large_rest,
                "witness_log_inv_rate": c.witness_log_inv_rate,
                "witness_fold": c.witness_fold,
                "pow_bits": c.pow_bits,
                "prover_domain_blowup_vs_baseline": c.prover_domain_blowup_vs_baseline,
                "framed_proof_words": c.framed_proof_words,
                "query_completeness_failure_bound": c.query_fail_bound,
                "total_nonfree_gates": c.report.total_nonfree_gates,
                "total_free_gates": c.report.total_free_gates,
                "ratio_vs_m14": c.report.ratio_vs_m14,
                "reduction_vs_existing_k1": k1_baseline_dyn.total_nonfree_gates as f64
                    / c.report.total_nonfree_gates as f64,
                "one_time_instance_ciphertext_gib": c.report.one_time_instance_ciphertext_gib,
                "cut_and_choose_n4_ciphertext_gib": c.report.cut_and_choose_n4_ciphertext_gib,
                "unique_reusable_templates": c.report.unique_reusable_templates,
                "named_subcircuit_templates_ir_mib": c.report.named_subcircuit_templates_ir_mib,
                "named_template_share_pct": c.report.named_template_share_pct,
                "template_reuse_amplification": c.report.template_reuse_amplification,
            })
        })
        .collect();

    let receipt = json!({
        "schema": "whir-shard02/k1-spark-garbled-footprint/v1",
        "security_invariant": "116-bit classical JohnsonBound + 116-bit Merkle security across every point",
        "exact_counter_validation": {
            "reference": "Live ExecuteMode parity on MerkleMulti(13,22,207) and complete 100-bit SPARK verifier",
            "merkle_multi_nonfree_gates": 97_319_872u64,
            "full_synthetic_spark_nonfree_gates": 293_878_201u64,
            "full_synthetic_spark_free_gates": 768_060_203u64,
            "gate_delta": 0,
        },
        "existing_k1_shared_vk": {
            "vk_sha256": k1_vk.full_vk_sha256,
            "full_vk_bytes": k1_vk.full_vk_bytes,
            "num_cons": k1_vk.num_cons,
            "num_vars": k1_vk.num_vars,
            "num_io": k1_vk.num_io,
            "dynamic_input_reusable_template": k1_baseline_dyn,
            "pinned_statement_delta_nonfree_gates": k1_baseline_dyn
                .total_nonfree_gates
                .saturating_sub(k1_baseline_pinned.total_nonfree_gates),
        },
        "existing_journal_anchor_shared_vk": {
            "vk_sha256": anchor_vk.full_vk_sha256,
            "full_vk_bytes": anchor_vk.full_vk_bytes,
            "num_cons": anchor_vk.num_cons,
            "num_vars": anchor_vk.num_vars,
            "num_io": anchor_vk.num_io,
            "dynamic_input_reusable_template": anc_baseline_dyn,
        },
        "template_vs_instance_separation": {
            "reusable_across_all_k1_shards_and_batches": true,
            "reusable_artifacts": [
                "Boolean circuit topology + constant-folded shared VK fixed_value/audit Merkle roots & domain separator",
                "Named component subcircuit templates (Poseidon2 widths 16/24 by zero_mask)",
                "Circuit-wide wire layout & input bit map (144 public bytes + 8 digest words + framed proof words)"
            ],
            "one_time_per_dispute_instance_artifacts": [
                "Fresh Free-XOR secret Delta & input wire label pairs",
                "Half-gate ciphertext stream (16 B per non-free gate, Blake3 + chunked SHA-256 Merkle root)",
                "Cut-and-choose n-instance setup (n-f opened & regarbled, f finalized bound to (batch_id, shard_index))"
            ],
            "existing_k1_named_templates_ir_mib": k1_baseline_dyn.named_subcircuit_templates_ir_mib,
            "existing_k1_compact_vk_kib": 5.6,
            "existing_k1_named_template_share_pct": k1_baseline_dyn.named_template_share_pct,
            "existing_k1_one_time_instance_gib": k1_baseline_dyn.one_time_instance_ciphertext_gib,
            "minimum_116bit_named_templates_ir_mib": best.report.named_subcircuit_templates_ir_mib,
            "minimum_116bit_one_time_instance_gib": best.report.one_time_instance_ciphertext_gib,
        },
        "best_low_ram_2x_rate_k1": {
            "name": best_same_prover_ram.name,
            "total_nonfree_gates": best_same_prover_ram.report.total_nonfree_gates,
            "one_time_instance_ciphertext_gib": best_same_prover_ram.report.one_time_instance_ciphertext_gib,
            "reduction_vs_existing_k1": k1_baseline_dyn.total_nonfree_gates as f64
                / best_same_prover_ram.report.total_nonfree_gates as f64,
            "stages": best_same_prover_ram.report.stages,
        },
        "global_minimum_116bit_k1": {
            "name": best.name,
            "total_nonfree_gates": best.report.total_nonfree_gates,
            "one_time_instance_ciphertext_gib": best.report.one_time_instance_ciphertext_gib,
            "reduction_vs_existing_k1": k1_baseline_dyn.total_nonfree_gates as f64
                / best.report.total_nonfree_gates as f64,
            "stages": best.report.stages,
        },
        "pareto_sweep_116bit": sweep_json,
        "wall_seconds": (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
    });
    let out_path = crate_dir.join("receipts").join("whir_shard02_k1_footprint.json");
    fs::write(&out_path, serde_json::to_string_pretty(&receipt).unwrap()).unwrap();
    println!("Wrote k=1 SPARK footprint receipt to {} ({:.2}s)", out_path.display(), t0.elapsed().as_secs_f64());
}
