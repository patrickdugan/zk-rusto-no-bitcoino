//! Complete SPARK-backed Spartan-WHIR verifier circuit over KoalaBear quintic extension
//! (`X^5 + X^2 - 1`) and Poseidon2 (`width 16 / 24`), built on M12/M14 `CircuitContext`.
//!
//! Replaces O(|A|+|B|+|C|) DirectSparse matrix evaluation (which exceeds ~150B gates for
//! Lightninger PQ-05's 3.65M nonzeros) with O(log N) SPARK batched grand-product memory
//! checking + authenticated SPARK fixed-table and read-table WHIR openings.
//!
//! Every Fiat-Shamir challenge — including the branched `Fixed`/`Read` transcript seals
//! and merges — is derived strictly inside the circuit, and every 32-bit framed word is
//! checked for canonicality (`< P`, bit 31 == 0) and exact stream consumption.
use garbled_snark_verifier::{CircuitContext, circuit::FALSE_WIRE};
use m12_gates::{self as g, W};
use m14_circuit::field::{self as f, Fe};
use serde::{Deserialize, Serialize};

use crate::{
    codec::{ParsedWhirRoundWires, TAG_NONE, TAG_SOME, WireWordReader},
    fast_field as ff,
    poseidon::{self, Challenger},
    quintic::{self as q, Q},
    sumcheck,
    verifier::{
        ParsedWhirOpeningWires, ProfiledCircuitContext, ProfiledContext, StageRecorder,
        StatementBinding, WhirOpeningSpec, compute_statement_digest, eq_point_eval,
        evaluate_public_half, expand_from_univariate, verify_whir_opening_core,
    },
};

pub const LVSP_MAGIC: [u32; 4] = [b'L' as u32, b'V' as u32, b'S' as u32, b'P' as u32];
pub const LVSP_VERSION: u32 = 1;

pub const SPARK_OPENING_BRANCH_DOMAIN: &[u8] = b"spartan-whir-spark-opening-branches-v3";
pub const SPARK_OPENING_BRANCH_END: &[u8] = b"spartan-whir-spark-opening-branch-end-v3";
pub const SPARK_OPENING_BRANCH_MERGE: &[u8] = b"spartan-whir-spark-opening-merge-v3";

pub const FIXED_VALUE_COLUMN_BITS: usize = 3; // 8 columns
pub const FIXED_AUDIT_COLUMN_BITS: usize = 1; // 2 columns

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SparkTableMetadataSpec {
    pub row_memory_size: usize,
    pub col_memory_size: usize,
    pub value_domain_size: usize,
    pub matrix_nnz_padded: usize,
    /// 0 = Joint, 1 = SharedUnion, 2 = PerMatrix
    pub layout_tag: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SparkReadRequestSpec {
    /// Logical opening index in `0..6`: [erow_low, erow_high, erow_ops, ecol_low, ecol_high, ecol_ops].
    pub logical_opening: usize,
    /// Local column indices inside this read group (`0..column_count`).
    pub columns: Vec<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SparkReadGroupSpec {
    pub column_start: usize,
    pub column_count: usize,
    pub requests: Vec<SparkReadRequestSpec>,
    pub whir: WhirOpeningSpec,
}

/// Complete trusted SPARK verifier configuration derived solely from an authenticated
/// `PoseidonVerifyingKey<QuinticExtension>` (never from untrusted proof bytes).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SparkVerifierSpec {
    pub num_cons: usize,
    pub num_vars: usize,
    pub num_io: usize,
    pub spartan_domain_separator_bytes: Vec<u8>,
    pub spark_metadata: SparkTableMetadataSpec,
    pub audit_embedded: bool,
    pub fixed_value_root: [u32; 8],
    pub fixed_audit_root: Option<[u32; 8]>,
    pub witness_whir: WhirOpeningSpec,
    pub fixed_value_whir: WhirOpeningSpec,
    pub fixed_audit_whir: Option<WhirOpeningSpec>,
    pub read_groups: Vec<SparkReadGroupSpec>,
    pub check_statement_digest: bool,
}

impl SparkVerifierSpec {
    pub fn num_rounds_x(&self) -> usize {
        self.num_cons.ilog2() as usize
    }

    pub fn num_rounds_y(&self) -> usize {
        self.num_vars.ilog2() as usize + 1
    }

    pub fn ops_layer_count(&self) -> usize {
        self.spark_metadata.value_domain_size.ilog2() as usize
    }

    pub fn mem_domain_size(&self) -> usize {
        self.spark_metadata
            .row_memory_size
            .max(self.spark_metadata.col_memory_size)
    }

    pub fn mem_layer_count(&self) -> usize {
        self.mem_domain_size().ilog2() as usize
    }

    /// Exact number of fixed (non-sibling) words in a canonical framed SPARK proof.
    pub fn fixed_word_count(&self) -> usize {
        let mut n = 0usize;
        // Header: magic[4] + version
        n += 5;
        // Statement: public_inputs + witness_commitment[8]
        n += self.num_io + 8;
        // Spartan: outer_rounds * 15 + outer_claims[3] * 5 + inner_rounds * 10 + witness_eval * 5
        n += self.num_rounds_x() * 15 + 15 + self.num_rounds_y() * 10 + 5;
        // SPARK memory product roots (8 quintics = 40) + dotproduct_claims (6 quintics = 30)
        n += 40 + 30;
        // proof_ops layers: for l in 0..ops_layers: l * 15 + 4*5 + 4*5 + (if last: 6*5*3)
        let ops_l = self.ops_layer_count();
        for l in 0..ops_l {
            n += l * 15 + 40;
            if l + 1 == ops_l {
                n += 90; // 6 left + 6 right + 6 weight
            }
        }
        // proof_mem layers: for l in 0..mem_layers: l * 15 + 40
        for l in 0..self.mem_layer_count() {
            n += l * 15 + 40;
        }
        // Fixed openings: value_commitment[8] + opt audit_commitment[8] + 12 evals (60 words)
        n += 8 + if self.audit_embedded { 0 } else { 8 } + 60;
        n += whir_fixed_word_count(&self.fixed_value_whir);
        if let Some(ref aud) = self.fixed_audit_whir {
            n += whir_fixed_word_count(aud);
        }
        // Read openings: for each group: commitment[8] + evals + whir
        for g in &self.read_groups {
            n += 8;
            let eval_count: usize = g.requests.iter().map(|r| r.columns.len()).sum();
            n += eval_count * 5;
            n += whir_fixed_word_count(&g.whir);
        }
        // Witness WHIR opening
        n += whir_fixed_word_count(&self.witness_whir);
        n
    }

    pub fn total_sibling_slots(&self) -> usize {
        let mut s = whir_max_sibling_slots(&self.fixed_value_whir);
        if let Some(ref aud) = self.fixed_audit_whir {
            s += whir_max_sibling_slots(aud);
        }
        for g in &self.read_groups {
            s += whir_max_sibling_slots(&g.whir);
        }
        s += whir_max_sibling_slots(&self.witness_whir);
        s
    }

    pub fn total_framed_proof_words(&self) -> usize {
        self.fixed_word_count() + self.total_sibling_slots() * 8
    }

    pub fn total_circuit_input_bits(&self, pin_statement_as_constants: bool) -> usize {
        let proof_bits = (self.total_framed_proof_words() + 1) * 32;
        if pin_statement_as_constants {
            proof_bits
        } else {
            let stmt_fe = self.num_io + if self.check_statement_digest { 8 } else { 0 };
            proof_bits + stmt_fe * 31
        }
    }

    pub fn query_completeness_failure_bound(&self) -> f64 {
        let mut total = self.fixed_value_whir.query_completeness_failure_bound();
        if let Some(ref aud) = self.fixed_audit_whir {
            total += aud.query_completeness_failure_bound();
        }
        for g in &self.read_groups {
            total += g.whir.query_completeness_failure_bound();
        }
        total += self.witness_whir.query_completeness_failure_bound();
        total.min(1.0)
    }
}

pub fn whir_fixed_word_count(spec: &WhirOpeningSpec) -> usize {
    let mut n = 0usize;
    // init_ood_len + init_ood*5
    n += 1 + spec.commitment_ood_samples * 5;
    // initial sumcheck
    let init_pow = if spec.starting_folding_pow_bits > 0 {
        spec.initial_folding_factor
    } else {
        0
    };
    n += 1 + spec.initial_folding_factor * 10 + 1 + init_pow;
    // rounds_len
    n += 1;
    for (idx, r) in spec.rounds.iter().enumerate() {
        n += 1 + 1 + 8; // Some + root_count + 8
        n += 1 + r.ood_samples * 5;
        n += 1; // pow_witness
        let elem_words = if idx == 0 { 1 } else { 5 };
        n += 1 + 1 + r.target_queries() * (1 + r.row_width() * elem_words) + 1;
        let sc_pow = if r.folding_pow_bits > 0 {
            r.next_folding_factor
        } else {
            0
        };
        n += 1 + r.next_folding_factor * 10 + 1 + sc_pow;
    }
    // final_poly
    n += 1 + 1 + spec.final_round.final_poly_len() * 5;
    // final_pow_witness
    n += 1;
    // final_openings
    let final_elem_words = if spec.rounds.is_empty() { 1 } else { 5 };
    n += 1
        + 1
        + spec.final_round.target_queries() * (1 + spec.final_round.row_width() * final_elem_words)
        + 1;
    // final_sumcheck
    if spec.final_round.final_sumcheck_rounds == 0 {
        n += 1;
    } else {
        let f_pow = if spec.final_round.final_folding_pow_bits > 0 {
            spec.final_round.final_sumcheck_rounds
        } else {
            0
        };
        n += 1 + 1 + spec.final_round.final_sumcheck_rounds * 10 + 1 + f_pow;
    }
    n
}

pub fn whir_max_sibling_slots(spec: &WhirOpeningSpec) -> usize {
    spec.rounds
        .iter()
        .map(|r| r.max_pruned_siblings)
        .sum::<usize>()
        + spec.final_round.max_pruned_siblings
}

/// Framed fixed-shape SPARK proof ready for circuit input encoding.
#[derive(Clone, Debug)]
pub struct FramedSparkProofWords {
    pub words: Vec<u32>,
    /// Exact unpadded word count (`fixed_word_count + 8 * sum(actual_sibling_counts)`).
    pub raw_word_len: u32,
}

impl FramedSparkProofWords {
    pub fn to_input_bits(
        &self,
        expected_public_inputs: Option<&[u32]>,
        expected_statement_digest: Option<&[u32; 8]>,
    ) -> Vec<bool> {
        let mut bits = Vec::with_capacity((self.words.len() + 1) * 32);
        for &w in &self.words {
            for b in 0..32 {
                bits.push(((w >> b) & 1) == 1);
            }
        }
        for b in 0..32 {
            bits.push(((self.raw_word_len >> b) & 1) == 1);
        }
        if let Some(pis) = expected_public_inputs {
            for &pi in pis {
                for b in 0..31 {
                    bits.push(((pi >> b) & 1) == 1);
                }
            }
        }
        if let Some(dig) = expected_statement_digest {
            for &w in dig {
                for b in 0..31 {
                    bits.push(((w >> b) & 1) == 1);
                }
            }
        }
        bits
    }
}

struct ParsedSparkLayerWires {
    rounds: Vec<[Q; 3]>,
    product_left_evals: [Q; 4],
    product_right_evals: [Q; 4],
    dotproduct_left_evals: Vec<Q>,
    dotproduct_right_evals: Vec<Q>,
    dotproduct_weight_evals: Vec<Q>,
}

struct ParsedSparkReadGroupWires {
    commitment: [Fe; 8],
    evals: Vec<Vec<Q>>,
    proof: ParsedWhirOpeningWires,
}

struct ParsedSparkProofWires {
    public_inputs: Vec<Fe>,
    witness_commitment: [Fe; 8],
    outer_rounds: Vec<[Q; 3]>,
    outer_claims: [Q; 3],
    inner_rounds: Vec<[Q; 2]>,
    witness_eval: Q,
    row_roots: [Q; 4], // [init, read, write, audit]
    col_roots: [Q; 4], // [init, read, write, audit]
    dotproduct_claims: [Q; 6],
    ops_layers: Vec<ParsedSparkLayerWires>,
    mem_layers: Vec<ParsedSparkLayerWires>,
    fixed_value_commitment: [Fe; 8],
    fixed_audit_commitment: Option<[Fe; 8]>,
    fixed_evals: [Q; 12], // [val_a_lo, hi, b_lo, hi, c_lo, hi, row_addr, col_addr, row_rts, col_rts, row_ats, col_ats]
    fixed_value_proof: ParsedWhirOpeningWires,
    fixed_audit_proof: Option<ParsedWhirOpeningWires>,
    read_groups: Vec<ParsedSparkReadGroupWires>,
    witness_proof: ParsedWhirOpeningWires,
    format_ok: W,
}

fn parse_whir_in_circuit<C: CircuitContext>(
    c: &mut C,
    rd: &mut WireWordReader<'_>,
    spec: &WhirOpeningSpec,
    sib_counts: &mut Vec<Fe>,
) -> ParsedWhirOpeningWires {
    rd.expect_const(c, spec.commitment_ood_samples as u32);
    let initial_ood_answers: Vec<Q> = (0..spec.commitment_ood_samples)
        .map(|_| rd.next_q(c))
        .collect();
    let (initial_sumcheck_polys, initial_sumcheck_pows) = rd.next_sumcheck(
        c,
        spec.initial_folding_factor,
        spec.starting_folding_pow_bits,
    );

    rd.expect_const(c, spec.rounds.len() as u32);
    let mut rounds = Vec::with_capacity(spec.rounds.len());
    for (idx, rspec) in spec.rounds.iter().enumerate() {
        rd.expect_const(c, TAG_SOME);
        rd.expect_const(c, 1);
        let commitment = rd.next_digest(c);
        rd.expect_const(c, rspec.ood_samples as u32);
        let ood_answers: Vec<Q> = (0..rspec.ood_samples).map(|_| rd.next_q(c)).collect();
        let pow_witness = rd.next_fe(c);
        let (openings, sc) = rd.next_openings(
            c,
            idx == 0,
            rspec.target_queries(),
            rspec.row_width(),
            rspec.max_pruned_siblings,
        );
        sib_counts.push(sc);
        let (sumcheck_polys, sumcheck_pows) =
            rd.next_sumcheck(c, rspec.next_folding_factor, rspec.folding_pow_bits);
        rounds.push(ParsedWhirRoundWires {
            commitment,
            ood_answers,
            pow_witness,
            openings,
            sumcheck_polys,
            sumcheck_pows,
        });
    }

    let fr = &spec.final_round;
    rd.expect_const(c, TAG_SOME);
    rd.expect_const(c, fr.final_poly_len() as u32);
    let final_poly: Vec<Q> = (0..fr.final_poly_len()).map(|_| rd.next_q(c)).collect();
    let final_pow_witness = rd.next_fe(c);
    let (final_openings, f_sc) = rd.next_openings(
        c,
        spec.rounds.is_empty(),
        fr.target_queries(),
        fr.row_width(),
        fr.max_pruned_siblings,
    );
    sib_counts.push(f_sc);

    let (final_sumcheck_polys, final_sumcheck_pows) = if fr.final_sumcheck_rounds == 0 {
        rd.expect_const(c, TAG_NONE);
        (vec![], vec![])
    } else {
        rd.expect_const(c, TAG_SOME);
        rd.next_sumcheck(c, fr.final_sumcheck_rounds, fr.final_folding_pow_bits)
    };

    ParsedWhirOpeningWires {
        initial_ood_answers,
        initial_sumcheck_polys,
        initial_sumcheck_pows,
        rounds,
        final_poly,
        final_pow_witness,
        final_openings,
        final_sumcheck_polys,
        final_sumcheck_pows,
    }
}

fn parse_spark_proof_in_circuit<C: CircuitContext>(
    c: &mut C,
    spec: &SparkVerifierSpec,
    proof_and_len_wires: &[W],
) -> ParsedSparkProofWires {
    let total_words = spec.total_framed_proof_words();
    assert_eq!(proof_and_len_wires.len(), (total_words + 1) * 32);

    let mut rd = WireWordReader::new(&proof_and_len_wires[..total_words * 32]);
    let mut sib_counts: Vec<Fe> = Vec::new();

    for &m in &LVSP_MAGIC {
        rd.expect_const(c, m);
    }
    rd.expect_const(c, LVSP_VERSION);

    let public_inputs: Vec<Fe> = (0..spec.num_io).map(|_| rd.next_fe(c)).collect();
    let witness_commitment = rd.next_digest(c);

    let outer_rounds: Vec<[Q; 3]> = (0..spec.num_rounds_x())
        .map(|_| std::array::from_fn(|_| rd.next_q(c)))
        .collect();
    let outer_claims: [Q; 3] = std::array::from_fn(|_| rd.next_q(c));
    let inner_rounds: Vec<[Q; 2]> = (0..spec.num_rounds_y())
        .map(|_| std::array::from_fn(|_| rd.next_q(c)))
        .collect();
    let witness_eval = rd.next_q(c);

    let row_roots: [Q; 4] = std::array::from_fn(|_| rd.next_q(c));
    let col_roots: [Q; 4] = std::array::from_fn(|_| rd.next_q(c));
    let dotproduct_claims: [Q; 6] = std::array::from_fn(|_| rd.next_q(c));

    let ops_l = spec.ops_layer_count();
    let mut ops_layers = Vec::with_capacity(ops_l);
    for l in 0..ops_l {
        let rounds: Vec<[Q; 3]> = (0..l)
            .map(|_| std::array::from_fn(|_| rd.next_q(c)))
            .collect();
        let product_left_evals: [Q; 4] = std::array::from_fn(|_| rd.next_q(c));
        let product_right_evals: [Q; 4] = std::array::from_fn(|_| rd.next_q(c));
        let (dotproduct_left_evals, dotproduct_right_evals, dotproduct_weight_evals) =
            if l + 1 == ops_l {
                (
                    (0..6).map(|_| rd.next_q(c)).collect(),
                    (0..6).map(|_| rd.next_q(c)).collect(),
                    (0..6).map(|_| rd.next_q(c)).collect(),
                )
            } else {
                (vec![], vec![], vec![])
            };
        ops_layers.push(ParsedSparkLayerWires {
            rounds,
            product_left_evals,
            product_right_evals,
            dotproduct_left_evals,
            dotproduct_right_evals,
            dotproduct_weight_evals,
        });
    }

    let mem_l = spec.mem_layer_count();
    let mut mem_layers = Vec::with_capacity(mem_l);
    for l in 0..mem_l {
        let rounds: Vec<[Q; 3]> = (0..l)
            .map(|_| std::array::from_fn(|_| rd.next_q(c)))
            .collect();
        let product_left_evals: [Q; 4] = std::array::from_fn(|_| rd.next_q(c));
        let product_right_evals: [Q; 4] = std::array::from_fn(|_| rd.next_q(c));
        mem_layers.push(ParsedSparkLayerWires {
            rounds,
            product_left_evals,
            product_right_evals,
            dotproduct_left_evals: vec![],
            dotproduct_right_evals: vec![],
            dotproduct_weight_evals: vec![],
        });
    }

    let fixed_value_commitment = rd.next_digest(c);
    let fixed_audit_commitment = if spec.audit_embedded {
        None
    } else {
        Some(rd.next_digest(c))
    };
    let fixed_evals: [Q; 12] = std::array::from_fn(|_| rd.next_q(c));
    let fixed_value_proof = parse_whir_in_circuit(c, &mut rd, &spec.fixed_value_whir, &mut sib_counts);
    let fixed_audit_proof = spec
        .fixed_audit_whir
        .as_ref()
        .map(|aud| parse_whir_in_circuit(c, &mut rd, aud, &mut sib_counts));

    let mut read_groups = Vec::with_capacity(spec.read_groups.len());
    for gspec in &spec.read_groups {
        let commitment = rd.next_digest(c);
        let evals: Vec<Vec<Q>> = gspec
            .requests
            .iter()
            .map(|req| (0..req.columns.len()).map(|_| rd.next_q(c)).collect())
            .collect();
        let proof = parse_whir_in_circuit(c, &mut rd, &gspec.whir, &mut sib_counts);
        read_groups.push(ParsedSparkReadGroupWires {
            commitment,
            evals,
            proof,
        });
    }

    let witness_proof = parse_whir_in_circuit(c, &mut rd, &spec.witness_whir, &mut sib_counts);
    assert_eq!(rd.word_idx, total_words);

    // Exact raw word consumption check: raw_word_len == fixed_word_count + 8 * sum(sib_counts)
    let raw_len_bits = &proof_and_len_wires[total_words * 32..(total_words + 1) * 32];
    let raw_len_msb_zero = g::not(c, raw_len_bits[31]);
    let raw_len_canon = f::is_canonical(c, &raw_len_bits[..31]);
    rd.checks.push(g::and(c, raw_len_msb_zero, raw_len_canon));
    let raw_len_fe = Fe::from_wires(&raw_len_bits[..31]);

    let mut sib_sum = Fe::zero();
    for sc in &sib_counts {
        sib_sum = ff::add_mod(c, &sib_sum, sc);
    }
    let mut sib_words = vec![FALSE_WIRE; 31];
    sib_words[3..31].copy_from_slice(&sib_sum.0[0..28]);
    let expected_raw_len = ff::add_mod(
        c,
        &Fe::constant(spec.fixed_word_count() as u32),
        &Fe(sib_words),
    );
    rd.checks.push(f::eq(c, &raw_len_fe, &expected_raw_len));

    let format_ok = ff::and_all_safe(c, &rd.checks);
    ParsedSparkProofWires {
        public_inputs,
        witness_commitment,
        outer_rounds,
        outer_claims,
        inner_rounds,
        witness_eval,
        row_roots,
        col_roots,
        dotproduct_claims,
        ops_layers,
        mem_layers,
        fixed_value_commitment,
        fixed_audit_commitment,
        fixed_evals,
        fixed_value_proof,
        fixed_audit_proof,
        read_groups,
        witness_proof,
        format_ok,
    }
}

fn observe_tag<C: CircuitContext>(c: &mut C, tr: &mut Challenger, tag: &[u8]) {
    tr.observe(c, &Fe::constant(tag.len() as u32));
    for &b in tag {
        tr.observe(c, &Fe::constant(b as u32));
    }
}

fn observe_point_claims<C: CircuitContext>(
    c: &mut C,
    tr: &mut Challenger,
    claims: &[(Vec<Q>, Q)],
) {
    tr.observe(c, &Fe::constant(claims.len() as u32));
    for (pt, val) in claims {
        for coord in pt {
            tr.observe_ext(c, coord);
        }
        tr.observe_ext(c, val);
    }
}

/// Big-endian column selector prefix + `base_point`: matches `rectangular_point` for fixed tables.
fn rectangular_point(column: usize, column_bits: usize, base_point: &[Q]) -> Vec<Q> {
    let mut pt = Vec::with_capacity(column_bits + base_point.len());
    for i in 0..column_bits {
        let bit = (column >> (column_bits - i - 1)) & 1;
        pt.push(if bit == 0 { Q::zero() } else { Q::one() });
    }
    pt.extend_from_slice(base_point);
    pt
}

/// `base_point` + little-endian column selector suffix: matches `PrefixProver` (`reverse_selectors = true`
/// + `Selector::lift_suffix`) used by `PrescribedPointPcs::verify_at` on SPARK read tables.
fn read_table_lifted_point(column: usize, column_bits: usize, base_point: &[Q]) -> Vec<Q> {
    let mut pt = Vec::with_capacity(base_point.len() + column_bits);
    pt.extend_from_slice(base_point);
    for i in 0..column_bits {
        let bit = (column >> i) & 1;
        pt.push(if bit == 0 { Q::zero() } else { Q::one() });
    }
    pt
}

fn low_block_memory_point(padded_point: &[Q], memory_size: usize, target_len: usize) -> Vec<Q> {
    let mem_bits = memory_size.ilog2() as usize;
    let suffix_start = padded_point.len() - mem_bits;
    let mut pt = vec![Q::zero(); target_len - mem_bits];
    pt.extend_from_slice(&padded_point[suffix_start..]);
    pt
}

/// Multiply a quintic element by basis element `X` mod `X^5 + X^2 - 1` (`X^5 = 1 - X^2`)
/// using ONLY 1 base subtraction (61 ANDs, 0 multiplications!).
fn mul_by_x<C: CircuitContext>(c: &mut C, a: &Q) -> Q {
    let c2 = ff::sub_mod(c, &a.0[1], &a.0[4]);
    Q([
        a.0[4].clone(),
        a.0[0].clone(),
        c2,
        a.0[2].clone(),
        a.0[3].clone(),
    ])
}

/// Recombine 5 quintic coordinate evaluations `sum_{k=0..5} evals[k] * X^k` via Horner + `mul_by_x`.
fn recombine_coordinate_evals<C: CircuitContext>(c: &mut C, evals: &[Q; 5]) -> Q {
    let mut acc = evals[4].clone();
    for k in (0..4).rev() {
        let shifted = mul_by_x(c, &acc);
        acc = q::add(c, &shifted, &evals[k]);
    }
    acc
}

/// `addr + beta * value + beta^2 * timestamp`
fn spark_memory_tuple_hash_eval<C: CircuitContext>(
    c: &mut C,
    addr: &Q,
    value: &Q,
    timestamp: &Q,
    beta: &Q,
    beta_sq: &Q,
) -> Q {
    let bv = q::mul(c, beta, value);
    let b2t = q::mul(c, beta_sq, timestamp);
    let t1 = q::add(c, addr, &bv);
    q::add(c, &t1, &b2t)
}

/// `virtual_index_eval(memory_size, point) = sum_i point[i] * 2^{n - 1 - i}`.
fn virtual_index_eval<C: CircuitContext>(c: &mut C, point: &[Q]) -> Q {
    let n = point.len();
    let mut acc = Q::zero();
    for (i, coord) in point.iter().enumerate() {
        let weight = 1u32 << (n - i - 1);
        let term = q::scale(c, coord, weight);
        acc = q::add(c, &acc, &term);
    }
    acc
}

fn padded_virtual_memory_term_eval<C: CircuitContext>(
    c: &mut C,
    memory_size: usize,
    padded_point: &[Q],
    memory_point: &[Q],
    timestamp_eval: &Q,
    beta: &Q,
    beta_sq: &Q,
    gamma: &Q,
) -> Q {
    let mem_bits = memory_size.ilog2() as usize;
    let prefix_len = padded_point.len() - mem_bits;
    let mut low_block_weight = Q::one();
    for (idx, coord) in padded_point[..prefix_len].iter().enumerate() {
        let om = q::sub(c, &Q::one(), coord);
        low_block_weight = if idx == 0 {
            om
        } else {
            q::mul(c, &low_block_weight, &om)
        };
    }
    let real_point = &padded_point[prefix_len..];
    let addr_eval = virtual_index_eval(c, real_point);
    let value_eval = eq_point_eval(c, memory_point, real_point);
    let tuple = spark_memory_tuple_hash_eval(c, &addr_eval, &value_eval, timestamp_eval, beta, beta_sq);
    let real_term = q::sub(c, &tuple, gamma);
    let om_w = q::sub(c, &Q::one(), &low_block_weight);
    let prod = q::mul(c, &low_block_weight, &real_term);
    q::add(c, &prod, &om_w)
}

struct BatchedProductLeafWires {
    product_point: Vec<Q>,
    dotproduct_point: Vec<Q>,
    product_evals: [Q; 4],
    dotproduct_left_evals: Vec<Q>,
    dotproduct_right_evals: Vec<Q>,
    dotproduct_weight_evals: Vec<Q>,
}

fn verify_spark_batched_product_in_circuit<C: CircuitContext>(
    c: &mut C,
    tr: &mut Challenger,
    roots: &[Q; 4],
    dotproduct_claims: &[Q],
    layers: &[ParsedSparkLayerWires],
    checks: &mut Vec<W>,
) -> BatchedProductLeafWires {
    let mut claims_to_verify: Vec<Q> = roots.to_vec();
    let mut parent_point: Vec<Q> = Vec::new();
    let mut dotproduct_point: Vec<Q> = Vec::new();
    let mut leaf_dp_left: Vec<Q> = Vec::new();
    let mut leaf_dp_right: Vec<Q> = Vec::new();
    let mut leaf_dp_weight: Vec<Q> = Vec::new();

    for (layer_idx, layer) in layers.iter().enumerate() {
        let include_dp = layer_idx + 1 == layers.len() && !dotproduct_claims.is_empty();
        if include_dp {
            claims_to_verify.extend_from_slice(dotproduct_claims);
        }
        // Observe claims and sample batching coeffs
        for cl in &claims_to_verify {
            tr.observe_ext(c, cl);
        }
        let coeffs: Vec<Q> = (0..claims_to_verify.len())
            .map(|_| tr.sample_ext(c))
            .collect();
        let mut joint_claim = Q::zero();
        for (cl, coeff) in claims_to_verify.iter().zip(coeffs.iter()) {
            let term = q::mul(c, cl, coeff);
            joint_claim = q::add(c, &joint_claim, &term);
        }

        // Compact cubic sumcheck replay (always observes joint_claim even for 0 rounds!)
        tr.observe_ext(c, &joint_claim);
        let mut claim = joint_claim;
        let mut alpha = Vec::with_capacity(layer.rounds.len());
        for round in &layer.rounds {
            tr.observe_ext(c, &round[0]);
            tr.observe_ext(c, &round[1]);
            tr.observe_ext(c, &round[2]);
            let r_i = tr.sample_ext(c);
            claim = sumcheck::spartan(c, &claim, round, &r_i);
            alpha.push(r_i);
        }

        // Check batched layer final claim
        let eq_val = if parent_point.is_empty() {
            Q::one()
        } else {
            eq_point_eval(c, &parent_point, &alpha)
        };
        let mut expected_prod = Q::zero();
        for k in 0..4 {
            let lr = q::mul(c, &layer.product_left_evals[k], &layer.product_right_evals[k]);
            let term = q::mul(c, &coeffs[k], &lr);
            expected_prod = q::add(c, &expected_prod, &term);
        }
        let mut expected = q::mul(c, &eq_val, &expected_prod);
        for j in 0..layer.dotproduct_left_evals.len() {
            let lr = q::mul(c, &layer.dotproduct_left_evals[j], &layer.dotproduct_right_evals[j]);
            let lrw = q::mul(c, &lr, &layer.dotproduct_weight_evals[j]);
            let term = q::mul(c, &coeffs[4 + j], &lrw);
            expected = q::add(c, &expected, &term);
        }
        checks.push(q::eq(c, &claim, &expected));

        // Observe layer evals and sample combine challenge
        for e in &layer.product_left_evals {
            tr.observe_ext(c, e);
        }
        for e in &layer.product_right_evals {
            tr.observe_ext(c, e);
        }
        for e in &layer.dotproduct_left_evals {
            tr.observe_ext(c, e);
        }
        for e in &layer.dotproduct_right_evals {
            tr.observe_ext(c, e);
        }
        for e in &layer.dotproduct_weight_evals {
            tr.observe_ext(c, e);
        }
        let combine = tr.sample_ext(c);

        claims_to_verify = (0..4)
            .map(|k| {
                let diff = q::sub(c, &layer.product_right_evals[k], &layer.product_left_evals[k]);
                let prod = q::mul(c, &combine, &diff);
                q::add(c, &layer.product_left_evals[k], &prod)
            })
            .collect();
        parent_point = alpha;
        if include_dp {
            dotproduct_point = parent_point.clone();
            leaf_dp_left = layer.dotproduct_left_evals.clone();
            leaf_dp_right = layer.dotproduct_right_evals.clone();
            leaf_dp_weight = layer.dotproduct_weight_evals.clone();
        }
        parent_point.push(combine);
    }

    let product_evals: [Q; 4] = claims_to_verify.try_into().expect("4 product evals");
    BatchedProductLeafWires {
        product_point: parent_point,
        dotproduct_point,
        product_evals,
        dotproduct_left_evals: leaf_dp_left,
        dotproduct_right_evals: leaf_dp_right,
        dotproduct_weight_evals: leaf_dp_weight,
    }
}

/// Complete SPARK-backed Spartan-WHIR verifier circuit with subsystem profiling.
pub fn verify_spark_spartan_whir_profiled<C: ProfiledCircuitContext>(
    prof: &mut ProfiledContext<'_, C>,
    spec: &SparkVerifierSpec,
    binding: &StatementBinding,
    wires: &[W],
) -> W {
    verify_spark_spartan_whir_inner(prof, spec, binding, wires, false).0
}

/// Diagnostic variant returning `(overall_ok, stage_checks)` so tests can pinpoint any failing stage.
pub fn verify_spark_spartan_whir_diagnosed<C: ProfiledCircuitContext>(
    prof: &mut ProfiledContext<'_, C>,
    spec: &SparkVerifierSpec,
    binding: &StatementBinding,
    wires: &[W],
) -> (W, Vec<(String, W)>) {
    verify_spark_spartan_whir_inner(prof, spec, binding, wires, true)
}

fn verify_spark_spartan_whir_inner<C: ProfiledCircuitContext>(
    prof: &mut ProfiledContext<'_, C>,
    spec: &SparkVerifierSpec,
    binding: &StatementBinding,
    wires: &[W],
    record_diag: bool,
) -> (W, Vec<(String, W)>) {
    let c = &mut *prof.inner;
    let (start_nf, start_fr) = c.gate_counts();
    let mut rec = StageRecorder::new(start_nf, start_fr);
    let mut diag: Vec<(String, W)> = Vec::new();
    let proof_words_bits = (spec.total_framed_proof_words() + 1) * 32;
    let parsed = parse_spark_proof_in_circuit(c, spec, &wires[..proof_words_bits]);
    rec.record(c.gate_counts(), "canonical_parse_and_range_check");

    let mut checks = vec![parsed.format_ok];
    if record_diag {
        diag.push(("format_ok".to_string(), parsed.format_ok));
    }

    // 1. Independently supplied statement binding + authenticated SPARK fixed roots
    let (expected_public_inputs, expected_statement_digest): (Vec<Fe>, Option<[Fe; 8]>) =
        match binding {
            StatementBinding::Pinned {
                public_inputs,
                statement_digest,
            } => {
                assert_eq!(public_inputs.len(), spec.num_io);
                assert_eq!(wires.len(), proof_words_bits);
                (
                    public_inputs.iter().map(|&v| Fe::constant(v)).collect(),
                    statement_digest.map(|d| d.map(Fe::constant)),
                )
            }
            StatementBinding::DynamicInput => {
                let stmt_wires = &wires[proof_words_bits..];
                let expected_fe_count =
                    spec.num_io + if spec.check_statement_digest { 8 } else { 0 };
                assert_eq!(stmt_wires.len(), expected_fe_count * 31);
                let mut pis = Vec::with_capacity(spec.num_io);
                for i in 0..spec.num_io {
                    let fe = Fe::from_wires(&stmt_wires[i * 31..(i + 1) * 31]);
                    checks.push(f::is_canonical(c, &fe.0));
                    pis.push(fe);
                }
                let dig = if spec.check_statement_digest {
                    let d: [Fe; 8] = std::array::from_fn(|j| {
                        let base = (spec.num_io + j) * 31;
                        let fe = Fe::from_wires(&stmt_wires[base..base + 31]);
                        checks.push(f::is_canonical(c, &fe.0));
                        fe
                    });
                    Some(d)
                } else {
                    None
                };
                (pis, dig)
            }
        };

    for i in 0..spec.num_io {
        checks.push(f::eq(c, &parsed.public_inputs[i], &expected_public_inputs[i]));
    }
    if spec.check_statement_digest {
        let want_dig = expected_statement_digest
            .as_ref()
            .expect("check_statement_digest requires digest");
        let got_dig = compute_statement_digest(c, &expected_public_inputs);
        checks.push(poseidon::digest_eq(c, &got_dig, want_dig));
    }
    // Bind SPARK fixed commitments strictly against authenticated VK roots!
    let vk_val_root = spec.fixed_value_root.map(Fe::constant);
    checks.push(poseidon::digest_eq(c, &parsed.fixed_value_commitment, &vk_val_root));
    if !spec.audit_embedded {
        let vk_aud_root = spec
            .fixed_audit_root
            .expect("non-embedded audit root")
            .map(Fe::constant);
        let proof_aud_root = parsed
            .fixed_audit_commitment
            .as_ref()
            .expect("proof audit root");
        checks.push(poseidon::digest_eq(c, proof_aud_root, &vk_aud_root));
    }
    if record_diag {
        diag.push(("statement_and_vk_binding".to_string(), ff::and_all_safe(c, &checks)));
    }
    rec.record(c.gate_counts(), "statement_and_vk_binding");

    // 2. Spartan context + witness WHIR commitment parsing
    let mut tr = Challenger::new();
    for &b in &spec.spartan_domain_separator_bytes {
        tr.observe(c, &Fe::constant(b as u32));
    }
    tr.observe_slice(c, &expected_public_inputs);
    for &w in &spec.witness_whir.whir_domain_separator {
        tr.observe(c, &Fe::constant(w));
    }
    tr.observe_slice(c, &parsed.witness_commitment);

    let mut witness_ood_points = Vec::with_capacity(spec.witness_whir.commitment_ood_samples);
    for ans in &parsed.witness_proof.initial_ood_answers {
        let z = tr.sample_ext(c);
        let pt = expand_from_univariate(c, &z, spec.witness_whir.num_variables);
        tr.observe_ext(c, ans);
        witness_ood_points.push(pt);
    }
    rec.record(c.gate_counts(), "transcript_context_and_witness_ood");

    // 3. Spartan outer sumcheck
    let num_rounds_x = spec.num_rounds_x();
    let tau: Vec<Q> = (0..num_rounds_x).map(|_| tr.sample_ext(c)).collect();
    tr.observe_ext(c, &Q::zero());
    let mut outer_claim = Q::zero();
    let mut r_x = Vec::with_capacity(num_rounds_x);
    for round in &parsed.outer_rounds {
        tr.observe_ext(c, &round[0]);
        tr.observe_ext(c, &round[1]);
        tr.observe_ext(c, &round[2]);
        let r_i = tr.sample_ext(c);
        outer_claim = sumcheck::spartan(c, &outer_claim, round, &r_i);
        r_x.push(r_i);
    }
    let eq_tau_rx = eq_point_eval(c, &tau, &r_x);
    let ab = q::mul(c, &parsed.outer_claims[0], &parsed.outer_claims[1]);
    let ab_minus_c = q::sub(c, &ab, &parsed.outer_claims[2]);
    let expected_outer = q::mul(c, &eq_tau_rx, &ab_minus_c);
    let outer_ok = q::eq(c, &outer_claim, &expected_outer);
    checks.push(outer_ok);
    if record_diag {
        diag.push(("outer_sumcheck".to_string(), outer_ok));
    }
    rec.record(c.gate_counts(), "spartan_outer_sumcheck");

    // 4. Spartan inner sumcheck
    tr.observe_ext(c, &parsed.outer_claims[0]);
    tr.observe_ext(c, &parsed.outer_claims[1]);
    tr.observe_ext(c, &parsed.outer_claims[2]);
    let r_batch = tr.sample_ext(c);
    let r_sq = q::square(c, &r_batch);
    let r_b1 = q::mul(c, &r_batch, &parsed.outer_claims[1]);
    let r2_b2 = q::mul(c, &r_sq, &parsed.outer_claims[2]);
    let r_b1_plus_r2_b2 = q::add(c, &r_b1, &r2_b2);
    let mut inner_claim = q::add(c, &parsed.outer_claims[0], &r_b1_plus_r2_b2);
    tr.observe_ext(c, &inner_claim);

    let mut r_y = Vec::with_capacity(spec.num_rounds_y());
    for round in &parsed.inner_rounds {
        tr.observe_ext(c, &round[0]);
        tr.observe_ext(c, &round[1]);
        let r_i = tr.sample_ext(c);
        inner_claim = sumcheck::spartan(c, &inner_claim, round, &r_i);
        r_y.push(r_i);
    }
    rec.record(c.gate_counts(), "spartan_inner_sumcheck");

    // 5. Parse SPARK fixed & read table commitments
    for &w in &spec.fixed_value_whir.whir_domain_separator {
        tr.observe(c, &Fe::constant(w));
    }
    tr.observe_slice(c, &parsed.fixed_value_commitment);
    let mut fixed_val_ood_points = Vec::with_capacity(spec.fixed_value_whir.commitment_ood_samples);
    for ans in &parsed.fixed_value_proof.initial_ood_answers {
        let z = tr.sample_ext(c);
        let pt = expand_from_univariate(c, &z, spec.fixed_value_whir.num_variables);
        tr.observe_ext(c, ans);
        fixed_val_ood_points.push(pt);
    }
    let mut fixed_aud_ood_points = Vec::new();
    if let (Some(aud_spec), Some(aud_root), Some(aud_proof)) = (
        &spec.fixed_audit_whir,
        &parsed.fixed_audit_commitment,
        &parsed.fixed_audit_proof,
    ) {
        for &w in &aud_spec.whir_domain_separator {
            tr.observe(c, &Fe::constant(w));
        }
        tr.observe_slice(c, aud_root);
        for ans in &aud_proof.initial_ood_answers {
            let z = tr.sample_ext(c);
            let pt = expand_from_univariate(c, &z, aud_spec.num_variables);
            tr.observe_ext(c, ans);
            fixed_aud_ood_points.push(pt);
        }
    }
    for (gspec, gwire) in spec.read_groups.iter().zip(parsed.read_groups.iter()) {
        for &w in &gspec.whir.whir_domain_separator {
            tr.observe(c, &Fe::constant(w));
        }
        tr.observe_slice(c, &gwire.commitment);
    }
    rec.record(c.gate_counts(), "spark_parse_table_commitments");

    // 6. SPARK batched memory products (`proof_ops` + `proof_mem` + grand-product equations)
    let meta = &spec.spark_metadata;
    for &val in &[
        meta.row_memory_size as u32,
        meta.col_memory_size as u32,
        meta.value_domain_size as u32,
        meta.matrix_nnz_padded as u32,
        meta.layout_tag,
    ] {
        tr.observe_ext(c, &Q::scalar(val));
    }
    let beta = tr.sample_ext(c);
    let gamma = tr.sample_ext(c);
    let beta_sq = q::square(c, &beta);

    let ops_roots = [
        parsed.row_roots[1].clone(), // row.read_root
        parsed.row_roots[2].clone(), // row.write_root
        parsed.col_roots[1].clone(), // col.read_root
        parsed.col_roots[2].clone(), // col.write_root
    ];
    let mem_roots = [
        parsed.row_roots[0].clone(), // row.init_root
        parsed.row_roots[3].clone(), // row.audit_root
        parsed.col_roots[0].clone(), // col.init_root
        parsed.col_roots[3].clone(), // col.audit_root
    ];
    let matrix_evals = [
        q::add(c, &parsed.dotproduct_claims[0], &parsed.dotproduct_claims[1]),
        q::add(c, &parsed.dotproduct_claims[2], &parsed.dotproduct_claims[3]),
        q::add(c, &parsed.dotproduct_claims[4], &parsed.dotproduct_claims[5]),
    ];

    let ops_start = checks.len();
    let ops_claims = verify_spark_batched_product_in_circuit(
        c,
        &mut tr,
        &ops_roots,
        &parsed.dotproduct_claims,
        &parsed.ops_layers,
        &mut checks,
    );
    if record_diag {
        diag.push(("spark_ops".to_string(), ff::and_all_safe(c, &checks[ops_start..])));
    }
    rec.record(c.gate_counts(), "spark_batched_product_ops");

    let mem_start = checks.len();
    let mem_claims = verify_spark_batched_product_in_circuit(
        c,
        &mut tr,
        &mem_roots,
        &[],
        &parsed.mem_layers,
        &mut checks,
    );
    // Grand-product memory consistency equations: init * write == read * audit (row & col)
    let row_lhs = q::mul(c, &parsed.row_roots[0], &parsed.row_roots[2]);
    let row_rhs = q::mul(c, &parsed.row_roots[1], &parsed.row_roots[3]);
    checks.push(q::eq(c, &row_lhs, &row_rhs));
    let col_lhs = q::mul(c, &parsed.col_roots[0], &parsed.col_roots[2]);
    let col_rhs = q::mul(c, &parsed.col_roots[1], &parsed.col_roots[3]);
    checks.push(q::eq(c, &col_lhs, &col_rhs));
    if record_diag {
        diag.push(("spark_mem".to_string(), ff::and_all_safe(c, &checks[mem_start..])));
    }
    rec.record(c.gate_counts(), "spark_batched_product_mem");

    // 7. Branched SPARK WHIR openings (`Fixed` and `Read` branches + seal & merge!)
    observe_tag(c, &mut tr, SPARK_OPENING_BRANCH_DOMAIN);
    tr.observe(c, &Fe::constant(2));
    let mut fixed_tr = tr.clone();
    fixed_tr.observe(c, &Fe::constant(0));
    let mut read_tr = tr.clone();
    read_tr.observe(c, &Fe::constant(1));

    // Shared dotproduct full-domain points: [0, dotproduct_point...] and [1, dotproduct_point...]
    let mut dot_low = Vec::with_capacity(ops_claims.dotproduct_point.len() + 1);
    dot_low.push(Q::zero());
    dot_low.extend_from_slice(&ops_claims.dotproduct_point);
    let mut dot_high = Vec::with_capacity(ops_claims.dotproduct_point.len() + 1);
    dot_high.push(Q::one());
    dot_high.extend_from_slice(&ops_claims.dotproduct_point);

    // Fixed value claims (10 claims, plus 2 embedded audit claims if audit_embedded)
    let fev = &parsed.fixed_evals;
    let mut fixed_val_claims: Vec<(Vec<Q>, Q)> = vec![
        (rectangular_point(0, FIXED_VALUE_COLUMN_BITS, &ops_claims.product_point), fev[6].clone()), // row_addr
        (rectangular_point(1, FIXED_VALUE_COLUMN_BITS, &ops_claims.product_point), fev[7].clone()), // col_addr
        (rectangular_point(2, FIXED_VALUE_COLUMN_BITS, &dot_low), fev[0].clone()),  // val_a_low
        (rectangular_point(2, FIXED_VALUE_COLUMN_BITS, &dot_high), fev[1].clone()), // val_a_high
        (rectangular_point(3, FIXED_VALUE_COLUMN_BITS, &dot_low), fev[2].clone()),  // val_b_low
        (rectangular_point(3, FIXED_VALUE_COLUMN_BITS, &dot_high), fev[3].clone()), // val_b_high
        (rectangular_point(4, FIXED_VALUE_COLUMN_BITS, &dot_low), fev[4].clone()),  // val_c_low
        (rectangular_point(4, FIXED_VALUE_COLUMN_BITS, &dot_high), fev[5].clone()), // val_c_high
        (rectangular_point(5, FIXED_VALUE_COLUMN_BITS, &ops_claims.product_point), fev[8].clone()), // row_read_ts
        (rectangular_point(6, FIXED_VALUE_COLUMN_BITS, &ops_claims.product_point), fev[9].clone()), // col_read_ts
    ];
    if spec.audit_embedded {
        let value_bits = spec.fixed_value_whir.num_variables - FIXED_VALUE_COLUMN_BITS;
        let mem_bits = mem_claims.product_point.len();
        let prefix_len = value_bits - (mem_bits + 1);
        let row_mp = low_block_memory_point(&mem_claims.product_point, meta.row_memory_size, mem_bits);
        let col_mp = low_block_memory_point(&mem_claims.product_point, meta.col_memory_size, mem_bits);
        let mut r_base = vec![Q::zero(); prefix_len];
        r_base.push(Q::zero());
        r_base.extend(row_mp);
        let mut c_base = vec![Q::zero(); prefix_len];
        c_base.push(Q::one());
        c_base.extend(col_mp);
        fixed_val_claims.push((rectangular_point(7, FIXED_VALUE_COLUMN_BITS, &r_base), fev[10].clone()));
        fixed_val_claims.push((rectangular_point(7, FIXED_VALUE_COLUMN_BITS, &c_base), fev[11].clone()));
    }
    observe_point_claims(c, &mut fixed_tr, &fixed_val_claims);
    let mut fv_pts: Vec<Vec<Q>> = fixed_val_claims.iter().map(|(p, _)| p.clone()).collect();
    fv_pts.extend(fixed_val_ood_points);
    let mut fv_evals: Vec<Q> = fixed_val_claims.iter().map(|(_, v)| v.clone()).collect();
    fv_evals.extend(parsed.fixed_value_proof.initial_ood_answers.clone());
    let fv_start = checks.len();
    verify_whir_opening_core(
        c,
        Some(&mut rec),
        &mut fixed_tr,
        &spec.fixed_value_whir,
        &parsed.fixed_value_commitment,
        fv_pts,
        fv_evals,
        &parsed.fixed_value_proof,
        &mut checks,
        "spark_fixed_value_whir",
    );
    if record_diag {
        diag.push(("fixed_value_whir".to_string(), ff::and_all_safe(c, &checks[fv_start..])));
    }

    if let (Some(aud_spec), Some(aud_root), Some(aud_proof)) = (
        &spec.fixed_audit_whir,
        &parsed.fixed_audit_commitment,
        &parsed.fixed_audit_proof,
    ) {
        let fa_start = checks.len();
        let aud_mem_bits = aud_spec.num_variables - FIXED_AUDIT_COLUMN_BITS;
        let row_pt = low_block_memory_point(&mem_claims.product_point, meta.row_memory_size, aud_mem_bits);
        let col_pt = low_block_memory_point(&mem_claims.product_point, meta.col_memory_size, aud_mem_bits);
        let aud_claims = vec![
            (rectangular_point(0, FIXED_AUDIT_COLUMN_BITS, &row_pt), fev[10].clone()),
            (rectangular_point(1, FIXED_AUDIT_COLUMN_BITS, &col_pt), fev[11].clone()),
        ];
        observe_point_claims(c, &mut fixed_tr, &aud_claims);
        let mut fa_pts: Vec<Vec<Q>> = aud_claims.iter().map(|(p, _)| p.clone()).collect();
        fa_pts.extend(fixed_aud_ood_points);
        let mut fa_evals: Vec<Q> = aud_claims.iter().map(|(_, v)| v.clone()).collect();
        fa_evals.extend(aud_proof.initial_ood_answers.clone());
        verify_whir_opening_core(
            c,
            Some(&mut rec),
            &mut fixed_tr,
            aud_spec,
            aud_root,
            fa_pts,
            fa_evals,
            aud_proof,
            &mut checks,
            "spark_fixed_audit_whir",
        );
        if record_diag {
            diag.push(("fixed_audit_whir".to_string(), ff::and_all_safe(c, &checks[fa_start..])));
        }
    }
    observe_tag(c, &mut fixed_tr, SPARK_OPENING_BRANCH_END);
    let fixed_seal: [Fe; 8] = std::array::from_fn(|_| fixed_tr.sample(c));

    // Read table branch (`PrescribedPointPcs::verify_at` per read coordinate group)
    let read_points: [&[Q]; 6] = [
        &dot_low,
        &dot_high,
        &ops_claims.product_point,
        &dot_low,
        &dot_high,
        &ops_claims.product_point,
    ];
    let mut coord_evals: [[Option<Q>; 5]; 6] = std::array::from_fn(|_| std::array::from_fn(|_| None));
    for (g_idx, (gspec, gwire)) in spec.read_groups.iter().zip(parsed.read_groups.iter()).enumerate() {
        let col_bits = gspec.column_count.ilog2() as usize;
        // 1. Virtual OOD evals sampled & observed inside verify_at
        let mut ood_pts = Vec::with_capacity(gspec.whir.commitment_ood_samples);
        for ans in &gwire.proof.initial_ood_answers {
            let z = read_tr.sample_ext(c);
            let pt = expand_from_univariate(c, &z, gspec.whir.num_variables);
            read_tr.observe_ext(c, ans);
            ood_pts.push(pt);
        }
        // 2. Concrete opening batches observed in schedule order
        let mut eq_pts = Vec::new();
        let mut eq_evals = Vec::new();
        for (req, batch_evals) in gspec.requests.iter().zip(gwire.evals.iter()) {
            for e in batch_evals {
                read_tr.observe_ext(c, e);
            }
            for (&local_col, eval) in req.columns.iter().zip(batch_evals.iter()) {
                eq_pts.push(read_table_lifted_point(
                    local_col,
                    col_bits,
                    read_points[req.logical_opening],
                ));
                eq_evals.push(eval.clone());

                let global_col = gspec.column_start + local_col;
                let coord = if req.logical_opening < 3 {
                    global_col
                } else {
                    global_col - 5
                };
                coord_evals[req.logical_opening][coord] = Some(eval.clone());
            }
        }
        // Virtual OOD claims appended AFTER concrete claims in alpha power order!
        eq_pts.extend(ood_pts);
        eq_evals.extend(gwire.proof.initial_ood_answers.clone());
        let rg_start = checks.len();
        verify_whir_opening_core(
            c,
            Some(&mut rec),
            &mut read_tr,
            &gspec.whir,
            &gwire.commitment,
            eq_pts,
            eq_evals,
            &gwire.proof,
            &mut checks,
            &format!("spark_read_group_{g_idx}_whir"),
        );
        if record_diag {
            diag.push((
                format!("read_group_{g_idx}_whir"),
                ff::and_all_safe(c, &checks[rg_start..]),
            ));
        }
    }
    observe_tag(c, &mut read_tr, SPARK_OPENING_BRANCH_END);
    let read_seal: [Fe; 8] = std::array::from_fn(|_| read_tr.sample(c));

    // Merge branches back into main transcript
    observe_tag(c, &mut tr, SPARK_OPENING_BRANCH_MERGE);
    tr.observe(c, &Fe::constant(0));
    tr.observe_slice(c, &fixed_seal);
    tr.observe(c, &Fe::constant(1));
    tr.observe_slice(c, &read_seal);

    // 8. Verify SPARK memory leaf claims against opened fixed & read evaluations!
    let recomb = |c: &mut C, slot: usize| -> Q {
        let arr: [Q; 5] = std::array::from_fn(|k| coord_evals[slot][k].clone().expect("coord eval"));
        recombine_coordinate_evals(c, &arr)
    };
    let erow_low = recomb(c, 0);
    let erow_high = recomb(c, 1);
    let erow_ops = recomb(c, 2);
    let ecol_low = recomb(c, 3);
    let ecol_high = recomb(c, 4);
    let ecol_ops = recomb(c, 5);

    let row_rts_plus1 = q::add(c, &fev[8], &Q::one());
    let col_rts_plus1 = q::add(c, &fev[9], &Q::one());
    let expected_ops = [
        {
            let h = spark_memory_tuple_hash_eval(c, &fev[6], &erow_ops, &fev[8], &beta, &beta_sq);
            q::sub(c, &h, &gamma)
        },
        {
            let h = spark_memory_tuple_hash_eval(c, &fev[6], &erow_ops, &row_rts_plus1, &beta, &beta_sq);
            q::sub(c, &h, &gamma)
        },
        {
            let h = spark_memory_tuple_hash_eval(c, &fev[7], &ecol_ops, &fev[9], &beta, &beta_sq);
            q::sub(c, &h, &gamma)
        },
        {
            let h = spark_memory_tuple_hash_eval(c, &fev[7], &ecol_ops, &col_rts_plus1, &beta, &beta_sq);
            q::sub(c, &h, &gamma)
        },
    ];
    let leaf_start = checks.len();
    for k in 0..4 {
        checks.push(q::eq(c, &ops_claims.product_evals[k], &expected_ops[k]));
    }
    let exp_dp_left = [&erow_low, &erow_high, &erow_low, &erow_high, &erow_low, &erow_high];
    let exp_dp_right = [&ecol_low, &ecol_high, &ecol_low, &ecol_high, &ecol_low, &ecol_high];
    let exp_dp_weight = [&fev[0], &fev[1], &fev[2], &fev[3], &fev[4], &fev[5]];
    for j in 0..6 {
        checks.push(q::eq(c, &ops_claims.dotproduct_left_evals[j], exp_dp_left[j]));
        checks.push(q::eq(c, &ops_claims.dotproduct_right_evals[j], exp_dp_right[j]));
        checks.push(q::eq(c, &ops_claims.dotproduct_weight_evals[j], exp_dp_weight[j]));
    }
    let expected_mem = [
        padded_virtual_memory_term_eval(
            c,
            meta.row_memory_size,
            &mem_claims.product_point,
            &r_x,
            &Q::zero(),
            &beta,
            &beta_sq,
            &gamma,
        ),
        padded_virtual_memory_term_eval(
            c,
            meta.row_memory_size,
            &mem_claims.product_point,
            &r_x,
            &fev[10],
            &beta,
            &beta_sq,
            &gamma,
        ),
        padded_virtual_memory_term_eval(
            c,
            meta.col_memory_size,
            &mem_claims.product_point,
            &r_y,
            &Q::zero(),
            &beta,
            &beta_sq,
            &gamma,
        ),
        padded_virtual_memory_term_eval(
            c,
            meta.col_memory_size,
            &mem_claims.product_point,
            &r_y,
            &fev[11],
            &beta,
            &beta_sq,
            &gamma,
        ),
    ];
    for k in 0..4 {
        checks.push(q::eq(c, &mem_claims.product_evals[k], &expected_mem[k]));
    }
    if record_diag {
        diag.push(("spark_leaf_claims".to_string(), ff::and_all_safe(c, &checks[leaf_start..])));
    }

    // 9. Spartan inner terminal identity
    let eval_x = evaluate_public_half(c, spec.num_vars, &expected_public_inputs, &r_y[1..]);
    let om_ry0 = q::sub(c, &Q::one(), &r_y[0]);
    let z_w = q::mul(c, &om_ry0, &parsed.witness_eval);
    let z_x = q::mul(c, &r_y[0], &eval_x);
    let eval_z = q::add(c, &z_w, &z_x);
    let rb_eb = q::mul(c, &r_batch, &matrix_evals[1]);
    let r2_ec = q::mul(c, &r_sq, &matrix_evals[2]);
    let bc = q::add(c, &rb_eb, &r2_ec);
    let spark_matrix_eval = q::add(c, &matrix_evals[0], &bc);
    let expected_inner = q::mul(c, &spark_matrix_eval, &eval_z);
    let inner_ok = q::eq(c, &inner_claim, &expected_inner);
    checks.push(inner_ok);
    if record_diag {
        diag.push(("inner_terminal".to_string(), inner_ok));
    }
    rec.record(c.gate_counts(), "spark_leaf_claims_and_inner_terminal");

    // 10. Witness WHIR opening verification
    let w_start = checks.len();
    let witness_claims = vec![(r_y[1..].to_vec(), parsed.witness_eval.clone())];
    observe_point_claims(c, &mut tr, &witness_claims);
    let mut w_pts = vec![r_y[1..].to_vec()];
    w_pts.extend(witness_ood_points);
    let mut w_evals = vec![parsed.witness_eval.clone()];
    w_evals.extend(parsed.witness_proof.initial_ood_answers.clone());
    verify_whir_opening_core(
        c,
        Some(&mut rec),
        &mut tr,
        &spec.witness_whir,
        &parsed.witness_commitment,
        w_pts,
        w_evals,
        &parsed.witness_proof,
        &mut checks,
        "witness_whir",
    );
    if record_diag {
        diag.push(("witness_whir".to_string(), ff::and_all_safe(c, &checks[w_start..])));
    }

    let out = ff::and_all_safe(c, &checks);
    rec.record(c.gate_counts(), "final_and_aggregation");
    let (nf, fr) = c.gate_counts();
    prof.nonfree = nf;
    prof.free = fr;
    prof.stages = rec.stages;
    (out, diag)
}

pub fn verify_spark_spartan_whir<C: ProfiledCircuitContext>(
    c: &mut C,
    spec: &SparkVerifierSpec,
    binding: &StatementBinding,
    wires: &[W],
) -> W {
    let mut prof = ProfiledContext::new(c);
    verify_spark_spartan_whir_profiled(&mut prof, spec, binding, wires)
}
