//! Strict fixed-shape canonical proof framing and trusted verifier specification
//! for Spartan-WHIR (DirectSparse, KoalaBear, quintic trinomial X^5 + X^2 - 1, Poseidon2).
use garbled_snark_verifier::{
    CircuitContext,
    circuit::{FALSE_WIRE, TRUE_WIRE},
};
use m12_gates::{self as g, W};
use m14_circuit::field::{self as f, Fe, P};
use serde::{Deserialize, Serialize};

use crate::{merkle_multi, query_sampler, quintic::Q};

pub const LVSW_MAGIC: [u32; 4] = [b'L' as u32, b'V' as u32, b'S' as u32, b'W' as u32];
pub const LVSW_VERSION: u32 = 1;
pub const LVSW_PROFILE_CONTROL_DIRECT: u32 = 1;
pub const TAG_STATEMENT: u32 = 1;
pub const TAG_SPARTAN_PROOF: u32 = 2;
pub const TAG_WHIR_PROOF: u32 = 3;
pub const TAG_END: u32 = 4;
pub const TAG_NONE: u32 = 0;
pub const TAG_SOME: u32 = 1;
pub const TAG_QUERY_BASE: u32 = 0;
pub const TAG_QUERY_EXTENSION: u32 = 1;

pub const STATEMENT_DIGEST_DOMAIN: &[u8] = b"leanvm-spartan-whir-statement-v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SparseEntrySpec {
    pub row: usize,
    pub col: usize,
    pub val: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WhirRoundSpec {
    pub num_variables: usize,
    pub ood_samples: usize,
    pub pow_bits: usize,
    pub domain_size: usize,
    pub folding_factor: usize,
    pub folded_domain_gen: u32,
    pub num_queries: usize,
    pub next_folding_factor: usize,
    pub folding_pow_bits: usize,
    pub max_query_draws: usize,
    pub max_pruned_siblings: usize,
}

impl WhirRoundSpec {
    pub fn folded_domain_size(&self) -> usize {
        self.domain_size >> self.folding_factor
    }
    pub fn row_width(&self) -> usize {
        1usize << self.folding_factor
    }
    pub fn target_queries(&self) -> usize {
        self.num_queries.min(self.folded_domain_size())
    }
    pub fn tree_depth(&self) -> usize {
        self.folded_domain_size().ilog2() as usize
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WhirFinalRoundSpec {
    pub num_variables: usize,
    pub pow_bits: usize,
    pub domain_size: usize,
    pub folding_factor: usize,
    pub folded_domain_gen: u32,
    pub num_queries: usize,
    pub final_sumcheck_rounds: usize,
    pub final_folding_pow_bits: usize,
    pub max_query_draws: usize,
    pub max_pruned_siblings: usize,
}

impl WhirFinalRoundSpec {
    pub fn final_poly_len(&self) -> usize {
        1usize << self.num_variables
    }
    pub fn folded_domain_size(&self) -> usize {
        self.domain_size >> self.folding_factor
    }
    pub fn row_width(&self) -> usize {
        1usize << self.folding_factor
    }
    pub fn target_queries(&self) -> usize {
        self.num_queries.min(self.folded_domain_size())
    }
    pub fn tree_depth(&self) -> usize {
        self.folded_domain_size().ilog2() as usize
    }
}

/// Complete trusted verifier configuration derived solely from an authenticated
/// `PoseidonVerifyingKey<QuinticExtension>` (never from untrusted proof bytes).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SpartanWhirVerifierSpec {
    pub profile_number: u32,
    pub num_cons: usize,
    pub num_vars: usize,
    pub num_io: usize,
    pub spartan_domain_separator_bytes: Vec<u8>,
    pub whir_domain_separator: Vec<u32>,
    pub matrix_a: Vec<SparseEntrySpec>,
    pub matrix_b: Vec<SparseEntrySpec>,
    pub matrix_c: Vec<SparseEntrySpec>,
    pub num_variables: usize,
    pub commitment_ood_samples: usize,
    pub initial_folding_factor: usize,
    pub starting_folding_pow_bits: usize,
    pub rounds: Vec<WhirRoundSpec>,
    pub final_round: WhirFinalRoundSpec,
    /// When true, the circuit also recomputes the `poseidon2-width-16-length-prefixed-statement-v1`
    /// digest of `expected_public_inputs` and checks it against the independently supplied digest.
    pub check_statement_digest: bool,
}

impl SpartanWhirVerifierSpec {
    pub fn num_rounds_x(&self) -> usize {
        self.num_cons.ilog2() as usize
    }
    pub fn num_rounds_y(&self) -> usize {
        self.num_vars.ilog2() as usize + 1
    }

    /// Exact number of words in a canonical `LVSW` proof stream excluding the variable-length
    /// pruned Merkle sibling words (`8 * sum(sibling_counts)`).
    pub fn fixed_lvsw_word_count(&self) -> usize {
        let mut n = 0usize;
        // Header: 4 magic + version + profile
        n += 6;
        // Statement: tag + io_len + num_io + root_count + 8
        n += 1 + 1 + self.num_io + 1 + 8;
        // Spartan: tag + outer_len + outer_rounds*15 + 3*5 + inner_len + inner_rounds*10 + 5
        n += 1 + 1 + self.num_rounds_x() * 15 + 15 + 1 + self.num_rounds_y() * 10 + 5;
        // WHIR: tag + init_ood_len + init_ood*5
        n += 1 + 1 + self.commitment_ood_samples * 5;
        // initial sumcheck: rounds_len + rounds*10 + pow_len + pow_witnesses
        let init_pow_len = if self.starting_folding_pow_bits > 0 {
            self.initial_folding_factor
        } else {
            0
        };
        n += 1 + self.initial_folding_factor * 10 + 1 + init_pow_len;
        // rounds_len
        n += 1;
        for (idx, r) in self.rounds.iter().enumerate() {
            // commitment Some tag + root_count + 8
            n += 1 + 1 + 8;
            // ood_len + ood*5
            n += 1 + r.ood_samples * 5;
            // pow_witness
            n += 1;
            // query openings: tag + row_count + rows*(1 + width*(1 or 5)) + sib_count
            let elem_words = if idx == 0 { 1 } else { 5 };
            n += 1 + 1 + r.target_queries() * (1 + r.row_width() * elem_words) + 1;
            // sumcheck
            let sc_pow = if r.folding_pow_bits > 0 {
                r.next_folding_factor
            } else {
                0
            };
            n += 1 + r.next_folding_factor * 10 + 1 + sc_pow;
        }
        // final_poly: Some tag + len + len*5
        n += 1 + 1 + self.final_round.final_poly_len() * 5;
        // final_pow_witness
        n += 1;
        // final_openings: tag + row_count + rows*(1 + width*(1 or 5)) + sib_count
        let final_elem_words = if self.rounds.is_empty() { 1 } else { 5 };
        n += 1
            + 1
            + self.final_round.target_queries()
                * (1 + self.final_round.row_width() * final_elem_words)
            + 1;
        // final_sumcheck: None tag (1) or Some tag (1) + sumcheck
        if self.final_round.final_sumcheck_rounds == 0 {
            n += 1;
        } else {
            let f_pow = if self.final_round.final_folding_pow_bits > 0 {
                self.final_round.final_sumcheck_rounds
            } else {
                0
            };
            n += 1 + 1 + self.final_round.final_sumcheck_rounds * 10 + 1 + f_pow;
        }
        // TAG_END
        n += 1;
        n
    }

    /// Total fixed-shape 32-bit proof words passed into the circuit (fixed words + all padded sibling slots).
    pub fn total_framed_proof_words(&self) -> usize {
        let sib_slots: usize = self
            .rounds
            .iter()
            .map(|r| r.max_pruned_siblings)
            .sum::<usize>()
            + self.final_round.max_pruned_siblings;
        self.fixed_lvsw_word_count() + sib_slots * 8
    }

    /// Total input bits to the verifier circuit:
    /// - `total_framed_proof_words() * 32` bits (32-bit words, checked `< P` in-circuit)
    /// - `32` bits for `raw_word_len` (checked against exact consumed word count in-circuit)
    /// - `num_io * 31` bits for independently supplied `expected_public_inputs` (or 0 if pinned)
    /// - `8 * 31` bits for independently supplied `expected_statement_digest` (if `check_statement_digest`)
    pub fn total_circuit_input_bits(&self, pin_statement_as_constants: bool) -> usize {
        let proof_bits = (self.total_framed_proof_words() + 1) * 32;
        if pin_statement_as_constants {
            proof_bits
        } else {
            let stmt_fe = self.num_io + if self.check_statement_digest { 8 } else { 0 };
            proof_bits + stmt_fe * 31
        }
    }

    /// Completeness failure bound summed across all WHIR query rounds (union bound).
    pub fn query_completeness_failure_bound(&self) -> f64 {
        let mut total = 0.0f64;
        for r in &self.rounds {
            total += query_sampler::completeness_failure_bound(
                r.folded_domain_size(),
                r.target_queries(),
                r.max_query_draws,
            );
        }
        total += query_sampler::completeness_failure_bound(
            self.final_round.folded_domain_size(),
            self.final_round.target_queries(),
            self.final_round.max_query_draws,
        );
        total.min(1.0)
    }

    /// Tight upper bound helper for constructing round specs.
    pub fn default_round_bounds(
        folded_domain_size: usize,
        num_queries: usize,
    ) -> (usize, usize) {
        let target = num_queries.min(folded_domain_size);
        let depth = folded_domain_size.ilog2() as usize;
        let max_draws = query_sampler::recommended_max_draws(folded_domain_size, num_queries);
        let max_sibs = merkle_multi::max_pruned_siblings(depth, target);
        (max_draws, max_sibs)
    }
}

/// Framed fixed-shape proof input ready to convert to circuit input bits.
#[derive(Clone, Debug)]
pub struct FramedProofWords {
    /// Fixed-length proof words (32-bit each, with variable-length sibling arrays zero-padded to max_pruned_siblings).
    pub words: Vec<u32>,
    /// Actual length of the raw `LVSW` input stream before framing (used in-circuit to reject trailing/truncated words).
    pub raw_word_len: u32,
}

impl FramedProofWords {
    /// Frame an arbitrary `LVSW` word stream (honest OR mutated) into the fixed-shape circuit layout.
    ///
    /// Never rejects a mutated stream by erroring out unless it cannot even be aligned; instead,
    /// places mutated header/tag/length/non-canonical words directly into the framed slots and
    /// preserves `raw_word_len` so the **circuit itself** performs and proves the rejection!
    pub fn from_lvsw_words(spec: &SpartanWhirVerifierSpec, raw: &[u32]) -> Self {
        let mut out = Vec::with_capacity(spec.total_framed_proof_words());
        let mut pos = 0usize;
        let take = |raw: &[u32], pos: &mut usize| -> u32 {
            let v = raw.get(*pos).copied().unwrap_or(0);
            *pos += 1;
            v
        };
        let copy_n = |out: &mut Vec<u32>, raw: &[u32], pos: &mut usize, n: usize| {
            for _ in 0..n {
                out.push(take(raw, pos));
            }
        };

        // Header (6) + Statement (1 + 1 + num_io + 1 + 8) + Spartan (1 + 1 + 15*rx + 15 + 1 + 10*ry + 5)
        // + WHIR tag (1) + init_ood (1 + 5*ood) + init_sc (1 + 10*f0 + 1 + pow0) + rounds_len (1)
        let init_pow = if spec.starting_folding_pow_bits > 0 {
            spec.initial_folding_factor
        } else {
            0
        };
        let prefix_len = 6
            + (1 + 1 + spec.num_io + 1 + 8)
            + (1 + 1 + spec.num_rounds_x() * 15 + 15 + 1 + spec.num_rounds_y() * 10 + 5)
            + (1 + 1 + spec.commitment_ood_samples * 5)
            + (1 + spec.initial_folding_factor * 10 + 1 + init_pow)
            + 1;
        copy_n(&mut out, raw, &mut pos, prefix_len);

        // Intermediate rounds
        for (idx, r) in spec.rounds.iter().enumerate() {
            // commitment (1 + 1 + 8) + ood (1 + 5*ood) + pow (1)
            // + openings prefix: tag(1) + row_count(1) + rows*(1 + width*(1 or 5))
            let elem_words = if idx == 0 { 1 } else { 5 };
            let r_pre = 10 + (1 + r.ood_samples * 5) + 1 + 2 + r.target_queries() * (1 + r.row_width() * elem_words);
            copy_n(&mut out, raw, &mut pos, r_pre);

            // Merkle sibling count + padded siblings
            let sib_count_word = take(raw, &mut pos);
            out.push(sib_count_word);
            let actual_sibs = (sib_count_word as usize).min(r.max_pruned_siblings);
            copy_n(&mut out, raw, &mut pos, actual_sibs * 8);
            for _ in (actual_sibs * 8)..(r.max_pruned_siblings * 8) {
                out.push(0);
            }
            // If raw had more siblings than max_pruned_siblings, advance pos (will also mismatch raw_word_len or sibling count in circuit)
            if (sib_count_word as usize) > r.max_pruned_siblings {
                pos += ((sib_count_word as usize) - r.max_pruned_siblings) * 8;
            }

            // round sumcheck
            let sc_pow = if r.folding_pow_bits > 0 {
                r.next_folding_factor
            } else {
                0
            };
            copy_n(&mut out, raw, &mut pos, 1 + r.next_folding_factor * 10 + 1 + sc_pow);
        }

        // Final poly (1 + 1 + 5*len) + final_pow (1) + final_openings prefix
        let final_elem_words = if spec.rounds.is_empty() { 1 } else { 5 };
        let f_pre = (2 + spec.final_round.final_poly_len() * 5)
            + 1
            + 2
            + spec.final_round.target_queries() * (1 + spec.final_round.row_width() * final_elem_words);
        copy_n(&mut out, raw, &mut pos, f_pre);

        // Final Merkle sibling count + padded siblings
        let f_sib_count_word = take(raw, &mut pos);
        out.push(f_sib_count_word);
        let actual_f_sibs = (f_sib_count_word as usize).min(spec.final_round.max_pruned_siblings);
        copy_n(&mut out, raw, &mut pos, actual_f_sibs * 8);
        for _ in (actual_f_sibs * 8)..(spec.final_round.max_pruned_siblings * 8) {
            out.push(0);
        }
        if (f_sib_count_word as usize) > spec.final_round.max_pruned_siblings {
            pos += ((f_sib_count_word as usize) - spec.final_round.max_pruned_siblings) * 8;
        }

        // Final sumcheck + TAG_END
        let tail_len = if spec.final_round.final_sumcheck_rounds == 0 {
            1 + 1
        } else {
            let f_pow = if spec.final_round.final_folding_pow_bits > 0 {
                spec.final_round.final_sumcheck_rounds
            } else {
                0
            };
            1 + (1 + spec.final_round.final_sumcheck_rounds * 10 + 1 + f_pow) + 1
        };
        copy_n(&mut out, raw, &mut pos, tail_len);

        assert_eq!(out.len(), spec.total_framed_proof_words());
        Self {
            words: out,
            raw_word_len: raw.len() as u32,
        }
    }

    /// Encode framed proof + optional dynamic statement into circuit input bits.
    pub fn to_input_bits(
        &self,
        expected_public_inputs: Option<&[u32]>,
        expected_statement_digest: Option<&[u32; 8]>,
    ) -> Vec<bool> {
        let mut bits = Vec::with_capacity((self.words.len() + 1) * 32 + 512);
        for &w in &self.words {
            for i in 0..32 {
                bits.push(((w >> i) & 1) == 1);
            }
        }
        for i in 0..32 {
            bits.push(((self.raw_word_len >> i) & 1) == 1);
        }
        if let Some(pis) = expected_public_inputs {
            for &x in pis {
                assert!(x < P, "expected public input must be canonical");
                for i in 0..31 {
                    bits.push(((x >> i) & 1) == 1);
                }
            }
        }
        if let Some(dig) = expected_statement_digest {
            for &x in dig {
                assert!(x < P, "expected statement digest element must be canonical");
                for i in 0..31 {
                    bits.push(((x >> i) & 1) == 1);
                }
            }
        }
        bits
    }
}

/// Parsed in-circuit wires of a framed Spartan-WHIR proof.
pub struct ParsedProofWires {
    pub public_inputs: Vec<Fe>,
    pub witness_commitment: [Fe; 8],
    pub outer_rounds: Vec<[Q; 3]>,
    pub outer_claims: [Q; 3],
    pub inner_rounds: Vec<[Q; 2]>,
    pub witness_eval: Q,
    pub initial_ood_answers: Vec<Q>,
    pub initial_sumcheck_polys: Vec<[Q; 2]>,
    pub initial_sumcheck_pows: Vec<Fe>,
    pub rounds: Vec<ParsedWhirRoundWires>,
    pub final_poly: Vec<Q>,
    pub final_pow_witness: Fe,
    pub final_openings: ParsedOpeningsWires,
    pub final_sumcheck_polys: Vec<[Q; 2]>,
    pub final_sumcheck_pows: Vec<Fe>,
    /// All canonicality, magic/version/profile, tag, length, and exact word consumption checks.
    pub format_ok: W,
}

pub struct ParsedWhirRoundWires {
    pub commitment: [Fe; 8],
    pub ood_answers: Vec<Q>,
    pub pow_witness: Fe,
    pub openings: ParsedOpeningsWires,
    pub sumcheck_polys: Vec<[Q; 2]>,
    pub sumcheck_pows: Vec<Fe>,
}

pub enum ParsedOpeningsWires {
    Base {
        rows: Vec<Vec<Fe>>,
        sibling_count: Fe,
        siblings: Vec<[Fe; 8]>,
    },
    Extension {
        rows: Vec<Vec<Q>>,
        sibling_count: Fe,
        siblings: Vec<[Fe; 8]>,
    },
}

pub(crate) struct WireWordReader<'a> {
    pub(crate) wires: &'a [W],
    pub(crate) word_idx: usize,
    pub(crate) checks: Vec<W>,
}

impl<'a> WireWordReader<'a> {
    pub(crate) fn new(wires: &'a [W]) -> Self {
        assert_eq!(wires.len() % 32, 0);
        Self {
            wires,
            word_idx: 0,
            checks: Vec::new(),
        }
    }

    /// Read one 32-bit word wire, enforce bit 31 == 0 AND bits[0..31] < P (`is_canonical`).
    pub(crate) fn next_fe<C: CircuitContext>(&mut self, c: &mut C) -> Fe {
        let base = self.word_idx * 32;
        self.word_idx += 1;
        let bits32 = &self.wires[base..base + 32];
        let low31 = &bits32[..31];
        let msb_zero = g::not(c, bits32[31]);
        let canon = f::is_canonical(c, low31);
        self.checks.push(g::and(c, msb_zero, canon));
        Fe::from_wires(low31)
    }

    pub(crate) fn expect_const<C: CircuitContext>(&mut self, c: &mut C, expected: u32) {
        assert!(expected < P);
        let fe = self.next_fe(c);
        self.checks.push(f::eq(c, &fe, &Fe::constant(expected)));
    }

    pub(crate) fn next_q<C: CircuitContext>(&mut self, c: &mut C) -> Q {
        Q(std::array::from_fn(|_| self.next_fe(c)))
    }

    pub(crate) fn next_digest<C: CircuitContext>(&mut self, c: &mut C) -> [Fe; 8] {
        std::array::from_fn(|_| self.next_fe(c))
    }

    pub(crate) fn next_sumcheck<C: CircuitContext>(
        &mut self,
        c: &mut C,
        rounds: usize,
        pow_bits: usize,
    ) -> (Vec<[Q; 2]>, Vec<Fe>) {
        self.expect_const(c, rounds as u32);
        let mut polys = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            let h0 = self.next_q(c);
            let hinf = self.next_q(c);
            polys.push([h0, hinf]);
        }
        let pow_len = if pow_bits > 0 { rounds } else { 0 };
        self.expect_const(c, pow_len as u32);
        let mut pows = Vec::with_capacity(pow_len);
        for _ in 0..pow_len {
            pows.push(self.next_fe(c));
        }
        (polys, pows)
    }

    pub(crate) fn next_openings<C: CircuitContext>(
        &mut self,
        c: &mut C,
        is_base: bool,
        target_queries: usize,
        row_width: usize,
        max_pruned_siblings: usize,
    ) -> (ParsedOpeningsWires, Fe) {
        if is_base {
            self.expect_const(c, TAG_QUERY_BASE);
            self.expect_const(c, target_queries as u32);
            let mut rows = Vec::with_capacity(target_queries);
            for _ in 0..target_queries {
                self.expect_const(c, row_width as u32);
                let row: Vec<Fe> = (0..row_width).map(|_| self.next_fe(c)).collect();
                rows.push(row);
            }
            let sibling_count = self.next_fe(c);
            let siblings: Vec<[Fe; 8]> = (0..max_pruned_siblings)
                .map(|_| self.next_digest(c))
                .collect();
            (
                ParsedOpeningsWires::Base {
                    rows,
                    sibling_count: sibling_count.clone(),
                    siblings,
                },
                sibling_count,
            )
        } else {
            self.expect_const(c, TAG_QUERY_EXTENSION);
            self.expect_const(c, target_queries as u32);
            let mut rows = Vec::with_capacity(target_queries);
            for _ in 0..target_queries {
                self.expect_const(c, row_width as u32);
                let row: Vec<Q> = (0..row_width).map(|_| self.next_q(c)).collect();
                rows.push(row);
            }
            let sibling_count = self.next_fe(c);
            let siblings: Vec<[Fe; 8]> = (0..max_pruned_siblings)
                .map(|_| self.next_digest(c))
                .collect();
            (
                ParsedOpeningsWires::Extension {
                    rows,
                    sibling_count: sibling_count.clone(),
                    siblings,
                },
                sibling_count,
            )
        }
    }
}

/// Parse framed proof wires + `raw_word_len` wire inside the circuit, enforcing canonical `< P`
/// on every word, exact magic/version/profile/tags/lengths, and exact word consumption.
pub fn parse_proof_in_circuit<C: CircuitContext>(
    c: &mut C,
    spec: &SpartanWhirVerifierSpec,
    proof_and_len_wires: &[W],
) -> ParsedProofWires {
    let total_words = spec.total_framed_proof_words();
    assert_eq!(proof_and_len_wires.len(), (total_words + 1) * 32);
    let proof_wires = &proof_and_len_wires[..total_words * 32];
    let raw_len_bits32 = &proof_and_len_wires[total_words * 32..];

    let mut r = WireWordReader::new(proof_wires);

    // Header
    for m in LVSW_MAGIC {
        r.expect_const(c, m);
    }
    r.expect_const(c, LVSW_VERSION);
    r.expect_const(c, spec.profile_number);

    // Statement section
    r.expect_const(c, TAG_STATEMENT);
    r.expect_const(c, spec.num_io as u32);
    let public_inputs: Vec<Fe> = (0..spec.num_io).map(|_| r.next_fe(c)).collect();
    r.expect_const(c, 1); // single root
    let witness_commitment = r.next_digest(c);

    // Spartan section
    r.expect_const(c, TAG_SPARTAN_PROOF);
    let rx = spec.num_rounds_x();
    r.expect_const(c, rx as u32);
    let outer_rounds: Vec<[Q; 3]> = (0..rx)
        .map(|_| [r.next_q(c), r.next_q(c), r.next_q(c)])
        .collect();
    let outer_claims = [r.next_q(c), r.next_q(c), r.next_q(c)];
    let ry = spec.num_rounds_y();
    r.expect_const(c, ry as u32);
    let inner_rounds: Vec<[Q; 2]> = (0..ry).map(|_| [r.next_q(c), r.next_q(c)]).collect();
    let witness_eval = r.next_q(c);

    // WHIR section
    r.expect_const(c, TAG_WHIR_PROOF);
    r.expect_const(c, spec.commitment_ood_samples as u32);
    let initial_ood_answers: Vec<Q> = (0..spec.commitment_ood_samples)
        .map(|_| r.next_q(c))
        .collect();
    let (initial_sumcheck_polys, initial_sumcheck_pows) = r.next_sumcheck(
        c,
        spec.initial_folding_factor,
        spec.starting_folding_pow_bits,
    );

    let mut all_sibling_counts: Vec<Fe> = Vec::with_capacity(spec.rounds.len() + 1);

    r.expect_const(c, spec.rounds.len() as u32);
    let mut rounds = Vec::with_capacity(spec.rounds.len());
    for (idx, rspec) in spec.rounds.iter().enumerate() {
        r.expect_const(c, TAG_SOME);
        r.expect_const(c, 1); // single root
        let commitment = r.next_digest(c);
        r.expect_const(c, rspec.ood_samples as u32);
        let ood_answers: Vec<Q> = (0..rspec.ood_samples).map(|_| r.next_q(c)).collect();
        let pow_witness = r.next_fe(c);
        let (openings, sib_count) = r.next_openings(
            c,
            idx == 0,
            rspec.target_queries(),
            rspec.row_width(),
            rspec.max_pruned_siblings,
        );
        all_sibling_counts.push(sib_count);
        let (sumcheck_polys, sumcheck_pows) =
            r.next_sumcheck(c, rspec.next_folding_factor, rspec.folding_pow_bits);
        rounds.push(ParsedWhirRoundWires {
            commitment,
            ood_answers,
            pow_witness,
            openings,
            sumcheck_polys,
            sumcheck_pows,
        });
    }

    // Final poly
    r.expect_const(c, TAG_SOME);
    let final_poly_len = spec.final_round.final_poly_len();
    r.expect_const(c, final_poly_len as u32);
    let final_poly: Vec<Q> = (0..final_poly_len).map(|_| r.next_q(c)).collect();
    let final_pow_witness = r.next_fe(c);
    let (final_openings, f_sib_count) = r.next_openings(
        c,
        spec.rounds.is_empty(),
        spec.final_round.target_queries(),
        spec.final_round.row_width(),
        spec.final_round.max_pruned_siblings,
    );
    all_sibling_counts.push(f_sib_count);

    // Final sumcheck
    let (final_sumcheck_polys, final_sumcheck_pows) = if spec.final_round.final_sumcheck_rounds == 0
    {
        r.expect_const(c, TAG_NONE);
        (vec![], vec![])
    } else {
        r.expect_const(c, TAG_SOME);
        r.next_sumcheck(
            c,
            spec.final_round.final_sumcheck_rounds,
            spec.final_round.final_folding_pow_bits,
        )
    };

    // End tag
    r.expect_const(c, TAG_END);
    assert_eq!(r.word_idx, total_words);

    // Exact word consumption check: raw_word_len == fixed_lvsw_word_count + 8 * sum(sibling_counts).
    // Check raw_word_len < P (MSB == 0 and canonical) and equals expected total word count.
    let raw_len_msb_zero = g::not(c, raw_len_bits32[31]);
    let raw_len_canon = f::is_canonical(c, &raw_len_bits32[..31]);
    r.checks.push(g::and(c, raw_len_msb_zero, raw_len_canon));
    let raw_len_fe = Fe::from_wires(&raw_len_bits32[..31]);

    let mut total_sibs = Fe::zero();
    for sc in &all_sibling_counts {
        total_sibs = f::add(c, &total_sibs, sc);
    }
    let sib_words = f::mul_const(c, &total_sibs, 8);
    let expected_len = f::add(c, &Fe::constant(spec.fixed_lvsw_word_count() as u32), &sib_words);
    r.checks.push(f::eq(c, &raw_len_fe, &expected_len));

    let format_ok = f::and_all(c, &r.checks);
    let _ = (FALSE_WIRE, TRUE_WIRE);

    ParsedProofWires {
        public_inputs,
        witness_commitment,
        outer_rounds,
        outer_claims,
        inner_rounds,
        witness_eval,
        initial_ood_answers,
        initial_sumcheck_polys,
        initial_sumcheck_pows,
        rounds,
        final_poly,
        final_pow_witness,
        final_openings,
        final_sumcheck_polys,
        final_sumcheck_pows,
        format_ok,
    }
}
