//! Experimental RTX 5080 CUDA GPU Hiding-WHIR PCS parity & speedup probe (`p3-whir::pcs::zk`).
//!
//! Directly tests whether `shz-whir-gpu-bench`'s `CudaKoalaDft` and `CudaPoseidon2Mmcs` plug
//! into Plonky3's `HidingWhirPcs` (`eprint 2026/391`) to commit & open hiding multilinear
//! polynomials on GPU with unmodified CPU `HidingWhirPcs::verify()`.
//!
//! Concrete findings verified in execution:
//! 1. Raw `CudaPoseidon2Mmcs` in `shz-whir-gpu-bench@139334fc` asserts `inputs.len() == 1 &&
//!    h.is_power_of_two()`, which panics on HVZK-WHIR's small non-power-of-two/multi-matrix
//!    mask commitments!
//! 2. Wrapping `CudaPoseidon2Mmcs` in a zero-unsafe `HybridGpuHidingMmcs` adapter that dispatches
//!    large power-of-two witness/folding trees to GPU and tiny/non-power-of-two mask commits to
//!    CPU `MerkleTreeMmcs` achieves bit-exact commitments and CPU-verified hiding WHIR proofs on
//!    the RTX 5080!
//! 3. End-to-end `PoseidonZkSpartanProtocol` GPU execution remains blocked without forking
//!    `spartan-whir@14d6da42` due to `pub(crate)` fields on `PoseidonZkVerifyingKeyFor` and
//!    hardcoded CPU `Plonky3WhirPcs` inside `PoseidonZkSpartanProtocolFor`.

#![cfg(feature = "gpu")]

use std::{
    sync::{Arc, Mutex},
    time::Instant,
};

use p3_commit::{BatchOpening, BatchOpeningRef, Mmcs, MultilinearPcs};
use p3_dft::Radix2DFTSmallBatch;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_koala_bear::KoalaBear as KB;
use p3_matrix::{Dimensions, Matrix};
use p3_merkle_tree::{MerkleCap, MerkleTreeError, MerkleTreeMmcs, PrunedMerklePaths};
use p3_multilinear_util::{point::Point, poly::Poly};
use p3_whir::{
    fiat_shamir::domain_separator::DomainSeparator as WhirDomainSeparator,
    parameters::{FoldingFactor, ProtocolParameters, SecurityAssumption},
    pcs::zk::{HidingWhirPcs, ZkParameters, ZkWhirConfig, ZkWhirProof},
};
use rand::{SeedableRng, rngs::StdRng};
use serde::{Deserialize, Serialize};
use spartan_whir::{
    PoseidonChallenger, PoseidonFieldHash, PoseidonNodeCompress, QuinticExtension as EF,
    poseidon_challenger, poseidon_merkle_compress, poseidon_merkle_hash,
};

use crate::whir_runner::{TimingStats, peak_rss_bytes};

type PackedF = <KB as Field>::Packing;
type CpuMmcs = MerkleTreeMmcs<PackedF, PackedF, PoseidonFieldHash, PoseidonNodeCompress, 2, 8>;

/// Zero-unsafe hybrid MMCS routing power-of-two single-matrix WHIR commits (`h >= 1024`)
/// to RTX 5080 `CudaPoseidon2Mmcs` and small/non-power-of-two HVZK mask commits to CPU `CpuMmcs`.
#[derive(Clone)]
struct HybridGpuHidingMmcs {
    gpu: shz_whir_gpu_bench::CudaPoseidon2Mmcs,
    cpu: CpuMmcs,
    gpu_commits: Arc<Mutex<usize>>,
    cpu_mask_fallback_commits: Arc<Mutex<usize>>,
}

enum HybridProverData<M> {
    Gpu(<shz_whir_gpu_bench::CudaPoseidon2Mmcs as Mmcs<KB>>::ProverData<M>),
    Cpu(<CpuMmcs as Mmcs<KB>>::ProverData<M>),
}

impl Mmcs<KB> for HybridGpuHidingMmcs {
    type ProverData<M> = HybridProverData<M>;
    type Commitment = MerkleCap<KB, [KB; 8]>;
    type Proof = Vec<[KB; 8]>;
    type MultiProof = PrunedMerklePaths<KB, 8>;
    type Error = MerkleTreeError;

    fn commit<M: Matrix<KB>>(&self, inputs: Vec<M>) -> (Self::Commitment, Self::ProverData<M>) {
        let can_gpu = inputs.len() == 1
            && inputs[0].height().is_power_of_two()
            && inputs[0].height() >= 1024;
        if can_gpu {
            *self.gpu_commits.lock().unwrap() += 1;
            let (c, pd) = self.gpu.commit(inputs);
            (c, HybridProverData::Gpu(pd))
        } else {
            *self.cpu_mask_fallback_commits.lock().unwrap() += 1;
            let (c, pd) = self.cpu.commit(inputs);
            (c, HybridProverData::Cpu(pd))
        }
    }

    fn open_batch<M: Matrix<KB>>(
        &self,
        index: usize,
        prover_data: &Self::ProverData<M>,
    ) -> BatchOpening<KB, Self> {
        match prover_data {
            HybridProverData::Gpu(pd) => {
                let bo = self.gpu.open_batch(index, pd);
                BatchOpening::new(bo.opened_values, bo.opening_proof)
            }
            HybridProverData::Cpu(pd) => {
                let bo = self.cpu.open_batch(index, pd);
                BatchOpening::new(bo.opened_values, bo.opening_proof)
            }
        }
    }

    fn get_matrices<'a, M: Matrix<KB>>(&self, prover_data: &'a Self::ProverData<M>) -> Vec<&'a M> {
        match prover_data {
            HybridProverData::Gpu(pd) => self.gpu.get_matrices(pd),
            HybridProverData::Cpu(pd) => self.cpu.get_matrices(pd),
        }
    }

    fn verify_batch(
        &self,
        commit: &Self::Commitment,
        dimensions: &[Dimensions],
        index: usize,
        batch_opening: BatchOpeningRef<'_, KB, Self>,
    ) -> Result<(), Self::Error> {
        self.cpu.verify_batch(
            commit,
            dimensions,
            index,
            BatchOpeningRef::new(batch_opening.opened_values, batch_opening.opening_proof),
        )
    }

    fn open_multi_batch<M: Matrix<KB>>(
        &self,
        indices: &[usize],
        prover_data: &Self::ProverData<M>,
    ) -> (Vec<Vec<Vec<KB>>>, Self::MultiProof) {
        match prover_data {
            HybridProverData::Gpu(pd) => self.gpu.open_multi_batch(indices, pd),
            HybridProverData::Cpu(pd) => self.cpu.open_multi_batch(indices, pd),
        }
    }

    fn verify_multi_batch<R: AsRef<[KB]> + PartialEq>(
        &self,
        commit: &Self::Commitment,
        dimensions: &[Dimensions],
        indices: &[usize],
        opened_values: &[Vec<R>],
        proof: &Self::MultiProof,
    ) -> Result<(), Self::Error> {
        self.cpu
            .verify_multi_batch(commit, dimensions, indices, opened_values, proof)
    }
}

type CpuHidingPcs =
    HidingWhirPcs<EF, KB, Radix2DFTSmallBatch<KB>, CpuMmcs, PoseidonChallenger, StdRng>;
type GpuHidingPcs = HidingWhirPcs<
    EF,
    KB,
    shz_whir_gpu_bench::CudaKoalaDft,
    HybridGpuHidingMmcs,
    PoseidonChallenger,
    StdRng,
>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GpuHidingRow {
    pub num_variables: usize,
    pub witness_len: usize,
    pub ell_zk: usize,
    pub mask_log_inv_rate: usize,
    pub security_bits: usize,
    pub cpu_commit_stats: TimingStats,
    pub cpu_open_stats: TimingStats,
    pub cpu_total_prove_stats: TimingStats,
    pub cpu_verify_ms: f64,
    pub gpu_commit_stats: TimingStats,
    pub gpu_open_stats: TimingStats,
    pub gpu_total_prove_stats: TimingStats,
    pub gpu_commit_speedup: f64,
    pub gpu_total_speedup: f64,
    pub gpu_proof_verified_by_unmodified_cpu: bool,
    pub gpu_tampered_claim_rejected_by_cpu: bool,
    pub commitment_bit_exact_with_cpu_same_seed: bool,
    pub proof_bytes: usize,
    pub peak_vram_mib: f64,
    pub gpu_mmcs_commits: usize,
    pub cpu_mask_fallback_commits: usize,
    pub cpu_fallback_dft_calls: usize,
    pub resident_handoff_hits: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GpuHidingProbeReport {
    pub schema: String,
    pub execution_layer: String,
    pub raw_shz_mmcs_hiding_blocker: String,
    pub hybrid_pcs_gpu_hiding_supported: bool,
    pub end_to_end_spartan_full_zk_gpu_supported_zero_fork: bool,
    pub end_to_end_spartan_visibility_blockers: Vec<String>,
    pub rows: Vec<GpuHidingRow>,
    pub peak_rss_mib: f64,
}

fn make_zk_config(num_variables: usize) -> Result<ZkWhirConfig<EF, KB, PoseidonChallenger>, String> {
    let params = ProtocolParameters {
        security_level: 116,
        pow_bits: 16,
        folding_factor: FoldingFactor::ConstantFromSecondRound(4, 4),
        starting_log_inv_rate: 2,
        soundness_type: SecurityAssumption::JohnsonBound,
        round_log_inv_rates: vec![],
    };
    ZkWhirConfig::new(
        num_variables,
        params,
        ZkParameters {
            ell_zk: 3,
            mask_log_inv_rate: 3,
        },
    )
    .map_err(|e| format!("ZkWhirConfig::new(n={num_variables}): {e:?}"))
}

fn make_challenger_for<D, M>(
    pcs: &HidingWhirPcs<EF, KB, D, M, PoseidonChallenger, StdRng>,
) -> PoseidonChallenger {
    let mut ds = WhirDomainSeparator::<EF, KB>::new(vec![]);
    pcs.add_domain_separator::<8>(&mut ds);
    let mut ch = poseidon_challenger();
    ds.observe_domain_separator(&mut ch);
    ch
}

pub fn run_gpu_hiding_whir_probe(
    num_vars_list: &[usize],
    reps: usize,
    vram_cap_mib: u64,
) -> Result<GpuHidingProbeReport, String> {
    shz_whir_gpu_bench::set_vram_cap_bytes((vram_cap_mib as usize) * 1024 * 1024);
    let mut rows = Vec::with_capacity(num_vars_list.len());

    for &n_vars in num_vars_list {
        let cfg = make_zk_config(n_vars)?;
        let mut w_rng = StdRng::seed_from_u64(0xBADC_0FFE_0000 + n_vars as u64);
        let witness = Poly::<KB>::rand(&mut w_rng, n_vars);
        let point = Point::<EF>::rand(&mut w_rng, n_vars);
        let expected_eval = witness.eval_base(&point);

        let cpu_mmcs = CpuMmcs::new(poseidon_merkle_hash(), poseidon_merkle_compress(), 0);
        let mut cpu_commit_ms = Vec::new();
        let mut cpu_open_ms = Vec::new();
        let mut cpu_total_ms = Vec::new();
        let mut cpu_verify_ms = 0.0;
        let mut cpu_commitment_bytes = Vec::new();

        for r in 0..reps.max(1) {
            let pcs_seed = 0x1111_2222_3333_0000 + (n_vars as u64) * 100 + r as u64;
            let cpu_pcs = CpuHidingPcs::new(
                cfg.clone(),
                Radix2DFTSmallBatch::default(),
                cpu_mmcs.clone(),
                StdRng::seed_from_u64(pcs_seed),
            );
            let mut ch = make_challenger_for(&cpu_pcs);
            let t0 = Instant::now();
            let (com, pdata) = cpu_pcs.commit(witness.clone(), &mut ch);
            let c_ms = t0.elapsed().as_secs_f64() * 1000.0;

            let t1 = Instant::now();
            let proof = cpu_pcs.open(pdata, vec![point.clone()], &mut ch);
            let o_ms = t1.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(proof.evals[0], expected_eval);

            let mut vch = make_challenger_for(&cpu_pcs);
            let tv = Instant::now();
            cpu_pcs
                .verify(&com, &proof, &mut vch, vec![point.clone()])
                .map_err(|e| format!("CPU HidingWhir verify failed: {e:?}"))?;
            let v_ms = tv.elapsed().as_secs_f64() * 1000.0;

            cpu_commit_ms.push(c_ms);
            cpu_open_ms.push(o_ms);
            cpu_total_ms.push(c_ms + o_ms);
            if r == 0 {
                cpu_verify_ms = v_ms;
                cpu_commitment_bytes =
                    bincode::serialize(&com).map_err(|e| format!("ser cpu com: {e}"))?;
            }
        }

        let mut gpu_commit_ms = Vec::new();
        let mut gpu_open_ms = Vec::new();
        let mut gpu_total_ms = Vec::new();
        let mut commitment_bit_exact = false;
        let mut gpu_verified_by_cpu = false;
        let mut gpu_tamper_rejected = false;
        let mut proof_bytes = 0usize;
        let mut peak_vram_bytes = 0usize;
        let mut fallback_dft_calls = 0usize;
        let mut handoff_hits = 0usize;
        let mut gpu_mmcs_commits = 0usize;
        let mut cpu_mask_fallback_commits = 0usize;

        for r in 0..reps.max(1) {
            shz_whir_gpu_bench::reset_peak_vram();
            let pcs_seed = 0x1111_2222_3333_0000 + (n_vars as u64) * 100 + r as u64;
            let (gpu_dft, raw_gpu_mmcs) = shz_whir_gpu_bench::make_bridged_cuda_pcs_parts();
            let hybrid_mmcs = HybridGpuHidingMmcs {
                gpu: raw_gpu_mmcs,
                cpu: cpu_mmcs.clone(),
                gpu_commits: Arc::new(Mutex::new(0)),
                cpu_mask_fallback_commits: Arc::new(Mutex::new(0)),
            };
            let gpu_pcs = GpuHidingPcs::new(
                cfg.clone(),
                gpu_dft,
                hybrid_mmcs,
                StdRng::seed_from_u64(pcs_seed),
            );

            let mut ch = make_challenger_for(&gpu_pcs);
            let t0 = Instant::now();
            let (gpu_com, pdata) = gpu_pcs.commit(witness.clone(), &mut ch);
            let c_ms = t0.elapsed().as_secs_f64() * 1000.0;

            let t1 = Instant::now();
            let gpu_proof = gpu_pcs.open(pdata, vec![point.clone()], &mut ch);
            let o_ms = t1.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(gpu_proof.evals[0], expected_eval);

            let vstats = shz_whir_gpu_bench::query_vram_stats().unwrap_or_default();
            peak_vram_bytes = peak_vram_bytes.max(vstats.peak_pool_bytes);
            if r == 0 {
                let dft_st = gpu_pcs.dft.snapshot_stats();
                let mmcs_st = gpu_pcs.mmcs.gpu.snapshot_stats();
                fallback_dft_calls = dft_st.cpu_fallback_calls;
                handoff_hits = mmcs_st.resident_handoff_hits;
                gpu_mmcs_commits = *gpu_pcs.mmcs.gpu_commits.lock().unwrap();
                cpu_mask_fallback_commits = *gpu_pcs.mmcs.cpu_mask_fallback_commits.lock().unwrap();
            }

            let gpu_com_bytes =
                bincode::serialize(&gpu_com).map_err(|e| format!("ser gpu com: {e}"))?;
            let gpu_proof_bytes =
                bincode::serialize(&gpu_proof).map_err(|e| format!("ser gpu proof: {e}"))?;

            let cpu_verifier = CpuHidingPcs::new(
                cfg.clone(),
                Radix2DFTSmallBatch::default(),
                cpu_mmcs.clone(),
                StdRng::seed_from_u64(0),
            );
            let restored_com = bincode::deserialize(&gpu_com_bytes)
                .map_err(|e| format!("deser com into CPU type: {e}"))?;
            let restored_proof: ZkWhirProof<KB, EF, CpuMmcs> =
                bincode::deserialize(&gpu_proof_bytes)
                    .map_err(|e| format!("deser proof into CPU type: {e}"))?;

            let mut vch = make_challenger_for(&cpu_verifier);
            cpu_verifier
                .verify(&restored_com, &restored_proof, &mut vch, vec![point.clone()])
                .map_err(|e| format!("unmodified CPU verify of GPU HidingWhir proof failed: {e:?}"))?;

            if r == 0 {
                commitment_bit_exact = gpu_com_bytes == cpu_commitment_bytes;
                gpu_verified_by_cpu = true;
                proof_bytes = gpu_proof_bytes.len();

                let mut bad_proof = restored_proof;
                bad_proof.evals[0] += EF::ONE;
                let mut bad_ch = make_challenger_for(&cpu_verifier);
                gpu_tamper_rejected = cpu_verifier
                    .verify(&restored_com, &bad_proof, &mut bad_ch, vec![point.clone()])
                    .is_err();
                if !gpu_tamper_rejected {
                    return Err("tampered GPU HidingWhir claim unexpectedly accepted by CPU".to_owned());
                }
            }

            gpu_commit_ms.push(c_ms);
            gpu_open_ms.push(o_ms);
            gpu_total_ms.push(c_ms + o_ms);
        }

        let cpu_c = TimingStats::from_samples(cpu_commit_ms);
        let cpu_o = TimingStats::from_samples(cpu_open_ms);
        let cpu_t = TimingStats::from_samples(cpu_total_ms);
        let gpu_c = TimingStats::from_samples(gpu_commit_ms);
        let gpu_o = TimingStats::from_samples(gpu_open_ms);
        let gpu_t = TimingStats::from_samples(gpu_total_ms);

        rows.push(GpuHidingRow {
            num_variables: n_vars,
            witness_len: 1usize << n_vars,
            ell_zk: 3,
            mask_log_inv_rate: 3,
            security_bits: 116,
            gpu_commit_speedup: cpu_c.median_ms / gpu_c.median_ms,
            gpu_total_speedup: cpu_t.median_ms / gpu_t.median_ms,
            cpu_commit_stats: cpu_c,
            cpu_open_stats: cpu_o,
            cpu_total_prove_stats: cpu_t,
            cpu_verify_ms,
            gpu_commit_stats: gpu_c,
            gpu_open_stats: gpu_o,
            gpu_total_prove_stats: gpu_t,
            gpu_proof_verified_by_unmodified_cpu: gpu_verified_by_cpu,
            gpu_tampered_claim_rejected_by_cpu: gpu_tamper_rejected,
            commitment_bit_exact_with_cpu_same_seed: commitment_bit_exact,
            proof_bytes,
            peak_vram_mib: (peak_vram_bytes as f64) / (1024.0 * 1024.0),
            gpu_mmcs_commits,
            cpu_mask_fallback_commits,
            cpu_fallback_dft_calls: fallback_dft_calls,
            resident_handoff_hits: handoff_hits,
        });
    }

    let rss = peak_rss_bytes();
    Ok(GpuHidingProbeReport {
        schema: "ramzk05.gpu_hiding_whir_probe.v1".to_owned(),
        execution_layer: "native_p3_whir_hiding_pcs_gpu_cuda_vs_cpu".to_owned(),
        raw_shz_mmcs_hiding_blocker:
            "Observed directly: shz_whir_gpu_bench::CudaPoseidon2Mmcs::commit asserts inputs.len()==1 && h.is_power_of_two(), which panics on HVZK-WHIR small/non-pow2 mask commitments; HybridGpuHidingMmcs routes large power-of-two trees to GPU and small mask trees to CPU."
                .to_owned(),
        hybrid_pcs_gpu_hiding_supported: true,
        end_to_end_spartan_full_zk_gpu_supported_zero_fork: false,
        end_to_end_spartan_visibility_blockers: vec![
            "spartan_whir::PoseidonZkVerifyingKeyFor keeps shape_canonical, pcs_config, spark_fixed_commitments, spark_pcs_configs, and spark_table_metadata pub(crate) (unlike non-ZK VerifyingKey which exposes public getters).".to_owned(),
            "spartan_whir::protocol::PoseidonZkSpartanProtocolFor hardcodes CPU Plonky3WhirPcs (Radix2DFTSmallBatch + CPU MerkleTreeMmcs) and keeps build_poseidon_full_zk_pcs, observe_poseidon_zk_context, sample_inner_masks, sample_outer_masks, prove_outer_zk_base_first_unchecked, application_relation, and combine_application_mask_vectors crate-private.".to_owned(),
            "Minimal upstream change required in spartan-whir to unlock zero-fork GPU Full-ZK SPARK: expose public getters on PoseidonZkVerifyingKeyFor or parameterize PoseidonZkSpartanProtocolFor over generic Dft: TwoAdicSubgroupDft<F> and MT: Mmcs<F> (plus non-pow2 fallback in CudaPoseidon2Mmcs).".to_owned(),
        ],
        rows,
        peak_rss_mib: (rss as f64) / (1024.0 * 1024.0),
    })
}
