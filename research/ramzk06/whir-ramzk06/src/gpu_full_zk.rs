//! RAMZK-06 Objective B: End-to-End Spartan-SPARK Full-ZK RTX 5080 CUDA Prover
//! extending RAMZK-05's `HybridGpuHidingMmcs` probe into `spartan_whir_ramzk06::ramzk06_ext`.
//!
//! Zero `unsafe` Rust in this crate (`#![forbid(unsafe_code)]`).
//! Every Full-ZK GPU proof is verified both in-process AND in a cold pure-CPU subprocess
//! (`CUDA_VISIBLE_DEVICES=""`) using UNMODIFIED upstream `spartan_whir_upstream@14d6da42`!

#![cfg(feature = "gpu")]

use std::sync::{Arc, Mutex};

use p3_commit::{BatchOpening, BatchOpeningRef, Mmcs};
use p3_field::Field;
use p3_koala_bear::KoalaBear as KB;
use p3_matrix::{Dimensions, Matrix};
use p3_merkle_tree::{MerkleCap, MerkleTreeError, MerkleTreeMmcs, PrunedMerklePaths};
use rand::{CryptoRng, Rng};
use serde::{Deserialize, Serialize};
use spartan_whir_ramzk06::{
    PoseidonFieldHash, PoseidonNodeCompress, PoseidonQuinticEngine, PoseidonZkSetupConfig,
    R1csShape, R1csWitness, SpartanWhirError, poseidon_merkle_compress, poseidon_merkle_hash,
    ramzk06_ext::{
        StagedPoseidonZkProvingKey, StagedProveOutput, StagedSetupOutput,
        prove_poseidon_zk_staged_with_backend, setup_poseidon_zk_staged_with_backend,
    },
};

type PackedF = <KB as Field>::Packing;
type CpuMmcs = MerkleTreeMmcs<PackedF, PackedF, PoseidonFieldHash, PoseidonNodeCompress, 2, 8>;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HybridGpuMmcsTelemetry {
    pub gpu_mmcs_commits: usize,
    pub cpu_mask_fallback_commits: usize,
    pub cpu_vram_fallback_commits: usize,
    pub vram_cap_mib: u64,
    pub peak_vram_mib: f64,
    pub dft_cpu_fallback_calls: usize,
    pub resident_handoff_hits: usize,
    pub gpu_device_name: String,
    pub gpu_total_vram_mib: f64,
    pub gpu_free_vram_mib: f64,
}

#[derive(Clone)]
pub struct HybridGpuHidingMmcs {
    gpu: shz_whir_gpu_bench::CudaPoseidon2Mmcs,
    cpu: CpuMmcs,
    vram_safe_bytes: usize,
    gpu_commits: Arc<Mutex<usize>>,
    cpu_mask_fallbacks: Arc<Mutex<usize>>,
    cpu_vram_fallbacks: Arc<Mutex<usize>>,
}

pub enum HybridProverData<M> {
    Gpu(<shz_whir_gpu_bench::CudaPoseidon2Mmcs as Mmcs<KB>>::ProverData<M>),
    Cpu(<CpuMmcs as Mmcs<KB>>::ProverData<M>),
}

impl HybridGpuHidingMmcs {
    pub fn new(gpu: shz_whir_gpu_bench::CudaPoseidon2Mmcs, vram_cap_bytes: usize) -> Self {
        let cpu = CpuMmcs::new(poseidon_merkle_hash(), poseidon_merkle_compress(), 0);
        // Reserve 15% safety headroom inside vram_cap_bytes for CUDA runtime & scratch.
        let vram_safe_bytes = (vram_cap_bytes as f64 * 0.85) as usize;
        Self {
            gpu,
            cpu,
            vram_safe_bytes,
            gpu_commits: Arc::new(Mutex::new(0)),
            cpu_mask_fallbacks: Arc::new(Mutex::new(0)),
            cpu_vram_fallbacks: Arc::new(Mutex::new(0)),
        }
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        (
            *self.gpu_commits.lock().unwrap(),
            *self.cpu_mask_fallbacks.lock().unwrap(),
            *self.cpu_vram_fallbacks.lock().unwrap(),
        )
    }

    pub fn reset_counts(&self) {
        *self.gpu_commits.lock().unwrap() = 0;
        *self.cpu_mask_fallbacks.lock().unwrap() = 0;
        *self.cpu_vram_fallbacks.lock().unwrap() = 0;
        self.gpu.reset_stats();
    }

    pub fn gpu_mmcs(&self) -> &shz_whir_gpu_bench::CudaPoseidon2Mmcs {
        &self.gpu
    }
}

impl Mmcs<KB> for HybridGpuHidingMmcs {
    type ProverData<M> = HybridProverData<M>;
    type Commitment = MerkleCap<KB, [KB; 8]>;
    type Proof = Vec<[KB; 8]>;
    type MultiProof = PrunedMerklePaths<KB, 8>;
    type Error = MerkleTreeError;

    fn commit<M: Matrix<KB>>(&self, inputs: Vec<M>) -> (Self::Commitment, Self::ProverData<M>) {
        if inputs.len() != 1 {
            *self.cpu_mask_fallbacks.lock().unwrap() += 1;
            let (c, pd) = self.cpu.commit(inputs);
            return (c, HybridProverData::Cpu(pd));
        }
        let h = inputs[0].height();
        let w = inputs[0].width();
        if !h.is_power_of_two() || h < 1024 {
            *self.cpu_mask_fallbacks.lock().unwrap() += 1;
            let (c, pd) = self.cpu.commit(inputs);
            return (c, HybridProverData::Cpu(pd));
        }
        let est_vram = h
            .saturating_mul(w)
            .saturating_mul(4)
            .saturating_add(h.saturating_mul(64));
        if est_vram > self.vram_safe_bytes {
            *self.cpu_vram_fallbacks.lock().unwrap() += 1;
            let (c, pd) = self.cpu.commit(inputs);
            return (c, HybridProverData::Cpu(pd));
        }
        *self.gpu_commits.lock().unwrap() += 1;
        let (c, pd) = self.gpu.commit(inputs);
        (c, HybridProverData::Gpu(pd))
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

pub struct GpuFullZkContext {
    pub dft: shz_whir_gpu_bench::CudaKoalaDft,
    pub mmcs: HybridGpuHidingMmcs,
    pub vram_cap_mib: u64,
    pub gpu_device_name: String,
    pub gpu_total_vram_mib: f64,
    pub gpu_free_vram_mib: f64,
}

impl GpuFullZkContext {
    pub fn init(vram_cap_mib: u64) -> Result<Self, String> {
        let cap_bytes = (vram_cap_mib as usize) * 1024 * 1024;
        shz_whir_gpu_bench::set_vram_cap_bytes(cap_bytes);
        let info = shz_whir_gpu_bench::query_gpu_info()?;
        let (dft, cuda_mmcs) = shz_whir_gpu_bench::make_bridged_cuda_pcs_parts();
        let mmcs = HybridGpuHidingMmcs::new(cuda_mmcs, cap_bytes);
        Ok(Self {
            dft,
            mmcs,
            vram_cap_mib,
            gpu_device_name: info.name,
            gpu_total_vram_mib: info.total_vram_mib,
            gpu_free_vram_mib: info.free_vram_mib,
        })
    }

    pub fn reset_telemetry(&self) {
        self.dft.reset_stats();
        self.mmcs.reset_counts();
        shz_whir_gpu_bench::reset_peak_vram();
    }

    pub fn snapshot_telemetry(&self) -> HybridGpuMmcsTelemetry {
        let (gpu_c, mask_c, vram_c) = self.mmcs.counts();
        let d_st = self.dft.snapshot_stats();
        let m_st = self.mmcs.gpu_mmcs().snapshot_stats();
        let vram = shz_whir_gpu_bench::query_vram_stats().unwrap_or_default();
        let peak_bytes = vram
            .peak_pool_bytes
            .max(d_st.peak_vram_bytes)
            .max(m_st.peak_vram_bytes);
        HybridGpuMmcsTelemetry {
            gpu_mmcs_commits: gpu_c,
            cpu_mask_fallback_commits: mask_c,
            cpu_vram_fallback_commits: vram_c,
            vram_cap_mib: self.vram_cap_mib,
            peak_vram_mib: peak_bytes as f64 / (1024.0 * 1024.0),
            dft_cpu_fallback_calls: d_st.cpu_fallback_calls,
            resident_handoff_hits: m_st.resident_handoff_hits,
            gpu_device_name: self.gpu_device_name.clone(),
            gpu_total_vram_mib: self.gpu_total_vram_mib,
            gpu_free_vram_mib: self.gpu_free_vram_mib,
        }
    }

    pub fn setup_staged(
        &self,
        shape: R1csShape<KB>,
        config: PoseidonZkSetupConfig,
    ) -> Result<StagedSetupOutput<PoseidonQuinticEngine>, SpartanWhirError> {
        setup_poseidon_zk_staged_with_backend(shape, config, self.dft.clone(), self.mmcs.clone())
    }

    pub fn prove_staged<R: Rng + CryptoRng>(
        &self,
        pk: &StagedPoseidonZkProvingKey<PoseidonQuinticEngine>,
        witness: &R1csWitness<KB>,
        public_inputs: &[KB],
        rng: &mut R,
    ) -> Result<StagedProveOutput<PoseidonQuinticEngine>, SpartanWhirError> {
        prove_poseidon_zk_staged_with_backend(
            pk,
            witness,
            public_inputs,
            self.dft.clone(),
            self.mmcs.clone(),
            rng,
        )
    }
}

/// Also expose the RAMZK-05 transparent SPARK GPU control (`shz_whir_gpu_bench::gpu_spark`)
/// so Objective B compares Full-ZK GPU directly against Transparent SPARK GPU and Full-ZK CPU.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransparentSparkGpuControl {
    pub setup_ms: f64,
    pub prove_ms: f64,
    pub verify_ms: f64,
    pub proof_bytes: usize,
    pub peak_vram_mib: f64,
    pub resident_handoff_hits: usize,
    pub cpu_fallback_dft_calls: usize,
    pub upstream_cpu_verified: bool,
}

pub fn run_transparent_spark_gpu_control(
    shape: &R1csShape<KB>,
    witness: &R1csWitness<KB>,
    public_inputs: &[KB],
    whir_params: &spartan_whir_ramzk06::WhirParams,
    spark_whir_params: Option<&spartan_whir_ramzk06::SparkWhirParams>,
    security: spartan_whir_ramzk06::SecurityConfig,
    vram_cap_mib: u64,
) -> Result<TransparentSparkGpuControl, String> {
    // Serialize shape/witness/config into unmodified upstream spartan_whir_upstream types so
    // shz_whir_gpu_bench::gpu_spark runs verbatim as our transparent GPU control!
    let up_shape: spartan_whir_upstream::R1csShape<KB> =
        bincode::deserialize(&bincode::serialize(shape).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let up_witness: spartan_whir_upstream::R1csWitness<KB> =
        bincode::deserialize(&bincode::serialize(witness).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let up_whir: spartan_whir_upstream::WhirParams =
        bincode::deserialize(&bincode::serialize(whir_params).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let up_spark: Option<spartan_whir_upstream::SparkWhirParams> = match spark_whir_params {
        Some(s) => Some(
            bincode::deserialize(&bincode::serialize(s).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?,
        ),
        None => None,
    };
    let up_sec: spartan_whir_upstream::SecurityConfig =
        bincode::deserialize(&bincode::serialize(&security).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;

    shz_whir_gpu_bench::set_vram_cap_bytes((vram_cap_mib as usize) * 1024 * 1024);
    let t0 = std::time::Instant::now();
    let cfg = spartan_whir_upstream::PoseidonSetupConfig {
        matrix_closing: spartan_whir_upstream::MatrixClosingMode::Spark,
        security: up_sec,
        whir_params: up_whir,
        spark_whir_params: up_spark,
    };
    let (_pk, vk) = spartan_whir_upstream::setup_poseidon::<spartan_whir_upstream::QuinticExtension>(
        up_shape, cfg,
    )
    .map_err(|e| format!("upstream transparent setup failed: {e:?}"))?;
    let (gpu_prover, _hyd) =
        shz_whir_gpu_bench::gpu_spark::GpuSparkProvingKey::from_authenticated_vk(&vk)?;
    let setup_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = std::time::Instant::now();
    let (proof, telemetry) = gpu_prover.prove(up_witness, public_inputs.to_vec())?;
    let prove_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let proof_bytes = bincode::serialize(&proof).map_err(|e| e.to_string())?.len();
    let t2 = std::time::Instant::now();
    vk.verify(public_inputs, &proof)
        .map_err(|e| format!("transparent GPU proof failed upstream CPU verify: {e:?}"))?;
    let verify_ms = t2.elapsed().as_secs_f64() * 1000.0;

    Ok(TransparentSparkGpuControl {
        setup_ms,
        prove_ms,
        verify_ms,
        proof_bytes,
        peak_vram_mib: telemetry.peak_vram_bytes as f64 / (1024.0 * 1024.0),
        resident_handoff_hits: telemetry.resident_handoff_hits,
        cpu_fallback_dft_calls: telemetry.cpu_fallback_dft_calls,
        upstream_cpu_verified: true,
    })
}
