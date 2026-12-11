# `spartan-whir-ramzk06` Patch Notes

Separately pinned RAMZK-06 integration derived from `ethereum/spartan-whir` at commit `14d6da4211eda59e65cfd0af5e2dcd89d523edc3` (see `UPSTREAM_PIN.json`).

## Why a separately pinned integration was required

Upstream `spartan-whir@14d6da42` keeps `PoseidonZkVerifyingKeyFor` fields `pub(crate)`, hardcodes CPU `Plonky3WhirPcs` inside `PoseidonZkSpartanProtocolFor::prove_with_rng_impl`, deep-clones `spark_fixed_prover_data` (`4.5–9.0 GiB` at `val_dom = 2^25..2^26`), opens fixed and read SPARK trees simultaneously via `rayon::join`, and caps Merkle collision security at `MAX_SECURITY_BITS = 123` (8-element Poseidon2-16 digest). All five changes below are strictly additive or memory-layout-preserving so `PoseidonEngine<QuinticExtension>` proofs and verifying keys remain **100% byte-compatible with the unmodified upstream `spartan-whir@14d6da42` pure-CPU verifier**.

## Exact surgical changes vs `14d6da4211eda59e65cfd0af5e2dcd89d523edc3`

1. **`src/spark.rs` — Compact single-pass SPARK preprocessing**:
   - Eliminated duplicate `compare_spark_layouts` aggregation pass during `preprocess_spark_tables`.
   - Dropped `a`, `b`, `c` sparse maps right after building the shared union, and dropped `union` right after writing `rows..val_c`.
   - Added `memory_in_the_head_from_field` reading directly from `&[F]` with `Vec<u32>` audit counters, eliminating `row_addrs`/`col_addrs` `Vec<usize>` (`-16 * val_dom` B).
   - Omitted redundant `vals: val_a.clone()` copy in `SharedUnion` (`-4 * val_dom` B).
2. **`src/plonky3_whir_pcs.rs` — Zero-clone OOD prep + `Poseidon12Engine` (12-element Poseidon2-24)**:
   - Replaced `Poly::new(prover_data.polynomial.clone())` in `prepare_committed_opening` with zero-allocation streamed evaluation `eval_base_slice_streamed` (`<= 320 KB` scratch).
   - Generalized `FullZkPoseidonEngine` over digest length (`8` or `12`) and added `Poseidon12Mmcs` (`MerkleTreeMmcs<..., Poseidon12FieldHash, Poseidon12NodeCompress, 2, 12>`), `MlePcs`/`ProtocolPcs`/`SparkReadPcs` for `Poseidon12Engine<Ext>`, and `add_domain_separator::<12>` / `add_relation_domain_separator::<12>`.
3. **`src/engine.rs`, `src/poseidon_trace.rs`, `src/domain_separator.rs`, `src/config.rs`, `src/security.rs`, `src/error.rs` — 128-bit composed classical security**:
   - Parameterized `TraceablePoseidonChallenger<P, const WIDTH, const RATE>` so `Poseidon12Challenger` uses `Poseidon2-24` (rate 12, capacity 12 = `371.86` bits).
   - Added `Poseidon12Engine<EF>` (`Poseidon12OcticEngine`, `Poseidon12QuinticEngine`) with `DIGEST_ELEMS = 12` and `MAX_MERKLE_SECURITY_BITS = 185` (`185.93`-bit classical collision security, `123.95`-bit BHT quantum collision bound).
   - Added `SecurityConfig::validate_for_max` and `derive_{direct,spark}_component_security_for_max` enforcing `E::MAX_MERKLE_SECURITY_BITS` per engine (retaining strict `123`-bit cap on 8-element `PoseidonEngine` and `Poseidon1Engine`).
4. **`src/poseidon.rs`, `src/protocol.rs` — Read-only VK getters & engine ceiling wiring**:
   - Exposed read-only getters on `PoseidonZkVerifyingKeyFor<E>` and `pub(crate)` constructor `from_staged_parts` with identical serde layout to upstream `14d6da42`.
   - Wired `E::MAX_MERKLE_SECURITY_BITS` into setup/verification budget derivation.
5. **`src/ramzk06_ext.rs` — Staged low-memory Full-ZK setup/prover + generic `(Dft, Mmcs)` GPU hooks**:
   - `StagedPoseidonZkProvingKey<E>`: drops `spark_fixed_prover_data`, `direct_multiply_layout`, and `direct_bind_layout` after setup.
   - `eval_fixed_value_bundle_streamed` / `eval_fixed_audit_bundle_streamed`: computes SPARK fixed OOD answers directly from `SparkTables` (`0 B` LDE allocation).
   - Streams SPARK read-table base columns one coordinate group at a time; drops `read_tables` right after `prove_spark_batched_memory_products`; opens SPARK `read` branch and frees all read trees **before** hydrating and opening `fixed_value` (checking root equality against `vk.spark_fixed_commitments.value`), eliminating fixed/read memory overlap while preserving exact Fiat-Shamir transcript branch independence.
   - Generic over `(Dft: TwoAdicSubgroupDft<F>, M: Mmcs<F>)`, enabling RTX 5080 `(CudaKoalaDft, HybridGpuHidingMmcs)` Full-ZK proving whose proofs verify in unmodified upstream `spartan-whir@14d6da42` pure-CPU mode.
   - Adds per-phase Linux `/proc/self/status` RSS/VmHWM/VmSwap sampler (`MemoryPhaseSample`) and `inspect_spark_security_budget`.
6. **Stripped unused binaries/examples/benches/tests and `src/withdrawal.rs`** to keep the pinned integration minimal (`0` `unsafe` Rust, `0` CUDA dependencies).
