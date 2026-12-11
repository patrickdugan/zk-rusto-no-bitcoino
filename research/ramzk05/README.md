# RAMZK-05: Batched WHIR Payment Proofs, Field-Native KoalaBear ZetaProofs, and RamFRI Study

Isolated research module under `research/ramzk05/` (leaving the default protocol-neutral `zk-rusto-no-bitcoino` crate untouched with zero `unsafe` Rust, and preserving frozen `ramzk01`, `ramzk02`, and `ramzk04` artifacts byte-for-byte).

## Contents

- `generate_workload.py` & `fixtures/regtest_batch_workload.json`: Isolated Bitcoin Core `31.1` regtest workload containing 64 confirmed synthetic payments — 32 sharing a single block (`depth = 6`, `confirmations = 10`) and 32 distributed across 4 consecutive blocks (`depth = 4`, `min_confirmations = 6`) — with exact raw/stripped transaction bytes, block headers, Merkle branches, canonical multiproof plans for `B ∈ {1, 2, 4, 8, 16, 32}`, and Core `verifytxoutproof` checks (`zk_proof_executed_by_core: false`).
- `whir-batch/`: Standalone Rust crate (`[workspace]`, `#![forbid(unsafe_code)]`, pinned `Cargo.lock` on `spartan-whir@14d6da42`, `Plonky3@458ef546`, and optional `--features gpu` `shz-whir-gpu-bench@139334fc`) implementing:
  - Batched Bitcoin payment inclusion R1CS circuits (`single`, `combined_naive`, `shared_header`, `shared_merkle_multiproof`) with Full-ZK CPU (`uncompressed + SPC2`), Transparent SPARK CPU, RTX 5080 CUDA GPU (`--features gpu`), and independent pure-CPU cold verification (`verify-cold-cpu`).
  - GPU Full-ZK Hiding-WHIR probe (`gpu-hiding-probe`) measuring Plonky3 `HidingWhirPcs` (`ell_zk = 3`, `mask_log_inv_rate = 3`, `116`-bit `JohnsonBound`) via zero-unsafe `HybridGpuHidingMmcs` and documenting exact `spartan-whir` visibility blockers.
  - Field-native KoalaBear ZetaProofs (`zeta-koalabear`) for bounded signed 16-bit integer matrix multiplication across `n ∈ {4, 8, 16, 32, 64, 128}` and modes `{direct, field, crt}`, sharing a blinding-salted Poseidon2-16 input commitment (`296` cons/perm) and strict non-wrapping integer certification (strictly separate from the payment circuit).
- `ramzk05/ramfri_study.py` & `tests/test_ramfri_study.py`: Separate RamFRI coding research arm studying stronger local GRS codes on larger projective planes `PG(2, q)` (`q ∈ {3, 4, 5, 7, 8}`, `N = 52..657`) and evaluation-binding techniques (Ligero/Brakedown tensor composition `O(sqrt(M))` vs multilinear sumcheck + Reed-Solomon quotient `O(log^2 M)`), retaining WHIR as the operational payment backend (`replaces_whir: false`).
- `bench_all.py`, `summarize.py`, `bundle.py`: Reproducible benchmark driver, cross-receipt summary/manifest verifier, and POSIX-sorted deterministic tarball builder (`bundle/ramzk05-primary.tar.gz` + `.sha256`).
- `REPORT.md`, `ZETAPROOFS_KOALABEAR_NOTES.md`, `RAMFRI_NOTES.md`, and `results/`.

## Replay

```bash
# 1. Root sidecar crate regression (zero unsafe, unchanged)
cargo test

# 2. RAMZK-05 Poseidon2 parity, batched payment R1CS, ZetaProofs wrap controls, and live Full-ZK + SPC2 proof
RAYON_NUM_THREADS=4 cargo test --manifest-path research/ramzk05/whir-batch/Cargo.toml --locked --release --test ramzk05_tests -- --nocapture

# 3. RamFRI unit tests, cross-receipt summary/manifest verification, and deterministic bundle check
PYTHONPATH=research/ramzk01:research/ramzk02:research/ramzk05 python3 -m unittest discover -s research/ramzk05/tests -v
python3 research/ramzk05/summarize.py --check
python3 research/ramzk05/bundle.py --check

# 4. Optional full CPU + RTX 5080 CUDA GPU benchmark builds (requires CUDA 12.8 / sm_120)
cargo build --manifest-path research/ramzk05/whir-batch/Cargo.toml --locked --release --bin ramzk05-whir-batch
cargo build --manifest-path research/ramzk05/whir-batch/Cargo.toml --locked --release --features gpu --bin ramzk05-whir-batch
```
