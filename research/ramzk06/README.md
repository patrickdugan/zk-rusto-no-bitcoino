# RAMZK-06: Memory-Efficient ZetaProofs, Full-ZK GPU Acceleration, 128-Bit Classical Security, and Batch-Clearing Arithmetic

Self-contained research artifacts for **RAMZK-06**, preserving frozen `RAMZK-01`..`RAMZK-05` studies and keeping the default root `zk-rusto-no-bitcoino` crate untouched (`0` `unsafe` Rust).

## Layout

- `spartan-whir-ramzk06/` — Separately pinned Spartan-WHIR backend integration (`UPSTREAM_PIN.json`, `PATCH_NOTES.md`) derived from `ethereum/spartan-whir@14d6da4211eda59e65cfd0af5e2dcd89d523edc3` adding:
  - Single-pass compact SPARK preprocessing (`Vec<u32>` timestamps, zero duplicate `val_a` clone).
  - Staged low-memory setup & proving (`StagedPoseidonZkProvingKey`, `eval_base_slice_streamed` fixed OOD evaluation in $\le 320\text{ KB}$, group-by-group read-tree drop-and-rehydrate for `val_dom >= 2^24`, and fixed-table hydration strictly after read trees are dropped).
  - Generic `(Dft, M)` proving hooks enabling end-to-end RTX 5080 Full-ZK proving while emitting bit-exact canonical `PoseidonZkProof` verified by unmodified upstream `ethereum/spartan-whir@14d6da42`.
  - Widened 12-element `Poseidon12OcticEngine` (`Poseidon2-24` rate 12 / cap 12, `OcticBinExtension = F_P[X]/(X^8 - 3)`) achieving $\ge 128$-bit composed classical security (`178`-bit attainable classical, `123.95`-bit BHT quantum collision bound tracked separately).
- `whir-ramzk06/` — Standalone `#![forbid(unsafe_code)]` Rust benchmark & test crate (`[workspace]`):
  - Compact SHA-256 (`t1`/`t2` fusion + `schedule[0..57]` half caching) and compact Poseidon2-16 materialization.
  - Zero-unsafe RTX 5080 `HybridGpuHidingMmcs` + bridged `CudaKoalaDft` with VRAM-cap safety guard and zero-copy resident DFT $\to$ MMCS handoff (`--features gpu`).
  - Objective D synthetic multi-asset batch-clearing circuit (`src/batch_clearing.rs`) with signed 16-bit fills/prices, exact integer settlement legs $E = Q \cdot P$, signed 40-bit initial balances, non-negative solvency, 3 conservation checks, hiding Poseidon2 commitments, and matched `direct`/`field`/`crt` comparisons.
  - Cold pure-CPU unmodified upstream `spartan-whir@14d6da42` verifier CLI (`verify-upstream-cold-cpu`, `CUDA_VISIBLE_DEVICES=""`).
- `bench_all.py` — Resumable WSL2 + RTX 5080 benchmark runner (`--suite`, `--only {all,cpu,gpu}`, `--skip-existing`, `--vram-cap-mib`).
- `summarize.py` — Aggregates all receipts into `results/benchmark_summary.json` and `results/manifest.json` (`--write` / `--check`).
- `bundle.py` — Builds and verifies cross-platform deterministic POSIX-sorted archive `bundle/ramzk06-primary.tar.gz` + `.sha256`.
- `MEMORY_AND_SECURITY_NOTES.md`, `BATCH_CLEARING_NOTES.md`, `REPORT.md` — Technical notes and complete measured report.
- `results/` — Raw JSON proof receipts, phase RSS profiles, cold-CPU unmodified upstream verification receipts, `benchmark_summary.json`, and `manifest.json`.

## Reproducing Locally

```bash
# 1. Verify root sidecar crate remains untouched
cargo test

# 2. Verify spartan-whir-ramzk06 staged proving, streamed OOD, and 128-bit Poseidon12OcticEngine
cargo test --manifest-path research/ramzk06/spartan-whir-ramzk06/Cargo.toml --release --features parallel --lib ramzk06_ext -- --nocapture

# 3. Verify whir-ramzk06 integration tests (compact SHA-256/Poseidon2, unmodified upstream verification, 128-bit proofs, batch clearing honest + 4 negative tamper tests)
cargo test --manifest-path research/ramzk06/whir-ramzk06/Cargo.toml --locked --release --test ramzk06_tests -- --nocapture

# 4. Verify summary, manifest, and cross-platform POSIX-sorted bundle
python3 research/ramzk06/summarize.py --check
python3 research/ramzk06/bundle.py --check
```

## Scope Exclusions

- Honest synthetic fixtures and isolated Bitcoin Core `31.1` regtest exclusively (reusing RAMZK-05's verified 64-payment workload).
- No public-network broadcasts, no Bitcoin Script settlement/dispute execution, and no red-team campaigns.
