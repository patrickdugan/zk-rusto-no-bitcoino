# RAMZK-04: Native ZK Bitcoin Payment Proof (WHIR), ZetaProofs Linkage, and RamFRI Research Arm

Isolated research module under `research/ramzk04/` (leaving the default protocol-neutral `zk-rusto-no-bitcoino` crate untouched with zero `unsafe` Rust, and preserving frozen `ramzk01`/`ramzk02` artifacts byte-for-byte).

## Contents

- `fixtures/ramzk03_honest_payment.json`: Reproduced Bitcoin Core `31.1` isolated regtest payment receipt (`10,000` satoshis at `vout = 1`, `6` confirmations).
- `whir-payment/`: Standalone Rust crate (`[workspace]`, `#![forbid(unsafe_code)]`, pinned `Cargo.lock`) implementing the sound KoalaBear R1CS Bitcoin payment inclusion circuit (`604,530` constraints, `79` public inputs, `19` SHA-256 blocks), Full-ZK SPARK CPU prover/verifier, transparent SPARK CPU prover/verifier, and optional `--features gpu` RTX 5080 CUDA prover (`shz-whir-gpu-bench`) with pure-CPU independent cold verification.
- `ramzk04/zeta_payment.py`: Experimental native libsodium Ristretto255 ZetaProofs integration anchored to `amount_sat = 10,000` with explicit intra-CRT and cross-backend commitment/residue linkage costs.
- `ramzk04/ramfri_arm.py`: Separate RamFRI coding research arm (exact finite tester redesign on `PG(2,3)`, folding/correlated agreement sweep, evaluation-binding attack vs `RS[16,4,13]` quotient control, and 5 formal promotion gates).
- `results/`: Complete JSON receipts (`whir_full_zk_cpu.json`, `whir_spark_cpu.json`, `whir_spark_gpu.json`, `whir_cold_cpu_verify_of_cpu_proof.json`, `whir_cold_cpu_verify_of_gpu_proof.json`, `zetaproofs_payment.json`, `ramfri_arm.json`, `summary.json`, `manifest.json`).
- `bundle/ramzk04-primary.tar.gz` (+ `.sha256`): Deterministic reproducibility archive.
- `REPORT.md`, `STATEMENT.md`, `ZETAPROOFS_LINKAGE.md`, `RAMFRI_REQUIREMENTS.md`.

## Replay

```bash
# 1. Root sidecar crate regression (zero unsafe)
cargo test

# 2. RAMZK-04 R1CS satisfaction, invariance, tamper suite, and live Full-ZK WHIR CPU proof
RAYON_NUM_THREADS=4 cargo test --manifest-path research/ramzk04/whir-payment/Cargo.toml --locked --release --test payment_inclusion -- --nocapture

# 3. Optional RTX 5080 CUDA GPU SPARK build & matched CPU/GPU benchmark (requires CUDA 12.8 / sm_120)
cargo build --manifest-path research/ramzk04/whir-payment/Cargo.toml --locked --release --bin ramzk04-whir-payment
cargo build --manifest-path research/ramzk04/whir-payment/Cargo.toml --locked --release --features gpu --bin ramzk04-whir-payment

# 4. ZetaProofs linkage + RamFRI tests, deterministic receipt check, and archive check (requires libsodium23)
PYTHONPATH=research/ramzk01:research/ramzk02:research/ramzk04 python3 -m unittest discover -s research/ramzk04/tests -v
python3 research/ramzk04/run.py --check research/ramzk04/results
python3 research/ramzk04/bundle.py --check
```
