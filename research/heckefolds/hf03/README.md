# HeckeFolds HF-03

HF-03 compares dense and structured descriptions of the same two authenticated trace queries. It also extends the exact modular-form calculation to T5 and T7.

**Status: `STRUCTURED_QUERY_VERIFIER_GAIN_MEASURED`.** The recorded run accepted 54 proof arms and rejected 378 negative cases. At d=16,n=1024, the Hecke median verifier time was 6.219 ms for dense forms and 1.461 ms for structured forms. Matched generic controls reached similar ratios. The field-three algebra grows from dimension 11 to 15 and then 16 as T5 and T7 are added.

The structured verifier splits the multilinear evaluation point into time bits and state-coordinate bits. With K distinct scheduled operators, cached adjoints cost O(Kd^2); the deferred residual query costs O(n+Kd), with O(n) time scratch. The same construction is available to every registered operator family.

[EXPERIMENT.md](EXPERIMENT.md) fixes the paired comparison, timing scope, and correctness gates. The Python results are in `query_receipt.json` and `algebra_receipt.json`.

[REPORT.md](REPORT.md) gives the measured comparison and exact algebra. `backend_summary.json` recomputes descriptive statistics from the saved paired samples. `recorded_run.json` pins the original Actions artifact and measured source commit.

## Exact reference

Run from the repository root with Python 3.10 or newer:

```bash
python -m unittest discover -s research/heckefolds/hf03 -p 'test_*.py' -v
python -m research.heckefolds.hf03.study --check research/heckefolds/hf03/query_receipt.json
python -m research.heckefolds.hf03.algebra_ext --check research/heckefolds/hf03/algebra_receipt.json
python -m research.heckefolds.hf03.verify_recorded_run --check-summary research/heckefolds/hf03/backend_summary.json
python -m research.heckefolds.hf03.package_bundle --check
```

## Native paired experiment

The CI workflow pins Rust 1.100.1. Both arms use the same upstream WHIR revision and dependency lock.

```bash
cargo build --locked --release --manifest-path research/heckefolds/hf03/whir_adapter/Cargo.toml
cargo test --locked --release --manifest-path research/heckefolds/hf03/whir_adapter/Cargo.toml
python -m research.heckefolds.hf03.prepare_requests --output-dir /tmp/hf03-requests
python -m research.heckefolds.hf03.run_whir_suite --binary research/heckefolds/hf03/whir_adapter/target/release/heckefolds-whir-hf03 --requests /tmp/hf03-requests --output /tmp/hf03-results
python -m research.heckefolds.hf03.run_whir_suite --verify-only --binary research/heckefolds/hf03/whir_adapter/target/release/heckefolds-whir-hf03 --requests /tmp/hf03-requests --output /tmp/hf03-results
```

The generator produces 27 shared requests. Each comparison produces two arm receipts and complete proof payloads, with 31 interleaved verifier samples per arm after warmup. Replay removes each witness from its request before invoking the verifier.

## Replay the recorded experiment

After building the release adapter, extract the preserved proof bytes and replay them directly:

```bash
python -m research.heckefolds.hf03.verify_recorded_run --extract /tmp/hf03-recorded
python -m research.heckefolds.hf03.run_whir_suite --verify-only --binary research/heckefolds/hf03/whir_adapter/target/release/heckefolds-whir-hf03 --requests /tmp/hf03-recorded/tmp/hf03-requests --output /tmp/hf03-recorded/tmp/hf03-results
```

The standalone `hf03-bundle.tar.gz` includes the source dependencies, exact receipts, original native artifact, and workflow. Its source manifest and archive digest are preserved alongside it.

The proof suite uses T2,T3 schedules. The additional T5,T7 algebra calculations are separate exact-arithmetic results. The adapter uses WHIR Standard mode; recursive accumulation and zero knowledge remain future work.
