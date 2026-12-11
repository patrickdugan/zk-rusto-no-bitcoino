# HeckeFolds HF-08

HF-08 adds a weighted coefficient DAG to the frozen eight-candidate HF-07
portfolio. The new complete component shares powers and weighted coordinates
across the interval engine and coefficient fold, and reuses identical public
subvectors. The public selector keeps the minimum complete emitted gate cost.

The original irregular-coefficient control falls from 247,851,319 to
**78,701,466 nonfree gates**, a **68.2465%** reduction. Selection improves
26 of 45 registered requests and matches the frozen minimum on 19.

See [EXPERIMENT.md](EXPERIMENT.md) for the fixed 45-request registry and
[REPORT.md](REPORT.md) for the measured results and limits.

## Replay

From the repository root:

```sh
python -m unittest discover -s research/heckefolds/hf08 -p 'test_*.py' -v
cargo build --locked --release --manifest-path research/heckefolds/hf08/circuit_adapter/Cargo.toml
cargo test --locked --release --manifest-path research/heckefolds/hf08/circuit_adapter/Cargo.toml
python -m research.heckefolds.hf08.prepare_requests --output-dir /tmp/hf08-requests
python -m research.heckefolds.hf08.run_suite --binary research/heckefolds/hf08/circuit_adapter/target/release/heckefolds-circuit-hf08 --requests /tmp/hf08-requests --output /tmp/hf08-results
```

The suite counts 405 complete candidate profiles and executes 108 whole query
circuits across 12 bounded fixtures. It separately compiles 45 public plans
and checks all eight retained HF-07 ledgers on the 42 preserved requests.
Large shapes use exact compiled component counts. Whole query Boolean
execution retains its 32-padded-word bound.

These commands validate the preserved native evidence and compare fresh results:

```sh
python -m research.heckefolds.hf08.verify_recorded_run --check-summary research/heckefolds/hf08/circuit_summary.json --compare-results /tmp/hf08-results
python -m research.heckefolds.hf08.package_bundle --check
```

The structured Claims format stays byte-identical across candidates.
Full WHIR proof authentication and the supplied transcript state's relation
to earlier messages require the existing proof integration layer.

## Standalone bundle

Extract `hf08-bundle.tar.gz` into a fresh directory, copy the archive and its
SHA-256 sidecar into the extracted `research/heckefolds/hf08` directory, then
run the Python tests, recorded-evidence verification and bundle check from
the extracted root. The bundle includes inherited source and evidence through
HF-07. Native replay uses the commands above with Rust 1.100.1.
