# HeckeFolds HF-05

HF-05 adds a public planner for query arithmetic while preserving the HF-03
structured Claims encoding. The experiment measures six circuits per request:
two frozen HF-04 baselines and four compact candidates. The selected candidate
minimizes emitted component nonfree gates, then free gates, then its stable
registration index.

The registered suite contains 109 requests and 31 bounded execution fixtures.
See [EXPERIMENT.md](EXPERIMENT.md) for the fixed grid and evidence gates,
[SCHEDULE_AUDIT.md](SCHEDULE_AUDIT.md) for the algebra, and
[circuit_adapter/README.md](circuit_adapter/README.md) for the CLI contract.

## Run

From the repository root, with Python 3.12 and Rust 1.100.1:

```sh
python -m unittest discover -s research/heckefolds/hf05 -p 'test_*.py' -v
cargo test --locked --release --manifest-path research/heckefolds/hf05/circuit_adapter/Cargo.toml
cargo build --locked --release --manifest-path research/heckefolds/hf05/circuit_adapter/Cargo.toml
python -m research.heckefolds.hf05.prepare_requests --output-dir /tmp/hf05-requests
python -m research.heckefolds.hf05.run_suite --binary research/heckefolds/hf05/circuit_adapter/target/release/heckefolds-circuit-hf05 --requests /tmp/hf05-requests --output /tmp/hf05-results
```

All HF-01 through HF-04 source files and bundles remain frozen. HF-05 imports the
old field gadgets, gate wrapper, circuit executor, transcript circuit and two
baseline query implementations directly by path. `HF04_SOURCE_HASHES.json`
records the frozen source bytes.

The component boundary includes input range checks, cached adjoints, the
boundary claim, query evaluation, exact Claims absorption, and the raw squeeze.
Full WHIR verification and authentication of the incoming transcript prefix
lie outside this component. The resulting receipts record native comparison,
compiler measurements, and bounded execution evidence.
