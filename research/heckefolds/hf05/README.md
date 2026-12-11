# HeckeFolds HF-05

HF-05 adds a public planner for query arithmetic while preserving the HF-03
structured Claims encoding. The experiment measures six circuits per request:
two frozen HF-04 baselines and four compact candidates. The selected candidate
minimizes emitted component nonfree gates, then free gates, then its stable
registration index.

The registered suite contains 109 requests and 31 bounded execution fixtures.
The selected compact arm reduces the largest Hecke component from 297,088,379
to 296,429,267 emitted nonfree gates, preserving all structured Claims bytes.
Tensor residuals win on 87 requests; dense residuals win on 22. Every selected
arm uses sparse boundary interpolation. The dense encoding baseline wins the
full nonfree/free objective on nine requests, including five with fewer
nonfree gates and four with fewer free gates at a nonfree tie.

See [REPORT.md](REPORT.md) and [circuit_summary.json](circuit_summary.json) for
the measured results.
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
python -m research.heckefolds.hf05.verify_recorded_run --check-summary research/heckefolds/hf05/circuit_summary.json --compare-results /tmp/hf05-results
python -m research.heckefolds.hf05.package_bundle --check
```

## Evidence bundle

`hf05-bundle.tar.gz` contains the current sources, the inherited HF-04 sources
needed by path imports, both recorded Actions artifacts, the measured metadata,
the result table, tests, and the workflow. `SHA256SUMS` lists all included source
and evidence files. `hf05-bundle.sha256` binds the compressed archive.

After extraction into a fresh directory, run the Python tests and recorded
summary command from that directory. To check deterministic packaging, copy the
downloaded bundle and its checksum into `research/heckefolds/hf05` before
running `package_bundle --check`, or regenerate the bundle and compare its
SHA-256 with the downloaded checksum. The bundle excludes itself to avoid a
recursive archive.

The original measurement used source commit
`89e80585cb5f153a229a88f1811b21deb45a9327` in
[Actions run 48700481978](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48700481978).
Its preserved ZIP has SHA-256
`a735fc92176b3d1bc947c51544a3ea3dc7d09566e8e80420cb75473319c1a28d`.
The circuit source and locked dependency graph retain those measured bytes.

All HF-01 through HF-04 source files and bundles remain frozen. HF-05 imports the
old field gadgets, gate wrapper, circuit executor, transcript circuit and two
baseline query implementations directly by path. `HF04_SOURCE_HASHES.json`
records the frozen source bytes.

The component boundary includes input range checks, cached adjoints, the
boundary claim, query evaluation, exact Claims absorption, and the raw squeeze.
Full WHIR verification and authentication of the incoming transcript prefix
lie outside this component. The resulting receipts record native comparison,
compiler measurements, and bounded execution evidence.
