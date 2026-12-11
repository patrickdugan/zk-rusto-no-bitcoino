# HeckeFolds HF-06

HF-06 adds dyadic interval and periodic residue calculations to the HF-05 public
arithmetic planner. All candidates preserve the HF-03 structured Claims bytes.
The four HF-05 candidates remain available through frozen path imports, and
the public selector measures complete component costs for every candidate.

The fixed registry has 149 requests and 39 bounded execution fixtures. It
includes all 109 HF-05 requests, period and padding boundaries, schedule
rotations, period-cap cases, general recurrence coefficients, dynamic twins,
and matched large aperiodic controls.

See [EXPERIMENT.md](EXPERIMENT.md) for the registration,
[TEMPORAL_AUDIT.md](TEMPORAL_AUDIT.md) for the algebra, and
[circuit_adapter/README.md](circuit_adapter/README.md) for the interface.

The [report](REPORT.md) explains the measured comparison. All six candidate
ledgers, public periods, selection keys and stage costs appear in
[circuit_summary.json](circuit_summary.json). The exact Actions archive and its
source commit are identified in [recorded_run.json](recorded_run.json).

## Run

From the repository root with Python 3.12 and Rust 1.100.1:

```sh
python -m unittest discover -s research/heckefolds/hf06 -p 'test_*.py' -v
cargo test --locked --release --manifest-path research/heckefolds/hf06/circuit_adapter/Cargo.toml
cargo build --locked --release --manifest-path research/heckefolds/hf06/circuit_adapter/Cargo.toml
python -m research.heckefolds.hf06.prepare_requests --output-dir /tmp/hf06-requests
python -m research.heckefolds.hf06.run_suite --binary research/heckefolds/hf06/circuit_adapter/target/release/heckefolds-circuit-hf06 --requests /tmp/hf06-requests --output /tmp/hf06-results
python -m research.heckefolds.hf06.verify_recorded_run --check-summary research/heckefolds/hf06/circuit_summary.json --compare-results /tmp/hf06-results
```

## Verify the preserved evidence

The artifact validator regenerates every registered request, checks the exact
600-file archive, validates all receipts and public plans, and reproduces the
summary. This path requires Python only:

```sh
python -m research.heckefolds.hf06.verify_recorded_run --check-summary research/heckefolds/hf06/circuit_summary.json
python -m research.heckefolds.hf06.package_bundle --check
cd research/heckefolds/hf06
sha256sum -c SHA256SUMS
sha256sum -c hf06-bundle.sha256
```

To replay the standalone bundle from a checkout, use a fresh directory:

```sh
mkdir /tmp/hf06-replay
tar -xzf research/heckefolds/hf06/hf06-bundle.tar.gz -C /tmp/hf06-replay
cp research/heckefolds/hf06/hf06-bundle.tar.gz research/heckefolds/hf06/hf06-bundle.sha256 /tmp/hf06-replay/research/heckefolds/hf06/
cd /tmp/hf06-replay
python -m unittest discover -s research/heckefolds/hf06 -p 'test_*.py' -v
python -m research.heckefolds.hf06.verify_recorded_run --check-summary research/heckefolds/hf06/circuit_summary.json
python -m research.heckefolds.hf06.package_bundle --check
```

The archive carries the inherited source and evidence needed by the frozen
HF-05 regression checks. Native replay uses the build and execution commands
above. Fresh receipts must match every deterministic recorded field; host
timings are excluded from that comparison.

## Public selection and scope

The public period cap is 32. The schedule and recurrence coefficient periods
are verified independently against their complete finite sequences. If either
fails, the periodic candidate uses the exact interval candidate. An arithmetic
version and the period cap are included in the public planning key.

The component begins with supplied dynamic field challenges and retained
TurboSHAKE128 state. It computes the query functionals, boundary claim, exact
Claims transition and raw 120-byte squeeze. Full WHIR verification and prefix
authentication remain separate integration work.
