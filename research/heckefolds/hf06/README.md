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

## Run

From the repository root with Python 3.12 and Rust 1.100.1:

```sh
python -m unittest discover -s research/heckefolds/hf06 -p 'test_*.py' -v
cargo test --locked --release --manifest-path research/heckefolds/hf06/circuit_adapter/Cargo.toml
cargo build --locked --release --manifest-path research/heckefolds/hf06/circuit_adapter/Cargo.toml
python -m research.heckefolds.hf06.prepare_requests --output-dir /tmp/hf06-requests
python -m research.heckefolds.hf06.run_suite --binary research/heckefolds/hf06/circuit_adapter/target/release/heckefolds-circuit-hf06 --requests /tmp/hf06-requests --output /tmp/hf06-results
```

The public period cap is 32. The schedule and recurrence coefficient periods
are verified independently against their complete finite sequences. If either
fails, the periodic candidate uses the exact interval candidate. An arithmetic
version and the period cap are included in the public planning key.

The component begins with supplied dynamic field challenges and retained
TurboSHAKE128 state. It computes the query functionals, boundary claim, exact
Claims transition and raw 120-byte squeeze. Full WHIR verification and prefix
authentication remain separate integration work.
