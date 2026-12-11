# HeckeFolds HF-07

HF-07 adds independent operator and coefficient specialization to the six
frozen HF-06 arithmetic candidates. All eight choices preserve the exact
HF-03 structured Claims encoding. A public planner measures each complete
candidate and selects by emitted nonfree gates, then free gates, then stable
candidate order.

The fixed registry has 189 requests and 50 bounded execution fixtures. It
retains every HF-06 request and adds matched factor grids, period-cap cases,
mixed executions and two dynamic twins. See [EXPERIMENT.md](EXPERIMENT.md),
[FACTOR_AUDIT.md](FACTOR_AUDIT.md), [VALIDATION_AUDIT.md](VALIDATION_AUDIT.md)
and the [native interface](circuit_adapter/README.md).

## Run

From the repository root with Python 3.12 and Rust 1.100.1:

```sh
python -m unittest discover -s research/heckefolds/hf07 -p 'test_*.py' -v
cargo test --locked --release --manifest-path research/heckefolds/hf07/circuit_adapter/Cargo.toml
cargo build --locked --release --manifest-path research/heckefolds/hf07/circuit_adapter/Cargo.toml
python -m research.heckefolds.hf07.prepare_requests --output-dir /tmp/hf07-requests
python -m research.heckefolds.hf07.run_suite --binary research/heckefolds/hf07/circuit_adapter/target/release/heckefolds-circuit-hf07 --requests /tmp/hf07-requests --output /tmp/hf07-results
```

Both periods are verified against every public coefficient with a cap of 32.
The mixed operator candidate retains periodic masks when b requires a linear
sum. The mixed b candidate retains its periodic sum when the operator schedule
requires linear evaluation. Public zero/ineligible cases delegate to their
declared frozen candidate and must match its complete ledger.

The component starts with supplied dynamic field challenges and retained
TurboSHAKE128 state. It computes the query functionals, boundary claim, exact
Claims transition and raw 120-byte squeeze. Full WHIR authentication and prefix
consistency remain separate integration work.
