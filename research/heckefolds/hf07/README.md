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

The [report](REPORT.md) explains the measured comparison. The complete ledgers
and public factor choices are in [circuit_summary.json](circuit_summary.json).
[recorded_run.json](recorded_run.json) identifies the preserved native archive
and the source commit used for its measurements.

## Result

The eight-candidate portfolio improves nine of 189 requests and ties the
frozen HF-06 minimum on 180. The original irregular-b target falls from
287,658,130 to 247,851,319 nonfree gates, a 13.8382% reduction. Six of the
24 independent-factor grid cases improve; the largest reduction is 14.8511%.
The 27 retained matrix-grid cases preserve their previous result.

The recorded run passed 40 Python tests, 27 Rust tests, 400 complete Boolean
candidate executions, 894 retained candidate identities, eight dynamic twin
pairs and 14 controlled rejection cases. Emitted component gates are measured
before liveness pruning. Whole-verifier latency remains a separate measurement.

## Run

From the repository root with Python 3.12 and Rust 1.100.1:

```sh
python -m unittest discover -s research/heckefolds/hf07 -p 'test_*.py' -v
cargo test --locked --release --manifest-path research/heckefolds/hf07/circuit_adapter/Cargo.toml
cargo build --locked --release --manifest-path research/heckefolds/hf07/circuit_adapter/Cargo.toml
python -m research.heckefolds.hf07.prepare_requests --output-dir /tmp/hf07-requests
python -m research.heckefolds.hf07.run_suite --binary research/heckefolds/hf07/circuit_adapter/target/release/heckefolds-circuit-hf07 --requests /tmp/hf07-requests --output /tmp/hf07-results
python -m research.heckefolds.hf07.verify_recorded_run --check-summary research/heckefolds/hf07/circuit_summary.json --compare-results /tmp/hf07-results
```

## Verify the preserved evidence

Python-only validation regenerates every request, checks the exact 760-file
archive, verifies the six frozen candidate identities, and reproduces the
summary:

```sh
python -m research.heckefolds.hf07.verify_recorded_run --check-summary research/heckefolds/hf07/circuit_summary.json
python -m research.heckefolds.hf07.package_bundle --check
cd research/heckefolds/hf07
sha256sum -c SHA256SUMS
sha256sum -c hf07-bundle.sha256
```

To replay the standalone bundle from a checkout, use a fresh directory:

```sh
mkdir /tmp/hf07-replay
tar -xzf research/heckefolds/hf07/hf07-bundle.tar.gz -C /tmp/hf07-replay
cp research/heckefolds/hf07/hf07-bundle.tar.gz research/heckefolds/hf07/hf07-bundle.sha256 /tmp/hf07-replay/research/heckefolds/hf07/
cd /tmp/hf07-replay
python -m unittest discover -s research/heckefolds/hf07 -p 'test_*.py' -v
python -m research.heckefolds.hf07.verify_recorded_run --check-summary research/heckefolds/hf07/circuit_summary.json
python -m research.heckefolds.hf07.package_bundle --check
```

The bundle includes inherited implementations and measured evidence through
HF-06. Native replay uses the build and execution commands above. Fresh
receipts must match every deterministic recorded field; host timings are
excluded from that comparison.

## Public selection and scope

Both periods are verified against every public coefficient with a cap of 32.
The mixed operator candidate retains periodic masks when b requires a linear
sum. The mixed b candidate retains its periodic sum when the operator schedule
requires linear evaluation. Public zero/ineligible cases delegate to their
declared frozen candidate and must match its complete ledger.

The component starts with supplied dynamic field challenges and retained
TurboSHAKE128 state. It computes the query functionals, boundary claim, exact
Claims transition and raw 120-byte squeeze. Full WHIR authentication and prefix
consistency remain separate integration work.
