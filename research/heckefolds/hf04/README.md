# HeckeFolds HF-04: query and transcript circuits

HF-04 lowers the two HF-03 query representations into Boolean circuits using a
pinned compiler. It measures input canonicality, cached adjoints, the boundary
claim, form construction, both deferred MLEs, and the exact TurboSHAKE128 Claims
absorption. The retained transcript state and field challenges are supplied
component inputs. The [experiment specification](EXPERIMENT.md) defines that
boundary and the constant-propagation policy.

Read [REPORT.md](REPORT.md) for the measured results. The machine-readable ledger
is [circuit_summary.json](circuit_summary.json). Its source evidence comes from
the preserved Actions ZIP identified in [recorded_run.json](recorded_run.json).
The [field audit](FIELD_AUDIT.md) derives the reduction bounds and cubic product;
the [transcript audit](TRANSCRIPT_AUDIT.md) traces the pinned encoding and sponge
semantics. The [adapter README](circuit_adapter/README.md) describes its interface.

## Reproduce the reference and preserved measurements

Run from the repository root:

```bash
python -m unittest discover -s research/heckefolds/hf04 -p 'test_*.py' -v
python -m research.heckefolds.hf04.verify_recorded_run --check-summary research/heckefolds/hf04/circuit_summary.json
python -m research.heckefolds.hf04.package_bundle --check
```

The extracted bundle contains the same source and evidence files. In that
directory, first run `python -m research.heckefolds.hf04.package_bundle` to
regenerate the archive and its checksum file; then use the commands above.
The regenerated archive digest must equal the digest supplied with the download.

The artifact verifier regenerates all 32 requests, checks their exact bytes and
digests, validates each paired receipt, recomputes stage totals, and derives the
summary. It independently checks every transcript's AND count against the
Keccak round count and exact rate-block count.

## Compile and execute

Use Rust 1.100.1 for the environment used by the recorded run:

```bash
cargo build --locked --release --manifest-path research/heckefolds/hf04/circuit_adapter/Cargo.toml
cargo test --locked --release --manifest-path research/heckefolds/hf04/circuit_adapter/Cargo.toml
python -m research.heckefolds.hf04.prepare_requests --output-dir /tmp/hf04-requests
python -m research.heckefolds.hf04.run_suite --binary research/heckefolds/hf04/circuit_adapter/target/release/heckefolds-circuit-hf04 --requests /tmp/hf04-requests --output /tmp/hf04-results
python -m research.heckefolds.hf04.verify_recorded_run --compare-results /tmp/hf04-results
```

The 27 HF-03 family/shape combinations receive exact emitted-gate profiles. The
five bounded fixtures additionally execute both circuits with the compiler's
streaming Boolean evaluator. Their outputs include the MLEs, canonical Claims
bytes, and 120-byte squeeze. The harness checks these against the independent
Python answers and requires exact agreement between counted and executed gate
ledgers.

Compilation memoizes specialized primitive templates. Every use contributes its
full emitted gate count. Recorded compilation durations describe the counter's
execution on its host. They do not measure execution of the large circuits.
The final expected-output checks used by the fixture harness have their own
ledger row and are excluded from the primary component comparison.

The circuit adapter is isolated under GPL-3.0-only because it depends on the
pinned `garbled-snark-verifier`. Its dependency graph has a committed Cargo.lock.
HF-01, HF-02, and HF-03 files and bundles remain frozen.
