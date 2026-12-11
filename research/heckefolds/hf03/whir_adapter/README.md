# HF-03 structured WHIR forms

This isolated Rust binary compares dense covectors with compact descriptions of the same recurrence and boundary functionals. It pins WHIR at `6f8c499e64d004a9cff98f25e904939f96842780`, retaining HF-02's dependency lock and BLAKE3 compatibility pin. Rust 1.88 or later is required.

## Requests and commands

Requests use schema `heckefolds.hf03.whir-request.v1` with the same `statement` and `witness` fields as HF-02. Every field residue is a canonical decimal string below `18446744069414584321`. The dimension must be a power of two between 1 and 64. The recurrence supports general public `b` values.

```bash
cargo build --release --locked --manifest-path research/heckefolds/hf03/whir_adapter/Cargo.toml
research/heckefolds/hf03/whir_adapter/target/release/heckefolds-whir-hf03 --compare request.json result.comparison.json
```

The comparison writes `result.comparison.dense.json` and `result.comparison.structured.json`, each with adjacent `.narg.bin` and `.hints.bin` payloads. The comparison's `arm_receipt_files` map identifies those receipts. It also contains both arm receipts and the repeated verifier measurements.

Single-arm generation accepts `--form-mode dense` or `--form-mode structured`. Saved proof replay uses:

```bash
research/heckefolds/hf03/whir_adapter/target/release/heckefolds-whir-hf03 --verify public-request.json result.comparison.structured.json
```

Replay accepts a request with `witness` omitted and selects the representation from the receipt. It checks the public statement, backend settings, payload lengths and digests, then executes WHIR verification with the prescribed residual and boundary targets. Release payloads require a release build; debug receipts include upstream's diagnostic interaction pattern.

## Structured verifier

With time-major index `t*d+j`, WHIR's MSB-first MLE point splits into a time prefix and coordinate suffix. The residual form stores the temporal challenge, projection, cached operator adjoints, schedule, and recurrence scalars. Its final MLE uses a time-basis vector of length `T=N/d`, one temporal coefficient per active operator, and coordinate MLEs. The boundary form evaluates three time positions directly.

Both representations cache each scheduled adjoint once. Structured verification constructs no dense coefficient vector. Upstream's prover still allocates its combined dense covector and calls each form's `accumulate` method. The actual claimed evaluations read the witness.

Custom descriptors have distinct type/version tags and explicit lengths. Every field affecting a functional is encoded. Both arms share the public instance and outer challenges; WHIR binds the representation through each form's encoding before its internal random linear combination. Cross-representation proof replay is a required rejection case. Proof-byte differences can follow the resulting changes in internal challenges and Merkle query overlap.

## Measurement scope

Each comparison generates both proofs, performs two verifier warmups per arm, then records 31 samples per arm in one process. The first arm alternates on every pair. Prover timing has one sample per arm, with dense generation first.

Verifier timing covers initialization, query compilation, backend protocol verification, deferred form evaluation, and EOF checks. A separate encoding measurement runs after the full timer stops. The actual form encoding inside upstream verification remains included in the backend and full timings. Compilation includes the common outer-challenge fingerprint used to check paired sampling.

The storage ledger counts retained form vectors and the heap scratch used for their deferred MLEs. It excludes the common public statement, vector headers, transcript buffers, and WHIR's other state. It is an element ledger rather than a process-memory measurement.

Each arm requires seven negative cases to return a verifier error, including cross-representation replay and an authenticated opening of an invalid trace against the prescribed zero residual. The invalid trace must have a nonzero actual residual. A caught panic fails the gate.

This experiment uses Standard mode, cubic-extension challenges, a requested target of 128 bits per checked backend step, and zero proof of work. Unused padded coordinates carry zero query weights. The code supplies no zero-knowledge or recursive accumulation claim; complete Fiat-Shamir and quantum-security analysis remains separate.
