# HF-02 upstream WHIR adapter

This isolated CPU binary opens two linear forms against one WHIR commitment to a recurrence trace. It pins `worldfnd/whir` at `6f8c499e64d004a9cff98f25e904939f96842780` and uses that revision's standard-mode API. Rust 1.88 or newer is required.

The manifest fixes BLAKE3 at `1.8.3`, matching the upstream lockfile. Its later `traits-preview` release uses `digest 0.11`, while this WHIR revision requires `digest 0.10`.

The public statement fixes the ordered operator schedule, recurrence scalars, initial states, and terminal state. It is serialized in a fixed struct field order and absorbed into the transcript domain before commitment. After commitment the transcript supplies a temporal challenge, an independent vector projection, and independent boundary coefficients. The first dense covector checks the projected recurrence residual; the second binds the public boundaries. Both claimed values are authenticated by upstream WHIR, including its deferred final linear-form check and end-of-proof check.

## Input

```json
{
  "schema": "heckefolds.hf02.whir-request.v1",
  "statement": {
    "label": "fixture-name",
    "operators": [[["1", "0"], ["0", "1"]]],
    "schedule": [0],
    "b": ["0"],
    "initial0": ["0", "0"],
    "initial1": ["1", "2"],
    "terminal": ["1", "2"]
  },
  "witness": ["0", "0", "1", "2", "1", "2"]
}
```

Every field entry is a canonical unsigned decimal string below the Goldilocks modulus `18446744069414584321`. `witness` is row-major `v0,...,v_(n+1)`, with `(n+2)*d` entries. Padding is internal. `b[r-1]` belongs to transition `v_(r+1)=A_r v_r-b_(r-1) v_(r-1)`.

The local prover fills unused padded coordinates with zero. The application claims leave those coordinates unconstrained, since both covectors assign them zero weight.

```bash
cargo run --release --manifest-path research/heckefolds/hf02/whir_adapter/Cargo.toml -- request.json receipt.json
```

The binary writes the receipt plus transcript and Merkle-hint payloads in `.narg.bin` and `.hints.bin` files. The sum of those payload lengths is the backend proof byte count. Public inputs and query encodings are recorded separately. Negative checks cover changed public claims, a modified commitment byte, trailing transcript data, trailing hint data, and an invalid trace whose actual opening is verified against the required zero residual.

Replay the saved payloads with the public statement:

```bash
cargo run --release --manifest-path research/heckefolds/hf02/whir_adapter/Cargo.toml -- --verify request.json receipt.json
```

Replay accepts a request with `witness` omitted. It verifies the public statement digest, fixed backend settings, payload byte counts, and payload SHA-256 values before running the WHIR verifier. Both payload files must retain the receipt's basename and sit beside it. Successful replay prints a JSON verification result. A malformed receipt, changed payload, or failed WHIR claim returns a nonzero exit status. CI payloads use the release wire format; a debug build needs a receipt containing upstream's debug interaction pattern.

## Interpretation

The requested WHIR parameter is 128 bits per checked protocol step, with zero proof-of-work bits and cubic-extension challenges. Global composition and quantum security require their own analysis. This adapter uses `Mode::Standard`; witnesses receive no zero-knowledge protection.

Upstream draws each Goldilocks limb from 40 transcript bytes by modular reduction. This introduces a small sampling bias; exact-uniform algebraic bounds require the corresponding statistical-distance term when applied to this sampler.

Dense `Covector` forms incur linear work when the verifier encodes their weights and evaluates their multilinear extensions. The receipt reports this cost explicitly. Upstream `HASH_COUNTER` counts backend hash invocations; transcript-sponge and SHA-256 statement hashing are outside that counter.

Query construction caches each scheduled operator's adjoint action once. With `K` distinct scheduled operators, dimension `d`, and `n` transitions, it uses `K` dense matrix-vector products and then accumulates the trace weights in linear time. Receipts include separate claim-evaluation and query-encoding timings, total prover time, and upstream's derived configuration display with in-domain and out-of-domain sample counts.

Primary source: [pinned upstream README and API](https://github.com/worldfnd/whir/tree/6f8c499e64d004a9cff98f25e904939f96842780). The code calls `config.receive_commitment`, `config.verify`, `FinalClaim::verify`, and `VerifierState::check_eof` in that order after reconstructing the queries.
