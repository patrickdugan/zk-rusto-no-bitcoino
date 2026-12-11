# HF05 circuit adapter

This isolated Rust package selects an arithmetic schedule for the HF03 structured
Claims encoding. It also compiles both frozen HF04 baselines. The public planner
receives a public statement and an incoming TurboSHAKE128 cursor, then compares
exact emitted gate costs from four complete candidate circuits.

The component computes the residual MLE, boundary MLE, boundary claim, exact
Claims bytes, and the following 120 squeezed bytes. Full WHIR proof
authentication and consistency between the supplied retained state and earlier
challenge values remain outside its scope. A receipt records native checks,
compiler costs, and bounded execution evidence; it carries no proof of a full
WHIR verification.

## Frozen code and dependencies

`src/main.rs` imports the HF04 field gadgets, gate wrapper, Counter and streaming
executor, transcript circuit, and baseline query circuit through Rust path
modules. `HF04_SOURCE_HASHES.json` records each source digest at commit
`3feb6e169a5d3d75642662e254ad9e8b30d4a442`; these sources also match the measured
HF04 source commit `dcd6606426675985fd5faeedbf8a4d298049cadc`.

The local `model.rs` copies the HF04 bounded parser and byte framing, then adds
the HF05 schema and a public planning entry point. The local `query.rs` copies
the same arithmetic lowering and separates its residual and boundary choices.
Its descriptor always uses the frozen structured encoding and unchanged HF03
tags.

The compiler dependency stays pinned to
`garbled-snark-verifier@af374b4a5bb5a805ecaea749c61ff446986e8f10`.
`Cargo.lock` preserves the HF04 dependency graph and changes the root package
name to `heckefolds-circuit-hf05`.

## Arms

| Receipt arm | Residual evaluation | Boundary evaluation | Claims encoding |
|---|---|---|---|
| `baseline_dense` | Frozen dense coefficient construction and MLE | Frozen interpolation with known zero pruning | Frozen dense |
| `baseline_structured` | Frozen tensor schedule | Frozen equality products | Frozen structured |
| `compact_dense_sparse` | Dense coefficient construction and MLE | Interpolation with known zero pruning | Frozen structured |
| `compact_dense_tensor` | Dense coefficient construction and MLE | Equality products | Frozen structured |
| `compact_tensor_sparse` | Tensor schedule | Interpolation with known zero pruning | Frozen structured |
| `compact_tensor_tensor` | Tensor schedule | Equality products | Frozen structured |

Sparse interpolation currently allocates the padded coefficient vector and
preserves HF04's recursive lowering. Every all-zero branch returns a constant
zero before issuing gates. The implementation does not reuse the residual
tensor's temporal weights when evaluating the boundary.

Every comparison checks this stage decomposition against the two frozen
baselines:

| Stage | Source of exact cost |
|---|---|
| `input_canonicality`, `adjoints`, `boundary_claim` | Frozen structured baseline; these stages are shared |
| `form_construction`, `residual_mle` | Baseline for the chosen residual schedule |
| `boundary_mle` | Baseline for the chosen boundary schedule |
| `claims_absorption` | Frozen structured baseline |
| `fixture_output_checks` | Separate fixture comparator; excluded from selection |

The complete `compact_tensor_tensor` ledger must also equal the complete frozen
structured ledger, including the fixture comparator.

## Commands

From the repository root:

```sh
cargo test --locked --manifest-path research/heckefolds/hf05/circuit_adapter/Cargo.toml
cargo build --release --locked --manifest-path research/heckefolds/hf05/circuit_adapter/Cargo.toml
research/heckefolds/hf05/circuit_adapter/target/release/heckefolds-circuit-hf05 --plan PUBLIC.json PLAN.json
research/heckefolds/hf05/circuit_adapter/target/release/heckefolds-circuit-hf05 --compare REQUEST.json RECEIPT.json
research/heckefolds/hf05/circuit_adapter/target/release/heckefolds-circuit-hf05 --execute REQUEST.json RECEIPT.json
```

`--execute` evaluates all six circuits and permits at most 32 padded words.
Each circuit's actual emitted counts must equal its independently compiled
Counter counts. The selected circuit reuses the evaluation already performed
for its candidate arm; `selected_execution.evidence_kind` makes that reuse
explicit.

Both request files are bounded to 16 MiB and reject unknown fields. Full requests
retain the HF04 fields and change `schema` to
`heckefolds.hf05.circuit-request.v1`. Accepted fixture kinds are `hf03_shape`,
`execution_fixture`, `crossover_sweep`, and `public_twin`.

The public request contains only these fields:

```json
{
  "schema": "heckefolds.hf05.public-plan-request.v1",
  "statement": {
    "label": "example-d1-n1",
    "operators": [[["2"]]],
    "schedule": [0],
    "b": ["1"],
    "initial0": ["1"],
    "initial1": ["2"],
    "terminal": ["3"]
  },
  "incoming_cursor": 0
}
```

The public parser applies the same dimension, schedule, and canonical public
residue bounds as full requests. It creates internal zero values to reuse native
preflight calculations. Counter allocates every challenge and state bit as a
fresh dynamic wire. No placeholder values, expected-output comparator counts,
native Claims digests, or squeezed bytes appear in the plan receipt.

## Selector contract

The `selection` object is identical between `--plan` and `--compare` when their
public statement and cursor match. Its version is
`component-emitted-nonfree-free-stable-v1`.

The objective sorts each compact candidate by:

1. Emitted nonfree gates across the first seven stages.
2. Emitted free gates across those same stages.
3. Position in the fixed order `compact_dense_sparse`, `compact_dense_tensor`,
   `compact_tensor_sparse`, `compact_tensor_tensor`.

The four `candidate_scores` entries contain `arm`, `nonfree`, `free`, and
`tie_index`. `selected_arm` names the minimum. `stable_tie_order` and `objective`
record the rule directly. The dense encoding baseline is measured separately
and falls outside this compact-encoding selector.

`selection.public_key_sha256` hashes the following object as UTF-8 JSON. Keys at
every depth sort lexicographically, separators contain no spaces, and non-ASCII
characters remain UTF-8. The statement is the exact parsed public statement.

```json
{
  "schema": "heckefolds.hf05.selection-public-key.v1",
  "selector_version": "component-emitted-nonfree-free-stable-v1",
  "statement": "REPLACE_WITH_PUBLIC_STATEMENT_OBJECT",
  "incoming_cursor": 0,
  "stable_candidate_order": [
    "compact_dense_sparse",
    "compact_dense_tensor",
    "compact_tensor_sparse",
    "compact_tensor_tensor"
  ]
}
```

Python reproduces the digest with:

```python
hashlib.sha256(json.dumps(public_key, sort_keys=True,
    separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
```

The public key binds the statement, cursor, version, and stable order. Dynamic
field limbs, sponge state, expected fixture answers, and request labels outside
the public statement contribute no bytes to this key. Public coefficients can
alter constant folding, so they belong in the key.

## Evidence fields and limits

Each arm records `gate_counts`, `component_gate_counts`, all eight `stages`, its
schedule labels, encoding, Claims length and SHA256, squeeze, and `native_outputs`.
Native metadata comes from the independently checked request. Counter establishes
the circuit shape and emitted costs. These costs include explicit free output
copies at named child boundaries and precede live-output skipping.

`compact_invariants` distinguishes native metadata equality, compiled frame
length equality, and actual evaluated output equality. On `--compare`,
`executed_output_bytes_equal` is null. On `--execute`, every candidate's full
output payload must equal the independent expected MLEs, boundary claim, squeeze,
and Claims bytes. The payload digest excludes the leading validity and fixture
acceptance bits, which must both be true.

The six HF05 tests cover selector ordering, complete bounded execution, public
planning parity against a fixture with high limbs, noncanonical raw inputs,
mutated retained state, and the public parser/key boundary. The imported HF04
field, transcript, and child-alias tests continue to run in the same crate.
