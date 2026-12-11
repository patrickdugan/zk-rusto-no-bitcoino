# HF-08 native component adapter

The separate Rust crate imports the HF-04 field gadgets, the four HF-05
compact query forms, both HF-06 temporal circuits and the two HF-07 mixed
circuits by source path. Their source digests appear in
`FROZEN_SOURCE_HASHES.json`. The default sidecar crate gains no dependency.

The new `weighted_temporal.rs` extends a copy of HF-06's interval engine so
its rho powers and weighted coordinates can serve the new coefficient DAG.
The public planner binds its arithmetic version and policy into its key.

```sh
heckefolds-circuit-hf08 --compare REQUEST.json RECEIPT.json
heckefolds-circuit-hf08 --execute REQUEST.json RECEIPT.json
heckefolds-circuit-hf08 --plan PUBLIC.json PLAN.json
```

`--compare` counts all nine complete components. `--execute` executes each
Boolean circuit when the padded trace has at most 32 words. `--plan` accepts
a public statement and cursor, allocates every runtime bit dynamically, and
returns complete component ledgers without native fixture outputs.
