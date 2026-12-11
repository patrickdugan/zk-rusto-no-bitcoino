# HF-07 independent temporal factors

This isolated GPL Rust package adds two mixed residual candidates to the six
frozen HF-06 candidates. All eight compute the exact HF-03 structured Claims
transition with supplied dynamic challenges and retained TurboSHAKE128 state.
The public planner measures every complete candidate and selects the smallest
tuple of emitted component nonfree gates, free gates, and stable candidate
index.

## Commands

From the repository root:

```sh
cargo build --locked --release --manifest-path research/heckefolds/hf07/circuit_adapter/Cargo.toml
cargo test --locked --release --manifest-path research/heckefolds/hf07/circuit_adapter/Cargo.toml
research/heckefolds/hf07/circuit_adapter/target/release/heckefolds-circuit-hf07 --compare REQUEST.json RECEIPT.json
research/heckefolds/hf07/circuit_adapter/target/release/heckefolds-circuit-hf07 --execute REQUEST.json RECEIPT.json
research/heckefolds/hf07/circuit_adapter/target/release/heckefolds-circuit-hf07 --plan PUBLIC.json PLAN.json
```

The full execution CLI permits at most 32 padded words. Larger requests count
exact emitted component templates. Native temporal tests execute the mixed
arithmetic directly at 65 transitions, including both ways that one public
sequence can qualify while the other fails the period cap.

## Candidate order and frozen sources

| Candidate | Residual calculation |
|---|---|
| `compact_dense_sparse` | Frozen HF-05 dense coefficients, sparse boundary |
| `compact_dense_tensor` | Frozen HF-05 dense coefficients, tensor boundary |
| `compact_tensor_sparse` | Frozen HF-05 tensor calculation, sparse boundary |
| `compact_tensor_tensor` | Frozen HF-05 tensor calculation, tensor boundary |
| `compact_interval_sparse` | Frozen HF-06 successor interval and linear operator/b sums |
| `compact_periodic_sparse` | Frozen HF-06 jointly eligible periodic sums and whole-arm fallback |
| `compact_periodic_operator_sparse` | Periodic operator masks with linear b contribution |
| `compact_periodic_b_sparse` | Linear operator masks with periodic b contribution |

The first four candidates import the HF-05 query source. Both HF-06 temporal
candidates import its query and temporal source directly. The new mixed paths
reuse the frozen `Engine` for weighted intervals, prefix factors and residue
tables. `FROZEN_SOURCE_HASHES.json` identifies those dependencies at parent
commit `1799a699abcaf7a073b2625fa1638a0a6fcd5719`.

## Independent public choices

Schedule and coefficient periods use HF-06's full finite-sequence check and
cap of 32. The operator candidate takes the following public routes:

| Condition | Operator method | b method | Complete-query delegation |
|---|---|---|---|
| Schedule has no admitted period | Linear | Linear or zero | Frozen interval |
| Schedule qualifies and b is all zero | Periodic | Zero | Frozen periodic |
| Schedule qualifies and b has a nonzero entry | Periodic | Linear | Mixed query |

The coefficient candidate delegates to frozen interval whenever b has no
admitted period or b is all zero. Otherwise it uses linear operator masks and
periodic b. A delegated query calls its frozen builder before allocating
additional arithmetic, preserving all stage counts, full and component gate
totals, memoized-template count, and component calls.

Each mixed residual begins with the successor interval `[2,n+2)`. Periodic
operator masks use `[1,n+1)` with coefficient index `t-1`; the final mask comes
from the unmasked interval minus the preceding masks. The linear b path uses
weights for rows zero through the last public nonzero coefficient. Its powers
start at one and advance by multiplication with rho. The periodic b path uses
`[0,n)` with coefficient index `t`; its linear operator path uses rows one
through n. Every exponent stays nonnegative, preserving rho zero.

The frozen engine shares its own repeated squares, prefix factors and suffix
tables across periodic terms. Each linear path creates the time-basis prefix
and sequential powers consumed by its contribution. Public trailing zeros in
b trim those linear weights and updates. The complete emitted ledger measures
the resulting sharing and overhead.

## Metadata and schemas

Full requests use `heckefolds.hf07.circuit-request.v1`. The fixture kinds are
the inherited `hf03_shape`, `execution_fixture`, `crossover_sweep`,
`public_twin`, `temporal_sweep`, plus `factor_sweep`. Files remain bounded to
16 MiB. Public requests accept only `schema`, `statement`, and
`incoming_cursor`, with schema `heckefolds.hf07.public-plan-request.v1`.

Full receipts use `heckefolds.hf07.circuit-receipt.v1`; plans use
`heckefolds.hf07.public-plan.v1`. All arm fields retain the HF-06 shape. The two
new residual labels are `periodic_operator_linear_b` and
`linear_operator_periodic_b`, with `sparse_interpolation` boundaries and
`hf03_structured` encoding.

The old `temporal_specialization` object retains HF-06's joint eligibility and
whole-arm fallback meaning. The new object describes independent choices:

```json
{
  "factor_specialization": {
    "policy": "independent_verified_periods-v1",
    "period_cap": 32,
    "schedule_period": 21,
    "b_period": null,
    "b_all_zero": false,
    "candidates": {
      "compact_periodic_operator_sparse": {
        "operator_method": "periodic",
        "b_method": "linear",
        "delegated_to": null
      },
      "compact_periodic_b_sparse": {
        "operator_method": "linear",
        "b_method": "linear",
        "delegated_to": "compact_interval_sparse"
      }
    }
  }
}
```

The selector version is `component-emitted-nonfree-free-stable-v1`. Its
arithmetic version is `independent-factor-temporal-v1`; `factor_policy` is
`independent_verified_periods-v1`. The public key includes both versions,
factor policy, period cap, complete statement, incoming cursor, and stable
candidate order, under `heckefolds.hf07.selection-public-key.v1`.
SHA-256 hashes recursively sorted compact UTF-8 JSON. Python parity uses
`json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False)`.

Receipts keep `frozen_hf05_arms_imported`, add `frozen_hf06_arms_imported`, and
check shared stages against the frozen tensor/sparse candidate.
`periodic_fallback_identity_checked` retains its HF-06 meaning.
`factor_delegation_identity_checked` maps each new arm to true after a delegated
full-ledger match, or null for an actual mixed calculation. Public plans expose
both specialization objects and first-seven-stage ledgers, with all challenge
and retained-state bits allocated as dynamic wires.

## Native checks and component scope

The package defines 27 native tests: fourteen frozen field/gate/transcript
tests, three frozen temporal tests, seven full-interface and selector tests,
and three mixed temporal tests. Mixed executions cover independent periods,
cap-32/cap-33 cases, late changes, noncontiguous original operator indices,
public trailing zeros and rho zero, one, and arbitrary cubic values.
Counter and streaming execution must agree, and complete helper outputs must
equal an independent direct native polynomial sum. Delegated helpers also
match frozen counts, template counts and component calls.

The compiler remains pinned to
`garbled-snark-verifier@af374b4a5bb5a805ecaea749c61ff446986e8f10`.
The dependency lock differs from HF-06 only in the root package name.
Emitted gates precede upstream live-output skipping. Claims still serialize
both complete public arrays, retaining linear transcript work in the recurrence
length. Host preflight builds native dense references and both encodings.
Full WHIR authentication, prior transcript consistency, squeeze-to-field
conversion, materialized garbling and end-to-end verifier timing require
further integration and measurement.
