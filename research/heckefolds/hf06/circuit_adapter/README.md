# HF-06 temporal circuit adapter

This isolated GPL Rust package adds two residual-evaluation candidates to the
four frozen HF-05 compact circuits. Every candidate emits the exact HF-03
structured Claims encoding and absorbs it into the same supplied retained
TurboSHAKE128 state. A public planner selects the complete candidate with the
smallest emitted component nonfree count, then free count, then stable index.

## Commands

From the repository root:

```sh
cargo build --locked --release --manifest-path research/heckefolds/hf06/circuit_adapter/Cargo.toml
cargo test --locked --release --manifest-path research/heckefolds/hf06/circuit_adapter/Cargo.toml
research/heckefolds/hf06/circuit_adapter/target/release/heckefolds-circuit-hf06 --compare REQUEST.json RECEIPT.json
research/heckefolds/hf06/circuit_adapter/target/release/heckefolds-circuit-hf06 --execute REQUEST.json RECEIPT.json
research/heckefolds/hf06/circuit_adapter/target/release/heckefolds-circuit-hf06 --plan PUBLIC.json PLAN.json
```

`--execute` evaluates all six circuits and permits at most 32 padded words.
Larger requests use exact emitted-gate composition through the frozen Counter.
The temporal Rust unit tests also execute the arithmetic gadgets directly at
65 transitions, covering period 32 and late period failures beyond this CLI
execution bound.

## Candidates

The order below breaks exact nonfree/free ties. The first four candidates call
the unmodified HF-05 query source through a Rust path module.

| Arm | Residual arithmetic | Boundary arithmetic |
|---|---|---|
| `compact_dense_sparse` | Frozen dense coefficients | Frozen sparse interpolation |
| `compact_dense_tensor` | Frozen dense coefficients | Frozen equality products |
| `compact_tensor_sparse` | Frozen tensor schedule | Frozen sparse interpolation |
| `compact_tensor_tensor` | Frozen tensor schedule | Frozen equality products |
| `compact_interval_sparse` | Dyadic successor interval; per-step operator and previous-row sums | Frozen sparse interpolation |
| `compact_periodic_sparse` | Dyadic intervals and public residue tables when eligible; exact interval candidate otherwise | Frozen sparse interpolation |

All arms report encoding `hf03_structured`. The two new residual strategy labels
are `dyadic_interval` and `periodic_residue_dp`. The specialization metadata
identifies the periodic candidate's fallback when its public coefficients have
no admitted period.

## Temporal arithmetic

The time point uses most-significant-bit coordinates first. For an anchored
interval, the engine computes

\[
\sum_{L\le t<U}\rho^{t-L}c_{(t-L)\bmod q}\chi_t(x).
\]

It traverses the public interval tree to collect maximal aligned binary blocks.
The traversal shares prefix equality factors and caches them by interval.
Repeated squaring supplies `rho^(2^s)`. The first block starts with anchor power
one; each later block advances that power by the preceding block's length.
Every exponent is nonnegative, including when rho equals zero.

Suffix tables store the contribution of each residue class modulo q. Adding a
bit sends its zero branch to the same residue and its one branch to the residue
shifted by the bit weight. Both branches contribute when their residues
coincide. The q=1 implementation uses the equivalent product of linear factors.
Tables grow only through the largest suffix needed by the requested blocks and
are shared by period. Schedule and b periods remain separate, so periods 21 and
32 are admitted together without forming a table of their least common multiple.

The successor sum uses interval `[2,n+2)`. Operator masks use `[1,n+1)`, anchored
at one, so their coefficient index is the original schedule index `t-1`.
The previous-row term uses `[0,n)` with coefficient `b[t]`. The final active
operator sum is recovered by subtracting the earlier masks from the unmasked
operator interval. This also handles a single active operator.

The interval candidate accelerates the successor term and evaluates C and b
with per-step sums. Its time-basis prefix has n+1 leaves because only rows
0 through n remain in those linear sums.

## Public periods and fallback

`minimum_period` tries q from one through `min(32,n)` and checks every value of
the finite sequence against its q-prefix. A verified period need not divide n.
For n at most 32, the full sequence itself supplies an admitted representation;
the selector still measures the resulting circuit cost.

The periodic candidate is eligible only when both the complete schedule and b
sequence have verified periods at most 32. A zero b sequence has period one.
An ineligible periodic candidate executes the exact interval candidate's
arithmetic branch. Full comparisons assert equality of all eight stage ledgers,
full and component gate totals, memoized template counts, and component calls.

The common receipt and public plan include:

```json
{
  "temporal_specialization": {
    "period_cap": 32,
    "schedule_period": 21,
    "b_period": 1,
    "eligible": true,
    "periodic_fallback_as": null,
    "period_policy": "smallest_verified_finite_prefix_period"
  }
}
```

Absent periods serialize as null. When eligibility is false,
`periodic_fallback_as` is `compact_interval_sparse`.

## Schemas and selection key

Full requests retain the HF-05 fields and use
`heckefolds.hf06.circuit-request.v1`. The bounded parser accepts fixture kinds
`hf03_shape`, `execution_fixture`, `crossover_sweep`, `public_twin`, and
`temporal_sweep`. Request files are limited to 16 MiB.

Public requests accept only `schema`, `statement`, and `incoming_cursor` with
schema `heckefolds.hf06.public-plan-request.v1`. Internal native preflight uses
zero placeholders, while every challenge and state bit is allocated as a
dynamic circuit input. Placeholder-dependent output metadata is omitted from
the public plan.

The public-key object contains `schema`, `selector_version`,
`arithmetic_version`, `period_cap`, `statement`, `incoming_cursor`, and
`stable_candidate_order`. Its schema is
`heckefolds.hf06.selection-public-key.v1`; the selector version is
`component-emitted-nonfree-free-stable-v1`; the arithmetic version is
`dyadic-periodic-temporal-v1`. SHA-256 hashes recursively sorted compact UTF-8
JSON, matching Python's
`json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False)`.

The `selection` object adds the arithmetic version and period cap to HF-05's
contract. Candidate scores exclude `fixture_output_checks` and contain arm,
nonfree, free, and stable tie index. All six component ledgers are measured
independently for both the full request and the public planner.

## Evidence checks

Full receipts use `heckefolds.hf06.circuit-receipt.v1`; public plans use
`heckefolds.hf06.public-plan.v1`. Per-arm fields retain the HF-05 format.
`compact_invariants` covers all six candidates. Native Claims metadata and
compiled frame lengths are compared on every request. Actual output payload
digests are compared when execution is enabled.

`frozen_hf05_arms_imported` records direct source reuse. The adapter checks the
new candidates' canonicality, adjoints, boundary claim, form-construction,
boundary MLE and Claims stages against `compact_tensor_sparse`, then sets
`frozen_shared_stages_checked`. The residual stage supplies the new arithmetic;
the fixture comparator remains outside the selected component.

`periodic_fallback_identity_checked` is true for an ineligible candidate after
the exact fallback comparison, and null when the candidate is eligible.
`selected_execution` reuses the selected candidate's execution evidence; six
executed candidates produce six evaluations per request.

The package includes six full-interface/selector tests, three temporal tests,
and fourteen inherited helper tests. Temporal executions cover shifted and
empty intervals, a full cube, residue collisions at q1 and q2, period32 at n65,
a rotated period21 schedule with independent period32 b, period33 rejection,
late schedule and b mutations, and rho zero, one, and arbitrary cubic values.
Each evaluated temporal circuit's gate count must equal Counter, and its output
must equal an independent direct native polynomial sum.

`FROZEN_SOURCE_HASHES.json` records the imported HF-04 and HF-05 source bytes at
commit `d807c84cc129466d0068ec99176396ab3664b1bd`. The compiler remains pinned to
`garbled-snark-verifier@af374b4a5bb5a805ecaea749c61ff446986e8f10`.
The Cargo lock graph changes only the root package name from HF-05.

The circuit boundary begins with supplied challenges and retained sponge state.
Full WHIR authentication, consistency with the earlier transcript, squeeze
reduction into field elements, and materialized garbling require separate
integration. Emitted gate counts precede upstream live-output skipping.
