# HF-07 validation and evidence audit

HF-07 evaluates the operator and previous-state temporal factors with separate
public policies. The six HF-06 candidates remain frozen at
[parent commit `1799a699abcaf7a073b2625fa1638a0a6fcd5719`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/commit/1799a699abcaf7a073b2625fa1638a0a6fcd5719).
Native measurements completed at
[source commit `0425a58fbb568f4f32660724a21207f9ea5c6ca6`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/0425a58fbb568f4f32660724a21207f9ea5c6ca6/research/heckefolds/hf07)
in [Actions run 48710089164](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48710089164).

## Candidate contract

The component receives the public recurrence statement, supplied field
challenges and a retained TurboSHAKE128 state. It computes the residual MLE,
boundary MLE, boundary claim, exact HF-03 structured Claims frame and next
120 raw squeezed bytes. Public matrices, endpoints, schedule and recurrence
coefficients may control circuit construction. Rho, projection and boundary
weights, the MLE point and all 1,600 retained-state bits enter through dynamic
wires. Every incoming field limb receives the frozen canonicality check.

The candidate order is fixed:

| Candidate | Residual evaluation | Source |
|---|---|---|
| `compact_dense_sparse` | Dense coefficients, sparse boundary | Frozen HF-05 |
| `compact_dense_tensor` | Dense coefficients, equality-product boundary | Frozen HF-05 |
| `compact_tensor_sparse` | Tensor factors, sparse boundary | Frozen HF-05 |
| `compact_tensor_tensor` | Tensor factors, equality-product boundary | Frozen HF-05 |
| `compact_interval_sparse` | Successor interval, linear operator and b sums | Frozen HF-06 |
| `compact_periodic_sparse` | Joint periodic eligibility with exact interval fallback | Frozen HF-06 |
| `compact_periodic_operator_sparse` | Periodic operator masks with linear b sum | HF-07 |
| `compact_periodic_b_sparse` | Linear operator masks with periodic b sum | HF-07 |

Both new candidates preserve the frozen sparse boundary stage and every byte
of structured Claims. Their declared residual strategies are
`periodic_operator_linear_b` and `linear_operator_periodic_b`.
The new arithmetic may change the residual stage and the excluded fixture
comparator. Input canonicality, adjoints, boundary claim, form construction,
boundary MLE and Claims absorption retain the frozen sparse candidate's
stage ledgers.

## Independent public factor policy

The smallest schedule period and b period are checked separately against
every supplied sequence entry, using the inherited cap of 32. The zero-b
predicate scans the complete coefficient array. A finite prefix of length at
most 32 admits its full length as a period; this property supplies no cost
guarantee beyond the measured candidate ledger.

The new arms implement the following exact branches:

| Candidate and public condition | Operator method | b method | Frozen delegate |
|---|---|---|---|
| Operator arm, schedule period absent | Linear | Zero or linear | Interval |
| Operator arm, schedule period present and b all zero | Periodic | Zero | Periodic |
| Operator arm, schedule period present and b nonzero | Periodic | Linear | None |
| b arm, b period absent | Linear | Linear | Interval |
| b arm, b all zero | Linear | Zero | Interval |
| b arm, b period present and b nonzero | Linear | Periodic | None |

The zero-b operator branch has a verified schedule period and b period one,
so its delegate is the eligible frozen periodic circuit. A delegated arm must
match the delegate's full deterministic arm dictionary after removal of the
declared residual-strategy label and host timers. This includes all eight
stages, component and full totals, memoized-template count, component-call
count, exact frame metadata and bounded execution evidence.

The inherited `temporal_specialization` object continues to describe the
frozen joint-eligibility policy. A separate `factor_specialization` object
records the independent policy, both periods, full-array zero predicate and
each new arm's operator method, b method and delegate. Its policy identifier
is `independent_verified_periods-v1`.

`factor_delegation_identity_checked` has one entry per new arm. The entry is
true after checking a declared delegate, and null for mixed evaluation.
The JSON types are part of the contract. Integer one cannot stand in for a
Boolean check result. Both frozen-source flags and the inherited periodic
fallback flag retain their own validation obligations.

## Phases, public trimming and dynamic values

The successor contribution uses interval `[2,n+2)` with anchored power one.
Operator masks use `[1,n+1)` and schedule index `t-1`. The b term uses `[0,n)`
and coefficient index `t`. All powers remain nonnegative; at rho zero, the
residual temporal factors reduce to their initial terms with `rho^0=1`.

Active operator indices are remapped by a bijection before native evaluation.
Equality between schedule entries, and therefore the verified period, survives
that mapping. Noncontiguous input labels require explicit cases in the native
and independent reference checks.

The linear-b helper may omit public trailing zeros. Its required time-basis
prefix ends after the last nonzero coefficient. A coefficient that is zero
only for a particular dynamic challenge cannot shorten this public prefix.
The registered trailing-zero fixture and late nonzero mutations exercise that
boundary. Periodic suffix tables must also add both residue branches when they
coincide, as in period one and power-of-two periods.

Mixed evaluation shares the frozen interval engine's powers and tables where
its public arithmetic permits it. The linear contribution still needs its
declared time weights and rho powers. The audit must distinguish genuine wire
sharing from Counter memoization: each memoized child occurrence retains its
complete emitted-gate charge.

## Public selection and plan binding

The public selector minimizes the tuple `(component nonfree gates, component
free gates, stable candidate index)`. The fixture comparator is excluded from
that score. Its eight-candidate portfolio includes the frozen HF-06 optimum
for every public statement.

The public-key schema is `heckefolds.hf07.selection-public-key.v1`.
The key binds the statement, incoming cursor, cap, full candidate order,
selector version, arithmetic version `independent-factor-temporal-v1` and
factor policy `independent_verified_periods-v1`. Canonical JSON uses sorted
keys and the inherited compact UTF-8 encoding before SHA-256.

The planner accepts only its schema, public statement and incoming cursor.
Supplied period or factor hints are rejected. Its dynamic inputs stay as
allocated wires even though native preflight uses placeholders. Returned
plans omit placeholder-dependent native outputs and expected values. Every
plan must match the full request's component stages, candidate scores,
selection and both specialization objects.

Dynamic twins keep the full public statement, including its label, and the
cursor. Changed challenges and sponge state must leave public periods,
delegation policy, candidate costs and selection unchanged. Fixture comparison
costs remain outside the score. Selected execution records reuse the already
executed candidate's evidence and add no ninth execution.

## Registered evidence

The fixed registry contains 189 requests. Its 149 inherited HF-06 inputs
preserve their public and dynamic bytes apart from the schema change, and
all six retained candidates must reproduce their deterministic receipts.
That gives 894 frozen candidate identities.

The additions are 24 factor-grid cases, nine bounded execution cases, five
period-cap or late-mutation cases, and two dynamic twins. The factor grid
crosses dimensions 2 and 16, lengths 65, 128 and 1,024, periodic or aperiodic
operator schedules, and periodic or aperiodic nonzero b. The full registry
contains 50 bounded requests, so eight candidates produce 400 complete
Boolean executions. Eight twin pairs and 14 controlled rejection cases are
required.

The expected archive has exactly 760 files: every full request, its receipt,
public input and public plan, plus the request index, suite, environment record
and measured dependency lock. Registry regeneration fixes the filenames,
execution flags, category assignments and twin relationships. Rewriting the
archived requests and their digests together cannot replace that registry.

The independent Python oracle compares both mixed residual calculations with
the frozen dense functional on every registered request. Bounded executions
compare validity bits, both MLEs, boundary claim, all frame bytes and the raw
squeeze with independently prepared answers. Their streaming gate counts must
equal Counter. Separate native temporal tests cover partial eligibility at
65 transitions, above the full CLI limit of 32 padded words.

Malformed or stale inputs count as controlled rejections only with exit code
one and an `HF07 error:` diagnostic. The fourteenth case attempts to inject a
factor-specialization hint into the public planner. Signals, panics and an
unrelated parser crash do not satisfy the rejection contract.

## Archive validation and replay

The artifact reader checks the declared length and SHA-256 before inspecting
the ZIP. Canonical member paths, duplicate aliases, entry counts, individual
sizes and total expanded size have bounded checks. Extraction refuses an
existing path that resolves outside its destination. The measured Cargo.lock
must match both the declared digest and published bytes.

Receipt validation reconstructs periods and factor choices from the public
statement. It enforces exact metadata types, stage order, full totals,
shared stages, delegates, execution bytes, selection scores and the exact
TurboSHAKE block-count formula. The archived public inputs must equal fresh
public projections of the registered requests. The summary derives comparisons
against the best of all six HF-06 candidates and groups outcomes by the
independently verified public factor structure.

Fresh replay first applies those same checks, then compares every deterministic
receipt field, exact public plan and suite field with the recorded evidence.
Host timings are excluded from receipt equality. Adversarial unit tests use
marked artificial data held in memory; native measurement evidence comes from
the preserved Actions archive.

The focused validation suite passed 29 local tests before native publication:
14 archive tests and 15 receipt tests. It mutates complete factor metadata,
late public coefficients, delegation flags, stage and template ledgers,
selection keys, public-plan inputs and output evidence. The retained-arm test
checks all six frozen candidates while permitting changed host timings.

## Measured evidence

The native run passed all 40 Python tests and 27 Rust tests. The preserved
Actions ZIP is 2,085,539 bytes, with SHA-256
`4f1898b16ef6d8e74984a073b734408945f31a873e87636813928ab0b93b75aa`.
An independent pass over its member set, receipts and public plans reproduced
the published comparison. The archived lock matches its digest and the
published dependency file. Fresh registry regeneration reproduced all 189
request byte strings and the complete request index exactly.

| Evidence | Verified count |
|---|---:|
| Exact archive files | 760 |
| Registered full requests | 189 |
| Complete candidate profiles | 1,512 |
| Bounded complete-query executions | 400 across 50 requests |
| Separate public plans | 189 |
| Candidate profiles inside public planning | 1,512 |
| Retained HF-06 inputs | 149 |
| Frozen candidate identities | 894 |
| Dynamic twins with unchanged public costs | 8 |
| Controlled malformed or stale input rejections | 14 |

The independent pass rebuilt the complete public factor profiles and planning
key hashes, recomputed candidate minima, checked every plan's stage ledger,
and verified bounded output payload digests against independently encoded
frames. Every inherited request matches its HF-06 bytes after the schema
change. Its six retained arm dictionaries match after removal of host timers.

All declared delegate identities pass, including template and component-call
metadata. The recorded paths occur with these frequencies:

| New candidate | Mixed evaluation | Delegate to interval | Delegate to periodic |
|---|---:|---:|---:|
| Periodic operator, linear b | 42 | 21 | 126 |
| Linear operator, periodic b | 41 | 148 | 0 |

There are 295 checked delegate identities across the two new arms. The
operator candidate matches the frozen periodic circuit on all 126 zero-b
inputs with an admitted schedule period. The b candidate delegates to the
frozen interval circuit on 148 inputs with zero b or no admitted b period.

### Selection and candidate costs

Public selection improves the primary nonfree count on nine requests and
matches the frozen minimum on 180. Every one of the 27 retained original
matrix-grid rows keeps its HF-06 minimum. The selected candidates are:

| Candidate | Requests |
|---|---:|
| Frozen periodic | 92 |
| Frozen tensor with sparse boundary | 47 |
| Frozen dense with sparse boundary | 34 |
| Frozen interval | 7 |
| Periodic operator, linear b | 5 |
| Linear operator, periodic b | 4 |

Across the full registry, the declared periodic-operator candidate costs less
than the best HF-06 candidate on five requests, ties on 92 and costs more on
92. The declared periodic-b candidate wins four, ties ten and costs more on
175. These counts include their explicit delegate paths. The complete
eight-candidate portfolio preserves the frozen optimum whenever a new arm is
more expensive.

Eight improvements occur on profiles where only one public sequence admits a
period: four with periodic operators and four with periodic b. The remaining
improvement is the bounded trailing-zero fixture at dimension one and 30
transitions. Its component drops from 7,168,610 to 6,431,056 nonfree gates,
using periodic operator masks and the shortened linear-b prefix. Both finite
sequences admit periods in that case; the measured circuit cost chooses the
mixed calculation.

### Matched large cases

The following component counts use dimension 16 and 1,024 transitions. The
comparator is excluded, and each row compares the candidate portfolio on its
own exact public statement.

| Public recurrence | Best HF-06 nonfree | HF-07 selected nonfree | Saving |
|---|---:|---:|---:|
| Retained Hecke, period-21 schedule, zero b | 33,966,069 | 33,966,069 | 0% |
| Retained matched aperiodic-b control | 287,658,130 | 247,851,319 | 13.838236% |
| New grid, periodic schedule and aperiodic b | 290,908,776 | 251,101,965 | 13.683606% |
| New grid, aperiodic schedule and periodic b | 290,653,154 | 248,678,996 | 14.441322% |
| New grid, both public sequences aperiodic | 290,909,730 | 290,909,730 | 0% |

The retained target saves 39,806,811 nonfree gates. The new b-only-periodic
case saves 41,974,158. Each retains a linear temporal contribution for the
sequence evaluated directly. At dimension two and 1,024 transitions, the
new b-only-periodic case gives the largest observed ratio, 1.174414:
282,632,414 nonfree gates become 240,658,256.

These large rows provide exact compiled profiles. The bounded trailing-zero
case also executes its complete Boolean query. Independent finite-field
checks and the direct temporal tests cover the partially periodic identities
used by the large profiles.

## Scope

These counts cover emitted AND-class and XOR/NOT-class gates before upstream
live-output skipping. Partial specialization retains a linear contribution
for the factor evaluated directly. The unchanged Claims encoding also retains
both complete public arrays and its linear transcript cost.

The component starts from supplied challenges and retained sponge state.
Full WHIR authentication, challenge-prefix consistency, field reduction of
the raw squeeze and materialized garbling require additional integration and
measurements. The new component policies preserve those boundaries.
