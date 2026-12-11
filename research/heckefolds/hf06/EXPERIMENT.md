# HF-06 registered temporal experiment

Date: 2026-12-11. Frozen parent:
`d807c84cc129466d0068ec99176396ab3664b1bd`.

## Question and objective

HF-05's largest selected Hecke residual stage emits 287,427,063 nonfree gates
out of a 296,429,267-gate component. HF-06 tests division-free temporal sums
while preserving the HF-03 structured Claims frame and all shared field,
boundary and transcript gadgets.

The primary comparison uses the best of the four frozen HF-05 compact
candidates on the same public statement. The score is the lexicographic tuple
`(component emitted nonfree gates, component emitted free gates, stable index)`.
Fixture-output comparison gates remain outside that score.

## Fixed candidate order

| Candidate | Residual calculation | Boundary calculation |
|---|---|---|
| `compact_dense_sparse` | Frozen HF-05 dense coefficients | Frozen sparse interpolation |
| `compact_dense_tensor` | Frozen HF-05 dense coefficients | Frozen equality products |
| `compact_tensor_sparse` | Frozen HF-05 tensor calculation | Frozen sparse interpolation |
| `compact_tensor_tensor` | Frozen HF-05 tensor calculation | Frozen equality products |
| `compact_interval_sparse` | Dyadic successor interval; per-step operator and b terms | Frozen sparse interpolation |
| `compact_periodic_sparse` | Dyadic intervals and residue tables for verified public periods | Frozen sparse interpolation |

The first four candidates import HF-05 query code directly. All six emit the
same compact frame. The periodic candidate uses separate schedule and b periods,
each capped at 32 and checked against the entire finite sequence. A period is
the smallest valid prefix period; a short sequence can admit its full length
without establishing any repeat beyond that supplied sequence.

Eligibility requires both periods to exist. Otherwise the periodic candidate
uses the exact interval implementation, including its stage counts and template
metadata. The selector includes the four frozen candidates regardless of
eligibility or the cost of a new candidate.

## Registered requests

The registry contains 149 distinct filenames, fixed before native gate results:

| Category | Count | Purpose |
|---|---:|---|
| Retained HF-05 requests | 109 | Exact four-arm regression, including four existing dynamic twins |
| Period and padding boundaries | 20 | Dimensions 1 and 2 at n=20,21,22,41,42,43,62,63,64,65 |
| Bounded period-21 execution | 1 | Dimension 1, n=30 |
| Schedule rotations | 3 | n=65 with phases 1,7,20 |
| Period-cap and late-mutation cases | 5 | Periods 32/33, a final-entry mutation, and independent b periods |
| Aperiodic operator schedules | 2 | n=64 and n=128 |
| Matched large aperiodic controls | 2 | Dimension 16, n=1024 with either an aperiodic schedule or aperiodic b |
| Recurrence-coefficient period cases | 3 | Periodic b, aperiodic b, and periodic b with an aperiodic schedule |
| Bounded mixed/rotated period cases | 2 | q_schedule=3/q_b=5 and a rotated schedule with general b |
| New dynamic twins | 2 | Identical public statement/cursor with changed runtime inputs and rho=0/1 |

One case combines schedule period 21 with b period 32. Their least common
multiple exceeds the cap, while each independent coefficient sequence qualifies.
This checks that the implementation keeps the two residue tables separate.

All 31 retained execution fixtures remain selected. Three new d1 boundary
fixtures, the d1 n30 fixture, two mixed-period cases, and two new twins bring the
total to 39. Each executes six circuits, for 234 candidate executions. CLI
execution retains the bound of 32 padded words. Native temporal-gadget tests
cover period-32 n65 and late-mutation cases beyond that CLI size bound.

Every request also runs a separate public planner, giving 894 complete profiles
and 894 candidate profiles inside 149 public planning calls. The selected
execution view reuses its candidate's evaluation.

## Required evidence

The independent Python oracle compares both new temporal residual calculations
with the frozen dense functional on every registered request, including large
count-only requests. Algebra tests cover arbitrary cubic points, full small
Boolean cubes, rho=0/1, phase changes, padding, residue collisions and public
dyadic covers through the maximum supported recurrence length.

The 109 retained requests must reproduce every deterministic arm field for all
four HF-05 candidates. New candidates must preserve input checks, adjoints,
boundary claim, empty form-construction stage, sparse boundary evaluation and
Claims absorption. Only the residual evaluation and excluded comparator may
change. Ineligible periodic candidates must match the interval candidate's
complete ledger exactly.

Plans accept only the public statement and cursor. Their key binds the period
cap, arithmetic version, selector version and candidate order. All six dynamic
twin pairs must preserve specialization, selection and component stage counts.
Thirteen malformed/stale-input cases must return controlled HF06 errors,
including an attempt to supply a forged public period hint.

The recorded artifact must contain exactly 600 files. Validation regenerates
the request registry, checks every public planning input and receipt, binds
archived lock bytes to the published lock, and derives the result table.

## Interpretation

The schedule generated for the retained Hecke and generic controls is
21-periodic and their recurrence coefficients are zero. The matched aperiodic
controls isolate that structural assumption. Any statement about acceleration
must specify its public schedule and coefficient structure.

The measurement unit is an emitted gate before liveness pruning. Large circuit
profiles use exact compiled child costs. Bounded tests execute actual Boolean
circuits. Full WHIR authentication, incoming transcript/challenge consistency,
squeeze-to-field conversion and materialized garbling remain outside this
component experiment.
