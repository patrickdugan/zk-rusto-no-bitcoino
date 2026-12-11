# HF-07 registered independent-factor experiment

Date: 2026-12-11. Frozen parent:
`1799a699abcaf7a073b2625fa1638a0a6fcd5719`.

## Question

HF-06's matched Hecke control with a period-21 operator schedule and aperiodic
recurrence coefficients selected its interval candidate at 287,658,130 emitted
nonfree gates. Its whole-arm eligibility policy sends the operator and b terms
through linear evaluation whenever either public period fails the cap.

HF-07 evaluates those terms independently while preserving the HF-03
structured Claims encoding. The comparison uses the best complete candidate
from the six frozen HF-06 choices on the same statement. Selection minimizes
`(component nonfree gates, component free gates, stable candidate index)`;
fixture-output comparison gates remain outside the score.

## Fixed candidate order

| Candidate | Residual calculation | Boundary |
|---|---|---|
| `compact_dense_sparse` | Frozen HF-05 dense | Frozen sparse |
| `compact_dense_tensor` | Frozen HF-05 dense | Frozen equality products |
| `compact_tensor_sparse` | Frozen HF-05 tensor | Frozen sparse |
| `compact_tensor_tensor` | Frozen HF-05 tensor | Frozen equality products |
| `compact_interval_sparse` | Frozen HF-06 interval | Frozen sparse |
| `compact_periodic_sparse` | Frozen HF-06 whole-arm periodic/fallback | Frozen sparse |
| `compact_periodic_operator_sparse` | Periodic operator masks with linear b | Frozen sparse |
| `compact_periodic_b_sparse` | Linear operator masks with periodic b | Frozen sparse |

Both new candidates use the frozen interval engine for the successor term.
The operator candidate delegates the complete query to frozen interval
arithmetic when its schedule has no period at most 32. With a valid schedule
period and zero b, it delegates to frozen periodic arithmetic. Other cases
use the mixed path. The coefficient candidate delegates to frozen interval
arithmetic when b has no period at most 32 or when b is all zero.

Each delegation occurs before circuit construction and must reproduce the
target's complete stage ledger, full and component gate totals, template
count and component-call count. The declared residual-strategy label retains
the candidate identity. The old periodic candidate preserves its HF-06
whole-arm fallback exactly.

The mixed linear-b path builds only the basis prefix ending at the last public
nonzero coefficient. Its sequential power updates preserve the phase after
leading zeros. All interval anchors use nonnegative exponents, including at
rho zero. The implementation does not infer any period from dynamic inputs.

## Registered requests

The registry contains 189 unique request filenames, fixed before native HF-07
gate results:

| Category | Count | Purpose |
|---|---:|---|
| Retained HF-06 requests | 149 | Exact reproduction of all six candidate receipts, including six twin pairs |
| Factor grid | 24 | Dimensions 2 and 16; lengths 65,128,1024; all periodic/aperiodic schedule and b combinations |
| Bounded factor execution | 9 | Mixed terms, noncontiguous operators, one active operator, zero b, sparse b and trailing-zero b |
| Factor cap and late mutations | 5 | One factor at period 32/33, or a late failure, while the other retains its declared structure |
| New dynamic twins | 2 | Publicly identical mixed fixtures with changed runtime inputs and rho zero/one |

The factor grid uses the retained period-21 schedule. Periodic b repeats
`[0,2,p-1,123456789,7]`. Aperiodic schedules and coefficients come from
domain-separated SHAKE streams, with b drawn from the same five-value alphabet.
The complete sequence must fail every period through 32 in each registered
aperiodic case. Operators and initial states match within each dimension and
length; terminal endpoints are recomputed for the changed recurrence.

All 39 prior execution fixtures remain selected. The nine new bounded cases
and two twins bring the total to 50, with eight independently evaluated
candidates per fixture. The full CLI execution bound remains 32 padded words.
Native temporal tests separately execute mixed paths at 65 transitions,
covering partial eligibility beyond that CLI bound.

The evidence totals are 1,512 full candidate profiles, 400 complete Boolean
executions, 189 separate public planning calls, 1,512 candidate profiles inside
those plans, eight dynamic twin pairs and 14 controlled rejections. The archive
must contain exactly 760 files.

## Public planning and required checks

The public key binds the statement, cursor, stable eight-arm order, period cap,
selector version, arithmetic version `independent-factor-temporal-v1` and
factor policy `independent_verified_periods-v1`.

`temporal_specialization` retains the frozen whole-arm period metadata.
`factor_specialization` adds the two independent methods, public zero-b status
and exact delegation targets. Validators reconstruct both profiles from every
entry of the complete public sequences. Plans accept only the public statement
and cursor. A forged factor hint joins the retained malformed/stale-input
cases and must produce a controlled HF07 error with exit code one.

The independent Python oracle compares both mixed residuals with the original
dense coefficient construction on every registered request. The 149 retained
requests must reproduce all 894 frozen candidate receipts after removal of
host timings. New candidates preserve every stage except residual evaluation
and the excluded fixture comparator. Canonicality checks, adjoints, boundary
claim, boundary MLE, Claims bytes and transcript transition stay bound to the
same independent answers.

Every dynamic twin must preserve the public period profiles, delegation
targets, selection and component costs. Archive validation regenerates all
requests, requires the exact member set, verifies dependency lock bytes and
recomputes the result table. Fresh native replay compares all deterministic
receipts, plans and suite evidence with the preserved archive.

## Interpretation

A mixed candidate retains a linear contribution from its unstructured factor.
For periodic operators and linear b ending at public support length m, folded
temporal arithmetic uses O(q_s*ell+m), where ell is the padded time bit count.
The converse mixed path uses O(n+q_b*ell). Public period scans and unchanged
Claims serialization remain linear in n.

Candidate-level overhead, ties and losses remain part of the comparison. A
verified finite-prefix period can cover a short sequence without producing a
gate saving. The new portfolio retains the frozen minimum for every request.

Costs describe emitted gates before liveness pruning. Large profiles compose
exact compiled child costs, and bounded fixtures execute Boolean circuits.
The component begins with supplied field challenges and retained sponge state.
Full WHIR authentication, challenge-prefix consistency, squeeze-to-field
conversion, materialized garbling and whole-verifier timing remain separate
integration and measurement work.
