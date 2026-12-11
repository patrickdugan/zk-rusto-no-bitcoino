# HF-05 registered experiment

Date: 2026-12-11. Parent result: HF-04 at
`3feb6e169a5d3d75642662e254ad9e8b30d4a442`.

## Question

Can a public planner reduce the cost of the HF-04 structured query component by
choosing residual and boundary arithmetic independently while preserving every
byte of the HF-03 structured Claims encoding?

The primary score is the pair `(component emitted nonfree gates, component
emitted free gates)`. A fixed candidate order breaks exact ties. Component
scores include canonical field input checks, cached adjoints, the boundary
claim, residual construction and evaluation, boundary evaluation, Claims
absorption, and the raw 120-byte squeeze. Fixture comparator gates are excluded.

## Candidate circuits

The fixed order is `compact_dense_sparse`, `compact_dense_tensor`,
`compact_tensor_sparse`, `compact_tensor_tensor`. The first schedule word names
residual evaluation; the second names boundary evaluation. Sparse boundary
interpolation uses the frozen HF-04 recursive evaluator, which prunes structural
zero subtrees. Every compact circuit emits the same structured Claims frame.

Both frozen HF-04 baselines are compiled separately. The dense baseline can win
on a small fixture because its Claims frame can require fewer Keccak
permutations. Such wins are recorded outside the compact selector's objective.

## Fixed registry

`prepare_requests.registry()` defines 109 distinct request filenames:

| Category | Requests | Registration |
|---|---:|---|
| HF-04 regression | 32 | All original statements, challenges, expected outputs and bindings; only the schema changes |
| Hecke crossover sweep | 67 | `d` in `{1,2,4,8,16}` and `n` in `{1,2,3,4,6,7,8,12,14,15,16,30,31,32}`, excluding three shapes already in HF-04 |
| Alias and general-b cases | 6 | Zero matrices, identity matrices, repeated columns, duplicate operators, K1/K3 and general public recurrence coefficients |
| Dynamic twins | 4 | Identical public statement and cursor to a registered base; changed challenge values and retained state |

The four twins use rho equal to zero, one, an arbitrary cubic element, and
three maximal canonical limbs respectively. Their projection, boundary weights,
MLE point, and incoming retained state all change. Exact statement labels are
preserved, so the entire public planning key remains identical to the base.

The general-b `shared-operators` fixture uses
`[0,1,2,123456789,p-1,195660]`. The synthetic terminal vectors are computed from
their declared recurrences. Native component checks do not authenticate a
complete recurrence proof.

Bounded execution is selected before reading gate results. All five original
small HF-04 fixtures execute. New Hecke cases execute when `d*n <= 8`, plus
`(d,n)=(1,14)` and `(2,6)`. All alias fixtures and all four twins execute. This
gives 31 execution fixtures, each with at most 32 padded words. Every such
fixture evaluates six independent candidate/baseline circuits, for 186 circuit
executions. A selected-arm receipt reuses its candidate's execution evidence.

## Required checks

Every request runs all six counting arms and a separate public planner. The
planner accepts only the statement and cursor, allocates dynamic input wires,
and returns exactly the same selection and seven component stage counts as
the full request. The public key includes the selector version and candidate
order.

Compact stage costs must equal a direct composition of the frozen baseline
stages. The complete tensor/tensor ledger must equal the frozen structured
ledger. Every original fixture must reproduce its HF-04 baseline gates,
template counts, native Claims digests, and squeeze bytes exactly.

The four compact output frames have identical lengths and native bytes.
Executed circuits additionally compare their complete output payloads to the
independent Python oracle. The payload includes both MLE values, the boundary
claim, the squeeze, and the complete Claims frame. Dynamic twins must preserve
all six component stage ledgers and the selected plan.

Nine inherited malformed-input/stale-oracle cases and three public planner
rejections must exit through the controlled HF05 error path. The archive
validator rebuilds the fixed registry, checks its exact member set, verifies
all receipts/plans and lock bytes, and derives the published summary.

## Interpretation limits

The cost unit is an emitted Boolean gate before upstream live-output skipping.
Counter compilation charges repeated child circuits fully, while memoization
reduces the host work needed to count them. Measurements do not include
materialized garbled ciphertext, full WHIR proof authentication, prefix-state
authentication, or reductions of the 120 squeezed bytes into field elements.

Selection is optimal within the four measured compact circuits under the
declared lexicographic objective. Cross-stage sharing and new arithmetic
gadgets remain open optimization directions. A Hecke-specific advantage must
be supported against the retained generic controls; the scheduling mechanism
itself applies to their public linear recurrences as well.
