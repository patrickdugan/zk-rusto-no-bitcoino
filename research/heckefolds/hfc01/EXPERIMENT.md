# HFC-01 registered compiler experiment

Parent: `129c3cc2541c35af21de23ad05426d3974f93e6b` in
`patrickdugan/zk-rusto-no-bitcoino`. Frozen HF-01 through HF-07 files retain
their original bytes.

## Claim under test

A bounded arithmetic DAG over the Goldilocks base field can lower into an
exact sparse relaxed-R1CS relation. Two satisfying instances of the identical
compiled shape can combine using the explicit cross term. The native checker
can independently bind each ordinary execution's public inputs and outputs.

All witnesses remain visible. This experiment measures compiler structure
and checks finite-field algebra. A cryptographic folding scheme, recursive
verifier and zero-knowledge protocol require further implementation and
security analysis.

## Fixed examples

| Program | Semantics | Ordinary executions |
|---|---|---:|
| Polynomial | `result = y*y + x`; public x, private y | 3 |
| Conditional accumulator | `next = state + enabled*delta*delta`; enabled constrained Boolean | 4 |
| Hecke trace | Six scheduled T2/T3 transitions in dimension two, with public b | 2 |

The Hecke fixture uses the HF-01 S24 basis `(Delta E4^3, Delta^2)` and checks
its public matrices against the frozen exact q-expansion code. Every trace
transition compiles into ordinary constraints. No opaque hint carries a
constraint obligation.

## Fold policy

The fixed pair challenges are `0`, `1`, `2`, `47` and `p-1`. They are public
test constants. Each program tests the first two instances at all five
challenges, giving 15 pair identities. The accumulator chain adds three fold
identities at `7`, `11` and `13`.

The native verifier checks all rows. `verify_fold` also receives separately
supplied expected public vectors for both children. The compiled shape digest
binds the complete public program, its field, all sparse rows, input
visibility, and output mapping. Equal matrix dimensions alone cannot select
a compatible fold.

Public plans depend exclusively on the source program. They report sparse
R1CS variables, rows and matrix nonzeros. Native Boolean gate counts and
whole-verifier timings are separate measurements.

## Required rejection cases

The deterministic receipt records changed expected public input, changed
expected output, a missing nonlinear cross term, use of alpha instead of
alpha squared on the right error vector, a nonboolean selector, and a broken
state continuity link. The unit suite also checks malformed schemas,
noncanonical field elements, duplicate JSON keys, input bounds, altered
witness slots, changed shapes and folded-instance serialization.

The broken-chain control deliberately retains valid individual transitions.
Their relaxed algebraic fold satisfies its relation. `verify_chain` rejects
the disconnected state sequence. This result fixes the need to authenticate
and constrain execution continuity in a future recursive backend.

## Reproducibility

`study.py` regenerates every source program, assignment, ordinary witness,
cross term, folded witness, output and count. `examples.json` contains the
synthetic full witnesses. `receipt.json` records their canonical SHA-256
digests and the results. `package_bundle.py` preserves the source dependency
and produces a deterministic archive. Digests identify exact bytes.
