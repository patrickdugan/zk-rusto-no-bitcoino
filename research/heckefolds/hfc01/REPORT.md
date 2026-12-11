# HFC-01 measured compiler and fold reference

HFC-01 implements the first general circuit frontend in the HeckeFolds
research tree. Its 30 Python tests pass. The deterministic study checks nine
ordinary executions, 15 pairwise fold identities and three additional folds
across a four-step state sequence. Six controlled rejection cases pass.

## Implemented behavior

The builder accepts public and private field inputs, canonical constants,
addition, subtraction, multiplication and equality assertions. Boolean
selection constrains its selector. Identical source operations can share a
node. The compiler emits exact sparse R1CS rows and binds the complete public
program and its input/output layout into a shape digest.

The Hecke builtin emits every coordinate constraint in the scheduled
recurrence. Its example uses the genuine S24 T2/T3 matrices, checked against
the frozen q-expansion implementation. Those rows exercise the same generic
compiler as the nonlinear examples. Specialized HF-08 lowering remains a
future adapter.

## Exact compiled sizes

| Program | Nodes | Variables including u | R1CS rows | Matrix nonzeros | Ordinary executions |
|---|---:|---:|---:|---:|---:|
| `result = y² + x` | 4 | 5 | 2 | 7 | 3 |
| Conditional accumulator step | 12 | 13 | 10 | 33 | 4 |
| Six-transition, dimension-two Hecke trace | 100 | 101 | 96 | 323 | 2 |

These are exact counts from `compile_program` and `plan`. They measure sparse
R1CS structure. HF-08 uses an emitted Boolean-gate ledger, so comparing their
raw numbers would mix different units.

The ordinary polynomial outputs are 52, 126 and `p-1`. The conditional
accumulator starts at four and moves through eight, eight, 33 and 82. The
Hecke outputs use an independent integer matrix recurrence as their oracle.
`examples.json` records the programs, assignments and complete native
witnesses, together with independently computed expected outputs.

## What the fold checks establish

The pair suite uses public test challenges zero, one, two, 47 and `p-1` for
each of the three programs. It checks the complete relaxed relation and the
explicit cross term. Folding at `p-1` covers a zero homogeneous coordinate.
The verifier requires caller-supplied expected public vectors for both
children and checks their weighted result.

Tests also combine already relaxed instances with nonzero error vectors. A
mutation that replaces the required alpha-squared coefficient of the right
error vector with alpha fails. Omitting the nonlinear cross term fails on
the polynomial example. Shape changes reject folds even when the matrix
dimensions match.

The Hecke example is linear in its trace variables and has zero cross term
for its two ordinary instances. The polynomial and conditional examples
exercise nonlinear rows with nonzero cross terms. The frontend therefore
covers both the existing linear recurrence and a broader class of finite
arithmetic programs.

## Statement and state checks

`verify_execution` separately binds expected public inputs and expected
outputs, while requiring `u=1` and `E=0`. The test suite changes public values,
output values and individual witness slots. Each corresponding check fails.
Malformed schemas, noncanonical field entries, duplicate JSON keys, forward
wire references and parser bounds also have rejection tests.

The chain checker verifies every ordinary transition and every declared
output/input state link. A controlled mutation changes the third input state
to 999 and supplies a correctly computed transition from that state. All
individual transitions retain valid arithmetic, so their relaxed fold still
satisfies its relation. The chain checker rejects the broken continuity.
This result identifies an obligation for the future authenticated execution
layer.

## Scope

The native verifier reads the full witnesses. `private` labels describe
intended interface roles. SHA-256 digests identify exact program and receipt
bytes. Hiding and succinct verification remain backend requirements.

A future backend must authenticate the starting statements, bind commitments
before the relevant challenges, verify every fold relation, and preserve
state continuity. Base-field test challenges establish algebra behavior;
security parameters and challenge-extension choices require a separate
protocol analysis. The [framework design](../FRAMEWORK.md) records those
interfaces and the Cairo-inspired direction.

## Evidence

The command-line interface accepts arbitrary supported program files for
public planning, native witness execution and verification against separate
expected public-input and output files. Five subprocess tests cover its
roundtrip, changed public claims, tampered witnesses and envelopes, malformed
JSON, oversized input files, and a FIFO with no writer. The FIFO check uses
a timeout and confirms that nonblocking open reaches controlled rejection.
The arithmetic receipts and compiled counts
retain their original bytes.

The registered scope is in `EXPERIMENT.md`. `study.py --check` recreates the
full deterministic examples and compares them with `examples.json` and
`receipt.json`. The bundle includes all HFC-01 sources, its CI workflow, the
framework design and the frozen q-expansion dependency. `SHA256SUMS` covers
every source and evidence file; `hfc01-bundle.sha256` identifies the exact
deterministic archive.
