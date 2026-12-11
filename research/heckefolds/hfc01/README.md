# HFC-01: a compiler for foldable arithmetic circuits

HFC-01 provides an executable starting point for a general circuit framework
alongside the specialized HF arithmetic. A Python host API emits a bounded,
versioned arithmetic DAG over the Goldilocks base field. The compiler lowers
that DAG into sparse R1CS constraints, and a native reference verifier checks
ordinary executions and exact relaxed folds.

The current artifact is a compiler and algebra reference. Its witnesses are
visible. A commitment backend, authenticated fold transcript, recursive
verifier, zero knowledge and a Cairo-compatible VM remain future work.

## Build a circuit

From the repository root:

```python
from research.heckefolds.hfc01.framework import (
    Builder, compile_program, execute, plan, verify_execution,
)

b = Builder()
x = b.input("x", "public")
y = b.input("y", "private")
b.output("result", b.add(b.mul(y, y), x))
program = b.program()
shape = compile_program(program)
instance = execute(shape, {"x": 3}, {"y": 7})
assert verify_execution(shape, instance, {"x": 3}, {"result": 52})
print(plan(program))
```

The host API supports constants, add, subtract, multiply, equality assertions
and Boolean selection. It shares identical public node descriptions and
constants. Host loops unroll into the DAG. Integers represent canonical
field elements, and arithmetic wraps modulo
`p = 18446744069414584321`. Integer overflow, range checks and byte semantics
need explicit circuit constraints in a future extension.

`select(bit, when_true, when_false)` constrains the selector with
`bit*(bit-1)=0` and computes `when_false + bit*(when_true-when_false)`.
Assertions become R1CS rows. The evaluator rejects failed assertions.
The schema accepts no opaque `hint` instruction.

`hecke_trace` constrains each coordinate of

\[
v_{j+2}=A_{s_j}v_{j+1}-b_jv_j.
\]

Its operator matrices, schedule and coefficient sequence are public program
constants. The builtin lowers into the same generic constraints as other
programs. A future backend can preserve a validated structured region and
use HF-08's specialized temporal evaluator. HFC-01 records no native-gate
saving from that future lowering.

## Use the command line

Save the builder's `program` dictionary as JSON. The CLI accepts any program
that passes the same bounded schema checks as the Python API:

```sh
python -m research.heckefolds.hfc01.cli plan --program program.json --output plan.json
python -m research.heckefolds.hfc01.cli execute --program program.json --public public.json --private private.json --output execution.json
python -m research.heckefolds.hfc01.cli verify --program program.json --instance execution.json --expected-public expected-public.json --expected-outputs expected-outputs.json
```

For the polynomial example above, the input files contain:

| File | JSON contents |
|---|---|
| `public.json` | `{"x":3}` |
| `private.json` | `{"y":7}` |
| `expected-public.json` | `{"x":3}` |
| `expected-outputs.json` | `{"result":52}` |

`execute` writes every witness coordinate and the computed outputs in a
`native_full_witness` envelope. The `private` input values remain visible in
that file. `verify` reads expected public values from the caller's separate
files and checks the complete ordinary relation. It also accepts a raw
canonical native-instance document. An optional `--output verification.json`
saves the verification result.

Successful verification returns exit code zero. A failed relation or invalid
input returns exit code one; malformed command-line arguments use argparse's
exit code two. Files are opened with a nonblocking descriptor flag where
available, checked for regular-file type and size, and read under a 1 MiB
limit per input. Verification provides a native check of a visible witness.

## Fold relation

For a fixed compiled shape `(A,B,C)`, an instance contains `z`, a scalar `u`,
and a row-sized error vector `E`. The first coordinate obeys `z[0]=u`:

\[
(Az)\circ(Bz)=u(Cz)+E.
\]

Ordinary execution requires `u=1` and `E=0`. Public inputs and outputs are
explicit slots in `z`; `verify_execution` requires the caller's expected
values independently of the witness.

For two relaxed instances of the same complete shape, define

\[
T=(Az_1)\circ(Bz_2)+(Az_2)\circ(Bz_1)
 -u_1(Cz_2)-u_2(Cz_1).
\]

The exact fold at challenge `alpha` is

\[
z'=z_1+\alpha z_2,\qquad
u'=u_1+\alpha u_2,\qquad
E'=E_1+\alpha T+\alpha^2E_2.
\]

`verify_fold` checks the relation and the complete fold identity. It requires
separate expected public vectors for both children and checks the weighted
public result. The shape digest covers every source constant, sparse row,
input role and output mapping. The fixed base field matches the HF adapters'
base limbs; their temporal challenges live in a cubic extension. The present
fold challenges are base-field algebra tests, with no claimed cryptographic
security parameter.

`verify_relaxed` alone checks one chosen relaxed state. Given arbitrary `z`
and `u`, an error vector can be computed to satisfy that relation. A sound
application must authenticate its ordinary starting statements and the fold
history. The native reference starts from full ordinary verification.

## Program state across steps

`verify_chain` checks the ordinary statement for every step and its declared
output/input continuity links. `fold_sequence` combines algebraic instances.
The example's deliberately disconnected chain still has a valid relaxed
fold and fails the continuity checker. A proof backend must constrain and
authenticate continuity alongside its fold operations.

Transcript domains must keep temporal rho, MLE coordinates and fold alpha
separate. The HF-01 receipts already contain a challenge-reuse attack.
Protocol challenge sampling and commitment-before-challenge ordering remain
backend work.

## Bounds and planning

The parser accepts at most 1 MiB of JSON, 4,096 nodes, 256 input slots, 4,096
assertions and 256 outputs. A chain contains at most 256 instances. The
Hecke helper admits up to 32 operators, dimension 16 and 128 transitions,
subject to the same aggregate node and input bounds. JSON duplicate keys,
noncanonical field values, unsupported fields and forward wire references
are rejected.

`plan(program)` takes no witness or challenge arguments. Its output identifies
the public program and compiled shape and counts sparse constraints and
matrix entries. These units differ from HF-08's emitted nonfree gates.

## Reproduce

```sh
python -m unittest discover -s research/heckefolds/hfc01 -p 'test_*.py' -v
python -m research.heckefolds.hfc01.study --check research/heckefolds/hfc01/receipt.json
python -m research.heckefolds.hfc01.package_bundle --check
sha256sum -c research/heckefolds/hfc01/SHA256SUMS
sha256sum -c research/heckefolds/hfc01/hfc01-bundle.sha256
```

To regenerate the deterministic evidence:

```sh
python -m research.heckefolds.hfc01.study --output research/heckefolds/hfc01/receipt.json
python -m research.heckefolds.hfc01.package_bundle --write
```

The bundle includes the independent HF-01 q-expansion dependency for its
matrix check. A fresh extraction can run all commands above. For archive
byte comparison, also copy `hfc01-bundle.tar.gz` and its adjacent digest into
the extracted `research/heckefolds/hfc01/` directory.
