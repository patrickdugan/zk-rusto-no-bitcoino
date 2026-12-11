# A circuit framework for HeckeFolds

## Goal and current boundary

HFC-01 begins a reusable compiler for bounded arithmetic programs over the
Goldilocks field. It provides a circuit builder, an explicit constraint
representation, witness execution, and exact checks of the algebra used to
fold two instances. The Hecke recurrence becomes a builtin with an explicit
generic lowering. Retaining its structured descriptor for an optimized
backend is the next integration step.

HF-08 separately studies the cost of evaluating a structured recurrence query.
It extends the frozen HF-07 portfolio with a weighted coefficient fold.
Keeping these experiments separate makes their evidence interpretable:
HF-08 measures emitted Boolean component gates; HFC-01 measures compiler
relations and executes native arithmetic with visible witnesses.

The architectural inspiration comes from Cairo's separation of compilation,
execution traces, and proof generation. Cairo also gives CPU execution,
memory consistency, and builtins explicit algebraic constraints. These are
useful responsibilities for our framework to adopt as it grows.
Sources: [Cairo execution flow](https://www.starknet.io/cairo-book/ch200-introduction.html),
[Cairo architecture](https://starknet.io/cairo-book/es/ch201-architecture.html),
and the [Cairo paper](https://eprint.iacr.org/2021/1063).

HFC-01's executable scope is a bounded circuit compiler and algebra reference.
An authenticated accumulator, recursive verifier, hiding mechanism, and
general-purpose machine remain subsequent engineering and proof obligations.

## What a program should mean

A compiled program defines a relation between externally supplied public
inputs, a private witness, and externally claimed outputs. Its identity binds
the field, opcode semantics, wiring, public constants, input roles, output
positions, and compiler version. The verifier obtains the expected public
values from its caller.

The initial frontend expresses arithmetic through a directed acyclic graph.
Fixed-bound iteration expands into a finite graph. A secret branch uses a
Boolean selector and constrained arithmetic; both branch values participate
in the relation. Each operation is lowered to explicit constraints. Public
planning receives the program description and excludes witness assignments.

This choice supports useful programs immediately: polynomial evaluation,
bounded state updates, public matrix recurrences, and arithmetic inside
verification components. A machine with a program counter and dynamic memory
adds its own instruction decoding, memory consistency, and termination
constraints. Those costs belong in future measurements.

### The Hecke builtin

The existing recurrence has the form

\[
v_{t+2}=A_{s_t}v_{t+1}-b_t v_t.
\]

Its public descriptor contains the operators, schedule, coefficient vector,
and state shape. The generic lowering expands every recurrence equality into
ordinary constraints. This provides a direct reference for future specialized
lowering and for differential tests against the earlier trace implementation.

The optimized path can retain this descriptor through compilation and invoke
the structured-query machinery from HF-03 through HF-08. Acceptance requires
authenticated agreement on the same trace and endpoints. The fallback and
specialized paths must enforce the same public statement.

For arbitrary arithmetic, a multiplication such as `z = x*y` contributes a
quadratic constraint. The public linear recurrence's existing verifier checks
linear relations among trace entries. A general compiler therefore carries
nonlinear constraints alongside structured linear blocks.

The research opportunity concerns how much of a real program can remain in
cheap structured blocks after this lowering, together with the authentication
cost of their connections. Hecke-generated matrix algebras may supply compact
representations in some blocks. The matched generic controls remain necessary:
HF-01 already found the same two-dimensional quotient for a generic commuting
control. See the [frozen HF-01 report](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/208c9ceec742af043fb05525a2b72b6fd40d14fd/research/heckefolds/REPORT.md).

## Two kinds of folding

| Operation | Object combined | What its tests establish |
|---|---|---|
| HF-08 weighted coefficient fold | Two halves of a public coefficient vector, evaluated at dynamic field challenges | Equality with the original recurrence functional and the emitted cost of that arithmetic |
| HFC-01 relaxed-constraint fold | Two assignments to the same compiled relation, with their relaxation errors | The exact algebraic identity used to combine those assignments |
| Future cryptographic accumulation | Committed instances and authenticated evaluations | A sound protocol connecting the accumulated claim to the original executions |

The first two operations provide ingredients for the third. An identity test
has a narrower claim than an authenticated proof of a computation.

### Weighted coefficient evaluation

For a time cube with MSB-first coordinates, define

\[
H_s(c)=\sum_{u=0}^{2^s-1}c_u\rho^u\chi_u(x_{\ell-s},\ldots,x_{\ell-1}).
\]

At the next level, put `z = x[ell-1-s]` and split the coefficient vector into
equal halves:

\[
H_{s+1}(c)=(1-z)H_s(c_L)+z\rho^{2^s}H_s(c_R),\qquad H_0(c)=c_0.
\]

The implementation can share successive squares of rho and the weighted
coordinate factors. Identical public sub-vectors at the same depth admit
reuse of their circuit wires. Padding uses zero coefficients. Every exponent
is nonnegative, so rho zero retains the exact polynomial value.

The reuse key must include depth and the complete public sub-vector identity.
Dynamic challenge values never determine the emitted circuit. Zero suffixes,
leading zeros, non-power-of-two transition counts, and high field limbs all
need independent checks.

The fully irregular case retains a linear worst-case circuit-arithmetic
dependence on the public coefficient count. Memoization keys and host map
operations have separate time and storage costs. Complete candidate measurements decide whether sharing
repays its overhead. HF-07's whole-periodic and tensor candidates remain
available through the public selector.

### Folding a nonlinear relation

Use sparse matrices `A`, `B`, and `C` for a relaxed rank-one constraint system:

\[
(Az)\circ(Bz)=u(Cz)+E,
\]

where `z[0] = u` carries the homogeneous constant coordinate. An ordinary
execution has `u = 1` and `E = 0`. For two instances, let

\[
T=(Az_1)\circ(Bz_2)+(Az_2)\circ(Bz_1)
  -u_1Cz_2-u_2Cz_1.
\]

Then, for a field element alpha,

\[
z'=z_1+\alpha z_2,\quad u'=u_1+\alpha u_2,
\quad E'=E_1+\alpha T+\alpha^2E_2.
\]

Expanding both sides gives the relaxed relation for the folded assignment.
Public coordinates follow the same linear combination. A folded assignment
is an accumulator representation; the frontend's original program semantics
apply to each source execution. Stateful applications also require explicit
continuity between one execution's outputs and the next execution's inputs.

This is the algebra used by [Nova](https://eprint.iacr.org/2021/370), whose
cryptographic construction additionally commits to the relevant vectors and
cross term before drawing the folding challenge. HFC-01 checks the full
vectors directly. Its digest identifies a program and its receipts.
Cryptographic commitments and succinct arguments belong to the future backend.

### Authenticating multiplication

The generic backend must authenticate pointwise products across constraint
rows. For row vectors `a` and `b`, the multilinear extension of their
pointwise product is

\[
\widetilde{a\circ b}(r)=\sum_i\chi_i(r)a_i b_i.
\]

Multiplying their separately evaluated multilinear extensions also introduces
cross-index terms. For example, `a = b = [0,1]` gives
`MLE(a*b)(r) = r`, while `MLE(a)(r)*MLE(b)(r) = r*r`. At a general field point
these are different polynomials.

HFC-01 checks the entire row relation directly. An authenticated backend can
use a sumcheck-based constraint argument, followed by authenticated openings
of the required polynomials, or another complete constraint protocol.
HF-08 contributes optimized linear evaluations where the relation admits
them; the multiplication checks remain explicit protocol work.

## The backend boundary

The compiler should expose a stable relation interface. Backend adapters can
consume the canonical shape, public values, witness layout, and structured
builtin descriptors. They must specify field embeddings, transcript rules,
statement binding, and authentication separately.

| Backend path | Reusable work | Further obligations |
|---|---|---|
| Native exact reference | HFC-01 sparse constraints, direct trace checking, fold equations | Useful for correctness tests and witness diagnostics |
| Current structured WHIR query | HF-03 authentication and HF-04 through HF-08 Boolean component arithmetic | Integration with the general relation and consistent trace openings |
| Hash-based accumulation | Canonical relations, structured descriptors, WHIR/RS evaluation components | Fold-consistency protocol, commitment binding, recursive composition, security analysis |
| Curve-based folding | General constraint frontend and fold algebra | Compatible scalar field, commitment implementation, recursive circuit, and explicitly chosen assumptions |

HF-07 arithmetic uses the Goldilocks field and a cubic extension. A concrete
curve-based implementation brings a separate scalar field and commitment
design. The field bridge and its constraints must be measured if that route
is chosen. The framework's relation interface allows this decision to remain
explicit.

For the existing hash-oriented program, [Arc](https://eprint.iacr.org/2024/1731)
and [WARP](https://eprint.iacr.org/2025/753) are relevant accumulation references;
[WHIR](https://eprint.iacr.org/2024/1586) supplies polynomial-evaluation and
proximity machinery. Ordinary Merkle roots have no additive operation that
authenticates a linear combination of their committed vectors. A hash-based
adapter must prove those consistency relations through its full protocol.

[HyperNova](https://www.microsoft.com/en-us/research/publication/hypernova-recursive-arguments-for-customizable-constraint-systems/)
provides a useful longer-term model for customizable constraints and steps
whose cost follows the selected instruction. Its published construction uses
curve commitments. Reproducing that flexibility over our chosen hash-based
backend requires a separate construction and measurements.

## Transcript and public statement

The eventual proof statement should bind the program identifier, field and
layout version, public inputs, claimed outputs, trace dimensions, and the
selected builtin descriptors. A public planning key includes the arithmetic
version and candidate order. Witness values cannot affect the chosen shape.

An authenticated implementation must fix witness commitments before the
challenges used to check them. A folding challenge must follow the commitment
to its cross term. Temporal batching and instance folding need independently
domain-separated challenges in the transcript.

HF-01 already records an invalid pair of traces that passes for every challenge
when the same scalar is used for temporal batching and trace folding. That
attack, an adaptive-witness attack, and the endpoint identity's zero-challenge
case remain regression requirements for the protocol layer. See
[the HF-01 soundness audit](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/208c9ceec742af043fb05525a2b72b6fd40d14fd/research/heckefolds/REPORT.md).

Goldilocks arithmetic in a reference example establishes arithmetic behavior.
A deployed protocol needs an explicit security target, challenge-field choice,
degree bounds, repetition policy, and combined authentication error budget.
The cubic extension used by the recurrence components belongs in that design.

## Measurements that govern expansion

The compiler should preserve enough information to compare generic lowering
and each admitted specialized representation on identical statements. The
cost ledger must name its unit: R1CS rows, field operations, emitted Boolean
gates, proof bytes, or elapsed time.

For an authenticated framework, measure

\[
C_{\mathrm{total}}=C_{\mathrm{relation}}+C_{\mathrm{commitment/opening}}
+C_{\mathrm{transcript}}+C_{\mathrm{accumulation}}+C_{\mathrm{final\ verification}}.
\]

The HF-07 target's 247,851,319 emitted nonfree gates describe its complete
component boundary, which still excludes full WHIR authentication and
whole-verifier timing. Its 238,845,269-gate residual identifies a useful
arithmetic target. A gain there becomes a framework gain only after the
remaining terms are included. See the
[frozen HF-07 report](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/129c3cc2541c35af21de23ad05426d3974f93e6b/research/heckefolds/hf07/REPORT.md).

### Next integration experiments

1. Connect a public Hecke builtin descriptor to a native HF-08 query request.
   Differentially compare generic constraints, direct trace execution, and
   the selected structured functional on the same mutated traces.
2. Authenticate one compiled nonlinear circuit with a mature optional proof
   backend. Bind the program identity and caller-supplied public values, and
   reject changes to either after proof generation.
3. Implement and analyze an accumulator adapter that authenticates the fold
   and preserves the challenge order. Measure all openings and transcript
   work at a fixed security target.
4. Add a state-machine interface with authenticated continuity, then evaluate
   program-counter and memory gadgets against a fixed-bound unrolled baseline.
5. Expand builtins only when matched measurements justify them. Include dense
   generic arithmetic, irregular coefficients, short traces, and private
   control flow in the comparison set.

The first usable research API can therefore grow around real programs while
each backend retains a precise statement of what it verifies.
