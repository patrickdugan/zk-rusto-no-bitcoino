# ZetaProofs: bounded integer verification

This CPU experiment verifies signed integer matrix identities through several
small prime fields. The executable provides an exact CRT checker and a
Freivalds checker with an explicit algebraic error bound. It receives every
matrix entry as public input. Witness hiding, a succinct proof backend and a
Fiat-Shamir compiler remain future work.

The construction uses elementary divisibility and finite-field linear algebra.
The name records the motivating local-to-global idea; the implementation has
no dependency on a Riemann hypothesis theorem or an unpublished definition.

## Statement and range

For `A` of shape `m × n`, `B` of shape `n × k` and claimed output `C` of shape
`m × k`, set

\[
D=AB-C,\qquad
H=n\max|A_{ij}|\max|B_{ij}|+\max|C_{ij}|.
\]

The verifier checks the dimensions and recomputes `H` from the public integers.
Every residual entry then satisfies `|Dij| <= H`. An explicitly supplied range
may enlarge this bound. Supplying a smaller range raises an error.

The configured moduli are distinct primes at most 65,535. Exhaustive trial
division certifies each prime, and their product must satisfy `P > H`.
For a zero identity this strict inequality suffices: if every prime divides an
entry of `D`, their product divides that entry; any nonzero multiple would have
magnitude at least `P`. Reconstructing an arbitrary signed integer from its
residues has a different uniqueness requirement.

## Algebraic error theorem

Assume the matrices are fixed before the verifier samples its challenges.
For every prime `p`, draw `t` independent vectors uniformly from `F_p^k`, with
independence across primes. Check

\[
A(Br)=Cr \pmod p.
\]

If the residual has rank `s` modulo `p`, a challenge lies in its kernel with
probability exactly `p^(-s)`. In particular, an active prime, where the residual
matrix is nonzero, contributes at most `p^(-t)`.

Let `g` be the product of primes where the entire residual matrix vanishes.
Choose a nonzero integer residual entry `e`. Then `g` divides `e`, so
`g <= |e| <= H`. Define

\[
R_{\max}=\max\{d:d\mid P,\ d\le H\}.
\]

The product of active primes is `P/g`, and therefore

\[
\Pr[\text{false acceptance}]
\le (g/P)^t
\le (R_{\max}/P)^t.
\]

A residual with one entry equal to `Rmax` and every other entry zero attains
this bound over the class of residual matrices bounded by `H`. The executable
enumerates at most `2^16` squarefree divisors and returns an exact Python
`Fraction`. When `H=0`, the range argument already forces the residual to zero.

This theorem accounts for shards in which an integer error disappears. For
example, take primes `3,5,7` and a one-entry error of `15`. Both the 3-shard and
the 5-shard always pass. Exactly 15 of the 105 possible scalar challenge tuples
pass the full checker, giving error probability `1/7`. The receipt records this
exhaustive counterexample to the invalid `1/105` estimate.

## Executed cost study

The fixtures use reproducible signed integer matrices with input magnitudes
at most 32,767. Their exact products are generated independently by ordinary
integer matrix multiplication. The original schedule covers all six workloads
with primes `65521,65519,65497` and nine rounds per prime, which yields an
algebraic worst-case bound below `2^-128` and approximately `2^-143.992271`
for these ranges.

| Matrix size | Direct integer multiplications | Freivalds field multiplications | Public range `H` |
|---:|---:|---:|---:|
| 4 | 64 | 1,296 | 5,668,694,504 |
| 8 | 512 | 5,184 | 11,194,698,779 |
| 16 | 4,096 | 20,736 | 22,139,334,986 |
| 32 | 32,768 | 82,944 | 41,696,121,903 |
| 64 | 262,144 | 331,776 | 80,445,039,724 |
| 128 | 2,097,152 | 1,327,104 | 154,383,868,008 |

For square matrices, the checker performs `3 × prime_count × t × n²`
field multiplications. With this schedule the scalar multiplication crossover
is `n > 81`. The operands have different widths in the two columns. These
counts establish an arithmetic work comparison; a runtime speedup and a
garbled-circuit saving require further measurements.

The implementation reduces each input matrix once per prime. Each matrix-vector
row is accumulated over the integers and reduced modulo the prime. The receipt
counts those row reductions, scalar multiplications, accumulator additions and
initial residue reductions separately. Counts follow the algebraic data flow
and omit adding the initial zero accumulator. They do not trace Python's
interpreter operations. Every public matrix must still be read.

### Eleven-prime portfolio

The executable also replays the same `64 × 64` and `128 × 128` matrices with
one round in each of eleven prime fields. It searches downward from 65,521,
certifying primality by exhaustive trial division, and selects:

```text
65521, 65519, 65497, 65479, 65449, 65447,
65437, 65423, 65419, 65413, 65407
```

Both public ranges permit an error divisible by two of these primes. A product
of three already exceeds either range. The exact worst-case bound for this
schedule is

\[
\varepsilon =
\frac{1}{22012138654083682327558338780571706240627131}
\approx 2^{-143.981207}.
\]

Every shard uses an independently drawn vector under the theorem's hypotheses.
The one-round kernel executes `33 n²` field multiplications and crosses the
direct `n³` scalar multiplication count when `n > 33`.

| Matrix size | Direct integer multiplications | Three-prime schedule | Eleven-prime schedule | Direct / eleven-prime count |
|---:|---:|---:|---:|---:|
| 64 | 262,144 | 331,776 | 135,168 | 64/33, about 1.94 |
| 128 | 2,097,152 | 1,327,104 | 540,672 | 128/33, about 3.88 |

Both portfolio workloads passed the eleven-shard exact CRT checker and the
randomized reference checker. The fixed challenge fixtures rejected the tested
one-cell corruption. Each portfolio row contains its full prime list, exact
bound and operation counts. Input residue reductions increase from `9 n²`
to `33 n²` because the portfolio uses more fields; this cost remains explicit.
The scalar count ratios carry no claim about end-to-end runtime.

All legitimate products passed both checkers, and the deterministic challenge
fixtures rejected every tested one-cell mutation. The seeded fixture vectors
serve reproducibility. The theorem assumes fresh verifier randomness; these
public seeds confer no cryptographic security. An OS-randomness sampler is
provided for callers that have already fixed their statement.

## Attacks and validation

The 17 receipt cases include signed products, incorrect products, false ranges,
duplicate or composite moduli, missing or reordered shards, unlinked residues,
malformed matrices, boolean values masquerading as integers, the exact `P=H`
boundary in both signs, and a full-modulus alias. Each behaved as specified.
An explicit residue bundle links every canonical residue to the same supplied
integer matrices and requires every declared prime in order.

Two deliberately invalid challenge schedules demonstrate what the caller must
prevent. A prover that sees `r=(1,2)` first can choose a nonzero residual row
`(2,-1)` that passes. A prover-controlled zero vector also passes. Zero vectors
can arise in legitimate uniform sampling, and their probability is already
included in the theorem. Challenge ownership and statement timing provide the
security condition.

Eight exhaustive finite-field checks compare rank-one and rank-two residuals
over fields of sizes `3,5,7,11`. Their exact acceptance fractions match
`p^-rank`. Separate tests enumerate bounded scalar errors to check that `Rmax`
finds the worst invisible-prime product.

## Public API

`ramzk.zetaproofs` exports:

```python
matmul(A, B)
residual_bound(A, B, C)
validate_statement(A, B, C, primes, claimed_bound=None)
verify_exact(A, B, C, primes, claimed_bound=None)
make_residue_bundle(A, B, C, primes)
verify_residue_bundle(A, B, C, primes, shards, claimed_bound=None)
freivalds_check(A, B, C, primes, challenges, claimed_bound=None)
sample_verifier_challenges(primes, repetitions, width)
soundness_bound(H, primes, repetitions)
repetitions_for_target(H, primes, target_bits=128)
run_experiment()
```

Malformed statements raise `ValueError`. Well-formed false identities return
`False`. Challenge vectors use `[prime][repetition][column]` indexing and the
same repetition count at each prime. The maximum matrix dimension is 128, each
entry has at most 64 magnitude bits, and at most 16 primes and 256 rounds are
accepted. These limits bound work for this research implementation.

## Further work

Embedding the checker in a witness-hiding argument requires authenticated range
checks and constraints that bind all residues to one committed integer witness.
The current public-input range computation does not supply those constraints.
Any Fiat-Shamir conversion needs its own analysis, including quantum random
oracle considerations if the goal is a post-quantum protocol. Merkle paths
authenticate openings but do not hide their contents.

An existing proof backend can use this arithmetic kernel to verify suitable
integer workloads. The next benchmark should measure its full range and
linkage cost together with authentication. A comparison against WHIR needs the
same application statement and the same total error budget. At this stage the
receipts establish a bounded integer verification kernel and expose the
unpaid costs of that integration.

## Replay

From the repository root:

```sh
python -m unittest discover -s research/ramzk01/tests -p test_zetaproofs.py -v
PYTHONPATH=research/ramzk01 python -c 'import json; from ramzk.zetaproofs import run_experiment; print(json.dumps(run_experiment(), indent=2, sort_keys=True))'
```

The formal Lean status in the receipt is `false`. The theorem above is a written
proof, with finite exact tests covering its implementation.
