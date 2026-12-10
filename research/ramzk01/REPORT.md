# RAMZK-01 results: RamFRI and ZetaProofs

Date: **2026-12-11**. Execution used CPU and Python's standard library.

The ZetaProofs experiment yields a bounded integer verification kernel with an
exact error analysis and an eleven-prime schedule that minimizes field rounds
in the stated model. RamFRI yields checked finite codes, an authenticated local
membership checker and a concrete failure of the simple parity-code proposal.
These are research components on the path to a zero-knowledge argument.

## 1. ZetaProofs: the arithmetic result

The verifier checks an exact signed integer relation `AB=C`. It recomputes
`H=n*A_max*B_max+C_max` from the public matrices, certifies the chosen small
primes by trial division, and requires their product `P` to exceed `H`.
Each prime receives independent uniform challenge vectors after the matrices
become fixed. The local check is `A(Br)=Cr mod p`.

For a fixed residual D, the exact acceptance probability is the product of
`p^(-t_p*rank(D mod p))`. A residual can vanish in several prime fields.
The implementation explicitly accounts for those invisible shards.

With equal repetitions t and `Rmax=max{r:r divides P and r<=H}`, the sharp
worst-case error is `(Rmax/P)^t`. A rank-one residual with its sole nonzero
entry equal to Rmax attains the bound. [SOUNDNESS.md](SOUNDNESS.md) supplies the
proof, including unequal repetition counts.

The exhaustive control with residual 15 and primes 3, 5, 7 accepts exactly 15 of
105 possible scalar challenge triples, giving probability 1/7. This case guards
against the invalid 1/105 calculation that charges every prime as active.

### Executed matrix portfolio

All matrix entries are public synthetic data. A and B use signed 15-bit
magnitudes; C is their exact integer product. The two schedules use identical
matrices at each dimension. Their honest products pass and tested one-cell
corruptions fail.

| Square dimension | Direct integer multiplications | Three primes, nine rounds each | Eleven primes, one round each |
|---:|---:|---:|---:|
| 64 | 262,144 | 331,776 | **135,168** |
| 128 | 2,097,152 | 1,327,104 | **540,672** |

The eleven-prime schedule uses `33*n^2` field multiplications. Its ratios
against the direct scalar multiplication count are 1.94 at dimension 64 and 3.88
at dimension 128. These are algebraic data-flow counts. The operands have
different widths, and the counts omit zero accumulator initialization.
No wall-clock speed ratio follows from this table.

Input residue conversion adds 135,168 modular reductions at dimension 64 and
540,672 at dimension 128. The latter verifier also performs 4,224 row reductions
and uses 1,408 challenge field elements. Authentication, private range checking
and witness-hiding costs remain additional work.

The exact worst-case error for both eleven-prime fixtures is

    1 / 22012138654083682327558338780571706240627131

or approximately `2^-143.981207`. This is the algebraic oracle error under
fresh independent uniform challenges. The public seeds in reproducibility
fixtures are unsuitable as deployed randomness.

### Parameter search and lower bound

For `H=256*32767^2`, the allocation planner produces:

| Prime count | Repetition vector | Total field rounds | Multiplications at dimension 128 |
|---:|---|---:|---:|
| 3 | 9,9,9 | 27 | 1,327,104 |
| 4 | 4,5,5,5 | 19 | 933,888 |
| 5 | 3,3,3,3,3 | 15 | 737,280 |
| 11 | One per prime | **11** | **540,672** |

The searches with three, four, and five primes are exhaustively enumerated within a
bounded allocation box. Larger fixed portfolios are checked by enumerating
all admissible invisible-prime subsets. The four-prime mixed schedule is a
planner result; the executable verifier currently takes equal counts.

Eleven rounds are necessary in the stated 16-bit-prime model with a 128-bit
target and a range large enough to hide any two primes. A rank-one residual
can hide the two most-repeated active primes. A plan with at most ten total
rounds then has at most eight visible rounds, whose combined denominator is
strictly below `2^128`. The eleven-prime candidate attains this lower bound.
This optimality concerns field-round count, with each round charged equally.

## 2. RamFRI: finite geometry and code evidence

The gym constructs the incidence graphs of PG(2,q), for q=2,3,5,7,11. All
instances pass the exact integer identity `MM^T=qI+J`, regularity and
connectivity checks. Their nontrivial adjacency eigenvalues have magnitude
`sqrt(q)`, with both trivial eigenvalues `+(q+1)` and `-(q+1)` excluded.

The binary edge-parity code has minimum distance six. A six-cycle gives a
nonzero valid codeword, and the girth argument proves the lower bound. Its
relative distance falls from 6/21 to 6/1596 across the tested graphs. The code
therefore fails the desired asymptotic distance condition.

The stronger candidate uses two dual-GRS equations at every vertex over F257:

    sum(w_i)=0,       sum(i*w_i)=0.

Its local parameters are `[d,d-2,3]`. Minimum support degree three and girth
six imply at least 21 edges in every nonzero global codeword.

| q | Edge symbols | Global dimension | Distance evidence |
|---:|---:|---:|---|
| 2 | 21 | 0 | Zero-dimensional code |
| 3 | 52 | 3 | **Exact minimum distance 24** |
| 5 | 186 | 63 | Lower bound 21; exhibited word of weight 65 |
| 7 | 456 | 229 | Lower bound 21; exhibited word of weight 74 |
| 11 | 1,596 | 1,065 | Lower bound 21; exhibited word of weight 90 |

For q=3, exhaustive enumeration of 66,307 projective coefficient rays covers
all 16,974,592 nonzero codewords and certifies `[52,3,24]`. The receipt records
the complete weight histogram and a normalized minimum-weight witness.

The q=7 code has rate 229/456, with certified distance at least 21. Its exact
distance and a global proximity inequality remain open. The family degree
grows with q, so the current examples give no constant-query asymptotic result.

### Samplers and authenticated membership

The comparison retains the exact dependence between consecutive random-walk
queries. At eight queries, the non-lazy walk misses a one-edge error 2.05
percentage points more often than independent sampling. The corresponding
gaps are 4.43 to6.16 points for the three seeded eight-edge errors. Distances
for these small syndromes come from exact minimum-T-join computation.

The authenticated q=7 fixture checks 15 distinct vertices after 16 draws and
opens 112 distinct edge symbols. Its compact Merkle payload contains 7,084
bytes, including 125 sibling hashes and encoded leaf/index metadata. Verification
uses 349 SHA-256 calls comprising 936 SHA-256 compression blocks. The root,
verifier query indices and statement context lie outside that payload count.
The disclosed symbols make this checker unsuitable for witness privacy.

Tampering with an opening under the same root is rejected. A changed word can
authenticate under its own root, after which a touched violated GRS constraint
rejects it. The zero codeword also passes membership under its own root; binding
the codeword to an application's input and output remains a protocol obligation.

## 3. Arena Boolean kernels

The companion code reuses `corpus/bitvm_corpus/gc.py:Circuit` unchanged and
evaluates concrete Boolean circuits. Canonical input range checks are included.

| Kernel | AND gates | XOR gates | Conditional two-half-gate table bytes |
|---|---:|---:|---:|
| Degree 8 binary parity | 0 | 7 | 0 |
| Degree 8 dual-GRS check over F257 | **933** | 2,517 | 29,856 |
| Length 8 modular dot product over F257 | 4,064 | 9,637 | 130,048 |
| Length 8 modular dot product modulo 65521 | **12,583** | 30,581 | 402,656 |

The byte formula is 32 bytes per AND, assuming two 128-bit labels. It excludes
input labels, garbling setup and authentication. This pass evaluates Boolean
circuits without executing their garbling. The SHA-256 verifier and complete
matrix-check protocol have not been compiled into those counts.

Arena uses port weights 0 through d-1, which define the same pair of equations
as weights 1 through d because the unweighted sum is also checked. Subtracting
the first equation from the second makes this equality explicit and permits
constant folding.

## 4. Validation and retained limits

The primary package has 56 passing tests. They cover exact graph and code
properties, exhaustive small-field probabilities, the optimal parameter
threshold, invalid prime/range settings and authenticated-query mutations.
ZetaProofs retains 17 named attack or expectation cases. The complete source
and receipts have a SHA-256 manifest and a reproducible archive.

The companion has 5 passing kernel tests, including exhaustive small-field
arithmetic with noncanonical encodings. Arena's existing core suite passes 41
tests and skips 9 that require the optional ControlArena SDK. The existing
RH-CRYPTO-26 baseline passes 4 tests. Lean and Rust toolchains were unavailable
in this execution environment; no new compiled Lean theorem is claimed.

The delivered construction supplies no zero-knowledge simulator, succinct
argument or end-to-end post-quantum security proof. Its code keeps those flags
false. The name ZetaProofs records the research motivation; the implemented
theorem follows from elementary divisibility and finite-field linear algebra.
The source audit distinguishes the November RH verification reports from the
December statements-only archive.

The next ZetaProofs gate is a private, range-bound witness with all prime shards
linked inside a proof backend. RamFRI needs a proved proximity tester and
evaluation binding for its chosen family. These are the requirements for an
equal-security WHIR comparison. [SOURCES.md](SOURCES.md) records the primary
literature and [README.md](README.md) contains reproduction commands.
