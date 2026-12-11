# RAMZK-02: exact finite local-test soundness

Date: 2026-12-11. This experiment uses the frozen RAMZK-01 code and authentication
modules. Its new result concerns every received word for one finite Tanner code.
The mathematical argument below is supported by exact finite-field computation;
Lean compilation has not been performed.

## Result and consequence

For the `[52,3,24]` code over F257 built on the incidence graph of PG(2,3), the
uniform-vertex tester has the exact normalized soundness constant

    alpha = 2/43.

Writing `dist(w,C)` for Hamming distance from the entire code, the theorem is

    Pr[one uniform vertex rejects w] >= (2/43) * dist(w,C)/52.

There are words at distance **43/52** from the code whose only failed constraint
group is one of the graph's **26 vertices**. Such a word passes a single uniform
query with probability **25/26**. Its maximum agreement with any codeword is nine
coordinates. This supplies a concrete obstruction to an efficient local tester
despite the code's previously certified minimum distance of 24.

At an algebraic error target of `2^-128`, independent sampling with replacement
requires **2,263 draws** in the worst case. Uniform sampling without replacement
requires all **26 vertices**. The authenticated replay consequently opens all
**52 edge symbols**. These are finite statements about this code and tester.

## 1. Exact classification of one-vertex defects

Let H be the 52-by-52 parity-check matrix: every graph vertex contributes the
two rows

    sum(w_i) = 0,       sum(i*w_i) = 0

on its four incident edges, using the frozen canonical port order. Exact
elimination over F257 gives `rank(H)=49`, hence code dimension three.

For a vertex v, remove its two rows and call the resulting matrix H_v. A word
can fail only at v precisely when it lies in `ker(H_v)` while lying outside
`ker(H)`. The quotient dimension is

    dim(ker(H_v)/ker(H)) = rank(H) - rank(H_v).

The program checks every one of the 26 possible vertices. At 18 of them, the
rank remains 49, so a nonzero syndrome supported only there is impossible.
At the remaining eight, rank falls to 48. The syndrome quotient then has
dimension one. Its nonzero vectors have syndrome `(0,a)` for nonzero a.

Choose a representative with normalized syndrome `(0,1)`. Every word with a
nonzero syndrome at that vertex has the form `a*w_v+c`, where `a` is nonzero
and c is a global codeword. Because C is linear, both scaling and translating
by a codeword preserve distance from C. One exact nearest-codeword computation
therefore covers all 256 nonzero syndrome classes at that vertex.

| Failed vertex | Rank after dropping its rows | Representative weight | Exact distance from C |
|---:|---:|---:|---:|
| 0 | 48 | 47 | 42 |
| 3 | 48 | 46 | **43** |
| 6 | 48 | 47 | 42 |
| 9 | 48 | 46 | 40 |
| 13 | 48 | 47 | 42 |
| 16 | 48 | 46 | **43** |
| 19 | 48 | 47 | 42 |
| 22 | 48 | 46 | 40 |

The receipt contains all rank records, each normalized word and a closest
codeword. It records their coefficients and the number of examined affine
intersections. The witness's injected weight and its distance from C are
reported separately.

## 2. An exact nearest-codeword algorithm

A generator matrix with k independent rows describes codewords through message
vectors `u in F^k`. At coordinate i, matching a received word w is the affine
equation

    g_i dot u = w_i,

where g_i is the generator column.

**Lemma.** At a message with the maximum number of coordinate matches, the
matched generator columns span the whole k-dimensional message space.

**Proof.** Suppose their span has dimension less than k. Full generator rank
supplies a column outside that span. Its match equation is independent of the
currently satisfied equations. It can be imposed together with all of them,
producing a message that retains every previous match and gains this new one.
This contradicts maximality.

It follows that some maximizing message is the unique intersection of k
independent coordinate hyperplanes. Enumerating all such intersections and
counting their matches yields exact nearest-codeword distance. Coordinates
whose generator column is zero contribute a fixed match or mismatch. Repeated
proportional columns are grouped by normalized direction and target value;
their multiplicities enter the score.

The implementation handles dimensions one through three, length at most 128
and prime fields at most 257. The PG(2,3) code has 28 distinct normalized
nonzero column directions and 2,873 independent direction triples. Depending
on the defect, these produce 10,060 to 11,999 distinct candidate messages.
This finite intersection search certifies the optimum over all `257^3`
messages.

The tests independently compare the algorithm with all 343 messages for the
same graph over F7. An additional test enumerates every received word of a
small length-four code over F3. These cross-checks also exercise repeated
directions and zero generator columns.

## 3. Proof that alpha is globally exact

First, every received word has distance at most 49 from C. To construct such
a correction, retain the received values at the free coordinates of an
echelon form of H and solve its 49 pivot coordinates. The resulting codeword
can differ only at those pivot positions. This establishes a covering-radius
upper bound; it does not assert that the covering radius equals 49.

Let b be the number of failed vertices, and let `delta=dist(w,C)/52`.
When b is zero, w is a codeword and delta is zero.

If b is one, the exhaustive rank classification above applies. Its greatest
distance is 43, so

    (b/26)/delta >= (1/26)/(43/52) = 2/43.

Vertices 3 and 16 attain equality.

If b is at least two, the covering-radius bound gives

    (b/26)/delta >= (2/26)/(49/52) = 4/49 > 2/43.

These cases cover every word in `F257^52`. Hence the exact smallest ratio of
rejection probability to normalized code distance is 2/43. This argument
avoids enumerating the ambient space by combining rank classification with
the constructive covering-radius bound.

Over F7, the same procedure gives one-vertex distances
`[34,34,29,38,34,34,29,38]` and an exact constant of 1/19. The principal saved
experiment uses F257 throughout its authentication replay.

## 4. Amplification and actual authentication work

For a fixed noncodeword with one failed vertex, t independent uniform samples
pass with exact probability `(25/26)^t`. Integer power comparisons certify
that 2,263 is the smallest t satisfying the 128-bit target. This statement
assumes the word becomes fixed before fresh verifier queries are selected.
The public seed in the cost fixture serves reproducibility alone.

Without replacement, t queries pass with probability `(26-t)/26`. At t=25
the miss probability is 1/26; t=26 checks all vertices and gives zero miss
probability before accounting for commitment security.

The seeded 2,263-draw schedule visits all 26 vertices. Duplicate checks are
coalesced, and the existing authenticated checker receives the resulting
26 distinct queries. The saved honest workload uses a committed zero word.
The far one-defect witness is also checked under its own root and rejected.

| Full scheduled workload | Result |
|---|---:|
| Distinct checked vertices | 26 |
| Opened symbols | 52 of 52 |
| Merkle sibling hashes | 2 |
| Compact authenticated payload | 832 bytes |
| SHA-256 calls | 106 |
| SHA-256 compression blocks | 267 |

The payload includes leaf indices and framing. It excludes the root, statement
context and verifier queries. Opening every code symbol exposes the word.
These figures concern the full honest schedule; early rejection of an invalid
word can end verification sooner.

## 5. Research decision

The finite local-test inequality is now explicit and exact. Its worst-case
query cost motivates redesign of the tester before pursuing a succinct
protocol around this candidate. The graph's finite spectrum and code distance
remain useful fixtures. A scalable construction still needs a robust tester
with proved parameters, together with evaluation binding and a privacy layer.

The current result makes no asymptotic claim about other q values and does not
transfer the computed alpha to them. No Fiat-Shamir conversion or complete
post-quantum argument has been added. The hash-binding failure probability is
outside the algebraic query bound.
