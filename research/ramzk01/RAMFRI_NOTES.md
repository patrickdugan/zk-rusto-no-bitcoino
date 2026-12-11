# RamFRI: finite code and sampler feasibility

This experiment builds exact incidence graphs, tests two edge codes, and measures
fixed-word sampling. All computation uses Python's standard library. The name
RamFRI identifies the research arm; its current implementation stops at the code
and local-check layer. It has no folding protocol, evaluation opening, simulator,
or Fiat–Shamir security reduction.

## Geometry and the baseline failure

For prime `q`, canonical homogeneous coordinates build the point–line incidence
graph of `PG(2,q)`. Let `m=q²+q+1`. There are `2m` vertices, degree `d=q+1`, and
`md` edges. The program verifies every entry of

\[
MM^T=qI+J.
\]

The eigenvalues of the bipartite adjacency matrix are `±d` and `±sqrt(q)`.
Both `+d` and `−d` are trivial eigenvalues. The other eigenvalues satisfy the
Ramanujan inequality because `q ≤ 4(d−1)`. The family has growing degree.

The binary edge code puts one parity constraint at each vertex. Connectedness
gives dimension `E−V+1`. Its minimum distance equals six: the graph is bipartite,
the Gram identity rules out four-cycles, and coordinate points provide an
explicit six-cycle. The `q=2` case enumerates all 256 codewords and confirms the
distance independently.

| q | Vertices | Edges | Binary dimension | Binary relative distance |
|---:|---:|---:|---:|---:|
| 2 | 14 | 21 | 8 | 6/21 |
| 3 | 26 | 52 | 27 | 6/52 |
| 5 | 62 | 186 | 125 | 6/186 |
| 7 | 114 | 456 | 343 | 6/456 |
| 11 | 266 | 1,596 | 1,331 | 6/1596 |

The relative distance tends to zero. This rules out the naive parity code as an
asymptotically good commitment code. Adding a six-cycle to a valid binary word
produces another valid word, so the membership tester accepts it correctly.
Binding a computation or evaluation to a particular message requires a further
relation check.

## A stronger finite candidate

At each vertex, the second candidate uses the local equations

\[
\sum_{i=1}^{d}w_i=0,\qquad \sum_{i=1}^{d}i w_i=0
\quad\text{over }\mathbb F_{257}.
\]

The incident-edge order fixes the labels `i`. All labels are distinct in the
field. Any two columns of this local parity matrix are independent; a dependence
exists among three. Thus the local code is a generalized Reed–Solomon
`[d,d−2,3]` code. Sparse Gaussian elimination computes the full global rank and
constructs an actual nonzero global codeword whenever the kernel has one.

| q | Global rank | Global dimension | Certified distance lower bound | Constructed word weight |
|---:|---:|---:|---:|---:|
| 2 | 21 | 0 | 21, vacuous | no nonzero word |
| 3 | 49 | 3 | 24, exact | 24 |
| 5 | 123 | 63 | 21 | 65 |
| 7 | 227 | 229 | 21 | 74 |
| 11 | 531 | 1,065 | 21 | 90 |

These are finite measurements. The weighted rows catch all six vertices of the
signed six-cycle that cancels the unweighted rows. The chosen growing-degree
family and fixed local distance do not provide an asymptotic code claim.

For `q=3`, the full three-dimensional global code permits an exact distance
calculation. Scaling by a nonzero field element preserves support, so each
nonzero vector of free coordinates is normalized by making its first nonzero
entry one. The program enumerates all **66,307 projective rays**, covering
**16,974,592 nonzero codewords**, and finds minimum weight **24**. The receipt
includes the full normalized witness and its SHA-256 checksum over u16be
symbols, `15ea07c8465be6be0ffa05e4cc7084fd0cb43d0448ef6a3201c0d81a832cbefa`.
The test suite compares this projective enumeration procedure against every
message over the smaller field `F7`.

The resulting finite code has parameters `[52,3,24]` over `F257`. This exact
distance result establishes one test fixture; larger candidates keep their
lower and upper distance bounds separate.

### Global distance certificate

For a nonzero word of weight `W`, let `S` and `T` be its active vertices on the
two sides. The local distance gives `|S|,|T|≤W/3`. Expander mixing then implies

\[
W\le e(S,T)\le\frac d m|S||T|+\sqrt q\sqrt{|S||T|}
\le\frac{dW^2}{9m}+\frac{\sqrt q W}{3}.
\]

Hence

\[
W\ge\frac{3m(3-\sqrt q)}d.
\]

The program certifies integer rounding through squaring positive integers,
without floating-point comparisons. For `q≥9` this spectral lower bound is
vacuous. A second combinatorial argument is stronger in every measured case.
The nonzero support has minimum degree three. From any active left vertex,
three right neighbors each have two additional left neighbors. These six left
vertices are distinct because a repeated one would create a four-cycle. Thus
there are at least seven active left vertices and at least 21 support edges.
The receipt takes the maximum of this girth bound and the spectral bound.
For `q=7`, this certifies relative distance at least `21/456`, about 4.61%.

Global minimum distance is distinct from local-test soundness. A bound relating
distance from the code to the fraction of violated vertices remains open for
this candidate.

## Independent samples and correlated walks

The experiment compares uniform sampling with replacement against a stationary,
non-lazy walk. Each walk checks its starting vertex, then checks each visited
neighbor. Bipartite periodicity is retained. Integer path counts compute exact
pass probabilities; the test suite also enumerates every length-four walk on
the 14-vertex graph.

If `b` of `V` vertices fail, `r` independent checks accept with probability
`((V−b)/V)^r`. A graph walk requires its own calculation. With `q=7` and eight
checks, the walk passes a one-edge corruption about **2.05 percentage points**
more often than independent queries. The three seeded eight-edge corruptions
raise that gap to **4.43–6.16 percentage points**. A deliberately concentrated
syndrome on one side behaves differently. The receipt retains the exact
fractions for all cases.

For binary syndromes with at most 16 failed vertices, minimum-weight T-join
dynamic programming measures exact Hamming distance to the code. The algorithm
pairs odd-degree vertices using graph shortest paths. This prevents confusing
the injected error weight with distance from the code. The larger concentrated
syndrome is explicitly marked beyond this exact-distance routine's cap.

The work fixture uses 16 seeded independent draws on the `q=7` graph. They touch
15 distinct checks and 112 distinct edge cells. For the GRS component this costs
210 field additions and 105 multiplications by small constants, followed by
authentication of the opened cells. These counts omit Merkle path work and
hashes, which the shared authentication layer must charge separately. Binary
and `F257` symbols have different bit widths.

## Integration boundary

Useful next work is to prove a proximity bound for a chosen code and produce
an evaluation-binding reduction. A full protocol also needs an ordered
transcript and an explicit zero-knowledge construction. Quantum security needs
a separate analysis of the commitment and challenge transformation. Every
current probability refers to a fixed committed word and the stated query
distribution.

The current evidence supports keeping the stronger component code for further
study. The binary baseline supplies a reproducible failure case, while the walk
experiment makes the iid sampler the default comparison.
