# RAMZK-01 mathematical scope

Checked: **2026-12-11**. The arguments below are ordinary mathematical proofs
and explicit protocol hypotheses. Python tests exercise their implementations
on finite cases. No Lean verification is claimed by this document.

## 1. Projective-plane graph certificate

Let q be a prime power and let F_q be a field of that order. A point of
PG(2,q) is a one-dimensional subspace of F_q^3. A line is the kernel of a
nonzero linear functional, identified up to nonzero scale. A point is
incident to a line when the functional vanishes on it.

There are n=q^2+q+1 points and n lines. Each point lies on q+1 lines, and
two distinct points determine exactly one line. Thus the point-line
incidence matrix M obeys, over the integers,

    M M^T = q I + J.

The all-ones vector has squared singular value q+n=(q+1)^2. Its orthogonal
complement has squared singular value q. The undirected bipartite adjacency
matrix A has blocks [0 M; M^T 0], so its eigenvalues are

    +(q+1), -(q+1), +sqrt(q), -sqrt(q).

The first two have multiplicity one; each of the others has multiplicity
n-1. A connected bipartite d-regular graph has both +d and -d as trivial
eigenvalues. Excluding these, sqrt(q) <= 2 sqrt(d-1), since d=q+1. This
certifies the Ramanujan eigenvalue condition for this graph.

The implemented q values are prime, so modular arithmetic implements F_q
directly. Extending to q=p^a needs an extension-field implementation.
Arithmetic modulo the integer p^a would create a different object.

The degree q+1 grows with graph size. A test that reads every edge at a
vertex therefore has increasing query cost. The real eigenvalue statement
concerns a real adjacency operator; reducing a matrix modulo a coding field
does not transport ordered real eigenvalue bounds into that field.

## 2. Binary cycle-code control

Let G be the connected bipartite incidence graph above. Put one bit on each
edge and impose even parity at every vertex. If B is its vertex-edge
incidence matrix over F_2, this defines the code ker(B).

For any connected graph, rank(B)=|V|-1. A spanning tree supplies |V|-1
independent columns, while summing all rows gives zero because each edge has
two endpoints. Hence

    dimension = |E| - |V| + 1.

A nonempty even-degree edge set contains a cycle. Every cycle supplies a
codeword. The minimum Hamming distance consequently equals the girth.
This graph has no two-edge cycles because it is simple. Bipartiteness
excludes odd cycles, and a four-cycle would put two distinct points on two
distinct common lines. Three noncollinear points and the lines joining them
give a six-cycle. Therefore

    minimum distance = 6,
    relative distance = 6 / ((q+1)(q^2+q+1)).

The relative distance tends to zero. Six flipped edges forming a cycle
produce a valid codeword. A local tester correctly accepts that word, even
though it differs from the all-zero word. Proximity must be measured from
the whole code.

If a word violates v of the |V| parity checks, one uniform vertex sample
rejects with exact probability v/|V|. With t independent samples, the miss
probability is (1-v/|V|)^t. This equality alone gives no lower bound in terms
of distance to the code. A path has a syndrome at its two endpoints, but its
distance to the cycle code is the length of a shortest path between those
endpoints. Using the length of a chosen long path would overstate that
distance.

## 3. Candidate local generalized Reed-Solomon constraints

The implementation assigns a field element to every edge. At a vertex,
enumerate its incident edges in the canonical graph order and label the
ports a_i=i for i=1,...,d. Over F_257 it imposes

    sum_i w_i = 0,
    sum_i a_i*w_i = 0.

The local parity-check matrix has columns (1,a_i)^T. Every two-column minor
has determinant a_j-a_i, which is nonzero because the labels are distinct
in the field. Its rank is two, so the local dimension is d-2. A word
supported on at most two positions must vanish. For any three positions,
the corresponding two by three matrix has a one-dimensional kernel; each
of its nonzero kernel vectors uses all three positions. The local minimum
distance is therefore exactly three.

This is a generalized Reed-Solomon code with parameters [d,d-2,3]. In
evaluation notation it consists of

    w_i = v_i*f(a_i),  degree(f) < d-2,
    v_i = 1 / product_{j != i}(a_i-a_j).

Lagrange interpolation gives sum_i v_i*a_i^r=0 for 0<=r<=d-2, which
establishes both parity equations for every such f. The evaluation map is
injective and has dimension d-2, so it equals the kernel above. The
multipliers v_i matter when comparing this construction with plain
Reed-Solomon evaluation vectors.

Global membership means satisfying both equations at every vertex. Linear
algebra determines the exact dimension and exhibits low-weight words for a
finite instance. Counting the two rows per vertex gives

    dimension >= max(0, |E| - 2|V|).

Every nonzero global word has an edge-support subgraph in which each active
vertex has degree at least three. Take an active left vertex with three
right neighbors. Each of those neighbors has two additional left
neighbors. All six are distinct, since a collision would create a
four-cycle. Hence there are at least seven active left vertices. The same
argument gives at least seven active right vertices, and summing their
degrees shows that the word has weight at least 21. This is a girth-based
distance bound. The q=2 candidate has dimension zero; the assertion about
its nonzero words holds vacuously.

A second bound follows from expander mixing. Let m=q^2+q+1, d=q+1,
lambda=sqrt(q), and let a,b count the active vertices on the two sides of
a word of weight W. Local distance three gives a,b<=W/3. Mixing bounds
the number of graph edges between those sets by

    E(L,R) <= d*a*b/m + lambda*sqrt(a*b).

The support lies in these edges. Substituting the bounds on a,b and
dividing by W>0 yields

    W >= 3*m*(3-sqrt(q))/d.

The implementation certifies excluded integer weights through squared
integer inequalities and combines this with the floor 21. These bounds
certify minimum distance; the tester needs its own analysis.

The desired proximity theorem would take the form

    Pr[local test rejects w] >= c * dist(w,C),

with normalized distance and a proved c for the chosen family. RAMZK-01
does not infer this theorem from the graph spectrum. Tiny-instance
enumeration, sampled corruption and sparse witness searches each have
explicit finite scopes. A useful general proof system additionally needs
evaluation binding, a way to prove computations through the encoding, and
the relevant protocol-composition theorem.

## 4. Exact integer lifting for ZetaProofs

Let D be an integer matrix, let H be a nonnegative integer, and suppose
every entry satisfies |D_ij| <= H. Let p_1,...,p_s be distinct primes and
let P be their product.

**Theorem.** If P>H and every entry of D vanishes modulo every p_i, then
D=0.

**Proof.** The primes are pairwise coprime, so P divides every entry. A
nonzero multiple of P has absolute value at least P, which exceeds H.
Every entry must therefore be zero.

The zero-certification threshold is P>H. Reconstructing an arbitrary signed
integer in [-H,H] uniquely needs P>2H, because two candidates can differ by
as much as 2H. These are distinct tasks.

For A of shape m by k, B of shape k by n, and C of shape m by n, the
entrywise residual D=AB-C satisfies

    H = k * A_max * B_max + C_max

when the verifier enforces |A_ij|<=A_max, |B_ij|<=B_max and
|C_ij|<=C_max. A prover-supplied bound has no force without authentication
or verification. Shape checks and canonical integer interpretation are part
of this statement.

## 5. Randomized matrix check

Fix D in F_p^(m by n) before drawing a uniform random vector r in F_p^n.
The verifier checks A(Br)=Cr, equivalently Dr=0. The kernel of the linear
map D has p^(n-rank(D)) elements, so

    Pr[Dr=0] = p^(-rank(D)).

For t independent repetitions this becomes p^(-t*rank(D)). The result
requires a field and uniform independent coordinates. A composite modulus
can have zero divisors and invalidate the rank argument. A deterministic
seed used for a reproducible benchmark does not supply an unpredictable
verifier challenge in a deployed protocol.

With independent vectors across primes and repetitions, the exact error
for a fixed integer D is

    product over p_i of p_i^(-t_i*rank(D mod p_i)).

A modulus dividing every entry of D contributes one. Multiplying the
single-prime rank-one bounds over every modulus would require D to remain
nonzero in every one of those fields.

## 6. Sharp universal prime-shard bound

Assume H>=1 and keep the distinct primes fixed. For each subset S of the
primes let r_S be their product, taking the empty product as 1. Define the
finite feasible set

    F_H = { S : r_S <= H }.

For prescribed nonnegative repetition counts t_i, define

    epsilon(H,p,t) = max over S in F_H of
                    product over p_i outside S of p_i^(-t_i).

**Theorem.** This is the exact worst-case acceptance probability among all
nonzero integer residual matrices whose entries have magnitude at most H,
under fixed matrices and fresh independent uniform challenges.

**Upper bound.** Let Z be the set of primes dividing every entry of a
nonzero residual. Choose a nonzero entry e. The product r_Z divides e, so
r_Z <= |e| <= H and Z belongs to F_H. At each prime outside Z, the residual
has rank at least one. Applying the formula in section 5 gives acceptance
probability at most the expression indexed by Z, and hence at most epsilon.

**Attainment.** Choose a maximizing subset S and a residual with one entry
equal to r_S and all other entries zero. It satisfies the bound. Its rank
modulo each prime in S is zero, and its rank modulo every other prime is
one. Its acceptance probability is exactly the indexed expression. Thus
the upper bound is attained.

Attainment is for the class of residuals with the stated bound. A narrower
application relation or additional entry restrictions can exclude this
witness; the upper bound continues to hold.

When all repetition counts equal t, define

    R_max = max { r : r divides P and r <= H }.

Then the exact worst-case error is (R_max/P)^t. Under P>H it is bounded by
both (H/P)^t and p_min^(-t). For H=0, the class contains no nonzero
residual and its false-acceptance bound is zero. When H>=P, the residual
with entry P is feasible and the worst-case error is one for every
allocation of repetitions.

The parameter search in this directory enumerates the feasible prime
subsets and bounded repetition allocations. Weighted operation counts are
inputs to that finite optimization. Its optimum applies to that candidate
set and cost model. The theorem itself is elementary; its novelty has not
been assessed.

The planner also checks three, four and five 16-bit primes at a 128-bit
algebraic target. Its common range is H=256*32767^2, obtained for square
128-dimensional products with |A_ij|,|B_ij|<=32767 and
|C_ij|<=128*32767^2. The cost weight 3*128^2 counts field
multiplications per prime-round. Input reductions and the costs of
authenticating values and proving ranges remain outside that weight.
The current native matrix-check API uses uniform repetition counts; mixed
allocations are planning results until that API accepts and validates them.

A separately validated portfolio uses the eleven largest primes at most
65521, each with one challenge. Its exact subset bound meets the 128-bit
target. The analogous ten-prime portfolio falls short.

There is a matching lower bound for the field-round cost model under this
range. All allowed primes are less than 2^16 and H>=65535^2. A rank-one
residual can equal the product of the two most-repeated active primes; it
lies within the range and makes those primes invisible. An allocation with
at most ten total rounds then leaves at most eight visible rounds. Their
combined denominator is strictly less than 2^(16*8), so its worst-case error
exceeds 2^-128. If the allocation has only one active prime, that prime can
be hidden entirely. Thus at least eleven rounds are necessary, and the
validated eleven-prime portfolio attains this lower bound. This proof
covers the specified residual class, 16-bit prime policy and scalar
field-round cost. More prime shards increase other work, including input
reduction and authentication.

## 7. Transcript and security boundaries

The statement must become fixed before each fresh challenge. In an
interactive implementation this requires public immutable matrices or
binding commitments, with authenticated access to the values used by the
verifier. Distinct transcript domains must bind dimensions, moduli,
repetition policy, range claims and the statement itself. A hash of a
benchmark receipt records provenance without establishing witness privacy.

Reading full public matrices permits the randomized verifier to use
matrix-vector products. Hiding or succinctly committing those matrices
requires an additional protocol whose work must enter the cost accounting.
These kernels supply neither a zero-knowledge simulator nor an extractor.
Post-quantum claims additionally require the chosen commitment assumptions
and a suitable quantum random-oracle analysis of any Fiat-Shamir transform.

The algebraic error budget in section 6 concerns the interactive matrix
check under its hypotheses. A complete argument must account separately
for commitment failure, statement binding, transcript generation and the
privacy mechanism.
