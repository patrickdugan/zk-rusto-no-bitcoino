# HF-05 schedule audit

This audit establishes that the four compact arithmetic schedules evaluate the
same two multilinear forms. It derives their public interpolation structure
and states the conditions under which an exact circuit cost can select a
schedule. The preserved HF-05 native run confirms the boundary cost formulas
for all 109 registered requests. The experiment report gives the complete
crossover results.

The frozen implementation under review is HF-04 at
[`3feb6e169a5d3d75642662e254ad9e8b30d4a442`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/3feb6e169a5d3d75642662e254ad9e8b30d4a442/research/heckefolds/hf04).
Its [query lowering](../hf04/circuit_adapter/src/query.rs),
[field gadgets](../hf04/circuit_adapter/src/field.rs), and
[independent integer oracle](../hf04/reference.py) specify the arithmetic used
here. The [compiler audit](../hf04/FIELD_AUDIT.md) and
[transcript audit](../hf04/TRANSCRIPT_AUDIT.md) describe the gate and byte
conventions inherited by HF-05.

## Field, indexing and statement

Work in the commutative field

\[
E=\mathbf F_p[u]/(u^3-2),\qquad p=2^{64}-2^{32}+1.
\]

Let \(d\) be a power of two and let \(n\geq1\) be the transition count.
Set \(T=\operatorname{nextpow2}(n+2)\), \(N=Td\), and
\(\ell=\log_2T\). A flattened coordinate has index \(td+j\). The
multilinear point is \((x,y)\), with the \(\ell\) time coordinates first;
both index components use their most significant bit first. Write

\[
\chi_t(x)=\prod_{i=0}^{\ell-1}
 \begin{cases}x_i&\text{if bit }i\text{ of }t\text{ is }1,\\
 1-x_i&\text{if that bit is }0.
 \end{cases}
\]

The same convention defines \(\chi_j(y)\). For \(d=1\), the coordinate
point is empty and its sole basis value is one.

The recurrence uses public matrices \(A_k\), an ordered schedule
\(\sigma_1,\ldots,\sigma_n\), and public scalars \(b_r\). With dynamic
projection \(a\in E^d\), the shared adjoints are
\(h_k=A_k^{\mathsf T}a\). The transpose follows directly from
\(a^{\mathsf T}A_kv=h_k^{\mathsf T}v\). Active matrix indices are sorted
and remapped exactly as in HF-03.

## Residual equivalence

The dense construction accumulates

\[
g_{t,j}=\sum_{r=1}^n\rho^{r-1}
\left(\delta_{t,r+1}a_j+b_r\delta_{t,r-1}a_j
       -\delta_{t,r}h_{\sigma_r,j}\right).
\]

Zero coefficients fill the padded rows. Its multilinear extension is
\(\sum_{t,j}g_{t,j}\chi_t(x)\chi_j(y)\). Substitution and rearrangement of
the finite sums give

\[
\widetilde g(x,y)=P(x)\widetilde a(y)
 -\sum_k C_k(x)\widetilde h_k(y),
\]

where

\[
P(x)=\sum_{r=1}^n\rho^{r-1}
   \bigl(\chi_{r+1}(x)+b_r\chi_{r-1}(x)\bigr),\qquad
C_k(x)=\sum_{r:\sigma_r=k}\rho^{r-1}\chi_r(x).
\]

These are polynomial identities over \(E\). They hold for every cubic
evaluation point, including points away from the Boolean cube. General
\(b_r\) remain inside the sums throughout the argument. Setting \(\rho=0\)
leaves the \(r=1\) term because its power is \(\rho^0=1\); neither
evaluation schedule divides by \(\rho\). The matrix schedule stays ordered,
so the argument also covers noncommuting matrices.

The tensor implementation computes the needed time basis through a prefix
tree. Inductively, a weight at depth \(i\) is the product of the first
\(i\) selected factors. Extending it by \(1-x_i\) or \(x_i\) gives the
corresponding child. Removing subtrees whose row interval starts at or beyond
\(n+2\) retains every row used in \(P\) and \(C_k\).

The independent audit evaluates the scalar sums by reverse Horner recurrence.
For example, starting with zero and processing \(r=n,\ldots,1\), the update
\(P\leftarrow\rho P+\chi_{r+1}+b_r\chi_{r-1}\) yields the same \(P\).
This gives a different evaluation order from the circuit's forward power loop.

## Boundary equivalence and its live tree

For the three dynamic boundary vectors, define
\(s_0(y)=\widetilde\beta_0(y)\),
\(s_1(y)=\widetilde\beta_1(y)\), and
\(s_e(y)=\widetilde\beta_{\rm end}(y)\), where \(e=n+1\). The dense
boundary table has these vectors at rows \(0,1,e\), giving

\[
\widetilde B(x,y)=\chi_0(x)s_0(y)+\chi_1(x)s_1(y)+\chi_e(x)s_e(y).
\]

A recursive interpolation node returns
\(I(L,R,z)=L+(R-L)z\). Induction on the remaining bits shows that this is
the multilinear extension of the concatenated child tables. An empty subtree
has value zero, which permits its omission by public support. Applying the
induction to the boundary table proves equivalence with the separate equality
products above. Dynamic values that happen to be zero still occupy their
declared rows.

Because \(T\) is the least power of two greater than \(e\), row \(e\)
has leading bit one. Rows zero and one share every time prefix through depth
\(\ell-1\), while row \(e\) lies in the other root child. The live time
tree therefore has two nodes at each internal depth below its root. Let
\(H=\operatorname{popcount}(e)\). Its exact structural counts are:

| Quantity | Count |
|---|---:|
| Live time interpolation nodes | \(2\ell-1\) |
| Nodes with two live children | \(2\) |
| Nodes with only a left child | \(2\ell-H-2\) |
| Nodes with only a right child | \(H-1\) |
| Coordinate interpolation nodes across the three vectors | \(3(d-1)\) |

HF-05's sparse candidate forms the frozen dense boundary table and invokes the
same recursive interpolation helper. Its Boolean lowering traverses this live
tree after known-zero subtrees fold away. The temporary table still occupies
\(N\) extension slots on the host. The recorded circuit costs do not measure
that allocation.

The equality-product schedule computes each \(\chi_t\) separately. Its first
multiplication by one folds to a wire alias. The remaining path products and
the three products with \(s_t\) total \(3\ell\) dynamic extension products.
It also computes \(3\ell-H-1\) complements \(1-x_i\), because the frozen
helper recomputes them on each row path. The live interpolation tree uses
\(2\ell-1\) time products, saving \(\ell+1\) such products before the
other arithmetic and Boolean lowering are charged.

To expose those other operations, let \(A,S,M,G,Q\) denote the costs of a
generic extension addition, subtraction, multiplication, negation, and
\(1-z\), respectively. Each symbol may be a pair of nonfree and free counts.
The common coordinate term is \(D=3(d-1)(A+S+M)\). For the inherited
interpolation and equality helpers, their structural decompositions are

\[
\begin{aligned}
C_{\rm sparse}&=D+(2\ell-1)M+2S+(2\ell-H)A
                       +(2\ell-H-2)G,\\
C_{\rm equality}&=D+3\ell M+(3\ell-H-1)Q+2A.
\end{aligned}
\]

These formulas explain why the boundary difference depends on the public time
shape. The compiler supplies the gadget costs. They must retain any wire
aliases and the fresh output copies described below.

### Exact prediction from the frozen HF-04 ledger

The 64 published boundary stages in
[HF-04's circuit summary](../hf04/circuit_summary.json) determine the five
operation costs in these equations uniquely. Treating \((A,S,M,G,Q)\) as
unknowns produces a matrix of rank five. Independent rows come from the dense
and structured stages of `fixture-general-b-d2-n3` and
`fixture-high-limbs-d1-n1`, followed by the dense stage of
`fixture-rho-zero-d2-n2`. Solving those equations gives:

| Generic extension operation | Nonfree gates | Free gates |
|---|---:|---:|
| \(A\): addition | 579 | 1,824 |
| \(S\): subtraction | 570 | 2,010 |
| \(M\): multiplication | 55,325 | 116,504 |
| \(G\): negation | 567 | 1,434 |
| \(Q\): one minus a dynamic value | 566 | 1,433 |

These pairs are reconstructed from the frozen component measurements. The
source measurements use HF-04 commit
[`dcd6606426675985fd5faeedbf8a4d298049cadc`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/dcd6606426675985fd5faeedbf8a4d298049cadc/research/heckefolds/hf04),
as recorded by the summary's `source_commit`. The costs include the component
wrapper's output copies. The local test reconstructs the pairs by rational
row reduction and verifies the two structural formulas against every one of
the 64 stages, including the equations beyond the five independent rows.

Subtracting the sparse formula from the equality-product formula yields

\[
\begin{aligned}
\Delta_{\rm nonfree}(n)&=54731\ell+580H+55911,\\
\Delta_{\rm free}(n)&=114287\ell+1825H+117567.
\end{aligned}
\]

Dimension cancels because both schedules use the same coordinate interpolation.
For \(n\geq1\), one has \(\ell\geq2\) and \(H\geq1\), giving lower
bounds of 165,953 nonfree gates and 347,966 free gates. Thus the frozen boundary
lowering always favors sparse interpolation. HF-04's gadgets and the proven
live-tree structure gave this prediction before the HF-05 results were read.
The public helper `boundary_gate_delta(n)` exports the formula for the receipt
checks. Enumeration of all four candidates detects lowering drift.

### Confirmation in the preserved HF-05 run

The measured native source is
[`89e80585cb5f153a229a88f1811b21deb45a9327`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/89e80585cb5f153a229a88f1811b21deb45a9327/research/heckefolds/hf05),
from [CI run 48700481978](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48700481978).
The preserved [run metadata](recorded_run.json) binds the archive
`hf05-circuits-recorded.zip` to SHA-256
`a735fc92176b3d1bc947c51544a3ea3dc7d09566e8e80420cb75473319c1a28d`.
An independent read of that archive checked its byte length and digest, then
compared every boundary stage with `boundary_gate_costs(n, d)`.

| Archive check | Matched |
|---|---:|
| Registered requests | 109 |
| Query boundary stages, across six arms per request | 654 |
| Public-plan boundary stages, across four candidates per request | 436 |
| Equality/sparse cost differences, across the baseline and two compact pairs | 327 |
| Requests with actual Boolean execution | 31 |
| Executed query arms with matching Counter and execution counts | 186 |

Every complete boundary stage matches the formula in both gate classes. The
measured nonfree differences range from 165,953 to 659,112; corresponding free
differences range from 347,966 to 1,378,374. Each selected candidate uses sparse
boundary interpolation. The residual selector chooses `compact_dense_sparse`
for 22 requests and `compact_tensor_sparse` for 87, and the public-only plans
make the same choices.

The polynomial argument establishes functional equivalence for arbitrary
cubic inputs. The live-tree proof describes every admissible public time shape
under the frozen lowering. These archived measurements confirm the resulting
cost model on the registered requests, with actual Boolean execution covering
the 31 bounded cases.

## Residual operation sharing

In the dense construction, each \(\rho^{r-1}a_j\) is computed once and
reused for its next-row coefficient and its \(b_r\) contribution. Every
coordinate shares the same power of \(\rho\). The final unused power is
omitted. At \(r=1\), multiplying by the initial constant one folds away.
The public choices \(b_r=0\) and \(b_r=1\) respectively remove the prior
contribution and reuse its projected term.

The tensor schedule shares the time basis across all coordinates and operators.
At depth \(i\), it retains
\(\lceil(n+2)/2^{\ell-i}\rceil\) weights. Once the two root products by
one have folded, the count of prefix products is

\[
\sum_{j=0}^{\ell-2}\left\lceil\frac{n+2}{2^j}\right\rceil
=2n+\ell-\operatorname{popcount}(n+1).
\]

This follows from
\(\lceil m/2^j\rceil=\lfloor(m-1)/2^j\rfloor+1\) and the binary digit
sum identity for the floors. The tensor schedule evaluates each active
adjoint once at the coordinate point and accumulates the corresponding
temporal weights before its final product.

Extension-operation counts alone do not specify Boolean costs. Public matrix
zeros can make adjoints constant. An identity matrix can expose projection
aliases, and a repeated column can expose aliases between adjoint entries.
The base multiplier has a separate square path for identical wires. Its
constant-multiplication path also depends on the public scalar's bit pattern.
All of these effects belong in the exact count.

## Whole-candidate cost and transcript

The registered compact candidates combine the following choices:

| Candidate | Residual arithmetic | Boundary arithmetic | Claims encoding |
|---|---|---|---|
| `compact_dense_sparse` | Dense construction and interpolation | Pruned interpolation | HF-03 structured |
| `compact_dense_tensor` | Dense construction and interpolation | Separate equality products | HF-03 structured |
| `compact_tensor_sparse` | Time basis and tensor expression | Pruned interpolation | HF-03 structured |
| `compact_tensor_tensor` | Time basis and tensor expression | Separate equality products | HF-03 structured |

Each full candidate includes canonicality checks for the same dynamic field
inputs, construction of the same active adjoints, and the same weighted
endpoint target. The compact Claims encoder uses the same rho, projection,
adjoints, public schedule, public recurrence scalars and boundary inputs. The
two Claims evaluations remain zero and the endpoint target. Dense temporary
coefficients are internal to the chosen arithmetic schedule.

Consequently, every compact candidate must emit exactly the same Claims bytes
and raw 120-byte squeeze for a fixed request. No strategy tag enters the
transcript. Encoding comparison requires the full byte string as well as its
length and digest. The common encoding also makes incoming cursor changes a
shared cost change across the compact candidates.

The fair component score includes these stages:

\[
C=C_{\rm canonicality}+C_{\rm adjoints}+C_{\rm endpoint}
  +C_{\rm construction}+C_{\rm residual}+C_{\rm boundary}+C_{\rm Claims}.
\]

`fixture_output_checks` compares the result with a known fixture and is
excluded. Its free-gate count can depend on the expected output's bit pattern.
Each candidate receives its own Counter, and selection orders the complete
component scores by nonfree count, then free count, then the stable candidate
order shown above. A candidate with identical arithmetic and fewer hash
permutations would require a different encoding experiment; all four candidates
here retain the same compact frame.

HF-05's candidate implementations do not reuse the tensor residual's time
weights in the boundary evaluator. This makes the displayed stage split
unambiguous. Reusing \(\chi_0,\chi_1,\chi_e\) from that residual would save
boundary work in a further candidate. Such sharing would require comparison
of the resulting complete build, because a boundary stage alone would then
omit work paid by the residual stage.

Component template caching saves host compilation work. Every template call
still contributes its complete emitted gate count. It supplies no implicit
common-subexpression elimination. The inherited component wrapper emits fresh
XOR-with-zero copies for every child output so the metadata pass, Counter and
execution agree on constants and aliases. Those copies count as free gates.
The measurement remains an emitted-gate count before liveness pruning.

## Selector independence

The circuit receives rho, projection, boundary vectors, the full point, and
the retained sponge state as dynamic wires. Public dimensions determine their
positions and lengths. The cost pass uses these wire positions without reading
their fixture values. A public constant or a wire identity can drive folding;
two independently supplied inputs with equal numerical values retain distinct
wires.

Selection may therefore depend on public dimensions, matrix entries, schedule,
recurrence coefficients and compiler conventions. Given those data, changing
rho or another dynamic value must preserve every component-stage cost and the
selected candidate. Native preparation can reject a stale oracle or a
noncanonical challenge before building a circuit. That input-validation result
does not belong in the schedule score.

The exact full-build Counter is also needed when public alias structure changes.
Public matrices with equal entries can create wire relationships that random
matrices do not exercise. Numerical challenge coincidences provide a distinct
test: they must leave the compile-time graph unchanged.

## Local checks and crossover study

Run the independent algebra checks from the repository root:

```sh
python -m unittest research.heckefolds.hf05.test_schedule_algebra -v
```

The local run passed nine tests. They cover 168 combinations of arbitrary
cubic points, general recurrence scalars and rho values including zero, one
and high limbs. A further 52 Boolean points traverse complete small cubes,
including padding. Public identity and zero matrices exercise degenerate
adjoints. Separate checks compare prefix weights with direct equality products
and confirm the tree formulas for every transition count from 1 through 4,096.
The sparse reference retains its structural trace when all supplied boundary
values are numerically zero. The ledger check reconstructs the five gadget
cost pairs and reproduces all 64 frozen boundary stage counts. These tests
establish algebra, tree structure and the HF-04-derived boundary prediction;
the preserved HF-05 run supplies the compiled counts and bounded execution
evidence described above.

A crossover study should vary small dimensions and transition counts around
power-of-two padding boundaries. Active operator count, public matrix aliases
and nonzero recurrence scalars each change residual costs. Existing HF-04 shapes
provide fixed comparison points. The selected result should be reported beside
every candidate's complete cost, with arithmetic and transcript stages exposed
so the source of a crossover can be read directly.

The [registered request generator](prepare_requests.py) includes 67 additional
Hecke shapes, the 32 frozen HF-04 requests, six synthetic public statements, and
four dynamic twins. The synthetic statements exercise zero matrices, identity
matrices, repeated columns and duplicate active operators. Their six-transition
case uses \(b=(0,1,2,123456789,p-1,195660)\), covering constant multiplication
paths beyond zero, one and negation. Dense repeated columns compute equal
functions through fresh arithmetic outputs. The duplicate identity operators
expose projection-wire aliases directly.

For dynamic-value independence, the twins reuse identical public statements
while changing rho, projection, boundary inputs, point and retained state. The
four new rho values are zero, one, an arbitrary cubic value, and
\((p-1,p-1,p-1)\). Recomputed expected outputs permit actual execution of each
twin. Tests at an empty coordinate point, at padded Boolean rows, and with all
high cubic limbs cover the representation edges. A fixed compiled circuit
should also be executed with a noncanonical limb to check that its validity
output rejects it.
