# HF-03: structured WHIR queries and additional Hecke generators

Date: 2026-12-11. HF-02 base: `a46e9c5430f8de0c3125f810eda297e6edbb10c7`.

## Results recorded before native timing

The exact reference establishes equality between dense and structured query representations. The additional Hecke generators expand the weight-192 operator algebra modulo three from dimension 11 to 15 and then 16.

Native timing and proof receipts will be added after the paired CI experiment completes. The experiment contract is preserved in [EXPERIMENT.md](EXPERIMENT.md).

## 1. Factor the query across time and state coordinates

Let the state dimension d be a power of two, let the trace have n transitions, and let T be the next power of two at least n+2. The padded witness has N=Td field words, in time-major order. WHIR lists MLE point coordinates from the most significant index bit to the least, so the point splits into a time prefix x and coordinate suffix y.

For a public schedule s_r and residual

\[
e_r=v_{r+1}-A_{s_r}v_r+b_rv_{r-1},
\]

the authenticated scalar is a^T sum_r rho^(r-1)e_r. Cache h_k=A_k^T a once for each distinct scheduled operator. Define

\[
P(x)=\sum_{r=1}^n\rho^{r-1}
\left(\chi_{r+1}(x)+b_r\chi_{r-1}(x)\right),
\qquad
C_k(x)=\sum_{r:s_r=k}\rho^{r-1}\chi_r(x).
\]

The multilinear extension of the residual covector is then

\[
\widetilde g(x,y)=P(x)\widetilde a(y)
-\sum_k C_k(x)\widetilde h_k(y).
\]

The boundary form has three sparse time positions:

\[
\widetilde g_B(x,y)=\chi_0(x)\widetilde\beta_0(y)
+\chi_1(x)\widetilde\beta_1(y)
+\chi_{n+1}(x)\widetilde\beta_{\rm end}(y).
\]

Computing all time equality weights takes O(T) work and storage. The residual query then takes O(n+Kd), following the shared O(Kd^2) cached-adjoint setup. The boundary query uses O(d+log T) work. Every formula accepts rho=0 and Boolean evaluation coordinates without division.

The native proof suite uses actual first-order words with every b_r=0. Nonzero b values appear in correctness tests for the more general checker. Padding carries zero query weight and remains outside the constrained trace relation.

## 2. Fair comparison and binding

The registered proof suite has 27 statements: three operator families at d=2,8,16 and n=16,128,1024. Each statement produces one dense proof and one structured proof. Both use the same public statement and witness. The shared commitment and transcript prefix produce matching outer challenges; distinct form tags bind the chosen representation before WHIR's internal batching.

The public statement fixes the operator table and schedule, b coefficients, initial values, and terminal value. The verifier draws the temporal, projection, and boundary challenges after commitment, reconstructs both forms itself, and checks the prescribed targets. The structured descriptor encodes its dimensions, challenges, cached adjoints, schedule, and b coefficients. Its boundary descriptor encodes the dimensions, terminal position, and boundary weights.

The generic commuting and noncommuting families receive the same time-coordinate factorization. The matrix alphabet has K=2 in these proofs. The separate T5/T7 calculation does not change the registered proof schedules.

Representation tags change the proof transcript after the outer challenges. Differences in Merkle hints and resulting proof bytes must be reported as measured transcript effects. Complete payload sizes include both argument bytes and hints.

The native prover still reads the trace and fills witness-sized work buffers. The structured verifier improvement applies to form construction, encoding, and deferred linear-form evaluation. The public statement and schedule retain their own processing cost.

Repeated full-verifier timing starts from parsed public data and a reused backend configuration. It includes fresh public-instance transcript binding and the native protocol checks. JSON parsing, configuration derivation, and the extra diagnostic encoding pass lie outside that timing.

## 3. Exact query checks and storage

The Python tests compare the new formulas with covectors produced by the immutable HF-02 implementation. They include 2,304 arbitrary-point form comparisons, a full small-field cube, and recovery of each coefficient at Boolean points. Additional checks cover zero-weight padding, rho=0, nonzero b, and the state dimension one edge case.

The deterministic query receipt adds 216 comparisons on the actual registered operator families. It checks the generated witnesses against their scheduled matrix actions and confirms identical resource ledgers across families at each shape.

At d=16,n=1024, N=32768. The two dense forms store 65,536 extension-field elements. The structured form data stores 97 challenge and adjoint elements. The residual evaluator also uses a time workspace of 2,048 extension elements, plus its small operator accumulator. The structured descriptor retains public schedule and b entries. These counts describe application form data; upstream proof state and allocator overhead are separate.

For the Python reference, both final MLEs together use 65,534 scalar multiplications in the dense route and 7,295 in the structured route at that shape. These are reference operation counts. Native timings and serialization measurements supply the implementation comparison.

## 4. Extending the characteristic-three algebra

Use the integral triangular basis

\[
F_j=\Delta^j E_4^{3(d-j)},\qquad 1\le j\le d.
\]

The new calculation derives T2,T3,T5,T7 over the integers and checks 1,840 distinct Fourier-coefficient identities across weights 24,48,96,192. Of these, 480 lie beyond the extraction pivots. The added T5/T7 operators account for 920 identities. Reducing the shared integer fixtures into three fields gives 12 module profiles.

Over F3:

| State dimension | Algebra generated by T2,T3 | Add T5 | Add T7 |
|---:|---:|---:|---:|
| 2 | 2 | 2 | 2 |
| 4 | 4 | 4 | 4 |
| 8 | 8 | 8 | 8 |
| 16 | 11 | 15 | 16 |

Over F65537 and Goldilocks, every displayed generator set has dimension d. All six pairs of integer operators commute exactly at each tested weight.

The critical ranks have two independent checks. Incremental closure agrees with bulk Gaussian elimination on monomial boxes of sizes 18, 108, and 324 for the respective generator sets. Verified annihilating polynomials bound the monomial ranges.

### Presentation of the 11-dimensional algebra

On the weight-192 module modulo three, x=T2 and y=T3 satisfy

\[
x^6=0,\qquad y^3=0,\qquad xy^2=0,\qquad x^4y=0.
\]

The eleven surviving monomials are independent. Thus the selected finite matrix algebra has the presentation

\[
\mathbb F_3[x,y]/(x^6,y^3,xy^2,x^4y).
\]

The independent monomials are 1,x,...,x^5; y,xy,x^2y,x^3y; and y^2. These relations explain the dimension recorded in HF-02 for its selected two-generator algebra.

### Explicit witnesses for the added directions

Let f5=F5+F8+2F11. Every operator in the old T2,T3 algebra sends f5 to a form with first Fourier coefficient zero, while T5(f5) has first coefficient one.

Likewise, f7=F7+2F10 has first coefficient zero after every action in the T2,T3,T5 algebra, while T7(f7) has first coefficient one. The receipt verifies these equalities against every old basis operator.

The state space has dimension 16 throughout. The new generators recover all five operator directions absent from the selected 11-dimensional algebra. The calculation concerns the displayed finite generator sets.

## 5. Sparsity remains visible

At d=16 modulo three:

| Operator | Nonzero matrix entries, out of 256 | Matrix rank |
|---|---:|---:|
| T2 | 19 | 12 |
| T3 | 5 | 5 |
| T5 | 24 | 12 |
| T7 | 35 | 16 |

The reduced basis satisfies E4=1, and T3 performs coefficient decimation:

\[
T_3(\Delta^j)=
\begin{cases}
\Delta^{j/3},&3\mid j,\\
0,&3\nmid j.
\end{cases}
\]

The matrix rule is checked directly. Over F65537 and Goldilocks, the corresponding nonzero counts are 200, 221, 238, and 245, and all four matrices have rank 16.

This sparsity motivates a separate comparison with generic sparse operators over the same field and proof backend. The current Goldilocks WHIR measurements use their own operator matrices and field arithmetic.

## 6. Security and interpretation

The structured form changes how the verifier represents a linear functional. The prescribed residual and boundary claims agree with the dense route. The fixed-trace algebraic soundness bound from HF-02 therefore carries over under correct joint PCS authentication and independent challenges.

The adapter uses WHIR Standard mode and the pinned cubic-extension challenge configuration. Recursive accumulation and zero knowledge remain future work. A complete Fiat-Shamir quantum-security reduction is a separate proof obligation from the backend's configured 128-bit target.

For any further Hecke-specific compression, the useful rank must be tied to the operators used in the actual query. The linear span of the public operator table, optionally augmented with the identity, differs from the algebra generated by all products. Generic commuting families remain eligible for the same basis reduction.

## Sources

1. William Stein, [Modular Forms of Level 1](https://www.wstein.org/books/modform/modform/level_one.html), the integral basis and Hecke coefficient formula.
2. [Pinned WHIR source](https://github.com/worldfnd/whir/tree/6f8c499e64d004a9cff98f25e904939f96842780), the LinearForm API, transcript encoding, and deferred MLE check.
3. [HF-02 source and measurements](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/a46e9c5430f8de0c3125f810eda297e6edbb10c7/research/heckefolds/hf02), the matched dense baseline and authenticated trace relation.
