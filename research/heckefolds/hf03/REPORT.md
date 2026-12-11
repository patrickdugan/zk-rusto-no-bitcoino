# HF-03: structured WHIR queries and additional Hecke generators

Date: 2026-12-11. HF-02 base: `a46e9c5430f8de0c3125f810eda297e6edbb10c7`.

## Result

**Status: `STRUCTURED_QUERY_VERIFIER_GAIN_MEASURED`.**

The native run accepted all 54 proof arms and rejected all 378 negative cases. Public-only replay accepted the same 54 saved proofs. The paired benchmark preserves 1,674 measured verifier calls across 27 shared statements.

At state dimension 16 and 1,024 transitions, the Hecke median full-verifier time fell from 6.218958 ms to 1.461182 ms, a 4.2561x ratio. The matching generic commuting and noncommuting cases gave 4.2899x and 4.2843x. Every operator family receives the same structured query representation.

The additional Hecke generators expand the weight-192 operator algebra modulo three from dimension 11 to 15 and then 16. The exact presentation and explicit escape witnesses are recorded below.

Measured source: `245ec84645ee7f9a6488e3f44c71ba1cf92dd4d3`. [Successful native run](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48681490555). The exact Actions ZIP is preserved as `hf03-whir-recorded.zip`; `recorded_run.json` pins its provenance and digest. [EXPERIMENT.md](EXPERIMENT.md) fixes the comparison and timing scope.

## Measured CPU performance

The runner used Rust 1.100.1, LLVM 23.1.5, Ubuntu 26.04.1, x86-64, and one Rayon thread. Each arm received two warmups and 31 measured verifier repetitions, with the first arm alternating between pairs. All rows below are medians in milliseconds.

| State dimension | Transitions | Dense Hecke verifier | Structured Hecke verifier | Ratio of medians |
|---:|---:|---:|---:|---:|
| 2 | 16 | 0.398605 | 0.392223 | 1.0163x |
| 2 | 128 | 0.680883 | 0.621151 | 1.0962x |
| 2 | 1,024 | 1.604590 | 1.112239 | 1.4427x |
| 8 | 16 | 0.621692 | 0.584332 | 1.0639x |
| 8 | 128 | 1.164488 | 0.859287 | 1.3552x |
| 8 | 1,024 | 3.668528 | 1.334435 | 2.7491x |
| 16 | 16 | 0.801900 | 0.727460 | 1.1023x |
| 16 | 128 | 1.630299 | 1.012453 | 1.6102x |
| 16 | 1,024 | 6.218958 | 1.461182 | 4.2561x |

Across all 27 cases, ratios of full-verifier medians range from 1.0163x to 4.2899x. The smallest Hecke case has a paired 10th-to-90th percentile ratio of 0.9429x to 1.0874x. Its small median gain sits alongside individual samples favoring either arm. The largest Hecke case has a paired range of 4.0094x to 4.3171x over those percentiles.

At d=2,n=16, the structured deferred MLE itself takes 27-30% longer across the families. In the Hecke case, it rises from 2.806 to 3.647 microseconds. The full verifier at this shape stays near parity because that component is small relative to the complete check.

These are descriptive samples from repeated verification of fixed proof bytes on one runner. Cross-machine performance and independently sampled proof workloads require additional runs.

### Where the largest-case time changes

| Timed stage, d=16 and n=1024 | Dense median, ms | Structured median, ms |
|---|---:|---:|
| Query construction | 1.448648 | 0.052599 |
| Native protocol, including its descriptor encoding | 3.398253 | 1.213509 |
| Deferred MLE check | 1.310400 | 0.143077 |
| Full verifier | 6.218958 | 1.461182 |

Each stage has its own median. The full clock includes fresh public-instance transcript binding, query construction, native verification, deferred evaluation, and EOF checks. It starts from parsed public data and a reused configuration. JSON parsing, configuration derivation, and the extra diagnostic encoding pass are outside the clock.

The separate diagnostic encoding median was 0.372597 ms for dense forms and 0.006362 ms for structured forms. The real encoding used by WHIR is already included in the native protocol stage.

### Encoded query data and transmitted proof data

| Largest Hecke case | Dense | Structured |
|---|---:|---:|
| Encoded linear forms | 1,572,922 B | 18,916 B |
| Argument string | 1,280 B | 1,280 B |
| Proof hints | 154,224 B | 154,064 B |
| Complete proof payload | 155,504 B | 155,344 B |
| Prover backend hash count | 66,553 | 66,553 |

Encoded query data is reconstructed locally and hashed into the transcript. The 83.153x reduction in that data accompanies a 160-byte difference in the transmitted proof for this pair. Across the suite, proof-size differences go in both directions as representation-dependent transcript challenges change the opening queries. Both proof parts are preserved for every arm.

Structured proof payloads are smaller in 14 pairs, equal in two, and larger in 11. Relative changes range from -1.532% to +0.996%. Each pair has the same argument-string length; the differences occur in hints.

The raw unpadded trace in this largest Hecke case occupies 131,328 bytes as base-field words. All tested complete proof payloads remain larger than their corresponding raw traces. The improvement measured here is verifier work.

Proving was timed once per arm, with dense generated first. For this Hecke case the observed totals were 42.276662 ms and 35.705447 ms. The full suite includes a structured prover observation slower than its dense counterpart. Those single observations have a different scope from the interleaved verifier measurements.

That observed regression is the generic noncommuting d=2,n=1024 case: 5.607013 ms for dense and 7.339017 ms for structured. The other 26 single observations favor structured.

The artifact validator regenerates all 27 requests, reconstructs every public-statement encoding, checks all 108 proof-part lengths and hashes, and recomputes timing distributions from the raw paired samples. Native saved-proof replay is a separate CI gate.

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
