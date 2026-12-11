# HF-02: authenticated linear queries for Hecke traces

Date: 2026-12-11. HF-01 base: `208c9ceec742af043fb05525a2b72b6fd40d14fd`.

The measured backend snapshot was produced at `04688a454af15cb76035f82ad32252224ffdf319`, using upstream WHIR revision `6f8c499e64d004a9cff98f25e904939f96842780`. The saved proof bytes remain in the repository and are replayed by the current verifier.

## Result

HF-02 turns the recurrence check into two authenticated linear claims over one committed trace. The CPU run accepted all 12 honest proofs and rejected all 72 negative cases. Its artifact contains the complete proof payloads and the public statements needed for replay.

Every registered operator family uses the same two claims. Hecke operators, a generic commuting family, and a noncommuting family obtain comparable proof sizes. At each matched trace shape, the transcript-byte count and prover hash count are identical across the families. The measured result establishes the authenticated interface. An improvement specific to Hecke structure remains an open research objective.

The status is **`AUTHENTICATED_LINEAR_QUERIES_VERIFIED`**. WHIR runs in Standard mode. Zero knowledge and recursive accumulation are outside this implementation. Configuring the backend for 128 bits does not supply a security theorem for the complete Fiat-Shamir wrapper.

## 1. A precise mixed-operator statement

Let A_r be public matrices over the Goldilocks prime field, with

\[
p=18446744069414584321.
\]

The general checker supports

\[
e_r=v_{r+1}-A_rv_r+b_rv_{r-1},\qquad r=1,\ldots,n.
\]

The registered mixed-prime Hecke words set every b_r to zero. Their trace starts with an anchored dummy v_0=0; v_1 is the word's input. Each subsequent state is the image under the next scheduled generator. This implements the actual ordered operator product.

The second-order identity from HF-01 uses the same prime throughout a prime-power orbit. Switching primes while subtracting p_r^(k-1)v_(r-1) defines a different recurrence. A test preserves this distinction by checking that the switched recurrence changes the terminal value.

The committed object includes a specified interior trace. An endpoint-only statement permits the public operator word to be compiled and applied directly. That cheaper statement is a separate baseline from checking the contents of a particular committed trace.

## 2. The adjoint gives one residual query

After commitment, draw an independent temporal challenge rho and a full projection vector a. The check is

\[
a^\top R(\rho)=0,\qquad R(X)=\sum_{r=1}^{n}X^{r-1}e_r.
\]

Flatten v_0,...,v_(n+1) into one coefficient vector. The block of covector weights attached to v_t is

\[
g_t=
\mathbf1_{2\le t\le n+1}\rho^{t-2}a
-\mathbf1_{1\le t\le n}\rho^{t-1}A_t^\top a
+\mathbf1_{0\le t\le n-1}\rho^t b_{t+1}a.
\]

Each term is evaluated only within its indicated range. There are no negative powers at the boundaries. Direct expansion gives

\[
\langle g,v\rangle=a^\top R(\rho).
\]

This identity works for arbitrary public matrices. The generic comparator therefore receives exactly the same one-covector residual claim as the Hecke route. A second covector binds the public values of v_0, v_1, and v_(n+1): concatenate their coordinate errors into B, draw independent beta, and require beta^T B=0.

The Python reference checks 324 arbitrary-error cases in its unit suite, including challenge zero, and the receipt checks another 48 identities using the registered operator families. Twelve boundary identities are recorded separately.

### Caching the adjoints

If the schedule uses K distinct public operators, each A_k^T a can be computed once and cached. Dense operator-adjoint work is then Kd^2 scalar multiplications, followed by O(nd) covector construction. The registered alphabet has K=2. Every family receives this optimization.

An algebra representation A_r=sum_j c_(r,j)B_j gives another construction through cached B_j^T a. Its benefit depends on the basis dimension, coefficient processing, and the cost of accessing the resulting query. It leaves the number of PCS claims unchanged in this experiment.

## 3. What the WHIR adapter verifies

The adapter uses the upstream Rust library's supported linear-form API. Its configuration is:

| Setting | Value |
|---|---|
| Witness field | Goldilocks |
| Outer challenge field | Cubic Goldilocks extension |
| Mode | Standard |
| Decoding regime | Johnson |
| Configured backend target | 128 bits per checked step |
| Proof of work | 0 bits |
| Hash implementation | BLAKE3 |
| Folding settings | [2,2] |
| Initial log inverse rate | 1 |
| Rate schedule | Stepping |
| Application linear claims | 2 |

The transcript binds the backend configuration, a session identifier, and a canonical serialization of the public statement. That statement includes the operator table and ordered schedule, b coefficients, initial values, and terminal value. Dimensions and padding length are derived from those fields.

The prover commits before the wrapper draws rho, the d projection coordinates, and the 3d boundary coordinates. All these draws use the full cubic extension. The verifier reconstructs both covectors itself and supplies the targets: zero for the residual, and the weighted public boundary value for the anchor.

The verifier then calls the upstream deferred linear-form check and requires complete consumption of both transcript bytes and hints. It receives a `PublicData` value containing no witness. The standalone replay mode accepts a request with the witness omitted.

The proof producer authenticates the actual evaluations of both forms. This lets a negative test produce a legitimate opening of an invalid trace's nonzero residual. The wrapper rejects that proof because its required residual target is zero.

The coefficient vector is padded to a power of two. Query weights are zero on the padding. The defined relation treats those coefficients as unused witness coordinates; the honest generator sets them to zero.

Dense covectors still require linear processing. At N=2048, their encoded representation occupies 98,362 bytes, which the verifier reconstructs and processes. Those bytes are distinct from the transmitted proof payload. The reported verification timing includes query construction, transcript processing, deferred form verification, and EOF checks.

## 4. Actual proof sizes

The recorded run used Rust 1.100.1 on an x86-64 Ubuntu 26.04.1 GitHub runner with one Rayon thread. Each case has one timing sample. Source and artifact provenance are in `backend_summary.json`.

Proof bytes include both the non-interactive argument string and all hints:

| State dimension | Transitions | Padded field words | Hecke bytes | Commuting control bytes | Noncommuting control bytes | Raw unpadded trace bytes |
|---:|---:|---:|---:|---:|---:|---:|
| 2 | 16 | 64 | 25,472 | 25,536 | 25,472 | 288 |
| 2 | 128 | 512 | 39,040 | 39,168 | 39,328 | 2,080 |
| 8 | 16 | 256 | 34,896 | 35,024 | 35,088 | 1,152 |
| 8 | 128 | 2048 | 66,376 | 65,384 | 65,960 | 8,320 |

At those shapes, the argument-string lengths are respectively 528, 824, 680, and 976 bytes for every family. The remaining payload is carried in hints. Reporting only the argument string would omit most of the proof.

The prover hash counts are respectively 157, 1,148, 572, and 4,347 for every family at those shapes. The upstream counter covers its backend hash calls; transcript sponge processing and the receipt's SHA-256 digests are outside that counter.

Hecke verification took approximately 0.391, 0.642, 0.582, and 0.962 milliseconds in the same row order. These are single-run observations. The total proof payloads exceed the raw trace size throughout this small suite. Authentication and proof construction are working, while these fixture sizes provide a baseline for future scaling experiments.

### Acceptance and rejection

The recorded run accepted 12 honest proofs. Each was tested against six changes, yielding 72 rejected cases:

| Negative case | Required outcome |
|---|---|
| Changed public terminal | Reject |
| Changed public operator | Reject |
| Modified commitment byte | Reject |
| Trailing transcript byte | Reject |
| Trailing hint byte | Reject |
| Invalid trace opened against the verifier's zero target | Reject |

Caught verifier panics are classified as `panic`, which fails the experiment. A panic is never counted as a successful rejection.

The saved artifact includes 24 proof parts. Their lengths and SHA-256 digests were checked, and all 12 canonical public statement hashes were independently reconstructed. The current workflow also replays the saved bytes with public requests and verifies freshly generated proofs in the same way.

## 5. A second challenge-reuse attack

HF-01 showed a failure when the same challenge controls trace folding and temporal batching. HF-02 adds a failure involving projection randomness.

Over F17, use the actual weight-24 matrices

\[
T_2=\begin{pmatrix}16&1\\12&10\end{pmatrix},\qquad
T_3=\begin{pmatrix}4&3\\2&3\end{pmatrix}.
\]

Take the fixed trace

\[
((0,0),(0,0),(0,1),(2,3)).
\]

Its residual polynomial is R(rho)=(-rho,1). The stated boundary values match the trace, even though a valid operator word cannot take the zero input to its nonzero terminal value.

If a=(1,rho), the projected residual is zero for every temporal challenge. The exhaustive fixture records:

| Projection rule | Accepting cases |
|---|---:|
| Reuse rho in a=(1,rho) | 17/17 |
| Independent eta in a=(1,eta) | 17/289 |
| Full independent uniform two-coordinate a | 289/4,913 |

The Rust adapter uses the final rule in the full extension field.

## 6. Larger Hecke modules and reduction modulo three

For weight 12d, use the integral triangular basis

\[
\Delta^jE_4^{3(d-j)},\qquad j=1,\ldots,d.
\]

The exact coefficient checks are:

| State dimension | Weight | Coefficient identities | Beyond extraction pivots |
|---:|---:|---:|---:|
| 2 | 24 | 24 | 16 |
| 4 | 48 | 64 | 32 |
| 8 | 96 | 192 | 64 |
| 16 | 192 | 640 | 128 |

There are 920 distinct integer identities, including 240 beyond extraction pivots. The same integer computations are repeated across three reduction fields in the receipt.

Over F65537 and Goldilocks, the algebra generated by T2 and T3 has dimension d, and T2 has minimal-polynomial degree d. The cyclic commuting control has the same values.

Reduction modulo three changes the picture:

| State dimension | Dimension of algebra generated by T2,T3 | Minimal-polynomial degree of T2 | Generic algebra dimension |
|---:|---:|---:|---:|
| 2 | 2 | 2 | 2 |
| 4 | 4 | 3 | 4 |
| 8 | 8 | 6 | 8 |
| 16 | 11 | 6 | 16 |

The rank-11 result was checked independently by constructing all 256 monomials T2^i T3^j for 0<=i,j<16 and applying bulk Gaussian elimination. Incremental closure gives the same rank.

This is a statement about the algebra generated by the two selected operators. The state space still has dimension 16. Powers of T2 alone span only six dimensions in the last row; T3 supplies additional directions. Larger-prime generators and the cost of using this representation in an authenticated query are subsequent questions.

## 7. Soundness scope

For ideal independent uniform challenges in a field of size q, define

\[
\delta=\min(1,(n-1)/q).
\]

A fixed trace with a nonzero residual passes the projected recurrence with probability at most

\[
\varepsilon=\delta+(1-\delta)/q.
\]

This follows by conditioning on whether R(rho)=0. Otherwise a full uniform independent projection vanishes with probability exactly 1/q.

A wrong boundary passes its independently weighted check with probability 1/q. Because both claims are required, the worst algebraic error for the combined statement remains epsilon. If recurrence and boundary are both wrong, the independent anchor multiplies the bound by 1/q.

The implementation uses q=p^3 for every outer challenge. Upstream expands each base-field limb from 40 bytes and reduces modulo p, documenting a bias of at most 2^-256 per limb. A conservative sampling-distance term for the wrapper is 3(1+4d)2^-256. Backend-internal sampling and PCS soundness belong to the backend's separate analysis.

These statements assume one fixed committed trace and correctly authenticated joint linear evaluations. The complete non-interactive wrapper also requires Fiat-Shamir composition analysis. Quantum random-oracle reductions can incur quadratic loss, as established by Don, Fehr, and Majenz. The 192-bit extension-field size and the configured backend target therefore remain separate facts from a claim of 128-bit quantum security for this wrapper.

The ordinary-mode proof exposes whatever the selected WHIR mode permits. The code makes no zero-knowledge or recursive-accumulation claim.

## 8. Reproducibility and next experiment

`algebra_receipt.json` reproduces deterministically from the Python code. `backend_summary.json` preserves the actual run, including measurements. The ZIP is the exact Actions artifact from the measured source commit. Cargo.lock fixes dependency resolution; BLAKE3 is explicitly pinned to 1.8.3 to match the upstream revision's digest API.

The next experiment should measure structured query processing over larger modules. Both the Hecke representation and the generic cached-adjoint route should feed the same PCS claims. The field-three result motivates checking additional Hecke generators before assigning significance to the 11-dimensional algebra. Any application requiring private operator words must add generator-membership constraints and bind the claimed word semantics.

## Sources

1. William Stein, [Modular Forms of Level 1](https://www.wstein.org/books/modform/modform/level_one.html), modular-form bases and Hecke coefficient identities.
2. [Pinned upstream WHIR implementation](https://github.com/worldfnd/whir/tree/6f8c499e64d004a9cff98f25e904939f96842780), including its linear-form API and transcript implementation.
3. Gal Arnon, Alessandro Chiesa, Giacomo Fenzi, Eylon Yogev, [WHIR](https://eprint.iacr.org/2024/1586). [Accessible paper record](https://opencryptology.org/2024/1586).
4. Jelle Don, Serge Fehr, Christian Majenz, [The Measure-and-Reprogram Technique 2.0](https://arxiv.org/abs/2003.05207), multi-round Fiat-Shamir in the quantum random oracle model.
5. [Measured CPU run](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48676940206), source commit `04688a454af15cb76035f82ad32252224ffdf319`.
