# HF-06: temporal intervals and verified periodic schedules

Date: 2026-12-11.

HF-06 reduces the largest Hecke component from **296,429,267** to
**33,966,069 emitted nonfree gates**. At dimension 16 and 1,024 transitions,
that saves **262,463,198 gates**, or **88.541594%**, against the best frozen
HF-05 compact candidate. The baseline/selected ratio is **8.727217**.
The new periodic residual calculation supplies the entire reduction.

Across **149 registered requests**, public selection improves the nonfree
count on **90** and retains the previous count on **59**. All 27 original
shape-grid cases improve. The two new candidates preserve the complete
structured Claims frame and supplied-state transcript transition.

The measurements used [source commit `0e6dea4750385a54db77454b3a709b25eabd246c`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/0e6dea4750385a54db77454b3a709b25eabd246c/research/heckefolds/hf06)
in [Actions run 48705227173](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48705227173).
The preserved ZIP is 1,512,102 bytes with SHA-256
`e1b1eca238d931fa63485eddb5db964f5fb6a5f658f8a27fd869e1bc310eb392`.
[circuit_summary.json](circuit_summary.json) contains every candidate's stage
ledger, verified periods, public key and selected result.

## Largest registered shapes

Each row has dimension 16, 1,024 transitions, 32,768 padded field words, a
period-21 operator schedule and zero recurrence coefficients. The periodic
candidate is selected in every row. All table values are emitted nonfree
gates with the fixture comparator excluded.

| Family | Best HF-05 | Interval candidate | Periodic candidate | HF-05 / selected |
|---|---:|---:|---:|---:|
| Hecke | 296,429,267 | 243,503,918 | 33,966,069 | 8.727217 |
| Generic commuting | 293,599,682 | 240,674,333 | 31,136,484 | 9.429442 |
| Generic noncommuting | 294,679,826 | 241,754,477 | 32,216,628 | 9.146824 |

The three families have identical residual costs under each temporal
calculation. The operator-dependent adjoints and boundary claim account for
their total-cost differences. This result attributes the improvement to the
shared public temporal structure. A Hecke-specific advantage needs a separate
comparison.

The original HF-04 dense encoding costs **2,990,270,788** nonfree gates on the
largest Hecke case. Relative to that frozen baseline, HF-06's ratio is
**88.036999**, combining the earlier representation change with the new
temporal calculation. The controlled HF-06 comparison uses the best HF-05
candidate on the identical structured encoding.

### Largest Hecke stage ledger

| Stage | Best HF-05 | HF-06 selected |
|---|---:|---:|
| Input canonicality | 15,359 | 15,359 |
| Adjoints | 2,919,045 | 2,919,045 |
| Boundary claim | 152,919 | 152,919 |
| Form construction | 0 | 0 |
| Residual MLE | 287,427,063 | 24,963,865 |
| Boundary MLE | 3,726,081 | 3,726,081 |
| Claims absorption | 2,188,800 | 2,188,800 |
| **Component total** | **296,429,267** | **33,966,069** |

Residual arithmetic falls by **91.314713%** and still supplies **73.496480%**
of the selected component's nonfree gates. The complete free-gate count drops
from **634,570,957** to **80,788,991**. Both components absorb exactly
**18,996 Claims bytes**, requiring **114 Keccak permutations** at cursor 67.

## Matched aperiodic controls

These controls retain dimension 16, 1,024 transitions and the Hecke operators.
Their endpoints are recomputed from each changed public recurrence. Baseline
and selected costs are compared within each row.

| Public schedule and coefficients | Best HF-05 | Selected HF-06 | Saving | Selected arm |
|---|---:|---:|---:|---|
| Period-21 schedule, zero b | 296,429,267 | 33,966,069 | 88.541594% | Periodic |
| Aperiodic schedule, zero b | 296,429,465 | 243,504,116 | 17.854281% | Interval |
| Period-21 schedule, aperiodic b | 297,374,654 | 287,658,130 | 3.267435% | Interval |

The aperiodic schedule uses deterministic SHAKE-generated operator indices.
The aperiodic coefficient control draws public values from `{0,1,2,7}`.
The altered sequence in each control has no verified period at most 32.
Their periodic candidates exactly reproduce the interval ledger.

The coefficient control exposes a limit of this implementation's whole-arm
fallback: failure of the b period also sends the periodic operator masks
through linear evaluation. Independent specialization of the two temporal
terms could retain the verified schedule's advantage. The measured 3.267435%
saving describes the present candidate policy.

## Selection outcomes and expensive candidates

The selector chooses among all six complete component profiles. Its public
key binds the full statement and cursor, arithmetic version, period cap,
selector version and fixed candidate order.

| Selected candidate | Requests |
|---|---:|
| `compact_periodic_sparse` | 84 |
| `compact_interval_sparse` | 6 |
| `compact_tensor_sparse` | 33 |
| `compact_dense_sparse` | 26 |

The registry has **140 eligible** public period profiles and **nine exact
fallbacks**. The periodic candidate costs less than the interval candidate on
118 requests, more on 22, and the same on all nine fallbacks. Eligibility
therefore needs the emitted-cost comparison. Two examples show the overhead
on short or mixed-period recurrences:

| Request | Best HF-05 | Interval | Periodic | Selection |
|---|---:|---:|---:|---|
| Hecke d2,n4 | 1,850,701 | 2,048,544 | 2,115,608 | Frozen tensor |
| Mixed periods d1,n14, q_s=3/q_b=5 | 3,472,349 | 5,141,999 | 5,927,932 | Frozen dense |

The 59 requests that retain a frozen candidate tie their previous component
cost. None of the 149 selected components increase either the lexicographic
score or its primary nonfree count. Candidate-level losses remain in the
recorded evidence.

The 70 retained Hecke crossover points give the following sampled choices:

| Dimension | Frozen dense lengths | Frozen tensor lengths | Periodic lengths |
|---|---|---|---|
| 1 | 1,2,3,4,6,7,8,12,14,15,16 | none | 30,31,32 |
| 2,4,8,16 | 1 | 3,4,6,7,8 | 2,12,14,15,16,30,31,32 |

These choices cover the registered lengths. Their nonmonotonic behavior
shows why the public planner counts complete candidates. Across the original
27-shape grid, HF-05/selected ratios span **1.032585 to 11.119135**. The
maximum occurs on the generic commuting d2,n1024 fixture, from **288,400,514**
to **25,937,316** nonfree gates.

## Arithmetic change

HF-06 preserves every byte of the HF-03 structured Claims encoding and adds
two residual calculations to the four frozen HF-05 compact candidates. Each
candidate retains the same field gadgets, canonical-input checks, adjoints,
boundary claim, sparse boundary calculation, and Claims absorption where
applicable. The public selector minimizes emitted component nonfree gates,
then free gates, then the fixed candidate index.

The interval candidate accelerates the successor contribution with an anchored
temporal polynomial

\[
F_{L,U}(x)=\sum_{t=L}^{U-1}\rho^{t-L}\chi_t(x).
\]

An aligned binary cover lets it share prefix factors and products over free
suffix bits. All powers are nonnegative. This preserves the polynomial at
rho zero and avoids an inverse-dependent special case.

The periodic candidate also accelerates operator masks and the previous-state
coefficient term. A suffix table collects the contributions of time indices
by residue modulo the verified public period. Its update is

\[
D_{s+1}[r]=(1-z)D_s[r]+z\rho^{2^s}D_s[(r-2^s)\bmod q].
\]

The two terms accumulate when their residue indices coincide. Operator masks
use interval `[1,n+1)` and the original schedule index `t-1`. The successor
uses `[2,n+2)`; the coefficient term uses `[0,n)` with index `t`.
The last active operator coefficient comes from the unmasked interval minus
the preceding masks. The complete derivation and independent checks are in
[TEMPORAL_AUDIT.md](TEMPORAL_AUDIT.md).

### Public eligibility

The detector tries periods from one through `min(32,n)` and checks every entry
against its period prefix. Schedule and coefficient periods are independent.
The registered period-21 schedule with period-32 coefficients therefore uses
separate tables. Their least common multiple supplies no extra eligibility
condition.

The recorded period describes the supplied finite sequence. A sequence of
length at most 32 admits its own length as a representation, so eligibility
alone promises no saving. If either full sequence fails the cap, the complete
periodic candidate uses the interval implementation. Its stages, gate totals,
template count and component-call count must match that fallback exactly.

The retained generator

\[
s_j=\left((j^2+3j+\lfloor j/3\rfloor)\bmod7\right)\bmod2
\]

has period 21: shifting `j` by 21 adds `7(6j+73)` inside the first modulus.
The retained Hecke and generic families all use this schedule with zero
recurrence coefficients. Their shared temporal structure permits the same
optimization across those families.

## Component scope and scaling

For verified periods `q_s,q_b` and
`ell=log2(nextpow2(n+2))`, folded temporal residual arithmetic uses
`O((q_s+q_b)*ell)` field operations. Shared prefix traversal and sequential
anchored powers are part of that bound. Coordinate MLEs and matrix adjoints
retain their existing work. Host loops for the public masks can still scan
`K*q_s` entries per binary block.

The preserved structured Claims frame has length

\[
L=292+24d(K+4)+8K+16n\quad\text{bytes}.
\]

Its schedule and coefficient arrays contribute `16*n` bytes. At incoming
cursor `c`, the frozen TurboSHAKE128 circuit emits

\[
19{,}200\left(\left\lfloor\frac{c+L}{168}\right\rfloor+1\right)
\]

nonfree absorption gates. Thus the complete Claims transition retains linear
growth in `n`. Full public-period verification and storage of the public
statement also retain a linear dependence on the recurrence length.

Counts describe emitted AND-class and XOR/NOT-class gates before upstream
live-output skipping. Counter memoization charges each child occurrence in
full while avoiding repeated host construction. Actual wire sharing inside
the temporal engine removes arithmetic from the emitted circuit. Large
profiles compose exact compiled child costs; bounded fixtures execute the
Boolean circuits and compare streaming counts with Counter.

The component begins with supplied field challenges and retained
TurboSHAKE128 state. It computes both query functionals, the boundary claim,
the exact Claims transition and the raw 120-byte squeeze. Full WHIR
authentication, consistency with the earlier transcript, and reduction of
the squeeze into field elements require further integration. Materialized
garbling and ciphertext size also require their own measurements.

The harness timer for `count_seconds` covers one candidate's circuit
construction. Its native reference preflight, receipt serialization and
selection sit outside that timer. The public planner constructs all six
candidates. Host preflight still creates dense reference arrays and both
encodings, and the boundary stage retains its padded wire vector. These
measurements therefore establish circuit costs without a corresponding claim
about total CLI latency or host memory.

## Replay

The measured source passed all **34 Python tests** and **23 Rust tests**.
The completed native suite and the preserved artifact satisfy:

| Check | Result |
|---|---:|
| Registered full requests | 149 |
| Counted complete candidate circuits | 894 |
| Bounded full execution fixtures | 39 |
| Executed complete candidate circuits | 234 |
| Separate public planning calls | 149 |
| Candidate profiles inside public planning | 894 |
| Retained HF-05 requests | 109 |
| Exact retained candidate identities | 436 |
| Dynamic twin pairs with identical public costs | 6 |
| Ineligible profiles with exact periodic/interval fallback | 9 |
| Controlled malformed or stale input rejections | 13 |
| Required artifact files | 600 |

Every request passes an independent Python comparison of interval and periodic
residuals against the frozen dense coefficient construction. Each bounded
Boolean execution checks canonical validity, both MLEs, the boundary claim,
all Claims bytes and the raw squeeze. Its streaming gate totals must equal
Counter. Native temporal tests separately execute period-32 and late-mutation
cases at 65 transitions, beyond the full CLI fixture limit of 32 padded words.

The artifact validator regenerates every request and public input, checks the
exact file set and dependency lock, and reproduces the summary. All four
retained candidate receipts must match HF-05 field by field after removal of
host timings. Dynamic twins vary rho, point coordinates, other challenges and
retained state while preserving their public statement and cursor. The
public-plan parser rejects a forged period hint as one of its controlled
negative cases.

The final workflow also requires a fresh native run to reproduce every
deterministic receipt, public plan and suite field from the preserved archive.
The deterministic source bundle includes the inherited implementations and
their evidence. Its manifest and archive digest are checked separately.

The [README](README.md) gives commands for the preserved artifact, fresh native
execution and deterministic bundle. The [registered design](EXPERIMENT.md)
fixes all requests before native gate measurements. The [validation audit](VALIDATION_AUDIT.md)
describes the exact receipt, public-plan, archive and replay obligations.

HF-01 through HF-05 retain their published source and bundle bytes at
[parent commit `d807c84cc129466d0068ec99176396ab3664b1bd`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/commit/d807c84cc129466d0068ec99176396ab3664b1bd).

## Next arithmetic experiment

The matched aperiodic-b control supplies a concrete next target: retain periodic
operator masks when the b contribution needs linear evaluation. A candidate
that chooses each temporal contribution from its verified public structure
can be measured against the six frozen HF-06 candidates. Its cost must include
any shared powers, basis weights and residue tables.

That experiment should retain the exact Claims encoding, the two matched large
controls, finite-prefix period verification, public-only planning and dynamic
twins. The remaining periodic residual stage also warrants a separate profile
of residue-table operations before changing its arithmetic.
