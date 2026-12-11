# HF-07 independent temporal factor audit

HF-07 evaluates the operator masks and recurrence coefficients through
separately chosen temporal representations. It retains the six HF-06
candidates and adds `compact_periodic_operator_sparse` and
`compact_periodic_b_sparse`. All eight preserve the exact HF-03 structured
Claims encoding.

The frozen parent is
[`1799a699abcaf7a073b2625fa1638a0a6fcd5719`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/commit/1799a699abcaf7a073b2625fa1638a0a6fcd5719).
The independent Python implementation reuses its anchored interval engine.
Linear factors use direct powers and equality-polynomial sums. The original
HF-04 dense coefficient construction and bottom-up MLE provide the comparison
oracle. The native measurement results appear below with their recorded source
and archive identifiers.

## Why the factors can be chosen independently

Let `s[j]` be the zero-based public operator schedule, `b[j]` its recurrence
coefficient, and `h_k=A_k^T a` the projected adjoint. Split the full MLE point
into time coordinates `x` and state coordinates `y`. With the frozen
MSB-first equality polynomial `chi_t(x)`, define

\[
S(x)=\sum_{j=0}^{n-1}\rho^j\chi_{j+2}(x),
\qquad
B(x)=\sum_{j=0}^{n-1}\rho^j b_j\chi_j(x),
\]
\[
C_k(x)=\sum_{j=0}^{n-1}\rho^j[s_j=k]\chi_{j+1}(x).
\]

The residual functional is

\[
\widetilde g(x,y)
=\bigl(S(x)+B(x)\bigr)\widetilde a(y)
-\sum_k C_k(x)\widetilde h_k(y).
\]

Each temporal sum is a polynomial in the supplied field challenges. Replacing
one sum by an equal polynomial preserves the complete functional independently
of the representation used for the other sums. Operator commutativity supplies
no condition for this decomposition.

The successor sum always uses the frozen anchored interval

\[
F_{L,U}(x)=\sum_{t=L}^{U-1}\rho^{t-L}\chi_t(x),
\qquad S=F_{2,n+2}.
\]

For a verified schedule period `q_s`, the operator masks use interval
`[1,n+1)` and the period prefix `[s_j=k]`. The coefficient index is `t-1`.
The masks partition that interval, giving

\[
\sum_k C_k=F_{1,n+1}.
\]

The implementation evaluates all but the final active mask and recovers the
last by subtraction from this total. A single active operator therefore uses
the unmasked interval directly.

For a verified coefficient period `q_b`, the previous-state term uses interval
`[0,n)` with prefix `b[0:q_b]`. Both the anchored exponent and coefficient index
begin at zero. HF-06's separate residue tables and shared dyadic prefixes
remain applicable to either periodic factor.

## Candidate policy and exact delegation

The public policy identifier is `independent_verified_periods-v1`.
`factor_profile(schedule,b)` reconstructs the smallest verified finite-prefix
period of each complete sequence, with cap 32. The profile also records whether
every b coefficient is zero. Its candidate records expose the effective
operator and coefficient methods and any delegation to a frozen candidate.

| New candidate | Public condition | Operator method | b method | Delegate |
|---|---|---|---|---|
| Periodic operator | Schedule has no admitted period | Linear | Linear, or zero when all b entries are zero | HF-06 interval |
| Periodic operator | Schedule period verified; all b entries zero | Periodic | Zero | HF-06 periodic |
| Periodic operator | Schedule period verified; some b entry nonzero | Periodic | Linear | Dedicated mixed circuit |
| Periodic b | b has no admitted period | Linear | Linear | HF-06 interval |
| Periodic b | Every b entry is zero | Linear | Zero | HF-06 interval |
| Periodic b | Nonzero b has a verified period | Linear | Periodic | Dedicated mixed circuit |

The new operator candidate retains periodic masks when b fails its period
check. The new coefficient candidate retains periodic b when the schedule
fails its check. When both periods exist, the frozen HF-06 periodic candidate
continues to provide the representation that specializes both factors.

Delegation means calling the frozen implementation. Native evidence must
therefore reproduce its complete stage ledger, gate totals, template count,
component-call count and execution outputs. The independent Python tests
establish equality of the delegated temporal functions; native counts require
their own checks.

The public planning key binds the factor policy and arithmetic version
`independent-factor-temporal-v1`, together with the statement, cursor, period
cap, selector version and candidate order. Period choices depend on the public
sequences. The runtime rho, MLE point and retained transcript state remain
dynamic inputs.

## Linear terms and zero challenge

The direct coefficient oracle accumulates

\[
B=\sum_j \operatorname{scale}(\rho^j\chi_j,b_j).
\]

The direct operator oracle accumulates `rho^j*chi_(j+1)` into slot `s_j`.
Both initialize the current power to one and multiply it by rho while moving
to the next index. All exponents stay nonnegative. At rho zero,

\[
S=\chi_2,\qquad B=b_0\chi_0,
\qquad C_k=[s_0=k]\chi_1.
\]

Leading zero coefficients retain their position in the power sequence. A
nonzero coefficient at index two still multiplies `rho^2`, even when both
earlier coefficients vanish.

The native linear-b calculation also trims its basis and power loop after
the last public nonzero coefficient. Define

\[
m=\begin{cases}
0,&b_j=0\text{ for every }j,\\
1+\max\{j:b_j\ne0\},&\text{otherwise}.
\end{cases}
\]

Then summing the b contribution over `0 <= j < m` gives the same polynomial.
The original n-entry coefficient array remains in the statement and Claims
frame. Trailing zero tests retain n=30 and check prefixes `[2,7,p-1]`,
`[0,0,p-1]` and `[2]`, followed by zeros, against the full dense functional.

## Operator-index remapping

The frozen parser sorts active public operator labels and maps them injectively
to `0,...,K-1`. For any two positions i and j, label equality before remapping
is equivalent to equality afterward. Every candidate period therefore passes
or fails on both schedules together, and their smallest valid periods agree.

The factor profile contains periods and method choices, which agree for raw
and remapped schedules. Arithmetic masks use the remapped index associated
with each adjoint. Tests exercise active labels `{1,4}` and the single active
label `{4}`, including full small Boolean cubes and padded rows.

## Arithmetic bounds and component limits

Write `ell=log2(nextpow2(n+2))`. The frozen dyadic successor calculation uses
`O(ell)` field arithmetic. A periodic operator factor uses `O(q_s*ell)` folded
arithmetic, including the mask partition and last-operator recovery. Periodic
b uses `O(q_b*ell)`.

The native linear basis traversal shares equality prefixes. The b branch needs
the first m time weights and m successive powers, giving `O(m+ell)` arithmetic.
The operator branch uses weights through row n and n powers, giving `O(n+ell)`.
Consequently the mixed temporal calculations have the following upper bounds:

| Temporal representation | Folded field arithmetic |
|---|---|
| Periodic operators with linear b | `O(q_s*ell + m)` |
| Linear operators with periodic b | `O(n + q_b*ell)` |
| Both factors periodic through the frozen HF-06 candidate | `O((q_s+q_b)*ell)` |
| Interval fallback with arbitrary schedule and b | `O(n)` |

These bounds concern temporal factors. Coordinate MLEs and matrix adjoints
retain their previous work. The independent Python oracle intentionally uses
direct equality-polynomial evaluations, so its host runtime does not supply
the circuit arithmetic bound.

Public period verification examines complete sequences and tries at most 32
prefix periods. Detecting the last nonzero coefficient also reads public
data. Such host work and public statement storage retain a linear dependence
on n even when m is small.

The structured Claims encoding remains

\[
L=292+24d(K+4)+8K+16n\quad\text{bytes}.
\]

The two full public arrays contribute `16n` bytes. At cursor c, its frozen
TurboSHAKE128 circuit emits

\[
19{,}200\left(\left\lfloor\frac{c+L}{168}\right\rfloor+1\right)
\]

nonfree absorption gates. The complete Claims transition retains linear
growth in n. Circuit gate costs also depend on public constants, sharing and
the exact frozen field lowering. The public selector measures all eight
complete candidates before choosing its minimum.

## Independent checks

The algebra suite compares both mixed candidates with the original dense
coefficient vector evaluated by the frozen bottom-up multilinear algorithm.
The following checks passed before native HF-07 measurements:

| Check | Coverage |
|---|---:|
| Rotated period-21 schedules with coefficient periods 1,2,5,21,32,33 | 72 fixtures |
| Late schedule failures with periodic b across padding boundaries | 54 fixtures |
| Preserved operator periods after late b mutations | 54 fixtures |
| Full small Boolean cubes, phase offsets and padded rows | 216 points |
| Trailing-zero coefficient support with leading-zero and all-zero cases | 24 fixtures |
| Raw and remapped active operator labels | Six public cases |
| Partial eligibility and complete failure | Every combination of the two period checks |
| Zero b | Both frozen delegation paths |
| Rho values | Zero, one, arbitrary cubic and high-limb cubic inputs |
| Input and transcript preservation | Exact data and Claims equality before and after evaluation |
| Malformed helpers | Canonical limbs, bounded lengths, matching sequence lengths and method labels |

Eleven tests pass in `test_mixed_algebra.py`. The tests use public sequences
longer than the cap to establish partial eligibility; finite prefixes of
length at most 32 always admit their own length. Native period and fallback
helpers also require execution cases beyond the full component CLI bound.

The pre-measurement source review checked `mixed_temporal.rs` and its query
integration against these formulas. Its interval anchors and remapped masks
agree with the oracle. The linear-b loop advances powers through leading
zeros, stops after the last public nonzero entry, and uses a shared prefix
basis with `O(m+ell)` construction. Whole-query delegation occurs before
additional circuit construction, preserving the frozen candidate's ledger.
Native execution and emitted-count checks remain the measurement gates.

## Recorded native evidence

The native run used
[source `0425a58fbb568f4f32660724a21207f9ea5c6ca6`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/0425a58fbb568f4f32660724a21207f9ea5c6ca6/research/heckefolds/hf07)
in [Actions run 48710089164](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48710089164).
The preserved ZIP contains 760 files and 2,085,539 bytes. Its SHA-256 is
`4f1898b16ef6d8e74984a073b734408945f31a873e87636813928ab0b93b75aa`.
The completed source run passed 40 Python tests and 27 Rust tests. It counted
1,512 complete candidate circuits across 189 requests and executed 400 circuits
on 50 bounded fixtures. Each request also has an independent public plan.

This audit independently checked the archive length and hash, reconstructed
all 189 factor profiles from their full public sequences, recomputed the
eight-candidate minima, and checked every declared delegation against its
frozen arm. Delegated receipts agree after removing the declared strategy
name and the two host timing fields.

### Factor eligibility and delegation

| Public sequence profile | Requests |
|---|---:|
| Both periods verified; b nonzero | 31 |
| Schedule period verified; b identically zero | 126 |
| Schedule period absent; b identically zero | 5 |
| Schedule period verified; b period absent | 11 |
| Schedule period absent; nonzero b period verified | 10 |
| Both periods absent | 6 |

The operator candidate uses its dedicated mixed circuit on 42 requests. It
delegates to the frozen periodic candidate on 126 and to the interval candidate
on 21. The coefficient candidate uses its dedicated mixed circuit on 41
requests and delegates to interval on 148. These decisions follow the complete
public sequences and agree with the native metadata.

Across the entire registry, selection improves nonfree counts on nine requests
and retains the previous minimum on 180. The new operator candidate wins five
requests; the new coefficient candidate wins four. The other winners are the
frozen periodic candidate on 92, tensor/sparse on 47, dense/sparse on 34, and
interval on seven.

### Original mixed-factor target

The retained `hf06-aperiodic-b-d16-n1024.json` fixture has schedule period 21
and no coefficient period within the cap. The operator candidate preserves
the periodic masks and evaluates the full nonzero coefficient support linearly.

| Quantity | Best HF-06 | Selected HF-07 |
|---|---:|---:|
| Complete component nonfree gates | 287,658,130 | 247,851,319 |
| Residual MLE nonfree gates | 278,652,080 | 238,845,269 |
| Complete component free gates | 616,566,649 | 532,249,579 |
| Claims bytes | 18,996 | 18,996 |
| Claims absorption nonfree gates | 2,188,800 | 2,188,800 |

The component saves 39,806,811 nonfree gates, or 13.838236%, with an
HF-06/HF-07 ratio of 1.160608. The residual stage accounts for the complete
reduction and still contributes 96.366350% of the selected nonfree count.
All other stages retain their frozen costs.

### Registered factor grid

The added 24-case grid crosses dimensions 2 and 16, lengths 65, 128 and 1,024,
and the four combinations of periodic/aperiodic schedules and nonzero
coefficients. Periodic schedules have period 21; periodic b has period five.
There are six grid improvements.

| Length | Both periodic | Periodic schedule, aperiodic b | Aperiodic schedule, periodic b | Both aperiodic |
|---:|---|---|---|---|
| 65 | Frozen periodic | Frozen tensor | Frozen tensor | Frozen tensor |
| 128 | Frozen periodic | Frozen tensor | New periodic b | Frozen tensor |
| 1,024 | Frozen periodic | New periodic operator | New periodic b | Frozen interval |

These selections agree in both registered dimensions. At dimension 16 and
1,024 transitions, the four public cases give:

| Public periods `(schedule,b)` | Best HF-06 nonfree | Selected HF-07 nonfree | Saving |
|---|---:|---:|---:|
| `(21,5)` | 39,145,926 | 39,145,926 | 0 |
| `(21,none)` | 290,908,776 | 251,101,965 | 39,806,811 |
| `(none,5)` | 290,653,154 | 248,678,996 | 41,974,158 |
| `(none,none)` | 290,909,730 | 290,909,730 | 0 |

At dimension two, the corresponding length-1,024 partial-period cases save
the same gate amounts. Periodic b at length 128 saves 1,182,305 nonfree gates
in each dimension. The equal deltas across dimensions locate these changes
in the temporal calculation; matrix and endpoint arithmetic retain their
separate contribution to component totals.

The remaining improvements occur on the original mixed-factor target, the
retained length-65 period-33 b fixture, and the new bounded trailing-zero b
fixture. The latter has n=30 and m=3. Its selected component uses 6,431,056
nonfree gates against the frozen minimum of 7,168,610, saving 737,554
(10.288661%). This is a complete Boolean execution fixture. Its 30-entry
coefficient array remains encoded, and the b period is its full length 30.

### Candidates that exceed the frozen minimum

The public period predicate describes an available representation. Native
costs determine whether that representation is selected.

| New candidate | Lower than best HF-06 | Equal | Higher |
|---|---:|---:|---:|
| Periodic operator, linear b | 5 | 92 | 92 |
| Linear operator, periodic b | 4 | 10 | 175 |

These totals include delegated cases whose interval or periodic target can
lose to another frozen candidate. Considering dedicated mixed circuits alone,
the operator candidate has five improvements and 37 losses; the coefficient
candidate has four improvements and 37 losses.

For the length-1,024 grid with both factors periodic, dimension 16, the fully
periodic frozen component costs 39,145,926 nonfree gates. The new operator
candidate costs 250,851,122 because it evaluates b linearly. The new coefficient
candidate costs 248,683,775 because it evaluates the operator masks linearly.
Public selection keeps the fully periodic candidate.

Short partial-period cases also show overhead. In the dimension-16, length-65
periodic-schedule/aperiodic-b grid row, the new operator candidate costs
32,135,645 against the frozen tensor minimum of 27,702,352. The complementary
aperiodic-schedule/periodic-b row costs 29,636,458 through the new coefficient
candidate against 27,729,805 through frozen tensor evaluation.

## Next temporal arithmetic target

The mixed-factor result leaves the retained aperiodic-b target's residual at
238,845,269 nonfree gates. The both-periodic grid supplies a matched candidate
comparison: switching from the whole-periodic candidate to the periodic-operator
mixed candidate raises the dimension-16, length-1,024 residual from 30,140,074
to 241,845,270 nonfree gates. These aggregate stage counts include shared
residual work.

A next candidate can fold the public coefficient vector with the weighted
time coordinates directly. For a suffix of s bits, define

\[
H_s(c)=\sum_{u=0}^{2^s-1}c_u\rho^u\chi_u(x_{\ell-s},\ldots,x_{\ell-1}).
\]

With `z=x[ell-1-s]` and the coefficient vector split into equal halves,

\[
H_{s+1}(c)
=(1-z)H_s(c_{\mathrm{left}})
+z\rho^{2^s}H_s(c_{\mathrm{right}}),
\qquad H_0(c)=c_0.
\]

Padding b by zeros to the time-cube length makes `H_ell(b)` equal to B.
Repeated powers and the weighted coordinate factors can be shared across
tree nodes. Identical public coefficient sub-vectors at the same depth can
also share the resulting circuit wires. Every exponent stays nonnegative,
preserving rho zero. This representation keeps an O(n) worst-case bound for
arbitrary b and gives a concrete way to measure constant-factor savings and
public sub-vector reuse. Its emitted-gate benefit requires a fresh comparison
against the frozen HF-07 portfolio.

The measured large grid rows provide compiler counts and independent native
functional checks. Complete query execution remains bounded to the 50
registered fixtures; native temporal tests separately cover length 65. Full
WHIR authentication and the incoming transcript/challenge relationship remain
outside this component boundary.

Relevant files:

- [Independent mixed-factor oracle](mixed_algebra.py)
- [Algebra tests](test_mixed_algebra.py)
- [Frozen HF-06 interval and residue oracle](../hf06/temporal_algebra.py)
- [Frozen HF-04 dense functional](../hf04/reference.py)
- [Native mixed temporal arithmetic](circuit_adapter/src/mixed_temporal.rs)
- [HF-06 measured report](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/1799a699abcaf7a073b2625fa1638a0a6fcd5719/research/heckefolds/hf06/REPORT.md)
