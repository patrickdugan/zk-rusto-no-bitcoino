# HF-07: independent operator and coefficient specialization

Date: 2026-12-11.

## Measured result

HF-07 improves nine of the 189 registered requests and retains the HF-06
minimum on the other 180. The original period-21 schedule with irregular
coefficients falls from **287,658,130 to 247,851,319 emitted nonfree gates**,
saving **39,806,811 gates (13.8382%)**. The fixed 24-case factor grid contains
six improvements. All 27 retained matrix-grid cases preserve their HF-06 result.

The public planner selects the periodic-operator candidate five times and
the periodic-b candidate four times. Eight improvements occur when only one
public factor has an admitted period. The remaining improvement comes from a
30-transition fixture whose coefficient array ends with 27 zeros. Its short
linear prefix wins even though both finite sequences admit a period.

The [recorded summary](circuit_summary.json) contains every candidate and
stage for all 189 requests. This table lists all nine improvements against
the best of the six frozen HF-06 candidates. Percentages use that matched
HF-06 minimum as the denominator.

| Request | HF-06 minimum | HF-07 selected | Nonfree gates saved | Reduction | Selected candidate |
|---|---:|---:|---:|---:|---|
| `hf06-aperiodic-b-d16-n1024` | 287,658,130 | 247,851,319 | 39,806,811 | 13.8382% | Periodic operators |
| `hf06-b-overcap33-d2-n65` | 18,550,775 | 16,058,246 | 2,492,529 | 13.4363% | Periodic operators |
| `hf07-exec-trailing-zero-b-d1-n30` | 7,168,610 | 6,431,056 | 737,554 | 10.2887% | Periodic operators |
| `hf07-grid-saperiodic-bperiodic-d16-n1024` | 290,653,154 | 248,678,996 | 41,974,158 | 14.4413% | Periodic b |
| `hf07-grid-saperiodic-bperiodic-d16-n128` | 45,627,483 | 44,445,178 | 1,182,305 | 2.5912% | Periodic b |
| `hf07-grid-saperiodic-bperiodic-d2-n1024` | 282,632,414 | 240,658,256 | 41,974,158 | 14.8511% | Periodic b |
| `hf07-grid-saperiodic-bperiodic-d2-n128` | 37,601,619 | 36,419,314 | 1,182,305 | 3.1443% | Periodic b |
| `hf07-grid-speriodic-baperiodic-d16-n1024` | 290,908,776 | 251,101,965 | 39,806,811 | 13.6836% | Periodic operators |
| `hf07-grid-speriodic-baperiodic-d2-n1024` | 283,433,397 | 243,626,586 | 39,806,811 | 14.0445% | Periodic operators |

### Matched factor grid

The two dimensions share the same pattern of winning methods. For an
irregular schedule with periodic b, the mixed b candidate wins at 128 and
1,024 transitions. Periodic operators with irregular b win at 1,024. At 65
transitions, the retained tensor candidate wins both partially periodic
cases. The whole-periodic candidate wins every case where both factors are
periodic; with both factors irregular, the retained tensor or interval
candidate wins.

The dimension-16, 1,024-transition comparisons show the independent effects:

| Operator schedule | Coefficients b | HF-06 minimum | HF-07 minimum | Selected candidate |
|---|---|---:|---:|---|
| Periodic | Periodic | 39,145,926 | 39,145,926 | Whole periodic |
| Periodic | Aperiodic | 290,908,776 | 251,101,965 | Periodic operators |
| Aperiodic | Periodic | 290,653,154 | 248,678,996 | Periodic b |
| Aperiodic | Aperiodic | 290,909,730 | 290,909,730 | Interval |

These four rows use b values from the same five-value alphabet. Their public
sequences and recomputed endpoints differ as specified by the registry. The
original irregular-b target uses its frozen HF-06 alphabet, so its absolute
count differs from the new grid row. Each saving is calculated within one
statement.

The largest registered reduction is **14.8511%**, with an HF-06/HF-07
nonfree-gate ratio of **1.174414**, for the dimension-2, 1,024-transition
irregular schedule with periodic b. The measured quantity is an emitted
component gate count. Whole-verifier latency requires a separate measurement.

### Candidate overhead and selection

| Candidate | Wins selection | Lower nonfree count than best HF-06 | Equal | Higher |
|---|---:|---:|---:|---:|
| Periodic operators / linear b | 5 | 5 | 92 | 92 |
| Linear operators / periodic b | 4 | 4 | 10 | 175 |

These candidate-level comparisons include exact delegations that can lose
to another frozen choice. Across the 42 active operator-mixed calculations
and 41 active b-mixed calculations, each new candidate wins only its
reported cases. Public eligibility establishes the arithmetic identity;
the complete measured ledger determines the selected candidate. On the
fully periodic dimension-16, 1,024-transition case, the mixed candidates
cost 250,851,122 and 248,683,775 nonfree gates while the frozen whole-periodic
choice costs 39,145,926.

Across all requests the selected counts are whole periodic 92, tensor 47,
dense 34, interval 7, periodic operators 5 and periodic b 4. The source order
resolves exact ties. Every retained candidate stays available, which preserves
the previous minimum under this gate-count objective. Building eight public
candidate profiles carries a host planning cost outside the selected gate total.

### Where the remaining gates go

The original irregular-b target changes only its residual stage among the
scored components:

| Component stage | HF-06 interval nonfree gates | HF-07 periodic-operator nonfree gates |
|---|---:|---:|
| `input_canonicality` | 15,359 | 15,359 |
| `adjoints` | 2,919,045 | 2,919,045 |
| `boundary_claim` | 156,765 | 156,765 |
| `form_construction` | 0 | 0 |
| `residual_mle` | 278,652,080 | 238,845,269 |
| `boundary_mle` | 3,726,081 | 3,726,081 |
| `claims_absorption` | 2,188,800 | 2,188,800 |
| **Scored component total** | **287,658,130** | **247,851,319** |

The residual still consumes **238,845,269 nonfree gates**, or **96.3664%** of
the selected component. All other scored stages sum to 9,006,050. Free gates
fall from 616,566,649 to 532,249,579. The Claims frame retains 18,996 bytes and
114 sponge permutations at the recorded cursor.

For the converse dimension-16 grid case, the selected residual costs
239,677,923 of 248,678,996 nonfree gates. The current ledger combines all
residual terms. A follow-up should split that stage to measure the linear
contribution directly. A useful
follow-up is to build the weighted equality factors directly, sharing
products of rho powers and query-coordinate weights before contracting
arbitrary public coefficients or operator masks. Such a builder must preserve
shifted row indices and rho zero, and its gate savings require a fresh
experiment. HF-07 measures the current linear implementation.

## Recorded checks

| Check | Result |
|---|---:|
| Python tests at measured source | 40 passed |
| Rust tests at measured source | 27 passed |
| Registered requests | 189 |
| Counted complete candidate profiles | 1,512 |
| Complete Boolean candidate executions | 400 across 50 requests |
| Separate public plans | 189, covering 1,512 candidate profiles |
| Retained HF-06 per-candidate identities | 894 passed |
| Dynamic twin pairs | 8 passed |
| Controlled malformed or stale input rejections | 14 passed |
| Exact archive members | 760 |

The recorded run used source commit
[`0425a58fbb568f4f32660724a21207f9ea5c6ca6`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/commit/0425a58fbb568f4f32660724a21207f9ea5c6ca6)
in [GitHub Actions run 48710089164](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48710089164).
Its preserved ZIP is 2,085,539 bytes with SHA-256
`4f1898b16ef6d8e74984a073b734408945f31a873e87636813928ab0b93b75aa`.
The native job completed all checks and uploaded that exact artifact.

Independent audits checked all public profiles, complete delegated ledgers,
dynamic output digests and retained receipts. The archive validator regenerated
the full registry and reproduced the summary locally. The final workflow
also reruns the native suite and compares every deterministic receipt and
public plan with this archive.

## Arithmetic change

The residual query separates into

\[
\widetilde g(x,y)=\bigl(S(x)+B(x)\bigr)\widetilde a(y)
                 -\sum_k C_k(x)\widetilde h_k(y),
\qquad h_k=A_k^T a.
\]

With zero-based public arrays `s` and `b`, the temporal factors are

\[
S=\sum_{j=0}^{n-1}\rho^j\chi_{j+2},\qquad
B=\sum_{j=0}^{n-1}\rho^j b_j\chi_j,\qquad
C_k=\sum_{j=0}^{n-1}\rho^j[s_j=k]\chi_{j+1}.
\]

HF-07 chooses how to calculate B and the operator masks independently. Its
first six candidates import frozen HF-06 builders. The two new choices use
periodic masks with linear B, or linear masks with periodic B. Every candidate
uses the identical HF-03 structured Claims encoding.

The mixed calculations reuse the frozen interval engine for S and for any
periodic factor. Direct basis weights and sequential powers evaluate the
remaining linear factor. A public trailing-zero suffix in b lets its linear
calculation stop after the last nonzero coefficient. Leading zeros still
advance the anchored power. All powers are nonnegative, preserving rho zero.

### Public policy and exact delegation

The detector tries periods in ascending order through min(32,n). It accepts
the first period whose pattern matches every entry of the complete public
sequence. That smallest passing period describes the declared finite sequence.
Schedule and b periods remain independent, including when their least common
multiple exceeds the cap.

| New candidate | Public condition | Effective calculation |
|---|---|---|
| Periodic operators / linear b | Schedule has a period; b is nonzero | Mixed calculation |
| Periodic operators / linear b | Schedule has a period; b is zero | Exact frozen periodic query |
| Periodic operators / linear b | Schedule has no period within the cap | Exact frozen interval query |
| Linear operators / periodic b | b has a period and is nonzero | Mixed calculation |
| Linear operators / periodic b | b is zero or lacks a period within the cap | Exact frozen interval query |

Delegation precedes circuit construction. Receipts must preserve the target's
full and component gate totals, every stage, template count and component-call
count. The residual-strategy label continues to identify the declared candidate.
The old whole-arm periodic candidate keeps its HF-06 policy and exact fallback.

The public planning key binds the complete statement, incoming cursor,
eight-arm order, period cap, selector version, arithmetic version and factor
policy. The planner receives no dynamic challenge or retained-state values.
It still allocates those inputs as wires while measuring every candidate.

## Scaling and component scope

Let ell be the padded time bit count. With periodic operators, period q_s and
linear b ending at public support length m, folded temporal arithmetic uses
O(q_s*ell+m). Linear operators with period-q_b coefficients use O(n+q_b*ell).
These bounds describe temporal evaluation. Public period detection scans the
complete supplied arrays, and the unchanged Claims encoding retains linear
growth in n.

The structured frame has

\[
L=292+24d(K+4)+8K+16n\quad\text{bytes}.
\]

At incoming cursor c, its frozen TurboSHAKE128 absorption uses

\[
19{,}200\left(\left\lfloor\frac{c+L}{168}\right\rfloor+1\right)
\]

nonfree gates. The scope includes canonical input checks, adjoints, boundary
claim, both MLEs, exact Claims absorption and the raw 120-byte squeeze. Fixture
comparison gates remain outside the selector's score.

The reported unit is an emitted AND-class or XOR/NOT-class gate before
upstream live-output skipping. Counter memoization charges each child
occurrence fully. Large shapes combine exact compiled child costs; bounded
fixtures execute the complete Boolean circuit. Component host timers omit
native reference preflight and receipt work, and the public planner builds all
eight candidates.

Full WHIR authentication, consistency with the earlier transcript, conversion
of squeezed bytes into field elements, materialized garbling and whole-verifier
timing require further integration and measurement. The retained dense
reference and boundary-vector construction also keep their host-memory costs.

## Evidence design and replay

The [registered experiment](EXPERIMENT.md) fixes all 189 requests before native
gate measurements. Its factor grid covers both public sequences independently
at dimensions 2 and 16 and lengths 65,128,1024. Fifty bounded fixtures execute
eight complete candidates each. Separate native temporal tests reach 65
transitions and exercise partial eligibility beyond the full CLI size bound.

The [independent algebra audit](FACTOR_AUDIT.md) compares both mixed residuals
against the original dense coefficients. The [validation audit](VALIDATION_AUDIT.md)
checks strict metadata, complete candidate ledgers, all 894 retained HF-06 arm
identities, eight dynamic twin pairs, and 14 controlled rejection cases.
The archive validator requires exactly 760 files and regenerates every request
and public planning input.

The [README](README.md) gives commands for the preserved archive, deterministic
bundle and fresh native replay. Every deterministic receipt, public plan and
suite field must match the recorded evidence. Host timings are excluded.

HF-01 through HF-06 retain their source and bundle bytes at
[parent commit `1799a699abcaf7a073b2625fa1638a0a6fcd5719`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/commit/1799a699abcaf7a073b2625fa1638a0a6fcd5719).
