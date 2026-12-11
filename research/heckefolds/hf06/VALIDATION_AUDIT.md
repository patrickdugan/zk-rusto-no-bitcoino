# HF-06 validation and evidence audit

This audit covers temporal residual evaluation while preserving the HF-03
structured Claims encoding. The HF-01 through HF-05 sources and bundles remain
frozen at parent commit `d807c84cc129466d0068ec99176396ab3664b1bd`.
Native measurements completed at source commit
[`0e6dea4750385a54db77454b3a709b25eabd246c`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/0e6dea4750385a54db77454b3a709b25eabd246c/research/heckefolds/hf06)
in [Actions run 48705227173](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48705227173),
job `149714579954`. The checks below passed against the recorded artifact.
The measurements and their scope appear after the validation contract.

## Component and candidate contract

Every candidate receives the same public statement and supplied retained
TurboSHAKE128 state. It computes the residual MLE, boundary MLE, boundary claim,
complete structured Claims frame, and the next 120 squeezed bytes. The public
statement contains the matrices, operator schedule, recurrence coefficients,
endpoints, and descriptor shape. The transcript cursor is also public.

Rho, projection weights, boundary weights, the MLE point, and all 1,600 retained
state bits enter through dynamic wires. Canonical Goldilocks range checks cover
every incoming field limb. Concrete zeros and ones in a fixture must preserve
the circuit shape selected from those public inputs.

The six primary candidates are:

| Arm | Residual evaluation | Boundary evaluation |
|---|---|---|
| `compact_dense_sparse` | Frozen HF-05 dense construction | Frozen sparse interpolation |
| `compact_dense_tensor` | Frozen HF-05 dense construction | Frozen equality products |
| `compact_tensor_sparse` | Frozen HF-05 tensor evaluation | Frozen sparse interpolation |
| `compact_tensor_tensor` | Frozen HF-05 tensor evaluation | Frozen equality products |
| `compact_interval_sparse` | Division-free interval sum for the next-row term, with direct schedule/coefficient sums | Frozen sparse interpolation |
| `compact_periodic_sparse` | Interval and residue-state sums when both public sequences have a verified bounded period; exact interval-arm fallback otherwise | Frozen sparse interpolation |

All candidates emit the exact structured Claims encoding used by HF-05. The
four frozen candidates must reproduce their old stage ledgers on every retained
HF-05 request. New candidates may change only residual component costs. Input
checks, adjoints, the boundary claim, sparse boundary evaluation, and Claims
absorption retain the corresponding frozen stages.

The component begins with supplied transcript state and challenge values. Full
WHIR authentication, prior transcript consistency, squeeze-to-field reduction,
and the rest of proof verification remain separate obligations. A receipt
identifies native checks, compiler counts, and bounded Boolean execution.

## Temporal indexing and zero challenge

Let time coordinates use the frozen MSB-first convention and let
`chi_t(x)` denote the equality polynomial for time row `t`. With zero-based
public arrays `schedule[j]` and `b[j]`, the residual temporal sums are

\[
P(x)=\sum_{r=1}^{n}\rho^{r-1}\chi_{r+1}(x)
     +\sum_{t=0}^{n-1}\rho^t b[t]\chi_t(x),
\]
\[
C_k(x)=\sum_{t=1}^{n}\rho^{t-1}
       [\operatorname{schedule}[t-1]=k]\chi_t(x).
\]

An anchored interval polynomial

\[
F_{L,U}(x)=\sum_{t=L}^{U-1}\rho^{t-L}\chi_t(x)
\]

uses nonnegative powers. The next-row term is `F[2,n+2)`, while the unmasked
operator sum is `F[1,n+1)`. The public coefficient term starts at zero. A period
mask for an operator must use phase `t-1`; the coefficient mask uses phase `t`.
These offsets need explicit cases around period and padding boundaries.

At rho zero, the three temporal contributions reduce to `chi_2(x)`,
`[schedule[0]=k]*chi_1(x)`, and `b[0]*chi_0(x)`. The evaluation therefore needs
the field convention `rho^0 = 1` without division by rho. Empty intervals,
singleton intervals, and intervals reaching the full padded cube must have
defined helper behavior.

Residue-state updates must accumulate both branches when they reach the same
residue. This occurs for period one and for higher bit weights modulo a
power-of-two period. The recurrence preserves the sum at that residue.

## Public period detection and fallback

The public detector tests candidate periods up to the declared cap of 32 and
verifies every element against its corresponding pattern position. It reports
the smallest valid finite-prefix period. A finite sequence of length at most
32 always admits its own length as a representation; labels describing
aperiodic controls must therefore include lengths above the cap.

The schedule period and coefficient period are separate public values. A
21-period schedule and a 32-period coefficient sequence can both qualify even
though their least common multiple exceeds the individual cap. Each temporal
sum uses its own period and phase.

The registered controls should cover period 21 at truncated lengths and shifted
phases, period 32 at length 65, a late perturbation that invalidates every
candidate period, and independent coefficient-only periodic and nonperiodic
cases. Noncontiguous original operator indices exercise the frozen active-index
remapping. Zero coefficients may specialize to public constants; secret values
never control period detection.

If either sequence lacks a verified period within the cap, the periodic
candidate must use the complete interval-arm lowering. Its component stage
counts should then equal that arm exactly. Eligibility and period metadata must
be reconstructed independently from the full public statement.

## Selection and transcript invariants

The selector minimizes component emitted nonfree gates, then component free
gates, then the fixed six-arm index. `fixture_output_checks` remains excluded.
Every candidate is available on every registered request because fallback
supplies a defined circuit. The four frozen candidates retain the previous
minimum as a member of the new portfolio.

The public planning API accepts only the complete public statement and incoming
cursor. Its public key binds the selector version, stable order, and all public
inputs. Planner metadata must expose the verified periods and eligibility while
excluding placeholder-dependent native outputs. Public plans must match the
full request's component costs and chosen arm.

Every compact candidate must match the independent Python functional values,
Claims byte length and digest, and raw squeeze. Bounded executions compare
both validity bits and the complete output payload. Counter and streaming
execution must report identical emitted totals. A selected execution record
reuses the chosen candidate's evidence and adds no extra execution.

Dynamic twins preserve the exact public statement, including its label, and
the cursor while changing field challenges and retained-state bytes. Their
component counts, public specialization metadata, public key, and selected arm
must remain identical. Comparator free-gate changes stay outside the score.

## Archive and replay contract

The archive verifier regenerates the fixed registry, requires the exact input
and result member set, and compares every request and public-plan input to the
regenerated bytes. Every archive-summary and fresh-replay entry point enforces
that registry before using native receipts.

Receipt validation checks type-strict metadata, stage order, exact totals,
frozen baseline identities, public period metadata, selector scores, complete
output evidence, and the declared component scope. Claims absorption must obey
the frozen TurboSHAKE128 block formula at the public cursor. A retained old
fixture must reproduce the four frozen HF-05 candidates exactly.

Malformed-input and stale-oracle cases count as rejection only with exit code
one and the controlled HF06 diagnostic prefix. Archive paths must be canonical
and unique, member and aggregate sizes stay bounded, and the archived lock must
match the published `Cargo.lock` bytes. Fresh replay compares all deterministic
receipt fields, exact public plans, and suite evidence; host timings are
excluded from receipt equality.

The cost unit remains an emitted AND-class or XOR/NOT-class gate before
upstream live-output skipping. Materialized ciphertext, garbling memory, and
full verifier latency require separate measurements.

## Recorded evidence

The recorded ZIP contains exactly 600 unique files. Its 1,512,102 bytes have
SHA-256
`e1b1eca238d931fa63485eddb5db964f5fb6a5f658f8a27fd869e1bc310eb392`.
The independent audit regenerated all 149 requests and their public planning
inputs, checked the exact member set, and verified the archived lock against
the published `Cargo.lock`. The measured source, archive digest, run IDs and
test totals are bound in [recorded_run.json](recorded_run.json).

| Evidence | Observed result |
|---|---:|
| Registered requests | 149 |
| Complete candidate circuits counted | 894 |
| Public planning requests | 149 |
| Candidate circuits counted by the public planner | 894 |
| Requests with bounded Boolean execution | 39 |
| Independently executed candidate arms | 234 |
| Retained HF-05 requests | 109 |
| Frozen-arm semantic identities against HF-05 | 436 |
| Dynamic twins preserving public inputs | 6 |
| Controlled malformed-input or stale-oracle rejections | 13 |
| Python tests | 34 passed |
| Rust tests | 23 passed |

The 34 Python tests comprise 11 algebra tests, 12 archive tests and 11 receipt
mutation tests. Receipt scaffolds carry an explicit artificial-data marker and
remain confined to unit tests. Native measurements come from the recorded
Actions artifact. The 13 rejection cases include a forged public period hint;
the public parser rejected its unknown field with the controlled HF06 error
and exit code one.

Every retained HF-05 request matches its previous input after changing the
request schema. Each of its four frozen arms matches the old complete semantic
receipt, including stage ledgers, templates, calls and execution evidence;
host durations are excluded. Both independent temporal formulas agree with
the reference residual on every registered request, including large requests
whose Boolean circuits were counted. All 234 executed arms match the checked
complete output bytes and counter totals.

An independent pass over the archived receipts reconstructed each period by
scanning the entire public sequence, rebuilt every public selection key,
recomputed candidate minima, and compared the public plans with the component
ledgers. It also checked compact frame lengths, digests, raw squeezes and the
exact TurboSHAKE block formula. New arms preserve every shared component stage.
Nine requests use fallback; their periodic and interval arms match in complete
semantic evidence after omitting the strategy name and host durations. The
six dynamic twins preserve public keys, period profiles and all component
stage counts.

## Measured outcome

The six-arm selector improves the emitted AND count on 90 requests and retains
the previous minimum on 59. The complete lexicographic comparison gives the
same split. All 149 selected counts are at most their best frozen HF-05
candidate. [circuit_summary.json](circuit_summary.json) contains the complete
per-request costs and stage ledgers.

| Selected arm | Requests |
|---|---:|
| `compact_periodic_sparse` | 84 |
| `compact_interval_sparse` | 6 |
| `compact_tensor_sparse` | 33 |
| `compact_dense_sparse` | 26 |
| `compact_dense_tensor` | 0 |
| `compact_tensor_tensor` | 0 |

Period detection marks 140 requests eligible. Among those, periodic evaluation
uses fewer AND gates than interval evaluation on 118 and more on 22. The nine
ineligible requests have identical interval and periodic costs. Eligibility
therefore supplies a valid arithmetic construction; the circuit selector
determines whether its measured cost wins.

The bounded mixed-period example at dimension one and 14 transitions records
this overhead directly. Its interval arm costs 5,141,999 AND gates, its periodic
arm costs 5,927,932, and the retained dense/sparse arm wins at 3,472,349. Its
dynamic twin reproduces the same choice. The schedule-period-33 control at
65 transitions falls back and selects the retained dense/sparse arm. These
results support keeping all six candidates available.

At dimension 16 and 1,024 transitions, the matching controls show how the gain
depends on the public schedule and coefficients:

| Public input | Schedule period | Coefficient period | Best frozen ANDs | Selected ANDs | Frozen / selected |
|---|---:|---:|---:|---:|---:|
| Registered Hecke fixture | 21 | 1 | 296,429,267 | 33,966,069 | 8.7272 |
| Generic commuting matrices | 21 | 1 | 293,599,682 | 31,136,484 | 9.4294 |
| Generic noncommuting matrices | 21 | 1 | 294,679,826 | 32,216,628 | 9.1468 |
| Aperiodic schedule, zero coefficients | None within 32 | 1 | 296,429,465 | 243,504,116 | 1.2173 |
| Registered schedule, aperiodic coefficients | 21 | None within 32 | 297,374,654 | 287,658,130 | 1.0338 |

The registered Hecke row saves 262,463,198 emitted AND gates, or 88.54% of its
best frozen component count. Its residual stage falls from 287,427,063 to
24,963,865. The three periodic matrix families save the same 262,463,198 AND
gates at this shape. This isolates the temporal schedule as the source of that
shared reduction. The aperiodic controls retain the interval construction and
show the smaller gains under its direct schedule/coefficient sums.

Across the registered matrix grid, the largest ratio is 11.1191 for generic
commuting matrices at dimension two and 1,024 transitions: 288,400,514 frozen
AND gates become 25,937,316. This ratio concerns emitted component gates under
the frozen compiler and transcript encoding.

The period-cap and phase controls pass with distinct public profiles. A
32-period schedule qualifies at length 65. A 21-period schedule combined with
32-period coefficients also qualifies, confirming that the two periods remain
separate. Period 33 and the late schedule mutation force fallback. Rotations
by 1, 7 and 20 retain period 21 and agree with the independent algebra at
their corresponding offsets. The registered boundary cases cover transitions
20, 21, 22, 41, 42, 43, 62, 63, 64 and 65 in both dimensions one and two.

## Scope of the result

The evidence establishes the component formulas, public period selection,
fixed byte encoding and counted candidate costs under the pinned source and
compiler. Full-component executions cover padded sizes up to 32 words; larger
rows combine native reference checks, independent algebra and compiler counts.
Native temporal gadget tests also execute 65-transition cases with period 32,
rotated period 21, independent coefficients and late-mutation fallback. Those
tests check rho zero, rho one and a cubic extension value. The recorded ZIP
keeps the full-component execution distinction explicit in every arm.

Structured Claims continue to serialize the public schedule and coefficient
arrays. Their length remains linear in the transition count. For the largest
Hecke row, Claims absorption still costs 2,188,800 AND gates and the residual
stage contributes 73.50% of the selected total. Whole-verifier performance,
post-liveness counts and materialized garbling remain outside these recorded
measurements.
