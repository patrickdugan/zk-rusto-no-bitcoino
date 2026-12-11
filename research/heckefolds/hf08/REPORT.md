# HF-08: measured weighted coefficient folding

The original dimension-16, 1,024-transition Hecke control now uses
**78,701,466 emitted nonfree gates**, compared with **247,851,319** for the
best frozen HF-07 candidate. The reduction is **169,149,853 gates (68.2465%)**.

The nine-candidate selector improves 26 of the 45 registered requests and
preserves the HF-07 minimum on 19. Of the 42 retained HF-07 requests, 23
improve and 19 tie. All three newly registered coefficient controls improve.
Every one of the 336 retained candidate identities matches the preserved
HF-07 evidence after excluding host timings.

Native source:
[`92c0ca340acde4d165241d2a3b5807a49e806db1`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/commit/92c0ca340acde4d165241d2a3b5807a49e806db1).
The [recording run](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48725281428)
passed compilation, 32 Rust tests, the registered native suite and its public
plans. [recorded_run.json](recorded_run.json) identifies its archive and
[circuit_summary.json](circuit_summary.json) preserves all candidate counts
and stage ledgers.

## The new arithmetic

For a public coefficient subvector of length `2^s`, HF-08 computes

\[
H_s(c)=\sum_{u=0}^{2^s-1}c_u\rho^u\chi_u(x_{\ell-s},\ldots,x_{\ell-1}).
\]

With `z=x[ell-1-s]`, the direct recurrence is

\[
H_{s+1}(c)=(1-z)H_s(c_{\mathrm{left}})
+z\rho^{2^s}H_s(c_{\mathrm{right}}),\qquad H_0(c)=c_0.
\]

Padding the complete coefficient vector with zeros gives the previous-state
term B. The new candidate shares rho squares, coordinate complements and
weighted coordinates with its interval engine. A cache of complete public
subvectors reuses identical outputs at each depth. A key includes the vector's
length, preserving the coordinate alignment when the same coefficients occur
at different depths. Equal child wires factor through the sum of their two
weights. Every exponent remains nonnegative, so rho zero follows the same
polynomial identity.

The operator schedule uses its verified complete period when that period is
at most 32. Otherwise, the candidate evaluates the operator masks linearly.
All-zero b delegates the whole component to the frozen periodic or interval
candidate, with exact ledger comparison. The public planner measures this
ninth candidate alongside all eight HF-07 choices and selects the complete
minimum by nonfree gates, then free gates, then stable order.

Worst-case circuit arithmetic for arbitrary coefficients remains O(n).
Storing complete public subvectors as cache keys can require O(n log n) host
storage. Public statement processing and the Claims encoding also retain
their dependence on n. [EXPERIMENT.md](EXPERIMENT.md) fixes the implementation
rules and registered inputs.

## Original Hecke target

The entire improvement occurs in residual evaluation. Other component
stages retain their exact HF-07 counts.

| Quantity | Best HF-07 | HF-08 selected |
|---|---:|---:|
| Complete component nonfree gates | 247,851,319 | **78,701,466** |
| Residual MLE nonfree gates | 238,845,269 | **69,695,416** |
| Complete component free gates | 532,249,579 | **175,265,808** |
| Claims bytes | 18,996 | 18,996 |
| Claims absorption nonfree gates | 2,188,800 | 2,188,800 |

The previous 287,658,130-gate HF-06 minimum appears in the frozen HF-07
report. Comparisons in this report use HF-07's stronger 247,851,319-gate
minimum for this exact public statement.

## Matched factor grid

HF-08 retains all 24 HF-07 factor-grid statements. Sixteen improve. The
following rows all have dimension 16 and 1,024 transitions.

| Public schedule and coefficients | Best HF-07 | HF-08 selected | Reduction |
|---|---:|---:|---:|
| Original irregular-coefficient control | 247,851,319 | **78,701,466** | **68.2465%** |
| Grid: periodic operators, irregular b | 251,101,965 | **84,481,424** | **66.3557%** |
| Grid: irregular operators, periodic b | 248,678,996 | **247,799,883** | **0.3535%** |
| Grid: both periodic | 39,145,926 | **37,768,888** | **3.5177%** |
| Grid: both irregular | 290,909,730 | 290,909,730 | 0% |

The original control draws coefficients from `{0,1,2,7}`. The matched grid
uses the HF-07 alphabet `{0,2,p-1,123456789,7}`. Comparisons use the same
statement for each candidate within a row.

The fully periodic row also improves because the shared weighted fold
provides another concrete representation of its coefficients. The selector
continues to measure that representation against the existing residue method.

## New coefficient controls

The fixed experiment adds a repeated length-64 block, which exceeds the
period cap, and two arbitrary full-field coefficient vectors. The large
controls both have dimension 16 and 1,024 transitions with the registered
period-21 operator schedule.

| Coefficient control | Best frozen HF-07 portfolio | HF-08 selected | Reduction |
|---|---:|---:|---:|
| Repeated 64-entry block | 250,748,969 | **37,362,339** | **85.0997%** |
| Arbitrary full-field coefficients | 268,412,684 | **98,294,371** | **63.3794%** |

The repeated-block case supplies the largest registered reduction. The
full-field control establishes a measured benefit outside the small alphabets
used by the retained Hecke control and factor grid. All three new controls,
including the dimension-one, 65-transition full-field case, appear in the
complete summary.

The bounded trailing-zero fixture improves from 6,431,056 to **6,053,239**
nonfree gates, a **5.8749%** reduction. It executes its complete Boolean
component. Its original 30-entry coefficient array remains in the statement.

## Where the new candidate costs more

The weighted candidate beats the frozen HF-07 minimum on 26 requests, ties
on one and costs more on 18. Complete selection preserves the minimum in
all 45 cases.

| Example | Best HF-07 | Weighted candidate | Selected result |
|---|---:|---:|---:|
| Both irregular, d16/n1024 | 290,909,730 | 294,518,152 | 290,909,730 |
| Bounded operator fixture, d1/n14 | 3,469,610 | 4,595,083 | 3,469,610 |
| High-limb fixture, d1/n1 | 420,974 | 683,581 | 420,974 |

The arbitrary-schedule path constructs linear operator masks and a separate
weighted coefficient fold. The frozen interval candidate can share its time
basis and powers across both factors. At small shapes, frozen dense or tensor
arithmetic also retains lower measured costs. The archive preserves these
losses alongside every win.

| Selected candidate | Requests |
|---|---:|
| Weighted coefficients | 26 |
| Frozen tensor/sparse | 9 |
| Frozen dense/sparse | 6 |
| Frozen interval | 3 |
| Frozen whole-periodic | 1 |

## Verification and replay

| Check | Result |
|---|---:|
| Published Python tests | 15 passed |
| Rust tests in recording run | 32 passed |
| Registered requests | 45 |
| Complete candidate profiles | 405 |
| Complete Boolean query executions | 108 across 12 requests |
| Separate public plans | 45, covering 405 candidate profiles |
| Retained HF-07 candidate identities | 336 passed |
| Dynamic twin pairs | 2 passed |
| Controlled malformed/stale-input rejections | 14 passed |
| Exact archive member set | 184 files |

The source run contained the initial eight algebra tests. The published
suite adds receipt mutations and archive-format checks, bringing its total
to 15. Native source files retain their measured bytes.

Separate native tests execute complete 65-transition temporal circuits for
both a period-21 schedule with irregular coefficients and a schedule whose
last entry defeats all admitted periods. The tests compare every temporal
output with independent direct sums at zero, one and cubic rho, using
high-limb coordinates and noncontiguous operator labels. They cover the
weighted evaluator's arbitrary-schedule path beyond the whole-query bound.

The strict archive validator regenerates every request, validates each
receipt and public plan, checks the exact archive member set and native
lockfile, then reconstructs the summary. A second audit read the raw ZIP
and independently recomputed the headline savings, the selector minima,
all 405 stage totals and the 336 retained identities.

The native archive is 636,830 bytes with SHA-256
`174206bd925b2946566ec3b95cfcf449bde55edb3c34d70138f5081397e102e9`.
Replay commands and deterministic bundle checks appear in [README.md](README.md).

## Component boundary

The measurements count emitted component gates before liveness pruning.
Large statements use exact compiled primitive composition. The 12 bounded
requests execute all nine complete Boolean query circuits. The component
checks canonical field inputs, calculates adjoints and boundary claims,
evaluates both MLEs, absorbs the exact HF-03 structured Claims frame, and
returns the raw 120-byte TurboSHAKE squeeze.

Full WHIR authentication, transcript-prefix consistency, squeeze-to-field
reduction, materialized garbling and whole-verifier timing require further
integration. The current results establish an arithmetic component improvement
and preserve the existing public statement and transcript encoding.
