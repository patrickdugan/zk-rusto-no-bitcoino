# HF-06 validation and evidence audit

This audit covers temporal residual evaluation while preserving the HF-03
structured Claims encoding. The HF-01 through HF-05 sources and bundles remain
frozen at parent commit `d807c84cc129466d0068ec99176396ab3664b1bd`.
Native HF-06 measurements and the recorded artifact are pending at this
checkpoint.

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
HF-05 request. New candidates may change only residual evaluation costs. Input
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
power-of-two period. The recurrence must preserve these collisions rather than
overwrite one contribution.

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
