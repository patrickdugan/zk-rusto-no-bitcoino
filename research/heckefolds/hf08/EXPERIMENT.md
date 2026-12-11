# HF-08: direct weighted coefficient fold

Parent: `129c3cc2541c35af21de23ad05426d3974f93e6b`.

The registered arithmetic change adds `compact_weighted_b_sparse` to the eight
HF-07 candidates. The compiler measures complete component costs and selects
by emitted nonfree gates, free gates, and stable order. Every candidate uses
the frozen HF-03 Claims encoding. Public matrices, operator schedule,
coefficients and endpoints stay in the statement. All field challenges and
the retained transcript state are dynamic circuit inputs.

For a coefficient vector of length `2^s`, the new evaluator computes

\[
H_s(c)=\sum_{u=0}^{2^s-1}c_u\rho^u\chi_u(x_{\ell-s},\ldots,x_{\ell-1}).
\]

Writing `z=x[ell-1-s]`, it applies

\[
H_{s+1}(c)=(1-z)H_s(c_{\rm left})+
z\rho^{2^s}H_s(c_{\rm right}),\qquad H_0(c)=c_0.
\]

The full coefficient vector is padded with zeros to the time cube. A tree
node's cache key is its complete public subvector, including its length.
Consequently equal subvectors at one depth reuse output wires; vectors at
different depths remain distinct. The interval engine shares rho squares,
coordinate complements and weighted coordinates with this fold. Equal left
and right child wires use their common value times the sum of their weights.
All rho exponents are nonnegative. A zero rho requires no special case.

An arbitrary length-n vector still requires O(n) arithmetic in the worst
case. The host cache stores complete vectors as keys, so its unshared key
storage can grow as O(n log n). Public vector processing and Claims encoding
also retain their length dependence. Repeated blocks reduce emitted circuit
work when the full public vectors match.

The operator schedule uses the complete verified finite-prefix period when
one exists at cap 32. The arbitrary-schedule path uses the frozen linear-mask
formula. If all b entries vanish, the whole candidate delegates exactly to
HF-06 periodic arithmetic for an admitted schedule, or interval arithmetic
otherwise. Its full gate ledger, component calls and template count must
match that delegate.

## Fixed registry

The 45 requests contain a retained subset of 42 HF-07 requests:

- The original dimension-16, length-1,024 irregular-coefficient target.
- Every one of the 24 factor-grid statements.
- Nine bounded HF-07 mixed-factor execution fixtures and their two dynamic
  twins, which cover zero and one rho.
- The five period-cap and late-mutation statements.
- The high-limb fixture at dimension one and one transition.

Three controls add a repeated length-64 coefficient block at dimension 16 and
1,024 transitions, arbitrary full-field coefficients at the same shape, and
an arbitrary full-field vector at dimension one and 65 transitions. The
registered generator fixes every coefficient before any native gate result.

All nine candidates are counted for every request. Twelve bounded requests
execute their complete Boolean query circuits. Each request gets a separate
public plan, which accepts only the statement and incoming cursor. The two
dynamic twins must preserve selection and component costs.

Separate native temporal tests execute the full weighted residual at length
65 for both a period-21 schedule and a schedule whose final entry defeats
every admitted period. They use zero, one and cubic rho values, high-limb
coordinates, interior zero coefficients, noncontiguous operator labels, and
an independent direct-sum oracle. These tests reach the linear-operator path
that the 32-word whole-query execution bound cannot cover.

## Gates for reporting

Retained candidate receipts must match every deterministic field of the
preserved HF-07 receipt for the same statement. The independent Python fold
must match the original dense functional on every registered request. The
strict native receipt validator checks stage totals, component selection,
Claims bytes, execution evidence and public-plan consistency. It also
requires the existing malformed/stale-input rejection cases.

Report the ninth candidate's losses and every public selector outcome.
Operation counts from Python supply algebra checks. Native Boolean component
counts supply gate measurements. Full WHIR authentication, transcript-prefix
consistency, garbling payloads and whole-verifier timing remain later work.
