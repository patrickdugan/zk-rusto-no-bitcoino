# HF-05 validation and evidence audit

This audit covers arithmetic selection for the HF-03 compact query encoding.
It records the conditions required to interpret HF-05 gate counts and the
evidence used to check them. Review of the measured artifact passed for all 109
requests, including 186 bounded circuit executions and 109 public plans.

## Component statement

For a public statement and a supplied retained TurboSHAKE128 state, every
compact candidate must compute the same residual MLE, boundary MLE, and boundary
claimed value. Each must emit the exact HF-03 compact Claims bytes and the same
next 120 squeeze bytes. Public matrices, the operator schedule, recurrence
coefficients, endpoints, and descriptor lengths specialize the circuit. The
incoming sponge cursor is public.

Dynamic circuit inputs contain rho, projection weights, boundary weights, the
MLE point, and all 1,600 bits of retained sponge state. Every incoming field limb
must pass the canonical Goldilocks range check. A concrete fixture value of zero
or one must still enter through a dynamic wire.

The supplied state defines the component boundary. The circuit does not derive
that state from a protocol prefix, authenticate the challenge sequence, reduce
the 120 bytes to field elements, or verify the remaining WHIR proof. The fixture
comparison stage checks agreement with expected outputs. Its gates are recorded
separately from the selected verifier component.

## Candidate contract

| Receipt arm | Residual arithmetic | Boundary arithmetic | Claims encoding |
| --- | --- | --- | --- |
| `baseline_dense` | Frozen HF-04 dense coefficients and pruned interpolation | Frozen HF-04 dense/pruned interpolation | Dense covectors |
| `baseline_structured` | Frozen HF-04 tensor schedule | Frozen HF-04 equality products | HF-03 compact forms |
| `compact_dense_sparse` | Dense coefficients and pruned interpolation | Sparse/pruned interpolation | HF-03 compact forms |
| `compact_dense_tensor` | Dense coefficients and pruned interpolation | Tensor equality products | HF-03 compact forms |
| `compact_tensor_sparse` | Tensor schedule | Sparse/pruned interpolation | HF-03 compact forms |
| `compact_tensor_tensor` | Tensor schedule | Tensor equality products | HF-03 compact forms |

All four compact candidates must agree byte for byte on Claims and squeeze
output. The structured baseline supplies an additional regression check for
those bytes. The dense baseline retains its own dense Claims frame and its own
expected squeeze. All six arms evaluate the same mathematical functionals.

HF-01 through HF-04 and their recorded bundles remain frozen. The two baseline
arms must reproduce HF-04 stage counts on every retained HF-04 request. The
compact tensor/tensor candidate should reproduce the structured baseline's
entire component ledger because its arithmetic and encoding coincide.

## Public selection rule

Let `component_gate_counts` be the sum of the first seven stages, with
`fixture_output_checks` excluded. The selector minimizes

\[
(\text{nonfree gates},\ \text{free gates},\ \text{stable arm index})
\]

over the four compact candidates. The stable order is part of the public
selector version. A receipt must contain every candidate's score and the
selected arm, so the archive verifier can recompute the minimum.

A public planning request contains only the public statement and cursor.
Its public-key digest binds the selector version and stable order alongside
those inputs. The key's encoding must have a documented canonical form and an
independent Python implementation. Plan results must match selection from a
full request for the same statement and cursor.

Circuit construction may inspect public scalars, constants, and wire aliases.
It must not inspect concrete dynamic values to select a schedule or remove
gates. Expected fixture bytes may affect only the excluded fixture-comparison
stage. The receipt's component score must remain fixed when valid dynamic
inputs change under an identical public statement and cursor.

## Required evidence checks

The request registry is regenerated independently during every archive-summary
entry point. Request bytes must equal that registry exactly, including which
fixtures require Boolean execution. Each registered request has six distinct
arm records and one selector result.

For each arm, validation checks the exact eight-stage order, nonnegative integer
counts, stage sums, and component totals after removing fixture comparisons.
Python booleans cannot pass as integer gate counts. Shared canonicality,
adjoint, and boundary-claim stages must agree across arms. Compact absorption
stages must agree, since their frame bits and public cursor agree. Each recorded
Claims absorption count must satisfy

\[
G_{\rm AND}=19{,}200
\left(\left\lfloor\frac{c+L}{168}\right\rfloor+1\right),
\]

where `c` is the supplied cursor and `L` is the Claims byte length. The final
permutation produces the requested 120 bytes, which fit within one 168-byte
TurboSHAKE128 rate block.

The frozen baseline ledgers provide a second cost oracle. Common stages come
from either baseline. Form construction and residual evaluation come from the
chosen residual schedule's baseline, while boundary evaluation comes from its
chosen baseline. Claims absorption always comes from the structured baseline.
Filling the sparse boundary vector only assigns wires, so it adds zero gates to
form construction. This stage-by-stage reconstruction must reproduce each
compact candidate's component score exactly. It also isolates any savings due
to arithmetic from those due to the compact encoding.

Every compact arm's Claims length, digest, squeeze, and native functional values
must match independently generated expectations. The validator recomputes
compact invariants from the arm records and verifies any top-level invariant
flags against those results. Large profiles carry native reference outputs;
only fixtures with `execution.performed = true` supply gate-execution evidence.

Bounded executions must compare the entire output vector, including both
validity bits, all functional outputs, full Claims bytes, and the squeeze.
Executed gate totals must equal the memoized counter's totals. A designated
dynamic-invariance test must use the identical public statement and cursor
while changing valid challenge values and retained-state bytes. It must compare
the selected strategy and component counts. Raw-wire mutation tests must also
show that noncanonical limbs fail the circuit's validity bit and a changed
retained state fails the fixed expected squeeze.

The parameter sweep must exercise low dimensions and short recurrences, where
dense residual construction can win, together with the HF-03 registered grid.
Lengths around time-padding boundaries, nonzero recurrence coefficients, and
different active-operator counts cover schedule branches. Each request profiles
all four compact combinations and both baselines. Synthetic selector tests
must force primary-cost ties and full cost ties, so secondary free-gate cost
and stable order are exercised even when the measured grid has unique minima.

Malformed-input fixtures pass only when the adapter exits with code 1 and its
controlled diagnostic prefix. A panic, signal, or arbitrary process failure
does not establish a successful rejection. Archive tests must preserve the
HF-04 checks for canonical member paths, bounded member and aggregate sizes,
unique receipt names, and exact equality between the archived and published
Cargo.lock bytes.

## Gate-count interpretation

The ledger measures emitted gates before liveness pruning. Named component
boundaries copy outputs through explicit XOR-zero gates; these copies contribute
to the free-gate column. Template caching must retain normalized constant and
alias patterns, and detect truncated-key collisions. Actual bounded execution
checks the resulting totals against the upstream streaming evaluator.

The selector therefore finds the minimum emitted count within its four compact
schedules. A later optimizer can change the live circuit and the ranking.
Ciphertext bytes, garbling memory, online latency, and a complete proof
verifier's cost require separate measurements.

## Source review

The frozen HF-04 [query builder](../hf04/circuit_adapter/src/query.rs),
[counter and execution harness](../hf04/circuit_adapter/src/harness.rs),
[request parser](../hf04/circuit_adapter/src/model.rs),
[receipt validator](../hf04/run_suite.py), and
[archive verifier](../hf04/verify_recorded_run.py) were inspected for this audit.

Source review of HF-05 [query.rs](circuit_adapter/src/query.rs) confirms that
schedule choice changes the arithmetic branches while compact frame
construction retains the HF-04 structured encoding. Expected fixture values
enter after Claims absorption, in `fixture_output_checks`.
[model.rs](circuit_adapter/src/model.rs) accepts a separate bounded public-plan
request containing only a statement and cursor. Its internal zero placeholders
still allocate fresh dynamic input wires during circuit construction.

In [main.rs](circuit_adapter/src/main.rs), the public selector key uses compact
UTF-8 JSON with recursively sorted object keys. The selector explicitly includes
the stable index in its minimum-cost tuple. Full comparison validates the
seven-stage decomposition and requires tensor/tensor to match the structured
baseline's whole ledger. The selected-execution record refers to the chosen
candidate's existing execution, so six executed arms contribute six independent
evaluations per request.

Rust tests cover synthetic score ties, equality of every compact candidate's
component costs between a high-limb fixture and public planning, raw-wire
canonicality failures, changed retained state, and rejection of dynamic fields
in public-plan requests.

The [archive verifier](verify_recorded_run.py) requires exactly 440 files for
the 109-request registry. It checks every public-plan input against regenerated
bytes and validates all six arms before deriving a result row. Replayed receipts
exclude timing fields from equality; public plans and suite evidence compare
exactly. An immutable byte snapshot caches the generated registry within a
process, while each validation receives a fresh decoded copy.

Ten [archive tests](test_archives.py) passed locally. They cover path aliases and
size limits, exact file manifests, coherent attempts to replace the request
registry, suite filename and JSON-type changes, altered public-plan inputs,
published lock equality after a digest update, and controlled rejection codes.
Extraction also rejects an existing symlink that would send a write outside the
chosen destination.

Review led to explicit checks for JSON types in receipt metadata and for the
public key derived from each supplied planning request. The receipt validator
also binds its scope, constant policy, optimization policy, and gate-count
semantics to the native contract. Mutation tests exercise these checks while
marking their synthetic receipts as test data. All 40 Python tests passed:
nine algebra tests, 21 receipt-contract tests, and ten archive tests.

## Measured artifact review

The native run used source commit
[`89e80585cb5f153a229a88f1811b21deb45a9327`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/89e80585cb5f153a229a88f1811b21deb45a9327/research/heckefolds/hf05)
in [Actions run 48700481978](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48700481978).
The circuit job was `149698517617`. Its 20 Rust tests passed, including the six
HF-05 tests and 14 imported helper tests. The preserved
[native artifact](hf05-circuits-recorded.zip) contains 440 files and 1,132,269
compressed bytes. Its SHA-256 is
`a735fc92176b3d1bc947c51544a3ea3dc7d09566e8e80420cb75473319c1a28d`.

An independent receipt pass read that ZIP directly and checked the selected
minimum, public-key digests, public-plan request hashes, stage totals, and
compact output agreement. It compared every frozen baseline against the
preserved HF-04 receipts, including template counts and component-call counts.
All 32 retained requests matched those baseline records exactly.

Full archive validation also passed against the independently regenerated
registry and produced [circuit_summary.json](circuit_summary.json). This check
bound all request and public-plan bytes, the exact file manifest, the recorded
dependency lock, and every receipt used in the summary. Final publication and
fresh CI replay are tracked separately from this measured-artifact audit.

| Evidence | Verified count |
| --- | ---: |
| Registered requests | 109 |
| Counted query arms | 654 |
| Requests with bounded Boolean execution | 31 |
| Executed query arms | 186 |
| Public plans checked against full requests | 109 |
| Candidate profiles inside those public plans | 436 |
| Dynamic twins with unchanged public keys and component ledgers | 4 |
| Controlled harness rejections | 12 |

Every compact arm has the same native functional outputs, Claims digest and
length, compiled frame length, and squeeze for its request. The 31 execution
fixtures additionally report matching complete evaluated output payloads and
exact counter/executor gate parity in every arm. All four compact execution
digests agree within each executed request. The selected-execution record
reuses the selected candidate's evidence, as its schema states.

The measured selector chose `compact_tensor_sparse` for 87 requests and
`compact_dense_sparse` for 22. The direct stage reconstruction passed for all
compact profiles. Each chosen compact circuit uses fewer nonfree gates than
the structured baseline. At the largest Hecke shape, the selected circuit uses
296,429,267 nonfree gates and 634,570,957 free gates. The nonfree saving against
the structured baseline is 659,112, or 0.221857%; the dense baseline uses
2,990,270,788 nonfree gates at that shape.

### Dense-baseline exceptions

The dense encoding wins on nonfree count in five requests. Each difference is
19,200 gates, corresponding to one additional Keccak permutation required by
the compact frame at that request's public cursor.

| Request | Dense baseline nonfree | Selected compact nonfree |
| --- | ---: | ---: |
| `fixture-high-limbs-d1-n1.json` | 401,774 | 420,974 |
| `fixture-high-limbs-d1-n1.twin.json` | 401,774 | 420,974 |
| `hecke-d1-n1.json` | 401,420 | 420,620 |
| `hecke-d1-n2.json` | 510,951 | 530,151 |
| `hecke-d2-n1.json` | 714,153 | 733,353 |

Four further requests tie on nonfree cost while the dense baseline uses fewer
free gates. These are `fixture-rho-zero-d2-n2.json` by 367 free gates,
`fixture-rho-one-d2-n1.json` by 364, `hecke-d1-n3.json` by 172, and
`hecke-d4-n1.json` by 364. Thus the dense baseline wins the full lexicographic
cost comparison on nine requests. These outcomes preserve the declared scope
of selection over the four compact candidates.

The artifact demonstrates the component boundary described above. Larger
profiles supply exact emitted counts and native reference values; their circuit
outputs were not evaluated. Full transcript authentication, post-liveness gate
counts, and materialized garbling costs remain outside this evidence.
