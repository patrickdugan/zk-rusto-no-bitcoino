# HF-04: Boolean cost of structured HeckeFold queries

Measured source: [`dcd6606426675985fd5faeedbf8a4d298049cadc`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/dcd6606426675985fd5faeedbf8a4d298049cadc/research/heckefolds/hf04).
Date: 11 December 2026. [Successful measured CI run](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48689766704).

## Result

At dimension 16 and 1,024 transitions, the structured Hecke query components
emit **297,088,379 nonfree gates**, compared with **2,990,270,788** for the dense
components. The dense/structured ratio is **10.0653**, a **90.0648% reduction**.
This includes construction from dynamic challenges, input range checks, both
multilinear evaluations, and binding the exact Claims frame into TurboSHAKE128.

All **27 registered HF-03 family/shape combinations** favor the structured
components. Their ratios range from **1.2403 to 10.1524**. Both generic controls
receive the same tensor optimization. Five additional tiny execution fixtures
favor the dense lowering, and the dense boundary evaluator uses fewer gates
throughout the registered grid. Those results identify where a compiler should
choose a different evaluation schedule.

The measurements count emitted Boolean gates. The complete authenticated WHIR
verifier remains outside this component boundary. The large instances use exact
composition of compiled primitive templates; ten small query circuits were
executed through the pinned compiler's streaming Boolean evaluator.

## Registered Hecke cases

Primary counts exclude the fixture's comparison with its known expected answer.
That comparison emits another 1,536 nonfree gates in each arm. All rho,
projection, boundary, point and retained-sponge-state inputs remain dynamic.
Matrices, schedules, recurrence coefficients, endpoints and byte lengths are
public compilation constants in both arms.

| Dimension | Transitions | Dense nonfree gates | Structured nonfree gates | Dense / structured |
|---:|---:|---:|---:|---:|
| 2 | 16 | 7,287,038 | 5,875,133 | 1.2403 |
| 2 | 128 | 54,013,885 | 37,869,873 | 1.4263 |
| 2 | 1,024 | 424,261,394 | 289,065,755 | 1.4677 |
| 8 | 16 | 25,805,180 | 8,676,257 | 2.9742 |
| 8 | 128 | 192,592,726 | 40,668,528 | 4.7357 |
| 8 | 1,024 | 1,523,349,980 | 291,868,811 | 5.2193 |
| 16 | 16 | 51,972,220 | 13,900,073 | 3.7390 |
| 16 | 128 | 378,843,552 | 45,891,906 | 8.2551 |
| 16 | 1,024 | 2,990,270,788 | 297,088,379 | 10.0653 |

The grid has two active operators and first-order words, with `b_r = 0`. The
small execution fixtures additionally exercise nonzero second-order coefficients,
remapped operator indices, zero and unit rho, padded Boolean points, and limbs
near the field modulus. These cases establish functional coverage for those
inputs; the grid's cost ratios describe its registered public statements.

## Generic controls

At dimension 16 and 1,024 transitions:

| Family | Dense nonfree gates | Structured nonfree gates | Dense / structured |
|---|---:|---:|---:|---:|
| hecke | 2,990,270,788 | 297,088,379 | 10.0653 |
| generic_commuting | 2,987,441,203 | 294,258,794 | 10.1524 |
| generic_noncommuting | 2,988,521,347 | 295,338,938 | 10.1190 |

The evidence attributes the improvement to the time/coordinate factorization,
reuse of the active adjoints, and shorter descriptor encoding. Public matrix
constants explain the small differences between families. The generic commuting
control uses a sparse companion matrix and an affine polynomial in it. The
Hecke adjoint construction costs 2,919,045 nonfree gates at this shape. The
noncommuting control also receives the
large reduction because the evaluator preserves the ordered schedule.

A claim that Hecke algebra itself supplies an additional folding advantage
requires a further controlled experiment with a Hecke-specific operation.
HF-03's small-characteristic algebra results remain separate evidence.

## Where the gates go

Largest Hecke case, with fixture comparison gates excluded:

| Stage | Dense nonfree gates | Structured nonfree gates |
|---|---:|---:|
| input_canonicality | 15,359 | 15,359 |
| adjoints | 2,919,045 | 2,919,045 |
| boundary_claim | 152,919 | 152,919 |
| form_construction | 1,876,987,894 | 0 |
| residual_mle | 926,680,690 | 287,427,063 |
| boundary_mle | 3,726,081 | 4,385,193 |
| claims_absorption | 179,788,800 | 2,188,800 |
| **Total** | **2,990,270,788** | **297,088,379** |

Input checks, adjoints and the weighted endpoint target match exactly in both
arms. The dense arm then constructs its coefficient vector before evaluating
it. The structured arm evaluates the factored expression directly from rho,
the projection, adjoints and public schedule. Arithmetic through the two MLEs
costs **2,810,481,988 versus 294,899,579** nonfree gates, a **9.5303 ratio**.
Transcript absorption raises the combined ratio to 10.0653.

The corresponding emitted free-gate totals are **6,697,219,725** and
**635,949,331**. They include the explicit XOR copies used to keep named-component
outputs consistent between the compiler's metadata and execution passes.

These are the costs of the implemented lowering schedules. General algebraic
factorization, alternative multiplier designs, and liveness pruning can change
them. The recorded counter charges every emitted gate before the upstream
executor's treatment of unreachable outputs. Actual garbling and ciphertext
storage were outside the run, so these totals should retain their gate units.

## Exact transcript binding

The pinned backend uses BLAKE3 for Merkle/PoW work. Its default Fiat-Shamir sponge
is **TurboSHAKE128**, which uses the final twelve Keccak-f rounds, a 168-byte rate,
and delimiter `0x1f`. The [transcript audit](TRANSCRIPT_AUDIT.md) traces the exact
Spongefish 0.9.0 source and the upstream WHIR Claims path.

Spongefish finalizes a clone when it draws challenges. A later nonempty absorb
resumes the retained absorbing hasher and discards the old reader. The supplied
state in this component is that retained hasher state. Each registered statement
uses its HF-03 byte cursor, `(247 + J) mod 168`, where `J` is the exact compact
statement JSON length. Diagnostic prefixes supply reproducible state values;
the circuit takes those state bits as inputs.

Two forms and two cubic-field evaluations add **80 framing bytes** beyond the
form encodings. At the largest Hecke shape, with retained cursor 67:

| Quantity | Dense | Structured |
|---|---:|---:|
| Complete Claims bytes | 1,573,002 | 18,996 |
| Keccak-p[1600,12] permutations | 9,364 | 114 |
| Transcript nonfree gates | 179,788,800 | 2,188,800 |
| Transcript free gates | 737,726,698 | 8,962,225 |

The hash-stage nonfree ratio is **82.1404**. With incoming cursor `c`, message
length `L`, and a 120-byte output, the permutation count is exactly
`floor((c + L) / 168) + 1`. Each dynamic-state permutation emits 19,200 AND gates.
The artifact validator checks this equation for every one of the 64 query arms.
The JSON ledger also records the minimum and maximum over all 168 possible
cursors. Those limits differ by at most one permutation per arm.

The returned 120 bytes still require three 40-byte reductions to become a
Goldilocks cubic challenge. Those reductions, the transcript prefix, outer
challenge derivation, final-point derivation, and the remaining WHIR protocol
belong to the surrounding verifier.

## Cases that favor dense evaluation

Constant propagation removes the dense boundary vector's padding and unused
branches. At the largest Hecke shape, its boundary MLE costs **3,726,081** nonfree
gates, while the current structured boundary schedule costs **4,385,193**, or
**17.69% more**. Every registered shape has this boundary-stage direction.
The compact boundary descriptor can be kept while a compiler evaluates the same
functional using the cheaper sparse interpolation schedule.

All five tiny execution fixtures also favor the dense total:

| Fixture | Dense nonfree gates | Structured nonfree gates | Structured overhead |
|---|---:|---:|---:|
| fixture-general-b-d2-n3 | 1,655,213 | 1,830,045 | +10.56% |
| fixture-high-limbs-d1-n1 | 401,774 | 695,847 | +73.19% |
| fixture-padding-point-d2-n3 | 1,636,013 | 1,830,045 | +11.86% |
| fixture-rho-one-d2-n1 | 709,218 | 984,094 | +38.76% |
| fixture-rho-zero-d2-n2 | 988,516 | 1,263,978 | +27.87% |

These fixtures have one to three transitions and dimension one or two. At this
scale, the structured residual's basis construction and separate boundary
products cost more than the dense vector after known-zero branches fold away.
A production compiler can select a lowering using the public statement and
its exact cost ledger. Establishing the crossover for other operator counts,
recurrence coefficients and field gadgets requires further measurements.

## Field and compiler checks

Both arms use canonical limbs in
`F_p[u]/(u^3 - 2)`, where `p = 2^64 - 2^32 + 1`. Each extension element encodes
as three little-endian 64-bit limbs. Input range checks are included. A cubic
product uses six base products; the [field audit](FIELD_AUDIT.md) gives the
formula and the bounds for the 128-bit Goldilocks reduction.

The independent Python oracle uses arbitrary-precision polynomial arithmetic
and serializes the exact Claims frame. It checks 144 dense/tensor comparisons
across arbitrary extension points and boundary cases. Its integer-lane Keccak
implementation agrees with [RFC 9861](https://www.rfc-editor.org/rfc/rfc9861.html)
TurboSHAKE test vectors and with hashlib SHA3-256 when configured for 24 rounds.
Rust conformance tests use pinned RustCrypto and Spongefish implementations.

The compiler audit identified an output-shape mismatch in the initial wrapper:
metadata gave every child output a fresh placeholder, while execution could
return a constant or input alias. The repaired wrapper emits explicit fresh
XOR-with-zero copies for all child outputs. A targeted regression exercises
constant and duplicate outputs, downstream folding and cache replay. Shortened
component keys carry a full-digest collision check. Both query arms use this
same wrapper.

The initial source also passed its registered suite. After the repair and the
protocol-cursor update, all nonfree stage counts stayed unchanged in the 64
arms. Hash free-gate changes exactly equal the added 1,600 output copies per
permutation. The repaired source supplies the preserved release measurements.

## Verification and provenance

The measured native run passed **15 Rust tests**, including the metadata alias
regression and fixed-circuit rejection of noncanonical limbs and a changed
retained state. The measured reference suite passed **12 Python tests**. Release
validation adds archive and controlled-error regressions, for **16 Python tests**.
All **64 query
arms** matched the native arithmetic, exact descriptor digest and expected XOF
output. **Ten bounded query circuits** additionally matched every executed
output and the exact gate ledger. **Nine malformed-input or stale-oracle cases**
were rejected with exit code 1. Those CLI cases check the component harness;
HF-02/HF-03 contain the full proof-mutation tests.

The preserved run used Rust 1.100.1, LLVM 23.1.5, Ubuntu 26.04.1, and x86_64. The
Boolean compiler is pinned to
`af374b4a5bb5a805ecaea749c61ff446986e8f10`. WHIR encoding semantics are pinned to
`6f8c499e64d004a9cff98f25e904939f96842780`. Cargo.lock has SHA-256
`ca181ad0784eaa47e9bf70587f3bce3b011ff7f08075ef5b6238912151444f9d`.

The exact Actions artifact contains the requests, receipts, environment and
resolved dependency lock:

- Run: [48689766704](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48689766704).
- Artifact ID: `16475453524`; ZIP size: **204,336 bytes**.
- SHA-256: `89e82ac4d99e7f9093031160d6bdc1a68454bf6001fc165c9c7d1644f7cf9347`.

`verify_recorded_run.py` regenerates all request bytes, checks the archive and
lock hashes, requires the complete paired receipt set, recomputes the summary,
and compares fresh circuit outputs with the recorded semantic fields. The
comparison path also regenerates the complete registered input set. Archive
checks reject path aliases, unsafe filenames and excessive aggregate sizes;
controlled harness rejections require exit code 1 with the adapter's diagnostic.
The archived dependency lock must equal the published lock byte for byte. The
standalone source/evidence bundle is deterministic; `hf04-bundle.sha256` records
its digest. HF-01 through HF-03 remain unchanged.

## Next experiment

The immediate compiler improvement is to choose each evaluation schedule from
its measured cost while retaining compact transcript encodings. The dense
boundary advantage and tiny-fixture crossover provide concrete targets.
A subsequent authenticated circuit must derive the retained state and its
challenges from the statement and commitment, then connect the MLE point and
remaining WHIR checks. The current 297-million-gate structured component gives
a measured cost to carry into that integration.
