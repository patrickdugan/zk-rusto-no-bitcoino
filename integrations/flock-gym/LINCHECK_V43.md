# V43: physically connected lincheck claim derivation

V43 derives the fixed Phi8 lincheck claims from V42's proof wires and computed
zerocheck outputs. The circuit emits both outgoing ring claims and all 93 scalar
inputs needed by the ordinary native matrix check. Its 80 field multiplications
expand to 54,000 AND gates and 864,000 ciphertext bytes under the pinned garbler.
All four local connected garblings passed.

**Acceptance boundary:** output bit zero retains V42's transcript and zerocheck
acceptance. V43 adds zero acceptance predicates. The real matrix equality remains
pending, alongside ring-switch and merged/assist endpoint checks. The receipts
identify matrix discharge as pending.

## Source and geometry

The reproduction overlay starts at sidecar commit
`d9352edb5ae5a884536385f23cb0fb4d89cf180a`. Native execution uses
[Flock d5050a6](https://github.com/succinctlabs/flock/tree/d5050a6baaccec3270c0609dd74c9f8d75dd5f24).
The audited workload remains the single full-count Phi8 union with `m=22`,
`nu=8`, `k_skip=6`, 14 column variables and eight lincheck rounds. Its 256 blocks
fill the eight-variable prefix, so the constant-pin evaluation is one. These
public restrictions are checked by the capture and replay parsers.

The ordinary native path returns a `MatrixAssertion`, then calls its real
matrix check. That check rebuilds the matrix contribution from the circuit. The
alternative `check_reported` method belongs to the accumulator route. V43's
instrumentation preserves the ordinary path and captures its actual endpoint.

One native control changes a scalar in the proof's correctly sized
`matrix_evals` pair. Ordinary verification still succeeds and returns identical
outgoing claims while the matrix check rebuilds its combined contribution from the real matrices.
The outgoing claim values come from lincheck interpolation and zerocheck.
Removing the pair fails the existing length check. This source behavior makes
the distinction between matrix reconstruction and reported-value checking
observable in the reproduction.

## Exact computation

The initial target is `alpha * A + B + beta`. Native round replay sets
`e0 = running + e1`, derives `c1 = e0 + e1 + einf`, and computes
`einf*r*r + c1*r + e0`. In characteristic two this becomes:

```text
running_next = running + e1 + running*r + einf*(r² + r)
```

Squaring and addition use linear XOR circuits. Each round therefore needs two
variable products. A separate reference retains the native three-product
formula, which the physical circuit matches across the registered controls.

The partial vector has 64 entries. An affine interpolation tree evaluates it
with 63 products. Independent controls use the product-form Lagrange formula,
including all 64 Phi8 nodes and six additional native probes. Reversal of the
eight sampled round challenges happens after round replay and before address
construction, matching the upstream code.

| Computation | Previous products | V43 products |
| --- | ---: | ---: |
| Initial target and full-count pin | 2 | 1 |
| Eight round updates | 24 | 16 |
| Partial-vector interpolation | 126 | 63 |
| Total | 152 | 80 |

The standalone input consists of 80 proof words, 36 computed zerocheck claim
words and 11 transcript challenges. The connected builder maps all 127 words
onto existing wires. It adds zero external input bits and preserves all 45,129
V42 output bits.

### Output layout

Each word is an F128 value encoded as 128 little-endian bits. Offsets below are
relative to the appended lincheck output, which starts at connected bit 45,129.

| First word | Count | Meaning |
| ---: | ---: | --- |
| 0 | 9 | Initial target and eight running round targets |
| 9 | 1 | Interpolated partial-vector value `w` |
| 10 | 8 | Reversed round coordinates `rr` |
| 18 | 8 | Inner zerocheck coordinates |
| 26 | 8 | Outer zerocheck coordinates |
| 34 | 18 | AB point and claimed value |
| 52 | 18 | C point and claimed value |
| 70 | 93 | Scalar inputs for the ordinary native matrix check |

The exported matrix-check inputs contain `alpha`, `beta`, the zerocheck skip point, eight
inner coordinates, eight reversed round coordinates, all 64 partial values,
eight pin coordinates, the pin evaluation and the final target. Public metadata
fixes `eta=None`, one full-count circuit type and the zero-drop row shape.
The captured ring intake checks all 36 outgoing AB/C words.

## Physical circuit and local measurements

| Quantity | Lincheck module | V43 connected circuit |
| --- | ---: | ---: |
| Input bits | 16,256 | 165,952 |
| Output bits | 20,864 | 65,993 |
| Gates | 1,966,047 | 40,837,988 |
| AND gates | 54,000 | 5,152,946 |
| XOR gates | 1,912,047 | 35,685,042 |
| Serialized netlist bytes | 23,676,044 | 490,319,852 |
| Ciphertext bytes at 16 bytes per AND | 864,000 | 82,447,136 |

The lincheck netlist SHA-256 is
`e419a9baa3e303bf0349de3c6aad6b400effdfb97c6a9c30c653eb082796c24a`.
The connected netlist SHA-256 is
`16f92736cc2e24b38e5f8eb77d1fe90f0d1821dc08d27b4c88bd03355efa0fcc`.

The pinned TRACE-05B garbler at
`795666a6ab0912b876aad3ef35b7f9dc187574dc` uses GSV revision
`af374b4a5bb5a805ecaea749c61ff446986e8f10`. Four separate local garblings
produced distinct ciphertext digests and matched every expected output bit.
Median garbling took 3.038390144 seconds, ordinary evaluation 2.454992503
seconds, GateTrace evaluation 2.520328315 seconds and cached input
authentication 0.493231831 seconds. Peak process RSS was 1,076,416,512 bytes.
These timings describe this host and circuit.

Each session authenticated 165,952 inputs and 65,993 outputs. Six malformed
netlist cases rejected. Wrong bits, labels, wire indices and output commitments
rejected in every session. Cross-session controls, seed replay and three
ciphertext mutations also passed. Temporary ciphertexts were removed after
measurement. Source-level and aggregate receipts remain shareable.

## Native parity and scope controls

Independent physical controls cover 137 cases and compare 2,858,368 output
bits. They exercise zero/one round challenges, every round message, partial
vector endpoints, coordinate aliases and the native interpolation probes.
The connected controls compare another 263,972 output bits across four cases.

| Connected fixture | V42 acceptance bit | Lincheck result |
| --- | ---: | --- |
| Honest upstream fixture | 1 | Claims and deferred assertion derived |
| Changed final C | 0 | Existing zerocheck rejection propagates |
| Changed first round message with repaired PoW nonces | 1 | Pending matrix target changes |
| Changed partial value with repaired PoW nonces | 1 | Witness claim changes; target remains fixed |

The repaired round fixture changes one proof bit and 209 nonce bits across 86
nonce sources. The repaired partial fixture changes one proof bit and 162 nonce
bits across 68 nonce sources. All 109 transcript PoW predicates pass after each
repair, and every zerocheck output remains unchanged. The fixtures demonstrate
the meaning of the upstream acceptance bit before matrix discharge.

The deterministic native proof supplies the separately checked complete-verifier
execution. Its real matrix inner product equals the pending target. The capture
records all 163 lincheck output words, the 93 matrix-check inputs and its 36-word ring
intake alias. Modular native replay retains the earlier V42, V38 and V37 checks.
Native replay receipts and parser controls record their exact coverage.

Eight new malformed-capture controls reject, alongside the four V41 and six
V42 controls. Their checks preserve the original native capture files. The
native physical replay covers 40,837,988 connected gates, the 1,966,047-gate
lincheck module, 5,218,269 zerocheck gates, 144,752,989 retained arithmetic
gates and 193,069,463 Merkle gates across the registered cases.

On the captured native proof, the retained V38/V37 path rejects both repaired
lincheck mutations while their V42 acceptance bit stays one. Those cases
establish the upstream flag's scope. The real matrix equality remains a
separate obligation in the physical composition.

## Full component ledger and matrix work ahead

[ledger_v43.py](ledger_v43.py) reproduces the prior ledger, conserves the original
5,480 PIOP products and replaces the 152-product lincheck charge once. The
replacement saves 48,600 AND gates, or 777,600 ciphertext bytes. The full
conditional component ledger becomes **1,074,099,120 bytes**. Its separate
31,575-product matrix charge remains included.

The matrix route comprises 62 Phi8 weight products, 11,801 row-tensor products
and 19,712 rank-contraction products. Using the current 24,024-gate multiplication
primitive, the archived balanced matrix transpose and rank-coefficient XOR
schedules already imply at least **776,463,080 gates**, or 9,317,556,960 bytes of
gate records. Tensor additions, contraction sums, equality and the connected
transcript add further work. This is a resource floor for the current chosen
construction; alternative circuits may have different costs.

The next matrix stage needs a streaming or segmented evaluator that bounds wire
storage before physical expansion. It can consume the exact 93-word output now
registered here, rebuild the real matrix contribution and enforce the pending
equality. Ring-switch and merged/assist endpoint discharge remain additional
obligations. Whole-verifier garbling has yet to be measured.

## Reproduction and artifacts

The included workflow rebuilds the netlists, checks registered circuit hashes,
garbles the connected component, captures the pinned native proof and compares
native values with physical output wires. Its final steps audit the parser
controls and archive aggregate receipts with a `SHA256SUMS` manifest.

`sources_v43.zip` is a deterministic source overlay on the base commit listed
above. `make_bundle_v43.py --check` verifies every member against the checkout.
The bundle excludes raw native proof captures, ciphertexts and generated
netlists. Generated source maps and captures stay in the reproduction directory.

`verify_artifact_v43.py ARTIFACT.zip METADATA.json OUTPUT_DIR` checks a downloaded
Actions artifact against its GitHub metadata digest and every internal
`SHA256SUMS` entry before extracting it. It also checks path safety and excludes
ciphertext, generated netlists and the raw native capture filenames.

## Hosted verification

[V43 run 48464660854](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48464660854)
passed both the garbling and native-connected jobs at code commit
[`dafc47bacc87c24aacf3ee95b87cf8eb2e603341`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/dafc47bacc87c24aacf3ee95b87cf8eb2e603341).
[Rust CI run 48464660907](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48464660907)
passed 21 tests, formatting, Clippy and the transaction fixture at the same code
commit. The hosted native replay exactly matches the local receipt.

| Hosted measurement | Median or peak |
| --- | ---: |
| Garbling | 2.072511190 seconds |
| Ordinary evaluation | 1.637666331 seconds |
| GateTrace evaluation | 1.724272974 seconds |
| Cached input authentication | 0.365813630 seconds |
| Process RSS | 1,077,506,048 bytes |

The garbling artifact contains 31 internal checksum entries; the native
artifact contains 46. Both ZIP digests and all 77 entries were independently
rehashed. The aggregate reports match the completed job logs, and both
comparator modes passed again on the downloaded artifacts.
[native_v43_receipt.json](native_v43_receipt.json) preserves the provenance and
measured results. The subsequent archive updates reports and packaging while
preserving every measured source file and the tested workflow.

The root crate and its application acceptance rules retain their existing
implementation. PQ security qualification, malicious-garbling qualification and
label acquisition remain separate research requirements.
