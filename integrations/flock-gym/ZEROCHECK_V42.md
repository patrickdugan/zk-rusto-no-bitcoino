# PQGC-01B V42: connected Phi8 zerocheck

V42 enforces the fixed Phi8 zerocheck arithmetic inside the circuit that computes V41's complete transcript. Its C interpolation and final AB equality use the same proof observations and derived challenges as the transcript. The captured native proof passes the connected circuit and the existing modular V38/V37 arithmetic and Merkle replay.

The profile remains the 256-block Mixed boolean fixture with Slim parameters at `succinctlabs/flock@d5050a6baaccec3270c0609dd74c9f8d75dd5f24`. It has `m=22`, `k_skip=6`, seven friendly coordinates and 16 multilinear rounds. The [registered public configuration](public_config_v41.json) fixes the transcript domain, statement metadata and cap geometry. Whole-verifier acceptance still requires the lincheck, ring-switch, merged/assist endpoints and matrix arithmetic.

## Exact circuit

| Quantity | V41 transcript | V42 connected zerocheck |
| --- | ---: | ---: |
| External input bits | 165,824 | 165,952 |
| External input bytes | 20,728 | 20,744 |
| Output bits | 33,861 | 45,129 |
| Boolean gates | 33,653,671 | 38,871,941 |
| AND gates | 4,954,447 | 5,098,946 |
| Ciphertext at 16 bytes per AND | 79,271,152 bytes | 81,583,136 bytes |
| Serialized netlist | 403,979,520 bytes | 466,643,832 bytes |

V42 adds **144,499 AND gates**, which contribute **2,311,984 ciphertext bytes** under the current 16-byte-label garbler. The standalone arithmetic module contributes 144,498 of those gates; the remaining gate joins its acceptance bit to V41's nonce conjunction. XOR gates add evaluation work and serialized netlist space.

The [connected registration](connected_zerocheck_v42_receipt.json) pins its netlist to SHA-256 `64e4122e30f522e56015afb471c1b86bf63564f51e8152bb9fae8732e02a999a`. The [standalone arithmetic registration](zerocheck_v42_receipt.json) pins `4c31cecb3ce90c34d0613a14d816203310c454e9429e25240da748a642457d79`, with 5,218,269 gates, 24,192 input bits and 11,267 output bits.

V41's original 20,728 input bytes retain their mapping. The proof's final C value adds 16 bytes. It has a separate equality because the pinned verifier leaves that field outside the transcript observations. Batch inverses are computed inside the circuit, so the input requires no inverse witness.

## Full conditional component ledger

The [ledger audit](ledger_v42_receipt.json) traces V41 to the deterministic-inverse branch used by V23 and V26. That ledger already charged zerocheck 228 base-field products and 20 direct inverses, totaling 288,900 AND gates. V42 replaces those charges with its measured 144,498 arithmetic gates and one connection gate.

| Ledger item | Conditional ciphertext bytes |
| --- | ---: |
| V41 full component estimate | 1,077,187,136 |
| Earlier zerocheck charge removed | −4,622,400 |
| V42 arithmetic and connection added | 2,311,984 |
| Updated full component estimate | **1,074,876,720** |

Run `python3 integrations/flock-gym/ledger_v42.py` to reproduce each ledger adjustment from V20 through V42. Passing a pristine pinned Flock checkout as its argument also verifies the upstream source hashes used for attribution.

The estimate falls by 2,310,416 bytes. Its other component estimates and remaining acceptance obligations continue to apply. The 81,583,136-byte result above is the actual garbled transcript-plus-zerocheck component; the full ledger has yet to be measured as one complete verifier.

## Shared sources and outputs

The connector physically instantiates both pinned netlists and joins their wires. It maps 162 proof words from V41: two 64-word interpolation messages, 16 pairs of round messages and the final A/B values. Twenty-six transcript-derived words supply nine outer coordinates, the skip challenge and all 16 round challenges. The final C field completes the standalone module's 189 field inputs.

| Connected output region | Bit position | Meaning |
| --- | ---: | --- |
| Connected acceptance | 0 | V41 nonce conjunction AND zerocheck acceptance |
| Existing V41 outputs | 1–33,860 | Original derived values and transcript diagnostics |
| Preserved V41 acceptance | 33,861 | All 109 nonce predicates |
| Zerocheck acceptance | 33,862 | C equality AND final AB equality |
| C equality | 33,863 | Computed C(z) equals the proof field |
| Final AB equality | 33,864 | Last running claim equals A times B |
| Scalar diagnostics | From 33,865 | 52 field words |
| Returned zerocheck claim | After diagnostics | 36 field words |

The diagnostics include C(z), the combined interpolation, all 17 running claims, 16 reconstructed zero evaluations, the final product and all 16 inverse factors. The returned claim contains the skip point, 16 round challenges, 16 equality coordinates, final A/B and checked C(z). These outputs make the next lincheck connection directly reviewable.

The six initial zerocheck samples stay bound by V41. Native arithmetic uses the equality point beginning at coordinate six, which contains the seven friendly constants followed by the nine outer samples.

## Arithmetic and exact edge behavior

The two 64-word interpolation messages lie on the affine Phi8 set with indices 64 through 127. The combined polynomial has zero values at indices zero through 63 and AB plus C values at the upper 64 nodes. An affine recursion evaluates each 64-node interpolant with 63 field products. Multiplying their sum by the normalized six-dimensional subspace polynomial adds one product, for **127 interpolation products**.

The recursion uses fixed linear maps for subspace-polynomial evaluation. It also works when the challenge equals a Phi8 node. This covers the native interpolation branches without division by a challenge-dependent node difference.

For each weighted round, the native verifier reconstructs the zero evaluation as

```text
g0 = (running + r_eq * g1) * inverse(1 + r_eq)
```

Here addition is field XOR. The circuit evaluates the next running claim through the equivalent expression

```text
next = g0 + rho * (g0 + g1) + (rho² + rho) * g_inf
```

Squaring and multiplication by fixed field constants use XOR networks. The first seven inverse factors are constants. The remaining nine denominators use a zero-safe batch inverse, costing 24 field products, one 6,750-AND inverse and nine 127-AND zero tests. Its total is **24,093 AND gates**.

For each denominator x, the batch code computes a zero flag, replaces zero by one for the product chain, then restores a zero inverse at the flagged positions. This preserves the pinned native convention `inverse(0)=0`. When `r_eq=1`, native reconstruction returns `g0=0` even if the numerator is nonzero. V42 follows that behavior; the edge controls test it explicitly.

| Arithmetic charge | AND gates |
| --- | ---: |
| 127 interpolation products | 85,725 |
| 51 round/final-product multiplications | 34,425 |
| Zero-safe batch inverse | 24,093 |
| Two field equality reductions | 254 |
| Arithmetic acceptance conjunction | 1 |
| Standalone arithmetic total | 144,498 |
| Connection to V41 acceptance | 1 |

## Native replay and mutation evidence

The V42 hook records arithmetic values during the pinned verifier's successful run. It checks 2,736 proof/nonce bytes against V41 aliases and 512 challenge bytes against transcript-derived values. Captured basis constants, friendly coordinates and subspace denominators match the independent oracle.

The [local native receipt](native_v42_local_receipt.json) records every physical output comparison. It covers 180,516 native-case connected output bits and another 180,516 saved-fixture output bits. The replay also checks all 52 scalar diagnostics and 36 returned claim words against native capture, all 268 native interpolation probe values, 30,448 transcript bytes, 220 queries, 32,768 cap bits and the 2,048-byte shared statement cap.

| Native case | Nonce checks | C equality | AB equality | Existing arithmetic | Merkle | Combined acceptance |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Honest | 1 | 1 | 1 | 1 | 1 | 1 |
| Final C bit changed | 1 | 0 | 1 | 1 | 1 | 0 |
| Final A bit changed | 0 | 1 | 0 | 0 | 0 | 0 |
| Initial nonce bit changed | 0 | 0 | 0 | 0 | 0 | 0 |

The final-C case preserves all V41 outputs and the entire original V38 input. Its rejection comes from the newly connected equality. Native verification independently rejects the same proof-field mutations with `CEvalMismatch` and `SumcheckFinalFailed`.

[zerocheck_controls_v42_receipt.json](zerocheck_controls_v42_receipt.json) records 134 full reference point cases, including every Phi8 node and six additional points. Its oracle uses product-form Lagrange weights, literal native round expressions and Fermat inversion. Physical replay covers 36 cases over three passes, with 405,612 output-bit comparisons. Each variable zero-divisor position and all nine together carry nonzero numerators. Four arithmetic-message mutations reject.

[connected_controls_v42_receipt.json](connected_controls_v42_receipt.json) records a final-A bit change followed by recomputation of all later proof-of-work nonces. All 109 nonce predicates pass, C equality remains one, and the final AB equality rejects. Physical replay compares 90,258 output bits across the honest and altered cases. All 19 zerocheck sample calls and 17 running claims remain fixed; 79 later nonce sources change.

[batch_inverse_v42_receipt.json](batch_inverse_v42_receipt.json) records 568 cases, 5,100 output checks and 22,105 assertions. It exercises all 512 zero-position patterns in the nine-denominator batch and opaque callback values, checking that circuit construction cannot branch on private arithmetic values.

Six malformed-capture controls reject a shortened final C encoding, a changed final C claim alias, altered round or outer challenges, a wrong friendly constant and wrong geometry. The four inherited V41 controls cover the initial IV, statement-cap alias, public geometry and prefix compression histogram. Each harness checks the exact error guard and confirms the original captures remain unchanged.

## Actual local garbling

All four fresh garbling sessions passed on their first execution. [connected_garbling_v42_local_receipt.json](connected_garbling_v42_local_receipt.json) contains aggregate measurements and ciphertext digests.

| Measurement | Local result |
| --- | ---: |
| Ciphertext per session | 81,583,136 bytes |
| Median garbling | 2,859,064,497 ns |
| Median ordinary evaluation | 2,292,377,129 ns |
| Median GateTrace evaluation | 2,312,502,676 ns |
| Median cached input authentication | 483,778,079 ns |
| Peak process RSS | 1,018,564,608 bytes |
| Authenticated input wires per session | 165,952 |
| Authenticated output wires per session | 45,129 |

The six parser controls pass. Each session checks wrong-bit, wrong-label, wrong-index and wrong-output-commitment rejection. Later sessions reject foreign session labels. The initial session reproduces its ciphertext from the seed and checks ciphertext mutation, truncation and appended bytes. Ordinary and GateTrace evaluation agree with the expected outputs.

The garbler remains pinned to sidecar commit `795666a6ab0912b876aad3ef35b7f9dc187574dc` and GSV revision `af374b4a5bb5a805ecaea749c61ff446986e8f10`. The local runtime used Rust 1.100.1 and Node 24.22.3. Hosted construction uses Node 22.

## Hosted reproduction

[Run 48437158788](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48437158788) passed the `zerocheck-transcript` and `native-connected` jobs at [code commit `bbf16bfbafe6e69d62369e2960160286981ccada`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/bbf16bfbafe6e69d62369e2960160286981ccada). [Rust CI 48437158737](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48437158737) passed formatting, 21 tests, Clippy with warnings denied and the transaction fixture inspection.

| Hosted measurement | Result |
| --- | ---: |
| Actual connected garblings | 4 |
| Ciphertext in each garbling | 81,583,136 bytes |
| Median garbling | 2,747,594,744 ns |
| Median ordinary evaluation | 2,357,014,712 ns |
| Median GateTrace evaluation | 2,423,427,440 ns |
| Median cached input authentication | 485,520,547 ns |
| Peak process RSS | 1,019,899,904 bytes |

Hosted construction reproduced both registered netlist hashes and every synthetic fixture. The repaired-final-A control, independent arithmetic edge cases, zero-safe inverse probe, ten malformed native captures and native connected replay passed. All 52 scalar diagnostics and 36 returned claim words agree with the pinned verifier.

Both hosted artifact ZIPs were downloaded and independently rehashed against GitHub's reported digests. Their internal `SHA256SUMS` files cover every artifact member and passed verification. The [hosted receipt](native_v42_receipt.json) records measured results, job identities and artifact integrity. Raw native captures and ciphertext files remain outside these artifacts.

The source archive includes the hosted receipt. Its archive update changes reports and reproduction packaging; measured circuit sources and the workflow retain the bytes tested at the code commit above.

## Reproduce

Run from the sidecar root on the pinned V41 base `16663b6fda0189005eb9e15a5466bc8218328bf2` with the V42 source overlay applied. Use a disposable directory for generated circuits and native captures.

```bash
work=/absolute/path/to/v42-work
mkdir -p "$work"
d=integrations/flock-gym
node "$d/mixed675_bristol.mjs" "$work/f128.bristol" > "$work/f128-construction.json"
node "$d/extension_fragments_v21.mjs" "$work/f128.bristol" "$work" > "$work/inverse-construction.json"
node "$d/batch_inverse_v42.mjs" > "$work/batch-inverse.json"
node --max-old-space-size=4096 "$d/inner_transcript_v39.mjs" "$work" "$work/f128.bristol" > "$work/v39-construction.json"
node --max-old-space-size=4096 "$d/merged_transcript_v40.mjs" "$work" "$work/inner-transcript.pqgcpb" > "$work/v40-construction.json"
node --max-old-space-size=4096 "$d/full_transcript_v41.mjs" "$work" "$work/merged-transcript.pqgcpb" > "$work/v41-construction.json"
node --max-old-space-size=4096 "$d/zerocheck_v42.mjs" "$work" "$work/f128.bristol" "$work/inverse6750.bristol" > "$work/zerocheck-construction.json"
node --max-old-space-size=4096 "$d/connect_zerocheck_v42.mjs" "$work" "$work/full-transcript.pqgcpb" "$work/zerocheck.pqgcpb" > "$work/construction.json"
sha256sum "$work/zerocheck.pqgcpb" "$work/zerocheck-transcript.pqgcpb"
```

The [workflow](../../.github/workflows/pqgc01b-flock.yml) contains locked native/garbler builds, the V37 reconstruction, independent controls, parser negatives and receipt comparisons. The native capture command installs `instrument_v42_reference.py` into a disposable pinned Flock checkout. With its output in `$work/native`, run:

```bash
node "$d/zerocheck_controls_v42.mjs" "$work/native" "$work" \
  4c31cecb3ce90c34d0613a14d816203310c454e9429e25240da748a642457d79
node --max-old-space-size=4096 "$d/replay_native_v42.mjs" \
  "$work/native" "$work" "$work/netlists/v37-connected.pqgcpb" \
  64e4122e30f522e56015afb471c1b86bf63564f51e8152bb9fae8732e02a999a
```

[sources_v42.zip](sources_v42.zip) is a deterministic overlay on the pinned V41 base. Its manifest records SHA-256 for every source member. `python3 integrations/flock-gym/make_bundle_v42.py --check` checks every archived byte against the working source. Raw native proof captures, authentication paths, ciphertexts and generated netlists stay outside Git and source archives. Hosted artifacts contain aggregate receipts and reproducible synthetic fixtures.

## Next arithmetic boundary

The next module can consume V42's returned zerocheck claim and V41's lincheck challenges. Native lincheck reverses its own eight round challenges when building the semantic point. The AB ring claim uses `[lc_r_7, zc_r_1…zc_r_8, lc_r_6…lc_r_0]` and `lc_skip`; the C claim uses the friendly-plus-outer equality point and `zc_skip`. These orders require direct native checks when the arithmetic is joined.

The current AES-CCR garbler uses 16-byte labels. Whole-verifier garbling, malicious-garbling qualification, label acquisition and post-quantum security qualification remain open. The measured 81,583,136-byte component covers the full transcript and fixed zerocheck under this pinned profile.
