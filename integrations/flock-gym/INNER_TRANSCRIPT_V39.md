# PQGC-01B V39: inner chained transcript synthesis

V39 passed both hosted jobs at [commit e107fb1f1f3a3566c827f8767ea3e7eb9a102a27](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/e107fb1f1f3a3566c827f8767ea3e7eb9a102a27/integrations/flock-gym). [Run 48325370935](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48325370935) completed four actual transcript garblings and replayed one deterministic native proof through the transcript, arithmetic and Merkle checks. The supported conditional component ledger is **1,077,183,744 bytes**.

The aggregate hosted evidence is archived in [native_v39_receipt.json](native_v39_receipt.json). It preserves the emitted garbler summary, both audit outputs, job IDs and GitHub's artifact ZIP digests. Those ZIP digests were read from GitHub; independent archive rehashing remains unperformed.

## Transcript boundary and inputs

V39 starts at the parent chain immediately before `flock-pcs-open-batch-v0`. This follows the assist fork, with empty pending bytes and an empty scalar run. The incoming 256-bit chaining value and the earlier dense rho remain supplied.

The schedule preserves both packed-direct labels, observes q_eval and samples gamma for a single claim with zero batch bits. A 675-AND base-field multiplier computes gamma*q_eval before the inner label, target and original cap enter the transcript. The suffix then covers 14 extension folds and 21 messages, including the final message whose arithmetic value is unused. It samples five out-of-domain points, 220 query words and 19 alpha coordinates, while observing three cap arrays and 16 final yr words. The first out-of-domain point rotates left by nine coordinates.

All 14 nonces remain 64-bit inputs. The pinned strict Johnson-list policy supplies claim grinding bits [6, 7, 8], consistency bits [9, 10, 11] and query bits [16, 16, 16]. Hosted capture matched all 105 ordered native events and the ending chaining value against this schedule, checking 11,040 bytes.

Framing uses 16-byte canonical headers, scalar runs, separate slice framing for each F256 observation, and padded labels or byte payloads. A fused squeeze takes its first challenge word from low word 0, then continues through the high half. The high half becomes the next chaining value; low word 1 supplies the MSB-first proof-of-work predicate. Eight zero bytes pad the nonce. An ordinary continuation takes its next chaining value from the low half.

The output map binds 14,660 existing V38 input bits to computed transcript outputs. This includes gamma, the extension challenges, 49 out-of-domain coordinates and eight betas, along with every alpha word and the 1,220 query bits consumed by the circuit. Query strata supply the remaining high bits as constants. Observed caps and messages retain their existing V38 input IDs.

## Circuit and hosted garbling

| Quantity | Observed result |
| --- | ---: |
| Circuit inputs | 47,488 bits |
| Circuit outputs | 15,045 bits |
| Total gates | 11,834,181 |
| AND gates | 1,724,379 |
| BLAKE3 compressions | 196 |
| Hash AND gates | 1,723,568 |
| Target multiplication AND gates | 675 |
| Proof-of-work predicate AND gates | 136 |
| Garbled ciphertext | 27,590,064 bytes |
| Actual garblings | 4 |
| Median garbling time | 829,341,513 ns |
| Median ordinary evaluation time | 701,527,080 ns |
| Peak process RSS | 347,226,112 bytes |

Netlist SHA-256: `b68efbf64f833e25f1eda758c77999f5fa5f4847842e5ce81d34e6d7dbedeb89`.

The local reference used four packed fixture lanes: one valid synthetic suffix and three single-bit source mutations. It checked 401,408 compression-output bits and 60,180 final output bits against the independent wrapping-u32 hash and GF128 reference. The synthetic nonce search used 214,627 attempts within a per-site bound of 2^20. These fixtures exercise the suffix independently of the rest of a proof.

Hosted garbling authenticated all 60,180 output bits across the four fixtures. Both ordinary evaluation and GateTrace evaluation matched the expected outputs. The audit passed six malformed-parser controls, wrong input bit/index/label checks and wrong output commitment checks. Trials 1–3 rejected labels from the preceding session. Trial 0 reproduced the same ciphertext from its seed and rejected mutated, truncated and extended ciphertext.

## Native proof and linked replay

The native job generated a deterministic 256-block Slim/chain proof at the pinned Flock revision. Capture at the original verifier sites supplied the exact transcript events and opening data. The replay covered all 220 queries, 32,768 cap bits, row words and Merkle paths. Its coverage check assigned each of the 1,241,540 V38 input bits exactly once.

Removing the 14,660 derived challenge bits and adding the incoming chaining value plus nonces produced 1,228,032 external bits. Every observed source was reconstructed from this compact vector. The serialized transcript supplied each derived challenge to the arithmetic and Merkle circuits.

The replay evaluated all 144,752,989 gates of the pinned V37 arithmetic netlist and 193,069,463 gates across the three Merkle-level circuits. The arithmetic result also matched the native 256-bit residual claim.

| Native case | Proof of work | Arithmetic | Merkle | Combined acceptance |
| --- | ---: | ---: | ---: | ---: |
| Honest | 1 | 1 | 1 | 1 |
| Nonce mutation | 0 | 0 | 0 | 0 |
| Cap mutation | 0 | 0 | 0 | 0 |
| Message mutation | 0 | 0 | 0 | 0 |

Each mutation changes one bit in the compact external input. Rejected proof-of-work cases continue diagnostically to compare downstream outputs; acceptance requires the proof-of-work conjunction.

Only aggregate receipts and hashes are archived here. Raw native traces and synthetic opening rows remain excluded from Git and uploaded artifacts.

## Conditional accounting and remaining work

V38's supported conditional component ledger was 1,077,170,752 bytes at commit `4981253054e33da956cf704b077d7878db26e351`, after all five jobs passed in [run 48322159628](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48322159628).

Every V39 hash shape and count fits the archived full V23 Slim/chain histogram, so the ledger already includes these hash rows. V39 adds a conservative charge for the duplicate 675-AND target multiplier, 136 predicate ANDs and one final conjunction. At 16 ciphertext bytes per AND, the increment is 12,992 bytes and the resulting ledger is 1,077,183,744 bytes. Reusing the target multiplier requires a further wiring change before its duplicate charge can be removed.

The incoming parent chaining value, merged rho provenance and earlier verifier acceptance remain external assumptions. The hosted result establishes modular replay with actual proof inputs. A flattened connected circuit and whole linked garbling remain future work. The garbler receipt leaves complete-verifier, malicious-garbling, label-acquisition, post-quantum security and production qualification flags false.
