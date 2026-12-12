# PQGC-04 completed: fresh F6 and separate evaluation

The frozen F6 circuit now passes a fresh producer-to-receiver-to-evaluator run
through EspressoVM's actual admission client. The honest fixture computes
acceptance `true`; `inherited_reject_final_c` computes `false`. The evaluator
runs in a separate process against the receiver's saved ciphertext after the
producer's retained copy has been removed.

**Executed code:**
[a3a29f0c660ea6d6b97d14729555e77e233e76cf](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/a3a29f0c660ea6d6b97d14729555e77e233e76cf/integrations/flock-gym/pqgc04).

**Draft PR:** [#87](https://github.com/patrickdugan/zk-rusto-no-bitcoino/pull/87),
targeting `research/pqgc03-production-integration`.

**Hosted execution:**
[run 48905922086](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48905922086).
The session flow ran on 2026-12-12 from 00:34:54 to 00:43:34 UTC.

## Fresh results

| Measurement | Honest | Rejecting |
| --- | ---: | ---: |
| Computed acceptance | `true` | `false` |
| Fresh garbling | 46.488 s | 44.664 s |
| Entire producer process | 195.439 s | 190.249 s |
| Separate evaluator process | 53.995 s | 54.190 s |
| Resumed receive with application admission and inspection | 6.258 s | 6.301 s |
| Negative evaluator controls | 6 passed | 7 passed |
| Producer peak RSS | 1,821,917,184 B | 1,821,986,816 B |

The entire producer time includes the frozen circuit audit, producer-side
evaluation, trace parity, seed replay and integrity controls. Separate evaluator
time includes packet validation, ciphertext commitments, its own expanded
circuit audit and evaluation. The complete two-case session flow took
**520.426 seconds**, or **8 minutes 40.43 seconds**. These are one-run
measurements on the hosted CPU runner.

Both cases used the exact frozen profile:

| Profile quantity | Value |
| --- | ---: |
| Gates | 1,230,788,482 |
| Physical AND gates | 63,356,851 |
| Ciphertext per session | 1,013,709,616 B |
| Private evaluator packet per session | 117,658,680 B |
| Combined ciphertext and private packet | 1,131,368,296 B |
| Proof input, included in the private packet | 170,216 B |
| Public manifest | 27,176 B honest; 27,177 B rejecting |
| Public evaluation binding | 1,468 B |
| Ciphertext chunks | 242 |

The combined files occupy about **1.131 GB**, or **1.054 GiB**, before public
metadata. This figure measures the implemented local packet encoding.
Authenticated evaluator label acquisition still needs a protocol and a cost
measurement. Peak producer memory was **1.697 GiB**.

## What passed

The circuit rebuild checks all 21 configuration artifacts and their digests.
Seven independently counted component ledgers reproduce the frozen F6 total.
The Rust producer and separate evaluator also recompute the expanded netlist
digest:

`ec49545782dc56e12ff034da70475c7c476f5de6d46ef33c422c6aa4675e48fa`.

Native Flock capture and independent replay reproduce all 12 frozen fixture
input/output hash pairs. The two selected cases then receive fresh OS garbling
randomness. Their session IDs, ciphertext hashes and private-packet hashes
differ.

Both transfers are interrupted at 8,388,621 bytes and resume from the verified
8,388,608-byte boundary. The pinned EspressoVM client performs receive, inspect
and claim against that same spool. All six application calls bind the expected
session, manifest, context and ciphertext. A retry with the same request ID is
idempotent. A different request ID fails, and retirement preserves the replay
tombstone.

The separate evaluator authenticates all 1,361,728 selected input labels,
rebuilds their commitment tree and verifies all 133,596 output labels. It
computes the output digest and acceptance bit through `EvaluateMode`. The
producer's public acceptance assertion is then checked for parity.

All **13 evaluator rejection controls** pass. They cover the trusted binding
digest, changed context, damaged private packet, packet truncation, exposed
file permissions and damaged received ciphertext. The rejecting case also
checks a private packet from the other session. Every control returns exit
status 2 with its specific rejection code; the longest takes 1.267 seconds.

### Test and CI status

| Check | Result |
| --- | --- |
| PQGC-03 hosted Python suite | 49 passed, zero skipped |
| PQGC-04 hosted Python suite | 26 passed, zero skipped |
| Generated native Rust binary | 15 passed: 9 new split-evaluator tests and 6 export tests |
| Native fixture parity | 12 of 12 |
| Fresh full F6 sessions | 2 of 2 |
| Evaluator rejection controls | 13 of 13 |
| Actual EspressoVM admission calls | 6 of 6 |
| Push Rust CI | [48905921874](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48905921874), success |
| PR Rust CI | [48905965638](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48905965638), success |
| PR boundary checks | [48905965281](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48905965281), success |

The native build used Rust 1.100.1 and Node 22.23.5. The Python jobs used 3.12.
The hosted public ZIP was downloaded and checked against its GitHub artifact
digest before its ten JSON members were added to this branch.

## Receipt map

| File | Evidence |
| --- | --- |
| [Fresh sessions](receipts/hosted/fresh-f6-sessions.json) | Computed verdicts, bindings, actual application receipts, timings and rejection controls |
| [Fixture parity](receipts/hosted/fixture-parity.json) | All 12 frozen native input/output hash pairs |
| [Circuit ledger](receipts/hosted/netlist-ledger.json) | Compiled artifact pins and seven component counts |
| [Build record](receipts/hosted/split-runner-build.json) | Frozen source, exporter and generated runner hashes |
| [Hosted CI](receipts/hosted-ci.json) | Run IDs, test evidence, artifact digest and toolchain |
| [Independent receipt audit](receipts/independent-audit.json) | Reconstructed context, receipt, binding, session and request digests |
| [Bundle](bundle.json) | Hashes of the public source, reports and receipts |

Fresh-session receipt SHA-256:
`33fa4cf360b73bf9d5022041898986f9fd119043181374db1784e64d023af2a0`.

Downloaded artifact ZIP SHA-256:
`ed625c24c094456ed8e14ab356c5c4deb84f0742021fdcb705397365b0580154`.

The preparation receipts describe their own stages, so their
`fresh_garbling_completed` and `expanded_digest_recomputed` fields remain
false where applicable. The later fresh-session receipt records the completed
execution. Private packets, native proof bytes and garbling seeds were excluded
from the published artifact. The workflow removed its temporary material.

## Release scope and next gate

The release status remains **STAGING_ONLY**. The demonstrated boundary uses a
trusted local producer and control plane. Producer and evaluator share the
frozen circuit implementation, and the producer supplies the output
commitments. This run establishes their execution and artifact consistency.

EspressoVM is pinned at
[`bbc98a0f323f506fc5b92e372a4530a66bbab9f1`](https://github.com/patrickdugan/EspressoVM/tree/bbc98a0f323f506fc5b92e372a4530a66bbab9f1).
Its test statement uses owned placeholder policy/state digests and zero payout.
The context remains `external-context-only`. Application receipts keep
`UNVERIFIED`, a null evaluator verdict and `settlement_authorized: false`.
Every cryptographic qualification flag remains false.

The next implementation gate is an explicit mapping from the actual
application transition statement into the circuit's checked public inputs.
It must bind the policy, expected state, claimed state and payout under the
intended protocol. Authenticated input-label delivery and malicious-garbler
qualification remain separate release requirements. An independent
cryptographic release review follows those protocol changes.

Reproduction starts from the executed commit linked above and the pinned
upstreams in [reproduce/README.md](reproduce/README.md). Preserve the frozen
F6 identity when replaying this result. A circuit change needs its own profile,
fixtures and receipts. The test status for this continuation point is the
passing table above.
