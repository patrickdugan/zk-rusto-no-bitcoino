# PQGC-03 handoff

## Revisions and review

- Research branch: `research/pqgc03-production-integration`.
- Draft PR: [#86](https://github.com/patrickdugan/zk-rusto-no-bitcoino/pull/86),
  targeting `research/pqgc02-neon-results`.
- Implementation commit:
  [876f6df5a400c0600bded5123a3c4bb62bfe29bd](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/876f6df5a400c0600bded5123a3c4bb62bfe29bd/integrations/flock-gym/pqgc03).
- Hosted verification commit:
  [26e435468bfa0f129686bf2ee97dff7116d50c11](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/26e435468bfa0f129686bf2ee97dff7116d50c11/integrations/flock-gym/pqgc03).
- External-client core source SHA-256:
  `1ff592b5bc6b6a5acf0b3868e8c0eac4392528bec2ee2be4edcd8185a79b99e8`.
- Frozen tournament source remains
  `7b517378b0bb5632031796f0b957f57e54a5acc9`; all existing artifacts are preserved.

The first direct `git push` attempt lacked a CLI credential helper. Publication
used the authorized GitHub connector, then fetched the branch and verified
that its Git tree matched the locally tested tree. The implementation tree is
`3d8ec04e4e618df96195a0315881cafd266f81c4`.

## Implemented

F6 is frozen as the default at 1,013,709,616 ciphertext bytes. F2 is available
at 1,047,925,840 bytes. Further compression has no release dependency here.

The standard-library transport validates a versioned manifest against an
external digest and context, streams bounded chunks, recovers durable progress,
checks complete bytes again on handoff and retains replay history when
payloads retire. Malformed input, altered metadata, expired sessions,
concurrent claims and reused contexts fail closed.

The optional producer bridge derives a runner from the exact frozen source.
It checks the expanded-netlist digest before exporting a trial's ciphertext
and typed public receipt. Existing seeds and labels stay inside the producer.
Its generated source digest is
`d0889cdb70bebf350a0576c89ec524859fd0c3edcd9bcccbf50c21595af6e636`.

## EspressoVM consumer

The application adapter is committed at
[bbc98a0f323f506fc5b92e372a4530a66bbab9f1](https://github.com/patrickdugan/EspressoVM/tree/bbc98a0f323f506fc5b92e372a4530a66bbab9f1)
on `research/pqgc03-artifact-admission`, in draft
[PR #2](https://github.com/patrickdugan/EspressoVM/pull/2).
Its `PqgcArtifactClient` invokes the pinned core through a bounded subprocess
and returns a distinct `ArtifactAdmission` type. Every `ProofStatement` field,
the application domain and network contribute to its context digest.

The full application Python suite passes 41/41, including 16 adapter tests.
Positive client fixtures use mocked tools; a cross-repository control executes
the actual pinned core and rejects a forged tiny F6 manifest. The eight-member
application reproduction bundle was rehashed from remote Git objects.

Both [push CI](https://github.com/patrickdugan/EspressoVM/actions/runs/48899432363)
and [PR CI](https://github.com/patrickdugan/EspressoVM/actions/runs/48899479420)
pass Python 3.11, Python 3.12, Lean and the existing isolated Core 31.1 regtest
jobs. These regtest jobs exercise the application's existing protocol
fixtures; fresh F6 evaluator-to-settlement execution remains open.

## Validation

| Check | Result |
| --- | --- |
| Python transport/export suite, local | 48 passed; Rust-wrapper check skipped because this host lacks rustc |
| Python suite, hosted | 49/49 passed |
| Standalone Rust export helper | 6/6 passed through the hosted wrapper |
| Frozen tournament audit | 38/38 passed |
| Frozen archive | 11/11 members preserved |
| Entrant arithmetic certificates | 16,384 GF128 and 65,536 GF256 basis pairs verified |
| Existing scored tournament receipts | 5/5 verified across two cohorts |
| Full F6-sized synthetic transport | Passed locally and on GitHub Actions |

Successful hosted push runs:
[PQGC-03](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48899103685)
and [Rust CI](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48899103668).
Their pull-request counterparts also passed:
[PQGC-03](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48899110346)
and [Rust CI](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48899110338).

The initial new workflow failed because its shallow checkout omitted a frozen
ancestor needed by the existing tournament audit. The verification commit
sets `fetch-depth: 0`; the recorded passing runs include that correction.

### Full-size transport measurements

| Metric | Local host | GitHub runner |
| --- | ---: | ---: |
| Materialized payload | 1,013,709,616 B | 1,013,709,616 B |
| Chunk count | 242 | 242 |
| Manifest | 26,943 B | 26,943 B |
| Peak process RSS | 41,975,808 B | 49,635,328 B |
| Resume offset after interruption | 8,388,608 B | 8,388,608 B |
| Resumed receive | 2.606 s | 7.351 s |
| Independent full-file rehash | 1.403 s | 1.687 s |

These runs move deterministic synthetic bytes through local file transports.
They measure transport memory and recovery, with no network-rate or garbling
latency claim. The generated full GSV runner has not been compiled or run in
this task. The earlier PQGC-02 full-garbling measurements remain historical
evidence at their original pins.

## Reproduce

```bash
git checkout 26e435468bfa0f129686bf2ee97dff7116d50c11
python3 integrations/flock-gym/pqgc03/verify_bundle.py
python3 -m unittest discover -s integrations/flock-gym/pqgc03 -p 'test_*.py' -v
python3 integrations/flock-gym/pqgc03/prepare_export_runner.py --check
```

The reproduction bundle contains the implementation, operator instructions,
tests, source-build hashes and receipts. A later documentation commit can add
this handoff and hosted receipts while preserving the pinned core source.
Run `verify_bundle.py` at the exact checkout whose bundle is being reviewed.

## Next executable integration work

Build the derived exporter in the original `whir-bitvm` reproduction workspace
using the pinned F6 configuration and compiled netlists. Run a fresh honest
case and a rejecting case, retaining their ciphertext and public receipts.
The exact commands and dependency pins are in [PRODUCER_EXPORT.md](PRODUCER_EXPORT.md).
The missing local inputs are the reproduction workspace/toolchain and compiled
F6/F2 netlists; this host has Python and Node but lacks rustc/cargo.

Pack those real ciphertexts, transfer them into a private receiver spool, and
confirm that the real-artifact admission path agrees with their externally
authenticated manifest digests. The separate evaluator then needs a protected
package containing its active labels, constant labels, gate-hasher salt and
output commitments. Its input-label acquisition protocol and output-label
verification must be defined before it can issue an application verdict.

EspressoVM's settlement statement needs an audited mapping into F6's fixed
public-input relation. The transport's context digest currently records that
association as `external-context-only`. Keep funding, dispute deadlines,
reorg handling and payout transitions in EspressoVM.

## Release state

`STAGING_ONLY`: `post_quantum`, `malicious_garbling`,
`evaluator_label_acquisition` and `production` remain false. All admission
receipts contain `evaluator_verdict: null` and `settlement_authorized: false`.
The open requirements are authenticated label delivery, malicious-garbler
qualification, statement binding, independent evaluator verification and
cryptographic release review. Input-label bandwidth remains unmeasured, so
the final complete session cost is still open.
