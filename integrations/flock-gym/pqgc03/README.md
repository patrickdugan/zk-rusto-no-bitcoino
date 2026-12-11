# PQGC-03 production integration

F6 is the default profile. Its frozen ciphertext is **1,013,709,616 bytes**.
F2 remains available at **1,047,925,840 bytes**. This directory provides an
operator-facing transport and admission layer plus an export bridge for the
existing producer. The release state is `STAGING_ONLY`.

The implementation uses Python 3.10+ and its standard library on Linux or WSL.
The optional producer helper uses Rust. The default Rust Bitcoin sidecar stays
independent of these tools.

## Operator workflow

The producer creates a private export directory containing `ciphertext.ct` and
`public-receipt.json`. [PRODUCER_EXPORT.md](PRODUCER_EXPORT.md) explains how to
derive and run the exporter using the existing F6 reproduction workspace.
The exporter checks the frozen expanded-netlist hash before running a trial.

Create the manifest using an application context digest supplied by the
operator. The context binds the transport job to the calling application.
An application verifier must separately map its statement into the circuit's
public-input relation.

```bash
python3 integrations/flock-gym/pqgc03/pqgc_session.py pack \
  --profile F6 \
  --ciphertext /operator/exports/SESSION/ciphertext.ct \
  --public-receipt /operator/exports/SESSION/public-receipt.json \
  --context-sha256 "$PQGC_CONTEXT_SHA256" \
  --network regtest --application espressovm \
  --out /operator/exports/SESSION/manifest.json
```

The command returns the manifest SHA-256. Deliver that digest and the expected
context through the application's authenticated control channel. A digest
obtained solely from the same untrusted download provides no origin guarantee.
The manifest itself is public metadata; its expiry defaults to 24 hours.

The receiver's spool parent must already exist and be controlled by the
operator. A new spool is created with mode `0700`; existing spools must retain
that mode. Session files use `0600`. Each command below requires the same
trusted manifest digest, context and network.

```bash
python3 integrations/flock-gym/pqgc03/pqgc_session.py receive \
  --manifest /operator/incoming/manifest.json \
  --expected-sha256 "$PQGC_MANIFEST_SHA256" \
  --expected-context-sha256 "$PQGC_CONTEXT_SHA256" \
  --expected-network regtest \
  --source /operator/incoming/ciphertext.ct \
  --spool /operator/private/pqgc-spool
```

The receiver checks the complete artifact against a strict manifest and
publishes `receipt.json` only after the ciphertext is durable. A real producer
artifact reaches `ARTIFACT_READY_FOR_EVALUATION`. The receipt always carries
`evaluator_verdict: null` and `settlement_authorized: false`.

### Streaming and restart

`send` writes checked ciphertext to stdout. The receiver accepts `--source -`.
The surrounding transport can use SSH, TLS or an authenticated object store;
application credentials stay outside this module.

On interruption, run `inspect` with the same manifest, trust arguments and
spool. Its progress result includes `resume_offset`. A seekable source file is
resumed automatically. For a pipe, send with `--offset OFFSET` and receive with
`--offset OFFSET`; the receiver requires that offset to match its reverified
durable boundary. A sender can also retransmit from byte zero.

Every stored complete chunk is hashed again on restart. An incomplete tail is
trimmed to the preceding valid boundary. A changed complete chunk causes an
error and requires operator investigation. No progress counter can substitute
for the stored bytes. Completed artifacts are rehashed during inspection and
handoff.

CLI stdin has a 30-second idle timeout and a one-hour transfer deadline.
`--idle-timeout` and `--transfer-timeout` configure these values. Library users
must provide a deadline-aware input stream. An operator should also supervise
the command when its source is a potentially blocking filesystem or its output
pipe has a stalled consumer.

### Handoff and retirement

`claim` reserves an artifact for evaluation using a caller-held
`--request-id` expressed as 64 lowercase hexadecimal characters. Repeating the
same request ID recovers its prior handoff. Another ID is rejected. The
application must persist this request ID before calling the tool.

`claim` verifies the saved bytes again and returns an admission receipt. It
does not execute the circuit. Keep the spool under operator control while a
separate evaluator consumes the artifact. An adapter must authenticate the
resulting output labels before producing its application verdict.

`retire` removes the payload and retains the manifest, receipt and durable
replay record. This frees its active disk reservation. Cleanup accepts an
expired manifest when its original digest and context still match. Serving
and handoff continue to enforce expiry. Retire a handed-off payload only after
the consuming application has finished with it.

Default limits permit at most eight active sessions, a 2 GiB single-session
cap, a 4 GiB spool reservation and 10,000 replay-history records. Metadata has
a conservative reservation per history entry within the spool budget, so the
byte quota can bind before the history cap. Retired session IDs, contexts and
ciphertext digests remain unavailable for reuse. Preserve the database across
service restarts and restore it together with its artifacts. Operators need
an application-level epoch and replay-migration policy before rotating a full
history store.

## Contract and trust boundary

The manifest pins the circuit hash, input/output contract hashes, backend,
gate counts and source revisions. It uses exact canonical JSON, forbids
duplicate or unknown fields, bounds the chunk table, and rejects booleans
where integers are required. The default chunk size is 4 MiB; F6 has 242
chunks. The final chunk is 2,882,352 bytes.

The receiver needs an externally authenticated manifest SHA-256 and a matching
context digest. A content hash verifies bytes against that control-plane
decision. It does not certify the garbler's circuit execution. The public
producer receipt remains an assertion from its producer.

The local spool owner and parent directories form the trusted filesystem
boundary. The code rejects peer-controlled paths, final-component symlinks,
nonregular files, unsafe spool permissions and SQLite companion-file links.
Use a local filesystem that supports `flock`, atomic rename, hard links and
`fsync`. An untrusted process with the same operating-system account can
modify application state; protecting against that requires process/account
isolation outside this package.

The lifecycle uses durable reservations for session IDs, application contexts
and ciphertext hashes. A transfer error leaves the same manifest resumable.
File publication precedes the verified ledger state. A crash between those
steps is recovered by checking the published artifact before advancing state.
Retirement retains its byte reservation until deletion finishes.

## Costs and release status

| Profile | Core ciphertext | Mandatory proof payload | Evaluator-label delivery |
| --- | ---: | ---: | --- |
| F6, default | 1,013,709,616 B | 170,216 B | Pending |
| F2, optional | 1,047,925,840 B | 170,216 B | Pending |

The ciphertext-only transport excludes the proof payload and evaluator label
material. The frozen tournament's accounted F6 subtotal is 1,013,879,832 B;
the final deployed-session size remains open until label delivery and the
application's protocol envelope are implemented. S1 stays in the separate
security research track.

`release-status` prints the open requirements in machine-readable form. All
four qualification flags remain false. The next release work covers the
private evaluator package, authenticated input-label delivery, malicious
garbling, application statement binding, and cryptographic review.

EspressoVM should consume `ArtifactAdmission` through its own repository.
Funding, payout and dispute transitions remain there. The current F6 relation
contains fixed public-policy and shape headers; an arbitrary context hash
cannot establish a payout/state-root claim inside that circuit.

## Reproduce and test

```bash
python3 -m unittest discover -s integrations/flock-gym/pqgc03 -p 'test_*.py' -v
python3 integrations/flock-gym/pqgc03/prepare_export_runner.py --check
python3 integrations/flock-gym/pqgc03/benchmark_transport.py \
  --profile F6 --out /operator/results/transport-f6.json \
  --workdir /operator/private
```

The benchmark fully materializes exactly 1,013,709,616 deterministic bytes,
interrupts transfer, opens a new receiver, resumes, rehashes the file, retires
the payload and rejects replay. Its scope is synthetic transport. `TEST`
provides a small 196,624-byte profile for CI controls; every synthetic artifact
requires explicit opt-in and remains barred from evaluator handoff.

The committed measurement and final verification results are in `receipts/`.
The hosted workflow also compiles and executes the standalone Rust helper
tests and uploads a fresh transport measurement. It preserves the PQGC-02
archive and checks its existing receipts.
