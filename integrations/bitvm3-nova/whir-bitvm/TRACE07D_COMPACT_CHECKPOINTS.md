# TRACE-07D: compact reference checkpoint retention

Parent: c83ca0c3ff4ccc478fc2c816fdb2de75f5dddb63. Status: REGISTERED; unexecuted. CPU-only public fixtures, 6 GiB aggregate guard. Read AGENTS.md.

TRACE-07C attributes the common ~579 MiB high-water mark to reference trace generation (12/12 roles). The reference executor retains 7,137,083 checkpoint hashes (7,137,082 transitions) and uses a full vector Merkle reduction. Test a separate opt-in window-retention API: reuse the exact native state machine, preserve all terminal and witness checks, retain only the requested inclusive checkpoint range, and compute the same full duplicate-odd-node SHA-256 Merkle root with a binary frontier. Existing full-retention API behavior stays unchanged. No security or circuit-level cost claim.

Before real runs, differential-test the incremental root against the existing root function at lengths 0 through 256 and near power-of-two boundaries up to 4097, with deterministic nonuniform leaf values. Include order, duplication and count boundary controls. This is finite testing, not a formal equivalence proof.

Compare full and compact native reference runs on the two pinned real macro windows (0..8 and 32..40) in separate CPU processes. Require equality of full checkpoint root, final state, accepted flag, transition count, selected checkpoint hashes, serialized selected witness data or packed witness bytes, descriptor, and direct circuit verdict. Preserve the intentional altered-claim window. Measure peak RSS, end-to-end time, retained checkpoint and step-kind counts. Require at least 128 MiB peak reduction in both cases for advancement; report timing separately. Compact is explicit and does not provide arbitrary checkpoint lookup.

No live transactions; no secret material; no promotion of cryptographic correctness or data availability.

## Hosted result (2026-12-08)

Source `19f4fd8be8cd9128d7d6e1d6eea82358981f781c`; [passing workflow](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48061730799), tested merge `5d41efc518077f3a8a8f7ae3e3181bdd5acd731a`. All three implementation files, experiment test/controller, lockfile and workflow blobs match the source and tested merge. The incremental frontier differential test passed (269 tested lengths, including zero and power-of-two boundaries); the duplicate-last ambiguity of the existing root is retained and the full step count remains separately committed in the summary.

| Case | Full peak KiB | Window peak KiB | Saved MiB | Full reference s | Window reference s |
| --- | ---: | ---: | ---: | ---: | ---: |
| shard0_cpu-0 | 591652 | 72472 | 507.012 | 4.34174 | 4.11372 |
| shard0_cpu-32 | 591592 | 69608 | 509.750 | 4.30994 | 4.11383 |

Both 128 MiB gates pass. Complete summary, checkpoint root, serialized selected witness digest, selected checkpoint digest, packed witness digest, descriptor, and circuit verdict agree for each matched pair. The intentional altered terminal claim still rejects. Both execute 7,137,082 transitions; the compact API retains nine checkpoint hashes and no step-kind vector. Reference elapsed time fell 5.25%/4.55% in one pair per case; timing remains exploratory. Replay took 20.205 s; aggregate peak 635.0 MiB across the full and compact arms.

[Log-derived evidence](receipts/trace07d_hosted_log_evidence.json) preserves both receipts, watchdog and audit, the differential-test result and original artifact provenance. The evidence was read back from Git. Original ZIP and file hashes are GitHub-reported; original ZIP bytes were not independently downloaded here. The push workflow was cancelled and the PR workflow succeeded.

Advance to TRACE-07E's matched four-arm composition; no claims about arbitrary checkpoint lookup, end-to-end evaluator memory, ciphertext transfer, malicious-garbler correctness, settlement, or production readiness from this result alone.
