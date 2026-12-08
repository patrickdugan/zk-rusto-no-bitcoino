# TRACE-07D: compact reference checkpoint retention

Parent: c83ca0c3ff4ccc478fc2c816fdb2de75f5dddb63. Status: REGISTERED; unexecuted. CPU-only public fixtures, 6 GiB aggregate guard. Read AGENTS.md.

TRACE-07C attributes the common ~579 MiB high-water mark to reference trace generation (12/12 roles). The reference executor retains 7,137,083 checkpoint hashes (7,137,082 transitions) and uses a full vector Merkle reduction. Test a separate opt-in window-retention API: reuse the exact native state machine, preserve all terminal and witness checks, retain only the requested inclusive checkpoint range, and compute the same full duplicate-odd-node SHA-256 Merkle root with a binary frontier. Existing full-retention API behavior stays unchanged. No security or circuit-level cost claim.

Before real runs, differential-test the incremental root against the existing root function at lengths 0 through 256 and near power-of-two boundaries up to 4097, with deterministic nonuniform leaf values. Include order, duplication and count boundary controls. This is finite testing, not a formal equivalence proof.

Compare full and compact native reference runs on the two pinned real macro windows (0..8 and 32..40) in separate CPU processes. Require equality of full checkpoint root, final state, accepted flag, transition count, selected checkpoint hashes, serialized selected witness data or packed witness bytes, descriptor, and direct circuit verdict. Preserve the intentional altered-claim window. Measure peak RSS, end-to-end time, retained checkpoint and step-kind counts. Require at least 128 MiB peak reduction in both cases for advancement; report timing separately. Compact is explicit and does not provide arbitrary checkpoint lookup.

No live transactions; no secret material; no promotion of cryptographic correctness or data availability.
