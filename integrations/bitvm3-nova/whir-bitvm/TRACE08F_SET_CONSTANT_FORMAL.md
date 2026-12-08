# TRACE-08F: independent abstract SET_CONST_U0 relation audit

Parent: 25ffb2c8fdc5580a1485d52c67a3c23ddbc3cdcf (TRACE-08E measured macro result). Status: REGISTERED, unexecuted. Read AGENTS.md. Standalone Lean 4.19.0 model; no production dispatch or cryptographic changes.

The goal is to check the field-level state update relation used in TRACE-08D/E. Model native execution as a complete record update and the specialized local relation as explicit equality of every modeled successor field. Keep previous/successor authentication and authenticated ROM selection as a common abstract predicate. Prove exact equivalence under the model, including fixed opcode/flags/aux/canonical immediate conditions, sticky latch preservation, unchanged non-target state and rejection of a mismatched successor. Model a fixed-opcode dispatch independently using a selector; prove equivalence under the SET_CONST_U0 pin. Verify named theorems with Lean axiom inventory. Retain a finite executable example of honest and invalid successors.

Scope: Nat/Bool and opaque payload values are used to model decoded fields. Bit-vector width, canonical encodings, hash correctness, actual gate semantics, common checks, and correspondence to Rust and Bitcoin remain separate obligations. The generic dispatcher in this model is an abstraction, not a transcription of the generic Rust circuit. The Lean result cannot establish actual gate-level or malicious-garbler security. Preserve negative findings and never imply funded selection, deployment or settlement qualification.

## Hosted result (2026-12-08)

Source `4c113c237036f77511ae41b54adc63714f46427f`; [passing workflow](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48078316614), tested merge `5fd0b178f01be4a40c88f33a04ae81ada16bfd65`. Lean source and workflow blobs match the tested merge. Lean 4.19.0 (commit 6caaee842e94).

All eight named declarations compiled and the exact axiom inventory passed. Seven depend only on propext; noncanonical_rejected is axiom-free. Both examples compiled. The abstract record-update and field-equation relations agree for the modeled fields under the common authentication predicate.

[Log-derived evidence](receipts/trace08f_hosted_log_evidence.json) was read back from Git. Original artifact 16175119922 and hashes are GitHub-reported; original ZIP bytes were not independently downloaded. The theorem is model-only: no bit-level, Rust, hash, garbled-circuit, Bitcoin, or production refinement follows. The formal result does not promote cryptographic or settlement qualification.
