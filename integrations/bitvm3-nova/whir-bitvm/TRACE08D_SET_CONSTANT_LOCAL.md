# TRACE-08D: test-only SET_CONST_U0 local circuit

Parent: 4b9b1849d0d305571bee833184b6acd53b374fb1. Status: REGISTERED; unexecuted. Read AGENTS.md. CPU-only public fixture. No transactions, no production circuit replacement.

TRACE-08C retired instruction constant substitution (0.8400%/0.6922%). TRACE-08B measured four SET_CONST_U0 operations in the first window; each generic local circuit costs 2,489,380 non-free gates. Compare a test-only independently constructed opcode-specific local relation with the unchanged generic pinned local circuit and the existing native verifier.

Keep the full input ABI, full previous/successor header, register and transcript hashes, authenticated ROM pin and all common checks. The candidate checks the instruction family, flags, aux, canonical immediate, exact successor register update, unchanged transcript, memory root, leaf24 commitment, proof cursor and sticky latch, correct successor PC and nonhalted state. Do not reuse prior authentication in this local contrast.

Use all four independently pinned SET_CONST_U0 steps from the honest first window. For each, compare the original witness, a coherent sticky-false variant, and independently altered successor register U0/U1/Q/R, transcript, memory root, leaf24 commitment, proof cursor, PC, step index, latch, halted flag, instruction flags and code path. Recompute payload hashes and both header hashes where relevant, so semantic tests do not merely exercise a stale endpoint commitment. Every verdict must match the unchanged generic circuit and native verifier; all fourteen negative classes must reject. Require invariant counted gates per arm for each pin. Advancement gate: at least 50% fewer counted non-free gates on every pin and complete parity. Record 16 B/count estimates only; actual ciphertext, complete macro composition and universal equivalence remain separate gates.

No secret material or raw witness files archived. No changes to the production relation, hash, proof parameters, settlement, availability or security qualification.

## Hosted result (2026-12-08)

Source `af06838e953b396b2fa43edcaaef25345377407d`; [passing workflow](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48072678787), tested merge `01888b66820dc14c1fb277490d2be408e92e3eae`. Circuit source, local diagnostic, reference VM, Cargo.lock and workflow blobs matched between source and tested merge.

All four pins (steps 1, 3, 5, 7) had identical counts:

| Arm | Non-free gates | Estimated bytes at 16 B/count |
| --- | ---: | ---: |
| Generic pinned local | 2489380 | 39830080 |
| Specialized local | 492002 | 7872032 |
| Saving | 1997378 | 31958048 |

The measured gate reduction is 80.24% (5.06x smaller), passing the 50% gate at every pin. Eight positive cases, including coherent sticky-false variants, and 56 independently mutated semantic/ROM cases agree across native, generic and specialized local verdicts. Counts are invariant across every variant. Replay elapsed 19.842 s. No actual ciphertext was generated.

The next gate is a separately registered complete macro composition, retaining the existing boundary linkage and full terminal checks, with fresh fixture garbling to measure actual serialized bytes. The four isolated savings must not be represented as measured macro savings before that experiment. No production dispatch change or universal equivalence follows from the finite local checks.

[Log-derived evidence](receipts/trace08d_hosted_log_evidence.json) was read back from Git. Original artifact 16173167233 and hashes are GitHub-reported; original ZIP bytes were not independently downloaded here. No cryptographic, settlement or deployment qualification changes.
