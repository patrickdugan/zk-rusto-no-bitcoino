# TRACE-08D: test-only SET_CONST_U0 local circuit

Parent: 4b9b1849d0d305571bee833184b6acd53b374fb1. Status: REGISTERED; unexecuted. Read AGENTS.md. CPU-only public fixture. No transactions, no production circuit replacement.

TRACE-08C retired instruction constant substitution (0.8400%/0.6922%). TRACE-08B measured four SET_CONST_U0 operations in the first window; each generic local circuit costs 2,489,380 non-free gates. Compare a test-only independently constructed opcode-specific local relation with the unchanged generic pinned local circuit and the existing native verifier.

Keep the full input ABI, full previous/successor header, register and transcript hashes, authenticated ROM pin and all common checks. The candidate checks the instruction family, flags, aux, canonical immediate, exact successor register update, unchanged transcript, memory root, leaf24 commitment, proof cursor and sticky latch, correct successor PC and nonhalted state. Do not reuse prior authentication in this local contrast.

Use all four independently pinned SET_CONST_U0 steps from the honest first window. For each, compare the original witness, a coherent sticky-false variant, and independently altered successor register U0/U1/Q/R, transcript, memory root, leaf24 commitment, proof cursor, PC, step index, latch, halted flag, instruction flags and code path. Recompute payload hashes and both header hashes where relevant, so semantic tests do not merely exercise a stale endpoint commitment. Every verdict must match the unchanged generic circuit and native verifier; all fourteen negative classes must reject. Require invariant counted gates per arm for each pin. Advancement gate: at least 50% fewer counted non-free gates on every pin and complete parity. Record 16 B/count estimates only; actual ciphertext, complete macro composition and universal equivalence remain separate gates.

No secret material or raw witness files archived. No changes to the production relation, hash, proof parameters, settlement, availability or security qualification.
