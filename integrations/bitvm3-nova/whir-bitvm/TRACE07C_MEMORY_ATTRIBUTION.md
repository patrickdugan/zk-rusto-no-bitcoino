# TRACE-07C: localize evaluator memory and replicate timing

Parent: 08c8dfdc07ddf26a4709973fb651599531d8a3f5 (TRACE-07B). Status: REGISTERED, not executed. CPU only. Existing public research fixtures, no transactions, 6 GiB aggregate replay cap. Read AGENTS.md.

TRACE-07B passed exact replay and malformed-stream rejection, but its registered whole-process peak-RSS gate failed (-0.113/+0.012 MiB). Internal time fell 24.8%/25.6% in two single observations. Whole-process RSS includes native reference preparation.

## Frozen test
Instrument the matched roles with Linux /proc/self/status VmRSS and VmHWM snapshots at process entry, before/after reference trace generation, after witness/path preparation, before/after direct circuit execution, before/after garbled input and ciphertext preparation, immediately after garbled evaluation and after producer join. The snapshots report observed process-wide cumulative high-water marks, not resettable phase peaks. A sampled current RSS can miss short-lived allocations.

Use the same two fresh real cases as TRACE-07B. Repeat buffered/streaming pairs three times per case, alternating order, with a single fresh committed fixture per case. Preserve all samples and role outputs. Compare median internal and end-to-end time, individual differences, and whole-process peak RSS. Report memory deltas by stage. Retain the exact offer, count, SHA-256, BLAKE3, Merkle and terminal checks plus restored replay and malformed stream controls. No garbling secrets or raw labels/ciphertext in artifacts.

If the high-water mark first reaches within 16 MiB of its final value at or before native reference preparation completes in every successful paired role, classify the common pre-evaluator high-water mark as supported. Otherwise report the first stage reaching it. This is observational attribution, not allocator-level causality. A repeatable timing signal requires median internal time reduction >=15% in each case and at least five of six individual pairs faster. No security qualification or transfer savings claimed.
