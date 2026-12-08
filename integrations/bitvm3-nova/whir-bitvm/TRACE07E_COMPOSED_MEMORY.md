# TRACE-07E: composed bounded-memory evaluator

Parent: 19f4fd8be8cd9128d7d6e1d6eea82358981f781c (TRACE-07D implementation, qualification pending at registration). Status: REGISTERED, unexecuted. Read AGENTS.md. CPU-only public research fixtures, 6 GiB aggregate replay cap, no transactions. Do not promote before TRACE-07D passes its independent root and witness parity gate.

## Frozen comparison

On each of the same two pinned real macro windows (0 and 32), prepare one fresh fixture using the unchanged TRACE-06E role. In separate processes compare the four combinations of full versus window reference retention and buffered versus streaming ciphertext. Use one fixture per case and reverse arm order in the second case. The comparison charges complete reference derivation, direct circuit execution and garbled evaluation in each role. No shared reference cache or trusted prepared trace.

All arms must match full reference summary, selected checkpoint digest, serialized witness digest, descriptor, packed witness digest, exact offer/ciphertext/terminal commitments and direct verdict. Retain all phase RSS and cumulative HWM snapshots and full process peak, wall time and reference/evaluator elapsed time. Report full ciphertext bytes in every arm. Require compact+stream to save >=128 MiB process peak relative to full+stream and >=64 MiB relative to compact+buffered in both cases, with identical output commitments. Report each gate separately. One matched four-arm block per fixture is exploratory timing only.

On the compact+stream arm of case 32, retain altered, truncated and trailing ciphertext fail-closed controls and restored exact replay. No raw seeds, labels, input or ciphertext in artifacts. No change to cryptographic security, availability, settlement or production qualification.
