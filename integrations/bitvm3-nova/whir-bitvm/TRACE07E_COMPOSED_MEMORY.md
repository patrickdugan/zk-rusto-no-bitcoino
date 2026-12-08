# TRACE-07E: composed bounded-memory evaluator

Parent: 19f4fd8be8cd9128d7d6e1d6eea82358981f781c (TRACE-07D implementation, qualification pending at registration). Status: REGISTERED, unexecuted. Read AGENTS.md. CPU-only public research fixtures, 6 GiB aggregate replay cap, no transactions. Do not promote before TRACE-07D passes its independent root and witness parity gate.

## Frozen comparison

On each of the same two pinned real macro windows (0 and 32), prepare one fresh fixture using the unchanged TRACE-06E role. In separate processes compare the four combinations of full versus window reference retention and buffered versus streaming ciphertext. Use one fixture per case and reverse arm order in the second case. The comparison charges complete reference derivation, direct circuit execution and garbled evaluation in each role. No shared reference cache or trusted prepared trace.

All arms must match full reference summary, selected checkpoint digest, serialized witness digest, descriptor, packed witness digest, exact offer/ciphertext/terminal commitments and direct verdict. Retain all phase RSS and cumulative HWM snapshots and full process peak, wall time and reference/evaluator elapsed time. Report full ciphertext bytes in every arm. Require compact+stream to save >=128 MiB process peak relative to full+stream and >=64 MiB relative to compact+buffered in both cases, with identical output commitments. Report each gate separately. One matched four-arm block per fixture is exploratory timing only.

On the compact+stream arm of case 32, retain altered, truncated and trailing ciphertext fail-closed controls and restored exact replay. No raw seeds, labels, input or ciphertext in artifacts. No change to cryptographic security, availability, settlement or production qualification.

## Hosted result (2026-12-08)

Source `c0fb99b791780576ac82b0dfe9cd3f91926693bf`; [passing workflow](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48062520410), tested merge `b193778a904c3232399fc3a737650f609efa5245`. Nine implementation, harness, lockfile and workflow blobs matched between the source and tested merge.

| Case | Full buffered KiB | Full stream KiB | Window buffered KiB | Window stream KiB | Reference saving MiB | Stream saving MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| shard0_cpu-0 | 591860 | 591876 | 245264 | 88404 | 491.672 | 153.184 |
| shard0_cpu-32 | 591876 | 591984 | 211792 | 85060 | 495.043 | 123.762 |

Both registered gates pass. Eight matched evaluations preserve the full reference summary, selected checkpoint and witness digests, exact ciphertext bytes and terminal commitments, and the intentional altered-claim verdict. All three malformed-stream controls fail closed without emitting a result; restored replay passes. Peak process RSS of the composed evaluator is 86.332/83.066 MiB, including native reference computation. Wall time of full buffered vs compact streaming was 10.842/9.423 and 9.937/8.696 seconds; single-block timing is exploratory. Aggregate harness peak 647.1 MiB includes baseline arms and preparation. Total replay 127.791 s.

[Log-derived evidence](receipts/trace07e_hosted_log_evidence.json) was read back from Git. Original artifact 16169050904, ZIP SHA-256 and receipt hashes are GitHub-reported; the original ZIP was not independently downloaded. The 164,691,888 and 132,399,392 ciphertext bytes remain unchanged. No malicious-garbler, availability, settlement or production qualification is promoted.

Next: attribute macro gate counts before changing circuit semantics. Maintain the verified compact-streaming path as a matched reference.
