# TRACE-07C: localize evaluator memory and replicate timing

Parent: 08c8dfdc07ddf26a4709973fb651599531d8a3f5 (TRACE-07B). Status: REGISTERED, not executed. CPU only. Existing public research fixtures, no transactions, 6 GiB aggregate replay cap. Read AGENTS.md.

TRACE-07B passed exact replay and malformed-stream rejection, but its registered whole-process peak-RSS gate failed (-0.113/+0.012 MiB). Internal time fell 24.8%/25.6% in two single observations. Whole-process RSS includes native reference preparation.

## Frozen test
Instrument the matched roles with Linux /proc/self/status VmRSS and VmHWM snapshots at process entry, before/after reference trace generation, after witness/path preparation, before/after direct circuit execution, before/after garbled input and ciphertext preparation, immediately after garbled evaluation and after producer join. The snapshots report observed process-wide cumulative high-water marks, not resettable phase peaks. A sampled current RSS can miss short-lived allocations.

Use the same two fresh real cases as TRACE-07B. Repeat buffered/streaming pairs three times per case, alternating order, with a single fresh committed fixture per case. Preserve all samples and role outputs. Compare median internal and end-to-end time, individual differences, and whole-process peak RSS. Report memory deltas by stage. Retain the exact offer, count, SHA-256, BLAKE3, Merkle and terminal checks plus restored replay and malformed stream controls. No garbling secrets or raw labels/ciphertext in artifacts.

If the high-water mark first reaches within 16 MiB of its final value at or before native reference preparation completes in every successful paired role, classify the common pre-evaluator high-water mark as supported. Otherwise report the first stage reaching it. This is observational attribution, not allocator-level causality. A repeatable timing signal requires median internal time reduction >=15% in each case and at least five of six individual pairs faster. No security qualification or transfer savings claimed.

## Hosted result (2026-12-08)

Source `cf8668ae15b804e85e38d91b99b9684fdfc33924`; [passing workflow](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48059539050), tested merge snapshot `7e7c6cd2c89ff97c22c84c7ca1c0b88cb3fd1c21`. The two experiment files, reused reference preparation files, lockfile and workflow have matching source/merge Git blobs.

| Case | Median internal reduction | Median end-to-end reduction | Faster pairs |
| --- | ---: | ---: | ---: |
| shard0_cpu-0 | 36.97% | 15.93% | 3/3 |
| shard0_cpu-32 | 38.94% | 14.96% | 3/3 |

All twelve matched evaluator roles reached their final observed HWM at the after_reference_trace snapshot; HWM 592576–592640 KiB. Resident memory immediately before garbled evaluation was approximately 235/203 MiB for buffered and 74/72 MiB for streaming, respectively. These are sampled current RSS values, not phase peaks. The prior whole-process RSS gate remains failed, while the registered attribution and timing gates pass. The reference trace call is the measured region responsible for the high-water mark; allocation-level attribution within that call remains unresolved.

Three malformed streams rejected without result output; exact restored replay passed. Aggregate peak 650.4 MiB; 2568 samples; 135.356 s. No full ciphertext transfer savings, no cryptographic security promotion.

The next candidate is a matched reference-generation diagnostic that investigates trace material retention and checkpoint commitment generation, preserving exact checkpoint roots, witness bytes and circuit verdicts. A reusable prepared-reference baseline may also quantify repeated-replay economics, charging setup and retaining its trust boundary.

[Log-derived evidence](receipts/trace07c_hosted_log_evidence.json) includes all pairs, stage snapshots, audit and watchdog, and has been read back from Git. The original artifact ZIP and receipt hashes are GitHub-reported; original ZIP bytes were not independently downloaded or hashed here.
