# TRACE-07B: bounded streaming evaluation

Parent: 213119a71dfa234db5e9a0d7ce6d038662bfbbfa (TRACE-07A). Status: REGISTERED, unexecuted. CPU only, no transactions, fresh public research fixtures, 6 GiB aggregate replay cap. Read AGENTS.md.

Compare two matched evaluator roles on the same two fresh real macro instances (start 0 and 32), one full-buffer and one streaming. Both independently derive the exact fixed input, validate the pinned offer and seed, verify SHA-256, BLAKE3 and chunk Merkle root over the exact ciphertext sequence supplied to evaluation, verify count and output-label commitment, and compare against the direct reference verdict. The full-buffer arm verifies before evaluation. The streaming arm reads once, hashes the bytes as they are supplied to a bounded channel, checks final commitments and EOF before writing any output label or receipt. Intermediate evaluation of unauthenticated data is permitted only inside the isolated research process; there is no incremental external output. No new claims about malicious-garbler correctness or side-channel resistance.

Measure full ciphertext bytes, evaluator-process peak RSS, wall time, internal elapsed time and output commitment agreement. Record raw values without excluding slow runs. Streaming advances if both real instances match and each saves at least 64 MiB evaluator-process peak RSS; report time penalty independently. Three streaming rejection controls on the start-32 fixture: altered ciphertext, truncation and trailing bytes. Verify absence of output files and restore exact original bytes for successful replay. Retain all failures. The release seed is supplied as a temporary off-chain fixture and no Bitcoin transaction is constructed. Never archive raw labels, seeds, private garbling state or ciphertext.

Preserve full transfer/storage counts; this experiment targets working memory only. No new security flags.

## Hosted result (2026-12-08)

Tested source `ebdf421a88b8d932dfce63e868480ea0e6d1bc9c`, [passing CI](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48057982981), tested PR merge `71d8ea3a07bad75445087135da92294400d7b277`. Matching source/merge blobs for both role files, both Python controllers, Cargo.lock and workflow. The earlier push run 48057950508 was cancelled.

| Case | Buffered peak KiB | Stream peak KiB | Saved MiB | Buffered internal s | Stream internal s | Buffered wall s | Stream wall s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| shard0_cpu-0 | 592468 | 592584 | -0.1133 | 2.9694 | 2.2328 | 8.4689 | 7.7019 |
| shard0_cpu-32 | 592600 | 592588 | 0.0117 | 2.3769 | 1.7681 | 7.7753 | 7.0416 |

Four matched real evaluations, exact offer/ciphertext/output commitments, three malformed stream controls rejected without output; exact restored replay passed. Aggregate peak 648.4 MiB, 1318 watchdog samples, 71.123 s. Full transfer counts unchanged. The 64 MiB per-case peak-RSS gate failed. Internal time fell 24.8% and 25.6%; wall time fell 9.1% and 9.4% in single matched observations. These timings motivate a replication, not a stable speedup claim.

The whole-process measurement includes reference trace derivation and direct execution before the evaluator starts. A common earlier high-water mark is a hypothesis, not a measured attribution. Next: stage-local RSS/HWM profiling and repeated paired timing; keep the full-byte commitment checks and same fixed fixtures. Do not claim streaming reduced process peak or cryptographic security.

[Log-derived evidence](receipts/trace07b_hosted_log_evidence.json) is remotely read back; original artifact ZIP and file SHA-256 values are GitHub-reported. The original ZIP was not independently downloaded or hashed here.
