# TRACE-07A: ciphertext cost and independent audit feasibility

Parent: 44a7efbeee269923c5a67af3b27dc39d7961bd9c (TRACE-06F). Status: REGISTERED, not executed. Read AGENTS.md. CPU-only research fixtures, no live transactions, 6 GiB aggregate guard.

## Frozen questions

1. Do ordinary lossless codecs save meaningful bytes on fresh real macro garbling ciphertext? Compare zlib level 1 and lzma preset 0 with a raw copy. Use bounded chunked encoding and decoding, exact SHA-256 and byte counts; require strict decoding (reject corrupt, truncated, trailing bytes). Restore and evaluate each selected real instance with the existing TRACE-06E separate public role. Measure compressed bytes, times, independent evaluation and peak RSS. Include repeated-data positive control and deterministic pseudorandom negative control. Material is transient; never archive private seed, labels, input or ciphertext. No garbling keys are exported.
2. Quantify, without claiming a protocol security proof, the setup cost of a single-evaluation cut-and-choose thought experiment: commit n independent objects, open n-1 chosen uniformly after commitment, retain one unopened object. Under the explicit assumptions that every opened malformed object is detected and one object was malformed before challenge, the chance of missing it is 1/n. Tabulate n=2,8,32,128 and the per-instance ciphertext cost using actual sizes. This model deliberately excludes adaptive corruption, malicious verification, input consistency and transcript binding.
3. Distinguish identity and availability checks from correctness of garbling. A verified hash and successful evaluation of one public fixed input are insufficient to certify all wire semantics. Compare against a direct native/reference evaluation (already run within the pinned role) as the public fixed-input baseline. Do not infer security of an unopened circuit from public compression results.

Advancement: >= 5% lossless bytes saved on both real instances with exact restoration and evaluator agreement warrants codec follow-up. Otherwise retire generic codec compression and keep availability/streaming and checked-garbling as separate lanes. No claim of malicious-garbler qualification, label secrecy, statistical security, trustless settlement, post-funding authorization, PQ or production readiness. Preserve failures and CI receipts.

## Hosted result (2026-12-08)

Corrected source `8f42797d71f444d0ab7615304447678e01f1f7d7`; [successful CI](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48055467508), tested merge `86831f533ecfa3a65c564054e524ce433ad84b7d`. Source and tested-merge blobs match for the benchmark, reused role and controller, lockfile and workflow.

| Real macro | Raw bytes | zlib1 bytes | lzma0 bytes |
| --- | ---: | ---: | ---: |
| shard0_cpu-0 | 164691888 | 164741969 | 164700124 |
| shard0_cpu-32 | 132399392 | 132439653 | 132406028 |

All four restored evaluations matched their exact committed ciphertext and reference verdict. Twelve malformed-codec controls rejected; the registered repeated and pseudorandom data controls passed. The initial failed run 48055289955 is retained: the repeated-data zlib middle-byte mutation decoded to identical committed bytes. The revised checksum/footer damage controls reject, and the encoding alias remains recorded. Compressed encoding uniqueness is outside the claim.

zlib1 encode 3.525/2.804 s; lzma0 encode 24.749/19.741 s. Aggregate replay peak 651.1 MiB; elapsed 111.019 s. Neither codec reaches the prospectively registered 5% gate; retire this generic codec contrast. The result does not rule out circuit-level reductions or structural garbling changes.

[Log-derived evidence](receipts/trace07a_hosted_log_evidence.json) preserves both runs, receipt data, the CI audit and artifact hashes reported by GitHub. The original ZIP was not independently downloaded or hashed. No cryptographic security flags were promoted. No actual cut-and-choose or malicious-garbler audit was executed; the sampling calculation is a cost model only.

Next candidate: bounded streaming evaluation of the exact committed ciphertext, measuring matched evaluator-process peak RSS, CPU time and successful commitment verification. This targets memory residency while retaining full transfer costs. The direct reference result and full ciphertext identity remain mandatory.
