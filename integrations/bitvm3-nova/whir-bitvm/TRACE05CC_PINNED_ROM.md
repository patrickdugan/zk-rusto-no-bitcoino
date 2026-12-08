# TRACE-05C-C: proof-independent ROM-pinned local specialization

## Result and scope

The fixed-ROM arm passes the conditional aggregate gate-cost screening target: 331.498 -> 129.267 TiB average one-instance ciphertext projection per proof, 2.564445x reduction, using measured ExecuteMode sample maxima for the three dominant opcode families. This is a projection from sampled circuits and the prior full-trace histogram. The separate 4x leaf target and actual garbled aggregate-cost qualification remain open.

The circuit is constructed against an independently pinned program and PC. A checked host descriptor authenticates its ROM opening under the canonical program descriptor/code root. The circuit checks equality to that exact program, PC, instruction, and all sibling digests rather than recomputing the ROM Merkle path. It retains the original V2 ABI, checkpoint hashes, step progression, unchanged state bindings, checked local semantics, and sticky rejection. The normal generic dispatcher and fixed-family route remain available.

The trusted descriptor must be chosen independently from the claimant. Its domain-separated descriptor digest is experiment provenance, not a deployed garbled circuit commitment or proof of correct circuit routing at settlement. Host-side SHA-256 authentication is not eliminated from the protocol trust model. No live funds, production default, or full implementation refinement.

## Executed results

| Family | Authenticated static PCs | Fixed-family nf | Pinned-ROM sampled nf | Ratio vs generic 3,244,813 |
|---|---:|---:|---:|---:|
| REG_ROUTE | 26,969 | 1,253,799 | 498,366 | 6.511x |
| R_ALU | 3,142 | 1,248,593 | 493,160 | 6.580x |
| BRANCH | 20,767 | 1,248,282 | 492,849 | 6.584x |

All 50,878 eligible static descriptors authenticated. ExecuteMode circuit counts measured for 32 distinct real PCs and signatures, repeated on four pinned CPU/GPU proof fixtures. Every fixture reproduces its prior checkpoint root. Within each family all sampled non-free counts agree; total counts may differ. This is not an exhaustive all-PC gate-count bound.

131 positive and 174 negative checks passed, including host factory rejection of incorrect program identity, out-of-range PC and mutated ROM/descriptor; incorrect successor, code path, instruction, memory root, cursor, halt, step index and registers; sticky rejection; wrong next hash; cross-PC substitution and cross-program substitution. The latter demonstrates the extra fixed-program binding beyond the generic local relation.

| Fixture | Matched baseline nf | Pinned-ROM projected nf | Reduction |
|---|---:|---:|---:|
| shard0 CPU | 22,713,148,495,418 | 8,863,261,204,294 | 2.562618x |
| shard0 GPU proof | 22,786,417,871,452 | 8,882,887,129,048 | 2.565204x |
| shard1 CPU | 22,823,132,068,901 | 8,897,396,328,416 | 2.565147x |
| shard1 GPU proof | 22,798,748,776,382 | 8,889,074,437,050 | 2.564806x |

Combined baseline 91,121,447,212,153; projected 35,532,619,098,808. The other instruction families retain the prior measured cost assumptions.

## Reproducibility and archived evidence

- Tested source `abc3919c6c0d297e558ab4428c52cf3340a59dcf`, [hosted CPU CI run](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48015296580), job 147302786405: locked build and 1/1 test passed in 62.59 s; root Rust CI passed.
- [Original artifact](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48015296580/artifacts/16146867633), downloaded ZIP SHA-256 `bb3b0ce5843c78314acbcbbe544f9ba7d42455c018a6f8a4f77e6bad92017c19`.
- `receipts/trace05cc_pinned_rom.json` 44,413 B, SHA-256 `dfd282e93b50d8b508f6b3065080ac8d5f6b9cdfaaf00cfbe8e6c3f9b1b017e6`; `receipts/trace05cc_rss_watchdog.json` 280 B, SHA-256 `b836d647e36a66e7a429538a3653f13b03bb91547d2cce212e990cfadccc7b88`. Remote Git blobs verified byte-exact against independently downloaded artifact.
- Replay resource watchdog: 6,144 MiB cap, 1,206 samples, peak aggregate RSS 665.7 MiB, peak worker-tree HWM 676.3 MiB, no breach. The cap covers the test process tree, not the preceding compilation.
- Rust 1.100.1, unchanged lock SHA-256 `f7ca01d137ac6b46bf9e01b2dd91d66bed0828725be25e2b5c10d760f47e7ef4`. CPU only, four build/Rayon threads, one test thread.

From the crate at the tested source:

```sh
export CUDA_VISIBLE_DEVICES="" CARGO_BUILD_JOBS=4 RAYON_NUM_THREADS=4
export TRACE05CC_ROM_OUT=/tmp/trace05cc-rom.json
cargo test --release --locked -j4 --test trace05c_pinned_rom -- --nocapture --test-threads=1
```

The dedicated CI workflow also runs the existing process-tree watchdog.

## Next gates

1. Fresh garbling and evaluation for each pinned circuit family, with independent descriptor derivation and cross-PC, cross-program and cross-instance output-label rejection. Measure actual serialized bytes and malicious-party constraints.
2. Qualify the circuit-selection commitment and independent pre-funding derivation under the stock-Bitcoin dispute model. The test-only checked constructor cannot stand in for that enforcement.
3. Compare bounded dynamic paths with the terminal-branch control; charge full macro selection, boundary, witness and linkage overhead. No multiplication of independent profiling ratios.
4. Formal reference proof of fixed indexed ROM opening equivalence under the existing explicit compression/instruction-hash injectivity assumptions; keep actual Rust/circuit implementation correspondence unqualified until established.

All previously unqualified protocol, macro, garbling, PQ and production flags remain false.
