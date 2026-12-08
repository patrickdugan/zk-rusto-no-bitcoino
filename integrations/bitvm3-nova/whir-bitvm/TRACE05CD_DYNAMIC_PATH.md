# TRACE-05C-D: bounded dynamic path cost frontier

## Result

The previous terminal-branch restriction is removed in this profiling arm. Both a fixed-count all-kind path and a bounded MemAndTranscript-only run may contain multiple branches. All four pinned V2 executions reproduced their previous checkpoint roots, exact step counts and the matched B gate-cost ledger with zero native local-transition failures.

This is a schedule and authentication-cost result, not an implemented fused macro verifier. Counts charge distinct touched ROM, RAM and tape indices and dirty RAM paths. The path-specific concatenation estimate uses the measured B local circuits (and historical counts for other kinds), not C's ROM-pinned cost projection. It excludes dynamic selection, linkage, witness encoding, and additional security overhead. Neither combining those independent reductions nor selecting arbitrary circuits based on claimant input is qualified.

## Two arms

- Bounded memory path: group consecutive memory/transcript-class microsteps up to the width; other kinds are singleton leaves. Any early stop needs authenticated kind-boundary/terminal evidence in an implementation.
- Fixed all-kind path: group exactly the prescribed number of microsteps by step index, except the final partial group at the authenticated terminal. Branches and all six instruction classes may appear inside a group. Its leaf count is ceil(T/W) by construction.

The profiler checks chronological RAM old values for each access, tracks the actual noncontiguous code PCs, and records a domain-separated SHA-256 schedule digest over the group boundaries and actual PC sequence. It delegates execution and full native step validation to the existing pinned V2 interpreter. These are profiling receipts, not a commitment protocol.

## Measured chronology, projected cost

All 28,631,105 native microsteps were replayed in each profiling arm. Four-fixture aggregate leaves, worst-fixture ratios, and maximum sampled path-specific concatenation ciphertext estimates:

| Arm | Width | Leaves | Worst leaf ratio | Worst authentication SHA-block ratio | Max estimate MiB | Groups above 1 GiB |
|---|---:|---:|---:|---:|---:|---:|
| Bounded memory | 4 | 8,417,195 | 3.399875 | 2.113081 | 198.05 | 0 |
| Bounded memory | 8 | 5,070,599 | 5.641364 | 2.969364 | 396.10 | 0 |
| Bounded memory | 16 | 3,385,754 | 8.443703 | 3.999751 | 731.26 | 0 |
| Bounded memory | 32 | 2,677,899 | 10.669656 | 4.958657 | 1310.96 | 9,968 |
| Bounded memory | 64 | 2,344,558 | 12.180921 | 5.713298 | 2378.30 | 331,086 |
| Bounded memory | 128 | 2,161,729 | 13.208258 | 6.279079 | 4360.57 | 220,992 |
| Fixed all-kind | 4 | 7,157,777 | 3.999999 | 2.250674 | 198.05 | 0 |
| Fixed all-kind | 8 | 3,578,890 | 7.999993 | 3.377010 | 396.10 | 0 |
| Fixed all-kind | 16 | 1,789,446 | 15.999971 | 5.188724 | 736.36 | 0 |
| Fixed all-kind | 32 | 894,723 | 31.999942 | 7.991869 | 1310.96 | 13,374 |
| Fixed all-kind | 64 | 447,362 | 63.999598 | 11.946343 | 2378.30 | 447,361 |
| Fixed all-kind | 128 | 223,683 | 127.998054 | 18.788140 | 4409.95 | 223,682 |

Width 8 bounded memory is the simplest arm clearing the 4x leaf screening target without crossing the sampled 1 GiB concatenation estimate. It includes 2,168,435 groups with multiple branches and no groups crossing instruction kinds. Width 16 bounded memory offers 8.44x fewer leaves and nearly 4x authentication SHA-block reduction, but less room for actual selector/linkage overhead. Fixed all-kind width 16 reaches almost 16x leaves and 5.19x SHA-block reduction, with 507,360 cross-kind groups. Wider concatenation arms exceed the peak-leaf target, even before overhead.

The matched terminal-branch control at width 64/128 has 9,268,716 leaves. Dynamic grouping does not change the total concatenated local gate cost by itself: the B matched specialized projection remains 50,803,493,982,331 nf across four traces. Actual fused costs and security qualification are still pending.

## Immutable evidence

- Tested source: `99e4aee4290b329023a5fee24e1404a02cf08cba`.
- [Successful CPU CI](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48015731584), job 147304192596, locked build and 1/1 dedicated replay passed in 111.54 s. Root Rust CI passed.
- [Original artifact](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48015731584/artifacts/16146759304), downloaded ZIP SHA-256 `eb1fb614e225a3cbcc0052e8736582d92a50ebf8434c0689c3e8fbab478225eb`.
- `receipts/trace05cd_dynamic_path.json` (127,508 B), SHA-256 `b023800574ba1f8bce095655e24d4e1e6304609ce8ad43f62be6759e898cff55`.
- `receipts/trace05cd_rss_watchdog.json` (280 B), SHA-256 `cd612834037f9d1efe4d57a70c2e40109ec061d3ce4cf4c5fd68ec89222a7ac3`.
- Both archived JSON blobs match the independently downloaded original artifact byte for byte. Replay cap 6,144 MiB, 2,115 samples, peak aggregate RSS 642.3 MiB, worker-tree HWM 649.7 MiB, no breach. The watchdog covers replay, not the preceding build.
- Rust 1.100.1, unchanged lock SHA-256 `f7ca01d137ac6b46bf9e01b2dd91d66bed0828725be25e2b5c10d760f47e7ef4`.

From the crate at the tested source:

```sh
export CUDA_VISIBLE_DEVICES="" CARGO_BUILD_JOBS=4 RAYON_NUM_THREADS=4
export TRACE05CD_PATH_OUT=/tmp/trace05cd.json
cargo test --release --locked -j4 --test trace05c_real_locality trace05cd_dynamic_path -- --ignored --exact --nocapture --test-threads=1
```

## Next qualifying experiment

Build a width-8 branch-inclusive MemAndTranscript macro reference with a single canonical entry, exact per-microstep PC progression, authenticated termination reason, bounded length and exact exit state. Compare path-specific concatenation with shared register/transcript state authentication and chronological RAM/ROM/tape multiproofs. Measure actual non-free gates and fresh garbled bytes on genuine real windows with internal taken/not-taken branches, loop re-entry and invalid intermediate operations; include the unchanged generic local steps and terminal-branch controls. Use width 16 only after width 8 qualifies. Independently bind the chosen circuit descriptor and the complete path statement. Keep macro circuit parity, implementation refinement, label acquisition, statistical garbling, full-trace settlement, PQ, and production flags false until their actual gates pass.
