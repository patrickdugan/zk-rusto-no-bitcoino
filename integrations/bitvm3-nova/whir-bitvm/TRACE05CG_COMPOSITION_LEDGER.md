# TRACE-05C-G: full composition cost ledger

## Result

The conditional composition model clears both numerical screening thresholds (4x fewer leaves, 2x lower aggregate gate cost), with no modeled leaf above 1 GiB. All four pinned V2 fixtures replayed with exact checkpoint-root parity and zero native local-step failures. The test authenticated 78,562 static memory ROM descriptors, measured 304 real local circuit samples covering 76 distinct PC/opcode signatures, and compared exact shared/independent circuit gate counts on 28 selected windows (the E windows plus three quartile-selected windows per fixture).

The ledger accounts for every executed microstep and macro shape using the measured opcode-family count templates. It is not an exhaustive generation of every static PC circuit, actual full-trace garbling, or an implementation soundness proof. Count invariance over unsampled PCs and the compositional cost formula are explicit modeling assumptions.

## Full-trace measurements

| Fixture | Microsteps | Leaves | Shared path non-free gates | Gate ratio | Leaf ratio |
|---|---:|---:|---:|---:|---:|
| shard0 CPU | 7,137,082 | 1,265,134 | 6,079,660,147,989 | 3.735924x | 5.641364x |
| shard0 GPU proof | 7,159,616 | 1,267,797 | 6,092,172,698,231 | 3.740278x | 5.647289x |
| shard1 CPU | 7,170,963 | 1,269,343 | 6,101,966,125,978 | 3.740292x | 5.649350x |
| shard1 GPU proof | 7,163,444 | 1,268,325 | 6,096,443,089,494 | 3.739680x | 5.647956x |
| Combined | 28,631,105 | 5,070,599 | 24,370,242,061,692 | 3.739046x | 5.646494x |

Matched six-kind ExecuteMode baseline: 91,121,447,247,585 non-free gates (Poseidon2W24 is measured at 3,153,192, one gate above its historical garbling count). All 15 memory opcode families were measured: REG_ROUTE 498,366; R_ALU 493,160; BRANCH 492,849; each of the twelve other memory opcodes uses the pinned generic fallback at 2,489,380. All pinned counts agree across measured signatures. The control sums pinned local costs and exact linkage/index costs, then removes 241,454 gates per interior shared boundary. The unchanged non-memory steps remain singletons.

| Accounting stage | Combined non-free gates | Average one-instance projection per proof (TiB) |
|---|---:|---:|
| Generic | 91,121,447,247,585 | 331.497894 |
| Pinned local | 29,949,747,166,938 | 108.956544 |
| Independent linked paths | 30,059,020,477,416 | 109.354079 |
| Shared paths | 24,370,242,061,692 | 88.658424 |
| Shared plus F endpoint overhead | 24,372,312,855,420 | 88.665958 |

The last row adds the separately measured F overhead of 512 gates to each of the 4,044,519 memory macro leaves; it is a projection, not a new bound-circuit benchmark across all leaves. Ratio to generic 3.738728x. The width-only modeled peak leaf is 292,117,040 B (278.584518 MiB); adding F yields 292,125,232 B. One-instance ciphertext convention: 16 bytes per non-free gate. No credit for reusing conventional garblings across inputs.

## Independent audit and provenance

- Tested source `f26d2a6a7ac7c781339285f8c04cb718925c4d03`; [hosted CPU CI](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48027778329), job 147344699314. Locked build and 1/1 test passed in 378.49 s. Root Rust CI passed. 6,144 MiB replay watchdog, 7,014 samples, peak aggregate RSS 723.3 MiB, worker HWM 726.1 MiB, no breach.
- [Original artifact](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48027778329/artifacts/16152253000), 29,168-byte ZIP, SHA-256 `c5526f11bf0645cf700ea9367ba15f284095a9e6937efc99acd80557db6d580e`. Independently downloaded and hashed.
- Full receipt.json: 486,317 B, SHA-256 `a47b4de2575b4bd436cd5d642e83085ce0d8b72594d56e600e7dc1333f2ce99e`; watchdog SHA-256 `fb2a356ad61d519e993688135b779f2935dab25d64ef5a23674beeefb5c7d483`. The full original remains in the hosted artifact; the repository contains the compact log-derived summary `receipts/trace05cg_composition_ledger_compact.json`, its original artifact hashes, source and independent audit. Do not confuse the compact summary with the exact full receipt.
- `scripts/audit_trace05cg_ledger.py` independently recomputed the 2,100 shape rows (530+531+510+529), gate/leaf/step totals, maxima and sample deltas; 5/5 malformed-receipt canaries rejected locally against the verified original artifact. Source SHA-256 `e549c53ee0db75035b70006321236b625161d825d6f110262b3ec1f38845b4f1`, remote Git blob `59d0880cca04ad16705d1bd0e62132d782464022` matches tested local bytes.

Retrieve the original artifact via GitHub Actions, then:

```sh
python scripts/audit_trace05cg_ledger.py /path/to/trace05cg-f26d2a6.zip --verify-original
```

For a new replay, from the whir-bitvm crate:

```sh
export CUDA_VISIBLE_DEVICES="" CARGO_BUILD_JOBS=4 RAYON_NUM_THREADS=4
export TRACE05CG_OUT=/tmp/trace05cg.json
cargo test --release --locked -j4 --test trace05cg_exact_cost_ledger -- --nocapture --test-threads=1
python scripts/audit_trace05cg_ledger.py /tmp/trace05cg.json
```

New wall times and therefore receipt digests may differ. No full-trace garbling, full macro schedule enforcement, actual funded circuit selection, label acquisition, active-security/statistical qualification, PQ, or production promotion. Even one-instance 88.67 TiB/proof makes an all-leaf pre-garbling architecture impractical for the target setting. Advance a bounded terminal-only feasibility experiment with explicit withholding and circuit/input authentication assumptions.
