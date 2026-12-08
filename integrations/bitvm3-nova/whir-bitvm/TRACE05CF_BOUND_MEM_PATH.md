# TRACE-05C-F: independently expected path context and endpoint binding

## Result

A host-checked, endpoint-bound Boolean circuit passed on the eight-instruction loop-reentry window [32,40) of the pinned shard0 CPU proof. All 18 hostile checks passed. The endpoint-bound circuit uses 8,275,483 non-free gates in ExecuteMode, compared with 8,274,971 in the unbound linked control: exactly 512 additional non-free gates (0.00619%). The finalized garbled size of the earlier unbound E circuit was measured separately; this F tranche uses ExecuteMode only.

## Relation and trust boundary

The caller supplies a context independently obtained from its authenticated assertion and reference execution. It includes session, funding outpoint, program ID, code root, checkpoint root, committed total microstep count, exact interval, expected path descriptor and shared/repeated circuit variant. The checked constructor authenticates both indexed endpoint openings against the supplied root and count, checks the path's interval and descriptor, and derives a domain-separated statement digest. The circuit compares the actual first and last checkpoint digest wires to the exact authenticated endpoint constants. All previous linked path semantic checks remain.

Changing the session, outpoint or circuit variant can leave valid Merkle openings; it changes the statement digest. The caller must compare against its independently authorized digest. A root alone does not authenticate tree size, assertion origin, or session. This tranche neither verifies a signed assertion/confirmed funding nor enforces the digest in Bitcoin. It does not imply permission to slash when a challenger supplies an arbitrary context, circuit or witness.

## Checks

- One genuine full trace of 7,137,082 microsteps, eight captured authentic local transitions, exact previously pinned checkpoint root.
- Twelve checked-constructor rejections for wrong program/code root/descriptor, shifted interval, incompatible count, wrong root, swapped endpoints/openings, truncated/extended/corrupted opening.
- Three independently expected statement-digest rejection checks for altered session, outpoint, or circuit variant.
- A locally valid alternate statement-root execution accepted by the unbound control and rejected by the bound circuit; a modified endpoint with valid inclusion in an altered trace commitment rejects the genuine reference path; a corrupted intermediate register rejects.
- Total 18 negative checks and one recorded positive bound circuit.

## Reproducibility

- Tested commit `dd99d13897b5d31c0028bf41535fa6910c1820ea`, [hosted CPU run](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48027136155), job 147342521503. Locked build and 1/1 test passed (12.75 s). Root Rust CI passed. The initial harness compile at a5d8871 failed due to a missing CircuitMode import and ambiguous output type; corrected without relaxing semantic checks.
- [Original artifact](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48027136155/artifacts/16152856745), downloaded ZIP SHA-256 `648e597f2130d8abb86ebff0fd8cd1efd9f4445c17c93b0a0d6da5b427dcbbbb`.
- `receipts/trace05cf_bound_mem_path.json`, 792 bytes, SHA-256 `ae7c811bebccf64d73d405f334455e01f00f50b58829111ae2a6337b4b10979d`.
- `receipts/trace05cf_rss_watchdog.json`, 279 bytes, SHA-256 `5b619fe885f489913a92e3b7ee67560706d78316fc7e2ea764a571cddd89dc2f`. Remote Git blobs match the independently downloaded artifact byte for byte.
- Replay watchdog: 6,144 MiB cap, 243 samples, 662.7 MiB peak aggregate RSS, 667.9 MiB worker-tree HWM, no breach. Build outside watchdog. CPU-only.

From the crate at the tested commit:

```sh
export CUDA_VISIBLE_DEVICES="" CARGO_BUILD_JOBS=4 RAYON_NUM_THREADS=4
export TRACE05CF_OUT=/tmp/trace05cf.json
cargo test --release --locked -j4 --test trace05cf_bound_mem_path -- --nocapture --test-threads=1
```

## Next qualification

Require an independently verified signed assertion and exact reference scope; commit to the actual generated circuit and selected descriptor in the funded dispute. Specify binding of each garbled instance, input-label provenance, DA, replay, and honest reclaim. Keep label acquisition, statistical garbling, complete macro schedule enforcement, Bitcoin adjudication, implementation refinement, PQ and production unqualified.
