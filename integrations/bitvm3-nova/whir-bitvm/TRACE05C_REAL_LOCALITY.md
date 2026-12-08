# TRACE-05C: complete real V2 trace locality and conservative macro frontier

## Verdict

The conservative memory/transcript-only straight-line partition fails the proposed >=4x dynamic-leaf screening gate. At widths 64 and 128 the worst fixture reaches 2.163650x leaf reduction and 1.839263x conditional authentication SHA-block reduction. The width-64 and width-128 results are identical on all four fixtures; maximum realized group length is 56. Do not promote this arm to expensive fused-circuit implementation merely by increasing width. The next useful arm is opcode-specialized dispatch and a canonical block with an authenticated branch at its terminal boundary.

## Provenance and reproduction

- Tested source commit: 76e0e94805f3e66b7971013ccf4ac16f8204b91e.
- Hosted [CPU run](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48007044116), job 147275654378: locked build passed; both Rust tests passed; 119.74 s test execution.
- [Original hosted artifact](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48007044116/artifacts/16144335852), ZIP SHA-256 b65f5baa519a95a2c2e09aa384ecfa98bc3c792c2e432e36e96fecb8b4c70355; verified from downloaded bytes.
- Archived receipt: `receipts/trace05c_real_locality.json` (85,689 bytes), SHA-256 2bf5c41074d492147267371519a84ef2e7440de961cd22249122df46af59096a. Reconstructed from the four exact CI log records, then verified byte-exact against the independently downloaded original digest before committing.
- Rust 1.100.1 (20ddd0171 2026-11-25), Cargo.lock SHA-256 f7ca01d137ac6b46bf9e01b2dd91d66bed0828725be25e2b5c10d760f47e7ef4.
- GNU time reports maximum resident set size 629012 KiB (614.27 MiB), wall clock 119.82 s and exit status 0 for the replay command. This is a process RSS high-water measurement, not an enforced aggregate process-tree watchdog or proof of a worst-case bound. No CUDA use; four build/Rayon threads and one test thread.
- Existing Lean macro relation and RAM reference are merged into the parent research branch (#42 and #43). This tranche measures actual V2 chronology rather than hypothetical random RAM locality.

Reproduce from the whir-bitvm crate at the tested commit:

```sh
export CUDA_VISIBLE_DEVICES=""
export CARGO_BUILD_JOBS=4 RAYON_NUM_THREADS=4
export TRACE05C_LOCALITY_OUT=/tmp/trace05c_real_locality.json
cargo test --release --locked -j 4 --test trace05c_real_locality -- --nocapture --test-threads=1
```

Each observed instruction is taken from the pinned V2 executor's immutable pre-state. Full native local-step verification is enabled for every microstep. The four proof/public-input hashes, executed lengths and checkpoint Merkle roots are independently compared to the previously pinned TRACE-05A fixture receipt. The original executor uses the same implementation with a no-op observer. No legacy fixture or lockfile changed.

## Measured evidence

| Fixture | Microsteps | Leaves at width 64/128 | Leaf ratio | Authentication block ratio | Local failures |
|---|---:|---:|---:|---:|---:|
| shard0 CPU | 7,137,082 | 3,288,826 | 2.170100 | 1.843818 | 0 |
| shard0 GPU proof | 7,159,616 | 3,309,045 | 2.163650 | 1.839263 | 0 |
| shard1 CPU | 7,170,963 | 3,311,499 | 2.165473 | 1.840335 | 0 |
| shard1 GPU proof | 7,163,444 | 3,307,301 | 2.165949 | 1.840790 | 0 |
| Combined | 28,631,105 | 13,216,671 | 2.166 | 1.841 | 0 |

All four executions accepted, with exact checkpoint-root parity.

| Width | Total dispute leaves | Worst leaf ratio | Worst SHA-block ratio | Combined candidate SHA blocks |
|---:|---:|---:|---:|---:|
| 2 | 19,256,539 | 1.486382 | 1.312051 | 970,103,849 |
| 4 | 15,517,607 | 1.843856 | 1.561725 | 814,780,531 |
| 8 | 14,138,031 | 2.023132 | 1.706221 | 745,593,257 |
| 16 | 13,589,539 | 2.104474 | 1.788385 | 711,220,673 |
| 32 | 13,311,269 | 2.148351 | 1.821851 | 698,119,965 |
| 64 | 13,216,671 | 2.163650 | 1.839263 | 691,489,521 |
| 128 | 13,216,671 | 2.163650 | 1.839263 | 691,489,521 |

Baseline: 1,273,065,112 authentication SHA compression blocks combined. Cost model uses one SHA block per leaf encoding and two per internal node, counts exact ancestor unions and charges entry plus dirty exit paths for RAM. Singleton candidates receive no optimization credit. Excludes dispatch, all other state commitments, circuit selection/multiplexing, witness encoding, sorting, garbling and protocol security overhead. The candidate is an optimistic structural cost, not a measured non-free-gate count.

| Authentication domain | Baseline blocks | Candidate blocks at width 64 | Ratio |
|---|---:|---:|---:|
| ROM | 1,002,088,675 | 508,913,715 | 1.969074 |
| RAM | 178,138,329 | 150,714,280 | 1.181961 |
| Proof tape | 92,838,108 | 31,861,526 | 2.913800 |

Actual dynamic locality differs from the earlier synthetic RAM benchmark: 4,612,194 RAM accesses reduce to 4,517,656 unique per-group touches (only 2.05% fewer), while 2,813,276 tape reads reduce to 1,259,714 distinct group chunks (55.22% fewer). ROM sharing supplies the largest absolute SHA-block saving.

## Why wider straight-line macros cannot reach the leaf target

The pinned memory/transcript class accounts for 27,605,025 of 28,631,105 instructions (96.416%). Within it:

| Opcode | Count | Share of all instructions |
|---|---:|---:|
| REG_ROUTE (11) | 7,163,333 | 25.019% |
| BRANCH (14) | 7,058,600 | 24.654% |
| R_ALU (13) | 5,992,798 | 20.931% |

These three opcodes account for 70.604% of the complete traces. The conservative partition makes every branch and every non-memory/transcript instruction a singleton. Those disjoint categories already force 7,058,600 + 1,026,080 = 8,084,680 leaves, excluding even the four halts and remaining singleton groups. The resulting upper bound on leaf compression is 28,631,105 / 8,084,680 < 3.542x for this model, so 4x cannot be achieved by width alone. The executed width-64 partition has 9,118,485 singleton leaves.

## Next action

1. Extend the canonical planner with an explicit terminal-branch arm. Allow an authenticated branch only as the final microstep of a block; all possible targets remain legal entries. Validate exact exit PC, sticky rejection, proof cursor and chronological memory state; preserve the conservative planner as a matched control. A bounded multi-class or loop-block arm requires its own exact refinement and worst-case bound.
2. Measure opcode-specific non-free gates for REG_ROUTE, R_ALU and BRANCH against the existing generic 3,244,810-gate memory/transcript circuit. Prioritize those three classes because of the actual histogram. Track code ROM and tape authentication separately.
3. Require the same pinned four-fixture full replay and adversarial boundary tests before any real garbled or funded dispute experiment. No promotion based on authentication-block counts alone.

`macro_circuit_parity`, `actual_garbling_reduction_verified`, `formal_implementation_refinement`, and `production_ready` all remain false. No full-trace Bitcoin enforcement or post-quantum qualification is established.
