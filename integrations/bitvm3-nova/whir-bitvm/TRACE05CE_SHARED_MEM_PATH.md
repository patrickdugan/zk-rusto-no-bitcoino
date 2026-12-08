# TRACE-05C-E: linked width-eight memory paths

## Result

Actual linked Boolean circuits pass on 16 genuine selected windows from four pinned V2 proof traces. Fifteen windows have more than one microstep; 181 hostile checks pass. Fresh independent n=4,k=1 smoke garblings of an eight-step four-branch loop window return the correct accept and reject labels for honest and corrupted inputs. Each final garbled instance has 8,274,962 non-free gates and 132,399,392 ciphertext bytes (126.266 MiB). The ExecuteMode counterpart counts 8,274,971, a nine-gate accounting difference retained in the receipt.

This is a sampled local-circuit qualification. It does not prove whole-trace macro cost, correct selection/authorization of the path in a funded dispute, active-security garbling, secure label acquisition, or Rust-to-Lean refinement.

## Construction

The checked host descriptor authenticates every prescribed ROM instruction at its fixed PC and also authenticates the exit instruction. It permits internal branches, validates ROM successor edges, and rejects short paths unless the final instruction is halt or the next authenticated instruction is outside the memory class. The circuit validates each actual branch decision and all original local transition checks. The start step and exit PC are bound to the descriptor.

The control concatenates independent pinned local circuits, using fixed-family specialization where available and the generic local semantics for other memory instructions. Both control and candidate compare all adjacent checkpoint digest, header, register and transcript fields. The shared candidate omits only repeated previous-boundary hashing after the preceding successor authentication. RAM and proof-tape checks are retained. The full redundant input ABI is intentional for hostile-boundary tests.

## Executed measurements

| Representative genuine path | Length | Independent non-free | Linked non-free | Ratio |
|---|---:|---:|---:|---:|
| Width-eight initial path | 8 | 11,983,437 | 10,293,259 | 1.164202 |
| Fallthrough | 8 | 13,958,522 | 12,268,344 | 1.137767 |
| Taken, four branches, backedge and repeated PC | 8 | 9,965,149 | 8,274,971 | 1.204252 |
| Short kind-boundary | 6 | 8,969,886 | 7,762,616 | 1.155524 |
| Short kind-boundary | 7 | 11,463,893 | 10,015,169 | 1.144653 |
| Singleton | 1 | 492,913 | 492,913 | 1.000000 |

All 15 multi-instruction windows save exactly 241,454 non-free gates per shared internal boundary. Sample maximum candidate projection is 196,293,504 bytes (187.200 MiB). Across the selected samples the control totals 176,019,017 gates, linked totals 151,632,163. These are selected windows, not a random sample or an exhaustive bound.

All four full native replays match pinned roots and lengths, with zero native local-step failures. Selected windows cover taken/fallthrough branches, repeated PCs, loop backedges, multiple branches and short kind boundaries in every fixture. Rejected mutations cover both copies of internal checkpoints/headers/registers/transcripts, recomputed forged states, invalid successors, wrong program identity and illegal early stop. Test count includes host descriptor rejection and circuit rejection.

Two fresh independent library garblings (n=4,k=1) of the same real four-branch path at start 32 use separate OS-seeded sessions and evaluate honest and corrupted inputs respectively. Measured finalized ciphertext count 8,274,962 each, serialized ciphertext bytes 132,399,392 each, 7.854 and 7.861 seconds including the smoke cut-and-choose. No seed or private label appears in the archived receipt. This is a single-window empirical smoke gate, not a qualified active-security protocol.

## Scope of the structural extrapolation

The previously measured width-eight memory schedule has 27,605,025 memory microsteps and 4,044,519 memory leaves across four traces. Thus there are 23,560,506 shared internal boundaries. At 11 SHA-256 compression blocks per repeated header/register/transcript authentication, this is 259,165,566 blocks eligible for elimination. The measured local gate delta is encouraging, but no full-program histogram of exact fused circuit costs or funded selection protocol has been established. Do not multiply this result by the earlier independent projection ratios.

## Evidence and reproduction

- Tested commit d408368efdb83ed5b58c4ee715818e2da7f7e608; [hosted CI](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48024451100), job 147333467979; locked build, 1/1 test passed in 396.03 s; root Rust CI passed.
- Initial commit 9cfc7352979595fc5defd04da4c8a0fe9f59fa19 failed to compile the test because the library requires a Copy circuit builder. The repair captures an immutable shared descriptor reference; no semantic checks were changed.
- [Original artifact](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48024451100/artifacts/16151827251), downloaded ZIP SHA-256 8d02bad4cc5cd9142fd76d830ceafd6b9c2b975a9f4139aa30a3a88e1b1b58f3.
- receipts/trace05ce_shared_mem_path.json (14,839 bytes), SHA-256 38eadfe9b29be450897a519b91d977c1b10422ed711af028ef8e056efbc1a73c; receipts/trace05ce_rss_watchdog.json (281 bytes), SHA-256 ada97bce286651f35f7b87e2cd82d1c4b935ecddc37ace05eb0453bc578ed058. Both remote blobs match the downloaded original byte for byte.
- Replay watchdog: 6,144 MiB cap, 7,308 samples, peak aggregate RSS 999.3 MiB, worker-tree HWM 1,001.1 MiB, no breach. Build outside watchdog. CPU-only; four build/Rayon threads, one test thread.

From the crate at the tested commit:

```sh
export CUDA_VISIBLE_DEVICES="" CARGO_BUILD_JOBS=4 RAYON_NUM_THREADS=4
export TRACE05CE_OUT=/tmp/trace05ce.json
cargo test --release --locked -j4 --test trace05ce_shared_mem_path -- --nocapture --test-threads=1
```

The dedicated workflow wraps replay in the existing process-tree guard.

## Next gate

Bind the macro's exact entry and exit hashes to independently authenticated trace interval openings and a selected descriptor/context. Test wrong program, session, outpoint, trace root, count, interval and swapped endpoint data. The fixed path descriptor is chosen by independent reference execution; that selection and the actual circuit digest must be enforced by a future funded protocol. Prove the abstract ROM and scheduling lemmas in Lean under explicit assumptions. Keep all unqualified protocol and security flags false.
