# TRACE-06E: funded active-seed release and independent terminal evaluation

## Disposition

The bounded pre-funded seed-release pilot passes its positive delivery and evaluation checks on stock Bitcoin Core 31.1. **The immediate-reclaim terminal graph fails adversarial qualification.** A garbler who already knows the accept-label preimage can satisfy the accept branch on an invalid transition. The negative control is admitted by Core's mempool test, never broadcast. This does not require a hash collision or signature forgery.

Do not promote trustless funded verdict binding, lazy terminal garbling, label-acquisition security, statistical garbling, PQ or production flags. The next gate is an explicitly timed challenge-window comparison under verified material availability and garbling assumptions.

## Construction and limits

The selected macro circuit, packed public research input, ciphertext file, both output-label commitments and active-seed commitment are prepared before funding. The controller checks the independently pinned program, ROM, path descriptor, claimed endpoints, window root and exact input digest, and verifies the ciphertext file digest and size. Its independently retained offer digest and a fresh session nonce enter the scope digest committed by the funded graph. Fixed payout edges are presigned with SIGHASH_DEFAULT. The seed is opened by an operator-signed transaction against the precommitted SHA-256 hash; a separate CSV timeout can award the delivery bond on nonresponse.

A fresh evaluator process independently rederives the reference path, receives the expected offer digest and confirmed seed, verifies the exact committed input and ciphertext count/SHA-256/BLAKE3/chunk-Merkle root, and consumes those ciphertext bytes without a garbler or private garbling seed. Its derived output-label hash must match the committed label for the independently expected verdict. The private role files are removed before evaluation; the controller retains the two fixture-only label canaries to test the negative control. The roles share an OS UID. This is process separation and input-interface discipline, not an OS isolation guarantee or verified key erasure.

The setup has the complete ciphertext before funding. The controller validates its identity and provenance against the selected offer, not a malicious-garbler proof of circuit correctness. The small seed release does not guarantee ciphertext availability. The pre-funded offer is specific to one real instance; late binding of a freshly generated terminal circuit to an existing funded output remains unresolved.

## Measured results

| Case | Garbled ciphertext bytes | Confirmed release | Separate output match | Public mutation checks | Total confirmed route |
|---|---:|---:|---|---:|---:|
| shard0_cpu-0, valid | 164,691,888 | 32 B | accept | 8/8 | 773 vB |
| shard0_cpu-32, altered claim | 132,399,392 | 32 B | reject | 8/8 | 773 vB |

Each route contains fund (233 vB), activate (170 vB), seed release (187 vB), terminal (183 vB), and six pre-funding edge signatures across the possible paths. A third fresh instance tests withholding (three transactions, 574 vB); the late release and timeout remain competing branches after CSV maturity. Restart and reorg recovery of the first confirmed seed release pass.

All 18 hostile spends reject, including wrong and cross-instance seeds, wrong recipient or signer, changed payout, wrong and cross-instance derived labels, immature timeouts and spent-output replay. Sixteen independent evaluator validation checks reject wrong seed, input, descriptor, endpoint, altered/truncated ciphertext, wrong ciphertext Merkle root and changed offer bytes. Two wrong-award mempool controls using the actual alternate labels pass their expected counterexample; the invalid claim demonstrates the operator-garbler's false reclaim directly. The honest-claim wrong reject would require access to the alternate label, which the fixture controller deliberately supplies for the canary. No incorrect award is broadcast.

## Formal companion

[PR #60](https://github.com/patrickdugan/zk-rusto-no-bitcoino/pull/60), source `e829ca2dd8e30cc1c69a7ab2c59e2178a3d21b6d`, [Lean CI](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48041137001): 66 audited macro/settlement theorems and seven negative audit canaries. The new six theorems distinguish preimage possession from transition truth, prove early reclaim exclusion given a positive delay, mature branch competition, and spent-parent exclusion. Bearer counterexample and early-reject window have no axiom dependencies. Tested merge snapshot af99b88e182a45f49b91cedafc659cbaa7a7f2fd has byte-identical formal module and audit files to the pinned source. These are model results, not Rust or Bitcoin implementation refinement.

## Evidence and reproduction

- Initial source `28c2ae9ea0c640236a6fb0974de6d6c8ab51d079`, [failed build](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48040447466): two salt serialization/type errors (S vs u128), no regtest executed. Failure artifact 16158513550, ZIP SHA-256 a94e6b9b203149272078f35ceb26d95013d0585a1308e1fec5a93f4d243e261d. Corrected both ends to the pinned library's S byte encoding.
- Passing tested source `6d15130fc119a7f0d0442b83337658cd6107dc63`; [CPU/regtest CI](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48040924569), job 147389714699, and root Rust CI passed. Three prepare roles and two evaluate roles passed. 47.64 s end-to-end regtest, 707.9 MiB aggregate replay peak, 904 watchdog samples, no 6 GiB breach. Build outside guard.
- Core 31.1 archive SHA-256 pinned to b80d9c3e04da78fb6f0569685673418cf686fadba9042d926d13fb87ff503f9e; no new release-signature verification.
- [Original artifact](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48040924569/artifacts/16158786928), 10,250 B ZIP, SHA-256 `42c69a3fa26c6026de802bbd8639cce1b871054748c055b2dc150ed1d2d4b30b`, independently downloaded and hashed. Independent local receipt audit passed: exact case coverage, expected verdicts and label matches, 16 public negatives, 18 hostile rejections, both wrong-award canaries, vbyte totals, qualification flags and watchdog status.
- `receipts/trace06e_funded_seed.json`, 10,363 B, SHA-256 `c3f1490f3a3a36684bb15ac105513bcac29a8d4e39a36eed07c5046db44feecb`, Git blob `ef859ba7494e97efdadd78e189e27946b17b5dd9`.
- `receipts/trace06e_rss_watchdog.json`, 279 B, SHA-256 `4b5ee0941663c35f6a245b833a7192dfc60e55ccc9936d5accc9723d90189484`, Git blob `590e62f529364b8c6f38bf67f65d3364396f086c`.
- Both archived receipt blobs match the downloaded original artifact byte for byte. Original artifact contains only logs, public counts/commitments and receipts, no raw seed, output label, private garbling state or ciphertext file. Raw work data is in temporary directories removed on exit.

From the crate at the tested source:

```sh
export CUDA_VISIBLE_DEVICES="" CARGO_BUILD_JOBS=4 RAYON_NUM_THREADS=4
cargo test --release --locked -j4 --test trace06e_funded_seed_roles --no-run
python3 scripts/regtest_trace06e_funded_seed.py --bitcoind /path/to/bitcoind --manifest receipts/trace06b_terminal_manifest.json --out /tmp/trace06e.json
```

The dedicated workflow also runs the existing process-tree memory guard. Fresh OS-generated seeds, keys, commitment digests, block hashes and timings vary.

## Next gate: TRACE-06F

Use the identical selected real fixed-input construction as a control. Add a relative delay on the terminal accept edge, starting from confirmed seed release, with an immediate reject edge. On fresh real instances, test: premature use of the garbler-known accept label; correct reject confirmation before maturity; honest reclaim at maturity; both competing authorizations after maturity if the challenge was withheld; reorg that removes a previously confirmed reject; missing ciphertext despite seed release; and exact payout and scope binding. Report challenge-window confirmation and availability assumptions independently from correctness of garbling. No raw labels or garbling seeds in public receipts.

This can qualify a bounded optimistic timing condition under an honest checked garbling and timely challenger confirmation. It cannot make the late-generated circuit's output commitments known before funding. The cryptographic composition proof for public seeded active labels, malicious-garbler checks, availability of actual ciphertext, and funding-time authorization of a late terminal remain open.
