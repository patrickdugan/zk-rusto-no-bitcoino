# TRACE-06D: independent active-input seed expansion

## Outcome

Eight fresh real width-eight V2 circuits accept or reject the pinned committed input as expected, with the evaluated output label matching its actual committed label hash. Each fixed input has 175,648 bits. The test replaces its transmitted 2,810,368-byte active-label vector with a 32-byte release seed, a payload ratio of 87,824x. This is an honest-garbler, fixed-input feasibility experiment, with a same-process evaluator interface. Public context, input, commitment and ciphertext bytes remain separate costs.

## Construction and assumptions

For each new instance independently sample a private 256-bit garbling seed g, a 256-bit active release seed s, and a fresh 256-bit nonce. Use the pinned library's GarbleMode::new_with_seed to generate private Free-XOR delta and garbling randomness. Define context c using domain separation, the checked path descriptor ID, the exact packed input digest, nonce and bit length.

For input bit x_i, derive A_i = trunc128(SHA256(domain || c || s || u64_le(i))). Construct the private wire pair so K_{x_i} = A_i and K_{1-x_i} = A_i XOR delta. The existing CircuitInput/EncodeInput interface accepts these pairs, and the existing library reconstructs label1 using its private delta. No library or lockfile changes are needed.

The garbler computes ciphertext and output commitments before release, verifies internally that all selected labels equal the independently derived active labels, and binds s to the exact context with a separate SHA-256 commitment and a digest of the ordered active-label list. The evaluator interface accepts the independently expected context, packed bits and release seed; it checks scope, length, input digest, seed commitment and active-label-list digest, then reconstructs only the active labels. The evaluator does not receive g, delta, inactive labels or wire pairs. Ciphertext regeneration repeats the same committed instance only; it is not reuse for a second input. Actual output-label preimages are compared by hashing to their committed digests. The receipt records hashes, sizes and counts, never seeds or private labels.

The arithmetic construction alone does not prove cryptographic security of the seeded garbling: publicly reproducible active labels have additional structure compared with independently sampled labels. A formal reduction must address that distribution, maliciously chosen seeds/contexts, the library's value-dependent evaluation, committed-input consistency, correlation robustness, and soundness of any cut-and-choose extension. No independent process isolation, authenticated seed release on Bitcoin, or active-security CnC was implemented here. The private garbling seed must remain secret. Opening finalized g would expose delta and both labels.

## Executed evidence

- Eight real fixed-input instances (four pinned proof fixtures, starts 0 and 32; four valid and four altered final-checkpoint claims). Full reference manifest matches the committed TRACE06B manifest.
- Eight independently seeded instances match the expected actual output-label commitment. All context and seed commitment digests distinct.
- 55 negative opening checks reject wrong seeds, context, input digest, bit length, active-label-list commitment, private seed used as release seed, or preceding-instance seed.
- Two deliberate evaluator-metadata flips bypass the validated release interface while retaining the same active labels; neither yields the opposite or original committed output label. This is a narrow two-case adversarial diagnostic, not a proof against arbitrary malicious evaluation.
- Valid start-zero paths: 10,293,243 non-free garbling gates, 164,691,888 ciphertext bytes. Altered loop paths: 8,274,962 gates, 132,399,392 bytes. Both exact garbling counts retained, distinct from ExecuteMode accounting.
- 72.77 s hosted test, 751.8 MiB measured peak aggregate RSS under the 6 GiB replay watchdog (1,378 samples, no breach). Locked CPU build, no GPU.

| Finalized instances | Raw active-label bytes | Release seeds only (bytes) |
|---:|---:|---:|
| 1 | 2,810,368 | 32 |
| 204 | 573,315,072 | 6,528 |
| 236 | 663,246,848 | 7,552 |

These are raw payload comparisons, excluding context/nonces, commitments, input bytes, ciphertext, signatures, opening proofs and delivery protocol overhead. The measured-label-payload savings do not reduce the garbled ciphertext volumes or independently establish a malicious-party soundness bound.

## Reproducibility

- Tested source `4868a08ec3cb72035a8a508ac7cc20e05e7c24b3`. [Hosted CPU CI](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48037347010), job 147377400385. Locked build and 1/1 real seeded-label test passed.
- [Original artifact](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48037347010/artifacts/16156089862), 10,829 bytes, SHA-256 `73e039b855acea77caaaf6a5a249ce98480dbc4fd7bde657cea1f84515323dfc`. Independently downloaded and hashed; local digest/ledger audit confirmed all eight distinct contexts and release commitments, four honest/four invalid claims, 55 negative checks, actual label-match receipts and unchanged qualification flags.
- `receipts/trace06d_seeded_active_labels.json`, 10,978 B, SHA-256 `a303840dc20e5b9e40ea3cc5d125666a450b5bec568abbdec2f01afce06fbbfc`, Git blob `b2dd713f8c0b3b2b2aa5ed09e8d0133da4500c7c`; `receipts/trace06d_rss_watchdog.json`, 280 B, SHA-256 `1806c76cd0eb6ad838f0980ca8097d19d1bd945f0714758c6a9a8403c731f99c`, Git blob `742c6f2f2c1932f9921100fb9766d0cbd165be36`. Both archived remote blobs match original artifact bytes.

From the crate at the tested source:

```sh
export CUDA_VISIBLE_DEVICES="" CARGO_BUILD_JOBS=4 RAYON_NUM_THREADS=4
export TRACE06D_OUT=/tmp/trace06d.json
cargo test --release --locked -j4 --test trace06d_seeded_active_labels -- --nocapture --test-threads=1
```

Fresh OS seeds make new commitment digests and timings differ. The existing replay watchdog wraps the CI run; build outside guard.

## Next qualification

The independently generated seed fits one ordinary standard Tapscript witness item. A bounded seed-release duty can use the separate TRACE06C publication-bond construction. Establish a public-only separated process that consumes the exact funded scope, input, seed and ciphertext commitments; include refusal, replay, changed scope, alternate input and adversarial metadata tests. Require binding of the actual generated garbled instance and its output commitments to previously funded authorization. Prove or falsify security of the seeded label construction under an explicit hash/garbling model before extending cut-and-choose. A post-funding claimant-chosen output commitment remains unqualified.

Keep label_acquisition_qualified, statistical_garbling_qualified, trustless_funded_verdict_binding, formal_implementation_refinement, PQ and production false. This tranche addresses payload feasibility only.
