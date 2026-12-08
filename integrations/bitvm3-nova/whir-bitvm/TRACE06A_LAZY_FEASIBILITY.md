# TRACE-06A: lazy terminal adjudication feasibility

## Research decision

Advance a bounded terminal-only experiment with an independently authorized path statement and an explicitly funded, enforceable response duty. The existing all-real pre-funding garbling path is the matched control. A lazy arm must establish how late terminal material becomes bound to the previously funded spend condition. The current experiments establish neither that binding nor secure acquisition of labels without the operator.

### Model-level finding

Let O be the public observation at the adjudication deadline. If a valid-transition world and invalid-transition world yield the same O, any deterministic adjudicator gives them the same award. If the required awards are reclaim and invalid-transition slash, respectively, at least one requirement fails. For a finite uniform randomized seed space, the sum of the two error rates is at least one. This is a conditional indistinguishability statement, not an impossibility result for all Bitcoin or interactive dispute protocols.

The reference policy distinguishes a verified invalid-transition certificate from a separately authenticated nonresponse penalty. A timeout can establish breach of a delivery duty only with a valid scope, independently established obligation, confirmed deadline and attributable nonresponse. It does not establish transition invalidity.

Seven new Lean model theorems (52 audited macro/RAM/evidence theorems total) were compiled at [5f641bd683146ced972833c0d5a1e6a61acc96b8](https://github.com/patrickdugan/zk-rusto-no-bitcoino/commit/5f641bd683146ced972833c0d5a1e6a61acc96b8), [Lean CI](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48030593398). The deterministic indistinguishability theorem has no axiom dependencies. The randomized finite-list theorem uses propext and Quot.sound. All seven negative audit canaries passed. See [draft PR #53](https://github.com/patrickdugan/zk-rusto-no-bitcoino/pull/53).

## Executed finite reference audit

The Python reference enumerates all 64 Boolean public observations, 112 truth-worlds compatible with the assumed authenticated verdict, and 16 in-scope public observations compatible with either truth value. All 780 shared outcome lists of length 1–4 satisfy the finite error-sum inequality. The minimum error sum is exactly one. It also checks six necessary-condition canaries by removing one condition from an idealized terminal release.

These checks verify the abstract policy under its stated assumptions; they do not instantiate a Bitcoin-observable certificate, authenticated nonresponse, secure delivery or active-security garbling.

| Candidate mechanism (grant other conditions hypothetically) | Missing necessary condition |
|---|---|
| Operator-only late material release | Availability without operator |
| Publish the finalized deterministic garbling seed | Inactive labels remain hidden |
| Fresh post-funding output hash, without a binding mechanism | Funded verdict binding |
| Challenger-selected arbitrary witness | Committed operator input consistency |
| n=4,k=1 fixture smoke | Active-security qualification |
| Ideal authenticated terminal release | None of the modeled necessary conditions; hypothetical only |

## Revised terminal-only resource frontier

Source: [TRACE-05C-G tested composition ledger](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/5c02f62144ec799ad6c765b72bfba4743305cf22/integrations/bitvm3-nova/whir-bitvm/TRACE05CG_COMPOSITION_LEDGER.md), adding the F measured 512-gate endpoint-binding overhead per memory macro. The modeled peak single-instance bound leaf is 292,125,232 bytes (278.592 MiB); the average full-trace one-instance projection is 88.665958 TiB. These are measured-template projections, not exhaustive circuit generation or actual full-trace garbling.

For fixed bad set size b=floor(k/2)+1, with n committed candidates, k randomly finalized, every corrupt candidate needing to escape opening, the conditional strict-majority term is C(k,b)/C(n,b). This term assumes post-commit unbiased choice, honest verification of opened instances, authenticated consistent inputs, and correct terminal majority and tie handling. It is not a full protocol security reduction.

| n/k | Strict-majority term bits | Tie favoring garbler bits | Selected leaf all-n work-equivalent GiB | Selected leaf k finalized GiB | Full trace all-n work-equivalent PiB |
|---|---:|---:|---:|---:|---:|
| 4/1 | 2.000 | 2.000 | 1.09 | 0.27 | 0.35 |
| 40/20 | 13.749 | 12.164 | 10.88 | 5.44 | 3.46 |
| 128/64 | 41.138 | 39.553 | 34.82 | 17.41 | 11.08 |
| 408/204 | 128.294 | 126.709 | 111.00 | 55.50 | 35.33 |
| 472/236 | 148.216 | 146.631 | 128.41 | 64.21 | 40.87 |

At 472/236, the strict-majority term after a 2^20-attempt union bound is 128.216 bits. With ties favoring the garbler that term falls to 126.631 bits. Even with a bounded selected-leaf design, conventional majority-of-k garbling has considerable work and transfer cost. Work-equivalent volume is not a simultaneous storage or RSS lower bound. The pinned WHIR proof profile itself remains 116-bit classical; no PQ or end-to-end 128-bit claim follows.

## Next experimental contract (TRACE-06B)

Freeze eight genuine width-eight V2 macro windows and use the same signed operator assertion, independently selected descriptor, exact interval/endpoint statement, trace root and operator-committed witness in all arms. Keep the E/F circuits and G ledger as pinned controls.

- A: pre-funded per-window real garbling with explicit fresh instance commitments and committed-input authentication, small smoke parameters only.
- B: terminal-only cooperative garbling. Measure actual work; require an independently verifiable binding to the previously funded verdict condition. A fresh output commitment supplied after funding without such a primitive is a recorded blocker.
- C: explicit authenticated release-duty arm. Verify how an admissible challenge triggers a concrete obligation, how data delivery and nonresponse are publicly attributable, and what payout the funded transaction graph actually enforces. Keep withholding awards distinct from invalid-transition awards.
- D: optional independently available release/attestation service with explicit threshold, corruption and availability assumptions. Treat it as a separate trust model.

For each arm, attempt honest reclaim, invalid transition, wrong statement/instance/scope, challenger-selected alternative invalid witness, operator and challenger nonresponse, replay, restart and reorg. A withheld material test must establish actual spendability under the claimed threat model, not just a Python flag. Do not disclose finalized seeds or inactive labels. Do not reuse ordinary garbling across different inputs. Record total generated/opened/finalized ciphertext, DA bytes, setup, disk I/O, memory, signatures and on-chain cost separately.

The registered next gate is **identify the concrete funded verdict-binding and input-delivery primitive or record its absence**. No new active-security, label-acquisition, full Bitcoin macro adjudication, full-trace routing, formal implementation refinement, PQ, or production flag advances from this model.

## Reproducibility

Source `scripts/trace06a_lazy_feasibility.py`, local CPython 3.13.5, SHA-256 `856a7bc4df78ce25b92d3861b8b5803b3b94e03b05b9c8f4f43e54eea84bca41`; Git blob `41191aecaed99816fd9c09fb1317b22967f995fc` matches the tested local bytes. Receipt `receipts/trace06a_lazy_feasibility.json`, SHA-256 `4bc02ffdf5bd43ea212f3fe18d5dd24de97663ba7084dfc66df6b9b2e8b6a214`, remote Git blob `0b41e435753f1ddecacdaebd148535e4dd66bc63` matches local result. Hosted finite-reference CI passed at `e33e67835f75b10b686f75bd55f7c8b9a2bac72d`: [run 48031265315](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48031265315). It replays against the committed compact G ledger and compares structural fields exactly, floats to 1e-12 tolerance.

From the crate:

```sh
python scripts/trace06a_lazy_feasibility.py receipts/trace05cg_composition_ledger_compact.json --out /tmp/trace06a.json
```

This tranche is a formal/policy and cost feasibility study. It does not implement or qualify lazy terminal garbling on funded Bitcoin.
