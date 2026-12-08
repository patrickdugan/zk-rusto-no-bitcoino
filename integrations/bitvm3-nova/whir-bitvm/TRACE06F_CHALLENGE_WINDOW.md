# TRACE-06F: conditional challenge window

Status: REGISTERED; results pending. Parent: cb07f31cde4fbf46f2c50a2a5a4a4bfdb85fdf79 (TRACE-06E). Private, CPU-only, stock Core 31.1 regtest; never broadcast an incorrect award. Read AGENTS.md.

## Frozen test

Retain the pinned TRACE-06E fixed-input circuit, real garbled ciphertext and independently pinned offer. Keep the seed and both terminal commitments pre-funded. Introduce a four-block relative lock (BIP68/BIP112) on accept from the confirmed seed-release output. Reject remains immediate. The four-block choice is a test parameter, not a recommended production deadline. Count eligibility for the next block: if release confirms at H, accept first becomes eligible for inclusion at H+4 (tip H+3).

Fresh instances: (1) invalid claim, early honest reject, invalidate its block, verify the UTXO is reopened in chain state, reconfirm and reject spent-parent reclaim after maturity; (2) valid claim, reject premature reclaim including one block before first eligibility, confirm accept at maturity; (3) invalid claim, independently evaluate, intentionally withhold reject until maturity, test both competing spends separately without broadcasting false reclaim, then confirm correct reject; (4) invalid claim, remove ciphertext after confirmed release, verify public role cannot complete, mature the delay, test availability-dependent counterexample, restore exact bytes and independently evaluate and settle correctly.

Each real evaluation must derive the actual output label from the verified ciphertext and recovered confirmed seed using the existing separate process. Record early/last-immature/mature outcomes, observed height, outpoint reopening and reconfirmation, missing-data failure with no label/receipt, exact payouts and cross-scope label rejection, vbytes, replay RSS and full public receipts. Preserve failed logs. Require exact offer/ciphertext bindings. Never archive raw labels, seeds, private garbling state or ciphertext. The fixture controller retains both labels for mempool-only canaries; the evaluator does not receive them.

## Promotion boundary

This gate tests conditional timing under prepositioned material, honest garbling, a party able to obtain the correct reject label, and timely confirmation. A maturity race, missing-data result, or reorg can defeat that assumption. The known-label capability counterexample remains. No claim of trustless verdict binding, malicious-garbler correctness, late terminal authorization, PQ security, production readiness or OS isolation. Do not count two separately admissible conflicting spends as simultaneous settlement. A block-local UTXO reopening is not a liveness guarantee.

The next research gate after successful replay is independently checked garbling and explicit ciphertext availability, including binding a late-created instance to pre-authorized funding. Do not expand to production deployment.

## Hosted result (2026-12-08)

The four registered arms completed on stock Core 31.1. Corrected source `9794495a18e3dd51771b45a88dd162ff9191e9a9`; [passing workflow](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48050378281), tested PR merge snapshot `63ca5ebcd087acff2f9f64c3c3f12e3910971dca`. The workflow, two TRACE-06F scripts, reused TRACE-06E role test and script, and Cargo.lock have matching Git blob IDs at the source and tested snapshot.

| Arm | Observed result | Route |
| --- | --- | ---: |
| Early reject/reorg | Release H=123; reject at H+1; invalidation reopened confirmed UTXO; distinct replacement reconfirmed same reject; later reclaim rejected | 773 vB |
| Honest maturity | Release H=131; reclaim first admitted for next block H+4; confirmed at H+4 | 774 vB |
| Late challenge | Both mature branches separately admissible; correct reject confirmed | 773 vB |
| Missing ciphertext | Evaluator emitted neither label nor receipt; after maturity false reclaim admissible in fixture; restore bytes and correct reject confirmed | 773 vB |

Four independent evaluations matched; 33 hostile spends rejected; 32 public mutations rejected; zero incorrect awards broadcast. Aggregate peak 707.6 MiB (1,517 watchdog samples); elapsed 79.519 s. The one-vbyte increase applies to the measured honest delayed-reclaim route relative to TRACE-06E.

The previous run [48049752687](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48049752687) failed after invalidation with RPC -32603; the fix uses a distinct coinbase destination. Original failure artifact 16163705042 and passing artifact 16162792310 are retained. GitHub-reported ZIP SHA-256 values and receipt hashes are in [log-derived evidence](receipts/trace06f_hosted_log_evidence.json), whose contents were read back from Git. The original ZIP bytes were not independently downloaded or hashed in this review. Source-level receipt audit passed in CI; the archived JSON is a log-derived extract, not a byte-identical copy of the original receipt files.

Disposition: conditional timing demonstrated under the registered assumptions. Keep all trustless, malicious-garbler, ciphertext-availability, lazy-terminal, seeded-input-security, PQ and production flags false. Missing data and a missed deadline remain decisive failure modes. No change to the four-block experimental parameter.
