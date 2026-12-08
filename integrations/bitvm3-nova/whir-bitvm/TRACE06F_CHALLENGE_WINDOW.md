# TRACE-06F: conditional challenge window

Status: REGISTERED; results pending. Parent: cb07f31cde4fbf46f2c50a2a5a4a4bfdb85fdf79 (TRACE-06E). Private, CPU-only, stock Core 31.1 regtest; never broadcast an incorrect award. Read AGENTS.md.

## Frozen test

Retain the pinned TRACE-06E fixed-input circuit, real garbled ciphertext and independently pinned offer. Keep the seed and both terminal commitments pre-funded. Introduce a four-block relative lock (BIP68/BIP112) on accept from the confirmed seed-release output. Reject remains immediate. The four-block choice is a test parameter, not a recommended production deadline. Count eligibility for the next block: if release confirms at H, accept first becomes eligible for inclusion at H+4 (tip H+3).

Fresh instances: (1) invalid claim, early honest reject, invalidate its block, verify the UTXO is reopened in chain state, reconfirm and reject spent-parent reclaim after maturity; (2) valid claim, reject premature reclaim including one block before first eligibility, confirm accept at maturity; (3) invalid claim, independently evaluate, intentionally withhold reject until maturity, test both competing spends separately without broadcasting false reclaim, then confirm correct reject; (4) invalid claim, remove ciphertext after confirmed release, verify public role cannot complete, mature the delay, test availability-dependent counterexample, restore exact bytes and independently evaluate and settle correctly.

Each real evaluation must derive the actual output label from the verified ciphertext and recovered confirmed seed using the existing separate process. Record early/last-immature/mature outcomes, observed height, outpoint reopening and reconfirmation, missing-data failure with no label/receipt, exact payouts and cross-scope label rejection, vbytes, replay RSS and full public receipts. Preserve failed logs. Require exact offer/ciphertext bindings. Never archive raw labels, seeds, private garbling state or ciphertext. The fixture controller retains both labels for mempool-only canaries; the evaluator does not receive them.

## Promotion boundary

This gate tests conditional timing under prepositioned material, honest garbling, a party able to obtain the correct reject label, and timely confirmation. A maturity race, missing-data result, or reorg can defeat that assumption. The known-label capability counterexample remains. No claim of trustless verdict binding, malicious-garbler correctness, late terminal authorization, PQ security, production readiness or OS isolation. Do not count two separately admissible conflicting spends as simultaneous settlement. A block-local UTXO reopening is not a liveness guarantee.

The next research gate after successful replay is independently checked garbling and explicit ciphertext availability, including binding a late-created instance to pre-authorized funding. Do not expand to production deployment.
