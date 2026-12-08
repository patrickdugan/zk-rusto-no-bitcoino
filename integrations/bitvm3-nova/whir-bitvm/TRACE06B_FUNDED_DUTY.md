# TRACE-06B: bounded funded duty and trusted terminal attestation

## Scope and evidence

This experiment uses a real CPU reference manifest, a synthetic precommitted-token hashlock control, and a stock Bitcoin Core private regtest transaction graph. It does not implement fresh terminal garbling, enforce full witness or label delivery, prove independent distributed attestation, or qualify trustless funded verdict binding.

Eight genuine width-eight windows (starts 0 and 32 for each of the four pinned shard CPU/GPU proofs) reproduce the prior full checkpoint roots and E circuit counts. Four genuine endpoint claims accept, and four altered final-checkpoint claims reject. The committed manifest matches the original artifact byte for byte: SHA-256 3f372beee60fdb818b87457c88af4feda98e0b5447f7e1c0cd5d85f978a9dc98. Each packed witness has 175,648 bits (21,956 bytes); a selected 128-byte chunk is published solely to test a narrow response duty. The reference oracle is trusted by all simulated attesters.

The presigned graph binds fixed payouts using SIGHASH_DEFAULT, with six setup presignatures per case. A funded bond can activate a duty output. An operator-signed response opens two precommitted 64-byte witness items and advances to a terminal output. A challenger can exercise a separate CSV-mature withholding branch if the duty UTXO remains unspent. The terminal script requires the recipient and presigned gate signature plus exactly two of three attester signatures (the unused slot is empty). Each attester signs the specific transaction/leaf/outpoint. Threshold honesty, correct independent verdict derivation, availability, and presigner key erasure are assumptions; these are individual Schnorr keys, not a distributed threshold-signing protocol.

A malicious quorum is deliberately tested for acceptance of a wrong branch, without broadcasting it. CSV provides a lower age bound: a late response and timeout compete until one confirms. The withholding award indicates a contractual UTXO response-duty breach, not invalid-transition evidence or proof that off-chain data was unavailable.

## Test history

- Source c997db169e1310527d83f57c7d39e84670260a2f, run [48033242753](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48033242753): CPU manifest passed; first 128-byte witness item failed stock relay with bad-witness-nonstandard. Original artifact 16154879317, SHA-256 d85f57834d4b647cd5c1fa7338c78323e8a76b0a3ea5e3ffb258caa2f87aac0c, independently downloaded and verified.
- Source 6a06d2bbc2e243ae1c7d7f3c9125c8fa1ef9fa6d, run [48033916574](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48033916574): split delivery passed the earlier relay blocker; control flow reached the first timeout reorg after eight verdict-case loops, then remine failed with RPC -32603. No per-case receipt from that revision; do not classify its whole regtest as passed. Artifact 16156690296, SHA-256 17024be2175cbbf33149aff52201a03d3d827519090669d65ce22a6e78bcb0fa, independently downloaded and verified. Manifest digest identical.
- Source a8893f88c1d66a7f445d2b377d91865a2893fd03, run [48034570409](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48034570409): use a fresh coinbase destination after invalidating a block and require distinct replacement hash and exact spend reconfirmation; emit completed case records. Repaired full test passed: {"attested_total_vbytes":[852,852,852,852,852,852,852,852],"bitcoin_core":"/Satoshi:31.1.0/","honest_reclaims":4,"hostile_rejections":116,"invalid_awards":4,"malicious_quorum_counterexamples":8,"real_reference_windows":8,"seconds":54.015591306999994,"withholding_awards":2,"withholding_total_vbytes":[574,574]}; watchdogs: {"manifest":{"breach_reason":null,"enforcer":"linux-proc-tree-aggregate-watchdog","max_concurrent_tree_pids":2,"peak_aggregate_tree_rss_mib":653.7,"peak_worker_tree_hwm_mib":662.9,"peak_worker_tree_rss_mib":653.7,"samples":590,"total_memory_limit_mib":6144},"regtest":{"breach_reason":null,"enforcer":"linux-proc-tree-aggregate-watchdog","max_concurrent_tree_pids":2,"peak_aggregate_tree_rss_mib":89.4,"peak_worker_tree_hwm_mib":89.4,"peak_worker_tree_rss_mib":89.4,"samples":1002,"total_memory_limit_mib":6144}}.

Core 31.1 downloaded from its official release endpoint; archive verified against official SHA256SUMS (observed SHA-256 b80d9c3e04da78fb6f0569685673418cf686fadba9042d926d13fb87ff503f9e). Release signature verification was not performed. The 80-byte standard witness-item limit comes from Core v31.1 src/policy/policy.h; consensus limits and relay policy are distinct.

## Conditional formal result

[Lean PR #55](https://github.com/patrickdugan/zk-rusto-no-bitcoino/pull/55) and [verified source](https://github.com/patrickdugan/zk-rusto-no-bitcoino/commit/12e3c1311a1601d74dc902f8c1ef9f15988770bc): 60 audited macro and settlement declarations, seven negative audit canaries. The new eight theorems establish abstract exact-two signer safety with at most one corrupt signer and honest truth agreement, required gate/party authorization, CSV maturity and the competing delivery/timeout branches. They assume signature verification and do not prove Bitcoin/Rust refinement.

## Final passing regtest receipt

All eight attested sessions completed: four honest reclaims and four awards on the invalid-claim branch, each using four confirmed transactions totaling 852 vB (including funding). The two committed-chunk withholding sessions, one with a valid reference transition and one invalid, each used three confirmed transactions totaling 574 vB. The unchallenged operator reclaim used two transactions totaling 404 vB. The synthetic precommitted-token control's terminal spend used 183 vB. All 116 hostile spends were rejected. Each of the eight malicious-quorum wrong-branch counterexamples was accepted by testmempoolaccept and deliberately not broadcast. All three exact-two signer pairs worked; zero, one or all three signatures failed this exact-two script. Restart and reorg replay succeeded for the first withholding session, with a distinct replacement block. These are separate results under the explicitly trusted attester model.

The corrected source a8893f88c1d66a7f445d2b377d91865a2893fd03 passed the locked CPU manifest test (31.67 s), private regtest (54.02 s), and root Rust CI. Peak aggregate replay RSS 653.7 MiB (manifest) and 89.4 MiB (regtest), no 6 GiB watchdog breach. Build outside watchdog.

Original passing [artifact](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48034570409/artifacts/16155123550), 25,086-byte ZIP, SHA-256 b25d5bed7f2a921e11bebd13e586610c26639e9a0a8496735c52dd99ddf0013e, independently downloaded and hashed.

| Archived exact file | SHA-256 |
|---|---|
| receipts/trace06b_terminal_manifest.json | 3f372beee60fdb818b87457c88af4feda98e0b5447f7e1c0cd5d85f978a9dc98 |
| receipts/trace06b_regtest.json | f80ddd00ea7ed135aa2528a7f4546e28325ce3306a25a6192e3e74bfba8fd92a |
| receipts/trace06b_manifest_rss.json | bcbcd402ec035ecd49721064c64b963b9b80e85cbf813cbaa51e3c754cff8ed0 |
| receipts/trace06b_regtest_rss.json | 825a1bba4edc18d4051514088dc7f53c35c70e312da565a407ac2e32a3705bbe |

All remote receipt Git blobs match the corresponding original artifact members. The two failed-run provenance files preserve the initial relay rejection and reorg harness failure. The test uses generated regtest keys and deliberately does not retain private keys or any garbling seeds.

## Input-delivery resource ledger

A 21,956-byte witness requires at least 275 ordinary 80-byte stack items in this packing model. With 16-byte active labels for all 175,648 input bits, one instance requires 2,810,368 bytes; 204 require 573,315,072 B (546.756 MiB), 236 require 663,246,848 B (632.521 MiB). No compression credit and no claim this is a lower bound for every protocol. The 128-byte duty is intentionally insufficient to compel those labels.

## Reproduction and next gate

Use the dedicated workflow or, from the crate, set TRACE06B_MANIFEST_OUT to a writable path and run cargo test --release --locked -j4 --test trace06b_terminal_manifest -- --nocapture --test-threads=1. Then run python3 scripts/regtest_trace06b_funded_duty.py --bitcoind /path/to/bitcoind --manifest /path/to/manifest.json --out /path/to/regtest.json. The workflow independently wraps the two replay processes under the existing 6 GiB watchdog. Setup and build are outside that guard.

Preserve the separate trust model and require independent input/statement validation and actual full-data delivery for any further protocol promotion. A pre-funded signing key is a concrete late authorization primitive only with its stated trust assumptions. A fresh output hash alone does not change a funded Taproot output. Secure lazy garbling, independent threshold operation, trustless funded verdict binding, full witness/label delivery, implementation refinement, PQ and production remain unqualified.
