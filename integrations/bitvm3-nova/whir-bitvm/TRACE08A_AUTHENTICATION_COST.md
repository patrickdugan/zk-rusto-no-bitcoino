# TRACE-08A: unchanged authentication gadget cost inventory

Parent: e392333a5611a2ab7b779dd9fc5eea1344d34a81 (verified TRACE-07E). Status: REGISTERED; unexecuted. Read AGENTS.md. CPU only, synthetic public diagnostic data, no transactions. No production or cryptographic security qualification.

The two real eight-step macros retain 164,691,888 and 132,399,392 ciphertext bytes (TRACE-07E). Inspect the existing hash gadgets without modifying the verifier relation, instruction specialization, input ABI, hash function, or proof parameters.

For header (298 message bytes), register state (165), transcript state (150), and leaf24 (117), measure isolated non-free gate count for the existing hash plus a variable 256-bit digest equality. Use two deterministic public patterns per gadget and an incorrect digest negative for each pattern. Require native SHA-256 parity and rejection, and identical gate counts across all input values and expected digests. Record padded SHA-256 block count, isolated non-free gate count, and the 16-byte-per-non-free-gate estimate (not actual garbled ciphertext). The existing 8-step path shares previous-state authentication; nine header, nine register and nine transcript hash calls correspond to 99 compression blocks. Compute a transparent standalone-cost projection for those 27 checks, keeping it separate from measured macro totals. No claim of exact additive marginal cost, because circuit construction and constant folding may change costs in context. Leaf24 is a diagnostic comparison only and is excluded from this fixed-call projection.

Report the comparison and any failures. A later optimization proposal must preserve the original digest and statement relation and pass independent correctness and gate-count tests. No new hash, reduced security level, omitted authentication, or settlement changes in this tranche.

## Hosted result (2026-12-08)

Source `e47b7e4db54abae09f8340b1ada0d6e0d7d1e549`; [passing workflow](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48065308281), tested merge `d5c06d2c9c30eb892e36cc344d0bab2b01b2524b`. Gadget source, SHA-256 source, Cargo.lock and workflow blobs match the tested merge.

| Gadget | Non-free gates | Estimated bytes at 16 B/gate |
| --- | ---: | ---: |
| Header | 110804 | 1772864 |
| Registers | 65505 | 1048080 |
| Transcript | 65142 | 1042272 |
| Leaf24 | 43410 | 694560 |

Eight native digest parity checks and eight incorrect digest controls passed. Gate counts are invariant across the registered inputs and target digests. Nine calls each for header, registers and transcript project to 2,173,059 non-free gates and 34,768,944 bytes for 99 compression blocks, about 21.1%/26.3% of the two real macro ciphertext volumes. This is an isolated-gadget projection, not an exact additive marginal attribution, actual ciphertext measurement or achievable savings estimate.

[Log-derived evidence](receipts/trace08a_hosted_log_evidence.json) was read back from Git. Original artifact 16169417066 and hashes are GitHub-reported; the original ZIP was not independently downloaded. No relation or hash changes. Next gate: public diagnostic operation ledger within the unchanged macro, distinguishing repeated authentication, local operation cost and linkage/aggregation. Keep all security qualifications unchanged.
