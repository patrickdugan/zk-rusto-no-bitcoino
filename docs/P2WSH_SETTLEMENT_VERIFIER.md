# Protocol-Neutral P2WSH Settlement Proposal Verifier (`p2wsh_policy`)

**Status: research-only sidecar verifier, `is_zk_proof: false`, `custody_qualified: false`.**

## Purpose

`src/p2wsh_policy.rs` and `src/bin/verify_p2wsh_settlement.rs` provide an offline, zero-unsafe (`#![forbid(unsafe_code)]`), bounded `rust-bitcoin` (`=0.32.102`) settlement-proposal verifier usable by TradeLayer, UTXORef, EspressoVM, and independent third-party auditors without pulling application-specific consensus engines into this repository.

## Checks Performed

- Bounded raw Bitcoin transaction decoding (`<= 400,000` bytes, `<= 64` inputs, `<= 128` outputs, no trailing bytes).
- Exact Bitcoin consensus opcode counting (`count_bitcoin_script_ops`) including the `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY` preceding-key-count surcharge (`<= 201` ops).
- Stock Bitcoin Core 31.1 P2WSH standardness bounds (`witnessScript <= 3,600` bytes, `<= 100` non-script witness stack items, `<= 80` bytes per stack item, `weight <= 400,000` WU) **and** stock Bitcoin Core 31.1 consensus miner-direct bounds (`witnessScript <= 10,000` bytes, `<= 201` ops, `<= 1,000` stack items, `<= 520` bytes per stack item, `weight <= 4,000,000` WU), emitting explicit `all_witnesses_standard_p2wsh`, `all_witnesses_consensus_p2wsh`, `fits_standard_weight`, `fits_consensus_weight`, and per-input `fits_consensus_p2wsh_witness` flags so P2Pool v2 / cooperating-miner inline-M1 proposals (`3,679 B / 200 ops`, `4,223 B / 201 ops`, `3,784 B / 201 ops`) are independently audited alongside standard-relay proposals.
- Exact `OP_0 <SHA256(witnessScript)>` P2WSH script hash verification against declared funding `scriptPubKey`s.
- Exact funding-input outpoint matching, ordered output matching, dust floor check, fee cap (`fee <= max_fee_sats`), and exact satoshi conservation (`sum(funding) == sum(outputs) + fee`).
- UTXORef V2 compatible canonical output vector commitment:
  `SHA256("UTXOREF_OUTPUT_VECTOR_V2\0" || compact_size(len) || (u64_le(val) || compact_size(spk_len) || spk)*)`.

## Explicit Non-Claims

- Emits `is_zk_proof: false` and `custody_qualified: false`.
- Does **not** verify ECDSA/Schnorr/PQSB signatures, blockchain headers, UTXO existence, or TradeLayer economic validity.

## Build & Run

```bash
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo build --bin verify_p2wsh_settlement
./target/debug/verify_p2wsh_settlement --spec path/to/spec.kv
```
