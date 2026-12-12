# Protocol-Neutral P2WSH Settlement Proposal Verifier (`p2wsh_policy`)

**Status: research-only sidecar verifier, `is_zk_proof: false`, `custody_qualified: false`.**

## Purpose

`src/p2wsh_policy.rs` and `src/bin/verify_p2wsh_settlement.rs` provide an offline, zero-unsafe (`#![forbid(unsafe_code)]`), bounded `rust-bitcoin` (`=0.32.102`) settlement-proposal verifier usable by TradeLayer, UTXORef, EspressoVM, and independent third-party auditors without pulling application-specific consensus engines into this repository.

## Checks Performed

- Bounded raw Bitcoin transaction decoding (`<= 400,000` bytes, `<= 64` inputs, `<= 128` outputs, no trailing bytes).
- Exact Bitcoin consensus opcode counting (`count_bitcoin_script_ops`) including the `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY` preceding-key-count surcharge (`<= 201` ops).
- Stock Bitcoin Core 31.1 P2WSH standardness bounds (`witnessScript <= 3,600` bytes, `<= 100` non-script witness stack items, `<= 80` bytes per stack item, `weight <= 400,000` WU).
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
