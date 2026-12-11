# RAMZK-04 Payment Inclusion Statement (`ramzk04.bitcoin_payment_inclusion.v1`)

Date: 2026-12-11.

## 1. Claim Separation (`AGENTS.md`)

RAMZK-04 separates cryptographic proof claims from Bitcoin consensus oracle observations:

| Claim | Proven Inside WHIR R1CS? | Verification Source |
|---|---|---|
| `SHA256d(header_80) == public.blockhash` | **Yes** | In-circuit double SHA-256 (`3` compression blocks) |
| Stripped tx structural validity (`version`, `vin`, `vout`, `locktime`) | **Yes** | In-circuit byte cursor & bounds checks (`60..=183` B, `!= 64` B) |
| `vout[public.output_index]` has exact `amount_sat` & `recipient_script` | **Yes** | In-circuit one-hot slice extraction & canonical zero-padding |
| `txid = SHA256d(stripped_tx)` included in `header_80[36..68]` Merkle root | **Yes** | In-circuit variable-length tx `SHA256d` + depth-`<=4` Merkle branch |
| Anti-CVE-2012-2459 duplicate-right Merkle sibling guard | **Yes** | In-circuit `!(active && is_right && sibling == cur)` |
| Header PoW, cumulative chainwork, canonical active chain, `>= 6` confirmations | **No (separate)** | Bitcoin Core `31.1` isolated regtest observation (`ramzk03_honest_payment.json`) |
| BitVM settlement / script spending / dispute execution | **No (excluded)** | Out of scope for RAMZK-04 |

## 2. Public Statement (`79` KoalaBear Field Elements)

Every public input is a canonical byte in `0..=255`, bound via Boolean decomposition in R1CS:

1. `blockhash_internal[0..32]` (`32` bytes): internal byte order of `SHA256d(header_80)` (reverse of Bitcoin RPC display hex).
2. `output_index[32..36]` (`4` bytes LE): target transaction output index (`vout`, enforced `< vout_count <= 4`).
3. `recipient_script_len[36]` (`1` byte): exact `scriptPubKey` byte length (`1 <= len <= 34`).
4. `recipient_script[37..71]` (`34` bytes): exact recipient `scriptPubKey`, canonically zero-padded for indices `>= recipient_script_len`.
5. `amount_sat[71..79]` (`8` bytes LE): exact satoshi amount (`10,000` for the reproduced Core regtest payment).

## 3. Private Witness (Hidden in Full-ZK Mode)

In `PoseidonZkSpartanProtocol<QuinticExtension>` (Full-ZK SPARK mode with hiding WHIR mask polynomials `ell_zk = 3`, `mask_log_inv_rate = 3`), the following remain strictly private witness wires:

- `header_80` (80 bytes, including `merkle_root = header_80[36..68]`, prev-block hash, timestamp, bits, nonce),
- `stripped_tx` (canonical non-witness transaction serialization, `60..=183` bytes, `!= 64` bytes; e.g. `113` bytes for the Core 31.1 P2WPKH payment),
- `txid` (`SHA256d(stripped_tx)`),
- all transaction inputs, change outputs, and locktime,
- `merkle_siblings[0..4]`, `merkle_is_right[0..4]`, `merkle_active[0..4]`, and transaction index within the block.

## 4. Circuit Bounds & Invariant Shape

- Field: KoalaBear (`P = 2^31 - 2^24 + 1 = 2,130,706,433`), quintic extension `X^5 + X^2 - 1`.
- Fixed compile-time bounds: `MAX_TX_BLOCKS = 3` (`MAX_TX_BYTES = 183`), `MAX_INPUTS = 2`, `MAX_OUTPUTS = 4`, `MAX_SCRIPT_SIG_LEN = 40`, `MAX_SCRIPT_PUBKEY_LEN = 34`, `MAX_MERKLE_DEPTH = 4` (blocks up to `16` transactions).
- Exact R1CS dimensions: `604,530` constraints, `588,144` witness variables, `79` public inputs, `19` SHA-256 compression blocks (`3` header + `4` variable-length tx + `12` Merkle), padded to `2^20 × 2^20` (`1,048,576`).
- Shape invariance: `canonical_r1cs_relation_digest` is bit-identical across the real Bitcoin Core 31.1 regtest payment and synthetic honest fixtures across Merkle depths `0..=4`, `1..=2` inputs, `1..=4` outputs, P2WPKH/P2TR scripts, and `2`-block/`3`-block stripped transaction lengths.
