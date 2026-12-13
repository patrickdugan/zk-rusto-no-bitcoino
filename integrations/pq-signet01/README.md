# PQ-SIGNET-01: Bitcoin Signet (BIP-325) Continuous Header & Commitment STARK Profile

> **Status:** `STAGING_ONLY` | `security_qualification = "UNVERIFIED"` | `release_qualified = false` | `custody_authorized = false`.

Dedicated post-quantum Poseidon2 composite STARK verification profile for **official public Bitcoin Signet** (`genesis 00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6`, `bits = 0x1e0377ae`, BIP-325 commitment magic `ecc7daa2`), strictly domain-separated (`SGZK\x01` / `SGHDRCP1`) from historical Testnet4 proofs (`T4ZK\x01` / `T4HDRCP1`).

## Claims Proved in RISC Zero 3.1.0 (`poseidon2`, no Groth16, no dev mode)

1. **Mode 0 (`signet_genesis`):** Official public Signet genesis prefix `0..4` (`5` consecutive headers, `bits = 0x1e0377ae`, PoW target check, parent linking, version $\ge 4$, MTP, cumulative work `24,192,100`).
2. **Mode 1 (`signet_tip`):** Live public Signet tip window `#334997..#335009` (`13` consecutive headers, `bits = 0x1d1493b8`, PoW + MTP) PLUS 8-level Merkle inclusion proof of block `#335008`'s stripped coinbase (`ebe1c557...`, `225 B`) AND explicit verification of the BIP-325 Signet commitment header (`ecc7daa2`) inside the SegWit witness-commitment `OP_RETURN`.
3. **Explicit Negative Controls:** Wrong image ID, mutated journal, mutated STARK seal, Testnet4 genesis injected into Signet verifier, mutated BIP-325 `ecc7daa2` magic, and mutated Merkle sibling all reject fail-closed.

## Scope Limitations

Header PoW + BIP-325 commitment presence in a STARK does NOT alone prove full canonical-chain selection, BIP-325 ECDSA challenge signature execution, full UTXO consensus, or Bitcoin Script custody authorization.
