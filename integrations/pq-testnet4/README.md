# Testnet4 STARK proofs

**STAGING_ONLY | UNVERIFIED**. Release qualification and settlement authorization
are false. This optional Rust workspace leaves the default sidecar unchanged.
It uses RISC Zero 3.1.0 with local CPU proving, Poseidon2 composite STARKs,
no recursive assumptions, no Groth16 wrapper and no development receipts.
The image ID is `dec5a1de564e1302928082092df23d2030d30b8420f52db126c5360712628908`.
The zkVM executes the relation in [relation.rs](relation.rs). The host checks
the actual seal against an expected program image and exact journal. A file
digest identifies a particular encoding and carries no proof by itself.

This is a post-quantum candidate based on transparent hash-based proofs.
[Upstream's security model](https://dev.risczero.com/api/3.0/security-model)
discusses the quantum assumptions, the lack of a formal perfect-ZK argument
and execution-length leakage. Both fixtures are public. No privacy level,
quantum security level, Bitcoin signature upgrade or custody right is asserted.

## Statements

The journal starts with ASCII T4ZK, version byte 1, mode byte and the raw
32-byte Testnet4 genesis hash. Next come first height (u32), first block
hash, last height (u32), last hash and work (u64). Bitcoin hashes use wire
order, integers are little endian and other SHA-256 digests use byte order.
The two modes have distinct scopes and do not establish a continuous history
between heights 4 and 3980.

* **0, chainstate**. Use the first five headers of the sidecar's
  [Testnet4 vector](../bitvm3-nova/m12/fixtures/testnet4-headers-0-80.bin).
  Start with no genesis coins. Blocks 1 through 4 each have a single coinbase.
  Check their TXIDs directly against header roots. Enforce height, subsidy,
  script templates and a zero-valued OP_RETURN second output. Append only
  output 0. Reject duplicate TXIDs. The suffix is the count (u32), total
  satoshis (u64) and SHA-256 of ASCII T4UTXO1 followed in creation order
  by each TXID, vout (u32), height (u32), coinbase byte 1 and serialized
  TxOut. This is a custom commitment to the complete small prefix UTXO set.
  All four outputs are immature. Work includes genesis.
* **1, payment**. Pin the historical header window 3980 through 3992.
  The first eleven headers supply timestamp context. Check the single
  left Merkle sibling for TX index 1 in [block 3991](https://mempool.space/testnet4/block/0000000013f50331f466198b338ca82c32647f095348556987ea6bd17bf4fcb3)
  using the [transaction](https://mempool.space/testnet4/tx/2064dea73e5c94407ec53be8fa6c93bf3a4958ccd6efc4c53e7a6a557c13caed)
  stripped of all witness data. Decode the fixed one-input, two-P2WPKH-output
  shape. The suffix is inclusion height (u32), inclusion block hash, TXID,
  vout (u32), value (u64), CompactSize 22 and the script bytes. Work counts
  only 3991 and 3992, giving two confirmations at the historical tip.

Both modes check double-SHA256, links, version on successors, fixed nBits,
target and median time on the proved updates. These windows do not cross
a retarget. The later window uses no 20-minute exception. The pinned bits
implement a restricted [BIP 94](https://bips.dev/94/) profile. The caller
must authenticate endpoints and the block shapes. The proof does not select
a best chain, implement all consensus or validate witnesses, signatures,
fees, present unspentness, recipient identity or economic finality.
The payment proof asserts output inclusion.

## Measurements

[Hosted execution](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48967386930)
at [4eb0b8c](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/4eb0b8c5b2d18e455d5d3a73cca0befd868f4986/integrations/pq-testnet4)
passed two witness mutation suites, 18 rust-bitcoin header checks, both
Merkle negatives and six cryptographic controls. Each proof used a single
65,536-cycle segment. The [earlier run](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48967034253)
gave identical journals and image, with different proofs. See [hosted.txt](hosted.txt).
Verify source and evidence with `sha256sum -c integrations/pq-testnet4/SHA256SUMS`.

| Claim | JSON bytes | Prover wall seconds | Prover peak KiB | Verify with controls |
|---|---:|---:|---:|---:|
| Genesis through 4 | 568,107 | 25.41 | 619,632 | 0.05 s |
| Payment at 3991 | 568,244 | 24.69 | 620,360 | 0.05 s |

## Public vector provenance

[fixtures](fixtures) contains hex in consensus order. For each coinbase,
the height 1..4 header Merkle root in display order is the TXID.
The Esplora Testnet4 API at https://mempool.space/testnet4/api supplies
`/tx/{txid}` for these four records and the payment. Use version, inputs,
outputs and locktime only. No witness, keys or signed spend are included.
The payment file appends the reversed sibling from
`/tx/{txid}/merkle-proof`. Serialize headers 3980..3992 in ascending order
from `/blocks/3992` and `/blocks/3982`. No network request for Bitcoin data
is made at proof time. [oracle.py](oracle.py) computes independent expected
journals and [reference.rs](reference.rs) uses rust-bitcoin and the
sidecar's verify_tx_in_header on a disposable copy of the root crate.

## Reproduce on a disposable Ubuntu 24.04 CPU worker

Use the pinned EspressoVM checkout in [the workflow](../../.github/workflows/pq-testnet4.yml)
at `_vm`. Run from the sidecar root with Git, curl, tar, Cargo, Python 3.11+
and GNU time. The build downloads checksum-pinned Linux tools and the locked
proof dependencies. The auxiliary rust-bitcoin example resolves the root
crate separately. Use a fresh absolute scratch path on the checkout volume.

```bash
set -euo pipefail
d=integrations/pq-testnet4
tmp=$(mktemp -d "$PWD/t4.XXXXXXXX")
python3 _vm/research/pqgc06/resource_preflight.py "$tmp"
bash "$d/setup.sh" "$tmp"
python3 _vm/research/pqgc06/resource_preflight.py "$tmp"
bash "$d/run.sh" "$tmp"
```

The demo keeps proof files in a private scratch directory only through
verification. To verify a separately supplied proof, use the built
`t4-target/release/pq-testnet4 verify IMAGE JOURNAL_HEX FILE_SHA256 FILE`.
Choose the image and journal independently of the proof. The host caps
JSON at 8 MiB and requires canonical re-encoding. It checks the actual STARK
before running wrong-image, changed-journal and changed-seal controls.
This is an offline test harness. Do not expose the process to a public
service. Proof digest and size can vary between runs.
