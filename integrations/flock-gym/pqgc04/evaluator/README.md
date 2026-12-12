# Separate evaluator for PQGC04

This optional native integration exports selected evaluator labels from a fresh
frozen F6 or F2 garbling and evaluates the received ciphertext in a separate
process. The evaluator reconstructs the circuit from the pinned configuration,
checks its expanded netlist digest, verifies every selected input label against
the committed input tree, and checks every computed output label. Its receipt
records the independently computed acceptance bit and packed output digest.

The label packet remains in an ephemeral directory on the isolated runner. Its
delivery uses ordinary local file access. The security qualification flags stay
false, and the evaluator receipt always carries `settlement_authorized: false`.
Application statement binding, authenticated evaluator label acquisition,
malicious garbler security, and post-quantum qualification remain separate work.
The supplied context digest binds operator metadata to this execution.

## Build and invoke

Generate the native source inside the reconstructed `whir-bitvm` workspace:

```sh
python3 prepare_split_runner.py --output /path/to/whir-bitvm/src/bin/pqgc04_split_garble.rs
cargo test --manifest-path /path/to/whir-bitvm/Cargo.toml --release --bin pqgc04_split_garble
cargo build --manifest-path /path/to/whir-bitvm/Cargo.toml --release --bin pqgc04_split_garble
```

`--check` verifies source pins and reports hashes without writing a file. Source
generation first derives the PQGC03 exporter and verifies its complete SHA-256.
It preserves that generated source, adds an export hook immediately before
temporary ciphertext deletion, and replaces its entry point with dispatch to
the original main function or the separate evaluator. Python tests recover the
original generated source byte for byte.

The producer retains the original arguments:

```text
pqgc04_split_garble garble CONFIG FIXTURES OUT_DIR START END
```

Set `PQGC03_EXPORT_DIR` for public artifacts, `PQGC04_PRIVATE_EXPORT_DIR` for
ephemeral evaluator material, and `PQGC04_CONTEXT_SHA256` to the external
64-character lowercase hexadecimal context digest. The private root's parent
must exist. A new private root uses mode `0700`; existing roots require that
mode. Each session gets a new private subdirectory.

The resulting paths are:

| Path | Contents | Retention |
| --- | --- | --- |
| `PUBLIC_ROOT/SESSION/ciphertext.ct` | Frozen runner ciphertext | Public artifact |
| `PUBLIC_ROOT/SESSION/public-receipt.json` | Unchanged PQGC03 producer receipt | Public artifact |
| `PUBLIC_ROOT/SESSION/evaluation-binding.json` | Exact circuit, receipt and packet binding | Public artifact |
| `PRIVATE_ROOT/SESSION/evaluator-inputs.bin` | Selected labels and evaluator parameters | Ephemeral, mode `0600` |

After transport admission, invoke the evaluator with the received ciphertext
path, the authenticated raw binding digest, and the expected external context:

```text
pqgc04_split_garble evaluate-session CONFIG PUBLIC_BINDING RECEIVED_CT PRIVATE_PACKET EXPECTED_BINDING_SHA EXPECTED_CONTEXT_SHA OUT_RECEIPT
```

`OUT_RECEIPT` must be new and its parent must exist. The evaluator reads the
producer receipt from `public-receipt.json` beside `PUBLIC_BINDING`. Both JSON
inputs are limited to 16 KiB and reject duplicate fields, unknown fields, wrong
types, invalid digest encodings, and geometry outside frozen F6/F2.

## Private packet format

Every integer is unsigned. Count fields use little-endian encoding; labels and
the gate hasher salt use the upstream `label_preimage_be` representation. Packet
size must match the profile before parsing begins, with a 128 MiB global cap.

| Section | Bytes | Encoding |
| --- | ---: | --- |
| Magic | 8 | ASCII `PQGCEV01` |
| Version | 4 | u32 LE, value 1 |
| Reserved | 4 | u32 LE, value 0 |
| Input count | 8 | u64 LE |
| Output count | 8 | u64 LE |
| Gate hasher salt | 16 | u128 BE |
| Active true constant | 16 | u128 BE |
| Active false constant | 16 | u128 BE |
| Packed input bits | ceil(inputs/8) | Frozen LSB-first packing, zero final padding |
| Input records | 80 × inputs | Selected label 16, false commitment 32, true commitment 32 |
| Output commitments | 64 × outputs | False commitment 32, true commitment 32 |

F6 and F2 both use 1,361,728 inputs and 133,596 outputs. Their private packets
contain exactly **117,658,680 bytes**. The producer writes the packet through a
new temporary file, syncs it, publishes without overwriting an existing file,
and syncs the session directory before publishing the public binding. Private
file reads require mode `0600`, one hard link, a regular inode, and an immediate
parent directory with mode `0700` owned by the same user as the file. Ancestor
directories are controlled by the operator.

The packet contains each selected input label plus both input-label hashes. It
omits the RNG seed, inactive input labels, global delta, and raw output labels.
The commitment tree is rebuilt with the pinned upstream `InputCommitmentTree`.
Output commitment hashing covers the domain `pqgc04-output-commits/v1`, the
output count as u64 LE, and every ordered false/true commitment pair. The public
binding commits to the raw packet SHA-256 as well as these semantic checks.

## Evaluation and failure contract

The external binding SHA-256 authenticates the whole public binding. It covers
the context, exact frozen circuit identity, producer session, complete producer
receipt hash, ciphertext size and commitments, packet hash and byte count,
proof input digest, expected fixture output digest, and input/output commitments.
The evaluator independently reconstructs the producer session from the frozen
session domain, mode, trial number, ciphertext BLAKE3 and input commitment root.

Package parsing and integrity checks finish before configuration loading or
physical circuit expansion. The fresh process then recomputes the expanded
netlist, evaluates the supplied received ciphertext, verifies scheduling counts
and the ciphertext BLAKE3 produced during evaluation, and verifies every output
label. It packs the actual output bits and hashes them before comparing the
fixture parity reference. A final ciphertext digest check precedes receipt
publication.

Successful evaluation emits `pqgc04-separate-evaluation/v1`. The fields
`computed_acceptance`, `computed_output_sha256`, `inputs_verified`, and
`outputs_verified` follow the fresh evaluation. The receipt includes raw binding
and producer receipt digests, circuit identity, ciphertext commitments, and the
private packet hash and exact byte count. The packet contents remain private.

Validation errors exit with code 2 and print one fixed `PQGC04_ERROR CODE` line.
The orchestration controls use these codes:

| Mutation | Code |
| --- | --- |
| Wrong expected binding digest | `binding_digest` |
| Wrong expected context | `context` |
| Changed or cross-session private packet | `packet_digest` |
| Truncated private packet | `packet_length` |
| Publicly readable private packet | `packet_permissions` |
| Changed ciphertext | `ciphertext_digest` |

Unexpected Rust panics retain their failure exit status and print only
`pqgc04 native failure`. The early panic hook also covers the original producer
path, whose existing assertions can compare private labels. Failed validation
does not publish a receipt. Native tests exercise a tiny packet fixture,
mutated label commitments, padding, length, permissions, inode shape, public
binding types and profile limits. Root orchestration exercises fresh F6 honest
and rejecting inputs through the real transport and separate evaluator.

## Source pins

| Component | Pin |
| --- | --- |
| Frozen runner commit | `7b517378b0bb5632031796f0b957f57e54a5acc9` |
| Frozen runner SHA-256 | `f628615a3fbea8b03b5b4c0c68e6b0ec9bef445b09db64caa9cdc5ce914bae84` |
| Complete PQGC03 generated runner SHA-256 | `d0889cdb70bebf350a0576c89ec524859fd0c3edcd9bcccbf50c21595af6e636` |
| GSV revision | `af374b4a5bb5a805ecaea749c61ff446986e8f10` |
| Trace sidecar revision | `795666a6ab0912b876aad3ef35b7f9dc187574dc` |

The generator reports the split helper and final generated source digests so
each hosted reproduction can bind the precise implementation it compiled.
