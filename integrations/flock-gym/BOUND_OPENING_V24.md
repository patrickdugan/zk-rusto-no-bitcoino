# PQGC-01B V24: transcript-connected openings on observed leaf sizes

## Verified V23 entry

Exact head 4c0bcba82e99dae9187fe38b809242b0d047553d, run 48215673030: repaired primitive exporter, native hash-frequency replay, and actual composed opening garbling all passed. Both failed V22 jobs remain preserved. Archive all 12 native rows, exact frequency comparison and both actual garbling summaries in native_v23_hash_receipt.json and native_v23_merkle_receipt.json. These include GitHub-reported artifact ZIP digests; the ZIPs have not been independently downloaded and rehashed.

V23 actual isolated depth-four opening results: merkle32-d4 807744 B, median ordinary evaluation 16379246 ns; merkle128-d4 999392 B, median 20348410 ns. All 40 trials passed (8 honest accepts and 32 mutations rejected). These are measured ciphertext sizes at the existing 16-byte table-record convention.

The repaired native hash audit matched all 12 proof arms, checked 72 nonempty leaves and 16 parent cases, and compiled 28 distinct shapes with 3200 parsed output-word assertions. Slim/chain rank256: 101 leaves of 256 bytes (404 compressions) and 119 leaves of 736 bytes (1428 compressions); 1059 external pairs and 518 transcript rows. Of the 109 fused rows, 86 use counter f10c504000000002 (48-byte pending data, eight-byte nonce, eight mandated zero bytes, difficulty two). This is a shape frequency, not a proof that all these rows correspond to identical transcript record types.

| Slim/chain hash accounting | ANDs |
|---|---:|
| Generic | 35105882 |
| Shape-specialized | 34370263 |
| Saved | 735619 |

Conditional table saving 11769904 B, using 16 B per AND and the observed frequency ledger. V20 checked-reciprocal estimate becomes 1135944624 B; with V21 deterministic inversion it is 1137766384 B. This is still conditional arithmetic/hash accounting, not an entire composed verifier gate count. In particular acceptance, full multiproof binding, query/cap selection, label acquisition, setup/dispute overhead and security qualifications remain outstanding.

## V24 registered fragment

Select both actual observed leaf lengths (256/736 bytes) and the dominant observed fused-compression shape. The depth-four full-root tree, four query words, query word index 3, stratum bit count 1 and stratum 1 are a synthetic bounded experiment, not the real Flock cap/schedule distribution. The native source defines queries_from_words as schedule stratum high bits plus the low d-c bits of the chosen little-endian F128 challenge. We mirror that rule for the stated synthetic parameters.

Initial inputs: a 32-byte prior chaining value, 32-byte expected root, eight-byte nonce, leaf bytes, and four 32-byte sibling CVs. The enclosing statement must authenticate the prior chaining value at an empty buffer and empty scalar-run boundary, and must bind the expected root to the intended commitment. The fixture uses a known 48-byte synthetic domain with the actual OP_DOMAIN header; the first 64-byte block is absorbed from IV. The circuit accepts a dynamic prior CV, rather than assuming all real proof invocations start from this fixture state.

Absorb the exact 16-byte OP_BYTES header for a 32-byte root followed by the root itself, producing the 48-byte pending buffer. Use the same root wires for Merkle equality. Append the nonce and eight prescribed zeros in the fused block with observed counter f10c504000000002, length 64 and CHAIN_SQUEEZE flag 128. Check difficulty two on the first two MSB-first bits of serialized byte 16 (the native predicate's word 1), preserving all rounds and bits. Form the first three sampled F128 words from bytes 0..15 and 32..63 of the fused result. Start one ordinary empty squeeze from the fused high half; its low first word is challenge word 4 and its entire low half is the final chaining value. The synthetic query is 8 OR the low three bits of word 4. The index is derived inside the circuit, not supplied by the caller.

Use canonical non-root BLAKE3 leaf hashing (four blocks for 256 bytes, twelve for 736), correct CHUNK_START / CHUNK_END flags, and four non-root PARENT rows. Compute ordered child pairs using the derived index. Compare the final CV with the same root used in the transcript; acceptance is the conjunction of the exact PoW and root equality. Output 641 bits: acceptance, the first three challenge words (384 bits), and the final CV (256 bits). The low 128 bits of that CV constitute word 4. On rejection these raw continuation wires are diagnostic only; a complete circuit must enforce the acceptance bit before using them. Fixed header bits are substituted into a public shape template, conservatively retaining its internal gates; no extra folding is claimed.

## Local results

| Metric | bound256 | bound736 |
|---|---:|---:|
| Dynamic input bits | 3648 | 7488 |
| Output bits | 641 | 641 |
| Compressions | 10 | 18 |
| Hash ANDs | 98595 | 179299 |
| Index mux ANDs | 1024 | 1024 |
| Root equality ANDs | 255 | 255 |
| PoW and final acceptance ANDs | 2 | 2 |
| Total ANDs | 99876 | 180580 |
| XORs | 569425 | 1031513 |
| Total gates | 669301 | 1212093 |
| Depth | 16142 | 32186 |
| Conditional ciphertext B | 1598016 | 2889280 |

The generator constructs complete 16-leaf synthetic trees and checks 24 cases per arm: four honest openings, four each of altered leaf/sibling/root, four invalid PoW values with otherwise valid opening, and four different valid PoW values selecting a wrong query for the supplied opening. All 48 independently parsed evaluations, 30768 output-bit comparisons, 8 accepts and 40 rejects passed. Fixture-only nonces are selected in a bounded deterministic loop for the registered synthetic difficulty. Full reference evaluates the wrapping-u32 BLAKE3 compression and ordered Merkle path independently of the netlist. Both complete source emission paths were replayed locally using in-memory writer callbacks; six nonempty payloads (two programs, two JSON and two TSV fixture manifests) checked, exact receipt matched. Netlist file lengths 16246308 and 30268639 bytes. Actual filesystem export and Rust execution are hosted gates.

## Registered native and actual garbling gates

The targeted V24 workflow avoids rerunning the already green V23 native/garbling jobs. Its construction job replays the repaired V22 template receipt and generates both V24 programs and the shared synthetic fixture manifests, checks the exact registered construction receipt and records SHA256. Native and garbling jobs independently consume those pinned bytes.

Native reference uses pristine upstream succinctlabs/flock@d5050a6baaccec3270c0609dd74c9f8d75dd5f24 and unchanged locked dependencies. Directly verify each fixture using flock_hash::blake3_compress, flock_merkle::hash_leaf/hash_pair, and has_leading_zero_bits. Separately use the actual public FsChallenger API: with_chained_blake3(domain), observe_bytes(root), verify_pow_and_sample_f128_vec(nonce,2,4), then on acceptance sample_f128 to check continuation. The fixtures predict 48 cases, 33 native PoW accepts, 132 native challenge-word comparisons, 33 continuation checks, 15 native PoW rejects. Native reference validates all circuit outputs including rejected proof diagnostics by direct compression. It does not call or certify Flock's full schedule or capped multiproof.

Actual streaming garbling uses the already measured original TRACE-05B@795666a6ab0912b876aad3ef35b7f9dc187574dc and GSV@af374b4a5bb5a805ecaea749c61ff446986e8f10, unchanged Cargo.lock. The bounded parser accepts exactly two registered shapes, at most 1.5 million gates, 64 MiB of netlist text, exact gate counts/topology/output ranges. Six malformed parser tests. Each trial uses a fresh OS-generated seed, authenticates all indexed input commitments and all 641 output labels, compares ordinary/traced evaluation, checks cross-session and wrong-bit/label/index/output-commitment mutations, and retains the seed replay/corrupt/truncated/extended ciphertext controls. Compare exact fixture bytes/digests and file/stdout receipts in a separate audit; 48 distinct ciphertext hashes and 30768 authenticated output bits required. No garbling seeds, raw labels, temporary ciphertext or production data in artifacts.

Both native and actual garbling jobs remain pending at publication. Expected sizes are construction counts. Full statement and prior CV binding, actual cap-aware multiproof selection, complete verifier circuit, setup/dispute overhead, malicious security and PQ qualification remain open. No changed Flock parameters, upstream writes, live funds or claim that synthetic depth four is the real opening depth.
