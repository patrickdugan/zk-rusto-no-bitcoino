# PQGC-01B V23: repair V22 and compose authenticated-opening fragments

## Entry failure and exact scope

V22 at c35c8123f096ebb8a7a38abb4301f5f146c58f5a, run 48212238976, failed both hosted experiment jobs. The JavaScript reference emitter called writeFileSync without the netlist data, causing ERR_INVALID_ARG_TYPE. The native benchmark compiled and passed its earlier arithmetic microtests, then panicked in the pinned blake3 1.8.5 non-root subtree API on an empty leaf. No native shape-frequency audit completed. native_v22_failure.json preserves exact job IDs, errors, exit statuses and GitHub-reported artifact ZIP digests. No independent ZIP rehash was performed.

V23 passes the data argument to the emitter, checks the native API's empty rejection with catch_unwind, runs 72 nonempty native leaf cases and 16 parent cases, and refuses zero-length Merkle leaf shapes in the compiler and audit. Empty transcript squeezes remain valid. The exact same V22 shape template receipt replayed locally with all 2432 word assertions and 13 successful in-memory export callbacks; no gate counts changed. The original V22 failed run remains visible. Native repair and actual histograms are pending new hosted execution.

The latest supported V20/V21 ledger with deterministic inversion is 1149536288 bytes at the 16-byte label/table convention. V20 Slim/chain has 220 leaf calls accounting for 1832 compressions, 1059 external pair calls, and 518 chained-transcript compressions. The per-length histogram is unavailable until the repaired audit passes. V23 uses explicitly synthetic opening shapes rather than claiming those shapes are representative of the native distribution.

## Complete opening relation

Use the V22 compiler's non-root BLAKE3 compression templates. Two arms: 32-byte and 128-byte leaves, both with four binary sibling levels. All seven BLAKE3 rounds remain. The first arm uses one leaf compression with IV, counter 0, length 32, CHUNK_START|CHUNK_END. The second uses two 64-byte blocks in one chunk with the correct start/end flags, passing the first low-half CV into the second. Each parent compression has the pinned IV, counter zero, length 64 and PARENT flag. No BLAKE3 root flag. Siblings are supplied bottom-up.

Inputs in bit order: leaf bytes little-endian within each byte; four 256-bit sibling CVs; four query-index bits least significant first; 256-bit expected root CV. At each level bit d chooses child order using t=(a XOR b) AND d, left=a XOR t and right=b XOR t for each of the 256 bit pairs. The resulting CV is compared bit-for-bit against the expected root, using a 255-AND OR tree followed by XOR with one. Output is one acceptance bit. Every payload and query bit is dynamic. The root and query input wires must be connected to the enclosing verifier's commitment and derived query; an arbitrary caller-selected root is not a meaningful membership statement. This is a bounded isolated inclusion relation, not Flock's complete multiproof, PCS, Fiat-Shamir transcript, or settlement verifier.

## Local exact construction

| Metric | merkle32-d4 | merkle128-d4 |
|---|---:|---:|
| Input bits | 1540 | 2308 |
| Output bits | 1 | 1 |
| Compressions | 5 | 6 |
| Hash ANDs | 49205 | 61183 |
| Index mux ANDs | 1024 | 1024 |
| Root equality ANDs | 255 | 255 |
| Total ANDs | 50484 | 62462 |
| XORs | 285413 | 352750 |
| Total gates | 335897 | 415212 |
| Logical depth | 10086 | 12123 |
| Conditional table bytes at 16 B/AND | 807744 | 999392 |
| Generic-compression-plus-binding reference ANDs | 52769 | 63067 |

The specialized-compression savings relative to the same generic-row accounting plus binding gates are 2285 and 605 ANDs respectively. These are construction counts, not a matched generic actual-garbling experiment. Root/index binding and direction costs are charged explicitly within the fragment. The ripple implementation's depth is high, and actual runtime/memory remain measurement targets.

The generator composes exact fixed templates, preserves both explicit constant wires, checks all mapped gate indices, independently parses its emitted full program, and compares to wrapping-u32 reference compression and ordered path folding. For each arm it tests all 16 possible query indices, 16 correct openings and 64 mutations (one each of leaf, sibling, index and root per case). All 160 parsed evaluations passed locally. This is finite semantic testing and source composition, not a universal formal proof of the hash implementation.

## Registered actual garbling experiment

Use the already-measured original TRACE-05B/GSV stack at 795666a6ab0912b876aad3ef35b7f9dc187574dc and af374b4a5bb5a805ecaea749c61ff446986e8f10 with the existing locked dependency graph. The dedicated hosted job independently regenerates both PQGCMK1 programs, checks exact construction receipts and SHA256, and builds only the isolated benchmark binary in the pinned checkout. Parser admits only the two registered dimensions and gate counts, enforces topology, one output and bounds on file size/gates; tests six malformed fixtures.

For each arm, 4 honest cases (indices 0,5,10,15) and 16 mutated inputs (leaf, sibling, index, root), each with fresh OS-generated garbling seeds. Require exact reference acceptance and authenticated output bits, ordinary/traced evaluator agreement, indexed input-label verification, wrong-bit/label/index/cross-session and output commitment rejection, deterministic same-seed regeneration and three ciphertext mutation checks. Record actual serialized ciphertext bytes, timings, peak RSS, exact netlist hash and file/log parity. No garbling seeds, raw labels or temporary ciphertext files retained. Forty trial results, including all 8 accepts and 32 rejects, must pass the independent audit. The 16-byte label convention is a measured cost convention, not a PQ or malicious-security certificate.

The native frequency repair runs independently in the same workflow, retaining all V20 arithmetic and proof checks. No new full-verifier estimate until measured histograms are available. Native Rust compile and actual garbling for V23 remain pending at publication. No upstream writes, proof-parameter changes, production keys or live funds. Next: read the actual histogram and garbled-fragment results, select the dominant real opening shapes, then build actual connected transcript/PCS fragments with statement binding. Full Flock circuit synthesis and PQ qualification remain open.
