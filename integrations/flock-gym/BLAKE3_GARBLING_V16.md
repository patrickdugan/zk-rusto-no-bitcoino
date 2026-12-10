# PQGC-01B V16: actual BLAKE3 fragment garbling

## Verified V15

Exact head c1ca6f06d8de7e5fdc2c14af99edad9afbdc54e6 passed both hosted jobs and root Rust CI. Run 48074188162, native job 147504675809. The strict file/log, installed rank-plan and all 12 same-proof arms passed. native_v15_receipt.json archives every native row and the complete comparison; artifact ZIP digest is GitHub-reported, not independently downloaded/rehashed.

Slim/chain rank256: final contraction products 22597 -> 19712, total matrix products 34460 -> 31575. Unclassified noninverse base products 55273, inversions 20, hash compression proxy 3409, hash AND proxy 35105882. Conditional storage proxy 1302177968 B, savings 38635920 B versus V14. Warmed matched native medians 3199 -> 2009 us. Neither this timing nor the proxy is actual complete-verifier garbling.

## Why measure the hash fragments

Under the registered 16 B/nonfree convention, 3409 counted BLAKE3 compression calls contribute 561694112 B to the V15 estimate. V6 measured the base-field multiplier. The earlier BLAKE3 count of 10298 ANDs per compression came from counted primitive/reference arithmetic rather than a materialized hash garbling. V16 checks that assumption on full compression netlists and a composed four-compression fragment. Prioritize actual cost calibration before another native-only ring-switch arithmetic rewrite.

## Constructed circuits and reference

One compression accepts arbitrary 256-bit CV, 512-bit block, and 128-bit counter/length/flags words (896 dynamic bits). The second arm chains the low output half as CV for the next compression, with four independent blocks/parameter sets (2816 dynamic bits). Both return all 512-bit compression outputs at every step. The high output half XORs the input CV as in the standard compression. The four-step circuit is a generic compression chain, not a claimed valid complete BLAKE3 hash/tree transcript.

Use fused carry-save adders and constant-IV simplification as in the earlier Option-F accounting. Two static constants map to the backend's own FALSE_WIRE and TRUE_WIRE, not unconstrained caller inputs. Fixed rotations are wire permutations. XOR and AND only. No proof-specific input specialization or weakened hash function.

| Fragment | Gates | ANDs | XORs | Predicted ciphertext bytes |
|---|---:|---:|---:|---:|
| One | 69506 | 10298 | 59208 | 164768 |
| Four | 278024 | 41192 | 236832 | 659072 |

blake3_chain_probe.mjs emits PQGCB3V1 netlists with an explicit header (compression count, dynamic input count, output count, gate count), sequential binary gate rows and explicit final output IDs. Indices 0 and 1 are constants; indices 2..inputs+1 are dynamic inputs. The remaining wires are topologically numbered. It independently parses/evaluates every exported netlist against wrapping-u32 compression arithmetic. Local tests passed 32 cases per arm (zero/all-one/alternating and deterministic random values) plus two single-block known answers for empty input and abc; 2562 output-word/KAT assertions. The measured circuit counts are construction counts; actual serialized garbling is pending.

## Native actual garbling gate

Use original TRACE-05B checkout 795666a6ab0912b876aad3ef35b7f9dc187574dc, exact locked garbled-snark-verifier revision af374b4a5bb5a805ecaea749c61ff446986e8f10. Isolated benchmark binary adapted from successful V6, original streaming AES-CCR implementation, same 16-byte label convention and 65536 live-wire capacity, fresh OS-generated 256-bit seeds, no production keys. Bounded parser accepts only the two registered shapes, validates topology, opcode, output list, exact count and length before evaluating; six malformed fixtures must reject. Copy only the binary into pinned checkout and use --locked.

16 deterministic synthetic input cases per arm, including two KATs and four edge patterns, with independent ordinary wrapping-u32 native reference. Both arms share exact first compression inputs on every case. All dynamic input labels authenticated against indexed commitments; check every expected output bit and label against its committed value. Ordinary and traced evaluation must produce identical active labels. Count actual serialized ciphertext records/bytes; report separate garbling, evaluation, traced evaluation wall times and process RSS. Timings include circuit metadata pass and file IO as in V6; independent reference and label-authentication checks outside timing. Check wrong input bit/label/index, previous-instance label, wrong output commitment, and first-instance deterministic seed replay with corrupted/truncated/extended ciphertext rejection. All temporary ciphertexts, private seeds and inactive labels stay out of artifacts. The audit requires all 32 trials, exact table counts, SHA-256 netlist identity, per-arm file/stdout equality, common first-input/output digests and all controls.

The measurement checks table-byte calibration for generic BLAKE3 compression fragments, not actual hash-compression counts of a fully synthesized verifier. The original 3409-row ledger remains a proxy, and extrapolation from measured unit cost still excludes other verifier gates, complete setup, storage and dispute obligations. The experiment is not a malicious-security or PQ-security qualification. No live funds, upstream changes, altered proof parameters or root crate changes.

## Status and next target

Local JS passed; hosted native Rust compilation/execution pending at publication. Local Cargo unavailable. The V16 workflow keeps deterministic earlier reference replays and replaces redundant V15 native replay with actual hash garbling. V15 exact-head receipts remain accessible. After V16, use measured fragment costs to decide whether to compile larger transcript/matrix fragments, and assess ring-switch Moore-map XOR cost versus structured alternative field-product overhead. Preserve full authentication and protocol checks; no complete-verifier size claim until actual synthesis and measurement.
