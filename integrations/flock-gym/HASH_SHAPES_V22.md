# PQGC-01B V22: protocol-shape-specialized BLAKE3 circuits

## Verified V21

Exact head 87ce71df6fc14663380f9e1b0989dd6e863fcf8c, run 48210825071, native job 147987704804: all four arms, 128 actual garbling trials, 32 matched extension pairs, 32 matched inverse references, 16 correct and 16 mutated reciprocal cases, and strict file/log audit passed. The archived native_v21_receipt.json preserves all four native trial ledgers and comparison. GitHub-reported artifact ZIP digest retained; ZIP not independently downloaded/rehashed.

| Fragment | Actual ciphertext B | Median ordinary evaluation ns |
|---|---:|---:|
| tower2025 | 32400 | 2713373 |
| mixed1443 | 23088 | 2854553 |
| reciprocal675 | 16912 | 786501 |
| inverse6750 | 108000 | 8109368 |

The direct extension multiplier saves 28.74% table bytes with 5.20% higher median evaluation time in the matched run. Deterministic inversion is a measured alternative to reciprocal witnesses; prefer it for an initial fully composed circuit to avoid introducing inverse-witness inputs. The V20 observed native ledger with deterministic inverses gives a conditional proxy of 1149536288 B. With supplied checked reciprocals it is 1147714528 B. Neither figure measures a complete garbled verifier.

## Specialize public protocol shape, preserve all dynamic bits

The generic BLAKE3 compression circuit from V16 accepts 896 dynamic bits (CV, message, counter, length and flags) and costs 10298 ANDs. The pinned Flock source fixes many of those parameters. V22 compiles the corresponding compression templates without modifying the hash function, rounds, transcript, proof layout or security parameters.

Merkle leaves use BLAKE3 non-root chaining values. Merkle parent nodes use IV, counter zero, length 64 and PARENT flag 4, and return the low half (256 bits). A leaf of length n decomposes into 1024-byte chunks with IV at chunk start, fixed chunk counter, exact block length and CHUNK_START / CHUNK_END flags. All real bytes remain arbitrary inputs; the unused last-block bytes are fixed zero. Combine chunk CVs with the same non-root parent compression, respecting the canonical BLAKE3 tree. There are max(1,ceil(n/64)) block compressions and max(1,ceil(n/1024))-1 parent compressions. The native microtest reconstructs canonical chunk-tree CVs using pinned flock_hash::blake3_compress and compares with actual flock_merkle::hash_leaf / hash_pair on 75 leaf fixtures and 16 parent fixtures, including empty and multi-chunk boundaries. Hosted native gate pending.

The chained transcript uses fixed absorb flag 64, counter zero, length 64; ordinary squeeze flag 128, counter zero, actual pending length and zero padding. A fused PoW+squeeze has fixed flag 128, block length 64 and counter 0xF10C500000000000 OR (message_len<<32) OR difficulty. The pending payload and eight nonce bytes remain dynamic. The next eight bytes and remaining padding are prescribed zeros; live prefix length = message_len-8. Keep all 512 output bits for chain templates, conservatively preserving every possible output/continuing CV use. The standalone PoW uses IV, flags 11, counter zero, length 64, 40 live bytes and 24 zeros. Tree-mode transcript rows retain generic cost; no assumption about their individual shapes. No discounts based on runtime field values, observed message zeros, or successful proof content.

The compiler uses the same ripple/full-adder and carry-save identities as V16, with static constant simplification. Combine two constant words ahead of a remaining dynamic addition; route a single known operand to the carry-save constant position (all-zero operand leaves a two-word addition); prune unreachable gates. Constants are explicit logical indices 0 and 1; any future garbling must map them to the backend's fixed false/true wires. Rotations only permute wires. Export bounded PQGCSH1 netlists: magic, input bits, output bits, total gates, AND count; sequential binary gate rows with implicit input IDs and explicit output list. Independently parse and evaluate against wrapping-u32 compression on 16 deterministic cases per registered shape.

## Local results

13 registered templates, 208 parsed evaluations and 2432 output-word assertions passed. Example construction counts:

| Shape | ANDs | XORs |
|---|---:|---:|
| parent | 10177 | 58017 |
| leaf32 | 8497 | 49506 |
| chunk-middle | 10298 | 58825 |
| squeeze48 | 9458 | 54827 |
| squeeze16 | 7778 | 46314 |
| squeeze0 | 6938 | 42057 |
| standalone-pow | 8917 | 51635 |

The empty squeeze saves 3360 ANDs (53,760 expected table bytes) relative to a generic compression. Parent saves only 121 ANDs. These are constructed circuit counts, not measured ciphertext or a claim that every native row has that shape. The global savings depend on actual shape frequencies.

## Exact native workload accounting gate

Add bounded shape histograms to the existing profiling-only scalar Merkle leaf and B3Chain compression wrappers. Capture only public lengths, flags and counters; no proof payloads, hash values, nonce values, labels, inverse operands or secret material. Enable only during the primary honest verification; stop before timings/mutations. Native must reconcile leaf call and compression counts, all chain compression counts and fused PoW count. Preserve the twelve matched V20 arms, all original proof checks, extension/inverse arithmetic and prior mutation controls. The JS audit reads primary per-arm files and stdout log, checks all archived V20 non-timing fields exactly, and checks same-proof hash shape parity across arithmetic arms. Compute the actual observed leaf compression shapes and chain shape templates, compile each distinct template, verify eight independent parsed cases and record its SHA256 and exact gate counts. Export the concrete templates and complete count attribution. Charge remaining tree transcript rows at the original generic cost; reject any missing or double-counted row. Reweight the V20 and V21 conditional proxy using observed frequencies. No fabricated histogram or projected workload saving reported before native run.

Observed shape equality across these synthetic proof arms is a diagnostic, not a universal static-shape proof for every possible input. Any composed verifier must derive template choices from its registered public proof/parameter shape, or enforce the corresponding shape conditions. It must bind actual CV/message wires, check all authenticating paths and preserve the PoW predicate and challenge state update, including fused high-half chaining. This work does not discharge those checks.

## Status and next decision

Local JS passed; V22 native Rust compile/run and workload frequency accounting pending. Preserve the successful V21 actual measurements; no duplicate fragment job. Next select the highest-contribution specialized templates from measured frequencies, garble a composed Merkle or transcript fragment, then account for fixed-input binding and acceptance checks. No full-verifier size or PQ-security claim. No upstream writes, root protocol changes, live funds or modified proof parameters.
