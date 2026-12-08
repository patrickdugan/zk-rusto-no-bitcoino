# TRACE-05C RAM frontier reference: conditional authentication savings

Source baseline: V2 verifier at 795666a6ab0912b876aad3ef35b7f9dc187574dc; Neon handoff at 970724ab4ca5aeebc51bd12b6fcc9967897bf487. Independent branch, no changes to production Rust, circuit, or custody paths.

## Relation and boundary

Use V2's exact SHA-256 encoding: leaf = H(00 || little-endian u32 address || eight little-endian u32 words), internal node = H(01 || left || right). The caller must independently prescribe the chronological RAM access log from authenticated instructions. Open every distinct touched address against the entry root using exactly its canonical frontier positions. Replay reads and writes in order, checking the expected old value for each access; then hash changed leaves and their ancestors against the expected exit root. Reverted writes and read-only addresses can reuse authenticated entry nodes. An incorrect intermediate read fails even when the final root matches.

This reference authenticates entry and exit memory roots only. Operations that observe interior roots, or whose access logs are not independently prescribed, require additional semantic validation or fallback to V2. All slot words must fit u32, with field canonicality and other ISA checks delegated to the pinned microstep relation. This is a synthetic RAM subproblem; no proof of fused Rust/circuit correspondence, SHA security, production readiness, or complete V2 verifier compression.

## Executed differential tests

- 4,680 exhaustive address/read-or-write sequences of length 1–4 over four slots.
- 400 seeded randomized access sequences at depths 3, 4, 6, 8.
- 16 malformed witness families rejected (opening/frontier omissions, duplication/order, forged digests/values, roots, old-value chronology, aliases, word bounds, empty/overbound macros).
- 63 depth-14 cost cases, seven widths × three locality patterns × three read/write modes.
- Every valid case compared with an independently rebuilt complete tree and chronological dense-memory oracle.

Local CPython 3.13.5 replay: 3.58 seconds, peak RSS 103204 KiB (includes dense oracle), repeat receipt byte-identical. The source Git blob matches local bytes (1b8e3f0cdebc6162667e9deb25c7e82723219a6e).

## Representative mixed read/write macros

| Width | Locality | Independent SHA blocks | Frontier SHA blocks | Reduction |
|---:|---|---:|---:|---:|
| 16 | same | 696 | 58 | 12.00x |
| 16 | contiguous | 696 | 124 | 5.61x |
| 16 | random | 696 | 546 | 1.27x |
| 32 | same | 1392 | 58 | 24.00x |
| 32 | contiguous | 1392 | 208 | 6.69x |
| 32 | random | 1392 | 944 | 1.47x |
| 128 | same | 5568 | 58 | 96.00x |
| 128 | contiguous | 5568 | 732 | 7.61x |
| 128 | random | 5568 | 2982 | 1.87x |

The counts are SHA-256 compression blocks for RAM authentication only (37-byte leaf input = one block, 65-byte parent input = two blocks). Independent cost charges one authenticated path per read and two per write. Frontier cost charges touched leaves and shared parents at entry, and dirty leaves and their shared parents at exit. These exclude opcode dispatch, transcript, code ROM, proof-tape, selection/multiplexing, sorting and circuit costs; they are not measured non-free-gate or whole-verifier reductions.

## Reproduction

From the repository root:

```sh
python --version  # CPython 3.13.5
python integrations/bitvm3-nova/whir-bitvm/scripts/trace05c_ram_frontier.py --out /tmp/trace05c_ram_frontier.json
sha256sum /tmp/trace05c_ram_frontier.json
```

Expected full receipt SHA-256: 37d1738806aec34345f05d32f1f5782caf3c9506f05f2cae9d725461d98e44d0.
Expected source SHA-256: 992817ab367c758b314d34ebdfabc0a7586da17a5cbaf27e1bb8dcb8fac8c2ce.
CI independently replays the reference and checks the deterministic receipt, uploading the full 63-case artifact. Hosted qualification pending when this report was written.

## Next experiment

Extract actual V2 address chronology and legal straight-line grouping from the two pinned proof traces. Compare exact shared-frontier and dirty-path counts against independent authentication. Gate circuit implementation on observed weighted savings after charging the overhead of the complete macro, including fallback. Connect the chronological relation to the separate Lean macro reference tranche (#42); a full multiproof theorem and implementation refinement remain open. No full-trace or production flags are advanced.
