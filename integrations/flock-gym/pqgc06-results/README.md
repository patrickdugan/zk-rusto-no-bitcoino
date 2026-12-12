# PQGC-06 binary field and wiring experiments

**STAGING_ONLY · UNVERIFIED**. All release and settlement flags remain false.
Use only disposable Linux workers and synthetic public inputs. No protocol
authority or malicious-producer consistency is asserted.

The [source](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/76c5cb1fca2c0d05863472b39fd0850a74887345/integrations/flock-gym/pqgc06-math)
starts at `5bde9ade668c740185b62fe8c384abe22fd68e31`. It reuses the clear Boolean
backend and adapts the private-pipe interface from the same repository at
`9707639539e010e7a6dc6680129cbe683b5763e0`. The isolated example is compiled
against the locked WHIR workspace at `c206024010dd04d505f89e2802d5b4b87a0e8574`
with GSV `af374b4a5bb5a805ecaea749c61ff446986e8f10`.

## Results

[Hosted measurements](hosted.txt) include all 16 GF(4) products, 16 GF(2^128)
cases, six malformed evaluator inputs and twelve clear backend tests. The oracle
uses carryless convolution and long division. Recursive Karatsuba issues three
subproducts per split. Reduction uses x² + x + 1 or x^128 + x^7 + x² + x + 1.
GSV emitted 2,187 16-byte blocks for the full-width multiplier. The zero-product
smoke case uses a dense artificial table. Its count is specific to that table.
[Root Rust CI](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48957564014)
passed 21 tests, formatting, clippy and the fixture inspection.

## Opening checks

The clear backend now derives the 128 coefficients of a linearized map with
a trace-dual basis. Tests evaluate all basis images, all 400 small carry and
borrow cases, truncation and empty columns. The extension tests cover
quadratic field arithmetic, subspace polynomials and non-root BLAKE3 caps.
The [integrated run](https://github.com/patrickdugan/EspressoVM/actions/runs/48957593984/job/150579116224)
compared the twisted assist and Fast split opening with the native verifier
on four fixtures. The clear backend uses XOR and polynomial operations on
packed bits. It does not emit GSV tables for those arithmetic stages.

The path circuit takes a three-byte public header (row words, depth, cap
selector bits). The remaining wires carry LE row bytes, bottom-up 32-byte
siblings, the stratum's possible cap entries and the low address bits.
High stratum bits are fixed by the query schedule. Low address bits choose
sibling order and select a cap entry. Leaf and parent chaining values omit
the ROOT flag. The synthetic all-zero cap failed as expected.

For valid0 each of the 423 paths used a fresh producer and evaluator.
All passed. For each of 12 shapes we changed the row, selected cap, first
sibling and low address bit separately. All 48 failed. The accepted runs
issued 169,303,086 logical gates and wrote 29,551,264 physical blocks
(472,820,224 bytes). Selected labels and setup bring the aggregate producer
packets to 494,438,760 bytes. The serial harness peaked at 26,312 KiB.
Measurements exclude the controls from byte totals and include them in
wall time and peak memory. Query derivation, cross-path input consistency
and final acceptance remain outside these separate GSV circuits.

## Circuit contract

The [integrated harness](https://github.com/patrickdugan/EspressoVM/tree/6d77bb69de2aba6ba6e34d3a39843f6b9d57f95a/research/pqgc06/math)
supplies a public table of 4,096 little-endian u16 cell images, with 65535 for
dead cells. It follows with 521 little-endian 128-bit words. Both processes
receive the same topology and clear input bits for this differential.

| Word offsets | Meaning |
|---|---|
| 0–91 | Externally replayed wiring challenges |
| 92–93 | Nonzero matching top products |
| 94–339 | Each layer's (one, infinity, zero) triples then four child values |
| 340–341 | f and g input evaluations |
| 342–360 | Gathered values |
| 361–518 | Public words |
| 519–520 | Expected v2 digest |

The circuit checks each supplied zero by interpolation at the previous point
and excludes a zero denominator. It computes row and slot equality weights,
evaluates the live, identity and permutation columns by linear maps, checks
both product tails and recombines all 19 gathers and 158 public words.
The same public bits feed three independent BLAKE3 chunk chains and two
left-folded parents with no ROOT flag. The two digest halves must match.
The external challenge stream, expected digest, and static table still need a
common independently bound source in a complete verifier.

Each run uses fresh randomness. The producer packet contains 120 setup bytes,
one 16-byte block per physical table and one selected 16-byte label per input bit.
Physical counts come from the ciphertext handler and are checked against
packet length. The evaluator returns one bit encoded as a byte. Raw packets
and private labels stay in local pipes and memory. This experiment does not
supply transport authentication, oblivious transfer or a production parser.

## Reproduction

Run `sha256sum -c integrations/flock-gym/pqgc06-results/SHA256SUMS` at the
repository root. Follow the pinned [hosted workflow](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/76c5cb1fca2c0d05863472b39fd0850a74887345/.github/workflows/flock-math.yml)
with disposable checkouts named _whir and _prep. Its preflight uses the
EspressoVM preparation pin and the default 21,450,256,330-byte plan on the
build volume. The integrated harness supplies the nonzero profile fixtures.
