# HF-04 transcript boundary and Boolean circuit audit

## Component statement

HF-04 lowers the HF-03 query construction, its two multilinear evaluations, and the following transcript operation to Boolean circuits:

> Given a retained TurboSHAKE128 absorbing state, a public rate cursor, and the exact WHIR `Claims` encoding, absorb the encoding and return the first 120 bytes of the resulting XOF stream.

The circuit uses the retained absorbing state that Spongefish keeps while drawing the outer challenges. This state contains 25 lanes, or 200 bytes. The public cursor lies in `0..=167`. All 1,600 state bits enter as dynamic wires. The circuit emits the 960 challenge bits before the field decoder reduces them into three Goldilocks limbs.

This statement supports a component cost comparison. Establishing the prefix from the protocol configuration, public statement and commitment requires additional circuitry. A complete verifier must also connect the supplied outer challenges and evaluation point to their transcript draws, decode the next challenge, check the remaining WHIR protocol, authenticate the Merkle openings, and enforce proof exhaustion. The current component has those values and states as boundaries. Native fixture validation can establish a diagnostic prefix's relationship to the supplied state; the measured circuit starts at that state.

## Pinned sources

The source audit used these exact revisions and registry archives. The SHA-256 values below were checked against the downloaded archives and the HF-03 dependency lock.

| Dependency | Pin | Source |
|---|---|---|
| WHIR | `6f8c499e64d004a9cff98f25e904939f96842780` | [worldfnd/whir](https://github.com/worldfnd/whir/tree/6f8c499e64d004a9cff98f25e904939f96842780) |
| Spongefish | `0.9.0`, VCS `42d00cc6c3bb5205b230220e52f00cbb0888af26` | [XOF bridge](https://github.com/arkworks-rs/spongefish/blob/42d00cc6c3bb5205b230220e52f00cbb0888af26/spongefish/src/instantiations/xof.rs) |
| TurboSHAKE | `0.7.1`, VCS `8f3e56dc4e197b8adbc3d5a9ed109e326d6b159c` | [RustCrypto/XOFs](https://github.com/RustCrypto/XOFs/blob/8f3e56dc4e197b8adbc3d5a9ed109e326d6b159c/turboshake/src/lib.rs) |
| Sponge cursor | `0.1.0`, VCS `9c8674f4fdf00fb524cd06d89da29d125db07582` | [RustCrypto/utils](https://github.com/RustCrypto/utils/blob/9c8674f4fdf00fb524cd06d89da29d125db07582/sponge-cursor/src/lib.rs) |
| Native Keccak reference | `keccak = 0.2.3` | HF-04 Cargo dependency pin |
| Boolean compiler | `af374b4a5bb5a805ecaea749c61ff446986e8f10` | [garbled-snark-verifier](https://github.com/patrickdugan/garbled-snark-verifier/tree/af374b4a5bb5a805ecaea749c61ff446986e8f10) |

Registry archive SHA-256 values:

```text
spongefish-0.9.0.crate
06eeb04b73f24a722226c9375e111cc3f3a4ea4ee7383c5b0e05ace654672d4f
turboshake-0.7.1.crate
f892c6904b0bd5a9241eac848347abcbbbd2b9f3892bad23ac3e6efab8d6f06a
sponge-cursor-0.1.0.crate
3a0219bd7d979d58245a4f41f695e1ac9f8befdffadd7f61f1bae9e39abc6620
```

The archives include their MIT/Apache-2.0 licenses and `.cargo_vcs_info.json` provenance. Registry archives and extracted source were retained in the workspace audit directory `hf04-source-audit`. The commit links and archive hashes identify the source needed to reproduce this review.

## Hash roles and initialization

WHIR's `ProverState::new_std` and `VerifierState::new_std` use Spongefish's `DefaultHash`, which aliases TurboSHAKE128. The HF-03 `Params.hash = BLAKE3` setting selects the Merkle and proof-of-work hash engine. Its hash-operation counter covers those calls. The transcript sponge and the hashes used for domain separation require separate accounting. Sources: [WHIR transcript wrapper](https://github.com/worldfnd/whir/blob/6f8c499e64d004a9cff98f25e904939f96842780/src/transcript/mod.rs), [Spongefish aliases and session derivation](https://github.com/arkworks-rs/spongefish/blob/42d00cc6c3bb5205b230220e52f00cbb0888af26/spongefish/src/lib.rs), and [WHIR BLAKE3 engine](https://github.com/worldfnd/whir/blob/6f8c499e64d004a9cff98f25e904939f96842780/src/hash/blake3_engine.rs).

The transcript prelude for the HF-03 Standard-mode initial commitment has the following bytes and operations:

1. WHIR computes `protocol_id = SHA3-512(CBOR(config))` and `session_id = SHA3-256(CBOR(session_label))`.
2. Spongefish derives a 32-byte identifier by initializing TurboSHAKE128 with the 32-byte literal `irtf-cfrg-fiat-shamir/session-id`, absorbing 136 zero bytes to complete the first rate block, absorbing `protocol_id || session_id`, and squeezing 32 bytes.
3. The proof transcript absorbs that derived identifier followed by 136 zero bytes. Subsequent instance bytes begin at cursor zero.
4. WHIR absorbs `U32LE(instance_length) || instance`. HF-03's instance is the 35-byte literal `heckefolds/hf03/public-statement/v1`, then the JSON length as `U64LE`, then the exact `serde_json` statement bytes.
5. The initial Standard-mode commitment absorbs one raw 32-byte Merkle root. Hints travel out of band; their later verification belongs to the authenticated protocol.
6. The wrapper draws the outer challenges from the resulting XOF stream. It then supplies the two forms and their expected evaluations to WHIR.

If the statement JSON has `J` bytes, the absorbing prefix through the initial root has `247 + J` bytes, including the first 168-byte identifier block. Its retained cursor is `(247 + J) mod 168`. HF-04's registered grid computes this cursor using the frozen HF-03 statement field order and JSON encoding. A diagnostic prefix produces a state at that same cursor. Its state contents serve the component fixture; linking them to an HF-03 proof's configuration and root requires the preceding transcript circuit. Tiny execution fixtures separately exercise cursors `0,1,47,167`.

The initial-root count was checked through the complete Standard-mode call chain: `ProtocolConfig::commit` selects one source IRS commitment or one basecase IRS commitment; `irs_commit::commit` performs its local encoding then calls `matrix_commit::commit`; the latter emits one `prover_message(&root)`. `Hash::encode` returns exactly `[u8;32]`. Joint mask commitments and binding messages are enabled through `mode.is_zk()`, and the Standard configuration leaves that branch absent. The verifier mirrors the same root read. HF-03 then draws the outer challenges before entering WHIR's Claims operation. Sources: [commit dispatch](https://github.com/worldfnd/whir/blob/6f8c499e64d004a9cff98f25e904939f96842780/src/whir/commit.rs), [IRS commit](https://github.com/worldfnd/whir/blob/6f8c499e64d004a9cff98f25e904939f96842780/src/protocols/irs_commit.rs), [matrix commit](https://github.com/worldfnd/whir/blob/6f8c499e64d004a9cff98f25e904939f96842780/src/protocols/matrix_commit.rs), and [hash encoding](https://github.com/worldfnd/whir/blob/6f8c499e64d004a9cff98f25e904939f96842780/src/hash/mod.rs).

The BLAKE3 engine hashes a 64-byte pair of child digests with counter zero and flags `CHUNK_START | CHUNK_END | ROOT`, numerically `11`. Its optimized multi-block path uses counter zero throughout one chunk, `CHUNK_START` on the first block, `CHUNK_END | ROOT` on the last block, and zero flags between. Inputs outside that path use the ordinary BLAKE3 implementation. These details apply to Merkle work beyond this component boundary.

## The squeeze-to-absorb transition

Spongefish 0.9.0 stores an absorbing hasher, an optional XOF reader, and an absorbing position. Its first squeeze constructs the reader by finalizing a clone of the hasher. Consecutive squeezes continue that reader's output. A subsequent nonempty absorb drops the reader and updates the retained hasher. The absorbing position advances by the input byte count modulo the rate.

The decisive source expressions in `instantiations/xof.rs` are:

```rust
ExtendableOutput::finalize_xof(self.hasher.clone())
self.xof_reader = None;
Update::update(&mut self.hasher, input);
```

Consequently, the component's incoming state is the hasher before outer-challenge finalization. The number of outer bytes already squeezed has no effect on this retained state. Every nonempty `Claims` message starts a new reader after appending its bytes. An empty absorb preserves the existing reader; WHIR's two-form `Claims` encoding always has positive length.

Spongefish provides an `absorb_block` helper that fills the current rate block with zero bytes. The `Claims` path calls `public_message_as`, whose complete body is:

```rust
self.duplex_sponge_state.absorb(encode(message).as_ref());
```

This direct call appears in both [the prover](https://github.com/arkworks-rs/spongefish/blob/42d00cc6c3bb5205b230220e52f00cbb0888af26/spongefish/src/narg_prover.rs) and [the verifier](https://github.com/arkworks-rs/spongefish/blob/42d00cc6c3bb5205b230220e52f00cbb0888af26/spongefish/src/narg_verifier.rs). WHIR forwards `T::encode` to that call. The exact `Claims` bytes therefore determine the full absorption input for this component.

## Canonical field and Claims bytes

HF-03 uses the cubic extension of Goldilocks with `p = 18446744069414584321` and `u^3 = 2`. A canonical extension encoding contains the constant, linear and quadratic coefficients in that order, each as eight little-endian bytes. The encoding occupies 24 bytes. A verifier decoding a field element rejects any limb at least `p`. Source: [WHIR arkworks codecs](https://github.com/worldfnd/whir/blob/6f8c499e64d004a9cff98f25e904939f96842780/src/transcript/codecs/ark.rs).

Uniform decoding uses 40 bytes per Goldilocks limb: eight bytes plus a 32-byte statistical margin. A cubic challenge therefore consumes 120 consecutive XOF bytes, split into three 40-byte little-endian integers reduced modulo `p`. The outer `rho`, the `d` projection coordinates and the `3d` boundary coordinates consume `120(1 + 4d)` bytes. At `d = 16`, this is 7,800 bytes. The circuit component returns the next 120 raw bytes after `Claims` absorption; its measured scope ends before these modular reductions.

For two linear forms `F0`, `F1`, a zero residual target, and the weighted public boundary target `B`, WHIR absorbs:

```text
U64LE(2)
|| U64LE(len(F0)) || F0
|| U64LE(len(F1)) || F1
|| U64LE(2) || Ext(0) || Ext(B)
```

The first count, each form length, and the evaluation vector count each occupy eight bytes. The two evaluations add 48 bytes. The complete frame therefore adds 80 bytes to the sum of the two form lengths. Source: [WHIR Claims encoding](https://github.com/worldfnd/whir/blob/6f8c499e64d004a9cff98f25e904939f96842780/src/whir/claims.rs). WHIR absorbs these claims immediately before drawing the random linear combination challenge in [the opening round](https://github.com/worldfnd/whir/blob/6f8c499e64d004a9cff98f25e904939f96842780/src/whir/round.rs).

Let `N` be the padded trace word count, `d` the state dimension, `n` the transition count, and `K` the active operator count. `encode_tag` contributes an eight-byte length followed by the tag bytes. A field-vector encoding contributes an eight-byte length followed by its canonical elements. The exact lengths are:

| Encoding | Bytes |
|---|---:|
| One dense covector, tag `whir/covector` | `29 + 24N` |
| Structured residual, 34-byte tag | `122 + 24d(K+1) + 8K + 16n` |
| Structured boundary, 34-byte tag | `90 + 72d` |
| Complete dense Claims | `138 + 48N` |
| Complete structured Claims | `292 + 24d(K+4) + 8K + 16n` |

The structured residual includes `N,d,n`, `rho`, the projection, every active adjoint vector, the remapped schedule, and all `b` values. The boundary descriptor includes `N,d,n+1` and three weight vectors. HF-04 derives these values from the same challenge wires used to evaluate the forms. Public matrix values, schedule entries, endpoints and lengths are constants under the circuit specialization policy. Dynamic field values retain their wires even when the fixture supplies convenient numerical values.

## Circuit behavior and costs

`circuit_adapter/src/transcript.rs` implements Keccak-p[1600,12] with the final twelve Keccak-f round constants. It uses the standard `x + 5y` lane order, little-endian bytes within a lane, and least-significant-bit-first Boolean wires. Theta shares each column parity and delta. Rho and Pi route wires. Chi emits one AND per state bit per round. Iota toggles the first lane's indicated bits.

The absorber XORs bytes into the 168-byte rate. Reaching byte 168 immediately emits a permutation and resets the cursor to zero. After the message, TurboSHAKE adds suffix `0x1f` at the current byte and flips bit 7 of rate byte 167. Those changes share a byte when the cursor is 167. The fresh reader emits a permutation before returning its first bytes. Further output blocks each emit another permutation.

For incoming cursor `c`, message length `L`, and a positive output length `O`, the exact permutation count is:

```text
floor((c + L) / 168) + ceil(O / 168).
```

The 120-byte challenge adds one final permutation. Each permutation body on independent dynamic state wires emits 19,200 nonfree AND gates and 76,846 free XOR gates with the implemented decomposition. The body XOR count is 6,400 per round plus 46 Iota toggles across the twelve rounds. The named-component wrapper copies each of the 1,600 output wires through a fresh XOR with zero so that the compiler's child-output metadata preserves output ordering and aliases. This adds 1,600 free gates per permutation, giving a wrapped count of 78,446 free gates. The measured receipts confirm the copy-gate delta in every one of the 64 arms.

Absorption additionally emits one XOR per message bit that survives constant/alias folding, followed by six domain/padding toggles. Rho/Pi and output selection add routing alone. The actual compiler counts every stage with its constant policy, so constant message bytes and dynamic message bytes can have different XOR totals.

For three Hecke grid statements at their HF-03 retained cursors:

| `d,n,K,N` | Cursor | Dense Claims bytes | Structured Claims bytes | Dense permutations | Structured permutations | Dense transcript AND gates | Structured transcript AND gates |
|---|---:|---:|---:|---:|---:|---:|---:|
| `2,16,2,64` | 98 | 3,210 | 852 | 20 | 6 | 384,000 | 115,200 |
| `8,128,2,2048` | 93 | 98,442 | 3,508 | 587 | 22 | 11,270,400 | 422,400 |
| `16,1024,2,32768` | 67 | 1,573,002 | 18,996 | 9,364 | 114 | 179,788,800 | 2,188,800 |

These values follow from the emitted permutation circuit and exact byte lengths. The release receipt records the compiler's measured totals, including the free gates and arithmetic needed to construct each frame. The report should use those totals for any combined query-plus-transcript comparison.

## Inputs, binding and equal treatment

The measured computation receives canonical `rho`, projection, boundary weights and the final evaluation point as dynamic field wires. It recomputes adjoints from the public matrices and computes the weighted public endpoint target. The dense arm constructs the coefficient vectors before encoding them; the structured arm encodes its descriptors. Both use the same field gadgets and constant-folding rules. Known zero padding receives the same treatment in each arm's MLE evaluation. Each form has zero weight beyond `(n+2)d`, so arbitrary values in the padded trace words contribute zero to these queries. The commitment still covers `N` words.

The incoming state is also dynamic. Its public cursor and the descriptor lengths specialize circuit routing. Changing a cursor or a public operator creates a different compiled instance, which must be identified by the surrounding statement and artifact digest. A circuit with runtime-selected lengths, schedule or cursor would need additional checking and selection gates.

The descriptor must carry exactly the coefficient data or structured data used in its MLE. Accepting a separately supplied compact descriptor would require a circuit check that it represents the expected form. HF-04 constructs the frame from the computed wires, then returns the frame bits for comparison with the independent native/Python encoding. The fixture's expected output comparison appears as its own gate-count stage.

The same optimization applies to generic controls. Active operator tables, reused adjoints, sparse public constants, zero-padding removal and tensor evaluation depend on the public matrices and schedule. A Hecke-specific gain requires an additional property measured against a generic control allowed the same operations. The operator table's linear span, the dimension of the generated algebra, and a publicly compiled endpoint computation remain separate quantities.

## Validation and mutation coverage

The transcript module defines the following executable checks:

- Arbitrary dynamic incoming states at cursors `0,1,47,167`, with input lengths on both sides of rate boundaries and one output longer than the rate. Each circuit output is compared with the pinned RustCrypto permutation and sponge cursor. Emitted streaming gate totals must equal the memoized compiler totals.
- Spongefish conformance after a 7,800-byte outer squeeze, followed by a complete two-covector `Claims` message and a 120-byte squeeze. The result is compared with the retained-state reference and direct TurboSHAKE over the full prefix plus Claims.
- Changes to a form count, encoded form length, tag, coefficient byte, final target byte, incoming capacity bit, and cursor. Each changed output must match the native reference and differ from the original fixture.
- Constant message bytes and dynamic message bytes under the same dynamic state policy. Both outputs must match the native reference; gate counts follow their emitted wires.
- Rejection of cursor 168, partial input bytes and a zero output request.

The Python integer-lane reference is maintained independently in `keccak_reference.py`. Its primary known answers cover RFC 9861 TurboSHAKE vectors and the Fiat-Shamir draft's initialization example, alongside a 24-round SHA3 comparison with `hashlib`. The Rust helper uses `keccak` and `sponge-cursor` directly for native state transitions; direct TurboSHAKE and Spongefish checks exercise the pinned higher-level APIs.

The local source check parsed the round constants and rotation table from the Rust file and checked a direct translation of its bit indices against the independent integer permutation for five states. Rust execution ran in CI. The measured [run 48689766704](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48689766704), at source `dcd6606426675985fd5faeedbf8a4d298049cadc`, passed all 15 Rust tests and 32 paired suite fixtures. Ten bounded query arms matched the upstream streaming evaluator's complete outputs and exact gate counts. The preserved artifact and report contain this run's evidence.
