# HF-04 circuit components

This isolated GPL-3.0-only crate lowers the two HF-03 linear query representations into the Boolean circuit interface of [garbled-snark-verifier at af374b4a5bb5a805ecaea749c61ff446986e8f10](https://github.com/patrickdugan/garbled-snark-verifier/tree/af374b4a5bb5a805ecaea749c61ff446986e8f10). Its measured boundary includes construction of cached adjoints, construction and evaluation of the query forms, input range checks, and absorption of the complete Claims frame into a supplied TurboSHAKE128 state.

The input sponge state, outer challenges, and final MLE point enter as independent circuit inputs. A surrounding verifier must establish their protocol relationships. Merkle openings, sumcheck rounds, the final WHIR equality, transcript prefix authentication, and conversion of the 120 output bytes into three field limbs remain outside this component. Receipt acceptance records agreement with test fixtures. The receipt does not authenticate a WHIR proof or provide a hiding guarantee.

## Source and field compatibility

The existing [Spartan-WHIR circuit at zk-rusto-no-bitcoino commit 5b5480ec369af9284cad2b7ab029567cbe53225b](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/5b5480ec369af9284cad2b7ab029567cbe53225b/integrations/bitvm3-nova/whir-bitvm) supplies the compiler family and named-component approach. That protocol uses KoalaBear, a quintic extension, and Poseidon2. HF-04 implements the compatible Goldilocks and transcript components for the separately pinned [worldfnd/whir source at 6f8c499e64d004a9cff98f25e904939f96842780](https://github.com/worldfnd/whir/tree/6f8c499e64d004a9cff98f25e904939f96842780) used in HF-03.

The base field has modulus `18446744069414584321`. Extension elements use the basis `(1,u,u²)` with `u³=2`. Each input limb is a 64-bit little-endian word, and the circuit checks that it is below the modulus. Arithmetic produces canonical limbs. Canonical extension serialization therefore consists of wiring the three limbs as 24 bytes in `c0,c1,c2` order.

`field.rs` supplies carry-save integer multiplication, specialized squaring, Goldilocks reduction, and a six-product cubic multiplication. The same implementation handles both query representations and every operator family. Multiplication by a public constant uses the lower-popcount choice of the constant and its field negation. Input values of dynamic wires never determine circuit structure.

HF-03's transcript is Spongefish 0.9.0 `DefaultHash`, which is TurboSHAKE128 with rate 168 bytes, domain byte `0x1f`, and Keccak-p[1600,12]. BLAKE3 serves a separate Merkle/PoW role in WHIR. `transcript.rs` implements the exact retained-state absorption and first 120 output bytes. Its native oracle uses the pinned RustCrypto permutation and sponge cursor; tests also compare the retained-state behavior with the pinned Spongefish and TurboSHAKE implementations. [TRANSCRIPT_AUDIT.md](TRANSCRIPT_AUDIT.md) records the transition and framing.

## Building and running

The compiler requires Rust 1.90 or later. CI uses Rust 1.100.1, logs the exact compiler, and publishes the resolved lockfile. SP1-related compiler defaults are disabled. This crate compiles separately from the protocol-neutral default crate.

```sh
cargo build --locked --release --manifest-path research/heckefolds/hf04/circuit_adapter/Cargo.toml
cargo test --locked --release --manifest-path research/heckefolds/hf04/circuit_adapter/Cargo.toml

research/heckefolds/hf04/circuit_adapter/target/release/heckefolds-circuit-hf04 \
  --compare REQUEST.json RECEIPT.json

research/heckefolds/hf04/circuit_adapter/target/release/heckefolds-circuit-hf04 \
  --execute SMALL_REQUEST.json RECEIPT.json
```

`--compare` emits paired exact gate counts. `--execute` also runs both circuits through the upstream `CircuitBuilder::streaming_execute` implementation, compares every MLE/claim/frame/squeeze output byte, and requires its gate counts to equal the memoized counter. Streaming execution is bounded to 32 padded words. Larger profiles allow at most 32,768 padded words and use exact memoized circuit composition.

Requests are bounded to 16 MiB, reject unknown fields, and require canonical public residues. The registered JSON schema is `heckefolds.hf04.circuit-request.v1`:

| Field | Contents |
| --- | --- |
| `fixture_kind`, `execute` | Registered fixture category and execution selection |
| `statement` | HF-03 label, matrices, schedule, `b`, and public initial/terminal vectors; field residues are decimal strings |
| `challenges` | `rho`, `projection`, `boundary`, and MSB-first `point`; each extension value is three JSON `u64` limbs |
| `expected` | Residual MLE, boundary MLE, boundary claim, and each complete Claims frame's byte length and SHA-256 |
| `binding` | `incoming_state_hex` (200 bytes), `cursor` in `0..167`, and each arm's expected 120-byte squeeze |
| `binding.prefix_hex` | Optional diagnostic prefix; when supplied, native execution must derive the exact retained state and cursor from it |

The fixed public statement becomes circuit constants in both arms. The circuit computes `A_kᵀ a` once per active operator through the shared arithmetic gadgets. The schedule is remapped to the sorted active alphabet, exactly as in HF-03. The boundary claim is computed from dynamic boundary weights and the public endpoints.

## Counting and comparison policy

Both arms use the same dimension, padding, matrix constants, dynamic inputs, field gadgets, and comparison outputs. The dense arm preserves known boundary and padding zeros during interpolation. Zero `b` terms fold in both arms; unused final powers of `rho` and unused temporal padding branches are omitted. No Hecke algebra compression or operator-specific basis reduction is applied.

The stage ledger records `input_canonicality`, `adjoints`, `boundary_claim`, `form_construction`, `residual_mle`, `boundary_mle`, `claims_absorption`, and `fixture_output_checks`. The final stage compares outputs against the registered fixture and is reported separately from the primary component cost. Stage counts sum exactly to the receipt total. The two Claims encodings bind distinct representation tags, as they do in HF-03; both encode the same semantic residual and boundary functionals.

`gates::component` normalizes constant and repeated inputs before calling the compiler. Its key commits to that input specialization. A full-digest registry rejects any collision in the compiler's shortened eight-byte keys. Every child output then passes through an explicit free XOR-zero copy. This preserves the upstream metadata pass's fresh-output contract when a component body returns a constant or input alias. These copies appear in the free-gate count.

`harness::Counter` executes each specialized component body once and caches its emitted gate counts. Repeated calls reconstruct the output wire shape while adding the exact cached counts. A dedicated regression exercises aliased and constant child outputs, subsequent Boolean operations, cache reuse, and streaming execution. Large profiles measure this composition process; they do not materialize or garble every gate.

Counts distinguish AND-class gates from XOR/NOT-class gates. They describe emitted Boolean circuit operations, including metadata boundary copies. The adapter does not convert them into a measured garbled ciphertext payload. Timing fields measure counting or Boolean execution on the recorded CI host and carry no full-verifier performance claim.

## Validation boundary

Primitive tests compare field arithmetic with integer and polynomial references, exercise noncanonical encodings, and check constant folding and count parity. Transcript tests cover rate boundaries, exact retained-state behavior after outer challenges are squeezed, frame mutations, state/cursor mutations, and malformed dimensions. The whole-query adversarial test changes raw circuit inputs while holding the compiled statement and expected outputs fixed: noncanonical field limbs fail the circuit's validity bit, and a state mutation fails the expected squeeze check.

The registered suite also checks all output bytes for bounded whole-query fixtures and compares large profiles against an independent Python oracle. Its malformed/stale-request tests reject mismatched hashes, MLEs, state, cursor, and field encodings before profiling. Those are component-harness checks. The HF-03 proof receipts and proof replay tests remain the separate evidence for the authenticated WHIR backend.
