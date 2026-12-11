# HF-04 field and Boolean compiler audit

## Field contract

The pinned WHIR source defines

\[
p=2^{64}-2^{32}+1=18446744069414584321,\qquad
E=\mathbb F_p[u]/(u^3-2).
\]

An extension value has coefficients `(c0,c1,c2)` in the basis `(1,u,u^2)`.
WHIR's base-field storage permits noncanonical 64-bit representatives and
canonicalizes at serialization. HF-04's shared Boolean gadgets maintain
canonical representatives after each arithmetic operation. This choice applies
to both query representations.

The field definition comes from
[WHIR fields.rs at 6f8c499](https://github.com/worldfnd/whir/blob/6f8c499e64d004a9cff98f25e904939f96842780/src/algebra/fields.rs).
The base reduction and serialization sources are
[goldilocks.rs](https://github.com/worldfnd/whir/blob/6f8c499e64d004a9cff98f25e904939f96842780/src/algebra/fields/goldilocks.rs)
and
[ark_compat.rs](https://github.com/worldfnd/whir/blob/6f8c499e64d004a9cff98f25e904939f96842780/src/algebra/fields/goldilocks/ark_compat.rs).

`circuit_adapter/src/field.rs` exposes a base value `F=[WireId;64]` and an
extension value `E=[F;3]`. Bits are little-endian within each limb. Incoming
dynamic limbs must pass `canonical_check`; `from_bits` only assigns their type.
The query circuit includes those checks in its validity output. Public scalar
constants must satisfy `value < p`.

Since `p=0xffffffff00000001`, a 64-bit input is noncanonical exactly when every
high-half bit is one and at least one low-half bit is one. The check therefore
rejects both `p` and `2^64-1` while accepting `p-1`.

The serializer concatenates the canonical 64-bit encodings of `c0`, `c1`, and
`c2`, giving 24 bytes. That step consists of wire selection. Its preceding
arithmetic normalization and incoming range checks have explicit gate costs.

## Exact unsigned reduction

Write any 128-bit integer as

\[
x=L+H_0 2^{64}+H_1 2^{96},
\]

where `L` has 64 bits and `H0,H1` each have 32 bits. Put
`epsilon = 2^32-1`. The congruences

\[
2^{64}\equiv\epsilon\pmod p,\qquad 2^{96}\equiv-1\pmod p
\]

give the following exact schedule, matching the identities used by WHIR's
`reduce_direct` implementation.

1. Compute `t0 = L-H1` with a 64-bit subtractor and its borrow flag. If it
   borrowed, subtract `epsilon` from the wrapped result.
2. Compute `t1 = (H0 << 32)-H0` as a 64-bit unsigned value.
3. Add `t0+t1`, retaining the carry out of bit 63. If that carry is set, add
   `epsilon` to the wrapped sum.
4. Subtract `p` once when the resulting 64-bit value is at least `p`.

Every conditional operation is lowered to Boolean selection gates. The bounds
justify each fixed-width step:

- A borrow in step 1 implies `L < H1 <= epsilon`, so the wrapped result is at
  least `2^64-epsilon=p`. Subtracting `epsilon` cannot underflow.
- `0 <= t1 <= epsilon^2 = 2^64-2^33+1`.
- Consequently, `t0+t1 <= 2^65-2^33`. On carry, its wrapped sum is at most
  `2^64-2^33`; adding `epsilon` yields at most `p-2`.
- Otherwise the sum already fits in 64 bits. Because `2^64 < 2p`, one final
  conditional subtraction suffices.

Thus `reduce128` handles the entire unsigned 128-bit domain. Ordinary products
of canonical field elements form a subset of this domain.

Base addition uses a 65-bit sum followed by one subtraction of `p`, since
`a+b <= 2p-2`. Base subtraction adds `p` to the wrapped difference exactly
when `a<b`. Doubling shifts a canonical input left by one bit before the same
65-bit reduction.

The product circuit builds partial products and compresses each bit column with
the shared one-AND full adder. A final ripple addition joins the two remaining
rows. Squaring uses `a_i^2=a_i` and places each off-diagonal product one bit
higher to account for its coefficient two. Constant multiplication chooses
between `k` and `p-k` using Hamming weight, then negates when needed. Constants
zero, one, two, minus one, and minus two have explicit simple paths. Every
family and both form representations use this policy.

## Six-product cubic multiplication

For `a=a0+a1*u+a2*u^2` and `b=b0+b1*u+b2*u^2`, compute

\[
v_i=a_i b_i,\qquad
t_{ij}=(a_i+a_j)(b_i+b_j)-v_i-v_j.
\]

The result is

\[
c_0=v_0+2t_{12},\qquad
c_1=t_{01}+2v_2,\qquad
c_2=t_{02}+v_1.
\]

This schedule uses six base products, fifteen base additions or subtractions,
and two base doublings. The arithmetic schedule explains the implementation;
the recorded circuit costs come from emitted Boolean gates. A base-field
operand scales the extension's three coordinates directly. Every intermediate
base value remains canonical.

The native reference uses direct polynomial multiplication with five coefficient
positions, then replaces `u^3` by two. Its base reference uses unsigned 128-bit
integer arithmetic followed by `% p`, independently of the circuit's reduction
schedule.

## Compiler composition audit

The gate wrapper and counter use
[garbled-snark-verifier at af374b4a](https://github.com/patrickdugan/garbled-snark-verifier/tree/af374b4a5bb5a805ecaea749c61ff446986e8f10).
The audit checked the pinned `streaming_mode.rs`, `component_meta.rs`,
`modes/execute_mode.rs`, and `core/gate_type.rs` against the adapter.

The wrapper normalizes each named component's constant bits and repeated input
wires into a reconstruction pattern over unique dynamic inputs. Its key includes
the component name, output arity, and complete pattern. Multiplication by a
public constant includes that constant in the pattern. Current component bodies
use only these inputs and fixed function constants. A registry compares full
SHA-256 fingerprints whenever the compiler's 64-bit key repeats, so a truncated
key collision fails explicitly.

An audit finding required an output-side repair. The pinned compiler's metadata
pass models every named-child output as a fresh wire. Returning a constant or
input alias during execution could change subsequent folding decisions. The
adapter now emits an explicit XOR-with-zero copy for every component output,
including duplicate outputs. Each copy produces a distinct wire and contributes
to the free-gate count. The regression test returns an input twice together with
a constant, then consumes them through XOR, AND, a selector, and another live
gate. It compares cached counts with streaming execution for all input values.

The counter charges a component's full recorded gate count on each invocation;
memoization saves compilation work. Repeated invocations retain separate costs.
Free versus nonfree classification matches the pinned compiler's gate classes.
The upstream counter records a gate before the evaluator checks whether its
output is unreachable, so these are counts of emitted gate calls. They do not
measure a garbled ciphertext payload.

## Verification and scope

Eight unit-test groups in `field.rs` cover the nine-value boundary cross-product,
random arithmetic, specialized squaring, full-width reduction, constant paths,
cubic products, malformed input canonicality, byte serialization, and agreement
between cached counts and actual streaming gate counts. Independent preflight
arithmetic checks passed on 10,100 unsigned reductions and 2,000 random cubic
products. The nonresidue check gave
`2^((p-1)/3) mod p = 2^32-1`, which differs from one.

The measured [CI run 48689766704](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48689766704)
passed all 15 Rust tests, including the eight field groups, the output-alias
regression, and the fixed-circuit malformed-input test. Its 32 paired fixtures
include ten executed query circuits with exact output and count agreement.
The local analysis host used the independent Python references; Rust execution
ran in CI at source `dcd6606426675985fd5faeedbf8a4d298049cadc`.

Dynamic transcript challenges retain their input wires even when a particular
fixture supplies zero. Public matrices, the schedule, recurrence coefficients,
endpoints, and descriptor shapes specialize both arms equally. Dense zero
padding and sparse boundary rows receive ordinary constant propagation. Their
native materialization costs cannot be substituted for Boolean gate counts.

Canonical encoding supplies bytes to the separately audited TurboSHAKE128
component. The field and query kernels take challenges and an incoming sponge
state as inputs. Their correctness does not authenticate the earlier WHIR
transcript, the witness commitment, or the final proof opening. The component
receipt states those boundaries explicitly.
