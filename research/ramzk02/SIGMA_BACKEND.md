# RAMZK-02 classical Sigma backend

Checked: **2026-12-11**. The implementation uses the installed libsodium
Ristretto255 APIs through Python `ctypes`. Native version information belongs
in the environment receipt; the deterministic arithmetic receipt omits it.

## Execution and security scope

This backend executes Pedersen commitments and interactive Sigma protocols
for multiplication, linear equations and signed binary ranges. Each atomic
protocol has an explicit special honest-verifier zero-knowledge simulator.
The range simulator includes the linkage between all bit commitments and
the original commitment.

The verifier must receive the entire relevant first message before selecting
a fresh uniform challenge. The simulator receives a prescribed challenge and
constructs its first message afterwards. Its ability to produce accepting
transcripts for arbitrary public commitments demonstrates why this ordering
matters. The tests preserve that distinction.

The construction is classical. Its binding and knowledge arguments rely on
discrete logarithms in Ristretto255. It supplies no post-quantum security, no
Fiat-Shamir compiler and no general malicious-verifier zero-knowledge theorem.
An application composing several challenge rounds needs its own transcript
analysis. The parent matrix protocol is responsible for its statement and
integer no-wrap conditions.

Python performs scalar arithmetic, stores witnesses in ordinary objects and
offers no constant-time or secure-erasure guarantee. Every committed fixture
uses synthetic values and an explicitly supplied deterministic RNG. Runtime
calls without that RNG obtain uniform scalars from `secrets.randbelow`.

## Native group and fixed generators

The prime-order group has order

    L = 2^252 + 27742317777372353535851937790883648493.

Its encoded identity is 32 zero bytes. The fixed base generator G comes from
libsodium's `crypto_scalarmult_ristretto255_base` API. The other generator is

    H = RistrettoFromHash(SHA-512("ramzk02/Pedersen/H/v1")).

The implementation never derives H as a publicly known scalar multiple of G.
Binding assumes no party knows the discrete logarithm relating these points.
Hash derivation supplies a reproducible generator without a secret setup file.

The code validates canonical 32-byte Ristretto encodings before group work.
It explicitly handles zero scalars and the identity because native scalar
multiplication reports an error when its output is the identity. Zero remains
a valid uniform verifier challenge; its probability is included in the Sigma
protocol's knowledge error.

The actual native group arithmetic comes from libsodium. Python contains no
elliptic-curve addition formulas, point decompression or subgroup arithmetic.

## Pedersen commitments

Write group operations additively. A commitment to x with blinding r is

    C(x,r) = xG + rH.

The blinding is uniform in F_L, giving perfect hiding. Computational binding
follows from the assumed difficulty of finding the discrete-log relation
between G and H: two different openings reveal that relation.

Negative integer values are represented modulo L inside group operations.
Range proofs select a specific signed integer representative. The outer
application must separately ensure that its integer residual cannot wrap
around the scalar field.

## Committed multiplication

The public points are Ca, Cb and Cz. A witness consists of openings

    Ca = aG + raH, Cb = bG + rbH, Cz = abG + rzH.

The prover samples d, s1 and s2 uniformly and sends

    T1 = dG + s1H,
    T2 = dCb + s2H.

After receiving challenge e, the prover responds

    u = d + ea,
    v = s1 + e*ra,
    w = s2 + e*(rz - a*rb),

with every scalar calculation modulo L. The verifier checks

    uG + vH = T1 + eCa,
    uCb + wH = T2 + eCz.

Completeness follows by substitution. Two accepting responses to distinct
challenges under the same first message extract a and ra from the first
equation and a correction t from the second, giving Cz=aCb+tH. An opening of
Cb, obtained elsewhere in the composed relation, turns this into a product
opening of Cz. Pedersen binding enforces consistency with other openings.

For special honest-verifier zero knowledge, fix e and sample u,v,w uniformly.
Set T1=uG+vH-eCa and T2=uCb+wH-eCz. The resulting transcript has exactly the
honest distribution conditioned on e. This simulator needs only public points.

## Linear relation

For public coefficients alpha_i and public target t, the verifier derives

    P = sum(alpha_i * C_i) - tG.

If the committed values satisfy the equation, P is a pure blinding multiple
of H. The prover uses a Schnorr proof of knowledge of r such that P=rH:
send T=kH and respond s=k+er. Verification checks sH=T+eP. A simulator samples
s uniformly and sets T=sH-eP. Two challenge responses extract r.

The application derives P from its own statement and coefficients. A
prover-supplied unchecked P would fail to bind the intended linear relation.

## Bit membership and signed ranges

For a bit commitment B, the prover establishes knowledge of an opening to
either zero or one. These are the Schnorr relations

    B = rH,     or     B-G = rH.

The OR composition splits the verifier challenge into c0+c1=e. The prover
simulates the branch whose witness it lacks and answers the other branch
using the actual bit and blinding. The verifier checks the split plus both
Schnorr equations. Two accepting transcripts with different e force at least
one branch challenge to differ, permitting extraction of that branch's opening.

For a signed b-bit value x, define y=x+2^(b-1), so 0<=y<2^b. The prover
commits to y's bits and enforces

    C(x,r) + 2^(b-1)G = sum(2^i * B_i).

All but the final bit blinding are sampled independently. The final blinding
is chosen to make their weighted sum equal r modulo L. Each bit receives its
OR proof. The parser accepts 1 through 64 bits and checks all list lengths.

The range simulator samples the first b-1 bit commitment points uniformly.
It derives the final point from the linkage equation, then simulates every
bit proof using the prescribed challenge. The bit commitments have the same
joint distribution as honest commitments conditioned on C, and the conditional
OR transcript distribution is exact. This supplies a simulator for the full
linked range transcript.

The top bit also gives a useful residue projection for a signed range with
shift B=2^(b-1). When p>B, the canonical residue is

    x mod p = x + p*(1-topbit).

Its commitment is Cx+pG-p*Ctop, with blinding rx-p*rtop modulo L. The backend
tests this identity at the signed 16-bit endpoints and across the sign boundary.
The outer compiler can derive this commitment from already checked bit proofs.

## API and transcript handling

The public group API includes `commit`, `add`, `sub`, `scale`,
`linear_combination`, `canonical_point` and `canonical_scalar`. The latter
rejects booleans, negative scalars and values at least L.

The protocol families have `*_first`, `*_respond` and `*_verify` functions.
First-message calls return a public dictionary and a private state object.
Responding consumes the private state once, reducing accidental nonce reuse.
Verification functions fail closed on malformed public dictionaries.

The multiplication entry point is

```python
first, state = mul_first(a, ra, Cb, rb, rz, rng=None)
response = mul_respond(state, challenge)
accepted = mul_verify(Ca, Cb, Cz, first, challenge, response)
```

Signed ranges use

```python
first, state = range_first(value, blinding, bits, rng=None)
response = range_respond(state, challenge)
accepted = range_verify(C, bits, first, challenge, response)
```

`RangeState.bits` and `RangeState.blindings` are private prover data available
to a composed compiler. `first["bits"]` contains only the public bit commitment
points. `encode_public` rejects private state objects and uses an injective
tagged JSON representation for public types. Reported JSON sizes count those
actual encoded bytes.

`reset_counts()` and `counts()` expose process-local instrumentation of native
group operations and point-validation calls. They also count scalar samples.
The instrumentation assumes single-threaded use. `backend_info()` reports the
native version separately from deterministic receipts.

## Validation

Fourteen focused tests cover known native encodings, group identity handling,
signed commitment arithmetic, canonical parser rejection, special-soundness
extraction, every four-bit signed value, 16/64-bit endpoints, linked residue
projection, fixed-challenge simulators, public encoding and one-use state.
The extraction tests explicitly clone private state to model a rewind; ordinary
protocol calls reject a second response from the same state object.

The deterministic atomic receipt proves one product with two 16-bit ranges.
Its public tagged-JSON transcript occupies 21,615 bytes. That number includes
the commitments and the verifier challenge. It has no succinctness claim.
Every tested mutation and simulator behaves as specified.

## Primary documentation

- [libsodium Ristretto255 API](https://libsodium.gitbook.io/doc/advanced/point-arithmetic/ristretto): prime-order group, canonical encoding checks, hash-to-group, scalar multiplication and identity return behavior.
- [Ristretto group construction](https://ristretto.group/): mathematical group model and encoding.
- [RFC 9496](https://www.rfc-editor.org/rfc/rfc9496): Ristretto255 and Decaf448 group specifications.

The Sigma and Pedersen arguments above are written out for this implementation.
The construction's novelty has not been assessed. A complete application
security claim must include its statement construction, randomness schedule
and composition proof.
