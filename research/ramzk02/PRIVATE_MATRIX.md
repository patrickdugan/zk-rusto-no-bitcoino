# RAMZK-02: executable private matrix proofs

Date: 2026-12-11.

`ramzk02/private_matrix.py` composes the native Ristretto255 commitment and
Sigma proofs into an interactive protocol for private integer matrices A and B
and public C. The completed implementation includes three independently
constructed verifier relations, signed input range proofs, transcript staging,
canonical residue checks, external commitment anchors and measured native
operations. The experiments use synthetic witnesses.

The construction has classical discrete-log binding and honest-verifier zero
knowledge. Its public challenge schedule is interactive. The analysis in
[SOUNDNESS.md](SOUNDNESS.md) explains the atomic extractors and the full honest
transcript simulator. This prototype supplies a mathematical argument and
executable controls; machine-checked security reductions, a Fiat–Shamir
transformation and a post-quantum backend remain outside its implemented scope.

## Executed comparison

All six runs below used signed 16-bit input entries. Within each dimension,
the three modes use identical A, B and C, identical input commitment blindings
and identical input commitment digests. Every honest run accepted.

| Dimension | Mode | Product proofs | Linear proofs | Input bit OR proofs | Auxiliary bit OR proofs | Prover tagged JSON bytes | Full tagged JSON bytes |
|---|---|---:|---:|---:|---:|---:|---:|
| 2 | direct | 8 | 4 | 128 | 0 | 89,577 | 90,045 |
| 2 | field | 4 | 2 | 128 | 0 | 86,943 | 87,594 |
| 2 | CRT | 44 | 44 | 128 | 1,496 | 1,093,822 | 1,094,753 |
| 4 | direct | 64 | 16 | 512 | 0 | 374,284 | 374,752 |
| 4 | field | 16 | 4 | 512 | 0 | 345,111 | 345,936 |
| 4 | CRT | 176 | 88 | 512 | 3,080 | 2,460,100 | 2,461,383 |

The bytes come from the actual generated proof messages, encoded by the
bounded, type-tagged JSON codec in `sigma.py`. They include per-bit OR
commitments and responses. Prover bytes cover the four prover messages; full
bytes also include the verifier's two scalar challenges and Freivalds vectors.
These figures characterize this straightforward encoding. They do not model
compressed binary proofs or an optimized range argument.

The field mode reduces the number of multiplication proofs while retaining
the same input range work. CRT requires 11 small-prime relations and proofs
that lift their residue equations back to integers. Those auxiliary checks
dominate this implementation's cost. For the n=4 fixture the verifier performs
3,088 native scalar multiplications in direct mode, 2,732 in field mode and
20,192 in CRT mode, counting base-point and arbitrary-point calls together.
Receipts retain those counters separately, alongside addition, subtraction
and point-validation counts. Fixture runtime is intentionally excluded from
the deterministic receipt.

The n=2 CRT algebraic error bound is approximately 2^-159.980833; n=4 gives
approximately 2^-143.981207. Field mode has algebraic error at most 1/L, where
L is the 252-bit Ristretto scalar-field order. Direct mode has no randomized
matrix-check error. These quantities describe the algebraic matrix check.
The group binding assumption and Sigma proof knowledge error also belong to
the security analysis. A 252-bit algebraic denominator does not establish
252-bit computational security.

## Public statement and the input anchor

`Verifier(C, mode, input_bits, primes, ...)` chooses the public relation. It
normalizes and copies C, dimension, signed bit width, mode, prime schedule,
requested algebraic bound and integer residual bound. It derives a context
digest from that complete statement. A property returns a copy of those
settings. Every received message carries the context digest.

The proof certifies the relation for committed A and B with entries in

    -2^(input_bits-1) <= A_ij, B_ij < 2^(input_bits-1).

Without an application anchor, these are the matrices committed at the start
of that session. An application that means particular previously committed
inputs supplies `expected_input_digest`. The digest binds the complete
canonical input commitment map, dimension and bit width. Its domain is
separate from the statement context, allowing fair comparisons of different
verification modes on the same commitments. Matching a digest is a data
binding check; the Sigma protocol supplies the proof equations.

`input_digest(...)` computes this value from public commitment points.
`Verifier.commitment_digest` exposes the accepted session anchor. Input
blindings may be supplied to `Prover` to reuse an existing commitment map,
provided the caller possesses the openings.

## Message order

The stateful API enforces the following sequence:

1. `Prover.input_first()` sends commitments to every A/B entry and every
   input signed-range first message. `Verifier.begin(...)` validates their
   exact schemas and canonical group encodings, freezes the message, and
   returns fresh uniform e_range in F_L.
2. `Prover.input_response(e_range)` consumes its input proof states.
   `Verifier.accept_ranges(...)` verifies every range. Only successful
   verification permits it to sample and return the mode's Freivalds vectors.
3. `Prover.arithmetic_first(vectors)` sends auxiliary commitments and all
   product, linear and auxiliary range first messages.
   `Verifier.arithmetic_challenge(...)` reconstructs the entire expected
   relation, checks and freezes the received data, and samples fresh e_arith.
4. `Prover.arithmetic_response(e_arith)` consumes its arithmetic states.
   `Verifier.finish(...)` validates every response and checks the reconstructed
   equations, then enters the accepted or rejected terminal state.

There is one common scalar challenge per proof phase. Individual product,
linear and bit protocols use independent prover randomness. The first range
phase establishes bounded openings before the Freivalds vectors are sampled.
Auxiliaries may depend on those vectors, and their first messages precede the
second scalar challenge.

The public APIs reject out-of-order calls and repeated responses. A malformed
message raises `ValueError` before consuming a challenge or verifying a
response. A well-formed proof with a failing equation returns rejection and
enters a terminal state. Callers can correct a malformed serialization while
the verifier remains at the same stage. They cannot receive additional
challenges for an accepted first message through this API.

## Relations implemented by each mode

### Direct

For each i,j,k, commit Z_ijk=A_ij B_jk and prove that product. For each i,k,
prove sum_j Z_ijk=C_ik through a linear Schnorr relation. All equations are
evaluated in F_L. The input range proofs and the public residual bound

    H = n * 2^(2*(input_bits-1)) + max_ik |C_ik| < L

ensure that equality modulo L lifts to equality over the integers. The
verifier constructs n³ products and n² linear rows independently of the
prover.

### Field

Sample one fresh vector r uniformly from F_L^n. Derive

    C_Vj = sum_k r_k C_Bjk

from the fixed input commitments. Its opening is V_j=sum_k r_k B_jk modulo L,
with blinding sum_k r_k rho_Bjk. This homomorphic step requires no additional
commitment sent by the prover. Prove n² products Z_ij=A_ij V_j and n linear
equations sum_j Z_ij=sum_k C_ik r_k modulo L.

If AB-C contains a nonzero integer entry, the same H<L bound makes its
reduction nonzero in F_L. Freivalds' argument then gives probability at most
1/L for the fixed false matrix to pass the random vector check.

### CRT

The default prime portfolio is the 11 distinct 16-bit primes specified in
`cost_plan.PRIMES_11`. Each shard receives an independent vector sampled
directly from F_p^n. Sampling uses `secrets.randbelow(p)` in ordinary execution;
reducing a random group scalar modulo p would not give the exact distribution
used by the bound.

For shard p, commit canonical V_j and signed quotients QB_j and QA_i, then
prove

    sum_k B_jk r_k - V_j - p QB_j = 0,
    Z_ij = A_ij V_j,
    sum_j Z_ij - p QA_i = (sum_k C_ik r_k) mod p.

`cost_plan.plan_crt` constructs the public constraints and all required
ranges. `compile_crt` computes private auxiliary values for the prover. The
verifier never consumes the prover's compiler output or a prover-supplied
constraint list. Exact expected names and lengths make omission of a shard,
quotient, product or range a schema error.

For k=ceil(log2(p)), the canonical range 0<=V<p is established with two signed
k-bit proof wrappers. Let shift=2^(k-1). The verifier derives the points

    C_V - shift G,
    (p-1-shift) G - C_V.

The first proves V is an unsigned k-bit integer. The second proves p-1-V is
also an unsigned k-bit integer, binding V to the tighter prime interval. Both
points are derived from the same V commitment. The code never accepts an
independently supplied complement commitment. Quotient ranges use the public
compiler's conservative signed widths and bounds.

The public compiler checks P=product(primes)>H and bounds every lifted linear
expression below L. The wrapper additionally requires the RAMZK-01 exact
finite-prime algebraic bound to meet the requested target, which defaults to
128 bits. The current n=2 and n=4 fixtures meet it.

## Randomness, parsing and storage

Ordinary constructors use OS-backed sampling. `fixture_rng` and
`fixture_seed` are explicit reproducibility hooks. Known fixture seeds expose
prover randomness and provide no deployment security. A response consumes its
private nonce state once; the unit tests clone states only where they model
rewinding or transcript replay deliberately.

Public shapes are checked before freezing a message. The verifier accepts
canonical 32-byte Ristretto encodings, including the identity, and canonical
scalars 0<=x<L. It rejects booleans in integer positions. The object codec
rejects private state objects and caps depth at 32, total visited nodes at
100,000 and dictionaries at 2,048 entries. Current protocol limits are
n<=4, input_bits<=16 and at most 11 primes. The largest supported CRT auxiliary
commitment map contains 308 entries.

The verifier copies each first message before generating the corresponding
challenge. A caller changing retained Python dictionaries afterward therefore
cannot change the commitment or proof first message checked later. The public
statement also stays fixed through the supported API.

`execute(...)` measures actual native calls in each party's phases. It encodes
the generated public transcript and returns its byte count and SHA-256 digest,
along with component counts and algebraic bounds. Raw transcripts, witnesses,
blindings and nonce states are absent from saved receipts. Hashes identify
reproducible transcripts and provide no substitute for proof verification.

## Validation

`tests/test_private_matrix.py` exercises completeness in every mode, false
public products, commitment and scalar mutations, missing constraints,
malformed canonical encodings, context changes, altered mode and prime
schedule, external input anchors, caller mutations after first-message
acceptance, stage order, one-use prover states and fresh-challenge replay.
It also runs the complete n=4, 11-prime case and checks a false canonical
residue opening at V=p through the derived complement commitment.

An explicit zero-challenge fixture accepts a false direct product when
e_arith=0. This documents the Sigma knowledge error at a predetermined
challenge. Uniform sampling over F_L includes zero with probability 1/L.
The fixture is separate from the rejection controls and does not assert
deterministic rejection for every possible verifier challenge.

`run_experiment()` executes six honest fixtures and a separate set of
adversarial controls. Receipt booleans report those executed controls.
The full unit suite covers additional parser boundaries and state-machine
cases. Atomic Sigma simulators and extraction tests live in `test_sigma.py`;
the independent integer-bound suite covers the CRT lifting bounds.

From the repository root:

```bash
PYTHONPATH=research/ramzk02 python -m unittest discover -s research/ramzk02/tests -v
python research/ramzk02/run.py
```

The proof code uses native libsodium group operations through the bounded
wrapper described in [SIGMA_BACKEND.md](SIGMA_BACKEND.md). Python handles
secret scalars and control flow, so this research implementation provides no
constant-time or secret-memory erasure guarantee. The source notes identify
the official group and protocol references in [SOURCES.md](SOURCES.md).
