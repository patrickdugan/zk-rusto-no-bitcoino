# RAMZK-02 results

Date: 2026-12-11.

The private ZetaProofs interaction executes against native Ristretto255 group
operations. All six honest fixtures verify across direct multiplication,
large-field Freivalds and eleven-prime CRT. For the 4 by 4 fixture, large-field
Freivalds sends 345,111 bytes of prover messages. The CRT wrapper sends
2,460,100 bytes because it must prove hidden integer linkage for its small
prime calculations.

RamFRI has an exact finite soundness certificate for its 52-symbol code. A
word at distance 43 violates one vertex test out of 26. That defect forces
the current tester to examine all vertices to reach the chosen error target
without replacement. The recorded authenticated schedule opens every symbol.

These results set the next priorities: improve the RamFRI local test and
retain the large-field construction as the private ZetaProofs reference.
The small-prime construction remains useful as an explicit measurement of
the cost of proving integer linkage.

## 1. Exact finite RamFRI soundness

The fixture uses the projective-plane incidence graph PG(2,3), 26 vertices
and 52 edges, with two local constraints at every vertex over F_257. The
global parity-check rank is 49 and the code has dimension 3. RAMZK-01
established the minimum distance 24 for this code.

For its uniform random vertex test, RAMZK-02 establishes the exact inequality

\[
\Pr[\text{reject }w]\geq \frac{2}{43}\,
\frac{\operatorname{dist}(w,\mathcal C)}{52}.
\]

The constant is attained. A supplied word has nearest-codeword distance 43
and fails only the test at vertex 3. Its relative distance is 43/52, about
82.69%, while a single query rejects it with probability 1/26.

This calculation covers the whole finite code. Removing one vertex's pair of
checks gives no new syndrome at 18 vertices. At the remaining eight vertices,
the relaxed kernel gains one dimension. Multiplication by a nonzero field
element, together with code translation, covers every nonzero coset of that
one-dimensional syndrome space. Their exact distances are:

| Vertex | 0 | 3 | 6 | 9 | 13 | 16 | 19 | 22 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Distance to the code | 42 | 43 | 42 | 40 | 42 | 43 | 42 | 40 |

An exact nearest-word algorithm enumerates intersections of independent
coordinate equations. At a maximum-agreement solution, the matched generator
columns span the message space; otherwise another independent coordinate can
be matched while retaining all previous agreements. This gives exhaustive
coverage without enumerating every message in F_257^3. Small-field tests
compare this algorithm with complete message enumeration.

Any other non-codeword fails at least two vertex tests. Pivot repair changes
at most rank(H)=49 coordinates, so these words have tester ratio at least
4/49. This exceeds 2/43 and completes the global finite certificate.

### Authentication consequence

With independent queries and replacement, the worst-case miss probability
is (25/26)^t. Exact integer arithmetic gives the minimum t=2,263 for a
target of 2^-128. Sampling without replacement requires
all 26 vertices; after 25 distinct vertices the worst-case miss probability
remains 1/26.

The recorded seeded schedule hits every vertex. Coalescing repeated requests
opens all 52 edge symbols. The native Merkle verifier processes 832 payload
bytes, 106 SHA-256 calls and 267 compression blocks. It accepts the honest
codeword and rejects the supplied far word. Hash-binding error remains an
additional cryptographic term.

The general-family question remains open. This result certifies the q=3
fixture and supplies a concrete obstruction to the present local tester.
The receipt's decision is
`REDESIGN_LOCAL_TESTER_BEFORE_SUCCINCT_PROTOCOL_INTEGRATION`.

## 2. Private ZetaProofs interaction

The prover holds signed integer matrices A and B. The public output is C.
The statement includes dimensions and input ranges, and the interaction fixes
Pedersen commitments to every entry of A and B before sampling the randomized
matrix-check vectors. An optional externally authenticated commitment digest
binds the session to a previously chosen input set.

All modes first prove the signed input ranges. The verifier samples the first
Sigma challenge after receiving the complete range first messages. Once those
responses verify, it samples the Freivalds vectors. The prover then sends all
auxiliary commitments and arithmetic first messages, followed by responses to
a second fresh Sigma challenge.

The verifier reconstructs the complete constraint list from its own statement.
It copies each received first message before selecting a challenge, checks
canonical encodings and exact component counts, and enforces the interaction's
state transitions. Prover nonce states permit a single response.

The native group implementation comes from libsodium. The protocol uses
Pedersen commitments, Schnorr linear proofs, committed multiplication proofs
and OR proofs for range bits. Their equations and simulators are given in
[SOUNDNESS.md](SOUNDNESS.md), with primary references in [SOURCES.md](SOURCES.md).

### Large-field relation

Let L be the Ristretto scalar-field order. After the input range stage, sample
r uniformly from F_L^n. The verifier derives each commitment to v=Br using
the homomorphic combination

\[
\mathsf{Com}(v_j)=\sum_k r_k\,\mathsf{Com}(B_{jk}).
\]

The prover supplies n^2 committed products A_ij v_j and n linear row proofs
that establish A(Br)=Cr modulo L. The public bound
H=n M^2+max|C_ij|<L, where M=2^(b-1), ensures a false integer product remains
false over F_L. For fixed bounded openings, the ideal Freivalds error is
L^(-rank(AB-C)), at most 1/L.

### CRT linkage

For each small prime p, the verifier samples its own fresh vector r in F_p^n.
The prover commits canonical residues v and bounded quotients qB, proving

\[
\sum_k B_{jk}r_k-v_j-pq^B_j=0,\qquad 0\leq v_j<p.
\]

Products z_ij=A_ij v_j and bounded qA witnesses then establish

\[
\sum_j z_{ij}-p q^A_i=\left(\sum_k C_{ik}r_k\right)\bmod p.
\]

Each shard reuses the original input commitments. Canonical residue proofs
bound both v and p-1-v, deriving the complement commitment publicly. Signed
quotient proofs and explicit residual bounds prevent arithmetic from wrapping
modulo L. The independent integer audit checks 43,470 small endpoint cases
and the compiler's largest supported parameter endpoints.

## 3. Measured privacy cost

Both sizes below use the same private input matrices across the three modes,
with 16-bit signed inputs and eleven small primes for CRT. Matching input
commitment digests confirm the common input fixture. Counts include input
ranges and all hidden intermediate linkage.

| Dimension | Mode | Product proofs | Bit OR proofs | Prover message bytes | Full interaction bytes |
|---|---|---:|---:|---:|---:|
| 2 | Direct | 8 | 128 | 89,577 | 90,045 |
| 2 | Large-field Freivalds | 4 | 128 | 86,943 | 87,594 |
| 2 | Eleven-prime CRT | 44 | 1,624 | 1,093,822 | 1,094,753 |
| 4 | Direct | 64 | 512 | 374,284 | 374,752 |
| 4 | Large-field Freivalds | 16 | 512 | 345,111 | 345,936 |
| 4 | Eleven-prime CRT | 176 | 3,592 | 2,460,100 | 2,461,383 |

Bytes count the implemented injective tagged-JSON encoding, including names
and schema tags. Binary compression, aggregate range proofs and batched
verification would change these values. Full interaction bytes also include
verifier challenges; these encodings contain public transcript data only.
The saved receipts retain hashes and counts rather than the full transcripts.

For n=4, the CRT prover sends about 7.13 times the large-field volume. Its
3,080 additional bit proofs establish hidden canonical residues and bounded
quotients. Every commitment still uses the Ristretto group, so the small
prime witness arithmetic does not reduce the group size.

| n=4 native operation count | Direct | Large-field | CRT |
|---|---:|---:|---:|
| Prover scalar multiplications, fixed and variable base | 3,534 | 3,250 | 23,020 |
| Verifier scalar multiplications, fixed and variable base | 3,088 | 2,732 | 20,192 |
| Verifier point-validation calls | 11,632 | 10,428 | 76,128 |

These are calls executed through the native library. The receipt separately
lists group additions, subtractions and scalar sampling. The experiment makes
no inference about Bitcoin Script cost from native group-operation counts.

The component planner also evaluates n=128 with signed 16-bit inputs. This
size exceeds the native wrapper's n<=4 execution cap and is a formula ledger:

| Component at n=128 | Direct | Large-field | Eleven-prime CRT |
|---|---:|---:|---:|
| Product proofs | 2,097,152 | 16,384 | 180,224 |
| Shared input bit proofs | 524,288 | 524,288 | 524,288 |
| Additional auxiliary bit proofs | 0 | 0 | 112,640 |
| Linear proofs | 16,384 | 128 | 2,816 |

This suggests that input range aggregation deserves attention even after
adopting the large-field matrix check. RAMZK-01's 33n^2 small-field arithmetic
count remains a description of its public arithmetic kernel. The private
protocol adds the commitment and linkage costs measured here.

## 4. Security interpretation

The written composition has an exact honest-verifier transcript simulator.
It preserves fixed public input commitments, samples fresh auxiliary
commitments uniformly, retains all homomorphic dependencies and simulates the
atomic proofs at prescribed honest verifier challenges. Fixed external
commitment anchors remain part of the public statement.

The conditional CRT matrix-check bounds for the recorded fixtures are about
2^-159.980833 for n=2 and 2^-143.981207 for n=4. Large-field Freivalds has
conditional error at most 1/L. These values quantify the randomized arithmetic
check after consistent bounded openings have been established.

Two Sigma stages contribute the idealized algebraic knowledge-error ledger
2/L. A computational end-to-end theorem also needs a quantitative sequential
extraction reduction and the Pedersen binding assumption. Discrete-log
hardness determines the classical security ceiling. The 252-bit scalar-field
size describes an arithmetic domain and challenge space.

The package leaves malicious-verifier ZK, Fiat-Shamir compilation and a
post-quantum private backend open. Python's private state handling has no
constant-time or erasure guarantee. Complete BitVM verifier execution and
recursive verification also remain open.

## 5. Verification and publication

The test suite checks native encodings and identity handling, special-soundness
extraction, simulator transcripts, exact finite-code distance and the integer
compiler. Stateful protocol cases exercise changed commitments, malformed
encodings, omitted constraints, altered statement contexts and transcript
replay. False matrix products are rejected in the seeded adversarial cases.
A separate zero-challenge test deliberately accepts a false direct relation,
recording the expected 1/L Sigma knowledge-error event.

The valid n=4 CRT case exposed an initial serializer limit: its 308 auxiliary
commitment entries exceeded a 256-key map cap. The implementation now permits
2,048 entries while retaining exact protocol schemas and bounded encoding
depth and node counts. The full fixture is included in deterministic replay.

The manifest hashes every new Python source and deterministic receipt. The
bundle includes the predecessor dependencies. CI runs the new suite on
Python 3.11 and 3.13, replays the frozen RAMZK-01 regression, and compares
receipts and archive contents. Local execution evidence is recorded in
[validation.json](validation.json). The BitVMArena companion pins this stage,
audits the cost and scope ledger, and replays its exact upstream revision.

The mathematical dependencies used here are finite-field arithmetic and
standard commitment protocols. Ramanujan and zeta geometry remain research
motivation. RamFRI and ZetaProofs name these experimental directions; a
separate literature and security review will determine their novelty.
