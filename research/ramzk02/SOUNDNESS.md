# RAMZK-02: commitments, range linkage and verifier soundness

Date: 2026-12-11. These are ordinary mathematical arguments for the stated
interactive protocols. The implementation uses libsodium's Ristretto255
operations. No compiled Lean theorem or complete quantitative security reduction
is claimed by this note. The source ledger is [SOURCES.md](SOURCES.md).

## 1. Group and commitment assumptions

Write the prime-order group additively and denote its order by

    Q = 2^252 + 27742317777372353535851937790883648493.

The public points G and H are nonidentity generators. H is obtained by hashing
a fixed domain into Ristretto through libsodium's group map. Binding assumes
that computing log_G(H) is infeasible. Defining H as a known scalar multiple of
G would violate that assumption.

A commitment to x in F_Q with blinding rho is

    Com(x;rho) = x G + rho H.

For uniform rho, its distribution is uniform over the group, independently of
x. This gives perfect hiding. Two different openings of the same commitment
give the discrete logarithm relation between G and H, so binding is
computational. The group choice makes this a classical construction.

Encoded points and scalars require canonical parsing. Valid intermediate
expressions can equal the identity. The group wrapper must therefore preserve
the identity and handle the native API's rejection of a scalar-multiplication
result equal to that element. Its mathematical value is the identity.

## 2. Linear proof

Let Y be a public group element. The prover knows w such that Y=wH.
Choose a uniform nonce k, send T=kH, receive fresh uniform e in F_Q, and
return s=k+ew. The verifier checks

    sH = T + eY.

Two accepting responses for the same T and different challenges extract
w=(s-s')/(e-e'). For any prescribed e, a simulator samples s uniformly and
sets T=sH-eY. This has the exact distribution of the honest transcript
conditioned on e.

For commitments C_j, a claimed linear equation sum_j a_j*x_j=t has public
group element

    Y = sum_j a_j*C_j - tG.

The prover supplies a linear proof with witness sum_j a_j*rho_j. When the
committed openings are known and binding, this proves the value equation
modulo Q. Integer bounds below make the relevant equations exact over Z.

## 3. Multiplication proof

Let C_a=Com(a;rho_a), C_b=Com(b;rho_b), and C_z=Com(ab;rho_z).
Choose independent uniform d,s1,s2 and send

    T1 = dG + s1 H,
    T2 = d C_b + s2 H.

After a fresh challenge e, return

    u = d + ea,
    v = s1 + e*rho_a,
    w = s2 + e*(rho_z - a*rho_b).

The verifier checks

    uG + vH = T1 + e C_a,
    u C_b + wH = T2 + e C_z.

Substitution establishes completeness. From two accepting transcripts with
the same T1,T2 and distinct challenges, extract

    a = (u-u')/(e-e'),
    rho_a = (v-v')/(e-e'),
    correction = (w-w')/(e-e').

The extracted relation is C_z=a C_b+correction H. An opening of C_b to b
then gives an opening of C_z to ab. Other constraints and input range proofs
must link those openings to the same commitments; the product proof alone
does not extract b.

For a prescribed challenge e, sample u,v,w independently and uniformly and set

    T1 = uG + vH - e C_a,
    T2 = u C_b + wH - e C_z.

This simulator has the honest distribution conditioned on the public points
and e. Its existence explains why a prover must commit the first messages
before learning the verifier's challenge.

## 4. Bit proofs and signed ranges

For a bit commitment C, the prover knows an opening to either zero or one.
Define Y0=C and Y1=C-G. Each branch is a linear proof of knowledge of r
such that Y_b=rH.

The prover simulates one branch and proves the other. Their challenges obey
c0+c1=e in F_Q, and each branch verifies

    s_b H = T_b + c_b Y_b.

With two accepting transcripts for the same first messages and distinct global
challenges, at least one branch challenge changes. The linear extractor gives
an opening to that branch's bit. For a prescribed e, a simulator chooses
c0,s0,s1 uniformly, sets c1=e-c0 and derives both T values from the verifier
equations. The resulting distribution matches the honest OR proof.

To prove a signed b-bit value, let M=2^(b-1) and represent x+M in b binary
digits. Commit each digit B_i and enforce the exact public group equality

    C_x + M G = sum_i 2^i B_i.

Prove every B_i is a bit. The reconstructed integer lies in [0,2^b-1], so
the signed value lies in [-M,M-1]. The implementation's bit limits ensure
2^b<Q, giving a unique integer interpretation.

A simulator for the complete range proof first samples b-1 independent
uniform group elements B_i and derives the final B_{b-1} from the displayed
equality. Division by 2^(b-1) is valid modulo the odd prime Q. In a real proof,
the blindings of the first b-1 bits are uniform and the last blinding enforces
the same equality, so the commitment distribution agrees exactly. Simulate
the OR proof for each public B_i at the chosen challenge. This argument also
covers b=1, where the sole bit commitment is determined by C_x and the shift.

An unsigned range uses the same construction with shift zero. A canonical
residue 0<=v<p, with k=ceil(log2(p)), uses unsigned k-bit proofs for both v
and p-1-v. The latter commitment is derived as (p-1)G-C_v. Allowing a prover
to replace that derived point would break the upper-bound link.

These are transcript privacy claims for honest uniform verifier challenges.
The Python driver is research code and supplies no side-channel analysis or
malicious-verifier zero-knowledge transformation.

## 5. Staging the composed protocol

The clean staged protocol fixes commitments to the private input matrices and
verifies their range proofs before drawing the matrix-check challenge:

1. Fix the application context, dimensions, input bit range, public C and
   commitments to every entry of private A and B.
2. Send all input-range first messages. The verifier samples a fresh e_range
   and checks the responses and bit-link equations.
3. After successful range verification, sample the Freivalds challenge vector
   or vectors. Their distribution is independent of the fixed bounded inputs.
4. Send all auxiliary commitments and arithmetic first messages, including
   any auxiliary range proofs. The verifier then samples fresh e_arith.
5. Verify the complete response against a relation reconstructed from public
   data. Omitted constraints and prover-selected relation descriptions are
   rejected by the surrounding protocol.

Each stage may use a common challenge for parallel AND composition, with
independent prover nonces. Reusing a first message across fresh challenges
permits witness extraction and must remain confined to deliberate tests.

The implemented verifier validates and deep-copies each received first message
before sampling its challenge. Its statement accessor also returns a copy.
These copies keep mutations through a caller's retained Python references from
changing a statement or first message after the challenge has been disclosed.

The proof concerns the A and B values in the session's public commitment set.
An application that selects its input commitments in advance can supply
`expected_input_digest` to bind the session to that set. The digest covers the
canonical commitment encoding, dimension and input bit range. Choosing an
application's intended inputs remains part of that application's statement.
Binding through this optional digest also assumes SHA-256 collision resistance.

Completing the original range stage before the random matrix check permits
the soundness analysis to establish bounded openings first. Computational
binding links all subsequent uses of those commitments. If the range stage
were postponed until after the matrix challenge, an additional adaptive
opening/extraction argument would be required.

### Full honest-verifier simulator

Fix the public context, C, dimensions, input range and prime schedule. The
simulator needs no A or B values and follows this procedure:

1. Preserve externally supplied input commitments. When the protocol itself
   creates these commitments, sample each independently and uniformly from the
   group. Sampling a uniform scalar times H supplies this distribution.
2. Sample e_range uniformly. For each input commitment, run the exact linked
   signed-range simulator at this prescribed challenge. Place the resulting
   first messages before e_range in the emitted transcript.
3. Draw every Freivalds vector from the specified field, independently and
   uniformly, after the simulated range stage. The direct protocol has no
   matrix-check vector.
4. Sample every fresh auxiliary commitment independently and uniformly from
   the group. For the large-field construction derive C_v from the original
   B commitments and the sampled r. For a canonical-residue range derive the
   complement as (p-1)G-C_v. Retain every other public algebraic dependency.
5. Sample e_arith uniformly. Simulate all multiplication and linear proofs
   at this prescribed challenge. Run the linked range simulator for every
   auxiliary range statement, including both shifted commitments that encode
   an unsigned canonical-residue range. Emit these first messages before
   e_arith, followed by their simulated responses.

This offline simulator may sample future honest-verifier coins before
constructing earlier messages. Those coins are independent of the messages
in a real execution, which is the honest-verifier condition used here.

For an honest prover, an independently uniform blinding makes every newly
created Pedersen commitment uniform, even after fixing its underlying value,
the earlier transcript and all challenge vectors. The simulator therefore
matches the joint distribution of fresh commitments. Publicly derived points
retain exactly the correlations imposed by their formulas. Within a linked
range proof, the simulator samples the same uniform affine slice of bit
commitments as the real prover. Conditional on those public commitments and
the prescribed challenge, each atomic simulator has the exact distribution
proved in Sections 2 through 4. Independent prover nonces give conditional
independence between atomic transcripts, including when they share a common
challenge. These facts establish equality of the complete public-transcript
distributions for every valid witness and public instance.

For input commitments supplied as part of an external statement, the same
argument is conditional on those fixed points. An anchored session's simulator
receives the actual public commitment set along with its digest. The claim
concerns the public instance after those points have been disclosed in the
initial message. Privacy means that the
transcript reveals no additional information about a witness beyond the
public statement, which includes C, the dimensions and declared ranges.
The synthetic test fixtures use public deterministic seeds for reproducibility;
private executions require fresh secret prover randomness and independent
honest-verifier randomness.

The API and its tests must enforce this event order. A saved conversation
containing a verifier challenge has no transferable proof-of-origin property.
Fiat-Shamir and a noninteractive proof format require their own specification.

## 6. Direct private integer matrix multiplication

For square n by n matrices, range proofs establish |A_ij|,|B_ij|<=M, with
the signed upper endpoint M-1. Let C be public and set

    H = n M^2 + max_ij |C_ij|.

Require H<Q. Commit all n^3 elementary products and use multiplication proofs.
For every output cell, prove that the sum of its n products equals C_ij
modulo Q. Binding and extraction link the products to the bounded inputs.
Each integer residual has magnitude at most H<Q, so a residual divisible by
Q must be zero. This proves AB=C over the integers under the stated
computational assumptions.

The direct construction has n^3 product proofs and n^2 linear proofs, in
addition to 2n^2 input range proofs. It supplies a reference cost for the
randomized constructions.

## 7. Committed Freivalds over the group-order field

After the input range stage, draw r uniformly from F_Q^n. Define v=Br over
F_Q. Its commitment can be derived without a fresh witness commitment:

    C_v[j] = sum_k r_k C_B[j,k].

The prover computes its opening from the original B values and blindings.
Commit n^2 products z_ij=A_ij*v_j and prove those products. For every row i,
prove the linear relation

    sum_j z_ij = sum_k C_ik*r_k  (mod Q).

For a false integer relation, H<Q ensures D=AB-C is nonzero over F_Q.
The kernel of D has Q^(n-rank(D)) vectors, giving exact acceptance
probability Q^(-rank(D))<=1/Q for the ideal randomized check. This
construction has n^2 product proofs and n linear proofs after the common
input range stage.

The randomness lives in the large group-order field. Its proof-component
costs differ from the small-prime scalar counts in RAMZK-01.

## 8. Hidden linkage for the small-prime CRT construction

Let p be one of the verifier's distinct small primes and let r in F_p^n be
its fresh random vector, interpreted canonically as integers. For every row j
of B, create witnesses v_j and qB_j satisfying

    sum_k B_jk*r_k - v_j - p*qB_j = 0,
    0 <= v_j < p.

The v commitments receive canonical-residue proofs. Let

    bq = 1 + bit_length(n M + 1),
    K = 2^(bq-1).

Prove each quotient lies in the signed bq-bit range [-K,K-1]. This range
contains all honest quotients with slack. The native compiler uses divmod on
the signed integer sum, preserving negative values.

Next commit products z_ij=A_ij*v_j and prove each multiplication. Compute the
public target t_i=(sum_k C_ik*r_k) mod p and create qA_i with

    sum_j z_ij - t_i - p*qA_i = 0.

The qA commitments receive the same signed quotient range proofs. The magnitude
of each integer linkage residual is bounded by

    n M (p-1) + (p-1) + p K.

The compiler requires this to be below Q. It also bounds the canonical residue
complement equation below Q. Therefore every proved zero equation modulo Q
holds exactly over the integers. The product witnesses need no separate range
proof: their integer values are determined by the bounded A and canonical v
openings, and computational binding connects those openings to their uses.

Reducing the two linkage equations modulo p yields A(Br)=Cr mod p. The
construction uses the original committed A and B at every shard, which gives
the cross-prime consistency required by the RAMZK-01 theorem. It avoids
creating a residue witness for each matrix entry.

For distinct primes with product P>H and independent challenge vectors, the
ideal worst-case false-acceptance bound remains Rmax/P for one round per
prime, where Rmax is the largest divisor of P at most H. The rank-one
attainment proof is in RAMZK-01/SOUNDNESS.md. The hidden wrapper adds commitment,
range and Sigma proof obligations to that arithmetic theorem.

The public compiler `plan_crt` uses only C, primes, challenge vectors and the
input bit range. It returns the complete fixed product/linear/range relation.
The verifier reconstructs it independently. `compile_crt` adds private witness
values and exact diagnostic residuals for the prover and public synthetic tests;
these witness dictionaries are excluded from a private transcript.

### Cost of the actual linkage architecture

With s prime shards and one challenge per shard, the construction needs

    s*n^2 multiplication proofs,
    2*s*n linear proofs,
    s*n canonical-residue ranges,
    2*s*n quotient ranges.

Input ranges are shared across shards. Counting one OR proof per committed bit,
the auxiliary range cost is

    sum_p n * (2*ceil(log2(p)) + 2*bq).

The complement commitment for a canonical residue is derived publicly, which
avoids a separate trusted commitment or linkage proof for that complement.
The experiment records proof-component counts and keeps native scalar-operation
counts as a separate unit. The group wrapper supplies measured transcript bytes
and group-operation costs when it executes this compiled relation.

## 9. Security accounting and remaining proof obligations

Each Sigma stage has special-soundness knowledge error 1/Q with a uniform
challenge in F_Q. Sharing a challenge across an AND composition preserves
that knowledge error: two accepting transcripts with distinct challenges
extract all constituent relations. Each OR proof supplies one bit opening
because at least one branch challenge differs. Thus the number of product,
linear and bit components does not multiply the ideal 1/Q stage term.

Condition on extracted bounded input openings, consistent openings in every
later use, and successful extraction of the arithmetic relations. The matrix
test then has the exact arithmetic error analyzed above. An idealized ledger
with two Sigma stages is:

| Construction | Ideal matrix-check error | Two-stage algebraic ledger |
|---|---:|---:|
| Direct multiplication | 0 | 2/Q |
| Large-field Freivalds | Q^(-rank(D)) <= 1/Q | <= 3/Q |
| One round per small prime | <= Rmax/P | <= Rmax/P + 2/Q |

The CRT matrix-check bound is sharp over residual matrices under the RAMZK-01
bound, as established by its rank-one construction. The table does not assert
that the entire composed ledger is attained.

Turning this ledger into a concrete bound for an arbitrary efficient
interactive prover requires a sequential knowledge-extraction reduction.
The input stage must yield bounded openings before the matrix challenge;
arithmetic extraction must then preserve those openings or produce a pair
that breaks Pedersen binding. Rewinding success and running-time losses
belong in that reduction. A claimed computational failure bound would
therefore need terms for binding and the quantified extraction losses in
addition to the displayed algebraic quantities. This note supplies the local
extractors and staging argument, without asserting a complete tight bound of
epsilon+2/Q against arbitrary computational provers. Ristretto's discrete-log
assumption sets the classical computational limit; the field size alone
does not provide Q-sized cryptographic security.

The package's mathematical claims include the exact atomic and composed
honest-verifier transcript simulators, the integer bounds, and the conditional
matrix-check errors. A tight quantitative
end-to-end extraction proof and a malicious-verifier privacy transformation
remain separate work. No Fiat-Shamir or post-quantum claim follows from these
interactive group experiments.
