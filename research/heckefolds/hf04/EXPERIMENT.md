# HF-04: circuit cost of the HF-03 query representations

## Question

Do the HF-03 structured queries retain a cost advantage after both query forms
are lowered into Boolean gates, with public constants and known zeros removed
under identical rules? How much of the resulting difference comes from the
arithmetic and how much comes from binding the descriptor to the transcript?

The registered comparison covers the same 27 family/shape combinations as HF-03:
Hecke, generic commuting, and generic noncommuting operators; dimensions 2, 8,
16; and transition counts 16, 128, 1024. Five bounded fixtures exercise the actual
streaming Boolean evaluator. They include a general second-order recurrence,
zero and unit temporal challenges, a Boolean point in the padded region, and
limbs near the Goldilocks modulus.

## Component relation

Each compiled circuit specializes one public statement: the operator matrices,
operator schedule, recurrence coefficients, initial states, and terminal state.
All rho, projection, boundary, and MLE-point extension limbs remain circuit
inputs. Their concrete fixture values never drive constant propagation. A
1600-bit retained TurboSHAKE absorbing state is another dynamic input. Its byte
cursor is a public compilation parameter.

The arithmetic circuit checks the canonical representation of all supplied
field limbs, constructs the active adjoints A_k^T a, derives the boundary claim,
and evaluates both linear forms at the supplied point. Encoding wires carry
canonical little-endian field elements into the exact HF-03 form descriptors and
the upstream WHIR Claims frame. The transcript component absorbs that frame and
returns the next 120 XOF bytes from a copy finalized with delimiter 0x1f.

This relation starts at supplied field challenges and a supplied retained
absorbing state. A complete verifier must establish their connection to the
public statement and commitment. It must also derive the MLE point, reduce the
120-byte challenge into three field limbs, check the WHIR proof, and check its
end of input. Those operations remain outside this component measurement.
Neither an executed fixture nor its SHA-256 receipt supplies a proof of the
underlying recurrence.

## Fairness rules

Both arms use the same canonical Goldilocks arithmetic and the same cubic
extension with u^3 = 2. Identical code constructs the active adjoints and the
boundary claim. Matrix entries and schedule values are public constants in both
arms. The compiler propagates zero, one, and identical-wire expressions in each
representation; dense padding and the mostly zero dense boundary vector receive
these reductions as well.

The result describes the implemented lowering schedules. It does not establish
a minimum circuit size. In particular, a compiler that recognizes the tensor
factorization of the dense formula can reproduce the structured schedule.

## Count and execution rules

Count nonfree Boolean gates separately from XOR and NOT gates. Record stages for
input canonicality, adjoints, boundary claim, form construction, residual MLE,
boundary MLE, Claims absorption, and fixture output comparisons. The primary
component comparison excludes the final fixture comparisons against known
answers. The executable test circuit includes them, which allows an exact
comparison between the template counter and the upstream evaluator's gate ledger.

Large circuits use memoized counts obtained by compiling specialized primitive
templates into actual gates. Tiny circuits run through the pinned upstream
streaming evaluator; their emitted gate counts must equal the template counts.
Report large counts as compiled component counts. Report actual execution only
for the bounded fixtures and primitive conformance cases that were executed.

Circuit ciphertext or network estimates require a separately stated encoding
and protocol. These gates alone do not measure complete settlement, dispute,
garbling setup, or proof size.

## Transcript boundary

HF-03's configured BLAKE3 hash serves the Merkle/PoW backend. The default
Spongefish transcript uses TurboSHAKE128: Keccak-p[1600,12], 168-byte rate, and
delimiter 0x1f. A squeeze finalizes a clone of the absorbing state. A later
nonempty absorb discards the reader and resumes the retained absorbing state.

With two forms and two cubic-field evaluations, Claims adds 80 bytes to the sum
of the two form encodings. The grid derives the incoming cursor from the exact
HF-03 public statement encoding: `(247 + J) mod 168`, where `J` is the compact
statement JSON byte length in its Rust struct field order. The 247 bytes include
initialization, instance framing, and one 32-byte commitment root in Standard mode.
The supplied retained state comes from a deterministic diagnostic prefix; its
cursor matches the HF-03 statement while its contents remain component inputs.
Small fixtures use cursors 0, 1, 47, and 167. Report the permutation-count range
over all 168 possible cursors alongside the protocol-matched cursor result.

## Independent checks

Python uses arbitrary-precision integer polynomial arithmetic to calculate both
forms, serialize their descriptors, and calculate the expected XOF output. The
integer Keccak reference is checked against RFC 9861 vectors and against
hashlib SHA3-256 with 24 rounds. The Rust conformance tests use pinned native
field/hash references and actual Boolean circuit execution.

The CLI must reject malformed canonical limbs, invalid cursor values, stale
expected MLEs, stale Claims digests, and stale squeeze outputs. These are parser
and oracle-harness checks. Full WHIR proof mutation tests remain in HF-02/HF-03.
