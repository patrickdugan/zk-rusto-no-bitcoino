# RAMZK-01 source audit

Checked: **2026-12-11**. This file records primary sources inspected while
designing the CPU feasibility study. A linked paper supplies its own theorem
under its stated hypotheses. The implementation and measurements in this
directory require separate validation.

## RamFRI

| Source | What it contributes | Scope for this study |
| --- | --- | --- |
| Ben-Sasson, Bentov, Horesh and Riabzev, [Fast Reed-Solomon Interactive Oracle Proofs of Proximity](https://eccc.weizmann.ac.il/report/2017/134/), revision 2, 2018 | A proximity-testing protocol with a specified code, verifier and soundness analysis | Establishes the target that a proposed replacement must meet |
| Dinur, Evra, Livne, Lubotzky and Mozes, [Good Locally Testable Codes](https://annals.math.princeton.edu/2026/203-2/p03), Annals of Mathematics 203 (2026), 511-553 | An explicit construction with constant rate, relative distance and query count | Its guarantee applies to its complete construction |
| The same authors, [Locally Testable Codes with constant rate, distance, and locality](https://arxiv.org/abs/2111.04808), 2021 preprint | Describes the left-right Cayley complex, with codewords on squares | Gives a future route beyond checks on an ordinary graph |
| Haboeck, [Brakedown's expander code](https://eprint.iacr.org/2023/769), 2023 | Concrete analysis of expansion, finite fields and encoding costs | Provides code-parameter comparison material |
| Xie, Zhang and Song, [Orion: Zero Knowledge Proof with Linear Prover Time](https://eprint.iacr.org/2022/1010), revision dated 2023-11-02 | Expander testing and code switching for a complete argument system | Its revision records separate repairs to expansion analysis, masking and composition |
| Li, Liu, Xing, Yao and Yuan, [More Efficient SNARKs via Quasi-Abelian Codes: Faster, Smaller, and Field-Agnostic](https://eprint.iacr.org/2026/939), 2026 | Concrete distance analysis and Walsh-Hadamard encoding for a Brakedown-style system | A relevant additional baseline for subsequent experiments |
| Athamnah, Harsha, Khanna, Putterman, Shankar and Sudan, [Expander Extraction and Local Testing of Interleaved Codes](https://arxiv.org/abs/2612.13557), submitted 2026-12-08 | Preserves robust local testability under interleaving, given high-distance and expansion hypotheses | A lead for batching after a base code and tester satisfy those hypotheses |

The projective-plane incidence identity and the binary cycle-code distance
used here are derived directly in [SOUNDNESS.md](SOUNDNESS.md). The gym checks
their finite instances with exact arithmetic. This construction uses finite
projective geometry and requires no statement about Ramanujan's tau function.

[WHIR: Reed-Solomon Proximity Testing with Super-Fast Verification](https://eprint.iacr.org/2024/1586)
is the intended mature proximity-testing baseline. Search retrieved its
abstract and security-parameter discussion during this audit. Direct opens of
the ePrint paper failed. RAMZK-01 does not claim an inspected WHIR implementation
or a benchmark at matched end-to-end security.

## ZetaProofs and the RH discussion

[Michael Rubinstein's Waterloo page](https://www.math.uwaterloo.ca/~mrubinst/alpoge_claude_grh/)
reports independent checking of the November 2026 Alpoge-Claude proof of RH
and GRH for Dirichlet L-functions. Its verification reports cover compilation,
axiom dependencies, kernel replay and independent kernels. This audit read
the reports; it did not rebuild that development.

The [Clay Mathematics Institute's December 4 update](https://www.claymath.org/year_type/2026/)
acknowledges the announcement and describes the continuing process of human
understanding and prize evaluation.

Rubinstein's [outline of the shortened proof](https://www.math.uwaterloo.ca/~mrubinst/alpoge_claude_grh/rh-outline.pdf)
describes a comparison between divisibility and archimedean size using the
product formula for a fixed completed Gram determinant. Its discussion also
identifies additional arithmetic hypotheses needed to obtain the lower
bound. The product formula alone supplies a comparison of size and
denominators.

The [guide to the December archive](https://www.math.uwaterloo.ca/~mrubinst/alpoge_41_statements/)
has a separate status: the forty-one files contain statements with omitted
proofs, represented by `sorry`. The candidate definition of absolute shtuki
has no file in that archive. The guide explicitly treats its companion
reconstruction as conjectural.

RAMZK-01's integer lifting theorem uses the elementary fact that a nonzero
multiple of a positive integer P has absolute value at least P. Its
correctness is independent of RH. The name ZetaProofs records the motivation
for investigating size against divisibility; it creates no dependency on the
RH formalization and establishes no novelty claim.

For the randomized matrix check, [Justin Thaler, Proofs, Arguments, and
Zero-Knowledge](https://people.cs.georgetown.edu/jthaler/ProofsArgsAndZK.pdf)
provides the public-verifier and polynomial-identity-testing background.
The exact uniform-vector kernel calculation, prime-shard composition and
bounded-residual theorem used by this gym are proved in
[SOUNDNESS.md](SOUNDNESS.md).

## Security composition

[Don, Fehr, Majenz and Schaffner, Security of the Fiat-Shamir Transformation
in the Quantum Random-Oracle Model](https://arxiv.org/abs/1902.07556)
studies the hypotheses and reductions needed for a quantum-secure transform.
Hashing a transcript requires a composition analysis before inheriting an
interactive soundness claim. This study supplies no such reduction for a new
argument system.

Orion's current ePrint revision is also directly relevant: it records a
masking error in an earlier zero-knowledge construction and a composition
step that needed a commit-and-prove SNARK. Those corrections motivate explicit
gates for witness privacy and commitment consistency here.

The source audit establishes context. The delivered artifacts support the
specific theorem statements and finite experiments documented in this
directory. Their security scope excludes a complete zero-knowledge argument,
knowledge extraction and an end-to-end post-quantum security claim.
