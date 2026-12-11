# RAMZK-02 source ledger

Checked 2026-12-11. Sources below are primary specifications, author material or
institutional copies of the original work. Protocol equations and compiler
bounds are derived explicitly in [SOUNDNESS.md](SOUNDNESS.md).

| Source | Use in this stage |
|---|---|
| [RFC 9496: The ristretto255 and decaf448 Groups](https://www.rfc-editor.org/rfc/rfc9496.html) | Prime-order group definition and canonical Ristretto representation. This is an informational RFC. |
| [libsodium: Ristretto](https://doc.libsodium.org/advanced/point-arithmetic/ristretto) | Official group-operation API, from-hash mapping, canonical validation and identity-result behavior. The API is available from libsodium 1.0.18. |
| [Pedersen, Non-Interactive and Information-Theoretic Secure Verifiable Secret Sharing](https://doi.org/10.1007/3-540-46766-1_9), [institutional full-text copy](https://www.cs.cornell.edu/courses/cs754/2001fa/129.PDF) | Original commitment construction. Section 3 and Theorem 3.1 establish perfect hiding and reduction of two distinct openings to a discrete logarithm. CRYPTO 1991 proceedings, published 1992. |
| [Orru and Yun, Sigma Proofs for Linear Relations, draft-irtf-cfrg-sigma-protocols-04](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-sigma-protocols-04) | Current author specification for linear Sigma relations, simulators, AND composition, parsing and security boundaries. This November 2026 document is a work in progress. The prototype does not claim conformance to its noninteractive ciphersuites. |
| [Ivan Damgard, On Sigma Protocols](https://www.cs.au.dk/~ivan/Sigma.pdf) | Author notes for special soundness, honest-verifier simulation and protocol composition. |
| [Cramer, Damgard and Schoenmakers, Proofs of Partial Knowledge and Simplified Design of Witness Hiding Protocols, CWI report CS-R9413](https://ir.cwi.nl/pub/5182/) | Original OR/partial-knowledge proof framework used for the bit proof. |
| [RAMZK-01 soundness note at commit 94be68d](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/94be68da3cd901d0ba77fb6eb2e71e4948e70c2c/research/ramzk01/SOUNDNESS.md) | Exact CRT residual theorem, sharp invisible-prime bound and its rank-one witness. |
| [FRI, original report](https://eccc.weizmann.ac.il/report/2017/134/) | The proximity-testing objective for the RamFRI arm. |
| [Good Locally Testable Codes](https://annals.math.princeton.edu/2026/203-2/p03) | Published construction with constant rate, distance and local-query count; a reference for the remaining general-family target. |

The official libsodium page reports an error code when scalar multiplication
produces the identity. A valid algebraic protocol can produce that result, so
the wrapper handles it explicitly. The library also provides canonical point
validation; the protocol retains application bounds on message sizes and scalar
encodings.

The Sigma draft describes exact simulation by choosing responses first and
deriving commitments. It separates interactive honest-verifier security from
Fiat-Shamir compilation and explains that elliptic-curve commitment binding
depends on discrete logarithms. Those boundaries match the stage's intended
scope.

The RamFRI finite experiments and the CRT compiler's quotient bounds are local
derivations recorded with their code. A theorem about a small tested code does
not establish constant asymptotic tester parameters. The precise finite
statement and its exhaustive coverage belong in the experiment receipt.

The RH and absolute-shtuka discussion remains motivation inherited from
RAMZK-01. This stage's security arguments use finite-field arithmetic and
standard commitment protocols. No result from the December statements-only
archive is assumed.
