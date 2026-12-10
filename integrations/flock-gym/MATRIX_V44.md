# V44: ordinary matrix check through bounded-memory garbling

V44 computes the ordinary `MatrixAssertion::check` right-hand side from the fixed public matrices and compares it with the target derived by V43. The connected component preserves every V43 output, then appends the matrix predicate and a combined acceptance bit. It adds zero external input bits.

The registered connected expansion has **820,816,745 gates**, including **26,466,199 AND gates**. At the pinned garbler's 16-byte record size, that gives **423,459,184 ciphertext bytes** per session. A canonical flat PQGCPB encoding would occupy **9,850,065,456 bytes**. The runner hashes every expanded gate without writing that flat file and uses native child circuits to reclaim temporary labels.

## Public geometry and native semantics

The upstream pin is `succinctlabs/flock@d5050a6baaccec3270c0609dd74c9f8d75dd5f24`. The registered full-count Phi8 instance has 16,384 rows and columns in each matrix, 256 compression blocks and one Boolean circuit type. Its A/B/C nonzero-entry counts are 27,251,212, 17,191,286 and 16,384. The constant pin sits in column 11,706.

For the captured geometry, write `l` for the low six row or column bits and `h` for the remaining eight. The ordinary check computes

\[
u_{l+64h}=\lambda_l(z_{skip})\operatorname{eq}(x_{inner})_h,
\]

\[
s_j=\alpha(A^T u)_j+(B^T u)_j+\beta[j=11706],
\]

\[
c_l=\sum_h\operatorname{eq}(rr)_h s_{l+64h},\qquad
RHS=\sum_l c_l z_{partial,l}.
\]

All arithmetic uses the pinned binary field and Phi8 basis. The check accepts exactly when `RHS == target`. The independent oracle builds the row tensor densely, applies literal reverse accumulation through the original forward matrix graph, and checks all 64 intermediate `c_l` values against ordinary native evaluation. Its route bypasses the balanced transpose and rank contraction used by the physical program.

### Packet and output layout

V43 supplies 93 field words at output bits 54,089 through 65,992. The ordinary native check reads 84 words from this packet.

| Packet words | Value | Native use |
|---|---|---|
| 0 | alpha | A coefficient |
| 1 | beta | Constant-pin coefficient |
| 2 | skip point | Phi8 row weights |
| 3–10 | row coordinates | Row tensor |
| 11–18 | reversed column coordinates | Column tensor |
| 19–82 | partial witness | Final contraction |
| 83–90 | pin-point metadata | Unused by ordinary check |
| 91 | pin-evaluation metadata | Unused by ordinary check |
| 92 | target | Equality predicate |

Each unused word has an independent one-bit invariance control. These fields remain available in the retained V43 outputs. The alternative `check_reported` route has different semantics; V44 follows the ordinary method.

| Connected output | Meaning |
|---|---|
| 0–65,992 | All V43 outputs unchanged |
| 0 | V43 transcript and zerocheck acceptance |
| 65,993 | Matrix equality |
| 65,994 | V43 acceptance AND matrix equality |
| 65,995–66,122 | Computed RHS, 128 bits |

Standalone input has 11,904 bits and output has 129 bits: equality at bit zero, followed by RHS. Connected input has 165,952 bits and output has 66,123 bits.

## Reproduced program and exact cost

The compact program contains 198,839 word operations and occupies 3,477,253 bytes. Its SHA-256 is `0f2206c6b6a86360848d158052c1ff1d53a9cd3d8d9bfa9c5599b972bc51ea01`. Public constants and linear maps are encoded in the program. Each field product expands through the unchanged 24,024-gate primitive with 675 ANDs.

| Component | Field multiplications |
|---|---:|
| Phi8 skip weights | 62 |
| Shared row tensor | 11,801 |
| Rank-256 contraction | 19,712 |
| Total | 31,575 |

The row tensor uses prefix mask 248 and expansion order `[1,2,0]`. Its costs are 30 prefix products, 1,472 initial products and 1,472/2,944/5,883 products at the remaining levels. The compiled program also contains 167,204 word XORs and six fixed linear maps comprising 18,461 bit XORs. Backward liveness pruning removes 2,735 unused word operations before expansion.

| Resource | Standalone matrix | Connected V43 plus matrix |
|---|---:|---:|
| Total gates | 779,978,756 | 820,816,745 |
| AND gates | 21,313,252 | 26,466,199 |
| Ciphertext bytes | 341,012,032 | 423,459,184 |
| Canonical flat encoding bytes | 9,359,745,612 | 9,850,065,456 |

The 128-bit equality costs 127 AND gates, while the acceptance conjunction adds one. The inherited component ledger already charged the 31,575 matrix products. Replacing that charge and adding the predicates therefore increases the full conditional ledger by 2,048 bytes to **1,074,101,168 bytes**. That ledger includes components outside the connected circuit measured here.

## Memory and garbling design

The runner uses `CircuitContext::with_named_child` from `garbled-snark-verifier@af374b4a5bb5a805ecaea749c61ff446986e8f10`, built through TRACE05B `795666a6ab0912b876aad3ef35b7f9dc187574dc`. Each multiplication and fixed linear map executes as a native child circuit. All children share one garbling session and one global gate index. Their intermediate wires are released through the library's credit system.

A wrapper records allocations, live slots and maximum credits while delegating every gate to the original native modes. It checks that all declared AND records are emitted and every label slot is released after output decoding. Ordinary evaluation and trace evaluation must reproduce the same active output labels. The physical audit separately executes the Boolean gates and hashes the complete canonical expanded circuit.

The runner authenticates every input and output wire, checks cached input paths against the original path builder, repeats the first session with the same seed, and rejects altered ciphertext, a truncated ciphertext, an extra byte, wrong bit/label/index proofs, a changed output commitment and input labels from another session. The recorded checks describe this measured configuration. Security qualification flags remain explicit in each receipt.

## Native and independent controls

Fresh native instrumentation leaves the ordinary matrix check in place. It certifies 32,768 forward rows, 32,768 balanced columns and 32,768 rank forms against the owning CSC matrices. Nine malformed or incorrect public plans fail certification.

The 21 captured matrix packets include an honest case, four one-bit rejection cases, six cases with targets recomputed by the ordinary native method, a zero partial witness and nine unused-word invariance cases. Native execution makes 27 checks and records 17 accepted packets and four rejected packets. The changed packets with recomputed targets establish standalone arithmetic behavior; the connected transcript binds the proof-derived target.

The independent controls reproduce 1,408 intermediate matrix words, all 21 native RHS values and decisions, 768 basis checks for fixed linear maps, every Phi8 node indicator, 25 public-plan/packet parser controls and 10 word-program parser controls. The generated program must reproduce byte for byte from the registered plans. A separate production-runner harness rejects 27 malformed or substituted inputs before execution. The independent forward-adjoint oracle also checks all four connected fixture packets, including the fresh challenge values from the regrinded round.

The connected four-case registration exercises these expected predicates:

| Fixture | V43 acceptance | Matrix equality | Combined acceptance |
|---|---:|---:|---:|
| Captured honest proof | 1 | 1 | 1 |
| Changed final C | 0 | 1 | 0 |
| Changed lincheck round, transcript regrinded | 1 | 0 | 0 |
| Changed partial witness, transcript regrinded | 1 | 0 | 0 |

The replay builder verifies captured transcript events, proof aliases and all derived lincheck words before constructing these fixtures. Raw captures, fixture values and ciphertext stay outside the repository and uploaded receipt artifacts.

## Local execution

All 21 standalone native packets passed the complete Boolean audit, covering 2,709 output bits. The connected audit checked 264,492 output bits across four fixtures. Both canonical streams matched their registered counts; standalone SHA-256 is `9ab1bf545eb8a34f8a77c4ad99f60768c75be081ca939c51fed914c1ff7b40c4`, and connected SHA-256 is `ff14b66736a474dd32c893af95383d798930bc375ceb0214d4b56fa100041007`.

Four actual garbling sessions passed for each arm. Each session passed ordinary evaluation and trace evaluation with authenticated output labels. The first session in each arm also passed seed replay and ciphertext corruption controls.

| Local measurement | Standalone matrix | Connected component |
|---|---:|---:|
| Median garbling | 45.161 s | 49.292 s |
| Median ordinary evaluation | 33.395 s | 38.517 s |
| Median trace evaluation | 36.210 s | 39.236 s |
| Peak process RSS | 531,517,440 B | 1,214,889,984 B |
| Maximum live label slots | 3,450,369 | 3,487,818 |
| Maximum observed wire credits | 5,954 | 5,984 |
| Live slots after output decoding | 0 | 0 |

Both arms ran concurrently on the local CPU host in separate processes. These timings include that shared-host setting. The 21-case clear audit ran separately, taking 15.58 seconds with 250,286,080 bytes peak RSS. Every registered AND emitted a ciphertext record. Gate totals describe the canonical circuit, whose complete Boolean execution is recorded by the physical audit.

`matrix_v44_local_receipt.json` records the joined comparison. It checks the native and independent semantics, every fixture hash, expanded circuit digests, emitted ciphertext counts, rejection outcomes and wire-lifetime assertions.

## Hosted reproduction

[Run 48486001473](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48486001473) passed at code commit `a45e1a3a53c62438d121b313f01e2c07474dd26a`. The worker reported four logical CPUs on an AMD EPYC 7763. Both garbling arms ran concurrently.

| Hosted measurement | Standalone matrix | Connected component |
|---|---:|---:|
| Median garbling | 34.699 s | 38.110 s |
| Median ordinary evaluation | 29.036 s | 31.906 s |
| Median trace evaluation | 30.336 s | 33.344 s |
| Peak process RSS | 532,959,232 B | 1,224,183,808 B |
| Maximum live label slots | 3,450,369 | 3,487,818 |
| Final live label slots | 0 | 0 |

Every native semantic result, fixture hash and canonical expanded-circuit digest matched the local registration. Independent verification rehashed the 69,156-byte Actions archive and all 50 files listed in its checksum manifest. Archive SHA-256 is `029cfe80db49b735906c85cb6e324e635e88726d67c9abd1506e8ef324d7c6ca`. The downloaded comparison agrees with the independently rerun comparison and the completed job log.

[Rust CI 48486001510](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48486001510) passed all 21 tests, formatting, Clippy with warnings denied and the transaction fixture at the same code commit. `native_v44_receipt.json` archives job results, complete garbling reports, native certification, physical audits, artifact verification and hashes of the tested execution sources. The final archive commit changes documentation and receipts while retaining those execution sources byte for byte.

## Reproduction and receipts

The workflow `.github/workflows/pqgc01b-flock.yml` captures the full reproduction order with Rust 1.100.1, locked dependencies and Node 22. `workflow_v43.yml` preserves the previous stage. V43's modular V37/V38 replay remains archived at its tested commit; V44 reruns the prefix, native matrix certification, connected references, every registered physical matrix case and both garbling arms.

The source overlay uses base commit `a09a448634503b5df3f1ecfd6f5e950b4a1bbc77`. `make_bundle_v44.py` creates and checks `sources_v44.zip`, including all source hashes and the complete list of members. Large generated programs and captures can be regenerated from those sources and the dependency pins.

The main receipts are `matrix_program_v44_receipt.json`, `matrix_controls_v44_receipt.json`, `native_v44_capture_receipt.json`, `native_v44_replay_receipt.json`, `matrix_physical_v44_receipt.json`, `matrix_garbling_v44_receipt.json`, `connected_matrix_v44_receipt.json` and `ledger_v44_receipt.json`. `compare_matrix_v44.py` joins the native evidence, fixture hashes, physical expansion and actual session records. Its comparison permits measured timing differences and the certificate hash that contains those timings; semantic data and source hashes must match.

## Remaining obligations

The connected matrix endpoint is the scope of V44. Ring-switch and merged/assist endpoint assertions remain separate obligations, along with composition of the remaining verifier components into a complete measured circuit. The full conditional ledger is 1,074.101 MB, while the connected component here has 423.459 MB of ciphertext. Full-verifier garbling remains unmeasured.

The pinned implementation uses AES-CCR and 16-byte labels. The receipts keep post-quantum security, malicious-garbling qualification, label acquisition, formal implementation refinement and production readiness outside the established result. The matrix optimization preserves the registered algebraic check and adds no Bitcoin settlement or application acceptance path.
