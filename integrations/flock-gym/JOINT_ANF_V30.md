# PQGC-01B V30: joint linear synthesis for shared prefix ANF

## Verified V29 entry

Exact head 4e19f5caf1b4928e5a9fb05af807a60799572e35, run 48245400301: both hosted jobs passed. All 48 matched garbling trials and 98,304 authenticated output-bit checks passed. The complete logged receipts and comparison are archived in native_v29_garble_receipt.json. The artifact ZIP digest is GitHub-reported; the archive was not independently downloaded and rehashed.

| V29 arm | Actual ciphertext B | Median evaluation ns | Peak RSS B |
|---|---:|---:|---:|
| baseline | 750720 | 62856722 | 122830848 |
| shared | 483344 | 224575894 | 258473984 |
| anf | 483856 | 114886880 | 141324288 |

ANF is the preferred shared-prefix representation for the measured batch if table storage is the primary objective. It costs about 1.83x the independent evaluator time. The shared table arm is retained as historical evidence, with lower table bytes but substantially higher XOR and evaluation costs.

## Joint coefficient circuit

Keep all eleven shared challenge monomial products and the identical outer query selector. For the eight registered Slim L0 depth-six slots, the interval [2,6) has fifteen nonempty challenge monomials. Its eight Boolean ANF coefficients per slot are vectors of fifteen fixed F128 scalars. They act on both canonical coordinates of the same F256 monomial list. Derive the 64 coefficient vectors from the V28 native-verified columns, independently verifying each of those 99 columns using the subspace-product definition and exact field inverse. Verify the complete Boolean Möbius transform and its inverse. The first two query bits do not enter this interval because they lie in the corresponding subspace kernels.

Factor the 64 concatenated 1920-bit coefficient vectors over GF(2), preferring lower support vectors in deterministic order. Rank 57. Every coefficient vector has an exact XOR reconstruction certificate. Separately factor the same 64 vectors over GF(2^128), rank 15, and certify all 960 scalar entries by exact multiplication and XOR. The latter factorization has substantially fewer basis vectors, but the recombination requires dense fixed-field linear maps. We retain it as a costed negative control. An initial exploratory field-basis reference bookkeeping error was caught by exact reconstruction and corrected before the registered sweep; the registered field certificate passes.

Construct the 128-by-1920 fixed binary map for each coefficient vector by evaluating fixed GHASH multiplication on every input basis bit. Compare direct joint synthesis, binary-basis synthesis plus recombination, and full-field-basis synthesis plus recombination. In each joint synthesis, cache local block subset XORs, memoize exact unordered input-wire pairs, deduplicate complete equal rows, and balance the output reductions. No shared values are inferred from the contents of the proof or challenge. The gate order and sharing depend only on public matrices.

| Block width | Direct joint XORs | Binary basis + recombination XORs | Full-field basis + recombination XORs |
|---|---:|---:|---:|
| 6 | 501684 | 491289 | 656433 |
| 8 | 456860 | 447454 | 583422 |
| 10 | 476609 | 468157 | 607612 |
| 12 | 550346 | 541786 | 712749 |

Counts in the table are per coordinate. Select width 8 binary factorization: 444126 basis XORs plus 3328 recombination XORs. The same symbolic plan acts separately on the two canonical coordinate vectors, costing 894908 XORs total. Independently replay every emitted XOR's exact symbolic bitset, verify 7296 basis outputs and all 8192 recombined output masks, and test 1024 numerical field outputs (16 independent lanes x 64 coefficients). The certificate passed 462748 assertions. The depth bound of the selected linear maps including sequential recombination is 19; it is not the full prefix circuit depth.

## Exact connected expansion

Read the original V29 ANF macro program and V20 F256 Bristol program. Verify every original linear map's 128 masks against the independently derived corresponding coefficient vector, and verify its inputs are the correct monomial coordinate wires. Construct the two shared linear networks after the eleven existing full products. Replace each of the 128 original macro outputs by its reconstructed output wires. All other binary gates and output bindings are preserved. Charge all eleven 1443-AND F256 products, 14368 outer ANDs and 14344 outer XORs. No optimization is applied to the nonlinear circuit. Independently evaluate the full physical gate sequence on the sixteen V29 fixtures against the original subspace-product/tower reference; all 32768 output bits and 197958 composition assertions passed in the local JS isolate, including matching every original linear map.

| Circuit | AND | XOR | Total gates | Conditional ciphertext B |
|---|---:|---:|---:|---:|
| V28 independent | 46920 | 1956258 | 2003178 | 750720 |
| V29 ANF | 30241 | 2857906 | 2888147 | 483856 |
| V30 joint ANF | 30241 | 1756538 | 1786779 | 483856 |

Compared with V29 ANF, V30 removes 1,101,368 XORs (38.54%) and 38.13% of all gates, with identical AND count. The linear-map XOR budget falls 55.17%. The total gate count is 10.80% lower than the independent baseline, at the shared ANF table cost. This does not establish lower actual evaluation time, since wire access, caching and scheduling differ.

## Hosted experiment and scope

Regenerate the pinned V29 programs, including exact receipt diffs; replay the V30 symbolic certificate; expand the connected joint circuit into the existing bounded PQGCPB01 format (21,449,564 bytes). Diff the exact composition receipt. Preserve prior baseline and ANF expanded circuits and their exact historical SHA256 hashes. The redundant historical shared-table physical netlist is removed from this workflow's upload after reproduction to reduce artifact size; it remains reproducible and archived by V29.

Use the same locked TRACE05B/GSV backend, the original 16 deterministic field-reference fixtures and the original input-path and output-label authentication checks. Benchmark baseline, ANF and joint on the same runner. Require 48 distinct ciphertexts, exact size/count checks, 98,304 authenticated output bits, matched input/output digests against the V29 archive, parser, mutation, cross-session and seed-replay checks. No seeds or raw labels retained. Local full expansion and exact output comparisons passed. Filesystem replay, actual Rust compilation and measurement remain pending hosted CI.

The V29 conditional full-workload minimum remains 1,084,894,448 bytes for Slim/chain. V30 does not change that nonlinear accounting. It measures a representative prefix interval only; full-workload linear synthesis and selection among all interval modes remain outstanding. The 16-byte table convention is measured with AES-CCR, without PQ qualification. Complete residual composition, full Flock verifier synthesis, statement binding, setup/dispute overhead and malicious-garbling/PQ security remain open. No upstream writes, proof parameter changes or live funds.
