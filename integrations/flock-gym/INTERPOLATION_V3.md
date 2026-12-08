# PQGC-01B v3: inversion-free additive-subspace interpolation

## Evidence from v2

Exact head ee03965b93c7b331347083570fe8f3646b898ca9; hosted Rust CI and native profiling passed. See native_v2_receipt.json, archived from run 48036797876 job 147375526269. Native log rows are preserved; the ZIP digest is GitHub-reported and the ZIP has not been independently rehashed. All four synthetic m22 arms passed honest verification and three rejection checks. Slim/chain had 172316 proof bundle bytes, 18 ms verify (single run), 3409 hash compression proxy, 267529 counted F128 products including 425 inversions, 159154 products outside inversions. Raw reference cost proxy 9.92306888 GB at 16 bytes/non-free gate; 6.14568248 GB if each inversion is replaced by one witnessed reciprocal multiplication (excludes zero/equality checks and witness transport). Neither is complete garbling size or a rigorous bound. Native count does not identify constants, squarings or uninstrumented kernels. No claim against matched WHIR; no PQ qualification.

## Mathematical identity

Fix the embedded F2 basis b_j = PHI_8_TABLE[2^j]. Let V_j span the first j basis vectors, and Z_j(X) = product_{v in V_j}(X+v). Z_0(X)=X and Z_{j+1}(X)=Z_j(X)^2+Z_j(b_j) Z_j(X). Induction gives a linearized polynomial, so the normalized map T_j(x)=Z_j(x)/Z_j(b_j) is GF(2)-linear. Each denominator is nonzero because b_j is outside V_j. A coset a+V_{j+1} splits into a+V_j and a+b_j+V_j. For their degree <2^j interpolants P0 and P1, the degree <2^(j+1) expression
P(X)=P0(X)+T_j(X+a)(P0(X)+P1(X))
takes exactly the prescribed values at every node of the union: T_j is zero on the lower coset and one on the upper. Polynomial uniqueness proves exact equality with the ordinary interpolant, including all on-domain inputs. This identity is for the pinned additive domain and ordered basis; it does not rely on reciprocal witnesses or branch-based exclusion of exceptional challenges.

Bottom-up evaluation needs N-1 variable products for N=2^d values. If the lower half of a 2N-node domain has fixed zero values, pruning it gives N products. Top-down weights need N-2 products (N>=2), since parent weight w splits into hi=w*T and lo=w+hi, root weight one. For N=1 the count is zero. The T_j maps are fixed XOR networks: each has 128 fixed 128-bit columns. Free-XOR charges zero non-free gates for them, while actual XOR wire count and evaluation cost remain to be measured. Runtime implementation iterates set bits for the native diagnostic, not a fixed-topology Boolean netlist.

At k_skip=6: 62, 63, 64 variable multiplications respectively, or 135594, 137781, 139968 ANDs using the independently tested 2187-AND GF128 Karatsuba reference. Upstream source documents previous field-constraint counts of 194, 258, 450 for these routines (its own cost convention, not comparable synthesized gate counts). These local reductions alone cannot promise sub-GB total. Other F128 multiplications and Merkle hashing remain.

## Local reference

interpolation_probe.mjs: actual pinned phi8 basis (basis reconstruction matched 256 entries), independent polynomial prefix/suffix product comparison, linear-map checks, exact on-node weights, random evaluation and zero-half cases. 2008 assertions passed. Reference receipt is committed. Proof of identity above is mathematical reasoning, not a machine-checked formal proof.

## Hosted paired test

instrument.py applies the prior guarded profiling patch. instrument_v3.py applies four hooks only to the pinned zerocheck interpolation functions. The flag defaults false. Fixed linear maps are generated once outside verifier profiling. All baseline proofs are produced with the old implementation; the same decoded proof and commitment must pass baseline and recursive verification, and both R1csClaim and hash/transcript counts must agree. Native microchecks cover dimensions 0 through 7, every S and Lambda node and eight random challenge samples per dimension: 574 cases times four routines; check exact field product counts and no runtime inversions. Full verifier comparison uses the same four Fast/Slim x tree/chain cases as v2 and retains the three existing negatives on both arms. Native build/run pending; no local Rust toolchain. This diagnostic does not touch upstream, root crate or live funds.

Decision: prioritize exact interpolation algebra ahead of affine folding because the measured field-work proxy dominates. Next inspect the residual PIOP, matrix and PCS work by stage. Use registered m24 Fast/FastAffine configuration only for a separate matched study; do not fabricate affine configs at m22 or weaken soundness. Preserve original proof bytes and security parameters. Only advance to BitVM3 garbling after matched direct circuit accounting including fixed-XOR wiring, authentication, label security, statement binding and worst-case paths.
