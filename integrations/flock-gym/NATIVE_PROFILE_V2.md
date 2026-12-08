# Native profile repair (PQGC-01B v2)

## Preserved failure

At sidecar commit b22e93775c4ee29c949f635249e8deef731f16f8:
- Root Rust CI: success, run 48034318097.
- Primitive replay: success, job 147367055753 (772 assertions).
- Native profiler: failure, job 147367056025, exit 101 (E0609).
- Original run: https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48034318594
- Failure artifact: https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48034318594/artifacts/16156665825
- GitHub-reported ZIP SHA256: 73220e28e99568b4e170b1669446877401ecef0276a0d15476291177ec590428.
- Rust 1.100.1 built flock-field, flock-transcript, flock-core, flock-prover. The upstream benchmark failed at `proof.pcs_open.ligerito.size_bytes()` because MergedOpenProof no longer has a ligerito field. No native profile results survived that run.
- Upstream bench also assumes SHA-256 Merkle/PoW, whereas this pinned setup defaults to BLAKE3. Its approximate transcript tally does not describe the current chained discipline.

## Replacement

Pinned source unchanged: succinctlabs/flock@d5050a6baaccec3270c0609dd74c9f8d75dd5f24.
The guarded instrument.py only adds counters and replaces the benchmark target; Cargo.lock and verifier decisions are preserved. Any anchor mismatch fails. No dependency added. Four matched deterministic arms use the same 256 compression tuples (synthetic BLAKE3 R1CS, not a settlement claim): Fast/tree, Fast/chain, Slim/tree, Slim/chain. No FLOCK_NO_GRIND bypass. Proof bundle encoded with the current R1csProofBundleLigerito, decoded, honestly verified, then wrong domain, changed commitment cap and trailing-byte negatives. Outputs retain proof bytes, counters, time, patch and hashes; mutations occur after snapshot.

The Merkle counters require every observed leaf/pair call to be covered by scalar BLAKE3 instrumentation, aborting on mismatch. Chain rows count actual scalar B3Chain compression invocations; the existing PoW counter includes fused chain rows, which are subtracted before adding standalone PoW. Tree rows are a circuit-schedule model: with n absorbed bytes let x=max(n-1,0), c=floor(x/1024), committed=floor(x/64)+c-popcount(c). Finalizing costs 1+popcount(c)+max(ceil(out/64)-1,0) (32-byte digest costs one finalization). The patch instruments updates/finalizations globally, including independent transcript forks. It tests the one-shot accounting identity for 8193 input sizes. This is not a measurement of physical SIMD compressions. Chained transcripts are exploratory, require security review and matched parameter accounting before adoption.

Hash proxy uses 10,298 AND per compression; includes Merkle leaves/pairs, modeled tree or counted chain, standalone BLAKE3 PoW. Does not include digest checks, query selection, routing or serialization. Arithmetic proxy charges 2,187 AND per observed base multiplication (including unreduced calls and inversion internals), even when the operands are fixed or equal. Some lower-level arithmetic can bypass counters. Neither proxy is a rigorous upper or lower bound on a complete synthesized verifier; do not add them and call it complete gate count. Constant specialization, exact low-level arithmetic tracing, and public relation binding are subsequent gates. No claim of PQ soundness or production readiness.

CI runs once per branch push rather than duplicating native work on push and PR events. Existing workflow run receipts are retained. Local Rust absent; native results pending exact-head CI.
