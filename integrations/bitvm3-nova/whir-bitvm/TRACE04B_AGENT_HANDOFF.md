# TRACE-04B — autonomous agent handoff

Target: sound, instruction-authenticated Spartan-WHIR execution disputes for Lightninger.
Continue draft PR #37 (https://github.com/patrickdugan/zk-rusto-no-bitcoino/pull/37) on research/whir-trace04-soundness.
Starting code: ef72d94e37d5e88aca7f90fbb22f32e1f2224132.
Baseline TRACE-03: bc6128aeff0eae329293a861d2f4292a7c8d6f8b.
Prover: https://github.com/patrickdugan/SatsHedgeZero/tree/7d86c01b19476ebc270119ee6139a1630f2d9048/research/whir_batch_settlement
Keep legacy receipts immutable. Use distinct TRACE-04B receipts. No mainnet, live funds or production promotion.

## G0 — reproducible build (blocking)
Both hosted WHIR jobs at ef72d94 failed before compilation:
https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/47767896921
https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/47767903423
Cargo cannot create integrations/bitvm3-nova/whir-bitvm/Cargo.lock under --locked. Root Rust CI passed; this does not qualify WHIR.
In a clean checkout, inspect tracked lockfiles, ignore rules and pinned dependency revisions. Generate a reviewed lockfile (prefer existing known-good local lock if available and matches manifests); commit it, force-add only that lockfile if ignored. Record toolchain and dependency hashes; retain --locked in tests. Run:
  cd integrations/bitvm3-nova/whir-bitvm
  cargo generate-lockfile
  cargo test --release --locked -j 4 --test trace04_soundness -- --nocapture
  cargo test --release --locked -j 4 -- --test-threads=2
  python3 scripts/trace04_indexed_merkle_reference.py
Fix actual compiler/test errors; never interpret an unexecuted test as a pass. Archive initial failure and subsequent clean run. The new TRACE-04 reference adjudicator assumes independently authenticated operator assertion and independently replayed verifier; legacy isolated-step API intentionally fails closed.

## G1 — deterministic verifier ISA and program binding (highest priority)
Audit src/trace_vm.rs, trace_step_circuits.rs, spark_verifier.rs, codec.rs, bisection.rs, trace04.rs, and formal/WhirBitvmFormal/TraceBisection.lean.
Existing local transition validates a witness-selected operation. It does not establish that the prescribed verifier instruction was executed. Close the gap between the abstract deterministic-step theorem and the concrete implementation.

Design V2 program/state ABI, with canonical domain-separated program ID bound to exact relation, verifier profile, VK, proof framing, instruction semantics and initial/terminal rules. Authenticate instruction fetch at PC (fixed code Merkle root or equivalently pinned executable semantics). Fixed immediates, expected constants and routing derive from pinned program/VK. Dynamic addresses, loop counters, branch decisions, challenge operands, query indices and memory reads derive from committed state; a witness may supply openings only. Include explicit instruction PC distinct from execution step counter where required. No proof-generated trusted instruction schedule, no arbitrary native replay oracle in the final enforcement path, no host-supplied challenges. Exact bounds, canonical field words, checked arithmetic, authenticated memory and proof tape, sticky failure flag and terminal acceptance with exact consumption. Handle malformed/truncated proofs as deterministic rejection. Specify bounded rejection sampling and its completeness cost.

Start with a tiny fixed program including arithmetic, assertion, memory and halt. Implement pure native semantics and the corresponding BitVM3 local circuit (reuse six existing specialized circuits where sound). Then lower the full pinned SPARK verifier to those semantics or a constrained microcode. Cover all verifier operations, not just one witness per kind. Verify initial and final states against independently pinned proof, key and application statement. Test two independent valid executions and diverse malformed proofs at the same pinned profile.

Adversarial regression families: unprescribed opcode, incorrect immediate, skipped assertion, early halt, wrong expected constant, swapped routing, altered challenge, noncanonical field word, address/index alias, high bits, transcript buffer length, forged memory path, incorrect terminal length, proof tail and wrong program/VK/profile. Verify native/circuit parity for legitimate steps and rejected mutations. Use authorized operator evidence and malformed-challenger tests separately. Preserve previous failing predicates as historical fixtures, never use them as acceptance gates.

## G2 — dispute authentication
Use trace04.rs as a full-replay development oracle. Replace unauthenticated turns with explicit signed or consensus-authenticated envelopes for operator/challenger role, contract/session ID, outpoint/network, batch/shard, program/profile, committed root, interval, step index, round, nonce and deadlines. Authenticate both roots before equivocation slash. Replace public SHA256 'auth_mac' with genuine authorization or explicit Bitcoin-authenticated messages; deadlines originate from verified chain state, not user fields. Bind both endpoints and exact tree size; check initial and terminal opening and one-step interval. Ensure both parties' deadlines and replay registry are consistent and reorg-aware. Fail closed for unavailable evidence. Reject bogus challenger openings without granting a slash. Distinguish no-response timeout from forged response.

## G3 — actual Bitcoin dispute graph
Build a pre-funded synthetic regtest bond before challenge selection. Show full challenged execution path can bind program, session, original commitment, bisection choices, authenticated isolated transition, garbled input/output and spend. The prior OP_RETURN isolation anchor was separate from slashing; a mere anchor or preselected-step leaf is not this gate. Explain exact trust assumptions and setup/presigning feasibility on stock consensus. If the graph cannot enforce the requested semantics, document impossibility/remaining authorization dependency instead of labeling a demo end-to-end. Test wrong step/root/session after funding, honest operator vs malicious challenger, invalid proof vs honest challenger, equivocation, DA response/timeout, both turn timeouts, replay, reorg, fee exhaustion and unilateral recovery. Measure complete transaction graph and witness sizes. No live funds.

## G4 — formal refinement
Extend Lean 4.19 model with instruction authorization, deterministic transition refinement, bounds/canonicality, sticky reject, exact terminal conditions and authenticated evidence preconditions. Prove local step uniqueness for the modeled ISA and bisection under explicit assumptions; establish correspondence to implemented native/circuit rules or mark that correspondence outstanding. Zero sorry, audit axioms, keep 52 prior theorems. No claim that abstract theorems certify Rust or Bitcoin behavior without refinement evidence.

## G5 — performance and security (only after G1–G3)
Preserve matched 116-bit classical JohnsonBound r1_f6_4_p16. Prior r2 timeout and r6 OOM are measured negative results; do not rerun unnecessarily. Measure new authenticated transition gate/ciphertext counts, complete garbling setup, proof verification time, process-tree RSS, full dispute rounds and on-chain fees. Prior worst transition 2,345,161 non-free gates / 35.78 MiB at 16 B/gate is a reference, not a guarantee after hardening. Target <1 GiB per challenged transition without omitting checks.
Audit actual cut-and-choose security: f=1, one evaluated instance uniformly selected, permits elementary bad-instance survival 1/n; n=4/40/128 is not a cryptographic security claim. Quantify the real protocol, repeated/adaptive disputes and statistical parameters. Audit label length, related-label/free-XOR assumptions, hash collision/preimage bounds and Fiat-Shamir QROM; 256-bit labels alone do not prove PQ garbling. Bitcoin Taproot/ECC and external oracle/custody assumptions remain classical. Do not claim full PQ settlement.

## Execution and receipts
Use CPU only, 4 threads per experiment, 6 GiB aggregate runtime process-tree cap; separate build memory from runtime measurements. Use an overnight budget of up to 8 hours if available. Commit each coherent milestone, push to the existing research branch and update PR #37. Avoid parallel repo writers; keep MIT prover changes separate from GPL verifier. Preserve all test failures. No paid GPU/API, no mainnet.
Maintain TRACE04B_STATUS.json with commit/toolchain, gates, commands, proof/statement/program/key hashes, cases and negative results, time, peak RSS, gate counts, limitations and capability flags. Keep flags false until exact corresponding receipts pass: native_proof_verified, deterministic_program_bound, native_instruction_refinement, circuit_instruction_refinement, authenticated_dispute, full_bitcoin_bisection_enforced, garbled_transition_verified, formal_model_verified, formal_implementation_refinement, pq_security_qualified, production_ready. Final report must identify first failed gate and next concrete step if incomplete.

Overnight success: full real k=1 trace has independently authenticated instructions, malicious instruction mutations fail, native and circuit semantics agree, and the hosted locked regression passes. Stretch: the actual pre-funded regtest dispute graph enforces arbitrary authenticated isolated steps, with complete evidence and costs. Prioritize correctness over more proof throughput, recursion, and 256-bit-label work.
