# Neon goal: finish the fixed Flock verifier gym

Finish a measured direct garbled verifier for the registered Flock Slim/chained Boolean-256 relation, starting from the verified V44 matrix endpoint. Retain the V26 shared-top Merkle predicate and its documented scope. Deliver the complete predicate inventory and physically connected checks, then compare actual garbled decisions with the ordinary native verifier on the registered fixtures. Keep a reproducible checkpoint after each completed stage.

## Start from these pins

The supplied handoff identifies the gym commit on `research/pqgc01b-neon-finish`. Check out that exact commit and record it in your run receipt. Read the repository `AGENTS.md`, this directory's `README.md`, `BOUNDARIES.md`, `stages.json`, `EVIDENCE.md` and `../MATRIX_V44.md` before editing.

Create `research/pqgc01b-neon-complete` from the gym commit in a fresh worktree. Open or update a draft PR targeting `research/pqgc01b-flock`. Preserve any existing user work and keep the frozen baseline checkout separate from the development worktree.

| Reference | Exact revision or evidence |
|---|---|
| V44 archive | [97bab2b49563a3455ca7ad919513113b9af82653](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym) |
| V44 tested implementation | [a45e1a3a53c62438d121b313f01e2c07474dd26a](https://github.com/patrickdugan/zk-rusto-no-bitcoino/commit/a45e1a3a53c62438d121b313f01e2c07474dd26a) |
| Native Flock | [d5050a6baaccec3270c0609dd74c9f8d75dd5f24](https://github.com/succinctlabs/flock/tree/d5050a6baaccec3270c0609dd74c9f8d75dd5f24) |
| TRACE05B integration | [795666a6ab0912b876aad3ef35b7f9dc187574dc](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/795666a6ab0912b876aad3ef35b7f9dc187574dc/integrations/bitvm3-nova/whir-bitvm) |
| Garbler revision | `af374b4a5bb5a805ecaea749c61ff446986e8f10` |
| Baseline test status | [V44 hosted reproduction passed](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48486001473); [Rust CI passed 21 tests, formatting, Clippy and the transaction fixture](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48486001510) |

Run in Linux or WSL2 with Bash, Rust 1.100.1, Node 22 and Python 3.11 or newer. Begin with four CPU threads and a six-hour run budget. Plan for 8 GiB RAM and 24 GiB free disk. Keep generated netlists, captures, ciphertext and build targets in an absolute work directory outside the repository. A GPU extension requires an explicit measured reason after the CPU path is established.

## Reproduce the starting point

Set `PQGC_NEON_WORK` to your chosen absolute work directory, then run from the development worktree:

```bash
python3 integrations/flock-gym/neon/neon_gym.py check --require-tools
python3 integrations/flock-gym/neon/neon_gym.py plan --work-dir "$PQGC_NEON_WORK"
python3 integrations/flock-gym/neon/neon_gym.py bootstrap --work-dir "$PQGC_NEON_WORK"
python3 integrations/flock-gym/neon/neon_gym.py run --work-dir "$PQGC_NEON_WORK" --phase all --budget-seconds 21600 --resume
```

The strict preflight checks the runtime, and bootstrap creates the pinned disposable checkouts after requiring at least 12 GiB free disk. The baseline run reproduces the archived V44 workflow through native certification, independent oracles, physical gate execution and actual garbling. Resolve a baseline mismatch before interpreting a new intervention. Retain the failure receipt and its exact command when diagnosis exposes a blocker.

V44 has 165,952 external input bits and 66,123 output bits. Matrix equality is bit 65,993, and combined acceptance is bit 65,994. The AB claim occupies bits 49,481 through 51,784; the C claim occupies bits 51,785 through 54,088. Each claim contains 18 F128 words. All these outputs remain available when adding the next boundary.

The registered connected component emits 423,459,184 ciphertext bytes. Its full conditional component ledger is 1,074,101,168 bytes. Treat both figures with their recorded scope while deriving the complete verifier's measured cost. The source bundle has 35 members, 133,315 bytes and SHA-256 `3f8845d2158ddc8334afaa68b8dea12412ba5446d38cd083efaec7938a4b22da`.

## Complete the remaining boundaries

Use the source anchors and requirements in `BOUNDARIES.md` and `stages.json` to drive these stages. Preserve the `mixed-boolean-256` fixture, Slim profile, chained transcript, split F256 inner opening and the existing V39 target `gamma * q_eval`.

1. **`ring_switch`:** Capture the ordinary native ring-switch checks for both AB/C claims, including their actual proof observations, sampled challenges, outgoing claims and acceptance predicates. Implement an independent field reference and a bounded Boolean or word program. Bind its inputs to the retained V43/V44 wires and shared proof sources. Preserve V44 combined acceptance when adding the new conjunction.
2. **`merged_assist`:** Discharge the native merged-round and multipoint/assist endpoint checks, including the final equality between the running claim and `q_eval * v`. Audit every early return and every deferred assertion on the registered native route. Use the split inner opening for this profile and preserve all transcript forks, joins and observations.
3. **`full_composition`:** Join the remaining predicates with the retained V37 arithmetic and V38 Merkle checks in one verified input layout. Bind commitment parameters and the mixed statement, shared proof bytes, authenticated openings and sampled challenges. Establish exact proof consumption and rejection of malformed geometry or trailing data. Produce one final acceptance wire with a documented dependency on every required predicate.
4. **`measurement`:** Run complete native, independent, clear-circuit and actual-garbling comparisons. Run at least eight full-circuit garblings with distinct seeds. Report the exact full circuit, its emitted ciphertext, peak resident memory and label lifetime. Reconcile the measured total with the inherited ledger by replacing each component charge once. Keep the 100 MB design aspiration visible alongside the measured result.

Give every imported field a source ID and an alias assertion. Derive challenges from the registered transcript. Compute each endpoint from those wires, and register additional serialized proof fields with their exact native aliases, bounds and consumption rules.

Preserve the [V38 scope qualification](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym/MERKLE_BINDING_V38.md): shared-top acceptance implies each original cap equality. The reverse implication requires the absence of differing colliding preimages. Keep the honestly generated proof checks and the inherited toy-collision control in the completed report. Name this registered relation whenever reporting full composition.

## Evidence required at each stage

Register the stage's input and output layout before tuning its cost. Capture an honest proof and adversarial cases that reach the new predicate after earlier checks pass. Regrind affected transcript nonces when that is necessary to isolate the arithmetic check. Include boundary values and malformed parser cases appropriate to the native source.

Compare native intermediate values with an independently written oracle. Execute the physical gates on the same fixture bytes, then run the pinned garbler and both evaluators. Check authenticated output labels, native gate-index continuity, input commitments, ciphertext integrity and wire release. Keep the full operation count even when a tested field happens to be zero.

Use the gym's evidence contract to record each milestone and run:

```bash
python3 integrations/flock-gym/neon/neon_gym.py assess /absolute/path/evidence.json --evidence-root /absolute/path/results
```

Use the `pqgc01b-neon-evidence/v1` schema documented in `EVIDENCE.md`. The assessor returns `PARTIAL`, `BLOCKED` or `EVIDENCE_COMPLETE`; its exit code is zero for a valid assessment, including incomplete work. Inspect the verdict itself. Join the native, independent, physical and garbled channels through case IDs and hashes.

Resolve every required gate before marking its stage ready. The offline assessor checks internal consistency, so verify the committed source, replay the commands and fetch CI metadata from its official API before reporting completion. Whole-verifier completion requires all remaining stages and the complete source-derived predicate inventory to pass with the retained shared-top qualification.

Use native child circuits and streamed ciphertext handling to retain the V44 memory discipline. Preserve the pinned cryptographic implementation while extending the verifier. Keep the archived security-qualification flags until a separately supported review changes their scope.

## Checkpoint and publish

Commit shareable code, source maps, reports and deterministic reproduction bundles after each completed milestone or diagnosed negative result. Keep raw proof captures, private material, random seeds and active labels outside Git. Verify the remote commit and the complete bundle after every publication, then update the draft PR with the concrete behavior and test status.

At the six-hour boundary, save a resumable checkpoint with the next runnable command, the remaining failing gate and any resource limit encountered. Continue through routine implementation choices without asking for repeated confirmation. The final handoff must include a commit-pinned GitHub URI, exact native/physical/garbling test status, the final acceptance layout, measured resource totals and a source-backed list of any obligations still open.
