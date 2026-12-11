# Neon completion gym for Flock

This gym starts from the verified V44 matrix endpoint and prepares the remaining ring-switch, merged/assist and full-composition work for Neon. The entry point is [`NEON_GOAL.md`](NEON_GOAL.md). [`BOUNDARIES.md`](BOUNDARIES.md) maps the remaining predicates to pinned native source, and [`stages.json`](stages.json) records their completion requirements. [`EVIDENCE.md`](EVIDENCE.md) specifies the assessor input and verdicts.

The handoff branch is `research/pqgc01b-neon-finish`. Neon should create `research/pqgc01b-neon-complete` from the supplied gym commit and open a draft PR targeting `research/pqgc01b-flock`.

## Verified starting point

| Item | Registration |
|---|---|
| Archive | [97bab2b49563a3455ca7ad919513113b9af82653](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym) |
| Tested code | [a45e1a3a53c62438d121b313f01e2c07474dd26a](https://github.com/patrickdugan/zk-rusto-no-bitcoino/commit/a45e1a3a53c62438d121b313f01e2c07474dd26a) |
| Hosted baseline | [Run 48486001473 passed](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48486001473) |
| Root Rust CI | [Run 48486001510 passed](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48486001510), including 21 tests |
| Source bundle | [`sources_v44.zip`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/97bab2b49563a3455ca7ad919513113b9af82653/integrations/flock-gym/sources_v44.zip), 35 members, 133,315 bytes |
| Bundle SHA-256 | `3f8845d2158ddc8334afaa68b8dea12412ba5446d38cd083efaec7938a4b22da` |
| Registered profile | Fixed full-count Phi8, Slim/chained, 256 compression blocks |
| Connected V44 ciphertext | 423,459,184 bytes per session |
| Conditional full ledger | 1,074,101,168 bytes |

The [V44 report](../MATRIX_V44.md) describes the measured component and all eight hosted garbling sessions. Ring-switch and merged/assist endpoint checks remain open, and the complete verifier still needs physical composition and measurement. The gym handoff preserves this status. Neon begins with a fresh baseline replay before implementing a new stage.

## Runtime and working directories

Use Linux or WSL2 with Bash, Python 3.11 or newer, Node 22 and Rust 1.100.1. The recorded resource checks use the Unix `resource` module and `lscpu`. The baseline uses four CPU threads. Allow 8 GiB RAM and 24 GiB free disk for source checkouts, compiled targets, circuit construction and temporary ciphertext. The first run budget is 21,600 seconds.

Choose an absolute work directory outside every Git checkout and set `PQGC_NEON_WORK` to it. The runner creates these directories there:

| Directory | Purpose |
|---|---|
| `baseline-sidecar` | Frozen V44 source checkout |
| `flock` | Pinned disposable native checkout with capture instrumentation |
| `trace05b` | Pinned integration used to build the native garbler |
| `plans`, `netlists` | Generated public plans and circuit programs |
| `native-synthetic`, `fixtures` | Native captures and reproducible fixture bytes |
| `receipts` | Logs, exit codes, measurements and audit results |
| `target-native`, `target-garbler` | Rust build targets |

If Node 22 is available through a separate executable, pass its absolute path with `--node` to `check`, `plan` and `run`. The runner accepts `--threads` from one through eight, with four as the default.

The frozen checkouts keep the baseline reproducible as Neon adds new modules to its development worktree. A receipt's scope records whether it describes the V44 baseline or a new verifier stage.

## Commands

Run these from the checkout containing this gym:

```bash
python3 integrations/flock-gym/neon/neon_gym.py check --require-tools
python3 integrations/flock-gym/neon/neon_gym.py plan --work-dir "$PQGC_NEON_WORK"
python3 integrations/flock-gym/neon/neon_gym.py bootstrap --work-dir "$PQGC_NEON_WORK"
python3 integrations/flock-gym/neon/neon_gym.py run --work-dir "$PQGC_NEON_WORK" --phase all --budget-seconds 21600 --resume
```

`check` verifies the gym registration and archived baseline evidence while reporting the available runtime. Its default diagnostic mode may return `CHECK_PASS_TOOLS_MISSING`; `--require-tools` makes missing prerequisites a blocking exit. `plan` prints the commands for the chosen work directory. `bootstrap` creates the pinned work area after checking Git pins and at least 12 GiB free disk. The `run` command reproduces the baseline in bounded phases; `--resume` validates the recorded output hashes before continuing.

| Phase | Work |
|---|---|
| `plans` | Regenerate public matrix plans, the V43 prefix and the V44 word program |
| `native` | Run ordinary native verification and certify the public plans against the owning matrices |
| `oracle` | Reproduce independent matrix references and connected fixtures |
| `build` | Build the locked native garbler and exercise production parser controls |
| `physical` | Execute the full Boolean expansion across all 21 native matrix packets |
| `garble` | Run the standalone and connected four-fixture arms, including evaluator and ciphertext checks |
| `compare` | Join the native, physical and actual garbling evidence |
| `all` | Run the complete ordered baseline sequence |

The driver replays the V44 baseline and retains `full_verifier_complete: false`. The future stages in `stages.json` require implementation and their own evidence records.

`receipts/runtime.json` records the CPU, tool versions, thread count, source pins and Cargo lock hashes at baseline start. Each completed step retains its output hashes in `state.json`.

Run a selected phase with the same work directory and budget flags when diagnosing a mismatch. The driver records the commands and exits needed to resume after interruption. It runs the two garbling arms sequentially by default to bound CPU and memory use on a shared machine.

## Extending the verifier

Read `BOUNDARIES.md` before choosing the next endpoint. Preserve the Slim route and its split inner opening. The V44 output retains the two 18-word claims at bits 49,481 and 51,785; the combined acceptance flag is bit 65,994.

Neon should register each new stage before optimizing it, then collect native, independent-reference, physical and garbled evidence over the same fixtures. The `assess` command checks the evidence contract:

```bash
python3 integrations/flock-gym/neon/neon_gym.py assess /absolute/path/evidence.json --evidence-root /absolute/path/results
```

Every stage needs source anchors, defined acceptance predicates and a hash-bound reproduction record. A full-composition result must connect all predicates to the same statement, commitment parameters, transcript and proof bytes. Retain the [V38 shared-top qualification](../MERKLE_BINDING_V38.md): acceptance implies the original cap equalities, and the reverse implication requires the absence of differing colliding preimages. The measured ciphertext and resource totals belong to this completed registered relation.

The evidence schema is `pqgc01b-neon-evidence/v1`. Valid assessments exit zero and return `PARTIAL`, `BLOCKED` or `EVIDENCE_COMPLETE`; malformed or inconsistent evidence exits two. A zero process exit therefore requires reading the verdict before advancing. The assessor checks file hashes and agreement among the declared evidence channels. Replayed execution and official CI metadata provide the external verification for a completed handoff.

Keep raw proof captures and cryptographic session material in the external work area. Publish source, sanitized reports and reproducibility bundles to the research branch, with a commit-pinned URI and test status in each handoff. Useful negative results should include the exact failing command and the next bounded experiment.

## Handoff validation

[`validation.json`](validation.json) records the exact checks completed for this gym. Its workflow runs the adversarial unit tests, validates the frozen V44 archive, regenerates the public plans and verifies an unchanged resume checkpoint. A fresh full replay is Neon's first execution task.

Hosted validation passed at [7074c0e5b73a094d860f5fbc2ecd86a8cfd4c075](https://github.com/patrickdugan/zk-rusto-no-bitcoino/commit/7074c0e5b73a094d860f5fbc2ecd86a8cfd4c075). The [gym run](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48499720540) passed 23 unit tests and all 17 plan-phase steps, then resumed with identical checkpoint bytes. [Rust CI](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48499720542) passed 21 tests, formatting, Clippy and the transaction fixture. [`hosted-validation.zip`](hosted-validation.zip) preserves the downloaded artifact; its archive digest and all 13 declared inner file hashes were independently verified. The final archive keeps executable sources, stage contracts, tests and workflow identical to that tested commit.

[`neon-gym.zip`](neon-gym.zip) contains the gym sources, source contract, prompt and workflow as an overlay on the pinned V44 checkout. [`bundle.json`](bundle.json) records every member hash. Rebuild it with `python3 integrations/flock-gym/neon/make_bundle.py`, then verify it with the same command and `--check`.
