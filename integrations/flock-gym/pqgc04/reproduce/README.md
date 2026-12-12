# Rebuild the frozen F6 verifier

`f6_reproduce.py` reconstructs the compiler, native fixture capture and runner
inputs from the committed PQGC-02 sources. Its phases run one process at a time.
The generated circuit must retain expanded netlist SHA-256
`ec49545782dc56e12ff034da70475c7c476f5de6d46ef33c422c6aa4675e48fa`,
with `1,230,788,482` gates and `63,356,851` ANDs.

## Required checkouts

| Checkout | Repository | Commit |
| --- | --- | --- |
| `sidecar` | `patrickdugan/zk-rusto-no-bitcoino` | The PQGC-04 implementation branch; preparation reads frozen Git objects at `7b517378b0bb5632031796f0b957f57e54a5acc9` |
| `trace05b` | `patrickdugan/zk-rusto-no-bitcoino` | `795666a6ab0912b876aad3ef35b7f9dc187574dc` |
| `flock` | `succinctlabs/flock` | `d5050a6baaccec3270c0609dd74c9f8d75dd5f24` |

The [archived complete-verifier workflow](../../../../.github/workflows/pqgc01b-neon-complete.yml)
provides the upstream build sequence. The `trace05b` Cargo lock contains GSV revision
`af374b4a5bb5a805ecaea749c61ff446986e8f10`. The original complete-verifier
workflow pins Rust `1.100.1` and Node `22`; PQGC-04 uses those versions plus
Python `3.12`. The harness accepts checkouts installed by GitHub Actions and
does no network cloning itself.

## Commands

Run from the directory containing the three checkouts. Keep the work directory
private. The recipe sets an `077` umask for generated files.

```bash
recipe=sidecar/integrations/flock-gym/pqgc04/reproduce/f6_reproduce.py
python3 "$recipe" prepare --workspace "$PWD/f6-work" --repository "$PWD/sidecar"
python3 "$recipe" plan --workspace "$PWD/f6-work" --repository "$PWD/sidecar" \
  --trace-root "$PWD/trace05b" --flock-root "$PWD/flock"

for phase in programs netlists native fixtures; do
  python3 "$recipe" run --workspace "$PWD/f6-work" --repository "$PWD/sidecar" \
    --trace-root "$PWD/trace05b" --flock-root "$PWD/flock" --phase "$phase"
done

python3 sidecar/integrations/flock-gym/pqgc04/evaluator/prepare_split_runner.py \
  --output "$PWD/f6-work/pqgc04_split_garble.rs"
python3 "$recipe" run --workspace "$PWD/f6-work" --repository "$PWD/sidecar" \
  --trace-root "$PWD/trace05b" --flock-root "$PWD/flock" --phase runner \
  --runner-source "$PWD/f6-work/pqgc04_split_garble.rs" --runner-name pqgc04_split_garble
```

The parent workflow runs `run_fresh_sessions.py` with these artifacts:

| Artifact | Workspace path |
| --- | --- |
| F6 configuration | `configs/full-composition-config.json` |
| Native fixture cohort | `fixtures/full-composition-fixtures.json` |
| Split runner | `target-garbler/release/pqgc04_split_garble` |
| Public reconstruction receipts | `public/*.json` |

The optional `audit` phase runs the physical audit without garbling and checks
the frozen digest and geometry. Each full garbling invocation already performs
the physical audit before export, so the complete workflow can omit that extra
pass. Supply the same `--runner-name` when invoking `audit`.

## Reconstruction details

Preparation extracts the frozen gym through `git archive` and records every
source digest. The original compiler sources remain in `baseline/`.
`pqgc02_patch_sidecar.py f6` applies the archived F6 changes to the disposable
`compiler/` copy; each patch asserts its exact source anchor.

The archived AG, F2 and F5 entrants expect `../../` imports and files beneath
`./work`. The harness preserves their source bytes while recreating that
directory layout. The F6 matrix driver calls the archived `compileMatrixF2`
with its diagnostic-output switch enabled, which exports the 64 skip weights
required by F5's ring-switch forwarding.

The large physical subcircuits are compiled once for F6. A separate set of
small, original matrix, ring-switch and merged-assist programs feeds the
unmodified native reference replay. That replay consumes the external wire
maps in F6's full-composition plan. The maps retain the V48 input contract;
F6's extra weight forwarding stays inside its physical circuit. After replay,
the harness requires all 12 historical input/output digest pairs to match the
frozen F6 confirmation receipt. Fresh garbling uses new session randomness on
those reproduced proof fixtures.

## Runtime, disk and recovery

The recipe keeps hierarchical subcircuits and word programs. It does not
materialize the expanded `14,769,996,192`-byte F6 netlist. Build directories,
intermediate netlists and temporary ciphertext still require several gigabytes;
reserve at least 12 GiB of free disk for the complete workflow and monitor it
during compilation. This is an operating allowance, not a measured peak for
the new reconstruction.

The [local reconstruction receipt](../receipts/local-reconstruction.json)
records 92.779 seconds for program generation and 90.717 seconds for netlist
generation on this session's Linux host with Node `24.24.0`. Its 21 referenced
artifacts occupy `2,258,386,111` bytes. Every compiled component matched the
frozen F6 ledger. Native proof reproduction and the Rust expanded-digest audit
remain separate phases; the hosted workflow uses Node `22`.

The [original F6 report](../../pqgc02/results/TOURNAMENT_REPORT.md) reported approximately 1.68 GiB peak RSS and
median garble/evaluate times of 72.62/61.93 seconds on their registered machine.
Reconstruction adds native compilation and netlist generation. Hosted duration
is measured by the new phase receipts.

Completed steps record output hashes in `journal.json`. Repeated phases verify
those files before skipping work. A changed source, recipe or completed output
stops the run. A failed Flock instrumentation step leaves a dirty disposable
checkout; use a fresh checkout before trying that step again. Each subprocess
has a bounded private log, a configurable timeout and a process-group kill on
timeout. No private log or raw fixture is copied into `public/`.

Keep `native-capture/`, `fixtures/`, evaluator packets and ciphertext outside
Git. `public/` contains source digests, phase measurements and sanitized fixture
or physical-audit metadata. An uploaded reconstruction receipt alone establishes
neither a fresh garbling run nor settlement acceptance.
