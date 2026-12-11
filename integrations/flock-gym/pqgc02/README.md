# PQGC-02 compression tournament

Frozen V48 archive 0af4c49a9205747814c8684912e68bbb2856e9cb, measured producer 8cf5c2d17bdf682cdc9b2eed3d5a4bcb3be8f131; hosted verifier CI 48593436313 passed 10/10 jobs, V48 assessor 48727556382 passed 26 tests. Incumbent: 66,017,140 ANDs and 1,056,274,240 emitted bytes per full session. No new entrant has been measured.

Read AGENTS.md, ../neon-complete/NEON_COMPLETE.md, NEON_GOAL.md, CONTRACT.md and tournament.json. Use Linux/WSL2, Node 22, Python 3.11+, Rust 1.100.1. Four CPU threads, 8 GiB RAM, 24 GiB free disk, external scratch. Six-hour invocation budget.

```bash
d=integrations/flock-gym/pqgc02
node "$d/tournament.mjs" audit
node "$d/tournament.mjs" selftest
node "$d/tournament.mjs" frontier
node "$d/tournament.mjs" plan
node "$d/tournament.mjs" screen "$d/replacements.example.json"
python3 "$d/verify_bundle.py"
```

Round 0: reproduce .github/workflows/pqgc01b-neon-complete.yml at the measured producer in a disposable checkout. Register matched workload, public/secret partition, soundness target and fresh baseline measurements. Historical case lock fixes 12 canonical proof input hashes and ten predicate values.

Round 1: run F1-F5 screens, 30 min each for hypotheses and up to 1 hour per component pilot. P1-P5 and S1 qualify separately. Keep failures and exact costs; no promotion from component or accounting-only estimates. Round 2: advance two best exact candidates and best feasible alternative per independently audited cohort. Full circuit execution, every locked case, distinct actual garbling sessions. F6 combines compatible wins and recompiles. Round 3: freeze code commits, then independently generate at least 4 fresh honest and 4 fresh rejecting cases; use the same reveal lock within each cohort. Exact entrants retain 12 historical cases. Replay all cases. Freeze again before any changed candidate enters confirmation. Round 4: review actual receipts, official CI, soundness assumptions and scope, then award milestones. CPU first; optional GPU proving is a separate measured resource column.

```bash
node "$d/tournament.mjs" assess LOCK.json RESULT.json EVIDENCE_ROOT
node "$d/tournament.mjs" leaderboard LOCK.json RESULT_A.json ROOT_A LOCK.json RESULT_B.json ROOT_B
```

Ranks are provisional, grouped by exact cohort lock hash, track and phase. The assessor checks reported fields and hashes, not actual execution authenticity or proof security. Independent replay and review are required. Do not rank incomparable proof statements or security targets together. Core ciphertext thresholds (decimal 1 GB, 500 MB, 100 MB) differ from deployment transport totals. The baseline excludes label acquisition. Keep that explicit.
