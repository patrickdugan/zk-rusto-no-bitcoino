# PQGC-02 Resumable Handoff

**Branch:** `research/pqgc02-neon-results`  
**Base / Registration Commit:** `7797463f65d4b34dee748ed8f95131fc21cd7442` (targeting `research/pqgc02-tournament`)  
**Frozen Candidate Code Commit ($C_{\text{freeze}}$):** `d878c63dbcb466d0f6d5885502a76219645554a6`  
**Confirmation Reveal Commit ($C_{\text{reveal}}$):** `a48293917f8080a776edd856e1327e01177a3be6`

---

## Completed Milestones

1. **Round 0 Baseline:** Reproduced V48 incumbent (`45904fc73ddd93adb426b6b3da04bdc657478f6d123e281a3c67178fbaa83425`, `1,290,617,878` gates, `66,017,140` ANDs, `1,056,274,240 B`), passed `tournament.mjs audit` (38/38 selftest) and `verify_bundle.py` (11/11 members untouched).
2. **Round 1 Mathematical Tournament (`F1`–`F6`):**
   - `F1`: Certified AG multipliers — GF($2^{128}$) `633` ANDs (`16,384/16,384` GHASH pairs) and GF($2^{256}$) `1,365` ANDs (`65,536/65,536` pairs); proved Weil explicit-formula barrier against the `563`-AND matrix-only Bronze target.
   - `F2`: Certified peeled split-$A'/B'$ matrix contraction (`30,802` GF128 muls, `-773` vs. V44's `31,575`).
   - `F3`: BLAKE3 `c = 0, y_0 = 1` constant-carry AND fix (`-4,748` ANDs in V38) + complement-aware CSE (`-23.4M` XORs).
   - `F4`: Formal pigeonhole tightness proof below cap depth $C$ (negative result preserved).
   - `F5`: Cross-stage forwarding (`V44 -> V45` `-62` muls, `V46` `-76` muls, `V37 -> V32` `-250` muls).
   - `F6`: Combined `F1+F2+F3+F5` complete Stage 0–3 rebuild (`1,230,788,482` gates, `63,356,851` ANDs, `1,013,709,616 B`, `-4.03%`).
3. **Round 2 Architectural Challengers (`P1`–`P5`) & Security Track (`S1`):**
   - `P1`: Measured all 5 shipped `flock@d5050a6b` `m=22` profiles on the exact 256-compression Boolean-BLAKE3 workload + screened 4 exact-soundness 128-bit `P1-UltraSlim` candidates (`R64-K4` projects `703.54 MB`, `-33.39%`, `ACCOUNTING_ONLY_SOUNDNESS_VALIDATED`).
   - `P2`–`P5`: Documented exact-commit `ACCOUNTING_ONLY_AND_BLOCKERS` receipts.
   - `S1`: Built `pqgc02_s1_garble.rs` implementing streaming 256-bit Privacy-Free Half-Gates SHA-256-CCR (`32 B/AND`) with measured explicit input-label commitment & delivery (`130,725,888 B`).
4. **Round 3 Championship (100 Actual Full Garbling Confirmation Trials):**
   - Froze all entrant code at `C_freeze`, verified 3/3 GitHub Actions workflows passing, published post-freeze `C_reveal`, generated 8 fresh confirmation cases (`4` honest + `4` reject) alongside the `12` immutable historical fixtures, verified 4-channel parity across all 20 cases, and completed **5 $\times$ 20 = 100 full actual garbling trials** (`F6`, `F1`, `F2`, `F0`, `S1`), all scored `CONFIRMATION_REPORTED_REVIEW_REQUIRED` by `tournament.mjs assess` with `resource_ok: true` and peak RSS `1.67–1.98 GiB <= 8 GiB`.
5. **Round 4 Evidence & Publication:** Published `results/TOURNAMENT_REPORT.md`, `results/leaderboard.json`, 5 canonical `pqgc02-result/v1` receipts with complete 10-role evidence directories, and automated CI verification (`results/verify_results.mjs`, `.github/workflows/pqgc02-neon-results.yml`).

---

## Exact Next Commands (For Follow-Up Campaign)

### A. Verify Published Receipts & Frozen Baseline Locally

```bash
node integrations/flock-gym/pqgc02/tournament.mjs audit
node integrations/flock-gym/pqgc02/tournament.mjs selftest
python3 integrations/flock-gym/pqgc02/verify_bundle.py
node integrations/flock-gym/pqgc02/entrants/verify_entrants.mjs
node integrations/flock-gym/pqgc02/results/verify_results.mjs
```

### B. Next Highest-Value Research Wave: Protocol-Track Bronze (`P1-UltraSlim-R64-K4`)

1. Add custom `P1-UltraSlim-R64-K4` (`m=22`, `initial_k=4`, `log_inv_rates=[6,7,8]`, `queries=[41,35,32]`, `grind=16`) to the `flock@d5050a6b` prover harness and export the exact 256-compression Boolean-BLAKE3 semantic/proof fixtures (`>= 4` honest + `>= 8` rejecting semantic/parser/cryptographic cases).
2. Extend the Stage 0–3 circuit compiler (`V37`/`V38` parameters for `k=4`, `41/35/32` queries) with `F6` primitives (`633`/`1,365` AG multipliers, peeled matrix, F3 BLAKE3 CSE, F5 forwarding).
3. Freeze code commit, publish a separate `track = "protocol"` confirmation lock (`workload_spec_sha256` bound to the 256-compression workload), and execute 20-case actual full garbling (`RAYON_NUM_THREADS=4`, temporary `.ct` I/O on `/dev/shm` tmpfs) to convert the `703.54 MB` accounting screen into a `CONFIRMATION_REPORTED_REVIEW_REQUIRED` Bronze (`<= 1 GB`) protocol-track receipt.

### C. Optional: 12-Case Development Cohort Receipts (Distinct Seeds)

All 12 historical fixtures are already verified inside the 20-case confirmation cohort; if separate `DEVELOPMENT_REPORTED_REVIEW_REQUIRED` receipts against `fixed-development-lock.json` are desired, re-run the frozen garblers on the 12-case development fixtures (`START=0 END=12`) with fresh `OsRng` seeds and score via `tournament.mjs assess`.
