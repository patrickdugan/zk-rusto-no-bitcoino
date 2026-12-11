// Automated CI verification of all published pqgc02-result/v1 receipts against
// the official frozen tournament.mjs scorer and leaderboard ranker.
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

const resultsDir = dirname(fileURLToPath(import.meta.url));
const pqgc02Dir = resolve(resultsDir, "..");
const tournament = join(pqgc02Dir, "tournament.mjs");

const files = readdirSync(resultsDir).filter(f => /^result-.*\.json$/.test(f)).sort();
if (!files.length) {
  console.log(JSON.stringify({ status: "NO_RESULTS_YET" }));
  process.exit(0);
}

const lbArgs = [];
const assessed = [];
for (const f of files) {
  const rp = join(resultsDir, f);
  const rec = JSON.parse(readFileSync(rp, "utf8"));
  const lockEv = rec.evidence.find(e => e.role === "lock");
  if (!lockEv) throw Error(`missing lock evidence in ${f}`);
  const lp = join(resultsDir, lockEv.path);
  const out = JSON.parse(execFileSync(process.execPath, [tournament, "assess", lp, rp, resultsDir], { encoding: "utf8" }));
  assessed.push({ file: f, arm: out.arm, track: out.track, status: out.status, ciphertext_bytes: out.ciphertext_bytes, accounted_session_bytes: out.accounted_session_bytes, resource_ok: out.resource_ok });
  lbArgs.push(lp, rp, resultsDir);
}
const lb = JSON.parse(execFileSync(process.execPath, [tournament, "leaderboard", ...lbArgs], { encoding: "utf8" }));
console.log(JSON.stringify({ status: "PQGC02_RESULTS_VERIFIED", assessed_count: assessed.length, assessed, cohorts: lb.length }, null, 2));
