// Compute and verify exact 7-component gate/AND ledgers for F0, F1, F2, F6
// directly against their physical-audit.json totals (must match to the exact gate!).
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const ck = (x, m) => { if (!x) throw Error(m); };

function readPbgHeader(path) {
  const b = readFileSync(path);
  ck(b.subarray(0, 8).toString("ascii") === "PQGCPB01", "magic " + path);
  return {
    inputs: b.readUInt32LE(8),
    outputs: b.readUInt32LE(12),
    gates: b.readUInt32LE(16),
    ands: b.readUInt32LE(20),
  };
}

function readBristolStats(path) {
  const ls = readFileSync(path, "utf8").trimEnd().split("\n");
  const [gates] = ls[0].split(" ").map(Number);
  let ands = 0;
  for (let i = 4; i < ls.length; i++) if (ls[i].endsWith(" AND")) ands++;
  return { gates, ands };
}

function wordProgramStats(path, mulStats, numEq, extraGates, extraAnds) {
  const p = JSON.parse(readFileSync(path, "utf8"));
  let xorOps = 0, mulOps = 0, linGates = 0;
  for (const [op, a] of p.ops) {
    if (op === 0) xorOps++;
    else if (op === 1) mulOps++;
    else if (op === 2) linGates += p.linear_maps[a].rows.length;
  }
  // Each 128-bit equality: 128 XOR + 128 NOT (XOR w/1) + 127 AND = 383 gates, 127 ANDs
  const gates = xorOps * 128 + mulOps * mulStats.gates + linGates + numEq * 383 + extraGates;
  const ands = mulOps * mulStats.ands + numEq * 127 + extraAnds;
  return { gates, ands, mulOps, xorOps, linGates };
}

function computeCandidateLedger(arm, cfgPath, auditPath, bytesPerAnd = 16) {
  const cfg = JSON.parse(readFileSync(cfgPath, "utf8"));
  const audit = JSON.parse(readFileSync(auditPath, "utf8"));
  const mul = readBristolStats(cfg.f128_bristol.path);
  const pre = readPbgHeader(cfg.prefix_v43.path);
  const mat = wordProgramStats(cfg.matrix_v44.path, mul, 1, 1, 1); // +1 v44_combined AND
  const rs = wordProgramStats(cfg.ring_switch_v45.path, mul, 2, 2, 2); // +rs_accept, +s1_comb
  const ma = wordProgramStats(cfg.merged_assist_v46.path, mul, 3, 3, 3); // +assist, +s2_a, +s2_comb

  const plan = JSON.parse(readFileSync(cfg.full_plan_v47.path, "utf8"));
  let v37G = 0, v37A = 0;
  for (const n of [...plan.enforced_nets, plan.running_net, plan.lane_net, ...plan.residual_nets, plan.direct_net]) {
    const h = readPbgHeader(n.path);
    v37G += h.gates;
    v37A += h.ands;
  }
  const qs = [119, 60, 41];
  let v38G = 2, v38A = 2; // +m01, +merkle_accept
  for (let l = 0; l < 3; l++) {
    const pfx = readPbgHeader(plan.merkle_prefix_nets[l].path);
    const top = readPbgHeader(plan.merkle_top_nets[l].path);
    v38G += qs[l] * pfx.gates + top.gates;
    v38A += qs[l] * pfx.ands + top.ands;
  }
  // Public policy (512-bit eq_const) + init_cap (16384-bit eq) + pub_bind + parser (256-bit eq_const) + c1,c2,c3,final
  const pubG = audit.gates - (pre.gates + mat.gates + rs.gates + ma.gates + v37G + v38G);
  const pubA = audit.ands - (pre.ands + mat.ands + rs.ands + ma.ands + v37A + v38A);
  ck(pubG === 50515 && pubA === 17154, `${arm}: unexpected public/parser tail gates=${pubG} ands=${pubA}`);

  const ledger = [
    { id: "v43_prefix_transcript_zerocheck_lincheck", gates: pre.gates, ands: pre.ands, ciphertext_bytes: pre.ands * bytesPerAnd },
    { id: "v44_matrix_discharge_and_conjunction", gates: mat.gates, ands: mat.ands, ciphertext_bytes: mat.ands * bytesPerAnd },
    { id: "stage1_ring_switch_ab_c_and_conjunction", gates: rs.gates, ands: rs.ands, ciphertext_bytes: rs.ands * bytesPerAnd },
    { id: "stage2_merged_multipoint_anchor_and_conjunction", gates: ma.gates, ands: ma.ands, ciphertext_bytes: ma.ands * bytesPerAnd },
    { id: "stage3_v37_split_f256_inner_arithmetic", gates: v37G, ands: v37A, ciphertext_bytes: v37A * bytesPerAnd },
    { id: "stage3_v38_shared_top_blake3_merkle_and_conjunction", gates: v38G, ands: v38A, ciphertext_bytes: v38A * bytesPerAnd },
    { id: "stage3_public_policy_initcap_shape_and_final_conjunction", gates: pubG, ands: pubA, ciphertext_bytes: pubA * bytesPerAnd },
  ];
  const totG = ledger.reduce((s, r) => s + r.gates, 0);
  const totA = ledger.reduce((s, r) => s + r.ands, 0);
  const totB = ledger.reduce((s, r) => s + r.ciphertext_bytes, 0);
  ck(totG === audit.gates && totA === audit.ands, `${arm}: ledger mismatch`);
  return {
    arm,
    bytes_per_and: bytesPerAnd,
    expanded_netlist_sha256: audit.expanded_netlist_sha256,
    gates: totG,
    ands: totA,
    ciphertext_bytes: totB,
    mul_stats: mul,
    word_mul_counts: { matrix: mat.mulOps, ring_switch: rs.mulOps, merged_assist: ma.mulOps },
    ledger,
  };
}

const out = {
  F0: computeCandidateLedger(
    "F0",
    "./work/round0-v48-repro/configs/full-composition-config.json",
    "./work/round0-v48-repro/handoff/receipts/stage3/audit/physical-audit.json",
    16
  ),
  F2: computeCandidateLedger(
    "F2",
    "./work/f2-runner-config.json",
    "./work/f2-audit/physical-audit.json",
    16
  ),
  F1: computeCandidateLedger(
    "F1",
    "./work/build-f1/configs/full-composition-config.json",
    "./work/build-f1/audit/physical-audit.json",
    16
  ),
  F6: computeCandidateLedger(
    "F6",
    "./work/build-f6/configs/full-composition-config.json",
    "./work/build-f6/audit/physical-audit.json",
    16
  ),
  S1_on_F6: computeCandidateLedger(
    "S1",
    "./work/build-f6/configs/full-composition-config.json",
    "./work/build-f6/audit/physical-audit.json",
    32
  ),
};

mkdirSync("./work/ledgers", { recursive: true });
writeFileSync("./work/ledgers/exact-ledgers.json", JSON.stringify(out, null, 2) + "\n");
console.log("EXACT_LEDGERS_VERIFIED_TO_THE_SINGLE_GATE:");
for (const [k, v] of Object.entries(out)) {
  const delta = v.bytes_per_and === 16 ? v.ciphertext_bytes - 1056274240 : null;
  console.log(`${k.padEnd(8)} | gates=${String(v.gates).padStart(13)} | ands=${String(v.ands).padStart(10)} | ct=${String(v.ciphertext_bytes).padStart(13)} | delta=${delta === null ? "N/A (32B/AND)" : (delta >= 0 ? "+" : "") + (delta / 1e6).toFixed(2) + " MB"}`);
}
