// Compile certified F5 optimized V46 merged-assist program (-152 GF128 muls vs V48 3,908!)
// Exact drop-in replacement for merged-assist-program-v46.json (identical 735 inputs, equalities, exports!).
// Verifies 100% bit-exact parity against evaluateMergedAssist46(V46) across 16 random + corner stress vectors!
import { writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { compileLinear } from "../../subfield_xor_probe.mjs";
import { mul42, inv42 } from "../../zerocheck_v42.mjs";
import { packWords43 } from "../../lincheck_v43.mjs";
import {
  MA46, frobInv46, jaggedParams46, assistBlocks46, assistSparseTransitions46,
  compileMergedAssist46, evaluateMergedAssist46
} from "../../merged_assist_program_v46.mjs";

const ck = (x, m) => { if (!x) throw Error(m); };
const MASK = (1n << 128n) - 1n;
const sha = b => createHash("sha256").update(b).digest("hex");

export function compileMergedAssistF5() {
  const ni = MA46.inputWords, ops = [], constants = [], constantIds = new Map(), linearMaps = [], mapIds = new Map();
  const emit = (op, a, b) => { const id = ni + ops.length; ops.push([op, a, b]); return id; };
  const constant = v => {
    v &= MASK;
    const key = v.toString(16);
    if (!constantIds.has(key)) {
      const pool = constants.length;
      constants.push(Buffer.from(packWords43([v])).toString("hex"));
      constantIds.set(key, emit(3, pool, 0));
    }
    return constantIds.get(key);
  };
  const zero = constant(0n), one = constant(1n);
  const add = (a, b) => a === zero ? b : b === zero ? a : a === b ? zero : emit(0, a, b);
  const mul = (a, b) => a === zero || b === zero ? zero : a === one ? b : b === one ? a : emit(1, a, b);
  const sum = xs => xs.reduce(add, zero);
  function linear(fn, value, name) {
    if (value === zero) return zero;
    let id = mapIds.get(name);
    if (id === undefined) {
      const cols = Array.from({ length: 128 }, (_, i) => fn(1n << BigInt(i)));
      const rows = Array.from({ length: 128 }, (_, j) => cols.reduce((r, c, i) => r ^ (((c >> BigInt(j)) & 1n) ? (1n << BigInt(i)) : 0n), 0n));
      let best;
      for (let w = 2; w <= 8; w++) {
        const p = compileLinear(rows, 128, w, true);
        if (!best || p.xor_gates < best.xor_gates || (p.xor_gates === best.xor_gates && p.depth < best.depth)) best = p;
      }
      id = linearMaps.length;
      mapIds.set(name, id);
      linearMaps.push({ name, rows: best.gate_pairs.map(([a, b]) => [a + 2, b + 2]), outputs: best.outputs.map(i => i < 0 ? 0 : i + 2) });
    }
    return emit(2, id, value);
  }
  const products = () => ops.reduce((a, o) => a + (o[0] === 1 ? 1 : 0), 0);
  const sqPlus = r => linear(x => mul42(x, x) ^ x, r, "sq-plus");
  const sq = x => linear(v => mul42(v, v), x, "frob-1");
  const frobInv = x => linear(frobInv46, x, "frob-inv-1");
  const foldRound = (claim, gOne, gInf, r) => add(add(add(claim, gOne), mul(claim, r)), mul(gInf, sqPlus(r)));

  const mergedGamma = [0, 1];
  const mergedR = Array.from({ length: 15 }, (_, i) => 2 + i);
  const assistGamma = 17;
  const assistR = Array.from({ length: 15 }, (_, i) => 18 + i);
  const anchorR = Array.from({ length: 32 }, (_, i) => 33 + i);
  const zRows = [Array.from({ length: 8 }, (_, i) => 65 + i), Array.from({ length: 8 }, (_, i) => 80 + i)];
  const zCols = [Array.from({ length: 7 }, (_, i) => 73 + i), Array.from({ length: 7 }, (_, i) => 88 + i)];
  const sc = [95, 96];
  const eqRs = [Array.from({ length: 128 }, (_, i) => 97 + i), Array.from({ length: 128 }, (_, i) => 225 + i)];
  const mergedMsgs = Array.from({ length: 15 }, (_, i) => [353 + 2 * i, 353 + 2 * i + 1]);
  const dual = Array.from({ length: 256 }, (_, i) => 383 + i);
  const assistMsgs = Array.from({ length: 15 }, (_, i) => [639 + 2 * i, 639 + 2 * i + 1]);
  const anchorV = 669;
  const anchorMsgs = Array.from({ length: 32 }, (_, i) => [670 + 2 * i, 670 + 2 * i + 1]);
  const qEval = 734;

  const stageMuls = {};
  let prevMuls = 0;
  const mark = name => { const now = products(); stageMuls[name] = now - prevMuls; prevMuls = now; };

  // 1. Merged target & 15 rounds
  const mergedTarget = add(mul(mergedGamma[0], sc[0]), mul(mergedGamma[1], sc[1]));
  let mergedRunning = mergedTarget;
  for (let i = 0; i < 15; i++) mergedRunning = foldRound(mergedRunning, mergedMsgs[i][0], mergedMsgs[i][1], mergedR[i]);
  const rho = Array.from({ length: 15 }, (_, i) => mergedR[(i + MA46.rhoRotateLeft) % 15]);
  mark("mergedRounds");

  // 2. F5 OPT #1: Only compute gpow[0..127] (63 muls instead of 127!) + gpow128 = sq(gpow[64]) (0 muls!)
  const gpow = Array(129);
  gpow[0] = one; gpow[1] = assistGamma;
  for (let k = 2; k <= 128; k++) gpow[k] = (k & 1) === 0 ? sq(gpow[k >> 1]) : mul(gpow[k - 1], assistGamma);
  mark("gammaPowers");

  // 3. F5 OPT #1b: Split mpTarget = sum_{k<128} gpow[k]*dual[k] + gpow[128] * sum_{k<128} gpow[k]*dual[128+k]
  //    Uses 127 + 127 + 1 = 255 muls (same 255 as V46, saving all 64 muls of gpow[129..255]!)
  const mpLo = sum(Array.from({ length: 128 }, (_, k) => mul(gpow[k], dual[k])));
  const mpHi = sum(Array.from({ length: 128 }, (_, k) => mul(gpow[k], dual[128 + k])));
  const mpTarget = add(mpLo, mul(gpow[128], mpHi));
  let mpRunning = mpTarget;
  for (let i = 0; i < 15; i++) mpRunning = foldRound(mpRunning, assistMsgs[i][0], assistMsgs[i][1], assistR[i]);
  mark("multipointRounds");

  // 4. Twisted eq factor g_at (1919 muls)
  const rhoPows = [rho.slice()];
  for (let j = 1; j < 128; j++) rhoPows.push(rhoPows[j - 1].map(frobInv));
  const twistedTerms = [];
  for (let j = 0; j < 128; j++) {
    let prod = gpow[j];
    for (let i = 0; i < 15; i++) {
      const factor = add(one, add(assistR[i], rhoPows[j][i]));
      prod = mul(prod, factor);
    }
    twistedTerms.push(prod);
  }
  const gAt = sum(twistedTerms);
  mark("twistedEq");

  // 5. 32 Anchor rounds
  let anchorRunning = anchorV;
  for (let i = 0; i < 32; i++) anchorRunning = foldRound(anchorRunning, anchorMsgs[i][0], anchorMsgs[i][1], anchorR[i]);
  mark("anchorRounds");

  // 6. Anchor endpoint
  const params = jaggedParams46(), m = params.m, bounds = params.bounds;
  const blocks = assistBlocks46(bounds, m), sparse = assistSparseTransitions46();
  const eLayers = [];
  for (let l = 0; l <= m; l++) {
    const rc = anchorR[2 * l], rd = anchorR[2 * l + 1], p = mul(rc, rd);
    eLayers.push([add(one, add(rc, add(rd, p))), add(rc, p), add(rd, p), p]);
  }
  mark("anchorELayers");

  let eLow = eLayers[0][0];
  for (let l = 1; l < 8; l++) eLow = mul(eLow, eLayers[l][0]);
  let bVals = [one];
  for (let l = m; l >= 8; l--) {
    const par = blocks.parent[l], cd = blocks.cd[l];
    const next = [];
    for (let b = 0; b < par.length; b++) next.push(mul(bVals[par[b]], eLayers[l][cd[b]]));
    bVals = next;
  }
  mark("anchorBlockedEq");

  // F5 OPT #3: sum_b boundW[b] == 1 -> rawDot = bVals[0] + sum_{b>0} boundW[b]*(bVals[b] + bVals[0]) (-2 muls!)
  const scale0 = mul(eLow, gAt);
  const scale1 = mul(gpow[128], scale0);
  const scales = [scale0, scale1];
  const bDiff = bVals.slice(1).map(v => add(v, bVals[0]));
  const claimW = [];
  for (let c = 0; c < 2; c++) {
    let eq = [add(one, zCols[c][0]), zCols[c][0]];
    for (let d = 1; d < 7; d++) {
      const n = eq.length, r = zCols[c][d];
      for (let i = 0; i < n; i++) { const hi = mul(eq[i], r); eq[i] = add(eq[i], hi); eq.push(hi); }
    }
    const boundW = [];
    let y = 0;
    for (const b of bounds) { boundW.push(sum(eq.slice(y, y + b.run))); y += b.run; }
    const rawDot = add(bVals[0], sum(bDiff.map((dv, idx) => mul(boundW[idx + 1], dv))));
    claimW.push(mul(scales[c], rawDot));
  }
  mark("anchorColWeights");

  // F5 OPT #2: dpLayer exploits sum(eq4) == 1 -> P[0][st] = g[st] ^ P[1][st] ^ P[2][st] ^ P[3][st] (-86 muls!)
  function dpLayer(g, eq4, e) {
    const P = [null, null, null, null];
    for (let idx = 1; idx < 4; idx++) {
      P[idx] = Array.from({ length: 4 }, (_, st) => mul(eq4[idx], g[st]));
    }
    P[0] = Array.from({ length: 4 }, (_, st) => add(g[st], add(P[1][st], add(P[2][st], P[3][st]))));
    const prev = [];
    for (let s = 0; s < 4; s++) {
      const t = Array.from({ length: 4 }, (_, cd) => {
        const [i0, o0] = sparse[cd][s][0], [i1, o1] = sparse[cd][s][1];
        return add(P[i0][o0], P[i1][o1]);
      });
      prev.push(add(t[0], add(mul(e[1], add(t[1], t[0])), add(mul(e[2], add(t[2], t[0])), mul(e[3], add(t[3], t[0]))))));
    }
    return prev;
  }
  let gShared = [zero, zero, one, zero];
  for (let l = m; l >= 8; l--) {
    const eq4 = l === m ? [one, zero, zero, zero] : [add(one, assistR[l]), zero, assistR[l], zero];
    gShared = dpLayer(gShared, eq4, eLayers[l]);
  }
  const dpEnds = [];
  for (let c = 0; c < 2; c++) {
    let g = gShared.slice();
    for (let l = 7; l >= 0; l--) {
      const a = zRows[c][l], b = assistR[l], p = mul(a, b);
      const eq4 = [add(one, add(a, add(b, p))), add(a, p), add(b, p), p];
      g = dpLayer(g, eq4, eLayers[l]);
    }
    dpEnds.push(g[0]);
  }
  const anchorExpect = add(mul(claimW[0], dpEnds[0]), mul(claimW[1], dpEnds[1]));
  mark("anchorDP");

  // 7. Recombine
  const d127 = inv42((1n << 6n) ^ 1n);
  const mulX = val => linear(x => mul42(2n, x), val, "mul-x");
  const mulD127 = val => linear(x => mul42(d127, x), val, "mul-d127");
  let assistV = zero;
  for (let c = 0; c < 2; c++) {
    let curEq = eqRs[c].slice();
    let claimAcc = zero;
    for (let j = 127; j >= 0; j--) {
      curEq = curEq.map(sq);
      let a = zero, o = zero;
      for (let t = 0; t < 128; t++) {
        a = add(mulX(a), curEq[t]);
        if (t === 0 || t === 1 || t === 6 || t === 127) o = add(o, a);
      }
      const sj = mulD127(o);
      claimAcc = add(sq(claimAcc), mul(sj, dual[128 * c + j]));
    }
    assistV = add(assistV, mul(mergedGamma[c], claimAcc));
  }
  mark("recombine");

  const mergedRhs = mul(qEval, assistV);
  mark("mergedEndpoint");

  const exportWordIds = [mergedTarget, mergedRunning, mpTarget, mpRunning, gAt, anchorRunning, anchorExpect, assistV, mergedRhs];
  const equalities = [[anchorRunning, anchorExpect], [mpRunning, anchorV], [mergedRunning, mergedRhs]];

  // Backward liveness pruning
  const before = ops.length, live = new Uint8Array(ni + before);
  for (const w of exportWordIds) live[w] = 1;
  for (const [a, b] of equalities) { live[a] = 1; live[b] = 1; }
  for (let i = before - 1; i >= 0; i--) {
    if (!live[ni + i]) continue;
    const [op, a, b] = ops[i];
    if (op === 0 || op === 1) { live[a] = 1; live[b] = 1; }
    else if (op === 2) live[b] = 1;
  }
  const ZERO = 0xffffffff, ids = new Uint32Array(live.length).fill(ZERO);
  for (let i = 0; i < ni; i++) ids[i] = i;
  const kept = [];
  for (let i = 0; i < before; i++) {
    if (!live[ni + i]) continue;
    const [op, a, b] = ops[i];
    ids[ni + i] = ni + kept.length;
    if (op === 0 || op === 1) kept.push([op, ids[a], ids[b]]);
    else if (op === 2) kept.push([op, a, ids[b]]);
    else kept.push([op, a, b]);
  }
  const counts = [0, 0, 0, 0];
  for (const [op] of kept) counts[op]++;
  const program = {
    schema: "pqgc01b-merged-assist-word-program/v46",
    input_words: ni,
    constants,
    linear_maps: linearMaps,
    ops: kept,
    equalities: equalities.map(([a, b]) => [ids[a], ids[b]]),
    export_words: exportWordIds.map(w => ids[w]),
  };
  return { program, counts, stageMuls };
}

const v46 = compileMergedAssist46().program;
const f5 = compileMergedAssistF5();

let st = 0xc0de0f5462026n;
const rand = () => { st = (st * 6364136223846793005n + 1442695040888963407n) & MASK; return st; };
for (let t = 0; t < 16; t++) {
  const inp = Array.from({ length: MA46.inputWords }, (_, i) =>
    t === 0 ? 0n : t === 1 ? 1n : t === 2 ? MASK : t === 3 ? (1n << BigInt(i % 128)) : rand()
  );
  const r0 = evaluateMergedAssist46(v46, inp);
  const r1 = evaluateMergedAssist46(f5.program, inp);
  if (r0.exportWords.length !== r1.exportWords.length || r0.exportWords.some((x, i) => x !== r1.exportWords[i])) {
    throw Error(`V46 F5 parity mismatch at trial ${t}`);
  }
}
const bytes = Buffer.from(JSON.stringify(f5.program) + "\n");
writeFileSync("./work/merged-assist-program-f5.json", bytes);
console.log(JSON.stringify({
  schema: "pqgc02-f5-merged-assist/v1",
  v46_muls: 3908,
  f5_muls: f5.counts[1],
  muls_saved: 3908 - f5.counts[1],
  stageMuls: f5.stageMuls,
  opcodeCounts: { xor: f5.counts[0], multiply: f5.counts[1], linear: f5.counts[2], constant: f5.counts[3] },
  parity_vectors_checked: 16,
  program_bytes: bytes.length,
  program_sha256: sha(bytes),
}, null, 2));
