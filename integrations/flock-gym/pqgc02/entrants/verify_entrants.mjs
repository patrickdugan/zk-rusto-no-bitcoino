// Standalone PQGC-02 entrant mathematical certificate & ledger verification suite.
// Runs in <2 seconds in Node 22 with zero external dependencies.
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const ck = (x, m) => { if (!x) throw Error(m); };

// 1. Exhaustively certify F1 GF(2^128) 633-AND symmetric bilinear identity across ALL 16,384 ordered GHASH basis pairs!
function verifyAG128() {
  const raw = JSON.parse(readFileSync(resolve(here, "f1_ag_multipliers/f1_gf128_633_exact.json"), "utf8"));
  ck(raw.nonfree_ands === 633 && raw.basis_pairs_certified === 16384, "f1_128 metadata");
  const evalRows = raw.evalRows.map(BigInt);
  const outputImages = raw.outputImages.map(BigInt);
  const blocks = raw.blocks;
  const P = (1n << 128n) | 0x87n;
  const mul128 = (a, b) => { let v = 0n; while (b) { if (b & 1n) v ^= a; b >>= 1n; a <<= 1n; if (a >> 128n) a ^= P; } return v; };

  // Build dense 633 linear forms {m, o}
  const terms = [];
  for (const b of blocks) {
    for (const t of b.terms) {
      let m = 0n, o = 0n;
      for (let j = 0; j < b.bits; j++) {
        if ((t.m >> j) & 1) m ^= evalRows[b.offset + j];
        if ((t.o >> j) & 1) o ^= outputImages[b.offset + j];
      }
      terms.push({ m, o });
    }
  }
  ck(terms.length === 633, "exact 633 terms");

  // Precompute active term list for each of 128 input basis vectors e_i = 1<<i
  const active = Array.from({ length: 128 }, (_, i) => {
    const bit = 1n << BigInt(i);
    const list = [];
    for (let t = 0; t < 633; t++) if (terms[t].m & bit) list.push(t);
    return list;
  });
  let pairs = 0;
  for (let i = 0; i < 128; i++) {
    const ai = new Uint8Array(633);
    for (const t of active[i]) ai[t] = 1;
    const ei = 1n << BigInt(i);
    for (let j = i; j < 128; j++) {
      let got = 0n;
      for (const t of active[j]) if (ai[t]) got ^= terms[t].o;
      const want = mul128(ei, 1n << BigInt(j));
      ck(got === want, `F1 GF128 basis mismatch (${i},${j})`);
      pairs += i === j ? 1 : 2;
    }
  }
  ck(pairs === 16384, "all 16,384 GF128 pairs");
  return { ands: 633, basis_pairs_certified: pairs };
}

// 2. Exhaustively certify F1 GF(2^256) 1365-AND symmetric bilinear identity across ALL 65,536 ordered F256 basis pairs!
function verifyAG256() {
  const raw = JSON.parse(readFileSync(resolve(here, "f1_ag_multipliers/f1_gf256_1365.json"), "utf8"));
  ck(raw.nonfree_ands === 1365 && raw.basis_pairs_certified === 65536, "f1_256 metadata");
  const evalRows = raw.evalRows.map(BigInt);
  const outputImages = raw.outputImages.map(BigInt);
  const blocks = raw.blocks;
  const P = (1n << 128n) | 0x87n, M = (1n << 128n) - 1n, XINV = (1n << 127n) | 0x43n;
  const mul128 = (a, b) => { let v = 0n; while (b) { if (b & 1n) v ^= a; b >>= 1n; a <<= 1n; if (a >> 128n) a ^= P; } return v; };
  const mul256 = (a, b) => {
    const a0 = a & M, a1 = a >> 128n, b0 = b & M, b1 = b >> 128n, q = mul128(a1, b1);
    return (mul128(a0, b0) ^ (q >> 1n) ^ ((q & 1n) ? XINV : 0n)) | ((mul128(a0, b1) ^ mul128(a1, b0) ^ q) << 128n);
  };
  const terms = [];
  for (const b of blocks) {
    for (const t of b.terms) {
      let m = 0n, o = 0n;
      for (let j = 0; j < b.bits; j++) {
        if ((t.m >> j) & 1) m ^= evalRows[b.offset + j];
        if ((t.o >> j) & 1) o ^= outputImages[b.offset + j];
      }
      terms.push({ m, o });
    }
  }
  ck(terms.length === 1365, "exact 1365 terms");
  const active = Array.from({ length: 256 }, (_, i) => {
    const bit = 1n << BigInt(i);
    const list = [];
    for (let t = 0; t < 1365; t++) if (terms[t].m & bit) list.push(t);
    return list;
  });
  let pairs = 0;
  for (let i = 0; i < 256; i++) {
    const ai = new Uint8Array(1365);
    for (const t of active[i]) ai[t] = 1;
    const ei = 1n << BigInt(i);
    for (let j = i; j < 256; j++) {
      let got = 0n;
      for (const t of active[j]) if (ai[t]) got ^= terms[t].o;
      const want = mul256(ei, 1n << BigInt(j));
      ck(got === want, `F1 GF256 basis mismatch (${i},${j})`);
      pairs += i === j ? 1 : 2;
    }
  }
  ck(pairs === 65536, "all 65,536 GF256 pairs");
  return { ands: 1365, basis_pairs_certified: pairs };
}

// 3. Verify exact 7-component ledgers for F0, F2, F1, F6, S1_on_F6
function verifyLedgers() {
  const ledgers = JSON.parse(readFileSync(resolve(here, "exact-ledgers.json"), "utf8"));
  for (const [name, row] of Object.entries(ledgers)) {
    const g = row.ledger.reduce((a, x) => a + x.gates, 0);
    const a = row.ledger.reduce((s, x) => s + x.ands, 0);
    const b = row.ledger.reduce((s, x) => s + x.ciphertext_bytes, 0);
    ck(g === row.gates && a === row.ands && b === row.ciphertext_bytes, `ledger totals ${name}`);
    ck(row.ledger.every(x => x.ciphertext_bytes === x.ands * row.bytes_per_and), `bytes/AND ${name}`);
  }
  ck(ledgers.F0.ands === 66017140 && ledgers.F0.ciphertext_bytes === 1056274240, "F0 incumbent");
  ck(ledgers.F2.ands === 65495365 && ledgers.F2.ciphertext_bytes === 1047925840, "F2 matrix");
  ck(ledgers.F1.ands === 64096512 && ledgers.F1.ciphertext_bytes === 1025544192, "F1 AG");
  ck(ledgers.F6.ands === 63356851 && ledgers.F6.ciphertext_bytes === 1013709616, "F6 combined");
  ck(ledgers.S1_on_F6.ands === 63356851 && ledgers.S1_on_F6.ciphertext_bytes === 2027419232, "S1 32B/AND");
  return { verified_arms: Object.keys(ledgers) };
}

const r128 = verifyAG128();
const r256 = verifyAG256();
const rLed = verifyLedgers();
console.log(JSON.stringify({ status: "PQGC02_ENTRANTS_VERIFIED", f1_gf128: r128, f1_gf256: r256, ledgers: rLed }, null, 2));
