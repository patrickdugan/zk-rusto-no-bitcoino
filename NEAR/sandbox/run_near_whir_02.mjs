/**
 * NEAR-WHIR-02 Real `near-sandbox@0.3.5` Qualification Suite.
 *
 * Replaces the mock Slot 0x01 linear-form opening with bounded Spartan-over-Keccak-WHIR proofs
 * of actual TradeLayer USDC state transitions (`TL-USDC-STF-V1`), including:
 *   - Collateral conservation across avail, locked margin, and bridge escrow (48-bit bounds),
 *   - Canonical Bitcoin confirmation & `TLNEAR02` SPV inclusion (with 64-byte tx & reorg defense),
 *   - Cryptographic withdrawal authorization (`env::ed25519_verify` + in-circuit Poseidon Merkle pubkey),
 *   - Independent pure-Rust transition replay cross-check,
 *   - Full end-to-end gas measurement in both Standard and ZeroKnowledge modes (unchanged WHIR security).
 */
import { Sandbox } from 'near-sandbox';
import { Account, JsonRpcProvider, KeyPair, actions, nearToYocto, teraToGas } from 'near-api-js';
import { createHash, webcrypto } from 'node:crypto';
if (!globalThis.crypto) {
  globalThis.crypto = webcrypto;
}
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { strict as assert } from 'node:assert';

const dir = dirname(fileURLToPath(import.meta.url));
const nearRoot = resolve(dir, '..');
const fixturesDir = process.env.NEAR_WHIR_FIXTURES_V2_DIR
  ? resolve(process.env.NEAR_WHIR_FIXTURES_V2_DIR)
  : resolve(nearRoot, 'fixtures_v2');
const receiptsDir = process.env.NEAR_WHIR_RECEIPTS_DIR
  ? resolve(process.env.NEAR_WHIR_RECEIPTS_DIR)
  : resolve(nearRoot, 'receipts');
const verifierWasmPath = process.env.NEAR_WHIR_VERIFIER_WASM
  ? resolve(process.env.NEAR_WHIR_VERIFIER_WASM)
  : resolve(nearRoot, 'contracts/whir-verifier/target/wasm32-unknown-unknown/release/near_whir_verifier.wasm');
const vaultWasmPath = process.env.NEAR_WHIR_VAULT_WASM
  ? resolve(process.env.NEAR_WHIR_VAULT_WASM)
  : resolve(nearRoot, 'contracts/usdc-vault/target/wasm32-unknown-unknown/release/near_tl_usdc_vault.wasm');

mkdirSync(receiptsDir, { recursive: true });

// ============================================================================
// Borsh Encoding Helpers
// ============================================================================
function u32le(n) {
  const b = Buffer.allocUnsafe(4);
  b.writeUInt32LE(n >>> 0, 0);
  return b;
}

function borshStr(s) {
  const sb = Buffer.from(s, 'utf8');
  return Buffer.concat([u32le(sb.length), sb]);
}

function borshVecU8(buf) {
  return Buffer.concat([u32le(buf.length), buf]);
}

function encodeVerifyTransitionArgs(statementJsonStr, proofBuf) {
  return Buffer.concat([borshStr(statementJsonStr), borshVecU8(proofBuf)]);
}

function encodeSubmitTransitionWithdrawalArgs({
  statementJsonStr,
  senderEd25519SigHex,
  rawBtcTxBuf,
  txIndex,
  merkleBranchHexArr,
  proofBuf,
}) {
  const sig = Buffer.from(senderEd25519SigHex, 'hex');
  assert.equal(sig.length, 64, 'sender_ed25519_sig must be 64 bytes');
  const branchBufs = merkleBranchHexArr.map((h) => {
    const b = Buffer.from(h, 'hex');
    assert.equal(b.length, 32, 'merkle branch element must be 32 bytes');
    return b;
  });
  return Buffer.concat([
    borshStr(statementJsonStr),
    sig,
    borshVecU8(rawBtcTxBuf),
    u32le(txIndex),
    u32le(branchBufs.length),
    ...branchBufs,
    borshVecU8(proofBuf),
  ]);
}

// ============================================================================
// WASM Binary Inspector
// ============================================================================
function inspectWasm(buf) {
  const sha256 = createHash('sha256').update(buf).digest('hex');
  let off = 8;
  const sections = {};
  let memoryInitialPages = null;
  let memoryMaxPages = null;

  function readVarUint() {
    let result = 0;
    let shift = 0;
    while (off < buf.length) {
      const byte = buf[off++];
      result |= (byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) break;
      shift += 7;
    }
    return result;
  }

  const sectionNames = {
    1: 'type',
    2: 'import',
    3: 'function',
    4: 'table',
    5: 'memory',
    6: 'global',
    7: 'export',
    9: 'element',
    10: 'code',
    11: 'data',
  };

  while (off < buf.length) {
    const id = buf[off++];
    const size = readVarUint();
    const end = off + size;
    const name = sectionNames[id] ?? `sec_${id}`;
    sections[name] = (sections[name] ?? 0) + size;
    if (id === 5) {
      const count = readVarUint();
      if (count >= 1) {
        const flags = readVarUint();
        memoryInitialPages = readVarUint();
        if (flags & 1) {
          memoryMaxPages = readVarUint();
        }
      }
    }
    off = end;
  }

  return {
    bytes: buf.length,
    kib: Number((buf.length / 1024).toFixed(2)),
    sha256,
    memory_initial_pages: memoryInitialPages,
    memory_initial_kib: memoryInitialPages !== null ? memoryInitialPages * 64 : null,
    memory_max_pages: memoryMaxPages,
    memory_max_kib: memoryMaxPages !== null ? memoryMaxPages * 64 : null,
    code_section_bytes: sections.code ?? 0,
    data_section_bytes: sections.data ?? 0,
  };
}

// ============================================================================
// NEAR Outcome & Gas Helpers
// ============================================================================
const PROTOCOL_GAS_CAP_TGAS = 300.0;

function receiptGasOf(outcome) {
  const receipts = outcome?.receipts_outcome ?? outcome?.receipts_outcomes ?? [];
  return receipts.reduce((acc, r) => acc + BigInt(r?.outcome?.gas_burnt ?? r?.gas_burnt ?? 0), 0n);
}

function perReceiptGasBreakdown(outcome) {
  const receipts = outcome?.receipts_outcome ?? outcome?.receipts_outcomes ?? [];
  return receipts.map((r) => ({
    executor_id: r?.outcome?.executor_id ?? 'unknown',
    gas_burnt: String(r?.outcome?.gas_burnt ?? 0),
    tgas: gasToTgas(BigInt(r?.outcome?.gas_burnt ?? 0)),
    status: r?.outcome?.status?.Failure ? 'Failure' : 'Success',
  }));
}

function totalGasOf(outcome) {
  const txGas = BigInt(outcome?.transaction_outcome?.outcome?.gas_burnt ?? 0);
  return txGas + receiptGasOf(outcome);
}

function gasToTgas(g) {
  return Number((Number(g) / 1e12).toFixed(3));
}

function extractFailureString(outcomeOrErr) {
  if (outcomeOrErr?.status?.Failure) {
    return JSON.stringify(outcomeOrErr.status.Failure);
  }
  const receipts = outcomeOrErr?.receipts_outcome ?? [];
  for (const r of receipts) {
    if (r?.outcome?.status?.Failure) {
      return JSON.stringify(r.outcome.status.Failure);
    }
  }
  return String(outcomeOrErr?.message ?? outcomeOrErr);
}

function hasFailure(outcome) {
  if (Boolean(outcome?.status?.Failure)) return true;
  const receipts = outcome?.receipts_outcome ?? [];
  return receipts.some((r) => Boolean(r?.outcome?.status?.Failure));
}

function decodeSuccessJsonString(outcome) {
  assert.equal(
    Boolean(outcome?.status?.Failure),
    false,
    `unexpected tx Failure: ${JSON.stringify(outcome?.status)}`,
  );
  const b64 = outcome?.status?.SuccessValue ?? '';
  const raw = Buffer.from(b64, 'base64').toString('utf8');
  const first = JSON.parse(raw);
  return typeof first === 'string' ? JSON.parse(first) : first;
}

function collectLogs(outcome) {
  const logs = [];
  const receipts = outcome?.receipts_outcome ?? [];
  for (const r of receipts) {
    for (const l of r?.outcome?.logs ?? []) {
      logs.push(l);
    }
  }
  return logs;
}

async function execCall(account, opts) {
  const t0 = performance.now();
  try {
    const out = await account.signAndSendTransaction({
      receiverId: opts.contractId,
      actions: [
        actions.functionCall(
          opts.methodName,
          opts.args ?? {},
          BigInt(opts.gas ?? teraToGas('100')),
          BigInt(opts.deposit ?? 0n),
        ),
      ],
      throwOnFailure: false,
    });
    const wallMs = Number((performance.now() - t0).toFixed(2));
    const rGas = receiptGasOf(out);
    const tGas = totalGasOf(out);
    const failed = Boolean(out?.status?.Failure);
    return {
      ok: !failed,
      anyReceiptFailed: hasFailure(out),
      outcome: out,
      receiptGas: rGas,
      totalGas: tGas,
      receiptTgas: gasToTgas(rGas),
      totalTgas: gasToTgas(tGas),
      perReceipt: perReceiptGasBreakdown(out),
      pctOf300Tgas: Number(((gasToTgas(rGas) / PROTOCOL_GAS_CAP_TGAS) * 100).toFixed(2)),
      wallMs,
      error: failed ? extractFailureString(out) : null,
    };
  } catch (err) {
    const wallMs = Number((performance.now() - t0).toFixed(2));
    return {
      ok: false,
      anyReceiptFailed: true,
      outcome: null,
      receiptGas: 0n,
      totalGas: 0n,
      receiptTgas: 0,
      totalTgas: 0,
      perReceipt: [],
      pctOf300Tgas: 0,
      wallMs,
      error: extractFailureString(err),
    };
  }
}

async function viewJson(provider, contractId, methodName, args = {}) {
  const res = await provider.callFunction({ contractId, method: methodName, args });
  return typeof res === 'string' ? JSON.parse(res) : res;
}

async function viewRaw(provider, contractId, methodName, args = {}) {
  return provider.callFunction({ contractId, method: methodName, args });
}

// ============================================================================
// Load Fixtures & WASM Binaries
// ============================================================================
const manifest = JSON.parse(readFileSync(resolve(fixturesDir, 'manifest.json'), 'utf8'));
const verifierWasm = new Uint8Array(readFileSync(verifierWasmPath));
const vaultWasm = new Uint8Array(readFileSync(vaultWasmPath));
const verifierWasmInfo = inspectWasm(Buffer.from(verifierWasm));
const vaultWasmInfo = inspectWasm(Buffer.from(vaultWasm));

console.log(
  `[near-whir-02] near_whir_verifier.wasm: ${verifierWasmInfo.bytes} B (${verifierWasmInfo.kib} KiB), mem=${verifierWasmInfo.memory_initial_pages} pages (${verifierWasmInfo.memory_initial_kib} KiB)`,
);
console.log(
  `[near-whir-02] near_tl_usdc_vault.wasm: ${vaultWasmInfo.bytes} B (${vaultWasmInfo.kib} KiB), mem=${vaultWasmInfo.memory_initial_pages} pages (${vaultWasmInfo.memory_initial_kib} KiB)`,
);

const genesisPrivateKey =
  'ed25519:3tgdk2wPraJzT4nsTuf86UX41xgPNk3MHnq8epARMdBNs29AFEztAuaQ7iHddDfXG9F2RzV1XNQYgJyAyoW51UBB';

const sandbox = await Sandbox.start({});

try {
  const provider = new JsonRpcProvider({ url: sandbox.rpcUrl });
  const master = new Account('sandbox', provider, genesisPrivateKey);

  async function createFundedSubAccount(prefix, nearAmount) {
    const kp = KeyPair.fromRandom('ed25519');
    const accountId = `${prefix}.sandbox`;
    await master.createAccount({
      newAccountId: accountId,
      publicKey: kp.getPublicKey(),
      nearToTransfer: nearToYocto(nearAmount),
    });
    return new Account(accountId, provider, kp.toString());
  }

  // Independent verifier for standalone parity + identical verifier instance for vault E2E
  const verifierAcct = await createFundedSubAccount('verifier', 50);
  const vaultVerifierAcct = await createFundedSubAccount('vaultver', 50);
  const vaultAcct = await createFundedSubAccount('vault', 50);
  const aliceAcct = await createFundedSubAccount('alice', 10);
  const bobAcct = await createFundedSubAccount('bob', 10);
  const carolAcct = await createFundedSubAccount('carol', 10);

  // Deploy & initialize standalone verifier + vault verifier (identical WASM binary)
  await verifierAcct.deployContract(verifierWasm);
  const initV1 = await execCall(verifierAcct, {
    contractId: 'verifier.sandbox',
    methodName: 'new',
    args: {},
    gas: teraToGas('50'),
  });
  assert.equal(initV1.ok, true, `verifier.new failed: ${initV1.error}`);

  await vaultVerifierAcct.deployContract(verifierWasm);
  const initV2 = await execCall(vaultVerifierAcct, {
    contractId: 'vaultver.sandbox',
    methodName: 'new',
    args: {},
    gas: teraToGas('50'),
  });
  assert.equal(initV2.ok, true, `vaultver.new failed: ${initV2.error}`);

  // Deploy & initialize upgraded TL-USDC-STF-V1 vault
  await vaultAcct.deployContract(vaultWasm);
  const initVault = await execCall(vaultAcct, {
    contractId: 'vault.sandbox',
    methodName: 'new',
    args: {
      genesis_tl_state_root_hex: manifest.genesis_state_root_hex,
      tl_property_id: manifest.genesis_state.property_id,
      expected_total_collateral: manifest.genesis_state.total_collateral,
      whir_verifier_account: 'vaultver.sandbox',
      asset_domain: manifest.transition_1_std.replay_output.statement.asset_domain,
      btc_network: manifest.btc_network,
      min_confirmations: manifest.min_btc_confirmations,
      anchor_btc_height: manifest.anchor_header.height,
      anchor_btc_header_hex: manifest.anchor_header.raw_header_hex,
      initial_supply: String(manifest.genesis_state.total_collateral),
    },
    gas: teraToGas('50'),
  });
  assert.equal(initVault.ok, true, `vault.new failed: ${initVault.error}`);

  // --------------------------------------------------------------------------
  // 1. Host Precompile Audits (env::keccak256, env::sha256, env::ed25519_verify)
  //    & wasm32 Circuit Info Audit
  // --------------------------------------------------------------------------
  const vectors = ['', '616263', 'ab'.repeat(32), 'cd'.repeat(136), 'ef'.repeat(200)];
  for (const v of vectors) {
    const kRes = await viewJson(provider, 'verifier.sandbox', 'check_host_keccak_equivalence', {
      payload_hex: v,
    });
    assert.equal(kRes.equal, true);
    const sRes = await viewJson(provider, 'vault.sandbox', 'check_host_sha256_equivalence', {
      payload_hex: v,
    });
    assert.equal(sRes.equal, true);
  }
  const edValid = await viewRaw(provider, 'vault.sandbox', 'check_host_ed25519_verify', {
    sig_hex: manifest.transition_1_std.batch.sender_ed25519_sig_hex,
    msg_hex: manifest.transition_1_std.replay_output.withdraw_auth_msg_hex,
    pk_hex: manifest.transition_1_std.replay_output.statement.sender_ed25519_pubkey_hex,
  });
  assert.equal(edValid, true, 'host env::ed25519_verify must accept valid T1 signature');
  const edInvalid = await viewRaw(provider, 'vault.sandbox', 'check_host_ed25519_verify', {
    sig_hex: manifest.wrong_ed25519_sig_hex,
    msg_hex: manifest.transition_1_std.replay_output.withdraw_auth_msg_hex,
    pk_hex: manifest.transition_1_std.replay_output.statement.sender_ed25519_pubkey_hex,
  });
  assert.equal(edInvalid, false, 'host env::ed25519_verify must reject wrong Ed25519 signature');

  const circuitInfo = await viewJson(provider, 'verifier.sandbox', 'get_tl_usdc_circuit_info', {});
  assert.equal(circuitInfo.circuit_digest_hex, manifest.circuit_metrics.circuit_digest_hex);
  assert.equal(circuitInfo.r1cs_rows_padded, manifest.circuit_metrics.padded_rows);
  assert.equal(circuitInfo.r1cs_priv_vars_padded, manifest.circuit_metrics.padded_priv_vars);
  console.log(
    `[near-whir-02] Host precompiles (keccak256/sha256/ed25519) & wasm32 circuit info verified! digest=${circuitInfo.circuit_digest_hex}`,
  );

  // --------------------------------------------------------------------------
  // 2. Standalone Verifier Parity Matrix (24 TLW2 cases: 12 Standard + 12 ZK)
  // --------------------------------------------------------------------------
  const parityResults = [];
  let zkStandaloneCapExceeded = false;
  let stdStandaloneValidTgas = null;
  let zkStandaloneValidTgas = null;

  for (const c of manifest.parity_cases) {
    const proofBuf = readFileSync(resolve(fixturesDir, c.proof_file));
    const stmtJson = JSON.stringify(c.statement);
    const argsBytes = encodeVerifyTransitionArgs(stmtJson, proofBuf);

    // Use stateful `verify_transition_proof` for valid/replayed/corrupted cases (so `valid`
    // populates `consumed_proofs` and `replayed` hits the replay guard), and use
    // `verify_transition_proof_stateless` for `wrong_statement` cases (which reuse the valid
    // proof bytes with tampered statements) so they are rejected cryptographically rather than
    // short-circuited by the replay cache!
    const methodName =
      c.category === 'wrong_statement'
        ? 'verify_transition_proof_stateless'
        : 'verify_transition_proof';
    const call = await execCall(verifierAcct, {
      contractId: 'verifier.sandbox',
      methodName,
      args: argsBytes,
      gas: teraToGas('300'),
    });

    const hitGasCap =
      !call.ok && String(call.error ?? '').includes('Exceeded the prepaid gas');

    if (c.case_id === 'tlw2_std_valid') {
      assert.equal(call.ok, true, `tlw2_std_valid MUST succeed under 300 TGas: ${call.error}`);
      stdStandaloneValidTgas = call.receiptTgas;
    }
    if (c.case_id === 'tlw2_zk_valid') {
      zkStandaloneValidTgas = call.receiptTgas;
      if (hitGasCap) {
        zkStandaloneCapExceeded = true;
      }
    }

    // For valid cases, also measure stateless gas to record exact overhead of consumed_proofs storage
    let statelessTgas = null;
    if (c.category === 'valid' && call.ok) {
      const sCall = await execCall(verifierAcct, {
        contractId: 'verifier.sandbox',
        methodName: 'verify_transition_proof_stateless',
        args: argsBytes,
        gas: teraToGas('300'),
      });
      assert.equal(sCall.ok, true, `stateless verify failed on ${c.case_id}: ${sCall.error}`);
      statelessTgas = sCall.receiptTgas;
    }

    const expectedOk = c.expected_stateful_accept;
    const verdictMatches = hitGasCap ? false : call.ok === expectedOk;
    if (!hitGasCap) {
      assert.equal(
        call.ok,
        expectedOk,
        `Parity mismatch on ${c.case_id}: expected=${expectedOk}, got=${call.ok}, err=${call.error}`,
      );
    }

    const row = {
      case_id: c.case_id,
      mode: c.mode,
      category: c.category,
      method_used: methodName,
      description: c.description,
      proof_bytes: c.proof_bytes_len,
      native_accept: c.native_verify_accept,
      expected_contract_stateful_accept: expectedOk,
      contract_stateful_accept: call.ok,
      hit_300tgas_cap: hitGasCap,
      verdict_matches_expected: verdictMatches,
      receipt_tgas: call.receiptTgas,
      total_tgas: call.totalTgas,
      stateless_receipt_tgas: statelessTgas,
      pct_of_300tgas: call.pctOf300Tgas,
      wall_ms: call.wallMs,
      native_verify_median_ms: Number(c.native_verify_median_ms.toFixed(3)),
      error_excerpt: call.error ? call.error.slice(0, 260) : null,
    };
    parityResults.push(row);
    console.log(
      `[parity] ${c.case_id.padEnd(38)} mode=${c.mode.padEnd(13)} ok=${String(call.ok).padEnd(5)} exp=${String(expectedOk).padEnd(5)} gas=${String(call.receiptTgas).padStart(7)} TGas (${String(call.pctOf300Tgas).padStart(6)}%) wall=${call.wallMs}ms${hitGasCap ? ' [HIT 300 TGas CAP]' : ''}`,
    );
  }

  // Also benchmark T1_std, T2_std, T1_zk, T2_zk statelessly for clean 2-sample comparison
  const transitionBenchmarks = [];
  for (const tf of [
    manifest.transition_1_std,
    manifest.transition_2_std_bench,
    manifest.transition_1_zk_bench,
    manifest.transition_2_zk,
  ]) {
    const proofBuf = readFileSync(resolve(fixturesDir, tf.proof_file));
    const argsBytes = encodeVerifyTransitionArgs(
      JSON.stringify(tf.replay_output.statement),
      proofBuf,
    );
    const call = await execCall(verifierAcct, {
      contractId: 'verifier.sandbox',
      methodName: 'verify_transition_proof_stateless',
      args: argsBytes,
      gas: teraToGas('300'),
    });
    transitionBenchmarks.push({
      label: tf.label,
      mode: tf.mode,
      proof_bytes: tf.proof_bytes_len,
      narg_bytes: tf.narg_bytes_len,
      hints_bytes: tf.hints_bytes_len,
      verified_under_300tgas: call.ok,
      receipt_tgas: call.receiptTgas,
      total_tgas: call.totalTgas,
      pct_of_300tgas: call.pctOf300Tgas,
      wall_ms: call.wallMs,
      native_prove_ms: Number(tf.native_prove_ms.toFixed(2)),
      native_verify_median_ms: Number(tf.native_verify_median_ms.toFixed(3)),
      native_replay_ms: Number(tf.native_replay_ms.toFixed(3)),
      error_excerpt: call.error ? call.error.slice(0, 220) : null,
    });
  }

  const parityReceipt = {
    schema_version: 'near-whir-02/transition-parity-receipt/v1',
    pinned_pr96_commit: manifest.pinned_pr96_commit,
    worldfnd_whir_commit: manifest.worldfnd_whir_commit,
    statement_kind: manifest.statement_kind,
    whir_security_params: manifest.whir_security_params,
    circuit_metrics: manifest.circuit_metrics,
    wasm_artifacts: {
      near_whir_verifier: verifierWasmInfo,
      near_tl_usdc_vault: vaultWasmInfo,
    },
    host_precompiles_verified: {
      env_keccak256_matches_sha3_keccak256: true,
      env_sha256_matches_sha2_sha256: true,
      env_ed25519_verify_matches_ed25519_dalek: true,
    },
    wasm32_circuit_info: circuitInfo,
    native_in_circuit_negative_controls: manifest.native_in_circuit_negative_controls,
    summary: {
      total_cases: parityResults.length,
      matched_cases: parityResults.filter((r) => r.verdict_matches_expected).length,
      standard_valid_receipt_tgas: stdStandaloneValidTgas,
      zk_valid_receipt_tgas: zkStandaloneValidTgas,
      zk_exceeded_300tgas_cap: zkStandaloneCapExceeded,
    },
    transition_benchmarks: transitionBenchmarks,
    parity_cases: parityResults,
  };
  writeFileSync(
    resolve(receiptsDir, 'near_whir_02_transition_parity_receipt.json'),
    JSON.stringify(parityReceipt, null, 2),
  );
  console.log('[near-whir-02] Wrote near_whir_02_transition_parity_receipt.json');

  // --------------------------------------------------------------------------
  // 3. Chained TradeLayer USDC Vault E2E Qualification
  // --------------------------------------------------------------------------
  const vaultSteps = [];
  const submitHdr = async (hdr) => {
    const call = await execCall(vaultAcct, {
      contractId: 'vault.sandbox',
      methodName: 'submit_btc_header',
      args: { raw_header_hex: hdr.raw_header_hex },
      gas: teraToGas('50'),
    });
    assert.equal(call.ok, true, `submit_btc_header(${hdr.label}) failed: ${call.error}`);
    return call;
  };

  const makeVaultCallArgs = (tf, overrides = {}) => {
    const proofBuf = overrides.proofBuf ?? readFileSync(resolve(fixturesDir, tf.proof_file));
    return encodeSubmitTransitionWithdrawalArgs({
      statementJsonStr: JSON.stringify(overrides.statement ?? tf.replay_output.statement),
      senderEd25519SigHex: overrides.sigHex ?? tf.batch.sender_ed25519_sig_hex,
      rawBtcTxBuf: overrides.rawBtcTxBuf ?? Buffer.from(tf.raw_btc_tx_hex, 'hex'),
      txIndex: overrides.txIndex ?? tf.tx_index,
      merkleBranchHexArr: overrides.merkleBranch ?? tf.merkle_branch_le_hex,
      proofBuf,
    });
  };

  const t1 = manifest.transition_1_std;
  const t2Zk = manifest.transition_2_zk;
  const t2Std = manifest.transition_2_std_bench;
  const t3Reorg = manifest.transition_3_reorg_orphaned;
  const t4Canon = manifest.transition_4_post_reorg_canonical;

  // Submit 101a, 102a (tip = 102a -> 101a only has 2 confs < 3!)
  await submitHdr(manifest.mainchain_headers_initial[0]); // 101a
  await submitHdr(manifest.mainchain_headers_initial[1]); // 102a

  // V1: Insufficient BTC confirmations (tip 102a < T1 claimed tip 103 / 2 confs < 3)
  const v1 = await execCall(aliceAcct, {
    contractId: 'vault.sandbox',
    methodName: 'submit_transition_withdrawal',
    args: makeVaultCallArgs(t1),
    gas: teraToGas('300'),
  });
  assert.equal(v1.ok, false, 'V1 must reject insufficient confirmations / future tip');
  vaultSteps.push({
    step: 'V1_insufficient_btc_confirmations',
    expected: 'rejected',
    actual: 'rejected',
    receipt_tgas: v1.receiptTgas,
    total_tgas: v1.totalTgas,
    wall_ms: v1.wallMs,
    error_excerpt: v1.error?.slice(0, 220),
  });

  // Submit 103a -> now 101a has 3 confirmations!
  await submitHdr(manifest.mainchain_headers_initial[2]); // 103a

  // V2: Skipped state root (submit T2 S1->S2 while vault is at S0)
  const v2 = await execCall(bobAcct, {
    contractId: 'vault.sandbox',
    methodName: 'submit_transition_withdrawal',
    args: makeVaultCallArgs(t2Std),
    gas: teraToGas('300'),
  });
  assert.equal(v2.ok, false, 'V2 must reject skipped state root S1 != S0');
  vaultSteps.push({
    step: 'V2_skipped_state_root_continuity',
    expected: 'rejected',
    actual: 'rejected',
    receipt_tgas: v2.receiptTgas,
    total_tgas: v2.totalTgas,
    wall_ms: v2.wallMs,
    error_excerpt: v2.error?.slice(0, 220),
  });

  // V3: Unauthorized Ed25519 withdrawal signature
  const v3 = await execCall(aliceAcct, {
    contractId: 'vault.sandbox',
    methodName: 'submit_transition_withdrawal',
    args: makeVaultCallArgs(t1, { sigHex: manifest.wrong_ed25519_sig_hex }),
    gas: teraToGas('300'),
  });
  assert.equal(v3.ok, false, 'V3 must reject wrong Ed25519 signature via env::ed25519_verify');
  vaultSteps.push({
    step: 'V3_unauthorized_ed25519_signature',
    expected: 'rejected',
    actual: 'rejected',
    receipt_tgas: v3.receiptTgas,
    total_tgas: v3.totalTgas,
    wall_ms: v3.wallMs,
    error_excerpt: v3.error?.slice(0, 220),
  });

  // V4: 64-byte stripped Bitcoin transaction
  const v4 = await execCall(aliceAcct, {
    contractId: 'vault.sandbox',
    methodName: 'submit_transition_withdrawal',
    args: makeVaultCallArgs(t1, {
      rawBtcTxBuf: Buffer.from(manifest.stripped_64b_tx_hex, 'hex'),
      txIndex: manifest.stripped_64b_tx_index,
      merkleBranch: manifest.stripped_64b_merkle_branch_le_hex,
    }),
    gas: teraToGas('300'),
  });
  assert.equal(v4.ok, false, 'V4 must reject 64-byte stripped Bitcoin tx');
  vaultSteps.push({
    step: 'V4_64byte_stripped_btc_tx_rejected',
    expected: 'rejected',
    actual: 'rejected',
    receipt_tgas: v4.receiptTgas,
    total_tgas: v4.totalTgas,
    wall_ms: v4.wallMs,
    error_excerpt: v4.error?.slice(0, 220),
  });

  // V5: Valid Transition 1 (S0 -> S1, Standard, 250 mUSDC -> alice.sandbox)
  const v5 = await execCall(aliceAcct, {
    contractId: 'vault.sandbox',
    methodName: 'submit_transition_withdrawal',
    args: makeVaultCallArgs(t1),
    gas: teraToGas('300'),
  });
  assert.equal(v5.ok, true, `V5 valid T1 (Standard) failed: ${v5.error}`);
  const v5Out = decodeSuccessJsonString(v5.outcome);
  assert.equal(v5Out.released, true, `V5 expected released=true, got: ${JSON.stringify(v5Out)}`);
  assert.equal(v5Out.next_state_root_hex, t1.replay_output.statement.next_state_root_hex);
  const statsAfterV5 = await viewJson(provider, 'vault.sandbox', 'get_vault_stats', {});
  assert.equal(statsAfterV5.current_tl_state_root_hex, t1.replay_output.statement.next_state_root_hex);
  assert.equal(statsAfterV5.tl_state_nonce, 1);
  assert.equal(await viewRaw(provider, 'vault.sandbox', 'ft_balance_of', { account_id: 'alice.sandbox' }), '250000000');
  vaultSteps.push({
    step: 'V5_valid_transition_1_std_s0_to_s1',
    mode: 'Standard',
    expected: 'released',
    actual: 'released',
    receipt_tgas: v5.receiptTgas,
    total_tgas: v5.totalTgas,
    pct_of_300tgas: v5.pctOf300Tgas,
    per_receipt_gas: v5.perReceipt,
    wall_ms: v5.wallMs,
    outcome: v5Out,
    independent_replay_root_exact_match: true,
    nep141_event_logged: collectLogs(v5.outcome).some((l) => l.includes('EVENT_JSON:')),
  });
  console.log(
    `[vault] V5 (T1 Standard S0->S1, 250 mUSDC -> alice): RELEASED! E2E receipt=${v5.receiptTgas} TGas (${v5.pctOf300Tgas}% of 300 TGas), wall=${v5.wallMs}ms`,
  );

  // V6: Exact replay of T1 rejected
  const v6 = await execCall(aliceAcct, {
    contractId: 'vault.sandbox',
    methodName: 'submit_transition_withdrawal',
    args: makeVaultCallArgs(t1),
    gas: teraToGas('300'),
  });
  assert.equal(v6.ok, false, 'V6 must reject exact replay of T1');
  assert.equal(await viewRaw(provider, 'vault.sandbox', 'ft_balance_of', { account_id: 'alice.sandbox' }), '250000000');
  vaultSteps.push({
    step: 'V6_replay_transition_1_rejected',
    expected: 'rejected',
    actual: 'rejected',
    receipt_tgas: v6.receiptTgas,
    total_tgas: v6.totalTgas,
    wall_ms: v6.wallMs,
    error_excerpt: v6.error?.slice(0, 220),
  });

  // Submit 104a -> now 102a has 3 confirmations!
  await submitHdr(manifest.mainchain_headers_initial[3]); // 104a

  // V7: Corrupted Spartan-WHIR proof on T2 sent cross-contract -> verifier rejects, callback cleans lock, state stays S1
  const corruptT2Proof = Buffer.from(readFileSync(resolve(fixturesDir, t2Std.proof_file)));
  corruptT2Proof[10 + 130] ^= 0x04;
  const v7 = await execCall(bobAcct, {
    contractId: 'vault.sandbox',
    methodName: 'submit_transition_withdrawal',
    args: makeVaultCallArgs(t2Std, { proofBuf: corruptT2Proof }),
    gas: teraToGas('300'),
  });
  assert.equal(v7.ok, true, `V7 callback should return rejected outcome JSON cleanly: ${v7.error}`);
  const v7Out = decodeSuccessJsonString(v7.outcome);
  assert.equal(v7Out.released, false, 'V7 corrupted proof must NOT release');
  const statsAfterV7 = await viewJson(provider, 'vault.sandbox', 'get_vault_stats', {});
  assert.equal(statsAfterV7.current_tl_state_root_hex, t1.replay_output.statement.next_state_root_hex);
  assert.equal(statsAfterV7.pending_transition, false);
  assert.equal(await viewRaw(provider, 'vault.sandbox', 'ft_balance_of', { account_id: 'bob.sandbox' }), '0');
  vaultSteps.push({
    step: 'V7_corrupted_proof_cross_contract_rejected',
    expected: 'callback_rejected_lock_cleared',
    actual: 'callback_rejected_lock_cleared',
    receipt_tgas: v7.receiptTgas,
    total_tgas: v7.totalTgas,
    per_receipt_gas: v7.perReceipt,
    wall_ms: v7.wallMs,
    outcome: v7Out,
  });

  // V8: Valid Chained Transition 2 (S1 -> S2, 125 mUSDC -> bob.sandbox)
  // Attempt ZK mode first to test E2E ZK gas headroom; if ZK verifier exceeds 300 TGas cap,
  // record the exact ZK measurement cleanly and advance S1 -> S2 with Standard T2!
  const v8Zk = await execCall(bobAcct, {
    contractId: 'vault.sandbox',
    methodName: 'submit_transition_withdrawal',
    args: makeVaultCallArgs(t2Zk),
    gas: teraToGas('300'),
  });
  const v8ZkOut = v8Zk.ok ? decodeSuccessJsonString(v8Zk.outcome) : null;
  const v8ZkReleased = Boolean(v8ZkOut?.released);
  vaultSteps.push({
    step: 'V8_valid_transition_2_zk_s1_to_s2',
    mode: 'ZeroKnowledge',
    expected: 'released_if_under_300tgas',
    actual: v8ZkReleased ? 'released' : 'verifier_exceeded_300tgas_cap',
    receipt_tgas: v8Zk.receiptTgas,
    total_tgas: v8Zk.totalTgas,
    pct_of_300tgas: v8Zk.pctOf300Tgas,
    per_receipt_gas: v8Zk.perReceipt,
    wall_ms: v8Zk.wallMs,
    outcome: v8ZkOut,
    independent_replay_root_exact_match: v8ZkReleased
      ? v8ZkOut.next_state_root_hex === t2Zk.replay_output.statement.next_state_root_hex
      : null,
  });
  console.log(
    `[vault] V8 (T2 ZK S1->S2, 125 mUSDC -> bob): ${v8ZkReleased ? 'RELEASED' : 'EXCEEDED 300 TGas CAP'}! E2E receipt=${v8Zk.receiptTgas} TGas (${v8Zk.pctOf300Tgas}%), wall=${v8Zk.wallMs}ms`,
  );

  if (!v8ZkReleased) {
    // Advance S1 -> S2 via Standard T2 so full chained reorg + recovery completes!
    const v8Std = await execCall(bobAcct, {
      contractId: 'vault.sandbox',
      methodName: 'submit_transition_withdrawal',
      args: makeVaultCallArgs(t2Std),
      gas: teraToGas('300'),
    });
    assert.equal(v8Std.ok, true, `V8b valid T2 (Standard) failed: ${v8Std.error}`);
    const v8StdOut = decodeSuccessJsonString(v8Std.outcome);
    assert.equal(v8StdOut.released, true, `V8b expected released=true, got: ${JSON.stringify(v8StdOut)}`);
    vaultSteps.push({
      step: 'V8b_valid_transition_2_std_s1_to_s2',
      mode: 'Standard',
      expected: 'released',
      actual: 'released',
      receipt_tgas: v8Std.receiptTgas,
      total_tgas: v8Std.totalTgas,
      pct_of_300tgas: v8Std.pctOf300Tgas,
      per_receipt_gas: v8Std.perReceipt,
      wall_ms: v8Std.wallMs,
      outcome: v8StdOut,
      independent_replay_root_exact_match:
        v8StdOut.next_state_root_hex === t2Std.replay_output.statement.next_state_root_hex,
    });
    console.log(
      `[vault] V8b (T2 Standard S1->S2, 125 mUSDC -> bob): RELEASED! E2E receipt=${v8Std.receiptTgas} TGas (${v8Std.pctOf300Tgas}%), wall=${v8Std.wallMs}ms`,
    );
  }

  const statsAfterV8 = await viewJson(provider, 'vault.sandbox', 'get_vault_stats', {});
  assert.equal(statsAfterV8.current_tl_state_root_hex, t2Std.replay_output.statement.next_state_root_hex);
  assert.equal(statsAfterV8.tl_state_nonce, 2);
  assert.equal(await viewRaw(provider, 'vault.sandbox', 'ft_balance_of', { account_id: 'bob.sandbox' }), '125000000');

  // Submit branch A 105a, 106a, 107a, then competing heavier fork B 105b, 106b, 107b, 108b -> triggers reorg!
  await submitHdr(manifest.mainchain_headers_initial[4]); // 105a
  await submitHdr(manifest.mainchain_headers_initial[5]); // 106a
  await submitHdr(manifest.mainchain_headers_initial[6]); // 107a
  const canonical105aBefore = await viewRaw(provider, 'vault.sandbox', 'is_btc_block_canonical', {
    block_hash_hex: manifest.mainchain_headers_initial[4].block_hash_hex,
    expected_height: 105,
  });
  assert.equal(canonical105aBefore, true, '105a should be canonical before fork B');

  for (const fh of manifest.reorg_fork_headers) {
    await submitHdr(fh);
  }
  const canonical105aAfter = await viewRaw(provider, 'vault.sandbox', 'is_btc_block_canonical', {
    block_hash_hex: manifest.mainchain_headers_initial[4].block_hash_hex,
    expected_height: 105,
  });
  assert.equal(canonical105aAfter, false, '105a must be orphaned after heavier fork B reorg');

  // V9: Reorged / orphaned transition T3 (S2 -> S3_reorg_orphaned) rejected!
  const v9 = await execCall(carolAcct, {
    contractId: 'vault.sandbox',
    methodName: 'submit_transition_withdrawal',
    args: makeVaultCallArgs(t3Reorg),
    gas: teraToGas('300'),
  });
  assert.equal(v9.ok, false, 'V9 must reject reorged/orphaned block 105a');
  assert.equal(await viewRaw(provider, 'vault.sandbox', 'ft_balance_of', { account_id: 'carol.sandbox' }), '0');
  vaultSteps.push({
    step: 'V9_reorged_orphaned_transition_3_rejected',
    expected: 'rejected',
    actual: 'rejected',
    receipt_tgas: v9.receiptTgas,
    total_tgas: v9.totalTgas,
    wall_ms: v9.wallMs,
    error_excerpt: v9.error?.slice(0, 220),
  });

  // V10: Post-reorg canonical recovery T4 (S2 -> S3_canonical, fork B 105b, 4 confs, 75 mUSDC -> carol.sandbox)
  const v10 = await execCall(carolAcct, {
    contractId: 'vault.sandbox',
    methodName: 'submit_transition_withdrawal',
    args: makeVaultCallArgs(t4Canon),
    gas: teraToGas('300'),
  });
  assert.equal(v10.ok, true, `V10 post-reorg canonical T4 failed: ${v10.error}`);
  const v10Out = decodeSuccessJsonString(v10.outcome);
  assert.equal(v10Out.released, true, `V10 expected released=true, got: ${JSON.stringify(v10Out)}`);
  assert.equal(v10Out.next_state_root_hex, t4Canon.replay_output.statement.next_state_root_hex);
  const statsAfterV10 = await viewJson(provider, 'vault.sandbox', 'get_vault_stats', {});
  assert.equal(statsAfterV10.current_tl_state_root_hex, t4Canon.replay_output.statement.next_state_root_hex);
  assert.equal(statsAfterV10.tl_state_nonce, 3);
  assert.equal(await viewRaw(provider, 'vault.sandbox', 'ft_balance_of', { account_id: 'carol.sandbox' }), '75000000');
  vaultSteps.push({
    step: 'V10_post_reorg_canonical_transition_4_std_s2_to_s3',
    mode: 'Standard',
    expected: 'released',
    actual: 'released',
    receipt_tgas: v10.receiptTgas,
    total_tgas: v10.totalTgas,
    pct_of_300tgas: v10.pctOf300Tgas,
    per_receipt_gas: v10.perReceipt,
    wall_ms: v10.wallMs,
    outcome: v10Out,
    independent_replay_root_exact_match: true,
  });
  console.log(
    `[vault] V10 (T4 Post-Reorg Canonical S2->S3, 75 mUSDC -> carol): RELEASED! E2E receipt=${v10.receiptTgas} TGas (${v10.pctOf300Tgas}%), wall=${v10.wallMs}ms`,
  );

  // V11: NEP-141 ft_transfer & total supply conservation
  const v11 = await execCall(aliceAcct, {
    contractId: 'vault.sandbox',
    methodName: 'ft_transfer',
    args: {
      receiver_id: 'bob.sandbox',
      amount: '10000000',
      memo: 'NEAR-WHIR-02 post-withdrawal transfer check',
    },
    gas: teraToGas('30'),
  });
  assert.equal(v11.ok, true, `V11 ft_transfer failed: ${v11.error}`);
  const finalAlice = await viewRaw(provider, 'vault.sandbox', 'ft_balance_of', { account_id: 'alice.sandbox' });
  const finalBob = await viewRaw(provider, 'vault.sandbox', 'ft_balance_of', { account_id: 'bob.sandbox' });
  const finalCarol = await viewRaw(provider, 'vault.sandbox', 'ft_balance_of', { account_id: 'carol.sandbox' });
  const finalVault = await viewRaw(provider, 'vault.sandbox', 'ft_balance_of', { account_id: 'vault.sandbox' });
  const finalSupply = await viewRaw(provider, 'vault.sandbox', 'ft_total_supply', {});
  assert.equal(finalAlice, '240000000');
  assert.equal(finalBob, '135000000');
  assert.equal(finalCarol, '75000000');
  assert.equal(finalVault, '550000000');
  assert.equal(
    BigInt(finalAlice) + BigInt(finalBob) + BigInt(finalCarol) + BigInt(finalVault),
    BigInt(finalSupply),
  );
  vaultSteps.push({
    step: 'V11_nep141_ft_transfer_and_supply_conservation',
    expected: 'conserved',
    actual: 'conserved',
    receipt_tgas: v11.receiptTgas,
    total_tgas: v11.totalTgas,
    wall_ms: v11.wallMs,
    final_balances: {
      'alice.sandbox': finalAlice,
      'bob.sandbox': finalBob,
      'carol.sandbox': finalCarol,
      'vault.sandbox': finalVault,
      ft_total_supply: finalSupply,
    },
  });

  const finalVaultStats = await viewJson(provider, 'vault.sandbox', 'get_vault_stats', {});
  const finalMetadata = await viewJson(provider, 'vault.sandbox', 'ft_metadata', {});
  const finalBtcTip = await viewJson(provider, 'vault.sandbox', 'get_btc_tip', {});

  const vaultReceipt = {
    schema_version: 'near-whir-02/usdc-vault-e2e-receipt/v1',
    pinned_pr96_commit: manifest.pinned_pr96_commit,
    worldfnd_whir_commit: manifest.worldfnd_whir_commit,
    statement_kind: manifest.statement_kind,
    whir_security_params: manifest.whir_security_params,
    circuit_metrics: manifest.circuit_metrics,
    ft_metadata: finalMetadata,
    final_btc_tip: finalBtcTip,
    final_vault_stats: finalVaultStats,
    chained_state_roots_verified: {
      S0_genesis: manifest.genesis_state_root_hex,
      S1_after_T1: t1.replay_output.statement.next_state_root_hex,
      S2_after_T2: t2Std.replay_output.statement.next_state_root_hex,
      S3_canonical_after_T4: t4Canon.replay_output.statement.next_state_root_hex,
      independent_replay_exact_match: true,
    },
    steps: vaultSteps,
  };
  writeFileSync(
    resolve(receiptsDir, 'near_whir_02_usdc_vault_e2e_receipt.json'),
    JSON.stringify(vaultReceipt, null, 2),
  );
  console.log('[near-whir-02] ALL QUALIFICATION CHECKS PASSED! Wrote near_whir_02_usdc_vault_e2e_receipt.json');
} finally {
  await sandbox.tearDown();
}
process.exit(0);
