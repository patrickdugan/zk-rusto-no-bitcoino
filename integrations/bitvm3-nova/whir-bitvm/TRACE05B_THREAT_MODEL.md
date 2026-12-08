# WHIR-TRACE-05B Threat Model & Separate Adversarial Audits

> **Scope**: Independent fraud evidence, separated-role all-real V2 leaf garbling, conditional statistical garbling soundness, and compact funded Bitcoin Core regtest adjudication for the pinned `r1_f6_4_p16` (`116`-bit classical `JohnsonBound`) Spartan-WHIR verifier (`program_id = f1a9174352fcebe64bd0cced6a47f05d075e2c8946b7f435609fc703863985d6`, `code_root = 2ac9369ae9defeffdb95e43a0bed9847ffd44bf4bf1740d6ebde557567c7386d`, `vk_sha256 = 2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271`).
>
> **Non-claims**: All unqualified capability flags remain `false` (`label_acquisition_qualified = false`, `statistical_garbling_qualified = false`, `full_trace_routing_verified = false`, `full_bitcoin_bisection_enforced = false`, `formal_implementation_refinement = false`, `pq_security_qualified = false`, `production_ready = false`).

---

## 1. Roles, Trust Boundaries, and Process Isolation

| Role | OS Process & Private State | Public Inputs Permitted | Prohibited Data (Must Never Receive) |
|---|---|---|---|
| **Operator (Garbler / Prover-Asserter)** | `operator-prepare-window`, `operator-open`, `operator-honest-reclaim`; owns `operator_private/` (`op_priv`, garbler master seeds, inactive input labels, secret output labels, `Delta`, optional fault-injection index) | Pinned `program_id`, `code_root`, `vk_sha256`, `profile_id`, `proof_bin`, `public_inputs`, Challenger CnC `nonce`, funded `Tx0_Bond` outpoint | Challenger private key (`ch_priv`), post-funding presigning keys (deleted pre-funding) |
| **Setup / Presigning Committee (Pre-Funding Only)** | Pre-funding Taproot graph builder (`Arms A/B/C`); owns `presign_priv` **strictly before** `Tx0_Bond` broadcast, then deletes `presign_priv` (`None`) | Operator & Challenger public keys, public leaf `output_commit_true/false`, public `step_bind_digest`, public `window_commit` | Secret output labels, garbler seeds, `Delta`, inactive input labels |
| **Challenger (Evaluator / Verifier)** | `challenger-select`, `challenger-derive`; owns `ch_priv` and isolated `challenger_work/` | `public_da/` ONLY: `setup_public.json`, `window_da_bundle.bin`, `cnc_revealed.json`, `step_{j}_ciphertexts.bin`, `step_{j}_active_input_labels.bin`, and Bitcoin Core regtest chain state | **NEVER** receives `accept_label`, `reject_label`, garbler finalized seeds, inactive input labels, `Delta`, `op_priv`, `presign_priv`, or hidden fault index `j*` |

**Audit enforcement**: Every `trace05b_roles` subcommand records an explicit `file_access_audit` listing every path read/written and asserts that `challenger-*` processes only read paths rooted under `public_da/` and that `public_da/` contains zero secret output labels, zero finalized garbler seeds, zero inactive labels, and zero fault-index hints.

---

## 2. Adversarial Surface & Binding Assumptions

### 2.1 Cryptographic & Statement Bindings (Every Disputed Leaf `j`)
Each terminal leaf `j in [0, W)` commits to a canonical domain-separated `step_bind_preimage`:
```text
step_bind_preimage(j) = SHA256(
    "WHIR-TRACE-05B/step-bind/v1"
 || session_id          (32B, unique per funded session + funding outpoint)
 || funding_txid_le     (32B) || funding_vout_le (4B)
 || program_id          (32B, commits ISA, relation, profile, VK, code_root, code_len, terminal_pc, proof_len, max_steps)
 || code_root           (32B)
 || vk_sha256           (32B)
 || profile_id          (UTF-8)
 || proof_tape_root     (32B)
 || statement_vk_root   (32B, commits program_id, vk_sha256, public_inputs, raw_word_len)
 || committed_root      (32B, window checkpoint Merkle root)
 || t0_le (4B) || W_le (4B) || rel_idx_le (4B) || step_kind_code (1B)
 || prev_sh(j)          (32B)
 || claimed_next_sh(j)  (32B)
 || ct_merkle_root(j)   (32B)
 || input_commits_root(j) (32B)
 || sibling_commit(j)   (32B)
)
```
Bitcoin Tapscript enforces:
- **Disprove / Slash leaf**: `OP_SHA256 <output_commit_false(j)> OP_EQUALVERIFY OP_SHA256 <SHA256(step_bind_preimage(j))> OP_EQUALVERIFY <ch_pk> OP_CHECKSIG`.
- **Honest Defend leaf**: `<CSV_CLAIM> OP_CHECKSEQUENCEVERIFY OP_DROP OP_SHA256 <output_commit_true(j)> OP_EQUALVERIFY OP_SHA256 <SHA256(step_bind_preimage(j))> OP_EQUALVERIFY <op_pk> OP_CHECKSIG`.

Any hostile mutation to `program_id`, `code_root`, `vk_sha256`, `profile_id`, `proof_tape_root`, `statement_vk_root`, `committed_root`, `rel_idx`, `step_kind`, `prev_sh`, `claimed_next_sh`, `ct_merkle_root`, `input_commits_root`, `session_id`, or `funding_outpoint` changes `step_bind_preimage(j)` (failing L1 `OP_EQUALVERIFY`) and/or fails V2 circuit / `InputCommitmentTree` authentication.

### 2.2 Post-Commit Circuit Selection (Cut-and-Choose)
1. **Commit-before-select**: Operator publishes `commit1[0..n]` (each committing to `ciphertext_blake3`, `input_commitments` root, `output_commit_true`, `output_commit_false`, `gate_hasher_salt`, `true/false_constant`) in `public_da/setup_public.json`.
2. **Unpredictable selection**: Separate process `challenger-select` reads `setup_public.json` and emits fresh `nonce` determining which `k` of `n` instances remain finalized and which `n - k` instances are opened.
3. **Opening & regarbling**: Operator opens seeds for the `n - k` opened instances (`cnc_revealed.json`). Challenger deterministically regarbles all `n - k` opened instances and rejects if ANY commitment mismatches `commit1`.
4. **Parameter distinction**:
   - Gate G1 all-real window execution uses `n = 4, k = 1` (**infrastructure smoke only** — `2` bits of CnC soundness, NOT cryptographically sound against a dishonest garbler!).
   - Gate G2 quantifies exact majority-of-`k` combinatorics (`n = 408, k = 204` for `128.294447` bits single-dispute; `n = 472, k = 236` for `148.216181` bits clearing `128` bits after a `2^20` union bound) and compares against authenticated garbling.

### 2.3 Input Consistency & Label Acquisition Boundary (Explicit Gap!)
- **What IS enforced in TRACE-05B G1**:
  1. For each leaf `j`, the Operator publishes ONLY the single active input label `L_{w, b_w}` per input wire `w` matching the Operator's own asserted witness bit `b_w` (from `window_da_bundle.bin`), never the inactive label.
  2. Challenger independently re-encodes `expected_bits = encode_step_witness_v2_bits(prev_sh, claimed_next_sh, witness_j)` from `public_da/window_da_bundle.bin`, verifies `SHA256(L_{w, b_w}) == commit_for_bit(w, expected_bits[w])` against `InputCommitmentTree` (`input_commits_merkle_root`), verifies the streamed ciphertext file against `ciphertext_blake3` and `ciphertext_merkle_root`, and evaluates the finalized circuit to derive the 16-byte output label (`reject_label` if invalid, `accept_label` if valid).
  3. Cross-instance label substitution (feeding labels from another leaf `j' != j` or another session) fails `InputCommitmentTree` verification and produces garbage output labels that fail `OP_SHA256 <output_commit_false(j)> OP_EQUALVERIFY`.
- **What is NOT yet enforced on Bitcoin L1 (`label_acquisition_qualified = false`)**:
  - Stock `garbled-snark-verifier` + stock Bitcoin Script lacks an on-chain Winternitz/Lamport bit-commitment or adaptor-OT mechanism compelling a malicious Operator to reveal all `11,460–21,956` active input wire labels *on-chain* after `Tx0_Bond` is funded.
  - Therefore, TRACE-05B G1 assumes either (a) **pre-funding active-label & DA publication** (the Challenger checks completeness and `InputCommitmentTree` consistency of `public_da/` before co-signing/funding `Tx0_Bond`), or (b) an **explicit DA refusal timeout branch** (`Leaf_DA_Timeout`) if the Operator withholds witness/label DA after challenge. Achieving `label_acquisition_qualified = true` requires an L1-enforced bit-commitment / adaptor-OT protocol plus an input-consistency proof across all `k` evaluated instances.

### 2.4 Data Availability, Fees, Timelocks, and Reorgs
- **DA**: Challenger must obtain the full `window_da_bundle.bin`, `step_{j}_ciphertexts.bin`, and `step_{j}_active_input_labels.bin` before the challenge/disprove CSV window expires. If Operator withholds DA, Challenger claims `Leaf_DA_Timeout` after `CSV_DA = 4` blocks (regtest; mainnet deployment would require substantially longer windows, e.g. `144–1008` blocks, subject to fee-spike censorship analysis).
- **Fees & Pinning**: Pre-signed transactions in Arms A/B use explicit `P2A` / anchor outputs or fixed fee-rate assumptions; under fee exhaustion (`0`-fee parent), `submitpackage` CPFP recovery is validated on Bitcoin Core `31.1.0` regtest (`TRUC`/package relay assumptions remain operational constraints, not cryptographic guarantees).
- **Reorgs & Restarts**: Relative timelocks (`OP_CHECKSEQUENCEVERIFY`) and `Tx0_Bond` outpoint binding (`session_id` commits funding txid/vout) ensure that a reorg changing the funding outpoint invalidates pre-signed children, while a reorg preserving `Tx0_Bond` allows clean replay of the deterministic pre-signed route after `bitcoind` restart.

---

## 3. Separate Adversarial Audits

### 3.1 Malicious Garbler / Operator Audit
| Attack Vector | Mechanism / Goal | Defense in TRACE-05B | Residual Risk / Status |
|---|---|---|---|
| **Corrupt VM state / opcode / root / proof** | Publish invalid `claimed_next_sh` at arbitrary step `j* in [0, W)` | Challenger independently replays V2 ISA on `public_da/window_da_bundle.bin`, locates `j*`, evaluates real garbled circuit `j*`, derives `reject_label`, slashes on L1 | **Closed** for all `W` real leaves in tested window (`all_real_leaf_coverage = true`, `independently_derived_fraud_witness = true`) |
| **Dishonest garbler: corrupt ciphertext / malformed circuit** | Alter finalized circuit gates or ciphertexts so false transition outputs `accept_label` or garbage | Caught by (1) CnC regarbling of opened `n - k` instances (in `n=4, k=1` smoke, `3/4` detection; in G2 majority-of-`k`, exponential bound), AND (2) ciphertext `blake3` / `ct_merkle_root` commitment verification before evaluation | **Not cryptographically sound at `n=4, k=1` smoke** (`statistical_garbling_qualified = false`); requires G2 `n=408/472` majority-of-`k` OR authenticated garbling + terminal L1 witness reduction |
| **Withhold active input labels or DA after funding** | Refuse to release `window_da_bundle.bin` or `step_{j*}_active_input_labels.bin` | Pre-funding DA completeness check + L1 `Leaf_DA_Timeout` slash branch | **Explicit gap**: no L1-enforced per-wire bit-commitment/OT (`label_acquisition_qualified = false`) |
| **Input inconsistency across `k` majority instances** | Feed honest bits to `b` instances and forged bits to `k - b` instances | Cross-instance input-commitment binding / consistent-input check (tested empirically in G2 `tests/trace05b_g2_majority_and_auth_garble.rs`) | Requires full authenticated input-consistency primitive on L1 for `statistical_garbling_qualified = true` |
| **Equivocate on input wire (reveal both `L_0, L_1`)** | Attempt to supply inconsistent bits | `EquivocationSlashProof` recovers Free-XOR `Delta = L_0 XOR L_1` and proves double-opening against `InputCommitmentTree` | Enforced in `bitvm3.rs` |
| **Substitute stale session / wrong outpoint / wrong VK / wrong profile** | Reuse garbled artifacts or proofs from another batch/profile | `step_bind_preimage` commits `session_id`, `funding_outpoint`, `program_id`, `code_root`, `vk_sha256`, `profile_id`, `proof_tape_root`, `statement_vk_root` | **Closed** and verified in G1 hostile matrix |
| **Unilateral claim before dispute** | Spend `Tx0_Bond` via `Leaf_Unilat` prematurely | `CSV_UNILAT = 16` blocks; Challenger immediately advances dispute tree on confirmation | Standard timelock liveness assumption |

### 3.2 Malicious Challenger / Evaluator Audit
| Attack Vector | Mechanism / Goal | Defense in TRACE-05B | Residual Risk / Status |
|---|---|---|---|
| **False slash against honest Operator** | Try to spend `Leaf_Disprove_Slash` on an honest V2 step without knowing `reject_label` | Garbled circuit evaluates honestly to `accept_label` only; `reject_label` (`SHA256^-1(output_commit_false)`) is never revealed in `public_da/` and computationally unforgeable under AES-CCR + SHA-256 preimage resistance | **Closed** empirically (`malicious_challenger_empirical_rejection = true`); honest Operator defends via `Leaf_Defend_Honest` (`accept_label`) after `CSV_CLAIM` |
| **Cross-leaf / cross-session label replay** | Take a valid `reject_label` from leaf `j1` (or another session) to slash honest leaf `j2` | Distinct per-leaf random seeds + per-leaf `output_commit_false(j)` + per-leaf `step_bind_preimage(j)` | **Closed** and verified in G1 hostile matrix |
| **Hostile witness/input substitution during evaluation** | Challenger mutates `window_da_bundle.bin` locally to try to force a `0` output on an honest step | Challenger possesses ONLY the single active label `L_{w, b_w}` matching Operator's committed bit `b_w`; flipping any bit without the inactive label fails `InputCommitmentTree` and yields random garbage instead of `reject_label` | **Closed** and verified in G1 hostile matrix |
| **Griefing / Mid-bisection stall** | Initiate dispute then stop responding to lock Operator's bond | Operator reclaims bond via `Leaf_Timeout_Op` after `CSV_TURN = 4` blocks | Standard griefing cost / challenger bond design needed for production (`production_ready = false`) |
| **Bypass presigned dispute route / unauthorized leaf** | Spend a Taproot node directly to Challenger without valid committee presignature (Arms A/B) or without valid `reject_label` (Arm C) | BIP-340 2-of-2 presignature (`<presign_pk> OP_CHECKSIGVERIFY <ch_pk> OP_CHECKSIG`) in Arms A/B; `OP_SHA256 <output_commit_false(j)> OP_EQUALVERIFY` in Arm C | **Closed** on stock Bitcoin Core `31.1.0` regtest |

---

## 4. Explicit Separation of Capability Flags (Preserved in `TRACE05B_STATUS.json`)

- `all_real_leaf_coverage`: **True** only when every single leaf `j in [0, W)` (`W = 8`, plus `W = 32` scaling gate) is genuinely garbled from real V2 transitions with zero synthetic leaves.
- `independently_derived_fraud_witness`: **True** only when a separate OS Challenger process derives the 16-byte `reject_label` strictly from `public_da/` after `Tx0_Bond` confirmation with zero secret output labels, seeds, or fault index passed.
- `label_acquisition_qualified`: **`false`** (honestly reflects missing L1-enforced per-wire bit-commitment / adaptor-OT input-label release).
- `statistical_garbling_qualified`: **`false`** (honestly reflects that `n=4, k=1` is smoke-only and that complete majority-of-`k` / authenticated-garbling-to-Bitcoin terminal witness reduction is audited in G2, not yet L1-deployed).
- `compact_graph_equivalent_enforcement`: Evaluated strictly in G3; Arm C direct Taproot leaves **do NOT** provide identical output-payout constraints to presigned Arms A/B without extra connector covenants, so Arm C equivalence is audited with explicit deltas rather than overstated.
- `full_trace_routing_verified`, `full_bitcoin_bisection_enforced`, `formal_implementation_refinement`, `pq_security_qualified`, `production_ready`: **ALL remain `false`**.
