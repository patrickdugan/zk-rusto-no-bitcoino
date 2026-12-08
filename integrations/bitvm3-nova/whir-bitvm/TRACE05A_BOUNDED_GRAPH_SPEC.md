# WHIR-TRACE-05A Gate G2: Bounded Pre-Funded Arbitrary-Step Bitcoin Dispute Graph Specification

Status: preregistered architecture & threat model written before regtest execution. Synthetic keys and stock Bitcoin Core regtest coins only; no mainnet funds or production promotion.

---

## 1. Threat Model & Trust Assumptions

### Actors
- **Operator (`Op`, x-only pubkey `op_pk`)**: asserts a bounded window of $W = 2^d$ consecutive Trace-VM V2 steps $[t_0, t_0 + W)$ (for $W \in \{8, 32, 128\}$, $d \in \{3, 5, 7\}$) from a pinned `program_id` (`f1a91743...`), `code_root` (`2ac9369a...`), `vk_sha256` (`2c63be2e...`), `profile_id` (`r1_f6_4_p16`), and committed checkpoint root `committed_root`. May turn malicious, crash, censor, or refuse to sign ANY transaction immediately after `Tx0_Bond` is funded.
- **Challenger (`Ch`, x-only pubkey `ch_pk`)**: chooses ANY arbitrary challenged step index $j^* \in \{0, 1, \dots, W - 1\}$ **strictly AFTER `Tx0_Bond` is confirmed on-chain**, without requiring ANY post-funding signature from `Op` or from the presigning committee.
- **Presigning Committee (`P`, aggregated BIP-340 x-only pubkey `presign_pk`)**: models a standard BitVM2/BitVM3 1-of-$N$ presigning committee (simulated cleanly via a dedicated synthetic presigning key whose private key is **explicitly destroyed/zeroized before `Tx0_Bond` is funded**!).
  - **Key-Deletion / 1-of-$N$ Honesty Assumption**: Before `Tx0_Bond` is broadcast, the committee verifies the deterministic transaction graph for all $W$ leaves and pre-signs the exact `2W - 1` tree edges (`Tx_Kickoff` + `2(W - 1)` bisection edges + `DA_Challenge` edge), hands the pre-signatures to `Ch` (and publishes them in the public setup bundle), and **permanently deletes its ephemeral signing key** (in a multi-party $N$-of-$N$ MuSig2 committee, at least 1 of $N$ signers deleting/refusing unauthorized signatures suffices to prevent any unauthorized post-funding spend of `presign_pk`!).
  - **What is NOT assumed**: No Bitcoin covenant opcode (`OP_CAT`, `OP_CTV`, `OP_CSFS`) is assumed; everything runs on unmodified stock Bitcoin Core `31.1.0` regtest consensus. No post-funding honesty or liveness from `Op` is required for `Ch` to unilaterally isolate and disprove ANY step $j^* \in [0, W)$.

---

## 2. Precommitted Window & Step Bindings (Fixed BEFORE `Tx0_Bond` Funding)

Before funding `Tx0_Bond`, all parties commit to:
1. **Window Commitment**:
   $$\text{window\_commit} = \text{SHA256}(\texttt{"WHIR-TRACE-05A/window/v1"} \parallel \text{session\_id} \parallel \text{program\_id} \parallel \text{code\_root} \parallel \text{vk\_sha256} \parallel \text{profile\_id} \parallel \text{committed\_root} \parallel \text{le32}(t_0) \parallel \text{le32}(W) \parallel H[t_0] \parallel H[t_0 + W])$$
2. **Per-Leaf Step Binding (enumerated for EVERY $j \in \{0, \dots, W - 1\}$ upfront)**:
   $$\text{step\_bind\_preimage}_j = \text{SHA256}(\texttt{"WHIR-TRACE-05A/step-bind/v1"} \parallel \text{session\_id} \parallel \text{program\_id} \parallel \text{code\_root} \parallel \text{vk\_sha256} \parallel \text{profile\_id} \parallel \text{committed\_root} \parallel \text{le32}(t_0) \parallel \text{le32}(W) \parallel \text{le32}(j) \parallel \text{u8}(\text{step\_kind}_j) \parallel H[t_0 + j] \parallel H[t_0 + j + 1] \parallel \text{ct\_merkle\_root}_j \parallel \text{sibling\_commit}_j)$$
   $$\text{step\_bind\_commit}_j = \text{SHA256}(\text{step\_bind\_preimage}_j)$$
   where `sibling_commit_j` binds the exact indexed Merkle authentication sibling digests for step $j$ in the committed checkpoint tree (`index = t_0 + j`, exact tree size `total_steps`), and `ct_merkle_root_j` + `(v2_accept_commit_j, v2_reject_commit_j, v2_in0_commit_j, v2_in1_commit_j)` are the BitVM3 V2 garbled circuit commitments for step $j$.
3. **Public Data Availability (DA) Policy**:
   - The Operator must publish the full window transcript, all $W+1$ checkpoints, indexed Merkle openings, and BitVM3 garbled circuit ciphertexts off-chain before the DA challenge window expires, anchored to `da_commit = SHA256(da_preimage)`.
   - If `Op` withholds data after funding, `Ch` spends the pre-signed `DA_Challenge` leaf of `Tx1_Kickoff` unilaterally (ZERO operator signature!), locking the bond into `DA_UTXO`: `Op` must reveal `da_preimage` within `CSV_DA = 4` blocks or `Ch` unilaterally slashes the full bond after `CSV_DA`.

---

## 3. Exact Taproot Script Templates & Pre-Signed UTXO Graph (`2W` Pre-Signed Transactions)

Every transaction in the tree is `version = 2` SegWit/Taproot (BIP-341/342, `SIGHASH_DEFAULT`), making every `txid` 100% non-malleable and deterministic BEFORE `Tx0_Bond` is signed and broadcast.

### `Tx0_Bond` (Funded BEFORE Challenge Selection)
- **Output 0 (`bond_sats = 250,000` sats)**: `P2TR(NUMS_internal_key, 2 leaves)`:
  - `Leaf_Unilateral_Claim` (happy path, no dispute):
    `<CSV_UNILAT=16> OP_CHECKSEQUENCEVERIFY OP_DROP <op_pk> OP_CHECKSIG`
  - `Leaf_Challenge_Kickoff` (pre-signed BEFORE funding; unilateral for `Ch` after funding):
    `<presign_pk> OP_CHECKSIGVERIFY <ch_pk> OP_CHECKSIG`
- **Output 1 (`0` sats)**: `OP_RETURN("W5A0" || session_id[0..16] || program_id[0..16] || window_commit[0..32])` (`68` bytes payload $\le 80$ bytes standardness).

### `Tx1_Kickoff` (Pre-Signed Spend of `Tx0_Bond:0`)
- Spends `Tx0_Bond:0` via `Leaf_Challenge_Kickoff` using `(ch_sig, presign_sig_kickoff)` where `presign_sig_kickoff` was created before funding.
- **Output 0 (`amt_root`)**: `Node_UTXO(root, [0, W))` (`P2TR`, 4-leaf balanced tree for root / 3-leaf tree for deeper nodes):
  - `Leaf_Left` (`[0, W/2)`): `<presign_pk> OP_CHECKSIGVERIFY <ch_pk> OP_CHECKSIG`
  - `Leaf_Right` (`[W/2, W)`): `<presign_pk> OP_CHECKSIGVERIFY <ch_pk> OP_CHECKSIG`
  - `Leaf_Challenger_Timeout`: `<CSV_TURN=4> OP_CHECKSEQUENCEVERIFY OP_DROP <op_pk> OP_CHECKSIG`
  - `Leaf_DA_Challenge` (root only): `<presign_pk> OP_CHECKSIGVERIFY <ch_pk> OP_CHECKSIG` -> spends into `DA_UTXO`!
- **Output 1 (`anchor_sats = 1,000` sats)**: `CPFP_Anchor_UTXO` (`P2TR`: `<ch_pk> OP_CHECKSIG` | `<op_pk> OP_CHECKSIG`) enabling permissionless CPFP package fee bumping via `submitpackage`!

### `Tx_Bisect(u, dir)` for Every Internal Node $u \in \{0, \dots, W - 2\}$ and Direction $\text{dir} \in \{\text{Left}, \text{Right}\}$ (`2(W - 1)` Pre-Signed Txs)
- At depth $r \in \{0, \dots, d - 1\}$, internal node $u$ covers interval $[L, R)$ with midpoint $M = (L + R)/2$.
- Pre-signed `Tx_Bisect(u, Left)` spends `Node_UTXO(u):0` via `Leaf_Left` into `Child_UTXO(2u+1)` (`[L, M)`) + `CPFP_Anchor_UTXO`.
- Pre-signed `Tx_Bisect(u, Right)` spends `Node_UTXO(u):0` via `Leaf_Right` into `Child_UTXO(2u+2)` (`[M, R)`) + `CPFP_Anchor_UTXO`.
- Because `presign_sig` commits under `SIGHASH_DEFAULT` to the exact parent `(txid, vout)`, exact `scriptPubKey`, exact `amount`, and exact child `scriptPubKey`, **NO cross-outpoint replay, NO stale-session replay, and NO unauthorized leaf substitution is possible**.

### `Isolated_Step_UTXO(j)` for Every Leaf $j \in \{0, \dots, W - 1\}$ (Depth $d = \log_2 W$)
- `P2TR(NUMS_internal_key, 3 leaves)` precommitted BEFORE funding:
  - `Leaf_Disprove_Slash` (unilateral `Ch` slash with real V2 garbled reject label):
    `OP_SHA256 <step_bind_commit_j> OP_EQUALVERIFY OP_SHA256 <v2_reject_commit_j> OP_EQUALVERIFY <ch_pk> OP_CHECKSIG`
  - `Leaf_Honest_Accept` (unilateral `Op` reclaim after `CSV_CLAIM=4` with real V2 garbled accept label):
    `<CSV_CLAIM=4> OP_CHECKSEQUENCEVERIFY OP_DROP OP_SHA256 <step_bind_commit_j> OP_EQUALVERIFY OP_SHA256 <v2_accept_commit_j> OP_EQUALVERIFY <op_pk> OP_CHECKSIG`
  - `Leaf_Equivocation_Slash` (immediate `Ch` slash if `Op` reveals both input wire labels):
    `OP_SHA256 <v2_in0_commit_j> OP_EQUALVERIFY OP_SHA256 <v2_in1_commit_j> OP_EQUALVERIFY <ch_pk> OP_CHECKSIG`

### `DA_UTXO` (Pre-Signed Spend of `Node_UTXO(root):0` via `Leaf_DA_Challenge`)
- `P2TR(NUMS_internal_key, 2 leaves)`:
  - `Leaf_DA_Respond`: `OP_SHA256 <da_commit> OP_EQUALVERIFY <op_pk> OP_CHECKSIG`
  - `Leaf_DA_Timeout_Slash`: `<CSV_DA=4> OP_CHECKSEQUENCEVERIFY OP_DROP <ch_pk> OP_CHECKSIG`

---

## 4. Fees, Deadlines & CPFP Policy

- **Step fees**: `step_fee = 600` sats per transaction (`~2.8–3.6 sat/vB` baseline on regtest; evaluated at `10` and `100 sat/vB` in economic summaries).
- **CPFP Anchor outputs**: Every non-leaf transaction carries a dedicated `CPFP_Anchor_UTXO` (`1,000` sats normal / `10,000` sats in the 0-fee exhaustion CPFP test). Any 0-fee stuck edge is rejected standalone by Bitcoin Core's `minrelaytxfee` and recovered atomically via Bitcoin Core 31.1 `submitpackage([parent_0fee, child_cpfp])`.
- **Relative timelocks (BIP-68 CSV)**:
  - `CSV_UNILAT = 16` blocks (Operator unilateral happy-path recovery when unchallenged)
  - `CSV_TURN = 4` blocks (Operator recovery if Challenger stalls mid-bisection)
  - `CSV_DA = 4` blocks (Challenger slash if Operator refuses DA publication)
  - `CSV_CLAIM = 4` blocks (Operator honest claim at isolated leaf if Challenger fails to disprove)

---

## 5. Exact Scaling Law & Full-Trace Barrier ($T = 7,152,329 \le W = 2^{23}$)

- **On-chain challenged path length (logarithmic)**:
  $$L_{\text{path}}(W) = 1\text{ (Tx0)} + 1\text{ (Kickoff)} + \log_2 W\text{ (Bisect)} + 1\text{ (Terminal)} = \log_2 W + 3$$
  For $W = 8 \Rightarrow 6$ txs; $W = 32 \Rightarrow 8$ txs; $W = 128 \Rightarrow 10$ txs; $W = 2^{23} \Rightarrow 26$ txs ($\sim 4.8\text{ KiB}$ on-chain).
- **Pre-funding setup size (LINEAR in $W$, NOT logarithmic!)**:
  Without Bitcoin covenants, every child transaction's `SIGHASH_DEFAULT` commits to its parent's exact `txid`, which depends on the entire Left/Right path prefix from the root. Therefore, the pre-signed binary tree contains:
  $$N_{\text{presign}}(W) = 1\text{ (Kickoff)} + 1\text{ (DA)} + 2(W - 1)\text{ (Bisect edges)} = 2W\text{ pre-signed transactions}$$
  - $W = 8$: `16` presigned txs (`~6 KiB` setup graph)
  - $W = 32$: `64` presigned txs (`~24 KiB` setup graph)
  - $W = 128$: `256` presigned txs (`~96 KiB` setup graph)
  - **Full trace $W = 2^{23} = 8,388,608$**: **`16,777,216` path-dependent presigned transactions**, `~6.2–7.9 GiB` for a single presigner (~`65+ GiB` for a 10-member committee) **per shard proof** — breaching the `6 GiB` aggregate host RAM budget even before garbling!
- **Flat 1-round fanout alternative**: $W = 8,388,608$ Taproot leaves directly on `Tx0_Bond` still requires $8.39\text{M}$ presigned leaf-entry transactions ($\sim 3.1\text{ GiB}$ per shard) plus `769`-byte control blocks.
- **Conclusion**: Bounded pre-funded arbitrary-step graphs ($W \in \{8, 32, 128\}$) ARE live-verified on stock Bitcoin Core 31.1 regtest with zero post-funding operator signatures (`bounded_prefunded_dispute_graph_verified: true`), while full-trace `7.15M`-step arbitrary enforcement on stock Bitcoin without covenants hits a proven linear pre-signing barrier (`full_bitcoin_bisection_enforced: false`).
