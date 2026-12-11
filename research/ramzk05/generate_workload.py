#!/usr/bin/env python3
"""Generate isolated Bitcoin Core 31.1 regtest batch payment workloads for RAMZK-05.

Produces two complementary confirmed-payment workloads (synthetic regtest only,
no public network, ephemeral wallets deleted on exit):
  1. `same_block`: 32 distinct invoice payments confirmed inside a single block
     (33 total txs including coinbase -> Merkle depth 6, >= 6 confirmations).
     Prefixes of 1, 2, 4, 8, 16, 32 give matched same-block batch sizes.
  2. `multi_block`: 32 distinct invoice payments distributed across 4 consecutive
     blocks (8 payments/block = 9 txs/block -> Merkle depth 4, >= 6 confirmations).
     Balanced subsets of 1, 2, 4, 8, 16, 32 give matched multi-block batch sizes
     (1 block for B=1, 2 blocks for B=2, 4 blocks for B=4, 8, 16, 32).

Chain selection, proof-of-work, and confirmation depth are explicitly recorded as
Bitcoin Core observations (`zk_proof_executed_by_core: false`), separate from the
in-circuit WHIR payment-inclusion ZK statement.
"""

from __future__ import annotations

import argparse
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

CORE_31_1_TARBALL_SHA256 = "b80d9c3e04da78fb6f0569685673418cf686fadba9042d926d13fb87ff503f9e"


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    first = buf[pos]
    if first < 0xFD:
        return first, pos + 1
    if first == 0xFD:
        return int.from_bytes(buf[pos + 1 : pos + 3], "little"), pos + 3
    if first == 0xFE:
        return int.from_bytes(buf[pos + 1 : pos + 5], "little"), pos + 5
    return int.from_bytes(buf[pos + 1 : pos + 9], "little"), pos + 9


def strip_segwit_tx(raw_tx: bytes) -> bytes:
    """Strip BIP-141 witness data to obtain the canonical legacy serialization hashed for txid."""
    if len(raw_tx) < 10:
        raise ValueError("tx too short")
    version = raw_tx[0:4]
    pos = 4
    segwit = raw_tx[4] == 0x00 and raw_tx[5] != 0x00
    if segwit:
        pos = 6
    vin_start = pos
    vin_count, pos = read_varint(raw_tx, pos)
    for _ in range(vin_count):
        pos += 36  # outpoint
        script_len, pos = read_varint(raw_tx, pos)
        pos += script_len + 4  # scriptSig + sequence
    vout_count, pos = read_varint(raw_tx, pos)
    for _ in range(vout_count):
        pos += 8  # value
        script_len, pos = read_varint(raw_tx, pos)
        pos += script_len
    body_end = pos
    if segwit:
        for _ in range(vin_count):
            n_items, pos = read_varint(raw_tx, pos)
            for _ in range(n_items):
                item_len, pos = read_varint(raw_tx, pos)
                pos += item_len
    locktime = raw_tx[pos : pos + 4]
    if pos + 4 != len(raw_tx):
        raise ValueError("trailing bytes in raw tx")
    return version + raw_tx[vin_start:body_end] + locktime


def build_merkle_levels(txids_display: list[str]) -> list[list[bytes]]:
    """Build Bitcoin Merkle tree levels in internal byte order (level 0 = leaves)."""
    level = [bytes.fromhex(txid)[::-1] for txid in txids_display]
    levels = [list(level)]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(sha256d(left + right))
        level = nxt
        levels.append(list(level))
    return levels


def extract_merkle_branch(levels: list[list[bytes]], tx_index: int) -> list[str]:
    """Return bottom-up sibling hashes (internal byte order hex) for tx_index."""
    idx = tx_index
    branch = []
    for level in levels[:-1]:
        if idx % 2 == 0:
            sib_idx = idx + 1 if idx + 1 < len(level) else idx
        else:
            sib_idx = idx - 1
        branch.append(level[sib_idx].hex())
        idx //= 2
    return branch


def verify_merkle_branch(txid_display: str, tx_index: int, branch_hex: list[str], expected_root_internal: bytes) -> bool:
    cur = bytes.fromhex(txid_display)[::-1]
    idx = tx_index
    for sib_hex in branch_hex:
        sib = bytes.fromhex(sib_hex)
        if idx % 2 == 0:
            cur = sha256d(cur + sib)
        else:
            cur = sha256d(sib + cur)
        idx //= 2
    return cur == expected_root_internal


def build_canonical_multiproof(levels: list[list[bytes]], leaf_indices: list[int]) -> dict:
    """Construct canonical deduplicated Bitcoin Merkle multiproof for sorted distinct leaf_indices.

    Returns exact internal hash nodes (level, parent_idx, left_source, right_source, is_trailing_dup),
    external sibling hashes (internal byte order hex), and independently checks root reconstruction.
    """
    indices = sorted(set(leaf_indices))
    if len(indices) != len(leaf_indices) or not indices:
        raise ValueError("leaf_indices must be non-empty and distinct")
    depth = len(levels) - 1
    active = {idx: ("leaf", pos) for pos, idx in enumerate(indices)}
    nodes = []
    external_siblings = []  # list of internal-order hex strings

    for lvl in range(depth):
        lvl_len = len(levels[lvl])
        parent_map = {}
        for parent_idx in sorted({idx // 2 for idx in active}):
            left_idx = 2 * parent_idx
            right_idx = left_idx + 1
            is_trailing_dup = right_idx >= lvl_len
            if left_idx in active:
                left_src = active[left_idx]
            else:
                sib_slot = len(external_siblings)
                external_siblings.append(levels[lvl][left_idx].hex())
                left_src = ("sibling", sib_slot)
            if is_trailing_dup:
                right_src = left_src
            elif right_idx in active:
                right_src = active[right_idx]
            else:
                sib_slot = len(external_siblings)
                external_siblings.append(levels[lvl][right_idx].hex())
                right_src = ("sibling", sib_slot)
            node_id = len(nodes)
            nodes.append(
                {
                    "node_id": node_id,
                    "level": lvl,
                    "parent_idx": parent_idx,
                    "left_idx": left_idx,
                    "right_idx": left_idx if is_trailing_dup else right_idx,
                    "is_trailing_dup": is_trailing_dup,
                    "left_source": [left_src[0], left_src[1]],
                    "right_source": [right_src[0], right_src[1]],
                    "expected_digest_internal_hex": levels[lvl + 1][parent_idx].hex(),
                }
            )
            parent_map[parent_idx] = ("node", node_id)
        active = parent_map

    assert list(active.keys()) == [0], "multiproof must converge to root index 0"

    # Independently evaluate multiproof from leaves + external siblings alone.
    leaf_vals = [levels[0][idx] for idx in indices]
    sib_vals = [bytes.fromhex(h) for h in external_siblings]
    node_vals: list[bytes] = []

    def resolve(src: list) -> bytes:
        kind, slot = src
        if kind == "leaf":
            return leaf_vals[slot]
        if kind == "sibling":
            return sib_vals[slot]
        return node_vals[slot]

    for node in nodes:
        l_val = resolve(node["left_source"])
        r_val = resolve(node["right_source"])
        if not node["is_trailing_dup"]:
            assert l_val != r_val, "duplicate sibling in non-trailing position"
        digest = sha256d(l_val + r_val)
        assert digest.hex() == node["expected_digest_internal_hex"]
        node_vals.append(digest)
    assert node_vals[-1] == levels[-1][0], "multiproof root mismatch"

    return {
        "block_tx_count": len(levels[0]),
        "merkle_depth": depth,
        "leaf_indices": indices,
        "num_internal_sha256d_nodes": len(nodes),
        "num_external_siblings": len(external_siblings),
        "external_siblings_internal_hex": external_siblings,
        "nodes": nodes,
        "root_internal_hex": levels[-1][0].hex(),
    }


class RegtestNode:
    def __init__(self, bitcoind: Path, bitcoin_cli: Path, datadir: Path):
        self.bitcoind = bitcoind
        self.bitcoin_cli = bitcoin_cli
        self.datadir = datadir
        self.proc: subprocess.Popen | None = None

    def start(self):
        cmd = [
            str(self.bitcoind),
            "-regtest",
            f"-datadir={self.datadir}",
            "-server=1",
            "-listen=0",
            "-noconnect",
            "-dnsseed=0",
            "-fallbackfee=0.0002",
            "-printtoconsole=0",
        ]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(120):
            try:
                info = self.rpc("getblockchaininfo")
                if info.get("chain") == "regtest":
                    return
            except Exception:
                time.sleep(0.15)
        raise RuntimeError("bitcoind regtest failed to start")

    def rpc(self, *args: str, wallet: str | None = None):
        cmd = [str(self.bitcoin_cli), "-regtest", f"-datadir={self.datadir}"]
        if wallet is not None:
            cmd.append(f"-rpcwallet={wallet}")
        cmd.extend(args)
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
        out = res.stdout.strip()
        if not out:
            return None
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            return out

    def stop(self):
        try:
            self.rpc("stop")
        except Exception:
            pass
        if self.proc is not None:
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()


def generate_workload(bitcoind: Path, bitcoin_cli: Path, output: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="ramzk05-regtest-") as tmp:
        datadir = Path(tmp) / "btc"
        datadir.mkdir(parents=True, exist_ok=True)
        node = RegtestNode(bitcoind, bitcoin_cli, datadir)
        node.start()
        try:
            net_info = node.rpc("getnetworkinfo")
            core_version = net_info["version"]
            subversion = net_info["subversion"]
            node.rpc("createwallet", "payer")
            node.rpc("createwallet", "merchant")

            miner_addr = node.rpc("getnewaddress", "coinbase", "bech32", wallet="payer")
            # Mine 175 blocks -> 75 mature coinbase UTXOs (50 BTC each, >=101 confirmations).
            node.rpc("generatetoaddress", "175", miner_addr)

            mature_utxos = node.rpc("listunspent", "101", "9999999", wallet="payer")
            mature_utxos = [u for u in mature_utxos if u["spendable"] and u["amount"] >= 1.0]
            if len(mature_utxos) < 64:
                raise RuntimeError(f"need >= 64 mature UTXOs, got {len(mature_utxos)}")
            utxo_cursor = 0

            def broadcast_payment(global_idx: int, amount_sat: int, invoice_first: bool) -> dict:
                nonlocal utxo_cursor
                utxo = mature_utxos[utxo_cursor]
                utxo_cursor += 1
                inv_addr = node.rpc("getnewaddress", f"inv-{global_idx}", "bech32", wallet="merchant")
                chg_addr = node.rpc("getnewaddress", f"chg-{global_idx}", "bech32", wallet="payer")
                inv_info = node.rpc("getaddressinfo", inv_addr, wallet="merchant")
                in_sat = int(round(Decimal(str(utxo["amount"])) * Decimal("100000000")))
                fee_sat = 1000
                chg_sat = in_sat - amount_sat - fee_sat
                inv_btc = float(Decimal(amount_sat) / Decimal("100000000"))
                chg_btc = float(Decimal(chg_sat) / Decimal("100000000"))
                inputs = [{"txid": utxo["txid"], "vout": utxo["vout"]}]
                outputs = (
                    [{inv_addr: inv_btc}, {chg_addr: chg_btc}]
                    if invoice_first
                    else [{chg_addr: chg_btc}, {inv_addr: inv_btc}]
                )
                raw = node.rpc("createrawtransaction", json.dumps(inputs), json.dumps(outputs))
                signed = node.rpc("signrawtransactionwithwallet", raw, wallet="payer")
                if not signed.get("complete"):
                    raise RuntimeError(f"incomplete signature for payment {global_idx}")
                txid = node.rpc("sendrawtransaction", signed["hex"])
                vout = 0 if invoice_first else 1
                return {
                    "payment_id": f"pay-{global_idx:02d}",
                    "txid": txid,
                    "vout": vout,
                    "amount_sat": amount_sat,
                    "recipient_address": inv_addr,
                    "recipient_script_hex": inv_info["scriptPubKey"],
                    "raw_tx_hex": signed["hex"],
                }

            # 1. Workload A: same_block (32 payments in 1 single block -> 33 txs, Merkle depth 6).
            same_block_pending = []
            for i in range(32):
                amt = 10_000 + 375 * i
                same_block_pending.append(broadcast_payment(i, amt, invoice_first=(i % 2 == 0)))
            same_block_hash = node.rpc("generatetoaddress", "1", miner_addr)[0]

            # 2. Workload B: multi_block (4 blocks x 8 payments/block = 32 payments, 9 txs/block, depth 4).
            multi_block_groups = []
            for blk_i in range(4):
                pending = []
                for j in range(8):
                    g_idx = 32 + blk_i * 8 + j
                    amt = 25_000 + 500 * (blk_i * 8 + j)
                    pending.append(broadcast_payment(g_idx, amt, invoice_first=(j % 2 == 1)))
                bhash = node.rpc("generatetoaddress", "1", miner_addr)[0]
                multi_block_groups.append((bhash, pending))

            # Mine 5 extra confirmation blocks so every target block has >= 6 confirmations.
            node.rpc("generatetoaddress", "5", miner_addr)

            chain_info = node.rpc("getblockchaininfo")

            def enrich_block(blockhash: str, pending_payments: list[dict]) -> tuple[dict, list[dict]]:
                blk = node.rpc("getblock", blockhash, "1")
                hdr_hex = node.rpc("getblockheader", blockhash, "false")
                hdr_bytes = bytes.fromhex(hdr_hex)
                assert len(hdr_bytes) == 80
                assert sha256d(hdr_bytes)[::-1].hex() == blockhash
                assert blk["confirmations"] >= 6
                txids = blk["tx"]
                levels = build_merkle_levels(txids)
                root_internal = levels[-1][0]
                assert root_internal == hdr_bytes[36:68], "computed Merkle root != header[36..68]"

                tx_pos = {txid: idx for idx, txid in enumerate(txids)}
                records = []
                for p in pending_payments:
                    txid = p["txid"]
                    idx = tx_pos[txid]
                    raw_tx_bytes = bytes.fromhex(p["raw_tx_hex"])
                    stripped = strip_segwit_tx(raw_tx_bytes)
                    assert sha256d(stripped)[::-1].hex() == txid
                    assert 60 <= len(stripped) <= 183 and len(stripped) != 64
                    branch = extract_merkle_branch(levels, idx)
                    assert verify_merkle_branch(txid, idx, branch, root_internal)
                    txoutproof = node.rpc("gettxoutproof", json.dumps([txid]), blockhash)
                    verified_txids = node.rpc("verifytxoutproof", txoutproof)
                    assert verified_txids == [txid]
                    records.append(
                        {
                            "payment_id": p["payment_id"],
                            "blockhash": blockhash,
                            "block_height": blk["height"],
                            "confirmations": blk["confirmations"],
                            "tx_index_in_block": idx,
                            "txid": txid,
                            "vout": p["vout"],
                            "amount_sat": p["amount_sat"],
                            "recipient_address": p["recipient_address"],
                            "recipient_script_hex": p["recipient_script_hex"],
                            "stripped_tx_hex": stripped.hex(),
                            "stripped_tx_bytes": len(stripped),
                            "raw_tx_bytes": len(raw_tx_bytes),
                            "merkle_depth": len(levels) - 1,
                            "merkle_branch_internal_hex": branch,
                            "core_txoutproof_bytes": len(bytes.fromhex(txoutproof)),
                            "core_verifytxoutproof_ok": True,
                        }
                    )
                # Sort payments in ascending tx_index order inside the block for canonical multiproofs.
                records.sort(key=lambda r: r["tx_index_in_block"])
                block_meta = {
                    "blockhash": blockhash,
                    "blockhash_internal_hex": bytes.fromhex(blockhash)[::-1].hex(),
                    "height": blk["height"],
                    "confirmations": blk["confirmations"],
                    "header_80_hex": hdr_hex,
                    "merkle_root_internal_hex": root_internal.hex(),
                    "block_tx_count": len(txids),
                    "merkle_depth": len(levels) - 1,
                    "txids_display": txids,
                }
                return block_meta, records

            same_blk_meta, same_payments = enrich_block(same_block_hash, same_block_pending)
            same_levels = build_merkle_levels(same_blk_meta["txids_display"])
            same_multiproofs = {}
            for b in (1, 2, 4, 8, 16, 32):
                idxs = [p["tx_index_in_block"] for p in same_payments[:b]]
                same_multiproofs[str(b)] = build_canonical_multiproof(same_levels, idxs)

            multi_blocks = []
            multi_payments_by_block = []
            for bhash, pending in multi_block_groups:
                bmeta, recs = enrich_block(bhash, pending)
                multi_blocks.append(bmeta)
                multi_payments_by_block.append(recs)

            # Build balanced multi-block batch selections for B in {1, 2, 4, 8, 16, 32}.
            multi_batch_plans = {}
            for b in (1, 2, 4, 8, 16, 32):
                if b == 1:
                    alloc = [1, 0, 0, 0]
                elif b == 2:
                    alloc = [1, 1, 0, 0]
                else:
                    alloc = [b // 4] * 4
                selected_ids = []
                per_block_mp = []
                for blk_idx, count in enumerate(alloc):
                    if count == 0:
                        continue
                    chosen = multi_payments_by_block[blk_idx][:count]
                    selected_ids.extend(p["payment_id"] for p in chosen)
                    lvls = build_merkle_levels(multi_blocks[blk_idx]["txids_display"])
                    per_block_mp.append(
                        {
                            "blockhash": multi_blocks[blk_idx]["blockhash"],
                            "payment_ids": [p["payment_id"] for p in chosen],
                            "multiproof": build_canonical_multiproof(
                                lvls, [p["tx_index_in_block"] for p in chosen]
                            ),
                        }
                    )
                multi_batch_plans[str(b)] = {
                    "batch_size": b,
                    "blocks_used": sum(1 for c in alloc if c > 0),
                    "payments_per_block": alloc,
                    "payment_ids": selected_ids,
                    "per_block_multiproofs": per_block_mp,
                }

            # Strip full block txids list from stored block_meta to keep fixture compact & self-contained.
            def compact_block(bm: dict) -> dict:
                return {k: v for k, v in bm.items() if k != "txids_display"}

            payload = {
                "schema": "ramzk05.regtest_batch_workload.v1",
                "execution_layer": "isolated_bitcoin_core_regtest_observation",
                "zk_proof_executed_by_core": False,
                "network": "regtest",
                "synthetic_funds_only": True,
                "public_network_broadcast": False,
                "core_observation": {
                    "core_version": core_version,
                    "subversion": subversion,
                    "tarball_sha256": CORE_31_1_TARBALL_SHA256,
                    "bitcoind_sha256": file_sha256(bitcoind),
                    "bitcoin_cli_sha256": file_sha256(bitcoin_cli),
                    "chain": chain_info["chain"],
                    "blocks": chain_info["blocks"],
                    "bestblockhash": chain_info["bestblockhash"],
                    "claim_separation_note": (
                        "Header PoW, cumulative work, active-chain selection, and >=6 confirmations "
                        "are observed by Bitcoin Core regtest and are NOT proved inside the WHIR circuit."
                    ),
                },
                "same_block": {
                    "description": "32 distinct confirmed payments sharing one 33-tx regtest block (Merkle depth 6)",
                    "block": compact_block(same_blk_meta),
                    "payments": same_payments,
                    "multiproofs_by_batch_size": same_multiproofs,
                },
                "multi_block": {
                    "description": "32 distinct confirmed payments distributed across 4 consecutive 9-tx regtest blocks (Merkle depth 4)",
                    "blocks": [compact_block(b) for b in multi_blocks],
                    "payments": [p for grp in multi_payments_by_block for p in grp],
                    "batch_plans": multi_batch_plans,
                },
            }
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
            return payload
        finally:
            node.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bitcoind", type=Path, required=True)
    parser.add_argument("--bitcoin-cli", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = generate_workload(args.bitcoind, args.bitcoin_cli, args.output)
    sb = data["same_block"]
    mb = data["multi_block"]
    print(
        f"Generated {args.output}: same_block={len(sb['payments'])} payments "
        f"(depth={sb['block']['merkle_depth']}, confs={sb['block']['confirmations']}); "
        f"multi_block={len(mb['payments'])} payments across {len(mb['blocks'])} blocks "
        f"(depth={mb['blocks'][0]['merkle_depth']}, min_confs={min(b['confirmations'] for b in mb['blocks'])})"
    )
    for b in ("1", "2", "4", "8", "16", "32"):
        mp_sb = sb["multiproofs_by_batch_size"][b]
        mp_mb = mb["batch_plans"][b]
        mb_nodes = sum(x["multiproof"]["num_internal_sha256d_nodes"] for x in mp_mb["per_block_multiproofs"])
        print(
            f"  B={int(b):2d}: same_block mp_nodes={mp_sb['num_internal_sha256d_nodes']:2d} "
            f"(sibs={mp_sb['num_external_siblings']:2d}) | "
            f"multi_block blocks={mp_mb['blocks_used']} mp_nodes={mb_nodes:2d}"
        )


if __name__ == "__main__":
    main()
