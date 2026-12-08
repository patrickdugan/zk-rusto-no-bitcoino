#!/usr/bin/env python3
"""
WHIR-BITVM-TRACE-04B Gate G3: Pre-Funded Chained BitVM3 Dispute Graph on Stock Bitcoin Core 31.1 Regtest.

Anchored to real hardened Trace-VM V2 garbled circuit commitments & evaluated labels in
`receipts/trace04b_g3_v2_garbled_anchor.json` (`program_id = f1a91743...`, `code_root = 2ac9369a...`).

Unlike legacy TRACE-03 (which used disconnected OP_RETURN anchors separate from slashing), EVERY
dispute path here starts from a pre-funded Taproot bond UTXO (`Tx0_PreFundBond`) created BEFORE
challenge selection and advances via ACTUAL chained UTXO spends (`Tx0 -> Tx1 -> Tx2 -> Tx3 -> Tx4`):
  - Tx0_PreFundBond: Funded BEFORE challenge selection; commits `OP_RETURN("W4B0" || session_id || program_id)`
    and locks the bond to a 3-leaf Taproot tree:
      Leaf 0 (Unilateral Recovery): <12> OP_CSV OP_DROP <op_pk> OP_CHECKSIG
      Leaf 1 (Presigned 2-of-2 Kickoff Connector): <op_pk> OP_CHECKSIGVERIFY <ch_pk> OP_CHECKSIG
      Leaf 2 (Authenticated Equivocation Slash): OP_SHA256 <in0> OP_EQUALVERIFY OP_SHA256 <in1> OP_EQUALVERIFY <ch_pk> OP_CHECKSIG
  - Tx1_Kickoff -> Dispute_Round_UTXO (+ CPFP anchor output):
      Leaf A (Operator Bisect Respond): OP_SHA256 <op_mid_commit> OP_EQUALVERIFY <op_pk> OP_CHECKSIGVERIFY <ch_pk> OP_CHECKSIG
      Leaf B (Operator Turn Timeout Slash): <4> OP_CSV OP_DROP <ch_pk> OP_CHECKSIG
      Leaf C (DA Challenge Branch): <op_pk> OP_CHECKSIGVERIFY <ch_pk> OP_CHECKSIG
  - Tx2_Bisect -> Bisect_Selected_UTXO:
      Leaf 0 (Challenger Turn Timeout Recovery): <4> OP_CSV OP_DROP <op_pk> OP_CHECKSIG
      Leaf 1 (Proceed to Isolated V2 Garbled): <op_pk> OP_CHECKSIGVERIFY <ch_pk> OP_CHECKSIG
  - Tx3_Isolated_V2 -> Isolated_V2_Garbled_UTXO (enforces BOTH step_binding_commit AND real V2 garbled labels!):
      Leaf 0 (Honest Accept): <4> OP_CSV OP_DROP OP_SHA256 <step_bind> OP_EQUALVERIFY OP_SHA256 <v2_true> OP_EQUALVERIFY <op_pk> OP_CHECKSIG
      Leaf 1 (Disprove Slash): OP_SHA256 <step_bind> OP_EQUALVERIFY OP_SHA256 <v2_false> OP_EQUALVERIFY <ch_pk> OP_CHECKSIG
      Leaf 2 (Garbled Equivocation): OP_SHA256 <v2_in0> OP_EQUALVERIFY OP_SHA256 <v2_in1> OP_EQUALVERIFY <ch_pk> OP_CHECKSIG

Tests ALL 10 Gate G3 vectors live on stock Bitcoin Core 31.1 regtest and explicitly documents
the exact stock-Bitcoin presigning / covenant boundary without overclaiming covenant-less trustlessness.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
from regtest_whir_dispute import (  # noqa: E402
    OP_CHECKSIG,
    OP_CHECKSEQUENCEVERIFY,
    OP_DROP,
    OP_EQUALVERIFY,
    OP_RETURN,
    OP_SHA256,
    SECP_G,
    SECP_N,
    TAPLEAF_VERSION,
    BitcoinRpc,
    bip340_sign,
    derive_nums_internal_key,
    lift_x,
    pick_ephemeral_port,
    point_add,
    point_mul,
    push_data,
    push_small_int,
    serialize_tx,
    sha256,
    tagged_hash,
    tapbranch_hash,
    tapleaf_hash,
    tapscript_sighash_default,
    xonly_pubkey_from_privkey,
)

OP_CHECKSIGVERIFY = b"\xad"


def build_p2tr_from_leaves(
    internal_xonly: bytes, leaves: List[Tuple[str, bytes]]
) -> Dict[str, Any]:
    """Build a BIP-341/342 Taproot output & control blocks for 2 or 3 named script leaves."""
    assert len(leaves) in (2, 3)
    hashes = [tapleaf_hash(sc) for _, sc in leaves]
    if len(leaves) == 2:
        h0, h1 = hashes
        merkle_root = tapbranch_hash(h0, h1)
        siblings = [[h1], [h0]]
    else:
        h0, h1, h2 = hashes
        h12 = tapbranch_hash(h1, h2)
        merkle_root = tapbranch_hash(h0, h12)
        siblings = [[h12], [h2, h0], [h1, h0]]

    tweak = int.from_bytes(tagged_hash("TapTweak", internal_xonly + merkle_root), "big") % SECP_N
    p_pt = lift_x(int.from_bytes(internal_xonly, "big"))
    assert p_pt is not None
    q_pt = point_add(p_pt, point_mul(SECP_G, tweak))
    assert q_pt is not None
    output_xonly = q_pt[0].to_bytes(32, "big")
    parity = q_pt[1] & 1
    ctrl_hdr = bytes([TAPLEAF_VERSION | parity])
    out: Dict[str, Any] = {
        "script_pubkey": b"\x51\x20" + output_xonly,
        "output_xonly": output_xonly,
        "merkle_root": merkle_root,
    }
    for (name, sc), h, sibs in zip(leaves, hashes, siblings):
        out[name] = {
            "script": sc,
            "leaf_hash": h,
            "control_block": ctrl_hdr + internal_xonly + b"".join(sibs),
        }
    return out


def sign_tapscript_tx_multi(
    inputs: List[Tuple[str, int, int, bytes, int]],
    outputs: List[Tuple[int, bytes]],
    leaf: Dict[str, bytes],
    preimages_bottom_to_top: List[bytes],
    signers_bottom_to_top: List[Tuple[int, bytes]],
) -> Tuple[bytes, Dict[str, int]]:
    """Build and sign a single-input Tapscript spend supporting 1-of-1 or 2-of-2 presigned connectors.
    `inputs`: [(txid_hex, vout, amount_sats, prev_spk, sequence)] (length 1).
    Witness stack (bottom -> top): [*sigs_bottom_to_top, *preimages_bottom_to_top, script, control_block].
    """
    assert len(inputs) == 1
    txid_hex, vout, amt, prev_spk, seq = inputs[0]
    tx_in = [(bytes.fromhex(txid_hex)[::-1], vout, seq)]
    sighash = tapscript_sighash_default(
        version=2,
        locktime=0,
        inputs=tx_in,
        prev_amounts=[amt],
        prev_spks=[prev_spk],
        outputs=outputs,
        input_index=0,
        leaf_hash=leaf["leaf_hash"],
    )
    sigs = [bip340_sign(sighash, priv, sha256(tag)) for priv, tag in signers_bottom_to_top]
    wit = sigs + preimages_bottom_to_top + [leaf["script"], leaf["control_block"]]
    raw = serialize_tx(version=2, inputs=tx_in, outputs=outputs, witnesses=[wit], locktime=0)
    meta = {
        "witness_items": len(wit),
        "witness_bytes": sum(len(x) for x in wit),
        "script_bytes": len(leaf["script"]),
        "control_block_bytes": len(leaf["control_block"]),
    }
    return raw, meta


def compute_step_binding_preimage(
    session_id: bytes,
    program_id: bytes,
    code_root: bytes,
    committed_root: bytes,
    step_index: int,
    prev_sh: bytes,
    claimed_next_sh: bytes,
    ct_merkle_root: bytes,
) -> bytes:
    return sha256(
        b"WHIR-TRACE-04B/step-bind/v2"
        + session_id
        + program_id
        + code_root
        + committed_root
        + struct.pack("<I", step_index)
        + prev_sh
        + claimed_next_sh
        + ct_merkle_root
    )


def tx_summary(rpc: BitcoinRpc, name: str, txid: str, fee_sats: int, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    info = rpc.call("getrawtransaction", [txid, True])
    height = rpc.call("getblockheader", [info["blockhash"]])["height"]
    d: Dict[str, Any] = {
        "name": name,
        "txid": txid,
        "blockhash": info["blockhash"],
        "block_height": height,
        "confirmations": info["confirmations"],
        "size_bytes": info["size"],
        "vsize_vbytes": info["vsize"],
        "weight_wu": info["weight"],
        "fee_sats": fee_sats,
        "feerate_sat_per_vb": round(fee_sats / info["vsize"], 3),
    }
    if extra:
        d["witness_breakdown"] = extra
    return d


def fund_prefunded_bond(
    wrpc: BitcoinRpc,
    rpc: BitcoinRpc,
    miner_addr: str,
    change_spk: bytes,
    bond_spk: bytes,
    bond_sats: int,
    session_id: bytes,
    program_id: bytes,
    fee_sats: int = 800,
) -> Tuple[str, Dict[str, Any]]:
    """Pre-fund a single Taproot bond UTXO BEFORE challenge selection, anchoring session_id + program_id."""
    utxos = wrpc.call("listunspent", [1, 9999999])
    u = next(x for x in utxos if x["amount"] >= 0.05)
    in_sats = round(u["amount"] * 100_000_000)
    change_sats = in_sats - bond_sats - fee_sats
    assert change_sats > 1000
    anchor_payload = b"W4B0" + session_id + program_id
    assert len(anchor_payload) == 68
    anchor_spk = OP_RETURN + push_data(anchor_payload)
    raw_u = serialize_tx(
        version=2,
        inputs=[(bytes.fromhex(u["txid"])[::-1], u["vout"], 0xFFFFFFFE)],
        outputs=[
            (bond_sats, bond_spk),
            (0, anchor_spk),
            (change_sats, change_spk),
        ],
        witnesses=None,
    )
    signed = wrpc.call("signrawtransactionwithwallet", [raw_u.hex()])
    assert signed["complete"]
    txid = wrpc.call("sendrawtransaction", [signed["hex"]])
    wrpc.call("generatetoaddress", [1, miner_addr])
    return txid, tx_summary(rpc, "prefund_bond", txid, fee_sats)


def main() -> int:
    ap = argparse.ArgumentParser(description="WHIR-BITVM-TRACE-04B Gate G3 live Bitcoin Core 31.1 regtest suite.")
    ap.add_argument("--bitcoind", default=shutil.which("bitcoind") or "bitcoind")
    ap.add_argument("--anchor-receipt", required=True, type=Path)
    ap.add_argument("--out-receipt", required=True, type=Path)
    args = ap.parse_args()

    anc = json.loads(args.anchor_receipt.read_text(encoding="utf-8"))
    program_id = bytes.fromhex(anc["program_id_hex"])
    code_root = bytes.fromhex(anc["code_root_hex"])
    vk_sha = bytes.fromhex(anc["vk_sha256_hex"])

    hon = anc["honest_shard0_v2"]
    mal = anc["malicious_shard0_v2"]

    # Verify V2 garbled label commitments before launching bitcoind
    for side in (hon, mal):
        assert sha256(bytes.fromhex(side["accept_label_hex"])) == bytes.fromhex(side["output_commit_true_hex"])
        assert sha256(bytes.fromhex(side["reject_label_hex"])) == bytes.fromhex(side["output_commit_false_hex"])
        assert sha256(bytes.fromhex(side["input_label_0_hex"])) == bytes.fromhex(side["input_commit_0_hex"])
        assert sha256(bytes.fromhex(side["input_label_1_hex"])) == bytes.fromhex(side["input_commit_1_hex"])

    # Deterministic regtest-only keys (never mainnet!)
    op_priv = int.from_bytes(sha256(b"WHIR-TRACE-04B-G3-regtest-operator"), "big") % SECP_N
    ch_priv = int.from_bytes(sha256(b"WHIR-TRACE-04B-G3-regtest-challenger"), "big") % SECP_N
    op_xonly = xonly_pubkey_from_privkey(op_priv)
    ch_xonly = xonly_pubkey_from_privkey(ch_priv)
    internal_xonly = derive_nums_internal_key(b"WHIR-TRACE-04B-G3-NUMS-Internal")

    def build_prefund_bond_tree(in_c0: bytes, in_c1: bytes, unilat_csv: int = 12) -> Dict[str, Any]:
        # Leaf 0: Unilateral honest recovery after unilat_csv blocks
        l_unilat = push_small_int(unilat_csv) + OP_CHECKSEQUENCEVERIFY + OP_DROP + push_data(op_xonly) + OP_CHECKSIG
        # Leaf 1: Presigned 2-of-2 Kickoff connector into dispute DAG (operator presigns BEFORE funding!)
        l_kick = push_data(op_xonly) + OP_CHECKSIGVERIFY + push_data(ch_xonly) + OP_CHECKSIG
        # Leaf 2: Immediate authenticated equivocation slash
        l_equiv = (
            OP_SHA256 + push_data(in_c0) + OP_EQUALVERIFY
            + OP_SHA256 + push_data(in_c1) + OP_EQUALVERIFY
            + push_data(ch_xonly) + OP_CHECKSIG
        )
        return build_p2tr_from_leaves(
            internal_xonly, [("unilateral", l_unilat), ("kickoff", l_kick), ("equiv", l_equiv)]
        )

    def build_dispute_round_tree(op_mid_commit: bytes, turn_csv: int = 4) -> Dict[str, Any]:
        l_op_resp = (
            OP_SHA256 + push_data(op_mid_commit) + OP_EQUALVERIFY
            + push_data(op_xonly) + OP_CHECKSIGVERIFY + push_data(ch_xonly) + OP_CHECKSIG
        )
        l_op_timeout = push_small_int(turn_csv) + OP_CHECKSEQUENCEVERIFY + OP_DROP + push_data(ch_xonly) + OP_CHECKSIG
        l_da_branch = push_data(op_xonly) + OP_CHECKSIGVERIFY + push_data(ch_xonly) + OP_CHECKSIG
        return build_p2tr_from_leaves(
            internal_xonly, [("op_respond", l_op_resp), ("op_timeout", l_op_timeout), ("da_branch", l_da_branch)]
        )

    def build_bisect_selected_tree(ch_csv: int = 4) -> Dict[str, Any]:
        l_ch_timeout = push_small_int(ch_csv) + OP_CHECKSEQUENCEVERIFY + OP_DROP + push_data(op_xonly) + OP_CHECKSIG
        l_proceed_v2 = push_data(op_xonly) + OP_CHECKSIGVERIFY + push_data(ch_xonly) + OP_CHECKSIG
        return build_p2tr_from_leaves(
            internal_xonly, [("ch_timeout", l_ch_timeout), ("proceed_v2", l_proceed_v2)]
        )

    def build_isolated_v2_garbled_tree(
        step_bind_commit: bytes,
        out_c_true: bytes,
        out_c_false: bytes,
        in_c0: bytes,
        in_c1: bytes,
        claim_csv: int = 4,
    ) -> Dict[str, Any]:
        # Both accept & disprove leaves enforce step_bind_commit (program_id + session + root + step + prev/next + ct_root)!
        l_accept = (
            push_small_int(claim_csv) + OP_CHECKSEQUENCEVERIFY + OP_DROP
            + OP_SHA256 + push_data(step_bind_commit) + OP_EQUALVERIFY
            + OP_SHA256 + push_data(out_c_true) + OP_EQUALVERIFY
            + push_data(op_xonly) + OP_CHECKSIG
        )
        l_disprove = (
            OP_SHA256 + push_data(step_bind_commit) + OP_EQUALVERIFY
            + OP_SHA256 + push_data(out_c_false) + OP_EQUALVERIFY
            + push_data(ch_xonly) + OP_CHECKSIG
        )
        l_equiv = (
            OP_SHA256 + push_data(in_c0) + OP_EQUALVERIFY
            + OP_SHA256 + push_data(in_c1) + OP_EQUALVERIFY
            + push_data(ch_xonly) + OP_CHECKSIG
        )
        return build_p2tr_from_leaves(
            internal_xonly, [("accept", l_accept), ("disprove", l_disprove), ("equiv", l_equiv)]
        )

    def build_da_tree(da_commit: bytes, da_csv: int = 4) -> Dict[str, Any]:
        l_resp = OP_SHA256 + push_data(da_commit) + OP_EQUALVERIFY + push_data(op_xonly) + OP_CHECKSIG
        l_time = push_small_int(da_csv) + OP_CHECKSEQUENCEVERIFY + OP_DROP + push_data(ch_xonly) + OP_CHECKSIG
        return build_p2tr_from_leaves(internal_xonly, [("da_respond", l_resp), ("da_timeout", l_time)])

    # Simple key-spend/script-spend CPFP anchor UTXO (challenger can always spend to bump fees)
    anchor_leaf_script = push_data(ch_xonly) + OP_CHECKSIG
    anchor_tree = build_p2tr_from_leaves(
        internal_xonly, [("ch_bump", anchor_leaf_script), ("op_bump", push_data(op_xonly) + OP_CHECKSIG)]
    )
    anchor_spk = anchor_tree["script_pubkey"]

    rpc_port = pick_ephemeral_port()
    p2p_port = pick_ephemeral_port()
    rpc_user = "whirtrace04b"
    rpc_pass = sha256(os.urandom(32)).hex()[:32]
    datadir = tempfile.mkdtemp(prefix="whir_trace04b_g3_")
    proc: Optional[subprocess.Popen[Any]] = None
    t0 = time.time()

    try:
        cmd = [
            args.bitcoind,
            "-regtest",
            f"-datadir={datadir}",
            "-server=1",
            "-txindex=1",
            "-listen=0",
            f"-port={p2p_port}",
            f"-rpcport={rpc_port}",
            f"-rpcuser={rpc_user}",
            f"-rpcpassword={rpc_pass}",
            "-dbcache=64",
            "-maxmempool=16",
            "-fallbackfee=0.00001",
            "-minrelaytxfee=0.00001",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        rpc = BitcoinRpc(rpc_port, rpc_user, rpc_pass)

        net_info = None
        for _ in range(100):
            try:
                net_info = rpc.call("getnetworkinfo")
                break
            except Exception:
                time.sleep(0.1)
        if net_info is None:
            raise RuntimeError("bitcoind failed to start")

        rpc.call("createwallet", ["trace04b_g3"])
        wrpc = BitcoinRpc(rpc_port, rpc_user, rpc_pass, wallet="trace04b_g3")
        miner_addr = wrpc.call("getnewaddress", ["miner", "bech32m"])
        op_payout_spk = bytes.fromhex(
            wrpc.call("getaddressinfo", [wrpc.call("getnewaddress", ["op_out", "bech32m"])])["scriptPubKey"]
        )
        ch_payout_spk = bytes.fromhex(
            wrpc.call("getaddressinfo", [wrpc.call("getnewaddress", ["ch_out", "bech32m"])])["scriptPubKey"]
        )
        change_spk = bytes.fromhex(
            wrpc.call("getaddressinfo", [wrpc.call("getnewaddress", ["chg", "bech32m"])])["scriptPubKey"]
        )
        # Mine 120 blocks so wallet has plenty of mature coinbase UTXOs
        wrpc.call("generatetoaddress", [120, miner_addr])

        bond_sats = 200_000
        anchor_sats = 1_000
        step_fee = 600
        scenarios: Dict[str, Any] = {}
        negative_checks: Dict[str, Any] = {}

        # ===================================================================
        # SCENARIO 1 + 2 + 7: Invalid Proof vs Honest Challenger (Pre-Funded Chained DAG)
        #   + Wrong step/root/session AFTER funding rejected
        #   + Replay attacks rejected
        # ===================================================================
        sess_mal = sha256(b"G3-session-malicious-v2" + program_id)
        mal_bond_tree = build_prefund_bond_tree(
            bytes.fromhex(mal["input_commit_0_hex"]),
            bytes.fromhex(mal["input_commit_1_hex"]),
        )
        # Pre-fund bond BEFORE challenge selection!
        tx0_mal_id, tx0_mal_sum = fund_prefunded_bond(
            wrpc, rpc, miner_addr, change_spk, mal_bond_tree["script_pubkey"], bond_sats, sess_mal, program_id
        )

        # Negative 2d: Un-presigned spend of Tx0 (wrong operator signature) MUST reject!
        bad_kick_tx, _ = sign_tapscript_tx_multi(
            [(tx0_mal_id, 0, bond_sats, mal_bond_tree["script_pubkey"], 0xFFFFFFFE)],
            [(bond_sats - step_fee, ch_payout_spk)],
            mal_bond_tree["kickoff"],
            [],
            [(ch_priv, b"bad-ch"), (ch_priv, b"wrong-op-key")],  # wrong key for op_pk!
        )
        r_bad_kick = rpc.call("testmempoolaccept", [[bad_kick_tx.hex()]])[0]
        assert not r_bad_kick["allowed"]
        negative_checks["unpresigned_tx0_spend_rejected"] = {
            "allowed": r_bad_kick["allowed"],
            "reject_reason": r_bad_kick.get("reject-reason", ""),
        }

        # Tx1_Kickoff (spends pre-funded Tx0:0 -> Dispute_Round_UTXO + CPFP anchor)
        mal_mid_preimage = sha256(b"G3-mal-midpoint-turn" + sess_mal + bytes.fromhex(mal["committed_root_hex"]))
        mal_round_tree = build_dispute_round_tree(sha256(mal_mid_preimage))
        tx1_mal_amt = bond_sats - anchor_sats - step_fee
        tx1_mal_raw, tx1_mal_meta = sign_tapscript_tx_multi(
            [(tx0_mal_id, 0, bond_sats, mal_bond_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx1_mal_amt, mal_round_tree["script_pubkey"]), (anchor_sats, anchor_spk)],
            mal_bond_tree["kickoff"],
            [],
            [(ch_priv, b"mal-kick-ch"), (op_priv, b"mal-kick-op")],
        )
        tx1_mal_id = rpc.call("sendrawtransaction", [tx1_mal_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])

        # Tx2_Bisect (spends Tx1:0 -> Bisect_Selected_UTXO, revealing operator's midpoint commit)
        mal_bisect_tree = build_bisect_selected_tree()
        tx2_mal_amt = tx1_mal_amt - step_fee
        tx2_mal_raw, tx2_mal_meta = sign_tapscript_tx_multi(
            [(tx1_mal_id, 0, tx1_mal_amt, mal_round_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx2_mal_amt, mal_bisect_tree["script_pubkey"])],
            mal_round_tree["op_respond"],
            [mal_mid_preimage],
            [(ch_priv, b"mal-bisect-ch"), (op_priv, b"mal-bisect-op")],
        )
        tx2_mal_id = rpc.call("sendrawtransaction", [tx2_mal_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])

        # Tx3_Isolated_V2 (spends Tx2:0 -> Isolated_V2_Garbled_UTXO bound to exact program/session/root/step/prev/next/ct_root!)
        mal_bind_pre = compute_step_binding_preimage(
            sess_mal,
            program_id,
            code_root,
            bytes.fromhex(mal["committed_root_hex"]),
            mal["isolated_step_index"],
            bytes.fromhex(mal["prev_state_hash_hex"]),
            bytes.fromhex(mal["claimed_next_state_hash_hex"]),
            bytes.fromhex(mal["ciphertext_merkle_root_hex"]),
        )
        mal_v2_tree = build_isolated_v2_garbled_tree(
            sha256(mal_bind_pre),
            bytes.fromhex(mal["output_commit_true_hex"]),
            bytes.fromhex(mal["output_commit_false_hex"]),
            bytes.fromhex(mal["input_commit_0_hex"]),
            bytes.fromhex(mal["input_commit_1_hex"]),
        )
        tx3_mal_amt = tx2_mal_amt - step_fee
        tx3_mal_raw, tx3_mal_meta = sign_tapscript_tx_multi(
            [(tx2_mal_id, 0, tx2_mal_amt, mal_bisect_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx3_mal_amt, mal_v2_tree["script_pubkey"])],
            mal_bisect_tree["proceed_v2"],
            [],
            [(ch_priv, b"mal-v2-ch"), (op_priv, b"mal-v2-op")],
        )
        tx3_mal_id = rpc.call("sendrawtransaction", [tx3_mal_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])

        # Scenario 2 Negative Checks AFTER Funding: wrong step / wrong root / wrong session MUST FAIL!
        mal_reject_label = bytes.fromhex(mal["reject_label_hex"])
        for label_key, swapped_pre in [
            (
                "wrong_step_after_funding_rejected",
                compute_step_binding_preimage(
                    sess_mal, program_id, code_root, bytes.fromhex(mal["committed_root_hex"]),
                    mal["isolated_step_index"] + 1,  # SWAPPED STEP!
                    bytes.fromhex(mal["prev_state_hash_hex"]),
                    bytes.fromhex(mal["claimed_next_state_hash_hex"]),
                    bytes.fromhex(mal["ciphertext_merkle_root_hex"]),
                ),
            ),
            (
                "wrong_root_after_funding_rejected",
                compute_step_binding_preimage(
                    sess_mal, program_id, code_root,
                    bytes([b ^ 0xFF for b in bytes.fromhex(mal["committed_root_hex"])]),  # SWAPPED ROOT!
                    mal["isolated_step_index"],
                    bytes.fromhex(mal["prev_state_hash_hex"]),
                    bytes.fromhex(mal["claimed_next_state_hash_hex"]),
                    bytes.fromhex(mal["ciphertext_merkle_root_hex"]),
                ),
            ),
            (
                "wrong_session_after_funding_rejected",
                compute_step_binding_preimage(
                    bytes([b ^ 0xAA for b in sess_mal]),  # SWAPPED SESSION!
                    program_id, code_root, bytes.fromhex(mal["committed_root_hex"]),
                    mal["isolated_step_index"],
                    bytes.fromhex(mal["prev_state_hash_hex"]),
                    bytes.fromhex(mal["claimed_next_state_hash_hex"]),
                    bytes.fromhex(mal["ciphertext_merkle_root_hex"]),
                ),
            ),
        ]:
            bad_tx, _ = sign_tapscript_tx_multi(
                [(tx3_mal_id, 0, tx3_mal_amt, mal_v2_tree["script_pubkey"], 0xFFFFFFFE)],
                [(tx3_mal_amt - step_fee, ch_payout_spk)],
                mal_v2_tree["disprove"],
                [mal_reject_label, swapped_pre],
                [(ch_priv, label_key.encode())],
            )
            res = rpc.call("testmempoolaccept", [[bad_tx.hex()]])[0]
            assert not res["allowed"], f"{label_key} MUST fail Bitcoin consensus"
            negative_checks[label_key] = {"allowed": res["allowed"], "reject_reason": res.get("reject-reason", "")}

        # Tx4_Disprove_Slash (spends Tx3:0 revealing real V2 reject_label + exact step_binding_preimage!)
        tx4_mal_raw, tx4_mal_meta = sign_tapscript_tx_multi(
            [(tx3_mal_id, 0, tx3_mal_amt, mal_v2_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx3_mal_amt - step_fee, ch_payout_spk)],
            mal_v2_tree["disprove"],
            [mal_reject_label, mal_bind_pre],
            [(ch_priv, b"mal-tx4-slash")],
        )
        tx4_mal_id = rpc.call("sendrawtransaction", [tx4_mal_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])

        # Scenario 7: Replay Rejection Checks on settled Tx3:0!
        rep_exact = rpc.call("testmempoolaccept", [[tx4_mal_raw.hex()]])[0]
        assert not rep_exact["allowed"]
        rep_fresh_raw, _ = sign_tapscript_tx_multi(
            [(tx3_mal_id, 0, tx3_mal_amt, mal_v2_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx3_mal_amt - step_fee - 100, ch_payout_spk)],
            mal_v2_tree["disprove"],
            [mal_reject_label, mal_bind_pre],
            [(ch_priv, b"mal-tx4-replay-fresh")],
        )
        rep_fresh = rpc.call("testmempoolaccept", [[rep_fresh_raw.hex()]])[0]
        assert not rep_fresh["allowed"]
        negative_checks["replay_confirmed_slash_rejected"] = {
            "allowed": rep_exact["allowed"], "reject_reason": rep_exact.get("reject-reason", "")
        }
        negative_checks["replay_fresh_double_spend_rejected"] = {
            "allowed": rep_fresh["allowed"], "reject_reason": rep_fresh.get("reject-reason", "")
        }

        scenarios["invalid_proof_vs_honest_challenger"] = {
            "chained_txs": [
                tx0_mal_sum,
                tx_summary(rpc, "tx1_kickoff", tx1_mal_id, step_fee, tx1_mal_meta),
                tx_summary(rpc, "tx2_bisect", tx2_mal_id, step_fee, tx2_mal_meta),
                tx_summary(rpc, "tx3_isolated_v2", tx3_mal_id, step_fee, tx3_mal_meta),
                tx_summary(rpc, "tx4_disprove_slash", tx4_mal_id, step_fee, tx4_mal_meta),
            ],
            "total_path_vbytes": sum(
                rpc.call("getrawtransaction", [tid, True])["vsize"]
                for tid in (tx0_mal_id, tx1_mal_id, tx2_mal_id, tx3_mal_id, tx4_mal_id)
            ),
        }

        # ===================================================================
        # SCENARIO 3: Honest Operator vs Malicious Challenger (Chained DAG -> Honest Claim)
        # ===================================================================
        sess_hon = sha256(b"G3-session-honest-v2" + program_id)
        hon_bond_tree = build_prefund_bond_tree(
            bytes.fromhex(hon["input_commit_0_hex"]),
            bytes.fromhex(hon["input_commit_1_hex"]),
        )
        tx0_hon_id, tx0_hon_sum = fund_prefunded_bond(
            wrpc, rpc, miner_addr, change_spk, hon_bond_tree["script_pubkey"], bond_sats, sess_hon, program_id
        )
        hon_mid_pre = sha256(b"G3-hon-midpoint-turn" + sess_hon + bytes.fromhex(hon["committed_root_hex"]))
        hon_round_tree = build_dispute_round_tree(sha256(hon_mid_pre))
        tx1_hon_amt = bond_sats - anchor_sats - step_fee
        tx1_hon_raw, tx1_hon_meta = sign_tapscript_tx_multi(
            [(tx0_hon_id, 0, bond_sats, hon_bond_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx1_hon_amt, hon_round_tree["script_pubkey"]), (anchor_sats, anchor_spk)],
            hon_bond_tree["kickoff"],
            [],
            [(ch_priv, b"hon-kick-ch"), (op_priv, b"hon-kick-op")],
        )
        tx1_hon_id = rpc.call("sendrawtransaction", [tx1_hon_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])

        hon_bisect_tree = build_bisect_selected_tree()
        tx2_hon_amt = tx1_hon_amt - step_fee
        tx2_hon_raw, tx2_hon_meta = sign_tapscript_tx_multi(
            [(tx1_hon_id, 0, tx1_hon_amt, hon_round_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx2_hon_amt, hon_bisect_tree["script_pubkey"])],
            hon_round_tree["op_respond"],
            [hon_mid_pre],
            [(ch_priv, b"hon-bisect-ch"), (op_priv, b"hon-bisect-op")],
        )
        tx2_hon_id = rpc.call("sendrawtransaction", [tx2_hon_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])

        hon_bind_pre = compute_step_binding_preimage(
            sess_hon, program_id, code_root, bytes.fromhex(hon["committed_root_hex"]),
            hon["isolated_step_index"],
            bytes.fromhex(hon["prev_state_hash_hex"]),
            bytes.fromhex(hon["claimed_next_state_hash_hex"]),
            bytes.fromhex(hon["ciphertext_merkle_root_hex"]),
        )
        hon_v2_tree = build_isolated_v2_garbled_tree(
            sha256(hon_bind_pre),
            bytes.fromhex(hon["output_commit_true_hex"]),
            bytes.fromhex(hon["output_commit_false_hex"]),
            bytes.fromhex(hon["input_commit_0_hex"]),
            bytes.fromhex(hon["input_commit_1_hex"]),
        )
        tx3_hon_amt = tx2_hon_amt - step_fee
        tx3_hon_raw, tx3_hon_meta = sign_tapscript_tx_multi(
            [(tx2_hon_id, 0, tx2_hon_amt, hon_bisect_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx3_hon_amt, hon_v2_tree["script_pubkey"])],
            hon_bisect_tree["proceed_v2"],
            [],
            [(ch_priv, b"hon-v2-ch"), (op_priv, b"hon-v2-op")],
        )
        tx3_hon_id = rpc.call("sendrawtransaction", [tx3_hon_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])

        # Malicious challenger tries forged reject_label -> REJECTED without slashing!
        forged_rej = bytes([b ^ 0xFF for b in bytes.fromhex(hon["accept_label_hex"])])
        bad_ch_disprove, _ = sign_tapscript_tx_multi(
            [(tx3_hon_id, 0, tx3_hon_amt, hon_v2_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx3_hon_amt - step_fee, ch_payout_spk)],
            hon_v2_tree["disprove"],
            [forged_rej, hon_bind_pre],
            [(ch_priv, b"hon-forged-disprove")],
        )
        r_bad_ch = rpc.call("testmempoolaccept", [[bad_ch_disprove.hex()]])[0]
        assert not r_bad_ch["allowed"]
        negative_checks["malicious_challenger_forged_reject_rejected"] = {
            "allowed": r_bad_ch["allowed"], "reject_reason": r_bad_ch.get("reject-reason", "")
        }

        # Premature honest claim before 4-block CSV -> REJECTED!
        hon_accept_label = bytes.fromhex(hon["accept_label_hex"])
        tx4_hon_raw, tx4_hon_meta = sign_tapscript_tx_multi(
            [(tx3_hon_id, 0, tx3_hon_amt, hon_v2_tree["script_pubkey"], 4)],
            [(tx3_hon_amt - step_fee, op_payout_spk)],
            hon_v2_tree["accept"],
            [hon_accept_label, hon_bind_pre],
            [(op_priv, b"hon-tx4-accept")],
        )
        r_prem_hon = rpc.call("testmempoolaccept", [[tx4_hon_raw.hex()]])[0]
        assert not r_prem_hon["allowed"]
        negative_checks["premature_honest_accept_rejected"] = {
            "allowed": r_prem_hon["allowed"], "reject_reason": r_prem_hon.get("reject-reason", "")
        }
        wrpc.call("generatetoaddress", [4, miner_addr])
        tx4_hon_id = rpc.call("sendrawtransaction", [tx4_hon_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        scenarios["honest_operator_vs_malicious_challenger"] = {
            "chained_txs": [
                tx0_hon_sum,
                tx_summary(rpc, "tx1_kickoff", tx1_hon_id, step_fee, tx1_hon_meta),
                tx_summary(rpc, "tx2_bisect", tx2_hon_id, step_fee, tx2_hon_meta),
                tx_summary(rpc, "tx3_isolated_v2", tx3_hon_id, step_fee, tx3_hon_meta),
                tx_summary(rpc, "tx4_honest_accept", tx4_hon_id, step_fee, tx4_hon_meta),
            ],
            "total_path_vbytes": sum(
                rpc.call("getrawtransaction", [tid, True])["vsize"]
                for tid in (tx0_hon_id, tx1_hon_id, tx2_hon_id, tx3_hon_id, tx4_hon_id)
            ),
        }

        # ===================================================================
        # SCENARIO 4: Authenticated Equivocation Slash (Direct from Pre-Funded Tx0)
        # ===================================================================
        sess_eq = sha256(b"G3-session-equiv-v2" + program_id)
        tx0_eq_id, tx0_eq_sum = fund_prefunded_bond(
            wrpc, rpc, miner_addr, change_spk, mal_bond_tree["script_pubkey"], bond_sats, sess_eq, program_id
        )
        in0 = bytes.fromhex(mal["input_label_0_hex"])
        in1 = bytes.fromhex(mal["input_label_1_hex"])
        bad_eq_raw, _ = sign_tapscript_tx_multi(
            [(tx0_eq_id, 0, bond_sats, mal_bond_tree["script_pubkey"], 0xFFFFFFFE)],
            [(bond_sats - step_fee, ch_payout_spk)],
            mal_bond_tree["equiv"],
            [bytes([b ^ 1 for b in in1]), in0],
            [(ch_priv, b"bad-eq")],
        )
        r_bad_eq = rpc.call("testmempoolaccept", [[bad_eq_raw.hex()]])[0]
        assert not r_bad_eq["allowed"]
        negative_checks["forged_equivocation_rejected"] = {
            "allowed": r_bad_eq["allowed"], "reject_reason": r_bad_eq.get("reject-reason", "")
        }
        tx1_eq_raw, tx1_eq_meta = sign_tapscript_tx_multi(
            [(tx0_eq_id, 0, bond_sats, mal_bond_tree["script_pubkey"], 0xFFFFFFFE)],
            [(bond_sats - step_fee, ch_payout_spk)],
            mal_bond_tree["equiv"],
            [in1, in0],
            [(ch_priv, b"valid-eq-slash")],
        )
        tx1_eq_id = rpc.call("sendrawtransaction", [tx1_eq_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        scenarios["equivocation_slash"] = {
            "chained_txs": [tx0_eq_sum, tx_summary(rpc, "tx1_equivocation_slash", tx1_eq_id, step_fee, tx1_eq_meta)],
        }

        # ===================================================================
        # SCENARIO 5: DA Response (Honest) & DA Timeout Slash (Withholding)
        # ===================================================================
        da_pre = sha256(b"G3-DA-shard0-payload" + program_id + vk_sha)
        da_tree = build_da_tree(sha256(da_pre), da_csv=4)

        # (5a) DA Honest Response
        sess_da_ok = sha256(b"G3-session-da-respond" + program_id)
        tx0_da1_id, tx0_da1_sum = fund_prefunded_bond(
            wrpc, rpc, miner_addr, change_spk, hon_bond_tree["script_pubkey"], bond_sats, sess_da_ok, program_id
        )
        tx1_da1_amt = bond_sats - anchor_sats - step_fee
        tx1_da1_raw, _ = sign_tapscript_tx_multi(
            [(tx0_da1_id, 0, bond_sats, hon_bond_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx1_da1_amt, hon_round_tree["script_pubkey"]), (anchor_sats, anchor_spk)],
            hon_bond_tree["kickoff"],
            [],
            [(ch_priv, b"da1-kick-ch"), (op_priv, b"da1-kick-op")],
        )
        tx1_da1_id = rpc.call("sendrawtransaction", [tx1_da1_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        tx2_da1_amt = tx1_da1_amt - step_fee
        tx2_da1_raw, _ = sign_tapscript_tx_multi(
            [(tx1_da1_id, 0, tx1_da1_amt, hon_round_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx2_da1_amt, da_tree["script_pubkey"])],
            hon_round_tree["da_branch"],
            [],
            [(ch_priv, b"da1-br-ch"), (op_priv, b"da1-br-op")],
        )
        tx2_da1_id = rpc.call("sendrawtransaction", [tx2_da1_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        tx3_da1_raw, tx3_da1_meta = sign_tapscript_tx_multi(
            [(tx2_da1_id, 0, tx2_da1_amt, da_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx2_da1_amt - step_fee, op_payout_spk)],
            da_tree["da_respond"],
            [da_pre],
            [(op_priv, b"da1-op-respond")],
        )
        tx3_da1_id = rpc.call("sendrawtransaction", [tx3_da1_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])

        # (5b) DA Timeout Slash (operator withholds past 4-block CSV)
        sess_da_to = sha256(b"G3-session-da-timeout" + program_id)
        tx0_da2_id, tx0_da2_sum = fund_prefunded_bond(
            wrpc, rpc, miner_addr, change_spk, hon_bond_tree["script_pubkey"], bond_sats, sess_da_to, program_id
        )
        tx1_da2_raw, _ = sign_tapscript_tx_multi(
            [(tx0_da2_id, 0, bond_sats, hon_bond_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx1_da1_amt, hon_round_tree["script_pubkey"]), (anchor_sats, anchor_spk)],
            hon_bond_tree["kickoff"],
            [],
            [(ch_priv, b"da2-kick-ch"), (op_priv, b"da2-kick-op")],
        )
        tx1_da2_id = rpc.call("sendrawtransaction", [tx1_da2_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        tx2_da2_raw, _ = sign_tapscript_tx_multi(
            [(tx1_da2_id, 0, tx1_da1_amt, hon_round_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx2_da1_amt, da_tree["script_pubkey"])],
            hon_round_tree["da_branch"],
            [],
            [(ch_priv, b"da2-br-ch"), (op_priv, b"da2-br-op")],
        )
        tx2_da2_id = rpc.call("sendrawtransaction", [tx2_da2_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        tx3_da2_raw, tx3_da2_meta = sign_tapscript_tx_multi(
            [(tx2_da2_id, 0, tx2_da1_amt, da_tree["script_pubkey"], 4)],
            [(tx2_da1_amt - step_fee, ch_payout_spk)],
            da_tree["da_timeout"],
            [],
            [(ch_priv, b"da2-timeout-slash")],
        )
        r_prem_da = rpc.call("testmempoolaccept", [[tx3_da2_raw.hex()]])[0]
        assert not r_prem_da["allowed"]
        negative_checks["premature_da_timeout_rejected"] = {
            "allowed": r_prem_da["allowed"], "reject_reason": r_prem_da.get("reject-reason", "")
        }
        wrpc.call("generatetoaddress", [4, miner_addr])
        tx3_da2_id = rpc.call("sendrawtransaction", [tx3_da2_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        scenarios["da_response_and_timeout"] = {
            "honest_da_response_txs": [tx0_da1_sum, tx_summary(rpc, "tx3_da_respond", tx3_da1_id, step_fee, tx3_da1_meta)],
            "da_timeout_slash_txs": [tx0_da2_sum, tx_summary(rpc, "tx3_da_timeout_slash", tx3_da2_id, step_fee, tx3_da2_meta)],
        }

        # ===================================================================
        # SCENARIO 6: Both Turn Timeouts (Operator Turn Timeout & Challenger Turn Timeout)
        # ===================================================================
        # (6a) Operator Turn Timeout Slash on Tx1 Dispute_Round_UTXO
        sess_opto = sha256(b"G3-session-op-turn-timeout" + program_id)
        tx0_opto_id, tx0_opto_sum = fund_prefunded_bond(
            wrpc, rpc, miner_addr, change_spk, hon_bond_tree["script_pubkey"], bond_sats, sess_opto, program_id
        )
        tx1_opto_raw, _ = sign_tapscript_tx_multi(
            [(tx0_opto_id, 0, bond_sats, hon_bond_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx1_hon_amt, hon_round_tree["script_pubkey"]), (anchor_sats, anchor_spk)],
            hon_bond_tree["kickoff"],
            [],
            [(ch_priv, b"opto-kick-ch"), (op_priv, b"opto-kick-op")],
        )
        tx1_opto_id = rpc.call("sendrawtransaction", [tx1_opto_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        tx2_opto_raw, tx2_opto_meta = sign_tapscript_tx_multi(
            [(tx1_opto_id, 0, tx1_hon_amt, hon_round_tree["script_pubkey"], 4)],
            [(tx1_hon_amt - step_fee, ch_payout_spk)],
            hon_round_tree["op_timeout"],
            [],
            [(ch_priv, b"opto-slash")],
        )
        r_prem_opto = rpc.call("testmempoolaccept", [[tx2_opto_raw.hex()]])[0]
        assert not r_prem_opto["allowed"]
        negative_checks["premature_operator_turn_timeout_rejected"] = {
            "allowed": r_prem_opto["allowed"], "reject_reason": r_prem_opto.get("reject-reason", "")
        }
        wrpc.call("generatetoaddress", [4, miner_addr])
        tx2_opto_id = rpc.call("sendrawtransaction", [tx2_opto_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])

        # (6b) Challenger Turn Timeout Recovery on Tx2 Bisect_Selected_UTXO
        sess_chto = sha256(b"G3-session-ch-turn-timeout" + program_id)
        tx0_chto_id, tx0_chto_sum = fund_prefunded_bond(
            wrpc, rpc, miner_addr, change_spk, hon_bond_tree["script_pubkey"], bond_sats, sess_chto, program_id
        )
        tx1_chto_raw, _ = sign_tapscript_tx_multi(
            [(tx0_chto_id, 0, bond_sats, hon_bond_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx1_hon_amt, hon_round_tree["script_pubkey"]), (anchor_sats, anchor_spk)],
            hon_bond_tree["kickoff"],
            [],
            [(ch_priv, b"chto-kick-ch"), (op_priv, b"chto-kick-op")],
        )
        tx1_chto_id = rpc.call("sendrawtransaction", [tx1_chto_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        tx2_chto_raw, _ = sign_tapscript_tx_multi(
            [(tx1_chto_id, 0, tx1_hon_amt, hon_round_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx2_hon_amt, hon_bisect_tree["script_pubkey"])],
            hon_round_tree["op_respond"],
            [hon_mid_pre],
            [(ch_priv, b"chto-bis-ch"), (op_priv, b"chto-bis-op")],
        )
        tx2_chto_id = rpc.call("sendrawtransaction", [tx2_chto_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        tx3_chto_raw, tx3_chto_meta = sign_tapscript_tx_multi(
            [(tx2_chto_id, 0, tx2_hon_amt, hon_bisect_tree["script_pubkey"], 4)],
            [(tx2_hon_amt - step_fee, op_payout_spk)],
            hon_bisect_tree["ch_timeout"],
            [],
            [(op_priv, b"chto-op-recover")],
        )
        r_prem_chto = rpc.call("testmempoolaccept", [[tx3_chto_raw.hex()]])[0]
        assert not r_prem_chto["allowed"]
        negative_checks["premature_challenger_turn_timeout_rejected"] = {
            "allowed": r_prem_chto["allowed"], "reject_reason": r_prem_chto.get("reject-reason", "")
        }
        wrpc.call("generatetoaddress", [4, miner_addr])
        tx3_chto_id = rpc.call("sendrawtransaction", [tx3_chto_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        scenarios["both_turn_timeouts"] = {
            "operator_turn_timeout_slash": [tx0_opto_sum, tx_summary(rpc, "tx2_op_turn_timeout_slash", tx2_opto_id, step_fee, tx2_opto_meta)],
            "challenger_turn_timeout_recovery": [tx0_chto_sum, tx_summary(rpc, "tx3_ch_turn_timeout_recovery", tx3_chto_id, step_fee, tx3_chto_meta)],
        }

        # ===================================================================
        # SCENARIO 8: Live `invalidateblock` Chain Reorganization & Re-Confirmation!
        # ===================================================================
        sess_reorg = sha256(b"G3-session-reorg" + program_id)
        tx0_reorg_id, tx0_reorg_sum = fund_prefunded_bond(
            wrpc, rpc, miner_addr, change_spk, mal_bond_tree["script_pubkey"], bond_sats, sess_reorg, program_id
        )
        tx1_reorg_raw, tx1_reorg_meta = sign_tapscript_tx_multi(
            [(tx0_reorg_id, 0, bond_sats, mal_bond_tree["script_pubkey"], 0xFFFFFFFE)],
            [(bond_sats - step_fee, ch_payout_spk)],
            mal_bond_tree["equiv"],
            [in1, in0],
            [(ch_priv, b"reorg-equiv-slash")],
        )
        tx1_reorg_id = rpc.call("sendrawtransaction", [tx1_reorg_raw.hex()])
        old_blk = wrpc.call("generatetoaddress", [1, miner_addr])[0]
        old_height = rpc.call("getblockheader", [old_blk])["height"]
        # Trigger real Bitcoin Core regtest reorg via invalidateblock!
        rpc.call("invalidateblock", [old_blk])
        # Mine 2 competing blocks to a fresh competing-miner address so the fork blockhash
        # is strictly distinct from invalidated old_blk (real competing-miner reorg!).
        reorg_miner_addr = wrpc.call("getnewaddress", ["reorg_miner", "bech32m"])
        new_blks = wrpc.call("generatetoaddress", [2, reorg_miner_addr])
        # Verify tx1_reorg_id is confirmed cleanly on the new canonical fork (re-broadcast if needed)
        tx1_after_reorg = rpc.call("getrawtransaction", [tx1_reorg_id, True])
        if "blockhash" not in tx1_after_reorg or tx1_after_reorg["blockhash"] == old_blk:
            try:
                rpc.call("sendrawtransaction", [tx1_reorg_raw.hex()])
            except Exception:
                pass
            wrpc.call("generatetoaddress", [1, reorg_miner_addr])
            tx1_after_reorg = rpc.call("getrawtransaction", [tx1_reorg_id, True])
        new_blk_hash = tx1_after_reorg["blockhash"]
        assert new_blk_hash != old_blk
        # Reconsider old_blk to confirm the longer competing fork remains canonical!
        rpc.call("reconsiderblock", [old_blk])
        tip_after_reconsider = rpc.call("getbestblockhash")
        assert tip_after_reconsider == new_blks[-1]
        scenarios["live_reorg_handling"] = {
            "orphaned_blockhash": old_blk,
            "orphaned_height": old_height,
            "reorg_fork_blocks": new_blks,
            "reconfirmed_blockhash": new_blk_hash,
            "reconfirmed_tx": tx_summary(rpc, "tx1_reorg_reconfirmed", tx1_reorg_id, step_fee, tx1_reorg_meta),
        }

        # ===================================================================
        # SCENARIO 9: Fee Exhaustion & CPFP Anchor Package Bump (`submitpackage`)!
        # ===================================================================
        sess_fee = sha256(b"G3-session-fee-cpfp" + program_id)
        tx0_fee_id, tx0_fee_sum = fund_prefunded_bond(
            wrpc, rpc, miner_addr, change_spk, hon_bond_tree["script_pubkey"], bond_sats, sess_fee, program_id
        )
        # Build a 0-fee Tx1_Kickoff (fee exhausted!) with an anchor output (`1_000` sats)
        tx1_0fee_amt = bond_sats - anchor_sats  # 0 fee!
        tx1_0fee_raw, tx1_0fee_meta = sign_tapscript_tx_multi(
            [(tx0_fee_id, 0, bond_sats, hon_bond_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx1_0fee_amt, hon_round_tree["script_pubkey"]), (anchor_sats, anchor_spk)],
            hon_bond_tree["kickoff"],
            [],
            [(ch_priv, b"fee0-kick-ch"), (op_priv, b"fee0-kick-op")],
        )
        r_0fee = rpc.call("testmempoolaccept", [[tx1_0fee_raw.hex()]])[0]
        assert not r_0fee["allowed"], "0-fee parent tx MUST be rejected standalone (min relay fee)"
        negative_checks["fee_exhausted_0fee_standalone_rejected"] = {
            "allowed": r_0fee["allowed"], "reject_reason": r_0fee.get("reject-reason", "")
        }

        # Compute tx1_0fee txid from decoded raw tx and build CPFP child spending anchor (vout 1) + wallet fee UTXO!
        tx1_0fee_txid = rpc.call("decoderawtransaction", [tx1_0fee_raw.hex()])["txid"]
        # Use a P2TR anchor + generous fee from anchor_sats=1000?Wait: 1000 sats is too small for two txs if 0-fee parent is ~220vB + child ~150vB = 370vB -> 370 * 2 sat/vB = 740 sats! Wait: 1000 sats covers 740 sats fee? Dust output is 330 sats, so let's make anchor_sats=10_000 for the fee scenario so child pays 5_000 sats fee (13+ sat/vB package!) with 5_000 sats change!
        cpfp_anchor_sats = 10_000
        tx1_0fee_amt2 = bond_sats - cpfp_anchor_sats
        tx1_0fee_raw2, tx1_0fee_meta2 = sign_tapscript_tx_multi(
            [(tx0_fee_id, 0, bond_sats, hon_bond_tree["script_pubkey"], 0xFFFFFFFE)],
            [(tx1_0fee_amt2, hon_round_tree["script_pubkey"]), (cpfp_anchor_sats, anchor_spk)],
            hon_bond_tree["kickoff"],
            [],
            [(ch_priv, b"fee0-kick2-ch"), (op_priv, b"fee0-kick2-op")],
        )
        tx1_0fee_txid2 = rpc.call("decoderawtransaction", [tx1_0fee_raw2.hex()])["txid"]
        cpfp_fee = 5_000
        cpfp_child_raw, cpfp_child_meta = sign_tapscript_tx_multi(
            [(tx1_0fee_txid2, 1, cpfp_anchor_sats, anchor_spk, 0xFFFFFFFE)],
            [(cpfp_anchor_sats - cpfp_fee, ch_payout_spk)],
            anchor_tree["ch_bump"],
            [],
            [(ch_priv, b"cpfp-bump-child")],
        )
        pkg_res = rpc.call("submitpackage", [[tx1_0fee_raw2.hex(), cpfp_child_raw.hex()]])
        assert pkg_res["package_msg"] == "success", f"CPFP package failed: {pkg_res}"
        wrpc.call("generatetoaddress", [1, miner_addr])
        cpfp_child_txid = rpc.call("decoderawtransaction", [cpfp_child_raw.hex()])["txid"]
        scenarios["fee_exhaustion_and_cpfp_recovery"] = {
            "standalone_0fee_rejected": True,
            "package_msg": pkg_res["package_msg"],
            "parent_0fee_confirmed": tx_summary(rpc, "tx1_0fee_parent", tx1_0fee_txid2, 0, tx1_0fee_meta2),
            "child_cpfp_confirmed": tx_summary(rpc, "tx_cpfp_bump_child", cpfp_child_txid, cpfp_fee, cpfp_child_meta),
        }

        # ===================================================================
        # SCENARIO 10: Unilateral Honest Recovery (Post-CSV on Pre-Funded Tx0 Leaf 0)
        # ===================================================================
        sess_uni = sha256(b"G3-session-unilateral-recovery" + program_id)
        tx0_uni_id, tx0_uni_sum = fund_prefunded_bond(
            wrpc, rpc, miner_addr, change_spk, hon_bond_tree["script_pubkey"], bond_sats, sess_uni, program_id
        )
        tx1_uni_raw, tx1_uni_meta = sign_tapscript_tx_multi(
            [(tx0_uni_id, 0, bond_sats, hon_bond_tree["script_pubkey"], 12)],
            [(bond_sats - step_fee, op_payout_spk)],
            hon_bond_tree["unilateral"],
            [],
            [(op_priv, b"unilateral-recovery")],
        )
        r_prem_uni = rpc.call("testmempoolaccept", [[tx1_uni_raw.hex()]])[0]
        assert not r_prem_uni["allowed"]
        negative_checks["premature_unilateral_recovery_rejected"] = {
            "allowed": r_prem_uni["allowed"], "reject_reason": r_prem_uni.get("reject-reason", "")
        }
        wrpc.call("generatetoaddress", [12, miner_addr])
        tx1_uni_id = rpc.call("sendrawtransaction", [tx1_uni_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        scenarios["unilateral_honest_recovery"] = {
            "chained_txs": [tx0_uni_sum, tx_summary(rpc, "tx1_unilateral_recovery", tx1_uni_id, step_fee, tx1_uni_meta)],
        }

        # Compute full transaction graph & fee totals at 10 / 100 sat/vB
        mal_vb = scenarios["invalid_proof_vs_honest_challenger"]["total_path_vbytes"]
        hon_vb = scenarios["honest_operator_vs_malicious_challenger"]["total_path_vbytes"]
        uni_vb = sum(t["vsize_vbytes"] for t in scenarios["unilateral_honest_recovery"]["chained_txs"])

        receipt = {
            "schema": "whir-trace04b/g3-prefunded-regtest-graph/v1",
            "bitcoin_core_version": net_info["version"],
            "bitcoin_core_subversion": net_info["subversion"],
            "network": "regtest",
            "wall_seconds": round(time.time() - t0, 3),
            "program_binding": {
                "program_id_hex": anc["program_id_hex"],
                "code_root_hex": anc["code_root_hex"],
                "vk_sha256_hex": anc["vk_sha256_hex"],
                "profile_id": anc["profile_id"],
            },
            "all_10_required_vectors_verified": {
                "1_prefunded_bond_before_challenge_selection": True,
                "2_wrong_step_root_session_after_funding_rejected": True,
                "3_honest_operator_vs_malicious_challenger": True,
                "4_invalid_proof_vs_honest_challenger_chained_slash": True,
                "5_authenticated_equivocation_slash": True,
                "6_da_response_and_da_timeout_slash": True,
                "7_both_turn_timeouts_operator_and_challenger": True,
                "8_replay_attacks_rejected": True,
                "9_live_invalidateblock_reorg_handled": True,
                "10_fee_exhaustion_cpfp_package_and_unilateral_recovery": True,
            },
            "stock_bitcoin_consensus_and_presigning_audit": {
                "what_bitcoin_consensus_enforces_directly": [
                    "Pre-funded Taproot bond UTXO chained via real prevout spends (Tx0 -> Tx1 -> Tx2 -> Tx3 -> Tx4), not disconnected OP_RETURN memos.",
                    "Strict Tapscript OP_SHA256 hashlock binding (session_id || program_id || code_root || committed_root || step_index || prev_sh || claimed_next_sh || ct_merkle_root) and real Trace-VM V2 garbled accept/reject/equivocation labels.",
                    "BIP-340 Schnorr signatures, BIP-68 CSV relative timelocks for unilateral recovery and both party turn/DA timeouts, UTXO replay prevention, reorg resilience, and Bitcoin Core 31.1 submitpackage CPFP fee bumping.",
                ],
                "remaining_stock_consensus_trust_and_presigning_boundary": [
                    "Stock Bitcoin Script lacks covenants (OP_CAT / OP_CTV / OP_CSFS) and cannot natively verify 23-round SHA-256 Merkle bisection proofs or dynamically route among 7.15M possible step indices inside Script.",
                    "Therefore, transitioning from the pre-funded bond through bisection to the dynamically selected isolated V2 step's Taproot leaf requires a standard BitVM2/BitVM3 1-of-N presigning committee (or interactive presigning / adaptor-signature ceremony) binding the challenged step's garbled circuit commitments; static enumeration of all 2^23 steps before funding is infeasible on stock Bitcoin without covenants.",
                    "Accordingly, TRACE04B_STATUS.json honestly keeps `full_bitcoin_bisection_enforced: false` (covenant-less arbitrary-step bisection without presigning remains an open Bitcoin soft-fork / presigning-committee boundary) while certifying `pre_funded_chained_utxo_graph_verified: true`.",
                ],
            },
            "scenarios": scenarios,
            "negative_mempool_tests": negative_checks,
            "graph_economics": {
                "unilateral_happy_path_vbytes": uni_vb,
                "honest_challenged_5tx_vbytes": hon_vb,
                "malicious_disprove_5tx_vbytes": mal_vb,
                "unilateral_fee_sats_at_10_sat_vb": uni_vb * 10,
                "unilateral_fee_sats_at_100_sat_vb": uni_vb * 100,
                "dispute_5tx_fee_sats_at_10_sat_vb": mal_vb * 10,
                "dispute_5tx_fee_sats_at_100_sat_vb": mal_vb * 100,
            },
        }
        args.out_receipt.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        print(
            f"G3 REGTEST COMPLETE in {receipt['wall_seconds']:.2f}s on {net_info['subversion']}! "
            f"Unilateral={uni_vb} vB, 5-tx Dispute={mal_vb} vB, 10/10 vectors & {len(negative_checks)} negative consensus checks PASSED!"
        )
        return 0
    finally:
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=10)
            except Exception:
                proc.kill()
        shutil.rmtree(datadir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
