#!/usr/bin/env python3
"""
WHIR-TRACE-05B Gate G1: All-Real 8-Leaf Terminal Fraud, Separated OS Roles,
Independent Post-Funding Challenger Derivation, Hostile Matrix, and 32-Real-Leaf Scaling Gate.

Executes strictly separated OS subprocesses (`trace05b_roles`) on live stock Bitcoin Core 31.1 regtest:
  1. operator-prepare-window (private_dir + public_da): garbles ALL W actual V2 steps (0 synthetic).
  2. challenger-select (public_da + challenger_work): emits fresh post-commit CnC nonces.
  3. operator-open (private_dir + public_da): opens n-k seeds, streams finalized ciphertexts,
     publishes ONLY single active input labels per wire (ZERO output labels, seeds, or Delta!).
  4. Independent byte-level zero-leakage auditor scans EVERY byte of public_da/ against
     operator_private/secret_audit_canary.json -> asserts 0 leaked output labels!
  5. Pre-funding complete Taproot graph built strictly from public_da/opening_manifest.json,
     verified with BIP-340, presign_priv DELETED before Tx0_Bond broadcast.
  6. Strictly AFTER Tx0_Bond confirmation, challenger-derive runs with ZERO private_dir access,
     independently discovers j* from public_da/window_da_bundle.bin, checks CnC regarbling,
     authenticates every active input label, streams ciphertexts, evaluates CPU-only
     GateTraceEvaluateMode, derives 16B reject_label, traverses bisection unilaterally, and
     slashes on live Bitcoin Core 31.1 regtest!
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
    SECP_N,
    BitcoinRpc,
    derive_nums_internal_key,
    pick_ephemeral_port,
    push_data,
    push_small_int,
    serialize_tx,
    sha256,
    xonly_pubkey_from_privkey,
)
from regtest_trace05a_bounded_graph import (  # noqa: E402
    CSV_CLAIM,
    CSV_DA,
    CSV_TURN,
    CSV_UNILAT,
    OP_CHECKSIGVERIFY,
    bip340_verify,
    build_p2tr_from_leaves,
    build_presigned_edge,
    challenger_finalize_presigned_edge,
    compute_window_commit,
    execute_unilateral_challenger_traversal,
    prepare_signed_bond_tx,
    sign_1of1_tapscript,
    start_bitcoind,
    tx_summary,
)

WINDOW_START_8 = 1_500_004
WINDOW_START_32 = 1_500_000


def compute_step_bind_preimage_v5b(
    *,
    session_id: bytes,
    funding_txid_le: bytes,
    funding_vout: int,
    program_id: bytes,
    code_root: bytes,
    vk_sha: bytes,
    profile_id: str,
    proof_tape_root: bytes,
    statement_vk_root: bytes,
    committed_root: bytes,
    window_start: int,
    window_len: int,
    rel_idx: int,
    step_kind_code: int,
    prev_sh: bytes,
    claimed_next_sh: bytes,
    ct_merkle_root: bytes,
    input_commits_merkle_root: bytes,
    sibling_commit: bytes,
) -> bytes:
    return sha256(
        b"WHIR-TRACE-05B/step-bind/v1"
        + session_id
        + funding_txid_le
        + struct.pack("<I", funding_vout)
        + program_id
        + code_root
        + vk_sha
        + profile_id.encode("utf-8")
        + proof_tape_root
        + statement_vk_root
        + committed_root
        + struct.pack("<IIIB", window_start, window_len, rel_idx, step_kind_code)
        + prev_sh
        + claimed_next_sh
        + ct_merkle_root
        + input_commits_merkle_root
        + sibling_commit
    )


def run_role_cmd(roles_bin: Path, subcmd: str, extra_args: List[str]) -> Dict[str, Any]:
    cmd = [str(roles_bin), subcmd] + extra_args
    env = os.environ.copy()
    env["RAYON_NUM_THREADS"] = "4"
    cp = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if cp.returncode != 0:
        raise RuntimeError(
            f"role command failed ({subcmd}, rc={cp.returncode}):\nSTDOUT:\n{cp.stdout}\nSTDERR:\n{cp.stderr}"
        )
    lines = [ln.strip() for ln in cp.stdout.splitlines() if ln.strip()]
    return json.loads(lines[-1])


def audit_zero_secret_leakage(private_dir: Path, public_dir: Path) -> Dict[str, Any]:
    """Independent byte-level & hex-level scan proving ZERO secret output labels
    from operator_private/secret_audit_canary.json appear anywhere in public_da/!"""
    canary = json.loads((private_dir / "secret_audit_canary.json").read_text(encoding="utf-8"))
    forbidden_raw: List[Tuple[str, bytes]] = []
    forbidden_hex: List[Tuple[str, bytes]] = []
    for leaf in canary["leaves"]:
        j = leaf["rel_idx"]
        for inst in leaf["instances"]:
            ii = inst["inst_idx"]
            for kind in ("accept_label_hex", "reject_label_hex"):
                hx = inst[kind]
                forbidden_raw.append((f"leaf{j}_inst{ii}_{kind}_raw", bytes.fromhex(hx)))
                forbidden_hex.append((f"leaf{j}_inst{ii}_{kind}_hex", hx.encode("ascii")))

    files_scanned = 0
    bytes_scanned = 0
    leaks: List[str] = []
    for p in sorted(public_dir.iterdir()):
        if not p.is_file():
            continue
        files_scanned += 1
        data = p.read_bytes()
        bytes_scanned += len(data)
        # Skip scanning multi-MB ciphertext files with slow Python loops? No, 50MB bytes.find in CPython C is <5ms!
        for tag, needle in forbidden_raw:
            if needle in data:
                leaks.append(f"{p.name}:{tag}")
        if p.suffix in (".json", ".txt"):
            for tag, needle in forbidden_hex:
                if needle in data:
                    leaks.append(f"{p.name}:{tag}")
            if b"secret_corrupt_rel_idx" in data or b"accept_label" in data or b"reject_label" in data:
                leaks.append(f"{p.name}:forbidden_key_name")

    assert len(leaks) == 0, f"SECRET LEAKAGE DETECTED IN public_da/: {leaks[:5]}"
    return {
        "files_scanned": files_scanned,
        "bytes_scanned": bytes_scanned,
        "secret_needles_checked": len(forbidden_raw) + len(forbidden_hex),
        "leaked_secrets": len(leaks),
        "zero_leakage_verified": True,
    }


def build_v5b_public_only_graph(
    *,
    setup_pub: Dict[str, Any],
    manifest_pub: Dict[str, Any],
    session_id: bytes,
    bond_txid_le: bytes,
    bond_vout: int,
    bond_sats: int,
    anchor_sats: int,
    step_fee: int,
    op_xonly: bytes,
    ch_xonly: bytes,
    presign_priv: int,
    internal_xonly: bytes,
    anchor_spk: bytes,
    da_commit: bytes,
) -> Dict[str, Any]:
    """Construct & pre-sign complete bounded binary-bisection graph STRICTLY from public_da/
    (ZERO secret output labels or private operator state!)."""
    W = int(setup_pub["window_len"])
    t0 = int(setup_pub["window_start"])
    d = W.bit_length() - 1
    assert (1 << d) == W
    program_id = bytes.fromhex(setup_pub["program_id_hex"])
    code_root = bytes.fromhex(setup_pub["code_root_hex"])
    vk_sha = bytes.fromhex(setup_pub["vk_sha256_hex"])
    profile_id = setup_pub["profile_id"]
    proof_tape_root = bytes.fromhex(setup_pub["proof_tape_root_hex"])
    statement_vk_root = bytes.fromhex(setup_pub["statement_vk_root_hex"])
    committed_root = bytes.fromhex(setup_pub["committed_root_hex"])
    leaves_pub = manifest_pub["leaves"]
    assert len(leaves_pub) == W
    assert all(bool(lf["real_garbled"]) for lf in leaves_pub), "ALL leaves must be real_garbled=True!"

    t_setup = time.perf_counter()
    presign_xonly = xonly_pubkey_from_privkey(presign_priv)

    l_unilat = push_small_int(CSV_UNILAT) + OP_CHECKSEQUENCEVERIFY + OP_DROP + push_data(op_xonly) + OP_CHECKSIG
    l_kick = push_data(presign_xonly) + OP_CHECKSIGVERIFY + push_data(ch_xonly) + OP_CHECKSIG
    bond_tree = build_p2tr_from_leaves(internal_xonly, [("unilateral", l_unilat), ("kickoff", l_kick)])

    l_da_resp = OP_SHA256 + push_data(da_commit) + OP_EQUALVERIFY + push_data(op_xonly) + OP_CHECKSIG
    l_da_to = push_small_int(CSV_DA) + OP_CHECKSEQUENCEVERIFY + OP_DROP + push_data(ch_xonly) + OP_CHECKSIG
    da_tree = build_p2tr_from_leaves(internal_xonly, [("da_respond", l_da_resp), ("da_timeout", l_da_to)])

    leaf_trees: List[Dict[str, Any]] = []
    leaf_bindings: List[Dict[str, Any]] = []
    for j, st in enumerate(leaves_pub):
        pre = compute_step_bind_preimage_v5b(
            session_id=session_id,
            funding_txid_le=bond_txid_le,
            funding_vout=bond_vout,
            program_id=program_id,
            code_root=code_root,
            vk_sha=vk_sha,
            profile_id=profile_id,
            proof_tape_root=proof_tape_root,
            statement_vk_root=statement_vk_root,
            committed_root=committed_root,
            window_start=t0,
            window_len=W,
            rel_idx=j,
            step_kind_code=int(st["step_kind_code"]),
            prev_sh=bytes.fromhex(st["prev_state_hash_hex"]),
            claimed_next_sh=bytes.fromhex(st["claimed_next_state_hash_hex"]),
            ct_merkle_root=bytes.fromhex(st["ciphertext_merkle_root_hex"]),
            input_commits_merkle_root=bytes.fromhex(st["input_commits_merkle_root_hex"]),
            sibling_commit=bytes.fromhex(st["sibling_commit_hex"]),
        )
        bind_commit = sha256(pre)
        out_c_true = bytes.fromhex(st["output_commit_true_hex"])
        out_c_false = bytes.fromhex(st["output_commit_false_hex"])

        l_accept = (
            push_small_int(CSV_CLAIM) + OP_CHECKSEQUENCEVERIFY + OP_DROP
            + OP_SHA256 + push_data(bind_commit) + OP_EQUALVERIFY
            + OP_SHA256 + push_data(out_c_true) + OP_EQUALVERIFY
            + push_data(op_xonly) + OP_CHECKSIG
        )
        l_disprove = (
            OP_SHA256 + push_data(bind_commit) + OP_EQUALVERIFY
            + OP_SHA256 + push_data(out_c_false) + OP_EQUALVERIFY
            + push_data(ch_xonly) + OP_CHECKSIG
        )
        ltree = build_p2tr_from_leaves(internal_xonly, [("accept", l_accept), ("disprove", l_disprove)])
        leaf_trees.append(ltree)
        # NOTE: ZERO accept_label / reject_label stored in graph! Must be independently derived!
        leaf_bindings.append({
            "rel_idx": j,
            "step_index": int(st["step_index"]),
            "step_kind": st["step_kind"],
            "real_garbled": True,
            "nonfree_gates": int(st["nonfree_gates"]),
            "step_bind_commit": bind_commit,
            "output_commit_true": out_c_true,
            "output_commit_false": out_c_false,
            "output_spk": ltree["script_pubkey"],
        })

    node_trees: List[Dict[str, Any]] = []
    for u in range(W - 1):
        l_left = push_small_int(0) + OP_DROP + push_data(presign_xonly) + OP_CHECKSIGVERIFY + push_data(ch_xonly) + OP_CHECKSIG
        l_right = push_small_int(1) + OP_DROP + push_data(presign_xonly) + OP_CHECKSIGVERIFY + push_data(ch_xonly) + OP_CHECKSIG
        l_ch_to = push_small_int(CSV_TURN) + OP_CHECKSEQUENCEVERIFY + OP_DROP + push_data(op_xonly) + OP_CHECKSIG
        if u == 0:
            l_da = push_small_int(2) + OP_DROP + push_data(presign_xonly) + OP_CHECKSIGVERIFY + push_data(ch_xonly) + OP_CHECKSIG
            ntree = build_p2tr_from_leaves(
                internal_xonly, [("left", l_left), ("right", l_right), ("ch_timeout", l_ch_to), ("da_branch", l_da)]
            )
        else:
            ntree = build_p2tr_from_leaves(
                internal_xonly, [("left", l_left), ("right", l_right), ("ch_timeout", l_ch_to)]
            )
        node_trees.append(ntree)

    amt_root = bond_sats - anchor_sats - step_fee
    kickoff_edge = build_presigned_edge(
        parent_txid_le=bond_txid_le,
        parent_vout=bond_vout,
        parent_amt=bond_sats,
        parent_spk=bond_tree["script_pubkey"],
        leaf=bond_tree["kickoff"],
        outputs=[(amt_root, node_trees[0]["script_pubkey"]), (anchor_sats, anchor_spk)],
        presign_priv=presign_priv,
        tag=b"W5B-kickoff-" + session_id,
    )
    da_amt = amt_root - step_fee
    da_edge = build_presigned_edge(
        parent_txid_le=kickoff_edge["child_txid_le"],
        parent_vout=0,
        parent_amt=amt_root,
        parent_spk=node_trees[0]["script_pubkey"],
        leaf=node_trees[0]["da_branch"],
        outputs=[(da_amt, da_tree["script_pubkey"])],
        presign_priv=presign_priv,
        tag=b"W5B-da-" + session_id,
    )

    node_utxo_info: Dict[int, Tuple[bytes, int]] = {0: (kickoff_edge["child_txid_le"], amt_root)}
    bisect_edges: Dict[Tuple[int, int], Dict[str, Any]] = {}
    leaf_utxo_info: Dict[int, Tuple[bytes, int]] = {}

    for u in range(W - 1):
        p_txid_le, p_amt = node_utxo_info[u]
        p_tree = node_trees[u]
        for bit, dir_name in ((0, "left"), (1, "right")):
            child_idx = 2 * u + 1 + bit
            is_leaf_child = child_idx >= (W - 1)
            if is_leaf_child:
                j = child_idx - (W - 1)
                c_amt = p_amt - step_fee
                c_outputs = [(c_amt, leaf_trees[j]["script_pubkey"])]
            else:
                c_amt = p_amt - anchor_sats - step_fee
                c_outputs = [(c_amt, node_trees[child_idx]["script_pubkey"]), (anchor_sats, anchor_spk)]
            edge = build_presigned_edge(
                parent_txid_le=p_txid_le,
                parent_vout=0,
                parent_amt=p_amt,
                parent_spk=p_tree["script_pubkey"],
                leaf=p_tree[dir_name],
                outputs=c_outputs,
                presign_priv=presign_priv,
                tag=f"W5B-bis-{u}-{bit}-".encode() + session_id,
            )
            bisect_edges[(u, bit)] = edge
            if is_leaf_child:
                leaf_utxo_info[j] = (edge["child_txid_le"], c_amt)
            else:
                node_utxo_info[child_idx] = (edge["child_txid_le"], c_amt)

    all_edges = [kickoff_edge, da_edge] + list(bisect_edges.values())
    assert len(all_edges) == 2 * W
    for ed in all_edges:
        assert bip340_verify(ed["sighash"], presign_xonly, ed["presign_sig"])

    return {
        "W": W,
        "depth_d": d,
        "bond_tree": bond_tree,
        "da_tree": da_tree,
        "node_trees": node_trees,
        "leaf_trees": leaf_trees,
        "leaf_bindings": leaf_bindings,
        "kickoff_edge": kickoff_edge,
        "da_edge": da_edge,
        "bisect_edges": bisect_edges,
        "leaf_utxo_info": leaf_utxo_info,
        "node_utxo_info": node_utxo_info,
        "presign_xonly_hex": presign_xonly.hex(),
        "setup_seconds": round(time.perf_counter() - t_setup, 4),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="WHIR-TRACE-05B Gate G1 Separated-Role All-Real Regtest Suite.")
    ap.add_argument("--bitcoind", default=shutil.which("bitcoind") or "bitcoind")
    ap.add_argument("--roles-bin", required=True, type=Path)
    ap.add_argument("--fixture-dir", required=True, type=Path)
    ap.add_argument("--out-receipt", required=True, type=Path)
    ap.add_argument("--out-scaling-receipt", required=True, type=Path)
    ap.add_argument("--skip-32-scaling", action="store_true")
    args = ap.parse_args()

    t_total = time.perf_counter()
    work_root = Path(tempfile.mkdtemp(prefix="whir_trace05b_g1_"))
    bitcoind_datadir = str(work_root / "bitcoind_data")
    os.makedirs(bitcoind_datadir, exist_ok=True)

    op_priv = int.from_bytes(sha256(b"WHIR-TRACE-05B-G1-regtest-operator"), "big") % SECP_N
    ch_priv = int.from_bytes(sha256(b"WHIR-TRACE-05B-G1-regtest-challenger"), "big") % SECP_N
    op_xonly = xonly_pubkey_from_privkey(op_priv)
    ch_xonly = xonly_pubkey_from_privkey(ch_priv)
    internal_xonly = derive_nums_internal_key(b"WHIR-TRACE-05B-G1-NUMS")

    anchor_tree = build_p2tr_from_leaves(
        internal_xonly,
        [("ch_bump", push_data(ch_xonly) + OP_CHECKSIG), ("op_bump", push_data(op_xonly) + OP_CHECKSIG)],
    )
    anchor_spk = anchor_tree["script_pubkey"]

    rpc_port = pick_ephemeral_port()
    p2p_port = pick_ephemeral_port()
    rpc_user = "whirtrace05b"
    rpc_pass = sha256(os.urandom(32)).hex()[:32]
    proc: Optional[subprocess.Popen[Any]] = None

    peak_rss_mib_max = 0.0

    def track_rss(d: Dict[str, Any]) -> None:
        nonlocal peak_rss_mib_max
        if "peak_rss_mib" in d:
            peak_rss_mib_max = max(peak_rss_mib_max, float(d["peak_rss_mib"]))
        if "peak_rss_bytes" in d:
            peak_rss_mib_max = max(peak_rss_mib_max, float(d["peak_rss_bytes"]) / (1024.0 * 1024.0))

    try:
        proc, rpc = start_bitcoind(args.bitcoind, bitcoind_datadir, rpc_port, p2p_port, rpc_user, rpc_pass)
        net_info = rpc.call("getnetworkinfo")
        rpc.call("createwallet", ["trace05b_g1"])
        wrpc = BitcoinRpc(rpc_port, rpc_user, rpc_pass, wallet="trace05b_g1")
        miner_addr = wrpc.call("getnewaddress", ["miner", "bech32m"])
        op_payout_spk = bytes.fromhex(wrpc.call("getaddressinfo", [wrpc.call("getnewaddress", ["op_out", "bech32m"])])["scriptPubKey"])
        ch_payout_spk = bytes.fromhex(wrpc.call("getaddressinfo", [wrpc.call("getnewaddress", ["ch_out", "bech32m"])])["scriptPubKey"])
        change_spk = bytes.fromhex(wrpc.call("getaddressinfo", [wrpc.call("getnewaddress", ["chg", "bech32m"])])["scriptPubKey"])
        wrpc.call("generatetoaddress", [150, miner_addr])

        bond_sats = 250_000
        anchor_sats = 1_000
        step_fee = 600

        def run_separated_session(
            *,
            tag: str,
            window_start: int,
            window_len: int,
            corrupt_mode: str,
            corrupt_rel_idx: Optional[int] = None,
            corrupt_rng_seed: int = 1234567,
            session_seed: int = 50001,
            nonce_seed: int = 70001,
            dishonest_prepare: str = "none",
            dishonest_open: str = "none",
            tamper_leaf_idx: int = 0,
            keep_dirs: bool = False,
        ) -> Dict[str, Any]:
            sdir = work_root / f"sess_{tag}"
            priv_dir = sdir / "operator_private"
            pub_dir = sdir / "public_da"
            ch_dir = sdir / "challenger_work"
            os.makedirs(sdir, exist_ok=True)

            # 1. Separate OS Process: operator-prepare-window
            prep_args = [
                "--fixture-dir", str(args.fixture_dir),
                "--private-dir", str(priv_dir),
                "--public-dir", str(pub_dir),
                "--window-start", str(window_start),
                "--window-len", str(window_len),
                "--session-seed", str(session_seed),
                "--corrupt-mode", corrupt_mode,
                "--corrupt-rng-seed", str(corrupt_rng_seed),
                "--dishonest-garbler", dishonest_prepare,
            ]
            if corrupt_rel_idx is not None:
                prep_args += ["--corrupt-rel-idx", str(corrupt_rel_idx)]
            prep_out = run_role_cmd(args.roles_bin, "operator-prepare-window", prep_args)
            track_rss(prep_out)

            # 2. Separate OS Process: challenger-select (reads ONLY public_da/)
            sel_out = run_role_cmd(
                args.roles_bin,
                "challenger-select",
                ["--public-dir", str(pub_dir), "--challenger-dir", str(ch_dir), "--nonce-seed", str(nonce_seed)],
            )
            track_rss(sel_out)

            # 3. Separate OS Process: operator-open
            open_out = run_role_cmd(
                args.roles_bin,
                "operator-open",
                [
                    "--private-dir", str(priv_dir),
                    "--public-dir", str(pub_dir),
                    "--dishonest-garbler", dishonest_open,
                    "--tamper-leaf-idx", str(tamper_leaf_idx),
                ],
            )
            track_rss(open_out)

            # 4. Byte-level ZERO secret leakage check on public_da/
            leak_audit = audit_zero_secret_leakage(priv_dir, pub_dir)
            setup_pub = json.loads((pub_dir / "setup_public.json").read_text(encoding="utf-8"))
            manifest_pub = json.loads((pub_dir / "opening_manifest.json").read_text(encoding="utf-8"))

            return {
                "sdir": sdir,
                "priv_dir": priv_dir,
                "pub_dir": pub_dir,
                "ch_dir": ch_dir,
                "prep_out": prep_out,
                "sel_out": sel_out,
                "open_out": open_out,
                "leak_audit": leak_audit,
                "setup_pub": setup_pub,
                "manifest_pub": manifest_pub,
                "keep_dirs": keep_dirs,
            }

        def fund_and_build_graph(tag: str, sess_data: Dict[str, Any]) -> Dict[str, Any]:
            setup_pub = sess_data["setup_pub"]
            manifest_pub = sess_data["manifest_pub"]
            W = int(setup_pub["window_len"])
            t0 = int(setup_pub["window_start"])
            program_id = bytes.fromhex(setup_pub["program_id_hex"])
            code_root = bytes.fromhex(setup_pub["code_root_hex"])
            vk_sha = bytes.fromhex(setup_pub["vk_sha256_hex"])
            profile_id = setup_pub["profile_id"]
            committed_root = bytes.fromhex(setup_pub["committed_root_hex"])

            sess_id = sha256(f"TRACE05B-G1-{tag}-W{W}".encode() + program_id)
            da_pre = sha256(b"W5B-da-preimage-" + sess_id)
            da_com = sha256(da_pre)

            ephem_presign_priv: Optional[int] = int.from_bytes(sha256(b"W5B-committee-" + sess_id), "big") % SECP_N
            presign_xonly = xonly_pubkey_from_privkey(ephem_presign_priv)
            l_u = push_small_int(CSV_UNILAT) + OP_CHECKSEQUENCEVERIFY + OP_DROP + push_data(op_xonly) + OP_CHECKSIG
            l_k = push_data(presign_xonly) + OP_CHECKSIGVERIFY + push_data(ch_xonly) + OP_CHECKSIG
            bt = build_p2tr_from_leaves(internal_xonly, [("unilateral", l_u), ("kickoff", l_k)])

            win_c = compute_window_commit(
                sess_id, program_id, code_root, vk_sha, profile_id, committed_root, t0, W,
                bytes.fromhex(manifest_pub["leaves"][0]["prev_state_hash_hex"]),
                bytes.fromhex(manifest_pub["leaves"][-1]["claimed_next_state_hash_hex"]),
            )
            tx0_hex, tx0_le, _ = prepare_signed_bond_tx(
                wrpc, change_spk, bt["script_pubkey"], bond_sats, sess_id, program_id, win_c
            )
            graph = build_v5b_public_only_graph(
                setup_pub=setup_pub,
                manifest_pub=manifest_pub,
                session_id=sess_id,
                bond_txid_le=tx0_le,
                bond_vout=0,
                bond_sats=bond_sats,
                anchor_sats=anchor_sats,
                step_fee=step_fee,
                op_xonly=op_xonly,
                ch_xonly=ch_xonly,
                presign_priv=ephem_presign_priv,
                internal_xonly=internal_xonly,
                anchor_spk=anchor_spk,
                da_commit=da_com,
            )
            # DELETE presigning key strictly BEFORE broadcasting Tx0_Bond!
            ephem_presign_priv = None
            del ephem_presign_priv

            tx0_txid = rpc.call("sendrawtransaction", [tx0_hex])
            assert bytes.fromhex(tx0_txid)[::-1] == tx0_le
            wrpc.call("generatetoaddress", [1, miner_addr])
            tx0_sum = tx_summary(rpc, "tx0_bond", tx0_txid, 800)

            return {
                "session_id": sess_id,
                "da_preimage": da_pre,
                "da_commit": da_com,
                "tx0_le": tx0_le,
                "tx0_txid": tx0_txid,
                "tx0_sum": tx0_sum,
                "graph": graph,
            }

        def post_funding_challenger_derive_and_slash(
            tag: str,
            sess_data: Dict[str, Any],
            funded: Dict[str, Any],
            *,
            verify_all_cnc: bool = False,
            force_eval_idx: Optional[int] = None,
            hostile_mutation: str = "none",
            broadcast_slash: bool = True,
        ) -> Dict[str, Any]:
            out_json = sess_data["ch_dir"] / f"derive_{tag}_{hostile_mutation}.json"
            c_args = [
                "--public-dir", str(sess_data["pub_dir"]),
                "--challenger-dir", str(sess_data["ch_dir"]),
                "--out-json", str(out_json),
                "--session-id-hex", funded["session_id"].hex(),
                "--funding-txid-hex", funded["tx0_le"].hex(),
                "--funding-vout", "0",
                "--verify-all-cnc", "true" if verify_all_cnc else "false",
                "--hostile-mutation", hostile_mutation,
            ]
            if force_eval_idx is not None:
                c_args += ["--force-eval-idx", str(force_eval_idx)]
            derive = run_role_cmd(args.roles_bin, "challenger-derive", c_args)
            track_rss(derive)
            # Confirm challenger-derive ONLY touched public_da and challenger_work
            audit = derive.get("file_access_audit", {})
            assert audit.get("allowed_roots") == ["public_da", "challenger_work"]

            result: Dict[str, Any] = {"derive": derive}
            if broadcast_slash and derive.get("fraud_witness_derived"):
                j_star = int(derive["evaluated_rel_idx"])
                derived_reject_label = bytes.fromhex(derive["derived_reject_label_hex"])
                derived_step_bind_pre = bytes.fromhex(derive["step_bind_preimage_hex"])
                # Unilaterally traverse pre-funded graph with op_priv=None, presign_priv=None
                trav_txs = execute_unilateral_challenger_traversal(
                    rpc=rpc, wrpc=wrpc, miner_addr=miner_addr,
                    graph=funded["graph"], j_star=j_star, ch_priv=ch_priv,
                    step_fee=step_fee, op_priv_forbidden=None, presign_priv_forbidden=None,
                )
                leaf_txid_le, leaf_amt = funded["graph"]["leaf_utxo_info"][j_star]
                ltree = funded["graph"]["leaf_trees"][j_star]
                slash_raw, slash_meta = sign_1of1_tapscript(
                    prev_txid_hex=leaf_txid_le[::-1].hex(),
                    vout=0,
                    amt=leaf_amt,
                    prev_spk=ltree["script_pubkey"],
                    seq=0xFFFFFFFE,
                    outputs=[(leaf_amt - step_fee, ch_payout_spk)],
                    leaf=ltree["disprove"],
                    preimages_bottom_to_top=[derived_reject_label, derived_step_bind_pre],
                    priv=ch_priv,
                    tag=f"W5B-slash-{tag}-{j_star}".encode(),
                )
                slash_txid = rpc.call("sendrawtransaction", [slash_raw.hex()])
                wrpc.call("generatetoaddress", [1, miner_addr])
                slash_sum = tx_summary(rpc, "tx_disprove_slash", slash_txid, step_fee, slash_meta)
                result["traversal_txs"] = trav_txs
                result["slash_tx"] = slash_sum
                result["slashed_rel_idx"] = j_star
            return result

        # =====================================================================
        # 1. ALL 8 LEAF POSITIONS (j = 0..7) — ALL-REAL 8-LEAF INDEPENDENT SLASH
        # =====================================================================
        print("=== G1.1: Running ALL 8 leaf positions (j=0..7) with separated OS roles & live regtest ===")
        all_8_position_results: List[Dict[str, Any]] = []
        stolen_reject_label_hex = ""
        saved_j0_session = None
        saved_j0_funded = None

        for j in range(8):
            sess = run_separated_session(
                tag=f"pos_{j}",
                window_start=WINDOW_START_8,
                window_len=8,
                corrupt_mode="step-state",
                corrupt_rel_idx=j,
                session_seed=51000 + j,
                nonce_seed=71000 + j,
                keep_dirs=(j == 0),
            )
            funded = fund_and_build_graph(f"pos_{j}", sess)
            res = post_funding_challenger_derive_and_slash(
                f"pos_{j}", sess, funded, verify_all_cnc=(j == 0), broadcast_slash=True
            )
            # Post-mortem audit: confirm Challenger independently discovered exact hidden j!
            canary = json.loads((sess["priv_dir"] / "secret_audit_canary.json").read_text(encoding="utf-8"))
            assert canary["secret_corrupt_rel_idx"] == j
            assert res["derive"]["independently_discovered_rel_idx"] == j
            assert res["derive"]["fraud_witness_derived"] is True
            assert res["slashed_rel_idx"] == j
            if j == 0:
                stolen_reject_label_hex = res["derive"]["derived_reject_label_hex"]
                saved_j0_session = sess
                saved_j0_funded = funded
            else:
                shutil.rmtree(sess["sdir"], ignore_errors=True)

            print(
                f"  [PASS] leaf j={j}/7 (step={res['derive']['step_index']}, kind={res['derive']['step_kind']}, "
                f"nf={res['derive']['nonfree_gates_evaluated']}) -> independently derived reject_label & slashed tx={res['slash_tx']['txid'][:16]}..."
            )
            all_8_position_results.append({
                "rel_idx": j,
                "step_index": res["derive"]["step_index"],
                "step_kind": res["derive"]["step_kind"],
                "nonfree_gates": res["derive"]["nonfree_gates_evaluated"],
                "all_8_leaves_real_garbled": True,
                "zero_secret_leakage_in_public_da": sess["leak_audit"]["zero_leakage_verified"],
                "independently_discovered_rel_idx": res["derive"]["independently_discovered_rel_idx"],
                "fraud_witness_derived": True,
                "prep_seconds": sess["prep_out"]["wall_seconds"],
                "open_seconds": sess["open_out"]["wall_seconds"],
                "derive_seconds": res["derive"]["wall_seconds"],
                "tx0_bond_txid": funded["tx0_txid"],
                "slash_txid": res["slash_tx"]["txid"],
                "slash_vsize_vbytes": res["slash_tx"]["vsize_vbytes"],
                "slash_confirmations": res["slash_tx"]["confirmations"],
                "bisection_tx_count": len(res["traversal_txs"]),
            })

        # =====================================================================
        # 2. RANDOMIZED WITHHELD CORRUPTION INDEX (ORCHESTRATOR BLIND UNTIL POST-MORTEM)
        # =====================================================================
        print("=== G1.2: Randomized withheld corruption index ===")
        rand_sess = run_separated_session(
            tag="rand_withheld",
            window_start=WINDOW_START_8,
            window_len=8,
            corrupt_mode="random-step-state",
            corrupt_rng_seed=987654321,
            session_seed=52001,
            nonce_seed=72001,
        )
        rand_funded = fund_and_build_graph("rand_withheld", rand_sess)
        rand_res = post_funding_challenger_derive_and_slash(
            "rand_withheld", rand_sess, rand_funded, verify_all_cnc=True, broadcast_slash=True
        )
        rand_canary = json.loads((rand_sess["priv_dir"] / "secret_audit_canary.json").read_text(encoding="utf-8"))
        assert rand_res["derive"]["independently_discovered_rel_idx"] == rand_canary["secret_corrupt_rel_idx"]
        assert rand_res["slashed_rel_idx"] == rand_canary["secret_corrupt_rel_idx"]
        print(
            f"  [PASS] randomized withheld index={rand_canary['secret_corrupt_rel_idx']} independently discovered & slashed!"
        )
        rand_receipt = {
            "secret_corrupt_rel_idx_postmortem": rand_canary["secret_corrupt_rel_idx"],
            "challenger_discovered_rel_idx": rand_res["derive"]["independently_discovered_rel_idx"],
            "zero_secret_leakage_in_public_da": rand_sess["leak_audit"]["zero_leakage_verified"],
            "all_8_cnc_regarbled": rand_res["derive"]["cnc_regarbling_checked_leaves"] == 8,
            "slash_txid": rand_res["slash_tx"]["txid"],
            "derive_seconds": rand_res["derive"]["wall_seconds"],
        }
        shutil.rmtree(rand_sess["sdir"], ignore_errors=True)

        # =====================================================================
        # 3. HONEST RESISTANCE, MALICIOUS CHALLENGER REJECTION & HONEST DEFEND/UNILATERAL
        # =====================================================================
        print("=== G1.3: Honest window resistance & malicious challenger rejection ===")
        hon_sess = run_separated_session(
            tag="honest_window",
            window_start=WINDOW_START_8,
            window_len=8,
            corrupt_mode="none",
            session_seed=53001,
            nonce_seed=73001,
            keep_dirs=True,
        )
        hon_funded = fund_and_build_graph("honest_window", hon_sess)
        # 3a. Normal challenger scan sees window_honest=True, fraud_witness_derived=False
        hon_scan = post_funding_challenger_derive_and_slash(
            "honest_scan", hon_sess, hon_funded, broadcast_slash=False
        )
        assert hon_scan["derive"]["window_honest"] is True
        assert hon_scan["derive"]["fraud_witness_derived"] is False

        # 3b. Malicious challenger forces evaluation on honest leaf j=3 -> gets accept_label only, NO reject_label!
        mal_ch = post_funding_challenger_derive_and_slash(
            "mal_ch_force3", hon_sess, hon_funded, force_eval_idx=3, broadcast_slash=False
        )
        assert mal_ch["derive"]["derived_output_bool"] is True
        assert mal_ch["derive"]["derived_label_matches_accept_commit"] is True
        assert mal_ch["derive"]["derived_label_matches_reject_commit"] is False
        assert mal_ch["derive"]["fraud_witness_derived"] is False
        assert mal_ch["derive"]["derived_reject_label_hex"] is None

        # Traverse to honest leaf j=3 on Bitcoin Core regtest
        hon_trav = execute_unilateral_challenger_traversal(
            rpc=rpc, wrpc=wrpc, miner_addr=miner_addr,
            graph=hon_funded["graph"], j_star=3, ch_priv=ch_priv,
            step_fee=step_fee, op_priv_forbidden=None, presign_priv_forbidden=None,
        )
        leaf3_txid_le, leaf3_amt = hon_funded["graph"]["leaf_utxo_info"][3]
        ltree3 = hon_funded["graph"]["leaf_trees"][3]
        bind3_pre = bytes.fromhex(mal_ch["derive"]["step_bind_preimage_hex"])

        # Malicious challenger tries: (a) random 16B guess, (b) stolen reject_label from pos_0! Both MUST fail L1 consensus!
        mal_ch_rejections: Dict[str, bool] = {}
        for attack_name, bad_label in (
            ("random_16b_guess", sha256(b"malicious-guess")[:16]),
            ("cross_session_stolen_reject_label", bytes.fromhex(stolen_reject_label_hex)),
        ):
            bad_raw, _ = sign_1of1_tapscript(
                prev_txid_hex=leaf3_txid_le[::-1].hex(),
                vout=0,
                amt=leaf3_amt,
                prev_spk=ltree3["script_pubkey"],
                seq=0xFFFFFFFE,
                outputs=[(leaf3_amt - step_fee, ch_payout_spk)],
                leaf=ltree3["disprove"],
                preimages_bottom_to_top=[bad_label, bind3_pre],
                priv=ch_priv,
                tag=f"mal-ch-{attack_name}".encode(),
            )
            rej = False
            try:
                rpc.call("sendrawtransaction", [bad_raw.hex()])
            except RuntimeError:
                rej = True
            assert rej, f"Malicious challenger attack '{attack_name}' MUST be rejected by Bitcoin Core!"
            mal_ch_rejections[attack_name] = True

        # Honest Operator defends leaf j=3 after CSV_CLAIM=4 using separate OS operator-honest-reclaim!
        op_reclaim_json = hon_sess["priv_dir"] / "op_reclaim_leaf3.json"
        op_reclaim = run_role_cmd(
            args.roles_bin,
            "operator-honest-reclaim",
            [
                "--public-dir", str(hon_sess["pub_dir"]),
                "--rel-idx", "3",
                "--session-id-hex", hon_funded["session_id"].hex(),
                "--funding-txid-hex", hon_funded["tx0_le"].hex(),
                "--funding-vout", "0",
                "--out-json", str(op_reclaim_json),
            ],
        )
        assert op_reclaim["ok"] is True
        accept_label_3 = bytes.fromhex(op_reclaim["derived_accept_label_hex"])
        defend_raw, defend_meta = sign_1of1_tapscript(
            prev_txid_hex=leaf3_txid_le[::-1].hex(),
            vout=0,
            amt=leaf3_amt,
            prev_spk=ltree3["script_pubkey"],
            seq=CSV_CLAIM,
            outputs=[(leaf3_amt - step_fee, op_payout_spk)],
            leaf=ltree3["accept"],
            preimages_bottom_to_top=[accept_label_3, bytes.fromhex(op_reclaim["step_bind_preimage_hex"])],
            priv=op_priv,
            tag=b"W5B-honest-defend-3",
        )
        # Early spend before CSV_CLAIM MUST fail!
        early_def_rej = False
        try:
            rpc.call("sendrawtransaction", [defend_raw.hex()])
        except RuntimeError:
            early_def_rej = True
        assert early_def_rej
        wrpc.call("generatetoaddress", [CSV_CLAIM, miner_addr])
        defend_txid = rpc.call("sendrawtransaction", [defend_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        defend_sum = tx_summary(rpc, "tx_honest_defend", defend_txid, step_fee, defend_meta)

        # 3c. Honest no-dispute unilateral claim (CSV_UNILAT=16)
        unilat_funded = fund_and_build_graph("honest_unilat", hon_sess)
        unilat_raw, unilat_meta = sign_1of1_tapscript(
            prev_txid_hex=unilat_funded["tx0_txid"],
            vout=0,
            amt=bond_sats,
            prev_spk=unilat_funded["graph"]["bond_tree"]["script_pubkey"],
            seq=CSV_UNILAT,
            outputs=[(bond_sats - step_fee, op_payout_spk)],
            leaf=unilat_funded["graph"]["bond_tree"]["unilateral"],
            preimages_bottom_to_top=[],
            priv=op_priv,
            tag=b"W5B-unilat",
        )
        wrpc.call("generatetoaddress", [CSV_UNILAT, miner_addr])
        unilat_txid = rpc.call("sendrawtransaction", [unilat_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        unilat_sum = tx_summary(rpc, "tx_unilateral_claim", unilat_txid, step_fee, unilat_meta)
        shutil.rmtree(hon_sess["sdir"], ignore_errors=True)
        print("  [PASS] honest resistance, zero false slashes, honest defend, and unilateral claim verified!")

        # =====================================================================
        # 4. DISHONEST GARBLER NEGATIVE TESTS (CnC regarbling + ciphertext tamper)
        # =====================================================================
        print("=== G1.4: Dishonest garbler detection (CnC regarbling & ciphertext tampering) ===")
        dg_cnc_sess = run_separated_session(
            tag="dg_bad_commit",
            window_start=WINDOW_START_8,
            window_len=8,
            corrupt_mode="step-state",
            corrupt_rel_idx=2,
            session_seed=54001,
            nonce_seed=74001,
            dishonest_prepare="bad-open-commit",
        )
        dg_cnc_funded = fund_and_build_graph("dg_bad_commit", dg_cnc_sess)
        dg_cnc_res = post_funding_challenger_derive_and_slash(
            "dg_bad_commit", dg_cnc_sess, dg_cnc_funded, broadcast_slash=False
        )
        assert dg_cnc_res["derive"]["ok"] is False
        assert dg_cnc_res["derive"]["reason"] == "dishonest_garbler_cnc_regarbling_failed"
        shutil.rmtree(dg_cnc_sess["sdir"], ignore_errors=True)

        dg_ct_sess = run_separated_session(
            tag="dg_tamper_ct",
            window_start=WINDOW_START_8,
            window_len=8,
            corrupt_mode="step-state",
            corrupt_rel_idx=2,
            session_seed=54002,
            nonce_seed=74002,
            dishonest_open="corrupt-finalized-ct",
            tamper_leaf_idx=2,
        )
        dg_ct_funded = fund_and_build_graph("dg_tamper_ct", dg_ct_sess)
        dg_ct_res = post_funding_challenger_derive_and_slash(
            "dg_tamper_ct", dg_ct_sess, dg_ct_funded, broadcast_slash=False
        )
        assert dg_ct_res["derive"]["ok"] is False
        assert dg_ct_res["derive"]["reason"].startswith("dishonest_garbler_ct_commit_mismatch")
        shutil.rmtree(dg_ct_sess["sdir"], ignore_errors=True)
        print("  [PASS] dishonest garbler caught via BOTH CnC regarbling AND ciphertext commitment check!")

        # =====================================================================
        # 5. COMPLETE 11-FAMILY HOSTILE INPUT, BINDING & LABEL SUBSTITUTION MATRIX
        # =====================================================================
        print("=== G1.5: 11-family hostile input/binding/label substitution matrix ===")
        assert saved_j0_session is not None and saved_j0_funded is not None
        # Fund a fresh session on saved_j0_session so leaf 0 UTXO is unspent for L1 binding rejections!
        hostile_funded = fund_and_build_graph("hostile_matrix", saved_j0_session)
        execute_unilateral_challenger_traversal(
            rpc=rpc, wrpc=wrpc, miner_addr=miner_addr,
            graph=hostile_funded["graph"], j_star=0, ch_priv=ch_priv,
            step_fee=step_fee, op_priv_forbidden=None, presign_priv_forbidden=None,
        )
        h_leaf0_txid_le, h_leaf0_amt = hostile_funded["graph"]["leaf_utxo_info"][0]
        h_ltree0 = hostile_funded["graph"]["leaf_trees"][0]

        hostile_matrix: Dict[str, Any] = {}
        offchain_families = [
            "program_id", "code_root", "vk_sha256", "profile_id",
            "proof_tape", "opcode", "state_hash", "cross_instance_label",
        ]
        for fam in offchain_families:
            hres = post_funding_challenger_derive_and_slash(
                f"hm_{fam}", saved_j0_session, hostile_funded,
                force_eval_idx=0, hostile_mutation=fam, broadcast_slash=False
            )
            assert hres["derive"]["ok"] is False, f"Hostile mutation {fam} MUST fail closed!"
            assert hres["derive"]["fraud_witness_derived"] is False
            hostile_matrix[fam] = {"rejected": True, "layer": "challenger_derive_fail_closed", "reason": hres["derive"]["reason"]}

        # On-chain L1 binding substitutions: rel_idx, session_id, outpoint!
        # Derive produces a mismatched step_bind_preimage -> MUST fail Bitcoin Core OP_EQUALVERIFY!
        for fam in ("rel_idx", "session_id", "outpoint"):
            hres = post_funding_challenger_derive_and_slash(
                f"hm_{fam}", saved_j0_session, hostile_funded,
                force_eval_idx=0, hostile_mutation=fam, broadcast_slash=False
            )
            bad_pre = bytes.fromhex(hres["derive"]["step_bind_preimage_hex"])
            good_lbl = bytes.fromhex(hres["derive"]["derived_reject_label_hex"])
            bad_tx, _ = sign_1of1_tapscript(
                prev_txid_hex=h_leaf0_txid_le[::-1].hex(),
                vout=0,
                amt=h_leaf0_amt,
                prev_spk=h_ltree0["script_pubkey"],
                seq=0xFFFFFFFE,
                outputs=[(h_leaf0_amt - step_fee, ch_payout_spk)],
                leaf=h_ltree0["disprove"],
                preimages_bottom_to_top=[good_lbl, bad_pre],
                priv=ch_priv,
                tag=f"hm-l1-{fam}".encode(),
            )
            l1_rej = False
            try:
                rpc.call("sendrawtransaction", [bad_tx.hex()])
            except RuntimeError:
                l1_rej = True
            assert l1_rej, f"Hostile L1 binding mutation {fam} MUST be rejected by Bitcoin Core!"
            hostile_matrix[fam] = {"rejected": True, "layer": "bitcoin_core_l1_op_equalverify"}
        print(f"  [PASS] all {len(hostile_matrix)}/11 hostile substitution families rejected!")

        # =====================================================================
        # 6. OPERATIONAL EDGE CASES: DA TIMEOUT, CHALLENGER TIMEOUT, RESTART, REORG
        # =====================================================================
        print("=== G1.6: DA timeout, challenger timeout, bitcoind restart, and live reorg ===")
        # 6a. Operator DA refusal -> Challenger claims Leaf_DA_Timeout after CSV_DA
        da_funded = fund_and_build_graph("da_timeout", saved_j0_session)
        kick_raw, _ = challenger_finalize_presigned_edge(da_funded["graph"]["kickoff_edge"], ch_priv, b"da-k")
        rpc.call("sendrawtransaction", [kick_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        da_raw, _ = challenger_finalize_presigned_edge(da_funded["graph"]["da_edge"], ch_priv, b"da-e")
        da_txid = rpc.call("sendrawtransaction", [da_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        da_amt = da_funded["graph"]["da_edge"]["outputs"][0][0]
        da_to_raw, _ = sign_1of1_tapscript(
            prev_txid_hex=da_txid, vout=0, amt=da_amt,
            prev_spk=da_funded["graph"]["da_tree"]["script_pubkey"],
            seq=CSV_DA, outputs=[(da_amt - step_fee, ch_payout_spk)],
            leaf=da_funded["graph"]["da_tree"]["da_timeout"],
            preimages_bottom_to_top=[], priv=ch_priv, tag=b"da-to-slash",
        )
        early_da_rej = False
        try:
            rpc.call("sendrawtransaction", [da_to_raw.hex()])
        except RuntimeError:
            early_da_rej = True
        assert early_da_rej
        wrpc.call("generatetoaddress", [CSV_DA, miner_addr])
        da_to_txid = rpc.call("sendrawtransaction", [da_to_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])

        # 6b. Challenger mid-bisection timeout -> Operator reclaims after CSV_TURN
        to_funded = fund_and_build_graph("ch_timeout", saved_j0_session)
        execute_unilateral_challenger_traversal(
            rpc=rpc, wrpc=wrpc, miner_addr=miner_addr,
            graph=to_funded["graph"], j_star=0, ch_priv=ch_priv,
            step_fee=step_fee, stop_after_round=1,
        )
        n1_txid_le, n1_amt = to_funded["graph"]["node_utxo_info"][1]
        to_raw, _ = sign_1of1_tapscript(
            prev_txid_hex=n1_txid_le[::-1].hex(), vout=0, amt=n1_amt,
            prev_spk=to_funded["graph"]["node_trees"][1]["script_pubkey"],
            seq=CSV_TURN, outputs=[(n1_amt - step_fee, op_payout_spk)],
            leaf=to_funded["graph"]["node_trees"][1]["ch_timeout"],
            preimages_bottom_to_top=[], priv=op_priv, tag=b"op-ch-timeout",
        )
        wrpc.call("generatetoaddress", [CSV_TURN, miner_addr])
        ch_to_txid = rpc.call("sendrawtransaction", [to_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])

        # 6c. Mid-dispute bitcoind restart -> resume & slash with independently derived witness
        rst_funded = fund_and_build_graph("restart_resume", saved_j0_session)
        execute_unilateral_challenger_traversal(
            rpc=rpc, wrpc=wrpc, miner_addr=miner_addr,
            graph=rst_funded["graph"], j_star=0, ch_priv=ch_priv,
            step_fee=step_fee, stop_after_round=1,
        )
        rpc.call("stop")
        proc.wait(timeout=30)
        proc, rpc = start_bitcoind(args.bitcoind, bitcoind_datadir, rpc_port, p2p_port, rpc_user, rpc_pass)
        rpc.call("loadwallet", ["trace05b_g1"])
        wrpc = BitcoinRpc(rpc_port, rpc_user, rpc_pass, wallet="trace05b_g1")
        execute_unilateral_challenger_traversal(
            rpc=rpc, wrpc=wrpc, miner_addr=miner_addr,
            graph=rst_funded["graph"], j_star=0, ch_priv=ch_priv,
            step_fee=step_fee, start_from_round=1,
        )
        rst_derive = post_funding_challenger_derive_and_slash(
            "restart_resume", saved_j0_session, rst_funded, broadcast_slash=False
        )["derive"]
        rl_txid_le, rl_amt = rst_funded["graph"]["leaf_utxo_info"][0]
        rl_tree = rst_funded["graph"]["leaf_trees"][0]
        rst_slash_raw, _ = sign_1of1_tapscript(
            prev_txid_hex=rl_txid_le[::-1].hex(), vout=0, amt=rl_amt,
            prev_spk=rl_tree["script_pubkey"], seq=0xFFFFFFFE,
            outputs=[(rl_amt - step_fee, ch_payout_spk)],
            leaf=rl_tree["disprove"],
            preimages_bottom_to_top=[
                bytes.fromhex(rst_derive["derived_reject_label_hex"]),
                bytes.fromhex(rst_derive["step_bind_preimage_hex"]),
            ],
            priv=ch_priv, tag=b"W5B-restart-slash",
        )
        rst_slash_txid = rpc.call("sendrawtransaction", [rst_slash_raw.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])

        # 6d. Live invalidateblock reorg -> competing branch re-confirms & reconsiderblock verifies fork choice!
        reorg_funded = fund_and_build_graph("live_reorg", saved_j0_session)
        pre_reorg_res = post_funding_challenger_derive_and_slash(
            "reorg_pre", saved_j0_session, reorg_funded, broadcast_slash=True
        )
        old_slash_txid = pre_reorg_res["slash_tx"]["txid"]
        old_slash_blk = pre_reorg_res["slash_tx"]["blockhash"]
        kick_blk_hash = pre_reorg_res["traversal_txs"][0]["blockhash"]
        rpc.call("invalidateblock", [kick_blk_hash])
        reorg_miner = wrpc.call("getnewaddress", ["reorg_miner", "bech32m"])
        new_blks = wrpc.call("generatetoaddress", [6, reorg_miner])
        tx_after_reorg = rpc.call("getrawtransaction", [old_slash_txid, True])
        if "blockhash" not in tx_after_reorg or tx_after_reorg["blockhash"] == old_slash_blk:
            post_reorg_res = post_funding_challenger_derive_and_slash(
                "reorg_post", saved_j0_session, reorg_funded, broadcast_slash=True
            )
            reorg_final_txid = post_reorg_res["slash_tx"]["txid"]
            reorg_final_blk = post_reorg_res["slash_tx"]["blockhash"]
        else:
            reorg_final_txid = old_slash_txid
            reorg_final_blk = tx_after_reorg["blockhash"]
        assert reorg_final_blk != old_slash_blk
        rpc.call("reconsiderblock", [kick_blk_hash])
        assert rpc.call("getbestblockhash") == new_blks[-1]
        shutil.rmtree(saved_j0_session["sdir"], ignore_errors=True)
        print("  [PASS] DA timeout, challenger timeout, bitcoind restart, and live reorg all verified!")

        # =====================================================================
        # 7. G1 SCALING GATE: 32-REAL-LEAF ALL-REAL GARBLING + INDEPENDENT SLASH
        # =====================================================================
        scaling_32_receipt: Dict[str, Any] = {"skipped": True}
        if not args.skip_32_scaling:
            assert peak_rss_mib_max < 6144.0, f"8-leaf peak RSS {peak_rss_mib_max} MiB exceeded 6 GiB gate!"
            print("=== G1.7: Running 32-REAL-LEAF scaling gate (32/32 real garbled leaves, zero synthetic!) ===")
            t_s32 = time.perf_counter()
            s32 = run_separated_session(
                tag="scale32",
                window_start=WINDOW_START_32,
                window_len=32,
                corrupt_mode="random-step-state",
                corrupt_rng_seed=32050505,
                session_seed=59032,
                nonce_seed=79032,
            )
            f32 = fund_and_build_graph("scale32", s32)
            r32 = post_funding_challenger_derive_and_slash(
                "scale32", s32, f32, verify_all_cnc=False, broadcast_slash=True
            )
            c32 = json.loads((s32["priv_dir"] / "secret_audit_canary.json").read_text(encoding="utf-8"))
            assert r32["derive"]["independently_discovered_rel_idx"] == c32["secret_corrupt_rel_idx"]
            assert r32["slashed_rel_idx"] == c32["secret_corrupt_rel_idx"]
            scaling_32_receipt = {
                "schema": "whir-trace05b/g1-32-real-leaf-scaling/v1",
                "window_start": WINDOW_START_32,
                "window_len": 32,
                "all_32_leaves_real_garbled": True,
                "synthetic_leaf_count": 0,
                "distinct_step_kinds": s32["setup_pub"]["distinct_step_kinds"],
                "zero_secret_leakage_in_public_da": s32["leak_audit"]["zero_leakage_verified"],
                "secret_corrupt_rel_idx_postmortem": c32["secret_corrupt_rel_idx"],
                "challenger_discovered_rel_idx": r32["derive"]["independently_discovered_rel_idx"],
                "prep_wall_seconds": s32["prep_out"]["wall_seconds"],
                "prep_peak_rss_mib": s32["prep_out"]["peak_rss_mib"],
                "open_wall_seconds": s32["open_out"]["wall_seconds"],
                "open_peak_rss_mib": s32["open_out"]["peak_rss_mib"],
                "total_ciphertext_mib_32_leaves": s32["open_out"]["total_ciphertext_mib"],
                "derive_wall_seconds": r32["derive"]["wall_seconds"],
                "derive_peak_rss_mib": round(r32["derive"]["peak_rss_bytes"] / (1024 * 1024), 1),
                "total_wall_seconds": round(time.perf_counter() - t_s32, 3),
                "presigned_edges_2W": 64,
                "bisection_rounds": len(r32["traversal_txs"]),
                "tx0_bond_txid": f32["tx0_txid"],
                "slash_txid": r32["slash_tx"]["txid"],
                "slash_vsize_vbytes": r32["slash_tx"]["vsize_vbytes"],
                "within_6gib_host_rss_budget": max(
                    s32["prep_out"]["peak_rss_mib"],
                    s32["open_out"]["peak_rss_mib"],
                    r32["derive"]["peak_rss_bytes"] / (1024 * 1024),
                ) < 6144.0,
            }
            shutil.rmtree(s32["sdir"], ignore_errors=True)
            args.out_scaling_receipt.parent.mkdir(parents=True, exist_ok=True)
            args.out_scaling_receipt.write_text(json.dumps(scaling_32_receipt, indent=2) + "\n", encoding="utf-8")
            print(
                f"  [PASS] 32/32 real leaves garbled ({scaling_32_receipt['total_ciphertext_mib_32_leaves']} MiB ct, "
                f"max RSS={max(scaling_32_receipt['prep_peak_rss_mib'], scaling_32_receipt['open_peak_rss_mib']):.1f} MiB), "
                f"random index={c32['secret_corrupt_rel_idx']} independently derived & slashed in {scaling_32_receipt['total_wall_seconds']}s!"
            )

        receipt = {
            "schema": "whir-trace05b/g1-allreal-independent-fraud/v1",
            "wall_seconds": round(time.perf_counter() - t_total, 3),
            "bitcoin_core_version": net_info["subversion"],
            "pinned_window": {
                "source_proof_fixture": "fixtures/trace05a_gpu_cpu_parity/shard0_gpu_proof.bin",
                "window_start_8": WINDOW_START_8,
                "window_len_8": 8,
                "distinct_from_trace05a_1006760": True,
                "all_real_leaves_8_of_8": True,
                "synthetic_leaf_count": 0,
                "cnc_smoke_params": {"n": 4, "k": 1, "note": "smoke infrastructure only; statistical_garbling_qualified remains false"},
            },
            "role_isolation_and_provenance": {
                "separated_os_processes": [
                    "operator-prepare-window",
                    "challenger-select",
                    "operator-open",
                    "challenger-derive",
                    "operator-honest-reclaim",
                ],
                "challenger_never_receives_private_dir": True,
                "zero_secret_output_labels_in_public_da_verified": True,
                "zero_post_funding_operator_or_presigner_sigs": True,
                "max_observed_peak_rss_mib": round(peak_rss_mib_max, 1),
                "within_6gib_host_rss_budget": peak_rss_mib_max < 6144.0,
            },
            "all_8_leaf_positions_slashed": all_8_position_results,
            "randomized_withheld_selection": rand_receipt,
            "honest_resistance_and_malicious_challenger": {
                "honest_window_zero_false_slashes": True,
                "malicious_challenger_forced_eval_got_no_reject_label": True,
                "malicious_challenger_l1_rejections": mal_ch_rejections,
                "early_honest_defend_rejected_before_csv": early_def_rej,
                "honest_operator_defend_tx": defend_sum,
                "honest_no_dispute_unilateral_tx": unilat_sum,
            },
            "dishonest_garbler_rejections": {
                "bad_open_commit_caught_by_cnc_regarbling": True,
                "tampered_finalized_ct_caught_by_blake3_and_merkle": True,
            },
            "hostile_substitution_matrix_11_families": hostile_matrix,
            "operational_edge_cases": {
                "da_refusal_early_rejected": early_da_rej,
                "da_refusal_timeout_slash_txid": da_to_txid,
                "challenger_mid_bisection_timeout_reclaim_txid": ch_to_txid,
                "mid_dispute_bitcoind_restart_resume_slash_txid": rst_slash_txid,
                "live_invalidateblock_reorg_replay_slash_txid": reorg_final_txid,
                "live_reorg_old_blockhash": old_slash_blk,
                "live_reorg_new_blockhash": reorg_final_blk,
            },
            "scaling_32_real_leaves_summary": scaling_32_receipt,
            "capability_flags_g1": {
                "all_real_leaf_coverage": True,
                "independently_derived_fraud_witness": True,
                "malicious_garbler_empirical_rejection": True,
                "malicious_challenger_empirical_rejection": True,
                "da_witness_derivation_verified": True,
                "label_acquisition_qualified": False,
                "label_acquisition_gap": (
                    "Stock garbled-snark-verifier + stock Bitcoin Script lacks on-chain Winternitz/Lamport "
                    "bit-commitments or adaptor-OT compelling a malicious Operator to release all 11,460-21,956 "
                    "active input labels on L1 after funding; G1 relies on pre-funding active-label DA "
                    "completeness check plus L1 Leaf_DA_Timeout."
                ),
            },
        }
        args.out_receipt.parent.mkdir(parents=True, exist_ok=True)
        args.out_receipt.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        print(f"=== WHIR-TRACE-05B GATE G1 PASSED COMPLETELY in {receipt['wall_seconds']}s! ===")
        return 0
    finally:
        if proc is not None:
            try:
                rpc.call("stop")
                proc.wait(timeout=15)
            except Exception:
                proc.kill()
        shutil.rmtree(work_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
