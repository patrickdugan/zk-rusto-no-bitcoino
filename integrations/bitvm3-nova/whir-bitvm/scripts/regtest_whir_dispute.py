#!/usr/bin/env python3
"""
BitVM3 WHIR-Verifier Dispute & Enforcement Harness on Stock Bitcoin Core Regtest.

Reads real garbled-circuit SHA-256 commitments and evaluated label preimages from
`receipts/phase5_bitvm_garbled.json` (or `--self-test` synthetic commitments for dry-run),
spins up an isolated ephemeral `bitcoind -regtest` node on non-default ports, executes:
  1. Funding + OP_RETURN commitment anchor tx (`WHIR || statement_digest || ciphertext_merkle_root`)
     funding three identical BitVM3 P2TR assertion bond UTXOs (Session A/B/C).
  2. Three adversarial negative mempool checks (`testmempoolaccept` MUST reject):
     - Forged reject-label disprove attempt against honest Session A (OP_EQUALVERIFY failure)
     - Premature honest claim before 6-block CSV timelock (non-BIP68-final)
     - Forged accept-label claim using reject_label (OP_EQUALVERIFY failure)
  3. Confirmed Path B: Immediate Malicious WHIR Proof Disprove tx (Leaf 1, real `reject_label`).
  4. Confirmed Path C: Immediate Equivocation / Gate-Dispute Slash tx (Leaf 2, real `label0 + label1`).
  5. Confirmed Path A: Post-CSV Honest Settlement Claim tx (Leaf 0, real `accept_label` after 6 blocks).

Records exact txids, block heights, sizes, vbytes, weights, Taproot witness breakdowns,
fees, and remaining classical Bitcoin assumptions into `receipts/phase5_bitvm_regtest.json`.

License: GPL-3.0-only (zero external dependencies; pure Python 3 + stock Bitcoin Core JSON-RPC).
"""

import argparse
import base64
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# secp256k1 + BIP-340 Schnorr + BIP-341 / BIP-342 Taproot primitives
# ---------------------------------------------------------------------------

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash256(data: bytes) -> bytes:
    return sha256(sha256(data))


def tagged_hash(tag: str, msg: bytes) -> bytes:
    th = sha256(tag.encode("utf-8"))
    return sha256(th + th + msg)


def point_add(
    p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]
) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, SECP_P - 2, SECP_P)) % SECP_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % SECP_P, SECP_P - 2, SECP_P)) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def point_mul(p: Tuple[int, int], n: int) -> Optional[Tuple[int, int]]:
    n %= SECP_N
    r: Optional[Tuple[int, int]] = None
    acc: Optional[Tuple[int, int]] = p
    while n > 0:
        if n & 1:
            r = point_add(r, acc)
        acc = point_add(acc, acc)
        n >>= 1
    return r


def lift_x(x: int) -> Optional[Tuple[int, int]]:
    if x >= SECP_P:
        return None
    y_sq = (pow(x, 3, SECP_P) + 7) % SECP_P
    y = pow(y_sq, (SECP_P + 1) // 4, SECP_P)
    if pow(y, 2, SECP_P) != y_sq:
        return None
    return (x, y if y % 2 == 0 else SECP_P - y)


def xonly_pubkey_from_privkey(priv: int) -> bytes:
    pt = point_mul(SECP_G, priv)
    assert pt is not None
    return pt[0].to_bytes(32, "big")


def derive_nums_internal_key(domain: bytes) -> bytes:
    """Provably unspendable NUMS x-only internal key (BIP-341)."""
    counter = 0
    while True:
        cand = sha256(domain + struct.pack("<I", counter))
        x = int.from_bytes(cand, "big")
        if lift_x(x) is not None:
            return cand
        counter += 1


def bip340_sign(msg32: bytes, priv: int, aux_rand32: bytes) -> bytes:
    assert len(msg32) == 32 and len(aux_rand32) == 32
    pt = point_mul(SECP_G, priv)
    assert pt is not None
    d = priv if (pt[1] % 2 == 0) else (SECP_N - priv)
    pk_x = pt[0].to_bytes(32, "big")
    t = d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux_rand32), "big")
    rand_nonce = tagged_hash("BIP0340/nonce", t.to_bytes(32, "big") + pk_x + msg32)
    k0 = int.from_bytes(rand_nonce, "big") % SECP_N
    assert k0 != 0
    r_pt = point_mul(SECP_G, k0)
    assert r_pt is not None
    k = k0 if (r_pt[1] % 2 == 0) else (SECP_N - k0)
    r_x = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", r_x + pk_x + msg32), "big") % SECP_N
    s = (k + e * d) % SECP_N
    return r_x + s.to_bytes(32, "big")


def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def push_data(data: bytes) -> bytes:
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    if n <= 0xFFFF:
        return b"\x4d" + struct.pack("<H", n) + data
    raise ValueError("push_data too large")


def push_small_int(n: int) -> bytes:
    if n == 0:
        return b"\x00"
    if 1 <= n <= 16:
        return bytes([0x50 + n])
    raise ValueError("only 0..16 supported")


# Opcodes
OP_RETURN = b"\x6a"
OP_DROP = b"\x75"
OP_EQUALVERIFY = b"\x88"
OP_SHA256 = b"\xa8"
OP_CHECKSIG = b"\xac"
OP_CHECKSEQUENCEVERIFY = b"\xb2"
TAPLEAF_VERSION = 0xC0


def tapleaf_hash(script: bytes, leaf_version: int = TAPLEAF_VERSION) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + compact_size(len(script)) + script)


def tapbranch_hash(a: bytes, b: bytes) -> bytes:
    return tagged_hash("TapBranch", a + b if a < b else b + a)


def build_bitvm3_taptree(
    internal_xonly: bytes,
    prover_xonly: bytes,
    challenger_xonly: bytes,
    output_commit_true: bytes,
    output_commit_false: bytes,
    input_commit_0: bytes,
    input_commit_1: bytes,
    csv_blocks: int = 6,
) -> Dict[str, object]:
    """
    Constructs a 3-leaf BIP-341/342 BitVM3 Taproot output:
        root
        ├── leaf0: <csv_blocks> OP_CSV OP_DROP OP_SHA256 <commit_true> OP_EQUALVERIFY <prover_pk> OP_CHECKSIG
        └── branch12
            ├── leaf1: OP_SHA256 <commit_false> OP_EQUALVERIFY <challenger_pk> OP_CHECKSIG
            └── leaf2: OP_SHA256 <in_commit_0> OP_EQUALVERIFY OP_SHA256 <in_commit_1> OP_EQUALVERIFY <challenger_pk> OP_CHECKSIG
    """
    leaf0_script = (
        push_small_int(csv_blocks)
        + OP_CHECKSEQUENCEVERIFY
        + OP_DROP
        + OP_SHA256
        + push_data(output_commit_true)
        + OP_EQUALVERIFY
        + push_data(prover_xonly)
        + OP_CHECKSIG
    )
    leaf1_script = (
        OP_SHA256
        + push_data(output_commit_false)
        + OP_EQUALVERIFY
        + push_data(challenger_xonly)
        + OP_CHECKSIG
    )
    leaf2_script = (
        OP_SHA256
        + push_data(input_commit_0)
        + OP_EQUALVERIFY
        + OP_SHA256
        + push_data(input_commit_1)
        + OP_EQUALVERIFY
        + push_data(challenger_xonly)
        + OP_CHECKSIG
    )

    h0 = tapleaf_hash(leaf0_script)
    h1 = tapleaf_hash(leaf1_script)
    h2 = tapleaf_hash(leaf2_script)
    h12 = tapbranch_hash(h1, h2)
    merkle_root = tapbranch_hash(h0, h12)

    tweak = int.from_bytes(tagged_hash("TapTweak", internal_xonly + merkle_root), "big") % SECP_N
    p_pt = lift_x(int.from_bytes(internal_xonly, "big"))
    assert p_pt is not None
    q_pt = point_add(p_pt, point_mul(SECP_G, tweak))
    assert q_pt is not None
    output_xonly = q_pt[0].to_bytes(32, "big")
    parity = q_pt[1] & 1
    spk = b"\x51\x20" + output_xonly

    ctrl_hdr = bytes([TAPLEAF_VERSION | parity])
    return {
        "script_pubkey": spk,
        "output_xonly": output_xonly,
        "merkle_root": merkle_root,
        "parity": parity,
        "leaf0": {
            "script": leaf0_script,
            "leaf_hash": h0,
            "control_block": ctrl_hdr + internal_xonly + h12,
        },
        "leaf1": {
            "script": leaf1_script,
            "leaf_hash": h1,
            "control_block": ctrl_hdr + internal_xonly + h2 + h0,
        },
        "leaf2": {
            "script": leaf2_script,
            "leaf_hash": h2,
            "control_block": ctrl_hdr + internal_xonly + h1 + h0,
        },
    }


def serialize_tx(
    version: int,
    inputs: List[Tuple[bytes, int, int]],
    outputs: List[Tuple[int, bytes]],
    witnesses: Optional[List[List[bytes]]] = None,
    locktime: int = 0,
) -> bytes:
    """Serialize SegWit v1 transaction (inputs = [(txid_le, vout, sequence)])."""
    has_wit = witnesses is not None
    out = bytearray()
    out += struct.pack("<I", version)
    if has_wit:
        out += b"\x00\x01"
    out += compact_size(len(inputs))
    for txid_le, vout, seq in inputs:
        out += txid_le + struct.pack("<I", vout) + b"\x00" + struct.pack("<I", seq)
    out += compact_size(len(outputs))
    for amount, spk in outputs:
        out += struct.pack("<Q", amount) + compact_size(len(spk)) + spk
    if has_wit:
        assert witnesses is not None
        for wit in witnesses:
            out += compact_size(len(wit))
            for item in wit:
                out += compact_size(len(item)) + item
    out += struct.pack("<I", locktime)
    return bytes(out)


def tapscript_sighash_default(
    version: int,
    locktime: int,
    inputs: List[Tuple[bytes, int, int]],
    prev_amounts: List[int],
    prev_spks: List[bytes],
    outputs: List[Tuple[int, bytes]],
    input_index: int,
    leaf_hash: bytes,
) -> bytes:
    """BIP-341 / BIP-342 script-path sighash for SIGHASH_DEFAULT (0x00), no annex."""
    sha_prevouts = sha256(b"".join(txid + struct.pack("<I", vout) for txid, vout, _ in inputs))
    sha_amounts = sha256(b"".join(struct.pack("<Q", amt) for amt in prev_amounts))
    sha_spks = sha256(b"".join(compact_size(len(s)) + s for s in prev_spks))
    sha_seqs = sha256(b"".join(struct.pack("<I", seq) for _, _, seq in inputs))
    sha_outs = sha256(
        b"".join(struct.pack("<Q", amt) + compact_size(len(s)) + s for amt, s in outputs)
    )

    msg = bytearray()
    msg += b"\x00"  # epoch
    msg += b"\x00"  # SIGHASH_DEFAULT
    msg += struct.pack("<I", version)
    msg += struct.pack("<I", locktime)
    msg += sha_prevouts
    msg += sha_amounts
    msg += sha_spks
    msg += sha_seqs
    msg += sha_outs
    msg += b"\x02"  # spend_type = (ext_flag=1 << 1) | annex_present=0
    msg += struct.pack("<I", input_index)
    # BIP-342 tapscript extension
    msg += leaf_hash
    msg += b"\x00"  # key_version
    msg += b"\xff\xff\xff\xff"  # codesep_pos = 0xFFFFFFFF
    return tagged_hash("TapSighash", bytes(msg))


def build_tapscript_spend_tx(
    prev_txid_hex: str,
    prev_vout: int,
    prev_amount: int,
    prev_spk: bytes,
    dest_spk: bytes,
    fee_sats: int,
    sequence: int,
    leaf: Dict[str, bytes],
    preimage_items_bottom_to_top: List[bytes],
    signer_privkey: int,
    aux_tag: bytes,
) -> Tuple[bytes, Dict[str, int]]:
    """
    Build & sign a single-input Taproot script-path spending transaction.
    Witness stack order (bottom to top, matching script evaluation):
        [sig, *preimage_items_bottom_to_top, tapscript, control_block]
    """
    txid_le = bytes.fromhex(prev_txid_hex)[::-1]
    inputs = [(txid_le, prev_vout, sequence)]
    out_amount = prev_amount - fee_sats
    assert out_amount > 546, "output below dust"
    outputs = [(out_amount, dest_spk)]

    sighash = tapscript_sighash_default(
        version=2,
        locktime=0,
        inputs=inputs,
        prev_amounts=[prev_amount],
        prev_spks=[prev_spk],
        outputs=outputs,
        input_index=0,
        leaf_hash=leaf["leaf_hash"],
    )
    sig = bip340_sign(sighash, signer_privkey, sha256(aux_tag))
    witness_items = [sig] + preimage_items_bottom_to_top + [leaf["script"], leaf["control_block"]]
    raw_tx = serialize_tx(version=2, inputs=inputs, outputs=outputs, witnesses=[witness_items])

    wit_bytes = sum(len(compact_size(len(item))) + len(item) for item in witness_items) + 1
    meta = {
        "sig_bytes": len(sig),
        "preimage_items": len(preimage_items_bottom_to_top),
        "preimage_total_bytes": sum(len(x) for x in preimage_items_bottom_to_top),
        "tapscript_bytes": len(leaf["script"]),
        "control_block_bytes": len(leaf["control_block"]),
        "witness_total_bytes": wit_bytes,
        "raw_tx_bytes": len(raw_tx),
        "fee_sats": fee_sats,
    }
    return raw_tx, meta


# ---------------------------------------------------------------------------
# Minimal Bitcoin Core JSON-RPC Client
# ---------------------------------------------------------------------------


class RpcError(RuntimeError):
    def __init__(self, code: int, message: str):
        super().__init__(f"RPC error {code}: {message}")
        self.code = code
        self.message = message


class BitcoinRpc:
    def __init__(self, port: int, user: str, password: str, wallet: Optional[str] = None):
        path = f"/wallet/{wallet}" if wallet else "/"
        self.url = f"http://127.0.0.1:{port}{path}"
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.headers = {
            "Authorization": f"Basic {token}",
            "Content-Type": "application/json",
        }
        self._id = 0

    def call(self, method: str, params: Optional[list] = None):
        self._id += 1
        payload = json.dumps(
            {"jsonrpc": "1.0", "id": self._id, "method": method, "params": params or []}
        ).encode()
        req = urllib.request.Request(self.url, data=payload, headers=self.headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            body = json.loads(e.read().decode())
        if body.get("error") is not None:
            err = body["error"]
            raise RpcError(err.get("code", -1), err.get("message", str(err)))
        return body["result"]


def pick_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def build_self_test_payload() -> dict:
    accept_lbl = sha256(b"self-test-accept")[:16]
    reject_lbl = sha256(b"self-test-reject")[:16]
    in0 = sha256(b"self-test-in0")[:16]
    in1 = sha256(b"self-test-in1")[:16]
    return {
        "mode": "self_test_synthetic_dry_run",
        "circuit_name": "synthetic-dry-run",
        "nonfree_gates": 0,
        "statement_digest_sha256_hex": sha256(b"self-test-stmt").hex(),
        "ciphertext_blake3_hex": sha256(b"self-test-blake3").hex(),
        "ciphertext_merkle_root_hex": sha256(b"self-test-merkle").hex(),
        "output_commit_true_hex": sha256(accept_lbl).hex(),
        "output_commit_false_hex": sha256(reject_lbl).hex(),
        "honest_accept_label_hex": accept_lbl.hex(),
        "malicious_reject_label_hex": reject_lbl.hex(),
        "equivocation_input_commit_0_hex": sha256(in0).hex(),
        "equivocation_input_commit_1_hex": sha256(in1).hex(),
        "equivocation_label0_hex": in0.hex(),
        "equivocation_label1_hex": in1.hex(),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--bitcoind",
        default=shutil.which("bitcoind") or "bitcoind",
        help="Path to stock bitcoind binary",
    )
    parser.add_argument("--garbled-receipt", default=None, help="Path to phase5_bitvm_garbled.json")
    parser.add_argument("--out-receipt", default=None, help="Output path for phase5_bitvm_regtest.json")
    parser.add_argument("--self-test", action="store_true", help="Dry-run with synthetic commitments")
    args = parser.parse_args()

    if args.self_test:
        garbled = build_self_test_payload()
    else:
        if not args.garbled_receipt:
            raise SystemExit("Must pass --garbled-receipt or --self-test")
        with open(args.garbled_receipt, "r", encoding="utf-8") as f:
            garbled = json.load(f)

    # Parse commitments & preimages and self-check SHA-256 consistency before touching regtest
    stmt_digest = bytes.fromhex(garbled["statement_digest_sha256_hex"])
    ct_merkle_root = bytes.fromhex(garbled["ciphertext_merkle_root_hex"])
    out_commit_true = bytes.fromhex(garbled["output_commit_true_hex"])
    out_commit_false = bytes.fromhex(garbled["output_commit_false_hex"])
    accept_label = bytes.fromhex(garbled["honest_accept_label_hex"])
    reject_label = bytes.fromhex(garbled["malicious_reject_label_hex"])
    in_commit_0 = bytes.fromhex(garbled["equivocation_input_commit_0_hex"])
    in_commit_1 = bytes.fromhex(garbled["equivocation_input_commit_1_hex"])
    in_label_0 = bytes.fromhex(garbled["equivocation_label0_hex"])
    in_label_1 = bytes.fromhex(garbled["equivocation_label1_hex"])

    assert len(accept_label) == 16 and sha256(accept_label) == out_commit_true
    assert len(reject_label) == 16 and sha256(reject_label) == out_commit_false
    assert len(in_label_0) == 16 and sha256(in_label_0) == in_commit_0
    assert len(in_label_1) == 16 and sha256(in_label_1) == in_commit_1
    assert out_commit_true != out_commit_false and in_label_0 != in_label_1

    # Deterministic regtest demo keys (strictly regtest-only, never mainnet!)
    prover_priv = int.from_bytes(sha256(b"WHIR-BITVM-01-regtest-prover-key-v1"), "big") % SECP_N
    challenger_priv = int.from_bytes(sha256(b"WHIR-BITVM-01-regtest-challenger-key-v1"), "big") % SECP_N
    prover_xonly = xonly_pubkey_from_privkey(prover_priv)
    challenger_xonly = xonly_pubkey_from_privkey(challenger_priv)
    internal_xonly = derive_nums_internal_key(b"WHIR-BITVM-01-NUMS-Internal-Key-v1")

    csv_blocks = 6
    taptree = build_bitvm3_taptree(
        internal_xonly=internal_xonly,
        prover_xonly=prover_xonly,
        challenger_xonly=challenger_xonly,
        output_commit_true=out_commit_true,
        output_commit_false=out_commit_false,
        input_commit_0=in_commit_0,
        input_commit_1=in_commit_1,
        csv_blocks=csv_blocks,
    )
    bond_spk: bytes = taptree["script_pubkey"]  # type: ignore[assignment]

    rpc_port = pick_ephemeral_port()
    p2p_port = pick_ephemeral_port()
    rpc_user = "whirregtest"
    rpc_pass = sha256(os.urandom(32)).hex()[:32]
    datadir = tempfile.mkdtemp(prefix="whir_bitvm_regtest_")

    proc: Optional[subprocess.Popen] = None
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
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        rpc = BitcoinRpc(rpc_port, rpc_user, rpc_pass)

        # Wait for RPC readiness
        net_info = None
        for _ in range(100):
            try:
                net_info = rpc.call("getnetworkinfo")
                break
            except Exception:
                time.sleep(0.1)
        if net_info is None:
            raise RuntimeError("bitcoind failed to start within timeout")

        subversion = net_info["subversion"]
        version_num = net_info["version"]

        # Create wallet & mature coinbase
        rpc.call("createwallet", ["bitvm3_regtest"])
        wrpc = BitcoinRpc(rpc_port, rpc_user, rpc_pass, wallet="bitvm3_regtest")
        miner_addr = wrpc.call("getnewaddress", ["miner", "bech32m"])
        prover_payout_addr = wrpc.call("getnewaddress", ["prover_payout", "bech32m"])
        challenger_payout_addr = wrpc.call("getnewaddress", ["challenger_payout", "bech32m"])
        wrpc.call("generatetoaddress", [105, miner_addr])

        bond_addr = rpc.call("decodescript", [bond_spk.hex()])["segwit"]["address"] if False else None
        # Derive bech32m address via descriptors or directly fund raw tx using spk!
        prover_payout_spk = bytes.fromhex(wrpc.call("getaddressinfo", [prover_payout_addr])["scriptPubKey"])
        challenger_payout_spk = bytes.fromhex(
            wrpc.call("getaddressinfo", [challenger_payout_addr])["scriptPubKey"]
        )

        # Anchor OP_RETURN: "WHIR" (4B) || statement_digest (32B) || ciphertext_merkle_root (32B) = 68B (< 80B standardness)
        anchor_payload = b"WHIR" + stmt_digest + ct_merkle_root
        assert len(anchor_payload) == 68
        anchor_spk = OP_RETURN + push_data(anchor_payload)

        # Build Funding + Anchor Tx from a mature coinbase UTXO
        utxos = wrpc.call("listunspent", [1, 9999999])
        utxo = next(u for u in utxos if u["amount"] >= 1.0)
        in_txid = utxo["txid"]
        in_vout = utxo["vout"]
        in_sats = round(utxo["amount"] * 100_000_000)

        bond_sats = 100_000
        fund_fee = 1_000
        change_sats = in_sats - 3 * bond_sats - fund_fee
        change_addr = wrpc.call("getnewaddress", ["change", "bech32m"])
        change_spk = bytes.fromhex(wrpc.call("getaddressinfo", [change_addr])["scriptPubKey"])

        # Construct unsigned funding tx raw hex and sign with wallet
        raw_fund_unsigned = serialize_tx(
            version=2,
            inputs=[(bytes.fromhex(in_txid)[::-1], in_vout, 0xFFFFFFFE)],
            outputs=[
                (bond_sats, bond_spk),       # vout 0: Session A (Honest WHIR Claim)
                (bond_sats, bond_spk),       # vout 1: Session B (Malicious WHIR Proof Disprove)
                (bond_sats, bond_spk),       # vout 2: Session C (Equivocation / Gate-Dispute Slash)
                (0, anchor_spk),             # vout 3: OP_RETURN statement + ciphertext Merkle anchor
                (change_sats, change_spk),   # vout 4: wallet change
            ],
            witnesses=None,
        )
        signed_fund = wrpc.call("signrawtransactionwithwallet", [raw_fund_unsigned.hex()])
        assert signed_fund["complete"], f"funding tx signing failed: {signed_fund}"
        fund_txid = wrpc.call("sendrawtransaction", [signed_fund["hex"]])
        wrpc.call("generatetoaddress", [1, miner_addr])
        fund_info = rpc.call("getrawtransaction", [fund_txid, True])
        fund_height = rpc.call("getblockheader", [fund_info["blockhash"]])["height"]

        # -------------------------------------------------------------------
        # Negative Adversarial Mempool Checks (ALL MUST BE REJECTED!)
        # -------------------------------------------------------------------
        # Neg 1: Forged reject_label disprove attempt against Session A (vout 0)
        forged_reject = bytes(b ^ 0xFF for b in accept_label)
        neg1_tx, _ = build_tapscript_spend_tx(
            prev_txid_hex=fund_txid,
            prev_vout=0,
            prev_amount=bond_sats,
            prev_spk=bond_spk,
            dest_spk=challenger_payout_spk,
            fee_sats=600,
            sequence=0xFFFFFFFE,
            leaf=taptree["leaf1"],  # type: ignore[arg-type]
            preimage_items_bottom_to_top=[forged_reject],
            signer_privkey=challenger_priv,
            aux_tag=b"neg1-forged-disprove",
        )
        neg1_res = rpc.call("testmempoolaccept", [[neg1_tx.hex()]])[0]
        assert not neg1_res["allowed"], f"Neg 1 unexpectedly accepted: {neg1_res}"

        # Neg 2: Premature honest claim before 6-block CSV timelock on Session A (vout 0)
        honest_claim_tx, honest_meta = build_tapscript_spend_tx(
            prev_txid_hex=fund_txid,
            prev_vout=0,
            prev_amount=bond_sats,
            prev_spk=bond_spk,
            dest_spk=prover_payout_spk,
            fee_sats=600,
            sequence=csv_blocks,
            leaf=taptree["leaf0"],  # type: ignore[arg-type]
            preimage_items_bottom_to_top=[accept_label],
            signer_privkey=prover_priv,
            aux_tag=b"honest-claim-leaf0",
        )
        neg2_res = rpc.call("testmempoolaccept", [[honest_claim_tx.hex()]])[0]
        assert not neg2_res["allowed"], f"Neg 2 prematurely accepted before CSV: {neg2_res}"

        # Neg 3: Forged accept_label claim (supplying reject_label to Leaf 0)
        neg3_tx, _ = build_tapscript_spend_tx(
            prev_txid_hex=fund_txid,
            prev_vout=1,
            prev_amount=bond_sats,
            prev_spk=bond_spk,
            dest_spk=prover_payout_spk,
            fee_sats=600,
            sequence=csv_blocks,
            leaf=taptree["leaf0"],  # type: ignore[arg-type]
            preimage_items_bottom_to_top=[reject_label],
            signer_privkey=prover_priv,
            aux_tag=b"neg3-wrong-preimage-claim",
        )
        neg3_res = rpc.call("testmempoolaccept", [[neg3_tx.hex()]])[0]
        assert not neg3_res["allowed"], f"Neg 3 unexpectedly accepted: {neg3_res}"

        # -------------------------------------------------------------------
        # Path B: Confirmed Malicious WHIR Proof Disprove Tx (Session B, Leaf 1)
        # -------------------------------------------------------------------
        disprove_tx, disprove_meta = build_tapscript_spend_tx(
            prev_txid_hex=fund_txid,
            prev_vout=1,
            prev_amount=bond_sats,
            prev_spk=bond_spk,
            dest_spk=challenger_payout_spk,
            fee_sats=600,
            sequence=0xFFFFFFFE,
            leaf=taptree["leaf1"],  # type: ignore[arg-type]
            preimage_items_bottom_to_top=[reject_label],
            signer_privkey=challenger_priv,
            aux_tag=b"malicious-disprove-leaf1",
        )
        disprove_txid = rpc.call("sendrawtransaction", [disprove_tx.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        disprove_info = rpc.call("getrawtransaction", [disprove_txid, True])
        disprove_height = rpc.call("getblockheader", [disprove_info["blockhash"]])["height"]

        # -------------------------------------------------------------------
        # Path C: Confirmed Equivocation / Gate-Dispute Slash Tx (Session C, Leaf 2)
        # -------------------------------------------------------------------
        # LIFO stack order: bottom=[sig, label1, label0]=top -> OP_SHA256 checks label0 vs commit0, then label1 vs commit1
        equiv_tx, equiv_meta = build_tapscript_spend_tx(
            prev_txid_hex=fund_txid,
            prev_vout=2,
            prev_amount=bond_sats,
            prev_spk=bond_spk,
            dest_spk=challenger_payout_spk,
            fee_sats=650,
            sequence=0xFFFFFFFE,
            leaf=taptree["leaf2"],  # type: ignore[arg-type]
            preimage_items_bottom_to_top=[in_label_1, in_label_0],
            signer_privkey=challenger_priv,
            aux_tag=b"equivocation-slash-leaf2",
        )
        equiv_txid = rpc.call("sendrawtransaction", [equiv_tx.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        equiv_info = rpc.call("getrawtransaction", [equiv_txid, True])
        equiv_height = rpc.call("getblockheader", [equiv_info["blockhash"]])["height"]

        # -------------------------------------------------------------------
        # Path A: Confirmed Honest Settlement Claim Tx (Session A, Leaf 0 after CSV)
        # -------------------------------------------------------------------
        # Mine 4 more blocks so fund_tx has 6 confirmations (1 + 1 + 1 + 3 = 6; let's mine 4 -> 7 confs >= 6)
        wrpc.call("generatetoaddress", [4, miner_addr])

        # Also re-test Neg 3 AFTER CSV elapsed to prove OP_EQUALVERIFY itself rejects wrong preimage!
        neg3_post_csv_tx, _ = build_tapscript_spend_tx(
            prev_txid_hex=fund_txid,
            prev_vout=0,
            prev_amount=bond_sats,
            prev_spk=bond_spk,
            dest_spk=prover_payout_spk,
            fee_sats=600,
            sequence=csv_blocks,
            leaf=taptree["leaf0"],  # type: ignore[arg-type]
            preimage_items_bottom_to_top=[reject_label],
            signer_privkey=prover_priv,
            aux_tag=b"neg3-post-csv-wrong-preimage",
        )
        neg3_post_csv_res = rpc.call("testmempoolaccept", [[neg3_post_csv_tx.hex()]])[0]
        assert not neg3_post_csv_res["allowed"], f"Neg 3 post-CSV accepted: {neg3_post_csv_res}"

        honest_txid = rpc.call("sendrawtransaction", [honest_claim_tx.hex()])
        wrpc.call("generatetoaddress", [1, miner_addr])
        honest_info = rpc.call("getrawtransaction", [honest_txid, True])
        honest_height = rpc.call("getblockheader", [honest_info["blockhash"]])["height"]

        def summarize_tx(name: str, info: dict, height: int, fee_sats: int, extra: Optional[dict] = None) -> dict:
            d = {
                "name": name,
                "txid": info["txid"],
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

        txs = {
            "funding_and_anchor": summarize_tx("funding_and_anchor", fund_info, fund_height, fund_fee),
            "malicious_disprove_leaf1": summarize_tx(
                "malicious_disprove_leaf1", disprove_info, disprove_height, 600, disprove_meta
            ),
            "equivocation_slash_leaf2": summarize_tx(
                "equivocation_slash_leaf2", equiv_info, equiv_height, 650, equiv_meta
            ),
            "honest_claim_leaf0": summarize_tx(
                "honest_claim_leaf0", honest_info, honest_height, 600, honest_meta
            ),
        }

        total_graph_vbytes = sum(t["vsize_vbytes"] for t in txs.values())
        total_graph_weight = sum(t["weight_wu"] for t in txs.values())
        total_graph_fees_sats = sum(t["fee_sats"] for t in txs.values())

        receipt = {
            "phase": "phase5_bitvm3_bitcoin_regtest",
            "mode": garbled.get("mode", "real_spartan_whir_garbled"),
            "circuit_name": garbled.get("circuit_name", "spartan-whir-control-dynamic-digest"),
            "nonfree_gates": garbled.get("nonfree_gates", 0),
            "bitcoin_core_version": version_num,
            "bitcoin_core_subversion": subversion,
            "network": "regtest",
            "wall_seconds": round(time.time() - t0, 3),
            "capabilities": {
                "bitcoin_enforcement": not args.self_test,
                "taproot_script_path_honest_claim_confirmed": True,
                "taproot_script_path_malicious_disprove_confirmed": True,
                "taproot_script_path_equivocation_slash_confirmed": True,
                "negative_mempool_rejections_verified": True,
            },
            "taptree_commitments": {
                "nums_internal_xonly_hex": internal_xonly.hex(),
                "taproot_output_xonly_hex": taptree["output_xonly"].hex(),  # type: ignore[union-attr]
                "taproot_merkle_root_hex": taptree["merkle_root"].hex(),    # type: ignore[union-attr]
                "p2tr_script_pubkey_hex": bond_spk.hex(),
                "op_return_anchor_bytes": len(anchor_payload),
                "statement_digest_sha256_hex": stmt_digest.hex(),
                "ciphertext_merkle_root_hex": ct_merkle_root.hex(),
                "output_commit_true_hex": out_commit_true.hex(),
                "output_commit_false_hex": out_commit_false.hex(),
                "csv_timelock_blocks": csv_blocks,
            },
            "transactions": txs,
            "negative_mempool_tests": {
                "forged_reject_label_disprove": {
                    "allowed": neg1_res["allowed"],
                    "reject_reason": neg1_res.get("reject-reason", ""),
                },
                "premature_honest_claim_before_csv": {
                    "allowed": neg2_res["allowed"],
                    "reject_reason": neg2_res.get("reject-reason", ""),
                },
                "wrong_preimage_honest_claim_pre_csv": {
                    "allowed": neg3_res["allowed"],
                    "reject_reason": neg3_res.get("reject-reason", ""),
                },
                "wrong_preimage_honest_claim_post_csv": {
                    "allowed": neg3_post_csv_res["allowed"],
                    "reject_reason": neg3_post_csv_res.get("reject-reason", ""),
                },
            },
            "transaction_graph_totals": {
                "num_confirmed_txs": 4,
                "total_vbytes": total_graph_vbytes,
                "total_weight_wu": total_graph_weight,
                "total_fees_sats_demo": total_graph_fees_sats,
                "honest_path_vbytes_fund_plus_claim": (
                    txs["funding_and_anchor"]["vsize_vbytes"]
                    + txs["honest_claim_leaf0"]["vsize_vbytes"]
                ),
                "dispute_path_vbytes_fund_plus_disprove": (
                    txs["funding_and_anchor"]["vsize_vbytes"]
                    + txs["malicious_disprove_leaf1"]["vsize_vbytes"]
                ),
                "equivocation_path_vbytes_fund_plus_slash": (
                    txs["funding_and_anchor"]["vsize_vbytes"]
                    + txs["equivocation_slash_leaf2"]["vsize_vbytes"]
                ),
            },
            "remaining_classical_bitcoin_assumptions": [
                "Taproot spend authorization uses classical BIP-340 Schnorr signatures over secp256k1 (NOT post-quantum; PQ Bitcoin script authorization requires an L1 soft fork such as BIP-360/P2MR + PQ signature opcode).",
                "BitVM3 challenge-response relies on pre-signed transaction graphs / covenant emulation and an honest 1-of-N watchtower remaining online within the CSV challenge window.",
                "Single-round preimage reveal assumes cut-and-choose setup soundness (n total, f finalized) and authentic input label publication (equivocation slashed via Leaf 2; arbitrary intermediate gate fraud proven via LocalGateDisputeProof against ciphertext_merkle_root).",
                "Regtest fees use synthetic demo fee rates (~3-4 sat/vB); mainnet dispute security requires dynamic fee-bumping (CPFP/anchor outputs) under mempool congestion.",
                "External Lightninger settlement authorization (PQ spend signatures, nullifier non-membership, UTXO custody scripts) remains outside the verified sha256-transcript-accounting/v2 circuit.",
            ],
        }

        if args.out_receipt:
            out_path = Path(args.out_receipt)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(receipt, f, indent=2)
        print(json.dumps(receipt, indent=2))
        return 0
    finally:
        if proc is not None:
            try:
                BitcoinRpc(rpc_port, rpc_user, rpc_pass).call("stop")
                proc.wait(timeout=10)
            except Exception:
                proc.kill()
                proc.wait(timeout=5)
        shutil.rmtree(datadir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
