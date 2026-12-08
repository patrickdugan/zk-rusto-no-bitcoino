#!/usr/bin/env python3
"""TRACE06B: bounded response-duty / trusted terminal-attestation regtest.

Uses the existing repository BIP341 serialization/signing helpers. This is
private regtest only. The trusted CPU manifest and simulated attester policy
are external assumptions. A 128-byte delivery obligation is not full DA.
All fixed transaction edges receive SIGHASH_DEFAULT committee signatures
before funding; key erasure is assumed, not physically demonstrated.
"""
from __future__ import annotations
import argparse
import json
import secrets
import shutil
import tempfile
import time
from pathlib import Path

from regtest_whir_dispute import (
    OP_CHECKSIG, OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_EQUALVERIFY, OP_SHA256,
    OP_RETURN, SECP_N, BitcoinRpc, bip340_sign, derive_nums_internal_key,
    pick_ephemeral_port, push_data, push_small_int, serialize_tx, sha256,
    tapscript_sighash_default, xonly_pubkey_from_privkey,
)
from regtest_trace05a_bounded_graph import (
    OP_CHECKSIGVERIFY, bip340_verify, build_p2tr_from_leaves, compute_txid_le,
    prepare_signed_bond_tx, start_bitcoind, tx_summary,
)

OP_CHECKSIGADD = b"\xba"
OP_NUMEQUAL = b"\x9c"
CSV_DUTY = 4
CSV_UNCHALLENGED = 16
BOND = 250_000
FEE = 800


def require(ok, reason):
    if not ok:
        raise AssertionError(reason)


def key():
    return secrets.randbelow(SECP_N - 1) + 1


def pub(priv):
    return xonly_pubkey_from_privkey(priv)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def new_sig(msg, priv):
    return bip340_sign(msg, priv, secrets.token_bytes(32))


def check_manifest(doc):
    require(doc["schema"] == "whir-trace06b/terminal-manifest/v1", "manifest schema")
    rows = doc["windows"]
    require(len(rows) == 8 and len({r["case_id"] for r in rows}) == 8, "eight real windows")
    require(sum(r["reference_verdict_valid"] for r in rows) == 4, "balanced reference claims")
    for r in rows:
        require(r["end"] - r["start"] == 8 and len(r["pcs"]) == 8, "bounded interval")
        require(r["program_id"] == "f1a9174352fcebe64bd0cced6a47f05d075e2c8946b7f435609fc703863985d6", "program pin")
        require(r["code_root"] == "2ac9369ae9defeffdb95e43a0bed9847ffd44bf4bf1740d6ebde557567c7386d", "ROM pin")
        require(r["vk_sha256"] == "2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271", "VK pin")
        chunk = bytes.fromhex(r["delivery_chunk_hex"])
        require(len(chunk) == 128 and sha256(chunk).hex() == r["delivery_chunk_sha256"], "chunk opening")
        require(r["reference_verdict_valid"] == (r["operator_next_hash"] == r["reference_next_hash"]), "reference outcome")
    return rows


def edge(parent_txid_le, parent_amt, tree, name, outputs, sequence, presigner):
    ins = [(parent_txid_le, 0, sequence)]
    leaf = tree[name]
    def digest(outs):
        return tapscript_sighash_default(2, 0, ins, [parent_amt], [tree["script_pubkey"]], outs, 0, leaf["leaf_hash"])
    msg = digest(outputs)
    sig = new_sig(msg, presigner)
    require(bip340_verify(msg, pub(presigner), sig), "pre-funding signature")
    return {"inputs": ins, "outputs": outputs, "leaf": leaf, "msg": msg, "gate_sig": sig,
            "digest": digest, "txid_le": compute_txid_le(ins, outputs), "name": name}


def spend(e, party, *, chunk=None, pieces=None, attesters=None, slots=(0, 1), outputs=None,
          gate_sig=None, party_sig=None, attester_sigs=None):
    outs = e["outputs"] if outputs is None else outputs
    msg = e["digest"](outs)
    wit = []
    if attesters is not None:
        # Tapscript consumes signatures in pubkey order, hence reverse stack order.
        sigs = [new_sig(msg, p) if i in slots else b"" for i, p in enumerate(attesters)]
        if attester_sigs is not None:
            sigs = attester_sigs
        wit.extend(reversed(sigs))
    wit.append(new_sig(msg, party) if party_sig is None else party_sig)
    wit.append(e["gate_sig"] if gate_sig is None else gate_sig)
    require(chunk is None or pieces is None, "single item or split opening")
    if chunk is not None:
        wit.append(chunk)
    if pieces is not None:
        wit.extend(reversed(pieces))
    wit += [e["leaf"]["script"], e["leaf"]["control_block"]]
    return serialize_tx(2, e["inputs"], outs, [wit], 0)


def create_graph(wrpc, row, op, ch, attesters, gate, change, op_dest, ch_dest):
    # Keep reference truth and chunk preimage out of the signed assertion.
    # The operator commits to the witness digest, chunk hash, exact scope,
    # and claimed endpoint; the external verifier supplies the verdict.
    public_claim = {k: v for k, v in row.items()
                    if k not in ("reference_verdict_valid", "reference_next_hash", "delivery_chunk_hex")}
    chunk = bytes.fromhex(row["delivery_chunk_hex"])
    pieces = [chunk[:64], chunk[64:]]
    # Stock relay policy bounds each ordinary Tapscript stack item to
    # 80 bytes. Bind the two 64-byte pieces as well as the full chunk digest.
    public_claim["delivery_piece_sha256"] = [sha256(p).hex() for p in pieces]
    nonce = secrets.token_bytes(32)
    scope = sha256(b"WHIR-TRACE06B/scope/v1" + nonce + canonical(public_claim))
    assertion_sig = new_sig(scope, op)
    require(bip340_verify(scope, pub(op), assertion_sig), "operator scope signature")
    scope_prefix = push_data(scope) + OP_DROP
    p_gate = push_data(pub(gate)) + OP_CHECKSIGVERIFY
    p_op = push_data(pub(op)) + OP_CHECKSIG
    p_ch = push_data(pub(ch)) + OP_CHECKSIG
    internal = derive_nums_internal_key(b"WHIR-TRACE06B-NUMS")
    quorum = (push_data(pub(attesters[0])) + OP_CHECKSIG
              + push_data(pub(attesters[1])) + OP_CHECKSIGADD
              + push_data(pub(attesters[2])) + OP_CHECKSIGADD
              + push_small_int(2) + OP_NUMEQUAL)
    verdict = build_p2tr_from_leaves(internal, [
        ("honest", scope_prefix + p_gate + push_data(pub(op)) + OP_CHECKSIGVERIFY + quorum),
        ("invalid", scope_prefix + p_gate + push_data(pub(ch)) + OP_CHECKSIGVERIFY + quorum),
    ])
    chunk_checks = b"".join(OP_SHA256 + push_data(sha256(p)) + OP_EQUALVERIFY for p in pieces)
    duty = build_p2tr_from_leaves(internal, [
        ("deliver", scope_prefix + chunk_checks + p_gate + p_op),
        ("withholding", scope_prefix + push_small_int(CSV_DUTY) + OP_CHECKSEQUENCEVERIFY + OP_DROP + p_gate + p_ch),
    ])
    bond_tree = build_p2tr_from_leaves(internal, [
        ("unchallenged", scope_prefix + push_small_int(CSV_UNCHALLENGED) + OP_CHECKSEQUENCEVERIFY + OP_DROP + p_gate + p_op),
        ("activate", scope_prefix + p_gate + p_ch),
    ])
    signed_hex, txid_le, _ = prepare_signed_bond_tx(
        wrpc, change, bond_tree["script_pubkey"], BOND, nonce,
        bytes.fromhex(row["program_id"]), scope, FEE)
    activation = edge(txid_le, BOND, bond_tree, "activate",
                      [(BOND-FEE, duty["script_pubkey"])], 0xfffffffe, gate)
    unchallenged = edge(txid_le, BOND, bond_tree, "unchallenged",
                        [(BOND-FEE, op_dest)], CSV_UNCHALLENGED, gate)
    delivery = edge(activation["txid_le"], BOND-FEE, duty, "deliver",
                    [(BOND-2*FEE, verdict["script_pubkey"])], 0xfffffffe, gate)
    withholding = edge(activation["txid_le"], BOND-FEE, duty, "withholding",
                       [(BOND-2*FEE, ch_dest)], CSV_DUTY, gate)
    honest = edge(delivery["txid_le"], BOND-2*FEE, verdict, "honest",
                  [(BOND-3*FEE, op_dest)], 0xfffffffe, gate)
    invalid = edge(delivery["txid_le"], BOND-2*FEE, verdict, "invalid",
                   [(BOND-3*FEE, ch_dest)], 0xfffffffe, gate)
    # All outputs and parent outpoints are fixed by pre-funding signatures.
    # The caller discards its gate key; the test does not prove erasure.
    return {"fund_hex": signed_hex, "fund_txid": txid_le[::-1].hex(), "scope": scope,
            "assertion_sig": assertion_sig, "activation": activation, "unchallenged": unchallenged,
            "delivery": delivery, "withholding": withholding, "honest": honest, "invalid": invalid}


class Chain:
    def __init__(self, binary, work):
        self.binary = binary
        self.work = work
        self.port = pick_ephemeral_port()
        self.p2p = pick_ephemeral_port()
        self.user = "trace06b"
        self.password = secrets.token_hex(32)
        self.proc = None
        self.start()
        self.rpc.call("createwallet", ["trace06b"])
        self.wallet = BitcoinRpc(self.port, self.user, self.password, wallet="trace06b")
        self.miner = self.wallet.call("getnewaddress", ["miner", "bech32m"])
        self.mine(120)
        self.rejections = []
    def start(self):
        self.proc, self.rpc = start_bitcoind(self.binary, str(self.work), self.port, self.p2p, self.user, self.password)
        require(self.rpc.call("getblockchaininfo")["chain"] == "regtest", "regtest only")
    def mine(self, n=1):
        return self.wallet.call("generatetoaddress", [n, self.miner])
    def dest(self, name):
        return bytes.fromhex(self.wallet.call("getaddressinfo", [self.wallet.call("getnewaddress", [name, "bech32m"])])["scriptPubKey"])
    def allowed(self, raw):
        return self.rpc.call("testmempoolaccept", [[raw.hex()]])[0]
    def reject(self, name, raw):
        result = self.allowed(raw)
        require(not result["allowed"], f"hostile spend accepted: {name}")
        self.rejections.append({"case": name, "reason": result.get("reject-reason", "rejected")})
    def accept(self, raw, name, fee=FEE):
        result = self.allowed(raw)
        require(result["allowed"], f"{name} not allowed: {result}")
        txid = self.rpc.call("sendrawtransaction", [raw.hex()])
        self.mine()
        return tx_summary(self.rpc, name, txid, fee)
    def fund(self, g):
        t = self.accept(bytes.fromhex(g["fund_hex"]), "fund")
        require(t["txid"] == g["fund_txid"], "pre-signed funding txid")
        return t
    def restart(self):
        self.stop()
        self.start()
        if "trace06b" not in self.rpc.call("listwallets"):
            self.rpc.call("loadwallet", ["trace06b"])
        self.wallet = BitcoinRpc(self.port, self.user, self.password, wallet="trace06b")
    def stop(self):
        if self.proc is not None:
            try:
                self.rpc.call("stop")
                self.proc.wait(timeout=20)
            finally:
                if self.proc.poll() is None:
                    self.proc.kill()
                    self.proc.wait()
                self.proc = None


def test_late_hash_control(chain, row, ch, change, dest):
    """Synthetic commitment control: post-funding fresh output hash cannot
    replace the committed hash without a different authorized spend primitive.
    This is deliberately not a fresh-garbling benchmark."""
    token = secrets.token_bytes(16)
    late_token = secrets.token_bytes(16)
    nonce = secrets.token_bytes(32)
    scope = sha256(b"WHIR-TRACE06B/hash-control/v1" + nonce + canonical(row["case_id"]))
    gate = key()
    internal = derive_nums_internal_key(b"WHIR-TRACE06B-hash-control-NUMS")
    def tree_for(t):
        return build_p2tr_from_leaves(internal, [
            ("verdict", push_data(scope) + OP_DROP + OP_SHA256 + push_data(sha256(t)) + OP_EQUALVERIFY
             + push_data(pub(gate)) + OP_CHECKSIGVERIFY + push_data(pub(ch)) + OP_CHECKSIG),
            ("other", push_data(pub(key_other)) + OP_CHECKSIG),
        ])
    key_other = key()
    old = tree_for(token)
    fund_hex, txid_le, _ = prepare_signed_bond_tx(chain.wallet, change, old["script_pubkey"], BOND, nonce,
                                                  bytes.fromhex(row["program_id"]), scope, FEE)
    outputs = [(BOND-FEE, dest)]
    e = edge(txid_le, BOND, old, "verdict", outputs, 0xfffffffe, gate)
    chain.accept(bytes.fromhex(fund_hex), "hash_control_fund")
    chain.reject("late_token_against_prefunded_hash", spend(e, ch, chunk=late_token))
    # The new script/control block commits a different output key.
    late = tree_for(late_token)
    late_e = edge(txid_le, BOND, late, "verdict", outputs, 0xfffffffe, gate)
    chain.reject("late_script_against_prefunded_output", spend(late_e, ch, chunk=late_token))
    # Test-only key use above deliberately models even cooperative new
    # signatures being unable to change the already funded Taproot key.
    return chain.accept(spend(e, ch, chunk=token), "precommitted_token_control")


def run(binary, manifest):
    rows = check_manifest(manifest)
    start = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="trace06b-regtest-") as d:
        chain = Chain(binary, Path(d))
        try:
            version = chain.rpc.call("getnetworkinfo")["subversion"]
            require("31.1.0" in version or "31.1" in version, "expected stock Core 31.1")
            op, ch = key(), key()
            attest = [key(), key(), key()]
            change = chain.dest("change")
            op_dest = chain.dest("operator")
            ch_dest = chain.dest("challenger")
            cases = []
            old_attester_sigs = None
            old_gate_sig = None
            for i, row in enumerate(rows):
                # Each session has an independent pre-funding gate key.
                gate = key()
                g = create_graph(chain.wallet, row, op, ch, attest, gate, change, op_dest, ch_dest)
                gate = None
                txs = [chain.fund(g)]
                txs.append(chain.accept(spend(g["activation"], ch), "activate"))
                chunk = bytes.fromhex(row["delivery_chunk_hex"])
                chain.reject(f"{i}:early_withholding", spend(g["withholding"], ch))
                pieces = [chunk[:64], chunk[64:]]
                chain.reject(f"{i}:unsplit_128byte_opening", spend(g["delivery"], op, chunk=chunk))
                chain.reject(f"{i}:wrong_chunk", spend(g["delivery"], op, pieces=[bytes([pieces[0][0]^1])+pieces[0][1:],pieces[1]]))
                chain.reject(f"{i}:missing_piece", spend(g["delivery"], op, pieces=pieces[:1]))
                if pieces[0] != pieces[1]:
                    chain.reject(f"{i}:reordered_pieces", spend(g["delivery"], op, pieces=pieces[::-1]))
                chain.reject(f"{i}:wrong_delivery_signer", spend(g["delivery"], ch, pieces=pieces))
                txs.append(chain.accept(spend(g["delivery"], op, pieces=pieces), "deliver"))
                honest = row["reference_verdict_valid"]
                win = g["honest"] if honest else g["invalid"]
                loser = g["invalid"] if honest else g["honest"]
                party = op if honest else ch
                other = ch if honest else op
                chain.reject(f"{i}:one_attester", spend(win, party, attesters=attest, slots=(0,)))
                chain.reject(f"{i}:no_attesters", spend(win, party, attesters=attest, slots=()))
                chain.reject(f"{i}:three_attesters_exact_two_script", spend(win, party, attesters=attest, slots=(0,1,2)))
                for slots in ((0,2),(1,2)):
                    require(chain.allowed(spend(win, party, attesters=attest, slots=slots))["allowed"], "alternate exact-two quorum")
                chain.reject(f"{i}:wrong_party", spend(win, other, attesters=attest))
                sigs = [new_sig(win["msg"], attest[j]) if j < 2 else b"" for j in range(3)]
                chain.reject(f"{i}:cross_verdict_signatures", spend(loser, other, attesters=attest, attester_sigs=sigs))
                if old_attester_sigs is not None:
                    chain.reject(f"{i}:cross_session_attestations", spend(win, party, attesters=attest, attester_sigs=old_attester_sigs))
                    chain.reject(f"{i}:cross_session_presignature", spend(win, party, attesters=attest, gate_sig=old_gate_sig))
                # A quorum approving the wrong branch is accepted by consensus.
                # Never broadcast it. This is the explicit trust counterexample.
                malicious = chain.allowed(spend(loser, other, attesters=attest))
                require(malicious["allowed"], "expected malicious-quorum counterexample")
                # Even a quorum signing a changed payout cannot bypass the
                # independently fixed pre-funding SIGHASH_DEFAULT signature.
                changed_dest = [(BOND-3*FEE, ch_dest if honest else op_dest)]
                chain.reject(f"{i}:changed_payout_with_fresh_quorum", spend(win, party, attesters=attest, outputs=changed_dest))
                old_attester_sigs, old_gate_sig = sigs, win["gate_sig"]
                txs.append(chain.accept(spend(win, party, attesters=attest, attester_sigs=sigs),
                                        "attested_reclaim" if honest else "attested_invalid"))
                cases.append({"case_id": row["case_id"], "reference_valid": honest, "scope": g["scope"].hex(),
                              "branch": "honest" if honest else "invalid",
                              "malicious_quorum_wrong_award_mempool_allowed": True,
                              "transactions": txs, "total_vbytes": sum(t["vsize_vbytes"] for t in txs),
                              "presignatures": 6, "post_funding_quorum_signatures": 2})
                print("TRACE06B_CASE", json.dumps(cases[-1], sort_keys=True), flush=True)

            # Same valid and invalid real scopes, withholding arms with
            # no attestation and no operator response after activation.
            timeouts = []
            for i, row in enumerate(rows[:2]):
                g = create_graph(chain.wallet, row, op, ch, attest, key(), change, op_dest, ch_dest)
                txs = [chain.fund(g), chain.accept(spend(g["activation"], ch), "activate")]
                raw = spend(g["withholding"], ch)
                chunk = bytes.fromhex(row["delivery_chunk_hex"])
                chain.reject(f"timeout-{i}:before_deadline", raw)
                if i == 0:
                    chain.restart()
                    chain.reject("timeout-after-restart-before-deadline", raw)
                chain.mine(CSV_DUTY)
                # Relative timelock is a lower bound, not an expiry of
                # the delivery path: after maturity, both branches can race.
                require(chain.allowed(spend(g["delivery"], op, pieces=[chunk[:64],chunk[64:]]))["allowed"], "late response race")
                txs.append(chain.accept(raw, "withholding_award"))
                if i == 0:
                    block = txs[-1]["blockhash"]
                    chain.rpc.call("invalidateblock", [block])
                    # The disconnected spend can return to mempool.
                    if txs[-1]["txid"] not in chain.rpc.call("getrawmempool"):
                        chain.rpc.call("sendrawtransaction", [raw.hex()])
                    # Vary the coinbase destination so the replacement block
                    # cannot reproduce the explicitly invalidated block.
                    replacement_miner = chain.wallet.call("getnewaddress", ["reorg-replacement", "bech32m"])
                    replacement = chain.wallet.call("generatetoaddress", [1, replacement_miner])[0]
                    require(replacement != block, "distinct replacement block")
                    reconfirmed = chain.rpc.call("getrawtransaction", [txs[-1]["txid"], True])
                    require(reconfirmed["confirmations"] >= 1 and reconfirmed["blockhash"] == replacement,
                            "timeout replay after reorg")
                    txs[-1]["original_invalidated_blockhash"] = block
                    txs[-1]["replacement_blockhash"] = replacement
                timeouts.append({"case_id": row["case_id"], "reference_valid": row["reference_verdict_valid"],
                                 "award": "withholding_duty_only", "late_delivery_race": True,
                                 "restart_reorg_replay": i == 0, "transactions": txs,
                                 "total_vbytes": sum(t["vsize_vbytes"] for t in txs)})
                print("TRACE06B_TIMEOUT", json.dumps(timeouts[-1], sort_keys=True), flush=True)

            # No challenge: operator's original CSV path can reclaim without
            # an attester; challenge activation and reclaim race after maturity.
            g = create_graph(chain.wallet, rows[0], op, ch, attest, key(), change, op_dest, ch_dest)
            fund = chain.fund(g)
            raw = spend(g["unchallenged"], op)
            chain.reject("unchallenged_reclaim_too_early", raw)
            chain.mine(CSV_UNCHALLENGED)
            require(chain.allowed(spend(g["activation"], ch))["allowed"], "late activation race")
            unchallenged = chain.accept(raw, "unchallenged_reclaim")
            control = test_late_hash_control(chain, rows[0], ch, change, ch_dest)
            return {"schema": "whir-trace06b/funded-duty-regtest/v1",
                    "bitcoin_core": version, "network": "regtest", "real_reference_windows": len(rows),
                    "scope_manifest_sha256": sha256(canonical(manifest)).hex(),
                    "attested_cases": cases, "withholding_cases": timeouts,
                    "unchallenged_case": [fund, unchallenged], "hashlock_control": control,
                    "hostile_rejections": chain.rejections,
                    "malicious_quorum_counterexamples": len(cases),
                    "scope": "Real V2 CPU reference manifest; stock Bitcoin fixed-payout duty and 2-of-3 trusted attestation routing. Hashlock control synthetic. No actual new terminal garbling, full DA, independent threshold implementation or key-erasure proof.",
                    "trusted_threshold_route_only": True, "full_witness_delivery_qualified": False,
                    "label_acquisition_qualified": False, "statistical_garbling_qualified": False,
                    "trustless_funded_verdict_binding": False, "production_ready": False,
                    "seconds": time.perf_counter()-start}
        finally:
            chain.stop()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bitcoind", default=shutil.which("bitcoind") or "bitcoind")
    p.add_argument("--manifest", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    manifest = json.loads(a.manifest.read_text())
    result = run(a.bitcoind, manifest)
    a.out.write_text(json.dumps(result, sort_keys=True, indent=2)+"\n")
    print("TRACE06B_RECEIPT", json.dumps(result, sort_keys=True), flush=True)
    print("TRACE06B_REGTEST", json.dumps({
        "bitcoin_core": result["bitcoin_core"],
        "real_reference_windows": result["real_reference_windows"],
        "honest_reclaims": sum(c["branch"] == "honest" for c in result["attested_cases"]),
        "invalid_awards": sum(c["branch"] == "invalid" for c in result["attested_cases"]),
        "withholding_awards": len(result["withholding_cases"]),
        "hostile_rejections": len(result["hostile_rejections"]),
        "malicious_quorum_counterexamples": result["malicious_quorum_counterexamples"],
        "attested_total_vbytes": [c["total_vbytes"] for c in result["attested_cases"]],
        "withholding_total_vbytes": [c["total_vbytes"] for c in result["withholding_cases"]],
        "seconds": result["seconds"]
    }, sort_keys=True))


if __name__ == "__main__":
    main()
