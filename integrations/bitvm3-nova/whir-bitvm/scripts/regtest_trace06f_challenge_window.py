#!/usr/bin/env python3
"""TRACE-06F: private regtest conditional timing, not garbling soundness."""
from __future__ import annotations
import argparse
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from decimal import Decimal

from regtest_trace06e_funded_seed import (
    BASE, TEST_CMD, MAX_CT, hash_file, prepare, recover_seed, role,
)
from regtest_whir_dispute import (
    OP_SHA256, OP_EQUALVERIFY, OP_DROP, OP_CHECKSIG, OP_CHECKSEQUENCEVERIFY,
    derive_nums_internal_key, push_data, push_small_int, sha256,
)
from regtest_trace05a_bounded_graph import (
    OP_CHECKSIGVERIFY, build_p2tr_from_leaves, prepare_signed_bond_tx,
    bip340_verify, tx_summary,
)
from regtest_trace06b_funded_duty import (
    Chain, BOND, FEE, CSV_DUTY, CSV_UNCHALLENGED,
    edge, key, new_sig, pub, require, spend,
)

ACCEPT_DELAY = 4

def graph(chain, row, offer, offer_digest, op, ch, gate, change, op_dest, ch_dest):
    nonce = secrets.token_bytes(32)
    # Independently pinned offer bytes are committed by the pre-funded graph.
    # The scope digest is included in the scripts and funding anchor. The
    # actual output hashes are enforced by the terminal Taproot leaves.
    scope = sha256(b"WHIR-TRACE06F/scope/v1"+nonce+offer_digest+
                   bytes.fromhex(row["descriptor_id"])+bytes.fromhex(row["operator_window_root"]))
    sig=new_sig(scope,op)
    require(bip340_verify(scope,pub(op),sig),"scope assertion")
    prefix=push_data(scope)+OP_DROP
    pg=push_data(pub(gate))+OP_CHECKSIGVERIFY
    po=push_data(pub(op))+OP_CHECKSIG
    pc=push_data(pub(ch))+OP_CHECKSIG
    internal=derive_nums_internal_key(b"WHIR-TRACE06F-NUMS")
    def hashlock(h):
        return OP_SHA256+push_data(bytes.fromhex(h))+OP_EQUALVERIFY
    terminal=build_p2tr_from_leaves(internal,[
        ("accept",prefix+push_small_int(ACCEPT_DELAY)+OP_CHECKSEQUENCEVERIFY+OP_DROP+hashlock(offer["output_commit_true"])+pg+po),
        ("reject",prefix+hashlock(offer["output_commit_false"])+pg+pc)])
    duty=build_p2tr_from_leaves(internal,[
        ("release",prefix+hashlock(offer["seed_sha256"])+pg+po),
        ("timeout",prefix+push_small_int(CSV_DUTY)+OP_CHECKSEQUENCEVERIFY+OP_DROP+pg+pc)])
    bond=build_p2tr_from_leaves(internal,[
        ("activate",prefix+pg+pc),
        ("unchallenged",prefix+push_small_int(CSV_UNCHALLENGED)+OP_CHECKSEQUENCEVERIFY+OP_DROP+pg+po)])
    signed,txid,_=prepare_signed_bond_tx(chain.wallet,change,bond["script_pubkey"],
        BOND,nonce,bytes.fromhex(row["program_id"]),scope,FEE)
    activation=edge(txid,BOND,bond,"activate",[(BOND-FEE,duty["script_pubkey"])],0xfffffffe,gate)
    unchallenged=edge(txid,BOND,bond,"unchallenged",[(BOND-FEE,op_dest)],CSV_UNCHALLENGED,gate)
    release=edge(activation["txid_le"],BOND-FEE,duty,"release",
                 [(BOND-2*FEE,terminal["script_pubkey"])],0xfffffffe,gate)
    timeout=edge(activation["txid_le"],BOND-FEE,duty,"timeout",
                 [(BOND-2*FEE,ch_dest)],CSV_DUTY,gate)
    accept=edge(release["txid_le"],BOND-2*FEE,terminal,"accept",[(BOND-3*FEE,op_dest)],ACCEPT_DELAY,gate)
    reject=edge(release["txid_le"],BOND-2*FEE,terminal,"reject",[(BOND-3*FEE,ch_dest)],0xfffffffe,gate)
    return {"fund_hex":signed,"fund_txid":txid[::-1].hex(),"scope":scope.hex(),
            "activation":activation,"unchallenged":unchallenged,"release":release,"timeout":timeout,
            "accept":accept,"reject":reject}



def height(chain):
    return chain.rpc.call("getblockcount")


def immature(chain, raw, name):
    result = chain.allowed(raw)
    require(not result["allowed"], name + ": premature accept")
    reason = result.get("reject-reason", "")
    require("non-bip68-final" in reason.lower(), name + ": expected BIP68 failure: " + reason)
    return {"tip": height(chain), "allowed": False, "reason": reason}


def mature(chain, raw, release_height):
    remaining = release_height + ACCEPT_DELAY - 1 - height(chain)
    require(remaining >= 0, "test reached maturity too soon")
    if remaining:
        chain.mine(remaining)
    require(height(chain) == release_height + ACCEPT_DELAY - 1, "exact first eligible tip")
    require(chain.allowed(raw)["allowed"], "accept at first eligible tip")
    return {"tip": height(chain), "next_height": height(chain) + 1, "allowed": True}


def evaluator(start, public, base, digest, recovered, row, expected_label):
    seedfile = base / "confirmed-release.bin"
    seedfile.write_bytes(recovered)
    labelfile = base / "evaluated-label.bin"
    receiptfile = base / "evaluation.json"
    role("evaluate", start, public, TRACE06E_EXPECTED_OFFER_SHA=digest.hex(),
         TRACE06E_CONFIRMED_SEED=seedfile, TRACE06E_EVAL_LABEL=labelfile,
         TRACE06E_EVAL_RECEIPT=receiptfile)
    receipt = json.loads(receiptfile.read_text())
    label = labelfile.read_bytes()
    require(len(label) == 16 and label == expected_label, "actual derived output label")
    require(receipt["offer_sha256"] == digest.hex(), "funded offer")
    require(receipt["verdict_valid"] == row["reference_verdict_valid"]
            and receipt["actual_output_commitment_match"], "reference verdict/commitment")
    return label, receipt


def missing_ciphertext(start, public, base, digest, recovered):
    seedfile = base / "confirmed-release.bin"
    seedfile.write_bytes(recovered)
    labelfile = base / "missing-label.bin"
    receiptfile = base / "missing-receipt.json"
    env = {k: v for k, v in os.environ.items() if not k.startswith("TRACE06E_")}
    env.update(TRACE06E_ROLE="evaluate", TRACE06E_START=str(start),
               TRACE06E_PUBLIC_DIR=str(public), TRACE06E_EXPECTED_OFFER_SHA=digest.hex(),
               TRACE06E_CONFIRMED_SEED=str(seedfile), TRACE06E_EVAL_LABEL=str(labelfile),
               TRACE06E_EVAL_RECEIPT=str(receiptfile))
    p = subprocess.run(TEST_CMD, cwd=BASE, env=env, capture_output=True, text=True)
    log = p.stdout + p.stderr
    print(log, flush=True)
    require(p.returncode != 0 and "No such file or directory" in log,
            "expected missing file failure")
    require(not labelfile.exists() and not receiptfile.exists(), "no partial verdict")
    return {"returncode": p.returncode, "missing_file_failure": True,
            "label_emitted": False, "receipt_emitted": False}


def run(binary, manifest, work, out):
    rows = {r["case_id"]: r for r in manifest["windows"]}
    require(len(rows) == 8, "pinned manifest coverage")
    require(rows["shard0_cpu-0"]["reference_verdict_valid"] is True, "valid control")
    require(rows["shard0_cpu-32"]["reference_verdict_valid"] is False, "invalid control")
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="trace06f-chain-") as d:
        chain = Chain(binary, Path(d))
        try:
            version = chain.rpc.call("getnetworkinfo")["subversion"]
            require("31.1" in version, "stock Core 31.1")
            op, ch = key(), key()
            change, op_dest, ch_dest = (chain.dest(n) for n in ("change", "operator", "challenger"))
            reports = []
            previous_label = None
            previous_gate_sig = None
            previous_seed = None
            for name, start in (("early_reject_reorg", 32), ("honest_maturity", 0),
                                ("late_challenge_race", 32), ("missing_ciphertext", 32)):
                row = rows[f"shard0_cpu-{start}"]
                valid = row["reference_verdict_valid"]
                base = work / name
                public, o, digest, seed, accept_canary, reject_canary = prepare(start, base, row)
                g = graph(chain, row, o, digest, op, ch, key(), change, op_dest, ch_dest)
                txs = [chain.fund(g), chain.accept(spend(g["activation"], ch), "activate")]
                chain.reject(name + ":early_timeout", spend(g["timeout"], ch))
                wrong_seed = bytes([seed[0] ^ 1]) + seed[1:]
                chain.reject(name + ":wrong_seed", spend(g["release"], op, chunk=wrong_seed))
                if previous_seed is not None:
                    chain.reject(name + ":cross_scope_seed", spend(g["release"], op, chunk=previous_seed))
                txs.append(chain.accept(spend(g["release"], op, chunk=seed), "seed_release"))
                release = txs[-1]
                h = release["block_height"]
                require(height(chain) == h, "release confirmed at tip")
                recovered = recover_seed(chain, release["txid"], g, o)
                require(recovered == seed, "confirmed opening")
                accept_raw = spend(g["accept"], op, chunk=accept_canary)
                reject_raw = spend(g["reject"], ch, chunk=reject_canary)
                early = immature(chain, accept_raw, name + ":first")
                require(chain.allowed(reject_raw)["allowed"], "immediate reject capability")
                report = {"case": name, "case_id": row["case_id"], "reference_valid": valid,
                          "scope": g["scope"], "offer_sha256": digest.hex(),
                          "ciphertext_sha256": o["ciphertext_sha256"],
                          "ciphertext_bytes": o["ciphertext_bytes"],
                          "release_height": h, "seed_bytes": 32,
                          "first_immature": early, "immediate_reject_capability": True}
                if name == "missing_ciphertext":
                    ct = public / "ciphertext.bin"
                    held = base / "withheld-ciphertext.bin"
                    ct.rename(held)
                    require(not ct.exists(), "public ciphertext removed")
                    report["missing_data"] = missing_ciphertext(start, public, base, digest, recovered)
                    require(height(chain) == h, "no blocks during failed evaluation")
                    chain.mine(ACCEPT_DELAY - 2)
                    report["last_immature"] = immature(chain, accept_raw, name + ":last")
                    report["maturity"] = mature(chain, accept_raw, h)
                    report["known_false_reclaim_admissible_without_public_ciphertext"] = True
                    require(not ct.exists(), "data unavailable at maturity")
                    held.rename(ct)
                    require(hash_file(ct, MAX_CT) == (o["ciphertext_sha256"], o["ciphertext_bytes"]),
                            "restore exact committed ciphertext")
                expected = accept_canary if valid else reject_canary
                label, evaluation = evaluator(start, public, base, digest, recovered, row, expected)
                report["evaluation"] = evaluation
                win = g["accept"] if valid else g["reject"]
                party = op if valid else ch
                lose = g["reject"] if valid else g["accept"]
                other = ch if valid else op
                # On the valid case these controls are delayed until mature so
                # timing cannot mask signature and scope errors.
                if name in ("honest_maturity", "late_challenge_race"):
                    require(height(chain) == h, "no blocks during evaluation")
                    chain.mine(ACCEPT_DELAY - 2)
                    report["last_immature"] = immature(chain, accept_raw, name + ":last")
                    report["maturity"] = mature(chain, accept_raw, h)
                    require(chain.allowed(reject_raw)["allowed"], "reject still eligible at maturity")
                    report["both_mature_spends_separately_admissible"] = True
                # For early reject, reject is immediately usable; other leaf
                # immaturity could mask its wrong-label negative, so omit that
                # particular probe until a mature case.
                if name != "early_reject_reorg":
                    chain.reject(name + ":wrong_branch_label", spend(lose, other, chunk=label))
                chain.reject(name + ":wrong_party", spend(win, other, chunk=label))
                chain.reject(name + ":changed_payout", spend(win, party, chunk=label,
                             outputs=[(BOND-3*FEE, ch_dest if valid else op_dest)]))
                if previous_label is not None:
                    chain.reject(name + ":cross_scope_label", spend(win, party, chunk=previous_label))
                    chain.reject(name + ":cross_scope_presignature",
                                 spend(win, party, chunk=label, gate_sig=previous_gate_sig))
                txs.append(chain.accept(spend(win, party, chunk=label),
                                        "derived_accept" if valid else "derived_reject"))
                if name == "early_reject_reorg":
                    correct = txs[-1]
                    require(correct["block_height"] < h + ACCEPT_DELAY, "reject confirmed before maturity")
                    require(chain.rpc.call("gettxout", [release["txid"], 0, False]) is None,
                            "confirmed reject spent release outpoint")
                    chain.rpc.call("invalidateblock", [correct["blockhash"]])
                    require(height(chain) == h, "reorg returns to release height")
                    reopened = chain.rpc.call("gettxout", [release["txid"], 0, False])
                    require(reopened is not None and reopened["confirmations"] == 1,
                            "reorg reopens chain-state outpoint")
                    require(chain.rpc.call("getrawtransaction", [correct["txid"], True]).get("confirmations", 0) <= 0,
                            "prior rejection no longer confirmed")
                    if correct["txid"] not in chain.rpc.call("getrawmempool"):
                        chain.rpc.call("sendrawtransaction", [spend(win, party, chunk=label).hex()])
                    # A distinct coinbase destination prevents re-mining the invalidated block.
                    replacement_address = chain.wallet.call("getnewaddress", ["trace06f-reorg-replacement", "bech32m"])
                    replacement = chain.wallet.call("generatetoaddress", [1, replacement_address])[0]
                    reconfirmed = tx_summary(chain.rpc, "derived_reject_reconfirmed", correct["txid"], FEE)
                    require(reconfirmed["blockhash"] == replacement != correct["blockhash"],
                            "same rejection on replacement block")
                    require(reconfirmed["block_height"] < h + ACCEPT_DELAY, "reconfirmed before maturity")
                    txs[-1] = reconfirmed
                    chain.mine(ACCEPT_DELAY)
                    chain.reject(name + ":spent_parent_after_maturity", accept_raw)
                    report["reorg"] = {"original_block": correct["blockhash"],
                        "replacement_block": replacement, "reopened_confirmed_utxo": True,
                        "same_reject_reconfirmed": True, "reconfirmed_height": reconfirmed["block_height"],
                        "post_maturity_tip": height(chain), "post_maturity_reclaim_rejected": True}
                chain.reject(name + ":spent_replay", spend(win, party, chunk=label))
                terminal = chain.rpc.call("getrawtransaction", [txs[-1]["txid"], True])
                require(terminal["confirmations"] >= 1 and len(terminal["vin"]) == len(terminal["vout"]) == 1,
                        "exact confirmed terminal shape")
                vin, vout = terminal["vin"][0], terminal["vout"][0]
                require(vin["txid"] == release["txid"] and vin["vout"] == 0, "exact release parent")
                payout = int(Decimal(str(vout["value"])) * 100_000_000)
                dest = op_dest if valid else ch_dest
                require(payout == BOND - 3 * FEE and vout["scriptPubKey"]["hex"] == dest.hex(),
                        "exact terminal award")
                report["payout_sats"] = payout
                report["payout_recipient"] = "operator" if valid else "challenger"
                report["confirmed_terminal_parent_match"] = True
                report["transactions"] = txs
                report["total_vbytes"] = sum(t["vsize_vbytes"] for t in txs)
                report["presignatures"] = 6
                reports.append(report)
                previous_label = label
                previous_gate_sig = win["gate_sig"]
                previous_seed = seed
                shutil.rmtree(base)
                print("TRACE06F_CASE", json.dumps(report, sort_keys=True), flush=True)
            result = {"schema": "whir-trace06f/conditional-window/v1", "network": "regtest",
                      "bitcoin_core": version, "accept_delay_blocks": ACCEPT_DELAY,
                      "cases": reports, "hostile_rejections": chain.rejections,
                      "incorrect_awards_broadcast": 0, "conditional_timing_tested": True,
                      "trustless_funded_verdict_binding": False, "malicious_garbler_qualified": False,
                      "ciphertext_availability_guaranteed": False, "lazy_terminal_garbling_qualified": False,
                      "cryptographic_seeded_input_security_qualified": False,
                      "pq_qualified": False, "production_ready": False,
                      "seconds": time.perf_counter() - t0}
            out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
            print("TRACE06F_RECEIPT", json.dumps(result, sort_keys=True), flush=True)
            return result
        finally:
            chain.stop()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bitcoind", required=True)
    p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="trace06f-roles-") as d:
        run(a.bitcoind, json.loads(a.manifest.read_text()), Path(d), a.out)


if __name__ == "__main__":
    main()
