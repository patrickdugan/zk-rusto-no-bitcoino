#!/usr/bin/env python3
"""TRACE06C: fixed-payout publication duty for a complete public-fixture input.

This is a separate delivery bond, not an invalid-transition penalty. The
pre-funding setup knows the committed input bytes. No labels or garbling
seeds are generated. Core's confirmed witness is independently recovered.
"""
from __future__ import annotations
import argparse
import json
import secrets
import tempfile
import time
from pathlib import Path

from regtest_whir_dispute import (
    OP_CHECKSIG, OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_EQUALVERIFY, OP_SHA256,
    derive_nums_internal_key, push_data, push_small_int, sha256,
)
from regtest_trace05a_bounded_graph import (
    OP_CHECKSIGVERIFY, build_p2tr_from_leaves, prepare_signed_bond_tx,
    bip340_verify,
)
from regtest_trace06b_funded_duty import (
    Chain, BOND, FEE, CSV_DUTY, CSV_UNCHALLENGED,
    canonical, check_manifest, edge, key, new_sig, pub, require, spend,
)

INPUT_BYTES = 21956
DELIVERY_FEE = 15000


def pieces_of(raw, width):
    require(len(raw) == INPUT_BYTES and width in (64, 80, 81), "bounded input or chunk size")
    return [raw[i:i+width] for i in range(0, len(raw), width)]


def create_publication_graph(chain, row, raw, width, op, ch, gate, change, op_dest, ch_dest):
    pieces = pieces_of(raw, width)
    require(sha256(raw).hex() == row["operator_witness_sha256"], "whole witness digest")
    claim = {k: v for k,v in row.items()
             if k not in ("reference_verdict_valid", "reference_next_hash", "delivery_chunk_hex")}
    claim["delivery_format"] = "ordered-per-item-sha256/v1"
    claim["piece_bytes"] = width
    claim["piece_count"] = len(pieces)
    claim["ordered_piece_hashes"] = [sha256(p).hex() for p in pieces]
    nonce = secrets.token_bytes(32)
    scope = sha256(b"WHIR-TRACE06C/publication/v1" + nonce + canonical(claim))
    assertion_sig = new_sig(scope, op)
    require(bip340_verify(scope, pub(op), assertion_sig), "operator scope signature")
    prefix = push_data(scope) + OP_DROP
    pg = push_data(pub(gate)) + OP_CHECKSIGVERIFY
    po = push_data(pub(op)) + OP_CHECKSIG
    pc = push_data(pub(ch)) + OP_CHECKSIG
    internal = derive_nums_internal_key(b"WHIR-TRACE06C-NUMS")
    checks = b"".join(OP_SHA256 + push_data(sha256(p)) + OP_EQUALVERIFY for p in pieces)
    duty = build_p2tr_from_leaves(internal, [
        ("publish", prefix + checks + pg + po),
        ("timeout", prefix + push_small_int(CSV_DUTY) + OP_CHECKSEQUENCEVERIFY + OP_DROP + pg + pc),
    ])
    bond = build_p2tr_from_leaves(internal, [
        ("activate", prefix + pg + pc),
        ("unchallenged", prefix + push_small_int(CSV_UNCHALLENGED) + OP_CHECKSEQUENCEVERIFY + OP_DROP + pg + po),
    ])
    signed, txid, _ = prepare_signed_bond_tx(chain.wallet, change, bond["script_pubkey"],
        BOND, nonce, bytes.fromhex(row["program_id"]), scope, FEE)
    activation = edge(txid, BOND, bond, "activate", [(BOND-FEE,duty["script_pubkey"])], 0xfffffffe, gate)
    unchallenged = edge(txid,BOND,bond,"unchallenged",[(BOND-FEE,op_dest)],CSV_UNCHALLENGED,gate)
    publication = edge(activation["txid_le"],BOND-FEE,duty,"publish",
        [(BOND-FEE-DELIVERY_FEE,op_dest)],0xfffffffe,gate)
    timeout = edge(activation["txid_le"],BOND-FEE,duty,"timeout",
        [(BOND-2*FEE,ch_dest)],CSV_DUTY,gate)
    return {"fund_hex":signed,"fund_txid":txid[::-1].hex(),"scope":scope.hex(),
            "activation":activation,"unchallenged":unchallenged,"publication":publication,
            "timeout":timeout,"pieces":pieces,"ordered_piece_hashes":claim["ordered_piece_hashes"]}


def recover_confirmed(chain, txid, g, row, width):
    tx=chain.rpc.call("getrawtransaction",[txid,True])
    require(tx["confirmations"] >= 1 and len(tx["vin"]) == 1, "confirmed publication")
    vin=tx["vin"][0]
    require(vin["txid"]==g["activation"]["txid_le"][::-1].hex() and vin["vout"]==0, "exact duty outpoint")
    witness=[bytes.fromhex(x) for x in vin["txinwitness"]]
    count=len(g["ordered_piece_hashes"])
    require(len(witness)==count+4, "exact witness item count")
    leaf=g["publication"]["leaf"]
    require(witness[-2]==leaf["script"] and witness[-1]==leaf["control_block"], "exact committed script path")
    require(len(witness[0])==len(witness[1])==64, "fixed signatures")
    # The script consumes chunks from stack top to bottom.
    actual=list(reversed(witness[2:-2]))
    require([sha256(p).hex() for p in actual]==g["ordered_piece_hashes"], "ordered piece authentication")
    require(all(len(p)==width for p in actual[:-1]) and 0<len(actual[-1])<=width, "canonical chunk sizes")
    recovered=b"".join(actual)
    require(len(recovered)==INPUT_BYTES, "exact whole input length")
    require(sha256(recovered).hex()==row["operator_witness_sha256"], "full input digest")
    return recovered, tx, len(leaf["script"]), len(leaf["control_block"])


def run(binary, manifest, packed, recovered_dir):
    rows=check_manifest(manifest)
    recovered_dir.mkdir(parents=True,exist_ok=False)
    started=time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="trace06c-regtest-") as d:
        chain=Chain(binary,Path(d))
        try:
            version=chain.rpc.call("getnetworkinfo")["subversion"]
            require("31.1" in version,"stock Core 31.1")
            op,ch=key(),key()
            change,op_dest,ch_dest=chain.dest("change"),chain.dest("operator"),chain.dest("challenger")
            result=[]; previous={}
            for row in rows:
                raw=(packed/(row["case_id"]+".bin")).read_bytes()
                require(len(raw)==INPUT_BYTES and sha256(raw).hex()==row["operator_witness_sha256"],"pinned packed input")
                for width in (64,80):
                    tag=f'{row["case_id"]}-{width}'
                    gate=key()
                    g=create_publication_graph(chain,row,raw,width,op,ch,gate,change,op_dest,ch_dest)
                    gate=None # fixture assumption, no proof of physical erasure
                    pieces=g["pieces"]
                    txs=[chain.fund(g),chain.accept(spend(g["activation"],ch),"activate")]
                    e=g["publication"]
                    chain.reject(tag+":early_timeout",spend(g["timeout"],ch))
                    altered=pieces.copy(); altered[0]=bytes([altered[0][0]^1])+altered[0][1:]
                    chain.reject(tag+":wrong_piece",spend(e,op,pieces=altered))
                    altered=pieces.copy(); altered[-1]=altered[-1]+b"\x00"
                    chain.reject(tag+":padded_final_piece",spend(e,op,pieces=altered))
                    chain.reject(tag+":missing_piece",spend(e,op,pieces=pieces[:-1]))
                    chain.reject(tag+":extra_piece",spend(e,op,pieces=pieces+[b"x"]))
                    j=next(i for i,p in enumerate(pieces[1:],1) if p!=pieces[0])
                    swapped=pieces.copy();swapped[0],swapped[j]=swapped[j],swapped[0]
                    chain.reject(tag+":reordered_pieces",spend(e,op,pieces=swapped))
                    chain.reject(tag+":wrong_signer",spend(e,ch,pieces=pieces))
                    chain.reject(tag+":changed_payout",spend(e,op,pieces=pieces,
                        outputs=[(BOND-FEE-DELIVERY_FEE,ch_dest)]))
                    if width in previous:
                        chain.reject(tag+":cross_session_gate_signature",spend(e,op,pieces=pieces,
                            gate_sig=previous[width]["gate_sig"]))
                        if previous[width]["pieces"]!=pieces:
                            chain.reject(tag+":cross_session_input",spend(e,op,pieces=previous[width]["pieces"]))
                    previous[width]={"gate_sig":e["gate_sig"],"pieces":pieces}
                    publication=spend(e,op,pieces=pieces)
                    txs.append(chain.accept(publication,"full_publication",DELIVERY_FEE))
                    txid=txs[-1]["txid"]
                    reorg=False
                    if len(result)==0:
                        chain.restart()
                        recover_confirmed(chain,txid,g,row,width)
                        original=txs[-1]["blockhash"]
                        chain.rpc.call("invalidateblock",[original])
                        if txid not in chain.rpc.call("getrawmempool"):
                            chain.rpc.call("sendrawtransaction",[publication.hex()])
                        addr=chain.wallet.call("getnewaddress",["fresh-reorg-miner","bech32m"])
                        replacement=chain.wallet.call("generatetoaddress",[1,addr])[0]
                        require(replacement!=original,"distinct replacement block")
                        require(chain.rpc.call("getrawtransaction",[txid,True])["blockhash"]==replacement,"reconfirmed exact publication")
                        reorg=True
                    actual,tx,script_bytes,control_bytes=recover_confirmed(chain,txid,g,row,width)
                    (recovered_dir/(tag+".bin")).write_bytes(actual)
                    record={"case_id":row["case_id"],"piece_bytes":width,
                        "reference_valid":row["reference_verdict_valid"],
                        "scope":g["scope"],"piece_count":len(pieces),"final_piece_bytes":len(pieces[-1]),
                        "published_bytes":len(actual),"recovered_sha256":sha256(actual).hex(),
                        "confirmed_txid":txid,"confirmed_blockhash":tx["blockhash"],
                        "delivery_vbytes":tx["vsize"],"delivery_weight":tx["weight"],
                        "delivery_script_bytes":script_bytes,"control_block_bytes":control_bytes,
                        "total_vbytes":sum(t["vsize_vbytes"] for t in txs),
                        "presignatures":4,"restart_reorg_recovered":reorg,
                        "award":"publication_duty_satisfied_only","transactions":txs}
                    result.append(record)
                    print("TRACE06C_CASE",json.dumps(record,sort_keys=True),flush=True)
            require(len(result)==16,"complete matched matrix")
            # Exact same valid publication graph with chunks above the standard
            # stack-item size. This is a mempool policy experiment, not a
            # consensus invalidity assertion.
            row=rows[0];raw=(packed/(row["case_id"]+".bin")).read_bytes()
            g=create_publication_graph(chain,row,raw,81,op,ch,key(),change,op_dest,ch_dest)
            chain.fund(g);chain.accept(spend(g["activation"],ch),"activate_81_control")
            policy=chain.allowed(spend(g["publication"],op,pieces=g["pieces"]))
            require(not policy["allowed"] and "bad-witness-nonstandard" in policy.get("reject-reason",""),
                    f"81-byte policy control: {policy}")
            chain.mine(CSV_DUTY)
            rejected_control_timeout=chain.accept(spend(g["timeout"],ch),"policy_control_timeout")
            # An actual standard-size committed input withheld after activation:
            # no release or attester; the timeout is a distinct delivery award.
            timeouts=[]
            for row in rows[:2]:
                raw=(packed/(row["case_id"]+".bin")).read_bytes()
                g=create_publication_graph(chain,row,raw,80,op,ch,key(),change,op_dest,ch_dest)
                txs=[chain.fund(g),chain.accept(spend(g["activation"],ch),"activate")]
                timed=spend(g["timeout"],ch)
                chain.reject(row["case_id"]+":withholding_before_maturity",timed)
                chain.mine(CSV_DUTY)
                require(chain.allowed(spend(g["publication"],op,pieces=g["pieces"]))["allowed"],"CSV late-publication race")
                txs.append(chain.accept(timed,"publication_withholding"))
                timeouts.append({"case_id":row["case_id"],"reference_valid":row["reference_verdict_valid"],
                    "award":"withholding_duty_only","late_publication_race":True,
                    "total_vbytes":sum(t["vsize_vbytes"] for t in txs),"transactions":txs})
            return {"schema":"whir-trace06c/full-witness-regtest/v1","bitcoin_core":version,
                "network":"regtest","publications":result,"withholding_cases":timeouts,
                "hostile_rejections":chain.rejections,"above_policy_control":{"piece_bytes":81,
                    "reject_reason":policy["reject-reason"],"timeout":rejected_control_timeout},
                "scope":"complete packed public research-fixture witness publication; setup knows exact data, per-piece hash commitments and fixed payout presignatures, no labels or validity award",
                "bounded_full_witness_publication_tested":True,"general_full_witness_delivery_qualified":False,
                "label_acquisition_qualified":False,"trustless_funded_verdict_binding":False,
                "statistical_garbling_qualified":False,"production_ready":False,
                "seconds":time.perf_counter()-started}
        finally:
            chain.stop()


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--bitcoind",required=True)
    p.add_argument("--manifest",type=Path,required=True)
    p.add_argument("--packed",type=Path,required=True)
    p.add_argument("--recovered",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    result=run(a.bitcoind,json.loads(a.manifest.read_text()),a.packed,a.recovered)
    a.out.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print("TRACE06C_REGTEST",json.dumps({"publications":len(result["publications"]),
        "withholding_awards":len(result["withholding_cases"]),
        "hostile_rejections":len(result["hostile_rejections"]),
        "by_piece_bytes":{str(w):[r["delivery_vbytes"] for r in result["publications"] if r["piece_bytes"]==w] for w in (64,80)},
        "seconds":result["seconds"]},sort_keys=True),flush=True)


if __name__=="__main__":
    main()
