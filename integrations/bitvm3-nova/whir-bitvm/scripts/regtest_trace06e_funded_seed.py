#!/usr/bin/env python3
"""Pre-funded real instance/seed release with separate public evaluator.

Private research regtest only. The fixed graph authorizes hashes, not
cryptographic truth. Explicitly demonstrate the garbler-known accept-label
counterexample on a false claim using testmempoolaccept, never broadcast.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from regtest_whir_dispute import (
    OP_SHA256, OP_EQUALVERIFY, OP_DROP, OP_CHECKSIG, OP_CHECKSEQUENCEVERIFY,
    derive_nums_internal_key, push_data, push_small_int, sha256,
)
from regtest_trace05a_bounded_graph import (
    OP_CHECKSIGVERIFY, build_p2tr_from_leaves, prepare_signed_bond_tx, bip340_verify,
)
from regtest_trace06b_funded_duty import (
    Chain, BOND, FEE, CSV_DUTY, CSV_UNCHALLENGED,
    canonical, edge, key, new_sig, pub, require, spend,
)

MAX_CT = 300 * 1024 * 1024
TEST_CMD = ["cargo", "test", "--release", "--locked", "-j4",
            "--test", "trace06e_funded_seed_roles", "--", "--nocapture", "--test-threads=1"]
BASE = Path(__file__).resolve().parents[1]


def hash_file(path, max_bytes):
    h = hashlib.sha256()
    n = 0
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            n += len(block)
            require(n <= max_bytes, "bounded file")
            h.update(block)
    return h.hexdigest(), n


def role(mode, start, public, **extra):
    env = {k: v for k,v in os.environ.items() if not k.startswith("TRACE06E_")}
    env.update(TRACE06E_ROLE=mode, TRACE06E_START=str(start), TRACE06E_PUBLIC_DIR=str(public))
    env.update({k: str(v) for k,v in extra.items()})
    subprocess.run(TEST_CMD, cwd=BASE, env=env, check=True)


def prepare(start, base, row):
    public, private = base / "public", base / "private"
    base.mkdir()
    role("prepare", start, public, TRACE06E_PRIVATE_DIR=private)
    private.chmod(0o700)
    raw = (public / "offer.json").read_bytes()
    require(len(raw) <= 16384, "bounded offer")
    o = json.loads(raw)
    require(o["schema"] == "whir-trace06e/prefunded-instance/v1", "offer schema")
    for k in ("case_id","program_id","code_root","descriptor_id","operator_prev_hash",
              "operator_next_hash","operator_window_root"):
        require(o[k] == row[k], f"independent reference {k}")
    require(o["input_sha256"] == row["operator_witness_sha256"], "pinned packed input")
    require(o["bit_len"] == row["operator_witness_bit_length"] == 175648, "pinned bit length")
    require(hash_file(public/"input.bin",21956) == (o["input_sha256"],21956), "public input")
    require(hash_file(public/"ciphertext.bin",MAX_CT) == (o["ciphertext_sha256"],o["ciphertext_bytes"]), "pre-funding ciphertext bytes")
    require(o["ciphertext_count"]*16 == o["ciphertext_bytes"], "ciphertext size")
    require(o["output_commit_true"] != o["output_commit_false"], "distinct output commitments")
    seed = (private/"release.bin").read_bytes()
    require(len(seed)==32 and sha256(seed).hex()==o["seed_sha256"],"release seed")
    # Read fixture canaries into the controller only for the negative audit.
    accept = (private/"accept-canary.bin").read_bytes()
    reject = (private/"reject-canary.bin").read_bytes()
    require(len(accept)==len(reject)==16,"canary length")
    require(sha256(accept).hex()==o["output_commit_true"] and sha256(reject).hex()==o["output_commit_false"],"private canary commitments")
    shutil.rmtree(private)
    require(not private.exists(),"private role files removed before public evaluation")
    return public,o,sha256(raw),seed,accept,reject


def graph(chain, row, offer, offer_digest, op, ch, gate, change, op_dest, ch_dest):
    nonce = secrets.token_bytes(32)
    # Independently pinned offer bytes are committed by the pre-funded graph.
    # The scope digest is included in the scripts and funding anchor. The
    # actual output hashes are enforced by the terminal Taproot leaves.
    scope = sha256(b"WHIR-TRACE06E/scope/v1"+nonce+offer_digest+
                   bytes.fromhex(row["descriptor_id"])+bytes.fromhex(row["operator_window_root"]))
    sig=new_sig(scope,op)
    require(bip340_verify(scope,pub(op),sig),"scope assertion")
    prefix=push_data(scope)+OP_DROP
    pg=push_data(pub(gate))+OP_CHECKSIGVERIFY
    po=push_data(pub(op))+OP_CHECKSIG
    pc=push_data(pub(ch))+OP_CHECKSIG
    internal=derive_nums_internal_key(b"WHIR-TRACE06E-NUMS")
    def hashlock(h):
        return OP_SHA256+push_data(bytes.fromhex(h))+OP_EQUALVERIFY
    terminal=build_p2tr_from_leaves(internal,[
        ("accept",prefix+hashlock(offer["output_commit_true"])+pg+po),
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
    accept=edge(release["txid_le"],BOND-2*FEE,terminal,"accept",[(BOND-3*FEE,op_dest)],0xfffffffe,gate)
    reject=edge(release["txid_le"],BOND-2*FEE,terminal,"reject",[(BOND-3*FEE,ch_dest)],0xfffffffe,gate)
    return {"fund_hex":signed,"fund_txid":txid[::-1].hex(),"scope":scope.hex(),
            "activation":activation,"unchallenged":unchallenged,"release":release,"timeout":timeout,
            "accept":accept,"reject":reject}


def recover_seed(chain,txid,g,offer):
    tx=chain.rpc.call("getrawtransaction",[txid,True])
    require(tx["confirmations"]>=1 and len(tx["vin"])==1,"confirmed seed release")
    vin=tx["vin"][0]
    require(vin["txid"]==g["activation"]["txid_le"][::-1].hex() and vin["vout"]==0,"exact release outpoint")
    wit=[bytes.fromhex(x) for x in vin["txinwitness"]]
    require(len(wit)==5 and len(wit[2])==32,"exact release witness")
    require(wit[-2]==g["release"]["leaf"]["script"] and wit[-1]==g["release"]["leaf"]["control_block"],"committed release script")
    seed=wit[2]
    require(sha256(seed).hex()==offer["seed_sha256"],"confirmed seed opening")
    return seed


def run(binary,manifest,work,out):
    rows={r["case_id"]:r for r in manifest["windows"]}
    require(len(rows)==8,"prior manifest")
    start_time=time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="trace06e-chain-") as chain_dir:
        chain=Chain(binary,Path(chain_dir))
        try:
            version=chain.rpc.call("getnetworkinfo")["subversion"]
            require("31.1" in version,"Core 31.1")
            op,ch=key(),key()
            change,op_dest,ch_dest=chain.dest("change"),chain.dest("operator"),chain.dest("challenger")
            reports=[]
            previous_seed=None
            previous_label=None
            for start in (0,32):
                row=rows[f"shard0_cpu-{start}"]
                base=work/f"case-{start}"
                public,o,digest,seed,a,b=prepare(start,base,row)
                g=graph(chain,row,o,digest,op,ch,key(),change,op_dest,ch_dest)
                txs=[chain.fund(g),chain.accept(spend(g["activation"],ch),"activate")]
                chain.reject(f"{start}:early_timeout",spend(g["timeout"],ch))
                wrong=bytes([seed[0]^1])+seed[1:]
                chain.reject(f"{start}:wrong_seed",spend(g["release"],op,chunk=wrong))
                chain.reject(f"{start}:wrong_release_signer",spend(g["release"],ch,chunk=seed))
                if previous_seed is not None:
                    chain.reject(f"{start}:cross_instance_seed",spend(g["release"],op,chunk=previous_seed))
                raw=spend(g["release"],op,chunk=seed)
                txs.append(chain.accept(raw,"seed_release"))
                seed_txid=txs[-1]["txid"]
                reorg=False
                if start==0:
                    chain.restart()
                    require(recover_seed(chain,seed_txid,g,o)==seed,"seed after restart")
                    original=txs[-1]["blockhash"]
                    chain.rpc.call("invalidateblock",[original])
                    if seed_txid not in chain.rpc.call("getrawmempool"):
                        chain.rpc.call("sendrawtransaction",[raw.hex()])
                    address=chain.wallet.call("getnewaddress",["reorg-replacement","bech32m"])
                    replacement=chain.wallet.call("generatetoaddress",[1,address])[0]
                    require(replacement!=original,"distinct replacement")
                    require(chain.rpc.call("getrawtransaction",[seed_txid,True])["blockhash"]==replacement,"exact reconfirmation")
                    reorg=True
                recovered=recover_seed(chain,seed_txid,g,o)
                require(recovered==seed,"confirmed exact seed")
                release_file=base/"confirmed-release.bin"
                release_file.write_bytes(recovered)
                label_file=base/"evaluated-label.bin"
                receipt_file=base/"evaluation.json"
                role("evaluate",start,public,TRACE06E_EXPECTED_OFFER_SHA=digest.hex(),
                    TRACE06E_CONFIRMED_SEED=release_file,TRACE06E_EVAL_LABEL=label_file,
                    TRACE06E_EVAL_RECEIPT=receipt_file)
                receipt=json.loads(receipt_file.read_text())
                label=label_file.read_bytes()
                require(len(label)==16,"evaluated label")
                valid=row["reference_verdict_valid"]
                require(receipt["verdict_valid"]==valid and receipt["actual_output_commitment_match"],"public evaluator")
                require(receipt["offer_sha256"]==digest.hex(),"funded offer pin")
                require(label==(a if valid else b),"real derived label")
                win=g["accept"] if valid else g["reject"]
                lose=g["reject"] if valid else g["accept"]
                party=op if valid else ch
                other=ch if valid else op
                chain.reject(f"{start}:derived_label_wrong_branch",spend(lose,other,chunk=label))
                chain.reject(f"{start}:wrong_recipient_signature",spend(win,other,chunk=label))
                chain.reject(f"{start}:changed_payout",spend(win,party,chunk=label,
                    outputs=[(BOND-3*FEE,ch_dest if valid else op_dest)]))
                if previous_label is not None:
                    chain.reject(f"{start}:cross_instance_label",spend(win,party,chunk=previous_label))
                # Explicit negative result: the party possessing the unused
                # label can exercise that hashlock. In the invalid case the
                # operator is the garbler and already knows the accept label.
                # Only check mempool admissibility on private regtest.
                counter=chain.allowed(spend(lose,other,chunk=b if valid else a))
                require(counter["allowed"],"garbler-known alternate label counterexample")
                txs.append(chain.accept(spend(win,party,chunk=label),"derived_accept" if valid else "derived_reject"))
                chain.reject(f"{start}:replay_spent_terminal",spend(win,party,chunk=label))
                previous_seed=seed
                previous_label=label
                record={"case_id":row["case_id"],"scope":g["scope"],
                    "offer_sha256":digest.hex(),"ciphertext_sha256":o["ciphertext_sha256"],
                    "ciphertext_bytes":o["ciphertext_bytes"],"seed_bytes":32,
                    "evaluation":receipt,"restart_reorg_recovered":reorg,
                    "alternate_label_wrong_award_mempool_allowed":True,
                    "operator_garbler_false_reclaim_counterexample":not valid,
                    "transactions":txs,"presignatures":6,
                    "total_vbytes":sum(t["vsize_vbytes"] for t in txs)}
                reports.append(record)
                print("TRACE06E_CASE",json.dumps(record,sort_keys=True),flush=True)
                # Do not retain raw ciphertext or seed/label files in receipts.
                shutil.rmtree(base)
            # Fresh instance dedicated to the withholding arm. No cross-session
            # garbling reuse and no evaluation before the release duty.
            row=rows["shard0_cpu-32"]
            base=work/"withholding"
            _,o,digest,seed,_,_=prepare(32,base,row)
            g=graph(chain,row,o,digest,op,ch,key(),change,op_dest,ch_dest)
            txs=[chain.fund(g),chain.accept(spend(g["activation"],ch),"activate")]
            timed=spend(g["timeout"],ch)
            chain.reject("withholding:early_timeout",timed)
            chain.mine(CSV_DUTY)
            require(chain.allowed(spend(g["release"],op,chunk=seed))["allowed"],"late release race")
            txs.append(chain.accept(timed,"seed_withholding_duty"))
            chain.reject("withholding:release_after_spent",spend(g["release"],op,chunk=seed))
            shutil.rmtree(base)
            result={"schema":"whir-trace06e/funded-seed-pilot/v1","bitcoin_core":version,
                "network":"regtest","cases":reports,"withholding":{"award":"delivery_duty_only",
                    "late_release_race":True,"transactions":txs,"total_vbytes":sum(t["vsize_vbytes"] for t in txs)},
                "hostile_rejections":chain.rejections,
                "operator_false_reclaim_counterexamples":1,
                "scope":"two real pre-funded fixed-input instances; full public ciphertext prepositioned and verified; separate same-UID evaluator with private files removed; third fresh withholding control; garbler-known labels allow incorrect awards",
                "bounded_seed_publication_tested":True,"bounded_separate_evaluation_tested":True,
                "cryptographic_seeded_input_security_qualified":False,
                "label_acquisition_qualified":False,"statistical_garbling_qualified":False,
                "trustless_funded_verdict_binding":False,"lazy_terminal_garbling_qualified":False,
                "production_ready":False,"seconds":time.perf_counter()-start_time}
            out.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
            print("TRACE06E_RECEIPT",json.dumps(result,sort_keys=True),flush=True)
            return result
        finally:
            chain.stop()


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--bitcoind",required=True)
    p.add_argument("--manifest",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    # Work data stays outside the artifact directory. Even on failure it is
    # removed by the context manager; artifact includes only public logs and
    # receipts, never private canaries, released seeds or ciphertext blobs.
    with tempfile.TemporaryDirectory(prefix="trace06e-roles-") as d:
        run(a.bitcoind,json.loads(a.manifest.read_text()),Path(d),a.out)


if __name__=="__main__":
    main()
