#!/usr/bin/env python3
"""V24 shared fixture, native reference and actual garbling audits."""
import hashlib
import json
import re
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
NAMES=("honest","leaf","sibling","root","invalid_pow_valid_opening","valid_pow_wrong_query")
PINS=("af374b4a5bb5a805ecaea749c61ff446986e8f10","795666a6ab0912b876aad3ef35b7f9dc187574dc")
FLAGS=("complete_verifier_garbled","malicious_garbling_qualified","label_acquisition_qualified","pq_security_qualified","production_ready")
def sha(b): return hashlib.sha256(b).hexdigest()
def bits_diff(a,b): return sum((x^y).bit_count() for x,y in zip(a,b,strict=True))
def fixtures(nets,spec):
    n=spec["leaf_bytes"]
    d=json.loads((nets/f"bound{n}-fixtures.json").read_text())
    assert d["schema"]=="pqgc01b-bound-opening-fixtures/v24" and d["leaf_bytes"]==n
    assert d["domain_hex"]==spec["domain_hex"]
    cases=d["cases"];assert len(cases)==24
    tsv=[]
    for i,c in enumerate(cases):
        assert c["name"]==NAMES[i%6]
        assert type(c["accept"]) is int and c["accept"]==int(i%6==0)
        assert type(c["proof_pow_ok"]) is bool and type(c["membership_ok"]) is bool
        assert c["accept"]==int(c["proof_pow_ok"] and c["membership_ok"])
        x=bytes.fromhex(c["input_hex"]);y=bytes.fromhex(c["output_hex"])
        assert len(x)*8==spec["input_bits"] and len(y)==81 and y[-1]<=1
        assert x[:32].hex()==spec["initial_cv_hex"] and y[0]&1==c["accept"]
        # Output starts with acceptance; challenge word 4 begins at bit 385.
        assert c["query"]==8|((y[48]>>1)&7)
        if c["name"]=="invalid_pow_valid_opening":assert not c["proof_pow_ok"] and c["membership_ok"]
        if c["name"]=="valid_pow_wrong_query":assert c["proof_pow_ok"] and not c["membership_ok"]
        tsv.append("\t".join(str(v) for v in [c["name"],c["accept"],int(c["proof_pow_ok"]),int(c["membership_ok"]),c["query"],c["input_hex"],c["output_hex"]]))
    for i in range(0,24,6):
        honest=bytes.fromhex(cases[i]["input_hex"])
        for j,offset in [(1,72),(2,72+n),(3,32)]:
            mutated=bytes.fromhex(cases[i+j]["input_hex"])
            assert bits_diff(honest,mutated)==1
            end={1:72+n,2:72+n+128,3:64}[j]
            assert honest[:offset]==mutated[:offset] and honest[end:]==mutated[end:]
        for j in (4,5):
            mutated=bytes.fromhex(cases[i+j]["input_hex"])
            assert mutated[:64]==honest[:64] and mutated[64:72]!=honest[64:72]
        assert bytes.fromhex(cases[i+5]["input_hex"])[72:]==honest[72:]
        assert cases[i+5]["query"]!=cases[i]["query"]
    raw=(nets/f"bound{n}-fixtures.tsv").read_bytes()
    assert raw==("\n".join(tsv)+"\n").encode()
    return cases,sha(raw)
def main():
    assert len(sys.argv)==4
    mode=sys.argv[1];root,nets=map(Path,sys.argv[2:])
    spec=json.loads((HERE/"bound_opening_v24_receipt.json").read_text())
    assert spec==json.loads((nets/"construction.json").read_text())
    assert [a["leaf_bytes"] for a in spec["arms"]]==[256,736]
    groups=[(a,*fixtures(nets,a)) for a in spec["arms"]]
    if mode=="native":
        assert (root/"native.exit").read_text().strip()=="0"
        pow_accept=sum(c["proof_pow_ok"] for _,g,_ in groups for c in g)
        marker=f"PQGC_BOUND_NATIVE cases=48 challenge_words={4*pow_accept} continuation_checks={pow_accept} rejected_pow={48-pow_accept}"
        assert (root/"native.log").read_text().splitlines().count(marker)==1
        print(json.dumps({"schema":"pqgc01b-bound-native-audit/v24","cases":48,"challenge_words":4*pow_accept,"continuation_checks":pow_accept,"rejected_pow":48-pow_accept,"fixtures_sha256":{str(a["leaf_bytes"]):h for a,_,h in groups},"native_reference_passed":True},indent=2))
        return
    assert mode=="garbling"
    hashes=set();reports={}
    for a,cases,fixture_sha in groups:
        arm=f'bound{a["leaf_bytes"]}';d=root/arm
        assert (d/"run.exit").read_text().strip()=="0"
        r=json.loads((d/f"{arm}.json").read_text())
        log=[json.loads(l[len("PQGC_BOUND_GARBLE_SUMMARY "):]) for l in (d/"run.log").read_text().splitlines() if l.startswith("PQGC_BOUND_GARBLE_SUMMARY ")]
        assert log==[r]
        assert r["schema"]=="pqgc01b-bound-garbling/v24" and r["arm"]==arm
        assert (r["gsv_rev"],r["trace05b_rev"])==PINS and r["label_bytes"]==16 and r["gate_hasher"]=="AES-CCR"
        assert all(r[k]==a[k] for k in ("leaf_bytes","path_depth","input_bits","output_bits","gates"))
        assert r["nonfree_gates"]==a["and_gates"] and r["ciphertext_bytes"]==a["ciphertext_bytes_16"]==16*r["nonfree_gates"]
        assert r["fixture_sha256"]==fixture_sha and r["netlist_sha256"]==sha((nets/f"{arm}.pqgctb").read_bytes())
        assert r["trials"]==len(r["rows"])==24 and r["parser_negative_cases"]==6 and r["peak_process_rss_bytes"]>0
        assert all(r[k] is False for k in FLAGS)
        for i,(t,c) in enumerate(zip(r["rows"],cases,strict=True)):
            assert t["trial"]==i and t["mutation"]==c["name"] and t["accept"] is bool(c["accept"])
            assert t["pow_ok"] is c["proof_pow_ok"] and t["membership_ok"] is c["membership_ok"] and t["query"]==c["query"]
            assert t["input_sha256"]==sha(bytes.fromhex(c["input_hex"])) and t["expected_output_sha256"]==sha(bytes.fromhex(c["output_hex"]))
            assert t["ciphertext_records"]==r["nonfree_gates"] and t["ciphertext_bytes"]==r["ciphertext_bytes"]
            assert t["authenticated_input_wires"]==r["input_bits"] and t["authenticated_output_wires"]==641
            assert t["cross_session_input_rejected"] is (i>0)
            assert t["seed_replay_and_three_ct_mutations_checked"] is (i==0)
            assert all(t[k] is True for k in ("wrong_bit_rejected","wrong_label_rejected","wrong_index_rejected","wrong_output_commitment_rejected"))
            for k in ("ciphertext_sha256","ciphertext_blake3","ciphertext_merkle_root"):assert re.fullmatch(r"[0-9a-f]{64}",t[k])
            assert t["ciphertext_sha256"] not in hashes;hashes.add(t["ciphertext_sha256"])
        assert sum(t["accept"] for t in r["rows"])==r["honest_accepts"]==4
        assert sum(not t["accept"] for t in r["rows"])==r["mutated_rejects"]==20
        for k in ("garble_ns","evaluate_ns","trace_evaluate_ns"):
            times=sorted(t[k] for t in r["rows"]);assert times[0]>0 and r["median_"+k]==(times[11]+times[12])//2
        reports[arm]={k:r[k] for k in ("input_bits","output_bits","gates","nonfree_gates","ciphertext_bytes","median_garble_ns","median_evaluate_ns","median_trace_evaluate_ns","peak_process_rss_bytes")}
    assert len(hashes)==48
    print(json.dumps({"schema":"pqgc01b-bound-garbling-comparison/v24","trials":48,"honest_accepts":8,"mutated_rejects":40,"isolated_pow_rejects":8,"valid_pow_wrong_query_rejects":8,"authenticated_output_bits":48*641,"file_log_parity":True,"arms":reports,"scope":"Synthetic depth-four single-root framed transcript fragment using observed leaf sizes and PoW compression shape; prior CV and expected root require enclosing statement binding. Not Flock's full capped multiproof or complete verifier."},indent=2))
if __name__=="__main__": main()
