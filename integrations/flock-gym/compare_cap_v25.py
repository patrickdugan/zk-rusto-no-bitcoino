#!/usr/bin/env python3
"""Audit actual cap geometry and separate endpoint-network garbling."""
import hashlib
import json
import re
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
NAMES=("honest","endpoint","cap","dynamic_cap_bit","path_bit_only","unused_word_bit")
PINS=("af374b4a5bb5a805ecaea749c61ff446986e8f10","795666a6ab0912b876aad3ef35b7f9dc187574dc")
FLAGS=("complete_verifier_garbled","malicious_garbling_qualified","label_acquisition_qualified","pq_security_qualified","production_ready")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def registered():
    r=json.loads((HERE/"cap_endpoints_v25_receipt.json").read_text())
    assert r["schema"]=="pqgc01b-cap-endpoints/v25"
    assert len(r["rows"])==6
    assert r["totals"]["slim"]["explicit_cap_path_overhead_bytes_16"]==6828016
    assert r["totals"]["fast"]["explicit_cap_path_overhead_bytes_16"]==9183216
    return r
def native(root):
    r=registered()
    old=json.loads((HERE/"native_v23_hash_receipt.json").read_text())
    assert old["head"]=="4c0bcba82e99dae9187fe38b809242b0d047553d"
    assert old["conclusion"]==old["file_log_audit"]=="success"
    assert (root/"hash-profile.exit").read_text().strip()=="0"
    lines=(root/"hash-profile.log").read_text().splitlines()
    rows=[json.loads(x[len("PQGC_PROFILE "):]) for x in lines if x.startswith("PQGC_PROFILE ")]
    def key(x):return x["profile"],x["transcript"],x["arithmetic"]
    by={key(x):x for x in rows};prev={key(x):x for x in old["rows"]}
    prior={key(x):x for x in old["comparison"]["rows"]}
    assert len(rows)==len(by)==len(prev)==len(prior)==12 and set(by)==set(prev)==set(prior)
    out=[]
    for k,x in by.items():
        p,t,a=k
        assert x["schema"]=="pqgc01b-native-cap-shapes/v25"
        assert x==json.loads((root/("-".join(k)+".json")).read_text())
        for field,value in prev[k].items():
            if field!="schema" and not field.endswith(("_us","_ms")):
                assert x[field]==value,(k,field)
        specs=[z for z in r["rows"] if z["profile"]==p]
        levels=x["cap_levels"];assert len(levels)==len(specs)==3
        details=[];leaf_hist={}
        for actual,s in zip(levels,specs,strict=True):
            for field in ("d","q","cap_depth","cap_nodes","summand_depths","leaf_bytes","path_siblings"):
                assert actual[field]==s[field],(k,s["level"],field,actual[field],s[field])
            q=s["q"];cap=s["cap_nodes"];path=s["path_depth"]
            u=actual["unique_leaves"];nodes=actual["unique_parent_nodes_by_height"]
            assert type(u) is int and cap<=u<=q
            assert len(nodes)==path and all(type(v) is int and cap<=v<=u for v in nodes)
            assert all(a>=b for a,b in zip([u]+nodes,nodes))
            assert actual["used_cap_nodes"]==cap and nodes[-1]==cap
            leaf_hist[s["leaf_bytes"]]=leaf_hist.get(s["leaf_bytes"],0)+q
            details.append({"level":s["level"],**actual,"repeated_leaf_positions":q-u,
                "repeated_parent_positions":q*path-sum(nodes),
                "gross_repeated_compression_count":(q-u)*((s["leaf_bytes"]+63)//64)+q*path-sum(nodes)})
        assert sum(z["q"] for z in levels)==x["merkle_leaf_calls"]
        assert sum(z["path_siblings"] for z in levels)==x["merkle_pair_calls"]
        assert [{"len":n,"count":c} for n,c in sorted(leaf_hist.items())]==x["leaf_shapes"]
        total=r["totals"][p]
        assert total["queries"]==x["merkle_leaf_calls"] and total["path_siblings"]==x["merkle_pair_calls"]
        earlier=prior[k]["conditional_deterministic_inverse_proxy_bytes"]
        extra=total["explicit_cap_path_overhead_bytes_16"]
        out.append({"profile":p,"transcript":t,"arithmetic":a,"levels":details,
            "gross_repeated_compression_count":sum(z["gross_repeated_compression_count"] for z in details),
            "explicit_cap_path_overhead_bytes_16":extra,
            "prior_conditional_deterministic_inverse_proxy_bytes":earlier,
            "conditional_proxy_plus_explicit_cap_path_bytes":earlier+extra})
    for p in ("fast","slim"):
        for t in ("tree","chain"):
            g=[z for z in out if z["profile"]==p and z["transcript"]==t]
            assert len(g)==3 and all(z["levels"]==g[0]["levels"] for z in g)
    print(json.dumps({"schema":"pqgc01b-native-cap-comparison/v25","matched_proof_arms":12,
        "exact_v23_replay":True,"file_log_parity":True,"actual_geometry_matched":True,"rows":out,
        "scope":"Captured aggregate path positions on synthetic valid native proofs. Repetition is diagnostic; no hash cost discounted. Added cap/path costs are constructed, not a complete circuit measurement."},indent=2))
def garbling(root,nets):
    spec=registered()["rows"][0]
    assert spec["profile"]=="slim" and spec["level"]==0
    assert registered()==json.loads((nets/"construction.json").read_text())
    d=json.loads((nets/"slim-l0-fixtures.json").read_text());cases=d["cases"]
    assert d["schema"]=="pqgc01b-cap-endpoints-fixtures/v25" and len(cases)==24
    w=json.loads((nets/"slim-l0-wiring.json").read_text())
    assert w["schema"]=="pqgc01b-cap-query-wiring/v25"
    assert (w["profile"],w["level"],w["d"],w["q"],w["cap_depth"])==("slim",0,11,119,6)
    slots=[(c,j) for c in [6,5,4,2,1,0] for j in range(1<<c)]
    assert len(w["slots"])==len(slots)==119
    for i,(slot,(c,j)) in enumerate(zip(w["slots"],slots,strict=True)):
        start=2+64*256+384*i;lo=11-c
        expected=[start+b if b<lo else (j>>(b-lo))&1 for b in range(11)]
        assert slot=={"slot":i,"stratum_depth":c,"stratum":j,"query_wires_lsb":expected,
            "path_wires_lsb":expected[:5],"cap_wires_lsb":expected[5:],"endpoint_wires_start":start+128}
    assert (root/"run.exit").read_text().strip()=="0"
    r=json.loads((root/"slim-l0.json").read_text())
    log=[json.loads(x[len("PQGC_CAP_GARBLE_SUMMARY "):]) for x in (root/"run.log").read_text().splitlines() if x.startswith("PQGC_CAP_GARBLE_SUMMARY ")]
    assert log==[r] and r["schema"]=="pqgc01b-cap-garbling/v25" and r["arm"]=="slim-l0"
    assert (r["gsv_rev"],r["trace05b_rev"])==PINS and r["label_bytes"]==16 and r["gate_hasher"]=="AES-CCR"
    assert (r["q"],r["block_log"],r["cap_depth"])==(119,11,6)
    assert all(r[k]==spec[k] for k in ("input_bits","output_bits","gates"))
    assert r["nonfree_gates"]==spec["and_gates"] and r["ciphertext_bytes"]==spec["ciphertext_bytes_16"]==16*r["nonfree_gates"]
    assert r["netlist_sha256"]==sha((nets/"slim-l0.pqgccp").read_bytes())
    assert r["fixture_sha256"]==sha((nets/"slim-l0-fixtures.json").read_bytes())
    assert r["trials"]==len(r["rows"])==24 and r["parser_negative_cases"]==6 and r["peak_process_rss_bytes"]>0
    assert all(r[k] is False for k in FLAGS)
    hashes=set()
    for i,(t,c) in enumerate(zip(r["rows"],cases,strict=True)):
        assert t["trial"]==i and t["mutation"]==c["name"]==NAMES[i%6]
        expected=i%6 in (0,4,5) or (i%6==3 and i//6==3)
        assert type(c["accept"]) is int and c["accept"]==int(expected) and t["accept"] is expected
        data=bytes.fromhex(c["input_hex"]);assert len(data)*8==r["input_bits"]
        reference=True
        for j,(dep,stratum) in enumerate(slots):
            off=64*32+48*j;word=int.from_bytes(data[off:off+16],"little")
            q=(stratum<<(11-dep))|(word&((1<<(11-dep))-1))
            ix=q>>5;reference &= data[off+16:off+48]==data[32*ix:32*ix+32]
        assert reference is expected
        assert t["input_sha256"]==sha(data) and t["expected_output_sha256"]==sha(bytes([int(expected)]))
        assert t["ciphertext_records"]==r["nonfree_gates"] and t["ciphertext_bytes"]==r["ciphertext_bytes"]
        assert t["authenticated_input_wires"]==62080 and t["authenticated_output_wires"]==1
        assert t["cross_session_input_rejected"] is (i>0)
        assert t["seed_replay_and_three_ct_mutations_checked"] is (i==0)
        assert all(t[k] is True for k in ("wrong_bit_rejected","wrong_label_rejected","wrong_index_rejected","wrong_output_commitment_rejected"))
        for k in ("ciphertext_sha256","ciphertext_blake3","ciphertext_merkle_root"):assert re.fullmatch(r"[0-9a-f]{64}",t[k])
        assert t["ciphertext_sha256"] not in hashes;hashes.add(t["ciphertext_sha256"])
    assert len(hashes)==24 and sum(t["accept"] for t in r["rows"])==r["accepts"]==13 and r["rejects"]==11
    for k in ("garble_ns","evaluate_ns","trace_evaluate_ns"):
        times=sorted(t[k] for t in r["rows"]);assert times[0]>0 and r["median_"+k]==(times[11]+times[12])//2
    print(json.dumps({"schema":"pqgc01b-cap-garbling-comparison/v25","trials":24,"accepts":13,"rejects":11,"file_log_parity":True,
        "query_wiring_checked":119,**{k:r[k] for k in ("input_bits","output_bits","gates","nonfree_gates","ciphertext_bytes","median_garble_ns","median_evaluate_ns","median_trace_evaluate_ns","peak_process_rss_bytes")},
        "scope":"All Slim L0 cap endpoint checks; transcript words and computed hash endpoints must be wired to the enclosing verifier. No full Merkle path hashing or verifier security qualification."},indent=2))
if __name__=="__main__":
    if sys.argv[1]=="native":
        assert len(sys.argv)==3;native(Path(sys.argv[2]))
    else:
        assert sys.argv[1]=="garbling" and len(sys.argv)==4;garbling(*map(Path,sys.argv[2:]))
