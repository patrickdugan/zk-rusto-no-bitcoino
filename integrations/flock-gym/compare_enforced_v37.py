#!/usr/bin/env python3
"""V37 component garbling and native/linked receipt cross-check."""
import hashlib,json,re,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
def read(p):return json.loads(p.read_text())
def sha(b):return hashlib.sha256(b).hexdigest()
def file_sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
LOCAL=read(HERE/"enforced_sum_v37_receipt.json")
ARMS=LOCAL["arms"]
def fixture(d,a):
    name=f'enforced-l{a["level"]}';f=read(d/f"{name}-fixtures.json")
    assert f["schema"]=="pqgc01b-enforced-sum-fixtures/v37" and f["mode"]==name
    rows=f["rows"];assert len(rows)==16
    for i,r in enumerate(rows):
        b=bytes.fromhex(r["input_hex"]);o=bytes.fromhex(r["output_hex"])
        assert r["trial"]==i and len(b)==a["inputs"]//8 and len(o)==32 and sha(b)==r["input_sha256"] and sha(o)==r["expected_output_sha256"]
        if i%2:assert all(r[k]==rows[i-1][k] for k in ("input_hex","output_hex","input_sha256","expected_output_sha256"))
    assert len({r["input_sha256"] for r in rows})==8
    return rows
def garble(level,d,nets):
    a=ARMS[level];name=f"enforced-l{level}";rows=fixture(d,a)[::2]
    assert read(d/"construction.json")==a and (d/"run.exit").read_text().strip()=="0"
    r=read(d/f"{name}.json")
    logs=[json.loads(x[len("PQGC_V37_GARBLE_SUMMARY "):]) for x in (d/"run.log").read_text().splitlines() if x.startswith("PQGC_V37_GARBLE_SUMMARY ")]
    assert logs==[r] and r["schema"]=="pqgc01b-enforced-sum-garbling/v37" and r["arm"]==name
    assert (r["gsv_rev"],r["trace05b_rev"])==("af374b4a5bb5a805ecaea749c61ff446986e8f10","795666a6ab0912b876aad3ef35b7f9dc187574dc")
    assert (r["input_bits"],r["output_bits"],r["gates"],r["nonfree_gates"],r["ciphertext_bytes"])==(a["inputs"],256,a["gates"],a["ands"],a["conditional_ciphertext_bytes"])
    net=nets/f"{name}.pqgcpb";assert net.stat().st_size==a["serialized_bytes"] and r["netlist_sha256"]==file_sha(net)
    assert r["label_bytes"]==16 and r["gate_hasher"]=="AES-CCR" and r["trials"]==len(r["rows"])==8 and r["parser_negative_cases"]==6 and r["peak_process_rss_bytes"]>0
    assert all(r[k] is False for k in ("complete_verifier_garbled","malicious_garbling_qualified","label_acquisition_qualified","pq_security_qualified","production_ready"))
    hashes=set()
    for i,(t,f) in enumerate(zip(r["rows"],rows,strict=True)):
        assert t["trial"]==i and t["input_sha256"]==f["input_sha256"] and t["expected_output_sha256"]==f["expected_output_sha256"]
        assert t["ciphertext_records"]==a["ands"] and t["ciphertext_bytes"]==16*a["ands"]
        assert t["authenticated_input_wires"]==a["inputs"] and t["authenticated_output_wires"]==256 and t["original_path_parity_checks"]==4
        assert t["cross_session_input_rejected"] is (i>0) and t["seed_replay_and_three_ct_mutations_checked"] is (i==0)
        assert all(t[k] is True for k in ("wrong_bit_rejected","wrong_label_rejected","wrong_index_rejected","wrong_output_commitment_rejected"))
        for k in ("ciphertext_sha256","ciphertext_blake3","ciphertext_merkle_root","input_sha256","expected_output_sha256"):assert re.fullmatch(r"[0-9a-f]{64}",t[k])
        assert t["ciphertext_sha256"] not in hashes;hashes.add(t["ciphertext_sha256"])
    for k in ("garble_ns","evaluate_ns","trace_evaluate_ns","cached_path_auth_ns"):
        ts=sorted(t[k] for t in r["rows"]);assert ts[0]>0 and r["median_"+k]==(ts[3]+ts[4])//2
    print(json.dumps({"schema":"pqgc01b-v37-component-audit/v1","level":level,"trials":8,"file_log_parity":True,"output_bits_authenticated":2048,**{k:r[k] for k in ("input_bits","output_bits","gates","nonfree_gates","ciphertext_bytes","netlist_sha256","median_garble_ns","median_evaluate_ns","median_trace_evaluate_ns","peak_process_rss_bytes")}},indent=2))
def linked(root):
    d=root/"enforced-v37-linked";c=read(d/"construction.json");b=LOCAL["binding"]
    assert c["schema"]=="pqgc01b-connected-enforced-expansion/v37"
    assert (c["inputs"],c["outputs"],c["gates"],c["ands"])==(b["inputs"],257,b["connected_gates"],b["connected_ands"])
    assert c["topology_checks"]==c["gates"] and c["component_input_bit_checks"]==16*sum(a["inputs"] for a in ARMS) and c["component_output_bit_checks"]==12288 and c["old_circuit_input_bit_checks"]==16*30916 and c["final_output_bit_checks"]==4112
    assert c["correct_claims"]==c["incorrect_claims"]==8 and c["serialized_bytes"]==24+4*257+12*c["gates"]
    assert len(c["stages"])==4
    first=b["inputs"]+2
    for st,a in zip(c["stages"][:3],ARMS,strict=True):
        assert st=={"name":f'enforced-l{a["level"]}',"inputs":a["inputs"],"outputs":256,"gates":a["gates"],"ands":a["ands"],"first_gate_wire":first}
        first+=a["gates"]
    assert c["stages"][3]=={"name":"v36-connected","inputs":30916,"outputs":257,"gates":72617850,"ands":2221902,"first_gate_wire":first}
    hashes={line.split()[1].split("/")[-1]:line.split()[0] for line in (d/"linked-netlist-sha256.txt").read_text().splitlines()}
    assert hashes["v36-connected.pqgcpb"]=="d57b8b887b7df831b0ddde751647f9dda3b2132eaed53259d11dda14f662497e"
    assert re.fullmatch(r"[0-9a-f]{64}",hashes["v37-connected.pqgcpb"])
    for a in ARMS:
        l=a["level"];other=root/f"enforced-v37-l{l}";audit=read(other/"comparison.json")
        assert audit["level"]==l and audit["trials"]==8 and audit["file_log_parity"] and audit["nonfree_gates"]==a["ands"]
        assert hashes[f"enforced-l{l}.pqgcpb"]==audit["netlist_sha256"]
        assert fixture(d,a)==fixture(other,a)
    f=read(d/"v37-connected-fixtures.json");assert f["schema"]=="pqgc01b-v37-connected-fixtures/v1"
    rows=f["rows"];assert len(rows)==16
    for i,r in enumerate(rows):
        x=bytes.fromhex(r["input_hex"]);o=bytes.fromhex(r["output_hex"]);old=bytes.fromhex(r["old_input_hex"])
        assert r["trial"]==i and r["accept"]==int(i%2==0) and len(x)==117209 and len(old)==3865 and len(o)==33
        assert x[-1]>>4==old[-1]>>4==o[-1]>>1==0 and o[0]&1==r["accept"] and sha(x)==r["input_sha256"] and sha(o)==r["expected_output_sha256"]
        if i%2:
            prev=bytes.fromhex(rows[i-1]["input_hex"])
            assert sum((x^y).bit_count() for x,y in zip(x,prev,strict=True))==1
            pos=next(j*8+k for j,(x,y) in enumerate(zip(x,prev,strict=True)) for k in range(8) if (x^y)>>k&1)
            assert pos==29892-768+(i//2)*19
    return rows,c,hashes
def prepare(root,out):
    rows,_,_=linked(root);out.mkdir(parents=True,exist_ok=True)
    for a in ARMS:
        name=f'enforced-l{a["level"]}'
        rr=fixture(root/f'enforced-v37-l{a["level"]}',a)
        (out/f"{name}.tsv").write_text("".join(f'{x["trial"]}\t{x["input_hex"]}\t{x["output_hex"]}\n' for x in rr))
    (out/"connected.tsv").write_text("".join(f'{x["trial"]}\t{x["accept"]}\t{x["old_input_hex"]}\t{x["output_hex"]}\n' for x in rows))
def native(root,log):
    rows,c,h=linked(root);lines=log.read_text().splitlines()
    assert lines.count("PQGC_V37_NATIVE_DONE 64 3")==1
    sites=[x.split()[1:] for x in lines if x.startswith("PQGC_V37_SITE ")]
    assert len(sites)==3
    for i,(s,a) in enumerate(zip(sites,ARMS,strict=True)):
        assert len(s)==8 and list(map(int,s[:5]))==[i,a["q"],a["L"],a["k"],a["a"]]
        base,full,scalar=map(int,s[5:]);assert full==2*(2**a["k"]-1) and scalar==a["q"]*(a["L"]+1) and base>=3*full+2*scalar
    entries=[x.split()[1:] for x in lines if x.startswith("PQGC_V37_FIXTURE ")]
    by={(a,int(i)):(x,y) for a,i,x,y in entries};assert len(entries)==len(by)==64
    for a in ARMS:
        l=a["level"];name=f"enforced-l{l}"
        for x in fixture(root/f"enforced-v37-l{l}",a):assert by[(name,x["trial"])]==(x["input_sha256"],x["expected_output_sha256"])
    for x in rows:assert by[("connected",x["trial"])]==(sha(bytes.fromhex(x["old_input_hex"])),x["expected_output_sha256"])
    v28=read(HERE/"native_v28_native_receipt.json")
    row=next(r for r in v28["rows"] if r["profile"]=="slim" and r["transcript"]=="chain" and r["arithmetic"]=="rank256")
    assert (row["lane_contraction_calls"],row["lane_words"],row["lane_rows"],row["lane_live_sum"],row["lane_body_muls"])==(3,7090,220,78,7246)
    assert 1102-894-75-12-28==sum(a["old_factored_ledger"]["full"] for a in ARMS)==93
    assert 2905-2654-144-8-21>=sum(a["old_factored_ledger"]["scalar"] for a in ARMS)==78
    assert sum(a["old_factored_ledger"]["base_only"] for a in ARMS)==7090+253
    saving=16*sum(a["old_factored_ledger"]["ands"]-a["ands"] for a in ARMS)
    assert saving==2457840 and LOCAL["ledger"]["prior"]==1079628576
    print(json.dumps({"schema":"pqgc01b-v37-native-linked-audit/v1","native_cases":64,"actual_source_sites":3,"actual_component_garblings":24,"connected_physical_gate_count":c["gates"],"connected_netlist_sha256":h["v37-connected.pqgcpb"],"conditional_saving_bytes":saving,"conditional_candidate_bytes":1079628576-saving,"source_sites":sites,"scope":"Linked arithmetic replay and separate component garblings; full linked garbling and Merkle/transcript binding remain open."},indent=2))
if __name__=="__main__":
    cmd=sys.argv[1]
    if cmd=="garble":garble(int(sys.argv[2]),Path(sys.argv[3]),Path(sys.argv[4]))
    elif cmd=="prepare":prepare(Path(sys.argv[2]),Path(sys.argv[3]))
    else:assert cmd=="native";native(Path(sys.argv[2]),Path(sys.argv[3]))
