#!/usr/bin/env python3
"""V38 strict modular replay, prefix garbling, and original native opening audit."""
import hashlib,json,re,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
def read(p):return json.loads(p.read_text())
def sha(b):return hashlib.sha256(b).hexdigest()
def file_sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
LOCAL=read(HERE/"merkle_binding_v38_receipt.json")
ARMS=LOCAL["arms"]
def cases(level,d):
    a=ARMS[level];q,w,p,k=a["q"],a["leafBytes"],a["pathDepth"],a["capNodes"]
    name=f"merkle-l{level}"
    f=read(d/f"{name}-native-fixtures.json");assert f["schema"]=="pqgc01b-merkle-native-fixtures/v38" and f["level"]==level
    z=read(d/f"{name}-prefix-fixtures.json");assert z["schema"]=="pqgc01b-merkle-prefix-fixtures/v38" and z["mode"]==name+"-prefix"
    assert len(f["rows"])==len(z["rows"])==16
    rows=[]
    for i,(r,t) in enumerate(zip(f["rows"],z["rows"],strict=True)):
        assert r["trial"]==t["trial"]==i and r["accept"]==int(i%2==0)
        assert r["kind"]==("honest" if i%2==0 else a["negativeKinds"][i//2])
        cap=bytes.fromhex(r["cap_hex"]);path=bytes.fromhex(r["path_hex"]);words=[bytes.fromhex(x) for x in r["rows_hex"]];pairs=[bytes.fromhex(x) for x in r["expected_pairs_hex"]];queries=r["queries"]
        assert len(cap)==32*k and len(path)==32*q*p and len(words)==len(pairs)==len(queries)==q
        assert all(len(x)==w for x in words) and all(len(x)==64 for x in pairs)
        assert all(0<=v<2**(p+k.bit_length()-1) for v in queries)
        raw=bytes.fromhex(t["input_hex"]);out=bytes.fromhex(t["output_hex"])
        assert len(raw)==(a["prefix"]["inputs"]+7)//8 and len(out)==64
        assert sha(raw)==t["input_sha256"] and sha(out)==t["expected_output_sha256"] and out==pairs[0]
        n=int.from_bytes(raw,"little");expected=int.from_bytes(words[0],"little")|((queries[0]&((1<<p)-1))<<(w*8))|(int.from_bytes(path[:32*p],"little")<<(w*8+p))
        assert n==expected
        compact=b"".join(v.to_bytes(2,"little") for v in queries)+cap+path+b"".join(words)
        rows.append((r,t,sha(compact),sha(b"".join(pairs))))
    return rows
def garble(level,d,nets):
    a=ARMS[level];name=f"merkle-l{level}-prefix";rows=cases(level,d)
    assert read(d/"construction.json")==[a] and (d/"run.exit").read_text().strip()=="0"
    r=read(d/f"{name}.json")
    logs=[json.loads(x[len("PQGC_V38_GARBLE_SUMMARY "):]) for x in (d/"run.log").read_text().splitlines() if x.startswith("PQGC_V38_GARBLE_SUMMARY ")]
    assert logs==[r] and r["schema"]=="pqgc01b-merkle-prefix-garbling/v38" and r["arm"]==name
    assert (r["gsv_rev"],r["trace05b_rev"])==("af374b4a5bb5a805ecaea749c61ff446986e8f10","795666a6ab0912b876aad3ef35b7f9dc187574dc")
    p=a["prefix"];assert (r["input_bits"],r["output_bits"],r["gates"],r["nonfree_gates"],r["ciphertext_bytes"])==(p["inputs"],512,p["gates"],p["ands"],16*p["ands"])
    net=nets/f"{name}.pqgcpb";assert net.stat().st_size==p["bytes"] and r["netlist_sha256"]==file_sha(net)
    assert r["label_bytes"]==16 and r["gate_hasher"]=="AES-CCR" and r["trials"]==len(r["rows"])==16 and r["parser_negative_cases"]==6
    assert all(r[k] is False for k in ("complete_verifier_garbled","malicious_garbling_qualified","label_acquisition_qualified","pq_security_qualified","production_ready"))
    hashes=set()
    for i,(t,(_,f,_,_)) in enumerate(zip(r["rows"],rows,strict=True)):
        assert t["trial"]==i and t["input_sha256"]==f["input_sha256"] and t["expected_output_sha256"]==f["expected_output_sha256"]
        assert t["ciphertext_records"]==p["ands"] and t["ciphertext_bytes"]==16*p["ands"]
        assert t["authenticated_input_wires"]==p["inputs"] and t["authenticated_output_wires"]==512 and t["original_path_parity_checks"]==4
        assert t["cross_session_input_rejected"] is (i>0) and t["seed_replay_and_three_ct_mutations_checked"] is (i==0)
        assert all(t[k] is True for k in ("wrong_bit_rejected","wrong_label_rejected","wrong_index_rejected","wrong_output_commitment_rejected"))
        for k in ("ciphertext_sha256","ciphertext_blake3","ciphertext_merkle_root","input_sha256","expected_output_sha256"):assert re.fullmatch(r"[0-9a-f]{64}",t[k])
        assert t["ciphertext_sha256"] not in hashes;hashes.add(t["ciphertext_sha256"])
    for k in ("garble_ns","evaluate_ns","trace_evaluate_ns","cached_path_auth_ns"):
        ts=sorted(t[k] for t in r["rows"]);assert ts[0]>0 and r["median_"+k]==(ts[7]+ts[8])//2
    print(json.dumps({"schema":"pqgc01b-v38-prefix-audit/v1","level":level,"trials":16,"output_bits_authenticated":8192,"file_log_parity":True,**{k:r[k] for k in ("input_bits","output_bits","gates","nonfree_gates","ciphertext_bytes","netlist_sha256","median_evaluate_ns","peak_process_rss_bytes")}},indent=2))
def combined(root):
    d=root/"merkle-v38-linked";r=read(d/"v38-replay.json")
    assert r["schema"]=="pqgc01b-v38-connected-modular-replay/v1" and r["v37_netlist_sha256"]=="61bf81c9135f67cbafc7b317b571a88672c24df217a559810866ba597a4b0328"
    assert (r["arithmetic_gate_checks"],r["merkle_expanded_gate_checks"],r["shared_input_bits"])==(144752989,193069463,908740)
    assert (r["arithmetic_accepts"],r["merkle_accepts"],r["combined_accepts"],r["combined_rejects"],r["repaired_row_mutations_rejected"],r["diagnostic_bit_checks"])==(14,10,8,8,2,4096)
    rows=read(d/"v38-connected-fixtures.json")["rows"];assert len(rows)==16
    for i,x in enumerate(rows):
        b=bytes.fromhex(x["input_hex"]);o=bytes.fromhex(x["output_hex"])
        assert x["trial"]==i and len(b)==155193 and b[-1]>>4==0 and len(o)==33 and o[-1]>>1==0 and sha(b)==x["input_sha256"] and sha(o)==x["expected_output_sha256"]
        assert o[0]&1==int(i%2==0)==x["arithmetic"]*x["auth"]
    for l in range(3):
        q=root/f"merkle-v38-l{l}";a=read(q/"comparison.json");assert a["level"]==l and a["trials"]==16 and a["file_log_parity"]
        for i,(x,_,_,_) in enumerate(cases(l,q)):
            if i%2==0:assert x["input_sha256"]==rows[i]["input_sha256"]
    return r
def prepare(root,out):
    combined(root);out.mkdir(parents=True,exist_ok=True)
    for l in range(3):
        rows=cases(l,root/f"merkle-v38-l{l}")
        (out/f"merkle-l{l}.tsv").write_text("".join("\t".join([str(x["trial"]),str(x["accept"]),",".join(map(str,x["queries"])),x["cap_hex"],x["path_hex"],"".join(x["rows_hex"]),"".join(x["expected_pairs_hex"])])+"\n" for x,_,_,_ in rows))
def native(root,log):
    linked=combined(root);lines=log.read_text().splitlines()
    assert lines.count("PQGC_V38_NATIVE_DONE 48 3")==1
    assert [x for x in lines if x.startswith("PQGC_V38_SITE ")]==["PQGC_V38_SITE 0 119 46 11 64 5","PQGC_V38_SITE 1 60 16 10 32 5","PQGC_V38_SITE 2 41 16 9 32 4"]
    entries=[x.split()[1:] for x in lines if x.startswith("PQGC_V38_FIXTURE ")]
    assert len(entries)==48 and all(len(x)==5 for x in entries)
    by={(int(l),int(i)):(int(ok),a,b) for l,i,ok,a,b in entries};assert len(by)==48
    for l in range(3):
        for x,_,a,b in cases(l,root/f"merkle-v38-l{l}"):assert by[(l,x["trial"])]==(x["accept"],a,b)
    assert LOCAL["merkle"]["alreadyCharged"] and LOCAL["ledger"]["prospective"]==1077170752
    print(json.dumps({"schema":"pqgc01b-v38-native-linked-audit/v1","native_level_cases":48,"actual_native_opening_sites":3,"actual_prefix_garblings":48,"combined":linked,"conditional_candidate_bytes":1077170752,"scope":"Original native openings, shared top predicate, actual prefix garbling and modular connected physical replay. Caps, transcript and whole linked garbling remain open."},indent=2))
if __name__=="__main__":
    cmd=sys.argv[1]
    if cmd=="garble":garble(int(sys.argv[2]),Path(sys.argv[3]),Path(sys.argv[4]))
    elif cmd=="prepare":prepare(Path(sys.argv[2]),Path(sys.argv[3]))
    else:assert cmd=="native";native(Path(sys.argv[2]),Path(sys.argv[3]))
