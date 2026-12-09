#!/usr/bin/env python3
"""V33 exact isolated and connected circuit receipts and direct upstream reference."""
import hashlib,json,re,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ARMS=("direct","grouped","dot-first","connected")
PINS=("af374b4a5bb5a805ecaea749c61ff446986e8f10","795666a6ab0912b876aad3ef35b7f9dc187574dc")
FLAGS=("complete_verifier_garbled","malicious_garbling_qualified","label_acquisition_qualified","pq_security_qualified","production_ready")
def read(p):return json.loads(p.read_text())
def sha(b):return hashlib.sha256(b).hexdigest()
def sha_file(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def expected(arm,d):
    assert arm in ARMS
    if arm!="connected":
        a=read(HERE/f"final_residual_v33_{arm}_receipt.json")
        assert a==read(d/"construction.json")
        assert a["schema"]=="pqgc01b-final-residual-tail/v33" and a["mode"]==arm
        assert a["output_bit_assertions"]==4112
        return a["inputs"],a["outputs"],a["gate_count"],a["nonfree_gates"],a["serialized_bytes"]
    p=read(HERE/"bind_residual_v33_receipt.json")
    a=read(d/"construction.json")
    assert a["schema"]=="pqgc01b-connected-residual-expansion/v33"
    assert a["inputs"]==p["global_inputs"] and a["outputs"]==p["outputs"]
    assert a["gates"]==a["topology_checks"]==p["gates"] and a["ands"]==p["ands"]
    assert a["induced_output_bit_checks"]==98304 and a["final_output_bit_checks"]==4112
    assert a["correct_claims"]==a["incorrect_claims"]==8
    assert a["serialized_bytes"]==24+4*a["outputs"]+12*a["gates"]
    assert len(a["stages"])==4
    first=p["global_inputs"]+2
    for s,m in zip(a["stages"][:3],p["modules"],strict=True):
        assert (s["name"],s["inputs"],s["outputs"],s["gates"],s["ands"],s["first_gate_wire"])==(m["name"],len(m["inputs"]),m["outputs"],m["gates"],m["ands"],first)
        first+=m["gates"]
    assert a["stages"][3]=={"name":"direct","inputs":20352,"outputs":257,"gates":p["tail_gates"],"ands":p["tail_ands"],"first_gate_wire":first}
    return a["inputs"],a["outputs"],a["gates"],a["ands"],a["serialized_bytes"]
def fixtures(arm,d,ni,no):
    f=read(d/f"{arm}-fixtures.json")
    assert f["schema"]=="pqgc01b-final-tail-fixtures/v33" and f["mode"]==arm
    rows=f["rows"];assert len(rows)==16
    for i,r in enumerate(rows):
        assert r["trial"]==i and r["accept"]==int(i%2==0)
        b=bytes.fromhex(r["input_hex"]);o=bytes.fromhex(r["output_hex"])
        assert len(b)==(ni+7)//8 and len(o)==(no+7)//8
        assert ni%8==0 or b[-1]>>(ni%8)==0
        assert no%8==0 or o[-1]>>(no%8)==0
        assert o[0]&1==r["accept"]
        assert sha(b)==r["input_sha256"] and sha(o)==r["expected_output_sha256"]
    for i in range(0,16,2):
        a,b=rows[i:i+2]
        x,y=bytes.fromhex(a["input_hex"]),bytes.fromhex(b["input_hex"])
        z=bytes(t^u for t,u in zip(x,y,strict=True))
        assert sum(t.bit_count() for t in z)==1
        bit=next(j*8+k for j,t in enumerate(z) for k in range(8) if t>>k&1)
        start=14976 if arm=="connected" else 157*128
        assert start<=bit<start+256
        aa,bb=bytes.fromhex(a["output_hex"]),bytes.fromhex(b["output_hex"])
        assert aa[0]^bb[0]==1 and aa[1:]==bb[1:]
    assert len({r["input_sha256"] for r in rows})==16
    return rows
def garble(arm,d,nets):
    ni,no,ng,nf,size=expected(arm,d)
    fr=fixtures(arm,d,ni,no)
    assert (d/"run.exit").read_text().strip()=="0"
    r=read(d/f"{arm}.json")
    logs=[json.loads(x[len("PQGC_V33_GARBLE_SUMMARY "):]) for x in (d/"run.log").read_text().splitlines() if x.startswith("PQGC_V33_GARBLE_SUMMARY ")]
    assert logs==[r] and r["schema"]=="pqgc01b-final-tail-garbling/v33" and r["arm"]==arm
    assert (r["gsv_rev"],r["trace05b_rev"])==PINS and r["gate_hasher"]=="AES-CCR" and r["label_bytes"]==16
    assert (r["input_bits"],r["output_bits"],r["gates"],r["nonfree_gates"])==(ni,no,ng,nf)
    path=nets/f"{arm}.pqgcpb";assert path.stat().st_size==size and r["netlist_sha256"]==sha_file(path)
    assert r["ciphertext_bytes"]==16*nf and r["trials"]==len(r["rows"])==16
    assert r["parser_negative_cases"]==6 and r["peak_process_rss_bytes"]>0 and all(r[k] is False for k in FLAGS)
    hashes=set()
    for i,(t,f) in enumerate(zip(r["rows"],fr,strict=True)):
        assert t["trial"]==i and t["input_sha256"]==f["input_sha256"] and t["expected_output_sha256"]==f["expected_output_sha256"]
        assert t["ciphertext_records"]==nf and t["ciphertext_bytes"]==16*nf
        assert t["authenticated_input_wires"]==ni and t["authenticated_output_wires"]==no
        assert t["original_path_parity_checks"]==4 and t["cached_path_auth_ns"]>0
        assert t["cross_session_input_rejected"] is (i>0) and t["seed_replay_and_three_ct_mutations_checked"] is (i==0)
        assert all(t[k] is True for k in ("wrong_bit_rejected","wrong_label_rejected","wrong_index_rejected","wrong_output_commitment_rejected"))
        for k in ("ciphertext_sha256","ciphertext_blake3","ciphertext_merkle_root","input_sha256","expected_output_sha256"):
            assert re.fullmatch(r"[0-9a-f]{64}",t[k])
        assert t["ciphertext_sha256"] not in hashes;hashes.add(t["ciphertext_sha256"])
    for k in ("garble_ns","evaluate_ns","trace_evaluate_ns","cached_path_auth_ns"):
        ts=sorted(t[k] for t in r["rows"]);assert ts[0]>0 and r["median_"+k]==(ts[7]+ts[8])//2
    print(json.dumps({"schema":"pqgc01b-v33-arm-audit/v1","arm":arm,"trials":16,"honest_accepts":8,"wrong_claim_rejects":8,"output_bits_authenticated":16*no,"file_log_parity":True,**{k:r[k] for k in ("input_bits","output_bits","gates","nonfree_gates","ciphertext_bytes","netlist_sha256","median_garble_ns","median_evaluate_ns","median_trace_evaluate_ns","peak_process_rss_bytes")}},indent=2))
def prepare(root,out):
    out.mkdir(parents=True,exist_ok=True);common=None
    for arm in ARMS:
        d=root/f"final-arithmetic-v33-{arm}";ni,no,ng,nf,size=expected(arm,d)
        rows=fixtures(arm,d,ni,no)
        if arm!="connected":
            if common is None:common=rows
            else:assert rows==common
        (out/f"{arm}.tsv").write_text("".join(f'{r["trial"]}\t{r["accept"]}\t{r["input_hex"]}\t{r["output_hex"]}\n' for r in rows))
def native(root,log):
    prev=read(HERE/"native_v32_native_receipt.json")
    assert prev["head"]=="a98bfcea2d5179248e804adddaa2e15cfd8ac74d" and prev["comparison"]["native_reference_parity"]
    assert prev["comparison"]["conditional_candidate_bytes"]==1082470464
    lines=log.read_text().splitlines()
    assert lines.count("PQGC_V33_NATIVE_DONE 64")==1
    entries=[s.split()[1:] for s in lines if s.startswith("PQGC_V33_NATIVE ")]
    assert len(entries)==64
    assert all(len(r)==5 and r[4]=="564" for r in entries)
    by={(m,int(i)):(x,y) for m,i,x,y,_ in entries};assert len(by)==64
    arms=[]
    for arm in ARMS:
        d=root/f"final-arithmetic-v33-{arm}";ni,no,ng,nf,_=expected(arm,d)
        rows=fixtures(arm,d,ni,no)
        for r in rows:assert by[(arm,r["trial"])]==(r["input_sha256"],r["expected_output_sha256"])
        c=read(d/"comparison.json")
        assert c["schema"]=="pqgc01b-v33-arm-audit/v1" and c["arm"]==arm and c["file_log_parity"]
        assert c["trials"]==16 and c["honest_accepts"]==c["wrong_claim_rejects"]==8
        assert c["gates"]==ng and c["nonfree_gates"]==nf and c["ciphertext_bytes"]==16*nf
        arms.append(c)
    ledger=read(HERE/"final_tail_source_ledger_v33.json")
    assert ledger["expected_original_base_muls"]==564
    assert ledger["original_conditional_ands"]==75*1443+144*1350
    assert ledger["direct_circuit_ands"]==arms[0]["nonfree_gates"]
    assert ledger["conditional_additional_saving_bytes"]==16*(ledger["original_conditional_ands"]-ledger["direct_circuit_ands"])
    assert ledger["prior_conditional_bytes"]==prev["comparison"]["conditional_candidate_bytes"]
    print(json.dumps({"schema":"pqgc01b-v33-final-arithmetic-comparison/v1","native_flock_cases":64,"actual_garbling_trials":64,"native_reference_parity":True,"connected_output_bits_authenticated":4112,"prior_conditional_verifier_bytes":1082470464,"source_base_muls_checked_per_case":564,"conditional_tail_saving_bytes":ledger["conditional_additional_saving_bytes"],"conditional_candidate_bytes":ledger["prospective_conditional_bytes"],"arms":arms,"scope":"Complete connected induced-context and OOD/outer/claim arithmetic with supplied original B basis and transcript inputs. Not complete proof acceptance or security qualification."},indent=2))
if __name__=="__main__":
    if sys.argv[1]=="garble":assert len(sys.argv)==5;garble(sys.argv[2],Path(sys.argv[3]),Path(sys.argv[4]))
    elif sys.argv[1]=="prepare":assert len(sys.argv)==4;prepare(Path(sys.argv[2]),Path(sys.argv[3]))
    else:assert sys.argv[1]=="native" and len(sys.argv)==4;native(Path(sys.argv[2]),Path(sys.argv[3]))
