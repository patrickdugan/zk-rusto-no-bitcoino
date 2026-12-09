#!/usr/bin/env python3
"""V32 complete residual per-level circuit and direct Flock reference audit."""
import hashlib,json,re,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
PINS=("af374b4a5bb5a805ecaea749c61ff446986e8f10","795666a6ab0912b876aad3ef35b7f9dc187574dc")
FLAGS=("complete_verifier_garbled","malicious_garbling_qualified","label_acquisition_qualified","pq_security_qualified","production_ready")
def read(p):return json.loads(p.read_text())
def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def expected(level):
    a=read(HERE/f"complete_residual_v32_l{level}_receipt.json")
    assert a["schema"]=="pqgc01b-complete-induced-residual/v32" and a["level"]==level
    assert a["output_bit_assertions"]==32768 and a["outputs"]==2048 and a["parsed_fixture_lanes"]==16
    assert a["gate_count"]==a["nonfree_gates"]+a["xor_gates"]
    assert a["serialized_bytes"]==24+4*a["outputs"]+12*a["gate_count"]
    assert a["ciphertext_bytes_16"]==16*a["nonfree_gates"]
    assert sum(x["ands"] for x in a["phases"].values())==a["nonfree_gates"]
    assert sum(x["xors"] for x in a["phases"].values())==a["xor_gates"]
    assert a["prior_v31_ands"]-a["additional_saving_ands"]==a["nonfree_gates"]
    assert a["high_coordinate_zero"] is (level==2)
    return a
def fixture_rows(path,a):
    d=read(path)
    assert d["schema"]=="pqgc01b-residual-fixtures/v32" and d["name"]==a["name"]
    rows=d["rows"];assert len(rows)==16
    for i,r in enumerate(rows):
        assert r["trial"]==i
        for k in ("input_sha256","expected_output_sha256"):assert re.fullmatch(r"[0-9a-f]{64}",r[k])
    assert len({r["input_sha256"] for r in rows})==16
    return rows
def garbling(level,root,nets):
    a=expected(level);arm=a["name"]
    assert a==read(root/"construction.json")
    assert (root/"run.exit").read_text().strip()=="0"
    fixtures=fixture_rows(root/f"{arm}-fixtures.json",a)
    net=nets/f"{arm}.pqgcpb"
    assert net.stat().st_size==a["serialized_bytes"]
    r=read(root/f"{arm}.json")
    log=[json.loads(x[len("PQGC_RESIDUAL_GARBLE_SUMMARY "):]) for x in (root/"run.log").read_text().splitlines() if x.startswith("PQGC_RESIDUAL_GARBLE_SUMMARY ")]
    assert log==[r] and r["schema"]=="pqgc01b-complete-residual-garbling/v32" and r["arm"]==arm
    assert (r["gsv_rev"],r["trace05b_rev"])==PINS and r["gate_hasher"]=="AES-CCR" and r["label_bytes"]==16
    assert (r["input_bits"],r["output_bits"],r["gates"],r["nonfree_gates"])==(a["inputs"],a["outputs"],a["gate_count"],a["nonfree_gates"])
    assert r["netlist_sha256"]==sha(net) and r["ciphertext_bytes"]==a["ciphertext_bytes_16"]
    assert r["trials"]==len(r["rows"])==16 and r["parser_negative_cases"]==6 and r["peak_process_rss_bytes"]>0
    assert all(r[k] is False for k in FLAGS)
    hashes=set()
    for i,(t,f) in enumerate(zip(r["rows"],fixtures,strict=True)):
        assert t["trial"]==f["trial"]==i and t["input_sha256"]==f["input_sha256"] and t["expected_output_sha256"]==f["expected_output_sha256"]
        assert t["ciphertext_records"]==r["nonfree_gates"] and t["ciphertext_bytes"]==r["ciphertext_bytes"]
        assert t["authenticated_input_wires"]==a["inputs"] and t["authenticated_output_wires"]==a["outputs"]
        assert t["original_path_parity_checks"]==4 and t["cached_path_auth_ns"]>0
        assert t["cross_session_input_rejected"] is (i>0)
        assert t["seed_replay_and_three_ct_mutations_checked"] is (i==0)
        assert all(t[k] is True for k in ("wrong_bit_rejected","wrong_label_rejected","wrong_index_rejected","wrong_output_commitment_rejected"))
        for k in ("ciphertext_sha256","ciphertext_blake3","ciphertext_merkle_root","input_sha256","expected_output_sha256"):
            assert re.fullmatch(r"[0-9a-f]{64}",t[k])
        assert t["ciphertext_sha256"] not in hashes;hashes.add(t["ciphertext_sha256"])
    for k in ("garble_ns","evaluate_ns","trace_evaluate_ns","cached_path_auth_ns"):
        times=sorted(t[k] for t in r["rows"]);assert times[0]>0 and r["median_"+k]==(times[7]+times[8])//2
    print(json.dumps({"schema":"pqgc01b-residual-garble-audit/v32","arm":arm,"trials":16,"authenticated_input_paths":16*a["inputs"],"authenticated_output_bits":32768,"cross_language_fixture_parity":True,"file_log_parity":True,"netlist_sha256":r["netlist_sha256"],"ciphertext_bytes":r["ciphertext_bytes"],"median_evaluate_ns":r["median_evaluate_ns"],"peak_process_rss_bytes":r["peak_process_rss_bytes"]},indent=2))
def native(root,log):
    p=read(HERE/"native_v31_garble_receipt.json")
    assert p["head"]=="d053ef064c8477a1620458d0e671e138154d0737" and p["conclusion"]==p["file_log_audit"]=="success"
    assert p["comparison"]["conditional_candidate_bytes"]["slim"]==1084904176
    lines=log.read_text().splitlines()
    rows=[x.split()[1:] for x in lines if x.startswith("PQGC_RESIDUAL_NATIVE ")]
    assert lines.count("PQGC_RESIDUAL_NATIVE_DONE 48")==1 and len(rows)==48
    by={}
    for arm,i,x,y in rows:
        key=(arm,int(i));assert key not in by;by[key]=(x,y)
    totals={"ands":0,"xors":0,"table_bytes":0,"additional_saving_bytes":0}
    reports=[]
    for level in range(3):
        a=expected(level);arm=a["name"];d=root/f"residual-level-v32-{level}"
        assert a==read(d/"construction.json")
        f=fixture_rows(d/f"{arm}-fixtures.json",a)
        c=read(d/"comparison.json")
        assert c["schema"]=="pqgc01b-residual-garble-audit/v32" and c["arm"]==arm and c["trials"]==16
        assert c["cross_language_fixture_parity"] and c["file_log_parity"]
        for i,r in enumerate(f):assert by[(arm,i)]==(r["input_sha256"],r["expected_output_sha256"])
        totals["ands"]+=a["nonfree_gates"];totals["xors"]+=a["xor_gates"]
        totals["table_bytes"]+=c["ciphertext_bytes"];totals["additional_saving_bytes"]+=a["additional_saving_bytes"]
        reports.append(c)
    assert totals=={"ands":1974375,"xors":58956703,"table_bytes":31590000,"additional_saving_bytes":2433712}
    print(json.dumps({"schema":"pqgc01b-complete-residual-comparison/v32","native_flock_cases":48,"actual_garbling_trials":48,"native_reference_parity":True,"total_authenticated_output_bits":98304,"totals":totals,"conditional_candidate_bytes":1084904176-totals["additional_saving_bytes"],"arms":reports,"scope":"Three complete induced residual contexts, not the OOD/outer-scaled residual combination or full verifier."},indent=2))
if __name__=="__main__":
    if sys.argv[1]=="garbling":
        assert len(sys.argv)==5;garbling(int(sys.argv[2]),Path(sys.argv[3]),Path(sys.argv[4]))
    else:
        assert sys.argv[1]=="native" and len(sys.argv)==4;native(Path(sys.argv[2]),Path(sys.argv[3]))
