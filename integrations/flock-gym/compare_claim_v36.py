#!/usr/bin/env python3
"""V36 registered shape, exact fixture binding and native replay audit."""
import json,sys
from pathlib import Path
import compare_tail_v33 as old
HERE=Path(__file__).resolve().parent
def read(p):return json.loads(p.read_text())
def expected(arm,d):
    assert arm=="connected"
    a=read(d/"construction.json")
    assert a["schema"]=="pqgc01b-connected-claim-expansion/v36"
    assert (a["inputs"],a["outputs"],a["gates"],a["ands"])==(30916,257,72617850,2221902)
    assert a["topology_checks"]==a["gates"] and a["running_input_bit_checks"]==272384 and a["running_output_bit_checks"]==4096 and a["final_output_bit_checks"]==4112
    assert a["correct_claims"]==a["incorrect_claims"]==8
    assert a["serialized_bytes"]==24+4*257+12*a["gates"]
    assert a["stages"]==[
        {"name":"running","inputs":17024,"outputs":256,"gates":3087778,"ands":64704,"first_gate_wire":30918},
        {"name":"v35-connected","inputs":18884,"outputs":257,"gates":69530072,"ands":2157198,"first_gate_wire":30918+3087778}]
    assert read(d/"running-construction.json")==read(HERE/"running_claim_v36_receipt.json")["isolated"]
    assert (d/"v35-netlist-sha256.txt").read_text().split()[0]=="5b97a7ed2124968e442df8eaeeb2f1c76b4ff3e1396eb355a79fb44148cbb7cc"
    return a["inputs"],a["outputs"],a["gates"],a["ands"],a["serialized_bytes"]
def fixtures(arm,d,ni,no):
    assert (arm,ni,no)==("connected",30916,257)
    f=read(d/"connected-fixtures.json");assert f["schema"]=="pqgc01b-final-tail-fixtures/v33" and f["mode"]=="connected"
    rows=f["rows"];assert len(rows)==16
    for i,r in enumerate(rows):
        assert r["trial"]==i and r["accept"]==int(i%2==0)
        b=bytes.fromhex(r["input_hex"]);o=bytes.fromhex(r["output_hex"])
        assert len(b)==3865 and len(o)==33 and b[-1]>>4==0 and o[-1]>>1==0 and o[0]&1==r["accept"]
        assert old.sha(b)==r["input_sha256"] and old.sha(o)==r["expected_output_sha256"]
    for i in range(0,16,2):
        a,b=rows[i:i+2];x=bytes.fromhex(a["input_hex"]);y=bytes.fromhex(b["input_hex"]);z=bytes(p^q for p,q in zip(x,y,strict=True))
        assert sum(t.bit_count() for t in z)==1
        bit=next(j*8+k for j,t in enumerate(z) for k in range(8) if t>>k&1)
        assert bit==29892+(i//2)*19
        aa,bb=bytes.fromhex(a["output_hex"]),bytes.fromhex(b["output_hex"]);assert aa[0]^bb[0]==1 and aa[1:]==bb[1:]
    assert len({r["input_sha256"] for r in rows})==16
    return rows
old.expected=expected;old.fixtures=fixtures
def rows(d,arm):
    if arm=="connected":return fixtures(arm,d,30916,257)
    f=read(d/f"{arm}-claim-fixtures.json");assert f["schema"]=="pqgc01b-running-claim-fixtures/v36" and f["mode"]==arm
    r=f["rows"];assert len(r)==16
    for i,v in enumerate(r):
        assert v["trial"]==i
        b=bytes.fromhex(v["input_hex"]);o=bytes.fromhex(v["output_hex"])
        assert len(b)==2128 and len(o)==32 and old.sha(b)==v["input_sha256"] and old.sha(o)==v["expected_output_sha256"]
    return r
def prepare(d,out):
    expected("connected",d);out.mkdir(parents=True,exist_ok=True)
    for arm in ("isolated","bound","connected"):
        (out/f"{arm}.tsv").write_text("".join(str(r["trial"])+"\t"+(str(r["accept"])+"\t" if arm=="connected" else "")+r["input_hex"]+"\t"+r["output_hex"]+"\n" for r in rows(d,arm)))
def native(d,log):
    lines=log.read_text().splitlines()
    assert lines.count("PQGC_V36_NATIVE_DONE 48 1")==1
    assert [l for l in lines if l.startswith("PQGC_V36_SITE ")]==["PQGC_V36_SITE 14 21 6 173 42 21"]
    entries=[l.split()[1:] for l in lines if l.startswith("PQGC_V36_FIXTURE ")]
    assert len(entries)==48 and all(len(x)==4 for x in entries)
    by={(m,int(i)):(x,y) for m,i,x,y in entries};assert len(by)==48
    for arm in ("isolated","bound","connected"):
        for r in rows(d,arm):assert by[(arm,r["trial"])]==(r["input_sha256"],r["expected_output_sha256"])
    c=read(d/"comparison.json");assert c["trials"]==16 and c["file_log_parity"] and c["nonfree_gates"]==2221902 and c["ciphertext_bytes"]==35550432
    v28=read(HERE/"native_v28_native_receipt.json")
    row=next(r for r in v28["rows"] if r["profile"]=="slim" and r["transcript"]=="chain" and r["arithmetic"]=="rank256")
    assert row["extension_square_tags"]==14 and row["extension_generic_calls"]==1102 and row["extension_scalar_calls"]==2905
    assert 1102-894-75-12-28==93 and 2905-2654-144-8-21==78
    saving=16*(6*1350);assert saving==129600
    print(json.dumps({"schema":"pqgc01b-v36-native-connected-audit/v1","native_fixture_cases":48,"actual_running_claim_source_sites":1,"original_replay_base_muls_including_target":174,"original_replay_full_calls":42,"original_replay_scalar_calls":21,"actual_garbling_trials":16,"conditional_candidate_bytes":1079758176-saving,"conditional_saving_bytes":saving,"component":c,"scope":"Original running-claim replay and linked arithmetic. Enforced sums and transcript provenance remain supplied. No complete verifier or security qualification."},indent=2))
if __name__=="__main__":
    cmd=sys.argv[1]
    if cmd=="garble":old.garble("connected",Path(sys.argv[2]),Path(sys.argv[3]))
    elif cmd=="prepare":prepare(Path(sys.argv[2]),Path(sys.argv[3]))
    else:assert cmd=="native";native(Path(sys.argv[2]),Path(sys.argv[3]))
