#!/usr/bin/env python3
"""V35 uses the V33 garbler and strict audit with the newly registered connected shape."""
import hashlib,json,sys
from pathlib import Path
import compare_tail_v33 as old
HERE=Path(__file__).resolve().parent
def read(p):return json.loads(p.read_text())
def expected(arm,d):
    assert arm=="connected"
    a=read(d/"construction.json")
    assert a["schema"]=="pqgc01b-connected-basis-expansion/v35"
    assert (a["inputs"],a["outputs"],a["gates"],a["ands"])==(18884,257,69530072,2157198)
    assert a["topology_checks"]==a["gates"] and a["basis_output_bit_checks"]==32768 and a["induced_output_bit_checks"]==98304 and a["final_output_bit_checks"]==4112
    assert a["correct_claims"]==a["incorrect_claims"]==8
    assert a["serialized_bytes"]==24+4*257+12*a["gates"]
    assert len(a["stages"])==5 and a["stages"][0]=={"name":"lane","inputs":5120,"outputs":2048,"gates":1250883,"ands":26673,"first_gate_wire":18886}
    p=read(HERE/"bind_residual_v33_receipt.json");first=18886+1250883
    for s,m in zip(a["stages"][1:4],p["modules"],strict=True):
        assert (s["name"],s["inputs"],s["outputs"],s["gates"],s["ands"],s["first_gate_wire"])==(m["name"],len(m["inputs"]),m["outputs"],m["gates"],m["ands"],first)
        first+=m["gates"]
    assert a["stages"][4]=={"name":"direct","inputs":20352,"outputs":257,"gates":p["tail_gates"],"ands":p["tail_ands"],"first_gate_wire":first}
    return a["inputs"],a["outputs"],a["gates"],a["ands"],a["serialized_bytes"]
old.expected=expected
def fixture_rows(d,arm):
    if arm=="connected":return old.fixtures(arm,d,18884,257)
    f=read(d/f"{arm}-fixtures.json");assert f["schema"]=="pqgc01b-original-basis-fixtures/v34" and f["mode"]==arm
    rows=f["rows"];assert len(rows)==16
    for i,r in enumerate(rows):
        assert r["trial"]==i
        b=bytes.fromhex(r["input_hex"]);o=bytes.fromhex(r["output_hex"])
        assert len(b)==640 and len(o)==256 and old.sha(b)==r["input_sha256"] and old.sha(o)==r["expected_output_sha256"]
    return rows
def prepare(d,out):
    expected("connected",d);out.mkdir(parents=True,exist_ok=True)
    for arm in ("dense","lane","connected"):
        rows=fixture_rows(d,arm)
        (out/f"{arm}.tsv").write_text("".join(str(r["trial"])+"\t"+(str(r["accept"])+"\t" if arm=="connected" else "")+r["input_hex"]+"\t"+r["output_hex"]+"\n" for r in rows))
def native(d,log):
    lines=log.read_text().splitlines()
    assert lines.count("PQGC_V35_NATIVE_DONE 48 1")==1
    assert [l for l in lines if l.startswith("PQGC_V35_SITE ")]==["PQGC_V35_SITE lane 0 1 15 6 12 3 84 12 8 32"]
    entries=[l.split()[1:] for l in lines if l.startswith("PQGC_V35_FIXTURE ")]
    assert len(entries)==48 and all(len(x)==4 for x in entries)
    by={(m,int(i)):(x,y) for m,i,x,y in entries};assert len(by)==48
    for arm in ("dense","lane","connected"):
        for r in fixture_rows(d,arm):assert by[(arm,r["trial"])]==(r["input_sha256"],r["expected_output_sha256"])
    c=read(d/"comparison.json")
    assert c["trials"]==16 and c["file_log_parity"] and c["nonfree_gates"]==2157198 and c["ciphertext_bytes"]==34515168
    # V28 native original full/scalar and remaining base budget. V32 and V33 source sites are distinct.
    v28=read(HERE/"native_v28_native_receipt.json")
    row=next(r for r in v28["rows"] if r["profile"]=="slim" and r["transcript"]=="chain" and r["arithmetic"]=="rank256")
    assert (row["extension_generic_calls"],row["extension_scalar_calls"],row["remaining_base_products"])==(1102,2905,46064)
    assert 1102-894-75-12==121 and 2905-2654-144-8==99
    assert row["pcs_inner_tail_native_muls"]==16844
    saving=16*(12*1443+8*1350+32*675-26673)
    assert saving==368688
    print(json.dumps({"schema":"pqgc01b-v35-native-connected-audit/v1","native_fixture_cases":48,"actual_merged_callback_sites":1,"actual_source_base_muls":84,"actual_source_full_calls":12,"actual_source_scalar_calls":8,"actual_garbling_trials":16,"conditional_candidate_bytes":1080126864-saving,"conditional_saving_bytes":saving,"component":c,"scope":"Source-site and physically connected residual relation only. No complete verifier acceptance, malicious-garbling or PQ qualification."},indent=2))
if __name__=="__main__":
    cmd=sys.argv[1]
    if cmd=="garble":old.garble("connected",Path(sys.argv[2]),Path(sys.argv[3]))
    elif cmd=="prepare":prepare(Path(sys.argv[2]),Path(sys.argv[3]))
    else:assert cmd=="native";native(Path(sys.argv[2]),Path(sys.argv[3]))
