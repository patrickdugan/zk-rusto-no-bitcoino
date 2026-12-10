#!/usr/bin/env python3
"""Exact V26 native replay, restricted-source ledger and isolated actual circuit audit."""
import hashlib
import json
import re
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
PINS=("af374b4a5bb5a805ecaea749c61ff446986e8f10","795666a6ab0912b876aad3ef35b7f9dc187574dc")
FLAGS=("complete_verifier_garbled","malicious_garbling_qualified","label_acquisition_qualified","pq_security_qualified","production_ready")
def read(path):return json.loads(path.read_text())
def sha(b):return hashlib.sha256(b).hexdigest()
def native(root):
    old=read(HERE/"native_v26_receipt.json")
    assert old["head"]=="7162a831f7f09561af899ce19de0a1dcdce5fa5e"
    assert old["conclusion"]==old["file_log_audit"]=="success"
    assert old["comparison"]["candidate_accepting_arms"]==12
    spec=read(HERE/"restricted_query_v28_receipt.json")
    assert spec["schema"]=="pqgc01b-restricted-query-scalar/v28" and len(spec["shapes"])==87
    caps=read(HERE/"cap_endpoints_v25_receipt.json")["rows"]
    def key(x):return (x["profile"],x["transcript"],x["arithmetic"])
    prev={key(x):x for x in old["rows"]}
    priors={key(x):x for x in old["comparison"]["rows"]}
    assert (root/"hash-profile.exit").read_text().strip()=="0"
    rows=[json.loads(x[len("PQGC_PROFILE "):]) for x in (root/"hash-profile.log").read_text().splitlines() if x.startswith("PQGC_PROFILE ")]
    by={key(x):x for x in rows}
    assert len(rows)==len(by)==len(prev)==len(priors)==12 and set(by)==set(prev)==set(priors)
    result=[]
    for k,r in by.items():
        p,t,a=k
        assert r["schema"]=="pqgc01b-native-restricted-query/v28"
        assert r==read(root/("-".join(k)+".json"))
        for field,value in prev[k].items():
            if field!="schema" and not field.endswith(("_us","_ms")):
                assert r[field]==value,(k,field)
        levels=r["residual_shapes"]
        expected=[x for x in spec["rows"] if x["profile"]==p]
        geometry=[x for x in caps if x["profile"]==p]
        assert len(levels)==len(expected)==len(geometry)==3
        for actual,s,g in zip(levels,expected,geometry,strict=True):
            for field in ("level","q","d","log_cols","fixed","residual_log","restricted_scalar_calls","identity_full_products"):
                assert actual[field]==s[field],(k,field,actual[field],s[field])
            assert actual["summand_depths"]==g["summand_depths"]
            assert actual["native_query_columns_checked"]==99
            assert actual["full_calls"]==s["q"]*s["fixed"]
            assert actual["weight_scalar_calls"]==s["q"]
            assert actual["scalar_calls"]==s["restricted_scalar_calls"]+s["q"]
            assert actual["eq_products"]==2**(s["q"]-1).bit_length()-1
            assert actual["base_products"]==3*actual["full_calls"]+2*actual["scalar_calls"]+actual["eq_products"]
        def total(field):return sum(x[field] for x in levels)
        assert total("base_products")==r["novel_total_native_muls"]
        assert sum(2*x["q"]*(1<<x["residual_log"]) for x in levels)==r["novel_tail_native_muls"]
        assert sum(x["q"] for x in levels)==r["novel_queries"]
        assert r["novel_map_native_muls"]==r["novel_total_invs"]==0
        assert total("scalar_calls")<=r["extension_scalar_calls"]
        assert total("full_calls")<=r["extension_generic_calls"]
        assert total("identity_full_products")<=total("full_calls")
        saving=sum(x["table_savings_bytes_16"] for x in expected)
        assert saving==16*(1350*total("restricted_scalar_calls")-sum(x["specialized_scalar_ands"] for x in expected)+1443*total("identity_full_products"))
        assert saving=={"slim":40949616,"fast":99308528}[p]
        prior=priors[k]["conditional_candidate_proxy_bytes"]
        assert prior is not None and priors[k]["candidate_accepts_actual_proof"]
        result.append({"profile":p,"transcript":t,"arithmetic":a,
          "levels":levels,"restricted_scalar_calls":total("restricted_scalar_calls"),
          "identity_full_products":total("identity_full_products"),
          "prior_conditional_bytes":prior,"conditional_specialization_saving_bytes":saving,
          "conditional_restricted_query_candidate_bytes":prior-saving})
    for p in ("fast","slim"):
        for t in ("tree","chain"):
            g=[x for x in result if x["profile"]==p and x["transcript"]==t]
            assert len(g)==3 and all(x["levels"]==g[0]["levels"] for x in g)
    print(json.dumps({"schema":"pqgc01b-native-restricted-query-comparison/v28","matched_proof_arms":12,"exact_v26_replay":True,"file_log_parity":True,
      "native_columns_checked":12*3*99,"rows":result,"scope":"Source-site counts and native map parity. Circuit-derived specialized costs; no complete residual or full verifier garbling."},indent=2))
def garbling(root,nets):
    spec=read(HERE/"restricted_bristol_v28_receipt.json")
    assert spec==read(nets/"construction.json")
    reports={};hashes=set();by={}
    for a in spec["rows"]:
        if a["and_gates"]==0:continue
        arm=f'q{a["d"]}_{a["c"]}_{a["k"]}';d=root/arm
        assert (d/"run.exit").read_text().strip()=="0"
        r=read(d/f"{arm}.json")
        log=[json.loads(x[len("PQGC_RESTRICTED_GARBLE_SUMMARY "):]) for x in (d/"run.log").read_text().splitlines() if x.startswith("PQGC_RESTRICTED_GARBLE_SUMMARY ")]
        assert log==[r] and r["schema"]=="pqgc01b-restricted-garbling/v28" and r["arm"]==arm
        assert (r["gsv_rev"],r["trace05b_rev"])==PINS and r["gate_hasher"]=="AES-CCR" and r["label_bytes"]==16
        assert (r["input_bits"],r["output_bits"],r["gates"],r["nonfree_gates"])==(a["inputs"],a["outputs"],a["gates"],a["and_gates"])
        assert r["netlist_sha256"]==sha((nets/f"{arm}.bristol").read_bytes())
        assert r["trials"]==len(r["rows"])==32 and r["ciphertext_bytes"]==16*a["and_gates"]
        assert r["parser_negative_cases"]==6 and r["peak_process_rss_bytes"]>0
        assert all(r[k] is False for k in FLAGS)
        for i,t in enumerate(r["rows"]):
            assert t["trial"]==i and t["ciphertext_records"]==r["nonfree_gates"] and t["ciphertext_bytes"]==r["ciphertext_bytes"]
            assert t["authenticated_input_wires"]==a["inputs"] and t["authenticated_output_wires"]==128
            assert t["predicate_bits"] is None and t["inverse_reference_sha256"] is None
            assert t["cross_session_input_rejected"] is (i>0)
            assert t["seed_replay_and_three_ct_mutations_checked"] is (i==0)
            assert all(t[k] is True for k in ("wrong_bit_rejected","wrong_label_rejected","wrong_index_rejected","wrong_output_commitment_rejected"))
            for k in ("ciphertext_sha256","ciphertext_blake3","ciphertext_merkle_root","input_sha256","expected_output_sha256","first_input_word_sha256"):
                assert re.fullmatch(r"[0-9a-f]{64}",t[k])
            assert t["ciphertext_sha256"] not in hashes;hashes.add(t["ciphertext_sha256"])
        for k in ("garble_ns","evaluate_ns","trace_evaluate_ns"):
            times=sorted(t[k] for t in r["rows"]);assert times[0]>0 and r["median_"+k]==(times[15]+times[16])//2
        reports[arm]={k:r[k] for k in ("input_bits","output_bits","gates","nonfree_gates","ciphertext_bytes","median_garble_ns","median_evaluate_ns","median_trace_evaluate_ns","peak_process_rss_bytes")}
        by[arm]=r["rows"]
    assert len(hashes)==128 and len(by)==4
    for arm in ("q11_6_2","q11_6_4"):
        assert [t["input_sha256"] for t in by[arm]]==[t["input_sha256"] for t in by["q11_6_0"]]
    print(json.dumps({"schema":"pqgc01b-restricted-garbling-comparison/v28","trials":128,"arms":reports,"file_log_parity":True,
       "scope":"Actual four nonzero-AND affine scalar fragments with independent subspace-product oracle. Zero-AND fragment parsed only; complete residual and verifier pending."},indent=2))
if __name__=="__main__":
    if sys.argv[1]=="native":
        assert len(sys.argv)==3;native(Path(sys.argv[2]))
    else:
        assert sys.argv[1]=="garbling" and len(sys.argv)==4;garbling(*map(Path,sys.argv[2:]))
