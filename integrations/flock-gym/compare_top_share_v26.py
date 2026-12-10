#!/usr/bin/env python3
"""V26 exact V23 replay and ordered-child consistency diagnostic."""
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
    sharing=json.loads((HERE/"top_share_v26_receipt.json").read_text())
    assert sharing["schema"]=="pqgc01b-top-sharing/v26" and len(sharing["rows"])==6
    assert sharing["totals"]["slim"]["ciphertext_savings_bytes_16"]==13014464
    assert sharing["totals"]["fast"]["ciphertext_savings_bytes_16"]==28602480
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
        assert x["schema"]=="pqgc01b-native-cap-top-sharing/v26"
        assert x==json.loads((root/("-".join(k)+".json")).read_text())
        for field,value in prev[k].items():
            if field!="schema" and not field.endswith(("_us","_ms")):
                assert x[field]==value,(k,field)
        specs=[z for z in r["rows"] if z["profile"]==p]
        levels=x["cap_levels"];assert len(levels)==len(specs)==3
        details=[];leaf_hist={};candidate_ok=True
        for actual,s in zip(levels,specs,strict=True):
            for field in ("d","q","cap_depth","cap_nodes","summand_depths","leaf_bytes","path_siblings"):
                assert actual[field]==s[field],(k,s["level"],field,actual[field],s[field])
            q=s["q"];cap=s["cap_nodes"];path=s["path_depth"]
            u=actual["unique_leaves"];nodes=actual["unique_parent_nodes_by_height"]
            assert type(u) is int and cap<=u<=q
            assert len(nodes)==path and all(type(v) is int and cap<=v<=u for v in nodes)
            assert all(a>=b for a,b in zip([u]+nodes,nodes))
            assert actual["used_cap_nodes"]==cap and nodes[-1]==cap
            anchors=actual["top_anchor_hash_matches"]
            matches=actual["top_secondary_pair_matches"]
            conflicts=actual["top_secondary_conflicts"]
            assert 0<=anchors<=cap and 0<=matches<=q-cap and conflicts==q-cap-matches
            assert actual["top_raw_replay_parent_hashes"]==q*(path-1)+cap
            assert actual["top_candidate_accepts"] is (anchors==cap and conflicts==0)
            candidate_ok &= actual["top_candidate_accepts"]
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
        saved=sharing["totals"][p]["ciphertext_savings_bytes_16"]
        out.append({"profile":p,"transcript":t,"arithmetic":a,"levels":details,
            "candidate_accepts_actual_proof":candidate_ok,
            "candidate_saved_parent_hashes":sharing["totals"][p]["hashes_saved"],
            "candidate_ciphertext_savings_bytes_16":saved,
            "conditional_candidate_proxy_bytes":earlier+extra-saved if candidate_ok else None,
            "gross_repeated_compression_count":sum(z["gross_repeated_compression_count"] for z in details),
            "explicit_cap_path_overhead_bytes_16":extra,
            "prior_conditional_deterministic_inverse_proxy_bytes":earlier,
            "conditional_proxy_plus_explicit_cap_path_bytes":earlier+extra})
    for p in ("fast","slim"):
        for t in ("tree","chain"):
            g=[z for z in out if z["profile"]==p and z["transcript"]==t]
            assert len(g)==3 and all(z["levels"]==g[0]["levels"] for z in g)
    print(json.dumps({"schema":"pqgc01b-native-top-sharing-comparison/v26","matched_proof_arms":12,
        "exact_v23_replay":True,"file_log_parity":True,"actual_geometry_matched":True,"candidate_accepting_arms":sum(x["candidate_accepts_actual_proof"] for x in out),"rows":out,
        "scope":"Exact V23 replay with separate diagnostic top-pair consistency on synthetic native proofs. Candidate estimate conditional on stronger predicate, not full circuit measurement. Other repeated positions get no discount."},indent=2))

if __name__=="__main__":
    assert len(sys.argv)==2
    native(Path(sys.argv[1]))
