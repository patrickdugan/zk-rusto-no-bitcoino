#!/usr/bin/env python3
"""V15 strict same-proof rank-plan audit and independent bounded parser."""
import hashlib
import json
import struct
import sys
from pathlib import Path
from compare_dag_integration import EXACT, FLAGS
from compare_assist import EXTRA_FLAGS
from compare_matrix_dag import parse as parse_dag
from compare_lane import SHAPES

ARMS=("factored-boundary","rank64","rank256")
BODY=(22597,21001,19712)
BASIS=(0,20507,19156)
XORS=(0,28171,51790)
CHANGED={"f128_mul_calls_including_inv","f128_mul_calls_excluding_inv",
    "unclassified_noninv_mul_calls","counted_mul_and_proxy","conditional_reciprocal_and_proxy",
    "conditional_subfield_table_bytes_16","matrix_discharge_native_muls","matrix_pair_support_groups"}
STABLE=tuple(k for k in EXACT if k not in CHANGED)
STABLE+=("dag_calls","dag_word_xors","dag_install_symbolic_columns","dag_negative_cases",
    "tensor_calls","tensor_body_muls","tensor_predicted_muls","tensor_prefix_mask","tensor_remaining_order_code",
    "assist_eq_calls","assist_eq_factors","assist_eq_muls","assist_dp_layers","assist_dp_muls","assist_dp_dot_muls")
def parse_rank(path):
    assert 24<=path.stat().st_size<=2*1024*1024
    raw=path.read_bytes()
    assert raw[:8]==b"PQGCRNK1"
    width,blocks=struct.unpack_from("<QQ",raw,8)
    assert width in (64,256) and blocks==16384//width
    pos=24;basis=refs=active=0
    def word():
        nonlocal pos
        assert pos+4<=len(raw)
        v=struct.unpack_from("<I",raw,pos)[0];pos+=4
        return v
    for h in range(blocks):
        n=word();assert n<=2*width
        basis+=n;active+=int(n>0)
        ids=set()
        for _ in range(n):
            ident=word();k=word()
            assert 2*h*width<=ident<2*(h+1)*width and ident not in ids
            ids.add(ident)
            assert 0<k<=2*width
            prev=-1
            for _ in range(k):
                j=word();assert prev<j<2*width
                prev=j
            refs+=k;assert refs<=150000
    assert pos==len(raw)
    return {"width":width,"rank":basis,"active":active,"coefficient_refs":refs,
        "coefficient_word_xors":refs-basis,"serialized_bytes":len(raw),
        "sha256":hashlib.sha256(raw).hexdigest()}
def audit(root):
    here=Path(__file__).resolve().parent
    old=json.loads((here/"native_v14_receipt.json").read_text())
    assert old["head"]=="39db6b2188de564c0cf176ba4e55ea1eeaa7a20b"
    assert old["conclusion"]==old["file_log_audit"]=="success" and old["native_exit"]==0
    v12=json.loads((here/"native_v12_receipt.json").read_text())
    for name in ("balanced","sequential"):
        filename="matrix_balanced_dag.bin" if name=="balanced" else "matrix_transpose_dag.bin"
        assert parse_dag(root/filename)==v12["comparison"][name+"_program"]
    ref={(r["profile"],r["transcript"]):r for r in old["rows"] if r["arithmetic"]=="factored-boundary"}
    assert len(ref)==4
    construction=json.loads((root/"rank-construction.json").read_text())
    assert construction==json.loads((here/"matrix_rank_receipt.json").read_text())
    assert construction["selected_k"]==2 and construction["numeric_contractions"]==8
    plans=[]
    for wanted in construction["plans"]:
        p=parse_rank(root/f'matrix_rank_{wanted["width"]}.bin')
        for k in ("width","rank","active","coefficient_refs","coefficient_word_xors"):
            assert p[k]==wanted[k]
        plans.append(p)
    assert (root/"hash-profile.exit").read_text().strip()=="0"
    lines=(root/"hash-profile.log").read_text().splitlines()
    rows=[json.loads(s[len("PQGC_PROFILE "):]) for s in lines if s.startswith("PQGC_PROFILE ")]
    by={(r["profile"],r["transcript"],r["arithmetic"]):r for r in rows}
    assert len(rows)==len(by)==12 and set(by)=={(p,t,a) for p,t in SHAPES for a in ARMS}
    result=[]
    for p,t in SHAPES:
        oldrow=ref[p,t];group=[]
        for i,arm in enumerate(ARMS):
            r=by[p,t,arm]
            assert r==json.loads((root/f"{p}-{t}-{arm}.json").read_text())
            assert r["schema"]=="pqgc01b-native-rank/v15"
            assert all(r[k]==oldrow[k] for k in STABLE)
            assert all(r[k] is True for k in FLAGS+EXTRA_FLAGS)
            assert r["complete_gate_count"] is False and r["pq_security_qualified"] is False
            assert r["same_proof_claim_parity"] is (i!=0)
            assert r["rank_calls"]==int(i!=0) and r["rank_body_muls"]==BODY[i]
            assert r["rank_basis_size"]==BASIS[i] and r["rank_coeff_word_xors"]==XORS[i]
            assert r["rank_certified_forms_per_plan"]==32768 and r["rank_negative_cases"]==8 and r["rank_numeric_cases"]==4
            assert r["matrix_pair_support_groups"]==(0 if i else 11194)
            assert r["matrix_hook_calls"]==1 and r["dag_calls"]==1 and r["dag_word_xors"]==88095
            d=BODY[0]-BODY[i]
            for k in ("f128_mul_calls_including_inv","f128_mul_calls_excluding_inv",
                      "unclassified_noninv_mul_calls","matrix_discharge_native_muls"):
                assert oldrow[k]-r[k]==d,(k,p,t,arm)
            for k in ("counted_mul_and_proxy","conditional_reciprocal_and_proxy"):
                assert oldrow[k]-r[k]==2187*d
            assert oldrow["conditional_subfield_table_bytes_16"]-r["conditional_subfield_table_bytes_16"]==16*837*d
            assert r["conditional_subfield_table_bytes_16"]==16*((r["unclassified_noninv_mul_calls"]+r["f128_inv_calls"])*837+r["hash_and_proxy"])
            samples=r["sorted_verify_us"]
            assert r["timing_repetitions"]==7 and len(samples)==7 and samples==sorted(samples) and samples[0]>0
            assert r["median_verify_us"]==samples[3]
            group.append(r)
        result.append({"profile":p,"transcript":t,"body_products":{r["arithmetic"]:r["rank_body_muls"] for r in group},
          "matrix_products":{r["arithmetic"]:r["matrix_discharge_native_muls"] for r in group},
          "conditional_table_bytes_16":{r["arithmetic"]:r["conditional_subfield_table_bytes_16"] for r in group},
          "median_verify_us":{r["arithmetic"]:r["median_verify_us"] for r in group},
          "timed_samples_us":{r["arithmetic"]:r["sorted_verify_us"] for r in group},
          "certification_us":{"rank64":group[0]["rank64_certify_us"],"rank256":group[0]["rank256_certify_us"]}})
    return {"schema":"pqgc01b-rank-comparison/v1","matched_proof_arms":12,"timed_verifications":84,
       "file_log_parity":True,"v14_arithmetic_replayed":True,"certified_forms_per_plan":32768,
       "rank_plan_mutations_rejected":32,"native_direct_contractions":32,"plans":plans,"rows":result,
       "scope":"Exact static joint slice decomposition and native proof parity; conditional ciphertext proxy only."}
if __name__=="__main__":
    print(json.dumps(audit(Path(sys.argv[1])),indent=2))
