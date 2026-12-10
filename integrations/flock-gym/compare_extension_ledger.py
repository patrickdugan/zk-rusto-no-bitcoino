#!/usr/bin/env python3
"""Exact V15 replay and source-classified F256/reciprocal cost audit."""
import json
import sys
from pathlib import Path
from compare_rank import parse_rank, ARMS
from compare_matrix_dag import parse as parse_dag
from compare_lane import SHAPES

def audit(root):
    here=Path(__file__).resolve().parent
    old=json.loads((here/"native_v15_receipt.json").read_text())
    assert old["head"]=="c1ca6f06d8de7e5fdc2c14af99edad9afbdc54e6"
    assert old["conclusion"]==old["file_log_audit"]=="success" and old["native_exit"]==0
    v12=json.loads((here/"native_v12_receipt.json").read_text())
    for name in ("balanced","sequential"):
        filename="matrix_balanced_dag.bin" if name=="balanced" else "matrix_transpose_dag.bin"
        assert parse_dag(root/filename)==v12["comparison"][name+"_program"]
    assert [parse_rank(root/f'matrix_rank_{w}.bin') for w in (64,256)]==old["comparison"]["plans"]
    assert (root/"hash-profile.exit").read_text().strip()=="0"
    lines=(root/"hash-profile.log").read_text().splitlines()
    rows=[json.loads(s[len("PQGC_PROFILE "):]) for s in lines if s.startswith("PQGC_PROFILE ")]
    by={(r["profile"],r["transcript"],r["arithmetic"]):r for r in rows}
    ref={(r["profile"],r["transcript"],r["arithmetic"]):r for r in old["rows"]}
    assert len(rows)==len(by)==len(ref)==12
    assert set(by)==set(ref)=={(p,t,a) for p,t in SHAPES for a in ARMS}
    result=[]
    for key,r in by.items():
        p,t,arm=key
        assert r==json.loads((root/f"{p}-{t}-{arm}.json").read_text())
        assert r["schema"]=="pqgc01b-native-extension-ledger/v20"
        # Every prior arithmetic, transcript, mutation and proof-size field
        # must replay exactly. Exclude only schema and wall-time fields.
        for k,v in ref[key].items():
            if k!="schema" and not k.endswith(("_us","_ms")):
                assert r[k]==v,(key,k,r[k],v)
        samples=r["sorted_verify_us"]
        assert len(samples)==7 and samples==sorted(samples) and samples[0]>0
        assert r["median_verify_us"]==samples[3]
        full=r["extension_full_calls"];scalar=r["extension_scalar_calls"]
        square=r["extension_square_tags"];fixed=r["extension_fixed_tags"]
        generic=r["extension_generic_calls"]
        assert full>0 and scalar>0 and generic==full-square-fixed>=0
        charged=3*full+2*scalar
        assert r["extension_charged_base_products"]==charged
        before_full=r["extension_full_before_tail"];before_scalar=r["extension_scalar_before_tail"]
        assert 0<=before_full<=full and 0<=before_scalar<=scalar
        tail=3*(full-before_full)+2*(scalar-before_scalar)
        assert r["extension_tail_base_products"]==tail<=r["pcs_inner_tail_native_muls"]
        remaining=r["unclassified_noninv_mul_calls"]-charged
        assert r["remaining_base_products"]==remaining>=0
        inv=r["f128_inv_calls"];zero=r["zero_inverse_inputs"]
        assert inv==r["captured_inverse_pairs"]==r["reciprocal_mutations_rejected"]
        assert 0<=zero<=inv
        proxy=16*(675*remaining+1443*generic+1350*scalar+1057*inv+r["hash_and_proxy"])
        assert r["conditional_extension_proxy_bytes_16"]==proxy
        prev=16*(675*(r["unclassified_noninv_mul_calls"]+inv)+r["hash_and_proxy"])
        assert prev-proxy==16*(582*generic+2025*(square+fixed)-382*inv)
        result.append({"profile":p,"transcript":t,"arithmetic":arm,
            "extension_full":full,"extension_generic":generic,"extension_scalar":scalar,
            "extension_square":square,"extension_fixed":fixed,
            "extension_base_products_before_tail":3*before_full+2*before_scalar,
            "extension_base_products_in_tail":tail,"other_base_products":remaining,
            "inverse_pairs":inv,"zero_inverse_inputs":zero,
            "conditional_675_proxy_bytes":prev,"conditional_extension_proxy_bytes":proxy,
            "conditional_savings_bytes":prev-proxy})
    for p,t in SHAPES:
        group=[r for r in result if r["profile"]==p and r["transcript"]==t]
        for k in ("extension_full","extension_generic","extension_scalar","extension_square","extension_fixed",
                  "extension_base_products_before_tail","extension_base_products_in_tail","inverse_pairs","zero_inverse_inputs"):
            assert len({r[k] for r in group})==1,(p,t,k)
    return {"schema":"pqgc01b-extension-ledger-comparison/v1","matched_proof_arms":12,
        "exact_v15_replay":True,"file_log_parity":True,
        "captured_inverse_pairs":sum(r["inverse_pairs"] for r in result),
        "rows":result,"scope":"Native operator/source ledger; circuit-derived unit costs; inverse values checked outside native verification, not bound into a complete garbled verifier."}

if __name__=="__main__":
    print(json.dumps(audit(Path(sys.argv[1])),indent=2))
