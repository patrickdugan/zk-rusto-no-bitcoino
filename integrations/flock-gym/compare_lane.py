#!/usr/bin/env python3
"""Strict V8 receipt audit and replay of the V7 file-audit predicates from logged rows."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ARMS=("butterfly","cached-support","cached-lane-factor")
SHAPES=[(p,t) for p in ("fast","slim") for t in ("tree","chain")]
HASH=("merkle_leaf_calls","merkle_leaf_compressions","merkle_pair_calls","fs_squeezes","fs_squeezed_bytes","fs_tree_schedule_rows","fs_chain_compressions","pow_calls","fused_pow","standalone_pow","hash_and_proxy")
FIXED=("proof_bundle_bytes","f128_inv_calls","fixed_moore_mul_calls","explicit_frobenius_square_calls","piop_native_muls","pcs_precoeff_native_muls","pcs_coefficient_native_muls","pcs_assist_native_muls","lane_contraction_calls","lane_words","lane_rows","lane_live_sum")
FLAGS=("wrong_domain_rejected","wrong_cap_rejected","modified_lincheck_vector_rejected","modified_l0_word_rejected","trailing_byte_rejected","merkle_kind_coverage")
def key(r):
    return (r["profile"],r["transcript"],r["arithmetic"])
def require_rows(rows,arms):
    expected={(p,t,a) for p,t in SHAPES for a in arms}
    actual={key(r):r for r in rows}
    assert len(rows)==len(actual)==len(expected) and set(actual)==expected, "missing/duplicate/unregistered rows"
    return actual
def replay_v7():
    here=Path(__file__).resolve().parent
    archived=json.loads((here/"native_v7_receipt.json").read_text())
    assert archived["native_process_exit"]==0 and archived["workflow_conclusion"]=="failure"
    rows=require_rows(archived["rows"],("butterfly","support-pruned","grouped-bilinear"))
    with tempfile.TemporaryDirectory() as directory:
        root=Path(directory)
        for k,r in rows.items():
            (root/("-".join(k)+".json")).write_text(json.dumps(r))
        p=subprocess.run([sys.executable,str(here/"compare_matrix.py"),str(root)],check=True,capture_output=True,text=True)
        result=json.loads(p.stdout)
        assert result["matched_proof_arms"]==12
        expected=json.loads((here/"native_v7_log_comparison.json").read_text())
        for r,e in zip(result["rows"],expected["rows"],strict=True):
            assert all(r[k]==e[k] for k in e)
        return {"source":"archived native job log, reconstructed receipt filenames in temporary directory","historical_workflow_conclusion":"failure","replayed_audit":result}
def audit(root):
    assert (root/"hash-profile.exit").read_text().strip()=="0"
    logrows=[]
    for line in (root/"hash-profile.log").read_text().splitlines():
        if line.startswith("PQGC_PROFILE "):
            logrows.append(json.loads(line[len("PQGC_PROFILE "):]))
    logged=require_rows(logrows,ARMS)
    out=[]
    for p,t in SHAPES:
        group=[]
        for a in ARMS:
            r=json.loads((root/f"{p}-{t}-{a}.json").read_text())
            assert r==logged[(p,t,a)], "native file/log discrepancy"
            assert r["schema"]=="pqgc01b-native-lane/v8" and key(r)==(p,t,a)
            assert r["blocks"]==256 and r["m"]==22 and all(r[k] is True for k in FLAGS)
            assert r["complete_gate_count"] is False and r["pq_security_qualified"] is False
            assert r["same_proof_claim_parity"] is (a!="butterfly")
            assert r["matrix_hook_calls"]==(0 if a=="butterfly" else 1)
            assert r["fixed_moore_mul_calls"]==32768 and r["lane_contraction_calls"]>0
            words,rows,live=r["lane_words"],r["lane_rows"],r["lane_live_sum"]
            assert words>0 and rows>0 and live>0
            assert r["lane_body_muls"]==(words+2*live if a=="cached-lane-factor" else 2*words+2*rows)
            assert r["conditional_subfield_table_bytes_16"]==16*((r["unclassified_noninv_mul_calls"]+r["f128_inv_calls"])*837+r["hash_and_proxy"])
            group.append(r)
        a,b,c=group
        assert a["matrix_discharge_native_muls"]==49469
        assert b["matrix_discharge_native_muls"]==c["matrix_discharge_native_muls"]==38979
        for r in (b,c):
            assert all(a[k]==r[k] for k in HASH+FIXED)
            md=a["matrix_discharge_native_muls"]-r["matrix_discharge_native_muls"]
            ld=a["lane_body_muls"]-r["lane_body_muls"]
            assert md+ld==a["f128_mul_calls_including_inv"]-r["f128_mul_calls_including_inv"]
            assert md+ld==a["unclassified_noninv_mul_calls"]-r["unclassified_noninv_mul_calls"]
            assert ld==a["pcs_inner_tail_native_muls"]-r["pcs_inner_tail_native_muls"]
            assert r["matrix_active_rows"]==11707 and r["matrix_active_cols"]==11195
        assert all(b[k]==c[k] for k in ("matrix_a_support_groups","matrix_b_support_groups","matrix_pair_support_groups"))
        out.append({"profile":p,"transcript":t,"matrix_products":{r["arithmetic"]:r["matrix_discharge_native_muls"] for r in group},
          "lane_products":{r["arithmetic"]:r["lane_body_muls"] for r in group},"lane_words":a["lane_words"],
          "lane_rows":a["lane_rows"],"lane_live_sum":a["lane_live_sum"],"lane_products_saved":b["lane_body_muls"]-c["lane_body_muls"],
          "conditional_table_bytes_16":{r["arithmetic"]:r["conditional_subfield_table_bytes_16"] for r in group},
          "verify_ms_single_run":{r["arithmetic"]:r["verify_ms"] for r in group},"matrix_plan_build_us":a["matrix_plan_build_us"]})
    return {"schema":"pqgc01b-lane-comparison/v1","matched_proof_arms":12,"file_log_parity":True,"rows":out,
      "scope":"Native arithmetic counts and conditional primitive table proxy; no complete garbling or PQ qualification."}
if __name__=="__main__":
    if sys.argv[1]=="--archive":
        print(json.dumps(replay_v7(),indent=2))
    else:
        print(json.dumps(audit(Path(sys.argv[1])),indent=2))
