#!/usr/bin/env python3
"""Audit V14 exact endpoint/transition savings against the green V13 ledger."""
import json
import sys
from pathlib import Path
from compare_dag_integration import EXACT, FLAGS
from compare_matrix_dag import parse
from compare_lane import SHAPES

ARMS=("tensor-dp","linear-eq","factored-boundary")
CHANGED={"f128_mul_calls_including_inv","f128_mul_calls_excluding_inv",
    "unclassified_noninv_mul_calls","counted_mul_and_proxy","conditional_reciprocal_and_proxy",
    "conditional_subfield_table_bytes_16","pcs_assist_native_muls"}
STABLE=tuple(k for k in EXACT if k not in CHANGED)
STABLE+=("dag_calls","dag_word_xors","dag_install_symbolic_columns","dag_negative_cases",
    "tensor_calls","tensor_body_muls","tensor_predicted_muls",
    "tensor_prefix_mask","tensor_remaining_order_code")
EXTRA_FLAGS=("modified_dual_value_rejected","modified_anchor_round_rejected")
def audit(root):
    here=Path(__file__).resolve().parent
    old=json.loads((here/"native_v13_receipt.json").read_text())
    assert old["head"]=="3796889ae071166c0de315b3d4065ae45b8e56c6"
    assert old["conclusion"]==old["file_log_audit"]=="success" and old["native_exit"]==0
    v12=json.loads((here/"native_v12_receipt.json").read_text())
    reference={(r["profile"],r["transcript"]):r for r in old["rows"] if r["arithmetic"]=="tensor-dp"}
    assert len(reference)==4
    for name in ("balanced","sequential"):
        filename="matrix_balanced_dag.bin" if name=="balanced" else "matrix_transpose_dag.bin"
        assert parse(root/filename)==v12["comparison"][name+"_program"]
    assert (root/"hash-profile.exit").read_text().strip()=="0"
    lines=(root/"hash-profile.log").read_text().splitlines()
    assert "PQGC_ASSIST_CHECK transition_cases=272 eq_cases=128" in lines
    rows=[json.loads(s[len("PQGC_PROFILE "):]) for s in lines if s.startswith("PQGC_PROFILE ")]
    by={(r["profile"],r["transcript"],r["arithmetic"]):r for r in rows}
    assert len(rows)==len(by)==12 and set(by)=={(p,t,a) for p,t in SHAPES for a in ARMS}
    result=[]
    for p,t in SHAPES:
        oldrow=reference[p,t]
        group=[]
        base=by[p,t,ARMS[0]]
        assert all(base[k]==oldrow[k] for k in EXACT)
        eq_factors=base["assist_eq_factors"]
        layers=base["assist_dp_layers"]
        assert base["assist_eq_calls"]>0 and eq_factors>0 and layers>0 and base["assist_dp_dot_muls"]>0
        assert eq_factors>=128*(base["pcs_m"]-7)
        for i,arm in enumerate(ARMS):
            r=by[p,t,arm]
            assert r==json.loads((root/f"{p}-{t}-{arm}.json").read_text())
            assert r["schema"]=="pqgc01b-native-assist/v14"
            assert all(r[k]==oldrow[k] for k in STABLE)
            assert all(r[k] is True for k in FLAGS+EXTRA_FLAGS)
            assert r["complete_gate_count"] is False and r["pq_security_qualified"] is False
            assert r["same_proof_claim_parity"] is (i!=0)
            assert r["matrix_hook_calls"]==1 and r["dag_calls"]==1 and r["dag_word_xors"]==88095
            assert r["matrix_discharge_native_muls"]==34460 and r["tensor_body_muls"]==11801
            assert r["tensor_calls"]==1 and r["tensor_prefix_mask"]==248
            for k in ("assist_eq_calls","assist_eq_factors","assist_dp_layers","assist_dp_dot_muls"):
                assert r[k]==base[k],(k,p,t,arm)
            assert r["assist_eq_muls"]==eq_factors*(1 if i>=1 else 3)
            assert r["assist_dp_muls"]==layers*(18 if i>=2 else 52)
            d=(2*eq_factors if i>=1 else 0)+(34*layers if i>=2 else 0)
            for k in ("f128_mul_calls_including_inv","f128_mul_calls_excluding_inv",
                      "unclassified_noninv_mul_calls","pcs_assist_native_muls"):
                assert oldrow[k]-r[k]==d,(k,p,t,arm)
            for k in ("counted_mul_and_proxy","conditional_reciprocal_and_proxy"):
                assert oldrow[k]-r[k]==2187*d
            assert oldrow["conditional_subfield_table_bytes_16"]-r["conditional_subfield_table_bytes_16"]==16*837*d
            assert r["conditional_subfield_table_bytes_16"]==16*((r["unclassified_noninv_mul_calls"]+r["f128_inv_calls"])*837+r["hash_and_proxy"])
            samples=r["sorted_verify_us"]
            assert r["timing_repetitions"]==7 and len(samples)==7 and samples==sorted(samples) and samples[0]>0
            assert r["median_verify_us"]==samples[3]
            group.append(r)
        result.append({"profile":p,"transcript":t,"eq_factors":eq_factors,"boundary_layers":layers,
            "eq_products":{r["arithmetic"]:r["assist_eq_muls"] for r in group},
            "boundary_products":{r["arithmetic"]:r["assist_dp_muls"] for r in group},
            "assist_products":{r["arithmetic"]:r["pcs_assist_native_muls"] for r in group},
            "conditional_table_bytes_16":{r["arithmetic"]:r["conditional_subfield_table_bytes_16"] for r in group},
            "median_verify_us":{r["arithmetic"]:r["median_verify_us"] for r in group},
            "timed_samples_us":{r["arithmetic"]:r["sorted_verify_us"] for r in group}})
    return {"schema":"pqgc01b-assist-comparison/v1","matched_proof_arms":12,
        "timed_verifications":84,"native_transition_cases":272,"native_eq_cases":128,
        "file_log_parity":True,"v13_arithmetic_replayed":True,
        "targeted_assist_mutations_rejected":24,"rows":result,
        "scope":"Exact assist algebra; native counts and conditional primitive table proxy only."}
if __name__=="__main__":
    print(json.dumps(audit(Path(sys.argv[1])),indent=2))
