#!/usr/bin/env python3
"""Audit V13 same-proof sparse row-tensor scheduling against measured V12."""
import json
import sys
from pathlib import Path
from compare_dag_integration import EXACT, FLAGS
from compare_matrix_dag import parse
from compare_lane import SHAPES

ARMS=("balanced-dag","shared-all","tensor-dp")
COSTS=(16320,11961,11801)
PREFIX=(0,255,248)
ORDER=(0,0,306)
CHANGED={"f128_mul_calls_including_inv","f128_mul_calls_excluding_inv",
    "unclassified_noninv_mul_calls","counted_mul_and_proxy","conditional_reciprocal_and_proxy",
    "conditional_subfield_table_bytes_16","matrix_discharge_native_muls"}
STABLE=tuple(k for k in EXACT if k not in CHANGED)
def main():
    root=Path(sys.argv[1])
    here=Path(__file__).resolve().parent
    old=json.loads((here/"native_v12_receipt.json").read_text())
    assert old["conclusion"]==old["file_log_audit"]=="success"
    reference={(r["profile"],r["transcript"]):r for r in old["rows"] if r["arithmetic"]=="balanced-dag"}
    assert len(reference)==4
    assert parse(root/"matrix_balanced_dag.bin")==old["comparison"]["balanced_program"]
    assert parse(root/"matrix_transpose_dag.bin")==old["comparison"]["sequential_program"]
    assert (root/"hash-profile.exit").read_text().strip()=="0"
    lines=(root/"hash-profile.log").read_text().splitlines()
    assert "PQGC_TENSOR_CHECK cases=144 arms=3" in lines
    rows=[json.loads(s[len("PQGC_PROFILE "):]) for s in lines if s.startswith("PQGC_PROFILE ")]
    by={(r["profile"],r["transcript"],r["arithmetic"]):r for r in rows}
    assert len(rows)==len(by)==12 and set(by)=={(p,t,a) for p,t in SHAPES for a in ARMS}
    result=[]
    for p,t in SHAPES:
        oldrow=reference[p,t]
        group=[]
        for i,arm in enumerate(ARMS):
            r=by[p,t,arm]
            assert r==json.loads((root/f"{p}-{t}-{arm}.json").read_text())
            assert r["schema"]=="pqgc01b-native-tensor/v13"
            assert all(r[k]==oldrow[k] for k in STABLE)
            assert all(r[k] is True for k in FLAGS)
            assert r["complete_gate_count"] is False and r["pq_security_qualified"] is False
            assert r["same_proof_claim_parity"] is (i!=0)
            assert r["matrix_hook_calls"]==1 and r["dag_calls"]==1 and r["dag_word_xors"]==88095
            assert r["dag_install_symbolic_columns"]==32768 and r["dag_negative_cases"]==4
            assert r["tensor_calls"]==int(i!=0)
            assert r["tensor_body_muls"]==COSTS[i]
            assert r["tensor_predicted_muls"]==(COSTS[i] if i else 0)
            assert r["tensor_prefix_mask"]==PREFIX[i] and r["tensor_remaining_order_code"]==ORDER[i]
            d=COSTS[0]-COSTS[i]
            for k in ("f128_mul_calls_including_inv","f128_mul_calls_excluding_inv",
                "unclassified_noninv_mul_calls","matrix_discharge_native_muls"):
                assert oldrow[k]-r[k]==d
            for k in ("counted_mul_and_proxy","conditional_reciprocal_and_proxy"):
                assert oldrow[k]-r[k]==2187*d
            assert oldrow["conditional_subfield_table_bytes_16"]-r["conditional_subfield_table_bytes_16"]==16*837*d
            assert r["conditional_subfield_table_bytes_16"]==16*((r["unclassified_noninv_mul_calls"]+r["f128_inv_calls"])*837+r["hash_and_proxy"])
            samples=r["sorted_verify_us"]
            assert r["timing_repetitions"]==7 and len(samples)==7 and samples==sorted(samples) and samples[0]>0
            assert r["median_verify_us"]==samples[3]
            group.append(r)
        result.append({"profile":p,"transcript":t,
          "tensor_products":{r["arithmetic"]:r["tensor_body_muls"] for r in group},
          "matrix_products":{r["arithmetic"]:r["matrix_discharge_native_muls"] for r in group},
          "conditional_table_bytes_16":{r["arithmetic"]:r["conditional_subfield_table_bytes_16"] for r in group},
          "median_verify_us":{r["arithmetic"]:r["median_verify_us"] for r in group},
          "timed_samples_us":{r["arithmetic"]:r["sorted_verify_us"] for r in group},
          "tensor_plan_build_us":group[0]["tensor_plan_build_us"]})
    print(json.dumps({"schema":"pqgc01b-tensor-comparison/v1","matched_proof_arms":12,
      "timed_verifications":84,"native_tensor_microcases":144,"file_log_parity":True,
      "v12_arithmetic_replayed":True,"rows":result,
      "scope":"Exact fixed-support tensor contraction; native counts and conditional primitive table estimate only."},indent=2))
if __name__=="__main__":
    main()
