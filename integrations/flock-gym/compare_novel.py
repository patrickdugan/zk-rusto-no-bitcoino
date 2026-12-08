#!/usr/bin/env python3
"""Audit the V9 three-arm same-proof experiment and exact V8 baseline replay."""
import json
import sys
from pathlib import Path
from compare_lane import SHAPES, HASH, FLAGS

ARMS=("lane-factor","novel-linear","novel-seeded")
STABLE=HASH+("proof_bundle_bytes","fixed_moore_mul_calls","explicit_frobenius_square_calls",
    "piop_native_muls","matrix_discharge_native_muls","pcs_precoeff_native_muls","pcs_coefficient_native_muls","pcs_assist_native_muls",
    "matrix_hook_calls","matrix_active_rows","matrix_active_cols","matrix_a_support_groups","matrix_b_support_groups","matrix_pair_support_groups",
    "lane_contraction_calls","lane_words","lane_rows","lane_live_sum","lane_body_muls")
def key(r):
    return r["profile"],r["transcript"],r["arithmetic"]
def main():
    root=Path(sys.argv[1])
    assert (root/"hash-profile.exit").read_text().strip()=="0"
    rows=[json.loads(s[len("PQGC_PROFILE "):]) for s in (root/"hash-profile.log").read_text().splitlines() if s.startswith("PQGC_PROFILE ")]
    by={key(r):r for r in rows}
    assert len(rows)==len(by)==12 and set(by)=={(p,t,a) for p,t in SHAPES for a in ARMS}
    archive=json.loads(Path(__file__).with_name("native_v8_receipt.json").read_text())
    assert archive["conclusion"]=="success" and archive["file_log_audit"]=="success"
    v8={(r["profile"],r["transcript"]):r for r in archive["rows"] if r["arithmetic"]=="cached-lane-factor"}
    results=[]
    for p,t in SHAPES:
        group=[]
        for a in ARMS:
            r=by[p,t,a]
            assert r==json.loads((root/f"{p}-{t}-{a}.json").read_text())
            assert r["schema"]=="pqgc01b-native-novel/v9" and r["blocks"]==256 and r["m"]==22
            assert all(r[k] is True for k in FLAGS)
            assert r["complete_gate_count"] is False and r["pq_security_qualified"] is False
            assert r["same_proof_claim_parity"] is (a!="lane-factor")
            assert r["matrix_hook_calls"]==1 and r["matrix_discharge_native_muls"]==38979
            assert r["novel_calls"]==3 and r["novel_queries"]==r["lane_rows"]
            assert r["lane_body_muls"]==r["lane_words"]+2*r["lane_live_sum"]
            assert r["novel_map_invs"]==r["novel_total_invs"]
            assert r["conditional_subfield_table_bytes_16"]==16*((r["unclassified_noninv_mul_calls"]+r["f128_inv_calls"])*837+r["hash_and_proxy"])
            assert all(r[k]==v8[p,t][k] for k in STABLE)
            group.append(r)
        a,b,c=group
        assert all(a[k]==v8[p,t][k] for k in ("f128_mul_calls_including_inv","f128_inv_calls","unclassified_noninv_mul_calls","pcs_inner_tail_native_muls","conditional_subfield_table_bytes_16"))
        assert a["novel_map_native_muls"]>0 and a["novel_map_invs"]>0
        for r in (b,c):
            assert (r["novel_map_native_muls"],r["novel_total_invs"])==(0,0)
            d=a["novel_total_native_muls"]-r["novel_total_native_muls"]
            di=a["novel_total_invs"]-r["novel_total_invs"]
            assert d==a["f128_mul_calls_including_inv"]-r["f128_mul_calls_including_inv"]
            assert d==a["pcs_inner_tail_native_muls"]-r["pcs_inner_tail_native_muls"]
            assert di==a["f128_inv_calls"]-r["f128_inv_calls"]
            assert d-255*di==a["unclassified_noninv_mul_calls"]-r["unclassified_noninv_mul_calls"]
        assert a["novel_tail_native_muls"]==b["novel_tail_native_muls"]>c["novel_tail_native_muls"]
        assert a["novel_total_native_muls"]-b["novel_total_native_muls"]==a["novel_map_native_muls"]
        assert b["novel_total_native_muls"]-c["novel_total_native_muls"]==b["novel_tail_native_muls"]-c["novel_tail_native_muls"]
        results.append({"profile":p,"transcript":t,"queries":a["novel_queries"],"map_raw_products":a["novel_map_native_muls"],
            "map_fixed_inversions":a["novel_map_invs"],
            "novel_raw_products":{r["arithmetic"]:r["novel_total_native_muls"] for r in group},
            "tail_products":{r["arithmetic"]:r["novel_tail_native_muls"] for r in group},
            "unclassified_products":{r["arithmetic"]:r["unclassified_noninv_mul_calls"] for r in group},
            "conditional_table_bytes_16":{r["arithmetic"]:r["conditional_subfield_table_bytes_16"] for r in group}})
    print(json.dumps({"schema":"pqgc01b-novel-comparison/v1","matched_proof_arms":12,"file_log_parity":True,"v8_baseline_replayed":True,"rows":results,
        "scope":"Native operation counts and conditional primitive table proxy; no complete verifier garbling or PQ qualification."},indent=2))
if __name__=="__main__":
    main()
