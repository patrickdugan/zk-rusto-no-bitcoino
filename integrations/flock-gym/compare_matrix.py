#!/usr/bin/env python3
"""Audit twelve same-proof matrix profile receipts, retaining negative results."""
import json
import sys
from pathlib import Path

ARMS=("butterfly","support-pruned","grouped-bilinear")
SHAPES=[(p,t) for p in ("fast","slim") for t in ("tree","chain")]
HASH_FIELDS=("merkle_leaf_calls","merkle_leaf_compressions","merkle_pair_calls","fs_squeezes","fs_squeezed_bytes","fs_tree_schedule_rows","fs_chain_compressions","pow_calls","fused_pow","standalone_pow","hash_and_proxy")
FLAGS=("wrong_domain_rejected","wrong_cap_rejected","modified_lincheck_vector_rejected","trailing_byte_rejected","merkle_kind_coverage")
STAGES=("piop_native_muls","pcs_precoeff_native_muls","pcs_coefficient_native_muls","pcs_assist_native_muls","pcs_inner_tail_native_muls")
def read(root,p,t,a):
    r=json.loads((root/f"{p}-{t}-{a}.json").read_text())
    assert (r["schema"],r["profile"],r["transcript"],r["arithmetic"])==("pqgc01b-native-matrix/v7",p,t,a)
    assert r["blocks"]==256 and r["m"]==22
    assert all(r[k] is True for k in FLAGS)
    assert r["complete_gate_count"] is False and r["pq_security_qualified"] is False
    assert r["same_proof_claim_parity"] is (a!="butterfly")
    assert r["matrix_hook_calls"]==(0 if a=="butterfly" else 1)
    assert r["fixed_moore_mul_calls"]==32768
    assert r["conditional_subfield_table_bytes_16"]==16*((r["unclassified_noninv_mul_calls"]+r["f128_inv_calls"])*837+r["hash_and_proxy"])
    return r
def main():
    root=Path(sys.argv[1])
    out=[]
    for p,t in SHAPES:
        a,b,c=(read(root,p,t,k) for k in ARMS)
        assert a["matrix_discharge_native_muls"]==49469
        for r in (b,c):
            assert all(a[k]==r[k] for k in HASH_FIELDS+STAGES+("proof_bundle_bytes","f128_inv_calls","fixed_moore_mul_calls","explicit_frobenius_square_calls"))
            delta=a["matrix_discharge_native_muls"]-r["matrix_discharge_native_muls"]
            assert delta==a["f128_mul_calls_including_inv"]-r["f128_mul_calls_including_inv"]
            assert delta==a["unclassified_noninv_mul_calls"]-r["unclassified_noninv_mul_calls"]
            assert 0<r["matrix_active_rows"]<=16384 and 0<r["matrix_active_cols"]<=16384
        for key in ("matrix_active_rows","matrix_active_cols","matrix_a_support_groups","matrix_b_support_groups"):
            assert b[key]==c[key]
        winner=min((a,b,c),key=lambda r:r["matrix_discharge_native_muls"])
        out.append({"profile":p,"transcript":t,
          "matrix_muls":{r["arithmetic"]:r["matrix_discharge_native_muls"] for r in (a,b,c)},
          "conditional_table_bytes_16":{r["arithmetic"]:r["conditional_subfield_table_bytes_16"] for r in (a,b,c)},
          "verify_ms_single_run":{r["arithmetic"]:r["verify_ms"] for r in (a,b,c)},
          "active_rows":b["matrix_active_rows"],"active_cols":b["matrix_active_cols"],
          "a_support_groups":b["matrix_a_support_groups"],"b_support_groups":b["matrix_b_support_groups"],"pair_groups":b["matrix_pair_support_groups"],
          "lowest_count":winner["arithmetic"],
          "matrix_products_saved":a["matrix_discharge_native_muls"]-winner["matrix_discharge_native_muls"]})
    print(json.dumps({"schema":"pqgc01b-matrix-comparison/v1","matched_proof_arms":12,
      "rows":out,"scope":"Measured native field counters, conditional primitive-table proxy only; exact circuit synthesis and security remain open."},indent=2))
if __name__=="__main__":
    main()
