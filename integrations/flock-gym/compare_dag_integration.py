#!/usr/bin/env python3
"""Audit V12 native integration and both individually certified DAG programs."""
import hashlib
import json
import sys
from pathlib import Path
from compare_matrix_dag import parse
from compare_lane import SHAPES
from compare_novel import STABLE
ARMS=("novel-seeded","sequential-dag","balanced-dag")
EXACT=STABLE+("m","pcs_m","blocks","f128_mul_calls_including_inv","f128_inv_calls",
 "f128_mul_calls_excluding_inv","f128_mul_unreduced_calls","counted_mul_and_proxy",
 "unclassified_noninv_mul_calls","conditional_reciprocal_and_proxy",
 "conditional_subfield_table_bytes_16","pcs_inner_tail_native_muls",
 "novel_calls","novel_queries","novel_map_native_muls","novel_map_invs",
 "novel_tail_native_muls","novel_total_native_muls","novel_total_invs")
FLAGS=("wrong_domain_rejected","wrong_cap_rejected","modified_lincheck_vector_rejected",
 "modified_l0_word_rejected","trailing_byte_rejected","merkle_kind_coverage")
def main():
    root=Path(sys.argv[1]);here=Path(__file__).resolve().parent
    archived=json.loads((here/"native_v9_receipt.json").read_text())
    prior=json.loads((here/"native_v11_receipt.json").read_text())
    assert archived["conclusion"]==prior["conclusion"]=="success"
    v9={(r["profile"],r["transcript"]):r for r in archived["rows"] if r["arithmetic"]=="novel-seeded"}
    expected=json.loads((here/"matrix_balanced_receipt.json").read_text())
    assert expected==json.loads((root/"balanced-construction.json").read_text())
    seq=parse(root/"matrix_transpose_dag.bin")
    bal=parse(root/"matrix_balanced_dag.bin")
    for got,want in [(seq,expected["baseline"]),(bal,expected["balanced"])]:
        assert all(got[k]==v for k,v in want.items())
    assert seq==prior["comparison"]["transpose_program"]
    assert (root/"hash-profile.exit").read_text().strip()=="0"
    logrows=[json.loads(s[len("PQGC_PROFILE "):]) for s in (root/"hash-profile.log").read_text().splitlines() if s.startswith("PQGC_PROFILE ")]
    by={(r["profile"],r["transcript"],r["arithmetic"]):r for r in logrows}
    assert len(logrows)==len(by)==12 and set(by)=={(p,t,a) for p,t in SHAPES for a in ARMS}
    out=[]
    for p,t in SHAPES:
        group=[]
        for a in ARMS:
            r=by[p,t,a]
            assert r==json.loads((root/f"{p}-{t}-{a}.json").read_text())
            assert r["schema"]=="pqgc01b-native-dag/v12"
            assert all(r[k]==v9[p,t][k] for k in EXACT)
            assert all(r[k] is True for k in FLAGS)
            assert r["complete_gate_count"] is False and r["pq_security_qualified"] is False
            assert r["same_proof_claim_parity"] is (a!="novel-seeded")
            assert r["matrix_hook_calls"]==1 and r["dag_calls"]==int(a!="novel-seeded")
            assert r["dag_word_xors"]=={"novel-seeded":0,"sequential-dag":97679,"balanced-dag":88095}[a]
            assert r["dag_install_symbolic_columns"]==32768 and r["dag_negative_cases"]==4
            assert r["timing_repetitions"]==7
            samples=r["sorted_verify_us"]
            assert len(samples)==7 and samples==sorted(samples) and samples[0]>0 and r["median_verify_us"]==samples[3]
            group.append(r)
        base=group[0]
        out.append({"profile":p,"transcript":t,"conditional_table_bytes_16":base["conditional_subfield_table_bytes_16"],
            "matrix_products":base["matrix_discharge_native_muls"],"median_verify_us":{r["arithmetic"]:r["median_verify_us"] for r in group},
            "timed_samples_us":{r["arithmetic"]:r["sorted_verify_us"] for r in group},
            "matrix_support_build_us":base["matrix_plan_build_us"],
            "sequential_certify_us":base["sequential_certify_us"],"balanced_certify_us":base["balanced_certify_us"]})
    print(json.dumps({"schema":"pqgc01b-dag-integration-comparison/v1","matched_proof_arms":12,"timed_verifications":84,
       "file_log_parity":True,"v9_arithmetic_replayed":True,"sequential_program":seq,"balanced_program":bal,
       "actual_csc_symbolic_columns_per_plan":32768,"plan_mutations_rejected":16,"rows":out,
       "scope":"Exact-certified static linear maps integrated into same-proof native verification; no full garbling or PQ qualification."},indent=2))
if __name__=="__main__":
    main()
