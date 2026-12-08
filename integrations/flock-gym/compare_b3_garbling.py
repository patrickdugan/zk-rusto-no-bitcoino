#!/usr/bin/env python3
"""Audit actual pinned BitVM3 BLAKE3 fragment garbling receipts."""
import hashlib
import json
import re
import sys
from pathlib import Path

PINS=("af374b4a5bb5a805ecaea749c61ff446986e8f10","795666a6ab0912b876aad3ef35b7f9dc187574dc")
FLAGS=("complete_verifier_garbled","malicious_garbling_qualified","label_acquisition_qualified","pq_security_qualified","production_ready")
def digest(x):
    assert isinstance(x,str) and re.fullmatch(r"[0-9a-f]{64}",x)
def audit(root,netlists,construction,n):
    arm=f"b3-{n}"
    path=root/arm
    assert (path/"run.exit").read_text().strip()=="0"
    r=json.loads((path/f"{arm}.json").read_text())
    logged=[json.loads(s[len("PQGC_B3_GARBLE_SUMMARY "):]) for s in (path/"run.log").read_text().splitlines() if s.startswith("PQGC_B3_GARBLE_SUMMARY ")]
    assert logged==[r]
    assert r["schema"]=="pqgc01b-bitvm3-b3-chain/v1" and r["arm"]==arm and r["compressions"]==n
    assert (r["gsv_rev"],r["trace05b_rev"])==PINS
    assert r["gate_hasher"]=="AES-CCR" and r["label_bytes"]==16
    assert all(r[k] is False for k in FLAGS)
    ni,no,ng,ands=256+640*n,512*n,69506*n,10298*n
    assert (r["input_bits"],r["output_bits"],r["gates"],r["nonfree_gates"])==(ni,no,ng,ands)
    assert r["ciphertext_bytes"]==ands*16 and r["trials"]==16==len(r["rows"])
    assert r["known_answer_cases"]==2 and r["parser_negative_cases"]==6
    assert r["peak_process_rss_bytes"]>0
    net=netlists/f"blake3_{n}.pqgcb3"
    assert net.stat().st_size<=16*1024*1024
    assert r["netlist_sha256"]==hashlib.sha256(net.read_bytes()).hexdigest()
    spec=next(x for x in construction["rows"] if x["compressions"]==n)
    assert (spec["input"],spec["outputs"],spec["total_gates"],spec["and_gates"],spec["expected_ciphertext_bytes"])==(ni,no,ng,ands,16*ands)
    for i,x in enumerate(r["rows"]):
        assert x["trial"]==i and x["ciphertext_records"]==ands and x["ciphertext_bytes"]==ands*16
        assert (x["authenticated_input_wires"],x["authenticated_output_wires"])==(ni,no)
        assert x["cross_session_input_rejected"] is (i>0)
        assert x["seed_replay_and_three_ct_mutations_checked"] is (i==0)
        assert all(x[k] is True for k in ("wrong_bit_rejected","wrong_label_rejected","wrong_index_rejected","wrong_output_commitment_rejected"))
        for k in ("ciphertext_sha256","ciphertext_blake3","ciphertext_merkle_root","input_prefix_sha256","first_output_sha256"):
            digest(x[k])
    assert len({x["ciphertext_sha256"] for x in r["rows"]})==16
    for k in ("garble_ns","evaluate_ns","trace_evaluate_ns"):
        vals=sorted(x[k] for x in r["rows"])
        assert vals[0]>0 and r["median_"+k]==(vals[7]+vals[8])//2
    return r
def main():
    root,netlists=map(Path,sys.argv[1:])
    here=Path(__file__).resolve().parent
    construction=json.loads((netlists/"b3-construction.json").read_text())
    assert construction==json.loads((here/"blake3_chain_receipt.json").read_text())
    a,b=(audit(root,netlists,construction,n) for n in (1,4))
    for x,y in zip(a["rows"],b["rows"],strict=True):
        assert x["input_prefix_sha256"]==y["input_prefix_sha256"]
        assert x["first_output_sha256"]==y["first_output_sha256"]
    assert not ({x["ciphertext_sha256"] for x in a["rows"]}&{x["ciphertext_sha256"] for x in b["rows"]})
    old=json.loads((here/"native_v15_receipt.json").read_text())
    assert old["conclusion"]==old["file_log_audit"]=="success"
    row=next(x for x in old["rows"] if (x["profile"],x["transcript"],x["arithmetic"])==("slim","chain","rank256"))
    unit=a["ciphertext_bytes"]
    assert b["ciphertext_bytes"]==4*unit
    hashes=row["hash_compression_proxy"]
    assert unit*hashes==16*row["hash_and_proxy"]
    print(json.dumps({"schema":"pqgc01b-b3-garble-comparison/v1","trials":32,"matched_first_compression_cases":16,
      "authenticated_input_wires":16*(a["input_bits"]+b["input_bits"]),"authenticated_output_wires":16*(a["output_bits"]+b["output_bits"]),
      "ciphertext_bytes_per_compression":unit,"ciphertext_bytes":{r["arm"]:r["ciphertext_bytes"] for r in (a,b)},
      "median_ns":{r["arm"]:{k:r[k] for k in ("median_garble_ns","median_evaluate_ns","median_trace_evaluate_ns")} for r in (a,b)},
      "peak_process_rss_bytes":{r["arm"]:r["peak_process_rss_bytes"] for r in (a,b)},
      "v15_hash_compression_proxy":hashes,"v15_hash_table_extrapolation_bytes":hashes*unit,
      "v15_conditional_total_table_bytes":row["conditional_subfield_table_bytes_16"],
      "scope":"Actual one/four generic compression fragments, not a complete verifier, transcript schedule, production garbling, or PQ qualification."},indent=2))
if __name__=="__main__":
    main()
