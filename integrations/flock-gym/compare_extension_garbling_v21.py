#!/usr/bin/env python3
"""Audit actual registered extension/inverse fragments and matched reference digests."""
import hashlib,json,re,sys
from pathlib import Path
ARMS={"tower2025":(512,256,72844,2025,"f256_tower2025.bristol"),
      "mixed1443":(512,256,78469,1443,"f256_mixed1443.bristol"),
      "reciprocal675":(256,2,25173,1057,"reciprocal675.bristol"),
      "inverse6750":(128,128,259409,6750,"inverse6750.bristol")}
FALSE_FLAGS=("complete_verifier_garbled","malicious_garbling_qualified","label_acquisition_qualified","pq_security_qualified","production_ready")
PINS=("af374b4a5bb5a805ecaea749c61ff446986e8f10","795666a6ab0912b876aad3ef35b7f9dc187574dc")
def main():
    assert len(sys.argv)==3
    root,nets=map(Path,sys.argv[1:])
    by={}
    for arm,(ni,no,ng,nf,filename) in ARMS.items():
        d=root/arm
        assert (d/"run.exit").read_text().strip()=="0"
        r=json.loads((d/f"{arm}.json").read_text())
        log=[json.loads(l[len("PQGC_EXT_GARBLE_SUMMARY "):]) for l in (d/"run.log").read_text().splitlines() if l.startswith("PQGC_EXT_GARBLE_SUMMARY ")]
        assert log==[r]
        assert r["schema"]=="pqgc01b-extension-garbling/v21" and r["arm"]==arm
        assert (r["gsv_rev"],r["trace05b_rev"])==PINS and r["gate_hasher"]=="AES-CCR" and r["label_bytes"]==16
        assert (r["input_bits"],r["output_bits"],r["gates"],r["nonfree_gates"])==(ni,no,ng,nf)
        assert r["ciphertext_bytes"]==16*nf and r["trials"]==len(r["rows"])==32
        assert r["parser_negative_cases"]==6 and r["peak_process_rss_bytes"]>0
        assert all(r[k] is False for k in FALSE_FLAGS)
        assert hashlib.sha256((nets/filename).read_bytes()).hexdigest()==r["netlist_sha256"]
        for i,t in enumerate(r["rows"]):
            assert t["trial"]==i and t["ciphertext_records"]==nf and t["ciphertext_bytes"]==16*nf
            assert t["authenticated_input_wires"]==ni and t["authenticated_output_wires"]==no
            assert t["cross_session_input_rejected"] is (i>0)
            assert t["seed_replay_and_three_ct_mutations_checked"] is (i==0)
            assert all(t[k] is True for k in ("wrong_bit_rejected","wrong_label_rejected","wrong_index_rejected","wrong_output_commitment_rejected"))
            for k in ("ciphertext_sha256","ciphertext_blake3","ciphertext_merkle_root","input_sha256","expected_output_sha256","first_input_word_sha256"):
                assert re.fullmatch(r"[0-9a-f]{64}",t[k])
            if arm=="reciprocal675":
                assert t["predicate_bits"]==[i%2==0 and i!=0,i%2==1]
            else:
                assert t["predicate_bits"] is None
            if arm in ("reciprocal675","inverse6750"):
                assert re.fullmatch(r"[0-9a-f]{64}",t["inverse_reference_sha256"])
            else:
                assert t["inverse_reference_sha256"] is None
        for k in ("garble_ns","evaluate_ns","trace_evaluate_ns"):
            times=sorted(t[k] for t in r["rows"])
            assert times[0]>0 and r["median_"+k]==(times[15]+times[16])//2
        by[arm]=r
    assert len({r["netlist_sha256"] for r in by.values()})==4
    hashes=[t["ciphertext_sha256"] for r in by.values() for t in r["rows"]]
    assert len(hashes)==len(set(hashes))==128
    for a,b in zip(by["tower2025"]["rows"],by["mixed1443"]["rows"],strict=True):
        assert (a["input_sha256"],a["expected_output_sha256"])==(b["input_sha256"],b["expected_output_sha256"])
    for a,b in zip(by["reciprocal675"]["rows"],by["inverse6750"]["rows"],strict=True):
        assert a["first_input_word_sha256"]==b["first_input_word_sha256"]
        assert a["inverse_reference_sha256"]==b["inverse_reference_sha256"]==b["expected_output_sha256"]
        assert b["input_sha256"]==b["first_input_word_sha256"]
    previous=json.loads(Path(__file__).with_name("native_v20_receipt.json").read_text())
    assert previous["head"]=="4b6f54eb4b55606e4231212a4f6029fe2df6b0f7"
    assert previous["conclusion"]==previous["file_log_audit"]=="success"
    r=next(r for r in previous["rows"] if (r["profile"],r["transcript"],r["arithmetic"])==("slim","chain","rank256"))
    assert r["extension_generic_calls"]==1102 and r["captured_inverse_pairs"]==20 and r["conditional_extension_proxy_bytes_16"]==1147714528
    direct=r["conditional_extension_proxy_bytes_16"]+r["captured_inverse_pairs"]*(by["inverse6750"]["ciphertext_bytes"]-by["reciprocal675"]["ciphertext_bytes"])
    assert direct==1149536288
    print(json.dumps({"schema":"pqgc01b-extension-garbling-comparison/v21","trials":128,
       "matched_extension_digest_pairs":32,"matched_inverse_reference_pairs":32,
       "reciprocal_accepts":16,"reciprocal_rejects":16,"file_log_parity":True,
       "authenticated_input_wires":sum(r["input_bits"]*32 for r in by.values()),
       "authenticated_output_wires":sum(r["output_bits"]*32 for r in by.values()),
       "ciphertext_bytes":{arm:r["ciphertext_bytes"] for arm,r in by.items()},
       "median_times_ns":{arm:{k:r[k] for k in ("median_garble_ns","median_evaluate_ns","median_trace_evaluate_ns")} for arm,r in by.items()},
       "peak_process_rss_bytes":{arm:r["peak_process_rss_bytes"] for arm,r in by.items()},
       "conditional_reciprocal_proxy_bytes":1147714528,"conditional_deterministic_inverse_proxy_bytes":direct,
       "scope":"Actual isolated fragment garbling and V20-ledger reweighting; no complete verifier circuit or security qualification."},indent=2))
if __name__=="__main__":
    main()
